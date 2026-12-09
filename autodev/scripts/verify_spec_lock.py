#!/usr/bin/env python3
"""Fail-Closed Spec-Lock & Clause Traceability Verifier for oahcom/AiMemoryBrain.

Pure Python 3.12+ (3.11+ compatible) standard library implementation with zero
third-party dependencies. Enforces:
  1. Structural & cryptographic integrity of spec-lock/SPEC_LOCK.json.
  2. Strict authority-status anti-smuggling rules on spec-lock/clause_registry.json.
  3. Real filesystem existence of all referenced local code/test/fixture paths.
  4. Git diff anti-tampering gate blocking unauthorized SPEC_LOCK changes in non-Spec-Bump PRs.
  5. Optional validation of SPEC_GAP_REPORT JSON artifacts against fail-closed contract rules.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
COMMIT_SHA_SHORT_RE = re.compile(r"^[0-9a-f]{7,40}$")
LOCK_ID_RE = re.compile(r"^SPECLOCK-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{3}$")
BUMP_ID_RE = re.compile(r"^SPEC-BUMP-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{3}$")
GAP_ID_RE = re.compile(r"^SPEC-GAP-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{3}$")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
TAG_RE = re.compile(r"^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:-[0-9A-Za-z.-]+)?$")
CLAUSE_ID_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")

VALID_PINNED_CATEGORIES = frozenset(
    {"roadmap", "workspace_manifest", "governance", "bmcp_schema", "normative_spec"}
)
VALID_AUTHORITY_LEVELS = frozenset(
    {"NORMATIVE_REQUIRED", "GOVERNANCE_INDEX", "SCHEMA_CONTRACT"}
)
VALID_AUTHORITY_STATUSES = frozenset(
    {"FROZEN_PHASE1", "OPEN", "CANDIDATE", "PHASE2_FORBIDDEN"}
)
NON_IMPLEMENTABLE_STATUSES = frozenset({"OPEN", "CANDIDATE", "PHASE2_FORBIDDEN"})
VALID_IMPL_STATUSES = frozenset(
    {"implemented", "in_progress", "planned", "blocked", "forbidden"}
)
VALID_GAP_TYPES = frozenset(
    {
        "SPEC_CONTRADICTION",
        "MISSING_SCHEMA_CONTRACT",
        "AMBIGUOUS_NORMATIVE_CLAUSE",
        "UNPINNED_UPSTREAM_REF",
        "PHASE_BOUNDARY_CONFLICT",
        "TEST_VECTOR_MISMATCH",
    }
)
VALID_GAP_SEVERITIES = frozenset({"P0_BLOCKER", "P1_HIGH", "P2_MEDIUM"})
VALID_FAIL_CLOSED_ACTIONS = frozenset(
    {"HALT_IMPLEMENTATION", "BLOCK_PR_MERGE", "ESCALATE_TO_UPSTREAM_ARCH"}
)
VALID_GAP_STATUSES = frozenset(
    {"OPEN", "SUBMITTED_UPSTREAM", "RESOLVED_IN_SPEC_BUMP", "WONTFIX_CONFIRMED"}
)
VALID_SOURCE_REPOS = frozenset(
    {"oahcom/AiMemoryBrainArchitecture", "oahcom/AiMemoryBrain"}
)


@dataclasses.dataclass(frozen=True)
class Finding:
    code: str
    message: str
    path: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "path": self.path}


def _matches_control_plane_path(path: str, prefix: str) -> bool:
    """Match exact protected files or descendants of directory prefixes only."""
    return path == prefix or (prefix.endswith("/") and path.startswith(prefix))


def is_safe_relative_path(raw_path: Any) -> bool:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False
    if raw_path.startswith("/") or raw_path.startswith("\\"):
        return False
    if "\\" in raw_path:
        return False
    parts = Path(raw_path).parts
    if not parts or any(part in ("..", "") for part in parts):
        return False
    return True


def load_json_object(file_path: Path, label: str, findings: list[Finding]) -> dict[str, Any] | None:
    if not file_path.is_file():
        findings.append(Finding("MISSING_FILE", f"Required {label} not found", str(file_path)))
        return None
    try:
        raw = file_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        findings.append(Finding("INVALID_JSON", f"Failed to parse {label}: {exc}", str(file_path)))
        return None
    if not isinstance(data, dict):
        findings.append(Finding("INVALID_SCHEMA", f"{label} root must be a JSON object", str(file_path)))
        return None
    return data


def validate_spec_lock(spec_lock: dict[str, Any], lock_path: Path, findings: list[Finding]) -> tuple[str | None, set[str], set[str]]:
    """Validate SPEC_LOCK.json and return (upstream_commit_sha, pinned_paths, protected_paths)."""
    required_top = {
        "schema_version",
        "lock_id",
        "generated_at_utc",
        "upstream_repo",
        "downstream_repo",
        "authority_policy",
        "pinned_files",
        "clause_registry_ref",
        "spec_bump_history",
    }
    missing = sorted(required_top - set(spec_lock.keys()))
    if missing:
        findings.append(
            Finding("SPEC_LOCK_MISSING_FIELDS", f"Missing required fields: {', '.join(missing)}", str(lock_path))
        )
    extra = sorted(set(spec_lock.keys()) - required_top)
    if extra:
        findings.append(
            Finding("SPEC_LOCK_EXTRA_FIELDS", f"Unexpected top-level fields: {', '.join(extra)}", str(lock_path))
        )

    if spec_lock.get("schema_version") != "1.0.0":
        findings.append(Finding("SPEC_LOCK_SCHEMA_VERSION", "schema_version must be '1.0.0'", str(lock_path)))

    lock_id = spec_lock.get("lock_id")
    if not isinstance(lock_id, str) or not LOCK_ID_RE.match(lock_id):
        findings.append(Finding("SPEC_LOCK_INVALID_ID", f"Invalid lock_id: {lock_id!r}", str(lock_path)))

    gen_ts = spec_lock.get("generated_at_utc")
    if not isinstance(gen_ts, str) or not UTC_TS_RE.match(gen_ts):
        findings.append(Finding("SPEC_LOCK_INVALID_TIMESTAMP", f"Invalid generated_at_utc: {gen_ts!r}", str(lock_path)))

    upstream_commit_sha: str | None = None
    upstream = spec_lock.get("upstream_repo")
    if not isinstance(upstream, dict):
        findings.append(Finding("SPEC_LOCK_INVALID_UPSTREAM", "upstream_repo must be an object", str(lock_path)))
    else:
        if upstream.get("owner") != "oahcom" or upstream.get("name") != "AiMemoryBrainArchitecture":
            findings.append(
                Finding("SPEC_LOCK_INVALID_UPSTREAM", "upstream_repo must be oahcom/AiMemoryBrainArchitecture", str(lock_path))
            )
        if not isinstance(upstream.get("branch"), str) or not upstream["branch"]:
            findings.append(Finding("SPEC_LOCK_INVALID_UPSTREAM", "upstream_repo.branch must be non-empty", str(lock_path)))
        sha = upstream.get("commit_sha")
        if not isinstance(sha, str) or not COMMIT_SHA40_RE.match(sha):
            findings.append(
                Finding("SPEC_LOCK_INVALID_COMMIT_SHA", f"upstream_repo.commit_sha must be 40-char hex: {sha!r}", str(lock_path))
            )
        else:
            upstream_commit_sha = sha
        tag = upstream.get("tag")
        if not isinstance(tag, str) or not TAG_RE.match(tag):
            findings.append(Finding("SPEC_LOCK_INVALID_TAG", f"Invalid upstream_repo.tag: {tag!r}", str(lock_path)))

    downstream = spec_lock.get("downstream_repo")
    if not isinstance(downstream, dict):
        findings.append(Finding("SPEC_LOCK_INVALID_DOWNSTREAM", "downstream_repo must be an object", str(lock_path)))
    else:
        if downstream.get("owner") != "oahcom" or downstream.get("name") != "AiMemoryBrain":
            findings.append(
                Finding("SPEC_LOCK_INVALID_DOWNSTREAM", "downstream_repo must be oahcom/AiMemoryBrain", str(lock_path))
            )
        base_sha = downstream.get("base_commit_sha")
        if not isinstance(base_sha, str) or not COMMIT_SHA_SHORT_RE.match(base_sha):
            findings.append(
                Finding("SPEC_LOCK_INVALID_DOWNSTREAM", f"Invalid downstream_repo.base_commit_sha: {base_sha!r}", str(lock_path))
            )

    protected_paths: set[str] = {"spec-lock/SPEC_LOCK.json", "spec-lock/spec_lock.schema.json"}
    policy = spec_lock.get("authority_policy")
    if not isinstance(policy, dict):
        findings.append(Finding("SPEC_LOCK_INVALID_POLICY", "authority_policy must be an object", str(lock_path)))
    else:
        if policy.get("unidirectional_flow") is not True:
            findings.append(Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.unidirectional_flow must be true", str(lock_path)))
        if policy.get("fail_closed") is not True:
            findings.append(Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.fail_closed must be true", str(lock_path)))
        if policy.get("allow_implicit_spec_bump") is not False:
            findings.append(
                Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.allow_implicit_spec_bump must be false", str(lock_path))
            )
        if policy.get("spec_bump_protocol_version") != "1.0.0":
            findings.append(
                Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.spec_bump_protocol_version must be '1.0.0'", str(lock_path))
            )
        expected_spec_paths = ["spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"]
        expected_prefixes = ["autodev/scripts/", "autodev/schemas/", "autodev/topology/", "autodev/alignment/", "autodev/tests/", "spec-lock/", ".github/workflows/", ".github/CODEOWNERS"]
        if policy.get("spec_lock_paths") != expected_spec_paths:
            findings.append(Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.spec_lock_paths must exactly enumerate the two spec-lock data files", str(lock_path)))
        if policy.get("control_plane_prefixes") != expected_prefixes:
            findings.append(Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.control_plane_prefixes does not match the mandatory control-plane prefixes", str(lock_path)))
        p_paths = policy.get("protected_paths")
        if not isinstance(p_paths, list) or not p_paths or not all(is_safe_relative_path(p) for p in p_paths):
            findings.append(
                Finding("SPEC_LOCK_POLICY_VIOLATION", "authority_policy.protected_paths must be a non-empty list of safe paths", str(lock_path))
            )
        else:
            protected_paths = protected_paths | set(p_paths)
            required_trust_roots = {
                "spec-lock/SPEC_LOCK.json", "spec-lock/spec_lock.schema.json", "spec-lock/clause_registry.json",
                ".github/workflows/autodev-gate.yml", "autodev/scripts/verify_spec_lock.py",
                "autodev/scripts/verify_dispatch_contract.py", "autodev/scripts/verify_wave_topology.py",
                "autodev/scripts/verify_alignment_gates.py", "autodev/scripts/verify_autodev_control_plane.py",
                "autodev/scripts/collect_delivery_evidence.py", "autodev/scripts/dispatch_cli.py",
                "autodev/scripts/dispatch_template_checks.py", "autodev/schemas/dispatch_envelope.schema.json",
                "autodev/schemas/delivery_evidence.schema.json", "autodev/schemas/spec_gap_report.schema.json",
                "autodev/topology/wave_dag.json", "autodev/topology/mutex_domains.json",
                "autodev/alignment/alignment_gates.json",
            }
            missing_roots = sorted(required_trust_roots - set(p_paths))
            if missing_roots:
                findings.append(Finding("SPEC_LOCK_TRUST_ROOT_INCOMPLETE", f"protected_paths omits trust roots: {missing_roots}", str(lock_path)))

    pinned_paths: set[str] = set()
    pinned_files = spec_lock.get("pinned_files")
    if not isinstance(pinned_files, list) or not pinned_files:
        findings.append(Finding("SPEC_LOCK_EMPTY_PINNED", "pinned_files must be a non-empty list", str(lock_path)))
    else:
        for idx, item in enumerate(pinned_files):
            if not isinstance(item, dict):
                findings.append(Finding("SPEC_LOCK_INVALID_PINNED_ITEM", f"pinned_files[{idx}] must be an object", str(lock_path)))
                continue
            p = item.get("path")
            digest = item.get("sha256")
            category = item.get("category")
            auth_level = item.get("authority_level")
            required = item.get("required")

            if not is_safe_relative_path(p):
                findings.append(Finding("SPEC_LOCK_INVALID_PINNED_PATH", f"Invalid pinned path at index {idx}: {p!r}", str(lock_path)))
            elif p in pinned_paths:
                findings.append(Finding("SPEC_LOCK_DUPLICATE_PINNED_PATH", f"Duplicate pinned path: {p}", str(lock_path)))
            else:
                pinned_paths.add(p)

            if not isinstance(digest, str) or not SHA256_RE.match(digest):
                findings.append(Finding("SPEC_LOCK_INVALID_SHA256", f"Invalid sha256 for {p!r}: {digest!r}", str(lock_path)))
            elif digest == "0" * 64:
                findings.append(Finding("SPEC_LOCK_PLACEHOLDER_SHA256", f"All-zero placeholder digest is forbidden for {p!r}", str(lock_path)))
            if category not in VALID_PINNED_CATEGORIES:
                findings.append(Finding("SPEC_LOCK_INVALID_CATEGORY", f"Invalid category for {p!r}: {category!r}", str(lock_path)))
            if auth_level not in VALID_AUTHORITY_LEVELS:
                findings.append(
                    Finding("SPEC_LOCK_INVALID_AUTHORITY_LEVEL", f"Invalid authority_level for {p!r}: {auth_level!r}", str(lock_path))
                )
            if not isinstance(required, bool):
                findings.append(Finding("SPEC_LOCK_INVALID_REQUIRED_FLAG", f"required must be boolean for {p!r}", str(lock_path)))

    reg_ref = spec_lock.get("clause_registry_ref")
    if not isinstance(reg_ref, dict):
        findings.append(Finding("SPEC_LOCK_INVALID_REGISTRY_REF", "clause_registry_ref must be an object", str(lock_path)))
    else:
        if reg_ref.get("path") != "spec-lock/clause_registry.json":
            findings.append(
                Finding("SPEC_LOCK_INVALID_REGISTRY_REF", "clause_registry_ref.path must be 'spec-lock/clause_registry.json'", str(lock_path))
            )
        statuses = reg_ref.get("authority_statuses")
        if not isinstance(statuses, list) or set(statuses) != VALID_AUTHORITY_STATUSES or len(statuses) != 4:
            findings.append(
                Finding("SPEC_LOCK_INVALID_REGISTRY_REF", "clause_registry_ref.authority_statuses must enumerate all 4 statuses", str(lock_path))
            )

    history = spec_lock.get("spec_bump_history")
    if not isinstance(history, list) or not history:
        findings.append(Finding("SPEC_LOCK_EMPTY_HISTORY", "spec_bump_history must be a non-empty list", str(lock_path)))
    else:
        for idx, entry in enumerate(history):
            if not isinstance(entry, dict):
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"spec_bump_history[{idx}] must be an object", str(lock_path)))
                continue
            if not isinstance(entry.get("bump_id"), str) or not BUMP_ID_RE.match(entry["bump_id"]):
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Invalid bump_id at history[{idx}]", str(lock_path)))
            if not isinstance(entry.get("date_utc"), str) or not UTC_TS_RE.match(entry["date_utc"]):
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Invalid date_utc at history[{idx}]", str(lock_path)))
            from_sha = entry.get("from_commit_sha")
            if from_sha is not None and (not isinstance(from_sha, str) or not COMMIT_SHA40_RE.match(from_sha)):
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Invalid from_commit_sha at history[{idx}]", str(lock_path)))
            to_sha = entry.get("to_commit_sha")
            if not isinstance(to_sha, str) or not COMMIT_SHA40_RE.match(to_sha):
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Invalid to_commit_sha at history[{idx}]", str(lock_path)))
            if not isinstance(entry.get("tag"), str) or not entry["tag"]:
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Missing tag at history[{idx}]", str(lock_path)))
            if not isinstance(entry.get("pr_or_change_ref"), str) or not entry["pr_or_change_ref"]:
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Missing pr_or_change_ref at history[{idx}]", str(lock_path)))
            if not isinstance(entry.get("summary"), str) or len(entry["summary"]) < 10:
                findings.append(Finding("SPEC_LOCK_INVALID_HISTORY", f"Summary too short at history[{idx}]", str(lock_path)))
        last_entry = history[-1]
        if isinstance(last_entry, dict) and upstream_commit_sha is not None:
            if last_entry.get("to_commit_sha") != upstream_commit_sha:
                findings.append(
                    Finding(
                        "SPEC_LOCK_HISTORY_MISMATCH",
                        "Latest spec_bump_history.to_commit_sha does not match upstream_repo.commit_sha",
                        str(lock_path),
                    )
                )

    return upstream_commit_sha, pinned_paths, protected_paths


def validate_clause_registry(
    registry: dict[str, Any],
    registry_path: Path,
    repo_root: Path,
    expected_upstream_sha: str | None,
    pinned_paths: set[str],
    findings: list[Finding],
) -> None:
    if registry.get("schema_version") != "1.0.0":
        findings.append(Finding("REGISTRY_SCHEMA_VERSION", "clause_registry schema_version must be '1.0.0'", str(registry_path)))

    reg_sha = registry.get("upstream_commit_sha")
    if not isinstance(reg_sha, str) or not COMMIT_SHA40_RE.match(reg_sha):
        findings.append(Finding("REGISTRY_INVALID_UPSTREAM_SHA", f"Invalid upstream_commit_sha: {reg_sha!r}", str(registry_path)))
    elif expected_upstream_sha is not None and reg_sha != expected_upstream_sha:
        findings.append(
            Finding(
                "REGISTRY_UPSTREAM_SHA_MISMATCH",
                f"clause_registry upstream_commit_sha ({reg_sha}) != SPEC_LOCK ({expected_upstream_sha})",
                str(registry_path),
            )
        )

    clauses = registry.get("clauses")
    if not isinstance(clauses, list) or not clauses:
        findings.append(Finding("REGISTRY_EMPTY_CLAUSES", "clauses must be a non-empty list", str(registry_path)))
        return

    seen_ids: set[str] = set()
    resolved_root = repo_root.resolve()

    for idx, clause in enumerate(clauses):
        if not isinstance(clause, dict):
            findings.append(Finding("REGISTRY_INVALID_CLAUSE", f"clauses[{idx}] must be an object", str(registry_path)))
            continue

        cid = clause.get("clause_id")
        if not isinstance(cid, str) or not CLAUSE_ID_RE.match(cid):
            findings.append(Finding("REGISTRY_INVALID_CLAUSE_ID", f"Invalid clause_id at index {idx}: {cid!r}", str(registry_path)))
            cid_label = f"clauses[{idx}]"
        else:
            cid_label = cid
            if cid in seen_ids:
                findings.append(Finding("REGISTRY_DUPLICATE_CLAUSE_ID", f"Duplicate clause_id: {cid}", str(registry_path)))
            seen_ids.add(cid)

        auth_status = clause.get("authority_status")
        impl_status = clause.get("implementation_status")

        if auth_status not in VALID_AUTHORITY_STATUSES:
            findings.append(
                Finding("REGISTRY_INVALID_AUTHORITY_STATUS", f"{cid_label}: invalid authority_status {auth_status!r}", str(registry_path))
            )
        if impl_status not in VALID_IMPL_STATUSES:
            findings.append(
                Finding("REGISTRY_INVALID_IMPL_STATUS", f"{cid_label}: invalid implementation_status {impl_status!r}", str(registry_path))
            )

        code_paths = clause.get("code_paths")
        test_paths = clause.get("test_paths")
        fixture_paths = clause.get("fixture_paths")
        upstream_refs = clause.get("upstream_pinned_refs")

        for field_name, value in (
            ("code_paths", code_paths),
            ("test_paths", test_paths),
            ("fixture_paths", fixture_paths),
            ("upstream_pinned_refs", upstream_refs),
        ):
            if not isinstance(value, list):
                findings.append(
                    Finding("REGISTRY_INVALID_FIELD_TYPE", f"{cid_label}: {field_name} must be a list", str(registry_path))
                )

        safe_code_paths = code_paths if isinstance(code_paths, list) else []
        safe_test_paths = test_paths if isinstance(test_paths, list) else []
        safe_fixture_paths = fixture_paths if isinstance(fixture_paths, list) else []
        safe_upstream_refs = upstream_refs if isinstance(upstream_refs, list) else []

        # Anti-smuggling gate: OPEN / CANDIDATE / PHASE2_FORBIDDEN cannot be implemented
        if auth_status in NON_IMPLEMENTABLE_STATUSES and impl_status == "implemented":
            findings.append(
                Finding(
                    "SMUGGLED_CLAUSE_IMPLEMENTATION",
                    f"{cid_label}: authority_status={auth_status} is forbidden from implementation_status='implemented'",
                    str(registry_path),
                )
            )
        if auth_status in {"OPEN", "CANDIDATE"} and impl_status == "in_progress":
            findings.append(
                Finding(
                    "UNFROZEN_CLAUSE_IN_PROGRESS",
                    f"{cid_label}: authority_status={auth_status} cannot be marked 'in_progress'",
                    str(registry_path),
                )
            )
        if auth_status == "PHASE2_FORBIDDEN":
            if impl_status not in {"forbidden", "blocked"}:
                findings.append(
                    Finding(
                        "PHASE2_FORBIDDEN_VIOLATION",
                        f"{cid_label}: PHASE2_FORBIDDEN clause must have implementation_status in {{'forbidden', 'blocked'}}, got {impl_status!r}",
                        str(registry_path),
                    )
                )
            if safe_code_paths or safe_test_paths:
                findings.append(
                    Finding(
                        "PHASE2_FORBIDDEN_HAS_CODE",
                        f"{cid_label}: PHASE2_FORBIDDEN clause must not attach code_paths or test_paths",
                        str(registry_path),
                    )
                )

        if impl_status == "implemented":
            if not safe_test_paths:
                findings.append(
                    Finding(
                        "IMPLEMENTED_WITHOUT_EVIDENCE",
                        f"{cid_label}: implementation_status='implemented' requires at least one test_paths entry",
                        str(registry_path),
                    )
                )
            if not safe_code_paths:
                findings.append(
                    Finding(
                        "IMPLEMENTED_WITHOUT_EVIDENCE",
                        f"{cid_label}: implementation_status='implemented' requires at least one code_paths entry",
                        str(registry_path),
                    )
                )

        # Verify all referenced local paths are safe and exist on disk
        for field_name, path_list in (
            ("code_paths", safe_code_paths),
            ("test_paths", safe_test_paths),
            ("fixture_paths", safe_fixture_paths),
        ):
            for rel_path in path_list:
                if not is_safe_relative_path(rel_path):
                    findings.append(
                        Finding(
                            "UNSAFE_LOCAL_PATH",
                            f"{cid_label}: unsafe path in {field_name}: {rel_path!r}",
                            str(registry_path),
                        )
                    )
                    continue
                target = (resolved_root / rel_path).resolve()
                try:
                    target.relative_to(resolved_root)
                except ValueError:
                    findings.append(
                        Finding(
                            "UNSAFE_LOCAL_PATH",
                            f"{cid_label}: path escapes repo_root in {field_name}: {rel_path!r}",
                            str(registry_path),
                        )
                    )
                    continue
                if not target.is_file():
                    findings.append(
                        Finding(
                            "DANGLING_LOCAL_PATH",
                            f"{cid_label}: referenced {field_name} file does not exist: {rel_path}",
                            rel_path,
                        )
                    )

        # Verify upstream pinned refs exist in SPEC_LOCK.json
        if not safe_upstream_refs:
            findings.append(
                Finding(
                    "MISSING_UPSTREAM_REF",
                    f"{cid_label}: upstream_pinned_refs must not be empty",
                    str(registry_path),
                )
            )
        for uref in safe_upstream_refs:
            if not isinstance(uref, str) or uref not in pinned_paths:
                findings.append(
                    Finding(
                        "UNPINNED_UPSTREAM_REF",
                        f"{cid_label}: upstream ref not pinned in SPEC_LOCK.json: {uref!r}",
                        str(registry_path),
                    )
                )


def validate_git_diff_protection(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    protected_paths: set[str],
    allow_spec_bump: bool,
    findings: list[Finding],
    spec_lock_paths: set[str] | None = None,
    control_plane_prefixes: tuple[str, ...] = (),
    allow_control_plane_change: bool = False,
) -> None:
    base_commit = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", f"{base_sha}^{{commit}}"],
        capture_output=True, text=True, check=False,
    )
    if base_commit.returncode != 0:
        findings.append(Finding("MISSING_BASE_COMMIT", f"Base commit object unavailable: {base_sha}", str(repo_root)))
        return
    base_has_lock = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", f"{base_sha}:spec-lock/SPEC_LOCK.json"],
        capture_output=True, text=True, check=False,
    ).returncode == 0
    cmd = ["git", "-C", str(repo_root), "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base_sha}..{head_sha}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        findings.append(Finding("GIT_DIFF_FAILED", f"Failed to execute git diff: {exc}", str(repo_root)))
        return

    if proc.returncode != 0:
        findings.append(
            Finding(
                "GIT_DIFF_FAILED",
                f"git diff {base_sha}..{head_sha} failed (rc={proc.returncode}): {proc.stderr.strip()}",
                str(repo_root),
            )
        )
        return

    import posixpath
    changed_files = [posixpath.normpath(line.strip().replace("\\", "/")) for line in proc.stdout.splitlines() if line.strip()]
    spec_paths = spec_lock_paths if spec_lock_paths is not None else {"spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"}
    control_candidates = {p for p in changed_files if any(_matches_control_plane_path(p, prefix) for prefix in control_plane_prefixes)} if base_has_lock else set()
    touched_spec = sorted(set(changed_files) & spec_paths) if base_has_lock else []
    touched_control = sorted(control_candidates - spec_paths)
    if touched_spec and not allow_spec_bump:
        findings.append(Finding("UNAUTHORIZED_SPEC_LOCK_CHANGE", "Spec-lock authority files require --allow-spec-bump: " + ", ".join(touched_spec), ", ".join(touched_spec)))
    if touched_control and not allow_control_plane_change:
        findings.append(Finding("UNAUTHORIZED_CONTROL_PLANE_CHANGE", "Control-plane paths require separate --allow-control-plane-change authorization: " + ", ".join(touched_control), ", ".join(touched_control)))
    touched_protected = sorted(p for p in changed_files if p in protected_paths and p not in spec_paths and not any(_matches_control_plane_path(p, prefix) for prefix in control_plane_prefixes)) if base_has_lock else []

    if touched_protected and not allow_control_plane_change:
        findings.append(
            Finding(
                "UNAUTHORIZED_SPEC_LOCK_CHANGE",
                (
                    "Protected trust-root file(s) modified without --allow-control-plane-change: "
                    + ", ".join(touched_protected)
                    + ". Use the separate --allow-control-plane-change authorization."
                ),
                ", ".join(touched_protected),
            )
        )



def verify_upstream_objects(spec_lock: dict[str, Any], upstream_repo_root: Path | None, required: bool, findings: list[Finding], lock_path: Path) -> None:
    """Verify pinned tag and file bytes from Git objects, never the upstream worktree."""
    if upstream_repo_root is None:
        if required:
            findings.append(Finding("UPSTREAM_REPO_REQUIRED", "--require-upstream-verify requires --upstream-repo-root", str(lock_path)))
        return
    if not upstream_repo_root.is_dir():
        findings.append(Finding("UPSTREAM_REPO_INVALID", f"Upstream repository is not a directory: {upstream_repo_root}", str(lock_path)))
        return
    upstream = spec_lock.get("upstream_repo", {})
    commit_sha = upstream.get("commit_sha") if isinstance(upstream, dict) else None
    tag = upstream.get("tag") if isinstance(upstream, dict) else None
    if not isinstance(commit_sha, str) or not COMMIT_SHA40_RE.fullmatch(commit_sha) or not isinstance(tag, str):
        return
    tag_proc = subprocess.run(["git", "-C", str(upstream_repo_root), "rev-parse", f"{tag}^{{commit}}"], capture_output=True, text=True, check=False)
    if tag_proc.returncode != 0 or tag_proc.stdout.strip() != commit_sha:
        findings.append(Finding("UPSTREAM_TAG_COMMIT_MISMATCH", f"Tag {tag!r} does not resolve to pinned commit {commit_sha}", str(lock_path)))
        return
    import hashlib
    for item in spec_lock.get("pinned_files", []):
        if not isinstance(item, dict):
            continue
        rel, expected = item.get("path"), item.get("sha256")
        if not is_safe_relative_path(rel) or not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
            continue
        if expected == "0" * 64:
            continue
        obj = subprocess.run(["git", "-C", str(upstream_repo_root), "show", f"{commit_sha}:{rel}"], capture_output=True, check=False)
        if obj.returncode != 0:
            findings.append(Finding("UPSTREAM_PINNED_FILE_MISSING", f"Pinned Git object is missing: {rel}", str(lock_path)))
            continue
        actual = hashlib.sha256(obj.stdout).hexdigest()
        if actual != expected:
            findings.append(Finding("UPSTREAM_PINNED_HASH_MISMATCH", f"Pinned bytes mismatch for {rel}: expected {expected}, got {actual}", str(lock_path)))

def validate_gap_report(
    gap_path: Path,
    expected_upstream_sha: str | None,
    findings: list[Finding],
) -> None:
    report = load_json_object(gap_path, "SPEC_GAP_REPORT", findings)
    if report is None:
        return

    required_fields = {
        "schema_version",
        "report_id",
        "created_at_utc",
        "spec_lock_commit_sha",
        "spec_lock_tag",
        "clause_ids",
        "gap_type",
        "severity",
        "fail_closed_action",
        "summary",
        "conflicting_sources",
        "downstream_impact",
        "proposed_upstream_resolution",
        "prohibited_workarounds",
        "status",
    }
    missing = sorted(required_fields - set(report.keys()))
    if missing:
        findings.append(Finding("GAP_REPORT_MISSING_FIELDS", f"Missing fields: {', '.join(missing)}", str(gap_path)))
    extra = sorted(set(report.keys()) - required_fields)
    if extra:
        findings.append(Finding("GAP_REPORT_EXTRA_FIELDS", f"Unexpected fields: {', '.join(extra)}", str(gap_path)))

    if report.get("schema_version") != "1.0.0":
        findings.append(Finding("GAP_REPORT_INVALID_VERSION", "schema_version must be '1.0.0'", str(gap_path)))

    report_id = report.get("report_id")
    if not isinstance(report_id, str) or not GAP_ID_RE.match(report_id):
        findings.append(Finding("GAP_REPORT_INVALID_ID", f"Invalid report_id: {report_id!r}", str(gap_path)))

    created_at = report.get("created_at_utc")
    if not isinstance(created_at, str) or not UTC_TS_RE.match(created_at):
        findings.append(Finding("GAP_REPORT_INVALID_TIMESTAMP", f"Invalid created_at_utc: {created_at!r}", str(gap_path)))

    lock_sha = report.get("spec_lock_commit_sha")
    if not isinstance(lock_sha, str) or not COMMIT_SHA40_RE.match(lock_sha):
        findings.append(Finding("GAP_REPORT_INVALID_SHA", f"Invalid spec_lock_commit_sha: {lock_sha!r}", str(gap_path)))
    elif expected_upstream_sha is not None and lock_sha != expected_upstream_sha:
        findings.append(
            Finding(
                "GAP_REPORT_SHA_MISMATCH",
                f"spec_lock_commit_sha ({lock_sha}) does not match SPEC_LOCK ({expected_upstream_sha})",
                str(gap_path),
            )
        )

    if not isinstance(report.get("spec_lock_tag"), str) or not report["spec_lock_tag"]:
        findings.append(Finding("GAP_REPORT_INVALID_TAG", "spec_lock_tag must be non-empty", str(gap_path)))

    clause_ids = report.get("clause_ids")
    if (
        not isinstance(clause_ids, list)
        or not clause_ids
        or len(set(clause_ids)) != len(clause_ids)
        or not all(isinstance(c, str) and CLAUSE_ID_RE.match(c) for c in clause_ids)
    ):
        findings.append(Finding("GAP_REPORT_INVALID_CLAUSES", "clause_ids must be a non-empty list of unique clause IDs", str(gap_path)))

    if report.get("gap_type") not in VALID_GAP_TYPES:
        findings.append(Finding("GAP_REPORT_INVALID_TYPE", f"Invalid gap_type: {report.get('gap_type')!r}", str(gap_path)))
    if report.get("severity") not in VALID_GAP_SEVERITIES:
        findings.append(Finding("GAP_REPORT_INVALID_SEVERITY", f"Invalid severity: {report.get('severity')!r}", str(gap_path)))
    if report.get("fail_closed_action") not in VALID_FAIL_CLOSED_ACTIONS:
        findings.append(
            Finding("GAP_REPORT_INVALID_ACTION", f"Invalid fail_closed_action: {report.get('fail_closed_action')!r}", str(gap_path))
        )
    if report.get("status") not in VALID_GAP_STATUSES:
        findings.append(Finding("GAP_REPORT_INVALID_STATUS", f"Invalid status: {report.get('status')!r}", str(gap_path)))

    if not isinstance(report.get("summary"), str) or len(report["summary"].strip()) < 10:
        findings.append(Finding("GAP_REPORT_INVALID_SUMMARY", "summary must be at least 10 characters", str(gap_path)))

    if not isinstance(report.get("proposed_upstream_resolution"), str) or len(report["proposed_upstream_resolution"].strip()) < 10:
        findings.append(
            Finding("GAP_REPORT_INVALID_RESOLUTION", "proposed_upstream_resolution must be at least 10 characters", str(gap_path))
        )

    sources = report.get("conflicting_sources")
    if not isinstance(sources, list) or not sources:
        findings.append(Finding("GAP_REPORT_INVALID_SOURCES", "conflicting_sources must be a non-empty list", str(gap_path)))
    else:
        for idx, src in enumerate(sources):
            if not isinstance(src, dict):
                findings.append(Finding("GAP_REPORT_INVALID_SOURCES", f"conflicting_sources[{idx}] must be an object", str(gap_path)))
                continue
            if src.get("repo") not in VALID_SOURCE_REPOS:
                findings.append(Finding("GAP_REPORT_INVALID_SOURCES", f"Invalid source repo at index {idx}", str(gap_path)))
            if not is_safe_relative_path(src.get("path")):
                findings.append(Finding("GAP_REPORT_INVALID_SOURCES", f"Invalid source path at index {idx}", str(gap_path)))
            if not isinstance(src.get("clause_or_section"), str) or not src["clause_or_section"].strip():
                findings.append(Finding("GAP_REPORT_INVALID_SOURCES", f"Missing clause_or_section at index {idx}", str(gap_path)))
            if not isinstance(src.get("excerpt_or_hash"), str) or not src["excerpt_or_hash"].strip():
                findings.append(Finding("GAP_REPORT_INVALID_SOURCES", f"Missing excerpt_or_hash at index {idx}", str(gap_path)))

    impact = report.get("downstream_impact")
    if not isinstance(impact, dict):
        findings.append(Finding("GAP_REPORT_INVALID_IMPACT", "downstream_impact must be an object", str(gap_path)))
    else:
        aff = impact.get("affected_paths")
        if not isinstance(aff, list) or not aff or not all(is_safe_relative_path(p) for p in aff):
            findings.append(Finding("GAP_REPORT_INVALID_IMPACT", "downstream_impact.affected_paths must be non-empty safe paths", str(gap_path)))
        if not isinstance(impact.get("blocked_task_or_pr"), str) or not impact["blocked_task_or_pr"].strip():
            findings.append(Finding("GAP_REPORT_INVALID_IMPACT", "downstream_impact.blocked_task_or_pr must be non-empty", str(gap_path)))

    workarounds = report.get("prohibited_workarounds")
    if not isinstance(workarounds, list) or not workarounds or not all(isinstance(w, str) and len(w.strip()) >= 5 for w in workarounds):
        findings.append(
            Finding("GAP_REPORT_INVALID_WORKAROUNDS", "prohibited_workarounds must be a non-empty list of descriptive strings", str(gap_path))
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fail-Closed Spec-Lock & Clause Traceability Verifier for oahcom/AiMemoryBrain."
    )
    parser.add_argument("--repo-root", default=".", help="Path to oahcom/AiMemoryBrain repository root")
    parser.add_argument("--spec-lock", default=None, help="Optional override path to SPEC_LOCK.json")
    parser.add_argument("--clause-registry", default=None, help="Optional override path to clause_registry.json")
    parser.add_argument("--base-sha", default=None, help="Base git ref/SHA for diff anti-tampering check")
    parser.add_argument("--head-sha", default=None, help="Head git ref/SHA for diff anti-tampering check")
    parser.add_argument("--upstream-repo-root", default=None, help="Read-only upstream Git repository used for immutable object verification")
    parser.add_argument("--require-upstream-verify", action="store_true", help="Fail closed unless upstream tag and pinned Git objects verify")
    parser.add_argument(
        "--allow-spec-bump", action="store_true",
        help="Permit only spec_lock_paths changes during an authorized Spec-Bump PR",
    )
    parser.add_argument("--allow-control-plane-change", action="store_true", help="Permit control-plane directory changes after independent CODEOWNERS approval")
    parser.add_argument(
        "--gap-report",
        action="append",
        default=[],
        help="Path to a SPEC_GAP_REPORT JSON file to validate (repeatable)",
    )
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON summary output")
    return parser.parse_args(argv)


def run_verification(args: argparse.Namespace) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    repo_root = Path(args.repo_root).resolve()

    if not repo_root.is_dir():
        findings.append(Finding("INVALID_REPO_ROOT", f"repo-root is not a directory: {repo_root}", str(repo_root)))
        return 1, findings

    if bool(args.base_sha) != bool(args.head_sha):
        findings.append(
            Finding(
                "INCOMPLETE_DIFF_RANGE",
                "Both --base-sha and --head-sha must be provided together (fail-closed).",
                str(repo_root),
            )
        )
        return 1, findings

    spec_lock_path = Path(args.spec_lock).resolve() if args.spec_lock else repo_root / "spec-lock" / "SPEC_LOCK.json"
    registry_path = Path(args.clause_registry).resolve() if args.clause_registry else repo_root / "spec-lock" / "clause_registry.json"
    spec_lock_schema_path = repo_root / "spec-lock" / "spec_lock.schema.json"
    gap_schema_path = repo_root / "autodev" / "schemas" / "spec_gap_report.schema.json"

    # Verify companion schema files exist and are valid JSON
    load_json_object(spec_lock_schema_path, "spec_lock.schema.json", findings)
    load_json_object(gap_schema_path, "spec_gap_report.schema.json", findings)

    spec_lock_data = load_json_object(spec_lock_path, "SPEC_LOCK.json", findings)
    upstream_sha: str | None = None
    pinned_paths: set[str] = set()
    protected_paths: set[str] = {"spec-lock/SPEC_LOCK.json", "spec-lock/spec_lock.schema.json"}

    if spec_lock_data is not None:
        upstream_sha, pinned_paths, protected_paths = validate_spec_lock(spec_lock_data, spec_lock_path, findings)
        verify_upstream_objects(spec_lock_data, Path(args.upstream_repo_root).resolve() if args.upstream_repo_root else None, bool(args.require_upstream_verify), findings, spec_lock_path)

    registry_data = load_json_object(registry_path, "clause_registry.json", findings)
    if registry_data is not None:
        validate_clause_registry(
            registry=registry_data,
            registry_path=registry_path,
            repo_root=repo_root,
            expected_upstream_sha=upstream_sha,
            pinned_paths=pinned_paths,
            findings=findings,
        )

    if args.base_sha and args.head_sha:
        validate_git_diff_protection(
            repo_root=repo_root,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            protected_paths=protected_paths,
            allow_spec_bump=bool(args.allow_spec_bump),
            findings=findings,
            spec_lock_paths=set(spec_lock_data.get("authority_policy", {}).get("spec_lock_paths", [])) if spec_lock_data else None,
            control_plane_prefixes=tuple(spec_lock_data.get("authority_policy", {}).get("control_plane_prefixes", [])) if spec_lock_data else (),
            allow_control_plane_change=bool(args.allow_control_plane_change),
        )

    for gap_file in args.gap_report:
        gap_path = Path(gap_file)
        if not gap_path.is_absolute():
            gap_path = (repo_root / gap_path).resolve()
        validate_gap_report(gap_path=gap_path, expected_upstream_sha=upstream_sha, findings=findings)

    return (0 if not findings else 1), findings


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    exit_code, findings = run_verification(args)

    if args.json_output:
        payload = {
            "status": "PASS" if exit_code == 0 else "FAIL",
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if exit_code == 0:
            if not args.upstream_repo_root and not args.require_upstream_verify:
                print("PASS [STRUCTURAL_ONLY: UPSTREAM_CONTENT_UNVERIFIED]: Spec-Lock structure and clauses valid; upstream Git object bytes were not verified.")
            else:
                print("PASS: Spec-Lock & Clause Traceability verification succeeded (0 findings).")
        else:
            print(f"FAIL: Spec-Lock verification blocked with {len(findings)} finding(s):", file=sys.stderr)
            for item in findings:
                loc = f" [{item.path}]" if item.path else ""
                print(f"  - {item.code}{loc}: {item.message}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

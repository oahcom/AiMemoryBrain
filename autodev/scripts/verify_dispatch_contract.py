#!/usr/bin/env python3
"""Fail-Closed validator for AutoDev Pillar 2 Prompt Dispatch & Evidence Contract.

Pure Python 3.11+/3.12 standard library implementation with zero third-party
dependencies.

Supported CLI modes:
  --self-check-templates
      Verifies all 4 prompt templates and both JSON schemas exist, contain all
      6 mandatory contract blocks, declare consistent {{VAR_NAME}} placeholders,
      and preserve role-specific safety invariants.
  --validate-envelope <path>
      Strictly validates a dispatch envelope JSON against the contract rules,
      including 40-char SHAs, clause_ids, context allowlist/denylist hygiene,
      and write-boundary safety.
  --validate-evidence <path> [--envelope <envelope.json>]
      Strictly validates a delivery evidence JSON (and optionally cross-checks
      against its dispatch envelope), blocking out-of-bounds writes, forbidden
      paths, missing spec_sha/clause_ids, and forged PASS on non-zero exit codes.
"""

from __future__ import annotations

import argparse
import importlib.util
import posixpath
from datetime import datetime
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

sys.modules.setdefault("verify_dispatch_contract", sys.modules[__name__])

def _load_sibling_module(module_name: str):
    """Load sibling modules from this file's directory, independent of cwd/PYTHONPATH."""
    try:
        if __package__:
            return __import__(f"{__package__}.{module_name}", fromlist=[module_name])
    except (ImportError, ValueError):
        pass
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    module_path = Path(__file__).resolve().parent / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load sibling module {module_name} from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module

_dispatch_checks = _load_sibling_module("dispatch_template_checks")
validate_command_string = _dispatch_checks.validate_command_string
_provenance = _load_sibling_module("evidence_provenance")

# Public evidence API and provenance primitives are re-exported explicitly.
def validate_evidence_data(
    data: dict[str, Any], envelope: dict[str, Any] | None = None, source: str = "<evidence>",
    repo_root: Path | None = None, base_sha: str | None = None, head_sha: str | None = None,
    require_provenance_mac: bool = False, hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY",
    allow_unsigned_local: bool = False,
) -> ValidationReport:
    return _provenance.validate_evidence_data(
        data, envelope=envelope, source=source, repo_root=repo_root, base_sha=base_sha, head_sha=head_sha,
        require_provenance_mac=require_provenance_mac, hmac_key_env=hmac_key_env,
        allow_unsigned_local=allow_unsigned_local, command_validator=validate_command_string,
    )
provenance_mac_error = _provenance.provenance_mac_error
verify_worktree_integrity = _provenance.verify_worktree_integrity
recompute_evidence_verdict = _provenance.recompute_evidence_verdict
verify_evidence_against_envelope = _provenance.verify_evidence_against_envelope
canonical_json_bytes = _provenance.canonical_json_bytes
canonical_digest = _provenance.canonical_digest
envelope_digest = _provenance.envelope_digest

MANDATORY_CONTRACT_BLOCKS: tuple[str, ...] = (
    "## 1. 派单身份与规范锁（Dispatch Identity & Spec Lock）",
    "## 2. 上下文白名单与黑名单（Context Allowlist & Denylist）",
    "## 3. 独占写边界与跨文件互斥（Exclusive Write Boundary & Mutex）",
    "## 4. Contract-First 执行流水线（Contract-First Execution Pipeline）",
    "## 5. 歧义熔断与停机协议（Ambiguity Circuit Breaker & SPEC_GAP_REPORT）",
    "## 6. 交付证据契约与禁止事项（Delivery Evidence Contract & Hard Prohibitions）",
)

CORE_TEMPLATE_VARS: frozenset[str] = frozenset(
    {
        "ENVELOPE_ID",
        "WAVE_ID",
        "TASK_ID",
        "ENGINE",
        "REPO",
        "BASE_COMMIT_SHA",
        "SPEC_SHA",
        "BRANCH_NAME",
        "WORKTREE_PATH",
        "CLAUSE_IDS",
        "CONTEXT_ALLOWLIST",
        "CONTEXT_DENYLIST",
        "ALLOWED_WRITE_GLOBS",
        "FORBIDDEN_PATHS",
        "MUTEX_RESOURCES",
        "REQUIRED_COMMANDS",
    }
)

ROLE_REQUIRED_VARS: dict[str, frozenset[str]] = {
    "worker_crate_impl": CORE_TEMPLATE_VARS | {"TARGET_CRATE", "CONFORMANCE_TEST_TARGETS"},
    "worker_conformance_test": CORE_TEMPLATE_VARS | {"TARGET_CRATE", "SPEC_CLAUSE_EXCERPTS"},
    "reviewer_cold_start": CORE_TEMPLATE_VARS
    | {"TARGET_COMMIT_SHA", "REVIEW_ROUND", "GIT_DIFF", "COMMAND_RESULTS"},
    "spec_bump_reconciler": CORE_TEMPLATE_VARS
    | {"PREVIOUS_SPEC_SHA", "SPEC_DIFF_SUMMARY", "IMPACTED_CRATES"},
}

REQUIRED_TEMPLATE_FILES: tuple[str, ...] = (
    "worker_crate_impl.md",
    "worker_conformance_test.md",
    "reviewer_cold_start.md",
    "spec_bump_reconciler.md",
)

REQUIRED_SCHEMA_FILES: tuple[str, ...] = (
    "dispatch_envelope.schema.json",
    "delivery_evidence.schema.json",
)

BUILTIN_IMMUTABLE_PATHS: tuple[str, ...] = (
    "governance/decisions/DEC-RD-2026-11-20-001.md",
    "Cargo.toml",
    "Cargo.lock",
)

READONLY_ACCEPTANCE_BASELINE_GLOBS: tuple[str, ...] = (
    "spec-lock/**",
    "tests/contracts/**",
    "tests/snapshots/public-api.txt",
)

CONTAMINATED_CONTEXT_MARKERS: tuple[str, ...] = (
    "draft",
    "superseded",
    "phase2",
    "phase-2",
    "phase_2",
    "deprecated",
    "roadmap",
    "aimemorybrainarchitecture",
)

TEMPLATE_ROLE_RE = re.compile(r"<!--\s*TEMPLATE_ROLE:\s*([a-z0-9_]+)\s*-->")
TEMPLATE_VARS_RE = re.compile(r"<!--\s*TEMPLATE_VARS:\s*([^>]+?)\s*-->")
PLACEHOLDER_RE = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")
ANY_MUSTACHE_RE = re.compile(r"\{\{([^{}]*)\}\}")
UNCLOSED_MUSTACHE_RE = re.compile(r"\{\{(?![A-Z][A-Z0-9_]*\}\})")

def _load_json_file(path: Path, report: ValidationReport) -> dict[str, Any] | None:
    if not path.is_file():
        report.add_error("FILE_NOT_FOUND", f"File does not exist: {path}")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.add_error("INVALID_JSON", f"Failed to parse JSON {path}: {exc}")
        return None
    if not isinstance(data, dict):
        report.add_error("INVALID_ROOT_TYPE", f"JSON root must be an object: {path}")
        return None
    return data

SCHEMA_VERSION = "1.0.0"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

ENVELOPE_ID_RE = re.compile(r"^env-[a-z0-9][a-z0-9._-]{3,63}$")

EVIDENCE_ID_RE = re.compile(r"^evi-[a-z0-9][a-z0-9._-]{3,63}$")

GAP_ID_RE = re.compile(r"^gap-[a-z0-9][a-z0-9._-]{2,63}$")

ID_TOKEN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")

CLAUSE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{1,63}$")

VALID_ROLES = frozenset(
    {
        "worker_crate_impl",
        "worker_conformance_test",
        "reviewer_cold_start",
        "spec_bump_reconciler",
    }
)

VALID_ENGINES = frozenset({"gemini", "chatgpt", "claude", "codex", "other"})

VALID_VERDICTS = frozenset({"PASS", "FAIL", "SPEC_GAP_REPORT", "BLOCKED"})

VALID_API_KINDS = frozenset({"added", "modified", "removed", "deprecated"})

VALID_CLAUSE_STATUSES = frozenset({"SATISFIED", "FAILED", "GAP", "UNVERIFIED"})

VALID_SEVERITIES = frozenset({"P0", "P1", "P2"})

VALID_DOUBLE_BLIND_INPUTS = frozenset(
    {"SPEC_LOCK", "CLAUSE_IDS", "WRITE_BOUNDARIES", "GIT_DIFF", "COMMAND_RESULTS"}
)

CONTRACT_TEST_EDIT_ROLES = frozenset({"worker_conformance_test", "spec_bump_reconciler"})

ENVELOPE_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "envelope_id",
        "role",
        "engine",
        "wave_id",
        "task_id",
        "unit_id",
        "repo",
        "base_commit_sha",
        "spec_sha",
        "previous_spec_sha",
        "branch_name",
        "worktree_path",
        "clause_ids",
        "context_allowlist",
        "context_denylist",
        "allowed_write_globs",
        "forbidden_paths",
        "mutex_resources",
        "required_commands",
        "allow_contract_test_edit",
        "double_blind",
        "created_at",
    }
)

EVIDENCE_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "evidence_id",
        "envelope_id",
        "role",
        "engine",
        "wave_id",
        "task_id",
        "unit_id",
        "spec_sha",
        "commit_sha",
        "git_tree_sha",
        "git_binding",
        "collector_mode",
        "worktree_integrity",
        "envelope_sha256",
        "evidence_digest",
        "evidence_mac",
        "evidence_mac_alg",
        "collector_key_id",
        "clause_ids",
        "changed_files",
        "command_results",
        "public_api_changes",
        "clause_verification",
        "verdict",
        "spec_gap_report",
        "review_findings",
        "generated_at",
    }
)

@dataclass
class ValidationReport:
    target: str
    errors: list[str] = field(default_factory=list)
    checked_items: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def add_error(self, code: str, message: str) -> None:
        self.errors.append(f"[{code}] {message}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "ok": self.ok,
            "checked_items": self.checked_items,
            "errors": self.errors,
        }

def _normalize_rel_path(raw: str) -> str:
    return raw.replace("\\", "/").lstrip("./") if raw.startswith("./") else raw.replace("\\", "/")

def _has_unsafe_path_syntax(raw: str) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return True
    norm = raw.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[a-zA-Z]:/", norm):
        return True
    parts = [p for p in norm.split("/") if p]
    return ".." in parts

def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = _normalize_rel_path(pattern)
    i = 0
    n = len(norm)
    out: list[str] = ["^"]
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
                if i + 2 < n and norm[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))

def glob_match(path: str, pattern: str) -> bool:
    """Match a repo-relative POSIX path against a glob supporting *, **, and ?."""
    norm_path = _normalize_rel_path(path)
    return _glob_to_regex(pattern).match(norm_path) is not None

def _is_readonly_acceptance_baseline(path_or_glob: str) -> bool:
    return any(
        _patterns_overlap(path_or_glob, baseline) for baseline in READONLY_ACCEPTANCE_BASELINE_GLOBS
    )

def _is_builtin_immutable(path_or_glob: str) -> bool:
    norm = _normalize_rel_path(path_or_glob)
    if "aimemorybrainarchitecture" in norm.lower():
        return True
    for immutable in BUILTIN_IMMUTABLE_PATHS:
        if norm == immutable or glob_match(immutable, norm) or glob_match(norm, immutable):
            return True
    return False

def _patterns_overlap(allowed_glob: str, forbidden_pattern: str) -> bool:
    a = _normalize_rel_path(allowed_glob)
    f = _normalize_rel_path(forbidden_pattern)
    if a == f:
        return True
    if glob_match(f, a) or glob_match(a, f):
        return True
    a_prefix = a.split("*", 1)[0].rstrip("/")
    f_prefix = f.split("*", 1)[0].rstrip("/")
    if "*" in a and f_prefix and (f_prefix == a_prefix or f_prefix.startswith(a_prefix + "/")):
        if glob_match(f_prefix + "/__probe__", a):
            return True
    if "*" in f and a_prefix and (a_prefix == f_prefix or a_prefix.startswith(f_prefix + "/")):
        if glob_match(a_prefix + "/__probe__", f):
            return True
    return False

def _is_iso8601_datetime(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return "T" in value or " " in value

def _is_non_empty_str_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) and bool(item.strip()) for item in value)
    )

def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and bool(item.strip()) for item in value
    )

def _has_duplicates(items: list[str]) -> bool:
    return len(items) != len(set(items))

def validate_envelope_data(data: dict[str, Any], source: str = "<envelope>") -> ValidationReport:
    """Validate a dispatch envelope dictionary fail-closed."""
    report = ValidationReport(target=source)
    report.checked_items.append(source)

    unknown_keys = sorted(set(data.keys()) - ENVELOPE_ALLOWED_KEYS)
    if unknown_keys:
        report.add_error("UNKNOWN_FIELDS", f"Unexpected envelope fields: {unknown_keys}")

    required_fields = (
        "schema_version",
        "envelope_id",
        "role",
        "engine",
        "wave_id",
        "task_id",
        "repo",
        "base_commit_sha",
        "spec_sha",
        "branch_name",
        "worktree_path",
        "clause_ids",
        "context_allowlist",
        "context_denylist",
        "allowed_write_globs",
        "forbidden_paths",
        "required_commands",
        "created_at",
    )
    for key in required_fields:
        if key not in data:
            report.add_error("MISSING_REQUIRED_FIELD", f"Missing required field '{key}'.")
    commands = data.get("required_commands")
    if not isinstance(commands, list) or not commands:
        report.add_error("INVALID_REQUIRED_COMMANDS", "required_commands must be a non-empty list")
    else:
        for idx, command in enumerate(commands):
            reason = validate_command_string(command)
            if reason:
                report.add_error("UNSAFE_REQUIRED_COMMAND", f"required_commands[{idx}] rejected: {reason}")

    if data.get("schema_version") != SCHEMA_VERSION:
        report.add_error(
            "INVALID_SCHEMA_VERSION",
            f"schema_version must be '{SCHEMA_VERSION}', got {data.get('schema_version')!r}.",
        )

    envelope_id = data.get("envelope_id")
    if not isinstance(envelope_id, str) or not ENVELOPE_ID_RE.fullmatch(envelope_id):
        report.add_error("INVALID_ENVELOPE_ID", f"Invalid envelope_id: {envelope_id!r}.")

    role = data.get("role")
    if role not in VALID_ROLES:
        report.add_error("INVALID_ROLE", f"Invalid role: {role!r}.")

    if data.get("engine") not in VALID_ENGINES:
        report.add_error("INVALID_ENGINE", f"Invalid engine: {data.get('engine')!r}.")

    for field_name in ("wave_id", "task_id"):
        val = data.get(field_name)
        if not isinstance(val, str) or not ID_TOKEN_RE.fullmatch(val):
            report.add_error(f"INVALID_{field_name.upper()}", f"Invalid {field_name}: {val!r}.")
    if "unit_id" in data and (not isinstance(data["unit_id"], str) or not ID_TOKEN_RE.fullmatch(data["unit_id"])):
        report.add_error("INVALID_UNIT_ID", f"Invalid unit_id: {data.get('unit_id')!r}.")

    for field_name in ("repo", "branch_name", "worktree_path"):
        val = data.get(field_name)
        if not isinstance(val, str) or not val.strip():
            report.add_error(f"INVALID_{field_name.upper()}", f"Invalid {field_name}: {val!r}.")

    for sha_field in ("base_commit_sha", "spec_sha"):
        sha_val = data.get(sha_field)
        if not isinstance(sha_val, str) or not SHA40_RE.fullmatch(sha_val):
            report.add_error(
                f"INVALID_{sha_field.upper()}",
                f"{sha_field} must be a 40-char lowercase hex SHA, got {sha_val!r}.",
            )

    if role == "spec_bump_reconciler":
        prev_sha = data.get("previous_spec_sha")
        if not isinstance(prev_sha, str) or not SHA40_RE.fullmatch(prev_sha):
            report.add_error(
                "INVALID_PREVIOUS_SPEC_SHA",
                "spec_bump_reconciler requires a valid 40-char previous_spec_sha.",
            )
    elif "previous_spec_sha" in data and data["previous_spec_sha"] is not None:
        if not isinstance(data["previous_spec_sha"], str) or not SHA40_RE.fullmatch(
            data["previous_spec_sha"]
        ):
            report.add_error(
                "INVALID_PREVIOUS_SPEC_SHA",
                f"Invalid previous_spec_sha: {data['previous_spec_sha']!r}.",
            )

    clause_ids = data.get("clause_ids")
    if not _is_non_empty_str_list(clause_ids):
        report.add_error("INVALID_CLAUSE_IDS", "clause_ids must be a non-empty list of strings.")
    else:
        if _has_duplicates(clause_ids):
            report.add_error("DUPLICATE_CLAUSE_IDS", "clause_ids must not contain duplicates.")
        bad_clauses = [c for c in clause_ids if not CLAUSE_ID_RE.fullmatch(c)]
        if bad_clauses:
            report.add_error("MALFORMED_CLAUSE_IDS", f"Malformed clause_ids: {bad_clauses}.")

    allowlist = data.get("context_allowlist")
    denylist = data.get("context_denylist")
    if not _is_non_empty_str_list(allowlist):
        report.add_error(
            "INVALID_CONTEXT_ALLOWLIST", "context_allowlist must be a non-empty list of strings."
        )
    if not _is_non_empty_str_list(denylist):
        report.add_error(
            "INVALID_CONTEXT_DENYLIST", "context_denylist must be a non-empty list of strings."
        )
    if _is_non_empty_str_list(allowlist) and _is_non_empty_str_list(denylist):
        for item in allowlist:
            lower_item = _normalize_rel_path(item).lower()
            for marker in CONTAMINATED_CONTEXT_MARKERS:
                if marker in lower_item:
                    report.add_error(
                        "CONTEXT_CONTAMINATION",
                        f"context_allowlist item '{item}' hits contamination marker '{marker}'.",
                    )
            for deny_pat in denylist:
                if _patterns_overlap(item, deny_pat):
                    report.add_error(
                        "CONTEXT_DENYLIST_CONFLICT",
                        f"context_allowlist item '{item}' conflicts with context_denylist '{deny_pat}'.",
                    )

    allowed_globs = data.get("allowed_write_globs")
    forbidden_paths = data.get("forbidden_paths")
    if not _is_str_list(allowed_globs):
        report.add_error(
            "INVALID_ALLOWED_WRITE_GLOBS", "allowed_write_globs must be a list of non-empty strings."
        )
    if not _is_non_empty_str_list(forbidden_paths):
        report.add_error(
            "INVALID_FORBIDDEN_PATHS", "forbidden_paths must be a non-empty list of strings."
        )

    allow_contract_test_edit = data.get("allow_contract_test_edit", False)
    if not isinstance(allow_contract_test_edit, bool):
        report.add_error(
            "INVALID_ALLOW_CONTRACT_TEST_EDIT",
            "allow_contract_test_edit must be a boolean.",
        )
        allow_contract_test_edit = False
    elif allow_contract_test_edit and role not in CONTRACT_TEST_EDIT_ROLES:
        report.add_error(
            "CONTRACT_TEST_EDIT_ROLE_FORBIDDEN",
            f"allow_contract_test_edit=true is forbidden for role '{role}'.",
        )

    can_edit_acceptance = allow_contract_test_edit and role in CONTRACT_TEST_EDIT_ROLES

    if _is_str_list(allowed_globs):
        if role == "reviewer_cold_start":
            if len(allowed_globs) != 0:
                report.add_error(
                    "REVIEWER_NOT_READONLY",
                    "reviewer_cold_start must have empty allowed_write_globs [].",
                )
        elif role in VALID_ROLES and len(allowed_globs) == 0:
            report.add_error(
                "EMPTY_ALLOWED_WRITE_GLOBS",
                f"Write role '{role}' must declare at least one allowed_write_globs entry.",
            )

        for glob_pat in allowed_globs:
            if _has_unsafe_path_syntax(glob_pat):
                report.add_error(
                    "UNSAFE_WRITE_GLOB",
                    f"allowed_write_globs entry '{glob_pat}' uses absolute path or '..' traversal.",
                )
                continue
            if _is_builtin_immutable(glob_pat):
                report.add_error(
                    "IMMUTABLE_PATH_VIOLATION",
                    f"allowed_write_globs entry '{glob_pat}' touches built-in immutable redline.",
                )
            if _is_readonly_acceptance_baseline(glob_pat) and not can_edit_acceptance:
                report.add_error(
                    "ACCEPTANCE_BASELINE_EDIT_FORBIDDEN",
                    f"allowed_write_globs entry '{glob_pat}' touches read-only acceptance baseline "
                    "without allow_contract_test_edit=true on an authorized role.",
                )
            if _is_non_empty_str_list(forbidden_paths):
                for forb in forbidden_paths:
                    if _patterns_overlap(glob_pat, forb):
                        report.add_error(
                            "FORBIDDEN_PATH_OVERLAP",
                            f"allowed_write_globs '{glob_pat}' overlaps forbidden_paths '{forb}'.",
                        )

    if "mutex_resources" in data and not _is_str_list(data["mutex_resources"]):
        report.add_error("INVALID_MUTEX_RESOURCES", "mutex_resources must be a list of strings.")

    if not _is_non_empty_str_list(data.get("required_commands")):
        report.add_error(
            "INVALID_REQUIRED_COMMANDS", "required_commands must be a non-empty list of commands."
        )

    double_blind = data.get("double_blind")
    if role == "reviewer_cold_start":
        if not isinstance(double_blind, dict):
            report.add_error(
                "MISSING_DOUBLE_BLIND",
                "reviewer_cold_start requires double_blind isolation config.",
            )
        else:
            if double_blind.get("enabled") is not True:
                report.add_error(
                    "DOUBLE_BLIND_DISABLED",
                    "reviewer_cold_start requires double_blind.enabled == true.",
                )
            if double_blind.get("strip_worker_reasoning") is not True:
                report.add_error(
                    "WORKER_REASONING_LEAK",
                    "reviewer_cold_start requires double_blind.strip_worker_reasoning == true.",
                )
            allowed_inputs = double_blind.get("allowed_inputs")
            if not _is_non_empty_str_list(allowed_inputs) or not set(allowed_inputs).issubset(
                VALID_DOUBLE_BLIND_INPUTS
            ):
                report.add_error(
                    "INVALID_DOUBLE_BLIND_INPUTS",
                    f"double_blind.allowed_inputs must be subset of {sorted(VALID_DOUBLE_BLIND_INPUTS)}.",
                )
    elif double_blind is not None:
        if not isinstance(double_blind, dict):
            report.add_error("INVALID_DOUBLE_BLIND", "double_blind must be an object.")

    if not _is_iso8601_datetime(data.get("created_at")):
        report.add_error("INVALID_CREATED_AT", "created_at must be a valid ISO-8601 datetime.")

    return report

_provenance.configure_validation_policy({
    "CLAUSE_ID_RE": CLAUSE_ID_RE,
    "CONTRACT_TEST_EDIT_ROLES": CONTRACT_TEST_EDIT_ROLES,
    "ENVELOPE_ALLOWED_KEYS": ENVELOPE_ALLOWED_KEYS,
    "ENVELOPE_ID_RE": ENVELOPE_ID_RE,
    "EVIDENCE_ALLOWED_KEYS": EVIDENCE_ALLOWED_KEYS,
    "EVIDENCE_ID_RE": EVIDENCE_ID_RE,
    "GAP_ID_RE": GAP_ID_RE,
    "ID_TOKEN_RE": ID_TOKEN_RE,
    "SCHEMA_VERSION": SCHEMA_VERSION,
    "SHA256_RE": SHA256_RE,
    "SHA40_RE": SHA40_RE,
    "VALID_API_KINDS": VALID_API_KINDS,
    "VALID_CLAUSE_STATUSES": VALID_CLAUSE_STATUSES,
    "VALID_DOUBLE_BLIND_INPUTS": VALID_DOUBLE_BLIND_INPUTS,
    "VALID_ENGINES": VALID_ENGINES,
    "VALID_ROLES": VALID_ROLES,
    "VALID_SEVERITIES": VALID_SEVERITIES,
    "VALID_VERDICTS": VALID_VERDICTS,
    "ValidationReport": ValidationReport,
    "_glob_to_regex": _glob_to_regex,
    "_has_duplicates": _has_duplicates,
    "_has_unsafe_path_syntax": _has_unsafe_path_syntax,
    "_is_builtin_immutable": _is_builtin_immutable,
    "_is_iso8601_datetime": _is_iso8601_datetime,
    "_is_non_empty_str_list": _is_non_empty_str_list,
    "_is_readonly_acceptance_baseline": _is_readonly_acceptance_baseline,
    "_is_str_list": _is_str_list,
    "_normalize_rel_path": _normalize_rel_path,
    "_patterns_overlap": _patterns_overlap,
    "glob_match": glob_match,
})

def self_check_templates(repo_root: Path) -> ValidationReport:
    return _dispatch_checks.self_check_templates(repo_root)

def validate_envelope_file(path: Path) -> ValidationReport:
    return _load_sibling_module("dispatch_cli").validate_envelope_file(path)

def validate_evidence_file(path: Path, envelope_path: Path | None = None, repo_root: Path | None = None, base_sha: str | None = None, head_sha: str | None = None, require_provenance_mac: bool = False, hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY", allow_unsigned_local: bool = False) -> ValidationReport:
    validate = _load_sibling_module("dispatch_cli").validate_evidence_file
    return validate(path, envelope_path=envelope_path, repo_root=repo_root, base_sha=base_sha, head_sha=head_sha, require_provenance_mac=require_provenance_mac, hmac_key_env=hmac_key_env, allow_unsigned_local=allow_unsigned_local)

def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]

def _build_parser() -> argparse.ArgumentParser:
    return _load_sibling_module("dispatch_cli")._build_parser()

def main(argv: list[str] | None = None) -> int:
    return _load_sibling_module("dispatch_cli").main(argv)

if __name__ == "__main__":
    sys.exit(main())

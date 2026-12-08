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
from dataclasses import dataclass, field
from datetime import datetime
import json
from pathlib import Path
import re
import sys
from typing import Any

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

CONTRACT_TEST_EDIT_ROLES = frozenset({"worker_conformance_test", "spec_bump_reconciler"})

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

ENVELOPE_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "envelope_id",
        "role",
        "engine",
        "wave_id",
        "task_id",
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
        "spec_sha",
        "commit_sha",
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
    # Catch directory-glob overlaps such as allowed="a/b/**" vs forbidden="a/b/c/**"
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


def self_check_templates(repo_root: Path) -> ValidationReport:
    """Validate all 4 prompt templates and both schema files under repo_root."""
    report = ValidationReport(target=f"templates@{repo_root}")
    prompts_dir = repo_root / "autodev" / "prompts"
    schemas_dir = repo_root / "autodev" / "schemas"

    # 1. Verify schema files exist and are valid JSON objects
    for schema_name in REQUIRED_SCHEMA_FILES:
        schema_path = schemas_dir / schema_name
        data = _load_json_file(schema_path, report)
        if data is not None:
            if "$schema" not in data or "properties" not in data or "required" not in data:
                report.add_error(
                    "SCHEMA_INCOMPLETE",
                    f"Schema {schema_name} missing $schema, properties, or required keys.",
                )
            else:
                report.checked_items.append(f"autodev/schemas/{schema_name}")

    # 2. Verify all 4 prompt templates
    seen_roles: set[str] = set()
    for tmpl_name in REQUIRED_TEMPLATE_FILES:
        tmpl_path = prompts_dir / tmpl_name
        expected_role = tmpl_name.removesuffix(".md")
        if not tmpl_path.is_file():
            report.add_error("TEMPLATE_MISSING", f"Missing template: autodev/prompts/{tmpl_name}")
            continue

        content = tmpl_path.read_text(encoding="utf-8")
        report.checked_items.append(f"autodev/prompts/{tmpl_name}")

        # 2a. Role metadata header
        role_match = TEMPLATE_ROLE_RE.search(content)
        if not role_match:
            report.add_error(
                "MISSING_ROLE_HEADER",
                f"{tmpl_name} missing <!-- TEMPLATE_ROLE: {expected_role} --> header.",
            )
        else:
            declared_role = role_match.group(1)
            if declared_role != expected_role:
                report.add_error(
                    "ROLE_MISMATCH",
                    f"{tmpl_name} declares role '{declared_role}', expected '{expected_role}'.",
                )
            if declared_role in seen_roles:
                report.add_error("DUPLICATE_ROLE", f"Duplicate template role '{declared_role}'.")
            seen_roles.add(declared_role)

        # 2b. Verify all 6 mandatory contract blocks exist in exact order
        last_pos = -1
        for block_heading in MANDATORY_CONTRACT_BLOCKS:
            pos = content.find(block_heading)
            if pos == -1:
                report.add_error(
                    "MISSING_CONTRACT_BLOCK",
                    f"{tmpl_name} missing mandatory block: {block_heading}",
                )
            elif pos < last_pos:
                report.add_error(
                    "BLOCK_OUT_OF_ORDER",
                    f"{tmpl_name} contract block out of order: {block_heading}",
                )
            else:
                last_pos = pos

        # 2c. Verify TEMPLATE_VARS declaration matches used {{VAR_NAME}} placeholders
        vars_match = TEMPLATE_VARS_RE.search(content)
        if not vars_match:
            report.add_error(
                "MISSING_TEMPLATE_VARS",
                f"{tmpl_name} missing <!-- TEMPLATE_VARS: ... --> declaration.",
            )
            declared_vars: set[str] = set()
        else:
            raw_vars = [v.strip() for v in vars_match.group(1).split(",") if v.strip()]
            if _has_duplicates(raw_vars):
                report.add_error(
                    "DUPLICATE_DECLARED_VAR",
                    f"{tmpl_name} contains duplicate entries in TEMPLATE_VARS.",
                )
            declared_vars = set(raw_vars)
            bad_decl = [v for v in raw_vars if not re.fullmatch(r"[A-Z][A-Z0-9_]*", v)]
            if bad_decl:
                report.add_error(
                    "INVALID_DECLARED_VAR",
                    f"{tmpl_name} has invalid TEMPLATE_VARS names: {bad_decl}",
                )

        # Detect malformed mustaches (lowercase, empty, or unclosed)
        for match in ANY_MUSTACHE_RE.finditer(content):
            inner = match.group(1)
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", inner):
                report.add_error(
                    "MALFORMED_PLACEHOLDER",
                    f"{tmpl_name} contains malformed placeholder '{{{{{inner}}}}}'.",
                )
        if UNCLOSED_MUSTACHE_RE.search(content):
            report.add_error(
                "UNCLOSED_PLACEHOLDER",
                f"{tmpl_name} contains unclosed '{{{{' placeholder syntax.",
            )

        used_vars = set(PLACEHOLDER_RE.findall(content))
        undeclared = sorted(used_vars - declared_vars)
        unused = sorted(declared_vars - used_vars)
        if undeclared:
            report.add_error(
                "UNDECLARED_VARS",
                f"{tmpl_name} uses undeclared placeholders: {undeclared}",
            )
        if unused:
            report.add_error(
                "UNUSED_DECLARED_VARS",
                f"{tmpl_name} declares unused TEMPLATE_VARS: {unused}",
            )

        required_for_role = ROLE_REQUIRED_VARS[expected_role]
        missing_required = sorted(required_for_role - declared_vars)
        if missing_required:
            report.add_error(
                "MISSING_REQUIRED_VARS",
                f"{tmpl_name} missing required variables for {expected_role}: {missing_required}",
            )

        # 2d. Verify universal & role-specific safety invariants
        if "SPEC_GAP_REPORT" not in content:
            report.add_error(
                "MISSING_GAP_PROTOCOL",
                f"{tmpl_name} missing SPEC_GAP_REPORT circuit breaker reference.",
            )
        if "delivery_evidence.schema.json" not in content:
            report.add_error(
                "MISSING_EVIDENCE_SCHEMA_REF",
                f"{tmpl_name} missing delivery_evidence.schema.json reference.",
            )
        if expected_role == "reviewer_cold_start":
            if "禁止透传" not in content and "strip_worker_reasoning" not in content:
                report.add_error(
                    "MISSING_DOUBLE_BLIND_RULE",
                    f"{tmpl_name} must explicitly forbid passing worker reasoning chain.",
                )
            if "SPEC_LOCK" not in content or "{{GIT_DIFF}}" not in content:
                report.add_error(
                    "MISSING_REVIEWER_INPUTS",
                    f"{tmpl_name} must bind SPEC_LOCK and {{GIT_DIFF}}.",
                )

    return report


def validate_envelope_data(data: dict[str, Any], source: str = "<envelope>") -> ValidationReport:
    """Validate a dispatch envelope dictionary fail-closed."""
    report = ValidationReport(target=source)
    report.checked_items.append(source)

    # Reject unknown keys (additionalProperties: false)
    unknown_keys = sorted(set(data.keys()) - ENVELOPE_ALLOWED_KEYS)
    if unknown_keys:
        report.add_error("UNKNOWN_FIELDS", f"Unexpected envelope fields: {unknown_keys}")

    # Required top-level fields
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

    for field_name in ("repo", "branch_name", "worktree_path"):
        val = data.get(field_name)
        if not isinstance(val, str) or not val.strip():
            report.add_error(f"INVALID_{field_name.upper()}", f"Invalid {field_name}: {val!r}.")

    # 40-char SHAs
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

    # clause_ids
    clause_ids = data.get("clause_ids")
    if not _is_non_empty_str_list(clause_ids):
        report.add_error("INVALID_CLAUSE_IDS", "clause_ids must be a non-empty list of strings.")
    else:
        if _has_duplicates(clause_ids):
            report.add_error("DUPLICATE_CLAUSE_IDS", "clause_ids must not contain duplicates.")
        bad_clauses = [c for c in clause_ids if not CLAUSE_ID_RE.fullmatch(c)]
        if bad_clauses:
            report.add_error("MALFORMED_CLAUSE_IDS", f"Malformed clause_ids: {bad_clauses}.")

    # context_allowlist / context_denylist hygiene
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

    # Write boundaries: allowed_write_globs vs forbidden_paths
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

    # Double-blind checks for reviewer_cold_start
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


def validate_evidence_data(
    data: dict[str, Any],
    envelope: dict[str, Any] | None = None,
    source: str = "<evidence>",
) -> ValidationReport:
    """Validate a delivery evidence dictionary fail-closed, optionally against its envelope."""
    report = ValidationReport(target=source)
    report.checked_items.append(source)

    # Reject unknown keys (additionalProperties: false)
    unknown_keys = sorted(set(data.keys()) - EVIDENCE_ALLOWED_KEYS)
    if unknown_keys:
        report.add_error("UNKNOWN_FIELDS", f"Unexpected evidence fields: {unknown_keys}")

    required_fields = (
        "schema_version",
        "evidence_id",
        "envelope_id",
        "role",
        "engine",
        "wave_id",
        "task_id",
        "spec_sha",
        "commit_sha",
        "clause_ids",
        "changed_files",
        "command_results",
        "public_api_changes",
        "clause_verification",
        "verdict",
        "generated_at",
    )
    for key in required_fields:
        if key not in data:
            report.add_error("MISSING_REQUIRED_FIELD", f"Missing required field '{key}'.")

    if data.get("schema_version") != SCHEMA_VERSION:
        report.add_error(
            "INVALID_SCHEMA_VERSION",
            f"schema_version must be '{SCHEMA_VERSION}', got {data.get('schema_version')!r}.",
        )

    evidence_id = data.get("evidence_id")
    if not isinstance(evidence_id, str) or not EVIDENCE_ID_RE.fullmatch(evidence_id):
        report.add_error("INVALID_EVIDENCE_ID", f"Invalid evidence_id: {evidence_id!r}.")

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

    # 40-char SHAs
    for sha_field in ("spec_sha", "commit_sha"):
        sha_val = data.get(sha_field)
        if not isinstance(sha_val, str) or not SHA40_RE.fullmatch(sha_val):
            report.add_error(
                f"INVALID_{sha_field.upper()}",
                f"{sha_field} must be a 40-char lowercase hex SHA, got {sha_val!r}.",
            )

    # clause_ids
    clause_ids = data.get("clause_ids")
    valid_clauses = _is_non_empty_str_list(clause_ids)
    if not valid_clauses:
        report.add_error("INVALID_CLAUSE_IDS", "clause_ids must be a non-empty list of strings.")
    else:
        if _has_duplicates(clause_ids):
            report.add_error("DUPLICATE_CLAUSE_IDS", "clause_ids must not contain duplicates.")
        bad_clauses = [c for c in clause_ids if not CLAUSE_ID_RE.fullmatch(c)]
        if bad_clauses:
            report.add_error("MALFORMED_CLAUSE_IDS", f"Malformed clause_ids: {bad_clauses}.")

    # changed_files safety
    changed_files = data.get("changed_files")
    if not _is_str_list(changed_files):
        report.add_error("INVALID_CHANGED_FILES", "changed_files must be a list of relative paths.")
    else:
        if _has_duplicates(changed_files):
            report.add_error("DUPLICATE_CHANGED_FILES", "changed_files must not contain duplicates.")
        if role == "reviewer_cold_start" and len(changed_files) > 0:
            report.add_error(
                "REVIEWER_MODIFIED_FILES",
                f"reviewer_cold_start must not modify files, found: {changed_files}.",
            )
        for rel_file in changed_files:
            if _has_unsafe_path_syntax(rel_file):
                report.add_error(
                    "UNSAFE_CHANGED_FILE",
                    f"changed_files entry '{rel_file}' uses absolute path or '..' traversal.",
                )
            elif _is_builtin_immutable(rel_file):
                report.add_error(
                    "IMMUTABLE_FILE_MODIFIED",
                    f"changed_files entry '{rel_file}' violates built-in immutable redline.",
                )
            elif _is_readonly_acceptance_baseline(rel_file):
                can_edit_acceptance = (
                    envelope is not None
                    and envelope.get("allow_contract_test_edit") is True
                    and role in CONTRACT_TEST_EDIT_ROLES
                )
                if not can_edit_acceptance:
                    report.add_error(
                        "ANTI_REWARD_HACKING_VIOLATION",
                        f"changed_files entry '{rel_file}' modifies read-only acceptance baseline "
                        f"(role={role!r}, allow_contract_test_edit requires authorized role).",
                    )

    # verdict
    verdict = data.get("verdict")
    if verdict not in VALID_VERDICTS:
        report.add_error("INVALID_VERDICT", f"Invalid verdict: {verdict!r}.")

    # command_results and anti-forged-PASS check
    command_results = data.get("command_results")
    executed_commands: set[str] = set()
    nonzero_commands: list[str] = []
    if not isinstance(command_results, list) or len(command_results) == 0:
        report.add_error(
            "INVALID_COMMAND_RESULTS", "command_results must be a non-empty list of command records."
        )
    else:
        for idx, item in enumerate(command_results):
            if not isinstance(item, dict):
                report.add_error("INVALID_COMMAND_ENTRY", f"command_results[{idx}] must be an object.")
                continue
            cmd = item.get("command")
            exit_code = item.get("exit_code")
            duration_ms = item.get("duration_ms")
            required_flag = item.get("required")
            if not isinstance(cmd, str) or not cmd.strip():
                report.add_error("INVALID_COMMAND", f"command_results[{idx}].command must be non-empty.")
            else:
                executed_commands.add(cmd)
            if isinstance(exit_code, bool) or not isinstance(exit_code, int):
                report.add_error(
                    "INVALID_EXIT_CODE", f"command_results[{idx}].exit_code must be an integer."
                )
            elif exit_code != 0:
                nonzero_commands.append(f"{cmd} (exit_code={exit_code})")
            if isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms < 0:
                report.add_error(
                    "INVALID_DURATION_MS",
                    f"command_results[{idx}].duration_ms must be a non-negative integer.",
                )
            if not isinstance(required_flag, bool):
                report.add_error(
                    "INVALID_REQUIRED_FLAG",
                    f"command_results[{idx}].required must be a boolean.",
                )
            if "stdout_sha256" in item and (
                not isinstance(item["stdout_sha256"], str)
                or not SHA256_RE.fullmatch(item["stdout_sha256"])
            ):
                report.add_error(
                    "INVALID_STDOUT_SHA256",
                    f"command_results[{idx}].stdout_sha256 must be a 64-char hex digest.",
                )

    if verdict == "PASS" and nonzero_commands:
        report.add_error(
            "FORGED_PASS_NONZERO_EXIT",
            f"verdict='PASS' is forbidden when command_results has non-zero exit codes: {nonzero_commands}.",
        )

    # public_api_changes
    api_changes = data.get("public_api_changes")
    if not isinstance(api_changes, list):
        report.add_error("INVALID_PUBLIC_API_CHANGES", "public_api_changes must be a list.")
    else:
        for idx, entry in enumerate(api_changes):
            if not isinstance(entry, dict):
                report.add_error(
                    "INVALID_PUBLIC_API_ENTRY", f"public_api_changes[{idx}] must be an object."
                )
                continue
            if not isinstance(entry.get("symbol"), str) or not entry["symbol"].strip():
                report.add_error("INVALID_API_SYMBOL", f"public_api_changes[{idx}].symbol invalid.")
            if entry.get("kind") not in VALID_API_KINDS:
                report.add_error("INVALID_API_KIND", f"public_api_changes[{idx}].kind invalid.")
            if not isinstance(entry.get("file"), str) or _has_unsafe_path_syntax(entry["file"]):
                report.add_error("INVALID_API_FILE", f"public_api_changes[{idx}].file invalid.")
            if not isinstance(entry.get("clause_id"), str) or not CLAUSE_ID_RE.fullmatch(
                entry["clause_id"]
            ):
                report.add_error("INVALID_API_CLAUSE", f"public_api_changes[{idx}].clause_id invalid.")
            if not isinstance(entry.get("breaking"), bool):
                report.add_error("INVALID_API_BREAKING", f"public_api_changes[{idx}].breaking invalid.")

    # clause_verification
    clause_verif = data.get("clause_verification")
    verified_map: dict[str, tuple[str, list[str]]] = {}
    if not isinstance(clause_verif, list) or len(clause_verif) == 0:
        report.add_error(
            "INVALID_CLAUSE_VERIFICATION", "clause_verification must be a non-empty list."
        )
    else:
        for idx, entry in enumerate(clause_verif):
            if not isinstance(entry, dict):
                report.add_error(
                    "INVALID_CLAUSE_VERIF_ENTRY", f"clause_verification[{idx}] must be an object."
                )
                continue
            cid = entry.get("clause_id")
            status = entry.get("status")
            test_refs = entry.get("test_refs")
            if not isinstance(cid, str) or not CLAUSE_ID_RE.fullmatch(cid):
                report.add_error("INVALID_VERIF_CLAUSE_ID", f"clause_verification[{idx}].clause_id invalid.")
                continue
            if status not in VALID_CLAUSE_STATUSES:
                report.add_error("INVALID_VERIF_STATUS", f"clause_verification[{idx}].status invalid.")
            if not _is_str_list(test_refs):
                report.add_error("INVALID_TEST_REFS", f"clause_verification[{idx}].test_refs invalid.")
            else:
                verified_map[cid] = (str(status), test_refs)

    if verdict == "PASS" and valid_clauses:
        for cid in clause_ids:
            if cid not in verified_map:
                report.add_error(
                    "UNVERIFIED_CLAUSE_ON_PASS",
                    f"verdict='PASS' requires clause_verification entry for '{cid}'.",
                )
            else:
                status, test_refs = verified_map[cid]
                if status != "SATISFIED" or len(test_refs) == 0:
                    report.add_error(
                        "UNSATISFIED_CLAUSE_ON_PASS",
                        f"verdict='PASS' requires clause '{cid}' to be SATISFIED with non-empty test_refs.",
                    )

    # review_findings check
    review_findings = data.get("review_findings")
    if review_findings is not None:
        if not isinstance(review_findings, list):
            report.add_error("INVALID_REVIEW_FINDINGS", "review_findings must be a list.")
        else:
            blocking_findings: list[str] = []
            for idx, finding in enumerate(review_findings):
                if not isinstance(finding, dict):
                    report.add_error("INVALID_FINDING_ENTRY", f"review_findings[{idx}] must be an object.")
                    continue
                sev = finding.get("severity")
                if sev not in VALID_SEVERITIES:
                    report.add_error("INVALID_FINDING_SEVERITY", f"review_findings[{idx}].severity invalid.")
                elif sev in ("P0", "P1"):
                    blocking_findings.append(f"{sev}:{finding.get('summary', '')}")
            if verdict == "PASS" and blocking_findings:
                report.add_error(
                    "FORGED_PASS_BLOCKING_FINDINGS",
                    f"verdict='PASS' is forbidden with P0/P1 findings: {blocking_findings}.",
                )

    # spec_gap_report check
    gap_report = data.get("spec_gap_report")
    if verdict == "SPEC_GAP_REPORT":
        if not isinstance(gap_report, dict):
            report.add_error(
                "MISSING_SPEC_GAP_REPORT",
                "verdict='SPEC_GAP_REPORT' requires a non-null spec_gap_report object.",
            )
        else:
            gap_id = gap_report.get("gap_id")
            if not isinstance(gap_id, str) or not GAP_ID_RE.fullmatch(gap_id):
                report.add_error("INVALID_GAP_ID", f"Invalid spec_gap_report.gap_id: {gap_id!r}.")
            if not _is_non_empty_str_list(gap_report.get("conflicting_clauses")):
                report.add_error(
                    "INVALID_CONFLICTING_CLAUSES",
                    "spec_gap_report.conflicting_clauses must be a non-empty list.",
                )
            for txt_field in ("summary", "blocking_reason"):
                if not isinstance(gap_report.get(txt_field), str) or not gap_report[txt_field].strip():
                    report.add_error(
                        f"INVALID_GAP_{txt_field.upper()}",
                        f"spec_gap_report.{txt_field} must be a non-empty string.",
                    )
            if not _is_non_empty_str_list(gap_report.get("proposed_resolutions")):
                report.add_error(
                    "INVALID_PROPOSED_RESOLUTIONS",
                    "spec_gap_report.proposed_resolutions must be a non-empty list.",
                )
    elif gap_report is not None:
        if not isinstance(gap_report, dict):
            report.add_error("INVALID_SPEC_GAP_REPORT", "spec_gap_report must be an object or null.")

    if not _is_iso8601_datetime(data.get("generated_at")):
        report.add_error("INVALID_GENERATED_AT", "generated_at must be a valid ISO-8601 datetime.")

    # Cross-validate against dispatch envelope if provided
    if envelope is not None:
        for match_field in ("envelope_id", "role", "wave_id", "task_id", "spec_sha"):
            if data.get(match_field) != envelope.get(match_field):
                report.add_error(
                    "ENVELOPE_MISMATCH",
                    f"Evidence {match_field}={data.get(match_field)!r} does not match "
                    f"envelope {match_field}={envelope.get(match_field)!r}.",
                )

        if valid_clauses and _is_non_empty_str_list(envelope.get("clause_ids")):
            if set(clause_ids) != set(envelope["clause_ids"]):
                report.add_error(
                    "CLAUSE_SET_MISMATCH",
                    f"Evidence clause_ids {sorted(clause_ids)} != envelope clause_ids {sorted(envelope['clause_ids'])}.",
                )

        allowed_globs = envelope.get("allowed_write_globs", [])
        forbidden_paths = envelope.get("forbidden_paths", [])
        if _is_str_list(changed_files) and _is_str_list(allowed_globs) and _is_str_list(forbidden_paths):
            for rel_file in changed_files:
                if any(glob_match(rel_file, forb) for forb in forbidden_paths):
                    report.add_error(
                        "FORBIDDEN_FILE_MODIFIED",
                        f"Changed file '{rel_file}' matches envelope forbidden_paths.",
                    )
                if not any(glob_match(rel_file, glob_pat) for glob_pat in allowed_globs):
                    report.add_error(
                        "OUT_OF_BOUNDS_WRITE",
                        f"Changed file '{rel_file}' is outside envelope allowed_write_globs {allowed_globs}.",
                    )

        if verdict == "PASS" and _is_non_empty_str_list(envelope.get("required_commands")):
            missing_cmds = [
                cmd for cmd in envelope["required_commands"] if cmd not in executed_commands
            ]
            if missing_cmds:
                report.add_error(
                    "MISSING_REQUIRED_COMMAND_EVIDENCE",
                    f"verdict='PASS' missing required_commands in command_results: {missing_cmds}.",
                )

    return report


def validate_envelope_file(path: Path) -> ValidationReport:
    report = ValidationReport(target=str(path))
    data = _load_json_file(path, report)
    if data is None:
        return report
    return validate_envelope_data(data, source=str(path))


def validate_evidence_file(path: Path, envelope_path: Path | None = None) -> ValidationReport:
    report = ValidationReport(target=str(path))
    evidence_data = _load_json_file(path, report)
    if evidence_data is None:
        return report

    envelope_data: dict[str, Any] | None = None
    if envelope_path is not None:
        env_report = ValidationReport(target=str(envelope_path))
        envelope_data = _load_json_file(envelope_path, env_report)
        if not env_report.ok:
            report.errors.extend(env_report.errors)
            return report
        env_validation = validate_envelope_data(envelope_data, source=str(envelope_path))
        if not env_validation.ok:
            report.errors.extend(env_validation.errors)
            return report

    return validate_evidence_data(evidence_data, envelope=envelope_data, source=str(path))


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-Closed validator for AutoDev Dispatch Envelopes, Delivery Evidence, and Prompt Templates."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=_default_repo_root(),
        help="Repository root containing autodev/ (default: auto-detected).",
    )
    parser.add_argument(
        "--self-check-templates",
        action="store_true",
        help="Validate all 4 prompt templates and both schema files.",
    )
    parser.add_argument(
        "--validate-envelope",
        type=Path,
        default=None,
        help="Path to a dispatch envelope JSON file to validate.",
    )
    parser.add_argument(
        "--validate-evidence",
        type=Path,
        default=None,
        help="Path to a delivery evidence JSON file to validate.",
    )
    parser.add_argument(
        "--envelope",
        type=Path,
        default=None,
        help="Optional companion dispatch envelope JSON for cross-validating delivery evidence.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit validation report as JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.self_check_templates and args.validate_envelope is None and args.validate_evidence is None:
        parser.error("At least one of --self-check-templates, --validate-envelope, or --validate-evidence is required.")

    reports: list[ValidationReport] = []

    if args.self_check_templates:
        reports.append(self_check_templates(args.repo_root))

    if args.validate_envelope is not None:
        reports.append(validate_envelope_file(args.validate_envelope))

    if args.validate_evidence is not None:
        companion_envelope = args.envelope or args.validate_envelope
        reports.append(validate_evidence_file(args.validate_evidence, envelope_path=companion_envelope))

    all_ok = all(r.ok for r in reports)

    if args.json_output:
        payload = {"ok": all_ok, "reports": [r.to_dict() for r in reports]}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for rep in reports:
            status = "PASS" if rep.ok else "FAIL"
            print(f"[{status}] {rep.target} (checked={len(rep.checked_items)}, errors={len(rep.errors)})")
            for err in rep.errors:
                print(f"  - {err}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

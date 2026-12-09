"""Standard-library-only evidence provenance and handoff primitives.

This leaf module deliberately has no imports from other repository modules.
"""
from __future__ import annotations
import errno
import hashlib
import hmac
import json
import os
import posixpath
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, Callable

def canonical_json_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def canonical_digest(evidence: dict[str, Any]) -> str:
    payload = {k: v for k, v in evidence.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()

def envelope_digest(envelope: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(envelope)).hexdigest()

def provenance_mac_error(data: dict[str, Any], key_text: str | None, required: bool) -> tuple[str, str] | None:
    required = required or data.get("collector_mode") == "trusted_runner"
    supplied = data.get("evidence_mac")
    present = any(k in data for k in ("evidence_mac", "evidence_mac_alg", "collector_key_id"))
    if present and (not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied)
            or data.get("evidence_mac_alg") != "hmac-sha256" or not isinstance(data.get("collector_key_id"), str)
            or not data.get("collector_key_id", "").strip()):
        return ("MISSING_PROVENANCE_MAC", "Provenance MAC metadata must be complete and correctly formatted.")
    if not required:
        return None
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied) or not data.get("collector_key_id") or data.get("evidence_mac_alg") != "hmac-sha256":
        return ("MISSING_PROVENANCE_MAC", "Trusted evidence requires evidence_mac, evidence_mac_alg='hmac-sha256', and collector_key_id.")
    if not key_text:
        return ("MISSING_PROVENANCE_MAC", "Required HMAC key environment variable is not configured.")
    payload = {k: v for k, v in data.items() if k != "evidence_mac"}
    expected = hmac.new(key_text.encode("utf-8"), canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        return ("INVALID_PROVENANCE_MAC", "evidence_mac does not authenticate the canonical evidence payload.")
    return None

def verify_worktree_integrity(evidence: dict[str, Any]) -> tuple[str, str] | None:
    binding = evidence.get("git_binding")
    if not isinstance(binding, dict) or set(binding) != {"head_sha", "tree_sha"}:
        return ("INVALID_GIT_BINDING", "git_binding must contain exactly head_sha and tree_sha.")
    commit_sha, tree_sha = binding.get("head_sha"), binding.get("tree_sha")
    if evidence.get("commit_sha") != commit_sha or evidence.get("git_tree_sha") != tree_sha:
        return ("GIT_BINDING_MISMATCH", "git_binding does not match commit_sha/git_tree_sha.")
    integrity = evidence.get("worktree_integrity")
    expected = {"clean_before": True, "clean_after": True, "pre_head_sha": commit_sha,
                "post_head_sha": commit_sha, "pre_tree_sha": tree_sha, "post_tree_sha": tree_sha}
    if not isinstance(integrity, dict) or set(integrity) != set(expected):
        return ("INVALID_WORKTREE_INTEGRITY", "worktree_integrity is missing or has unexpected fields.")
    for key, value in expected.items():
        actual = integrity.get(key)
        if key.startswith("clean_"):
            if actual is not True:
                return ("WORKTREE_INTEGRITY_MISMATCH", f"worktree_integrity.{key} must be true.")
        elif actual != value:
            return ("WORKTREE_INTEGRITY_MISMATCH", f"worktree_integrity.{key} does not match the evidence Git binding.")
    return None

def recompute_evidence_verdict(evidence: dict[str, Any]) -> str:
    commands = evidence.get("command_results")
    clauses = evidence.get("clause_verification")
    if not isinstance(commands, list) or not commands or any(
        not isinstance(item, dict) or isinstance(item.get("exit_code"), bool) or item.get("exit_code") != 0
        for item in commands
    ):
        return "FAIL"
    if not isinstance(clauses, list) or not clauses:
        return "BLOCKED"
    statuses = [item.get("status") for item in clauses if isinstance(item, dict)]
    if len(statuses) != len(clauses):
        return "BLOCKED"
    if any(status == "FAILED" for status in statuses):
        return "FAIL"
    if any(status == "GAP" for status in statuses):
        return "SPEC_GAP_REPORT"
    if any(status != "SATISFIED" for status in statuses):
        return "BLOCKED"
    if any(not isinstance(item.get("test_refs"), list) or not item["test_refs"] for item in clauses):
        return "BLOCKED"
    findings = evidence.get("review_findings", [])
    if isinstance(findings, list) and any(isinstance(f, dict) and f.get("severity") in {"P0", "P1"} for f in findings):
        return "FAIL"
    return "PASS"

def verify_evidence_against_envelope(evidence: dict[str, Any], envelope: dict[str, Any], command_validator: Callable[[str], str | None]) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    for field in ("envelope_id", "role", "engine", "wave_id", "task_id", "spec_sha"):
        if evidence.get(field) != envelope.get(field):
            errors.append(("ENVELOPE_IDENTITY_MISMATCH", f"Evidence {field} does not match the dispatch envelope."))
    if "unit_id" in envelope or "unit_id" in evidence:
        if evidence.get("unit_id") != envelope.get("unit_id"):
            errors.append(("ENVELOPE_IDENTITY_MISMATCH", "Evidence unit_id does not match the dispatch envelope."))
    if evidence.get("clause_ids") != envelope.get("clause_ids"):
        errors.append(("ENVELOPE_IDENTITY_MISMATCH", "Evidence clause_ids do not match the dispatch envelope."))
    if evidence.get("envelope_sha256") != envelope_digest(envelope):
        errors.append(("ENVELOPE_IDENTITY_MISMATCH", "envelope_sha256 does not match the supplied dispatch envelope."))
    required_commands = envelope.get("required_commands")
    if not isinstance(required_commands, list):
        errors.append(("ENVELOPE_INVALID", "envelope.required_commands must be a list."))
        required_commands = []
    remaining = list(required_commands)
    results = evidence.get("command_results")
    if not isinstance(results, list):
        errors.append(("REQUIRED_COMMAND_MISSING", "command_results must be an array covering required commands."))
        results = []
    for index, result in enumerate(results):
        if not isinstance(result, dict) or not isinstance(result.get("command"), str):
            errors.append(("COMMAND_POLICY_VIOLATION", f"command_results[{index}] has no valid command string."))
            continue
        command = result["command"]
        if command in remaining:
            remaining.remove(command)
        reason = command_validator(command)
        if reason:
            errors.append(("COMMAND_POLICY_VIOLATION", f"command_results[{index}] rejected: {reason}"))
    for command in remaining:
        errors.append(("REQUIRED_COMMAND_MISSING", f"Required command is missing from command_results: {command}"))
    return errors

def secure_read_handoff(path: Path, repo_root: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("HANDOFF_SYMLINK_REJECTED: symlink input is forbidden") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("HANDOFF_FILE_INVALID: input path must be a regular file")
        resolved = Path(os.readlink(f"/proc/self/fd/{fd}")) if Path("/proc/self/fd").is_dir() else path.resolve(strict=True)
        if str(resolved).endswith(" (deleted)"):
            raise ValueError("HANDOFF_FILE_INVALID: opened handoff file was unlinked")
        root = repo_root.resolve()
        if resolved == root or root in resolved.parents:
            raise ValueError("HANDOFF_INSIDE_REPO_REJECTED: handoff input must be outside repo_root")
        if os.name == "posix" and (info.st_mode & 0o022 or info.st_uid != os.getuid()):
            raise ValueError("HANDOFF_UNSAFE_PERMISSIONS: input must be owned by current user and not group/world writable")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)

def validate_external_output_path(path: Path, repo_root: Path) -> None:
    if path.is_symlink():
        raise ValueError("HANDOFF_SYMLINK_REJECTED: output symlink is forbidden")
    parent = path.parent.resolve(strict=False)
    target = parent / path.name
    root = repo_root.resolve()
    if target == root or root in target.parents:
        raise ValueError("EXECUTION_REPORT_MUST_BE_OUTSIDE_WORKTREE: output must be outside repo_root")

def atomic_write_json(path: Path, value: dict[str, Any], repo_root: Path | None = None, require_outside: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_symlink():
            raise ValueError("HANDOFF_SYMLINK_REJECTED: output symlink is forbidden")
        if not path.is_file():
            raise ValueError("HANDOFF_FILE_INVALID: output must be a regular file")
    parent = path.parent.resolve(strict=True)
    target = parent / path.name
    try:
        existing_fd = os.open(target, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        existing_fd = None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("HANDOFF_SYMLINK_REJECTED: output symlink is forbidden") from exc
        raise
    if existing_fd is not None:
        try:
            if not stat.S_ISREG(os.fstat(existing_fd).st_mode):
                raise ValueError("HANDOFF_FILE_INVALID: output must be a regular file")
        finally:
            os.close(existing_fd)
    if require_outside and repo_root is not None:
        root = repo_root.resolve()
        if target == root or root in target.parents:
            raise ValueError("EXECUTION_REPORT_MUST_BE_OUTSIDE_WORKTREE: output must be outside repo_root")
    import tempfile
    fd, tmp_name = tempfile.mkstemp(prefix=".autodev-handoff-", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        payload = json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
        os.chmod(target, 0o600, follow_symlinks=False)
    finally:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass

def read_handoff_input(source: str | None, input_fd: int | None, repo_root: Path) -> bytes:
    choices = int(source is not None) + int(input_fd is not None)
    if choices != 1:
        raise ValueError("HANDOFF_INPUT_CONFLICT: choose exactly one of --input, --input-fd, or --input -")
    if source == "-":
        import sys
        return sys.stdin.buffer.read()
    if input_fd is not None:
        if input_fd < 3:
            raise ValueError("HANDOFF_FD_INVALID: --input-fd must be >= 3")
        try:
            info = os.fstat(input_fd)
        except OSError as exc:
            raise ValueError(f"HANDOFF_FD_INVALID: {exc}") from exc
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISFIFO(info.st_mode)):
            raise ValueError("HANDOFF_FD_INVALID: fd must reference a regular file or FIFO")
        with os.fdopen(os.dup(input_fd), "rb") as stream:
            return stream.read()
    if source is None:
        raise ValueError("HANDOFF_INPUT_CONFLICT: missing handoff input")
    return secure_read_handoff(Path(source), repo_root)

def _validate_evidence_header_and_metadata(data: dict[str, Any], report: ValidationReport, allow_unsigned_local: bool) -> tuple[Any, Any]:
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
        "git_tree_sha",
        "git_binding",
        "collector_mode",
        "worktree_integrity",
        "envelope_sha256",
        "evidence_digest",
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
    if "unit_id" in data and (not isinstance(data["unit_id"], str) or not ID_TOKEN_RE.fullmatch(data["unit_id"])):
        report.add_error("INVALID_UNIT_ID", f"Invalid unit_id: {data.get('unit_id')!r}.")

    for sha_field in ("spec_sha", "commit_sha"):
        sha_val = data.get(sha_field)
        if not isinstance(sha_val, str) or not SHA40_RE.fullmatch(sha_val):
            report.add_error(
                f"INVALID_{sha_field.upper()}",
                f"{sha_field} must be a 40-char lowercase hex SHA, got {sha_val!r}.",
            )
    for sha_field in ("spec_sha", "commit_sha", "git_tree_sha", "evidence_digest"):
        value = data.get(sha_field)
        expected_len = 40 if sha_field in ("spec_sha", "commit_sha", "git_tree_sha") else 64
        if isinstance(value, str) and len(value) == expected_len and set(value) == {"0"}:
            report.add_error("PLACEHOLDER_HASH_FORBIDDEN", f"{sha_field} must not be an all-zero placeholder.")
        if value is not None and (not isinstance(value, str) or len(value) != expected_len or not re.fullmatch(r"[0-9a-f]+", value)):
            report.add_error(f"INVALID_{sha_field.upper()}", f"{sha_field} must be a {expected_len}-character lowercase hexadecimal digest.")
    collector_mode = data.get("collector_mode")
    if collector_mode != "trusted_runner":
        local_mode_allowed = collector_mode in {"manual", "local_draft"} or (
            isinstance(collector_mode, str) and collector_mode.startswith("unsigned_")
        )
        if not allow_unsigned_local or collector_mode == "unsealed_execution" or not local_mode_allowed:
            report.add_error("UNTRUSTED_COLLECTOR_MODE_REJECTED", "Only trusted_runner evidence is accepted by default; explicit local opt-in permits manual/local_draft/unsigned_* drafts, never unsealed_execution.")
    integrity_error = verify_worktree_integrity(data)
    if integrity_error:
        report.add_error(integrity_error[0], integrity_error[1])
    return role, collector_mode

def _validate_evidence_provenance_and_mac(data: dict[str, Any], report: ValidationReport, repo_root: Path | None, require_provenance_mac: bool, hmac_key_env: str, collector_mode: Any) -> None:
    for idx, item in enumerate(data.get("command_results", []) if isinstance(data.get("command_results"), list) else []):
        if isinstance(item, dict):
            for field in ("stdout_sha256", "stderr_sha256"):
                digest = item.get(field)
                if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest) or digest == "0" * 64:
                    report.add_error("INVALID_COMMAND_OUTPUT_DIGEST", f"command_results[{idx}].{field} must be a nonzero SHA-256 digest.")
    envelope_sha = data.get("envelope_sha256")
    if not isinstance(envelope_sha, str) or not SHA256_RE.fullmatch(envelope_sha):
        report.add_error("INVALID_ENVELOPE_SHA256", "envelope_sha256 must be a 64-character lowercase SHA-256 digest.")
    supplied_digest = data.get("evidence_digest")
    digest_payload = {k: v for k, v in data.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}
    canonical = json.dumps(digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    key_text = os.environ.get(hmac_key_env) if hmac_key_env else None
    if key_text is not None and not key_text.strip():
        key_text = None
    mac_metadata_present = any(key in data for key in ("evidence_mac", "evidence_mac_alg", "collector_key_id"))
    mac_required = require_provenance_mac or collector_mode == "trusted_runner" or mac_metadata_present
    if (repo_root is not None or mac_required) and isinstance(supplied_digest, str) and hashlib.sha256(canonical).hexdigest() != supplied_digest:
        report.add_error("EVIDENCE_DIGEST_MISMATCH", "evidence_digest does not match canonical evidence payload.")
    mac_error = provenance_mac_error(data, key_text, mac_required)
    if mac_error:
        report.add_error(mac_error[0], mac_error[1])

def _validate_evidence_clause_ids_and_changed_files(data: dict[str, Any], report: ValidationReport, envelope: dict[str, Any] | None, role: Any) -> tuple[Any, bool, Any]:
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
    return clause_ids, valid_clauses, changed_files

def _validate_evidence_verdict_and_commands(data: dict[str, Any], report: ValidationReport) -> tuple[Any, set[str]]:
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
    return verdict, executed_commands

def _validate_evidence_public_api(data: dict[str, Any], report: ValidationReport) -> None:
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

def _validate_evidence_clause_verification(data: dict[str, Any], report: ValidationReport, verdict: Any, clause_ids: Any, valid_clauses: bool) -> None:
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

def _validate_evidence_findings_and_verdict(data: dict[str, Any], report: ValidationReport, verdict: Any, collector_mode: Any) -> None:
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

    if collector_mode == "trusted_runner":
        expected_verdict = recompute_evidence_verdict(data)
        if verdict != expected_verdict:
            report.add_error("VERDICT_MISMATCH", f"declared verdict {verdict!r} does not match recomputed verdict {expected_verdict!r}.")

def _validate_evidence_against_envelope(data: dict[str, Any], report: ValidationReport, envelope: dict[str, Any], command_validator: Callable[[str], str | None] | None, clause_ids: Any, valid_clauses: bool, changed_files: Any, verdict: Any, executed_commands: set[str]) -> None:
    # Cross-validate against dispatch envelope if provided
    if envelope is not None:
        if command_validator is None:
            report.add_error("COMMAND_POLICY_VIOLATION", "shared command validator is unavailable")
        else:
            for code, message in verify_evidence_against_envelope(data, envelope, command_validator):
                report.add_error(code, message)
        for match_field in ("envelope_id", "role", "engine", "wave_id", "task_id", "spec_sha"):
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

def _validate_evidence_git_binding(data: dict[str, Any], report: ValidationReport, repo_root: Path | None, base_sha: str | None, head_sha: str | None) -> None:
    if bool(base_sha) != bool(head_sha) or (repo_root is not None and (not base_sha or not head_sha)):
        report.add_error("INCOMPLETE_GIT_BINDING", "Git binding requires --repo-root, --base-sha, and --head-sha together.")
    elif repo_root is not None and base_sha and head_sha:
        def git_out(*args: str) -> bytes | None:
            proc = subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, check=False)
            if proc.returncode != 0:
                report.add_error("GIT_BINDING_FAILED", f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
                return None
            return proc.stdout
        head_obj = git_out("rev-parse", f"{head_sha}^{{commit}}")
        base_obj = git_out("rev-parse", f"{base_sha}^{{commit}}")
        if head_obj is not None and base_obj is not None:
            actual_head = head_obj.decode().strip()
            if data.get("commit_sha") != actual_head:
                report.add_error("EVIDENCE_COMMIT_MISMATCH", "commit_sha must equal the supplied head commit.")
            tree_obj = git_out("rev-parse", f"{actual_head}^{{tree}}")
            if tree_obj is not None and data.get("git_tree_sha") != tree_obj.decode().strip():
                report.add_error("EVIDENCE_TREE_MISMATCH", "git_tree_sha does not match the actual commit tree.")
            diff_obj = git_out("-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base_obj.decode().strip()}..{actual_head}")
            if diff_obj is not None:
                actual_files = sorted(posixpath.normpath(line.replace("\\", "/")) for line in diff_obj.decode().splitlines() if line)
                reported_files = sorted(data.get("changed_files", [])) if _is_str_list(data.get("changed_files")) else []
                if reported_files != actual_files:
                    report.add_error("EVIDENCE_CHANGED_FILES_MISMATCH", "changed_files does not exactly match the Git diff.")

def validate_evidence_data(
    data: dict[str, Any],
    envelope: dict[str, Any] | None = None,
    source: str = "<evidence>",
    repo_root: Path | None = None,
    base_sha: str | None = None,
    head_sha: str | None = None,
    require_provenance_mac: bool = False,
    hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY",
    allow_unsigned_local: bool = False,
    command_validator: Callable[[str], str | None] | None = None,
) -> ValidationReport:
    """Validate a delivery evidence dictionary fail-closed, optionally against its envelope."""
    report = ValidationReport(target=source)
    report.checked_items.append(source)
    role, collector_mode = _validate_evidence_header_and_metadata(data, report, allow_unsigned_local)
    _validate_evidence_provenance_and_mac(data, report, repo_root, require_provenance_mac, hmac_key_env, collector_mode)
    clause_ids, valid_clauses, changed_files = _validate_evidence_clause_ids_and_changed_files(data, report, envelope, role)
    verdict, executed_commands = _validate_evidence_verdict_and_commands(data, report)
    _validate_evidence_public_api(data, report)
    _validate_evidence_clause_verification(data, report, verdict, clause_ids, valid_clauses)
    _validate_evidence_findings_and_verdict(data, report, verdict, collector_mode)
    if envelope is not None:
        _validate_evidence_against_envelope(data, report, envelope, command_validator, clause_ids, valid_clauses, changed_files, verdict, executed_commands)
    _validate_evidence_git_binding(data, report, repo_root, base_sha, head_sha)
    return report

# Envelope policy validation is kept in the leaf; the facade supplies command policy.

def configure_validation_policy(policy: dict[str, Any]) -> None:
    """Receive pure policy symbols from the facade without importing it."""
    globals().update(policy)

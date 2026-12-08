from __future__ import annotations
import re
import hashlib
import hmac
import json
import shlex
from pathlib import Path
from typing import Any


def self_check_templates(repo_root: Path):
    from verify_dispatch_contract import (
        ValidationReport, _load_json_file, _has_duplicates, REQUIRED_SCHEMA_FILES,
        REQUIRED_TEMPLATE_FILES, TEMPLATE_ROLE_RE, TEMPLATE_VARS_RE,
        MANDATORY_CONTRACT_BLOCKS, ANY_MUSTACHE_RE, UNCLOSED_MUSTACHE_RE,
        PLACEHOLDER_RE, ROLE_REQUIRED_VARS,
    )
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


SHELL_META = set(";|&`$><\n\r")
GIT_READ_ONLY_SUBCOMMANDS = {"status", "diff", "rev-parse", "show", "cat-file"}
CARGO_READ_ONLY_SUBCOMMANDS = {"test", "check", "clippy", "fmt", "metadata", "tree", "verify-project"}
PYTHON_VALIDATION_SCRIPTS = {
    "AiMemoryBrain/scripts/governance_gate.py",
    "autodev/scripts/verify_spec_lock.py",
    "autodev/scripts/verify_dispatch_contract.py",
    "autodev/scripts/verify_wave_dag.py",
    "autodev/scripts/verify_alignment_gates.py",
    "autodev/scripts/verify_autodev_control_plane.py",
}


def validate_command_string(command: str) -> str | None:
    """Return a rejection reason unless executable and its subcommand are allowlisted."""
    if not isinstance(command, str) or not command.strip():
        return "command must be a non-empty string"
    if any(ch in SHELL_META for ch in command) or "$(`" in command:
        return "shell metacharacters and command chaining are forbidden"
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        return f"invalid command quoting: {exc}"
    if not argv:
        return "empty command"
    exe = argv[0]
    if exe not in {"cargo", "python3", "pytest", "git"}:
        return f"executable {exe!r} is not allowlisted"

    if exe == "cargo":
        if len(argv) < 2 or argv[1] not in CARGO_READ_ONLY_SUBCOMMANDS:
            return "cargo is restricted to test/check/clippy/fmt/metadata/tree/verify-project subcommands"
        if any(arg == "--config" or arg.startswith("--config=") for arg in argv[1:]):
            return "cargo --config overrides are forbidden"
        if argv[1] == "fmt" and "--check" not in argv[2:]:
            return "cargo fmt requires --check to prevent source mutation"

    if exe == "git" and (len(argv) < 2 or argv[1] not in GIT_READ_ONLY_SUBCOMMANDS):
        return "git is restricted to read-only status/diff/rev-parse/show/cat-file subcommands"
    if exe == "git" and any(
        arg in {"-c", "--config-env", "--exec-path", "--git-dir", "--work-tree"}
        or arg.startswith(("--config-env=", "--exec-path=", "--git-dir=", "--work-tree="))
        for arg in argv[1:]
    ):
        return "git configuration and repository-location overrides are forbidden"
    if exe == "git" and any(
        arg == "--output" or arg.startswith("--output=") or arg in {"--ext-diff", "--textconv"}
        for arg in argv[2:]
    ):
        return "git diff output redirection and external diff drivers are forbidden"

    if exe == "python3":
        if any(arg in {"-c", "-e", "--"} for arg in argv[1:]):
            return "python3 code execution and option-boundary injection are forbidden"
        if len(argv) >= 3 and argv[1] == "-m" and argv[2] == "unittest":
            pass
        elif len(argv) >= 2 and argv[1] in PYTHON_VALIDATION_SCRIPTS:
            pass
        else:
            return "python3 permits only -m unittest or the exact repository validation-script allowlist"

    if exe == "pytest":
        forbidden_pytest_options = {
            "-p", "--plugins", "-c", "--config-file", "-o", "--override-ini",
            "--rootdir", "--confcutdir", "--basetemp", "--import-mode", "--conftest",
        }
        if len(argv) < 2 or "--" in argv[1:] or any(
            arg in forbidden_pytest_options
            or any(arg.startswith(option + "=") for option in forbidden_pytest_options)
            for arg in argv[1:]
        ):
            return "pytest plugin/configuration override options are forbidden"

    return None



def provenance_mac_error(data: dict[str, Any], key_text: str | None, required: bool) -> tuple[str, str] | None:
    required = required or data.get("collector_mode") == "trusted_runner"
    supplied = data.get("evidence_mac")
    present = any(k in data for k in ("evidence_mac", "evidence_mac_alg", "collector_key_id"))
    if present and (not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied) or data.get("evidence_mac_alg") != "hmac-sha256" or not isinstance(data.get("collector_key_id"), str) or not data.get("collector_key_id", "").strip()):
        return ("MISSING_PROVENANCE_MAC", "Provenance MAC metadata must be complete and correctly formatted.")
    if not required:
        return None
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied) or not data.get("collector_key_id") or data.get("evidence_mac_alg") != "hmac-sha256":
        return ("MISSING_PROVENANCE_MAC", "Trusted evidence requires evidence_mac, evidence_mac_alg='hmac-sha256', and collector_key_id.")
    if not key_text:
        return ("MISSING_PROVENANCE_MAC", "Required HMAC key environment variable is not configured.")
    payload = {k: v for k, v in data.items() if k != "evidence_mac"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected = hmac.new(key_text.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        return ("INVALID_PROVENANCE_MAC", "evidence_mac does not authenticate the canonical evidence payload.")
    return None

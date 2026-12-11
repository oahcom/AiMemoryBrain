from __future__ import annotations
import re
import shlex
from pathlib import Path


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


def validate_repo_relative_path(raw: str) -> str | None:
    """Reject paths that can escape or refer outside the repository namespace."""
    if not isinstance(raw, str) or not raw or not raw.strip():
        return "path must be non-empty"
    if "\x00" in raw:
        return "NUL byte in path"
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~") or re.match(r"^[A-Za-z]:", normalized):
        return "absolute, home-relative, and drive-qualified paths are forbidden"
    if ".." in normalized.split("/"):
        return "parent traversal segments are forbidden"
    return None


def _option_values(argv: list[str], long_options: set[str], short_options: set[str]) -> tuple[list[str], list[str]]:
    """Extract option values and missing-option errors, including attached forms."""
    values: list[str] = []
    errors: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        matched = next((opt for opt in long_options if arg == opt or arg.startswith(opt + "=")), None)
        if matched is not None:
            if arg == matched:
                if index + 1 >= len(argv):
                    errors.append(f"{matched} requires a value")
                else:
                    values.append(argv[index + 1]); index += 1
            else:
                values.append(arg[len(matched) + 1:])
        else:
            matched_short = next((opt for opt in short_options if arg == opt or (arg.startswith(opt) and len(arg) > len(opt))), None)
            if matched_short is not None:
                if arg == matched_short:
                    if index + 1 >= len(argv):
                        errors.append(f"{matched_short} requires a value")
                    else:
                        values.append(argv[index + 1]); index += 1
                else:
                    attached = arg[len(matched_short):]
                    values.append(attached[1:] if attached.startswith("=") else attached)
        index += 1
    return values, errors


def _cargo_subcommand(argv: list[str]) -> tuple[str | None, int]:
    value_options = {"--manifest-path", "--target-dir", "--config", "--config-env", "-Z"}
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg in value_options:
            index += 2
            continue
        if arg.startswith(("--manifest-path=", "--target-dir=", "--config=", "--config-env=")) or (arg.startswith("-Z") and arg != "-Z"):
            index += 1
            continue
        if arg.startswith("-"):
            index += 1
            continue
        return arg, index
    return None, -1


def _validate_path_values(values: list[str], option_label: str) -> str | None:
    for value in values:
        reason = validate_repo_relative_path(value)
        if reason:
            return f"{option_label} path {value!r} rejected: {reason}"
    return None


def validate_command_string(command: str) -> str | None:
    """Return a rejection reason unless executable, subcommand, and arguments are allowlisted."""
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
        for arg in argv[1:]:
            if arg in {"--config", "--config-env", "-Z"} or arg.startswith(("--config=", "--config-env=", "-Z")):
                return "cargo --config/--config-env/-Z overrides are forbidden"
        subcommand, sub_index = _cargo_subcommand(argv)
        if subcommand not in CARGO_READ_ONLY_SUBCOMMANDS:
            return "cargo is restricted to test/check/clippy/fmt/metadata/tree/verify-project subcommands"
        manifest_values, errors = _option_values(argv[1:], {"--manifest-path"}, set())
        if errors:
            return errors[0]
        reason = _validate_path_values(manifest_values, "--manifest-path")
        if reason:
            return reason
        target_values, errors = _option_values(argv[1:], {"--target-dir"}, set())
        if errors:
            return errors[0]
        reason = _validate_path_values(target_values, "--target-dir")
        if reason:
            return reason
        if subcommand == "fmt" and "--check" not in argv[sub_index + 1:]:
            return "cargo fmt requires --check to prevent source mutation"
        if subcommand == "test" and any(arg in {"--no-run", "--list"} for arg in argv[sub_index + 1:]):
            return "cargo test --no-run/--list is forbidden because it does not execute tests"

    elif exe == "python3":
        if any(arg in {"-c", "-e", "--"} for arg in argv[1:]):
            return "python3 inline execution and option-boundary injection are forbidden"
        if len(argv) >= 3 and argv[1] == "-m" and argv[2] == "unittest":
            args = argv[3:]
            if any(arg in {"-h", "--help"} for arg in args):
                return "unittest help-only commands are forbidden"
            if "discover" in args:
                start_values, errors = _option_values(args, {"--start-directory"}, {"-s"})
                if errors:
                    return errors[0]
                reason = _validate_path_values(start_values, "unittest start-directory")
                if reason:
                    return reason
                top_values, errors = _option_values(args, {"--top-level-directory"}, {"-t"})
                if errors:
                    return errors[0]
                reason = _validate_path_values(top_values, "unittest top-level-directory")
                if reason:
                    return reason
                pattern_values, pattern_errors = _option_values(args, {"--pattern"}, {"-p"})
                if pattern_errors:
                    return pattern_errors[0]
                consumed = set(start_values + top_values + pattern_values)
                positional = [arg for arg in args[args.index("discover") + 1:] if not arg.startswith("-") and arg not in consumed]
                if positional:
                    reason = validate_repo_relative_path(positional[0])
                    if reason:
                        return f"unittest positional start-directory {positional[0]!r} rejected: {reason}"
        elif len(argv) >= 2 and argv[1] in PYTHON_VALIDATION_SCRIPTS:
            if any(arg in {"-h", "--help"} for arg in argv[2:]):
                return "Python validation scripts must execute validation, not help-only invocations"
        else:
            return "python3 permits only -m unittest or the exact repository validation-script allowlist"

    elif exe == "pytest":
        forbidden = {
            "-p", "--plugins", "-c", "--config-file", "-o", "--override-ini",
            "--rootdir", "--confcutdir", "--basetemp", "--import-mode", "--conftest",
            "--collect-only", "--co", "--setup-only", "--setup-plan", "--fixtures",
            "--version", "--markers", "--cache-show", "-h", "--help", "-V",
        }
        for arg in argv[1:]:
            if arg in forbidden or any(arg.startswith(opt + "=") for opt in forbidden if opt.startswith("--")):
                return "pytest plugin/configuration/collection override options are forbidden"
            if any(arg.startswith(opt) and arg != opt for opt in {"-p", "-c", "-o"}):
                return "pytest short plugin/configuration override options are forbidden"
        if "--" in argv[1:]:
            return "pytest option-boundary injection is forbidden"
        path_values, path_errors = _option_values(argv[1:], {"--ignore", "--ignore-glob"}, set())
        if path_errors:
            return path_errors[0]
        reason = _validate_path_values(path_values, "pytest ignore")
        if reason:
            return reason
        deselect_values, deselect_errors = _option_values(argv[1:], {"--deselect"}, set())
        if deselect_errors:
            return deselect_errors[0]
        reason = _validate_path_values([value.split("::", 1)[0] for value in deselect_values], "pytest deselect")
        if reason:
            return reason
        value_options = {"-k", "-m", "--maxfail", "--tb", "--durations", "--capture", "--color", "--ignore", "--ignore-glob", "--deselect"}
        short_values = {"-k", "-m"}
        consumed: set[int] = set()
        for i, arg in enumerate(argv[1:], 1):
            if arg in value_options and i + 1 < len(argv):
                consumed.add(i + 1)
            elif any(arg.startswith(opt + "=") for opt in value_options if opt.startswith("--")):
                continue
        for i, arg in enumerate(argv[1:], 1):
            if i in consumed or arg.startswith("-"):
                continue
            reason = validate_repo_relative_path(arg)
            if reason:
                return f"pytest path {arg!r} rejected: {reason}"

    elif exe == "git":
        if len(argv) < 2 or argv[1] not in GIT_READ_ONLY_SUBCOMMANDS:
            return "git is restricted to read-only status/diff/rev-parse/show/cat-file subcommands"
        forbidden = {"-C", "--namespace", "-h", "--help", "--version", "-c", "--config-env", "--exec-path", "--git-dir", "--work-tree"}
        for arg in argv[1:]:
            if arg in forbidden or (arg.startswith("-C") and arg != "-C") or arg.startswith(("--namespace=", "--config-env=", "--exec-path=", "--git-dir=", "--work-tree=")):
                return "git location/configuration/help/version overrides are forbidden"
        if argv[1] == "diff" and "--no-index" in argv[2:]:
            return "git diff --no-index is forbidden"
        if any(arg in {"--output", "--ext-diff", "--textconv"} or arg.startswith("--output=") for arg in argv[2:]):
            return "git diff output redirection and external diff drivers are forbidden"
        path_mode = False
        for arg in argv[2:]:
            if arg == "--":
                path_mode = True
                continue
            candidate = arg.split(":", 1)[1] if ":" in arg and not re.match(r"^[A-Za-z]:", arg) else arg
            if path_mode or candidate.startswith(("/", "~")) or ".." in candidate.replace("\\", "/").split("/"):
                reason = validate_repo_relative_path(candidate)
                if reason:
                    return f"git path {arg!r} rejected: {reason}"

    return None

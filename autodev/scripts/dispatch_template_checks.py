from __future__ import annotations
import re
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

#!/usr/bin/env python3
"""Cross-pillar AutoDev consistency and real PR-diff governance gate."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys

TRUST_ROOTS = {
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
IMMUTABLE = {"AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md"}


def load(root: Path, rel: str):
    path = root / rel
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def git(root: Path, *args: str) -> tuple[int, str, str]:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _collect_named_refs(value, key=""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _collect_named_refs(v, k.lower())
    elif isinstance(value, list):
        if key in {"crate", "crate_name", "unit", "unit_name", "crates", "units", "affected_crates"}:
            for item in value:
                if isinstance(item, str):
                    yield key, item
                else:
                    yield from _collect_named_refs(item, key)
        else:
            for item in value:
                yield from _collect_named_refs(item, key)
    elif isinstance(value, str) and key in {"crate", "crate_name", "unit", "unit_name"}:
        yield key, value


def check_consistency(root: Path) -> list[str]:
    errors: list[str] = []
    dag = load(root, "autodev/topology/wave_dag.json")
    mutex = load(root, "autodev/topology/mutex_domains.json")
    alignment = load(root, "autodev/alignment/alignment_gates.json")
    lock = load(root, "spec-lock/SPEC_LOCK.json")
    registry = load(root, "spec-lock/clause_registry.json")
    crates = {c.get("name") for c in dag.get("crates", []) if isinstance(c, dict) and isinstance(c.get("name"), str)}
    if not crates:
        return ["wave_dag.json declares no crate/unit names"]
    sources = [("clause_registry.json", registry), ("alignment_gates.json", alignment), ("mutex_domains.json", mutex)]
    for label, source in sources:
        for field, ref in _collect_named_refs(source):
            if ref not in crates:
                errors.append(f"{label} {field} reference {ref!r} is absent from wave_dag.json")
    # Legacy single-crate anchor is represented by AiMemoryBrain/ paths in the registry.
    for clause in registry.get("clauses", []):
        for path in clause.get("code_paths", []) + clause.get("test_paths", []) + clause.get("fixture_paths", []):
            if isinstance(path, str) and path.startswith("AiMemoryBrain/") and "d_unicode_validator" not in crates:
                errors.append("clause_registry legacy AiMemoryBrain path has no d_unicode_validator wave unit")
            if isinstance(path, str) and path.startswith("crates/"):
                parts = path.split("/")
                if len(parts) > 1 and parts[1] not in crates:
                    errors.append(f"clause_registry path references unknown crate {parts[1]!r}")
    slice_ids = {item.get("id") for item in alignment.get("vertical_slices", []) if isinstance(item, dict)}
    if slice_ids != {"VS-1", "VS-2", "VS-3", "VS-4"}:
        errors.append(f"alignment_gates.json must define exactly VS-1..VS-4; found {sorted(str(x) for x in slice_ids)}")
    bootstrap = dag.get("workspace_bootstrap")
    expected_targets = {name for name in crates if name != "d_unicode_validator"}
    if not isinstance(bootstrap, dict) or bootstrap.get("mode") != "ATOMIC_WORKSPACE_BOOTSTRAP":
        errors.append("wave_dag.json is missing ATOMIC_WORKSPACE_BOOTSTRAP boundary")
    elif (set(bootstrap.get("target_crates", [])) != expected_targets or len(bootstrap.get("target_crates", [])) != 14
          or bootstrap.get("required_single_pr") is not True
          or bootstrap.get("single_authoritative_cargo_lock") is not True
          or bootstrap.get("forbid_parallel_old_and_new_cargo_lock") is not True):
        errors.append("workspace_bootstrap must atomically cover exactly the 14 non-legacy units and one authoritative Cargo.lock")
    protected = lock.get("authority_policy", {}).get("protected_paths", [])
    missing = sorted(TRUST_ROOTS - set(protected if isinstance(protected, list) else []))
    if missing:
        errors.append(f"SPEC_LOCK protected_paths omits trust roots: {missing}")
    return errors


def check_diff(root: Path, base: str, head: str, allow_spec_bump: bool) -> list[str]:
    errors: list[str] = []
    for ref in (base, head):
        rc, _, err = git(root, "cat-file", "-e", f"{ref}^{{commit}}")
        if rc:
            errors.append(f"MISSING_BASE_COMMIT: commit object unavailable for {ref}: {err}")
            return errors
    rc, _, _ = git(root, "cat-file", "-e", f"{base}:spec-lock/SPEC_LOCK.json")
    base_has_lock = rc == 0
    rc, output, err = git(root, "diff", "--name-only", f"{base}..{head}")
    if rc:
        return [f"GIT_DIFF_FAILED: {err}"]
    changed = [line for line in output.splitlines() if line]
    immutable = sorted(set(changed) & IMMUTABLE)
    if immutable:
        errors.append(f"IMMUTABLE_GOVERNANCE_CHANGED: {immutable}")
    if base_has_lock and not allow_spec_bump:
        try:
            lock = load(root, "spec-lock/SPEC_LOCK.json")
            protected = set(lock["authority_policy"]["protected_paths"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return errors + [f"SPEC_LOCK_UNREADABLE: {exc}"]
        touched = sorted(set(changed) & protected)
        if touched:
            errors.append(f"UNAUTHORIZED_PROTECTED_CONTROL_PLANE_CHANGE: {touched}")
    dag = load(root, "autodev/topology/wave_dag.json")
    by_name = {c["name"]: c for c in dag.get("crates", []) if isinstance(c, dict) and "name" in c}
    touched_waves = set()
    for path in changed:
        parts = path.split("/")
        name = parts[1] if len(parts) > 2 and parts[0] == "crates" else None
        if name in by_name:
            touched_waves.add(by_name[name].get("wave"))
        elif path.startswith("AiMemoryBrain/") and "d_unicode_validator" in by_name:
            touched_waves.add(by_name["d_unicode_validator"].get("wave"))
    if len(touched_waves) > 1:
        errors.append(f"CROSS_WAVE_UNFROZEN_DIFF: changed crate paths span waves {sorted(touched_waves)}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--check-consistency", action="store_true")
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--allow-spec-bump", action="store_true")
    args = parser.parse_args()
    root = args.repo_root.resolve()
    errors: list[str] = []
    if not root.is_dir():
        errors.append(f"INVALID_REPO_ROOT: {root}")
    else:
        if args.check_consistency:
            try:
                errors.extend(check_consistency(root))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                errors.append(f"CONSISTENCY_CHECK_FAILED: {exc}")
        if bool(args.base_sha) != bool(args.head_sha):
            errors.append("INCOMPLETE_DIFF_RANGE: both --base-sha and --head-sha are required together")
        elif args.base_sha and args.head_sha:
            try:
                errors.extend(check_diff(root, args.base_sha, args.head_sha, args.allow_spec_bump))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                errors.append(f"DIFF_CHECK_FAILED: {exc}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: AutoDev control-plane consistency and Git diff governance checks succeeded")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

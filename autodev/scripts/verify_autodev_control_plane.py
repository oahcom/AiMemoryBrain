#!/usr/bin/env python3
"""Cross-pillar AutoDev consistency and real PR-diff governance gate."""
from __future__ import annotations
import argparse
import json
import posixpath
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
SPEC_LOCK_PATHS = {"spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"}
CONTROL_PLANE_PREFIXES = ("autodev/scripts/", "autodev/schemas/", "autodev/topology/", "autodev/alignment/", "autodev/tests/", "spec-lock/", ".github/workflows/", ".github/CODEOWNERS")


def _matches_control_plane_path(path: str, prefix: str) -> bool:
    """Match exact protected files or descendants of directory prefixes only."""
    return path == prefix or (prefix.endswith("/") and path.startswith(prefix))


def _check_codeowners(root: Path) -> list[str]:
    """Require an explicit, owned CODEOWNERS rule for every control-plane prefix."""
    path = root / ".github/CODEOWNERS"
    if not path.is_file():
        return ["CODEOWNERS_MISSING: .github/CODEOWNERS must declare every control-plane prefix"]
    rules = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) >= 2 and not fields[0].startswith("#") and any(
            owner.startswith("@") and len(owner) > 1 for owner in fields[1:]
        ):
            rules.add(fields[0])
    missing = [prefix for prefix in CONTROL_PLANE_PREFIXES if f"/{prefix}" not in rules]
    return [f"CODEOWNERS_PREFIX_UNCOVERED: {prefix}" for prefix in missing]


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
    errors.extend(_check_codeowners(root))
    dag = load(root, "autodev/topology/wave_dag.json")
    mutex = load(root, "autodev/topology/mutex_domains.json")
    alignment = load(root, "autodev/alignment/alignment_gates.json")
    lock = load(root, "spec-lock/SPEC_LOCK.json")
    consumer_path = root / "autodev/scripts/verify_dispatch_contract.py"
    if not consumer_path.is_file():
        errors.append("missing trust root autodev/scripts/verify_dispatch_contract.py")
    else:
        consumer_source = consumer_path.read_text(encoding="utf-8")
        provenance_path = root / "autodev/scripts/evidence_provenance.py"
        provenance_source = provenance_path.read_text(encoding="utf-8") if provenance_path.is_file() else ""
        if "UNTRUSTED_COLLECTOR_MODE_REJECTED" not in provenance_source or "allow_unsigned_local" not in consumer_source:
            errors.append("evidence consumer must default-deny collector modes and expose explicit local opt-in")
    provenance_path = root / "autodev/scripts/evidence_provenance.py"
    if not provenance_path.is_file() or not any(_matches_control_plane_path("autodev/scripts/evidence_provenance.py", prefix) for prefix in CONTROL_PLANE_PREFIXES):
        errors.append("evidence_provenance.py must exist under the protected autodev/scripts/ control-plane prefix")
    schema_path = root / "autodev/schemas/delivery_evidence.schema.json"
    if not schema_path.is_file():
        errors.append("missing trust root autodev/schemas/delivery_evidence.schema.json")
    else:
        schema = load(root, "autodev/schemas/delivery_evidence.schema.json")
        if "worktree_integrity" not in schema.get("required", []) or "worktree_integrity" not in schema.get("properties", {}):
            errors.append("delivery evidence schema must require worktree_integrity")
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
    policy = lock.get("authority_policy", {})
    protected = policy.get("protected_paths", [])
    missing = sorted(TRUST_ROOTS - set(protected if isinstance(protected, list) else []))
    if missing:
        errors.append(f"SPEC_LOCK protected_paths omits trust roots: {missing}")
    if set(policy.get("spec_lock_paths", [])) != SPEC_LOCK_PATHS:
        errors.append("SPEC_LOCK spec_lock_paths must contain only SPEC_LOCK.json and clause_registry.json data locks")
    if policy.get("control_plane_prefixes") != list(CONTROL_PLANE_PREFIXES):
        errors.append("SPEC_LOCK control_plane_prefixes does not match required directory and workflow prefixes")
    if not SPEC_LOCK_PATHS <= set(policy.get("spec_lock_paths", [])):
        errors.append("SPEC_LOCK exact data paths must be explicitly carved out of the control-plane prefix set")
    # Walk every extant protected directory so newly added .py/.json assets inherit the prefix lock.
    for prefix in CONTROL_PLANE_PREFIXES:
        if prefix.endswith("/"):
            directory = root / prefix.rstrip("/")
            if not directory.is_dir():
                errors.append(f"CONTROL_PLANE_DIRECTORY_MISSING: {prefix}")
                continue
            for path in directory.rglob("*"):
                if path.is_file():
                    rel = path.relative_to(root).as_posix()
                    if not any(_matches_control_plane_path(rel, pfx) for pfx in CONTROL_PLANE_PREFIXES):
                        errors.append(f"CONTROL_PLANE_PATH_UNCOVERED: {rel}")
        elif not (root / prefix).is_file():
            errors.append(f"CONTROL_PLANE_FILE_MISSING: {prefix}")
    return errors


def check_diff(root: Path, base: str, head: str, allow_spec_bump: bool, allow_control_plane_change: bool = False) -> list[str]:
    errors: list[str] = []
    for ref in (base, head):
        rc, _, err = git(root, "cat-file", "-e", f"{ref}^{{commit}}")
        if rc:
            errors.append(f"MISSING_BASE_COMMIT: commit object unavailable for {ref}: {err}")
            return errors
    rc, _, _ = git(root, "cat-file", "-e", f"{base}:spec-lock/SPEC_LOCK.json")
    base_has_lock = rc == 0
    rc, output, err = git(root, "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base}..{head}")
    if rc:
        return [f"GIT_DIFF_FAILED: {err}"]
    changed = [posixpath.normpath(line.replace("\\", "/")) for line in output.splitlines() if line]
    immutable = sorted(set(changed) & IMMUTABLE)
    if immutable:
        errors.append(f"IMMUTABLE_GOVERNANCE_CHANGED: {immutable}")
    if base_has_lock:
        try:
            policy = load(root, "spec-lock/SPEC_LOCK.json")["authority_policy"]
            protected = set(policy["protected_paths"])
            if set(policy["spec_lock_paths"]) != SPEC_LOCK_PATHS:
                errors.append("SPEC_LOCK_UNAUTHORIZED_POLICY: spec_lock_paths must be exactly the two data-lock files")
            if tuple(policy["control_plane_prefixes"]) != CONTROL_PLANE_PREFIXES:
                errors.append("SPEC_LOCK_UNAUTHORIZED_POLICY: control_plane_prefixes differ from trusted control-plane roots")
            # Use trusted constants for classification; policy values are checked, never trusted.
            spec_paths = SPEC_LOCK_PATHS
            prefixes = CONTROL_PLANE_PREFIXES
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return errors + [f"SPEC_LOCK_UNREADABLE: {exc}"]
        control_candidates = {p for p in changed if any(_matches_control_plane_path(p, prefix) for prefix in prefixes)}
        touched_spec = sorted(set(changed) & spec_paths)
        touched_control = sorted(control_candidates - spec_paths)
        if touched_spec and not allow_spec_bump:
            errors.append(f"UNAUTHORIZED_SPEC_LOCK_CHANGE: {touched_spec}")
        if touched_control and not allow_control_plane_change:
            errors.append(f"UNAUTHORIZED_CONTROL_PLANE_CHANGE: {touched_control}")
        uncovered = sorted(p for p in changed if p in protected and p not in spec_paths and not any(_matches_control_plane_path(p, prefix) for prefix in prefixes))
        if uncovered and not allow_control_plane_change:
            errors.append(f"UNAUTHORIZED_PROTECTED_CONTROL_PLANE_CHANGE: {uncovered}")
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
    parser.add_argument("--allow-control-plane-change", action="store_true")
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
                errors.extend(check_diff(root, args.base_sha, args.head_sha, args.allow_spec_bump, args.allow_control_plane_change))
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

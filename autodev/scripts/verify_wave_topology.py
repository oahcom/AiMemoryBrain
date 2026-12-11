#!/usr/bin/env python3
"""Fail-closed verifier for AiMemoryBrain 14-crate Wave DAG and concurrency mutex rules."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import fnmatch
import json
from pathlib import Path, PurePosixPath
import sys
from typing import Any

REQUIRED_MUTEX_LEVELS = (
    "L1_CRATE_PUBLIC_TRAIT",
    "L2_GLOBAL_SHARED_FILE",
    "L3_CROSS_CUTTING_INVARIANT",
)

REQUIRED_INVARIANTS = (
    "inv-forget-fence",
    "inv-permission-epoch",
    "inv-mvcc-read-fence",
    "inv-applied-attestation",
)

REQUIRED_GLOBAL_PATTERNS = (
    "Cargo.toml",
    "Cargo.lock",
    "SPEC_LOCK.json",
    ".github/workflows/**",
    "AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md",
)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    tasks: tuple[str, ...] = ()
    domain: str | None = None
    details: dict[str, Any] | None = None


def normalize_rel_path(raw: str) -> str:
    """Normalize a repository-relative POSIX path without leading ./ or trailing /."""
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    parts = [part for part in PurePosixPath(cleaned).parts if part not in ("", ".")]
    return "/".join(parts)


def path_matches_pattern(path: str, pattern: str) -> bool:
    """Match a normalized POSIX path against exact, directory, or glob pattern."""
    norm_path = normalize_rel_path(path)
    norm_pattern = normalize_rel_path(pattern)
    if not norm_path or not norm_pattern:
        return False

    if norm_pattern.endswith("/**"):
        prefix = norm_pattern[:-3].rstrip("/")
        return norm_path == prefix or norm_path.startswith(prefix + "/")

    if any(ch in norm_pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(norm_path, norm_pattern)

    return norm_path == norm_pattern or norm_path.startswith(norm_pattern + "/")


def paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two write paths or path patterns can write to the same file."""
    a = normalize_rel_path(path_a)
    b = normalize_rel_path(path_b)
    if not a or not b:
        return False
    if a == b:
        return True

    a_glob = any(ch in a for ch in ("*", "?", "["))
    b_glob = any(ch in b for ch in ("*", "?", "["))
    if a_glob and not b_glob:
        return path_matches_pattern(b, a)
    if b_glob and not a_glob:
        return path_matches_pattern(a, b)
    if a_glob and b_glob:
        a_prefix = a.split("*", 1)[0].rstrip("/")
        b_prefix = b.split("*", 1)[0].rstrip("/")
        if not a_prefix or not b_prefix:
            return True
        return (
            a_prefix == b_prefix
            or a_prefix.startswith(b_prefix + "/")
            or b_prefix.startswith(a_prefix + "/")
        )

    return a.startswith(b + "/") or b.startswith(a + "/")


def load_json_file(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise ValueError(f"Required JSON file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def build_transitive_deps(crates_by_name: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    """Compute transitive dependency closure for each crate (cycle-safe)."""
    closure: dict[str, set[str]] = {}
    for name in crates_by_name:
        visited: set[str] = set()
        stack = list(crates_by_name[name].get("dependencies", []))
        while stack:
            dep = stack.pop()
            if dep in visited:
                continue
            visited.add(dep)
            if dep in crates_by_name:
                stack.extend(crates_by_name[dep].get("dependencies", []))
        closure[name] = visited
    return closure


def build_invariant_alias_map(mutex_cfg: dict[str, Any]) -> dict[str, str]:
    """Map canonical invariant IDs and declared aliases (case-insensitive) to canonical ID."""
    alias_map: dict[str, str] = {}
    for domain in mutex_cfg.get("l3_cross_cutting_invariant_domains", []):
        if not isinstance(domain, dict):
            continue
        cid = domain.get("id")
        if not isinstance(cid, str) or not cid.strip():
            continue
        alias_map[cid.lower()] = cid
        name = domain.get("name")
        if isinstance(name, str) and name.strip():
            alias_map[name.lower()] = cid
        for alias in domain.get("aliases", []):
            if isinstance(alias, str) and alias.strip():
                alias_map[alias.lower()] = cid
    return alias_map


def validate_dag_and_mutex(
    dag_cfg: dict[str, Any],
    mutex_cfg: dict[str, Any],
) -> tuple[list[Finding], list[str]]:
    """Fail-closed validation of wave_dag.json and mutex_domains.json."""
    findings: list[Finding] = []

    if not isinstance(dag_cfg, dict):
        return [Finding("SCHEMA_ERROR", "ERROR", "wave_dag.json root must be a JSON object")], []
    if not isinstance(mutex_cfg, dict):
        return [Finding("SCHEMA_ERROR", "ERROR", "mutex_domains.json root must be a JSON object")], []

    waves_list = dag_cfg.get("waves")
    crates_list = dag_cfg.get("crates")
    if not isinstance(waves_list, list) or not waves_list:
        findings.append(Finding("SCHEMA_ERROR", "ERROR", "wave_dag.json must contain a non-empty 'waves' list"))
        return findings, []
    if not isinstance(crates_list, list) or not crates_list:
        findings.append(Finding("SCHEMA_ERROR", "ERROR", "wave_dag.json must contain a non-empty 'crates' list"))
        return findings, []

    waves_by_id: dict[int, dict[str, Any]] = {}
    for entry in waves_list:
        if not isinstance(entry, dict) or not isinstance(entry.get("wave"), int):
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Invalid wave entry: {entry!r}"))
            continue
        wid = entry["wave"]
        if wid in waves_by_id:
            findings.append(Finding("DUPLICATE_WAVE", "ERROR", f"Duplicate wave id: {wid}"))
            continue
        waves_by_id[wid] = entry

    crates_by_name: dict[str, dict[str, Any]] = {}
    seen_paths: dict[str, str] = {}
    for entry in crates_list:
        if not isinstance(entry, dict):
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Invalid crate entry: {entry!r}"))
            continue
        name = entry.get("name")
        path = entry.get("path")
        wave = entry.get("wave")
        deps = entry.get("dependencies")
        if not isinstance(name, str) or not name.strip():
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Crate missing valid 'name': {entry!r}"))
            continue
        if name in crates_by_name:
            findings.append(Finding("DUPLICATE_CRATE", "ERROR", f"Duplicate crate name: {name}"))
            continue
        if not isinstance(path, str) or not normalize_rel_path(path):
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Crate '{name}' missing valid 'path'"))
            continue
        norm_path = normalize_rel_path(path)
        if norm_path in seen_paths:
            findings.append(
                Finding(
                    "DUPLICATE_CRATE_PATH",
                    "ERROR",
                    f"Crate '{name}' shares path '{norm_path}' with '{seen_paths[norm_path]}'",
                )
            )
        seen_paths[norm_path] = name

        if not isinstance(wave, int) or wave not in waves_by_id:
            findings.append(
                Finding(
                    "INVALID_WAVE_REFERENCE",
                    "ERROR",
                    f"Crate '{name}' references undeclared wave {wave!r}",
                )
            )
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            findings.append(
                Finding(
                    "SCHEMA_ERROR",
                    "ERROR",
                    f"Crate '{name}' must have a list of string 'dependencies'",
                )
            )
            continue
        crates_by_name[name] = entry

    # Dependency existence, self-dependency, and strict wave layering (dep.wave < crate.wave).
    in_degree: dict[str, int] = {name: 0 for name in crates_by_name}
    dependents: dict[str, list[str]] = defaultdict(list)

    for name, crate in crates_by_name.items():
        crate_wave = crate.get("wave")
        seen_deps: set[str] = set()
        for dep in crate.get("dependencies", []):
            if dep in seen_deps:
                findings.append(
                    Finding(
                        "DUPLICATE_DEPENDENCY",
                        "ERROR",
                        f"Crate '{name}' declares duplicate dependency '{dep}'",
                    )
                )
                continue
            seen_deps.add(dep)

            if dep == name:
                findings.append(
                    Finding(
                        "SELF_DEPENDENCY",
                        "ERROR",
                        f"Crate '{name}' cannot depend on itself",
                    )
                )
                continue

            if dep not in crates_by_name:
                findings.append(
                    Finding(
                        "UNKNOWN_DEPENDENCY",
                        "ERROR",
                        f"Crate '{name}' depends on unknown crate '{dep}'",
                    )
                )
                continue

            dependents[dep].append(name)
            in_degree[name] += 1

            dep_wave = crates_by_name[dep].get("wave")
            if isinstance(crate_wave, int) and isinstance(dep_wave, int):
                if not (dep_wave < crate_wave):
                    findings.append(
                        Finding(
                            "WAVE_LAYERING_VIOLATION",
                            "ERROR",
                            (
                                f"Crate '{name}' (wave {crate_wave}) depends on "
                                f"'{dep}' (wave {dep_wave}); strict layering requires dep.wave < crate.wave"
                            ),
                            details={
                                "crate": name,
                                "crate_wave": crate_wave,
                                "dependency": dep,
                                "dependency_wave": dep_wave,
                            },
                        )
                    )

    # Kahn's topological sort for cycle detection.
    queue = deque(
        sorted(
            (name for name, deg in in_degree.items() if deg == 0),
            key=lambda n: (crates_by_name[n].get("wave", -1), n),
        )
    )
    topo_order: list[str] = []
    remaining_in_degree = dict(in_degree)

    while queue:
        current = queue.popleft()
        topo_order.append(current)
        for nxt in sorted(dependents.get(current, [])):
            remaining_in_degree[nxt] -= 1
            if remaining_in_degree[nxt] == 0:
                queue.append(nxt)

    if len(topo_order) != len(crates_by_name):
        cyclic_nodes = sorted(name for name, deg in remaining_in_degree.items() if deg > 0)
        findings.append(
            Finding(
                "CYCLE_DETECTED",
                "ERROR",
                f"Dependency cycle detected involving crates: {', '.join(cyclic_nodes)}",
                details={"cyclic_crates": cyclic_nodes},
            )
        )

    # Parallel group consistency: members must share wave and have no transitive dependency.
    transitive_deps = build_transitive_deps(crates_by_name)
    groups: dict[str, list[str]] = defaultdict(list)
    for name, crate in crates_by_name.items():
        pg = crate.get("parallel_group")
        if isinstance(pg, str) and pg.strip():
            groups[pg].append(name)

    for pg, members in groups.items():
        member_waves = {crates_by_name[m].get("wave") for m in members}
        if len(member_waves) > 1:
            findings.append(
                Finding(
                    "PARALLEL_GROUP_WAVE_MISMATCH",
                    "ERROR",
                    f"Parallel group '{pg}' spans multiple waves: {sorted(member_waves)}",
                )
            )
        for i, a in enumerate(members):
            for b in members[i + 1 :]:
                if b in transitive_deps.get(a, set()) or a in transitive_deps.get(b, set()):
                    findings.append(
                        Finding(
                            "PARALLEL_GROUP_DEPENDENCY_CONFLICT",
                            "ERROR",
                            f"Parallel group '{pg}' contains dependent crates '{a}' and '{b}'",
                        )
                    )

    # Validate wave max_safe_concurrency bounds.
    crates_per_wave: dict[int, int] = defaultdict(int)
    for crate in crates_by_name.values():
        w = crate.get("wave")
        if isinstance(w, int):
            crates_per_wave[w] += 1
    for wid, wave_entry in waves_by_id.items():
        cap = wave_entry.get("max_safe_concurrency")
        if not isinstance(cap, int) or cap < 1:
            findings.append(
                Finding(
                    "INVALID_WAVE_CONCURRENCY_CAP",
                    "ERROR",
                    f"Wave {wid} must declare integer max_safe_concurrency >= 1",
                )
            )
        elif cap > crates_per_wave.get(wid, 0):
            findings.append(
                Finding(
                    "INVALID_WAVE_CONCURRENCY_CAP",
                    "ERROR",
                    f"Wave {wid} max_safe_concurrency ({cap}) exceeds crate count ({crates_per_wave.get(wid, 0)})",
                )
            )

    # Validate mutex_domains.json completeness.
    declared_levels = {
        lvl.get("level")
        for lvl in mutex_cfg.get("levels", [])
        if isinstance(lvl, dict) and isinstance(lvl.get("level"), str)
    }
    for req_level in REQUIRED_MUTEX_LEVELS:
        if req_level not in declared_levels:
            findings.append(
                Finding(
                    "MISSING_MUTEX_LEVEL",
                    "ERROR",
                    f"mutex_domains.json missing required level '{req_level}'",
                )
            )

    # L1 coverage: every crate in wave_dag.json must have an L1 domain.
    l1_domains = mutex_cfg.get("l1_crate_public_trait_domains")
    if not isinstance(l1_domains, list) or not l1_domains:
        findings.append(
            Finding(
                "MISSING_L1_DOMAINS",
                "ERROR",
                "mutex_domains.json must declare non-empty 'l1_crate_public_trait_domains'",
            )
        )
    else:
        l1_crates: set[str] = set()
        for dom in l1_domains:
            if not isinstance(dom, dict):
                findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Invalid L1 domain: {dom!r}"))
                continue
            cname = dom.get("crate")
            patterns = dom.get("path_patterns")
            if not isinstance(cname, str) or cname not in crates_by_name:
                findings.append(
                    Finding(
                        "UNKNOWN_MUTEX_CRATE",
                        "ERROR",
                        f"L1 domain '{dom.get('id')}' references unknown crate '{cname}'",
                    )
                )
                continue
            if not isinstance(patterns, list) or not patterns:
                findings.append(
                    Finding(
                        "EMPTY_MUTEX_PATTERNS",
                        "ERROR",
                        f"L1 domain '{dom.get('id')}' must define non-empty path_patterns",
                    )
                )
            l1_crates.add(cname)

        for missing_crate in sorted(set(crates_by_name) - l1_crates):
            findings.append(
                Finding(
                    "UNCOVERED_L1_CRATE",
                    "ERROR",
                    f"Crate '{missing_crate}' has no L1_CRATE_PUBLIC_TRAIT domain in mutex_domains.json",
                )
            )

    # L2 coverage: required global shared files and immutable governance record.
    l2_domains = mutex_cfg.get("l2_global_shared_file_domains")
    if not isinstance(l2_domains, list) or not l2_domains:
        findings.append(
            Finding(
                "MISSING_L2_DOMAINS",
                "ERROR",
                "mutex_domains.json must declare non-empty 'l2_global_shared_file_domains'",
            )
        )
    else:
        all_l2_patterns: list[str] = []
        immutable_covered = False
        for dom in l2_domains:
            if not isinstance(dom, dict):
                findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Invalid L2 domain: {dom!r}"))
                continue
            patterns = dom.get("path_patterns")
            if not isinstance(patterns, list) or not patterns:
                findings.append(
                    Finding(
                        "EMPTY_MUTEX_PATTERNS",
                        "ERROR",
                        f"L2 domain '{dom.get('id')}' must define non-empty path_patterns",
                    )
                )
                continue
            all_l2_patterns.extend(p for p in patterns if isinstance(p, str))
            if dom.get("read_only") is True and any(
                path_matches_pattern(
                    "AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md", p
                )
                for p in patterns
                if isinstance(p, str)
            ):
                immutable_covered = True

        for req_pat in REQUIRED_GLOBAL_PATTERNS:
            probe = req_pat[:-3] + "/ci.yml" if req_pat.endswith("/**") else req_pat
            if not any(path_matches_pattern(probe, p) for p in all_l2_patterns):
                findings.append(
                    Finding(
                        "MISSING_L2_GLOBAL_LOCK",
                        "ERROR",
                        f"Required shared file/path '{req_pat}' is not protected by any L2 domain",
                    )
                )
        if not immutable_covered:
            findings.append(
                Finding(
                    "MISSING_IMMUTABLE_GOVERNANCE_LOCK",
                    "ERROR",
                    "DEC-RD-2026-11-20-001.md must be covered by a read_only=true L2 domain",
                )
            )

    # L3 coverage: required cross-cutting invariants and valid affected_crates.
    l3_domains = mutex_cfg.get("l3_cross_cutting_invariant_domains")
    if not isinstance(l3_domains, list) or not l3_domains:
        findings.append(
            Finding(
                "MISSING_L3_DOMAINS",
                "ERROR",
                "mutex_domains.json must declare non-empty 'l3_cross_cutting_invariant_domains'",
            )
        )
    else:
        declared_invs: set[str] = set()
        for dom in l3_domains:
            if not isinstance(dom, dict):
                findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Invalid L3 domain: {dom!r}"))
                continue
            inv_id = dom.get("id")
            if not isinstance(inv_id, str) or not inv_id.strip():
                findings.append(Finding("SCHEMA_ERROR", "ERROR", f"L3 domain missing id: {dom!r}"))
                continue
            declared_invs.add(inv_id)
            affected = dom.get("affected_crates")
            if not isinstance(affected, list) or not affected:
                findings.append(
                    Finding(
                        "EMPTY_INVARIANT_CRATES",
                        "ERROR",
                        f"L3 invariant '{inv_id}' must declare non-empty affected_crates",
                    )
                )
                continue
            for ac in affected:
                if ac not in crates_by_name:
                    findings.append(
                        Finding(
                            "UNKNOWN_MUTEX_CRATE",
                            "ERROR",
                            f"L3 invariant '{inv_id}' references unknown crate '{ac}'",
                        )
                    )
        for req_inv in REQUIRED_INVARIANTS:
            if req_inv not in declared_invs:
                findings.append(
                    Finding(
                        "MISSING_REQUIRED_INVARIANT",
                        "ERROR",
                        f"mutex_domains.json missing required cross-cutting invariant '{req_inv}'",
                    )
                )

    return findings, topo_order


def check_concurrency_plan(
    dag_cfg: dict[str, Any],
    mutex_cfg: dict[str, Any],
    plan: Any,
) -> list[Finding]:
    """Fail-closed concurrency admission check for a proposed batch of concurrent tasks."""
    dag_findings, _ = validate_dag_and_mutex(dag_cfg, mutex_cfg)
    if dag_findings:
        return dag_findings

    if isinstance(plan, list):
        frozen_waves: set[int] = set()
        frozen_crates: set[str] = set()
        tasks = plan
    elif isinstance(plan, dict):
        raw_fw = plan.get("frozen_waves", [])
        raw_fc = plan.get("frozen_crates", [])
        tasks = plan.get("tasks")
        if not isinstance(raw_fw, list) or not all(isinstance(w, int) for w in raw_fw):
            return [Finding("SCHEMA_ERROR", "ERROR", "'frozen_waves' must be a list of integers")]
        if not isinstance(raw_fc, list) or not all(isinstance(c, str) for c in raw_fc):
            return [Finding("SCHEMA_ERROR", "ERROR", "'frozen_crates' must be a list of crate names")]
        frozen_waves = set(raw_fw)
        frozen_crates = set(raw_fc)
    else:
        return [Finding("SCHEMA_ERROR", "ERROR", "Concurrency plan must be a JSON object or task list")]

    if not isinstance(tasks, list) or not tasks:
        return [Finding("SCHEMA_ERROR", "ERROR", "Concurrency plan must contain a non-empty 'tasks' list")]

    crates_by_name = {c["name"]: c for c in dag_cfg["crates"]}
    waves_by_id = {w["wave"]: w for w in dag_cfg["waves"]}
    transitive_deps = build_transitive_deps(crates_by_name)
    invariant_aliases = build_invariant_alias_map(mutex_cfg)
    l1_by_crate = {d["crate"]: d for d in mutex_cfg["l1_crate_public_trait_domains"]}
    l2_domains = mutex_cfg["l2_global_shared_file_domains"]

    findings: list[Finding] = []
    normalized_tasks: list[dict[str, Any]] = []
    seen_task_ids: set[str] = set()

    for idx, raw_task in enumerate(tasks):
        if not isinstance(raw_task, dict):
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Task at index {idx} must be a JSON object"))
            continue
        tid = raw_task.get("task_id") or raw_task.get("id")
        if not isinstance(tid, str) or not tid.strip():
            findings.append(Finding("SCHEMA_ERROR", "ERROR", f"Task at index {idx} missing 'task_id'"))
            continue
        if tid in seen_task_ids:
            findings.append(Finding("DUPLICATE_TASK_ID", "ERROR", f"Duplicate task_id '{tid}'", tasks=(tid,)))
            continue
        seen_task_ids.add(tid)

        crate_name = raw_task.get("crate")
        if not isinstance(crate_name, str) or crate_name not in crates_by_name:
            findings.append(
                Finding(
                    "UNKNOWN_TASK_CRATE",
                    "ERROR",
                    f"Task '{tid}' targets unknown crate '{crate_name}'",
                    tasks=(tid,),
                )
            )
            continue

        raw_paths = raw_task.get("paths", [])
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) for p in raw_paths):
            findings.append(
                Finding("SCHEMA_ERROR", "ERROR", f"Task '{tid}' 'paths' must be a list of strings", tasks=(tid,))
            )
            continue
        norm_paths = [normalize_rel_path(p) for p in raw_paths if normalize_rel_path(p)]

        raw_invs = raw_task.get("invariants", [])
        if not isinstance(raw_invs, list) or not all(isinstance(iv, str) for iv in raw_invs):
            findings.append(
                Finding("SCHEMA_ERROR", "ERROR", f"Task '{tid}' 'invariants' must be a list of strings", tasks=(tid,))
            )
            continue

        canonical_invs: set[str] = set()
        for inv in raw_invs:
            mapped = invariant_aliases.get(inv.strip().lower())
            if mapped is None:
                findings.append(
                    Finding(
                        "UNKNOWN_INVARIANT_TAG",
                        "ERROR",
                        f"Task '{tid}' declares unknown invariant tag '{inv}'",
                        tasks=(tid,),
                    )
                )
            else:
                canonical_invs.add(mapped)

        # Check unfrozen dependencies for this task's crate.
        crate_meta = crates_by_name[crate_name]
        unfrozen: list[str] = []
        for dep in crate_meta["dependencies"]:
            dep_wave = crates_by_name[dep]["wave"]
            if dep not in frozen_crates and dep_wave not in frozen_waves:
                unfrozen.append(f"{dep} (wave {dep_wave})")
        if unfrozen:
            findings.append(
                Finding(
                    "UNFROZEN_DEPENDENCY",
                    "ERROR",
                    f"Task '{tid}' on crate '{crate_name}' has unfrozen dependencies: {', '.join(unfrozen)}",
                    tasks=(tid,),
                    details={"crate": crate_name, "unfrozen_dependencies": unfrozen},
                )
            )

        # Determine matched L1, L2 domains and check immutable L2 read_only paths.
        l1_dom = l1_by_crate[crate_name]
        touches_public_trait = bool(raw_task.get("touches_public_trait", False)) or any(
            path_matches_pattern(p, pat)
            for p in norm_paths
            for pat in l1_dom["path_patterns"]
        )

        # Also check if a task writes directly into another crate's L1 public trait paths.
        touched_l1_crates: set[str] = set()
        if touches_public_trait:
            touched_l1_crates.add(crate_name)
        for other_crate, other_l1 in l1_by_crate.items():
            if any(
                path_matches_pattern(p, pat)
                for p in norm_paths
                for pat in other_l1["path_patterns"]
            ):
                touched_l1_crates.add(other_crate)

        matched_l2: set[str] = set()
        for dom in l2_domains:
            matched_paths = [
                p for p in norm_paths if any(path_matches_pattern(p, pat) for pat in dom["path_patterns"])
            ]
            if matched_paths:
                if dom.get("read_only") is True or dom.get("max_writers", 1) == 0:
                    findings.append(
                        Finding(
                            "IMMUTABLE_PATH_VIOLATION",
                            "ERROR",
                            (
                                f"Task '{tid}' attempts to modify immutable governance path(s): "
                                f"{', '.join(matched_paths)}"
                            ),
                            tasks=(tid,),
                            domain=dom["id"],
                            details={"paths": matched_paths},
                        )
                    )
                else:
                    matched_l2.add(dom["id"])

        normalized_tasks.append(
            {
                "task_id": tid,
                "crate": crate_name,
                "wave": crate_meta["wave"],
                "paths": norm_paths,
                "invariants": canonical_invs,
                "touched_l1_crates": touched_l1_crates,
                "matched_l2": matched_l2,
            }
        )

    # Pairwise conflict detection.
    for i, task_a in enumerate(normalized_tasks):
        for task_b in normalized_tasks[i + 1 :]:
            pair = (task_a["task_id"], task_b["task_id"])
            crate_a = task_a["crate"]
            crate_b = task_b["crate"]

            # 1. Direct or transitive crate dependency between concurrent tasks.
            if crate_b in transitive_deps[crate_a]:
                findings.append(
                    Finding(
                        "DEPENDENCY_ORDER_CONFLICT",
                        "ERROR",
                        (
                            f"Tasks '{pair[0]}' ({crate_a}) and '{pair[1]}' ({crate_b}) cannot run concurrently: "
                            f"'{crate_a}' depends on '{crate_b}'"
                        ),
                        tasks=pair,
                    )
                )
            elif crate_a in transitive_deps[crate_b]:
                findings.append(
                    Finding(
                        "DEPENDENCY_ORDER_CONFLICT",
                        "ERROR",
                        (
                            f"Tasks '{pair[0]}' ({crate_a}) and '{pair[1]}' ({crate_b}) cannot run concurrently: "
                            f"'{crate_b}' depends on '{crate_a}'"
                        ),
                        tasks=pair,
                    )
                )

            # 2. Write-path overlap.
            overlapping_pairs = [
                (pa, pb)
                for pa in task_a["paths"]
                for pb in task_b["paths"]
                if paths_overlap(pa, pb)
            ]
            if overlapping_pairs:
                formatted = ", ".join(f"{pa} <-> {pb}" for pa, pb in overlapping_pairs)
                findings.append(
                    Finding(
                        "WRITE_PATH_OVERLAP",
                        "ERROR",
                        f"Tasks '{pair[0]}' and '{pair[1]}' have overlapping write paths: {formatted}",
                        tasks=pair,
                        details={"overlaps": overlapping_pairs},
                    )
                )

            # 3. L1 Crate Public Trait Mutex conflict (same L1 domain or upstream trait mutation).
            shared_l1 = sorted(task_a["touched_l1_crates"] & task_b["touched_l1_crates"])
            for l1_crate in shared_l1:
                findings.append(
                    Finding(
                        "L1_CRATE_TRAIT_MUTEX_CONFLICT",
                        "ERROR",
                        (
                            f"Tasks '{pair[0]}' and '{pair[1]}' contend for L1 public trait write lock "
                            f"on crate '{l1_crate}'"
                        ),
                        tasks=pair,
                        domain=l1_by_crate[l1_crate]["id"],
                    )
                )

            for mutated_crate in sorted(task_a["touched_l1_crates"]):
                if mutated_crate in transitive_deps[crate_b]:
                    findings.append(
                        Finding(
                            "UPSTREAM_TRAIT_MUTATION_CONFLICT",
                            "ERROR",
                            (
                                f"Task '{pair[0]}' mutates public trait of '{mutated_crate}' while "
                                f"downstream task '{pair[1]}' runs on '{crate_b}'"
                            ),
                            tasks=pair,
                            domain=l1_by_crate[mutated_crate]["id"],
                        )
                    )
            for mutated_crate in sorted(task_b["touched_l1_crates"]):
                if mutated_crate in transitive_deps[crate_a]:
                    findings.append(
                        Finding(
                            "UPSTREAM_TRAIT_MUTATION_CONFLICT",
                            "ERROR",
                            (
                                f"Task '{pair[1]}' mutates public trait of '{mutated_crate}' while "
                                f"downstream task '{pair[0]}' runs on '{crate_a}'"
                            ),
                            tasks=pair,
                            domain=l1_by_crate[mutated_crate]["id"],
                        )
                    )

            # 4. L2 Global Shared File Single-Writer Lock conflict.
            shared_l2 = sorted(task_a["matched_l2"] & task_b["matched_l2"])
            for dom_id in shared_l2:
                findings.append(
                    Finding(
                        "L2_GLOBAL_FILE_MUTEX_CONFLICT",
                        "ERROR",
                        f"Tasks '{pair[0]}' and '{pair[1]}' contend for L2 global single-writer lock '{dom_id}'",
                        tasks=pair,
                        domain=dom_id,
                    )
                )

            # 5. L3 Cross-Cutting Invariant Single-Mainline Lock conflict.
            shared_l3 = sorted(task_a["invariants"] & task_b["invariants"])
            for inv_id in shared_l3:
                findings.append(
                    Finding(
                        "L3_INVARIANT_MUTEX_CONFLICT",
                        "ERROR",
                        (
                            f"Tasks '{pair[0]}' and '{pair[1]}' contend for L3 cross-cutting invariant "
                            f"single-mainline lock '{inv_id}'"
                        ),
                        tasks=pair,
                        domain=inv_id,
                    )
                )

    # Wave concurrency cap check (per wave).
    tasks_by_wave: dict[int, list[str]] = defaultdict(list)
    for task in normalized_tasks:
        tasks_by_wave[task["wave"]].append(task["task_id"])
    for wid, tids in tasks_by_wave.items():
        cap = waves_by_id[wid]["max_safe_concurrency"]
        if len(tids) > cap:
            findings.append(
                Finding(
                    "WAVE_CONCURRENCY_CAP_EXCEEDED",
                    "ERROR",
                    f"Wave {wid} has {len(tids)} concurrent tasks ({', '.join(tids)}), exceeding cap {cap}",
                    tasks=tuple(tids),
                    details={"wave": wid, "count": len(tids), "cap": cap},
                )
            )

    return findings


def default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def parse_args(argv: list[str]) -> argparse.Namespace:
    root = default_repo_root()
    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for AiMemoryBrain Wave DAG and concurrency mutex domains."
    )
    parser.add_argument(
        "--dag",
        type=Path,
        default=root / "autodev" / "topology" / "wave_dag.json",
        help="Path to wave_dag.json",
    )
    parser.add_argument(
        "--mutex",
        type=Path,
        default=root / "autodev" / "topology" / "mutex_domains.json",
        help="Path to mutex_domains.json",
    )
    parser.add_argument(
        "--check-dag",
        action="store_true",
        help="Validate DAG acyclicity, strict wave layering, dependencies, and mutex domain completeness.",
    )
    parser.add_argument(
        "--check-concurrency",
        type=Path,
        metavar="TASKS_JSON",
        help="Validate a proposed batch of concurrent tasks against DAG freeze state and 3-level mutex locks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser.parse_args(argv)


def emit_output(
    mode: str,
    findings: list[Finding],
    topo_order: list[str] | None,
    as_json: bool,
) -> None:
    passed = len(findings) == 0
    if as_json:
        payload: dict[str, Any] = {
            "mode": mode,
            "status": "PASS" if passed else "FAIL",
            "finding_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        if topo_order is not None:
            payload["topological_order"] = topo_order
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    if passed:
        print(f"PASS [{mode}]: 0 conflicts/errors.")
        if topo_order:
            print(f"Topological order ({len(topo_order)} units): {', '.join(topo_order)}")
        return

    print(f"FAIL [{mode}]: {len(findings)} error(s) detected:")
    for finding in findings:
        task_part = f" tasks={list(finding.tasks)}" if finding.tasks else ""
        dom_part = f" domain={finding.domain}" if finding.domain else ""
        print(f"  - [{finding.code}]{task_part}{dom_part}: {finding.message}")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if not args.check_dag and args.check_concurrency is None:
        print("ERROR: must specify --check-dag and/or --check-concurrency <tasks.json>", file=sys.stderr)
        return 2

    try:
        dag_cfg = load_json_file(args.dag)
        mutex_cfg = load_json_file(args.mutex)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    exit_code = 0

    if args.check_dag:
        dag_findings, topo_order = validate_dag_and_mutex(dag_cfg, mutex_cfg)
        emit_output("check-dag", dag_findings, topo_order if not dag_findings else None, args.json)
        if dag_findings:
            exit_code = 1

    if args.check_concurrency is not None:
        try:
            plan = load_json_file(args.check_concurrency)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        conc_findings = check_concurrency_plan(dag_cfg, mutex_cfg, plan)
        emit_output("check-concurrency", conc_findings, None, args.json)
        if conc_findings:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    sys.exit(main())

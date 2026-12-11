#!/usr/bin/env python3
"""Check workspace crate layering, dependency baselines, and development edges."""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
import tomllib
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from git_ref_read import ReadState, read_text_at_ref

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "scripts" / "ci" / "crate_layers.json"
CONFIG_REL = "scripts/ci/crate_layers.json"
BASE_REF = "origin/main"
BASE_ENV = "LCS_LAYERING_BASE_SHA"
SHALLOW_HINT = (
    "shallow clone or missing ref: set actions/checkout fetch-depth: 0, "
    f"or pass --base / {BASE_ENV} with the PR base sha"
)
FEATURE_SETS = ("default", "all-features")
DEP_SECTIONS = (
    ("normal", "dependencies"),
    ("build", "build-dependencies"),
    ("dev", "dev-dependencies"),
)


class CheckError(Exception):
    """A failure that prevents a trustworthy architecture check."""


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CheckError(f"cannot read JSON file {path}: {exc}") from exc


def run_metadata() -> dict[str, Any]:
    try:
        result = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise CheckError(f"cannot execute cargo metadata: {exc}") from exc

    if result.returncode != 0:
        raise CheckError(
            "cargo metadata failed: "
            + (result.stderr.strip() or result.stdout.strip())
        )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CheckError(f"cargo metadata returned invalid JSON: {exc}") from exc


def workspace_packages(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    member_ids = set(metadata.get("workspace_members", []))
    return [
        package
        for package in metadata.get("packages", [])
        if package.get("id") in member_ids
    ]


def package_maps(
    metadata: dict[str, Any],
    config: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    packages = workspace_packages(metadata)
    by_name = {package["name"]: package for package in packages}

    layers = config["layers"]
    layer_by_name: dict[str, str] = {}
    for layer, names in layers.items():
        for name in names:
            if name in layer_by_name:
                raise CheckError(f"package {name!r} appears in multiple layers")
            layer_by_name[name] = layer

    out_of_scope = config.get("out_of_scope", {})
    expected = set(layer_by_name) | set(out_of_scope)
    actual = set(by_name)
    if expected != actual:
        raise CheckError(
            "workspace package set differs from crate_layers.json: "
            f"missing={sorted(expected - actual)}, "
            f"unexpected={sorted(actual - expected)}"
        )
    return by_name, layer_by_name


def activated_optional_aliases(
    package: dict[str, Any],
    feature_set: str,
) -> set[str]:
    features = package.get("features", {})
    dependencies = package.get("dependencies", [])
    optional_aliases = {
        dependency.get("rename") or dependency["name"]
        for dependency in dependencies
        if dependency.get("optional", False)
    }

    if feature_set == "default":
        pending = list(features.get("default", []))
    elif feature_set == "all-features":
        pending = list(features.keys())
    else:
        raise CheckError(f"unknown feature set {feature_set!r}")

    seen_features: set[str] = set()
    active_aliases: set[str] = set()

    while pending:
        feature = pending.pop()
        if feature in seen_features:
            continue
        seen_features.add(feature)

        if feature.startswith("dep:"):
            alias = feature[4:]
            if alias not in optional_aliases:
                raise CheckError(
                    f"{package['name']}: feature references unknown optional "
                    f"dependency alias {alias!r}"
                )
            active_aliases.add(alias)
            continue

        if "/" in feature:
            left, _right = feature.split("/", 1)
            weak = left.endswith("?")
            alias = left[:-1] if weak else left
            if alias in optional_aliases and not weak:
                active_aliases.add(alias)
            continue

        if feature in features:
            pending.extend(features[feature])
            continue

        if feature in optional_aliases:
            # Cargo's implicit optional-dependency feature activates the dep.
            active_aliases.add(feature)

    return active_aliases


def dependency_edges(
    packages: dict[str, dict[str, Any]],
    *,
    kind: str,
    feature_set: str | None = None,
) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []

    for source_name, package in packages.items():
        active_optional: set[str] = set()
        if feature_set is not None:
            active_optional = activated_optional_aliases(package, feature_set)

        for dependency in package.get("dependencies", []):
            dependency_kind = dependency.get("kind")
            normalized_kind = "normal" if dependency_kind is None else dependency_kind
            if normalized_kind != kind:
                continue

            target_name = dependency["name"]
            if target_name not in packages:
                continue

            optional = bool(dependency.get("optional", False))
            alias = dependency.get("rename") or target_name
            if optional and feature_set is not None and alias not in active_optional:
                continue

            edges.append(
                {
                    "from": source_name,
                    "to": target_name,
                    "kind": kind,
                    "optional": optional,
                    "rename": dependency.get("rename"),
                    "target": dependency.get("target"),
                }
            )

    return sorted(
        edges,
        key=lambda edge: (
            edge["from"],
            edge["to"],
            edge["kind"],
            edge["optional"],
            edge["rename"] or "",
            edge["target"] or "",
        ),
    )


def edge_pairs(edges: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(edge["from"], edge["to"]) for edge in edges}


def baseline_pairs(items: list[dict[str, str]]) -> set[tuple[str, str]]:
    try:
        return {(item["from"], item["to"]) for item in items}
    except (KeyError, TypeError) as exc:
        raise CheckError(f"invalid edge entry in baseline: {exc}") from exc


def dev_baseline_drift(
    config: dict[str, Any],
    workspace_dev: set[tuple[str, str]],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return (missing, unexpected) dev edges between baseline and the workspace."""
    baseline = baseline_pairs(config["baseline"]["dev_edges"])
    return sorted(workspace_dev - baseline), sorted(baseline - workspace_dev)


def format_edge_names(edges: list[tuple[str, str]]) -> str:
    return ", ".join(f"{source}->{target}" for source, target in edges) or "none"


def expand_rules(config: dict[str, Any]) -> list[tuple[str, str, str]]:
    layers = config["layers"]
    pairs: list[tuple[str, str, str]] = []

    for rule in config["rules"]:
        rule_id = rule["id"]
        kind = rule["kind"]
        rule_pairs: list[tuple[str, str, str]] = []

        if kind == "layer":
            for source_layer in rule["source_layers"]:
                for target_layer in rule["target_layers"]:
                    for source in layers[source_layer]:
                        for target in layers[target_layer]:
                            rule_pairs.append((source, target, rule_id))
        elif kind == "pair":
            rule_pairs.append((rule["from"], rule["to"], rule_id))
        elif kind == "adapter":
            for source_layer in rule["source_layers"]:
                for source in layers[source_layer]:
                    for target in rule["targets"]:
                        rule_pairs.append((source, target, rule_id))
        else:
            raise CheckError(f"unknown rule kind {kind!r} in {rule_id}")

        for exception in rule.get("exceptions", []):
            if not str(exception.get("reason", "")).strip():
                raise CheckError(
                    f"exception in {rule_id} must carry a reason: "
                    f"{exception.get('from')}->{exception.get('to')}"
                )
            pair = (exception["from"], exception["to"], rule_id)
            if pair not in rule_pairs:
                raise CheckError(
                    f"exception {exception['from']}->{exception['to']} in {rule_id} "
                    "is not a pair the rule would otherwise forbid; an exception "
                    "may only narrow an existing prohibition"
                )
            rule_pairs.remove(pair)

        pairs.extend(rule_pairs)

    if len(pairs) != len(set(pairs)):
        raise CheckError("forbidden rule set contains duplicate source/target/rule triples")
    return pairs


def topological_cycle_nodes(
    nodes: set[str],
    edges: list[dict[str, Any]],
) -> list[str]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    indegree = {node: 0 for node in nodes}

    for edge in edges:
        source = edge["from"]
        target = edge["to"]
        if source not in nodes or target not in nodes or target in adjacency[source]:
            continue
        adjacency[source].add(target)
        indegree[target] += 1

    queue = deque(sorted(node for node, degree in indegree.items() if degree == 0))
    visited = 0

    while queue:
        source = queue.popleft()
        visited += 1
        for target in sorted(adjacency[source]):
            indegree[target] -= 1
            if indegree[target] == 0:
                queue.append(target)

    return sorted(node for node, degree in indegree.items() if degree > 0)


def known_violation_map(config: dict[str, Any]) -> dict[tuple[str, str, str], set[str]]:
    known: dict[tuple[str, str, str], set[str]] = {}
    for item in config["baseline"].get("known_violations", []):
        key = (item["from"], item["to"], item["rule_id"])
        known[key] = set(item.get("feature_sets", []))
    return known


def compare_edges(
    current: set[tuple[str, str]],
    baseline: set[tuple[str, str]],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    unexpected = sorted(current - baseline)
    removed = sorted(baseline - current)
    return (
        [{"from": source, "to": target} for source, target in unexpected],
        [{"from": source, "to": target} for source, target in removed],
    )


def git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run a read-only git command; the caller judges the exit code."""
    return subprocess.run(
        ["git", *args],
        cwd=root,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def manifest_dependency_state(
    crate: str,
    text: str,
    workspace_names: set[str],
) -> tuple[frozenset[tuple[Any, ...]], tuple[tuple[str, ...], ...]]:
    """Normalize one manifest to comparable dependency declarations.

    The identity deliberately omits `version` and `path`: bumping a version or
    moving a path pin cannot change a layering edge or its ledger row, so
    requiring the ledger to move with it would only create noise. `optional`,
    `features`, `default-features`, `target`, `package` and `rename` all survive
    because they decide whether a workspace dep is required, optional, or
    absent from the layered graph.
    """
    try:
        document = tomllib.loads(text.removeprefix("\ufeff"))
    except tomllib.TOMLDecodeError as exc:
        raise CheckError(f"{crate}: cannot parse Cargo.toml: {exc}") from exc

    edges: set[tuple[Any, ...]] = set()
    tables: list[tuple[str, str, dict[str, Any]]] = []
    for kind, key in DEP_SECTIONS:
        tables.append((kind, "", document.get(key, {})))
        for target, entry in document.get("target", {}).items():
            tables.append((kind, target, entry.get(key, {})))

    for kind, target, dependencies in tables:
        for alias, spec in dependencies.items():
            spec = {"version": spec} if isinstance(spec, str) else spec
            package = spec.get("package", alias)
            if package not in workspace_names:
                continue
            edges.add(
                (
                    crate,
                    kind,
                    target,
                    package,
                    alias,
                    bool(spec.get("optional", False)),
                    bool(spec.get("default-features", True)),
                    tuple(sorted(spec.get("features", []))),
                )
            )

    features = tuple(
        sorted(
            (name, tuple(sorted(members)))
            for name, members in document.get("features", {}).items()
        )
    )
    return frozenset(edges), features


def evaluate_unsynced_dep_change(
    base_state: tuple[frozenset[tuple[Any, ...]], tuple[tuple[str, ...], ...]],
    head_state: tuple[frozenset[tuple[Any, ...]], tuple[tuple[str, ...], ...]],
    ledger_changed: bool,
    determinable: bool = True,
) -> str:
    """Three-state ruling: PASS, UNSYNCED, or UNDETERMINED."""
    if not determinable:
        return "UNDETERMINED"
    if base_state == head_state:
        return "PASS"
    return "PASS" if ledger_changed else "UNSYNCED"


def unsynced_dep_change(
    root: Path,
    packages: dict[str, dict[str, Any]],
    base_rev: str | None = None,
) -> dict[str, Any]:
    """Compare workspace dep declarations between merge-base and HEAD.

    Returns a status plus the per-crate diff so `main()` can print it. Nothing
    here reads the working tree: the unit of comparison is the committed diff,
    so a dirty checkout cannot vouch for a PR. `base_rev` (or BASE_ENV) pins the
    base explicitly; without it the gate falls back to `origin/main`, which a
    shallow clone does not have.

    A manifest that is *absent* at the base commit is a crate this PR adds, so
    its declarations are new by construction. A manifest that cannot be *read*
    is UNDETERMINED with a reason, never "everything was added".
    """
    ref = base_rev or os.environ.get(BASE_ENV) or BASE_REF
    result: dict[str, Any] = {
        "status": "UNDETERMINED",
        "base": "",
        "base_ref": ref,
        "ledger_changed": False,
        "changed": [],
        "reason": "",
    }

    head = git(root, "rev-parse", "HEAD")
    base = git(root, "merge-base", "HEAD", ref)
    if head.returncode or base.returncode or not base.stdout.strip():
        result["reason"] = (
            f"cannot compute merge-base of HEAD and {ref!r}: "
            f"{(base.stderr or head.stderr or '').strip()[:200]}"
        )
        return result

    base_sha = base.stdout.strip()
    result["base"] = base_sha

    ledger = git(root, "diff", "--quiet", base_sha, "HEAD", "--", CONFIG_REL)
    if ledger.returncode not in (0, 1):
        return result
    result["ledger_changed"] = ledger.returncode == 1

    if base_sha == head.stdout.strip():
        result["status"] = "PASS"
        return result

    workspace_names = set(packages)
    changed: list[dict[str, Any]] = []
    for crate, package in packages.items():
        relative = (
            Path(package["manifest_path"]).resolve().relative_to(root).as_posix()
        )
        # A manifest that cannot be read is UNDETERMINED, never "every edge was
        # added": flattening the read failure into an empty base manifest used
        # to report a whole crate's dependencies as new.
        head_read = read_text_at_ref(root, "HEAD", relative)
        if head_read.state is not ReadState.READ_OK:
            result["reason"] = (
                f"cannot read {relative} at HEAD "
                f"({head_read.state.value}): {head_read.detail}"
            )
            return result

        base_read = read_text_at_ref(root, base_sha, relative)
        if base_read.state in (
            ReadState.UNRESOLVABLE,
            ReadState.GIT_UNAVAILABLE,
        ):
            result["reason"] = (
                f"cannot read {relative} at base {base_sha[:12]} "
                f"({base_read.state.value}): {base_read.detail}"
            )
            return result

        # ABSENT is a legal answer here: the crate did not exist at the base
        # commit, so every declaration in it is new by construction.
        base_state = manifest_dependency_state(
            crate,
            base_read.text() if base_read.ok else "",
            workspace_names,
        )
        head_state = manifest_dependency_state(
            crate, head_read.text(), workspace_names
        )
        if base_state != head_state:
            changed.append(
                {
                    "crate": crate,
                    "removed": [
                        f"edge={edge[1:]!r}" for edge in base_state[0] - head_state[0]
                    ]
                    + [
                        f"feature={item!r}"
                        for item in base_state[1]
                        if item not in head_state[1]
                    ],
                    "added": [
                        f"edge={edge[1:]!r}" for edge in head_state[0] - base_state[0]
                    ]
                    + [
                        f"feature={item!r}"
                        for item in head_state[1]
                        if item not in base_state[1]
                    ],
                }
            )

    result["changed"] = changed
    if not changed:
        result["status"] = "PASS"
    else:
        result["status"] = "PASS" if result["ledger_changed"] else "UNSYNCED"
    return result


def _self_test_unsynced_dep_change() -> None:
    workspace = {"memory-compiler", "memory-storage-sqlite", "memory-policy"}
    base_manifest = """
[package]
name = "memory-compiler"
version = "0.1.0"

[dependencies]
memory-storage-sqlite = { version = "0.1.0", optional = true }

[features]
sqlite = ["dep:memory-storage-sqlite"]
"""
    version_bump = base_manifest.replace('version = "0.1.0", optional', 'version = "9.9.9", optional')
    external_only = base_manifest + '\n[dependencies.serde]\nversion = "1.0"\n'
    added_workspace = base_manifest.replace(
        "[features]",
        '[dependencies.memory-policy]\nversion = "0.1.0"\n\n[features]',
    )
    moved_feature = base_manifest.replace(
        'sqlite = ["dep:memory-storage-sqlite"]', 'sqlite = []'
    )

    base = manifest_dependency_state("memory-compiler", base_manifest, workspace)
    if base != manifest_dependency_state("memory-compiler", version_bump, workspace):
        raise CheckError("self-test failed: a version bump changed the edge identity")
    if base != manifest_dependency_state("memory-compiler", external_only, workspace):
        raise CheckError("self-test failed: an external dep entered the workspace edge set")
    if base == manifest_dependency_state("memory-compiler", added_workspace, workspace):
        raise CheckError("self-test failed: a new workspace edge was not detected")
    if base == manifest_dependency_state("memory-compiler", moved_feature, workspace):
        raise CheckError(
            "self-test failed: feature ownership of an optional dep was not compared"
        )

    added = manifest_dependency_state("memory-compiler", added_workspace, workspace)
    if evaluate_unsynced_dep_change(base, added, ledger_changed=False) != "UNSYNCED":
        raise CheckError(
            "self-test failed: a workspace edge change without a ledger edit must be UNSYNCED"
        )
    if evaluate_unsynced_dep_change(base, added, ledger_changed=True) != "PASS":
        raise CheckError(
            "self-test failed: a workspace edge change with a ledger edit must pass this gate"
        )
    if evaluate_unsynced_dep_change(base, base, ledger_changed=False) != "PASS":
        raise CheckError("self-test failed: unchanged declarations must pass")
    if (
        evaluate_unsynced_dep_change(
            base, added, ledger_changed=False, determinable=False
        )
        != "UNDETERMINED"
    ):
        raise CheckError(
            "self-test failed: an undeterminable git state must not read as PASS"
        )
    if "fetch-depth: 0" not in SHALLOW_HINT:
        raise CheckError(
            "self-test failed: the UNDETERMINED hint must name the fetch-depth fix"
        )


def self_test(config: dict[str, Any]) -> int:
    # Pure, offline, git-free: it must run even when the live workspace has
    # already drifted, otherwise a broken gate hides its own regressions.
    _self_test_unsynced_dep_change()

    rules = expand_rules(config)
    if len(rules) != 79:
        raise CheckError(f"self-test expected 79 forbidden pairs, got {len(rules)}")

    rule_map = {(source, target): rule_id for source, target, rule_id in rules}

    # V3 `#2180` ruling: exactly one L3 -> L4 edge is permitted, and only that one.
    permitted = ("agent-integration", "memory-runtime")
    if permitted in rule_map:
        raise CheckError(
            "self-test failed: the V3 ruling permits agent-integration -> "
            "memory-runtime, so DEP-UP-04 must not forbid it"
        )
    l3 = config["layers"]["L3"]
    l4 = config["layers"]["L4"]
    for source in l3:
        for target in l4:
            if (source, target) == permitted:
                continue
            if rule_map.get((source, target)) != "DEP-UP-04":
                raise CheckError(
                    "self-test failed: the DEP-UP-04 narrowing must cover exactly "
                    f"one edge; {source} -> {target} must stay forbidden"
                )
    narrowing = [
        exception
        for rule in config["rules"]
        if rule["id"] == "DEP-UP-04"
        for exception in rule.get("exceptions", [])
    ]
    if len(narrowing) != 1:
        raise CheckError(
            "self-test failed: DEP-UP-04 must carry exactly one exception, "
            f"got {len(narrowing)}"
        )

    # An exception may only narrow a prohibition the rule actually generates.
    widened = copy.deepcopy(config)
    for rule in widened["rules"]:
        if rule["id"] == "DEP-UP-04":
            rule["exceptions"] = [
                {
                    "from": "agent-integration",
                    "to": "memory-domain",
                    "reason": "self-test: DEP-UP-04 does not forbid L3 -> L0",
                }
            ]
    try:
        expand_rules(widened)
    except CheckError:
        pass
    else:
        raise CheckError(
            "self-test failed: an exception outside the rule's own pairs must be "
            "rejected instead of silently widening the rule"
        )

    if rule_map.get(("memory-domain", "brain-cli")) != "DEP-UP-01":
        raise CheckError(
            "self-test failed: L0 -> L4 forbidden direction must be DEP-UP-01"
        )
    if ("brain-cli", "memory-domain") in rule_map:
        raise CheckError(
            "self-test failed: L4 -> L0 reverse direction must remain legal"
        )
    if rule_map.get(("memory-storage", "memory-compiler")) != "DEP-UP-02":
        raise CheckError(
            "self-test failed: L1 -> L4 forbidden direction must be DEP-UP-02"
        )
    if rule_map.get(("memory-storage", "memory-storage-sqlite")) != "DEP-PORT-01":
        raise CheckError(
            "self-test failed: storage port rule must be DEP-PORT-01"
        )
    if rule_map.get(
        ("memory-compiler", "memory-event-store-sqlite")
    ) != "DEP-ADAPTER-02":
        raise CheckError(
            "self-test failed: RT-19 compiler adapter prohibition must be DEP-ADAPTER-02"
        )

    fixture_nodes = {"a", "b", "c"}
    acyclic = [
        {"from": "a", "to": "b"},
        {"from": "b", "to": "c"},
    ]
    cyclic = acyclic + [{"from": "c", "to": "a"}]
    if topological_cycle_nodes(fixture_nodes, acyclic):
        raise CheckError("self-test failed: acyclic graph reported a cycle")
    if not topological_cycle_nodes(fixture_nodes, cyclic):
        raise CheckError("self-test failed: cyclic graph was not detected")

    metadata = run_metadata()
    packages, _ = package_maps(metadata, config)
    workspace_dev = edge_pairs(dependency_edges(packages, kind="dev"))

    missing_dev, unexpected_dev = dev_baseline_drift(config, workspace_dev)
    if missing_dev or unexpected_dev:
        raise CheckError(
            "self-test failed: DEV_AUDIT baseline must mirror the workspace dev "
            f"edges; missing={format_edge_names(missing_dev)}; "
            f"unexpected={format_edge_names(unexpected_dev)}"
        )

    dropped_edge = sorted(workspace_dev)[0]
    dropped = copy.deepcopy(config)
    dropped["baseline"]["dev_edges"] = [
        item
        for item in dropped["baseline"]["dev_edges"]
        if (item["from"], item["to"]) != dropped_edge
    ]
    missing_dev, unexpected_dev = dev_baseline_drift(dropped, workspace_dev)
    if missing_dev != [dropped_edge] or unexpected_dev:
        raise CheckError(
            "self-test failed: a dev baseline missing "
            f"{dropped_edge[0]}->{dropped_edge[1]} must be reported as "
            f"missing={format_edge_names(missing_dev)}, "
            f"unexpected={format_edge_names(unexpected_dev)}"
        )

    synthetic_edge = ("self-test-synthetic", "self-test-synthetic")
    padded = copy.deepcopy(config)
    padded["baseline"]["dev_edges"].append(
        {"from": synthetic_edge[0], "to": synthetic_edge[1]}
    )
    missing_dev, unexpected_dev = dev_baseline_drift(padded, workspace_dev)
    if unexpected_dev != [synthetic_edge] or missing_dev:
        raise CheckError(
            "self-test failed: a dev baseline with an extra edge must be reported "
            f"as unexpected={format_edge_names(unexpected_dev)}, "
            f"missing={format_edge_names(missing_dev)}"
        )

    known = known_violation_map(config)
    if known:
        raise CheckError(
            "self-test failed: RT-19 ratchet must stay empty after the physical removal"
        )

    print(
        "SELF_TEST PASS (79 forbidden pairs; "
        "DEP-UP-01 direction; reverse L4->L0 allowed; "
        "DEP-UP-02 direction; DEP-PORT-01; DEP-ADAPTER-02; "
        "DEP-UP-04 narrowed to the single V3 edge agent-integration->memory-runtime; "
        "RT-19 ratchet empty; "
        "cycle detection; "
        f"{len(workspace_dev)}-edge workspace DEV_AUDIT baseline derived from cargo metadata; "
        "UNSYNCED_DEP_CHANGE three-state wiring)"
    )
    return 0


def build_report(
    *,
    mode: str,
    packages: dict[str, dict[str, Any]],
    layer_by_name: dict[str, str],
    normal_declared: list[dict[str, Any]],
    optional_declared: list[dict[str, Any]],
    dev_edges: list[dict[str, Any]],
    build_edges: list[dict[str, Any]],
    active_edges: dict[str, list[dict[str, Any]]],
    violations: list[dict[str, str]],
    cycles: dict[str, list[str]],
    unexpected_normal: list[dict[str, str]],
    removed_normal: list[dict[str, str]],
    unexpected_optional: list[dict[str, str]],
    removed_optional: list[dict[str, str]],
    unexpected_dev: list[dict[str, str]],
    removed_dev: list[dict[str, str]],
    unsynced: dict[str, Any],
) -> dict[str, Any]:
    return {
        "status": "FAIL" if (
            violations
            or any(cycles.values())
            or unexpected_normal
            or removed_normal
            or unexpected_optional
            or removed_optional
            or unexpected_dev
            or removed_dev
            or unsynced["status"] != "PASS"
        ) else "PASS",
        "mode": mode,
        "workspace_packages": sorted(packages),
        "layer_by_package": dict(sorted(layer_by_name.items())),
        "declared_normal_edges": normal_declared,
        "declared_optional_edges": optional_declared,
        "dev_edge_scope": "all_workspace_packages_including_out_of_scope",
        "current_dev_edges": [
            {"from": edge["from"], "to": edge["to"]}
            for edge in dev_edges
        ],
        "build_edges": build_edges,
        "active_edges_by_feature_set": active_edges,
        "violations": violations,
        "cycles": cycles,
        "unexpected_normal_edges": unexpected_normal,
        "removed_normal_edges": removed_normal,
        "unexpected_optional_edges": unexpected_optional,
        "removed_optional_edges": removed_optional,
        "unexpected_dev_edges": unexpected_dev,
        "removed_dev_edges": removed_dev,
        "unsynced_dep_change": unsynced,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("hard", "ratchet"), default="ratchet")
    parser.add_argument("--metadata", type=Path)
    parser.add_argument(
        "--base",
        help=(
            "git rev the dependency declarations are compared against; "
            f"defaults to ${BASE_ENV}, then {BASE_REF}"
        ),
    )
    parser.add_argument("--report", type=Path)
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        config = load_json(CONFIG_PATH)
        rules = expand_rules(config)

        if args.list_rules:
            for source, target, rule_id in sorted(rules):
                print(f"{source} -> {target} [{rule_id}]")
            print(f"TOTAL_FORBIDDEN_PAIRS={len(rules)}")
            return 0

        if args.self_test:
            return self_test(config)

        metadata = load_json(args.metadata) if args.metadata else run_metadata()
        packages, layer_by_name = package_maps(metadata, config)
        baseline = config["baseline"]
        unsynced = unsynced_dep_change(ROOT, packages, args.base)

        normal_declared = dependency_edges(packages, kind="normal")
        optional_declared = [
            edge for edge in normal_declared if edge["optional"]
        ]
        required_declared = [
            edge for edge in normal_declared if not edge["optional"]
        ]
        dev_edges = dependency_edges(packages, kind="dev")
        build_edges = dependency_edges(packages, kind="build")

        current_required = edge_pairs(required_declared)
        current_optional = edge_pairs(optional_declared)
        current_dev = edge_pairs(dev_edges)

        unexpected_normal, removed_normal = compare_edges(
            current_required,
            baseline_pairs(baseline["declared_normal_edges"]),
        )
        unexpected_optional, removed_optional = compare_edges(
            current_optional,
            baseline_pairs(baseline["declared_optional_edges"]),
        )
        unexpected_dev, removed_dev = compare_edges(
            current_dev,
            baseline_pairs(baseline["dev_edges"]),
        )

        forbidden = {(source, target): rule_id for source, target, rule_id in rules}
        known = known_violation_map(config)
        violations: list[dict[str, str]] = []
        cycles: dict[str, list[str]] = {}
        active_edges: dict[str, list[dict[str, Any]]] = {}

        for feature_set in FEATURE_SETS:
            active_normal = dependency_edges(
                packages,
                kind="normal",
                feature_set=feature_set,
            )
            active_build = dependency_edges(
                packages,
                kind="build",
                feature_set=feature_set,
            )
            combined = active_normal + active_build
            active_edges[feature_set] = combined

            for edge in combined:
                source = edge["from"]
                target = edge["to"]
                if source in config.get("out_of_scope", {}) and target in layer_by_name:
                    violations.append(
                        {
                            "from": source,
                            "to": target,
                            "rule_id": "UNSCOPED_EDGE",
                            "feature_set": feature_set,
                        }
                    )
                    continue

                rule_id = forbidden.get((source, target))
                if rule_id is None:
                    continue

                key = (source, target, rule_id)
                if args.mode == "ratchet" and feature_set in known.get(key, set()):
                    continue

                violations.append(
                    {
                        "from": source,
                        "to": target,
                        "rule_id": rule_id,
                        "feature_set": feature_set,
                    }
                )

            cycles[feature_set] = topological_cycle_nodes(
                set(layer_by_name),
                combined,
            )

        baseline_drift = bool(
            unexpected_normal
            or removed_normal
            or unexpected_optional
            or removed_optional
            or unexpected_dev
            or removed_dev
        )
        if args.mode == "hard":
            baseline_drift = False

        report = build_report(
            mode=args.mode,
            packages=packages,
            layer_by_name=layer_by_name,
            normal_declared=normal_declared,
            optional_declared=optional_declared,
            dev_edges=dev_edges,
            build_edges=build_edges,
            active_edges=active_edges,
            violations=violations,
            cycles=cycles,
            unexpected_normal=unexpected_normal,
            removed_normal=removed_normal,
            unexpected_optional=unexpected_optional,
            removed_optional=removed_optional,
            unexpected_dev=unexpected_dev,
            removed_dev=removed_dev,
            unsynced=unsynced,
        )

        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
                newline="\n",
            )

        print(f"MODE: {args.mode}")
        print(f"WORKSPACE_PACKAGES: {len(packages)}")
        print(f"DECLARED_NORMAL_EDGES: {len(required_declared)}")
        print(f"DECLARED_OPTIONAL_EDGES: {len(optional_declared)}")
        print(f"BUILD_EDGES: {len(build_edges)}")
        print(f"FORBIDDEN_RULE_PAIRS: {len(rules)}")

        print("[UNSYNCED_DEP_CHANGE]")
        if unsynced["status"] == "UNDETERMINED":
            print(
                "[UNSYNCED_DEP_CHANGE] ERROR: unable to determine dependency "
                f"synchronization state (base ref {unsynced['base_ref']!r})."
            )
            if unsynced.get("reason"):
                print(f"[UNSYNCED_DEP_CHANGE] REASON: {unsynced['reason']}")
            print(f"[UNSYNCED_DEP_CHANGE] HINT: {SHALLOW_HINT}")
        elif unsynced["status"] == "UNSYNCED":
            print(
                "[UNSYNCED_DEP_CHANGE] FAIL: workspace dependency declarations "
                f"changed but {CONFIG_REL} was not modified."
            )
            for entry in unsynced["changed"]:
                for line in entry["removed"]:
                    print(
                        f"[UNSYNCED_DEP_CHANGE] REMOVED: crate={entry['crate']} {line}"
                    )
                for line in entry["added"]:
                    print(
                        f"[UNSYNCED_DEP_CHANGE] ADDED: crate={entry['crate']} {line}"
                    )
            print(f"[UNSYNCED_DEP_CHANGE] REQUIRED: update {CONFIG_REL} in the same diff.")
        elif unsynced["changed"]:
            print(
                "[UNSYNCED_DEP_CHANGE] OK: workspace dependency declarations changed "
                f"and {CONFIG_REL} was modified."
            )
        else:
            print(
                "[UNSYNCED_DEP_CHANGE] OK: no workspace dependency edge or feature "
                "ownership changes; external dependency changes are out of scope."
            )

        print("[DEV_AUDIT]")
        print("DEV_EDGE_SCOPE: all workspace packages, including out_of_scope")
        print(f"DEV_EDGES: {len(dev_edges)}")
        for edge in dev_edges:
            print(f"{edge['from']} -> {edge['to']} [DEV-EDGE]")

        print("[DEV_BASELINE]")
        print(f"BASELINE_DEV_EDGES: {len(baseline['dev_edges'])}")
        print(f"CURRENT_DEV_EDGES: {len(current_dev)}")
        print(f"UNEXPECTED_DEV_EDGES: {len(unexpected_dev)}")
        for edge in unexpected_dev:
            print(f"+ {edge['from']} -> {edge['to']}")
        print(f"REMOVED_DEV_EDGES: {len(removed_dev)}")
        for edge in removed_dev:
            print(f"- {edge['from']} -> {edge['to']}")

        print("[VIOLATIONS]")
        for violation in sorted(
            violations,
            key=lambda item: (
                item["from"],
                item["to"],
                item["rule_id"],
                item["feature_set"],
            ),
        ):
            print(
                f"{violation['from']} -> {violation['to']} "
                f"[{violation['rule_id']}] {violation['feature_set']}"
            )

        print("[CYCLES]")
        for feature_set, nodes in cycles.items():
            print(f"{feature_set}: {', '.join(nodes) if nodes else 'none'}")

        if baseline_drift:
            print("[BASELINE_DRIFT]")
            for label, items in (
                ("UNEXPECTED_NORMAL_EDGES", unexpected_normal),
                ("REMOVED_NORMAL_EDGES", removed_normal),
                ("UNEXPECTED_OPTIONAL_EDGES", unexpected_optional),
                ("REMOVED_OPTIONAL_EDGES", removed_optional),
            ):
                if items:
                    print(label)
                    for edge in items:
                        print(f"  {edge['from']} -> {edge['to']}")

        failed = bool(
            violations
            or any(cycles.values())
            or baseline_drift
            or unsynced["status"] != "PASS"
        )
        print("RESULT: FAIL" if failed else "RESULT: PASS")
        return 1 if failed else 0

    except CheckError as exc:
        print(f"CHECK_ERROR: {exc}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, ValueError) as exc:
        print(f"CHECK_ERROR: invalid configuration or metadata: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

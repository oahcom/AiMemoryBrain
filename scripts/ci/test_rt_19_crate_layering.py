"""RT-19: removal proof plus strict ratchet over memory-compiler's banned edges.

Two halves, both required by the gate:

* Removal proof. ``rusqlite`` must not be declared in any dependency table,
  must not be referenced by any compiler source, and must not appear in the
  default-feature graph; ``default`` must stay empty so ``sqlite`` is never a
  production default.
* Ratchet. Owner ruling Q2=B: the two live bans are a finite, registered
  removal baseline. CI compares the PR head baseline with the base branch
  baseline and enforces ``head subset-of base``: a new ban, an expanded
  baseline, or a baseline edit that hides a new edge fails. Once the baseline
  is empty this becomes a hard gate: any banned edge reappears red immediately.

Nothing here claims RT-19 passed gate acceptance; that needs a recorded run.
"""

import json
import os
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))

import check_crate_layering as layering  # noqa: E402
from git_ref_read import ReadState, RefFile, read_text_at_ref  # noqa: E402

BASELINE_PATH = ROOT / "scripts" / "ci" / "rt19_pending_removal.json"
BASELINE_REL = "scripts/ci/rt19_pending_removal.json"
MANIFEST_REL = "crates/memory-compiler/Cargo.toml"
PACKAGE = "memory-compiler"
# Direct dependencies the V3 matrix bans regardless of feature activation.
# ``optional = true`` gates feature activation, not the architecture edge.
V3_BANNED_TARGETS = ("rusqlite", "memory-event-store-sqlite")


def base_ref():
    """The commit the ratchet compares against: env pin, then origin/main."""
    return (
        os.environ.get("RT19_BASE_SHA")
        or os.environ.get("GITHUB_BASE_SHA")
        or "origin/main"
    )


def not_runnable(probe, what):
    """The gate never got to compare anything; say what and why."""
    return (
        f"NOT_RUNNABLE: cannot read {what} at base ref {probe.ref!r} "
        f"({probe.state.value}): {probe.detail}. This is not a content "
        "failure; the base commit was never available to compare against. "
        "Set RT19_BASE_SHA to the pull request's base sha (or check out with "
        "fetch-depth: 0) and re-run."
    )


def load_baseline(text):
    """Return the registered {(from, to)} set from baseline JSON text."""
    data = json.loads(text)
    return {(edge["from"], edge["to"]) for edge in data["edges"]}


def ratchet_errors(actual, baseline, base_baseline):
    """Return the reasons this candidate must fail; empty means admissible."""
    errors = []
    missing = sorted(actual - baseline)
    if missing:
        errors.append(f"unregistered banned edges: {missing}")
    stale = sorted(baseline - actual)
    if stale:
        errors.append(f"registered edges no longer exist: {stale}")
    expanded = sorted(baseline - base_baseline)
    if expanded:
        errors.append(f"baseline expanded over the base branch: {expanded}")
    return errors


def compile_tree(feature_flag=None):
    args = ["cargo", "tree", "-p", PACKAGE, "--depth", "1", "--charset", "ascii"]
    if feature_flag:
        args.append(feature_flag)
    result = subprocess.run(
        args,
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise AssertionError(f"cargo tree {feature_flag} failed: {result.stderr}")
    return result.stdout


class Rt19CompilerDependencyParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Resolve the base ref before anything else. Fail closed rather than
        # silently skipping with exit code 0 when the base ref is unresolvable
        # or git is unavailable, so CI cannot misread an unexecuted ratchet as
        # green.
        cls.base_ref = base_ref()
        cls.base_probe = read_text_at_ref(ROOT, cls.base_ref, BASELINE_REL)
        if cls.base_probe.state in (
            ReadState.UNRESOLVABLE,
            ReadState.GIT_UNAVAILABLE,
        ):
            raise AssertionError(not_runnable(cls.base_probe, BASELINE_REL))

        cls.config = layering.load_json(layering.CONFIG_PATH)
        cls.metadata = layering.run_metadata()
        cls.packages, cls.layer_by_name = layering.package_maps(
            cls.metadata, cls.config
        )
        cls.forbidden = {
            (source, target): rule_id
            for source, target, rule_id in layering.expand_rules(cls.config)
        }
        cls.known = layering.known_violation_map(cls.config)
        cls.manifest = tomllib.loads(
            Path(cls.packages[PACKAGE]["manifest_path"]).read_text(encoding="utf-8")
        )
        cls.baseline = load_baseline(BASELINE_PATH.read_text(encoding="utf-8"))
        cls.all_features_tree = compile_tree("--all-features")

    def active_pairs(self, feature_set, kind):
        return layering.edge_pairs(
            layering.dependency_edges(self.packages, kind=kind, feature_set=feature_set)
        )

    def test_layer_matrix_covers_the_workspace_exactly_once(self):
        self.assertEqual(
            set(self.layer_by_name),
            set(self.packages) - set(self.config.get("out_of_scope", {})),
            "crate_layers.json layers must name every layered workspace member",
        )

    def test_every_exemption_still_reproduces(self):
        for (source, target, rule_id), feature_sets in sorted(self.known.items()):
            self.assertEqual(self.forbidden.get((source, target)), rule_id)
            for feature_set in sorted(feature_sets):
                active = self.active_pairs(feature_set, "normal") | self.active_pairs(
                    feature_set, "build"
                )
                self.assertIn(
                    (source, target),
                    active,
                    f"known_violations lists {source} -> {target} [{rule_id}] but "
                    "the edge is gone: remove the stale exemption",
                )

    def test_no_reverse_edge_outside_the_exemption_list(self):
        unexpected = []
        for feature_set in layering.FEATURE_SETS:
            for kind in ("normal", "build"):
                for source, target in self.active_pairs(feature_set, kind):
                    rule_id = self.forbidden.get((source, target))
                    if rule_id and feature_set not in self.known.get(
                        (source, target, rule_id), set()
                    ):
                        unexpected.append(f"{source} -> {target} [{rule_id}] {feature_set}")
        self.assertEqual(unexpected, [], "unexempted reverse layer edges")

    def test_compiler_declares_no_banned_dependency_or_feature(self):
        """The removal is physical: no optional entry and no `sqlite` feature."""
        self.assertEqual(
            self.manifest.get("features", {}),
            {},
            "the compiler must not carry feature switches after RT-19",
        )
        optional = {
            name
            for name, dependency in self.manifest.get("dependencies", {}).items()
            if isinstance(dependency, dict) and dependency.get("optional", False)
        }
        self.assertEqual(
            optional, set(), "the compiler must declare no optional dependency"
        )
        for name in V3_BANNED_TARGETS:
            self.assertNotIn(
                name,
                self.manifest.get("dependencies", {}),
                f"{name} must not appear in the compiler manifest at all",
            )
            self.assertNotRegex(
                self.all_features_tree,
                rf"(?m)(?:^|\s){re.escape(name)} v",
                f"{name} must not resolve into the compiler dependency tree",
            )

    def test_actual_banned_edges_equal_the_registered_baseline(self):
        declared = {
            (PACKAGE, name)
            for name in self.manifest.get("dependencies", {})
            if name in V3_BANNED_TARGETS
        }
        resolved = {
            (PACKAGE, name)
            for name in V3_BANNED_TARGETS
            if re.search(rf"(?m)(?:^|\s){re.escape(name)} v", self.all_features_tree)
        }
        self.assertEqual(
            declared, resolved, "manifest and --all-features tree disagree"
        )
        self.assertEqual(
            ratchet_errors(declared, self.baseline, self.baseline),
            [],
            "the live banned set and the registered removal baseline differ",
        )

    def test_head_baseline_is_subset_of_base_branch_baseline(self):
        ref = self.base_ref
        probe = self.base_probe

        if probe.state is ReadState.READ_OK:
            base = load_baseline(probe.text())
        elif probe.state is ReadState.ABSENT:
            # Bootstrap: this PR introduces the baseline file, so the base
            # commit has no registration yet. The base commit's own manifest is
            # the ground truth for which bans already existed there; if the
            # crate itself did not exist at the base commit, there were no
            # prior banned edges.
            base_manifest = read_text_at_ref(ROOT, ref, MANIFEST_REL)
            if base_manifest.state is ReadState.READ_OK:
                base = {
                    (PACKAGE, name)
                    for name in tomllib.loads(base_manifest.text()).get(
                        "dependencies", {}
                    )
                    if name in V3_BANNED_TARGETS
                }
            elif base_manifest.state is ReadState.ABSENT:
                base = set()
            else:
                self.fail(not_runnable(base_manifest, MANIFEST_REL))
        else:
            self.fail(not_runnable(probe, BASELINE_REL))

        self.assertEqual(
            ratchet_errors(self.baseline, self.baseline, base),
            [],
            f"head baseline is not a subset of {ref}: expanding the "
            "baseline to hide a new edge is not admissible",
        )

    def test_empty_baseline_turns_a_banned_edge_into_a_hard_failure(self):
        self.assertEqual(ratchet_errors({(PACKAGE, "rusqlite")}, set(), set()),
                         [f"unregistered banned edges: [('{PACKAGE}', 'rusqlite')]"])

    def test_expanding_the_baseline_fails_even_if_actual_matches_it(self):
        grown = {(PACKAGE, "rusqlite"), (PACKAGE, "some-new-ban")}
        errors = ratchet_errors(
            grown, grown, {(PACKAGE, "rusqlite")}
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("baseline expanded", errors[0])

    def test_bootstrap_absent_base_manifest_allows_empty_head_baseline(self):
        absent_baseline = RefFile(
            ReadState.ABSENT,
            detail="baseline not in base tree",
            ref="base-sha",
            path=BASELINE_REL,
        )
        absent_manifest = RefFile(
            ReadState.ABSENT,
            detail="manifest not in base tree",
            ref="base-sha",
            path=MANIFEST_REL,
        )
        with (
            mock.patch.object(self, "base_ref", "base-sha"),
            mock.patch.object(self, "base_probe", absent_baseline),
            mock.patch.object(self, "baseline", set()),
            mock.patch.object(
                sys.modules[__name__],
                "read_text_at_ref",
                return_value=absent_manifest,
            ),
        ):
            self.test_head_baseline_is_subset_of_base_branch_baseline()

    def test_bootstrap_absent_base_manifest_rejects_non_empty_head_baseline(self):
        absent_baseline = RefFile(
            ReadState.ABSENT,
            detail="baseline not in base tree",
            ref="base-sha",
            path=BASELINE_REL,
        )
        absent_manifest = RefFile(
            ReadState.ABSENT,
            detail="manifest not in base tree",
            ref="base-sha",
            path=MANIFEST_REL,
        )
        with (
            mock.patch.object(self, "base_ref", "base-sha"),
            mock.patch.object(self, "base_probe", absent_baseline),
            mock.patch.object(self, "baseline", {(PACKAGE, "rusqlite")}),
            mock.patch.object(
                sys.modules[__name__],
                "read_text_at_ref",
                return_value=absent_manifest,
            ),
        ):
            with self.assertRaises(AssertionError) as ctx:
                self.test_head_baseline_is_subset_of_base_branch_baseline()
        self.assertIn("baseline expanded", str(ctx.exception))

    def test_bootstrap_unreadable_base_manifest_fails_not_runnable(self):
        absent_baseline = RefFile(
            ReadState.ABSENT,
            detail="baseline not in base tree",
            ref="base-sha",
            path=BASELINE_REL,
        )
        for state in (ReadState.UNRESOLVABLE, ReadState.GIT_UNAVAILABLE):
            with self.subTest(state=state):
                unreadable_manifest = RefFile(
                    state,
                    detail=f"simulated {state.value}",
                    ref="base-sha",
                    path=MANIFEST_REL,
                )
                with (
                    mock.patch.object(self, "base_ref", "base-sha"),
                    mock.patch.object(self, "base_probe", absent_baseline),
                    mock.patch.object(self, "baseline", set()),
                    mock.patch.object(
                        sys.modules[__name__],
                        "read_text_at_ref",
                        return_value=unreadable_manifest,
                    ),
                ):
                    with self.assertRaises(AssertionError) as ctx:
                        self.test_head_baseline_is_subset_of_base_branch_baseline()
                self.assertIn("NOT_RUNNABLE", str(ctx.exception))

    def test_rusqlite_is_declared_in_no_dependency_table(self):
        """The removal is about the declaration, not only the resolved graph."""
        for table in ("dependencies", "dev-dependencies", "build-dependencies"):
            declared = self.manifest.get(table, {}) or {}
            self.assertNotIn("rusqlite", declared, f"{table} declares rusqlite again")
            for name, spec in declared.items():
                if not isinstance(spec, dict):
                    continue
                self.assertNotEqual(
                    spec.get("package"),
                    "rusqlite",
                    f"{table}/{name} renames its way back to rusqlite",
                )
                self.assertNotIn(
                    "rusqlite",
                    str(spec.get("path", "")),
                    f"{table}/{name} points at a rusqlite shim",
                )

    def test_no_compiler_source_references_the_rusqlite_api(self):
        offenders = []
        for path in sorted((ROOT / "crates" / PACKAGE).rglob("*.rs")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"\brusqlite\b", text):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [], "rusqlite references survive in the compiler")

    def test_default_graph_activates_neither_the_adapter_nor_rusqlite(self):
        """No feature table is only real if the default graph stays adapter-free."""
        features = self.manifest.get("features", {})
        self.assertEqual(
            features,
            {},
            "the compiler must not carry a feature table after RT-19",
        )
        self.assertNotIn(
            "default", features, "the compiler must not declare a default feature"
        )
        default_tree = compile_tree()
        for banned in V3_BANNED_TARGETS:
            self.assertNotRegex(
                default_tree,
                rf"(?m)(?:^|\s){re.escape(banned)} v",
                f"{banned} is reachable at default features: sqlite became a default",
            )


if __name__ == "__main__":
    unittest.main()

"""RT-20: workspace membership, layer ownership, no reverse edges, concurrent stress.

Both halves of the gate live here: the dependency-graph half (membership, layer
ownership, acyclicity, no reverse edges) and the concurrent stress half, which
re-derives the graph from concurrently resolved metadata and from a dense
synthetic graph and requires identical, acyclic results every time.
"""

import concurrent.futures
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))

import check_crate_layering as layering  # noqa: E402

EXPECTED_LAYERED_PACKAGES = 14
EXPECTED_LAYERS = ["L0", "L1", "L2", "L3", "L4"]


class Rt20DependencyGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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

    def active_edges(self, feature_set):
        return layering.dependency_edges(
            self.packages, kind="normal", feature_set=feature_set
        ) + layering.dependency_edges(
            self.packages, kind="build", feature_set=feature_set
        )

    def test_workspace_membership_is_pinned(self):
        members = layering.workspace_packages(self.metadata)
        self.assertEqual(
            len(members), EXPECTED_LAYERED_PACKAGES + 1, "14 crates plus brain-bench"
        )
        self.assertEqual(len(self.packages), len(members))
        self.assertEqual(
            len(set(self.packages)), len(members), "duplicate workspace member"
        )
        self.assertEqual(
            len(self.layer_by_name), EXPECTED_LAYERED_PACKAGES, "14 layered packages"
        )
        self.assertEqual(
            set(self.config.get("out_of_scope", {})), {"brain-bench"}
        )

    def test_brain_bench_concurrency_bench_is_declared_and_present(self):
        bench_root = ROOT / "benchmarks" / "brain-bench"
        bench_source = bench_root / "benches" / "concurrency.rs"
        bench_manifest = bench_root / "Cargo.toml"

        self.assertTrue(
            bench_source.is_file(),
            "brain-bench concurrency benchmark source must exist",
        )
        self.assertTrue(
            bench_manifest.is_file(),
            "brain-bench Cargo.toml must exist",
        )

        manifest_text = bench_manifest.read_text(encoding="utf-8")
        bench_sections = re.findall(
            r"(?ms)^\[\[bench\]\]\s*(.*?)(?=^\[\[|\Z)",
            manifest_text,
        )
        self.assertTrue(
            any(
                re.search(r'(?m)^name\s*=\s*"concurrency"\s*$', section)
                for section in bench_sections
            ),
            'brain-bench Cargo.toml must declare [[bench]] name = "concurrency"',
        )

        package = self.packages.get("brain-bench")
        self.assertIsNotNone(package, "brain-bench must be a workspace package")
        self.assertEqual(
            Path(package["manifest_path"]).resolve(),
            bench_manifest.resolve(),
            "brain-bench workspace package must resolve to its benchmark manifest",
        )

    def test_brain_bench_concurrency_bench_executes_successfully(self):
        bench_manifest = ROOT / "benchmarks" / "brain-bench" / "Cargo.toml"
        result = subprocess.run(
            [
                "cargo",
                "bench",
                "--locked",
                "--manifest-path",
                str(bench_manifest),
                "--bench",
                "concurrency",
                "--",
                "--quick",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        output = result.stdout + result.stderr
        self.assertEqual(
            result.returncode,
            0,
            msg=f"brain-bench concurrency benchmark failed:\n{output}",
        )
        for workload in (
            "concurrent_forget_vs_read",
            "multi_tenant_isolation",
            "wal_long_reader",
        ):
            with self.subTest(workload=workload):
                self.assertIn(workload, output)

    def test_each_member_maps_to_its_physical_crate(self):
        for name, package in sorted(self.packages.items()):
            directory = Path(package["manifest_path"]).parent
            self.assertEqual(
                directory.name,
                name,
                f"workspace member {name} is not at its own crate directory",
            )
            prefix = "benchmarks" if name in self.config.get("out_of_scope", {}) else "crates"
            self.assertEqual(
                directory.parent.name, prefix, f"{name} is outside {prefix}/"
            )

    def test_layer_order_is_contiguous_and_each_layer_owns_members(self):
        self.assertEqual(list(self.config["layers"]), EXPECTED_LAYERS)
        assigned = {}
        for layer, names in self.config["layers"].items():
            self.assertTrue(names, f"{layer} owns no crate")
            for name in names:
                self.assertNotIn(name, assigned, f"{name} is in two layers")
                assigned[name] = layer
        self.assertEqual(assigned, self.layer_by_name)

    def test_no_cross_layer_reverse_edges(self):
        unexpected = []
        for feature_set in layering.FEATURE_SETS:
            for edge in self.active_edges(feature_set):
                source, target = edge["from"], edge["to"]
                rule_id = self.forbidden.get((source, target))
                if rule_id is None:
                    continue
                if feature_set in self.known.get((source, target, rule_id), set()):
                    continue
                unexpected.append(
                    f"{source} -> {target} [{rule_id}] {feature_set}/{edge['kind']}"
                )
        self.assertEqual(unexpected, [], "reverse layer edges are not exempted")

    def test_dependency_graph_is_acyclic(self):
        nodes = set(self.layer_by_name)
        for feature_set in layering.FEATURE_SETS:
            self.assertEqual(
                layering.topological_cycle_nodes(nodes, self.active_edges(feature_set)),
                [],
                f"{feature_set} workspace dependency graph contains a cycle",
            )

    def graph_fingerprint(self, packages, feature_set):
        return tuple(
            sorted(
                layering.edge_pairs(
                    layering.dependency_edges(packages, kind="normal", feature_set=feature_set)
                )
                | layering.edge_pairs(
                    layering.dependency_edges(packages, kind="build", feature_set=feature_set)
                )
            )
        )

    def test_concurrent_metadata_resolution_matches_the_serial_baseline(self):
        """Stress half: N concurrent `cargo metadata` runs must agree exactly."""
        expected = {
            name: sorted(dependency["name"] for dependency in package.get("dependencies", []))
            for name, package in self.packages.items()
        }

        def resolve(_):
            packages, _layers = layering.package_maps(layering.run_metadata(), self.config)
            return {
                name: sorted(dependency["name"] for dependency in package.get("dependencies", []))
                for name, package in packages.items()
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(resolve, range(4)))
        for index, result in enumerate(results):
            self.assertEqual(result, expected, f"concurrent metadata run {index} diverged")

    def test_concurrent_graph_derivation_is_deterministic_and_acyclic(self):
        """Stress half: 16 derivations across 8 workers must not race the graph."""
        nodes = set(self.layer_by_name)
        expected = {
            feature_set: self.graph_fingerprint(self.packages, feature_set)
            for feature_set in layering.FEATURE_SETS
        }
        jobs = [(feature_set, repeat) for feature_set in layering.FEATURE_SETS for repeat in range(8)]

        def derive(job):
            feature_set, _repeat = job
            return (
                feature_set,
                self.graph_fingerprint(self.packages, feature_set),
                layering.topological_cycle_nodes(nodes, self.active_edges(feature_set)),
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(derive, jobs))
        self.assertEqual(len(results), len(jobs))
        for feature_set, fingerprint, cycles in results:
            self.assertEqual(fingerprint, expected[feature_set], f"{feature_set} raced")
            self.assertEqual(cycles, [], f"{feature_set} lost acyclicity under stress")

    def test_dense_synthetic_graph_stays_acyclic_and_stable_under_stress(self):
        """Cache/iteration stress on the ordering kernel itself, not on cargo."""
        width = 400
        nodes = {f"n{index}" for index in range(width)}
        edges = [
            {"from": f"n{index}", "to": f"n{target}"}
            for index in range(width)
            for target in range(index + 1, width, 13)
        ]
        self.assertGreater(len(edges), 4000, "synthetic graph is too sparse to stress")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(lambda _: layering.topological_cycle_nodes(nodes, edges), range(16))
            )
        self.assertEqual({tuple(result) for result in results}, {()}, "ordering is unstable")

        injected = edges + [{"from": f"n{width - 1}", "to": "n0"}]
        self.assertNotEqual(
            layering.topological_cycle_nodes(nodes, injected),
            [],
            "an injected cycle must be reported, not swallowed under load",
        )


if __name__ == "__main__":
    unittest.main()

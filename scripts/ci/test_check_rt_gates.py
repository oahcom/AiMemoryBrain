#!/usr/bin/env python3
"""Self-check for check_rt_gates.py's four-state gate report (AID-2026-838).

The property under test is the one the registry used to hide: a row naming a
`planned_test_path` is not evidence, and only a recorded run may be PASSED.

Each case builds a throwaway tree and drives the classifier directly, so the
cases state what the gate promises rather than what today's repository happens
to contain -- except `test_excluded_rt_scenarios_is_not_evidence`, which reads
the real registry on purpose, because the exclusion has to hold there.
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from datetime import date
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
REPO = CI_DIR.parent.parent

sys.path.insert(0, str(CI_DIR))

import check_rt_gates as gate  # noqa: E402


def fixture_registry() -> dict:
    """A schema-valid RT-01..RT-20 registry whose paths are all absent."""
    return {
        "version": 1,
        "source": "research_reports/ARCH_FREEZE_2180_2186_V3.md",
        "gates": [
            {
                "id": f"RT-{number:02d}",
                "title": f"Fixture gate {number}",
                "primary_issues": ["#2180"],
                "verification_kind": "unit_test",
                "planned_test_path": f"crates/fixture/tests/rt_{number:02d}.rs",
                "must_not_claim": gate.FIXED_MUST_NOT_CLAIM,
            }
            for number in range(1, 21)
        ],
    }


def materialise(root: Path, registry: dict) -> None:
    """Create every planned_test_path as a real Rust test target."""
    for row in registry["gates"]:
        target = root / row["planned_test_path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        case = row["id"].lower().replace("-", "_") + "_case"
        target.write_text(f"#[test]\nfn {case}() {{}}\n", encoding="utf-8")


def registry_with_registrations(registry: dict, expires_on: str) -> dict:
    """Register every gate in `registry` as approved-but-unimplemented."""
    registry = dict(registry)
    registry["registered_pending"] = [
        {
            "path": row["planned_test_path"],
            "reason": "approved plan item, not implemented yet",
            "owner_track": row["id"],
            "expires_on": expires_on,
        }
        for row in registry["gates"]
    ]
    return registry


class FourStateGateTest(unittest.TestCase):
    def test_all_twenty_missing_report_summary_and_exit(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            results = gate.evaluate_gates(fixture_registry(), Path(raw_root), scan=False)
        counts = gate.state_counts(results)
        self.assertEqual(counts["path_missing"], 20)
        self.assertEqual(counts["passed"], 0)
        self.assertEqual(
            gate.summary_line(results),
            "RT SUMMARY: passed=0 failed=0 not_runnable=0 path_missing=20 registered_pending=0",
        )
        self.assertEqual(gate.state_exit_code(results), 5)

    def test_excluded_rt_scenarios_is_not_evidence(self) -> None:
        """The real registry must never read rt_scenarios.rs as RT evidence."""
        import json
        registry = json.loads((CI_DIR / "rt_gates.json").read_text(encoding="utf-8"))
        excluded = gate.exclusion_paths(registry)
        self.assertIn("crates/bmcp-server/tests/rt_scenarios.rs", excluded)
        self.assertEqual(gate.validate_registry(registry), [])
        results = gate.evaluate_gates(registry, REPO)
        self.assertEqual(len(results), 20)
        for result in results:
            self.assertNotIn(
                "crates/bmcp-server/tests/rt_scenarios.rs",
                result["mentions"],
                f"{result['id']} counted the excluded scenario file",
            )
            self.assertNotEqual(result["state"], gate.STATE_PASSED)

        # Even when the excluded file exists and its names match, a gate
        # pointed at it is missing evidence, not runnable evidence.
        shadowed = fixture_registry()
        shadowed["exclusions"] = registry["exclusions"]
        shadowed["gates"][0]["planned_test_path"] = ("crates/bmcp-server/tests/rt_scenarios.rs")
        shadowed_result = gate.evaluate_gates(shadowed, REPO, scan=False)[0]
        self.assertEqual(shadowed_result["state"], gate.STATE_PATH_MISSING)

    def test_existing_but_not_run_is_not_runnable(self) -> None:
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            results = gate.evaluate_gates(registry, root, scan=False)
        counts = gate.state_counts(results)
        self.assertEqual(counts["not_runnable"], 20)
        self.assertEqual(counts["passed"], 0)
        self.assertEqual(gate.state_exit_code(results), 4)

    def test_all_ignored_rust_file_is_not_runnable(self) -> None:
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            ignored = root / registry["gates"][0]["planned_test_path"]
            ignored.write_text("#[test]\n#[ignore]\nfn rt_01_only() {}\n", encoding="utf-8")
            first = gate.evaluate_gates(registry, root, scan=False)[0]
        self.assertEqual(first["state"], gate.STATE_NOT_RUNNABLE)
        self.assertIn("#[ignore]", first["detail"])

    def test_failed_run_exits_nonzero(self) -> None:
        registry = fixture_registry()

        def runner(
            discovered: list[tuple[str, str]],
            repo_root: Path,
        ) -> tuple[str, str]:
            first = registry["gates"][0]["planned_test_path"]
            if any(path == first for path, _ in discovered):
                return (gate.STATE_FAILED, "recorded run exited 101")
            return (gate.STATE_PASSED, "recorded run exited 0")
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            results = gate.evaluate_gates(registry, root, runner=runner)
        self.assertEqual(gate.state_counts(results)["failed"], 1)
        self.assertEqual(gate.state_exit_code(results), 3)

    def test_all_passed_exits_zero(self) -> None:
        registry = fixture_registry()

        def runner(
            discovered: list[tuple[str, str]],
            repo_root: Path,
        ) -> tuple[str, str]:
            return (gate.STATE_PASSED, "recorded run exited 0")
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            results = gate.evaluate_gates(registry, root, runner=runner)
        counts = gate.state_counts(results)
        self.assertEqual(counts["passed"], 20)
        self.assertEqual(gate.state_exit_code(results), 0)

    def test_registered_pending_unexpired_exits_nonzero(self) -> None:
        """A registration labels a gate; it never turns an absent file green.
        AID-2026-860: twenty registered-but-absent plan items must still print
        `path_missing=20` next to `registered_pending=20` and exit 5.
        """
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            results = gate.evaluate_gates(
                registry_with_registrations(registry, "2027-01-31"),
                Path(raw_root),
                scan=False,
                today=date(2026, 12, 3),
            )
        counts = gate.state_counts(results)
        self.assertEqual(counts["registered_pending"], 20)
        self.assertEqual(counts["passed"], 0)
        self.assertEqual(counts["path_missing"], 20)
        self.assertEqual(gate.state_exit_code(results), 5)
        self.assertEqual(
            gate.summary_line(results),
            "RT SUMMARY: passed=0 failed=0 not_runnable=0 path_missing=20 registered_pending=20",
        )
        for result in results:
            self.assertEqual(result["state"], gate.STATE_REGISTERED_PENDING)
            self.assertEqual(result["pending_state"], gate.STATE_PATH_MISSING)

    def test_registered_pending_over_existing_file_is_not_runnable(self) -> None:
        """An existing-but-unrun registered path is NOT_RUNNABLE, still red."""
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            results = gate.evaluate_gates(
                registry_with_registrations(registry, "2027-01-31"),
                root,
                scan=False,
                today=date(2026, 12, 3),
            )
        counts = gate.state_counts(results)
        self.assertEqual(counts["registered_pending"], 20)
        self.assertEqual(counts["not_runnable"], 20)
        self.assertEqual(counts["passed"], 0)
        self.assertEqual(gate.state_exit_code(results), 4)
        self.assertEqual(
            gate.summary_line(results),
            "RT SUMMARY: passed=0 failed=0 not_runnable=20 path_missing=0 registered_pending=20",
        )

    def test_registered_pending_does_not_hide_a_real_pass(self) -> None:
        """A recorded PASSED run is counted as passed next to a baseline."""
        registry = fixture_registry()
        registry["gates"][0]["planned_test_path"] = "fixture_tests/rt_01_ok.py"

        def runner(planned_path: str, repo_root: Path) -> tuple[str, str]:
            return (gate.STATE_PASSED, "recorded run exited 0")
        baseline = registry_with_registrations(registry, "2027-01-31")
        baseline["registered_pending"] = [
            entry
            for entry in baseline["registered_pending"]
            if entry["path"] != registry["gates"][0]["planned_test_path"]
        ]
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / registry["gates"][0]["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("def test_ok():\n    assert True\n", "utf-8")
            results = gate.evaluate_gates(
                baseline,
                root,
                runner=runner,
                scan=False,
                today=date(2026, 12, 3),
            )
        counts = gate.state_counts(results)
        self.assertEqual(counts["passed"], 1)
        self.assertEqual(results[0]["state"], gate.STATE_PASSED)
        self.assertEqual(counts["registered_pending"], 19)
        self.assertEqual(counts["path_missing"], 19)
        self.assertEqual(gate.state_exit_code(results), 5)
        self.assertIn("passed=1", gate.summary_line(results))

    def test_registered_pending_expired_exits_nonzero(self) -> None:
        """An expired registration falls back to the real state: red again."""
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            results = gate.evaluate_gates(
                registry_with_registrations(registry, "2027-01-31"),
                Path(raw_root),
                scan=False,
                today=date(2027, 2, 1),
            )
        counts = gate.state_counts(results)
        self.assertEqual(counts["registered_pending"], 0)
        self.assertEqual(counts["path_missing"], 20)
        self.assertEqual(gate.state_exit_code(results), 5)
        for result in results:
            self.assertIn("registration expired", result["detail"])
            self.assertNotIn("pending_state", result)

    def test_unregistered_missing_gate_stays_red(self) -> None:
        """Registration must not widen: it covers only the paths it names."""
        registry = registry_with_registrations(fixture_registry(), "2027-01-31")
        registry["registered_pending"].pop()
        with tempfile.TemporaryDirectory() as raw_root:
            results = gate.evaluate_gates(
                registry,
                Path(raw_root),
                scan=False,
                today=date(2026, 12, 3),
            )
        counts = gate.state_counts(results)
        self.assertEqual(counts["registered_pending"], 19)
        self.assertEqual(counts["path_missing"], 20)
        self.assertEqual(gate.state_exit_code(results), 5)

    def test_registered_but_passed_gate_is_stale(self) -> None:
        """A gate that now passes must lose its entry (shrink-only baseline)."""
        registry = registry_with_registrations(fixture_registry(), "2027-01-31")
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            results = gate.evaluate_gates(
                registry,
                root,
                runner=lambda discovered, repo_root: (gate.STATE_PASSED, "recorded run exited 0"),
                scan=False,
                today=date(2026, 12, 3),
            )
        self.assertTrue(all(result.get("stale_registration") for result in results))

    def test_malformed_registration_is_a_registry_error(self) -> None:
        registry = registry_with_registrations(fixture_registry(), "2027-01-31")
        registry["registered_pending"][0]["owner_track"] = "RT-99"
        registry["registered_pending"][1]["expires_on"] = "2027-13-01"
        registry["registered_pending"][2]["path"] = "../escape.rs"
        errors = gate.validate_registry(registry)
        self.assertTrue(any(error.startswith("E_REGISTRATION_OWNER_TRACK:") for error in errors)
        )
        self.assertTrue(any(error.startswith("E_REGISTRATION_EXPIRY:") for error in errors)
        )
        self.assertTrue(any(error.startswith("E_REGISTRATION_PATH:") for error in errors)
        )

    def test_malformed_exclusion_is_a_registry_error(self) -> None:
        registry = fixture_registry()
        registry["exclusions"] = [
            {
                "path": "../escape.rs",
                "reason": "",
                "not_evidence_for": ["RT-99"],
            }
        ]
        errors = gate.validate_registry(registry)
        self.assertTrue(any(error.startswith("E_EXCLUSION_PATH:") for error in errors))
        self.assertTrue(any(error.startswith("E_EXCLUSION_REASON:") for error in errors))
        self.assertTrue(any(error.startswith("E_EXCLUSION_NOT_EVIDENCE_FOR:") for error in errors)
        )


class RunReportTest(unittest.TestCase):
    """`--run --report` must record what ran, and never read a report back."""

    def run_main(self, argv: list[str]) -> int:
        """Drive the CLI with stdout captured so failures stay readable."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            return gate.main(argv)

    def registry_file(self, root: Path, registry: dict) -> Path:
        path = root / "rt_gates.json"
        path.write_text(json.dumps(registry), encoding="utf-8")
        return path

    def test_report_records_real_head_and_schema(self) -> None:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            report_path = root / "nested" / "rt-gates-report.json"
            code = self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, fixture_registry())),
                    "--repo-root",
                    str(REPO),
                    "--report",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(code, 5)
        self.assertEqual(report["schema_version"], gate.REPORT_SCHEMA_VERSION)
        self.assertEqual(report["commit_sha"], head)
        self.assertTrue(report["generated_at"].endswith("Z"))
        self.assertEqual(report["exit_code"], 5)
        self.assertEqual(
            report["summary"],
            {
                "passed": 0,
                "failed": 0,
                "not_runnable": 0,
                "path_missing": 20,
                "registered_pending": 0,
            },
        )
        self.assertEqual(len(report["gates"]), 20)
        self.assertEqual(
            sorted(report["gates"][0]),
            sorted(
                [
                    "id",
                    "planned_test_path",
                    "command",
                    "exit_code",
                    "state",
                    "duration_ms",
                    "attempts",
                ]
            ),
        )

    def test_missing_git_reports_unknown_sha(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            report_path = root / "rt-gates-report.json"
            self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, fixture_registry())),
                    "--repo-root",
                    str(root),
                    "--report",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["commit_sha"], gate.UNKNOWN_COMMIT_SHA)

    def test_unexecuted_gates_have_no_command_and_are_not_passed(self) -> None:
        registry = fixture_registry()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            materialise(root, registry)
            report_path = root / "rt-gates-report.json"
            code = self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, registry)),
                    "--repo-root",
                    str(root),
                    "--report",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(code, 4)
        for row in report["gates"]:
            self.assertIsNone(row["command"])
            self.assertIsNone(row["exit_code"])
            self.assertNotEqual(row["state"], gate.STATE_PASSED)

    def test_real_passing_test_is_passed(self) -> None:
        registry = fixture_registry()
        registry["gates"][0]["planned_test_path"] = "fixture_tests/rt_01_ok.py"
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / registry["gates"][0]["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("def test_rt_01_ok():\n    assert True\n", encoding="utf-8")
            report_path = root / "rt-gates-report.json"
            self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, registry)),
                    "--repo-root",
                    str(root),
                    "--run",
                    "--report",
                    str(report_path),
                ]
            )
            first = json.loads(report_path.read_text(encoding="utf-8")
            )["gates"][0]
        self.assertEqual(first["state"], gate.STATE_PASSED)
        self.assertEqual(first["exit_code"], 0)
        self.assertIn("pytest", first["command"])
        self.assertGreaterEqual(first["duration_ms"], 0)

    def test_run_keeps_a_real_pass_beside_a_registered_baseline(self) -> None:
        """`--run`: a passing gate is PASSED; the baseline stays red, not green.
        AID-2026-860: 19 registered-but-absent gates must not hide the one
        gate that really ran, and must not turn the exit code green.
        """
        registry = fixture_registry()
        registry["gates"][0]["planned_test_path"] = "fixture_tests/rt_01_ok.py"
        baseline = registry_with_registrations(registry, "2027-01-31")
        baseline["registered_pending"] = [
            entry
            for entry in baseline["registered_pending"]
            if entry["path"] != registry["gates"][0]["planned_test_path"]
        ]
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / registry["gates"][0]["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("def test_rt_01_ok():\n    assert True\n", encoding="utf-8")
            report_path = root / "rt-gates-report.json"
            code = self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, baseline)),
                    "--repo-root",
                    str(root),
                    "--run",
                    "--report",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(code, 5)
        self.assertEqual(report["summary"]["passed"], 1)
        self.assertEqual(report["summary"]["registered_pending"], 19)
        self.assertEqual(report["summary"]["path_missing"], 19)
        self.assertEqual(report["gates"][0]["state"], gate.STATE_PASSED)
        self.assertTrue(all(row["state"] == gate.STATE_REGISTERED_PENDING for row in report["gates"][1:])
        )

    def test_real_failing_test_is_failed_and_exits_three(self) -> None:
        registry = fixture_registry()
        registry["gates"][0]["planned_test_path"] = "fixture_tests/rt_01_bad.py"
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / registry["gates"][0]["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("def test_rt_01_bad():\n    assert False\n", encoding="utf-8")
            report_path = root / "rt-gates-report.json"
            code = self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, registry)),
                    "--repo-root",
                    str(root),
                    "--run",
                    "--report",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(code, 3)
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(report["gates"][0]["state"], gate.STATE_FAILED)
        self.assertNotEqual(report["gates"][0]["exit_code"], 0)

    def test_planted_passed_report_is_never_an_input(self) -> None:
        stale = {
            "schema_version": gate.REPORT_SCHEMA_VERSION,
            "commit_sha": "0" * 40,
            "generated_at": "2026-01-01T00:00:00Z",
            "summary": {
                "passed": 20,
                "failed": 0,
                "not_runnable": 0,
                "path_missing": 0,
            },
            "exit_code": 0,
            "gates": [
                {
                    "id": f"RT-{number:02d}",
                    "planned_test_path": f"crates/fixture/tests/rt_{number:02d}.rs",
                    "command": "cargo test --test rt",
                    "exit_code": 0,
                    "state": gate.STATE_PASSED,
                    "duration_ms": 1,
                }
                for number in range(1, 21)
            ],
        }
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            registry = fixture_registry()

            # The stale report sits exactly where the CI artifact is written.
            planted = root / "rt-gates-report.json"
            planted.write_text(json.dumps(stale), encoding="utf-8")
            code = self.run_main(
                [
                    "--file",
                    str(self.registry_file(root, registry)),
                    "--repo-root",
                    str(root),
                    "--report",
                    str(planted),
                ]
            )
            fresh = json.loads(planted.read_text(encoding="utf-8"))
        self.assertEqual(code, 5)
        self.assertEqual(fresh["summary"]["passed"], 0)
        self.assertEqual(fresh["summary"]["path_missing"], 20)
        self.assertTrue(all(row["state"] == gate.STATE_PATH_MISSING for row in fresh["gates"]))


class DiscoveryTest(unittest.TestCase):
    """Evidence is discovered by test case name, not by exact file name."""

    def test_reads_test_and_tokio_test_attributes(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            target = Path(raw_root) / "sample.rs"
            target.write_text(
                "#[test]\nfn alpha() {}\n\n#[tokio::test]\nasync fn beta() {}\n\n"
                "fn ordinary_helper() {}\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.discover_rust_cases(target), ["alpha", "beta"])


    def test_reads_python_test_functions_and_ignores_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            target = Path(raw_root) / "test_sample.py"
            target.write_text(
                "def test_alpha(): pass\n"
                "async def test_beta(): pass\n"
                "def helper(): pass\n"
                "class TestGroup:\n"
                "    def test_gamma(self): pass\n",
                encoding="utf-8",
            )
            self.assertEqual(
                gate.discover_python_cases(target),
                ["test_alpha", "test_beta", "test_gamma"],
            )

    def test_python_case_names_are_matched_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / "scripts/ci/test_fixture.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "def test_present(): pass\n"
                "def helper(): pass\n",
                encoding="utf-8",
            )
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "unit_test",
                    "planned_test_path": "scripts/ci/test_fixture.py",
                    "case_names": ["test_present", "test_missing"],
                },
                root,
                {},
                set(),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)
        self.assertEqual(
            result["matched"],
            [{"path": "scripts/ci/test_fixture.py", "case": "test_present"}],
        )
        self.assertIn("test_missing", result["detail"])

    def test_legacy_planned_test_path_is_a_candidate(self) -> None:
        self.assertEqual(gate.candidate_paths({"planned_test_path": "tests/sample.rs"}), ["tests/sample.rs"])

    def test_unknown_candidate_stays_path_missing(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "integration_test",
                    "planned_test_path": "crates/example/tests/none.rs",
                    "planned_test_paths": ["crates/example/tests/none.rs"],
                },
                Path(raw_root),
                {},
                set(),
            )
        self.assertEqual(result["state"], gate.STATE_PATH_MISSING)
        self.assertEqual(result["matched"], [])

    def test_existing_file_without_matching_case_is_not_ready(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / "crates/example/tests/sample.rs"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("#[test]\nfn unrelated() {}\n", encoding="utf-8")
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "integration_test",
                    "planned_test_path": "crates/example/tests/sample.rs",
                    "case_names": ["required_case"],
                },
                root,
                {},
                set(),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)
        self.assertEqual(result["matched"], [])

    def test_zero_case_never_passes_even_with_a_runner(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / "crates/example/tests/sample.rs"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("// no tests here\n", encoding="utf-8")
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "integration_test",
                    "planned_test_path": "crates/example/tests/sample.rs",
                },
                root,
                {},
                set(),
                runner=lambda discovered, repo: (gate.STATE_PASSED, "x"),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)

    def test_multi_path_candidates_report_target_and_case(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            first = root / "crates/example/tests/first.rs"
            second = root / "crates/example/tests/second.rs"
            first.parent.mkdir(parents=True, exist_ok=True)
            first.write_text("#[test]\nfn alpha() {}\n", encoding="utf-8")
            second.write_text("#[test]\nfn beta() {}\n", encoding="utf-8")
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "integration_test",
                    "planned_test_path": "crates/example/tests/first.rs",
                    "planned_test_paths": [
                        "crates/example/tests/first.rs",
                        "crates/example/tests/second.rs",
                    ],
                },
                root,
                {},
                set(),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)
        self.assertEqual(
            result["matched"],
            [
                {"path": "crates/example/tests/first.rs", "case": "alpha"},
                {"path": "crates/example/tests/second.rs", "case": "beta"},
            ],
        )

    def test_candidate_paths_merges_planned_test_path_and_paths(self) -> None:
        self.assertEqual(
            gate.candidate_paths({
                "planned_test_path": "crates/a/tests/main.rs",
                "planned_test_paths": ["crates/b/tests/extra.rs", "crates/a/tests/main.rs"],
            }),
            ["crates/a/tests/main.rs", "crates/b/tests/extra.rs"],
        )

    def test_missing_declared_case_name_fails_closed_even_when_other_cases_match(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            target = root / "crates/example/tests/sample.rs"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("#[test]\nfn present_case() {}\n", encoding="utf-8")
            result = gate.evaluate_gate(
                {
                    "id": "RT-07",
                    "verification_kind": "unit_test",
                    "planned_test_path": "crates/example/tests/sample.rs",
                    "case_names": ["present_case", "ghost_case_1", "ghost_case_2"],
                },
                root, {}, set(),
                runner=lambda discovered, repo: (gate.STATE_PASSED, "would pass"),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)
        self.assertIn("ghost_case_1", result["detail"])
        self.assertIn("ghost_case_2", result["detail"])

    def test_missing_candidate_path_fails_closed_when_other_path_exists(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            first = root / "crates/example/tests/first.rs"
            first.parent.mkdir(parents=True, exist_ok=True)
            first.write_text("#[test]\nfn alpha() {}\n", encoding="utf-8")
            result = gate.evaluate_gate(
                {
                    "id": "RT-02",
                    "verification_kind": "integration_test",
                    "planned_test_path": "crates/example/tests/first.rs",
                    "planned_test_paths": ["crates/example/tests/missing.rs"],
                },
                root, {}, set(),
                runner=lambda discovered, repo: (gate.STATE_PASSED, "would pass"),
            )
        self.assertEqual(result["state"], gate.STATE_NOT_RUNNABLE)
        self.assertIn("missing.rs", result["detail"])

    def test_candidate_keys_are_schema_validated(self) -> None:
        registry = fixture_registry()
        registry["gates"][0]["planned_test_paths"] = ["../escape.rs"]
        registry["gates"][1]["case_names"] = []
        registry["gates"][2]["case_name_pattern"] = "("
        errors = gate.validate_registry(registry)
        self.assertTrue(any(e.startswith("E_PLANNED_PATHS:") for e in errors))
        self.assertTrue(any(e.startswith("E_CASE_NAMES:") for e in errors))
        self.assertTrue(any(e.startswith("E_CASE_NAME_PATTERN:") for e in errors))


class RustBuildRetryTest(unittest.TestCase):
    """Build-only retry: the classifier must never re-run a real failure."""

    RELATIVE = ("crates/bmcp-server/tests/rt_04_evidence_construction.rs")

    CASE = "rt_04_evidence_construction"

    def make_completed(
        self,
        returncode: int,
        stdout: str = "",
        stderr: str = "",
    ) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(
            args=["cargo", "test"],
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )

    def run_target(self, responses):
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            with (
                patch("subprocess.run", side_effect=responses) as mocked,
                patch("check_rt_gates.report_subprocess_failure"),
            ):
                result = gate.run_rust_target(self.RELATIVE, [self.CASE], root)
        return result, mocked.call_count

    def test_build_failure_retries_then_passes(self):
        build_failure = self.make_completed(
            101,
            stderr=(
                "error[E0308]: mismatched types\nerror: could not compile `sample` "
                "(test \"rt_04_evidence_construction\") due to 1 previous error\n"
            ),
        )
        successful_test = self.make_completed(
            0,
            stdout=(
                "running 1 test\ntest rt_04_evidence_construction ... ok\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored\n"
            ),
        )
        result, calls = self.run_target([build_failure, successful_test])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_PASSED)
        self.assertEqual(exit_code, 0)
        self.assertEqual(calls, 2)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0]["classification"], "build_failure")
        self.assertTrue(attempts[0]["retry_scheduled"])
        self.assertEqual(attempts[1]["classification"], "success")
        self.assertFalse(attempts[1]["retry_scheduled"])

    def test_assertion_failure_does_not_retry(self):
        assertion_failure = self.make_completed(
            101,
            stdout=(
                "     Running tests/rt_04_evidence_construction.rs\nrunning 1 test\n"
                "test rt_04_evidence_construction ... FAILED\nfailures:\n"
                "test result: FAILED. 0 passed; 1 failed; 0 ignored\nerror: test failed, to rerun pass "
                "`--test rt_04_evidence_construction`\n"
            ),
        )
        result, calls = self.run_target([assertion_failure])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_FAILED)
        self.assertEqual(exit_code, 101)
        self.assertEqual(calls, 1)
        self.assertEqual(len(attempts), 1)
        self.assertFalse(attempts[0]["retry_scheduled"])
        self.assertEqual(attempts[0]["classification"], "test_or_non_build_failure")

    def test_two_build_failures_remain_failed(self):
        failure = self.make_completed(
            101,
            stderr=(
                "error: could not compile `sample` (test \"rt_04_evidence_construction\") "
                "due to 1 previous error\n"
            ),
        )
        result, calls = self.run_target([failure, failure])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_FAILED)
        self.assertEqual(exit_code, 101)
        self.assertEqual(calls, 2)
        self.assertEqual(len(attempts), 2)
        self.assertTrue(attempts[0]["retry_scheduled"])
        self.assertFalse(attempts[1]["retry_scheduled"])
        self.assertEqual([item["exit_code"] for item in attempts], [101, 101])

    def test_ambiguous_exit_101_does_not_retry(self):
        ambiguous = self.make_completed(101, stderr="error: unexpected cargo failure\n")
        result, calls = self.run_target([ambiguous])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_FAILED)
        self.assertEqual(exit_code, 101)
        self.assertEqual(calls, 1)
        self.assertFalse(attempts[0]["retry_scheduled"])

    def test_build_marker_after_libtest_started_does_not_retry(self):
        mixed = self.make_completed(
            101,
            stdout=(
                "running 1 test\ntest rt_04_evidence_construction ... FAILED\n"
                "test result: FAILED. 0 passed; 1 failed\nerror: could not compile `sample`\n"
            ),
        )
        result, calls = self.run_target([mixed])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_FAILED)
        self.assertEqual(calls, 1)
        self.assertFalse(attempts[0]["retry_scheduled"])

    def test_success_without_executed_case_is_not_passed(self):
        empty_success = self.make_completed(0, stdout="Finished `test` profile\n")
        result, calls = self.run_target([empty_success])
        state, detail, command, exit_code, duration_ms, attempts = result
        self.assertEqual(state, gate.STATE_NOT_RUNNABLE)
        self.assertEqual(calls, 1)
        self.assertEqual(len(attempts), 1)

    def test_legacy_two_element_runner_keeps_empty_attempts(self):
        fixture = gate.make_valid_fixture()
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            for row in fixture["gates"]:
                target = root / row["planned_test_path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("def test_fixture_case():\n    assert True\n", encoding="utf-8")

            def legacy_runner(discovered, repo_root):
                return (gate.STATE_PASSED, "legacy fake runner")
            results = gate.evaluate_gates(
                fixture,
                root,
                runner=legacy_runner,
                scan=False,
            )
        self.assertEqual(len(results), 20)
        for result in results:
            self.assertEqual(result["state"], gate.STATE_PASSED)
            self.assertEqual(result["attempts"], [])


class EvidenceLogPathValidationTest(unittest.TestCase):
    def test_accepts_nonempty_evidence_log_path(self):
        fixture = gate.make_valid_fixture()
        fixture["gates"][0]["evidence_log_path"] = "scripts/ci/rt-evidence/RT_EVIDENCE.txt"
        self.assertEqual(gate.validate_registry(fixture), [])

    def test_rejects_empty_or_whitespace_evidence_log_path(self):
        for bad_value in ("", "   "):
            fixture = gate.make_valid_fixture()
            fixture["gates"][0]["evidence_log_path"] = bad_value
            errors = gate.validate_registry(fixture)
            self.assertTrue(
                any(err.startswith("E_EVIDENCE_FIELD:") for err in errors),
                f"expected E_EVIDENCE_FIELD for {bad_value!r}, got {errors}",
            )

    def test_rejects_non_string_evidence_log_path(self):
        for bad_value in (123, None, ["log.txt"]):
            fixture = gate.make_valid_fixture()
            fixture["gates"][0]["evidence_log_path"] = bad_value
            errors = gate.validate_registry(fixture)
            self.assertTrue(
                any(err.startswith("E_EVIDENCE_FIELD:") for err in errors),
                f"expected E_EVIDENCE_FIELD for {bad_value!r}, got {errors}",
            )

if __name__ == "__main__":
    unittest.main()

"""Unit tests for autodev/scripts/verify_wave_topology.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "autodev" / "scripts"
TOPOLOGY_DIR = REPO_ROOT / "autodev" / "topology"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_wave_topology as vwt  # noqa: E402


class TestVerifyWaveTopology(unittest.TestCase):
    """Verify DAG integrity, cycle/layering checks, and 3-level mutex concurrency admission."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.dag_path = TOPOLOGY_DIR / "wave_dag.json"
        cls.mutex_path = TOPOLOGY_DIR / "mutex_domains.json"
        cls.base_dag = vwt.load_json_file(cls.dag_path)
        cls.base_mutex = vwt.load_json_file(cls.mutex_path)

    def test_real_dag_and_mutex_pass(self) -> None:
        findings, topo_order = vwt.validate_dag_and_mutex(self.base_dag, self.base_mutex)
        self.assertEqual(findings, [])
        self.assertEqual(len(topo_order), 15)
        self.assertIn("d_unicode_validator", topo_order)
        self.assertIn("brain-cli", topo_order)

        # Verify brain-cli depends on 11 internal crates and sits after all of them in topo order.
        crates_by_name = {c["name"]: c for c in self.base_dag["crates"]}
        self.assertEqual(len(crates_by_name["brain-cli"]["dependencies"]), 11)
        pos = {name: idx for idx, name in enumerate(topo_order)}
        for crate in self.base_dag["crates"]:
            for dep in crate["dependencies"]:
                self.assertLess(pos[dep], pos[crate["name"]])

    def test_cycle_detection_fails_closed(self) -> None:
        cyclic_dag = copy.deepcopy(self.base_dag)
        for crate in cyclic_dag["crates"]:
            if crate["name"] == "memory-domain":
                crate["dependencies"].append("memory-store")
        findings, _ = vwt.validate_dag_and_mutex(cyclic_dag, self.base_mutex)
        codes = {f.code for f in findings}
        self.assertIn("CYCLE_DETECTED", codes)
        self.assertIn("WAVE_LAYERING_VIOLATION", codes)

    def test_cross_wave_reverse_dependency_fails(self) -> None:
        bad_dag = copy.deepcopy(self.base_dag)
        for crate in bad_dag["crates"]:
            if crate["name"] == "memory-storage":
                crate["dependencies"].append("memory-runtime")
        findings, _ = vwt.validate_dag_and_mutex(bad_dag, self.base_mutex)
        codes = {f.code for f in findings}
        self.assertIn("WAVE_LAYERING_VIOLATION", codes)

    def test_same_wave_dependency_fails(self) -> None:
        bad_dag = copy.deepcopy(self.base_dag)
        for crate in bad_dag["crates"]:
            if crate["name"] == "memory-context":
                crate["dependencies"].append("memory-storage")
        findings, _ = vwt.validate_dag_and_mutex(bad_dag, self.base_mutex)
        codes = {f.code for f in findings}
        self.assertIn("WAVE_LAYERING_VIOLATION", codes)

    def test_unknown_dependency_fails(self) -> None:
        bad_dag = copy.deepcopy(self.base_dag)
        for crate in bad_dag["crates"]:
            if crate["name"] == "memory-runtime":
                crate["dependencies"].append("nonexistent-crate")
        findings, _ = vwt.validate_dag_and_mutex(bad_dag, self.base_mutex)
        codes = {f.code for f in findings}
        self.assertIn("UNKNOWN_DEPENDENCY", codes)

    def test_safe_concurrency_batch_passes(self) -> None:
        plan = {
            "frozen_waves": [0, 1],
            "tasks": [
                {
                    "task_id": "W2-STORE",
                    "crate": "memory-store",
                    "paths": ["crates/memory-store/src/engine.rs"],
                    "invariants": ["inv-mvcc-read-fence"],
                },
                {
                    "task_id": "W2-SQLITE",
                    "crate": "memory-storage-sqlite",
                    "paths": ["crates/memory-storage-sqlite/src/pool.rs"],
                    "invariants": ["inv-permission-epoch"],
                },
                {
                    "task_id": "W2-AGENT",
                    "crate": "agent-integration",
                    "paths": ["crates/agent-integration/src/hooks.rs"],
                    "invariants": [],
                },
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        self.assertEqual(findings, [])

    def test_unfrozen_dependency_blocked(self) -> None:
        plan = {
            "frozen_waves": [0],
            "tasks": [
                {
                    "task_id": "W2-STORE",
                    "crate": "memory-store",
                    "paths": ["crates/memory-store/src/engine.rs"],
                    "invariants": [],
                }
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        codes = {f.code for f in findings}
        self.assertIn("UNFROZEN_DEPENDENCY", codes)

    def test_l2_shared_global_file_mutex_conflict_blocked(self) -> None:
        plan = {
            "frozen_waves": [0],
            "tasks": [
                {
                    "task_id": "W1-AUTH",
                    "crate": "memory-authorization",
                    "paths": ["crates/memory-authorization/src/acl.rs", "Cargo.lock"],
                    "invariants": [],
                },
                {
                    "task_id": "W1-CTX",
                    "crate": "memory-context",
                    "paths": ["crates/memory-context/src/window.rs", "Cargo.toml"],
                    "invariants": [],
                },
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        codes = {f.code for f in findings}
        self.assertIn("L2_GLOBAL_FILE_MUTEX_CONFLICT", codes)

    def test_l3_cross_cutting_invariant_conflict_blocked(self) -> None:
        plan = {
            "frozen_waves": [0, 1],
            "tasks": [
                {
                    "task_id": "W2-STORE-FORGET",
                    "crate": "memory-store",
                    "paths": ["crates/memory-store/src/forget.rs"],
                    "invariants": ["inv-forget-fence"],
                },
                {
                    "task_id": "W2-SQLITE-FORGET",
                    "crate": "memory-storage-sqlite",
                    "paths": ["crates/memory-storage-sqlite/src/tombstone.rs"],
                    "invariants": ["ForgetFence"],
                },
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        codes = {f.code for f in findings}
        self.assertIn("L3_INVARIANT_MUTEX_CONFLICT", codes)

    def test_l1_public_trait_and_immutable_governance_blocked(self) -> None:
        plan = {
            "frozen_waves": [0],
            "tasks": [
                {
                    "task_id": "T-TRAIT-A",
                    "crate": "memory-storage",
                    "paths": ["crates/memory-storage/src/lib.rs"],
                    "invariants": [],
                },
                {
                    "task_id": "T-TRAIT-B",
                    "crate": "memory-storage",
                    "paths": ["crates/memory-storage/src/traits/repo.rs"],
                    "invariants": [],
                },
                {
                    "task_id": "T-IMMUTABLE",
                    "crate": "d_unicode_validator",
                    "paths": ["AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md"],
                    "invariants": [],
                },
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        codes = {f.code for f in findings}
        self.assertIn("L1_CRATE_TRAIT_MUTEX_CONFLICT", codes)
        self.assertIn("IMMUTABLE_PATH_VIOLATION", codes)

    def test_write_path_overlap_blocked(self) -> None:
        plan = {
            "frozen_waves": [0],
            "tasks": [
                {
                    "task_id": "T-A",
                    "crate": "memory-context",
                    "paths": ["crates/memory-context/src/graph"],
                    "invariants": [],
                },
                {
                    "task_id": "T-B",
                    "crate": "memory-context",
                    "paths": ["crates/memory-context/src/graph/node.rs"],
                    "invariants": [],
                },
            ],
        }
        findings = vwt.check_concurrency_plan(self.base_dag, self.base_mutex, plan)
        codes = {f.code for f in findings}
        self.assertIn("WRITE_PATH_OVERLAP", codes)

    def test_cli_check_dag_and_check_concurrency_exit_codes(self) -> None:
        script = SCRIPTS_DIR / "verify_wave_topology.py"
        dag_proc = subprocess.run(
            [sys.executable, str(script), "--check-dag"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dag_proc.returncode, 0, msg=dag_proc.stdout + dag_proc.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            conflict_file = Path(tmpdir) / "conflict_tasks.json"
            conflict_file.write_text(
                json.dumps(
                    {
                        "frozen_waves": [0, 1],
                        "tasks": [
                            {
                                "task_id": "A",
                                "crate": "memory-store",
                                "paths": ["crates/memory-store/src/a.rs"],
                                "invariants": ["inv-applied-attestation"],
                            },
                            {
                                "task_id": "B",
                                "crate": "memory-storage-sqlite",
                                "paths": ["crates/memory-storage-sqlite/src/b.rs"],
                                "invariants": ["inv-applied-attestation"],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            conc_proc = subprocess.run(
                [sys.executable, str(script), "--check-concurrency", str(conflict_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(conc_proc.returncode, 0)
            self.assertIn("L3_INVARIANT_MUTEX_CONFLICT", conc_proc.stdout)


if __name__ == "__main__":
    unittest.main()

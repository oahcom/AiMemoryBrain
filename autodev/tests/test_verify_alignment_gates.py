#!/usr/bin/env python3
"""Unit tests for autodev/scripts/verify_alignment_gates.py."""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_alignment_gates as vag  # noqa: E402


class TestVerifyAlignmentGates(unittest.TestCase):
    def setUp(self) -> None:
        self.config_path = vag.DEFAULT_CONFIG_PATH
        self.config = vag.load_json_file(self.config_path)

    def _run_cli(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = vag.main(argv)
        payload = json.loads(buf.getvalue())
        return code, payload

    def test_check_config_default_passes(self) -> None:
        code, payload = self._run_cli(["--check-config"])
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "OK")
        self.assertEqual(payload["states"], 4)
        self.assertEqual(payload["gates"], 4)
        self.assertEqual(payload["vertical_slices"], 4)
        self.assertEqual(payload["thresholds"]["max_review_pingpong_rounds"], 3)
        self.assertEqual(payload["thresholds"]["max_hook_intercept_streak"], 2)

    def test_check_config_rejects_illegal_breaker_to_concurrent_transition(self) -> None:
        bad_config = copy.deepcopy(self.config)
        bad_config["state_machine"]["transitions"].append(
            {
                "from": "CIRCUIT_BREAKER_HALT",
                "to": "CONCURRENT_EXECUTION",
                "trigger": "UNSAFE_BYPASS",
                "guard": "true",
                "requires_human_approval": True,
            }
        )
        errors = vag.validate_config(bad_config)
        self.assertTrue(any("Illegal direct transition" in err for err in errors))

    def test_check_config_rejects_nonzero_frozen_trait_threshold(self) -> None:
        bad_config = copy.deepcopy(self.config)
        bad_config["circuit_breaker_thresholds"]["max_frozen_trait_modifications"] = 1
        errors = vag.validate_config(bad_config)
        self.assertTrue(any("max_frozen_trait_modifications" in err for err in errors))

    def test_check_config_rejects_invalid_pingpong_and_hook_thresholds(self) -> None:
        bad_config = copy.deepcopy(self.config)
        bad_config["circuit_breaker_thresholds"]["max_review_pingpong_rounds"] = 0
        bad_config["circuit_breaker_thresholds"]["max_hook_intercept_streak"] = True
        errors = vag.validate_config(bad_config)
        self.assertTrue(any("max_review_pingpong_rounds" in err for err in errors))
        self.assertTrue(any("max_hook_intercept_streak" in err for err in errors))

    def test_allow_concurrent_normal_execution(self) -> None:
        snapshot = {
            "current_wave": 1,
            "wave_exit_pending": False,
            "pending_slices": ["VS-1", "VS-2", "VS-3", "VS-4"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
            "cold_start_p0_p1_streak": 0,
            "review_pingpong_rounds": 3,
            "hook_intercept_streak": 1,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "ALLOW_CONCURRENT")
        self.assertEqual(result["next_state"], "CONCURRENT_EXECUTION")
        self.assertEqual(result["triggered_gates"], [])

    def test_wave_exit_triggers_alignment(self) -> None:
        snapshot = {
            "current_wave": 2,
            "wave_exit_pending": True,
            "pending_slices": ["VS-2", "VS-3", "VS-4"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "ENTER_ALIGNMENT")
        self.assertEqual(result["next_state"], "ALIGNMENT_FREEZE")
        self.assertIn("wave_exit_alignment", result["triggered_gates"])
        self.assertIn("vertical_slice_alignment", result["triggered_gates"])

    def test_overdue_vertical_slice_triggers_alignment(self) -> None:
        snapshot = {
            "current_wave": 3,
            "wave_exit_pending": False,
            "pending_slices": ["VS-2", "VS-3", "VS-4"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "ENTER_ALIGNMENT")
        self.assertEqual(result["next_state"], "ALIGNMENT_FREEZE")
        self.assertEqual(result["triggered_gates"], ["vertical_slice_alignment"])

    def test_spec_bump_triggers_spec_bump_window(self) -> None:
        snapshot = {
            "current_wave": 2,
            "wave_exit_pending": False,
            "spec_bump_pending": True,
            "pending_slices": ["VS-2", "VS-3", "VS-4"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "ENTER_ALIGNMENT")
        self.assertEqual(result["next_state"], "SPEC_BUMP_WINDOW")
        self.assertEqual(result["triggered_gates"], ["spec_bump_alignment"])

    def test_spec_gap_streak_trips_circuit_breaker(self) -> None:
        snapshot = {
            "current_wave": 1,
            "wave_exit_pending": False,
            "pending_slices": ["VS-1"],
            "spec_gap_streak": 3,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "TRIP_CIRCUIT_BREAKER")
        self.assertEqual(result["next_state"], "CIRCUIT_BREAKER_HALT")
        self.assertEqual(result["triggered_gates"], ["drift_circuit_breaker"])
        self.assertTrue(any("SPEC_GAP_REPORT" in reason for reason in result["reasons"]))

    def test_frozen_trait_modified_trips_circuit_breaker(self) -> None:
        snapshot = {
            "current_wave": 2,
            "wave_exit_pending": True,
            "pending_slices": ["VS-2"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": True,
            "conformance_regression_count": 0,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "TRIP_CIRCUIT_BREAKER")
        self.assertEqual(result["next_state"], "CIRCUIT_BREAKER_HALT")
        self.assertEqual(result["triggered_gates"], ["drift_circuit_breaker"])
        self.assertTrue(any("Frozen public trait" in reason for reason in result["reasons"]))

    def test_conformance_regression_and_cold_start_p0_p1_trip_circuit_breaker(self) -> None:
        snapshot = {
            "current_wave": 3,
            "wave_exit_pending": False,
            "pending_slices": ["VS-3"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 1,
            "cold_start_p0_p1_streak": 2,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "TRIP_CIRCUIT_BREAKER")
        self.assertEqual(result["next_state"], "CIRCUIT_BREAKER_HALT")
        self.assertGreaterEqual(len(result["reasons"]), 2)

    def test_review_pingpong_rounds_exceeded_trips_circuit_breaker(self) -> None:
        snapshot = {
            "current_wave": 2,
            "wave_exit_pending": False,
            "pending_slices": ["VS-2"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
            "review_pingpong_rounds": 4,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "TRIP_CIRCUIT_BREAKER")
        self.assertEqual(result["next_state"], "CIRCUIT_BREAKER_HALT")
        self.assertEqual(result["triggered_gates"], ["drift_circuit_breaker"])
        self.assertTrue(any("ping-pong" in reason for reason in result["reasons"]))

    def test_hook_intercept_streak_trips_circuit_breaker(self) -> None:
        snapshot = {
            "current_wave": 2,
            "wave_exit_pending": False,
            "pending_slices": ["VS-2"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
            "hook_intercept_streak": 2,
        }
        result = vag.evaluate_state(snapshot, self.config)
        self.assertEqual(result["decision"], "TRIP_CIRCUIT_BREAKER")
        self.assertEqual(result["next_state"], "CIRCUIT_BREAKER_HALT")
        self.assertEqual(result["triggered_gates"], ["drift_circuit_breaker"])
        self.assertTrue(any("hook consecutive intercept" in reason for reason in result["reasons"]))

    def test_validate_state_rejects_invalid_pingpong_and_hook_fields(self) -> None:
        snapshot = {
            "current_wave": 1,
            "pending_slices": ["VS-1"],
            "spec_gap_streak": 0,
            "frozen_trait_modified": False,
            "conformance_regression_count": 0,
            "review_pingpong_rounds": -1,
            "hook_intercept_streak": False,
        }
        errors = vag.validate_state_snapshot(snapshot, self.config)
        self.assertTrue(any("review_pingpong_rounds" in err for err in errors))
        self.assertTrue(any("hook_intercept_streak" in err for err in errors))

    def test_cli_evaluate_state_and_fail_closed_on_missing_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            valid_path = Path(tmpdir) / "valid_state.json"
            valid_path.write_text(
                json.dumps(
                    {
                        "current_wave": 0,
                        "wave_exit_pending": True,
                        "pending_slices": [],
                        "spec_gap_streak": 0,
                        "frozen_trait_modified": False,
                        "conformance_regression_count": 0,
                    }
                ),
                encoding="utf-8",
            )
            code, payload = self._run_cli(["--evaluate-state", str(valid_path)])
            self.assertEqual(code, 0)
            self.assertEqual(payload["decision"], "ENTER_ALIGNMENT")

            invalid_path = Path(tmpdir) / "invalid_state.json"
            invalid_path.write_text(json.dumps({"current_wave": 1}), encoding="utf-8")
            bad_code, bad_payload = self._run_cli(["--evaluate-state", str(invalid_path)])
            self.assertEqual(bad_code, 1)
            self.assertEqual(bad_payload["status"], "STATE_INVALID")


if __name__ == "__main__":
    unittest.main()

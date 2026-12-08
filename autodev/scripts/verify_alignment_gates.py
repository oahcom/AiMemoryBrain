#!/usr/bin/env python3
"""Fail-closed verifier for AiMemoryBrain autodev alignment gates and circuit breakers.

Pure Python 3.12 standard-library CLI supporting:
  --check-config                 Validate alignment_gates.json completeness and invariants.
  --evaluate-state <state.json>  Deterministically evaluate a scheduler runtime snapshot.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REQUIRED_STATES = (
    "CONCURRENT_EXECUTION",
    "ALIGNMENT_FREEZE",
    "SPEC_BUMP_WINDOW",
    "CIRCUIT_BREAKER_HALT",
)

REQUIRED_DECISIONS = (
    "ALLOW_CONCURRENT",
    "ENTER_ALIGNMENT",
    "TRIP_CIRCUIT_BREAKER",
)

REQUIRED_GATES = (
    "wave_exit_alignment",
    "vertical_slice_alignment",
    "spec_bump_alignment",
    "drift_circuit_breaker",
)

REQUIRED_SLICES = ("VS-1", "VS-2", "VS-3", "VS-4")

REQUIRED_WAVES = (0, 1, 2, 3, 4)

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "alignment" / "alignment_gates.json"


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_non_empty_str_list(value: Any) -> bool:
    return isinstance(value, list) and len(value) > 0 and all(_is_non_empty_str(item) for item in value)


def load_json_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"JSON file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse JSON file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object in {path}")
    return data


def validate_config(config: dict[str, Any]) -> list[str]:
    """Validate alignment_gates.json completeness, graph invariants, and fail-closed thresholds."""
    errors: list[str] = []

    if not _is_non_empty_str(config.get("schema_version")):
        errors.append("Missing or invalid top-level 'schema_version'.")

    # 1. State machine validation
    sm = config.get("state_machine")
    if not isinstance(sm, dict):
        errors.append("Missing or invalid 'state_machine' object.")
    else:
        states = sm.get("states")
        if not isinstance(states, list) or not all(isinstance(s, str) for s in states):
            errors.append("'state_machine.states' must be a list of state names.")
            state_set: set[str] = set()
        else:
            state_set = set(states)
            for req_state in REQUIRED_STATES:
                if req_state not in state_set:
                    errors.append(f"Missing required state in state_machine.states: {req_state}")

        initial_state = sm.get("initial_state")
        if initial_state not in state_set:
            errors.append(f"Invalid 'state_machine.initial_state': {initial_state!r}")

        decisions = sm.get("decisions")
        if not isinstance(decisions, list) or not all(isinstance(d, str) for d in decisions):
            errors.append("'state_machine.decisions' must be a list of decision names.")
        else:
            for req_decision in REQUIRED_DECISIONS:
                if req_decision not in decisions:
                    errors.append(f"Missing required decision: {req_decision}")

        transitions = sm.get("transitions")
        if not isinstance(transitions, list) or len(transitions) == 0:
            errors.append("'state_machine.transitions' must be a non-empty list.")
        else:
            incoming: dict[str, int] = {s: 0 for s in state_set}
            outgoing: dict[str, int] = {s: 0 for s in state_set}
            for idx, tr in enumerate(transitions):
                if not isinstance(tr, dict):
                    errors.append(f"Transition at index {idx} must be an object.")
                    continue
                src = tr.get("from")
                dst = tr.get("to")
                if src not in state_set:
                    errors.append(f"Transition[{idx}] has unknown 'from' state: {src!r}")
                if dst not in state_set:
                    errors.append(f"Transition[{idx}] has unknown 'to' state: {dst!r}")
                if not _is_non_empty_str(tr.get("trigger")):
                    errors.append(f"Transition[{idx}] missing non-empty 'trigger'.")
                if not _is_non_empty_str(tr.get("guard")):
                    errors.append(f"Transition[{idx}] missing non-empty 'guard'.")
                if not isinstance(tr.get("requires_human_approval"), bool):
                    errors.append(f"Transition[{idx}] 'requires_human_approval' must be boolean.")

                # Safety invariant: CIRCUIT_BREAKER_HALT must never jump directly to CONCURRENT_EXECUTION
                if src == "CIRCUIT_BREAKER_HALT" and dst == "CONCURRENT_EXECUTION":
                    errors.append(
                        "Illegal direct transition CIRCUIT_BREAKER_HALT -> CONCURRENT_EXECUTION; "
                        "recovery must pass through ALIGNMENT_FREEZE or SPEC_BUMP_WINDOW."
                    )
                if src == "CIRCUIT_BREAKER_HALT" and tr.get("requires_human_approval") is not True:
                    errors.append(
                        f"Transition[{idx}] exiting CIRCUIT_BREAKER_HALT must require human approval."
                    )

                if src in outgoing:
                    outgoing[src] += 1
                if dst in incoming:
                    incoming[dst] += 1

            for req_state in REQUIRED_STATES:
                if req_state in state_set:
                    if outgoing.get(req_state, 0) == 0:
                        errors.append(f"State '{req_state}' has no outgoing transitions.")
                    if incoming.get(req_state, 0) == 0:
                        errors.append(f"State '{req_state}' has no incoming transitions.")

    # 2. Gates validation
    gates = config.get("gates")
    if not isinstance(gates, dict):
        errors.append("Missing or invalid 'gates' object.")
    else:
        for gate_key in REQUIRED_GATES:
            gate = gates.get(gate_key)
            if not isinstance(gate, dict):
                errors.append(f"Missing required gate definition: '{gate_key}'.")
                continue
            for field in ("id", "name", "target_state", "decision"):
                if not _is_non_empty_str(gate.get(field)):
                    errors.append(f"Gate '{gate_key}' missing non-empty '{field}'.")
            if gate.get("target_state") not in REQUIRED_STATES:
                errors.append(f"Gate '{gate_key}' has invalid target_state: {gate.get('target_state')!r}")
            if gate.get("decision") not in REQUIRED_DECISIONS:
                errors.append(f"Gate '{gate_key}' has invalid decision: {gate.get('decision')!r}")
            for list_field in (
                "trigger_conditions",
                "freeze_scope",
                "reconciliation_checklist",
                "exit_criteria",
            ):
                if not _is_non_empty_str_list(gate.get(list_field)):
                    errors.append(f"Gate '{gate_key}' missing non-empty string list '{list_field}'.")

        wave_gate = gates.get("wave_exit_alignment")
        if isinstance(wave_gate, dict):
            waves = wave_gate.get("waves")
            if not isinstance(waves, dict):
                errors.append("Gate 'wave_exit_alignment' missing 'waves' object.")
            else:
                for wave_num in REQUIRED_WAVES:
                    wkey = f"wave_{wave_num}"
                    wdef = waves.get(wkey)
                    if not isinstance(wdef, dict):
                        errors.append(f"Missing Wave definition '{wkey}' in wave_exit_alignment.waves.")
                        continue
                    if wdef.get("wave") != wave_num:
                        errors.append(f"Wave '{wkey}' has mismatched 'wave' number: {wdef.get('wave')!r}")
                    if not _is_non_empty_str(wdef.get("name")):
                        errors.append(f"Wave '{wkey}' missing non-empty 'name'.")
                    if not _is_non_empty_str_list(wdef.get("reconciliation_checklist")):
                        errors.append(f"Wave '{wkey}' missing non-empty 'reconciliation_checklist'.")
                    if not _is_non_empty_str_list(wdef.get("exit_criteria")):
                        errors.append(f"Wave '{wkey}' missing non-empty 'exit_criteria'.")

        spec_gate = gates.get("spec_bump_alignment")
        if isinstance(spec_gate, dict):
            tiers = spec_gate.get("impact_tiers")
            if not isinstance(tiers, dict):
                errors.append("Gate 'spec_bump_alignment' missing 'impact_tiers' object.")
            else:
                for tier in ("PATCH_NON_BREAKING", "MINOR_ADDITIVE", "MAJOR_CONTRACT_CHANGE"):
                    if not isinstance(tiers.get(tier), dict):
                        errors.append(f"Gate 'spec_bump_alignment' missing impact tier '{tier}'.")

    # 3. Vertical slices validation
    slices = config.get("vertical_slices")
    if not isinstance(slices, list):
        errors.append("Missing or invalid 'vertical_slices' list.")
    else:
        slice_by_id: dict[str, dict[str, Any]] = {}
        for idx, sl in enumerate(slices):
            if not isinstance(sl, dict):
                errors.append(f"vertical_slices[{idx}] must be an object.")
                continue
            sid = sl.get("id")
            if not _is_non_empty_str(sid):
                errors.append(f"vertical_slices[{idx}] missing non-empty 'id'.")
                continue
            if sid in slice_by_id:
                errors.append(f"Duplicate vertical slice id: {sid}")
            slice_by_id[sid] = sl

            if not _is_non_empty_str(sl.get("name")):
                errors.append(f"Slice '{sid}' missing non-empty 'name'.")
            wave_val = sl.get("wave")
            if not _is_strict_int(wave_val) or wave_val not in REQUIRED_WAVES:
                errors.append(f"Slice '{sid}' has invalid 'wave': {wave_val!r}")
            deps = sl.get("depends_on")
            if not isinstance(deps, list) or not all(_is_non_empty_str(d) for d in deps):
                errors.append(f"Slice '{sid}' 'depends_on' must be a list of slice IDs.")
            for list_field in ("scope", "invariants", "verification_probes", "exit_criteria"):
                if not _is_non_empty_str_list(sl.get(list_field)):
                    errors.append(f"Slice '{sid}' missing non-empty string list '{list_field}'.")

        for req_slice in REQUIRED_SLICES:
            if req_slice not in slice_by_id:
                errors.append(f"Missing required vertical slice: {req_slice}")

        # Verify dependency references and acyclic ordering by wave
        for sid, sl in slice_by_id.items():
            deps = sl.get("depends_on", [])
            if isinstance(deps, list):
                for dep in deps:
                    if dep not in slice_by_id:
                        errors.append(f"Slice '{sid}' depends on unknown slice '{dep}'.")
                    elif dep == sid:
                        errors.append(f"Slice '{sid}' cannot depend on itself.")
                    else:
                        dep_wave = slice_by_id[dep].get("wave")
                        cur_wave = sl.get("wave")
                        if _is_strict_int(dep_wave) and _is_strict_int(cur_wave) and dep_wave > cur_wave:
                            errors.append(
                                f"Slice '{sid}' (wave {cur_wave}) cannot depend on later-wave slice '{dep}' (wave {dep_wave})."
                            )

    # 4. Circuit breaker thresholds validation
    thresholds = config.get("circuit_breaker_thresholds")
    if not isinstance(thresholds, dict):
        errors.append("Missing or invalid 'circuit_breaker_thresholds' object.")
    else:
        max_gap = thresholds.get("max_spec_gap_streak")
        if not _is_strict_int(max_gap) or max_gap < 1 or max_gap > 10:
            errors.append(
                f"'max_spec_gap_streak' must be an integer in [1, 10], got {max_gap!r}."
            )

        max_trait = thresholds.get("max_frozen_trait_modifications")
        if not _is_strict_int(max_trait) or max_trait != 0:
            errors.append(
                f"'max_frozen_trait_modifications' must be 0 (zero tolerance), got {max_trait!r}."
            )

        max_reg = thresholds.get("max_conformance_regressions")
        if not _is_strict_int(max_reg) or max_reg != 0:
            errors.append(
                f"'max_conformance_regressions' must be 0 (zero tolerance), got {max_reg!r}."
            )

        max_review = thresholds.get("max_cold_start_p0_p1_streak")
        if not _is_strict_int(max_review) or max_review < 1 or max_review > 5:
            errors.append(
                f"'max_cold_start_p0_p1_streak' must be an integer in [1, 5], got {max_review!r}."
            )

        max_pingpong = thresholds.get("max_review_pingpong_rounds")
        if not _is_strict_int(max_pingpong) or max_pingpong < 1 or max_pingpong > 10:
            errors.append(
                f"'max_review_pingpong_rounds' must be an integer in [1, 10], got {max_pingpong!r}."
            )

        max_hook = thresholds.get("max_hook_intercept_streak")
        if not _is_strict_int(max_hook) or max_hook < 1 or max_hook > 5:
            errors.append(
                f"'max_hook_intercept_streak' must be an integer in [1, 5], got {max_hook!r}."
            )

    return errors


def validate_state_snapshot(state: dict[str, Any], config: dict[str, Any]) -> list[str]:
    """Fail-closed validation of scheduler runtime state snapshot."""
    errors: list[str] = []

    known_slices = {
        sl["id"]: sl["wave"]
        for sl in config.get("vertical_slices", [])
        if isinstance(sl, dict) and "id" in sl and "wave" in sl
    }

    required_fields = (
        "current_wave",
        "pending_slices",
        "spec_gap_streak",
        "frozen_trait_modified",
        "conformance_regression_count",
    )
    for field in required_fields:
        if field not in state:
            errors.append(f"Missing required state field: '{field}'.")

    if "current_wave" in state:
        cw = state["current_wave"]
        if not _is_strict_int(cw) or cw not in REQUIRED_WAVES:
            errors.append(f"'current_wave' must be an integer in {list(REQUIRED_WAVES)}, got {cw!r}.")

    if "pending_slices" in state:
        ps = state["pending_slices"]
        if not isinstance(ps, list) or not all(isinstance(s, str) for s in ps):
            errors.append("'pending_slices' must be a list of slice ID strings.")
        else:
            for sid in ps:
                if sid not in known_slices:
                    errors.append(f"Unknown slice ID in 'pending_slices': {sid!r}.")

    if "spec_gap_streak" in state:
        val = state["spec_gap_streak"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'spec_gap_streak' must be a non-negative integer, got {val!r}.")

    if "frozen_trait_modified" in state and not isinstance(state["frozen_trait_modified"], bool):
        errors.append(
            f"'frozen_trait_modified' must be a boolean, got {state['frozen_trait_modified']!r}."
        )

    if "frozen_trait_modifications" in state:
        val = state["frozen_trait_modifications"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'frozen_trait_modifications' must be a non-negative integer, got {val!r}.")

    if "conformance_regression_count" in state:
        val = state["conformance_regression_count"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'conformance_regression_count' must be a non-negative integer, got {val!r}.")

    if "cold_start_p0_p1_streak" in state:
        val = state["cold_start_p0_p1_streak"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'cold_start_p0_p1_streak' must be a non-negative integer, got {val!r}.")

    if "review_pingpong_rounds" in state:
        val = state["review_pingpong_rounds"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'review_pingpong_rounds' must be a non-negative integer, got {val!r}.")

    if "hook_intercept_streak" in state:
        val = state["hook_intercept_streak"]
        if not _is_strict_int(val) or val < 0:
            errors.append(f"'hook_intercept_streak' must be a non-negative integer, got {val!r}.")

    for bool_opt in ("wave_exit_pending", "spec_bump_pending", "vertical_slice_ready", "recovery_approved"):
        if bool_opt in state and not isinstance(state[bool_opt], bool):
            errors.append(f"Optional field '{bool_opt}' must be a boolean, got {state[bool_opt]!r}.")

    if "current_state" in state:
        cs = state["current_state"]
        if cs not in REQUIRED_STATES:
            errors.append(f"'current_state' must be one of {list(REQUIRED_STATES)}, got {cs!r}.")

    return errors


def evaluate_state(state: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate scheduler runtime snapshot against alignment gates and circuit breakers."""
    thresholds = config["circuit_breaker_thresholds"]
    slice_wave_map = {sl["id"]: sl["wave"] for sl in config["vertical_slices"]}

    current_wave: int = state["current_wave"]
    pending_slices: list[str] = state["pending_slices"]
    spec_gap_streak: int = state["spec_gap_streak"]
    frozen_trait_modified: bool = state["frozen_trait_modified"]
    frozen_trait_modifications: int = state.get(
        "frozen_trait_modifications", 1 if frozen_trait_modified else 0
    )
    conformance_regression_count: int = state["conformance_regression_count"]
    cold_start_p0_p1_streak: int = state.get("cold_start_p0_p1_streak", 0)
    review_pingpong_rounds: int = state.get("review_pingpong_rounds", 0)
    hook_intercept_streak: int = state.get("hook_intercept_streak", 0)
    wave_exit_pending: bool = state.get("wave_exit_pending", False)
    spec_bump_pending: bool = state.get("spec_bump_pending", False)
    vertical_slice_ready: bool = state.get("vertical_slice_ready", False)
    current_state: str = state.get("current_state", "CONCURRENT_EXECUTION")
    recovery_approved: bool = state.get("recovery_approved", False)

    breaker_reasons: list[str] = []
    alignment_reasons: list[str] = []
    triggered_gates: list[str] = []

    # Priority 1: Drift Circuit-Breaker (Fail-Closed, highest precedence)
    if frozen_trait_modified or frozen_trait_modifications > thresholds["max_frozen_trait_modifications"]:
        breaker_reasons.append(
            f"Frozen public trait modification detected (modified={frozen_trait_modified}, "
            f"count={frozen_trait_modifications}, max_allowed={thresholds['max_frozen_trait_modifications']})."
        )

    if conformance_regression_count > thresholds["max_conformance_regressions"]:
        breaker_reasons.append(
            f"Cross-module conformance regression detected (count={conformance_regression_count}, "
            f"max_allowed={thresholds['max_conformance_regressions']})."
        )

    if spec_gap_streak >= thresholds["max_spec_gap_streak"]:
        breaker_reasons.append(
            f"Consecutive same-category SPEC_GAP_REPORT streak reached threshold "
            f"({spec_gap_streak} >= {thresholds['max_spec_gap_streak']})."
        )

    if cold_start_p0_p1_streak >= thresholds["max_cold_start_p0_p1_streak"]:
        breaker_reasons.append(
            f"Independent cold-start review consecutive P0/P1 streak reached threshold "
            f"({cold_start_p0_p1_streak} >= {thresholds['max_cold_start_p0_p1_streak']})."
        )

    if review_pingpong_rounds > thresholds["max_review_pingpong_rounds"]:
        breaker_reasons.append(
            f"Coder-Reviewer ping-pong rounds exceeded threshold "
            f"({review_pingpong_rounds} > {thresholds['max_review_pingpong_rounds']})."
        )

    if hook_intercept_streak >= thresholds["max_hook_intercept_streak"]:
        breaker_reasons.append(
            f"Deterministic gate hook consecutive intercept streak reached threshold "
            f"({hook_intercept_streak} >= {thresholds['max_hook_intercept_streak']})."
        )

    if current_state == "CIRCUIT_BREAKER_HALT" and not recovery_approved:
        breaker_reasons.append(
            "Scheduler is in CIRCUIT_BREAKER_HALT without explicit recovery_approved == true."
        )

    if breaker_reasons:
        return {
            "status": "OK",
            "decision": "TRIP_CIRCUIT_BREAKER",
            "next_state": "CIRCUIT_BREAKER_HALT",
            "triggered_gates": ["drift_circuit_breaker"],
            "reasons": breaker_reasons,
        }

    # Recovery from CIRCUIT_BREAKER_HALT must always pass through ALIGNMENT_FREEZE or SPEC_BUMP_WINDOW
    if current_state == "CIRCUIT_BREAKER_HALT" and recovery_approved:
        if spec_bump_pending:
            return {
                "status": "OK",
                "decision": "ENTER_ALIGNMENT",
                "next_state": "SPEC_BUMP_WINDOW",
                "triggered_gates": ["spec_bump_alignment"],
                "reasons": [
                    "Approved recovery from CIRCUIT_BREAKER_HALT routed through SPEC_BUMP_WINDOW."
                ],
            }
        return {
            "status": "OK",
            "decision": "ENTER_ALIGNMENT",
            "next_state": "ALIGNMENT_FREEZE",
            "triggered_gates": ["wave_exit_alignment"],
            "reasons": [
                "Approved recovery from CIRCUIT_BREAKER_HALT must pass through ALIGNMENT_FREEZE before resuming concurrency."
            ],
        }

    # Priority 2: Alignment Gates
    next_state = "CONCURRENT_EXECUTION"

    if spec_bump_pending:
        triggered_gates.append("spec_bump_alignment")
        alignment_reasons.append(
            "Upstream architecture spec tag bump pending; entering SPEC_BUMP_WINDOW for differential impact analysis."
        )
        next_state = "SPEC_BUMP_WINDOW"

    if wave_exit_pending:
        triggered_gates.append("wave_exit_alignment")
        alignment_reasons.append(
            f"Wave {current_wave} exit alignment requested; freezing concurrent dispatch for wave_{current_wave} reconciliation."
        )
        if next_state == "CONCURRENT_EXECUTION":
            next_state = "ALIGNMENT_FREEZE"

    overdue_slices = [sid for sid in pending_slices if slice_wave_map[sid] < current_wave]
    due_current_slices = [
        sid
        for sid in pending_slices
        if slice_wave_map[sid] == current_wave and (wave_exit_pending or vertical_slice_ready)
    ]

    if overdue_slices:
        triggered_gates.append("vertical_slice_alignment")
        alignment_reasons.append(
            f"Overdue vertical slice(s) from prior wave(s) pending: {', '.join(overdue_slices)} (current_wave={current_wave})."
        )
        if next_state == "CONCURRENT_EXECUTION":
            next_state = "ALIGNMENT_FREEZE"
    elif due_current_slices:
        triggered_gates.append("vertical_slice_alignment")
        alignment_reasons.append(
            f"Vertical slice(s) due for Wave {current_wave} alignment: {', '.join(due_current_slices)}."
        )
        if next_state == "CONCURRENT_EXECUTION":
            next_state = "ALIGNMENT_FREEZE"

    if alignment_reasons:
        return {
            "status": "OK",
            "decision": "ENTER_ALIGNMENT",
            "next_state": next_state,
            "triggered_gates": triggered_gates,
            "reasons": alignment_reasons,
        }

    # Priority 3: All gates clear -> Allow concurrent execution
    return {
        "status": "OK",
        "decision": "ALLOW_CONCURRENT",
        "next_state": "CONCURRENT_EXECUTION",
        "triggered_gates": [],
        "reasons": [
            f"Wave {current_wave} clear of alignment gates and circuit-breaker thresholds; concurrent execution permitted."
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for AiMemoryBrain alignment gates and circuit breakers."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to alignment_gates.json (default: autodev/alignment/alignment_gates.json).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check-config",
        action="store_true",
        help="Validate alignment_gates.json state machine, gates, vertical slices, and thresholds.",
    )
    mode.add_argument(
        "--evaluate-state",
        type=Path,
        metavar="STATE_JSON",
        help="Evaluate a scheduler runtime snapshot JSON and output deterministic gate decision.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_json_file(args.config)
    except ValueError as exc:
        print(json.dumps({"status": "ERROR", "errors": [str(exc)]}, ensure_ascii=False, indent=2))
        return 1

    config_errors = validate_config(config)
    if config_errors:
        print(
            json.dumps(
                {"status": "CONFIG_INVALID", "config": str(args.config), "errors": config_errors},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1

    if args.check_config:
        print(
            json.dumps(
                {
                    "status": "OK",
                    "config": str(args.config),
                    "states": len(config["state_machine"]["states"]),
                    "gates": len(config["gates"]),
                    "vertical_slices": len(config["vertical_slices"]),
                    "thresholds": config["circuit_breaker_thresholds"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    try:
        state = load_json_file(args.evaluate_state)
    except ValueError as exc:
        print(json.dumps({"status": "STATE_INVALID", "errors": [str(exc)]}, ensure_ascii=False, indent=2))
        return 1

    state_errors = validate_state_snapshot(state, config)
    if state_errors:
        print(
            json.dumps(
                {"status": "STATE_INVALID", "state_file": str(args.evaluate_state), "errors": state_errors},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1

    result = evaluate_state(state, config)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

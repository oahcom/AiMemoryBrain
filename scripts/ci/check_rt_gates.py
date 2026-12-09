#!/usr/bin/env python3
"""Validate the RT-01..RT-20 Red-Team acceptance gate registry.

Evidence policy:
- A gate row carries no status and no run URL. Gate state is derived from a
  live run, never read from the registry, so the registry holds one truth only.
- `evidence_log_path`, when present, must be a non-empty string.

The validator reports all discoverable schema and evidence errors rather
than stopping at the first invalid gate.

Four-state gate evaluation (AID-2026-838):

A registry row that merely names a `planned_test_path` proves nothing. A gate
declares its evidence as `planned_test_paths` (one or more candidate files)
and optionally `case_names` / `case_name_pattern`; discovery reads the
`#[test]` / `#[tokio::test]` functions those files declare and prints the
concrete target path plus case name it matched. Every gate is reported in
exactly one of four states, and only a state that came from an actual run of
the matched cases may be PASSED:

    PATH_MISSING  no declared candidate file exists in the tree
    NOT_RUNNABLE  a candidate exists but no matching case was discovered, or
                  cases were discovered but no run was recorded (or the
                  matched cases never actually executed)
    FAILED        a recorded run exited non-zero
    PASSED        a recorded run exited zero *and* every matched case ran

A file being present is *not* a pass. Nothing is executed unless `--run` is
given, so the default report of a tree whose RT tests have not landed is
PATH_MISSING or NOT_RUNNABLE, never PASSED. `--run` proves execution from the
libtest `test <name> ... ok` lines, so a zero-test exit 0 is never PASSED.

`--run` alone is not enough to turn this gate green: CI has to invoke it, and
the run has to be recorded. `--report <path>` writes a JSON record of that run
(schema_version, commit SHA, timestamp, per-gate command/exit code/state) for
the workflow to upload as an artifact. The report is an output only -- no
existing report is ever read, so a PASSED report from another commit cannot
make the current tree pass.

Registered pending baseline (AID-2026-984, tightened by AID-2026-860):

An approved plan item that is not implemented yet may be *registered* in the
`registered_pending` block, one entry per gate, carrying `path`, `reason`,
`owner_track` and `expires_on`. A registered gate whose state is PATH_MISSING
or NOT_RUNNABLE is *labelled* REGISTERED_PENDING, printed with its reason and
expiry -- but the label is an annotation, never a state change.

A registration is not a pass and not an exit-code waiver. The underlying
PATH_MISSING or NOT_RUNNABLE is still counted (so `path_missing` stays at its
true value next to `registered_pending`) and still decides the exit code: a
baseline of twenty registered-but-absent gates prints
`passed=0 ... path_missing=20 registered_pending=20` and exits 5.

Registration is not a widening. It fails, loudly, when:

    - the entry has expired (`today >= expires_on`): the gate falls back to
      its real state, so exit 5/4 apply again -- no silent renewal;
    - the gate is now PASSED: the entry is stale and must be deleted, which
      keeps the baseline shrink-only;
    - the gate actually FAILED: a recorded failing run is never excused.

Anything not registered keeps the four-state exit codes below unchanged, so a
newly missing or newly unrunnable gate is still red.

The `exclusions` block in the registry lists paths that must never count as
evidence for a gate, even when a test name inside them matches. Discovery
skips excluded paths entirely, so `crates/bmcp-server/tests/rt_scenarios.rs`
(`rt_01..rt_17`, a different namespace) cannot be read as RT-01..RT-17.

Exit codes:
    0: Every gate PASSED; a registration never produces this code.
    1: Registry validation or evidence errors, or a stale baseline entry
       (a registered gate that is now PASSED).
    2: Registry file missing, unreadable, or invalid JSON.
    3: At least one gate FAILED in a recorded run.
    4: No FAILED gate, but at least one NOT_RUNNABLE gate, registered or not.
    5: No FAILED or NOT_RUNNABLE gate, but at least one PATH_MISSING gate,
       registered or not.

REGISTERED_PENDING gates are reported, counted and explained, but they are
never PASSED and never mask a red: the label and the real state are both
counted, and the real state decides the exit code.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import Any, Callable


REPORT_SCHEMA_VERSION = 2
UNKNOWN_COMMIT_SHA = "UNKNOWN"


EXPECTED_IDS = tuple(f"RT-{number:02d}" for number in range(1, 21))

REQUIRED_GATE_KEYS = frozenset(
    {
        "id",
        "title",
        "primary_issues",
        "verification_kind",
        "planned_test_path",
        "must_not_claim",
    }
)

EVIDENCE_KEYS = frozenset(
    {
        "evidence_log_path",
    }
)

ALLOWED_GATE_KEYS = REQUIRED_GATE_KEYS | EVIDENCE_KEYS | {
    "planned_test_paths",
    "case_names",
    "case_name_pattern",
}

ALLOWED_VERIFICATION_KINDS = frozenset(
    {
        "unit_test",
        "integration_test",
        "fault_injection",
        "ci_parity",
        "benchmark",
    }
)

FIXED_MUST_NOT_CLAIM = "Do not claim PASS without a recorded run"

EXPECTED_TOP_LEVEL_KEYS = frozenset(
    {
        "version",
        "source",
        "gates",
    }
)

ALLOWED_TOP_LEVEL_KEYS = EXPECTED_TOP_LEVEL_KEYS | {
    "exclusions",
    "registered_pending",
}

EXCLUSION_KEYS = frozenset({"path", "reason", "not_evidence_for"})

REGISTRATION_KEYS = frozenset(
    {
        "path",
        "reason",
        "owner_track",
        "expires_on",
    }
)

ISSUE_PATTERN = re.compile(r"^#\d+$")

EXPIRY_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

STATE_PATH_MISSING = "PATH_MISSING"
STATE_NOT_RUNNABLE = "NOT_RUNNABLE"
STATE_FAILED = "FAILED"
STATE_PASSED = "PASSED"
STATE_REGISTERED_PENDING = "REGISTERED_PENDING"

STATES = (
    STATE_PATH_MISSING,
    STATE_NOT_RUNNABLE,
    STATE_FAILED,
    STATE_PASSED,
)

# The two states an approved-but-unimplemented plan item may sit in without
# turning the gate red. FAILED is deliberately absent: a recorded failing run
# is never excused by a registration.
REGISTRABLE_STATES = frozenset({STATE_PATH_MISSING, STATE_NOT_RUNNABLE})

EXIT_OK = 0
EXIT_INVALID_REGISTRY = 1
EXIT_FILE_ERROR = 2
EXIT_FAILED = 3
EXIT_NOT_RUNNABLE = 4
EXIT_PATH_MISSING = 5

# A FAILED gate outranks a NOT_RUNNABLE gate, which outranks a missing one:
# the report must name the most actionable problem, never the mildest.
EXIT_CODE_BY_STATE = (
    (STATE_FAILED, EXIT_FAILED),
    (STATE_NOT_RUNNABLE, EXIT_NOT_RUNNABLE),
    (STATE_PATH_MISSING, EXIT_PATH_MISSING),
)

RT_MENTION_PATTERN = re.compile(r"\brt[-_](\d{2})\b", re.IGNORECASE)

# A gate's evidence is a test *case*, not a filename. These patterns find the
# cases a Rust file actually declares: a `#[test]` or `#[tokio::test]`
# attribute (optionally with arguments) followed by the test function, even
# when other attributes sit between the test attribute and the `fn`.
RUST_TEST_PATTERN = re.compile(
    r"^[ \t]*#\[[ \t]*(?:tokio::)?test[ \t]*(?:\([^\]]*\))?\][ \t]*\n"
    r"(?:[ \t]*#\[[^\]]*\][ \t]*\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?(?:async[ \t]+)?fn[ \t]+"
    r"(?:r#)?([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)

# libtest prints one line per executed case: `test <name> ... ok`. Only those
# lines prove a case actually ran; a zero-test `exit 0` proves nothing.
PASSED_CASE_PATTERN = re.compile(
    r"^test[ \t]+(\S+)[ \t]+\.\.\.[ \t]+ok[ \t]*$",
    re.MULTILINE,
)

SCANNED_SUFFIXES = frozenset({".rs", ".py"})

SKIPPED_DIRECTORY_NAMES = frozenset(
    {".git", "target", "node_modules", "__pycache__", ".venv"}
)

RUN_TIMEOUT_SECONDS = 1800

DIAGNOSTIC_TAIL_LINES = 40

# Cold-cache staging/build races in `cargo test` are the only known flake, and
# a retry is only legal when Cargo positively reports a pre-test compile
# failure. Anything else -- including every assertion failure -- is final.
MAX_RUST_BUILD_ATTEMPTS = 2

RUST_BUILD_FAILURE_MARKER = "error: could not compile "

LIBTEST_RUNNING_PATTERN = re.compile(r"(?m)^running\s+\d+\s+tests?\s*$")

LIBTEST_FAILED_CASE_PATTERN = re.compile(
    r"(?m)^test\s+\S+\s+\.\.\.\s+FAILED\s*$"
)

LIBTEST_FAILED_RESULT_PATTERN = re.compile(r"(?m)^test result:\s+FAILED\.")


def _combined_process_output(completed: subprocess.CompletedProcess) -> str:
    """Combine stdout and stderr without discarding either stream."""
    stdout = completed.stdout or ""
    stderr = completed.stderr or ""

    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")

    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")

    return (
        "[stdout]\n"
        + stdout
        + "\n[stderr]\n"
        + stderr
    )


def report_subprocess_failure(
    relative: str,
    completed: subprocess.CompletedProcess,
) -> None:
    """Persist complete failed subprocess output and print its final 40 lines."""
    output = _combined_process_output(completed)

    diagnostic_path: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            errors="replace",
            prefix="rt-gate-failure-",
            suffix=".log",
            delete=False,
        ) as diagnostic_file:
            diagnostic_file.write(output)
            diagnostic_file.flush()
            diagnostic_path = diagnostic_file.name
    except OSError as exc:
        print(
            f"RT DIAGNOSTIC: unable to persist subprocess output: {exc}",
            file=sys.stderr,
        )

    print(
        f"RT SUBPROCESS FAILED: {relative} "
        f"exit_code={completed.returncode}",
        file=sys.stderr,
    )

    if diagnostic_path is not None:
        print(
            f"RT FULL OUTPUT: {diagnostic_path}",
            file=sys.stderr,
        )

    lines = output.splitlines()

    print(
        f"RT OUTPUT TAIL (last {DIAGNOSTIC_TAIL_LINES} lines):",
        file=sys.stderr,
    )

    for line in lines[-DIAGNOSTIC_TAIL_LINES:]:
        print(line, file=sys.stderr)


def is_retryable_rust_build_failure(
    completed: subprocess.CompletedProcess,
) -> bool:
    """Return True only for positively identified pre-test build failures.

    A pass/fail verdict may not be retried, so this is fail-closed: Cargo must
    name a compile failure, and no libtest run marker may appear. A test that
    prints the marker string still executed, so it still never retries.
    """
    if completed.returncode == 0:
        return False

    output = _combined_process_output(completed)

    if RUST_BUILD_FAILURE_MARKER not in output:
        return False

    if LIBTEST_RUNNING_PATTERN.search(output):
        return False

    if LIBTEST_FAILED_CASE_PATTERN.search(output):
        return False

    if LIBTEST_FAILED_RESULT_PATTERN.search(output):
        return False

    return True


def _error(code: str, message: str) -> str:
    """Create a stable, machine-greppable validation diagnostic."""
    return f"{code}: {message}"


def _is_nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_relative_posix_path(value: Any) -> bool:
    """Return True when value is a safe repo-relative forward-slash path."""
    if not _is_nonempty_string(value):
        return False

    if (
        Path(value).is_absolute()
        or "\\" in value
        or value.startswith("/")
        or any(
            component in {"", ".", ".."}
            for component in value.split("/")
        )
    ):
        return False

    return True

def validate_exclusions(raw: Any) -> list[str]:
    """Return every discoverable error in the optional `exclusions` block."""

    errors: list[str] = []

    if not isinstance(raw, list):
        return [
            _error(
                "E_EXCLUSIONS_TYPE",
                "exclusions must be an array when present.",
            )
        ]

    for index, item in enumerate(raw):
        position = f"exclusions[{index}]"

        if not isinstance(item, dict):
            errors.append(
                _error(
                    "E_EXCLUSION_TYPE",
                    f"{position} must be an object.",
                )
            )
            continue

        for key in sorted(EXCLUSION_KEYS - set(item)):
            errors.append(
                _error(
                    "E_EXCLUSION_MISSING_KEY",
                    f"{position} is missing required key: {key}.",
                )
            )

        for key in sorted(set(item) - EXCLUSION_KEYS):
            errors.append(
                _error(
                    "E_EXCLUSION_UNKNOWN_KEY",
                    f"{position} contains unknown key: {key}.",
                )
            )

        if not _is_relative_posix_path(item.get("path")):
            errors.append(
                _error(
                    "E_EXCLUSION_PATH",
                    f"{position} path must be a relative forward-slash "
                    "path without empty, '.' or '..' components.",
                )
            )

        if not _is_nonempty_string(item.get("reason")):
            errors.append(
                _error(
                    "E_EXCLUSION_REASON",
                    f"{position} reason must be a non-empty string.",
                )
            )

        not_evidence_for = item.get("not_evidence_for")

        if (
            not isinstance(not_evidence_for, list)
            or not not_evidence_for
            or any(
                not isinstance(gate_id, str)
                or gate_id not in EXPECTED_IDS
                for gate_id in not_evidence_for
            )
        ):
            errors.append(
                _error(
                    "E_EXCLUSION_NOT_EVIDENCE_FOR",
                    f"{position} not_evidence_for must be a non-empty "
                    "array of RT-01..RT-20 ids.",
                )
            )

    return errors

def _is_iso_date(value: Any) -> bool:
    """True when value is a real YYYY-MM-DD calendar date."""
    if not isinstance(value, str) or EXPIRY_PATTERN.fullmatch(value) is None:
        return False

    try:
        date.fromisoformat(value)
    except ValueError:
        return False

    return True


def validate_registered_pending(
    raw: Any,
    planned_by_id: dict[str, str],
) -> list[str]:
    """Return every discoverable error in the `registered_pending` block.

    `planned_by_id` maps a valid gate id to its planned_test_path, so an entry
    that points somewhere its owner track does not plan is an error rather
    than an entry nobody will ever look at again.
    """

    errors: list[str] = []

    if not isinstance(raw, list):
        return [
            _error(
                "E_REGISTRATION_TYPE",
                "registered_pending must be an array when present.",
            )
        ]

    seen_paths: set[str] = set()

    for index, item in enumerate(raw):
        position = f"registered_pending[{index}]"

        if not isinstance(item, dict):
            errors.append(
                _error(
                    "E_REGISTRATION_ENTRY_TYPE",
                    f"{position} must be an object.",
                )
            )
            continue

        for key in sorted(REGISTRATION_KEYS - set(item)):
            errors.append(
                _error(
                    "E_REGISTRATION_MISSING_KEY",
                    f"{position} is missing required key: {key}.",
                )
            )

        for key in sorted(set(item) - REGISTRATION_KEYS):
            errors.append(
                _error(
                    "E_REGISTRATION_UNKNOWN_KEY",
                    f"{position} contains unknown key: {key}.",
                )
            )

        path = item.get("path")

        if not _is_relative_posix_path(path):
            errors.append(
                _error(
                    "E_REGISTRATION_PATH",
                    f"{position} path must be a relative forward-slash "
                    "path without empty, '.' or '..' components.",
                )
            )
        elif path in seen_paths:
            errors.append(
                _error(
                    "E_REGISTRATION_DUPLICATE",
                    f"{position} registers {path} twice.",
                )
            )
        else:
            seen_paths.add(path)

        if not _is_nonempty_string(item.get("reason")):
            errors.append(
                _error(
                    "E_REGISTRATION_REASON",
                    f"{position} reason must be a non-empty string.",
                )
            )

        owner_track = item.get("owner_track")

        if not isinstance(owner_track, str) or owner_track not in EXPECTED_IDS:
            errors.append(
                _error(
                    "E_REGISTRATION_OWNER_TRACK",
                    f"{position} owner_track must be one of RT-01..RT-20.",
                )
            )
        elif (
            isinstance(path, str)
            and owner_track in planned_by_id
            and planned_by_id[owner_track] != path
        ):
            errors.append(
                _error(
                    "E_REGISTRATION_PATH_MISMATCH",
                    f"{position} registers {path} but "
                    f"{owner_track} plans "
                    f"{planned_by_id[owner_track]}.",
                )
            )

        if not _is_iso_date(item.get("expires_on")):
            errors.append(
                _error(
                    "E_REGISTRATION_EXPIRY",
                    f"{position} expires_on must be a real YYYY-MM-DD date.",
                )
            )

    return errors


def validate_registry(data: Any) -> list[str]:
    """Return every discoverable validation error in a registry."""

    errors: list[str] = []

    if not isinstance(data, dict):
        return [
            _error(
                "E_TOP_LEVEL_TYPE",
                "Registry must be a JSON object.",
            )
        ]

    top_level_keys = set(data)

    for key in sorted(EXPECTED_TOP_LEVEL_KEYS - top_level_keys):
        errors.append(
            _error(
                "E_TOP_LEVEL_MISSING_KEY",
                f"Missing top-level key: {key}",
            )
        )

    for key in sorted(top_level_keys - ALLOWED_TOP_LEVEL_KEYS):
        errors.append(
            _error(
                "E_TOP_LEVEL_UNKNOWN_KEY",
                f"Unknown top-level key: {key}",
            )
        )

    if "exclusions" in top_level_keys:
        errors.extend(validate_exclusions(data.get("exclusions")))

    version = data.get("version")

    if type(version) is not int or version != 1:
        errors.append(
            _error(
                "E_VERSION",
                "version must be integer 1.",
            )
        )

    if not _is_nonempty_string(data.get("source")):
        errors.append(
            _error(
                "E_SOURCE",
                "source must be a non-empty string.",
            )
        )

    gates = data.get("gates")

    if not isinstance(gates, list):
        errors.append(
            _error(
                "E_GATES_TYPE",
                "gates must be an array.",
            )
        )
        return errors

    if len(gates) != len(EXPECTED_IDS):
        errors.append(
            _error(
                "E_GATE_COUNT",
                f"Expected exactly {len(EXPECTED_IDS)} gates; "
                f"found {len(gates)}.",
            )
        )

    observed_ids: list[str] = []
    seen_ids: set[str] = set()
    seen_paths: dict[str, str] = {}

    for index, gate in enumerate(gates):
        position = f"gates[{index}]"

        if not isinstance(gate, dict):
            errors.append(
                _error(
                    "E_GATE_TYPE",
                    f"{position} must be an object.",
                )
            )
            continue

        gate_keys = set(gate)

        for key in sorted(REQUIRED_GATE_KEYS - gate_keys):
            errors.append(
                _error(
                    "E_GATE_MISSING_KEY",
                    f"{position} is missing required key: {key}.",
                )
            )

        for key in sorted(gate_keys - ALLOWED_GATE_KEYS):
            errors.append(
                _error(
                    "E_GATE_UNKNOWN_KEY",
                    f"{position} contains unknown key: {key}.",
                )
            )

        gate_id = gate.get("id")

        if not isinstance(gate_id, str) or gate_id not in EXPECTED_IDS:
            errors.append(
                _error(
                    "E_GATE_ID",
                    f"{position} has invalid id: {gate_id!r}.",
                )
            )
        else:
            observed_ids.append(gate_id)

            if gate_id in seen_ids:
                errors.append(
                    _error(
                        "E_DUPLICATE_ID",
                        f"Duplicate gate id: {gate_id}.",
                    )
                )
            else:
                seen_ids.add(gate_id)

        title = gate.get("title")

        if not _is_nonempty_string(title):
            errors.append(
                _error(
                    "E_TITLE",
                    f"{position} title must be a non-empty string.",
                )
            )

        verification_kind = gate.get("verification_kind")

        if verification_kind not in ALLOWED_VERIFICATION_KINDS:
            errors.append(
                _error(
                    "E_VERIFICATION_KIND",
                    f"{position} has invalid verification_kind: "
                    f"{verification_kind!r}.",
                )
            )

        primary_issues = gate.get("primary_issues")

        if (
            not isinstance(primary_issues, list)
            or not primary_issues
            or any(
                not isinstance(issue, str)
                or ISSUE_PATTERN.fullmatch(issue) is None
                for issue in primary_issues
            )
        ):
            errors.append(
                _error(
                    "E_PRIMARY_ISSUES",
                    f"{position} primary_issues must be a non-empty "
                    "array of #<digits> strings.",
                )
            )

        planned_path = gate.get("planned_test_path")

        if not _is_nonempty_string(planned_path):
            errors.append(
                _error(
                    "E_PLANNED_PATH",
                    f"{position} planned_test_path must be non-empty.",
                )
            )
        else:
            path = Path(planned_path)

            valid_path = (
                not path.is_absolute()
                and "\\" not in planned_path
                and not planned_path.startswith("/")
                and all(
                    component not in {"", ".", ".."}
                    for component in planned_path.split("/")
                )
            )

            if not valid_path:
                errors.append(
                    _error(
                        "E_PLANNED_PATH_FORMAT",
                        f"{position} planned_test_path must be a "
                        "relative forward-slash path without "
                        "empty, '.' or '..' components.",
                    )
                )

            if planned_path in seen_paths:
                errors.append(
                    _error(
                        "E_DUPLICATE_PATH",
                        f"{position} planned_test_path duplicates "
                        f"{seen_paths[planned_path]}: {planned_path}.",
                    )
                )
            else:
                seen_paths[planned_path] = position

        planned_paths = gate.get("planned_test_paths")

        if planned_paths is not None:
            if (
                not isinstance(planned_paths, list)
                or not planned_paths
                or any(
                    not _is_relative_posix_path(item)
                    for item in planned_paths
                )
            ):
                errors.append(
                    _error(
                        "E_PLANNED_PATHS",
                        f"{position} planned_test_paths must be a non-empty "
                        "array of relative forward-slash paths.",
                    )
                )

        case_names = gate.get("case_names")

        if case_names is not None and (
            not isinstance(case_names, list)
            or not case_names
            or any(not _is_nonempty_string(item) for item in case_names)
        ):
            errors.append(
                _error(
                    "E_CASE_NAMES",
                    f"{position} case_names must be a non-empty array of "
                    "non-empty strings.",
                )
            )

        case_name_pattern = gate.get("case_name_pattern")

        if case_name_pattern is not None:
            if not _is_nonempty_string(case_name_pattern):
                errors.append(
                    _error(
                        "E_CASE_NAME_PATTERN",
                        f"{position} case_name_pattern must be a non-empty "
                        "string.",
                    )
                )
            else:
                try:
                    re.compile(case_name_pattern)
                except re.error as exc:
                    errors.append(
                        _error(
                            "E_CASE_NAME_PATTERN",
                            f"{position} case_name_pattern is not a valid "
                            f"regex: {exc}.",
                        )
                    )

        must_not_claim = gate.get("must_not_claim")

        if must_not_claim != FIXED_MUST_NOT_CLAIM:
            errors.append(
                _error(
                    "E_MUST_NOT_CLAIM",
                    f"{position} must_not_claim must equal "
                    f"{FIXED_MUST_NOT_CLAIM!r}.",
                )
            )

        for key in sorted(EVIDENCE_KEYS & gate_keys):
            if not _is_nonempty_string(gate[key]):
                errors.append(
                    _error(
                        "E_EVIDENCE_FIELD",
                        f"{position} {key} must be a non-empty string.",
                    )
                )

    if "registered_pending" in top_level_keys:
        planned_by_id = {
            gate["id"]: gate["planned_test_path"]
            for gate in gates
            if isinstance(gate, dict)
            and isinstance(gate.get("id"), str)
            and gate["id"] in EXPECTED_IDS
            and _is_nonempty_string(gate.get("planned_test_path"))
        }

        errors.extend(
            validate_registered_pending(
                data.get("registered_pending"),
                planned_by_id,
            )
        )

    expected_id_set = set(EXPECTED_IDS)
    observed_id_set = set(observed_ids)

    if observed_id_set != expected_id_set:
        missing = sorted(expected_id_set - observed_id_set)
        unexpected = sorted(observed_id_set - expected_id_set)

        errors.append(
            _error(
                "E_ID_SET",
                f"Gate IDs must be exactly RT-01..RT-20; "
                f"missing={missing}, unexpected={unexpected}.",
            )
        )

    if (
        len(observed_ids) == len(EXPECTED_IDS)
        and observed_ids != list(EXPECTED_IDS)
    ):
        errors.append(
            _error(
                "E_ID_ORDER",
                "Gate IDs must appear in contiguous ascending order "
                "from RT-01 through RT-20.",
            )
        )

    return errors


def validation_exit_code(errors: list[str]) -> int:
    """Map validation verdicts to the documented CLI exit codes."""
    return EXIT_INVALID_REGISTRY if errors else EXIT_OK


def exclusion_paths(data: Any) -> set[str]:
    """Return the registry's excluded paths, ignoring malformed entries."""
    paths: set[str] = set()

    if not isinstance(data, dict):
        return paths

    exclusions = data.get("exclusions")

    if not isinstance(exclusions, list):
        return paths

    for item in exclusions:
        if isinstance(item, dict) and _is_relative_posix_path(
            item.get("path")
        ):
            paths.add(item["path"])

    return paths


def registrations(data: Any) -> dict[str, dict[str, Any]]:
    """Map registered paths to their entries, ignoring malformed ones."""
    found: dict[str, dict[str, Any]] = {}

    if not isinstance(data, dict):
        return found

    entries = data.get("registered_pending")

    if not isinstance(entries, list):
        return found

    for item in entries:
        if isinstance(item, dict) and _is_relative_posix_path(
            item.get("path")
        ):
            found[item["path"]] = item

    return found


def discover_rt_mentions(repo_root: Path) -> dict[str, list[str]]:
    """Map each RT id to repo-relative paths that mention it.

    This is attribution only, never evidence: a mention says "this file talks
    about RT-07", not "RT-07 passed". Excluded paths are dropped by the
    caller, which is what keeps `rt_scenarios.rs`'s `rt_01..rt_17` out of
    RT-01..RT-17.
    """
    wanted = set(EXPECTED_IDS)
    mentions: dict[str, set[str]] = {gate_id: set() for gate_id in wanted}

    for current, directory_names, file_names in os.walk(repo_root):
        directory_names[:] = sorted(
            name
            for name in directory_names
            if name not in SKIPPED_DIRECTORY_NAMES
        )

        for file_name in file_names:
            path = Path(current) / file_name

            if path.suffix not in SCANNED_SUFFIXES:
                continue

            numbers = set(RT_MENTION_PATTERN.findall(file_name))

            if not numbers:
                try:
                    text = path.read_text(
                        encoding="utf-8",
                        errors="ignore",
                    )
                except OSError:
                    continue

                numbers = set(RT_MENTION_PATTERN.findall(text))

            relative = path.relative_to(repo_root).as_posix()

            for number in numbers:
                gate_id = f"RT-{number}"

                if gate_id in mentions:
                    mentions[gate_id].add(relative)

    return {
        gate_id: sorted(found)
        for gate_id, found in mentions.items()
    }


def mentioned_outside_exclusions(
    gate_id: str,
    mentions: dict[str, list[str]],
    excluded: set[str],
) -> list[str]:
    """Return mentions of a gate that no exclusion covers."""
    return [
        path
        for path in mentions.get(gate_id, [])
        if path not in excluded
    ]


def ignored_only(path: Path) -> bool:
    """True when a Rust test file's tests are all `#[ignore]`d.

    ponytail: textual heuristic, not a parser. It only decides the no-run
    verdict; `--run` stays authoritative because cargo decides what runs.
    """
    if path.suffix != ".rs":
        return False

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False

    ignore_count = text.count("#[ignore")
    test_count = text.count("#[test]") + text.count("#[tokio::test")

    return test_count > 0 and ignore_count >= test_count


def candidate_paths(gate: dict[str, Any]) -> list[str]:
    """Return all declared evidence candidate paths (planned_test_path + planned_test_paths)."""
    candidates: list[str] = []
    legacy = gate.get("planned_test_path")
    if _is_nonempty_string(legacy):
        candidates.append(legacy)
    declared = gate.get("planned_test_paths")
    if isinstance(declared, list):
        candidates.extend(item for item in declared if _is_nonempty_string(item))
    return list(dict.fromkeys(candidates))


def discover_rust_cases(path: Path) -> list[str]:
    """Return the `#[test]`/`#[tokio::test]` case names a file declares."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    return RUST_TEST_PATTERN.findall(text)


def discover_python_cases(path: Path) -> list[str]:
    """Return pytest functions named test_*, including TestCase methods."""
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except (OSError, UnicodeError, SyntaxError):
        return []

    definitions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    ]
    return [
        node.name
        for node in sorted(definitions, key=lambda item: item.lineno)
    ]


def case_selected(gate: dict[str, Any], case_name: str) -> bool:
    """True when a declared case matches the gate's name filter."""
    names = gate.get("case_names")
    pattern = gate.get("case_name_pattern")

    if not names and not pattern:
        return True

    exact = isinstance(names, list) and case_name in names
    matched = (
        bool(pattern)
        and re.fullmatch(pattern, case_name) is not None
    )

    return exact or matched


def discover_gate_tests(
    gate: dict[str, Any],
    repo_root: Path,
    excluded: set[str],
) -> dict[str, Any]:
    """Locate concrete test targets and verify all declared case_names exist."""
    candidates = candidate_paths(gate)
    existing: list[str] = []
    excluded_paths: list[str] = []
    discovered: list[tuple[str, str]] = []
    for relative in candidates:
        if relative in excluded:
            excluded_paths.append(relative)
            continue
        target = repo_root / relative
        if not target.is_file():
            continue
        existing.append(relative)
        if target.suffix == ".rs":
            for name in discover_rust_cases(target):
                if case_selected(gate, name):
                    discovered.append((relative, name))
        elif target.suffix == ".py":
            for name in discover_python_cases(target):
                if case_selected(gate, name):
                    discovered.append((relative, name))
        else:
            discovered.append((relative, ""))
    declared_cases = [
        name for name in (gate.get("case_names") or []) if _is_nonempty_string(name)
    ]
    found_names = {case_name for _, case_name in discovered if case_name}
    missing_cases = [name for name in declared_cases if name not in found_names]
    missing_paths = [
        p for p in candidates if p not in existing and p not in excluded_paths
    ]
    return {
        "candidates": candidates,
        "existing": existing,
        "excluded": excluded_paths,
        "discovered": discovered,
        "missing_cases": missing_cases,
        "missing_paths": missing_paths,
    }


def run_rust_target(
    relative: str,
    cases: list[str],
    repo_root: Path,
) -> tuple[Any, ...]:
    """Run one Rust integration target with build-only retry."""
    parts = Path(relative).parts

    if len(parts) < 4 or parts[0] != "crates":
        return (
            STATE_NOT_RUNNABLE,
            "cannot map a Rust test path outside crates/<crate>/tests/",
            None,
            None,
            0,
            [],
        )

    manifest = repo_root / parts[0] / parts[1] / "Cargo.toml"
    command = [
        "cargo",
        "test",
        "--manifest-path",
        str(manifest),
        "--test",
        Path(relative).stem,
        "--",
        "--include-ignored",
        "--nocapture",
    ]
    rendered = shlex.join(command)

    started = time.monotonic()
    attempts: list[dict[str, Any]] = []
    completed: subprocess.CompletedProcess | None = None

    for attempt_number in range(1, MAX_RUST_BUILD_ATTEMPTS + 1):
        attempt_started = time.monotonic()

        try:
            completed = subprocess.run(
                command,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=RUN_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            duration_ms = int(
                (time.monotonic() - started) * 1000
            )
            return (
                STATE_NOT_RUNNABLE,
                f"runner unavailable: {exc}",
                rendered,
                None,
                duration_ms,
                attempts,
            )

        attempt_duration_ms = int(
            (time.monotonic() - attempt_started) * 1000
        )

        retryable = is_retryable_rust_build_failure(completed)

        retry_scheduled = (
            retryable
            and attempt_number < MAX_RUST_BUILD_ATTEMPTS
        )

        if completed.returncode == 0:
            classification = "success"
        elif retryable:
            classification = "build_failure"
        else:
            classification = "test_or_non_build_failure"

        attempts.append(
            {
                "attempt": attempt_number,
                "exit_code": completed.returncode,
                "classification": classification,
                "retry_scheduled": retry_scheduled,
                "duration_ms": attempt_duration_ms,
                "stdout": completed.stdout or "",
                "stderr": completed.stderr or "",
            }
        )

        if completed.returncode != 0:
            report_subprocess_failure(relative, completed)

        if not retry_scheduled:
            break

        print(
            f"RT BUILD RETRY: {relative} "
            f"attempt={attempt_number} "
            f"exit_code={completed.returncode} "
            f"next_attempt={attempt_number + 1}/"
            f"{MAX_RUST_BUILD_ATTEMPTS}"
        )

    duration_ms = int((time.monotonic() - started) * 1000)

    if completed is None:
        return (
            STATE_NOT_RUNNABLE,
            f"{relative}: no subprocess result recorded",
            rendered,
            None,
            duration_ms,
            attempts,
        )

    executed = set(
        PASSED_CASE_PATTERN.findall(completed.stdout or "")
    )

    if completed.returncode != 0:
        return (
            STATE_FAILED,
            (
                f"{relative}: recorded run exited "
                f"{completed.returncode} after "
                f"{len(attempts)} attempt(s)"
            ),
            rendered,
            completed.returncode,
            duration_ms,
            attempts,
        )

    if not cases:
        if executed:
            return (
                STATE_PASSED,
                f"{relative}: executed {len(executed)} case(s)",
                rendered,
                0,
                duration_ms,
                attempts,
            )

        return (
            STATE_NOT_RUNNABLE,
            f"{relative}: no test case executed",
            rendered,
            0,
            duration_ms,
            attempts,
        )

    missing = [
        name for name in cases
        if name not in executed
    ]

    if missing:
        return (
            STATE_NOT_RUNNABLE,
            f"{relative}: cases never executed: {', '.join(missing)}",
            rendered,
            0,
            duration_ms,
            attempts,
        )

    return (
        STATE_PASSED,
        f"{relative}: executed {', '.join(cases)}",
        rendered,
        0,
        duration_ms,
        attempts,
    )


def run_python_target(
    relative: str,
    cases: list[str],
    repo_root: Path,
) -> tuple[Any, ...]:
    """Run one pytest target; zero collected cases is never a pass."""
    command = [
        sys.executable,
        "-X",
        "utf8",
        "-m",
        "pytest",
        str(repo_root / relative),
        "-v",
    ]
    rendered = shlex.join(command)
    started = time.monotonic()

    try:
        completed = subprocess.run(
            command,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=RUN_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return (
            STATE_NOT_RUNNABLE,
            f"runner unavailable: {exc}",
            rendered,
            None,
            int((time.monotonic() - started) * 1000),
            [],
        )

    duration_ms = int((time.monotonic() - started) * 1000)

    if completed.returncode != 0:
        report_subprocess_failure(relative, completed)

    if completed.returncode != 0:
        return (
            STATE_FAILED,
            f"{relative}: recorded run exited {completed.returncode}",
            rendered,
            completed.returncode,
            duration_ms,
            [{
                "attempt": 1,
                "exit_code": completed.returncode,
                "classification": "test_or_non_build_failure",
                "retry_scheduled": False,
                "duration_ms": duration_ms,
                "stdout": completed.stdout or "",
                "stderr": completed.stderr or "",
            }],
        )

    attempt = {
        "attempt": 1,
        "exit_code": completed.returncode,
        "classification": "success",
        "retry_scheduled": False,
        "duration_ms": duration_ms,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
    }

    executed = set(re.findall(
        r"::(test_[A-Za-z0-9_]+)(?:\[[^\]]*\])?\s+PASSED",
        completed.stdout or "",
    ))
    missing = [name for name in cases if name not in executed]
    if missing:
        return (
            STATE_NOT_RUNNABLE,
            f"{relative}: pytest did not execute declared case(s): {', '.join(missing)}",
            rendered,
            0,
            duration_ms,
            [attempt],
        )

    if executed and re.search(r"\b[1-9]\d* passed\b", completed.stdout or ""):
        return (
            STATE_PASSED,
            f"{relative}: executed {', '.join(sorted(executed))}",
            rendered,
            0,
            duration_ms,
            [attempt],
        )

    return (
        STATE_NOT_RUNNABLE,
        f"{relative}: pytest executed no cases",
        rendered,
        0,
        duration_ms,
        [attempt],
    )


def run_discovered_tests(
    discovered: list[tuple[str, str]],
    repo_root: Path,
) -> tuple[Any, ...]:
    """Execute every discovered target and aggregate execution attempts."""
    grouped: dict[str, list[str]] = {}

    for relative, case_name in discovered:
        grouped.setdefault(relative, [])

        if case_name:
            grouped[relative].append(case_name)

    commands: list[str] = []
    duration_ms = 0
    all_attempts: list[dict[str, Any]] = []

    for relative, cases in grouped.items():
        target = repo_root / relative

        if target.suffix == ".rs":
            record = run_rust_target(
                relative,
                cases,
                repo_root,
            )
        elif target.suffix == ".py":
            record = run_python_target(
                relative,
                cases,
                repo_root,
            )
        else:
            return (
                STATE_NOT_RUNNABLE,
                f"no runner is defined for {relative}",
                " && ".join(commands) or None,
                None,
                duration_ms,
                all_attempts,
            )

        state, detail, command, exit_code, spent, *extra = record

        target_attempts = extra[0] if extra else []

        if command:
            commands.append(command)

        duration_ms += spent

        for attempt in target_attempts:
            all_attempts.append(
                {
                    "target": relative,
                    **attempt,
                }
            )

        if state != STATE_PASSED:
            return (
                state,
                detail,
                " && ".join(commands) or None,
                exit_code,
                duration_ms,
                all_attempts,
            )

    return (
        STATE_PASSED,
        f"executed {len(discovered)} discovered case(s)",
        " && ".join(commands) or None,
        0,
        duration_ms,
        all_attempts,
    )


Runner = Callable[[list[tuple[str, str]], Path], "tuple[Any, ...]"]


def _classify_gate(
    gate: dict[str, Any],
    repo_root: Path,
    mentions: dict[str, list[str]],
    excluded: set[str],
    runner: Runner | None = None,
) -> dict[str, Any]:
    """Classify one registry gate into exactly one of the four states."""

    gate_id = str(gate.get("id", "<invalid>"))
    planned_path = str(gate.get("planned_test_path", ""))
    discovery = discover_gate_tests(gate, repo_root, excluded)
    discovered = discovery["discovered"]

    result = {
        "id": gate_id,
        "kind": str(gate.get("verification_kind", "<invalid>")),
        "planned_test_path": planned_path,
        "state": STATE_PATH_MISSING,
        "detail": "",
        # Only a runner may fill these in; a gate that never reached a process
        # reports an absent command and exit code rather than an invented one.
        "command": None,
        "exit_code": None,
        "duration_ms": 0,
        "attempts": [],
        "mentions": mentioned_outside_exclusions(
            gate_id,
            mentions,
            excluded,
        ),
        "matched": [
            {"path": path, "case": case_name}
            for path, case_name in discovered
        ],
    }

    if not discovered:
        if discovery["existing"]:
            result["state"] = STATE_NOT_RUNNABLE
            result["detail"] = "candidate paths exist but declare no matching test case"
        else:
            result["detail"] = "no planned_test_path or planned_test_paths exists"
        return result
    missing_paths = discovery.get("missing_paths") or []
    if missing_paths:
        result["state"] = STATE_NOT_RUNNABLE
        result["detail"] = f"declared candidate path(s) missing: {', '.join(missing_paths)}"
        return result
    missing_cases = discovery.get("missing_cases") or []
    if missing_cases:
        result["state"] = STATE_NOT_RUNNABLE
        result["detail"] = f"declared case_names missing from candidate paths: {', '.join(missing_cases)}"
        return result
    if runner is None:
        result["state"] = STATE_NOT_RUNNABLE
        detail = "matching test case(s) discovered; no run recorded"
        ignored = [path for path, _ in discovered if ignored_only(repo_root / path)]
        if ignored:
            detail += f"; all tests in {ignored[0]} are #[ignore]d"
        result["detail"] = detail
        return result

    runner_result = runner(discovered, repo_root)

    state, detail = runner_result[:2]
    record = list(runner_result[2:])

    defaults: list[Any] = [None, None, 0, []]
    record.extend(defaults[len(record):])

    result["state"] = (
        state if state in STATES else STATE_NOT_RUNNABLE
    )
    result["detail"] = detail

    (
        result["command"],
        result["exit_code"],
        result["duration_ms"],
        result["attempts"],
    ) = record[:4]
    return result


def apply_registration(
    result: dict[str, Any],
    entry: dict[str, Any] | None,
    today: date,
) -> dict[str, Any]:
    """Fold a baseline entry into a classified gate result.

    A live entry may only soften PATH_MISSING and NOT_RUNNABLE, and only into
    REGISTERED_PENDING. An expired entry changes nothing, a PASSED gate makes
    the entry stale, and a FAILED gate is never touched.
    """

    if entry is None:
        return result

    owner_track = str(entry.get("owner_track", ""))
    expires_on = entry.get("expires_on")

    result["registration"] = {
        "reason": str(entry.get("reason", "")),
        "owner_track": owner_track,
        "expires_on": str(expires_on),
    }

    if not _is_iso_date(expires_on):
        result["detail"] = (
            f"{result['detail']}; registration expiry is invalid"
        )
        return result

    if today >= date.fromisoformat(expires_on):
        result["detail"] = (
            f"{result['detail']}; registration expired on {expires_on}"
        )
        return result

    if result["state"] == STATE_PASSED:
        result["stale_registration"] = True
        result["detail"] = (
            f"{result['detail']}; registered until {expires_on} but now "
            "PASSED: delete the stale entry"
        )
        return result

    if result["state"] in REGISTRABLE_STATES:
        # The registration is a label on top of the real state, not a
        # replacement for it: keep the underlying state so the tally and the
        # exit code still report the missing or unrunnable gate truthfully.
        result["pending_state"] = result["state"]
        result["state"] = STATE_REGISTERED_PENDING
        result["detail"] = (
            f"registered pending {owner_track} until {expires_on}: "
            f"{result['registration']['reason']}"
        )

    return result


def evaluate_gate(
    gate: dict[str, Any],
    repo_root: Path,
    mentions: dict[str, list[str]],
    excluded: set[str],
    runner: Runner | None = None,
    registered: dict[str, dict[str, Any]] | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    """Classify one gate and apply its baseline registration, if any."""

    result = _classify_gate(gate, repo_root, mentions, excluded, runner)

    return apply_registration(
        result,
        (registered or {}).get(result["planned_test_path"]),
        today or date.today(),
    )


def evaluate_gates(
    data: Any,
    repo_root: Path,
    runner: Runner | None = None,
    scan: bool = True,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Classify every gate in a registry; never fabricates a PASSED state."""

    gates = data.get("gates", []) if isinstance(data, dict) else []
    excluded = exclusion_paths(data)
    registered = registrations(data)
    mentions = discover_rt_mentions(repo_root) if scan else {}

    for gate_id in EXPECTED_IDS:
        mentions.setdefault(gate_id, [])

    results: list[dict[str, Any]] = []

    if not isinstance(gates, list):
        return results

    for gate in gates:
        if not isinstance(gate, dict):
            continue

        results.append(
            evaluate_gate(
                gate,
                repo_root,
                mentions,
                excluded,
                runner,
                registered,
                today,
            )
        )

    return results


def state_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    """Count gates per state, keyed by lower-case state name.

    A REGISTERED_PENDING row is counted twice on purpose: once under its
    label and once under the real state the label annotates
    (`pending_state`). That keeps `path_missing` and `not_runnable` at their
    true values instead of letting a baseline zero them out.
    """

    counts = {
        "passed": 0,
        "failed": 0,
        "not_runnable": 0,
        "path_missing": 0,
        "registered_pending": 0,
    }

    for result in results:
        counts[result["state"].lower()] += 1

        pending_state = result.get("pending_state")

        if pending_state:
            counts[str(pending_state).lower()] += 1

    return counts


def summary_line(results: list[dict[str, Any]]) -> str:
    """Render the one-line machine-greppable RT tally."""
    counts = state_counts(results)
    return (
        f"RT SUMMARY: passed={counts['passed']} "
        f"failed={counts['failed']} "
        f"not_runnable={counts['not_runnable']} "
        f"path_missing={counts['path_missing']} "
        f"registered_pending={counts['registered_pending']}"
    )


def state_exit_code(results: list[dict[str, Any]]) -> int:
    """Map gate states to exit codes; only all-PASSED may return 0.

    A REGISTERED_PENDING row also contributes its underlying state to
    `state_counts`, so a registered-but-absent gate exits 5 and a
    registered-but-unrun gate exits 4 -- the registration never softens the
    code, it only relabels the row.
    """
    counts = state_counts(results)

    for state, code in EXIT_CODE_BY_STATE:
        if counts[state.lower()]:
            return code

    return EXIT_OK


def git_commit_sha(repo_root: Path) -> str:
    """Return HEAD's SHA, or UNKNOWN when git cannot answer.

    An unreadable repository is reported as UNKNOWN. Fabricating a plausible
    SHA would let a report claim a commit it never ran against.
    """
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return UNKNOWN_COMMIT_SHA

    if completed.returncode != 0:
        return UNKNOWN_COMMIT_SHA

    sha = completed.stdout.strip()

    return sha or UNKNOWN_COMMIT_SHA


def build_report(
    results: list[dict[str, Any]],
    repo_root: Path,
    exit_code: int,
) -> dict[str, Any]:
    """Build the JSON report for this run.

    The report is strictly an output. Nothing here reads a previous report,
    so a stale PASSED file can never make this commit look green.
    """
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "commit_sha": git_commit_sha(repo_root),
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "summary": state_counts(results),
        "exit_code": exit_code,
        "gates": [
            {
                "id": result["id"],
                "planned_test_path": result["planned_test_path"],
                "command": result["command"],
                "exit_code": result["exit_code"],
                "state": result["state"],
                "duration_ms": result["duration_ms"],
                "attempts": result.get("attempts", []),
            }
            for result in results
        ],
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    """Write the report as UTF-8 JSON, creating parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def print_summary(
    errors: list[str],
    results: list[dict[str, Any]] | None = None,
) -> None:
    """Print gate rows, the four-state tally, and numbered diagnostics."""

    print("ID      STATE          KIND              PLANNED_TEST_PATH")

    for result in results or []:
        print(
            f"{result['id']:<7} "
            f"{result['state']:<14} "
            f"{result['kind']:<17} "
            f"{result['planned_test_path']}"
        )

        if result["detail"]:
            print(f"        note: {result['detail']}")

        for match in result.get("matched", []):
            case = match["case"] or "<whole file>"
            print(f"        matched: {match['path']} :: {case}")

        for attempt in result.get("attempts", []):
            target = attempt.get("target", result["planned_test_path"])
            print(
                f"        attempt: target={target} "
                f"number={attempt['attempt']} "
                f"exit_code={attempt['exit_code']} "
                f"classification={attempt['classification']} "
                f"retry_scheduled={attempt['retry_scheduled']}"
            )

    if results is not None:
        print()
        print(summary_line(results))

    if errors:
        print()
        print("ERRORS")

        for number, error in enumerate(errors, start=1):
            print(f"{number}. {error}")

    if results and not errors:
        counts = state_counts(results)
        tally = (
            f"passed={counts['passed']} failed={counts['failed']} "
            f"not_runnable={counts['not_runnable']} "
            f"path_missing={counts['path_missing']} "
            f"registered_pending={counts['registered_pending']}"
        )

        print()

        if counts["passed"] == len(results):
            print(
                "RT gate evaluation: PASS "
                f"({tally}; {counts['passed']}/{len(results)} recorded runs)"
            )
        else:
            print(
                f"RT gate evaluation: NOT READY ({tally}); "
                "a gate counts as PASSED only after a recorded run exited 0, "
                "and a registration never counts as one."
            )


def make_valid_fixture() -> dict[str, Any]:
    """Build a valid minimal in-memory registry fixture."""

    gates = []

    for number, gate_id in enumerate(EXPECTED_IDS, start=1):
        gates.append(
            {
                "id": gate_id,
                "title": f"Fixture gate {number}",
                "primary_issues": ["#2180"],
                "verification_kind": "unit_test",
                "planned_test_path": (
                    f"scripts/ci/tests/fixture_rt_{number:02d}.py"
                ),
                "must_not_claim": FIXED_MUST_NOT_CLAIM,
            }
        )

    return {
        "version": 1,
        "source": "research_reports/ARCH_FREEZE_2180_2186_V3.md",
        "gates": gates,
    }


def run_self_test() -> int:
    """Exercise validator verdicts and expected exit codes in memory."""

    base = make_valid_fixture()

    cases: list[tuple[str, dict[str, Any], int]] = []

    cases.append(
        (
            "valid minimal registry",
            base,
            0,
        )
    )

    wrong_count = make_valid_fixture()
    wrong_count["gates"].pop()

    cases.append(
        (
            "wrong gate count",
            wrong_count,
            1,
        )
    )

    duplicate_id = make_valid_fixture()
    duplicate_id["gates"][1]["id"] = "RT-01"

    cases.append(
        (
            "duplicate id",
            duplicate_id,
            1,
        )
    )

    unknown_key = make_valid_fixture()
    unknown_key["gates"][0]["unexpected"] = "value"

    cases.append(
        (
            "unknown gate key",
            unknown_key,
            1,
        )
    )

    bad_kind = make_valid_fixture()
    bad_kind["gates"][0]["verification_kind"] = "manual"

    cases.append(
        (
            "bad verification_kind",
            bad_kind,
            1,
        )
    )

    failures: list[str] = []

    for name, fixture, expected_exit_code in cases:
        errors = validate_registry(fixture)
        actual_exit_code = validation_exit_code(errors)

        if actual_exit_code != expected_exit_code:
            failures.append(
                f"{name}: expected exit {expected_exit_code}, "
                f"got {actual_exit_code}; errors={errors}"
            )

        if name == "duplicate id" and not any(
            error.startswith("E_DUPLICATE_ID:")
            for error in errors
        ):
            failures.append(
                "duplicate id: E_DUPLICATE_ID was not emitted."
            )

        if name == "unknown gate key" and not any(
            error.startswith("E_GATE_UNKNOWN_KEY:")
            for error in errors
        ):
            failures.append(
                "unknown gate key: E_GATE_UNKNOWN_KEY was not emitted."
            )

        if name == "bad verification_kind" and not any(
            error.startswith("E_VERIFICATION_KIND:")
            for error in errors
        ):
            failures.append(
                "bad verification_kind: "
                "E_VERIFICATION_KIND was not emitted."
            )

    if failures:
        print("SELF-TEST FAILED")

        for number, failure in enumerate(failures, start=1):
            print(f"{number}. {failure}")

        return 1

    failures = run_state_self_test()

    if failures:
        print("STATE SELF-TEST FAILED")

        for number, failure in enumerate(failures, start=1):
            print(f"{number}. {failure}")

        return 1

    print("SELF-TEST OK")
    return 0


def run_state_self_test() -> list[str]:
    """Exercise the four-state classifier against a throwaway tree."""

    failures: list[str] = []

    def check(
        name: str,
        condition: bool,
        detail: str = "",
    ) -> None:
        if not condition:
            failures.append(f"{name}: {detail}".strip(": "))

    with tempfile.TemporaryDirectory() as raw_root:
        root = Path(raw_root)

        # 1. Nothing landed: every gate is PATH_MISSING, exit 5.
        missing = evaluate_gates(make_valid_fixture(), root, scan=False)
        counts = state_counts(missing)

        check(
            "all missing state",
            counts["path_missing"] == len(EXPECTED_IDS),
            f"counts={counts}",
        )
        check(
            "all missing summary",
            summary_line(missing)
            == "RT SUMMARY: passed=0 failed=0 not_runnable=0 "
            "path_missing=20 registered_pending=0",
            summary_line(missing),
        )
        check(
            "all missing exit",
            state_exit_code(missing) == EXIT_PATH_MISSING,
            f"exit={state_exit_code(missing)}",
        )

        # 2. An excluded path is never evidence, even when it mentions RT-01.
        scenarios = root / "crates/bmcp-server/tests/rt_scenarios.rs"
        scenarios.parent.mkdir(parents=True, exist_ok=True)
        scenarios.write_text(
            "#[test]\nfn rt_01_readiness_only_after_bind() {}\n",
            encoding="utf-8",
        )

        excluded_registry = make_valid_fixture()
        excluded_registry["exclusions"] = [
            {
                "path": "crates/bmcp-server/tests/rt_scenarios.rs",
                "reason": "rt_01..rt_17 are a different namespace",
                "not_evidence_for": [
                    f"RT-{number:02d}" for number in range(1, 18)
                ],
            }
        ]

        excluded_results = evaluate_gates(excluded_registry, root)

        check(
            "excluded file is not evidence",
            excluded_results[0]["state"] == STATE_PATH_MISSING,
            excluded_results[0]["state"],
        )
        check(
            "excluded mention is dropped",
            excluded_results[0]["mentions"] == [],
            str(excluded_results[0]["mentions"]),
        )

        excluded_as_plan = make_valid_fixture()
        excluded_as_plan["exclusions"] = excluded_registry["exclusions"]
        excluded_as_plan["gates"][0]["planned_test_path"] = (
            "crates/bmcp-server/tests/rt_scenarios.rs"
        )
        excluded_as_plan_results = evaluate_gates(excluded_as_plan, root)

        check(
            "excluded planned path is not runnable evidence",
            excluded_as_plan_results[0]["state"] == STATE_PATH_MISSING,
            excluded_as_plan_results[0]["state"],
        )

        # 3. Files exist but nothing ran: NOT_RUNNABLE, never PASSED.
        present = make_valid_fixture()

        for gate in present["gates"]:
            target = root / gate["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("def test_fixture_case():\n    assert True\n", encoding="utf-8")

        not_runnable = evaluate_gates(present, root, scan=False)
        counts = state_counts(not_runnable)

        check(
            "existing path is not runnable",
            counts["not_runnable"] == len(EXPECTED_IDS),
            f"counts={counts}",
        )
        check(
            "not runnable is not passed",
            counts["passed"] == 0,
            f"passed={counts['passed']}",
        )
        check(
            "not runnable exit",
            state_exit_code(not_runnable) == EXIT_NOT_RUNNABLE,
            f"exit={state_exit_code(not_runnable)}",
        )

        # 4. A recorded failing run outranks every not-ready state.
        def failing_runner(
            discovered: list[tuple[str, str]],
            repo_root: Path,
        ) -> tuple[str, str]:
            first_path = present["gates"][0]["planned_test_path"]

            if any(path == first_path for path, _ in discovered):
                return (STATE_FAILED, "recorded run exited 101")

            return (STATE_PASSED, "recorded run exited 0")

        failed = evaluate_gates(present, root, runner=failing_runner, scan=False)

        check(
            "failure exit",
            state_exit_code(failed) == EXIT_FAILED,
            f"exit={state_exit_code(failed)}",
        )
        check(
            "failure counted",
            state_counts(failed)["failed"] == 1,
            str(state_counts(failed)),
        )

        # 5. Only a fully recorded passing tree exits 0.
        def passing_runner(
            discovered: list[tuple[str, str]],
            repo_root: Path,
        ) -> tuple[str, str]:
            return (STATE_PASSED, "recorded run exited 0")

        passed = evaluate_gates(present, root, runner=passing_runner, scan=False)

        check(
            "all passed exit",
            state_exit_code(passed) == EXIT_OK,
            f"exit={state_exit_code(passed)}",
        )
        check(
            "all passed summary",
            summary_line(passed)
            == "RT SUMMARY: passed=20 failed=0 not_runnable=0 "
            "path_missing=0 registered_pending=0",
            summary_line(passed),
        )

        # 6. A live registration labels a missing plan item as pending, never
        #    as PASSED, and never turns the exit code green (AID-2026-860):
        #    the missing path is still counted and still exits 5.
        registered_registry = make_valid_fixture()
        registered_registry["registered_pending"] = [
            {
                "path": gate["planned_test_path"],
                "reason": "approved plan item, not implemented yet",
                "owner_track": gate["id"],
                "expires_on": "2027-01-31",
            }
            for gate in registered_registry["gates"]
        ]

        registered = evaluate_gates(
            registered_registry,
            root / "registered-missing",
            scan=False,
            today=date(2026, 12, 3),
        )
        registered_counts = state_counts(registered)

        check(
            "registered is pending only",
            registered_counts["registered_pending"] == len(EXPECTED_IDS)
            and registered_counts["passed"] == 0,
            f"counts={registered_counts}",
        )
        check(
            "registered keeps path_missing visible",
            registered_counts["path_missing"] == len(EXPECTED_IDS),
            f"counts={registered_counts}",
        )
        check(
            "registered exits path missing",
            state_exit_code(registered) == EXIT_PATH_MISSING,
            f"exit={state_exit_code(registered)}",
        )
        check(
            "registered summary shows both counts",
            summary_line(registered)
            == "RT SUMMARY: passed=0 failed=0 not_runnable=0 "
            "path_missing=20 registered_pending=20",
            summary_line(registered),
        )

        # 6b. The same entries over existing-but-unrun files stay red at 4.
        present_root = root / "present"

        for gate in registered_registry["gates"]:
            target = present_root / gate["planned_test_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("# placeholder\n", encoding="utf-8")

        registered_present = evaluate_gates(
            registered_registry,
            present_root,
            scan=False,
            today=date(2026, 12, 3),
        )
        registered_present_counts = state_counts(registered_present)

        check(
            "registered present is still not runnable",
            registered_present_counts["not_runnable"] == len(EXPECTED_IDS)
            and registered_present_counts["registered_pending"]
            == len(EXPECTED_IDS),
            f"counts={registered_present_counts}",
        )
        check(
            "registered present exits not runnable",
            state_exit_code(registered_present) == EXIT_NOT_RUNNABLE,
            f"exit={state_exit_code(registered_present)}",
        )

        # 7. The same entries, one day past expiry, are red again.
        expired = evaluate_gates(
            registered_registry,
            root,
            scan=False,
            today=date(2027, 2, 1),
        )

        check(
            "expired registration is not pending",
            state_counts(expired)["registered_pending"] == 0,
            f"counts={state_counts(expired)}",
        )
        check(
            "expired registration exits nonzero",
            state_exit_code(expired)
            in (EXIT_PATH_MISSING, EXIT_NOT_RUNNABLE),
            f"exit={state_exit_code(expired)}",
        )

        # 8. A registered gate that now passes is a stale baseline entry.
        stale = evaluate_gates(
            registered_registry,
            root,
            runner=passing_runner,
            scan=False,
            today=date(2026, 12, 3),
        )

        check(
            "stale registration is flagged",
            all(result.get("stale_registration") for result in stale),
            "stale_registration missing",
        )

        # 9. An unregistered gate keeps the old red even next to a baseline.
        mixed_registry = make_valid_fixture()
        mixed_registry["registered_pending"] = [
            {
                "path": mixed_registry["gates"][0]["planned_test_path"],
                "reason": "approved plan item, not implemented yet",
                "owner_track": "RT-01",
                "expires_on": "2027-01-31",
            }
        ]

        mixed = evaluate_gates(
            mixed_registry,
            root,
            scan=False,
            today=date(2026, 12, 3),
        )

        check(
            "unregistered gap stays red",
            state_counts(mixed)["registered_pending"] == 1
            and state_exit_code(mixed) != EXIT_OK,
            f"counts={state_counts(mixed)} "
            f"exit={state_exit_code(mixed)}",
        )

    return failures


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description="Validate the RT-01..RT-20 gate registry."
    )

    default_file = (
        Path(__file__).resolve().parent / "rt_gates.json"
    )

    parser.add_argument(
        "--file",
        type=Path,
        default=default_file,
        help=(
            "Registry JSON file "
            f"(default: {default_file})"
        ),
    )

    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root the planned_test_path values resolve against.",
    )

    parser.add_argument(
        "--run",
        action="store_true",
        help=(
            "Execute every existing planned test path. Without this flag no "
            "gate can be PASSED; existing paths report NOT_RUNNABLE."
        ),
    )

    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help=(
            "Write the four-state run report as JSON to this path. The "
            "report is an output only: no existing report is ever read."
        ),
    )

    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run in-memory validator fixture tests without reading files.",
    )

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute the registry validator and the four-state gate report."""

    args = parse_arguments(argv)

    if args.self_test:
        return run_self_test()

    try:
        with args.file.open("r", encoding="utf-8") as registry_file:
            data = json.load(registry_file)
    except FileNotFoundError:
        print(
            f"E_FILE_MISSING: Registry file not found: {args.file}",
            file=sys.stderr,
        )
        return EXIT_FILE_ERROR
    except (OSError, UnicodeError) as exc:
        print(
            f"E_FILE_READ: Cannot read registry file "
            f"{args.file}: {exc}",
            file=sys.stderr,
        )
        return EXIT_FILE_ERROR
    except json.JSONDecodeError as exc:
        print(
            f"E_INVALID_JSON: Invalid JSON in {args.file}: "
            f"line {exc.lineno}, column {exc.colno}: {exc.msg}",
            file=sys.stderr,
        )
        return EXIT_FILE_ERROR

    errors = validate_registry(data)

    if errors:
        print_summary(errors)
        return EXIT_INVALID_REGISTRY

    results = evaluate_gates(
        data,
        args.repo_root.resolve(),
        runner=run_discovered_tests if args.run else None,
    )

    stale = [
        _error(
            "E_BASELINE_STALE",
            f"{result['id']} is registered in registered_pending but its "
            "planned test now PASSES; delete the entry (shrink-only).",
        )
        for result in results
        if result.get("stale_registration")
    ]

    print_summary(stale, results)

    if stale:
        return EXIT_INVALID_REGISTRY

    exit_code = state_exit_code(results)

    if args.report is not None:
        write_report(
            args.report,
            build_report(results, args.repo_root.resolve(), exit_code),
        )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

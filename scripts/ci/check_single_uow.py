#!/usr/bin/env python3
"""Enforce the single-UOW invariant for Rust storage crates.

Storage crates must not open their own write transactions through
transaction_with_behavior() or unchecked_transaction().

Tracked Rust files are discovered using git ls-files -z and filtered
to crates/**/src/**/*.rs.

Full-line // and /// comments are ignored.

The allowlist is keyed by:
    (repository-relative path, whitespace-normalized source line)

Line numbers are informational only and do not participate in matching.

Allowlist format:
    path:line  # source: normalized_source  # reason: ...  # added-by: ...

Every entry must contain both reason and added-by.
Malformed entries are gate failures, not uncaught exceptions.

The allowlist is a count-based ratchet:
- Actual occurrences > valid allowances: FAIL.
- Actual occurrences < valid allowances: PASS with stale entries.
- Equal counts: PASS.

Remove obsolete allowlist entries when their corresponding violations
are fixed.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import NamedTuple


ALLOWLIST_PATH = Path("scripts/ci/single_uow_allowlist.txt")

VIOLATIONS = (
    "transaction_with_behavior(",
    "unchecked_transaction(",
)


class Allowance(NamedTuple):
    path: str
    line: int
    source: str
    reason: str
    added_by: str

    @property
    def key(self) -> tuple[str, str]:
        return self.path, normalize_source(self.source)


def normalize_source(line: str) -> str:
    """Return the canonical source identity used by both sides."""
    return re.sub(r"\s+", "", line)


def is_rust_source_path(relative: str) -> bool:
    """Match crates/**/src/**/*.rs, including src/lib.rs."""
    parts = Path(relative).as_posix().split("/")

    if len(parts) < 4:
        return False

    return (
        parts[0] == "crates"
        and "src" in parts[1:-1]
        and parts[-1].endswith(".rs")
    )


def detect(source: str) -> list[tuple[int, str]]:
    """Return (one-based line number, normalized source) findings."""
    findings: list[tuple[int, str]] = []

    for number, line in enumerate(source.splitlines(), 1):
        stripped = line.lstrip()

        # Ignore full-line Rust line comments, including doc comments.
        if stripped.startswith("//"):
            continue

        if any(token in line for token in VIOLATIONS):
            findings.append((number, normalize_source(line)))

    return findings


def parse_allowlist_line(
    raw: str,
    number: int,
) -> tuple[Allowance | None, str | None]:
    """Parse one entry and return an error instead of raising."""
    line = raw.strip()

    if not line or line.startswith("#"):
        return None, None

    prefix = re.match(
        r"^(?P<path>[^:#]+):(?P<line>[1-9][0-9]*)\s+",
        line,
    )

    if prefix is None:
        return None, (
            f"allowlist line {number}: invalid path:line prefix"
        )

    remainder = line[prefix.end():]

    source_match = re.match(
        r"#\s*source:\s*(.*?)"
        r"\s+#\s*reason:",
        remainder,
    )

    if source_match is None:
        return None, (
            f"allowlist line {number}: missing source: or reason:"
        )

    raw_source = source_match.group(1).strip()
    remainder = remainder[source_match.end():]

    reason_match = re.match(
        r"\s*(?P<reason>.*?)"
        r"(?:\s+#\s*added-by:\s*(?P<added_by>.*))?$",
        remainder,
    )

    if reason_match is None:
        return None, (
            f"allowlist line {number}: invalid reason/added-by format"
        )

    reason = reason_match.group("reason").strip()
    added_by = reason_match.group("added_by")

    if not raw_source:
        return None, (
            f"allowlist line {number}: empty source:"
        )

    if not reason:
        return None, (
            f"allowlist line {number}: missing reason:"
        )

    if added_by is None or not added_by.strip():
        return None, (
            f"allowlist line {number}: missing added-by:"
        )

    path = prefix.group("path").strip()

    if not path.startswith("crates/") or not path.endswith(".rs"):
        return None, (
            f"allowlist line {number}: invalid Rust source path: {path}"
        )

    if not is_rust_source_path(path):
        return None, (
            f"allowlist line {number}: path is outside crates/**/src/**/*.rs"
        )

    normalized_source = normalize_source(raw_source)

    if not normalized_source:
        return None, (
            f"allowlist line {number}: empty normalized source:"
        )

    return (
        Allowance(
            path=path,
            line=int(prefix.group("line")),
            source=normalized_source,
            reason=reason,
            added_by=added_by.strip(),
        ),
        None,
    )


def load_allowlist(
    root: Path,
) -> tuple[list[Allowance], list[str]]:
    """Load valid entries and collect malformed-entry errors.

    A missing allowlist file means an empty allowlist.
    """
    path = root / ALLOWLIST_PATH

    if not path.exists():
        return [], []

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [], [f"cannot read allowlist: {exc}"]

    entries: list[Allowance] = []
    errors: list[str] = []

    for number, raw in enumerate(content.splitlines(), 1):
        entry, error = parse_allowlist_line(raw, number)

        if error is not None:
            errors.append(error)
        elif entry is not None:
            entries.append(entry)

    return entries, errors


def tracked_rust_files(root: Path) -> list[Path]:
    """Discover tracked Rust source files without glob ambiguity."""
    try:
        result = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "ls-files",
                "-z",
            ],
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"git ls-files failed: {exc}") from exc

    try:
        tracked = result.stdout.decode("utf-8").split("\0")
    except UnicodeError as exc:
        raise RuntimeError(
            f"cannot decode git ls-files output: {exc}"
        ) from exc

    files = [
        root / relative
        for relative in tracked
        if relative and is_rust_source_path(relative)
    ]

    return sorted(files, key=lambda path: path.as_posix())


def scan(
    root: Path,
) -> tuple[list[str], list[str], int, int]:
    """Scan tracked Rust files and enforce the allowlist ratchet.

    Returns:
        errors,
        stale_allowlist_entries,
        scanned_file_count,
        applied_allowlist_occurrence_count
    """
    root = root.resolve()

    allowances, errors = load_allowlist(root)

    allowance_counts = Counter(
        entry.key for entry in allowances
    )

    actual: dict[tuple[str, str], list[int]] = {}

    files = tracked_rust_files(root)

    for path in files:
        relative = path.relative_to(root).as_posix()

        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(
                f"cannot read {relative}: {exc}"
            ) from exc

        for line_number, normalized_source in detect(source):
            # Both sides use exactly the same normalization function.
            key = (
                relative,
                normalize_source(normalized_source),
            )

            actual.setdefault(key, []).append(line_number)

    stale: list[str] = []
    applied = 0

    for key in sorted(actual):
        occurrences = sorted(actual[key])
        allowed = allowance_counts.get(key, 0)

        applied += min(len(occurrences), allowed)

        # Allowances cover only the matching path/source key.
        # Additional occurrences are new violations.
        for line_number in occurrences[allowed:]:
            errors.append(
                f"{key[0]}:{line_number}: {key[1]}"
            )

    actual_counts = {
        key: len(lines)
        for key, lines in actual.items()
    }

    # Report each unused allowance separately.
    remaining = allowance_counts.copy()

    for entry in allowances:
        key = entry.key
        actual_count = actual_counts.get(key, 0)

        if remaining[key] > 0 and actual_count < remaining[key]:
            stale.append(
                f"{entry.path}:{entry.line}: {entry.source} "
                f"(reason: {entry.reason}; added-by: {entry.added_by})"
            )
            remaining[key] -= 1

        elif remaining[key] > 0:
            # Consume one allowance corresponding to an actual occurrence.
            remaining[key] -= 1

    return (
        sorted(errors),
        sorted(stale),
        len(files),
        applied,
    )


def _fixture(
    root: Path,
    source: str,
    allowlist: str = "",
) -> None:
    """Create a temporary Git repository with one tracked Rust file."""
    (root / "crates/example/src").mkdir(parents=True)
    (root / "scripts/ci").mkdir(parents=True)

    (root / "crates/example/src/lib.rs").write_text(
        source,
        encoding="utf-8",
    )

    (root / ALLOWLIST_PATH).write_text(
        allowlist,
        encoding="utf-8",
    )

    subprocess.run(
        ["git", "init", "-q", str(root)],
        check=True,
    )

    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "add",
            "--",
            "crates/example/src/lib.rs",
            "scripts/ci/single_uow_allowlist.txt",
        ],
        check=True,
    )


def self_test() -> bool:
    """Test the five required gate scenarios."""
    try:
        with tempfile.TemporaryDirectory(
            prefix="check-single-uow-"
        ) as temporary:
            base = Path(temporary)

            # 1. Clean tree: PASS.
            root = base / "clean"
            root.mkdir()

            _fixture(
                root,
                "fn read() {}\n",
            )

            errors, stale, _, applied = scan(root)

            if errors or stale or applied != 0:
                return False

            # 2. Injected transaction call: FAIL with exactly one hit.
            root = base / "violation"
            root.mkdir()

            _fixture(
                root,
                "fn write() {\n"
                "    conn.transaction_with_behavior(TransactionBehavior::Immediate)?;\n"
                "}\n",
            )

            errors, _, _, applied = scan(root)

            if len(errors) != 1 or applied != 0:
                return False

            if "transaction_with_behavior(" not in errors[0]:
                return False

            # 3. Full-line // and /// comments: PASS.
            root = base / "comment"
            root.mkdir()

            _fixture(
                root,
                "// conn.unchecked_transaction() is forbidden\n"
                "/// conn.transaction_with_behavior() is forbidden\n"
                "fn read() {}\n",
            )

            errors, stale, _, _ = scan(root)

            if errors or stale:
                return False

            # 4. Allowlist covers the exact normalized source: PASS.
            root = base / "allowed"
            root.mkdir()

            source = (
                "fn write() {\n"
                "    conn.unchecked_transaction()?;\n"
                "}\n"
            )

            normalized = normalize_source(
                source.splitlines()[1]
            )

            allowance = (
                "crates/example/src/lib.rs:2"
                f"  # source: {normalized}"
                "  # reason: legacy transaction pending migration"
                "  # added-by: RT-01\n"
            )

            _fixture(
                root,
                source,
                allowance,
            )

            errors, stale, _, applied = scan(root)

            if errors or stale or applied != 1:
                return False

            # 5. Missing added-by: FAIL without an uncaught exception.
            root = base / "invalid"
            root.mkdir()

            _fixture(
                root,
                source,
                (
                    "crates/example/src/lib.rs:2"
                    f"  # source: {normalized}"
                    "  # reason: legacy transaction\n"
                ),
            )

            errors, stale, _, applied = scan(root)

            if not any("missing added-by:" in error for error in errors):
                return False

            if stale or applied != 0:
                return False

        return True

    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check the single-UOW Rust transaction invariant."
    )

    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository or fixture root",
    )

    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run internal detector and ratchet tests",
    )

    args = parser.parse_args()

    if args.self_test:
        if not self_test():
            print(
                "Single-UOW self-test FAILED",
                file=sys.stderr,
            )
            return 1

        print("Single-UOW self-test PASSED")
        return 0

    try:
        errors, stale, file_count, applied = scan(args.root)
    except (RuntimeError, ValueError) as exc:
        print(
            f"Single-UOW gate ERROR: {exc}",
            file=sys.stderr,
        )
        return 2

    for error in errors:
        print(error)

    for entry in stale:
        print(f"STALE ALLOWLIST: {entry}")

    if errors:
        print(
            f"Single-UOW gate FAILED: {len(errors)} violation(s); "
            f"scanned {file_count} Rust files; "
            f"{applied} allowlist occurrence(s) applied."
        )
        return 1

    print(
        f"Single-UOW gate PASSED: scanned {file_count} Rust files; "
        f"{applied} allowlist occurrence(s) applied."
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

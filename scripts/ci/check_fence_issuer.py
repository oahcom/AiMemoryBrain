#!/usr/bin/env python3
"""Detect local minting of D-only fence and cursor values."""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path


# Final shapes and detector regexes:
#
# max_d_commit_cursor_mint:
#   SQL assignment:
#   r"\b(max_d_commit_cursor)\b\s*=\s*\1\s*(?:\+\s*1\b|\.checked_add\s*\(\s*1\s*\))"
#   Rust expression:
#   r"\bmax_d_commit_cursor\b\s*(?:\.\s*checked_add\s*\(\s*1\s*\)|\+\s*1\b)"
#
# max_d_fence_generation_mint:
#   r"\bmax_d_fence_generation\b\s*(?:\.\s*checked_add\s*\(\s*1\s*\)|\+\s*1\b)"
#
# All three patterns use DOTALL so whitespace/newlines between tokens are
# accepted. SQL is scanned one string literal and one SQL statement at a time.
MAX_D_COMMIT_CURSOR_SQL_RE = re.compile(
    r"\b(max_d_commit_cursor)\b\s*=\s*\1\s*"
    r"(?:\+\s*1\b|\.\s*checked_add\s*\(\s*1\s*\))",
    re.IGNORECASE | re.DOTALL,
)
MAX_D_COMMIT_CURSOR_RUST_RE = re.compile(
    r"\bmax_d_commit_cursor\b\s*"
    r"(?:\.\s*checked_add\s*\(\s*1\s*\)|\+\s*1\b)",
    re.IGNORECASE | re.DOTALL,
)
MAX_D_FENCE_GENERATION_RE = re.compile(
    r"\bmax_d_fence_generation\b\s*"
    r"(?:\.\s*checked_add\s*\(\s*1\s*\)|\+\s*1\b)",
    re.IGNORECASE | re.DOTALL,
)

# Existing issuer shapes retained.
MAX_PLUS_ONE = {
    "max_plus_one_fence": re.compile(
        r"\bMAX\s*\(\s*fence_sequence\s*\)[^;\n]*?\+\s*1\b",
        re.IGNORECASE,
    ),
    "max_plus_one_commit": re.compile(
        r"\bMAX\s*\(\s*commit_sequence\s*\)[^;\n]*?\+\s*1\b",
        re.IGNORECASE,
    ),
    "max_plus_one_d_fence": re.compile(
        r"\bMAX\s*\(\s*d_fence_generation\s*\)[^;\n]*?\+\s*1\b",
        re.IGNORECASE,
    ),
    "max_plus_one_d_cursor": re.compile(
        r"\bMAX\s*\(\s*d_commit_cursor\s*\)[^;\n]*?\+\s*1\b",
        re.IGNORECASE,
    ),
}
INCREMENT_PATTERNS = {
    "fence_sequence_increment": re.compile(
        r"\bfence_sequence\b\s*\+\s*1\b", re.IGNORECASE
    ),
    "commit_sequence_increment": re.compile(
        r"\bcommit_sequence\b\s*\+\s*1\b", re.IGNORECASE
    ),
    "d_fence_generation_increment": re.compile(
        r"\bd_fence_generation\b\s*\+\s*1\b", re.IGNORECASE
    ),
    "d_commit_cursor_increment": re.compile(
        r"\bd_commit_cursor\b\s*\+\s*1\b", re.IGNORECASE
    ),
}
GENERATOR_DEFINITIONS = re.compile(
    r"\b(?:async\s+)?fn\s+(?:next_fence_sequence|next_seq)\b"
)
GENERATOR_CALLS = re.compile(r"\b(?:next_fence_sequence|next_seq)\s*\(")

ASSERTION_MACRO = re.compile(
    r"\b(?:assert|assert_eq|assert_ne|debug_assert|debug_assert_eq|"
    r"debug_assert_ne|panic|todo|unreachable)\s*!\s*\(",
    re.IGNORECASE,
)

# Ordinary allowlist is intentionally empty. Known production debt is handled
# separately and only by exact file, line interval, shape, and anchor.
ALLOWLIST: tuple[tuple[str, str, int], ...] = ()


@dataclass(frozen=True)
class KnownDebt:
    path: str
    first_line: int
    last_line: int
    shape: str
    anchor: str


KNOWN_DEBT: tuple[KnownDebt, ...] = (
    KnownDebt(
        path="crates/memory-storage-sqlite/src/authority.rs",
        first_line=224,
        last_line=224,
        shape="max_d_commit_cursor_mint",
        anchor="SET max_d_commit_cursor = max_d_commit_cursor + 1",
    ),
    KnownDebt(
        path="crates/memory-storage-sqlite/src/authority.rs",
        first_line=313,
        last_line=313,
        shape="max_d_fence_generation_mint",
        anchor=".max_d_fence_generation",
    ),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    shape: str
    anchor: str


def _line_number(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def _line_text(source: str, line: int) -> str:
    lines = source.splitlines()
    if line < 1 or line > len(lines):
        return ""
    return lines[line - 1].strip()


def _mask_non_code(source: str) -> str:
    """Mask strings and comments while preserving offsets and newlines."""
    out = list(source)
    i = 0
    n = len(source)

    def blank(start: int, end: int) -> None:
        for pos in range(start, min(end, n)):
            if out[pos] != "\n":
                out[pos] = " "

    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            if end < 0:
                end = n
            blank(i, end)
            i = end
            continue

        if source.startswith("/*", i):
            start = i
            i += 2
            depth = 1
            while i < n and depth:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            blank(start, i)
            continue

        raw = re.match(r'(?:br|r)(#+)?\"', source[i:])
        if raw:
            hashes = raw.group(1) or ""
            start = i
            i += raw.end()
            terminator = '"' + hashes
            end = source.find(terminator, i)
            i = n if end < 0 else end + len(terminator)
            blank(start, i)
            continue

        prefix_len = 1 if source[i] == '"' else (
            2 if source.startswith('b"', i) else 0
        )
        if prefix_len:
            start = i
            i += prefix_len
            while i < n:
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            blank(start, i)
            continue

        if source[i] == "'":
            close = i + 1
            if close < n and source[close] == "\\":
                close += 2
            else:
                close += 1
            if close < n and source[close] == "'":
                blank(i, close + 1)
                i = close + 1
                continue

        i += 1

    return "".join(out)


def _string_literals(source: str):
    """Yield (literal content, content offset, opening quote offset)."""
    i = 0
    n = len(source)

    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            i = n if end < 0 else end
            continue

        if source.startswith("/*", i):
            i += 2
            depth = 1
            while i < n and depth:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        raw = re.match(r'(?:br|r)(#+)?\"', source[i:])
        if raw:
            hashes = raw.group(1) or ""
            quote_offset = i + raw.end() - 1
            content_start = quote_offset + 1
            terminator = '"' + hashes
            end = source.find(terminator, content_start)
            if end < 0:
                break
            yield source[content_start:end], content_start, quote_offset
            i = end + len(terminator)
            continue

        if source.startswith('b"', i):
            quote_offset = i + 1
        elif source[i] == '"':
            quote_offset = i
        else:
            i += 1
            continue

        content_start = quote_offset + 1
        j = content_start
        while j < n:
            if source[j] == "\\":
                j += 2
            elif source[j] == '"':
                break
            else:
                j += 1

        if j >= n:
            break

        yield source[content_start:j], content_start, quote_offset
        i = j + 1


def _is_assertion_literal(source: str, quote_offset: int) -> bool:
    line_start = source.rfind("\n", 0, quote_offset) + 1
    return bool(ASSERTION_MACRO.search(source[line_start:quote_offset]))


def _in_test_context(path: str, source: str, line: int, masked: str) -> bool:
    if "/tests/" in path.replace("\\", "/"):
        return True

    lines = masked.splitlines()
    if line < 1:
        return False

    context = "\n".join(lines[max(0, line - 121):line])
    return bool(
        re.search(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", context)
        or re.search(r"#\s*\[\s*(?:tokio::)?test\s*\]", context)
        or re.search(r"\bmod\s+tests\s*\{", context)
    )


def _sql_statement_before(text: str, offset: int) -> str:
    return text[text.rfind(";", 0, offset) + 1:offset]


def _collect_sql_findings(path: str, source: str, masked: str) -> list[Finding]:
    findings: list[Finding] = []

    for literal, absolute_start, quote_offset in _string_literals(source):
        if _is_assertion_literal(source, quote_offset):
            continue

        for shape, pattern in MAX_PLUS_ONE.items():
            for match in pattern.finditer(literal):
                statement = _sql_statement_before(literal, match.start())
                if not re.search(
                    r"\b(?:SELECT|INSERT|UPDATE|REPLACE|WITH)\b",
                    statement,
                    re.IGNORECASE,
                ):
                    continue

                absolute = absolute_start + match.start()
                line = _line_number(source, absolute)
                if _in_test_context(path, source, line, masked):
                    continue
                findings.append(
                    Finding(path, line, shape, _line_text(source, line))
                )

        for match in MAX_D_COMMIT_CURSOR_SQL_RE.finditer(literal):
            statement = _sql_statement_before(literal, match.start())
            if not re.search(r"\bUPDATE\b", statement, re.IGNORECASE):
                continue

            absolute = absolute_start + match.start()
            line = _line_number(source, absolute)
            if _in_test_context(path, source, line, masked):
                continue
            findings.append(
                Finding(
                    path,
                    line,
                    "max_d_commit_cursor_mint",
                    _line_text(source, line),
                )
            )

    return findings


def _is_function_definition(masked: str, match_start: int) -> bool:
    """A function declaration is not a generator call."""
    line_start = masked.rfind("\n", 0, match_start) + 1
    prefix = masked[line_start:match_start]
    return bool(re.search(r"\b(?:async\s+)?fn\s+$", prefix))


def scan_source(path: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    masked = _mask_non_code(source)

    findings.extend(_collect_sql_findings(path, source, masked))

    for shape, pattern in INCREMENT_PATTERNS.items():
        for match in pattern.finditer(masked):
            line = _line_number(source, match.start())
            if _in_test_context(path, source, line, masked):
                continue
            findings.append(
                Finding(path, line, shape, _line_text(source, line))
            )

    for match in GENERATOR_DEFINITIONS.finditer(masked):
        line = _line_number(source, match.start())
        if not _in_test_context(path, source, line, masked):
            findings.append(
                Finding(
                    path,
                    line,
                    "generator_definition",
                    _line_text(source, line),
                )
            )

    for match in GENERATOR_CALLS.finditer(masked):
        if _is_function_definition(masked, match.start()):
            continue
        line = _line_number(source, match.start())
        if not _in_test_context(path, source, line, masked):
            findings.append(
                Finding(
                    path,
                    line,
                    "generator_call",
                    _line_text(source, line),
                )
            )

    for shape, pattern in (
        ("max_d_commit_cursor_mint", MAX_D_COMMIT_CURSOR_RUST_RE),
        ("max_d_fence_generation_mint", MAX_D_FENCE_GENERATION_RE),
    ):
        for match in pattern.finditer(masked):
            line = _line_number(source, match.start())
            if _in_test_context(path, source, line, masked):
                continue
            findings.append(
                Finding(path, line, shape, _line_text(source, line))
            )

    unique = {
        (item.path, item.line, item.shape): item for item in findings
    }
    return sorted(
        unique.values(),
        key=lambda item: (item.path, item.line, item.shape),
    )


def _normal_path(path: str) -> str:
    return path.replace("\\", "/")


def _apply_known_debt(
    findings: list[Finding],
) -> tuple[list[Finding], list[Finding], list[str]]:
    debt_findings: list[Finding] = []
    violations: list[Finding] = []
    stale: list[str] = []
    consumed: set[int] = set()

    for debt in KNOWN_DEBT:
        matched_index = None
        for index, finding in enumerate(findings):
            if index in consumed:
                continue
            if (
                _normal_path(finding.path) == debt.path
                and debt.first_line <= finding.line <= debt.last_line
                and finding.shape == debt.shape
                and finding.anchor == debt.anchor
            ):
                matched_index = index
                break

        if matched_index is None:
            stale.append(
                f"STALE KNOWN_DEBT: {debt.path}:{debt.first_line}-"
                f"{debt.last_line}: {debt.shape}: anchor={debt.anchor!r}"
            )
        else:
            consumed.add(matched_index)
            debt_findings.append(findings[matched_index])

    for index, finding in enumerate(findings):
        if index not in consumed:
            violations.append(finding)

    return debt_findings, violations, stale


def _apply_allowlist(
    findings: list[Finding],
) -> tuple[list[Finding], list[str]]:
    remaining = list(findings)
    errors: list[str] = []

    for path, shape, expected_count in ALLOWLIST:
        matches = [
            item for item in remaining
            if _normal_path(item.path) == path and item.shape == shape
        ]
        if len(matches) == 0:
            errors.append(
                f"STALE ALLOWLIST: {path}: {shape} expected {expected_count}"
            )
        if len(matches) > expected_count:
            for item in matches[expected_count:]:
                errors.append(
                    f"{item.path}:{item.line}: {item.shape} "
                    "(allowlist count exceeded)"
                )
        for item in matches[:expected_count]:
            remaining.remove(item)

    return remaining, errors


def scan_root(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in sorted(root.glob("crates/**/*.rs")):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise RuntimeError(f"cannot read {path}: {exc}") from exc

        relative = path.relative_to(root).as_posix()
        findings.extend(scan_source(relative, source))

    return findings


def self_test() -> bool:
    positives = (
        (
            'connection.execute("UPDATE t SET max_d_commit_cursor = '
            'max_d_commit_cursor + 1", [])',
            "max_d_commit_cursor_mint",
        ),
        (
            'connection.execute("UPDATE t SET max_d_commit_cursor =\n'
            ' max_d_commit_cursor + 1", [])',
            "max_d_commit_cursor_mint",
        ),
        (
            "let x = current.max_d_fence_generation.checked_add(1);",
            "max_d_fence_generation_mint",
        ),
        (
            "let x = current.max_d_fence_generation\n.checked_add(1);",
            "max_d_fence_generation_mint",
        ),
    )

    for source, expected in positives:
        shapes = {item.shape for item in scan_source("src/probe.rs", source)}
        if expected not in shapes:
            print(
                f"SELF-TEST FAIL positive: {source!r}",
                file=sys.stderr,
            )
            return False

    negatives = (
        '"SELECT COALESCE(MAX(d_commit_cursor), 0) FROM fences"',
        '"SELECT MAX(user_id) + 1 FROM users"',
        '"INSERT INTO t (fence_sequence) VALUES (1) '
        'ON CONFLICT DO UPDATE SET fence_sequence = '
        'MAX(tasks.fence_sequence, excluded.fence_sequence)"',
        '"UPDATE t SET version = version + 1"',
        '"CREATE TABLE t (max_d_commit_cursor INTEGER)"',
        '// max_d_commit_cursor = max_d_commit_cursor + 1',
        'assert!("UPDATE t SET max_d_commit_cursor = '
        'max_d_commit_cursor + 1");',
    )

    for source in negatives:
        if scan_source("src/probe.rs", source):
            print(
                f"SELF-TEST FAIL negative: {source!r}",
                file=sys.stderr,
            )
            return False

    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        if not self_test():
            print("Fence/Cursor self-test FAILED", file=sys.stderr)
            return 1
        print("Fence/Cursor self-test PASSED")
        return 0

    try:
        findings = scan_root(args.root)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    debt, violations, stale_debt = _apply_known_debt(findings)
    violations, allowlist_errors = _apply_allowlist(violations)

    for item in debt:
        print(
            f"KNOWN_DEBT {item.path}:{item.line}: {item.shape} "
            "（删除条件：D 签名通道上线后）"
        )

    for message in stale_debt:
        print(message, file=sys.stderr)
    for message in allowlist_errors:
        print(message, file=sys.stderr)

    for item in violations:
        print(f"{item.path}:{item.line}: {item.shape}")

    if stale_debt or allowlist_errors or violations:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

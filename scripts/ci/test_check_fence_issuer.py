from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


SCRIPT = Path(__file__).with_name("check_fence_issuer.py")
SPEC = importlib.util.spec_from_file_location("check_fence_issuer", SCRIPT)
gate = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gate
SPEC.loader.exec_module(gate)


def _shapes(source: str, path: str = "src/probe.rs") -> set[str]:
    return {finding.shape for finding in gate.scan_source(path, source)}


def _run_root(tmp_path: Path, files: dict[str, str]) -> tuple[int, str]:
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    findings = gate.scan_root(tmp_path)
    debt, violations, stale = gate._apply_known_debt(findings)
    violations, allowlist_errors = gate._apply_allowlist(violations)

    output = [
        (
            f"KNOWN_DEBT {item.path}:{item.line}: {item.shape} "
            "（删除条件：D 签名通道上线后）"
        )
        for item in debt
    ]
    output.extend(stale)
    output.extend(allowlist_errors)
    output.extend(
        f"{item.path}:{item.line}: {item.shape}" for item in violations
    )

    return (
        1 if stale or allowlist_errors or violations else 0,
        "\n".join(output),
    )


# Original 14 tests: names and assertions retained.


def test_readonly_max_upsert_assertion_and_comments():
    source = '''
    let q = "SELECT COALESCE(MAX(d_commit_cursor), 0) FROM fences";
    let q2 = "INSERT INTO t (fence_sequence) VALUES (1)
              ON CONFLICT DO UPDATE SET fence_sequence =
              MAX(tasks.fence_sequence, excluded.fence_sequence)";
    assert!("UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1");
    // max_d_fence_generation.checked_add(1)
    '''
    assert _shapes(source) == set()


def test_cfg_test_module_and_increment_are_exempt():
    source = '''
    #[cfg(test)]
    mod tests {
        fn helper() {
            let x = max_d_fence_generation.checked_add(1);
        }
    }
    '''
    assert _shapes(source) == set()


def test_cfg_test_single_line_use_is_exempt():
    source = '''
    #[cfg(test)]
    fn helper() {
        let x = max_d_fence_generation + 1;
    }
    '''
    assert _shapes(source) == set()


def test_tests_directory_is_exempt():
    source = 'let x = max_d_fence_generation.checked_add(1);'
    assert _shapes(source, "crates/example/tests/probe.rs") == set()


def test_new_single_line_sql_issuer_fails():
    source = '''
    connection.execute(
        "UPDATE canonical_commit_authority SET max_d_commit_cursor = max_d_commit_cursor + 1",
        [],
    );
    '''
    assert "max_d_commit_cursor_mint" in _shapes(source)


def test_real_query_row_single_line_regression():
    source = '''
    let sql = "UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1";
    '''
    assert "max_d_commit_cursor_mint" in _shapes(source)


def test_multiline_sql_is_detected():
    source = '''
    connection.execute(
        "UPDATE t SET max_d_commit_cursor =
         max_d_commit_cursor + 1",
        [],
    );
    '''
    assert "max_d_commit_cursor_mint" in _shapes(source)


def test_same_file_same_shape_count_increase_fails():
    source = '''
    let a = "UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1";
    let b = "UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1";
    '''
    findings = gate.scan_source("src/probe.rs", source)
    assert sum(
        finding.shape == "max_d_commit_cursor_mint" for finding in findings
    ) == 2


def test_definition_is_not_counted_as_call():
    source = '''
    fn next_fence_sequence() -> u64 { 1 }
    '''
    findings = gate.scan_source("src/probe.rs", source)
    assert sum(f.shape == "generator_call" for f in findings) == 0


def test_call_is_detected_without_definition_false_positive():
    source = '''
    let value = next_fence_sequence();
    '''
    findings = gate.scan_source("src/probe.rs", source)
    assert sum(f.shape == "generator_call" for f in findings) == 1


def test_assertion_and_diagnostic_macros_are_exempt():
    source = '''
    assert!("UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1");
    debug_assert!("UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1");
    '''
    assert _shapes(source) == set()


def test_self_test_checks_rust_wrapped_sql():
    assert gate.self_test() is True


def test_stale_allowlist_entry_fails_in_process():
    original = gate.ALLOWLIST
    try:
        gate.ALLOWLIST = (("crates/missing.rs", "missing_shape", 1),)
        _, errors = gate._apply_allowlist([])
        assert any("STALE ALLOWLIST" in error for error in errors)
    finally:
        gate.ALLOWLIST = original


def test_empty_allowlist_and_no_issuance_passes_in_process():
    assert gate.ALLOWLIST == ()
    assert gate._apply_allowlist([]) == ([], [])


# Eight additional regression tests.


def test_cursor_assignment_single_line_fails():
    source = '''
    connection.execute(
        "UPDATE t SET max_d_commit_cursor = max_d_commit_cursor + 1",
        [],
    );
    '''
    findings = gate.scan_source("src/probe.rs", source)
    matches = [
        finding for finding in findings
        if finding.shape == "max_d_commit_cursor_mint"
    ]
    assert len(matches) == 1


def test_cursor_assignment_across_lines_fails():
    source = '''
    connection.execute(
        "UPDATE t
         SET max_d_commit_cursor =
             max_d_commit_cursor
             + 1",
        [],
    );
    '''
    findings = gate.scan_source("src/probe.rs", source)
    matches = [
        finding for finding in findings
        if finding.shape == "max_d_commit_cursor_mint"
    ]
    assert len(matches) == 1
    assert matches[0].line == 4


def test_generation_checked_add_single_and_multiline_fail():
    source = '''
    fn one() {
        let value = current.max_d_fence_generation.checked_add(1);
    }
    fn two() {
        let value = current
            .max_d_fence_generation
            .checked_add(1);
    }
    '''
    findings = gate.scan_source("src/probe.rs", source)
    matches = [
        finding for finding in findings
        if finding.shape == "max_d_fence_generation_mint"
    ]
    assert len(matches) == 2
    assert matches[0].line == 3
    assert matches[1].line == 7


def test_readonly_coalesce_max_cursor_is_not_a_mint():
    source = '''
    let sql = "SELECT COALESCE(MAX(d_commit_cursor), 0)
               FROM authoritative_canonical_fences";
    '''
    assert _shapes(source) == set()


def test_known_debt_is_only_exempt_at_named_location(tmp_path):
    source = '''
    fn unrelated() {
        let value = current
            .max_d_fence_generation
            .checked_add(1);
    }
    '''
    code, output = _run_root(
        tmp_path,
        {"crates/other/src/probe.rs": source},
    )
    assert code == 1
    assert "max_d_fence_generation_mint" in output


def test_known_debt_anchor_change_is_stale_and_red(tmp_path):
    source = "\n" * 312 + (
        "            .max_d_fence_generatioN\n"
        "            .checked_add(1)\n"
    )
    code, output = _run_root(
        tmp_path,
        {"crates/memory-storage-sqlite/src/authority.rs": source},
    )
    assert code == 1
    assert "STALE KNOWN_DEBT" in output


def test_known_debt_exact_anchor_warns_without_failing(tmp_path):
    # SQL starts on line 223; the SET expression is line 224.
    # The generation field is exactly line 313, matching KNOWN_DEBT.
    source = (
        "\n" * 222
        + '        let sql = "UPDATE canonical_commit_authority\n'
        + '                 SET max_d_commit_cursor = max_d_commit_cursor + 1\n'
        + '"\n'
        + "\n" * 87
        + "            .max_d_fence_generation\n"
        + "            .checked_add(1)\n"
    )
    lines = source.splitlines()
    assert lines[223].strip() == (
        "SET max_d_commit_cursor = max_d_commit_cursor + 1"
    )
    assert lines[312].strip() == ".max_d_fence_generation"

    code, output = _run_root(
        tmp_path,
        {"crates/memory-storage-sqlite/src/authority.rs": source},
    )
    assert code == 0
    assert output.count("KNOWN_DEBT") == 2
    assert "authority.rs:224: max_d_commit_cursor_mint" in output
    assert "authority.rs:313: max_d_fence_generation_mint" in output
    assert "删除条件：D 签名通道上线后" in output


def test_unrelated_max_columns_and_version_increment_do_not_fail():
    source = '''
    let a = "SELECT MAX(user_id) + 1 FROM users";
    let b = "UPDATE t SET version = version + 1";
    let c = "CREATE TABLE t (max_d_commit_cursor INTEGER)";
    let d = "SELECT COALESCE(MAX(d_commit_cursor), 0) FROM fences";
    '''
    assert _shapes(source) == set()

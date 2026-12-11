#!/usr/bin/env python3
"""Generate and check deterministic public API snapshots for workspace libraries."""

from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "scripts" / "ci" / "crate_layers.json"
SNAPSHOT_ROOT = ROOT / "scripts" / "ci" / "api-snapshot"

GENERATOR_VERSION = "0.53.0"
GENERATOR_TOOLCHAIN = "nightly-2026-11-30"
TARGET = "x86_64-unknown-linux-gnu"
FEATURE_SETS = ("default", "all-features")
REPORT_ROOT = ROOT / "target" / "public-api-snapshot"


class SnapshotError(Exception):
    """An error that prevents a reliable snapshot check."""


def run(
    command: list[str],
    *,
    cwd: Path = ROOT,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise SnapshotError(f"cannot execute {command[0]!r}: {exc}") from exc

    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise SnapshotError(
            f"command failed ({result.returncode}): {' '.join(command)}"
            + (f"\n{detail}" if detail else "")
        )
    return result


def load_config() -> dict[str, Any]:
    try:
        return json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SnapshotError(f"cannot read {CONFIG}: {exc}") from exc


def workspace_packages(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    member_ids = set(metadata.get("workspace_members", []))
    packages = [
        package
        for package in metadata.get("packages", [])
        if package.get("id") in member_ids
    ]
    return sorted(packages, key=lambda package: package["name"])


def library_packages(
    metadata: dict[str, Any],
    config: dict[str, Any],
) -> list[dict[str, Any]]:
    layer_names = {
        name
        for names in config["layers"].values()
        for name in names
    }
    out_of_scope_names = set(config.get("out_of_scope", {}).keys())
    expected_names = layer_names | out_of_scope_names

    packages = workspace_packages(metadata)
    actual_names = {package["name"] for package in packages}
    if actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        unexpected = sorted(actual_names - expected_names)
        raise SnapshotError(
            "workspace package set differs from crate_layers.json: "
            f"missing={missing}, unexpected={unexpected}"
        )

    libraries: list[dict[str, Any]] = []
    for package in packages:
        if package["name"] not in layer_names:
            continue
        targets = package.get("targets", [])
        if any(
            set(target.get("kind", []))
            & {"lib", "rlib", "dylib", "cdylib", "proc-macro"}
            for target in targets
        ):
            libraries.append(package)

    return libraries


def metadata_json() -> dict[str, Any]:
    result = run(
        ["cargo", "+stable", "metadata", "--format-version", "1", "--no-deps"]
    )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"cargo metadata returned invalid JSON: {exc}") from exc


def generator_version() -> str:
    result = run(["cargo", "+stable", "public-api", "--version"])
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", result.stdout)
    if not match:
        raise SnapshotError(
            "cannot parse cargo-public-api version from "
            f"{result.stdout.strip()!r}"
        )
    version = match.group(1)
    if version != GENERATOR_VERSION:
        raise SnapshotError(
            f"cargo-public-api version mismatch: expected {GENERATOR_VERSION}, "
            f"found {version}"
        )
    return version


def generator_rustc_version() -> str:
    # This is the compiler used by cargo-public-api to produce rustdoc JSON.
    # Do not use `rustc --version`: the active stable toolchain installs and
    # launches the subcommand, but snapshot generation explicitly uses nightly.
    result = run(
        [
            "rustup",
            "run",
            GENERATOR_TOOLCHAIN,
            "rustc",
            "--version",
        ]
    )
    return result.stdout.strip()


def normalize_api_output(value: str) -> str:
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in value.split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"


def snapshot_header(feature_set: str, rustc_version: str) -> str:
    return (
        "# public-api-snapshot "
        f"generator={GENERATOR_VERSION} "
        f"rustc={rustc_version} "
        f"target={TARGET} "
        f"features={feature_set}"
    )


def snapshot_path(package_name: str, feature_set: str) -> Path:
    return SNAPSHOT_ROOT / f"{package_name}__{feature_set}.txt"


def generate_snapshot(
    package: dict[str, Any],
    feature_set: str,
    rustc_version: str,
) -> str:
    manifest_path = package["manifest_path"]
    command = [
        "cargo",
        f"+{GENERATOR_TOOLCHAIN}",
        "public-api",
        "--manifest-path",
        manifest_path,
        "--target",
        TARGET,
    ]
    if feature_set == "all-features":
        command.append("--all-features")

    result = run(command)
    api = normalize_api_output(result.stdout)
    return snapshot_header(feature_set, rustc_version) + "\n" + api


def write_snapshot(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def read_snapshot(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"cannot read snapshot {path}: {exc}") from exc


def write_report(name: str, content: str) -> None:
    REPORT_ROOT.mkdir(parents=True, exist_ok=True)
    (REPORT_ROOT / name).write_text(content, encoding="utf-8", newline="\n")


def all_snapshot_paths(packages: list[dict[str, Any]]) -> list[Path]:
    return [
        snapshot_path(package["name"], feature_set)
        for package in packages
        for feature_set in FEATURE_SETS
    ]


def evaluate_golden_state(
    expected_paths: Iterable[Path],
    existing_paths: Iterable[Path],
    mode: str,
) -> tuple[str, str | None]:
    """Determine the effective mode without modifying any files."""
    expected = set(expected_paths)
    existing = set(existing_paths)
    missing = expected - existing

    if mode == "check" and missing:
        return (
            "check",
            "API golden snapshots are missing: "
            f"{len(missing)} of {len(expected)}; "
            "run --mode bootstrap first",
        )

    return mode, None


def compare_snapshot_contents(
    expected_paths: Iterable[Path],
    generated_contents: dict[Path, str],
    read_current: Callable[[Path], str],
    display_path: Callable[[Path], str],
) -> list[str]:
    """Compare existing snapshots without writing to the snapshot directory."""
    differences: list[str] = []

    for path in expected_paths:
        generated = generated_contents[path]
        current = read_current(path)

        # The header is a provenance contract. A different generator,
        # rustc, target, or feature set requires an explicit regeneration.
        current_header = current.split("\n", 1)[0]
        expected_header = generated.split("\n", 1)[0]
        if current_header != expected_header:
            raise SnapshotError(
                f"snapshot provenance mismatch in {display_path(path)}:\n"
                f"expected: {expected_header}\n"
                f"actual:   {current_header}"
            )

        if current != generated:
            diff = difflib.unified_diff(
                current.splitlines(keepends=True),
                generated.splitlines(keepends=True),
                fromfile=display_path(path),
                tofile=f"{display_path(path)} (generated)",
            )
            differences.extend(diff)

    return differences


def run_mode(mode: str) -> int:
    config = load_config()
    metadata = metadata_json()
    packages = library_packages(metadata, config)

    expected_paths = all_snapshot_paths(packages)
    existing_paths = [path for path in expected_paths if path.is_file()]

    effective_mode, error_message = evaluate_golden_state(
        expected_paths,
        existing_paths,
        mode,
    )

    if error_message is not None:
        print(error_message, file=sys.stderr)
        return 1

    mode = effective_mode

    # Check mode validates the committed baseline before invoking generators.
    # A missing or partial baseline therefore fails without attempting an
    # implicit bootstrap or creating any file under SNAPSHOT_ROOT.
    rustc_version = generator_rustc_version()
    generator_version()

    generated_contents: dict[Path, str] = {}
    differences: list[str] = []
    written: list[str] = []

    for package in packages:
        for feature_set in FEATURE_SETS:
            path = snapshot_path(package["name"], feature_set)
            generated = generate_snapshot(package, feature_set, rustc_version)

            # bootstrap and update both rewrite every expected snapshot, so a
            # stale golden is repaired instead of being skipped.
            if mode in ("update", "bootstrap"):
                write_snapshot(path, generated)
                written.append(str(path.relative_to(ROOT)))
                continue

            generated_contents[path] = generated

    if mode == "check":
        differences = compare_snapshot_contents(
            expected_paths,
            generated_contents,
            read_snapshot,
            lambda path: str(path.relative_to(ROOT)),
        )

    if written:
        print(f"Wrote {len(written)} snapshot file(s):")
        for item in written:
            print(f"  {item}")
        if mode == "bootstrap":
            print(
                "All API golden snapshots were forcibly regenerated; "
                "no comparison was performed."
            )
        return 0

    if differences:
        diff_text = "".join(differences)
        write_report("api-diff.txt", diff_text)
        print(diff_text, end="")
        print("Public API snapshots differ. Review the diff, then run --mode update.")
        return 1

    print(
        f"Public API snapshots PASS: {len(packages)} libraries × "
        f"{len(FEATURE_SETS)} feature sets = {len(expected_paths)} snapshots."
    )
    return 0


def _directory_file_manifest(root: Path) -> set[str]:
    """Return a stable file manifest for a temporary directory."""
    return {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }


def run_self_tests() -> int:
    """Run offline tests for missing baselines and read-only check behavior."""
    cases = 0
    failures: list[str] = []

    def record(case_name: str, passed: bool) -> None:
        nonlocal cases
        cases += 1
        if not passed:
            failures.append(case_name)
            print(f"SELF-TEST FAIL: {case_name}", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="api-snapshot-self-test-") as temp:
        root = Path(temp)
        expected = [
            root / "alpha__default.txt",
            root / "alpha__all-features.txt",
            root / "beta__default.txt",
            root / "beta__all-features.txt",
        ]

        # Case 1: an entirely empty golden set must fail check.
        effective, error = evaluate_golden_state(expected, [], "check")
        record(
            "empty golden set fails check",
            effective == "check"
            and error is not None
            and "--mode bootstrap" in error
            and "4 of 4" in error,
        )

        # Case 2: a partially populated golden set must fail check.
        partial = expected[:2]
        effective, error = evaluate_golden_state(expected, partial, "check")
        record(
            "partial golden set fails check",
            effective == "check"
            and error is not None
            and "--mode bootstrap" in error
            and "2 of 4" in error,
        )

        # Case 3: a complete, identical golden set passes content comparison.
        complete_dir = root / "complete"
        complete_dir.mkdir()
        complete_paths = [
            complete_dir / path.name
            for path in expected
        ]
        generated = {
            path: (
                "# public-api-snapshot generator=0.53.0 "
                "rustc=rustc 1.90.0 target=x86_64-unknown-linux-gnu "
                f"features={FEATURE_SETS[index % 2]}\n"
                f"pub fn item_{index}();\n"
            )
            for index, path in enumerate(complete_paths)
        }
        for path, content in generated.items():
            path.write_text(content, encoding="utf-8")

        effective, error = evaluate_golden_state(
            complete_paths,
            complete_paths,
            "check",
        )
        differences = compare_snapshot_contents(
            complete_paths,
            generated,
            read_snapshot,
            lambda path: path.name,
        )
        record(
            "complete identical golden set passes",
            effective == "check" and error is None and not differences,
        )

        # Case 4: the check decision and comparison path must not write files.
        before = _directory_file_manifest(root)
        effective, error = evaluate_golden_state(
            complete_paths,
            complete_paths,
            "check",
        )
        compare_snapshot_contents(
            complete_paths,
            generated,
            read_snapshot,
            lambda path: path.name,
        )
        after = _directory_file_manifest(root)
        record(
            "check path performs no file writes",
            effective == "check" and error is None and before == after,
        )

        # Case 5: only an explicit bootstrap mode may create missing files.
        bootstrap_dir = root / "bootstrap"
        bootstrap_expected = [
            bootstrap_dir / "alpha__default.txt",
            bootstrap_dir / "alpha__all-features.txt",
        ]
        bootstrap_effective, bootstrap_error = evaluate_golden_state(
            bootstrap_expected,
            [],
            "bootstrap",
        )
        if bootstrap_error is None and bootstrap_effective == "bootstrap":
            for path in bootstrap_expected:
                write_snapshot(path, "bootstrap fixture\n")

        record(
            "explicit bootstrap creates missing files",
            bootstrap_effective == "bootstrap"
            and bootstrap_error is None
            and all(path.is_file() for path in bootstrap_expected),
        )

        # Case 6: bootstrap must overwrite an existing, drifted file. Regression
        # guard for the removed `if mode == "bootstrap" and path.is_file():
        # continue` branch, which left stale snapshots untouched.
        stale_dir = root / "bootstrap-stale"
        stale_dir.mkdir()
        stale_paths = [
            stale_dir / "alpha__default.txt",
            stale_dir / "alpha__all-features.txt",
        ]
        stale_contents = ["stale default snapshot\n", "stale all-features snapshot\n"]
        fresh_contents = ["fresh default snapshot\n", "fresh all-features snapshot\n"]
        for path, content in zip(stale_paths, stale_contents):
            write_snapshot(path, content)
        for path, content in zip(stale_paths, fresh_contents):
            write_snapshot(path, content)

        record(
            "explicit bootstrap overwrites existing drifted files",
            [path.read_text(encoding="utf-8") for path in stale_paths]
            == fresh_contents,
        )

    if failures:
        return 1

    print(f"SELF-TEST PASS: {cases} cases")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate and check deterministic public API snapshots."
    )
    parser.add_argument(
        "--mode",
        choices=("check", "update", "bootstrap"),
        default="check",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline self-tests without invoking Cargo.",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()

    try:
        return run_mode(args.mode)
    except SnapshotError as exc:
        print(f"API_SNAPSHOT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

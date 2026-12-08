#!/usr/bin/env python3
"""Two-phase Trusted Runner evidence producer: keyless execution, isolated signing."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any


SECRET_PREFIXES = ("AUTODEV_EVIDENCE_HMAC",)
SECRET_STRIP_PREFIXES = SECRET_PREFIXES + ("GITHUB_TOKEN", "GH_TOKEN")


def canonical_digest(evidence: dict[str, Any]) -> str:
    payload = {
        key: value for key, value in evidence.items()
        if key not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _execution_secret_names(hmac_key_env: str) -> set[str]:
    names = {
        name for name in os.environ
        if name.startswith(SECRET_PREFIXES)
    }
    if hmac_key_env and hmac_key_env in os.environ:
        names.add(hmac_key_env)
    if sys.platform.startswith("linux"):
        try:
            raw = Path("/proc/self/environ").read_bytes()
        except OSError as exc:
            message = f"HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN: cannot inspect /proc/self/environ: {exc}"
            raise ValueError(message) from exc
        for entry in raw.split(b"\0"):
            if not entry:
                continue
            name = entry.partition(b"=")[0].decode("utf-8", errors="ignore")
            if name.startswith(SECRET_PREFIXES) or (hmac_key_env and name == hmac_key_env):
                names.add(name)
    return names


def assert_keyless_execution_process(hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY") -> None:
    names = _execution_secret_names(hmac_key_env)
    if names:
        raise ValueError(
            "HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN: execution phase must not inherit signing secrets; "
            f"detected environment variable names: {sorted(names)}"
        )


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if proc.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", errors="replace").strip()


def execute(repo: Path, base: str, head: str, envelope_path: Path,
            hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY") -> dict[str, Any]:
    """Run allowlisted commands and produce an explicitly unsealed report."""
    # This check precedes *all* subprocess creation, including Git metadata reads.
    assert_keyless_execution_process(hmac_key_env)
    envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a JSON object")
    from verify_dispatch_contract import validate_envelope_data
    envelope_report = validate_envelope_data(envelope, source=str(envelope_path))
    if not envelope_report.ok:
        raise ValueError(f"dispatch envelope failed validation: {envelope_report.errors}")

    status_before = _git(repo, "status", "--porcelain", "--untracked-files=all")
    if status_before:
        raise ValueError("DIRTY_WORKTREE_BEFORE_EXECUTION: worktree must be clean before running required commands")
    pre_head = _git(repo, "rev-parse", "HEAD")
    pre_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    commit = _git(repo, "rev-parse", f"{head}^{{commit}}")
    if pre_head != commit:
        raise ValueError("DIRTY_WORKTREE_BEFORE_EXECUTION: current HEAD does not equal requested evidence head")
    _git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    ancestry = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", base, commit],
        capture_output=True, check=False,
    )
    if ancestry.returncode != 0:
        raise RuntimeError("base commit must be an ancestor of head commit")
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}")
    changed = sorted(
        posixpath.normpath(line.replace("\\", "/"))
        for line in _git(
            repo, "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base}..{commit}"
        ).splitlines()
        if line
    )

    # The child environment is independently scrubbed as defense in depth.
    child_env = {
        name: value for name, value in os.environ.items()
        if not name.startswith(SECRET_STRIP_PREFIXES)
    }
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    results = []
    from dispatch_template_checks import validate_command_string
    for command in envelope.get("required_commands", []):
        reason = validate_command_string(command)
        if reason:
            raise ValueError(f"UNSAFE_REQUIRED_COMMAND: {reason}")
        argv = shlex.split(command, posix=True)
        start = time.monotonic_ns()
        proc = subprocess.run(argv, cwd=repo, env=child_env, shell=False, capture_output=True, check=False)
        duration = max(0, (time.monotonic_ns() - start) // 1_000_000)
        results.append({
            "command": command, "exit_code": proc.returncode, "duration_ms": duration,
            "required": True, "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(proc.stderr).hexdigest(),
            "summary": f"keyless execution exit_code={proc.returncode}",
        })

    status_after = _git(repo, "status", "--porcelain", "--untracked-files=all")
    post_head = _git(repo, "rev-parse", "HEAD")
    post_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    if status_after or post_head != pre_head or post_tree != pre_tree:
        raise ValueError("WORKTREE_MUTATED_DURING_EXECUTION: required commands changed worktree bytes or Git binding")
    worktree_integrity = {
        "clean_before": True, "clean_after": True,
        "pre_head_sha": pre_head, "post_head_sha": post_head,
        "pre_tree_sha": pre_tree, "post_tree_sha": post_tree,
    }
    clauses = envelope.get("clause_ids", [])
    return {
        "schema_version": "1.0.0",
        "evidence_id": f"evi-runner-{commit[:12]}",
        "envelope_id": envelope["envelope_id"], "role": envelope["role"], "engine": envelope["engine"],
        "wave_id": envelope["wave_id"], "task_id": envelope["task_id"],
        "spec_sha": envelope["spec_sha"], "commit_sha": commit, "git_tree_sha": tree,
        "collector_mode": "unsealed_execution", "worktree_integrity": worktree_integrity,
        "clause_ids": clauses, "changed_files": changed,
        "command_results": results, "public_api_changes": [],
        "clause_verification": [{"clause_id": clause, "status": "UNVERIFIED", "test_refs": []} for clause in clauses],
        "verdict": "BLOCKED", "spec_gap_report": None,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def sign_execution_report(report: dict[str, Any], key_text: str | None,
                          collector_key_id: str = "trusted-runner", allow_unsigned: bool = False) -> dict[str, Any]:
    """Seal an execution report in memory. This function MUST NOT spawn subprocesses."""
    if not isinstance(report, dict) or report.get("collector_mode") != "unsealed_execution":
        raise ValueError("INVALID_EXECUTION_REPORT: expected collector_mode='unsealed_execution'")
    required = {
        "schema_version", "evidence_id", "envelope_id", "role", "engine", "wave_id", "task_id",
        "spec_sha", "commit_sha", "git_tree_sha", "clause_ids", "changed_files", "command_results",
        "public_api_changes", "clause_verification", "verdict", "generated_at",
    }
    if not required.issubset(report) or report.get("schema_version") != "1.0.0":
        raise ValueError("INVALID_EXECUTION_REPORT: required evidence fields or schema version are missing")
    commit_sha = report.get("commit_sha")
    tree_sha = report.get("git_tree_sha")
    if (
        not isinstance(commit_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", commit_sha)
        or not isinstance(tree_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", tree_sha)
    ):
        raise ValueError("INVALID_EXECUTION_REPORT: commit_sha and git_tree_sha must be 40-character object IDs")
    if not isinstance(report.get("changed_files"), list) or not isinstance(report.get("command_results"), list):
        raise ValueError("INVALID_EXECUTION_REPORT: changed_files and command_results must be arrays")
    integrity = report.get("worktree_integrity")
    expected_integrity = {
        "clean_before": True, "clean_after": True,
        "pre_head_sha": commit_sha, "post_head_sha": commit_sha,
        "pre_tree_sha": tree_sha, "post_tree_sha": tree_sha,
    }
    if (
        not isinstance(integrity, dict)
        or integrity != expected_integrity
        or integrity.get("clean_before") is not True
        or integrity.get("clean_after") is not True
    ):
        raise ValueError("INVALID_WORKTREE_INTEGRITY: execution report is missing valid clean immutable worktree binding")
    evidence = dict(report)
    evidence.pop("evidence_digest", None)
    evidence.pop("evidence_mac", None)
    evidence.pop("evidence_mac_alg", None)
    evidence.pop("collector_key_id", None)
    if not key_text or not key_text.strip():
        if not allow_unsigned:
            raise ValueError(
                "MISSING_PROVENANCE_MAC: signing phase requires an HMAC key; "
                "use --allow-unsigned only for isolated tests/development"
            )
        evidence["collector_mode"] = "unsealed_execution"
        return evidence
    if not isinstance(collector_key_id, str) or not collector_key_id.strip() or len(collector_key_id) > 128:
        raise ValueError("INVALID_COLLECTOR_KEY_ID: collector key ID must be 1-128 non-whitespace characters")
    evidence["collector_mode"] = "trusted_runner"
    evidence["evidence_digest"] = canonical_digest(evidence)
    evidence["evidence_mac_alg"] = "hmac-sha256"
    evidence["collector_key_id"] = collector_key_id
    mac_payload = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    evidence["evidence_mac"] = hmac.new(key_text.encode("utf-8"), mac_payload, hashlib.sha256).hexdigest()
    return evidence


def sign_from_environment(input_path: Path, output_path: Path, hmac_key_env: str,
                          collector_key_id: str, allow_unsigned: bool) -> dict[str, Any]:
    """Signer entry point: file I/O + in-memory HMAC only; deliberately no subprocess APIs."""
    report = json.loads(input_path.read_text(encoding="utf-8"))
    key_text = os.environ.get(hmac_key_env) if hmac_key_env else None
    result = sign_execution_report(report, key_text, collector_key_id, allow_unsigned)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("execute", "sign"), default="execute")
    parser.add_argument("--repo-root", type=Path)
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--envelope", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--hmac-key-env", default="AUTODEV_EVIDENCE_HMAC_KEY")
    parser.add_argument("--collector-key-id", default="trusted-runner")
    parser.add_argument(
        "--allow-unsigned", action="store_true",
        help="Explicitly permit unsealed output for isolated tests/development only",
    )
    args = parser.parse_args(argv)
    try:
        if args.phase == "execute":
            if args.allow_unsigned:
                parser.error("--allow-unsigned is valid only with --phase sign")
            if not all((args.repo_root, args.base_sha, args.head_sha, args.envelope)):
                parser.error("--phase execute requires --repo-root, --base-sha, --head-sha, and --envelope")
            repo_root = args.repo_root.resolve()
            output_path = args.output.resolve()
            if output_path == repo_root or repo_root in output_path.parents:
                raise ValueError("EXECUTION_REPORT_MUST_BE_OUTSIDE_WORKTREE: intermediate report output must not dirty the checkout")
            result = execute(
                repo_root, args.base_sha, args.head_sha, args.envelope.resolve(), args.hmac_key_env
            )
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"PASS: unsealed execution report written; commands={len(result['command_results'])}")
        else:
            if not args.input:
                parser.error("--phase sign requires --input")
            result = sign_from_environment(
                args.input.resolve(), args.output.resolve(), args.hmac_key_env,
                args.collector_key_id, args.allow_unsigned,
            )
            state = (
                "signed trusted_runner" if result.get("collector_mode") == "trusted_runner"
                else "UNSEALED development evidence"
            )
            print(f"PASS: {state} evidence written")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"FAIL: evidence {args.phase} phase blocked: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

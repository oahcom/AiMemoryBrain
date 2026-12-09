#!/usr/bin/env python3
"""Two-phase Trusted Runner: keyless execution followed by isolated envelope-bound signing."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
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


def _load_sibling_module(module_name: str):
    """Load sibling modules from this script's resolved directory, never cwd/PYTHONPATH."""
    try:
        if __package__:
            return __import__(f"{__package__}.{module_name}", fromlist=[module_name])
    except (ImportError, ValueError):
        pass
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    module_path = Path(__file__).resolve().parent / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load sibling module {module_name} from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def canonical_digest(evidence: dict[str, Any]) -> str:
    return _load_sibling_module("evidence_provenance").canonical_digest(evidence)


def _execution_secret_names(hmac_key_env: str) -> set[str]:
    names = {name for name in os.environ if name.startswith(SECRET_PREFIXES)}
    if hmac_key_env and hmac_key_env in os.environ:
        names.add(hmac_key_env)
    if sys.platform.startswith("linux"):
        try:
            raw = Path("/proc/self/environ").read_bytes()
        except OSError as exc:
            raise ValueError(f"HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN: cannot inspect /proc/self/environ: {exc}") from exc
        for entry in raw.split(b"\0"):
            if entry:
                name = entry.partition(b"=")[0].decode("utf-8", errors="ignore")
                if name.startswith(SECRET_PREFIXES) or (hmac_key_env and name == hmac_key_env):
                    names.add(name)
    return names


def assert_keyless_execution_process(hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY") -> None:
    names = _execution_secret_names(hmac_key_env)
    if names:
        raise ValueError("HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN: execution phase must not inherit signing secrets; "
                         f"detected environment variable names: {sorted(names)}")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if proc.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", errors="replace").strip()


def execute(repo: Path, base: str, head: str, envelope_path: Path,
            hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY") -> dict[str, Any]:
    """Run allowlisted commands and return an unsealed execution report."""
    assert_keyless_execution_process(hmac_key_env)
    provenance = _load_sibling_module("evidence_provenance")
    try:
        provenance.validate_external_output_path(envelope_path, repo)
        envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"ENVELOPE_INVALID: {exc}") from exc
    if not isinstance(envelope, dict):
        raise ValueError("ENVELOPE_INVALID: dispatch envelope root must be an object")
    consumer = _load_sibling_module("verify_dispatch_contract")
    checks = _load_sibling_module("dispatch_template_checks")
    envelope_report = consumer.validate_envelope_data(envelope, source=str(envelope_path))
    if not envelope_report.ok:
        raise ValueError(f"ENVELOPE_INVALID: dispatch envelope failed validation: {envelope_report.errors}")

    status_before = _git(repo, "status", "--porcelain", "--untracked-files=all")
    if status_before:
        raise ValueError("DIRTY_WORKTREE_BEFORE_EXECUTION: worktree must be clean before running required commands")
    pre_head = _git(repo, "rev-parse", "HEAD")
    pre_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    commit = _git(repo, "rev-parse", f"{head}^{{commit}}")
    if pre_head != commit:
        raise ValueError("DIRTY_WORKTREE_BEFORE_EXECUTION: current HEAD does not equal requested evidence head")
    _git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    ancestry = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, commit],
                              capture_output=True, check=False)
    if ancestry.returncode != 0:
        raise RuntimeError("base commit must be an ancestor of head commit")
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}")
    changed = sorted(posixpath.normpath(line.replace("\\", "/")) for line in
                     _git(repo, "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base}..{commit}").splitlines() if line)
    child_env = {name: value for name, value in os.environ.items() if not name.startswith(SECRET_STRIP_PREFIXES)}
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    results = []
    for command in envelope["required_commands"]:
        reason = checks.validate_command_string(command)
        if reason:
            raise ValueError(f"COMMAND_POLICY_VIOLATION: {reason}")
        start = time.monotonic_ns()
        proc = subprocess.run(shlex.split(command, posix=True), cwd=repo, env=child_env,
                              shell=False, capture_output=True, check=False)
        results.append({"command": command, "exit_code": proc.returncode,
                        "duration_ms": max(0, (time.monotonic_ns() - start) // 1_000_000),
                        "required": True, "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest(),
                        "stderr_sha256": hashlib.sha256(proc.stderr).hexdigest(),
                        "summary": f"keyless execution exit_code={proc.returncode}"})

    status_after = _git(repo, "status", "--porcelain", "--untracked-files=all")
    post_head = _git(repo, "rev-parse", "HEAD")
    post_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    if status_after or post_head != pre_head or post_tree != pre_tree:
        raise ValueError("WORKTREE_MUTATED_DURING_EXECUTION: required commands changed worktree bytes or Git binding")
    worktree_integrity = {"clean_before": True, "clean_after": True, "pre_head_sha": pre_head,
                          "post_head_sha": post_head, "pre_tree_sha": pre_tree, "post_tree_sha": post_tree}
    report = {
        "schema_version": "1.0.0", "evidence_id": f"evi-runner-{commit[:12]}",
        "envelope_id": envelope["envelope_id"], "role": envelope["role"], "engine": envelope["engine"],
        "wave_id": envelope["wave_id"], "task_id": envelope["task_id"],
        "spec_sha": envelope["spec_sha"], "commit_sha": commit, "git_tree_sha": tree,
        "git_binding": {"head_sha": commit, "tree_sha": tree},
        "collector_mode": "unsealed_execution", "worktree_integrity": worktree_integrity,
        "envelope_sha256": provenance.envelope_digest(envelope),
        "clause_ids": envelope["clause_ids"], "changed_files": changed,
        "command_results": results, "public_api_changes": [],
        "clause_verification": [{"clause_id": clause, "status": "UNVERIFIED", "test_refs": []}
                                for clause in envelope["clause_ids"]],
        "spec_gap_report": None, "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if "unit_id" in envelope:
        report["unit_id"] = envelope["unit_id"]
    report["verdict"] = provenance.recompute_evidence_verdict(report)
    return report


def sign_execution_report(report: dict[str, Any], key_text: str | None, envelope: dict[str, Any] | None = None,
                          command_validator=None, collector_key_id: str = "trusted-runner",
                          allow_unsigned: bool = False) -> dict[str, Any]:
    """Sign an envelope-bound report in memory; this function must not spawn subprocesses."""
    if envelope is None:
        raise ValueError("ENVELOPE_REQUIRED: signing requires the dispatch envelope")
    if not isinstance(envelope, dict):
        raise ValueError("ENVELOPE_INVALID: dispatch envelope must be an object")
    consumer = _load_sibling_module("verify_dispatch_contract")
    checks = _load_sibling_module("dispatch_template_checks")
    validator = command_validator or checks.validate_command_string
    envelope_report = consumer.validate_envelope_data(envelope, source="<sign-envelope>")
    if not envelope_report.ok:
        raise ValueError(f"ENVELOPE_INVALID: dispatch envelope failed validation: {envelope_report.errors}")
    if not isinstance(report, dict) or report.get("collector_mode") != "unsealed_execution":
        raise ValueError("INVALID_EXECUTION_REPORT: expected collector_mode='unsealed_execution'")
    required = {"schema_version", "evidence_id", "envelope_id", "role", "engine", "wave_id", "task_id",
                "spec_sha", "commit_sha", "git_tree_sha", "git_binding", "worktree_integrity", "clause_ids", "changed_files",
                "command_results", "public_api_changes", "clause_verification", "verdict", "generated_at"}
    provenance = _load_sibling_module("evidence_provenance")
    integrity_error = provenance.verify_worktree_integrity(report)
    if integrity_error:
        raise ValueError(f"{integrity_error[0]}: {integrity_error[1]}")
    if not required.issubset(report) or report.get("schema_version") != "1.0.0":
        raise ValueError("INVALID_EXECUTION_REPORT: required evidence fields or schema version are missing")
    evidence = dict(report)
    expected_envelope_sha = provenance.envelope_digest(envelope)
    if evidence.get("envelope_sha256") not in (None, expected_envelope_sha):
        raise ValueError("ENVELOPE_IDENTITY_MISMATCH: envelope_sha256 does not match the supplied envelope")
    evidence["envelope_sha256"] = expected_envelope_sha
    binding_errors = provenance.verify_evidence_against_envelope(evidence, envelope, validator)
    if binding_errors:
        code, message = binding_errors[0]
        raise ValueError(f"{code}: {message}")
    expected_verdict = provenance.recompute_evidence_verdict(evidence)
    if evidence.get("verdict") != expected_verdict:
        raise ValueError(f"VERDICT_MISMATCH: declared verdict {evidence.get('verdict')!r} != recomputed verdict {expected_verdict!r}")
    # Reuse the consumer's complete structural/schema-equivalent checks before signing.
    structural = dict(evidence)
    for field in ("evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"):
        structural.pop(field, None)
    structural["collector_mode"] = "manual"
    structural["evidence_digest"] = provenance.canonical_digest(structural)
    structural_report = consumer.validate_evidence_data(
        structural, envelope=envelope, allow_unsigned_local=True,
    )
    if not structural_report.ok:
        raise ValueError(f"INVALID_EXECUTION_REPORT: structural validation failed: {structural_report.errors}")

    for field in ("evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"):
        evidence.pop(field, None)
    if not key_text or not key_text.strip():
        if not allow_unsigned:
            raise ValueError("MISSING_PROVENANCE_MAC: signing phase requires an HMAC key; use --allow-unsigned only for isolated development")
        evidence["collector_mode"] = "unsealed_execution"
        return evidence
    if not isinstance(collector_key_id, str) or not collector_key_id.strip() or len(collector_key_id) > 128:
        raise ValueError("INVALID_COLLECTOR_KEY_ID: collector key ID must be 1-128 non-whitespace characters")
    evidence["collector_mode"] = "trusted_runner"
    evidence["evidence_digest"] = provenance.canonical_digest(evidence)
    evidence["evidence_mac_alg"] = "hmac-sha256"
    evidence["collector_key_id"] = collector_key_id
    mac_payload = provenance.canonical_json_bytes(evidence)
    evidence["evidence_mac"] = hmac.new(key_text.encode("utf-8"), mac_payload, hashlib.sha256).hexdigest()
    return evidence


def sign_from_environment(input_path: Path, output_path: Path, hmac_key_env: str,
                          collector_key_id: str, allow_unsigned: bool, envelope: dict[str, Any] | None = None,
                          repo_root: Path | None = None) -> dict[str, Any]:
    """Compatibility API for tests/in-process callers; envelope remains mandatory."""
    if envelope is None:
        raise ValueError("ENVELOPE_REQUIRED: signing requires the dispatch envelope")
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    provenance = _load_sibling_module("evidence_provenance")
    raw = provenance.secure_read_handoff(input_path, root)
    report = json.loads(raw.decode("utf-8"))
    key_text = os.environ.get(hmac_key_env) if hmac_key_env else None
    result = sign_execution_report(report, key_text, envelope,
                                   _load_sibling_module("dispatch_template_checks").validate_command_string,
                                   collector_key_id, allow_unsigned)
    provenance.atomic_write_json(output_path, result, repo_root=root, require_outside=True)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("execute", "sign"), default="execute")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--envelope", type=Path)
    parser.add_argument("--input", dest="input_source")
    parser.add_argument("--input-fd", type=int)
    parser.add_argument("--output", required=True, help="Output path, or '-' for execute-phase JSON stdout")
    parser.add_argument("--hmac-key-env", default="AUTODEV_EVIDENCE_HMAC_KEY")
    parser.add_argument("--collector-key-id", default="trusted-runner")
    parser.add_argument("--allow-unsigned", action="store_true",
                        help="Explicitly permit unsealed output for isolated tests/development only")
    args = parser.parse_args(argv)
    try:
        provenance = _load_sibling_module("evidence_provenance")
        if args.phase == "execute":
            if args.allow_unsigned:
                raise ValueError("--allow-unsigned is valid only with --phase sign")
            if not all((args.base_sha, args.head_sha, args.envelope)):
                raise ValueError("--phase execute requires --base-sha, --head-sha, and --envelope")
            repo = args.repo_root.resolve()
            if args.output != "-":
                provenance.validate_external_output_path(Path(args.output), repo)
            result = execute(repo, args.base_sha, args.head_sha, args.envelope.resolve(), args.hmac_key_env)
            if args.output == "-":
                sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
                sys.stdout.flush()
            else:
                provenance.atomic_write_json(Path(args.output), result, repo_root=repo, require_outside=True)
                print(f"PASS: unsealed execution report written; commands={len(result['command_results'])}", file=sys.stderr)
        else:
            if not args.envelope:
                raise ValueError("ENVELOPE_REQUIRED: --phase sign requires --envelope")
            if args.input_source is None and args.input_fd is None:
                raise ValueError("HANDOFF_INPUT_CONFLICT: select exactly one of --input, --input-fd")
            if args.input_source is not None and args.input_fd is not None:
                raise ValueError("HANDOFF_INPUT_CONFLICT: --input and --input-fd are mutually exclusive")
            repo = args.repo_root.resolve()
            if args.output != "-":
                provenance.validate_external_output_path(Path(args.output), repo)
            try:
                provenance.validate_external_output_path(args.envelope, repo)
            except ValueError as exc:
                raise ValueError(f"ENVELOPE_INVALID: {exc}") from exc
            raw = provenance.read_handoff_input(args.input_source, args.input_fd, repo)
            try:
                report = json.loads(raw.decode("utf-8"))
                envelope = json.loads(args.envelope.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
                raise ValueError(f"ENVELOPE_INVALID or HANDOFF_JSON_INVALID: {exc}") from exc
            if not isinstance(envelope, dict):
                raise ValueError("ENVELOPE_INVALID: dispatch envelope root must be an object")
            key_text = os.environ.get(args.hmac_key_env) if args.hmac_key_env else None
            result = sign_execution_report(report, key_text, envelope,
                                           _load_sibling_module("dispatch_template_checks").validate_command_string,
                                           args.collector_key_id, args.allow_unsigned)
            if args.output == "-":
                raise ValueError("SIGN_OUTPUT_STDOUT_FORBIDDEN: signer output must use a protected external file")
            provenance.atomic_write_json(Path(args.output), result, repo_root=repo, require_outside=True)
            state = "signed trusted_runner" if result.get("collector_mode") == "trusted_runner" else "UNSEALED development evidence"
            print(f"PASS: {state} evidence written", file=sys.stderr)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"FAIL: evidence {args.phase} phase blocked: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Trusted Runner evidence collector; execute required commands outside the Worker."""
from __future__ import annotations
import argparse
import hashlib
import hmac
import os
import posixpath
import shlex
import json
from pathlib import Path
import subprocess
import sys
import time
from datetime import datetime, timezone


def git(repo: Path, *args: str, binary: bool = False):
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if proc.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout if binary else proc.stdout.decode().strip()


def canonical_digest(evidence: dict) -> str:
    payload = {k: v for k, v in evidence.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def collect(repo: Path, base: str, head: str, envelope_path: Path, hmac_key_env: str = "AUTODEV_EVIDENCE_HMAC_KEY", collector_key_id: str = "trusted-runner", require_hmac: bool = False, allow_unsigned: bool = False) -> dict:
    envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a JSON object")
    from verify_dispatch_contract import validate_envelope_data
    envelope_report = validate_envelope_data(envelope, source=str(envelope_path))
    if not envelope_report.ok:
        raise ValueError(f"dispatch envelope failed validation: {envelope_report.errors}")
    key_text = os.environ.get(hmac_key_env) if hmac_key_env else None
    if key_text is not None and not key_text.strip():
        key_text = None
    if (require_hmac or not allow_unsigned) and not key_text:
        raise ValueError(f"MISSING_PROVENANCE_MAC: trusted_runner requires HMAC key env {hmac_key_env!r}; use allow_unsigned only for explicit test/development use")
    if key_text and (not isinstance(collector_key_id, str) or not collector_key_id.strip() or len(collector_key_id) > 128):
        raise ValueError("INVALID_COLLECTOR_KEY_ID: collector key ID must be 1-128 non-whitespace characters")
    # Resolve commit objects and ancestry before any evidence is emitted.
    commit = git(repo, "rev-parse", f"{head}^{{commit}}")
    git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    ancestry = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, commit], capture_output=True, check=False)
    if ancestry.returncode != 0:
        raise RuntimeError("base commit must be an ancestor of head commit")
    tree = git(repo, "rev-parse", f"{commit}^{{tree}}")
    changed = sorted(posixpath.normpath(line.replace("\\", "/")) for line in git(repo, "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", f"{base}..{commit}").splitlines() if line)
    results = []
    for command in envelope.get("required_commands", []):
        start = time.monotonic_ns()
        from verify_dispatch_contract import validate_command_string
        reason = validate_command_string(command)
        if reason:
            raise ValueError(f"UNSAFE_REQUIRED_COMMAND: {reason}")
        argv = shlex.split(command, posix=True)
        secret_prefixes = ("AUTODEV_EVIDENCE_HMAC", "GITHUB_TOKEN", "GH_TOKEN")
        secret_names = {"AUTODEV_EVIDENCE_HMAC_KEY"}
        if hmac_key_env:
            secret_names.add(hmac_key_env)
        child_env = {
            name: value for name, value in os.environ.items()
            if name not in secret_names and not name.startswith(secret_prefixes)
        }
        proc = subprocess.run(argv, cwd=repo, env=child_env, shell=False, capture_output=True, check=False)
        duration = max(0, (time.monotonic_ns() - start) // 1_000_000)
        results.append({
            "command": command, "exit_code": proc.returncode, "duration_ms": duration,
            "required": True, "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(proc.stderr).hexdigest(),
            "summary": f"trusted runner exit_code={proc.returncode}",
        })
    clauses = envelope.get("clause_ids", [])
    evidence = {
        "schema_version": "1.0.0",
        "evidence_id": f"evi-runner-{commit[:12]}",
        "envelope_id": envelope["envelope_id"], "role": envelope["role"], "engine": envelope["engine"],
        "wave_id": envelope["wave_id"], "task_id": envelope["task_id"],
        "spec_sha": envelope["spec_sha"], "commit_sha": commit, "git_tree_sha": tree,
        "collector_mode": "trusted_runner", "clause_ids": clauses, "changed_files": changed,
        "command_results": results, "public_api_changes": [],
        "clause_verification": [{"clause_id": c, "status": "UNVERIFIED", "test_refs": []} for c in clauses],
        "verdict": "BLOCKED", "spec_gap_report": None,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    evidence["evidence_digest"] = canonical_digest(evidence)
    if key_text:
        evidence["evidence_mac_alg"] = "hmac-sha256"
        evidence["collector_key_id"] = collector_key_id
        mac_payload = dict(evidence)
        mac_bytes = json.dumps(mac_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        evidence["evidence_mac"] = hmac.new(key_text.encode("utf-8"), mac_bytes, hashlib.sha256).hexdigest()
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--base-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--envelope", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--hmac-key-env", default="AUTODEV_EVIDENCE_HMAC_KEY")
    parser.add_argument("--collector-key-id", default="trusted-runner")
    parser.add_argument("--require-hmac", action="store_true", help="Compatibility alias: always require a provenance HMAC")
    parser.add_argument("--allow-unsigned", action="store_true", help="Explicitly permit unsigned evidence for isolated tests/development only")
    args = parser.parse_args()
    try:
        result = collect(args.repo_root.resolve(), args.base_sha, args.head_sha, args.envelope.resolve(), args.hmac_key_env, args.collector_key_id, args.require_hmac, args.allow_unsigned)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"PASS: trusted evidence collected; commands={len(result['command_results'])}; changed_files={len(result['changed_files'])}")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"FAIL: evidence collection blocked: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())

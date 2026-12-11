"""Real-subprocess 4-pillar End-to-End integration tests for the AutoDev pipeline."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "autodev" / "scripts"
HMAC_KEY_ENV = "AUTODEV_EVIDENCE_HMAC_KEY"
TEST_HMAC_KEY = "e2e-test-hmac-secret-key-2026-12-09"
WRONG_HMAC_KEY = "e2e-wrong-hmac-secret-key-9999-99-99"
BRANCH_NAME = "feat/autodev-e2e-wave01-t01"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop(HMAC_KEY_ENV, None)
    if extra:
        env.update(extra)
    return env


def _combined_output(proc: subprocess.CompletedProcess[bytes]) -> str:
    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    return f"{stdout}\n{stderr}".strip()


class TestAutoDevE2EPipeline(unittest.TestCase):
    """End-to-end subprocess verification across all four AutoDev pillars."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="autodev_e2e_")
        self.addCleanup(self._tmpdir.cleanup)

        root = Path(self._tmpdir.name)
        self.tmp_repo = (root / "worktree").resolve()
        self.artifacts_dir = (root / "artifacts").resolve()
        self.tmp_repo.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        self.base_sha, self.head_sha = self._init_temp_git_repo()
        self.envelope_path = self.artifacts_dir / "envelope.json"
        self._write_envelope(self.envelope_path)

    def _run_git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(self.tmp_repo),
            env=_clean_env(),
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            self.fail(
                f"git {' '.join(args)} failed (rc={proc.returncode}): "
                f"{_combined_output(proc)}"
            )
        return proc.stdout.decode("utf-8", errors="replace").strip()

    def _run_script(
        self,
        script_name: str,
        args: list[str],
        *,
        env: dict[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        cwd: Path = REPO_ROOT,
    ) -> subprocess.CompletedProcess[bytes]:
        script_path = SCRIPTS_DIR / script_name
        cmd = [sys.executable, "-B", "-I", str(script_path), *args]
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            env=_clean_env() if env is None else env,
            input=stdin_bytes,
            capture_output=True,
            check=False,
        )

    def _init_temp_git_repo(self) -> tuple[str, str]:
        self._run_git("init")
        self._run_git("checkout", "-b", BRANCH_NAME)
        self._run_git("config", "user.name", "AutoDev E2E Runner")
        self._run_git("config", "user.email", "autodev-e2e@example.com")
        self._run_git("config", "commit.gpgsign", "false")

        target_file = self.tmp_repo / "crates" / "amb-core" / "src" / "lib.rs"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(
            'pub fn memory_version() -> &\'static str {\n    "0.1.0"\n}\n',
            encoding="utf-8",
        )
        self._run_git("add", "crates/amb-core/src/lib.rs")
        self._run_git("commit", "-m", "chore: initial amb-core baseline")
        base_sha = self._run_git("rev-parse", "HEAD")

        target_file.write_text(
            'pub fn memory_version() -> &\'static str {\n    "0.1.1"\n}\n',
            encoding="utf-8",
        )
        self._run_git("add", "crates/amb-core/src/lib.rs")
        self._run_git("commit", "-m", "feat(amb-core): bump version for e2e")
        head_sha = self._run_git("rev-parse", "HEAD")
        return base_sha, head_sha

    def _write_envelope(self, path: Path) -> None:
        envelope = {
            "schema_version": "1.0.0",
            "envelope_id": "env-e2e-wave01-t01",
            "role": "worker_crate_impl",
            "engine": "gemini",
            "wave_id": "wave-01",
            "task_id": "task-e2e-pillar-check",
            "repo": "oahcom/AiMemoryBrain",
            "base_commit_sha": self.base_sha,
            "spec_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
            "branch_name": BRANCH_NAME,
            "worktree_path": str(self.tmp_repo.resolve()),
            "clause_ids": ["SPEC-MEM-001"],
            "context_allowlist": ["crates/amb-core/src/lib.rs"],
            "context_denylist": ["**/draft/**", "**/superseded/**", "**/phase2/**"],
            "allowed_write_globs": ["crates/amb-core/src/**/*.rs"],
            "forbidden_paths": [
                "governance/decisions/DEC-RD-2026-11-20-001.md",
                "Cargo.toml",
                "Cargo.lock",
            ],
            "mutex_resources": ["crates/amb-core/src/lib.rs"],
            "required_commands": ["git diff --check"],
            "created_at": "2026-12-09T00:00:00Z",
        }
        path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")

    def _execute_keyless_phase(self) -> bytes:
        keyless_env = _clean_env()
        self.assertNotIn(HMAC_KEY_ENV, keyless_env)
        proc = self._run_script(
            "collect_delivery_evidence.py",
            [
                "--phase",
                "execute",
                "--repo-root",
                str(self.tmp_repo),
                "--base-sha",
                self.base_sha,
                "--head-sha",
                self.head_sha,
                "--envelope",
                str(self.envelope_path),
                "--output",
                "-",
            ],
            env=keyless_env,
        )
        self.assertEqual(proc.returncode, 0, _combined_output(proc))
        self.assertTrue(proc.stdout.strip(), "execute phase produced empty stdout")
        return proc.stdout

    def _sign_isolated_phase(
        self,
        execute_stdout: bytes,
        signed_path: Path,
        hmac_key: str = TEST_HMAC_KEY,
    ) -> Path:
        signer_env = _clean_env({HMAC_KEY_ENV: hmac_key})
        proc = self._run_script(
            "collect_delivery_evidence.py",
            [
                "--phase",
                "sign",
                "--envelope",
                str(self.envelope_path),
                "--input",
                "-",
                "--output",
                str(signed_path),
                "--hmac-key-env",
                HMAC_KEY_ENV,
                "--collector-key-id",
                "e2e-runner",
            ],
            env=signer_env,
            stdin_bytes=execute_stdout,
        )
        self.assertEqual(proc.returncode, 0, _combined_output(proc))
        self.assertTrue(signed_path.is_file(), f"missing signed file: {signed_path}")
        return signed_path

    def _verify_evidence(
        self,
        evidence_path: Path,
        *,
        hmac_key: str | None = TEST_HMAC_KEY,
        allow_unsigned_local: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        args = [
            "--repo-root",
            str(self.tmp_repo),
            "--validate-evidence",
            str(evidence_path),
            "--envelope",
            str(self.envelope_path),
            "--base-sha",
            self.base_sha,
            "--head-sha",
            self.head_sha,
        ]
        if allow_unsigned_local:
            args.append("--allow-unsigned-local")
        else:
            args.extend(["--hmac-key-env", HMAC_KEY_ENV])

        env = _clean_env({HMAC_KEY_ENV: hmac_key} if hmac_key is not None else None)
        return self._run_script("verify_dispatch_contract.py", args, env=env)

    def test_full_four_pillar_e2e_happy_path(self) -> None:
        p1_spec = self._run_script(
            "verify_spec_lock.py", ["--repo-root", str(REPO_ROOT)]
        )
        self.assertEqual(p1_spec.returncode, 0, _combined_output(p1_spec))

        p1_ctrl = self._run_script(
            "verify_autodev_control_plane.py",
            ["--repo-root", str(REPO_ROOT), "--check-consistency"],
        )
        self.assertEqual(p1_ctrl.returncode, 0, _combined_output(p1_ctrl))

        p2_env = self._run_script(
            "verify_dispatch_contract.py",
            [
                "--repo-root",
                str(REPO_ROOT),
                "--validate-envelope",
                str(self.envelope_path),
            ],
        )
        self.assertEqual(p2_env.returncode, 0, _combined_output(p2_env))

        execute_stdout = self._execute_keyless_phase()
        signed_path = self._sign_isolated_phase(
            execute_stdout, self.artifacts_dir / "signed_evidence.json"
        )

        signed_payload = json.loads(signed_path.read_text(encoding="utf-8"))
        self.assertEqual(signed_payload.get("collector_mode"), "trusted_runner")
        # The collector cannot attest clause satisfaction without independent
        # test references, so the correctly signed result is fail-closed BLOCKED.
        self.assertEqual(signed_payload.get("verdict"), "BLOCKED")
        evidence_mac = signed_payload.get("evidence_mac")
        self.assertIsInstance(evidence_mac, str)
        self.assertTrue(evidence_mac.strip())

        p2_verify = self._verify_evidence(signed_path, hmac_key=TEST_HMAC_KEY)
        self.assertEqual(p2_verify.returncode, 0, _combined_output(p2_verify))

        p3_dag = self._run_script("verify_wave_topology.py", ["--check-dag"])
        self.assertEqual(p3_dag.returncode, 0, _combined_output(p3_dag))

        p4_align = self._run_script("verify_alignment_gates.py", ["--check-config"])
        self.assertEqual(p4_align.returncode, 0, _combined_output(p4_align))

    def test_e2e_tampered_signed_evidence_rejected(self) -> None:
        execute_stdout = self._execute_keyless_phase()
        signed_path = self._sign_isolated_phase(
            execute_stdout, self.artifacts_dir / "signed_for_tamper.json"
        )

        payload = json.loads(signed_path.read_text(encoding="utf-8"))
        payload["verdict"] = "FAIL"
        tampered_path = self.artifacts_dir / "tampered_evidence.json"
        tampered_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        proc = self._verify_evidence(tampered_path, hmac_key=TEST_HMAC_KEY)
        output = _combined_output(proc)
        self.assertNotEqual(proc.returncode, 0, output)
        self.assertIn("EVIDENCE_DIGEST_MISMATCH", output)
        self.assertIn("INVALID_PROVENANCE_MAC", output)

    def test_e2e_wrong_hmac_key_rejected(self) -> None:
        execute_stdout = self._execute_keyless_phase()
        signed_path = self._sign_isolated_phase(
            execute_stdout, self.artifacts_dir / "signed_for_wrong_key.json"
        )

        proc = self._verify_evidence(signed_path, hmac_key=WRONG_HMAC_KEY)
        output = _combined_output(proc)
        self.assertNotEqual(proc.returncode, 0, output)
        self.assertIn("INVALID_PROVENANCE_MAC", output)

    def test_e2e_unsealed_execute_output_rejected_even_with_local_opt_in(self) -> None:
        execute_stdout = self._execute_keyless_phase()
        unsealed_path = self.artifacts_dir / "unsealed_execute_output.json"
        unsealed_path.write_bytes(execute_stdout)

        proc = self._verify_evidence(
            unsealed_path, hmac_key=None, allow_unsigned_local=True
        )
        output = _combined_output(proc)
        self.assertNotEqual(proc.returncode, 0, output)
        self.assertIn("UNTRUSTED_COLLECTOR_MODE_REJECTED", output)


if __name__ == "__main__":
    unittest.main()

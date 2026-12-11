"""Unit tests for autodev/scripts/verify_dispatch_contract.py."""

from __future__ import annotations

import copy
import hashlib
import hmac
import os
import subprocess
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "autodev" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_dispatch_contract as vdc  # noqa: E402

VALID_SPEC_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
VALID_BASE_SHA = "c4277be0123456789abcdef0123456789abcdef0"
VALID_COMMIT_SHA = "9876543210fedcba9876543210fedcba98765432"
VALID_STDOUT_SHA256 = "0123456789abcdef" * 4
TEST_EVIDENCE_HMAC_KEY = "unit-test-fixture-secret"


def collect_for_test(repo, base, head, envelope_path, hmac_key_env="AUTODEV_EVIDENCE_HMAC_KEY",
                     collector_key_id="trusted-runner", require_hmac=False, allow_unsigned=False):
    """Unit helper: execute under a cleared env, then seal in memory without spawning from signer."""
    from unittest.mock import patch
    from collect_delivery_evidence import execute, sign_execution_report
    key_text = os.environ.get(hmac_key_env) if hmac_key_env else None
    if not key_text and not allow_unsigned:
        raise ValueError("MISSING_PROVENANCE_MAC")
    if require_hmac and not key_text:
        raise ValueError("MISSING_PROVENANCE_MAC")
    with tempfile.TemporaryDirectory(prefix="amb-evidence-envelope-") as artifact_dir:
        external_envelope = Path(artifact_dir) / "envelope.json"
        shutil.copy2(envelope_path, external_envelope)
        original_bytes = None
        if Path(envelope_path).resolve().is_relative_to(Path(repo).resolve()):
            original_bytes = Path(envelope_path).read_bytes()
            Path(envelope_path).unlink()
        try:
            with patch.dict(os.environ, {}, clear=True):
                report = execute(repo, base, head, external_envelope, hmac_key_env)
            envelope_data = json.loads(external_envelope.read_text(encoding="utf-8"))
        finally:
            if original_bytes is not None:
                Path(envelope_path).write_bytes(original_bytes)
    from dispatch_template_checks import validate_command_string
    return sign_execution_report(report, key_text, envelope_data, validate_command_string, collector_key_id, allow_unsigned)


def make_valid_worker_envelope() -> dict:
    return {
        "schema_version": "1.0.0",
        "envelope_id": "env-wave01-t02",
        "role": "worker_crate_impl",
        "engine": "gemini",
        "wave_id": "wave-01",
        "task_id": "task-pillar2-impl",
        "repo": "oahcom/AiMemoryBrain",
        "base_commit_sha": VALID_BASE_SHA,
        "spec_sha": VALID_SPEC_SHA,
        "branch_name": "feat/autodev-wave01-t02",
        "worktree_path": "/home/ubuntu/.worktrees/amb-wave01-t02",
        "clause_ids": ["SPEC-MEM-001", "SPEC-MEM-002"],
        "context_allowlist": [
            "docs/spec/memory_core.md",
            "crates/amb-core/src/lib.rs",
        ],
        "context_denylist": [
            "**/draft/**",
            "**/superseded/**",
            "**/phase2/**",
        ],
        "allowed_write_globs": [
            "crates/amb-core/src/**/*.rs",
        ],
        "forbidden_paths": [
            "governance/decisions/DEC-RD-2026-11-20-001.md",
            "Cargo.toml",
            "Cargo.lock",
        ],
        "mutex_resources": ["crates/amb-core/src/lib.rs"],
        "required_commands": [
            "cargo test -p amb-core",
            "git diff --check",
        ],
        "created_at": "2026-12-09T00:00:00Z",
    }


def make_valid_reviewer_envelope() -> dict:
    env = make_valid_worker_envelope()
    env["envelope_id"] = "env-wave01-rev01"
    env["role"] = "reviewer_cold_start"
    env["engine"] = "chatgpt"
    env["allowed_write_globs"] = []
    env["double_blind"] = {
        "enabled": True,
        "strip_worker_reasoning": True,
        "allowed_inputs": [
            "SPEC_LOCK",
            "CLAUSE_IDS",
            "WRITE_BOUNDARIES",
            "GIT_DIFF",
            "COMMAND_RESULTS",
        ],
    }
    return env


def make_valid_evidence() -> dict:
    evidence = {
        "schema_version": "1.0.0",
        "evidence_id": "evi-wave01-t02-01",
        "envelope_id": "env-wave01-t02",
        "role": "worker_crate_impl",
        "engine": "gemini",
        "wave_id": "wave-01",
        "task_id": "task-pillar2-impl",
        "spec_sha": VALID_SPEC_SHA,
        "commit_sha": VALID_COMMIT_SHA,
        "git_tree_sha": "1234567890abcdef1234567890abcdef12345678",
        "git_binding": {"head_sha": VALID_COMMIT_SHA, "tree_sha": "1234567890abcdef1234567890abcdef12345678"},
        "collector_mode": "trusted_runner",
        "envelope_sha256": vdc.envelope_digest(make_valid_worker_envelope()),
        "worktree_integrity": {"clean_before": True, "clean_after": True, "pre_head_sha": VALID_COMMIT_SHA, "post_head_sha": VALID_COMMIT_SHA, "pre_tree_sha": "1234567890abcdef1234567890abcdef12345678", "post_tree_sha": "1234567890abcdef1234567890abcdef12345678"},
        "evidence_digest": "b" * 64,
        "clause_ids": ["SPEC-MEM-001", "SPEC-MEM-002"],
        "changed_files": [
            "crates/amb-core/src/memory.rs",
            "crates/amb-core/src/store/index.rs",
        ],
        "command_results": [
            {
                "command": "cargo test -p amb-core",
                "exit_code": 0,
                "duration_ms": 1450,
                "required": True,
                "stdout_sha256": VALID_STDOUT_SHA256,
                "stderr_sha256": "fedcba9876543210" * 4,
                "summary": "12 passed; 0 failed",
            },
            {
                "command": "git diff --check",
                "exit_code": 0,
                "duration_ms": 25,
                "required": True,
                "stdout_sha256": VALID_STDOUT_SHA256,
                "stderr_sha256": "fedcba9876543210" * 4,
                "summary": "clean",
            },
        ],
        "public_api_changes": [
            {
                "symbol": "amb_core::MemoryStore::put",
                "kind": "added",
                "file": "crates/amb-core/src/memory.rs",
                "clause_id": "SPEC-MEM-001",
                "breaking": False,
            }
        ],
        "clause_verification": [
            {
                "clause_id": "SPEC-MEM-001",
                "status": "SATISFIED",
                "test_refs": ["amb_core::tests::test_mem_001"],
            },
            {
                "clause_id": "SPEC-MEM-002",
                "status": "SATISFIED",
                "test_refs": ["amb_core::tests::test_mem_002"],
            },
        ],
        "verdict": "PASS",
        "spec_gap_report": None,
        "generated_at": "2026-12-09T00:05:00Z",
    }
    digest_payload = {k: v for k, v in evidence.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}
    evidence["evidence_digest"] = hashlib.sha256(json.dumps(digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    evidence["evidence_mac_alg"] = "hmac-sha256"
    evidence["collector_key_id"] = "test-fixture-key"
    mac_payload = {k: v for k, v in evidence.items() if k != "evidence_mac"}
    evidence["evidence_mac"] = hmac.new(TEST_EVIDENCE_HMAC_KEY.encode(), json.dumps(mac_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
    return evidence


class TestTemplateSelfCheck(unittest.TestCase):
    def test_real_repo_templates_pass(self) -> None:
        report = vdc.self_check_templates(REPO_ROOT)
        self.assertTrue(report.ok, f"Expected template self-check to pass, errors={report.errors}")
        self.assertEqual(len(report.checked_items), 6)

    def test_missing_contract_block_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "autodev" / "prompts", tmp_root / "autodev" / "prompts")
            shutil.copytree(REPO_ROOT / "autodev" / "schemas", tmp_root / "autodev" / "schemas")
            target = tmp_root / "autodev" / "prompts" / "worker_crate_impl.md"
            text = target.read_text(encoding="utf-8").replace(
                vdc.MANDATORY_CONTRACT_BLOCKS[4], "## 5. Altered Heading"
            )
            target.write_text(text, encoding="utf-8")

            report = vdc.self_check_templates(tmp_root)
            self.assertFalse(report.ok)
            self.assertTrue(any("MISSING_CONTRACT_BLOCK" in e for e in report.errors))

    def test_undeclared_placeholder_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "autodev" / "prompts", tmp_root / "autodev" / "prompts")
            shutil.copytree(REPO_ROOT / "autodev" / "schemas", tmp_root / "autodev" / "schemas")
            target = tmp_root / "autodev" / "prompts" / "worker_conformance_test.md"
            target.write_text(
                target.read_text(encoding="utf-8") + "\nExtra {{UNDECLARED_SECRET_VAR}}\n",
                encoding="utf-8",
            )

            report = vdc.self_check_templates(tmp_root)
            self.assertFalse(report.ok)
            self.assertTrue(any("UNDECLARED_VARS" in e for e in report.errors))


class TestEnvelopeValidation(unittest.TestCase):
    def test_valid_worker_and_reviewer_envelopes_pass(self) -> None:
        worker_report = vdc.validate_envelope_data(make_valid_worker_envelope())
        self.assertTrue(worker_report.ok, f"Errors: {worker_report.errors}")

        reviewer_report = vdc.validate_envelope_data(make_valid_reviewer_envelope())
        self.assertTrue(reviewer_report.ok, f"Errors: {reviewer_report.errors}")

    def test_missing_or_short_spec_sha_rejected(self) -> None:
        env = make_valid_worker_envelope()
        del env["spec_sha"]
        rep_missing = vdc.validate_envelope_data(env)
        self.assertFalse(rep_missing.ok)
        self.assertTrue(any("MISSING_REQUIRED_FIELD" in e for e in rep_missing.errors))

        env2 = make_valid_worker_envelope()
        env2["spec_sha"] = "deadbeef"
        rep_short = vdc.validate_envelope_data(env2)
        self.assertFalse(rep_short.ok)
        self.assertTrue(any("INVALID_SPEC_SHA" in e for e in rep_short.errors))

    def test_missing_or_empty_clause_ids_rejected(self) -> None:
        env = make_valid_worker_envelope()
        env["clause_ids"] = []
        rep = vdc.validate_envelope_data(env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("INVALID_CLAUSE_IDS" in e for e in rep.errors))

    def test_allowed_write_glob_touching_forbidden_path_rejected(self) -> None:
        env = make_valid_worker_envelope()
        env["allowed_write_globs"] = ["Cargo.toml"]
        rep = vdc.validate_envelope_data(env)
        self.assertFalse(rep.ok)
        self.assertTrue(
            any("FORBIDDEN_PATH_OVERLAP" in e or "IMMUTABLE_PATH_VIOLATION" in e for e in rep.errors)
        )

    def test_allowed_write_glob_wildcard_touching_dec_redline_rejected(self) -> None:
        env = make_valid_worker_envelope()
        env["allowed_write_globs"] = ["governance/decisions/**"]
        rep = vdc.validate_envelope_data(env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("IMMUTABLE_PATH_VIOLATION" in e for e in rep.errors))

    def test_context_allowlist_draft_contamination_rejected(self) -> None:
        env = make_valid_worker_envelope()
        env["context_allowlist"].append("docs/draft/future_phase2_idea.md")
        rep = vdc.validate_envelope_data(env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("CONTEXT_CONTAMINATION" in e for e in rep.errors))

    def test_reviewer_non_empty_write_globs_or_reasoning_leak_rejected(self) -> None:
        env = make_valid_reviewer_envelope()
        env["allowed_write_globs"] = ["crates/amb-core/src/lib.rs"]
        env["double_blind"]["strip_worker_reasoning"] = False
        rep = vdc.validate_envelope_data(env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("REVIEWER_NOT_READONLY" in e for e in rep.errors))
        self.assertTrue(any("WORKER_REASONING_LEAK" in e for e in rep.errors))


class TestEvidenceValidation(unittest.TestCase):
    def setUp(self) -> None:
        from unittest.mock import patch
        self._key_patch = patch.dict(os.environ, {"AUTODEV_EVIDENCE_HMAC_KEY": TEST_EVIDENCE_HMAC_KEY})
        self._key_patch.start()
        self.addCleanup(self._key_patch.stop)

    def test_valid_evidence_and_cross_check_pass(self) -> None:
        env = make_valid_worker_envelope()
        evi = make_valid_evidence()
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertTrue(rep.ok, f"Errors: {rep.errors}")

    def test_out_of_bounds_changed_file_rejected(self) -> None:
        env = make_valid_worker_envelope()
        evi = make_valid_evidence()
        evi["changed_files"].append("crates/amb-other/src/hack.rs")
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("OUT_OF_BOUNDS_WRITE" in e for e in rep.errors))

    def test_forbidden_or_traversal_changed_file_rejected(self) -> None:
        env = make_valid_worker_envelope()
        evi = make_valid_evidence()
        evi["changed_files"] = [
            "governance/decisions/DEC-RD-2026-11-20-001.md",
            "../AiMemoryBrainArchitecture/README.md",
        ]
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("IMMUTABLE_FILE_MODIFIED" in e for e in rep.errors))
        self.assertTrue(any("UNSAFE_CHANGED_FILE" in e for e in rep.errors))

    def test_forged_pass_with_nonzero_exit_code_rejected(self) -> None:
        env = make_valid_worker_envelope()
        evi = make_valid_evidence()
        evi["command_results"][0]["exit_code"] = 101
        evi["verdict"] = "PASS"
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("FORGED_PASS_NONZERO_EXIT" in e for e in rep.errors))

    def test_missing_spec_sha_and_clause_ids_in_evidence_rejected(self) -> None:
        evi = make_valid_evidence()
        del evi["spec_sha"]
        evi["clause_ids"] = []
        rep = vdc.validate_evidence_data(evi)
        self.assertFalse(rep.ok)
        self.assertTrue(any("MISSING_REQUIRED_FIELD" in e for e in rep.errors))
        self.assertTrue(any("INVALID_CLAUSE_IDS" in e for e in rep.errors))

    def test_valid_spec_gap_report_verdict_passes(self) -> None:
        env = make_valid_worker_envelope()
        evi = copy.deepcopy(make_valid_evidence())
        evi["changed_files"] = []
        evi["public_api_changes"] = []
        evi["clause_verification"] = [
            {"clause_id": "SPEC-MEM-001", "status": "GAP", "test_refs": []},
            {"clause_id": "SPEC-MEM-002", "status": "UNVERIFIED", "test_refs": []},
        ]
        evi["verdict"] = "SPEC_GAP_REPORT"
        evi["spec_gap_report"] = {
            "gap_id": "gap-mem-001-conflict",
            "conflicting_clauses": ["SPEC-MEM-001", "SPEC-MEM-002"],
            "summary": "Error code conflict on empty key insertion.",
            "blocking_reason": "SPEC-MEM-001 requires InvalidKey while SPEC-MEM-002 requires EmptyInput.",
            "proposed_resolutions": ["Unify on InvalidKey in next spec revision."],
        }
        evi = make_valid_evidence() | {k: v for k, v in evi.items() if k not in {"evidence_mac", "evidence_mac_alg", "collector_key_id", "evidence_digest"}}
        evi["evidence_digest"] = hashlib.sha256(json.dumps({k: v for k, v in evi.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        evi["evidence_mac_alg"] = "hmac-sha256"; evi["collector_key_id"] = "test-fixture-key"
        evi["evidence_mac"] = hmac.new(TEST_EVIDENCE_HMAC_KEY.encode(), json.dumps({k: v for k, v in evi.items() if k != "evidence_mac"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertTrue(rep.ok, f"Errors: {rep.errors}")

    def test_reviewer_forged_pass_with_p0_finding_rejected(self) -> None:
        env = make_valid_reviewer_envelope()
        evi = make_valid_evidence()
        evi["envelope_id"] = env["envelope_id"]
        evi["role"] = "reviewer_cold_start"
        evi["engine"] = "chatgpt"
        evi["changed_files"] = []
        evi["public_api_changes"] = []
        evi["review_findings"] = [
            {
                "severity": "P0",
                "clause_id": "SPEC-MEM-001",
                "file": "crates/amb-core/src/memory.rs",
                "summary": "Unchecked unwrap panics on malformed header.",
            }
        ]
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("FORGED_PASS_BLOCKING_FINDINGS" in e for e in rep.errors))


    def test_git_binding_rejects_forged_commit_and_accepts_trusted_collector_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("head\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            tree = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD^{tree}"], text=True).strip()
            env = make_valid_worker_envelope()
            env["allowed_write_globs"] = ["tracked.txt"]
            env["required_commands"] = ["git status --short"]
            env_path = root / "envelope.json"
            env_path.write_text(json.dumps(env), encoding="utf-8")
            out = root / "evidence.json"
            from collect_delivery_evidence import execute, canonical_digest
            from collect_delivery_evidence import canonical_digest
            evi = collect_for_test(root, base, head, env_path, allow_unsigned=True)
            self.assertEqual(evi["changed_files"], ["tracked.txt"])
            rep = vdc.validate_evidence_data(evi, envelope=env, repo_root=root, base_sha=base, head_sha=head)
            self.assertTrue(rep.ok, f"trusted collector evidence should bind to Git: {rep.errors}")
            evidence_path = root / "evidence.json"
            evidence_path.write_text(json.dumps(evi), encoding="utf-8")
            self.assertEqual(vdc.main(["--validate-evidence", str(evidence_path), "--envelope", str(env_path), "--repo-root", str(root), "--base-sha", base, "--head-sha", head]), 0)
            forged = copy.deepcopy(evi)
            forged["commit_sha"] = "f" * 40
            forged["evidence_digest"] = canonical_digest(forged)
            rep = vdc.validate_evidence_data(forged, envelope=env, repo_root=root, base_sha=base, head_sha=head)
            self.assertFalse(rep.ok)
            self.assertTrue(any("EVIDENCE_COMMIT_MISMATCH" in e for e in rep.errors))
            forged = copy.deepcopy(evi)
            forged["changed_files"] = []
            forged["evidence_digest"] = canonical_digest(forged)
            rep = vdc.validate_evidence_data(forged, envelope=env, repo_root=root, base_sha=base, head_sha=head)
            self.assertTrue(any("EVIDENCE_CHANGED_FILES_MISMATCH" in e for e in rep.errors))

    def test_hmac_provenance_rejects_self_signed_digest_and_tampering(self) -> None:
        import os
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("head\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            env = make_valid_worker_envelope(); env["allowed_write_globs"] = ["tracked.txt"]; env["required_commands"] = ["git status --short"]
            env_path = root / "envelope.json"; env_path.write_text(json.dumps(env), encoding="utf-8")
            from collect_delivery_evidence import execute, canonical_digest
            from unittest.mock import patch
            with patch.dict(os.environ, {"AUTODEV_EVIDENCE_HMAC_KEY": ""}):
                with self.assertRaisesRegex(ValueError, "MISSING_PROVENANCE_MAC"):
                    collect_for_test(root, base, head, env_path, require_hmac=True)
            forged = collect_for_test(root, base, head, env_path, allow_unsigned=True)
            forged["command_results"][0]["stdout_sha256"] = "1" * 64
            forged["evidence_digest"] = canonical_digest(forged)
            for field in ("evidence_mac", "evidence_mac_alg", "collector_key_id"):
                forged.pop(field, None)
            with patch.dict(os.environ, {"AUTODEV_EVIDENCE_HMAC_KEY": "unit-test-secret"}):
                rep = vdc.validate_evidence_data(forged, envelope=env, repo_root=root, base_sha=base, head_sha=head, require_provenance_mac=True)
                self.assertFalse(rep.ok); self.assertIn("MISSING_PROVENANCE_MAC", "\n".join(rep.errors))
                signed = collect_for_test(root, base, head, env_path, require_hmac=True, collector_key_id="test-key")
                rep = vdc.validate_evidence_data(signed, envelope=env, repo_root=root, base_sha=base, head_sha=head, require_provenance_mac=True)
                self.assertTrue(rep.ok, rep.errors)
                evidence_path = root / "signed-evidence.json"; evidence_path.write_text(json.dumps(signed), encoding="utf-8")
                self.assertEqual(vdc.main(["--validate-evidence", str(evidence_path), "--envelope", str(env_path), "--repo-root", str(root), "--base-sha", base, "--head-sha", head, "--require-provenance-mac"]), 0)
                for field, value in (("stdout_sha256", "2" * 64), ("exit_code", 9)):
                    tampered = copy.deepcopy(signed)
                    tampered["command_results"][0][field] = value
                    tampered["evidence_digest"] = canonical_digest(tampered)
                    rep = vdc.validate_evidence_data(tampered, envelope=env, repo_root=root, base_sha=base, head_sha=head, require_provenance_mac=True)
                    self.assertFalse(rep.ok)
                    self.assertIn("INVALID_PROVENANCE_MAC", "\n".join(rep.errors))

    def test_trusted_runner_producer_requires_hmac_by_default(self) -> None:
        import os
        from unittest.mock import patch
        from collect_delivery_evidence import execute, canonical_digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = make_valid_worker_envelope()
            env["required_commands"] = ["git status --short"]
            env["allowed_write_globs"] = ["tracked.txt"]
            env_path = Path(tmp).parent / f"{Path(tmp).name}-envelope.json"
            env_path.write_text(json.dumps(env), encoding="utf-8")
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("head\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "MISSING_PROVENANCE_MAC"):
                    collect_for_test(root, base, head, env_path)
                unsigned = collect_for_test(root, base, head, env_path, allow_unsigned=True)
                self.assertEqual(unsigned["collector_mode"], "unsealed_execution")
                self.assertNotIn("evidence_mac", unsigned)

    def test_cli_local_draft_requires_explicit_consumer_opt_in(self) -> None:
        evidence = make_valid_evidence()
        evidence["collector_mode"] = "local_draft"
        for field in ("evidence_mac", "evidence_mac_alg", "collector_key_id"):
            evidence.pop(field, None)
        with tempfile.TemporaryDirectory() as tmp:
            evidence_path = Path(tmp) / "draft.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            self.assertNotEqual(vdc.main(["--validate-evidence", str(evidence_path)]), 0)
            self.assertEqual(vdc.main(["--validate-evidence", str(evidence_path), "--allow-unsigned-local"]), 0)
            evidence["collector_mode"] = "unsealed_execution"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            self.assertNotEqual(vdc.main(["--validate-evidence", str(evidence_path), "--allow-unsigned-local"]), 0)

    def test_default_entrypoint_requires_trusted_runner_hmac(self) -> None:
        env = make_valid_worker_envelope()
        evidence = make_valid_evidence()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / "envelope.json"; env_path.write_text(json.dumps(env), encoding="utf-8")
            evidence_path = root / "evidence.json"
            evidence_path.write_text(json.dumps({k: v for k, v in evidence.items() if k not in {"evidence_mac", "evidence_mac_alg", "collector_key_id"}}), encoding="utf-8")
            self.assertNotEqual(vdc.main(["--validate-evidence", str(evidence_path), "--envelope", str(env_path)]), 0)
            wrong = copy.deepcopy(evidence); wrong["evidence_mac"] = "0" * 64
            evidence_path.write_text(json.dumps(wrong), encoding="utf-8")
            self.assertNotEqual(vdc.main(["--validate-evidence", str(evidence_path), "--envelope", str(env_path)]), 0)
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            from unittest.mock import patch
            with patch.dict(os.environ, {}, clear=True):
                self.assertNotEqual(vdc.main(["--validate-evidence", str(evidence_path), "--envelope", str(env_path)]), 0)

    def test_default_deny_collector_mode_allowlist(self) -> None:
        evidence = make_valid_evidence()
        for mode in ("manual", "local_draft", "unsigned_dev", "unsealed_execution", "unknown"):
            candidate = copy.deepcopy(evidence)
            candidate["collector_mode"] = mode
            candidate.pop("evidence_mac", None); candidate.pop("evidence_mac_alg", None); candidate.pop("collector_key_id", None)
            candidate["evidence_digest"] = "0" * 64
            report = vdc.validate_evidence_data(candidate)
            self.assertFalse(report.ok, mode)
            self.assertTrue(any("UNTRUSTED_COLLECTOR_MODE_REJECTED" in e for e in report.errors), mode)
        for mode in ("manual", "local_draft", "unsigned_dev", "unsigned_custom"):
            candidate = copy.deepcopy(evidence)
            candidate["collector_mode"] = mode
            candidate.pop("evidence_mac", None); candidate.pop("evidence_mac_alg", None); candidate.pop("collector_key_id", None)
            candidate["evidence_digest"] = "0" * 64
            report = vdc.validate_evidence_data(candidate, allow_unsigned_local=True)
            self.assertFalse(any("UNTRUSTED_COLLECTOR_MODE_REJECTED" in e for e in report.errors), mode)
        tampered = copy.deepcopy(evidence); tampered["evidence_mac"] = "0" * 64
        report = vdc.validate_evidence_data(tampered, allow_unsigned_local=True)
        self.assertTrue(any("INVALID_PROVENANCE_MAC" in e for e in report.errors))
        downgraded = copy.deepcopy(evidence); downgraded["collector_mode"] = "local_draft"
        report = vdc.validate_evidence_data(downgraded, allow_unsigned_local=True)
        self.assertTrue(any("INVALID_PROVENANCE_MAC" in e for e in report.errors))

    def test_signer_rejects_missing_or_tampered_worktree_integrity(self) -> None:
        from collect_delivery_evidence import sign_execution_report
        report = make_valid_evidence()
        report["collector_mode"] = "unsealed_execution"
        for field in ("evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"):
            report.pop(field, None)
        for mutation in ("missing", "tampered"):
            candidate = copy.deepcopy(report)
            if mutation == "missing":
                candidate.pop("worktree_integrity")
            else:
                candidate["worktree_integrity"]["clean_after"] = False
            expected_code = "INVALID_WORKTREE_INTEGRITY" if mutation == "missing" else "WORKTREE_INTEGRITY_MISMATCH"
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(ValueError, expected_code):
                    sign_execution_report(candidate, TEST_EVIDENCE_HMAC_KEY, make_valid_worker_envelope())

    def test_execution_rejects_dirty_before_and_mutated_during(self) -> None:
        from collect_delivery_evidence import execute
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "dirty-repo"; root.mkdir()
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("clean\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            env = make_valid_worker_envelope(); env["required_commands"] = ["git status --short"]
            envelope_path = Path(tmp) / "dirty-envelope.json"; envelope_path.write_text(json.dumps(env), encoding="utf-8")
            (root / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "DIRTY_WORKTREE_BEFORE_EXECUTION"):
                    execute(root, head, head, envelope_path)
            (root / "untracked.txt").unlink()
            (root / "tracked.txt").write_text("modified\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "DIRTY_WORKTREE_BEFORE_EXECUTION"):
                    execute(root, head, head, envelope_path)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mutating-repo"; root.mkdir()
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("clean\n", encoding="utf-8")
            (root / "test_mutate.py").write_text(
                "import pathlib,unittest\n"
                "class Mutate(unittest.TestCase):\n"
                " def test_mutates_checkout(self):\n"
                "  pathlib.Path('created-during-test.txt').write_text('polluted')\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt", "test_mutate.py"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            env = make_valid_worker_envelope(); env["required_commands"] = ["python3 -m unittest test_mutate"]
            envelope_path = Path(tmp) / "mutate-envelope.json"; envelope_path.write_text(json.dumps(env), encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "WORKTREE_MUTATED_DURING_EXECUTION"):
                    execute(root, head, head, envelope_path)

    def test_worktree_integrity_is_required_and_bound(self) -> None:
        evidence = make_valid_evidence()
        self.assertTrue(vdc.validate_evidence_data(evidence).ok)
        missing_envelope_hash = copy.deepcopy(evidence); missing_envelope_hash.pop("envelope_sha256")
        report = vdc.validate_evidence_data(missing_envelope_hash)
        self.assertTrue(any("envelope_sha256" in error for error in report.errors))
        missing_binding = copy.deepcopy(evidence); missing_binding.pop("git_binding")
        report = vdc.validate_evidence_data(missing_binding)
        self.assertTrue(any("INVALID_GIT_BINDING" in error for error in report.errors))
        changed_binding = copy.deepcopy(evidence); changed_binding["git_binding"]["head_sha"] = "f" * 40
        report = vdc.validate_evidence_data(changed_binding)
        self.assertTrue(any("GIT_BINDING_MISMATCH" in error for error in report.errors))
        for mutation in ("clean_before", "clean_after", "pre_head_sha", "post_head_sha", "pre_tree_sha", "post_tree_sha", "clean_integer"):
            candidate = copy.deepcopy(evidence)
            candidate["worktree_integrity"]["clean_after" if mutation == "clean_integer" else mutation] = (
                1 if mutation == "clean_integer" else False if mutation.startswith("clean") else "f" * 40
            )
            report = vdc.validate_evidence_data(candidate)
            self.assertFalse(report.ok, mutation)
            self.assertTrue(any("WORKTREE_INTEGRITY" in e for e in report.errors), mutation)
        candidate = copy.deepcopy(evidence); candidate.pop("worktree_integrity")
        self.assertFalse(vdc.validate_evidence_data(candidate).ok)

    def test_shell_command_injection_is_rejected_at_validation_and_collector(self) -> None:
        import tempfile
        from collect_delivery_evidence import execute, canonical_digest
        malicious = ["rm -rf /tmp/nope", "git status; id", "git status | cat", "python3 -c 'import os'", "git status $(whoami)", "/tmp/cargo test"]
        for command in malicious:
            env = make_valid_worker_envelope(); env["required_commands"] = [command]
            report = vdc.validate_envelope_data(env)
            self.assertFalse(report.ok, command)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                env_path = root / "env.json"; env_path.write_text(json.dumps(env), encoding="utf-8")
                with self.assertRaises(ValueError):
                    collect_for_test(root, "0" * 40, "0" * 40, env_path, allow_unsigned=True)

    def test_collector_strips_hmac_and_github_secrets_from_required_command(self) -> None:
        import os
        from unittest.mock import patch
        from collect_delivery_evidence import execute, canonical_digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            check = root / "test_check_env.py"
            check.write_text(
                "import os,unittest\n"
                "class EnvCheck(unittest.TestCase):\n"
                " def test_no_secrets(self):\n"
                "  names=('AUTODEV_EVIDENCE_HMAC_KEY','CUSTOM_COLLECTOR_KEY','AUTODEV_EVIDENCE_HMAC_EXTRA','GITHUB_TOKEN_X','GH_TOKEN_TEST')\n"
                "  self.assertFalse(any(os.environ.get(n) for n in names))\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("head\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            env = make_valid_worker_envelope()
            env["allowed_write_globs"] = ["tracked.txt"]
            env["required_commands"] = ["python3 -m unittest test_check_env"]
            env_path = root / "envelope.json"
            env_path.write_text(json.dumps(env), encoding="utf-8")
            secrets = {
                "AUTODEV_EVIDENCE_HMAC_KEY": "default-secret",
                "CUSTOM_COLLECTOR_KEY": "custom-secret",
                "AUTODEV_EVIDENCE_HMAC_EXTRA": "extra-secret",
                "GITHUB_TOKEN_X": "github-secret",
                "GH_TOKEN_TEST": "gh-secret",
            }
            with patch.dict(os.environ, secrets):
                evidence = collect_for_test(root, base, head, env_path, hmac_key_env="CUSTOM_COLLECTOR_KEY", require_hmac=True)
                report = vdc.validate_evidence_data(
                    evidence, envelope=env, repo_root=root, base_sha=base, head_sha=head,
                    require_provenance_mac=True, hmac_key_env="CUSTOM_COLLECTOR_KEY",
                )
            self.assertEqual(evidence["command_results"][0]["exit_code"], 0)
            self.assertTrue(report.ok, report.errors)
            evidence_path = root / "trusted-evidence.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            with patch.dict(os.environ, secrets):
                self.assertEqual(
                    vdc.main([
                        "--validate-evidence", str(evidence_path), "--envelope", str(env_path),
                        "--repo-root", str(root), "--base-sha", base, "--head-sha", head,
                        "--require-provenance-mac", "--hmac-key-env", "CUSTOM_COLLECTOR_KEY",
                    ]),
                    0,
                )


    def test_execution_phase_fails_closed_before_any_subprocess_when_key_is_present(self) -> None:
        from unittest.mock import patch
        from collect_delivery_evidence import execute
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / "envelope.json"
            env_path.write_text(json.dumps(make_valid_worker_envelope()), encoding="utf-8")
            with patch.dict(os.environ, {"AUTODEV_EVIDENCE_HMAC_KEY": "sentinel"}):
                with patch("collect_delivery_evidence.subprocess.run") as run:
                    with self.assertRaisesRegex(ValueError, "HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN"):
                        execute(root, "0" * 40, "1" * 40, env_path)
                    run.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux") and Path("/proc/self/environ").exists(), "Linux /proc required")
    def test_execution_cli_detects_key_in_real_proc_self_environ(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            envelope_path = root / "envelope.json"
            envelope_path.write_text(json.dumps(make_valid_worker_envelope()), encoding="utf-8")
            collector = SCRIPTS_DIR / "collect_delivery_evidence.py"
            child_env = dict(os.environ, AUTODEV_EVIDENCE_HMAC_KEY="proc-sentinel")
            proc = subprocess.run([
                sys.executable, str(collector), "--phase", "execute", "--repo-root", str(root),
                "--base-sha", "0" * 40, "--head-sha", "1" * 40,
                "--envelope", str(envelope_path), "--output", str(Path(tmp).parent / (Path(tmp).name + "-execution.json")),
            ], env=child_env, capture_output=True, text=True, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN", proc.stderr)
            self.assertFalse((Path(tmp).parent / (Path(tmp).name + "-execution.json")).exists())

    def test_custom_key_names_and_hmac_prefixes_fail_closed(self) -> None:
        from unittest.mock import patch
        from collect_delivery_evidence import execute
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / "envelope.json"
            env_path.write_text(json.dumps(make_valid_worker_envelope()), encoding="utf-8")
            cases = (
                ({"CUSTOM_COLLECTOR_KEY": "custom"}, "CUSTOM_COLLECTOR_KEY"),
                ({"AUTODEV_EVIDENCE_HMAC_ROTATION": "extra"}, "AUTODEV_EVIDENCE_HMAC_KEY"),
            )
            for env_values, key_name in cases:
                with self.subTest(env_values=env_values):
                    with patch.dict(os.environ, env_values):
                        with patch("collect_delivery_evidence.subprocess.run") as run:
                            with self.assertRaisesRegex(ValueError, "HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN"):
                                execute(root, "0" * 40, "1" * 40, env_path, key_name)
                            run.assert_not_called()

    def test_signer_is_zero_subprocess_and_rejects_invalid_execution_report(self) -> None:
        from unittest.mock import patch
        from collect_delivery_evidence import sign_execution_report, sign_from_environment
        invalid_report = {"collector_mode": "unsealed_execution", "schema_version": "1.0.0"}
        with patch("collect_delivery_evidence.subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "INVALID_GIT_BINDING"):
                sign_execution_report(invalid_report, "signing-secret", make_valid_worker_envelope())
            run.assert_not_called()

        report = make_valid_evidence()
        report["collector_mode"] = "unsealed_execution"
        for field in ("evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"):
            report.pop(field, None)
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "execution.json"
            output_path = Path(tmp) / "delivery.json"
            input_path.write_text(json.dumps(report), encoding="utf-8")
            with patch("collect_delivery_evidence.subprocess.run") as run:
                signed = sign_from_environment(input_path, output_path, "AUTODEV_EVIDENCE_HMAC_KEY", "test-signer", False, make_valid_worker_envelope())
                run.assert_not_called()
            self.assertEqual(signed["collector_mode"], "trusted_runner")
            self.assertTrue(output_path.is_file())

    def test_real_two_phase_proc_parent_probe_and_consumer_hmac_verification(self) -> None:
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("base\n", encoding="utf-8")
            (root / "test_proc_parent.py").write_text(
                "import os,pathlib,unittest\n"
                "class ParentEnvProbe(unittest.TestCase):\n"
                " def test_parent_has_no_hmac_names(self):\n"
                "  raw=pathlib.Path(f'/proc/{os.getppid()}/environ').read_bytes()\n"
                "  names=[x.split(b'=',1)[0] for x in raw.split(b'\\0') if x]\n"
                "  self.assertFalse([n for n in names if n.startswith(b'AUTODEV_EVIDENCE_HMAC')])\n",
                encoding="utf-8",
            )
            (root / "test_proc_parent.py").write_text(
                "import os,pathlib,unittest\n"
                "class ParentEnvProbe(unittest.TestCase):\n"
                " def test_parent_has_no_hmac_names(self):\n"
                "  raw=pathlib.Path(f'/proc/{os.getppid()}/environ').read_bytes()\n"
                "  names=[x.split(b'=',1)[0] for x in raw.split(b'\\0') if x]\n"
                "  self.assertFalse([n for n in names if n.startswith(b'AUTODEV_EVIDENCE_HMAC')])\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt", "test_proc_parent.py"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("head\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

            envelope = make_valid_worker_envelope()
            envelope["allowed_write_globs"] = ["tracked.txt"]
            envelope["required_commands"] = ["python3 -m unittest test_proc_parent"]
            artifact_dir = Path(tempfile.mkdtemp(prefix="amb-two-phase-artifacts-"))
            self.addCleanup(shutil.rmtree, artifact_dir, ignore_errors=True)
            envelope_path = artifact_dir / "envelope.json"
            envelope_path.write_text(json.dumps(envelope), encoding="utf-8")
            execution_path = artifact_dir / "execution.json"
            final_path = artifact_dir / "delivery_evidence.json"
            collector = SCRIPTS_DIR / "collect_delivery_evidence.py"
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith(("AUTODEV_EVIDENCE_HMAC", "CUSTOM_COLLECTOR_KEY"))}
            execute_proc = subprocess.run([
                sys.executable, str(collector), "--phase", "execute", "--repo-root", str(root),
                "--base-sha", base, "--head-sha", head, "--envelope", str(envelope_path),
                "--output", str(execution_path), "--hmac-key-env", "CUSTOM_COLLECTOR_KEY",
            ], env=clean_env, capture_output=True, text=True, check=False)
            self.assertEqual(execute_proc.returncode, 0, execute_proc.stdout + execute_proc.stderr)
            report = json.loads(execution_path.read_text(encoding="utf-8"))
            self.assertEqual(execution_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(report["envelope_sha256"], vdc.envelope_digest(envelope))
            self.assertEqual(report["collector_mode"], "unsealed_execution")
            self.assertEqual(report["command_results"][0]["exit_code"], 0)
            unsealed_validation = vdc.validate_evidence_data(report, envelope=envelope)
            self.assertFalse(unsealed_validation.ok)
            self.assertIn("UNTRUSTED_COLLECTOR_MODE_REJECTED", "\n".join(unsealed_validation.errors))

            signer_env = dict(clean_env, CUSTOM_COLLECTOR_KEY=TEST_EVIDENCE_HMAC_KEY)
            sign_proc = subprocess.run([
                sys.executable, str(collector), "--phase", "sign", "--input", str(execution_path),
                "--envelope", str(envelope_path), "--output", str(final_path), "--hmac-key-env", "CUSTOM_COLLECTOR_KEY",
                "--collector-key-id", "isolated-test-signer",
            ], env=signer_env, capture_output=True, text=True, check=False)
            self.assertEqual(sign_proc.returncode, 0, sign_proc.stdout + sign_proc.stderr)
            final_evidence = json.loads(final_path.read_text(encoding="utf-8"))
            self.assertEqual(final_evidence["collector_mode"], "trusted_runner")
            self.assertEqual(final_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(final_evidence["envelope_sha256"], vdc.envelope_digest(envelope))
            self.assertIn("evidence_digest", final_evidence)
            self.assertIn("evidence_mac", final_evidence)
            self.assertEqual(final_evidence["worktree_integrity"]["clean_before"], True)
            self.assertEqual(final_evidence["worktree_integrity"]["clean_after"], True)
            self.assertEqual(final_evidence["worktree_integrity"]["pre_head_sha"], head)
            self.assertEqual(final_evidence["worktree_integrity"]["post_head_sha"], head)

            verifier_env = dict(signer_env)
            verify_proc = subprocess.run([
                sys.executable, str(SCRIPTS_DIR / "verify_dispatch_contract.py"),
                "--validate-evidence", str(final_path), "--envelope", str(envelope_path),
                "--repo-root", str(root), "--base-sha", base, "--head-sha", head,
                "--hmac-key-env", "CUSTOM_COLLECTOR_KEY",
            ], env=verifier_env, capture_output=True, text=True, check=False)
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stdout + verify_proc.stderr)

    def test_strict_executable_subcommand_allowlist(self) -> None:
        from dispatch_template_checks import validate_command_string
        rejected = (
            "cargo run --bin attacker",
            "cargo install --path .",
            "python3 autodev/scripts/collect_delivery_evidence.py --help",
            "python3 -c 'print(1)'",
            "python3 -m unittest -- -c 'print(1)'",
        )
        accepted = (
            "cargo test --locked",
            "python3 -m unittest discover -s autodev/tests -p test_*.py",
            "git status --short",
            "pytest autodev/tests",
            "cargo fmt --check",
            "cargo fmt --all -- --check",
            "cargo fmt --manifest-path AiMemoryBrain/Cargo.toml -- --check",
            "pytest -q autodev/tests",
            "cargo fmt --check",
            "cargo fmt --all -- --check",
            "cargo fmt --manifest-path AiMemoryBrain/Cargo.toml -- --check",
            "pytest -q autodev/tests",
        )
        for command in rejected:
            with self.subTest(command=command):
                self.assertIsNotNone(validate_command_string(command), command)
        for command in (
            "python3 autodev/scripts/verify_spec_lock.py --help",
            "python3 autodev/scripts/verify_dispatch_contract.py -h",
            "pytest --version autodev/tests",
            "pytest --markers autodev/tests",
            "pytest --cache-show autodev/tests",
        ):
            with self.subTest(command=command):
                self.assertIsNotNone(validate_command_string(command), command)
        for command in accepted:
            with self.subTest(command=command):
                self.assertIsNone(validate_command_string(command), command)

    def test_git_config_and_cargo_config_overrides_are_rejected(self) -> None:
        for command in (
            "git -c core.pager=id status",
            "git status --config-env=core.pager=EVIL",
            "git --exec-path=/tmp status",
            "git --git-dir=/tmp/repo status",
            "git --work-tree=/tmp status",
            "cargo --config /tmp/evil.toml test",
            'cargo --config=alias.test=\"!id\" test',
        ):
            with self.subTest(command=command):
                self.assertIsNotNone(vdc.validate_command_string(command), command)

    def test_worker_self_reported_forged_pass_evidence_blocked_by_git_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            (root / "tracked.txt").write_text("before\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            (root / "tracked.txt").write_text("after\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "head"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            evidence = make_valid_evidence()
            evidence["commit_sha"] = "f" * 40
            evidence["git_tree_sha"] = "0" * 40
            evidence["changed_files"] = ["tracked.txt"]
            evidence["command_results"][0]["command"] = "not-actually-executed"
            evidence["command_results"][0]["exit_code"] = 0
            evidence["command_results"][0]["stdout_sha256"] = "0" * 64
            evidence["command_results"][0]["stderr_sha256"] = "0" * 64
            evidence["verdict"] = "PASS"
            payload = {k: v for k, v in evidence.items() if k != "evidence_digest"}
            evidence["evidence_digest"] = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            rep = vdc.validate_evidence_data(evidence, repo_root=root, base_sha=base, head_sha=head)
            self.assertFalse(rep.ok)
            joined = "\n".join(rep.errors)
            self.assertIn("EVIDENCE_COMMIT_MISMATCH", joined)
            self.assertIn("PLACEHOLDER_HASH_FORBIDDEN", joined)

    def test_all_zero_evidence_hashes_rejected(self) -> None:
        evidence = make_valid_evidence()
        evidence["git_tree_sha"] = "0" * 40
        rep = vdc.validate_evidence_data(evidence)
        self.assertFalse(rep.ok)
        self.assertTrue(any("PLACEHOLDER_HASH_FORBIDDEN" in e for e in rep.errors))

    def test_anti_reward_hacking_blocks_worker_impl_acceptance_baseline_edits(self) -> None:
        env = make_valid_worker_envelope()
        evi = make_valid_evidence()
        evi["changed_files"] = [
            "crates/amb-core/src/memory.rs",
            "tests/contracts/mem_clause_001.rs",
            "spec-lock/lock.json",
            "tests/snapshots/public-api.txt",
        ]
        rep = vdc.validate_evidence_data(evi, envelope=env)
        self.assertFalse(rep.ok)
        self.assertTrue(any("ANTI_REWARD_HACKING_VIOLATION" in e for e in rep.errors))

        # Even if envelope illegally tries to grant allow_contract_test_edit to worker_crate_impl
        bad_env = make_valid_worker_envelope()
        bad_env["allow_contract_test_edit"] = True
        bad_env["allowed_write_globs"].append("tests/contracts/**")
        env_rep = vdc.validate_envelope_data(bad_env)
        self.assertFalse(env_rep.ok)
        self.assertTrue(any("CONTRACT_TEST_EDIT_ROLE_FORBIDDEN" in e for e in env_rep.errors))

        # Authorized worker_conformance_test with allow_contract_test_edit=True passes
        conf_env = make_valid_worker_envelope()
        conf_env["role"] = "worker_conformance_test"
        conf_env["allow_contract_test_edit"] = True
        conf_env["allowed_write_globs"] = ["tests/contracts/**/*.rs"]
        self.assertTrue(vdc.validate_envelope_data(conf_env).ok)

        conf_evi = make_valid_evidence()
        conf_evi["role"] = "worker_conformance_test"
        conf_evi["changed_files"] = ["tests/contracts/mem_clause_001.rs"]
        conf_evi["public_api_changes"] = []
        conf_evi["envelope_sha256"] = vdc.envelope_digest(conf_env)
        digest_payload = {k: v for k, v in conf_evi.items() if k not in {"evidence_digest", "evidence_mac", "evidence_mac_alg", "collector_key_id"}}
        conf_evi["evidence_digest"] = hashlib.sha256(json.dumps(digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        conf_evi["evidence_mac"] = hmac.new(TEST_EVIDENCE_HMAC_KEY.encode(), json.dumps({k: v for k, v in conf_evi.items() if k != "evidence_mac"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
        conf_rep = vdc.validate_evidence_data(conf_evi, envelope=conf_env)
        self.assertTrue(conf_rep.ok, f"Expected authorized conformance test edit to pass: {conf_rep.errors}")


    def test_module_line_budget_leaf_imports_and_isolated_help(self) -> None:
        import ast
        scripts = list((REPO_ROOT / "autodev/scripts").glob("*.py"))
        for script in scripts:
            self.assertLess(len(script.read_text(encoding="utf-8").splitlines()), 1000, script.name)
        self.assertLess(len((SCRIPTS_DIR / "verify_dispatch_contract.py").read_text().splitlines()), 700)
        leaf = SCRIPTS_DIR / "evidence_provenance.py"
        self.assertLess(len(leaf.read_text().splitlines()), 700)
        lock = json.loads((REPO_ROOT / "spec-lock/SPEC_LOCK.json").read_text(encoding="utf-8"))
        prefixes = lock["authority_policy"]["control_plane_prefixes"]
        self.assertTrue(any("autodev/scripts/evidence_provenance.py".startswith(prefix) for prefix in prefixes))
        tree = ast.parse(leaf.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertFalse(any(alias.name.startswith(("autodev", "verify_dispatch_contract", "dispatch_template_checks")) for alias in node.names))
            if isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertFalse((node.module or "").startswith(("autodev", "verify_dispatch_contract", "dispatch_template_checks")))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for script in ("verify_dispatch_contract.py", "collect_delivery_evidence.py"):
            proc = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS_DIR / script), "--help"],
                                  cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_symmetric_four_toolchain_allowlist_and_repo_paths(self) -> None:
        from dispatch_template_checks import validate_command_string, validate_repo_relative_path
        accepted = (
            "cargo test --manifest-path AiMemoryBrain/Cargo.toml --locked",
            "cargo fmt --check",
            "cargo fmt --all -- --check",
            "cargo fmt --manifest-path AiMemoryBrain/Cargo.toml -- --check",
            'python3 -m unittest discover -s autodev/tests -p "test_*.py" -v',
            "pytest autodev/tests -q",
            "git status --porcelain",
        )
        rejected = (
            "cargo --config /tmp/evil.toml test", "cargo test --config /tmp/evil.toml", "cargo test --config=/tmp/evil.toml",
            "cargo -Z unstable-options test", "cargo test -Z unstable-options", "cargo -Zunstable-options test",
            "cargo --config-env FOO=BAR test", "cargo test --manifest-path /tmp/Cargo.toml",
            "cargo --manifest-path=../outside/Cargo.toml test", "cargo --target-dir /tmp/target test",
            "cargo fmt", "cargo test --no-run", "cargo test --list", "cargo test -- --list",
            "python3 -m unittest discover -s /tmp", "python3 -m unittest discover -s../outside",
            "python3 -m unittest discover -t ..", "python3 -m unittest discover --start-directory=/tmp",
            "python3 -m unittest discover --top-level-directory=../outside", "python3 -m unittest discover /tmp",
            "python3 -m unittest discover --help",
            "pytest -p malicious_plugin autodev/tests", "pytest -p=malicious_plugin autodev/tests",
            "pytest --plugins evil autodev/tests", "pytest --plugins=evil autodev/tests",
            "pytest -o addopts=x autodev/tests", "pytest --override-ini addopts=x autodev/tests",
            "pytest --override-ini=addopts=x autodev/tests", "pytest -c evil.ini autodev/tests",
            "pytest --config-file evil.ini autodev/tests", "pytest --config-file=evil.ini autodev/tests",
            "pytest --rootdir /tmp autodev/tests", "pytest --rootdir=/tmp autodev/tests",
            "pytest --confcutdir /tmp autodev/tests", "pytest --confcutdir=/tmp autodev/tests",
            "pytest --basetemp /tmp/x autodev/tests", "pytest --basetemp=/tmp/x autodev/tests",
            "pytest --import-mode importlib autodev/tests", "pytest --import-mode=importlib autodev/tests",
            "pytest --conftest evil.py autodev/tests", "pytest --conftest=evil.py autodev/tests",
            "pytest --collect-only autodev/tests", "pytest --co autodev/tests",
            "pytest --setup-only autodev/tests", "pytest --setup-plan autodev/tests",
            "pytest --fixtures autodev/tests", "pytest -h", "pytest --help", "pytest -V",
            "pytest ../outside", "pytest --deselect=../outside::test_bad", "git -C /tmp status", "git --namespace=evil status",
            "git --help status", "git --version", "git status -C /tmp", "git status -C/tmp",
            "git status --namespace", "git status --help", "git status --version", "git diff --no-index /tmp/a /tmp/b",
            "git diff -- ../outside", "git status -- /tmp/outside", "git show HEAD:../outside", "git show HEAD:/tmp/outside",
        )
        for command in accepted:
            with self.subTest(command=command):
                self.assertIsNone(validate_command_string(command), command)
        for command in rejected:
            with self.subTest(command=command):
                self.assertIsNotNone(validate_command_string(command), command)
        for path in ("", "\x00", "~/.ssh", "C:\\outside", "/tmp/x", "../outside", "a/../b"):
            with self.subTest(path=path):
                self.assertIsNotNone(validate_repo_relative_path(path), path)
        for path in ("autodev/tests", "AiMemoryBrain/Cargo.toml", "./relative/path"):
            with self.subTest(path=path):
                self.assertIsNone(validate_repo_relative_path(path), path)


    def _clean_execution_fixture(self, artifact_dir: Path):
        from unittest.mock import patch
        from collect_delivery_evidence import execute
        root = artifact_dir / "repo"
        root.mkdir()
        subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Wave8 Test"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "wave8@example.invalid"], check=True)
        (root / "tracked.txt").write_text("clean\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-m", "fixture"], check=True, capture_output=True)
        head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        envelope = make_valid_worker_envelope()
        envelope["required_commands"] = ["git status --porcelain"]
        envelope["allowed_write_globs"] = ["tracked.txt"]
        envelope_path = artifact_dir / "envelope.json"
        envelope_path.write_text(json.dumps(envelope), encoding="utf-8")
        with patch.dict(os.environ, {}, clear=True):
            report = execute(root, head, head, envelope_path)
        return root, head, envelope, envelope_path, report

    def test_execute_sign_stdout_stdin_pipeline_and_input_fd(self) -> None:
        with tempfile.TemporaryDirectory(prefix="amb-wave8-pipe-") as tmp:
            artifact_dir = Path(tmp)
            root, head, envelope, envelope_path, report = self._clean_execution_fixture(artifact_dir)
            collector = SCRIPTS_DIR / "collect_delivery_evidence.py"
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("AUTODEV_EVIDENCE_HMAC")}
            clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
            execute_proc = subprocess.run([
                sys.executable, "-I", "-B", str(collector), "--phase", "execute", "--repo-root", str(root),
                "--base-sha", head, "--head-sha", head, "--envelope", str(envelope_path), "--output", "-",
            ], cwd=REPO_ROOT, env=clean_env, capture_output=True, text=True, check=False)
            self.assertEqual(execute_proc.returncode, 0, execute_proc.stderr)
            streamed = json.loads(execute_proc.stdout)
            self.assertEqual(streamed["collector_mode"], "unsealed_execution")
            self.assertEqual(streamed["envelope_sha256"], vdc.envelope_digest(envelope))
            self.assertEqual(streamed["worktree_integrity"]["clean_after"], True)

            final_path = artifact_dir / "signed-pipe.json"
            signer_env = dict(clean_env, AUTODEV_EVIDENCE_HMAC_KEY=TEST_EVIDENCE_HMAC_KEY)
            sign_proc = subprocess.run([
                sys.executable, "-I", "-B", str(collector), "--phase", "sign", "--input", "-",
                "--envelope", str(envelope_path), "--repo-root", str(root), "--output", str(final_path),
            ], cwd=REPO_ROOT, env=signer_env, input=execute_proc.stdout, capture_output=True, text=True, check=False)
            self.assertEqual(sign_proc.returncode, 0, sign_proc.stderr)
            signed = json.loads(final_path.read_text(encoding="utf-8"))
            self.assertEqual(vdc.validate_evidence_data(signed, envelope=envelope,
                hmac_key_env="AUTODEV_EVIDENCE_HMAC_KEY").ok, True)
            self.assertEqual(final_path.stat().st_mode & 0o777, 0o600)

            fd_input = artifact_dir / "execution.json"
            fd_input.write_text(json.dumps(report), encoding="utf-8")
            fd_output = artifact_dir / "signed-fd.json"
            fd = os.open(fd_input, os.O_RDONLY)
            try:
                fd_proc = subprocess.run([
                    sys.executable, "-I", "-B", str(collector), "--phase", "sign", "--input-fd", str(fd),
                    "--envelope", str(envelope_path), "--repo-root", str(root), "--output", str(fd_output),
                ], cwd=REPO_ROOT, env=signer_env, pass_fds=(fd,), capture_output=True, text=True, check=False)
            finally:
                os.close(fd)
            self.assertEqual(fd_proc.returncode, 0, fd_proc.stderr)
            self.assertEqual(json.loads(fd_output.read_text())["collector_mode"], "trusted_runner")

    def test_handoff_input_rejects_conflict_fd0_symlink_repo_and_unsafe_mode(self) -> None:
        from evidence_provenance import read_handoff_input
        with tempfile.TemporaryDirectory(prefix="amb-wave8-handoff-") as tmp:
            root = Path(tmp) / "repo"; root.mkdir()
            external = Path(tmp) / "handoff.json"
            external.write_text("{}", encoding="utf-8")
            os.chmod(external, 0o600)
            with self.assertRaisesRegex(ValueError, "HANDOFF_INPUT_CONFLICT"):
                read_handoff_input(None, None, root)
            with self.assertRaisesRegex(ValueError, "HANDOFF_INPUT_CONFLICT"):
                read_handoff_input("-", 3, root)
            with self.assertRaisesRegex(ValueError, "HANDOFF_FD_INVALID"):
                read_handoff_input(None, 0, root)
            link = Path(tmp) / "handoff-link.json"
            link.symlink_to(external)
            with self.assertRaisesRegex(ValueError, "HANDOFF_SYMLINK_REJECTED"):
                read_handoff_input(str(link), None, root)
            inside = root / "inside.json"; inside.write_text("{}", encoding="utf-8"); os.chmod(inside, 0o600)
            with self.assertRaisesRegex(ValueError, "HANDOFF_INSIDE_REPO_REJECTED"):
                read_handoff_input(str(inside), None, root)
            os.chmod(external, 0o664)
            with self.assertRaisesRegex(ValueError, "HANDOFF_UNSAFE_PERMISSIONS"):
                read_handoff_input(str(external), None, root)
            os.chmod(external, 0o600)
            self.assertEqual(read_handoff_input(str(external), None, root), b"{}")
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, b"pipe-data")
                os.close(write_fd); write_fd = -1
                self.assertEqual(read_handoff_input(None, read_fd, root), b"pipe-data")
            finally:
                os.close(read_fd)
                if write_fd >= 0:
                    os.close(write_fd)
            from evidence_provenance import atomic_write_json, validate_external_output_path
            output = Path(tmp) / "output.json"
            validate_external_output_path(output, root)
            atomic_write_json(output, {"ok": True}, repo_root=root, require_outside=True)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            output_link = Path(tmp) / "output-link.json"; output_link.symlink_to(output)
            with self.assertRaisesRegex(ValueError, "HANDOFF_SYMLINK_REJECTED"):
                validate_external_output_path(output_link, root)
            with self.assertRaisesRegex(ValueError, "EXECUTION_REPORT_MUST_BE_OUTSIDE_WORKTREE"):
                validate_external_output_path(root / "inside-output.json", root)

    def test_signer_requires_envelope_and_recomputes_verdict_and_binding(self) -> None:
        from collect_delivery_evidence import sign_execution_report
        from dispatch_template_checks import validate_command_string
        with tempfile.TemporaryDirectory(prefix="amb-wave8-semantics-") as tmp:
            artifact_dir = Path(tmp)
            root, head, envelope, _, report = self._clean_execution_fixture(artifact_dir)
            with self.assertRaisesRegex(ValueError, "ENVELOPE_REQUIRED"):
                sign_execution_report(report, TEST_EVIDENCE_HMAC_KEY)
            invalid_envelope = {"schema_version": "bad"}
            with self.assertRaisesRegex(ValueError, "ENVELOPE_INVALID"):
                sign_execution_report(report, TEST_EVIDENCE_HMAC_KEY, invalid_envelope)
            identity = copy.deepcopy(report); identity["task_id"] = "different-task"
            with self.assertRaisesRegex(ValueError, "ENVELOPE_IDENTITY_MISMATCH"):
                sign_execution_report(identity, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            clause_identity = copy.deepcopy(report); clause_identity["clause_ids"] = ["different-clause"]
            with self.assertRaisesRegex(ValueError, "ENVELOPE_IDENTITY_MISMATCH"):
                sign_execution_report(clause_identity, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            from evidence_provenance import verify_evidence_against_envelope
            duplicate_envelope = copy.deepcopy(envelope)
            duplicate_envelope["required_commands"] = envelope["required_commands"] * 2
            duplicate_evidence = copy.deepcopy(report)
            duplicate_evidence["envelope_sha256"] = vdc.envelope_digest(duplicate_envelope)
            duplicate_errors = verify_evidence_against_envelope(duplicate_evidence, duplicate_envelope, validate_command_string)
            self.assertTrue(any(code == "REQUIRED_COMMAND_MISSING" for code, _ in duplicate_errors))
            unit_envelope = copy.deepcopy(envelope); unit_envelope["unit_id"] = "unit-wave8"
            unit_report = copy.deepcopy(report); unit_report["unit_id"] = "other-unit"
            unit_report["envelope_sha256"] = vdc.envelope_digest(unit_envelope)
            with self.assertRaisesRegex(ValueError, "ENVELOPE_IDENTITY_MISMATCH"):
                sign_execution_report(unit_report, TEST_EVIDENCE_HMAC_KEY, unit_envelope, validate_command_string)
            missing_command = copy.deepcopy(report); missing_command["command_results"] = []
            with self.assertRaisesRegex(ValueError, "REQUIRED_COMMAND_MISSING"):
                sign_execution_report(missing_command, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            forbidden_command = copy.deepcopy(report)
            forbidden_command["command_results"][0]["command"] = "cargo run --bin attacker"
            with self.assertRaisesRegex(ValueError, "COMMAND_POLICY_VIOLATION"):
                sign_execution_report(forbidden_command, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            bad_git_binding = copy.deepcopy(report); bad_git_binding["git_binding"]["head_sha"] = "f" * 40
            with self.assertRaisesRegex(ValueError, "GIT_BINDING_MISMATCH"):
                sign_execution_report(bad_git_binding, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            bad_hash = copy.deepcopy(report); bad_hash["envelope_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "ENVELOPE_IDENTITY_MISMATCH"):
                sign_execution_report(bad_hash, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            forged_failed = copy.deepcopy(report); forged_failed["verdict"] = "PASS"
            forged_failed["command_results"][0]["exit_code"] = 1
            with self.assertRaisesRegex(ValueError, "VERDICT_MISMATCH"):
                sign_execution_report(forged_failed, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            forged_unverified = copy.deepcopy(report); forged_unverified["verdict"] = "PASS"
            with self.assertRaisesRegex(ValueError, "VERDICT_MISMATCH"):
                sign_execution_report(forged_unverified, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)
            incomplete_clauses = copy.deepcopy(report); incomplete_clauses["clause_verification"] = []
            with self.assertRaisesRegex(ValueError, "INVALID_EXECUTION_REPORT"):
                sign_execution_report(incomplete_clauses, TEST_EVIDENCE_HMAC_KEY, envelope, validate_command_string)

    def test_sign_phase_cli_missing_or_invalid_envelope_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="amb-wave8-cli-") as tmp:
            artifact_dir = Path(tmp)
            root, head, envelope, envelope_path, report = self._clean_execution_fixture(artifact_dir)
            input_path = artifact_dir / "execution.json"
            input_path.write_text(json.dumps(report), encoding="utf-8")
            output_path = artifact_dir / "signed.json"
            collector = SCRIPTS_DIR / "collect_delivery_evidence.py"
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", AUTODEV_EVIDENCE_HMAC_KEY=TEST_EVIDENCE_HMAC_KEY)
            missing = subprocess.run([sys.executable, str(collector), "--phase", "sign", "--input", str(input_path),
                                      "--repo-root", str(root), "--output", str(output_path)],
                                     env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("ENVELOPE_REQUIRED", missing.stderr)
            fd_zero = subprocess.run([sys.executable, str(collector), "--phase", "sign", "--input-fd", "0",
                                      "--envelope", str(envelope_path), "--repo-root", str(root), "--output", str(output_path)],
                                     env=env, input="{}", capture_output=True, text=True, check=False)
            self.assertNotEqual(fd_zero.returncode, 0)
            self.assertIn("HANDOFF_FD_INVALID", fd_zero.stderr)
            conflict = subprocess.run([sys.executable, str(collector), "--phase", "sign", "--input", str(input_path),
                                       "--input-fd", "3", "--envelope", str(envelope_path), "--repo-root", str(root),
                                       "--output", str(output_path)], env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("HANDOFF_INPUT_CONFLICT", conflict.stderr)
            invalid_path = artifact_dir / "invalid-envelope.json"; invalid_path.write_text("{}", encoding="utf-8")
            invalid = subprocess.run([sys.executable, str(collector), "--phase", "sign", "--input", str(input_path),
                                      "--envelope", str(invalid_path), "--repo-root", str(root), "--output", str(output_path)],
                                     env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("ENVELOPE_INVALID", invalid.stderr)
            for mutation in ("missing", "tampered"):
                bad_report = copy.deepcopy(report)
                if mutation == "missing":
                    bad_report.pop("worktree_integrity")
                else:
                    bad_report["worktree_integrity"]["clean_after"] = False
                bad_path = artifact_dir / f"{mutation}-worktree.json"
                bad_path.write_text(json.dumps(bad_report), encoding="utf-8")
                blocked = subprocess.run([sys.executable, str(collector), "--phase", "sign", "--input", str(bad_path),
                                          "--envelope", str(envelope_path), "--repo-root", str(root), "--output", str(output_path)],
                                         env=env, capture_output=True, text=True, check=False)
                self.assertNotEqual(blocked.returncode, 0)
                expected_code = "INVALID_WORKTREE_INTEGRITY" if mutation == "missing" else "WORKTREE_INTEGRITY_MISMATCH"
                self.assertIn(expected_code, blocked.stderr)


class TestCliIntegration(unittest.TestCase):
    def setUp(self) -> None:
        from unittest.mock import patch
        self._key_patch = patch.dict(os.environ, {"AUTODEV_EVIDENCE_HMAC_KEY": TEST_EVIDENCE_HMAC_KEY})
        self._key_patch.start()
        self.addCleanup(self._key_patch.stop)

    def test_cli_self_check_and_file_validation(self) -> None:
        rc = vdc.main(["--repo-root", str(REPO_ROOT), "--self-check-templates", "--json"])
        self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_path = tmp_dir / "envelope.json"
            evi_path = tmp_dir / "evidence.json"
            env_path.write_text(json.dumps(make_valid_worker_envelope()), encoding="utf-8")
            evi_path.write_text(json.dumps(make_valid_evidence()), encoding="utf-8")

            rc_ok = vdc.main(
                [
                    "--validate-envelope",
                    str(env_path),
                    "--validate-evidence",
                    str(evi_path),
                ]
            )
            self.assertEqual(rc_ok, 0)

            bad_evi = make_valid_evidence()
            bad_evi["command_results"][0]["exit_code"] = 1
            evi_path.write_text(json.dumps(bad_evi), encoding="utf-8")
            rc_fail = vdc.main(
                [
                    "--validate-evidence",
                    str(evi_path),
                    "--envelope",
                    str(env_path),
                ]
            )
            self.assertEqual(rc_fail, 1)


if __name__ == "__main__":
    unittest.main()

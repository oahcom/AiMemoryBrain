#!/usr/bin/env python3
"""Unit tests for autodev/scripts/verify_spec_lock.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = REPO_ROOT / "autodev" / "scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_spec_lock  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _valid_gap_report(commit_sha: str) -> dict:
    return {
        "schema_version": "1.0.0",
        "report_id": "SPEC-GAP-2026-12-08-001",
        "created_at_utc": "2026-12-08T18:45:00Z",
        "spec_lock_commit_sha": commit_sha,
        "spec_lock_tag": "v2026.12.08",
        "clause_ids": ["BMCP-JF10-001"],
        "gap_type": "SPEC_CONTRADICTION",
        "severity": "P0_BLOCKER",
        "fail_closed_action": "HALT_IMPLEMENTATION",
        "summary": "Conflicting error code semantics between applied-ack schema and recovery cutoff rules.",
        "conflicting_sources": [
            {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "path": "08-bmcp-protocol/schemas/bmcp.applied-ack-1.1.1-jf10-prepared-gid.schema.json",
                "clause_or_section": "properties.ack_status",
                "excerpt_or_hash": "9508f2a2d7674c17ca09a62a208504ddf93a2b4b17fc101dbc7de24079c6c828",
            },
            {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "path": "08-bmcp-protocol/schemas/bmcp.recovery-cutoff-1.0.5.schema.json",
                "clause_or_section": "properties.cutoff_mode",
                "excerpt_or_hash": "15149589b1f0e1650fed33850a8450e787ae77727a85c271cffc2681942a94e7",
            },
        ],
        "downstream_impact": {
            "affected_paths": ["AiMemoryBrain/src/d_predicates.rs"],
            "blocked_task_or_pr": "feat/bmcp-jf10-codec",
        },
        "proposed_upstream_resolution": "Clarify canonical ack_status mapping during recovery cutoff in upstream BMCP schema.",
        "prohibited_workarounds": [
            "Do not silently coerce unknown ack_status values to OK in downstream Rust code."
        ],
        "status": "OPEN",
    }


class TestVerifySpecLock(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

        # Copy real spec-lock and schema files into isolated temp workspace
        shutil.copytree(REPO_ROOT / "spec-lock", self.root / "spec-lock")
        (self.root / "autodev" / "schemas").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            REPO_ROOT / "autodev" / "schemas" / "spec_gap_report.schema.json",
            self.root / "autodev" / "schemas" / "spec_gap_report.schema.json",
        )

        # Create real-path placeholder files corresponding to oahcom/AiMemoryBrain
        for rel in (
            "AiMemoryBrain/src/d_predicates.rs",
            "AiMemoryBrain/src/normalization.rs",
            "AiMemoryBrain/src/ucd.rs",
            "AiMemoryBrain/tests/f1_scenario_clause_mapping.rs",
            "AiMemoryBrain/tests/f1_scenarios.rs",
            "AiMemoryBrain/tests/d_normalization_vectors.rs",
            "AiMemoryBrain/tests/normalization_conformance.rs",
            "AiMemoryBrain/tests/scenarios/f1-dual-high-water-scenarios.yaml",
            "AiMemoryBrain/tests/vectors/d-normalization-vectors.json",
        ):
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("// placeholder for isolated test\n", encoding="utf-8")

        self.spec_lock_path = self.root / "spec-lock" / "SPEC_LOCK.json"
        self.registry_path = self.root / "spec-lock" / "clause_registry.json"
        self.spec_lock = json.loads(self.spec_lock_path.read_text(encoding="utf-8"))
        self.registry = json.loads(self.registry_path.read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *extra_args: str) -> tuple[int, list[verify_spec_lock.Finding]]:
        args = verify_spec_lock.parse_args(["--repo-root", str(self.root), *extra_args])
        return verify_spec_lock.run_verification(args)

    def _init_git_repo(self) -> str:
        _git(self.root, "init")
        _git(self.root, "config", "user.name", "Test Bot")
        _git(self.root, "config", "user.email", "test@oahcom.local")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "chore: initial baseline")
        return _git(self.root, "rev-parse", "HEAD")

    def test_positive_pass_baseline(self) -> None:
        rc, findings = self._run()
        self.assertEqual(rc, 0, f"Expected pass, got findings: {findings}")
        self.assertEqual(findings, [])

    def test_tampered_spec_lock_blocked_without_spec_bump_flag(self) -> None:
        base_sha = self._init_git_repo()

        tampered = copy.deepcopy(self.spec_lock)
        tampered["lock_id"] = "SPECLOCK-2026-12-09-001"
        self.spec_lock_path.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        _git(self.root, "add", "spec-lock/SPEC_LOCK.json")
        _git(self.root, "commit", "-m", "feat: sneak spec-lock edit")
        head_sha = _git(self.root, "rev-parse", "HEAD")

        rc, findings = self._run("--base-sha", base_sha, "--head-sha", head_sha)
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("UNAUTHORIZED_SPEC_LOCK_CHANGE", codes)

    def test_authorized_spec_bump_passes_with_flag(self) -> None:
        base_sha = self._init_git_repo()

        new_sha = "1" * 40
        bumped = copy.deepcopy(self.spec_lock)
        bumped["lock_id"] = "SPECLOCK-2026-12-09-001"
        bumped["upstream_repo"]["commit_sha"] = new_sha
        bumped["upstream_repo"]["tag"] = "v2026.12.09"
        bumped["spec_bump_history"].append(
            {
                "bump_id": "SPEC-BUMP-2026-12-09-001",
                "date_utc": "2026-12-09T01:00:00Z",
                "from_commit_sha": self.spec_lock["upstream_repo"]["commit_sha"],
                "to_commit_sha": new_sha,
                "tag": "v2026.12.09",
                "pr_or_change_ref": "PR#999",
                "summary": "Authorized Spec-Bump to v2026.12.09 baseline.",
            }
        )
        self.spec_lock_path.write_text(json.dumps(bumped, indent=2) + "\n", encoding="utf-8")

        reg = copy.deepcopy(self.registry)
        reg["upstream_commit_sha"] = new_sha
        reg["upstream_tag"] = "v2026.12.09"
        self.registry_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

        _git(self.root, "add", "spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json")
        _git(self.root, "commit", "-m", "SPEC-BUMP: v2026.12.09")
        head_sha = _git(self.root, "rev-parse", "HEAD")

        rc, findings = self._run("--base-sha", base_sha, "--head-sha", head_sha, "--allow-spec-bump")
        self.assertEqual(rc, 0, f"Expected authorized Spec-Bump pass, got: {findings}")

    def test_smuggled_phase2_forbidden_clause_blocked(self) -> None:
        reg = copy.deepcopy(self.registry)
        for clause in reg["clauses"]:
            if clause["authority_status"] == "PHASE2_FORBIDDEN":
                clause["implementation_status"] = "implemented"
                clause["code_paths"] = ["AiMemoryBrain/src/d_predicates.rs"]
                clause["test_paths"] = ["AiMemoryBrain/tests/f1_scenarios.rs"]
        self.registry_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

        rc, findings = self._run()
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("SMUGGLED_CLAUSE_IMPLEMENTATION", codes)
        self.assertIn("PHASE2_FORBIDDEN_HAS_CODE", codes)

    def test_smuggled_open_and_candidate_clauses_blocked(self) -> None:
        reg = copy.deepcopy(self.registry)
        for clause in reg["clauses"]:
            if clause["authority_status"] == "OPEN":
                clause["implementation_status"] = "implemented"
                clause["code_paths"] = ["AiMemoryBrain/src/d_predicates.rs"]
                clause["test_paths"] = ["AiMemoryBrain/tests/f1_scenarios.rs"]
            if clause["authority_status"] == "CANDIDATE":
                clause["implementation_status"] = "in_progress"
        self.registry_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

        rc, findings = self._run()
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("SMUGGLED_CLAUSE_IMPLEMENTATION", codes)
        self.assertIn("UNFROZEN_CLAUSE_IN_PROGRESS", codes)

    def test_dangling_local_test_path_blocked(self) -> None:
        reg = copy.deepcopy(self.registry)
        reg["clauses"][0]["test_paths"].append("AiMemoryBrain/tests/non_existent_test.rs")
        self.registry_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

        rc, findings = self._run()
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("DANGLING_LOCAL_PATH", codes)

    def test_path_traversal_blocked(self) -> None:
        reg = copy.deepcopy(self.registry)
        reg["clauses"][0]["test_paths"].append("../outside_repo.rs")
        self.registry_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

        rc, findings = self._run()
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("UNSAFE_LOCAL_PATH", codes)

    def test_valid_spec_gap_report_passes(self) -> None:
        gap_path = self.root / "gap_valid.json"
        gap_path.write_text(
            json.dumps(_valid_gap_report(self.spec_lock["upstream_repo"]["commit_sha"]), indent=2) + "\n",
            encoding="utf-8",
        )
        rc, findings = self._run("--gap-report", str(gap_path))
        self.assertEqual(rc, 0, f"Expected valid gap report to pass, got: {findings}")

    def test_invalid_spec_gap_report_blocked(self) -> None:
        bad_gap = _valid_gap_report("0" * 40)  # mismatched commit SHA
        bad_gap["gap_type"] = "MADE_UP_GAP"
        bad_gap["prohibited_workarounds"] = []
        del bad_gap["proposed_upstream_resolution"]

        gap_path = self.root / "gap_invalid.json"
        gap_path.write_text(json.dumps(bad_gap, indent=2) + "\n", encoding="utf-8")

        rc, findings = self._run("--gap-report", str(gap_path))
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("GAP_REPORT_SHA_MISMATCH", codes)
        self.assertIn("GAP_REPORT_INVALID_TYPE", codes)
        self.assertIn("GAP_REPORT_INVALID_WORKAROUNDS", codes)
        self.assertIn("GAP_REPORT_MISSING_FIELDS", codes)

    def test_zero_placeholder_hash_rejected_even_without_upstream(self) -> None:
        bad = copy.deepcopy(self.spec_lock)
        bad["pinned_files"][0]["sha256"] = "0" * 64
        self.spec_lock_path.write_text(json.dumps(bad), encoding="utf-8")
        rc, findings = self._run()
        self.assertNotEqual(rc, 0)
        self.assertIn("SPEC_LOCK_PLACEHOLDER_SHA256", {f.code for f in findings})

    def test_real_upstream_git_tag_and_object_bytes_verified(self) -> None:
        upstream = self.root / "upstream"
        upstream.mkdir()
        _git(upstream, "init")
        _git(upstream, "config", "user.name", "Upstream Test")
        _git(upstream, "config", "user.email", "upstream@example.invalid")
        lock = copy.deepcopy(self.spec_lock)
        pinned = []
        import hashlib
        for item in lock["pinned_files"]:
            rel = item["path"]
            target = upstream / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = ("authoritative bytes for " + rel + "\n").encode()
            target.write_bytes(raw)
            item["sha256"] = hashlib.sha256(raw).hexdigest()
            pinned.append(rel)
        _git(upstream, "add", ".")
        _git(upstream, "commit", "-m", "upstream baseline")
        commit = _git(upstream, "rev-parse", "HEAD")
        _git(upstream, "tag", "v2026.12.09")
        lock["upstream_repo"]["commit_sha"] = commit
        lock["upstream_repo"]["tag"] = "v2026.12.09"
        lock["spec_bump_history"][-1]["to_commit_sha"] = commit
        lock["spec_bump_history"][-1]["tag"] = "v2026.12.09"
        self.spec_lock_path.write_text(json.dumps(lock, indent=2), encoding="utf-8")
        reg = copy.deepcopy(self.registry)
        reg["upstream_commit_sha"] = commit
        reg["upstream_tag"] = "v2026.12.09"
        self.registry_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")
        rc, findings = self._run("--upstream-repo-root", str(upstream), "--require-upstream-verify")
        self.assertEqual(rc, 0, f"real upstream objects should verify: {findings}")
        target = upstream / pinned[0]
        target.write_text("tampered working tree only\n", encoding="utf-8")
        rc, findings = self._run("--upstream-repo-root", str(upstream), "--require-upstream-verify")
        self.assertEqual(rc, 0, f"dirty upstream worktree must not affect Git-object verification: {findings}")
        # A false digest must fail against immutable Git object bytes.
        lock["pinned_files"][0]["sha256"] = "1" * 64
        self.spec_lock_path.write_text(json.dumps(lock, indent=2), encoding="utf-8")
        rc, findings = self._run("--upstream-repo-root", str(upstream), "--require-upstream-verify")
        self.assertNotEqual(rc, 0)
        self.assertIn("UPSTREAM_PINNED_HASH_MISMATCH", {f.code for f in findings})

    def test_protected_clause_registry_and_gate_script_changes_blocked(self) -> None:
        base = self._init_git_repo()
        for rel in ("spec-lock/clause_registry.json", "autodev/scripts/verify_spec_lock.py"):
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("modified\n", encoding="utf-8")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "modify trust root")
        head = _git(self.root, "rev-parse", "HEAD")
        rc, findings = self._run("--base-sha", base, "--head-sha", head)
        self.assertNotEqual(rc, 0)
        self.assertIn("UNAUTHORIZED_SPEC_LOCK_CHANGE", {f.code for f in findings})

    def test_initial_bootstrap_allowed_only_when_base_commit_lacks_spec_lock(self) -> None:
        _git(self.root, "init")
        _git(self.root, "config", "user.name", "Test Bot")
        _git(self.root, "config", "user.email", "test@oahcom.local")
        shutil.rmtree(self.root / "spec-lock")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "pre-spec-lock baseline")
        base = _git(self.root, "rev-parse", "HEAD")
        shutil.copytree(REPO_ROOT / "spec-lock", self.root / "spec-lock")
        _git(self.root, "add", "spec-lock")
        _git(self.root, "commit", "-m", "bootstrap spec lock")
        head = _git(self.root, "rev-parse", "HEAD")
        rc, findings = self._run("--base-sha", base, "--head-sha", head)
        self.assertEqual(rc, 0, f"verified initial bootstrap should pass: {findings}")

    def test_missing_base_commit_fails_closed(self) -> None:
        rc, findings = self._run("--base-sha", "f" * 40, "--head-sha", "HEAD")
        self.assertNotEqual(rc, 0)
        self.assertIn("MISSING_BASE_COMMIT", {f.code for f in findings})

    def test_git_rename_of_spec_lock_file_is_not_folded(self) -> None:
        base = self._init_git_repo()
        _git(self.root, "mv", "spec-lock/clause_registry.json", "spec-lock/clause_registry_renamed.json")
        _git(self.root, "commit", "-m", "rename protected registry")
        head = _git(self.root, "rev-parse", "HEAD")
        code, findings = self._run("--base-sha", base, "--head-sha", head)
        self.assertNotEqual(code, 0)
        self.assertTrue(any(f.code == "UNAUTHORIZED_SPEC_LOCK_CHANGE" for f in findings), findings)
        code, findings = self._run("--base-sha", base, "--head-sha", head, "--allow-control-plane-change")
        self.assertNotEqual(code, 0, "control-plane authorization must not unlock spec_lock_paths")
        self.assertTrue(any(f.code == "UNAUTHORIZED_SPEC_LOCK_CHANGE" for f in findings), findings)

    def test_workflow_directory_prefix_requires_control_plane_label(self) -> None:
        workflow_dir = self.root / ".github/workflows"; workflow_dir.mkdir(parents=True, exist_ok=True)
        (workflow_dir / "autodev-gate.yml").write_text("name: gate\n", encoding="utf-8")
        sibling = workflow_dir / "build.yml"; sibling.write_text("name: build\n", encoding="utf-8")
        base = self._init_git_repo()
        for changed_path, is_new in ((".github/workflows/evil.yml", True), (".github/workflows/build.yml", False)):
            with self.subTest(path=changed_path):
                target = self.root / changed_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("name: evil\n" if is_new else "name: changed build\n", encoding="utf-8")
                _git(self.root, "add", ".")
                _git(self.root, "commit", "-m", "change workflow")
                head = _git(self.root, "rev-parse", "HEAD")
                for extra in ((), ("--allow-spec-bump",)):
                    rc, findings = self._run("--base-sha", base, "--head-sha", head, *extra)
                    self.assertNotEqual(rc, 0)
                    self.assertIn("UNAUTHORIZED_CONTROL_PLANE_CHANGE", {f.code for f in findings})
                rc, findings = self._run("--base-sha", base, "--head-sha", head, "--allow-control-plane-change")
                self.assertEqual(rc, 0, f"control-plane label should authorize workflow edit: {findings}")
                base = head

    def test_spec_lock_data_path_only_accepts_spec_bump(self) -> None:
        base = self._init_git_repo()
        lock = json.loads(self.spec_lock_path.read_text(encoding="utf-8"))
        lock["generated_at_utc"] = "2026-12-08T19:00:00Z"
        self.spec_lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "update spec lock data")
        head = _git(self.root, "rev-parse", "HEAD")
        code, findings = self._run("--base-sha", base, "--head-sha", head, "--allow-spec-bump")
        self.assertEqual(code, 0, findings)

    def test_schema_and_unknown_spec_lock_files_require_control_plane_label(self) -> None:
        for rel in ("spec-lock/spec_lock.schema.json", "spec-lock/new_unrecognized.json"):
            with self.subTest(path=rel):
                self.tearDown(); self.setUp()
                base = self._init_git_repo()
                target = self.root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                else:
                    target.write_text("{}\n", encoding="utf-8")
                _git(self.root, "add", ".")
                _git(self.root, "commit", "-m", "change control plane")
                head = _git(self.root, "rev-parse", "HEAD")
                code, findings = self._run("--base-sha", base, "--head-sha", head, "--allow-spec-bump")
                self.assertNotEqual(code, 0, findings)
                self.assertIn("UNAUTHORIZED_CONTROL_PLANE_CHANGE", {f.code for f in findings})
                code, findings = self._run("--base-sha", base, "--head-sha", head, "--allow-control-plane-change")
                self.assertEqual(code, 0, findings)

    def test_incomplete_diff_args_fail_closed(self) -> None:
        rc, findings = self._run("--base-sha", "HEAD")
        self.assertNotEqual(rc, 0)
        codes = {f.code for f in findings}
        self.assertIn("INCOMPLETE_DIFF_RANGE", codes)


if __name__ == "__main__":
    unittest.main()

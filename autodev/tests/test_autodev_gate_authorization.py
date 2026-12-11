from __future__ import annotations
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "autodev" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import verify_autodev_control_plane as control
import verify_spec_lock as spec_lock

WORKFLOW = ROOT / ".github/workflows/autodev-gate.yml"
SPEC_PATHS = {"spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"}
CONTROL_PREFIXES = ("autodev/scripts/", "autodev/schemas/", "autodev/topology/", "autodev/alignment/", "autodev/tests/", "spec-lock/", ".github/workflows/", ".github/CODEOWNERS")


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


class TestAutodevGateAuthorization(unittest.TestCase):
    def test_codeowners_covers_every_control_prefix_with_owner_and_fails_closed(self):
        codeowners = ROOT / ".github/CODEOWNERS"
        self.assertEqual(control._check_codeowners(ROOT), [])
        original = codeowners.read_text(encoding="utf-8")
        self.assertEqual(set(CONTROL_PREFIXES), set(control.CONTROL_PLANE_PREFIXES))
        for broken in (
            original.replace("/autodev/scripts/ @oahcom", "/autodev/scripts/verify.py @oahcom"),
            original.replace("/autodev/scripts/ @oahcom\n", ""),
            original.replace("/autodev/scripts/ @oahcom", "/autodev/scripts/"),
        ):
            with self.subTest(codeowners=broken), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = root / ".github/CODEOWNERS"
                target.parent.mkdir(parents=True)
                target.write_text(broken, encoding="utf-8")
                errors = control._check_codeowners(root)
                self.assertTrue(any("autodev/scripts/" in error for error in errors), errors)

    def test_workflow_static_shell_preflight_and_split_flags(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(".github/workflows/*|.github/CODEOWNERS)", source)
        self.assertIn("autodev/tests/*|", source)
        self.assertIn("|.github/CODEOWNERS)", source)
        self.assertNotIn(".github/workflows/autodev-gate.yml", source)
        self.assertNotRegex(source, r'ALLOW_SPEC_BUMP[^\n]*\|\|[^\n]*ALLOW_CONTROL_PLANE_CHANGE')
        self.assertNotIn("args+=(--allow-spec-bump --allow-control-plane-change)", source)
        self.assertNotIn("control_args+=(--allow-spec-bump --allow-control-plane-change)", source)
        self.assertIn('if [ "$ALLOW_SPEC_BUMP" = "true" ]; then\n            args+=(--allow-spec-bump)', source)
        self.assertIn('if [ "$ALLOW_CONTROL_PLANE_CHANGE" = "true" ]; then\n            args+=(--allow-control-plane-change)', source)
        self.assertIn('if [ "$ALLOW_SPEC_BUMP" = "true" ]; then\n            control_args+=(--allow-spec-bump)', source)
        self.assertIn('if [ "$ALLOW_CONTROL_PLANE_CHANGE" = "true" ]; then\n            control_args+=(--allow-control-plane-change)', source)

    def _repo_with_change(self, changed: str, mutation: str) -> tuple[tempfile.TemporaryDirectory, Path, str, str]:
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        for rel in ("spec-lock", "autodev/topology"):
            shutil.copytree(ROOT / rel, root / rel)
        workflows = root / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "autodev-gate.yml").write_text(WORKFLOW.read_text(encoding="utf-8"), encoding="utf-8")
        (workflows / "build-and-test.yml").write_text("name: build\n", encoding="utf-8")
        subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
        git(root, "config", "user.name", "Authorization Test")
        git(root, "config", "user.email", "auth-test@example.invalid")
        git(root, "add", ".")
        subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
        base = git(root, "rev-parse", "HEAD")
        target = root / changed
        target.parent.mkdir(parents=True, exist_ok=True)
        if changed == "spec-lock/SPEC_LOCK.json":
            data = json.loads(target.read_text(encoding="utf-8"))
            data["generated_at_utc"] = "2026-12-08T22:00:00Z"
            target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        else:
            target.write_text(mutation, encoding="utf-8")
        git(root, "add", ".")
        subprocess.run(["git", "-C", str(root), "commit", "-m", "candidate"], check=True, capture_output=True)
        head = git(root, "rev-parse", "HEAD")
        return tmp, root, base, head

    def _assert_matrix_case(self, changed: str, allow_spec: bool, allow_control: bool, expected_pass: bool):
        tmp, root, base, head = self._repo_with_change(changed, "name: changed build\n")
        try:
            control_errors = control.check_diff(root, base, head, allow_spec, allow_control)
            lock_data = json.loads((root / "spec-lock/SPEC_LOCK.json").read_text(encoding="utf-8"))
            policy = lock_data["authority_policy"]
            findings = []
            spec_lock.validate_git_diff_protection(
                root, base, head, set(policy["protected_paths"]), allow_spec, findings,
                spec_lock_paths=set(policy["spec_lock_paths"]),
                control_plane_prefixes=tuple(policy["control_plane_prefixes"]),
                allow_control_plane_change=allow_control,
            )
            if expected_pass:
                self.assertEqual(control_errors, [], control_errors)
                self.assertEqual(findings, [], findings)
            else:
                self.assertTrue(control_errors, "control-plane verifier unexpectedly allowed unauthorized path")
                self.assertTrue(findings, "Spec-Lock verifier unexpectedly allowed unauthorized path")
        finally:
            tmp.cleanup()

    def test_end_to_end_independent_authorization_matrix(self):
        cases = (
            # Single spec-bump must not unlock sibling workflows.
            (".github/workflows/build-and-test.yml", True, False, False),
            # Single control-plane authorization must not unlock data-lock files.
            ("spec-lock/SPEC_LOCK.json", False, True, False),
            # Each domain's own authorization is sufficient.
            (".github/workflows/build-and-test.yml", False, True, True),
            ("spec-lock/SPEC_LOCK.json", True, False, True),
        )
        for changed, allow_spec, allow_control, expected in cases:
            with self.subTest(changed=changed, allow_spec=allow_spec, allow_control=allow_control):
                self._assert_matrix_case(changed, allow_spec, allow_control, expected)

    def test_security_critical_tests_and_codeowners_require_control_plane_authorization(self):
        for changed in ("autodev/tests/test_autodev_e2e_pipeline.py", ".github/CODEOWNERS"):
            with self.subTest(path=changed):
                for allow_spec, allow_control, expected in (
                    (False, False, False),
                    (True, False, False),
                    (False, True, True),
                ):
                    with self.subTest(allow_spec=allow_spec, allow_control=allow_control):
                        self._assert_matrix_case(changed, allow_spec, allow_control, expected)

    def test_exact_codeowners_entry_does_not_match_sibling_files(self):
        self._assert_matrix_case(".github/CODEOWNERS.backup", False, False, True)
        self.assertIn(".github/CODEOWNERS", CONTROL_PREFIXES)
        self.assertNotIn(".github/CODEOWNERS.backup", CONTROL_PREFIXES)
        self.assertFalse(any(
            ".github/CODEOWNERS.backup" == prefix
            or (prefix.endswith("/") and ".github/CODEOWNERS.backup".startswith(prefix))
            for prefix in CONTROL_PREFIXES
        ))

    def test_dual_authorization_allows_both_domains_in_one_diff(self):
        tmp, root, base, _ = self._repo_with_change(".github/workflows/build-and-test.yml", "name: changed build\n")
        try:
            lock = root / "spec-lock/SPEC_LOCK.json"
            data = json.loads(lock.read_text(encoding="utf-8"))
            data["generated_at_utc"] = "2026-12-08T22:01:00Z"
            lock.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            git(root, "add", ".")
            subprocess.run(["git", "-C", str(root), "commit", "-m", "both domains"], check=True, capture_output=True)
            head = git(root, "rev-parse", "HEAD")
            self._assert_existing_repo_matrix(root, base, head, True, True, True)
        finally:
            tmp.cleanup()

    def _assert_existing_repo_matrix(self, root, base, head, allow_spec, allow_control, expected):
        errors = control.check_diff(root, base, head, allow_spec, allow_control)
        policy = json.loads((root / "spec-lock/SPEC_LOCK.json").read_text(encoding="utf-8"))["authority_policy"]
        findings = []
        spec_lock.validate_git_diff_protection(root, base, head, set(policy["protected_paths"]), allow_spec, findings,
            spec_lock_paths=set(policy["spec_lock_paths"]), control_plane_prefixes=tuple(policy["control_plane_prefixes"]),
            allow_control_plane_change=allow_control)
        if expected:
            self.assertEqual(errors, [], errors)
            self.assertEqual(findings, [], findings)
        else:
            self.assertTrue(errors)
            self.assertTrue(findings)


if __name__ == "__main__":
    unittest.main()

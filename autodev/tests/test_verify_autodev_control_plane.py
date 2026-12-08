from __future__ import annotations
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / "autodev" / "scripts"))
import verify_autodev_control_plane as control


class TestAutoDevControlPlane(unittest.TestCase):
    def test_real_cross_pillar_consistency_passes(self):
        self.assertEqual(control.check_consistency(ROOT), [])

    def test_unknown_mutex_crate_and_missing_trust_root_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("autodev/topology/wave_dag.json", "autodev/topology/mutex_domains.json", "autodev/alignment/alignment_gates.json", "spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"):
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, target)
            mutex_path = root / "autodev/topology/mutex_domains.json"
            mutex = json.loads(mutex_path.read_text())
            mutex["l1_crate_public_trait_domains"][0]["crate"] = "not-a-real-unit"
            mutex_path.write_text(json.dumps(mutex))
            lock_path = root / "spec-lock/SPEC_LOCK.json"
            lock = json.loads(lock_path.read_text())
            lock["authority_policy"]["protected_paths"].remove("spec-lock/clause_registry.json")
            lock_path.write_text(json.dumps(lock))
            errors = control.check_consistency(root)
            self.assertTrue(any("not-a-real-unit" in e for e in errors), errors)
            self.assertTrue(any("protected_paths omits" in e for e in errors), errors)

    def test_git_diff_immutable_redline_and_missing_base_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dag_path = root / "autodev/topology/wave_dag.json"
            dag_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "autodev/topology/wave_dag.json", dag_path)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            target = root / "AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md"
            target.parent.mkdir(parents=True)
            target.write_text("baseline\\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            target.write_text("tampered\\n")
            subprocess.run(["git", "-C", str(root), "commit", "-am", "tamper"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            errors = control.check_diff(root, base, head, allow_spec_bump=True)
            self.assertTrue(any("IMMUTABLE_GOVERNANCE_CHANGED" in e for e in errors), errors)
            errors = control.check_diff(root, "f" * 40, head, allow_spec_bump=False)
            self.assertTrue(any("MISSING_BASE_COMMIT" in e for e in errors), errors)


    def test_new_python_module_under_control_plane_prefix_is_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("autodev/topology/wave_dag.json", "autodev/topology/mutex_domains.json", "autodev/alignment/alignment_gates.json", "spec-lock/SPEC_LOCK.json", "spec-lock/clause_registry.json"):
                target = root / rel; target.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(ROOT / rel, target)
            subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)
            base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            shadow = root / "autodev/scripts/hashlib.py"; shadow.parent.mkdir(parents=True, exist_ok=True); shadow.write_text("# sys.path shadow attack\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "add shadow module"], check=True, capture_output=True)
            head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
            errors = control.check_diff(root, base, head, allow_spec_bump=False)
            self.assertTrue(any("UNAUTHORIZED_CONTROL_PLANE_CHANGE" in e for e in errors), errors)
            errors = control.check_diff(root, base, head, allow_spec_bump=True)
            self.assertTrue(any("UNAUTHORIZED_CONTROL_PLANE_CHANGE" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()

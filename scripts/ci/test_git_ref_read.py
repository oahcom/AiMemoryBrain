#!/usr/bin/env python3
"""Tests for the tri-state ref reader (scripts/ci/git_ref_read.py).

The first test proves the collapse this primitive exists to undo: a real
``git show`` returns the same non-zero code for "ref unresolvable" and "path
absent", so no caller can tell them apart from the exit status alone.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import git_ref_read
from git_ref_read import ReadState, read_file_at_ref, read_text_at_ref


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=fixture",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )


class RefReadTriStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        _git(cls.root, "init", "-q")
        (cls.root / "present.txt").write_text("hello\n", encoding="utf-8")
        (cls.root / "latin1.bin").write_bytes(b"caf\xe9\n")
        (cls.root / "sub").mkdir()
        _git(cls.root, "add", ".")
        if _git(cls.root, "commit", "-q", "-m", "fixture").returncode != 0:
            raise unittest.SkipTest("cannot create the fixture commit")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_git_show_cannot_distinguish_the_two_failures(self):
        """The root cause, measured: one exit code, two meanings."""
        absent = _git(self.root, "show", "HEAD:not-there.txt")
        unresolvable = _git(self.root, "show", "no-such-ref:present.txt")
        self.assertNotEqual(absent.returncode, 0)
        self.assertEqual(absent.returncode, unresolvable.returncode)
        self.assertIs(read_file_at_ref(self.root, "HEAD", "not-there.txt").state,
                      ReadState.ABSENT)
        self.assertIs(read_file_at_ref(self.root, "no-such-ref", "present.txt").state,
                      ReadState.UNRESOLVABLE)

    def test_existing_path_is_read_ok_with_contents(self):
        result = read_file_at_ref(self.root, "HEAD", "present.txt")
        self.assertIs(result.state, ReadState.READ_OK)
        self.assertEqual(result.text(), "hello\n")
        self.assertEqual(len(result.commit), 40)

    def test_absent_is_a_legal_answer_not_a_failure(self):
        missing = read_file_at_ref(self.root, "HEAD", "scripts/ci/never.json")
        self.assertIs(missing.state, ReadState.ABSENT)
        self.assertIn("not in the tree", missing.detail)

        directory = read_file_at_ref(self.root, "HEAD", "sub")
        self.assertIs(directory.state, ReadState.ABSENT)
        self.assertIn("tree", directory.detail)

        # git says "exists on disk, but not in <commit>"; still ABSENT.
        (self.root / "untracked.txt").write_text("x\n", encoding="utf-8")
        try:
            untracked = read_file_at_ref(self.root, "HEAD", "untracked.txt")
        finally:
            (self.root / "untracked.txt").unlink()
        self.assertIs(untracked.state, ReadState.ABSENT)

    def test_unresolvable_ref_names_the_ref(self):
        result = read_file_at_ref(self.root, "origin/main", "present.txt")
        self.assertIs(result.state, ReadState.UNRESOLVABLE)
        self.assertIn("origin/main", result.detail)

    def test_unexecutable_git_is_a_fourth_state(self):
        with mock.patch.object(git_ref_read.subprocess, "run",
                               mock.Mock(side_effect=FileNotFoundError("git"))):
            result = read_file_at_ref(self.root, "HEAD", "present.txt")
        self.assertIs(result.state, ReadState.GIT_UNAVAILABLE)

    def test_non_utf8_blob_is_unresolvable_for_text_callers(self):
        self.assertIs(read_file_at_ref(self.root, "HEAD", "latin1.bin").state,
                      ReadState.READ_OK)
        text = read_text_at_ref(self.root, "HEAD", "latin1.bin")
        self.assertIs(text.state, ReadState.UNRESOLVABLE)
        self.assertIn("UTF-8", text.detail)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Read a repository file at a Git ref, keeping four outcomes apart.

``git show <ref>:<path>`` exits non-zero both when the ref does not resolve
(we do not know) and when the path is not in that tree (it is absent). Folding
those into one boolean made a depth-1 checkout report
``AssertionError: cannot read ... at origin/main: fatal: invalid object name
'origin/main'`` for a gate that never compared anything (#2547, #2571).

Order: ``rev-parse --verify <ref>^{commit}``, then ``cat-file -t`` / ``ls-tree``
against the resolved commit, then ``cat-file blob``. A failure after the ref
resolved can only be about the path; an ``ls-tree`` that prints nothing is
ABSENT, with no parsing of git's English.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class ReadState(str, Enum):
    READ_OK = "read_ok"            # ref resolved, path is a blob: data is good
    ABSENT = "absent"              # ref resolved, path is not in that tree
    UNRESOLVABLE = "unresolvable"  # ref or object could not be resolved
    GIT_UNAVAILABLE = "git_unavailable"  # git itself did not run


@dataclass(frozen=True)
class RefFile:
    """One read at one ref; ``data`` is only meaningful when ``ok``."""

    state: ReadState
    data: bytes = b""
    detail: str = ""
    ref: str = ""
    path: str = ""
    commit: str = ""

    @property
    def ok(self) -> bool:
        return self.state is ReadState.READ_OK

    def text(self) -> str:
        """Decode as UTF-8; only call this when ``ok`` is true."""
        return self.data.decode("utf-8")


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    """Run one git command; None means git was not executable at all."""
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except (OSError, ValueError):
        return None


def _stderr(completed: subprocess.CompletedProcess[bytes]) -> str:
    return completed.stderr.decode("utf-8", errors="replace").strip()


def resolve_commit(root: Path, ref: str) -> tuple[str | None, str]:
    """Resolve ``ref`` to a commit SHA, or return ``(None, why)``.

    git's text for a missing ref is "fatal: Needed a single revision" and names
    nothing, so the ref is quoted here.
    """
    if not ref or ref.startswith("-"):
        return None, f"ref {ref!r} is empty or looks like an option"

    completed = _git(
        root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
    )
    if completed is None:
        return None, "git could not be executed"
    if completed.returncode != 0:
        detail = _stderr(completed) or f"git rev-parse exited {completed.returncode}"
        return None, f"cannot resolve {ref!r}: {detail}"

    sha = completed.stdout.decode("ascii", errors="replace").strip()
    return (sha, "") if sha else (None, f"ref {ref!r} resolved to nothing")


def read_file_at_ref(root: Path, ref: str, path: str) -> RefFile:
    """Read ``path`` from the tree of ``ref`` and say which of the four it is."""
    commit, reason = resolve_commit(root, ref)
    if commit is None:
        state = (
            ReadState.GIT_UNAVAILABLE
            if reason == "git could not be executed"
            else ReadState.UNRESOLVABLE
        )
        return RefFile(state, detail=reason, ref=ref, path=path)

    oid = f"{commit}:{path}"
    kind = _git(root, "cat-file", "-t", oid)
    if kind is None:
        return RefFile(ReadState.GIT_UNAVAILABLE, detail="git could not be executed",
                       ref=ref, path=path, commit=commit)

    if kind.returncode != 0:
        # The commit is known, so this can only be about the path. `ls-tree`
        # exits 0 either way and prints nothing when the path is not there.
        listing = _git(
            root, "ls-tree", "-z", "--name-only", commit, "--", f":(literal){path}"
        )
        if listing is not None and listing.returncode == 0 and not listing.stdout:
            return RefFile(
                ReadState.ABSENT,
                detail=f"{path!r} is not in the tree of {ref} ({commit[:12]})",
                ref=ref, path=path, commit=commit,
            )
        detail = _stderr(kind) or f"git cat-file exited {kind.returncode}"
        return RefFile(ReadState.UNRESOLVABLE, detail=f"cannot type {oid}: {detail}",
                       ref=ref, path=path, commit=commit)

    object_type = kind.stdout.decode("ascii", errors="replace").strip()
    if object_type != "blob":
        return RefFile(
            ReadState.ABSENT,
            detail=f"{path!r} is a {object_type}, not a blob, at {ref}",
            ref=ref, path=path, commit=commit,
        )

    blob = _git(root, "cat-file", "blob", oid)
    if blob is None:
        return RefFile(ReadState.GIT_UNAVAILABLE, detail="git could not be executed",
                       ref=ref, path=path, commit=commit)
    if blob.returncode != 0:
        return RefFile(ReadState.UNRESOLVABLE, detail=f"cannot read {oid}: {_stderr(blob)}",
                       ref=ref, path=path, commit=commit)

    return RefFile(ReadState.READ_OK, data=blob.stdout, ref=ref, path=path,
                   commit=commit)


def read_text_at_ref(root: Path, ref: str, path: str) -> RefFile:
    """Same read, but a non-UTF-8 blob becomes UNRESOLVABLE.

    A caller about to parse the text would otherwise see mojibake instead of
    "I could not read this": the same flattening one layer up.
    """
    result = read_file_at_ref(root, ref, path)
    if not result.ok:
        return result
    try:
        result.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return RefFile(ReadState.UNRESOLVABLE,
                       detail=f"{path!r} at {ref} is not valid UTF-8: {exc}",
                       ref=ref, path=path, commit=result.commit)
    return result

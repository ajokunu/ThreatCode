"""Whether a directory is a git checkout with a commit, for tests that read the repository.

A source distribution unpacked without ``.git``, or a ``.git`` without any commit (a fresh
``git init``, a copy that left the objects behind), is no checkout to compare against: tests
that need one skip there instead of failing for a reason the code under test has no part in.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


def is_a_git_checkout_with_a_commit(root: Path) -> bool:
    """Whether ``root`` holds a ``.git`` entry and git resolves its HEAD to a commit."""
    if shutil.which("git") is None or not (root / ".git").exists():
        return False
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return result.returncode == 0


def needs_a_git_checkout(root: Path) -> pytest.MarkDecorator:
    """Skip the test unless ``root`` is a git checkout with a commit."""
    return pytest.mark.skipif(
        not is_a_git_checkout_with_a_commit(root),
        reason="not a git checkout with a commit",
    )

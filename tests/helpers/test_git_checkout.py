"""Self-tests for the git checkout gate of the tests that read the repository."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.helpers.git_checkout import is_a_git_checkout_with_a_commit

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        capture_output=True,
        check=True,
    )


def test_a_directory_without_git_is_no_checkout(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("x\n", encoding="utf-8")
    assert is_a_git_checkout_with_a_commit(tmp_path) is False


@needs_git
def test_a_repository_without_a_commit_is_no_checkout(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    assert (tmp_path / ".git").is_dir()
    assert is_a_git_checkout_with_a_commit(tmp_path) is False


@needs_git
def test_a_repository_with_a_commit_is_a_checkout(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    (tmp_path / "a.txt").write_text("x\n", encoding="utf-8")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "one")
    assert is_a_git_checkout_with_a_commit(tmp_path) is True


@needs_git
def test_a_git_file_that_points_nowhere_is_no_checkout(tmp_path: Path) -> None:
    # A worktree or submodule copied without the repository it points into
    (tmp_path / ".git").write_text("gitdir: /nonexistent/worktrees/x\n", encoding="utf-8")
    assert is_a_git_checkout_with_a_commit(tmp_path) is False

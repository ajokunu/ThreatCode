"""Tests for repository scanner."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest

from threatcode.exceptions import ThreatCodeError
from threatcode.scanner.repo import scan_repository


class TestScanRepository:
    def test_rejects_unsupported_url(self) -> None:
        with pytest.raises(ThreatCodeError, match="Unsupported repository URL"):
            scan_repository("ftp://example.com/repo.git")

    def test_rejects_missing_git(self) -> None:
        with patch("threatcode.scanner.repo.shutil.which", return_value=None):
            with pytest.raises(ThreatCodeError, match="git is not installed"):
                scan_repository("https://github.com/user/repo.git")

    def test_clone_failure_raises(self, tmp_path: str) -> None:
        import subprocess

        with patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"):
            with patch(
                "threatcode.scanner.repo.subprocess.run",
                side_effect=subprocess.CalledProcessError(128, "git", stderr="not found"),
            ):
                with pytest.raises(ThreatCodeError, match="Failed to clone"):
                    scan_repository("https://github.com/user/repo.git")

    def test_valid_url_schemes(self) -> None:
        # Just validate URL parsing — don't actually clone
        with patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"):
            with patch("threatcode.scanner.repo._clone_repo"):
                with patch(
                    "threatcode.scanner.repo.scan_filesystem",
                    return_value={
                        "target": "/tmp/test",
                        "scanners": ["vuln"],
                        "files_scanned": 0,
                        "lockfiles_found": 0,
                        "iac_files_found": 0,
                        "has_issues": False,
                    },
                ):
                    # HTTPS
                    result = scan_repository(
                        "https://github.com/user/repo.git",
                        scanners=("vuln",),
                    )
                    assert result["repository"] == "https://github.com/user/repo.git"

    def test_ssh_url_accepted(self) -> None:
        with patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"):
            with patch("threatcode.scanner.repo._clone_repo"):
                with patch(
                    "threatcode.scanner.repo.scan_filesystem",
                    return_value={
                        "target": "/tmp/test",
                        "scanners": ["vuln"],
                        "files_scanned": 0,
                        "lockfiles_found": 0,
                        "iac_files_found": 0,
                        "has_issues": False,
                    },
                ):
                    result = scan_repository(
                        "git@github.com:user/repo.git",
                        scanners=("vuln",),
                    )
                    assert result["repository"] == "git@github.com:user/repo.git"


def _repo_result(*, threats: int, failed: int) -> dict[str, Any]:
    """What scan_repository returns, cut down to what the CLI reads."""
    return {
        "target": "https://example.com/acme/infra.git",
        "repository": "https://example.com/acme/infra.git",
        "files_scanned": 3,
        "lockfiles_found": 0,
        "iac_files_found": 3,
        "misconfig": {
            "total_threats": threats,
            "iac_files_failed": failed,
            "failed_files": [
                {"source_file": f"/tmp/threatcode-repo-x/bad_{n}.yml", "error": "ParseError: x"}
                for n in range(failed)
            ],
            "findings": [],
        },
        "has_issues": threats > 0,
    }


class TestRepoExitCodes:
    """``threatcode repo`` has the exit codes of ``threatcode fs``; nothing is cloned here."""

    @pytest.mark.parametrize(
        ("threats", "failed", "flags", "expected"),
        [
            (0, 0, [], 0),
            (2, 0, [], 1),
            (0, 1, [], 3),
            (2, 1, [], 3),
            (0, 1, ["--allow-unanalyzed"], 0),
            (2, 1, ["--allow-unanalyzed"], 1),
        ],
        ids=[
            "clean",
            "findings",
            "failed_file",
            "failed_file_and_findings",
            "allowed_failed_file",
            "allowed_failed_file_and_findings",
        ],
    )
    def test_repo_exit_code(
        self,
        capsys: pytest.CaptureFixture[str],
        threats: int,
        failed: int,
        flags: list[str],
        expected: int,
    ) -> None:
        from threatcode.cli import cli

        result = _repo_result(threats=threats, failed=failed)
        code = 0
        with patch("threatcode.scanner.repo.scan_repository", return_value=result):
            try:
                cli.main(
                    args=["repo", "https://example.com/acme/infra.git", *flags],
                    prog_name="threatcode",
                    standalone_mode=False,
                )
            except SystemExit as exit_:
                code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()

        assert code == expected
        # The failed files are reported whatever the exit code
        assert json.loads(captured.out)["misconfig"]["iac_files_failed"] == failed
        assert ("could not be analyzed: bad_0.yml" in captured.err) == (failed > 0)
        assert ("the exit code is 3" in captured.err) == (expected == 3)

    @pytest.mark.parametrize(
        ("scanner", "flags", "expected"),
        [
            ("vuln", [], 3),
            ("license", [], 3),
            ("vuln", ["--allow-unanalyzed"], 0),
            ("license", ["--allow-unanalyzed"], 0),
        ],
        ids=["vuln", "license", "allowed_vuln", "allowed_license"],
    )
    def test_lockfile_that_could_not_be_analyzed_counts_like_an_iac_file(
        self,
        capsys: pytest.CaptureFixture[str],
        scanner: str,
        flags: list[str],
        expected: int,
    ) -> None:
        from threatcode.cli import cli

        result = _repo_result(threats=0, failed=0)
        result[scanner] = {
            "lockfiles_failed": 1,
            "failed_files": [
                {
                    "source_file": "/tmp/threatcode-repo-x/app/package-lock.json",
                    "error": "MalformedInputError: Invalid JSON: x",
                }
            ],
            "findings": [],
        }
        code = 0
        with patch("threatcode.scanner.repo.scan_repository", return_value=result):
            try:
                cli.main(
                    args=["repo", "https://example.com/acme/infra.git", *flags],
                    prog_name="threatcode",
                    standalone_mode=False,
                )
            except SystemExit as exit_:
                code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()

        assert code == expected
        assert (
            f"[{scanner}] 1 lockfile could not be analyzed: package-lock.json "
            "(see failed_files in the output)"
        ) in captured.err.splitlines()
        assert ("the exit code is 3" in captured.err) == (expected == 3)

    @pytest.mark.parametrize(
        ("flags", "expected"),
        [([], 3), (["--allow-unanalyzed"], 0)],
        ids=["resource_not_evaluated", "allowed_resource_not_evaluated"],
    )
    def test_resource_that_was_not_evaluated_counts_like_a_failed_file(
        self, capsys: pytest.CaptureFixture[str], flags: list[str], expected: int
    ) -> None:
        from threatcode.cli import cli

        result = _repo_result(threats=0, failed=0)
        result["misconfig"]["resources_not_evaluable"] = 1
        result["misconfig"]["not_evaluable"] = [
            {
                "address": "Queue",
                "kind": "resource",
                "reason": "properties_unreadable",
                "detail": "Properties is not a mapping",
                "scan_incomplete": True,
                "source_file": "/tmp/threatcode-repo-x/infra/stack.yml",
            },
            {
                "address": "Role",
                "kind": "role",
                "reason": "managed_policy_not_vendored",
                "detail": "",
                "scan_incomplete": False,
                "source_file": "/tmp/threatcode-repo-x/infra/stack.yml",
            },
        ]
        code = 0
        with patch("threatcode.scanner.repo.scan_repository", return_value=result):
            try:
                cli.main(
                    args=["repo", "https://example.com/acme/infra.git", *flags],
                    prog_name="threatcode",
                    standalone_mode=False,
                )
            except SystemExit as exit_:
                code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()

        assert code == expected
        # Named by its file, without the directory the repository was cloned to
        assert (
            "[misconfig] 1 resource could not be evaluated: stack.yml: Queue "
            "(properties_unreadable) (see not_evaluable in the output)"
        ) in captured.err.splitlines()
        assert ("the exit code is 3" in captured.err) == (expected == 3)

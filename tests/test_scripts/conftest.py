"""Fixtures for the tests of ``scripts/``: a stand-in ``aws`` first on PATH."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_scripts import fake_aws

needs_a_launcher = pytest.mark.skipif(
    sys.platform == "win32", reason="the stand-in aws is started through a shell launcher"
)


class FakeAws:
    """The test's handle on the stand-in: write its plan, read what it was asked."""

    def __init__(self, state: Path) -> None:
        self.state = state
        self.plan()

    def plan(self, *simulate: Any, preflight: Any = "ok") -> None:
        (self.state / "plan.json").write_text(
            json.dumps({"preflight": preflight, "simulate": list(simulate)}), encoding="utf-8"
        )
        (self.state / "simulations").unlink(missing_ok=True)

    def calls(self) -> list[dict[str, Any]]:
        log = self.state / "calls.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def operations(self) -> list[str]:
        return [" ".join(call["argv"][:2]) for call in self.calls()]

    def requests(self) -> list[dict[str, Any]]:
        """The simulator input of every simulate call, in order."""
        found = []
        for call in self.calls():
            argv = call["argv"]
            if argv[:2] == ["iam", "simulate-custom-policy"]:
                found.append(json.loads(argv[argv.index("--cli-input-json") + 1]))
        return found

    def forget(self) -> None:
        (self.state / "calls.jsonl").unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def no_real_aws(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever a test here does, the executable named ``aws`` is never the AWS CLI.

    A guard that only fails leads PATH for every test. The ``aws`` fixture puts
    the stand-in in front of it for the tests that mean to run the recorder.
    """
    guard = tmp_path_factory.mktemp("no-aws") / "aws"
    guard.write_text(
        '#!/bin/sh\necho "a test started aws without the stand-in" >&2\nexit 97\n',
        encoding="utf-8",
    )
    guard.chmod(0o755)
    monkeypatch.setenv("PATH", f"{guard.parent}{os.pathsep}{os.environ.get('PATH', '')}")


@pytest.fixture
def aws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_real_aws: None) -> FakeAws:
    """Put the stand-in first on PATH, as the executable named ``aws``."""
    bin_dir = tmp_path / "bin"
    state = tmp_path / "state"
    bin_dir.mkdir()
    state.mkdir()
    launcher = bin_dir / "aws"
    launcher.write_text(
        # The launcher says where the state is: the recorder passes almost nothing of
        # its own environment on, so a variable set here would not arrive.
        # -I -S: the stand-in needs the standard library only, and starts faster without site
        f"#!/bin/sh\nFAKE_AWS_STATE='{state}' exec \"{sys.executable}\" -I -S "
        f'"{Path(fake_aws.__file__)}" "$@"\n',
        encoding="utf-8",
    )
    launcher.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return FakeAws(state)


@pytest.fixture
def fixture_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "fixtures"
    directory.mkdir()
    return directory

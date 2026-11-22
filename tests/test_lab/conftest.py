"""Fixtures for the tests of the lab kit: stand-in tools first on PATH, never the real ones.

No test here may start the AWS CLI, Terraform or Docker. A guard that only
fails leads PATH for every test; the ``tools`` fixture puts the stand-ins of
``fake_tools`` in front of it for the tests that mean to run a lab script.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_lab import fake_tools

REPO_DIR = Path(__file__).resolve().parents[2]
LAB_DIR = REPO_DIR / "lab" / "agentcore"
TOOL_NAMES = ("aws", "terraform", "docker")
ACK_FLAG = "--i-understand-this-creates-billable-resources"
RUN_ID = "r1a"
PROFILE = "tc-lab-test"
BASE_ARGUMENTS = ("--profile", PROFILE, "--region", fake_tools.REGION, "--run-id", RUN_ID)

# The lab code is not installed: its package and the proof agent are found by path
for _path in (LAB_DIR, LAB_DIR / "agent"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

needs_a_launcher = pytest.mark.skipif(
    sys.platform == "win32", reason="the stand-in tools are started through shell launchers"
)


class Tools:
    """The test's handle on the stand-ins: set up their world, read what they were asked."""

    def __init__(self, state: Path) -> None:
        self.state = state
        self.world = fake_tools.empty_world()

    @property
    def world(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((self.state / "world.json").read_text(encoding="utf-8"))
        return loaded

    @world.setter
    def world(self, value: dict[str, Any]) -> None:
        (self.state / "world.json").write_text(json.dumps(value), encoding="utf-8")

    def change(self, **updates: Any) -> None:
        world = self.world
        world.update(updates)
        self.world = world

    def deploy(self, variant: str, run_id: str = RUN_ID) -> None:
        """Put a complete lab stack into the world, as a deploy would."""
        world = self.world
        fake_tools.add_lab(world, run_id, variant, runtimes=True)
        self.world = world

    def calls(self) -> list[dict[str, Any]]:
        log = self.state / "calls.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def operations(self) -> list[str]:
        """Every call as ``tool first-argument second-argument``, in order."""
        found = []
        for call in self.calls():
            argv = call["argv"]
            words = argv[:2] if call["tool"] == "aws" else argv[:1]
            found.append(" ".join([call["tool"], *words]))
        return found

    def forget(self) -> None:
        (self.state / "calls.jsonl").unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def no_real_tools(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever a test here does, ``aws``, ``terraform`` and ``docker`` are never the real ones."""
    guard_dir = tmp_path_factory.mktemp("no-real-tools")
    for name in TOOL_NAMES:
        guard = guard_dir / name
        guard.write_text(
            f'#!/bin/sh\necho "a test started {name} without the stand-in" >&2\nexit 97\n',
            encoding="utf-8",
        )
        guard.chmod(0o755)
    monkeypatch.setenv("PATH", f"{guard_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    # Nothing a test writes by default may land in the real home directory
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))


@pytest.fixture
def tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_real_tools: None) -> Tools:
    """Put the stand-ins first on PATH, as the executables named aws, terraform and docker."""
    bin_dir = tmp_path / "stand-in-bin"
    state = tmp_path / "stand-in-state"
    bin_dir.mkdir()
    state.mkdir()
    for name in TOOL_NAMES:
        launcher = bin_dir / name
        launcher.write_text(
            # The launcher says where the state is: the lab scripts pass almost nothing of
            # their environment on, which is one of the things under test
            "#!/bin/sh\n"
            f"FAKE_LAB_STATE='{state}' exec '{sys.executable}' "
            f"'{Path(fake_tools.__file__).resolve()}' {name} \"$@\"\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return Tools(state)


def run_script(
    script: Path | str,
    *arguments: str,
    environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a lab script as a user would, without a terminal on standard input."""
    env = dict(os.environ)
    env.update(environment or {})
    return subprocess.run(
        [str(script), *arguments],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        # No controlling terminal either: a script that opened one would hang the suite
        start_new_session=True,
    )


def out_dir(home: str | None = None) -> Path:
    return Path(home or os.environ["HOME"]) / "threatcode-lab-runs" / "agentcore"

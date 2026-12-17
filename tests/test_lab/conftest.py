"""Fixtures for the tests of the lab kit: stand-in tools first on PATH, never the real ones.

No test here may start the AWS CLI, Terraform or Docker. A guard that only
fails leads PATH for every test; the ``tools`` fixture puts the stand-ins of
``fake_tools`` in front of it for the tests that mean to run a lab script.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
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
# The end of the prompt of guard.confirm, as the terminal gets it
CONFIRMATION_PROMPT_END = b"Anything else stops here.\n> "
BASE_ARGUMENTS = ("--profile", PROFILE, "--region", fake_tools.REGION, "--run-id", RUN_ID)

# The lab code is not installed: its package and the proof agent are found by path
for _path in (LAB_DIR, LAB_DIR / "agent"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

# The three policy variables that stand for a character IAM would otherwise read as a
# wildcard or as the start of a variable. This is the test's own reading of the IAM
# documentation ("Special characters" under "IAM policy elements: Variables and tags"), not
# the scanner's evaluator, which reads ${*} as unknown and so cannot tell what it matches.
_LITERAL_VARIABLES = {"${*}": "*", "${?}": "?", "${$}": "$"}
_VARIABLE = re.compile(r"\$\{[^}]*\}")


def _component(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    position = 0
    while position < len(pattern):
        if pattern.startswith("${", position):
            end = pattern.index("}", position) + 1
            parts.append(re.escape(_LITERAL_VARIABLES[pattern[position:end]]))
            position = end
            continue
        character = pattern[position]
        parts.append(
            ".*" if character == "*" else "." if character == "?" else re.escape(character)
        )
        position += 1
    return re.compile("".join(parts), re.DOTALL)


def iam_resource_matches(pattern: str, arn: str) -> bool:
    """Whether the ``Resource`` entry ``pattern`` names ``arn``, as IAM matches a resource.

    Each of the six parts of an ARN is matched on its own and in its letter case; ``*``
    stands for any run of characters and ``?`` for one, and ``${*}``, ``${?}`` and ``${$}``
    stand for the character itself. Any other policy variable is refused: these policies
    hold none in a resource, and a test that met one would need a value for it.
    """
    for variable in _VARIABLE.findall(pattern):
        if variable not in _LITERAL_VARIABLES:
            raise ValueError(f"{pattern}: {variable} is not a literal character")
    if pattern == "*":
        return True
    wanted = pattern.split(":", 5)
    given = arn.split(":", 5)
    if len(wanted) != 6 or len(given) != 6:
        return False
    return all(_component(part).fullmatch(value) for part, value in zip(wanted, given))


runs_in_the_lab_shell = pytest.mark.skipif(
    sys.platform == "win32",
    reason="the lab is driven from bash on Linux or macOS (RUNBOOK.md); these lines run in it",
)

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
        fake_tools.write_whole(self.state / "world.json", json.dumps(value))

    def change(self, **updates: Any) -> None:
        world = self.world
        world.update(updates)
        self.world = world

    def deploy(
        self, variant: str, run_id: str = RUN_ID, *, recorded: bool = True, memory: bool = True
    ) -> None:
        """Put a complete lab stack into the world, as a deploy would, with its run record."""
        world = self.world
        fake_tools.add_lab(world, run_id, variant, runtimes=True, memory=memory)
        self.world = world
        if recorded:
            write_record(run_id=run_id, variant=variant, memory=memory)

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
    monkeypatch.setenv("USERPROFILE", str(home))  # what Path.home() reads on Windows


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


def settings_for(run_id: str = RUN_ID, region: str = fake_tools.REGION) -> Any:
    from labkit import guard

    return guard.Settings(
        profile=PROFILE, region=region, run_id=run_id, out_dir=out_dir(), acknowledged=True
    )


def write_record(
    *,
    run_id: str = RUN_ID,
    region: str = fake_tools.REGION,
    account: str = fake_tools.ACCOUNT,
    variant: str = "vulnerable",
    dialect: str = "terraform",
    state: str = "deployed",
    hours_until_expiry: int = 12,
    memory: bool = True,
) -> Any:
    """Write the run record a deploy would have written, and return it.

    A negative ``hours_until_expiry`` makes a run that is past its time.
    """
    import datetime
    from dataclasses import replace

    from labkit import guard, record

    settings = settings_for(run_id, region)
    caller = guard.Caller(account=account, arn=f"arn:aws:iam::{account}:user/x", user_id="x")
    start = record.now_utc() - datetime.timedelta(hours=max(0, -hours_until_expiry) + 1)
    planned = record.planned(
        settings, caller, None, dialect, variant, 1, clock=lambda: start, memory=memory
    )
    expires = record.stamp(record.now_utc() + datetime.timedelta(hours=hours_until_expiry))
    written = replace(planned, state=state, expires_utc=expires)
    if state == record.TORN_DOWN:
        written = replace(written, torn_down_utc=record.stamp(record.now_utc()))
    record.save(settings, written)
    return written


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
        encoding="utf-8",
        timeout=300,
        check=False,
        # No controlling terminal either: a script that opened one would hang the suite
        start_new_session=True,
    )


def run_script_at_a_terminal(
    script: Path | str,
    *arguments: str,
    typed: str,
    environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a lab script whose standard input is a terminal, and type one line into it.

    The line is typed once the confirmation's prompt has appeared on standard error: the
    prompt discards what was typed before it. A script that ends without prompting gets
    nothing typed, and a script that waits for input without printing the prompt gets nothing
    typed either, so the test ends at the deadline (300 seconds) with ``TimeoutExpired``.

    Standard output and standard error are pipes, so the test sees every byte the
    script and its child processes write, whoever wrote it.
    """
    import pty
    import termios
    import threading

    env = dict(os.environ)
    env.update(environment or {})
    controller, terminal = pty.openpty()
    # No echo: nothing is written back that somebody would have to read
    attributes = termios.tcgetattr(terminal)
    attributes[3] &= ~termios.ECHO
    termios.tcsetattr(terminal, termios.TCSANOW, attributes)

    def drain() -> None:
        # On macOS a process cannot close a terminal whose output nobody reads
        try:
            while os.read(controller, 4096):
                pass
        except OSError:
            pass

    reader = threading.Thread(target=drain, daemon=True)
    try:
        process = subprocess.Popen(
            [str(script), *arguments],
            env=env,
            stdin=terminal,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        os.close(terminal)
        terminal = -1
        reader.start()
        prompted = threading.Event()
        pieces: dict[str, list[bytes]] = {"stdout": [], "stderr": []}

        def collect(name: str, stream: Any) -> None:
            for chunk in iter(lambda: os.read(stream.fileno(), 4096), b""):
                pieces[name].append(chunk)
                if name == "stderr" and CONFIRMATION_PROMPT_END in b"".join(pieces[name]):
                    prompted.set()

        collectors = [
            threading.Thread(target=collect, args=(name, stream), daemon=True)
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))
        ]
        for collector in collectors:
            collector.start()
        deadline = time.monotonic() + 300
        while not prompted.wait(0.05):
            if process.poll() is not None or time.monotonic() > deadline:
                break
        if prompted.is_set():
            os.write(controller, (typed + "\n").encode("utf-8"))
        try:
            process.wait(timeout=max(1.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            raise
        for collector in collectors:
            collector.join(30)
        stdout, stderr = (
            b"".join(pieces[name]).decode("utf-8", "replace") for name in ("stdout", "stderr")
        )
    finally:
        if terminal >= 0:
            os.close(terminal)
        os.close(controller)
    return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)


def out_dir(home: str | None = None) -> Path:
    return Path(home or os.environ["HOME"]) / "threatcode-lab-runs" / "agentcore"

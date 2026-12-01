"""Every ThreatCode command of the runbook is one the CLI takes, and exits as the runbook says.

On the day of the live lab the user types these commands with the stacks billing, so a
command that the CLI refuses, or an exit code that the runbook gets wrong, costs money.
Each command line of a fenced block of ``RUNBOOK.md`` is parsed by the real click
commands (the files need not exist), the template scans of steps 2 and 5 are run as the
runbook writes them, and the snapshot's exit codes are those of the collector. Nothing
here calls AWS.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest
from click.testing import CliRunner

from tests.test_docs import check_command, command_tokens, extract_blocks, logical_lines
from tests.test_lab.conftest import LAB_DIR

RUNBOOK = LAB_DIR / "RUNBOOK.md"
REPOSITORY = LAB_DIR.parents[1]
# The runbook runs ThreatCode as the program of the one environment of prerequisite 10
PROGRAM = ".venv/bin/threatcode"
SHELL_LANGS = {"bash", "sh", "shell", "console"}
# The command of each step, by what it starts with after the program
EXPECTED = {
    ("scan", "lab/agentcore/cloudformation/vulnerable.yml"): 1,
    ("scan", "lab/agentcore/cloudformation/fixed.yml"): 1,
    ("scan", "~/threatcode-lab-runs/agentcore/r1a/collector/snapshot.json"): 1,
    ("scan", "~/threatcode-lab-runs/agentcore/r1a/scan-inputs/terraform-plan.vulnerable.json"): 1,
    ("agentcore", "snapshot"): 1,
}


def runbook_commands() -> list[tuple[str, list[str]]]:
    """Every ThreatCode command of a fenced shell block: where it is, and its arguments."""
    text = RUNBOOK.read_text(encoding="utf-8")
    found: list[tuple[str, list[str]]] = []
    for block in extract_blocks(text, RUNBOOK):
        if block.lang not in SHELL_LANGS:
            continue
        for offset, line in logical_lines(block.text):
            if PROGRAM not in line:
                continue
            # command_tokens finds the bare program name only
            arguments = command_tokens(line.replace(PROGRAM, "threatcode", 1))
            assert arguments is not None, line
            found.append((f"{block.where}+{offset + 1}", arguments))
    return found


def test_the_runbook_runs_each_command_the_kit_was_measured_with() -> None:
    seen: dict[tuple[str, str], int] = {}
    for _where, arguments in runbook_commands():
        key = (arguments[0], arguments[1])
        seen[key] = seen.get(key, 0) + 1
    assert seen == EXPECTED


@pytest.mark.parametrize(
    ("where", "arguments"), runbook_commands(), ids=[where for where, _ in runbook_commands()]
)
def test_every_threatcode_command_of_the_runbook_parses_against_the_real_cli(
    where: str, arguments: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(REPOSITORY)
    assert check_command(arguments, where) == []


def test_the_check_parses_and_refuses_an_option_the_cli_does_not_have() -> None:
    """The parse above can fail: an option the CLI lacks, such as the removed
    ``--allow-unanalyzed``, is a problem."""
    where, arguments = next(
        (where, arguments) for where, arguments in runbook_commands() if arguments[0] == "scan"
    )
    assert check_command([*arguments, "--allow-unanalyzed"], where)


def _scan_line(template: str) -> str:
    text = RUNBOOK.read_text(encoding="utf-8")
    (line,) = [line for line in text.splitlines() if line.startswith(f"{PROGRAM} scan {template}")]
    return line


def _stated_last_line(step: str) -> str:
    """The summary line a step of the runbook says the scan ends with."""
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text.split(f"### {step}. ", 1)[1].split("\n### ", 1)[0]
    (stated,) = re.findall(r"line just above `exit code: 0` must read `([^`]+)`", section)
    return stated


@pytest.mark.parametrize(
    ("step", "template"),
    [
        ("2", "lab/agentcore/cloudformation/vulnerable.yml"),
        ("5", "lab/agentcore/cloudformation/fixed.yml"),
    ],
)
def test_the_template_scans_exit_and_end_as_the_runbook_says(
    step: str, template: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threatcode.cli import cli

    section = RUNBOOK.read_text(encoding="utf-8").split(f"### {step}. ", 1)[1]
    assert "exits 0" in section.split("\n### ", 1)[0]
    arguments = shlex.split(_scan_line(template).split(";", 1)[0])[1:]
    output = tmp_path / "scan.json"
    arguments[arguments.index("--output") + 1] = str(output)
    monkeypatch.chdir(REPOSITORY)
    result = CliRunner().invoke(cli, arguments, env={"ANTHROPIC_API_KEY": ""})
    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines()[-1] == _stated_last_line(step)
    assert output.is_file()


def test_the_snapshot_exit_codes_are_those_of_the_collector() -> None:
    from threatcode.agentcore.collector import aws

    step = RUNBOOK.read_text(encoding="utf-8").split("### 4. ", 1)[1].split("\n### ", 1)[0]
    assert aws.EXIT_COMPLETE == 0
    assert aws.EXIT_INCOMPLETE == 2 and aws.EXIT_REFUSED == 2 and aws.EXIT_FAILED == 2
    assert "exits 0, or exits 2 and prints the path of `snapshot.json`" in step
    assert "Exit code 2 with no path printed is a failure" in step
    # No exit code the port does not give: the branch's 3 for an incomplete snapshot
    assert not re.search(r"exits? (?:0 or )?3\b", step)

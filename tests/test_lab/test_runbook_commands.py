"""Every ThreatCode command of the runbook is one the CLI takes, and exits as the runbook says.

On the day of the live lab the user types these commands with the stacks billing, so a
command that the CLI refuses, a command run from the wrong directory, a literal run id left
from an earlier run, or an exit code that the runbook gets wrong, costs money. Each command
line of a fenced block of ``RUNBOOK.md`` is parsed by the real click commands (the files need
not exist), the directory each line runs in is followed through the ``cd`` lines of the
blocks, the template scans of steps 2 and 5 are run as the runbook writes them and from the
directory the runbook reaches, and the snapshot's exit codes are those of the collector.
Nothing here calls AWS.
"""

from __future__ import annotations

import inspect
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner
from labkit import cli as lab_cli
from labkit import deploy, guard, naming, proofs, record

from tests.test_collector.test_aws import home  # noqa: F401 - a fixture, used by name
from tests.test_docs import check_command, command_tokens, extract_blocks, logical_lines
from tests.test_lab.conftest import (
    ACK_FLAG,
    BASE_ARGUMENTS,
    LAB_DIR,
    runs_in_the_lab_shell,
)

RUNBOOK = LAB_DIR / "RUNBOOK.md"
REPOSITORY = LAB_DIR.parents[1]
# The runbook runs ThreatCode as the program of the one environment of prerequisite 10
PROGRAM = ".venv/bin/threatcode"
SHELL_LANGS = {"bash", "sh", "shell", "console"}
ECHO = '; echo "exit code: $?"'
# The gate and the filter every scan writes out, so that the user's environment cannot move them
GATE = ("--fail-on", "high", "--min-severity", "info")
# The variables the block of "The commands, in order" sets, which the commands read
VARIABLES = ("RUN_ID", "PROFILE", "REGION", "RUN_DIR", "STACK")
# The command of each step, by what it starts with after the program
EXPECTED = {
    ("scan", "lab/agentcore/cloudformation/vulnerable.yml"): 1,
    ("scan", "lab/agentcore/cloudformation/fixed.yml"): 1,
    ("scan", "${RUN_DIR:?}/collector/snapshot.json"): 1,
    ("scan", "${RUN_DIR:?}/scan-inputs/terraform-plan.${STACK:?}.json"): 1,
    ("agentcore", "snapshot"): 1,
}


def runbook_lines(text: str | None = None) -> list[tuple[str, Path, str]]:
    """Every line of a fenced shell block, in document order: where it is, the directory it
    runs in, and the line. The blocks run one after the other, as the user types them, from
    the repository root where prerequisite 10 leaves the user; only the ``cd`` lines move."""
    text = RUNBOOK.read_text(encoding="utf-8") if text is None else text
    here = REPOSITORY
    found: list[tuple[str, Path, str]] = []
    for block in extract_blocks(text, RUNBOOK):
        if block.lang not in SHELL_LANGS:
            continue
        for offset, line in logical_lines(block.text):
            if not line.strip():
                continue
            if line.startswith("cd "):
                (target,) = shlex.split(line[len("cd ") :])
                target = target.replace("$(git rev-parse --show-toplevel)", str(REPOSITORY))
                assert "$" not in target, f"a cd the test cannot follow: {line}"
                here = (here / target).resolve()
                continue
            found.append((f"{block.where}+{offset + 1}", here, line))
    return found


def runbook_commands(text: str | None = None) -> list[tuple[str, list[str]]]:
    """Every ThreatCode command of a fenced shell block: where it is, and its arguments."""
    found: list[tuple[str, list[str]]] = []
    for where, _directory, line in runbook_lines(text):
        if PROGRAM not in line:
            continue
        # command_tokens finds the bare program name only
        arguments = command_tokens(line.replace(PROGRAM, "threatcode", 1))
        assert arguments is not None, line
        found.append((where, arguments))
    return found


def _variables_block() -> str:
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text.split("## The commands, in order", 1)[1].split("\n### ", 1)[0]
    (block,) = [b for b in extract_blocks(section, RUNBOOK) if b.lang in SHELL_LANGS]
    return block.text


def _reads_the_run(line: str) -> bool:
    """A line of ThreatCode, of its check, or of the listing that reads the scan's report."""
    return PROGRAM in line or ".venv/bin/pytest" in line or ".venv/bin/python" in line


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
    # From the directory the cd lines of the runbook reach, as the user runs it
    (directory,) = [d for at, d, _line in runbook_lines() if at == where]
    monkeypatch.chdir(directory)
    assert check_command(arguments, where) == []


def test_the_check_parses_and_refuses_an_option_the_cli_does_not_have() -> None:
    """The parse above can fail: an option the CLI lacks, such as the removed
    ``--allow-unanalyzed``, is a problem."""
    where, arguments = next(
        (where, arguments) for where, arguments in runbook_commands() if arguments[0] == "scan"
    )
    assert check_command([*arguments, "--allow-unanalyzed"], where)


def test_each_line_runs_in_the_directory_its_paths_are_written_for() -> None:
    """ThreatCode, its check and the listing run from the repository root, the scripts from
    ``lab/agentcore``; the directory is the one the ``cd`` lines of the blocks reach."""
    lines = runbook_lines()
    assert len([line for _w, _d, line in lines if _reads_the_run(line)]) == 7
    scripts = 0
    for where, directory, line in lines:
        if _reads_the_run(line):
            assert directory == REPOSITORY, (where, directory, line)
        elif line.startswith("for proof in"):
            assert directory == LAB_DIR, (where, directory, line)
        # A script of the kit, written relative to the directory the line runs in
        program = re.match(r"(?!\.venv/)([\w.-]+(?:/[\w.$-]+)+)(?=[\s;]|$)", line.strip())
        if program:
            script = program.group(1).replace("$proof", "runtime-invoke")
            assert (directory / script).is_file(), (where, directory, line)
            scripts += 1
    # The twelve of the steps, and the five of "Running without memory"
    assert scripts == 17, scripts


def test_the_directory_walk_notices_a_missing_cd() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    scan = f"{PROGRAM} scan lab/agentcore/cloudformation/vulnerable.yml"
    without = text.replace(f"cd ../..\n{scan}", scan, 1)
    assert without != text
    directory = next(d for _w, d, line in runbook_lines(without) if line.startswith(scan))
    assert directory == LAB_DIR


def test_each_command_that_reads_the_run_prints_its_exit_code() -> None:
    for where, _directory, line in runbook_lines():
        if PROGRAM in line or ".venv/bin/pytest" in line:
            assert line.endswith(ECHO), (where, line)
    # The scans of the run's own files, the snapshot's among them, whose exit code step 4 reads
    of_the_run = [
        line for _w, _d, line in runbook_lines() if line.startswith(f'{PROGRAM} scan "${{RUN_DIR')
    ]
    assert len(of_the_run) == 2 and all(line.endswith(ECHO) for line in of_the_run)


def test_the_run_id_profile_and_region_are_typed_once() -> None:
    """The block of variables is the one place that holds them; no command repeats one, and
    every command reads them through ``${NAME:?}``, so an unset one stops it."""
    block = _variables_block()
    values = dict(re.findall(r"^(RUN_ID|PROFILE|REGION)=(\S+)$", block, re.M))
    assert set(values) == {"RUN_ID", "PROFILE", "REGION"}
    assert 'LAB=(--profile "${PROFILE:?}" --region "${REGION:?}" --run-id "${RUN_ID:?}")' in block
    assert 'RUN_DIR="$HOME/threatcode-lab-runs/agentcore/${RUN_ID:?}"' in block
    # An interactive zsh reads a # after a value as an argument, not as a comment
    assert "#" not in block
    for where, _directory, line in runbook_lines():
        if line in block.splitlines():
            continue
        for literal in (*values.values(), "r1a", "~/threatcode-lab-runs"):
            assert literal not in line, (where, literal, line)
        for name in VARIABLES:
            assert not re.search(rf"\${name}\b|\${{{name}}}", line), (where, name, line)
        if _reads_the_run(line):
            assert "${RUN_DIR:?}" in line or "${PROFILE:?}" in line, (where, line)


@runs_in_the_lab_shell
@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not installed")
def test_a_line_that_reads_the_run_runs_nothing_while_its_variable_is_not_set(
    tmp_path: Path,
) -> None:
    """In particular the check of step 4 cannot pass by skipping, which an empty
    ``THREATCODE_LAB_RECORDING`` would make it do: the shell stops the line first."""
    lines = [(where, line) for where, _d, line in runbook_lines() if _reads_the_run(line)]
    assert any("THREATCODE_LAB_RECORDING=" in line for _where, line in lines)
    # The code a shell gives a line stopped by an unset ${NAME:?}: 1 in bash 5, 127 in bash 3.2
    stopped = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", 'echo "${TC_UNSET_PROBE:?}"'],
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        check=False,
    ).returncode
    assert stopped != 0
    for where, line in lines:
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", line],
            cwd=tmp_path,
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert done.returncode == stopped, (where, done.stdout)
        assert "exit code:" not in done.stdout, (where, done.stdout)
        assert re.search(r"(RUN_DIR|PROFILE|STACK): parameter null or not set", done.stderr), (
            where,
            done.stderr,
        )


@runs_in_the_lab_shell
@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not installed")
@pytest.mark.usefixtures("home")
def test_the_check_of_step_4_on_a_good_recording_ends_as_the_runbook_says_it_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check line of step 4, as the runbook writes it, on a recording of the lab beside
    its live snapshot: it exits 0 and its last line passes the rule the runbook states,
    although ``-k`` deselects the other tests of the file."""
    from tests.test_collector.botocore_support import require_botocore
    from tests.test_lab.test_recorder_collector import _recorded_run

    require_botocore()
    target = _recorded_run(tmp_path, monkeypatch)
    assert target.name == "collector"
    (line,) = [line for _w, _d, line in runbook_lines() if "THREATCODE_LAB_RECORDING=" in line]
    # The environment of prerequisite 10 is this interpreter's, wherever it lives
    line = line.replace(".venv/bin/pytest", f"{shlex.quote(sys.executable)} -m pytest", 1)
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in ("PYTHONPATH", "THREATCODE_LAB_RECORDING")
    }
    environment["RUN_DIR"] = str(target.parent)
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", line],
        cwd=REPOSITORY,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=600,
        check=False,
    )
    shown = [shown for shown in done.stdout.splitlines() if shown.strip()]
    assert shown[-1] == "exit code: 0", done.stdout[-2000:] + done.stderr[-1000:]
    step = RUNBOOK.read_text(encoding="utf-8").split("### 4. ", 1)[1].split("\n### ", 1)[0]
    (rule,) = re.findall(r"its last line starts with `([^`]+)`", step)
    assert shown[-2].startswith(rule) and "deselected" in shown[-2], shown[-2]


def test_every_scan_writes_out_its_gate_and_its_filter() -> None:
    scans = [arguments for _where, arguments in runbook_commands() if arguments[0] == "scan"]
    assert len(scans) == 4
    for arguments in scans:
        assert " ".join(GATE) in " ".join(arguments), arguments


def _scan_line(template: str) -> tuple[Path, str]:
    (found,) = [
        (directory, line)
        for _where, directory, line in runbook_lines()
        if line.startswith(f"{PROGRAM} scan {template}")
    ]
    return found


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
    """Run from the directory the runbook reaches, with a gate and a filter in the
    environment that would change both the exit code and the summary line if the command
    did not write out its own."""
    from threatcode.cli import cli

    section = RUNBOOK.read_text(encoding="utf-8").split(f"### {step}. ", 1)[1]
    assert "exits 0" in section.split("\n### ", 1)[0]
    directory, line = _scan_line(template)
    arguments = shlex.split(line.split(";", 1)[0])[1:]
    output = tmp_path / "scan.json"
    arguments[arguments.index("--output") + 1] = str(output)
    monkeypatch.chdir(directory)
    environment = {
        "ANTHROPIC_API_KEY": "",
        "THREATCODE_FAIL_ON": "low",
        "THREATCODE_MIN_SEVERITY": "critical",
    }
    result = CliRunner().invoke(cli, arguments, env=environment)
    assert result.exit_code == 0, result.output
    assert result.stderr.splitlines()[-1] == _stated_last_line(step)
    assert output.is_file()


def test_the_snapshot_exit_codes_are_those_of_the_collector() -> None:
    from threatcode import cli
    from threatcode.agentcore.collector import aws

    step = RUNBOOK.read_text(encoding="utf-8").split("### 4. ", 1)[1].split("\n### ", 1)[0]
    assert aws.EXIT_COMPLETE == 0
    assert aws.EXIT_INCOMPLETE == 2 and aws.EXIT_REFUSED == 2 and aws.EXIT_FAILED == 2
    assert "exits 0, or exits 2 and prints the path of `snapshot.json`" in step
    assert "Exit code 2 with no path printed is a failure" in step
    # No exit code the port does not give: the branch's 3 for an incomplete snapshot
    assert not re.search(r"exits? (?:0 or )?3\b", step)
    # The line the runbook tells a written snapshot by is the one the command prints,
    # before the path, and only once the file is written
    callback = cli.agentcore_snapshot.callback
    assert callback is not None
    snapshot = inspect.getsource(inspect.unwrap(callback))
    assert snapshot.index('state.info(f"Wrote {result.path}') < snapshot.index(
        "click.echo(str(result.path))"
    )
    assert "a line that starts with `Wrote`" in step
    assert "Exit code 2 without the `Wrote` line means it wrote nothing" in step


def test_step_4_says_which_exit_codes_of_the_snapshot_scan_pass_and_which_stop() -> None:
    step = RUNBOOK.read_text(encoding="utf-8").split("### 4. ", 1)[1].split("\n### ", 1)[0]
    assert "After a snapshot that exited 0 the scan exits 0 or 1" in step
    assert "After a snapshot that exited 2 the scan exits 2, and passes" in step
    assert "no address holds `tc_aclab_<run id>_`" in step
    assert "Anything else stops the run" in step
    assert "its last line starts with `1 passed`" in step and "`1 skipped`" in step
    # -k leaves the other tests of the file out, so a run that passes counts them as deselected
    assert "`deselected` count after it" in step


# ---------------------------------------------------------------------------
# The arguments of every lab script line, held to the lab's own parser
# ---------------------------------------------------------------------------

LAB_SCRIPT = re.compile(r"(?:lab/agentcore/)?(?:bin|proofs)/([\w$-]+)\.sh$")
LOOP = re.compile(r"for proof in ([\w -]+); do$")


def lab_script_lines(text: str | None = None) -> list[tuple[str, str, list[str]]]:
    """Every line of the runbook that starts a lab script, with the loop variable expanded:
    where it is, the command the script starts, and the arguments after the script's name,
    as the shell passes them (``"${LAB[@]}"`` and ``$ACK`` filled in, the rest as written)."""
    found: list[tuple[str, str, list[str]]] = []
    names: list[str] = []
    for where, _directory, shown in runbook_lines(text):
        line = shown.strip()
        loop = LOOP.fullmatch(line)
        if loop:
            names = loop.group(1).split()
            continue
        if line == "done":
            names = []
            continue
        if not re.match(r"(?:lab/agentcore/)?(?:bin|proofs)/", line):
            continue
        tokens = shlex.split(line.split(";", 1)[0])
        script = LAB_SCRIPT.fullmatch(tokens[0])
        assert script is not None, (where, line)
        arguments: list[str] = []
        for token in tokens[1:]:
            if token == "${LAB[@]}":
                arguments.extend(BASE_ARGUMENTS)
            elif token == "$ACK":
                arguments.append(ACK_FLAG)
            else:
                arguments.append(token)
        for name in names if "$proof" in script.group(1) else [None]:
            command = script.group(1).replace("$proof", name or "")
            assert "$" not in command + " ".join(arguments), (where, line)
            found.append((where, command, arguments))
    return found


def check_lab_command(command: str, arguments: list[str]) -> None:
    """Parse one script line with the parser the script itself uses, and check the values the
    script checks after parsing. Nothing runs: the parser only reads the words."""
    assert command in lab_cli.COMMANDS, command
    parsed = lab_cli.build_parser(command).parse_args(arguments)
    if command == "overdue":
        return
    assert (parsed.profile, parsed.region, parsed.run_id) == (
        BASE_ARGUMENTS[1],
        BASE_ARGUMENTS[3],
        BASE_ARGUMENTS[5],
    )
    assert parsed.mutating == (command in lab_cli.MUTATING_COMMANDS)
    assert getattr(parsed, guard.ACK_DEST, False) == parsed.mutating
    if hasattr(parsed, "stack"):
        deploy.check_variant(parsed.stack)
    if hasattr(parsed, "expires_in_hours"):
        record.expiry_hours(parsed.expires_in_hours)
    if hasattr(parsed, "entry"):
        assert parsed.entry in (*naming.AGENTS, "both")


def test_every_lab_script_line_of_the_runbook_parses_with_the_labs_own_parser() -> None:
    lines = lab_script_lines()
    for where, command, arguments in lines:
        try:
            check_lab_command(command, arguments)
        except (guard.Refusal, AssertionError) as exc:
            raise AssertionError(f"{where}: {command} {arguments}: {exc}") from exc
    # The seven proofs of each loop are parsed, not the loop line once
    seen = [command for _where, command, _arguments in lines]
    assert seen.count("prove-memory-read") == 2 and seen.count("prove-pass-role-create") == 3
    assert set(seen) >= {f"prove-{name}" for name in proofs.PROOF_NAMES}
    # The flag of the run without memory is in the two deploys of its section, and nowhere else
    flagged = [c for _w, c, a in lines if record.WITHOUT_MEMORY_FLAG in a]
    assert flagged == ["deploy-cloudformation"] * 2
    # Fourteen lines of scripts, and the loops: seven proofs twice and the five of a run without
    assert len(lines) == 14 + 7 + 7 + 5, len(lines)


def _mutated(old: str, new: str, *, count: int = 1) -> str:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert text.count(old) >= count, old
    return text.replace(old, new)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("--stack vulnerable --without-memory", "--stack vulnerable --withoutmemory"),
        ("--stack fixed --without-memory", "--stack fixed --without-memry"),
        ("--stack fixed $ACK", "--stack fixd $ACK"),
        ("--stack vulnerable --expires-in-hours 8", "--stack vulnerable --expires-in-hours eight"),
        ("--stack vulnerable $ACK\ndone", "--stack $ACK\ndone"),
        ("--stack fixed $ACK\ndone", "--stack-fixed $ACK\ndone"),
        ('bin/panic-teardown.sh "${LAB[@]}" $ACK', 'bin/panic-teardown.sh "${LAB[@]}"'),
        ("--without-memory --expires-in-hours 8", "--without-memory --expires-in-hours 80"),
    ],
)
def test_a_changed_argument_of_a_lab_script_line_fails_the_parse(old: str, new: str) -> None:
    changed = lab_script_lines(_mutated(old, new))
    with pytest.raises((guard.Refusal, AssertionError)):
        for where, command, arguments in changed:
            check_lab_command(command, arguments)

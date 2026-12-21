"""Nothing that names the account or the caller reaches the terminal, whoever wrote it.

The scripts are run as a user runs them, through the wrappers in ``bin/`` and
``proofs/``, with stand-ins that are as talkative as the real tools: ``docker``
and ``terraform`` print lines with the account id, the caller and more on
standard output and on standard error, and a call that is made to fail fails
with the text of a real authorization error. A deploy is run at a pseudo
terminal, so that it gets past its typed confirmation and the steps after it
are seen too.

What the tests look for is every byte of standard output and standard error of
the script, which includes what its child processes write: nothing of a child
may pass through as it is.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from labkit import cli, guard, runner, scrub, terminal

from tests.test_lab import fake_tools
from tests.test_lab.conftest import (
    ACK_FLAG,
    BASE_ARGUMENTS,
    LAB_DIR,
    RUN_ID,
    Tools,
    needs_a_launcher,
    out_dir,
    run_script,
    run_script_at_a_terminal,
)

pytestmark = needs_a_launcher

BIN = LAB_DIR / "bin"
PROOFS = LAB_DIR / "proofs"
WITHHELD = scrub.WITHHELD
CHILD_LINE = re.compile(r"^    \| (.*)$", re.MULTILINE)


def _shown(done: object) -> str:
    return done.stdout + done.stderr  # type: ignore[attr-defined]


def _assert_names_nobody(text: str) -> None:
    for planted in fake_tools.PLANTED:
        assert planted not in text, planted
    assert fake_tools.CALLER_ARN not in text
    # No twelve digits in a row anywhere, glued to other text or not
    for digits in re.findall(r"[0-9]{12,}", text):
        assert digits in scrub.DOCUMENTATION_ACCOUNTS, digits


def _own_lines(text: str) -> str:
    """What the script itself said: everything but the lines it relays from a child."""
    return CHILD_LINE.sub("", text)


@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_a_deploy_shows_what_the_tools_print_and_names_nobody(dialect: str, tools: Tools) -> None:
    done = run_script_at_a_terminal(
        BIN / f"deploy-{dialect}.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed=RUN_ID,
    )
    assert done.returncode == 0, _shown(done)
    text = _shown(done)
    _assert_names_nobody(text)
    # The stand-ins did write the account and the caller: this is not a quiet run
    relayed = CHILD_LINE.findall(done.stdout)
    assert len(relayed) >= 10, done.stdout
    assert any("naming to <account>.dkr.ecr.us-west-2.amazonaws.com/" in line for line in relayed)
    assert any(line.endswith(": Pushed") and WITHHELD in line for line in relayed)
    assert any(re.search(r"digest: sha256:[0-9a-f]{64} size: 1234", line) for line in relayed)
    if dialect == "terraform":
        assert any("Plan: 20 to add, 0 to change, 0 to destroy." in line for line in relayed)
        assert any('"aws:SourceAccount" = "<account>"' in line for line in relayed)
        assert any("# aws_iam_role.shared will be created" in line for line in relayed)
        # The plan is shown before the question, the apply after it
        question = done.stdout.index("Files of this run are kept in")
        assert done.stdout.index("Plan: 20 to add") < question
        assert question < done.stdout.index("Apply complete!")
    # What the script says itself is never withheld: its words are its own
    assert WITHHELD not in _own_lines(done.stdout), _own_lines(done.stdout)
    assert "account ending in 9999" in done.stdout
    assert "~/threatcode-lab-runs/agentcore/r1a" in done.stdout
    assert len(tools.world["runtimes"]) == 2


def test_a_child_writes_nothing_to_the_terminal_itself(tools: Tools) -> None:
    """Every line of docker comes back through the script, marked as relayed."""
    done = run_script_at_a_terminal(
        BIN / "deploy-cloudformation.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed=RUN_ID,
    )
    assert done.returncode == 0, _shown(done)
    for line in done.stdout.splitlines():
        if "naming to" in line or "Pushed" in line or "exporting to image" in line:
            assert line.startswith("    | "), line
    # BuildKit writes to standard error; nothing of it arrived there
    assert "exporting" not in done.stderr and "naming" not in done.stderr


FAILURES = [
    # script, extra arguments, the call that fails, what must still be told, the exit code:
    # 3 where the lab's resources were found and remain, 1 where the script failed
    ("bin/inventory.sh", (), "iam list-roles", "AccessDenied", guard.EXIT_REMAINS),
    (
        "bin/record-collector.sh",
        (),
        "iam get-account-authorization-details",
        "AccessDenied",
        guard.EXIT_FAILED,
    ),
    (
        "bin/panic-teardown.sh",
        (ACK_FLAG,),
        "logs delete-log-group",
        "AccessDenied",
        guard.EXIT_REMAINS,
    ),
    (
        "bin/teardown-cloudformation.sh",
        (ACK_FLAG,),
        "cloudformation delete-stack",
        "AccessDenied",
        guard.EXIT_REMAINS,
    ),
    (
        "bin/teardown-terraform.sh",
        (ACK_FLAG,),
        "terraform destroy",
        "terraform destroy failed",
        guard.EXIT_REMAINS,
    ),
    (
        "proofs/prove-runtime-invoke.sh",
        ("--stack", "vulnerable", ACK_FLAG),
        "bedrock-agentcore-control list-agent-runtimes",
        "The proof cannot run",
        guard.EXIT_FAILED,
    ),
    (
        "proofs/prove-memory-read.sh",
        ("--stack", "vulnerable", ACK_FLAG),
        "sts get-caller-identity",
        "FAILED",
        guard.EXIT_FAILED,
    ),
]


@pytest.mark.parametrize(
    ("script", "extra", "failing", "told", "code"), FAILURES, ids=[row[2] for row in FAILURES]
)
def test_a_failed_call_is_reported_without_naming_anyone(
    script: str, extra: tuple[str, ...], failing: str, told: str, code: int, tools: Tools
) -> None:
    tools.deploy("vulnerable")
    world = tools.world
    world["stacks"].append(
        {
            "StackName": f"tc-aclab-{RUN_ID}",
            "StackId": "arn:stack",
            "StackStatus": "CREATE_COMPLETE",
            "Tags": fake_tools.tag_list(fake_tools.lab_tags(RUN_ID)),
        }
    )
    tools.world = world
    if script.endswith("teardown-terraform.sh"):
        work = out_dir() / RUN_ID / "terraform"
        work.mkdir(parents=True)
        for source in (LAB_DIR / "terraform" / "vulnerable").glob("*.tf"):
            (work / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        (work / "terraform.tfstate").write_text("{}", encoding="utf-8")
    tools.change(fail={failing: "AccessDenied"})
    done = run_script(LAB_DIR / script, *BASE_ARGUMENTS, *extra)
    text = _shown(done)
    assert done.returncode == code, text
    assert told in text, text
    _assert_names_nobody(text)
    # The stand-in did fail, with the caller in its error text
    assert any(call.get("failed") == "AccessDenied" for call in tools.calls()) or "terraform" in (
        failing
    )


@pytest.mark.parametrize(
    ("dialect", "failing", "told"),
    [
        ("cloudformation", "cloudformation deploy", "DEPLOY FAILED"),
        ("cloudformation", "docker push", "DEPLOY FAILED"),
        ("cloudformation", "docker build", "DEPLOY FAILED"),
        ("cloudformation", "secretsmanager put-secret-value", "DEPLOY FAILED"),
        ("terraform", "terraform apply", "DEPLOY FAILED"),
        ("terraform", "terraform plan", "STOPPED before anything was changed"),
    ],
)
def test_a_deploy_that_fails_names_nobody(
    dialect: str, failing: str, told: str, tools: Tools
) -> None:
    tools.change(fail={failing: "AccessDenied"})
    done = run_script_at_a_terminal(
        BIN / f"deploy-{dialect}.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed=RUN_ID,
    )
    text = _shown(done)
    assert done.returncode == 1, text
    assert told in text
    _assert_names_nobody(text)
    if failing.startswith(("cloudformation", "secretsmanager")):
        # What kind of error it was is still told, and what it was about
        assert "AccessDenied" in text
        assert "is not authorized to perform: example:" in text
    if failing.startswith(("docker", "terraform")):
        # The error text of the tool is relayed, scrubbed, like every other line of it
        relayed = CHILD_LINE.findall(text)
        assert any("is not authorized to perform:" in line for line in relayed), text
        assert any("<account>" in line for line in relayed)


def test_the_text_of_a_failed_call_is_never_shown_as_it_arrived() -> None:
    message = fake_tools.denial(
        "iam:CreateRole", f"arn:aws:iam::{fake_tools.ACCOUNT}:role/tc_aclab_r1a_shared_role"
    )
    error = runner.CommandFailedError("aws", "iam create-role", 254, "AccessDenied", message)
    shown = str(error)
    _assert_names_nobody(shown)
    assert shown.startswith("aws iam create-role failed (exit 254): AccessDenied: User: ")
    assert "is not authorized to perform: iam:CreateRole on resource:" in shown
    assert "arn:aws:iam::<account>:role/tc_aclab_r1a_shared_role" in shown
    # Not in its repr either, which a log or a traceback would show
    _assert_names_nobody(repr(error))
    # The message is kept, unshown, to tell what kind of error this is
    assert error.message == message
    missing = runner.CommandFailedError(
        "aws", "cloudformation describe-stacks", 254, "ValidationError", "Stack x does not exist"
    )
    assert missing.not_found
    # A code that does not look like one is not repeated
    odd = runner.CommandFailedError("aws", "x y", 1, f"Code{fake_tools.ACCOUNT}", "text")
    assert fake_tools.ACCOUNT not in str(odd) and "withheld" in str(odd)


def test_a_long_message_is_scrubbed_before_it_is_cut() -> None:
    """Cut first, and an account id at the cut would lose a digit and pass as a number."""
    filler = "word " * 119  # the account id then straddles the place where the text is cut
    for shift in range(13):
        message = filler + "x" * shift + " " + fake_tools.FOREIGN_ACCOUNT + " and more words"
        shown = str(runner.CommandFailedError("aws", "x y", 1, "AccessDenied", message))
        assert not re.search(r"[0-9]{6,}", shown), (shift, shown[-60:])
        assert shown.endswith("[cut]")


def test_a_very_long_message_is_cut_at_a_space_before_it_is_scrubbed() -> None:
    """The cut before the scrubber drops the word it falls in, as the cut after it does."""
    cap = 8 * 600
    for shift in range(13):
        filler = "w" * (cap - 12 + shift - 1) + " "
        message = filler + fake_tools.FOREIGN_ACCOUNT + " and more words"
        assert len(message) > cap
        shown = runner.shown_text(message)
        assert not re.search(r"[0-9]{6,}", shown), (shift, shown[-60:])
        assert shown.endswith("[cut]")
    # A run without a space longer than the cap shows nothing of it
    assert runner.shown_text("x" * (cap + 1)) == "[cut]"
    assert len(runner.shown_text("x" * cap)) <= 600 + len(" [cut]")


def test_every_control_character_and_line_break_is_one_space() -> None:
    assert runner.one_line("a\nb\r\nc\x00d\x1b[2Je\u2028f\u2029g\x85h\x7fi\t  j") == (
        "a b c d [2Je f g h i j"
    )
    assert runner.shown_text(" \n ") == ""


def test_an_error_nobody_foresaw_is_scrubbed_too(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Python's own traceback would print the text of the error as it is."""

    def explode(command: str, argv: object) -> int:
        raise KeyError(f"{fake_tools.CALLER_ARN} with key {fake_tools.NOISE_KEY_ID}")

    monkeypatch.setattr(cli, "_run", explode)
    code = cli.main(["panic-teardown", *BASE_ARGUMENTS, ACK_FLAG])
    captured = capsys.readouterr()
    assert code == 1
    assert "an error the script did not foresee, KeyError at test_terminal_output.py line" in (
        captured.err
    )
    assert "bin/panic-teardown.sh" in captured.err
    _assert_names_nobody(captured.out + captured.err)
    assert "Traceback" not in captured.err


def test_a_refusal_that_repeats_what_was_typed_is_scrubbed_too(tools: Tools) -> None:
    done = run_script(
        BIN / "inventory.sh",
        *BASE_ARGUMENTS,
        "--out-dir",
        f"relative/{fake_tools.ACCOUNT}/{fake_tools.NOISE_HEX}",
    )
    assert done.returncode == 2
    assert "REFUSED" in done.stderr and "--out-dir must be an absolute path" in done.stderr
    _assert_names_nobody(_shown(done))
    done = run_script(BIN / "inventory.sh", *BASE_ARGUMENTS, f"--{fake_tools.NOISE_HEX}")
    assert done.returncode == 2 and "REFUSED" in done.stderr
    _assert_names_nobody(_shown(done))


def test_the_help_text_takes_the_same_way(tools: Tools) -> None:
    done = run_script(BIN / "deploy-cloudformation.sh", "--help")
    assert done.returncode == 0
    assert "usage: deploy-cloudformation" in done.stdout
    assert guard.ACK_FLAG in done.stdout
    assert WITHHELD not in done.stdout, done.stdout
    assert tools.calls() == []


def test_the_terminal_withholds_a_line_it_cannot_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    """If a rule of the scrubber fails, the line is not shown at all."""
    sink = terminal.Terminal()
    sink.know(fake_tools.ACCOUNT, (fake_tools.CALLER_ROLE,))
    monkeypatch.setattr(scrub.Scrubber, "text", lambda self, value: value)
    shown = sink.line(f"the account is {fake_tools.ACCOUNT}, the role {fake_tools.CALLER_ROLE}")
    assert shown.startswith("[a line was withheld: it still held ")
    _assert_names_nobody(shown)

    def broken(self: scrub.Scrubber, value: str) -> str:
        raise RuntimeError(value)

    monkeypatch.setattr(scrub.Scrubber, "text", broken)
    shown = sink.line(f"the account is {fake_tools.ACCOUNT}")
    assert shown == "[a line was withheld: the scrubber failed on it (RuntimeError)]"


def test_what_a_whole_run_shows_and_keeps_names_nobody(tools: Tools) -> None:
    """Deploy, prove, record, inventory, tear down: every byte shown and every file kept."""
    shown = []
    done = run_script_at_a_terminal(
        BIN / "deploy-terraform.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed=RUN_ID,
    )
    assert done.returncode == 0, _shown(done)
    shown.append(_shown(done))
    for script, extra in (
        (PROOFS / "prove-pass-role-create.sh", ("--stack", "vulnerable", ACK_FLAG)),
        (PROOFS / "prove-runtime-command.sh", ("--stack", "vulnerable", ACK_FLAG)),
        (BIN / "record-collector.sh", ()),
        (BIN / "inventory.sh", ()),
        (BIN / "teardown-terraform.sh", (ACK_FLAG,)),
    ):
        done = run_script(script, *BASE_ARGUMENTS, *extra)
        # The inventory finds the stack, which is still deployed
        expected = guard.EXIT_REMAINS if script.name == "inventory.sh" else guard.EXIT_OK
        assert done.returncode == expected, _shown(done)
        shown.append(_shown(done))
    text = "\n".join(shown)
    _assert_names_nobody(text)
    assert WITHHELD not in _own_lines(text), _own_lines(text)
    kept = [
        path
        for path in (out_dir() / RUN_ID).rglob("*")
        if path.is_file() and "terraform" not in path.relative_to(out_dir() / RUN_ID).parts[:1]
    ]
    # The run record, a scan input, the transcripts, and the recording in two files
    names = {path.relative_to(out_dir() / RUN_ID).as_posix() for path in kept}
    assert {"collector/account.json", "collector/index.json", "run.json"} <= names
    assert len([name for name in names if name.startswith("transcripts/")]) >= 2
    for path in kept:
        _assert_names_nobody(path.read_text(encoding="utf-8"))
        if path.suffix == ".json":
            json.loads(path.read_text(encoding="utf-8"))


def test_the_working_copy_of_terraform_is_the_one_place_that_is_not_scrubbed(tools: Tools) -> None:
    """Terraform keeps its own state there; the runbook says so and says not to share it."""
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    assert "not scrubbed; do not share it" in runbook
    assert Path(guard.DEFAULT_OUT_DIR).name == "agentcore"


def test_a_line_of_a_child_is_scrubbed_before_it_is_handed_on(tools: Tools) -> None:
    """Twice over: where the line enters the script, and again where it reaches the terminal.

    Here the second pass is taken away: the lines go to a list, as they would to any other
    sink somebody writes later.
    """
    lines: list[str] = []
    reference = f"{fake_tools.ACCOUNT}.dkr.ecr.us-west-2.amazonaws.com/tc_aclab_r1a_agent_a:v1"
    runner.run_tool("docker", ["push", reference], show=lines.append)
    assert lines == [
        "    | The push refers to repository "
        "[<account>.dkr.ecr.us-west-2.amazonaws.com/tc_aclab_r1a_agent_a]",
        f"    | {WITHHELD}: Pushed",
        lines[2],
    ]
    assert re.fullmatch(r"    \| v1: digest: sha256:[0-9a-f]{64} size: 1234", lines[2])
    lines.clear()
    tools.change(fail={"docker push": "AccessDenied"})
    with pytest.raises(runner.CommandFailedError) as caught:
        runner.run_tool("docker", ["push", reference], show=lines.append)
    assert len(lines) == 2
    assert any("is not authorized to perform: ecr:PutImage" in line for line in lines)
    _assert_names_nobody("\n".join(lines) + str(caught.value))
    # Captured output is the caller's to scrub, and nothing of it is shown
    lines.clear()
    assert runner.run_tool("docker", ["login", "x"], capture=True, show=lines.append) == (
        "Login Succeeded\n"
    )
    assert lines == []

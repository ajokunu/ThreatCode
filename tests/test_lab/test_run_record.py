"""Every run is pinned to the account and the Region it was deployed to, and has an expiry.

IAM roles are global and everything else of the lab lives in one Region. A
teardown or an inventory started with another ``--region`` therefore sees the
roles and nothing else, and before the run record existed it ended in "Nothing
of this run remains" while the secrets, the repositories, the runtimes and the
memories still stood where they were deployed.

The stand-in account of these tests has Regions the same way: a call for
another Region sees the roles, and none of the rest.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from labkit import guard, record

from tests.test_lab import fake_tools
from tests.test_lab.conftest import (
    ACK_FLAG,
    LAB_DIR,
    PROFILE,
    RUN_ID,
    Tools,
    needs_a_launcher,
    out_dir,
    run_script,
    run_script_at_a_terminal,
    settings_for,
    write_record,
)

pytestmark = needs_a_launcher

BIN = LAB_DIR / "bin"
PROOFS = LAB_DIR / "proofs"
HOME_REGION = fake_tools.REGION
OTHER_REGION = "eu-central-1"
NO_RECORD = "--no-run-record"
NOT_EMPTY = "--i-accept-that-this-account-holds-other-resources"


def _arguments(region: str = HOME_REGION, run_id: str = RUN_ID) -> tuple[str, ...]:
    return ("--profile", PROFILE, "--region", region, "--run-id", run_id)


def _regional(tools: Tools) -> dict[str, int]:
    world = tools.world
    return {name: len(world[name]) for name in fake_tools.REGIONAL if world[name]}


def _state(run_id: str = RUN_ID) -> str:
    found = record.load(settings_for(run_id))
    assert found is not None
    return str(found.state)


SCRIPTS_FOR_A_RUN = [
    ("bin/inventory.sh", ()),
    ("bin/record-collector.sh", ()),
    ("bin/teardown-cloudformation.sh", (ACK_FLAG,)),
    ("bin/teardown-terraform.sh", (ACK_FLAG,)),
    ("bin/panic-teardown.sh", (ACK_FLAG,)),
    ("proofs/prove-memory-read.sh", ("--stack", "vulnerable", ACK_FLAG)),
    ("bin/deploy-cloudformation.sh", ("--stack", "fixed", ACK_FLAG)),
    ("bin/deploy-terraform.sh", ("--stack", "fixed", ACK_FLAG)),
]


@pytest.mark.parametrize(
    ("script", "extra"), SCRIPTS_FOR_A_RUN, ids=[row[0] for row in SCRIPTS_FOR_A_RUN]
)
def test_a_command_for_another_region_than_the_recorded_one_is_refused(
    script: str, extra: tuple[str, ...], tools: Tools
) -> None:
    tools.deploy("vulnerable")
    before = tools.world
    done = run_script(LAB_DIR / script, *_arguments(OTHER_REGION), *extra)
    assert done.returncode == 2, done.stdout + done.stderr
    assert f"run {RUN_ID} is recorded in Region {HOME_REGION}" in done.stderr
    assert f"--region {HOME_REGION}" in done.stderr
    assert "Nothing was done" in done.stderr
    # It asked who the caller is, and nothing else: no listing, no delete
    assert set(tools.operations()) == {"aws sts get-caller-identity"}
    assert tools.world == before
    assert "remains" not in done.stdout


@pytest.mark.parametrize(
    ("script", "extra"), SCRIPTS_FOR_A_RUN, ids=[row[0] for row in SCRIPTS_FOR_A_RUN]
)
def test_a_command_for_another_account_than_the_recorded_one_is_refused(
    script: str, extra: tuple[str, ...], tools: Tools
) -> None:
    """The same run id, the same Region, another profile: not the account of the run."""
    tools.deploy("vulnerable", recorded=False)
    write_record(account=fake_tools.FOREIGN_ACCOUNT)
    before = tools.world
    done = run_script(LAB_DIR / script, *_arguments(), *extra)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "was deployed to another account" in done.stderr
    assert set(tools.operations()) == {"aws sts get-caller-identity"}
    assert tools.world == before
    for account in (fake_tools.ACCOUNT, fake_tools.FOREIGN_ACCOUNT):
        assert account not in done.stdout + done.stderr


def test_the_wrong_region_no_longer_ends_in_nothing_remains(tools: Tools) -> None:
    """The reviewer's sequence, step by step, with the record in place."""
    tools.deploy("vulnerable")
    wrong = _arguments(OTHER_REGION)
    # 1. the teardown in the wrong Region used to exit 3 and list the roles only
    done = run_script(BIN / "teardown-cloudformation.sh", *wrong, ACK_FLAG)
    assert done.returncode == 2, done.stdout
    # 2. the panic teardown it advised used to delete the roles and report a clean run
    done = run_script(BIN / "panic-teardown.sh", *wrong, ACK_FLAG)
    assert done.returncode == 2, done.stdout
    assert "Nothing of this run remains" not in done.stdout
    # 3. and the inventory used to agree
    assert run_script(BIN / "inventory.sh", *wrong).returncode == 2
    # Nothing was touched: the roles, the two secrets, the repositories, runtimes and memories
    world = tools.world
    assert len(world["roles"]) == 3 and len(world["secrets"]) == 2
    assert len(world["repositories"]) == 2 and len(world["runtimes"]) == 2
    assert len(world["memories"]) == 2 and _state() == "deployed"
    # In the Region of the record the same commands do their work
    done = run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Nothing of this run remains" in done.stdout
    assert _regional(tools) == {} and tools.world["roles"] == []


def test_without_a_record_a_teardown_needs_a_flag_and_never_reports_a_clean_run(
    tools: Tools,
) -> None:
    """The record is lost, and the operator names the wrong Region."""
    tools.deploy("vulnerable", recorded=False)
    wrong = _arguments(OTHER_REGION)
    for script in ("teardown-cloudformation.sh", "teardown-terraform.sh", "panic-teardown.sh"):
        done = run_script(BIN / script, *wrong, ACK_FLAG)
        assert done.returncode == 2, done.stdout
        assert "there is no run record" in done.stderr and NO_RECORD in done.stderr
        assert set(tools.operations()) == {"aws sts get-caller-identity"}
    # The inventory may look, and sees the roles, which are global
    listed = run_script(BIN / "inventory.sh", *wrong)
    assert listed.returncode == 3
    assert f"tc_aclab_{RUN_ID}_shared_role" in listed.stdout
    assert f"tc_aclab_{RUN_ID}_interpreter_secret" not in listed.stdout
    # With the flag the panic teardown acts in the Region it was given: the roles go
    done = run_script(BIN / "panic-teardown.sh", *wrong, ACK_FLAG, NO_RECORD)
    assert done.returncode == 5, done.stdout + done.stderr
    assert tools.world["roles"] == []
    assert "Nothing of this run remains" not in done.stdout
    assert "does NOT confirm that the run is gone" in done.stdout
    assert f"No resource of run {RUN_ID} was found in Region {OTHER_REGION}" in done.stdout
    # ... and what bills is still where it was deployed, and no command called the run clean
    assert _regional(tools) == {
        "runtimes": 2,
        "memories": 2,
        "interpreters": 1,
        "repositories": 2,
        "secrets": 2,
        "log_groups": 2,
    }
    listed = run_script(BIN / "inventory.sh", *wrong)
    assert listed.returncode == 5
    assert "It does not confirm that the run is not deployed elsewhere" in listed.stdout
    # In the right Region, with the flag, the rest goes; the answer stays "not confirmed"
    done = run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG, NO_RECORD)
    assert done.returncode == 5, done.stdout + done.stderr
    assert _regional(tools) == {}
    assert not (out_dir() / RUN_ID / "run.json").exists()


def test_the_flag_for_a_lost_record_is_refused_when_there_is_a_record(tools: Tools) -> None:
    tools.deploy("vulnerable")
    before = tools.world
    done = run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG, NO_RECORD)
    assert done.returncode == 2
    assert "has a run record" in done.stderr and "Leave the flag out" in done.stderr
    assert tools.world == before
    # Not a way around the Region either
    done = run_script(BIN / "panic-teardown.sh", *_arguments(OTHER_REGION), ACK_FLAG, NO_RECORD)
    assert done.returncode == 2
    assert f"recorded in Region {HOME_REGION}" in done.stderr
    assert tools.world == before


def test_a_record_that_cannot_be_read_stops_everything_but_a_flagged_teardown(
    tools: Tools,
) -> None:
    tools.deploy("vulnerable")
    path = out_dir() / RUN_ID / "run.json"
    for broken in (
        "not json",
        "{}",
        json.dumps({**json.loads(path.read_text(encoding="utf-8")), "region": "x"}),
    ):
        path.write_text(broken, encoding="utf-8")
        for script, extra in SCRIPTS_FOR_A_RUN:
            done = run_script(LAB_DIR / script, *_arguments(), *extra)
            assert done.returncode == 2, (script, done.stdout)
            assert "cannot be read" in done.stderr, script
        assert len(tools.world["roles"]) == 3
    done = run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG, NO_RECORD)
    assert done.returncode == 5, done.stdout + done.stderr
    assert tools.world["roles"] == [] and _regional(tools) == {}


def test_proofs_and_the_recording_need_a_deployed_recorded_run(tools: Tools) -> None:
    tools.deploy("vulnerable", recorded=False)
    for script, extra in (
        ("proofs/prove-runtime-invoke.sh", ("--stack", "vulnerable", ACK_FLAG)),
        ("bin/record-collector.sh", ()),
    ):
        done = run_script(LAB_DIR / script, *_arguments(), *extra)
        assert done.returncode == 2, done.stdout
        assert "there is no run record" in done.stderr
        write_record(state=record.TORN_DOWN)
        done = run_script(LAB_DIR / script, *_arguments(), *extra)
        assert done.returncode == 2, done.stdout
        assert "was torn down at" in done.stderr
        (out_dir() / RUN_ID / "run.json").unlink()
    assert "aws bedrock-agentcore invoke-agent-runtime" not in tools.operations()


# ---------------------------------------------------------------------------
# What the record holds, and when it is written
# ---------------------------------------------------------------------------


def _deploy(dialect: str, variant: str = "vulnerable", *extra: str, typed: str = RUN_ID) -> Any:
    return run_script_at_a_terminal(
        BIN / f"deploy-{dialect}.sh",
        *_arguments(),
        "--stack",
        variant,
        ACK_FLAG,
        *extra,
        typed=typed,
    )


@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_a_deploy_writes_the_record_and_it_holds_no_account_id(dialect: str, tools: Tools) -> None:
    done = _deploy(dialect)
    assert done.returncode == 0, done.stdout + done.stderr
    path = out_dir() / RUN_ID / "run.json"
    text = path.read_text(encoding="utf-8")
    assert path.stat().st_mode & 0o777 == 0o600
    assert (out_dir() / RUN_ID).stat().st_mode & 0o777 == 0o700
    # Not the account id, not a part of it, not the caller
    for planted in (*fake_tools.IDENTIFYING, fake_tools.ACCOUNT[-4:], PROFILE):
        assert planted not in text, planted
    # No run of digits that a person or a scanner could take for an account id, anywhere
    assert not re.search(r"[0-9]{9,}", text)
    loaded = json.loads(text)
    assert re.fullmatch(r"[a-p]{32}", loaded["account"]["salt"])
    assert re.fullmatch(r"[a-p]{64}", loaded["account"]["digest"])
    assert set(loaded) == {
        "format",
        "lab",
        "run_id",
        "region",
        "account",
        "dialect",
        "variant",
        "created_utc",
        "expires_utc",
        "state",
        "torn_down_utc",
        "memory",
    }
    assert loaded["memory"] is True
    assert set(loaded["account"]) == {"algorithm", "rounds", "salt", "digest"}
    assert loaded["account"]["algorithm"] == "pbkdf2-hmac-sha256"
    assert loaded["account"]["rounds"] >= 600_000
    assert (loaded["run_id"], loaded["region"]) == (RUN_ID, HOME_REGION)
    assert (loaded["dialect"], loaded["variant"], loaded["state"]) == (
        dialect,
        "vulnerable",
        "deployed",
    )
    found = record.load(settings_for())
    assert found is not None
    assert found.is_account(fake_tools.ACCOUNT)
    assert not found.is_account(fake_tools.FOREIGN_ACCOUNT)
    # Twelve hours unless told otherwise, and the same time on the resources
    created, expires = record.moment_of(found.created_utc), record.moment_of(found.expires_utc)
    assert (expires - created).total_seconds() == 12 * 3600
    assert f"is to be torn down by {found.expires_utc}" in done.stdout
    world = tools.world
    for collection in ("runtimes", "memories", "repositories", "roles", "interpreters"):
        for item in world[collection]:
            assert item["tags"]["ExpiresUtc"] == found.expires_utc, (collection, item)
            assert item["tags"]["RunId"] == RUN_ID
    # The inventory shows the tag, for somebody who has the account and not this machine
    listed = run_script(BIN / "inventory.sh", *_arguments())
    assert f"tagged to be torn down by {found.expires_utc} (ExpiresUtc)" in listed.stdout


def test_two_records_of_the_same_account_do_not_share_a_digest() -> None:
    caller = guard.Caller(fake_tools.ACCOUNT, f"arn:aws:iam::{fake_tools.ACCOUNT}:user/x", "x")
    one = record.planned(settings_for("r1a"), caller, None, "terraform", "fixed", 1)
    two = record.planned(settings_for("r2b"), caller, None, "terraform", "fixed", 1)
    assert one.account_salt != two.account_salt
    assert one.account_digest != two.account_digest
    assert one.is_account(fake_tools.ACCOUNT) and two.is_account(fake_tools.ACCOUNT)
    with pytest.raises(ValueError, match="not a run record"):
        record.RunRecord(
            run_id="r1a",
            region=HOME_REGION,
            account_salt=fake_tools.ACCOUNT,  # an account id where the salt belongs
            account_digest=one.account_digest,
            dialect="terraform",
            variant="fixed",
            created_utc=one.created_utc,
            expires_utc=one.expires_utc,
            state="deployed",
        )


def test_the_record_is_written_at_the_confirmation_and_not_before(tools: Tools) -> None:
    done = _deploy("cloudformation", typed="no")
    assert done.returncode == 2
    assert not (out_dir() / RUN_ID).exists()
    # An interrupted deploy leaves a record that says so
    tools.change(fail={"docker push": "AccessDenied"})
    done = _deploy("cloudformation")
    assert done.returncode == 1, done.stdout
    assert _state() == "deploying"
    listed = run_script(BIN / "overdue.sh")
    assert listed.returncode == 3
    assert f"run {RUN_ID}" in listed.stdout and "recorded as deploying" in listed.stdout
    # The half that exists is torn down like any other, and the record follows
    tools.change(fail={})
    assert run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG).returncode == 0
    assert _state() == "torn-down"
    assert run_script(BIN / "overdue.sh").returncode == 0


def test_applying_the_fixed_stack_keeps_the_time_of_the_first_deploy(tools: Tools) -> None:
    assert _deploy("cloudformation", "vulnerable", "--expires-in-hours", "3").returncode == 0
    first = record.load(settings_for())
    assert first is not None
    done = _deploy("cloudformation", "fixed", "--expires-in-hours", "24")
    assert done.returncode == 0, done.stdout + done.stderr
    second = record.load(settings_for())
    assert second is not None
    assert (second.created_utc, second.expires_utc) == (first.created_utc, first.expires_utc)
    assert (second.variant, second.state) == ("fixed", "deployed")
    assert "its time to be torn down by stays as it was set then" in done.stdout
    span = record.moment_of(first.expires_utc) - record.moment_of(first.created_utc)
    assert span.total_seconds() == 3 * 3600
    # No resource is tagged anew
    tags = {
        word
        for call in tools.calls()
        if call["argv"][:2] == ["cloudformation", "deploy"]
        for word in call["argv"]
        if word.startswith("ExpiresUtc=")
    }
    assert tags == {f"ExpiresUtc={first.expires_utc}"}


@pytest.mark.parametrize("hours", ["0", "25", "-1", "soon", "1.5", ""])
def test_the_expiry_is_a_same_day_one(hours: str, tools: Tools) -> None:
    done = run_script(
        BIN / "deploy-cloudformation.sh",
        *_arguments(),
        "--stack",
        "vulnerable",
        ACK_FLAG,
        "--expires-in-hours",
        hours,
    )
    assert done.returncode == 2
    assert "--expires-in-hours takes a whole number from 1 to 24" in done.stderr
    assert tools.calls() == []


# ---------------------------------------------------------------------------
# A run that is past its time
# ---------------------------------------------------------------------------

EVERY_COMMAND = [
    *SCRIPTS_FOR_A_RUN,
    ("proofs/prove-runtime-command.sh", ("--stack", "vulnerable", ACK_FLAG)),
]


@pytest.mark.parametrize(("script", "extra"), EVERY_COMMAND, ids=[row[0] for row in EVERY_COMMAND])
def test_every_command_says_loudly_that_a_run_is_past_its_time(
    script: str, extra: tuple[str, ...], tools: Tools
) -> None:
    tools.deploy("vulnerable", recorded=False)
    late = write_record(hours_until_expiry=-3)
    # A run of another id, in another Region, forgotten some days ago
    write_record(
        run_id="zz9", region=OTHER_REGION, hours_until_expiry=-70, dialect="cloudformation"
    )
    write_record(run_id="ok1", hours_until_expiry=5)
    write_record(run_id="gone1", hours_until_expiry=-5, state=record.TORN_DOWN)
    done = run_script(LAB_DIR / script, *_arguments(), *extra)
    loud = [line for line in done.stderr.splitlines() if line.startswith("OVERDUE")]
    assert len(loud) == 4, done.stderr
    assert (
        f"OVERDUE: run {RUN_ID}: vulnerable stack, terraform, Region {HOME_REGION}" in done.stderr
    )
    assert f"to be torn down by {late.expires_utc}" in done.stderr
    assert f"OVERDUE: run zz9: vulnerable stack, cloudformation, Region {OTHER_REGION}" in (
        done.stderr
    )
    assert "bin/teardown-cloudformation.sh or bin/panic-teardown.sh with --region " in done.stderr
    assert "ok1" not in done.stderr and "gone1" not in done.stderr
    assert done.stderr.count("=" * 78) == 2


def test_a_run_within_its_time_is_not_mentioned(tools: Tools) -> None:
    tools.deploy("vulnerable")
    done = run_script(BIN / "inventory.sh", *_arguments())
    assert done.returncode == 3
    assert "OVERDUE" not in done.stdout + done.stderr


def test_overdue_lists_every_recorded_run_still_deployed_and_asks_aws_nothing(
    tools: Tools, tmp_path: Path
) -> None:
    done = run_script(BIN / "overdue.sh")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "No recorded run is still deployed" in done.stdout
    write_record(run_id="late1", region=OTHER_REGION, hours_until_expiry=-30)
    write_record(run_id="ok1", hours_until_expiry=5, state="deploying", dialect="cloudformation")
    write_record(run_id="gone1", hours_until_expiry=-5, state=record.TORN_DOWN)
    done = run_script(BIN / "overdue.sh")
    assert done.returncode == 3, done.stdout + done.stderr
    assert "Run records under ~/threatcode-lab-runs/agentcore: 3." in done.stdout
    assert f"OVERDUE: run late1: vulnerable stack, terraform, Region {OTHER_REGION}" in done.stdout
    assert "within its time: run ok1: vulnerable stack, cloudformation" in done.stdout
    assert "recorded as deploying" in done.stdout
    assert "gone1" not in done.stdout
    # No profile, no Region, no run id: it reads this machine's records and starts nothing
    assert tools.calls() == []
    # A record that cannot be read is a problem, not a clean bill
    (out_dir() / "gone1" / "run.json").write_text("{", encoding="utf-8")
    (out_dir() / "late1" / "run.json").unlink()
    (out_dir() / "ok1" / "run.json").unlink()
    done = run_script(BIN / "overdue.sh")
    assert done.returncode == 1
    assert "PROBLEM: the run record in the directory gone1 cannot be read" in done.stdout
    # Another directory of runs
    done = run_script(BIN / "overdue.sh", "--out-dir", str(tmp_path / "elsewhere"))
    assert done.returncode == 0
    for refused in (("--out-dir", "relative"), ("--profile", PROFILE), ("--run-id", RUN_ID)):
        assert run_script(BIN / "overdue.sh", *refused).returncode == 2


def test_every_run_lists_one_region_and_says_which_recorded_runs_it_does_not_cover(
    tools: Tools,
) -> None:
    write_record(run_id="far1", region=OTHER_REGION)
    write_record(run_id="oth1", account=fake_tools.FOREIGN_ACCOUNT)
    write_record(run_id="here1")
    done = run_script(BIN / "inventory.sh", *_arguments(), "--all-runs")
    assert done.returncode == 5, done.stdout + done.stderr
    assert f"No lab resource found (every run, Region {HOME_REGION})" in done.stdout
    assert f"NOT COVERED: run far1: vulnerable stack, terraform, Region {OTHER_REGION}" in (
        done.stdout
    )
    assert "NOT COVERED: run oth1" in done.stdout
    assert "here1" not in done.stdout
    for name in ("far1", "oth1"):
        (out_dir() / name / "run.json").unlink()
    done = run_script(BIN / "inventory.sh", *_arguments(), "--all-runs")
    assert done.returncode == 0, done.stdout


# ---------------------------------------------------------------------------
# The typed confirmation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "typed", ["", "yes", "y", f"deploy {RUN_ID} vulnerable", "r1", "r1ab", "R1A", "vulnerable"]
)
def test_only_the_run_id_confirms_a_deploy(typed: str, tools: Tools) -> None:
    done = _deploy("cloudformation", typed=typed)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "not confirmed: that is not the run id of this run" in done.stderr
    assert "aws cloudformation deploy" not in tools.operations()
    assert tools.world["repositories"] == []
    assert not (out_dir() / RUN_ID).exists()


def test_the_prompt_does_not_show_what_has_to_be_typed(tools: Tools) -> None:
    done = _deploy("cloudformation", typed=f" {RUN_ID} ")
    assert done.returncode == 0, done.stdout + done.stderr
    prompt = done.stderr[done.stderr.index("To deploy the vulnerable stack") :].splitlines()[0]
    assert prompt == (
        "To deploy the vulnerable stack, type the run id of this run and press Enter. "
        "Anything else stops here."
    )
    assert RUN_ID not in prompt


# ---------------------------------------------------------------------------
# The directory of a run
# ---------------------------------------------------------------------------


def test_a_run_directory_that_links_into_a_git_work_tree_is_refused(
    tools: Tools, tmp_path: Path
) -> None:
    tools.deploy("vulnerable", recorded=False)
    work_tree = tmp_path / "repo"
    (work_tree / ".git").mkdir(parents=True)
    (work_tree / "notes").mkdir()
    out_dir().mkdir(parents=True)
    (out_dir() / RUN_ID).symlink_to(work_tree / "notes", target_is_directory=True)
    for script, extra in SCRIPTS_FOR_A_RUN:
        done = run_script(LAB_DIR / script, *_arguments(), *extra)
        assert done.returncode == 2, (script, done.stdout + done.stderr)
        assert "git work tree" in done.stderr and "symbolic link" in done.stderr
    assert tools.calls() == []
    assert list((work_tree / "notes").iterdir()) == []


def test_a_run_directory_that_is_a_link_is_never_written_through(
    tools: Tools, tmp_path: Path
) -> None:
    """Outside git too: what a run writes lands where --out-dir says, or nowhere."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    out_dir().mkdir(parents=True)
    (out_dir() / RUN_ID).symlink_to(elsewhere, target_is_directory=True)
    done = _deploy("cloudformation")
    assert done.returncode == 2, done.stdout + done.stderr
    assert "is a symbolic link. Nothing was written" in done.stderr
    assert "aws cloudformation deploy" not in tools.operations()
    assert list(elsewhere.iterdir()) == []
    # A folder inside the run directory may not be a link either
    (out_dir() / RUN_ID).unlink()
    tools.deploy("vulnerable")
    (out_dir() / RUN_ID / "transcripts").symlink_to(elsewhere, target_is_directory=True)
    (out_dir() / RUN_ID / "collector").symlink_to(elsewhere, target_is_directory=True)
    proof = run_script(
        PROOFS / "prove-runtime-invoke.sh", *_arguments(), "--stack", "vulnerable", ACK_FLAG
    )
    assert proof.returncode == 2, proof.stdout + proof.stderr
    recording = run_script(BIN / "record-collector.sh", *_arguments())
    assert recording.returncode == 2, recording.stdout + recording.stderr
    assert list(elsewhere.iterdir()) == []


# ---------------------------------------------------------------------------
# An account that is not empty
# ---------------------------------------------------------------------------

FOREIGN = {
    "runtimes": {
        "agentRuntimeName": "billing_agent",
        "agentRuntimeId": "billing_agent-Prod000000",
        "agentRuntimeArn": "arn:prod-runtime",
        "status": "READY",
    },
    "memories": {"id": "billing_memory-Prod000000", "arn": "arn:prod-memory", "status": "ACTIVE"},
    "interpreters": {
        "name": "billing_interpreter",
        "codeInterpreterId": "billing_interpreter-Prod000000",
        "codeInterpreterArn": "arn:prod-interpreter",
        "status": "READY",
    },
    "repositories": {"repositoryName": "billing/app", "repositoryArn": "arn:prod-repository"},
}


@pytest.mark.parametrize("collection", sorted(FOREIGN))
@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_a_deploy_into_an_account_that_holds_other_resources_is_refused(
    dialect: str, collection: str, tools: Tools
) -> None:
    world = tools.world
    world[collection].append(dict(FOREIGN[collection]))
    # A run of the lab itself, under another id, is the lab's own and does not count
    fake_tools.add_lab(world, "zz9", "fixed", runtimes=True)
    tools.world = world
    before = tools.world
    done = _deploy(dialect)
    assert done.returncode == 2, done.stdout + done.stderr
    assert f"This account is NOT empty in {HOME_REGION}" in done.stdout
    assert "resources in us-west-2 that are not the lab's" in done.stderr
    assert NOT_EMPTY in done.stderr
    # How many, and of which kind; never a name
    kinds = {
        "runtimes": "1 AgentCore runtimes",
        "memories": "1 AgentCore memories",
        "interpreters": "1 custom AgentCore code interpreters",
        "repositories": "1 ECR repositories",
    }
    assert kinds[collection] in done.stdout
    assert "billing" not in done.stdout + done.stderr
    # Refused before the plan, the question and any change
    assert "PLAN:" not in done.stdout and "type the run id" not in done.stderr
    assert tools.world == before
    assert not (out_dir() / RUN_ID).exists()
    for operation in tools.operations():
        assert operation.split()[2].startswith(("get-", "list-", "describe-")), operation


def test_the_second_flag_deploys_into_an_account_that_is_not_empty(tools: Tools) -> None:
    world = tools.world
    world["memories"].append(dict(FOREIGN["memories"]))
    tools.world = world
    done = _deploy("cloudformation", "vulnerable", NOT_EMPTY)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "This account is NOT empty" in done.stdout
    assert f"{NOT_EMPTY} was given: going on." in done.stdout
    # The warning it was told to read comes before the question
    assert done.stdout.index("DeleteMemoryRecord") < done.stdout.index("Step 1 of 3")
    assert FOREIGN["memories"] in tools.world["memories"]


def test_an_empty_account_is_said_to_be_empty_and_the_flag_cannot_come_from_elsewhere(
    tools: Tools,
) -> None:
    done = _deploy("cloudformation")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "This account holds no AgentCore runtime, memory or custom code interpreter" in (
        done.stdout
    )
    world = tools.world
    world["repositories"].append(dict(FOREIGN["repositories"]))
    tools.world = world
    refused = run_script_at_a_terminal(
        BIN / "deploy-cloudformation.sh",
        *_arguments(run_id="r2b"),
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed="r2b",
        environment={"I_ACCEPT_THAT_THIS_ACCOUNT_HOLDS_OTHER_RESOURCES": "1"},
    )
    assert refused.returncode == 2
    # A listing that fails is not an empty account
    tools.change(fail={"ecr describe-repositories": "AccessDenied"})
    failed = _deploy("cloudformation", "fixed")
    assert failed.returncode == 2
    assert "could not look at what" in failed.stderr


# ---------------------------------------------------------------------------
# The permissions boundary is there, and is the one the kit ships
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_a_deploy_needs_the_boundary_the_kit_ships(dialect: str, tools: Tools) -> None:
    tools.change(policies={})
    done = _deploy(dialect)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "the permissions boundary tc_aclab_permissions_boundary does not exist" in done.stderr
    assert "iam/lab-permissions-boundary.json" in done.stderr
    # A wider boundary under the right name is not the boundary
    wider = fake_tools.shipped_boundary()
    wider["Statement"].append({"Sid": "More", "Effect": "Allow", "Action": "*", "Resource": "*"})
    tools.change(policies={fake_tools.BOUNDARY_NAME: wider})
    done = _deploy(dialect)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "is not the one this kit ships" in done.stderr
    tools.change(policies={fake_tools.BOUNDARY_NAME: fake_tools.shipped_boundary()})
    tools.change(fail={"iam get-policy-version": "AccessDenied"})
    done = _deploy(dialect)
    assert done.returncode == 2
    assert "could not read the permissions boundary" in done.stderr
    assert "aws cloudformation deploy" not in tools.operations()
    assert "terraform apply" not in tools.operations()
    assert tools.world["repositories"] == []
    tools.change(fail={})
    done = _deploy(dialect)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "exists and is the one this kit ships" in done.stdout
    (asked,) = [c["argv"] for c in tools.calls() if c["argv"][:2] == ["iam", "get-policy"]][-1:]
    assert asked[asked.index("--policy-arn") + 1] == (
        f"arn:aws:iam::{fake_tools.ACCOUNT}:policy/tc_aclab_permissions_boundary"
    )


def test_a_record_that_says_torn_down_is_set_right_when_something_exists(tools: Tools) -> None:
    """The overdue command and the reminder go by the record, so it must not lag behind."""
    tools.deploy("vulnerable", recorded=False)
    write_record(state=record.TORN_DOWN, hours_until_expiry=-2)
    assert run_script(BIN / "overdue.sh").returncode == 0
    listed = run_script(BIN / "inventory.sh", *_arguments())
    assert listed.returncode == 3
    assert "the record says deployed again" in listed.stdout
    assert _state() == "deployed"
    late = run_script(BIN / "overdue.sh")
    assert late.returncode == 3 and f"OVERDUE: run {RUN_ID}" in late.stdout
    # A teardown that leaves something behind does the same
    write_record(state=record.TORN_DOWN)
    tools.change(fail={"logs delete-log-group": "AccessDenied"})
    done = run_script(BIN / "panic-teardown.sh", *_arguments(), ACK_FLAG)
    assert done.returncode == 3
    assert _state() == "deployed"

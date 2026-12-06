"""A run deployed with ``--without-memory``: no AgentCore Memory, and no claim about one.

The account of the lab has its AgentCore Memory quotas at zero, so a run can be deployed
without the two memories. Five of the seven proofs then run as before; the two memory proofs
are recorded as not run, which is neither allowed nor denied nor skipped nor failed. The
choice is the run's: it is printed, kept in the run record, taken from there by every later
command, and a deploy that contradicts it is refused before AWS is asked anything.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from labkit import costs, deploy, guard, lab, naming, proofs, record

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
    settings_for,
    write_record,
)
from tests.test_lab.test_deploy_and_record import Session, _argv, _settings

pytestmark = needs_a_launcher

BIN = LAB_DIR / "bin"
PROOF_DIR = LAB_DIR / "proofs"
MEMORY_PROOFS = ("memory-read", "memory-write")
OTHER_PROOFS = tuple(name for name in proofs.PROOF_NAMES if name not in MEMORY_PROOFS)


def _deploy(variant: str, *, memory: bool, session: Session | None = None) -> Session:
    session = session or Session()
    code = deploy.deploy_cloudformation(
        _settings(), variant, "v1", memory=memory, say=session.say, confirm=session.confirm
    )
    assert code == 0, session.text
    return session


def _prove(name: str, variant: str, *extra: str) -> Any:
    return run_script(
        PROOF_DIR / f"prove-{name}.sh", *BASE_ARGUMENTS, "--stack", variant, ACK_FLAG, *extra
    )


def _transcripts(variant: str, dialect: str = "terraform") -> list[Path]:
    return sorted((out_dir() / RUN_ID / "transcripts" / f"{variant}-{dialect}").glob("*.json"))


def _loaded(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


# ---------------------------------------------------------------------------
# The deploy
# ---------------------------------------------------------------------------


def test_a_deploy_without_memory_says_so_passes_it_on_and_records_it(tools: Tools) -> None:
    session = _deploy("vulnerable", memory=False)
    first, second = _argv(tools, "aws", "cloudformation", "deploy")
    for argv in (first, second):
        assert "DeployMemory=false" in argv and "DeployMemory=true" not in argv
    assert [("DeployRuntimes=true" in argv) for argv in (first, second)] == [False, True]
    # The plan and the end of the deploy say it, and how many proofs can run
    assert "WITHOUT memory (--without-memory)" in session.text
    assert "5 of 7 proofs can run in this run" in session.text
    assert "memory-read and memory-write are not run: this run has no memory" in session.text
    assert "AgentCore memory:" not in session.text
    assert "the five proofs that need no memory" in session.text
    assert "all seven proofs" not in session.text
    # The run record holds it, and no memory exists
    stored = record.load(_settings())
    assert stored is not None and stored.memory is False and stored.state == record.DEPLOYED
    text = (out_dir() / RUN_ID / "run.json").read_text(encoding="utf-8")
    assert json.loads(text)["memory"] is False
    assert "without memory" in record.describe(stored)
    # The lines that list a run as overdue or as not covered carry the sentence, less its stop
    assert naming.proof_coverage(False)[:-1] in record.describe(stored)
    assert tools.world["memories"] == []


def test_a_default_deploy_still_creates_the_memories(tools: Tools) -> None:
    session = _deploy("vulnerable", memory=True)
    for argv in _argv(tools, "aws", "cloudformation", "deploy"):
        assert "DeployMemory=true" in argv and "DeployMemory=false" not in argv
    assert "AgentCore memory:" in session.text
    assert "WITHOUT" not in session.text and "5 of 7" not in session.text
    assert "all seven proofs" in session.text
    stored = record.load(_settings())
    assert stored is not None and stored.memory is True
    assert json.loads((out_dir() / RUN_ID / "run.json").read_text(encoding="utf-8"))["memory"]
    assert len(tools.world["memories"]) == 2


@pytest.mark.parametrize("first", [True, False])
def test_a_deploy_that_contradicts_the_record_is_refused_before_any_call(
    first: bool, tools: Tools
) -> None:
    _deploy("vulnerable", memory=first)
    tools.forget()
    with pytest.raises(guard.Refusal) as refused:
        deploy.deploy_cloudformation(
            _settings(),
            "fixed",
            "v1",
            memory=not first,
            say=Session().say,
            confirm=Session().confirm,
        )
    assert "--without-memory" in str(refused.value) and "Nothing was changed" in str(refused.value)
    assert tools.calls() == []
    stored = record.load(_settings())
    assert stored is not None and stored.memory is first
    # The same choice is accepted, and the fixed stack keeps it
    _deploy("fixed", memory=first)
    stored = record.load(_settings())
    assert stored is not None and (stored.memory, stored.variant) == (first, "fixed")


def test_the_script_refuses_a_contradiction_with_exit_2_and_no_call(tools: Tools) -> None:
    _deploy("vulnerable", memory=False)
    tools.forget()
    done = run_script(
        BIN / "deploy-cloudformation.sh", *BASE_ARGUMENTS, "--stack", "fixed", ACK_FLAG
    )
    assert done.returncode == 2, done.stdout + done.stderr
    assert "deployed without memory" in done.stderr
    assert tools.calls() == []


def test_a_run_torn_down_may_choose_again(tools: Tools) -> None:
    write_record(state=record.TORN_DOWN, memory=False)
    _deploy("vulnerable", memory=True)
    stored = record.load(_settings())
    assert stored is not None and stored.memory is True


def test_the_flag_is_in_the_help_and_only_the_deploys_have_it(tools: Tools) -> None:
    for script in ("deploy-cloudformation.sh", "deploy-terraform.sh"):
        helped = run_script(BIN / script, "--help")
        assert "--without-memory" in helped.stdout, helped.stderr
    helped = run_script(BIN / "inventory.sh", "--help")
    assert "--without-memory" not in helped.stdout


def test_terraform_refuses_the_flag_before_any_call(tools: Tools) -> None:
    with pytest.raises(guard.Refusal) as refused:
        deploy.deploy_terraform(
            _settings(),
            "vulnerable",
            "v1",
            memory=False,
            say=Session().say,
            confirm=Session().confirm,
        )
    assert "CloudFormation deploy only" in str(refused.value)
    assert tools.calls() == []
    done = run_script(
        BIN / "deploy-terraform.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        "--without-memory",
    )
    assert done.returncode == 2, done.stdout + done.stderr
    assert "CloudFormation deploy only" in done.stderr
    assert tools.calls() == []


def test_terraform_on_a_run_without_memory_is_told_what_it_can_do(tools: Tools) -> None:
    """The Terraform deploy has no flag to repeat, so the refusal must not tell it to."""
    _deploy("vulnerable", memory=False)
    tools.forget()
    with pytest.raises(guard.Refusal) as refused:
        deploy.deploy_terraform(
            _settings(), "fixed", "v1", say=Session().say, confirm=Session().confirm
        )
    message = str(refused.value)
    assert "Terraform deploy cannot do that" in message
    assert "Tear the run down first" in message and "deploy-cloudformation.sh" in message
    assert "repeat the deploy" not in message and "Nothing was changed" in message
    assert tools.calls() == []
    # The CloudFormation deploy of the same contradiction still tells it to repeat the deploy
    with pytest.raises(guard.Refusal) as other:
        deploy.deploy_cloudformation(
            _settings(), "fixed", "v1", say=Session().say, confirm=Session().confirm
        )
    assert "repeat the deploy" in str(other.value)


# ---------------------------------------------------------------------------
# The record
# ---------------------------------------------------------------------------


def test_a_record_without_the_field_is_a_run_with_memory() -> None:
    write_record()
    path = out_dir() / RUN_ID / "run.json"
    loaded = json.loads(path.read_text(encoding="utf-8"))
    del loaded["memory"]
    path.write_text(json.dumps(loaded), encoding="utf-8")
    stored = record.load(settings_for())
    assert stored is not None and stored.memory is True


def test_a_record_whose_memory_is_not_true_or_false_cannot_be_read() -> None:
    write_record()
    path = out_dir() / RUN_ID / "run.json"
    loaded = json.loads(path.read_text(encoding="utf-8"))
    loaded["memory"] = "no"
    path.write_text(json.dumps(loaded), encoding="utf-8")
    with pytest.raises(guard.Refusal):
        record.load(settings_for())


# ---------------------------------------------------------------------------
# The proofs
# ---------------------------------------------------------------------------


def test_the_proof_table_and_the_naming_module_agree_on_the_count() -> None:
    """``record`` cannot import ``proofs`` (``proofs`` imports ``record``), so ``naming`` holds
    the count and the memory proofs the summaries print, and this holds the two together."""
    assert naming.PROOF_COUNT == len(proofs.PROOFS) == len(proofs.PROOF_NAMES)
    assert naming.MEMORY_PROOFS == proofs.MEMORY_PROOF_NAMES == MEMORY_PROOFS
    assert proofs.coverage(False) == naming.proof_coverage(False)


def test_the_coverage_sentence_counts_the_memory_proofs() -> None:
    assert proofs.MEMORY_PROOF_NAMES == MEMORY_PROOFS
    assert proofs.coverage(True) == "All 7 proofs can run in this run."
    assert proofs.coverage(False) == (
        "5 of 7 proofs can run in this run; memory-read and memory-write are not run: "
        "this run has no memory."
    )


@pytest.mark.parametrize("variant", ["vulnerable", "fixed"])
@pytest.mark.parametrize("name", MEMORY_PROOFS)
def test_a_memory_proof_on_a_run_without_memory_is_refused_and_recorded_as_not_run(
    name: str, variant: str, tools: Tools
) -> None:
    tools.deploy(variant, memory=False)
    tools.forget()
    done = _prove(name, variant)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "needs an AgentCore Memory" in done.stderr
    assert "5 of 7 proofs can run in this run" in done.stderr
    assert "not counted as allowed, denied, as expected or failed" in done.stderr
    assert tools.calls() == []  # not one call: not even who the caller is
    (path,) = _transcripts(variant)
    transcript = _loaded(path)
    assert transcript["verdict"] == "not-run" == proofs.NOT_RUN_VERDICT
    assert (transcript["proof"], transcript["stack"]) == (name, variant)
    # Nothing was tried, so nothing was observed, expected, matched or failed
    assert (
        transcript["runs"] == [] and transcript["unexpected"] == [] and transcript["errors"] == []
    )
    assert "observed" not in json.dumps(transcript) and "as_expected" not in json.dumps(transcript)
    assert "without memory" in transcript["reason"]
    for identifying in fake_tools.IDENTIFYING:
        assert identifying not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("variant", ["vulnerable", "fixed"])
@pytest.mark.parametrize("name", OTHER_PROOFS)
def test_the_five_other_proofs_run_as_before_without_memory(
    name: str, variant: str, tools: Tools
) -> None:
    tools.deploy(variant, memory=False)
    done = _prove(name, variant)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "5 of 7 proofs can run in this run" in done.stdout
    (path,) = _transcripts(variant)
    transcript = _loaded(path)
    assert transcript["verdict"] == "as-expected"
    proof = proofs.proof_named(name)
    for run in transcript["runs"]:
        assert {step["step"]: step["observed"] for step in run["steps"]} == {
            step.key: step.expected(variant) for step in proof.steps
        }


def test_the_proofs_of_a_run_with_memory_are_unchanged(tools: Tools) -> None:
    tools.deploy("vulnerable")
    for name in proofs.PROOF_NAMES:
        done = _prove(name, "vulnerable")
        assert done.returncode == 0, done.stdout + done.stderr
        assert "not run" not in done.stdout and "5 of 7" not in done.stdout
    assert len(_transcripts("vulnerable")) == 7


def test_a_run_without_memory_ends_with_five_proofs_and_two_not_run(tools: Tools) -> None:
    tools.deploy("vulnerable", memory=False)
    codes = {name: _prove(name, "vulnerable").returncode for name in proofs.PROOF_NAMES}
    assert codes == {name: (2 if name in MEMORY_PROOFS else 0) for name in proofs.PROOF_NAMES}
    verdicts = sorted(_loaded(path)["verdict"] for path in _transcripts("vulnerable"))
    assert verdicts == ["as-expected"] * 5 + ["not-run"] * 2
    # No memory was touched by anything
    assert tools.world["events"] == {}


def test_the_legend_has_a_word_for_it_and_the_skipped_word_keeps_its_meaning() -> None:
    table = json.loads((PROOF_DIR / "expected.json").read_text(encoding="utf-8"))
    assert table == proofs.expected_table()
    assert table["outcomes"]["not_run"] == "not tried, because this run deployed no memory"
    assert (
        table["outcomes"]["skipped"] == "not tried, because an earlier step of the path was denied"
    )
    # No step expects it: it is the outcome of a proof, never of a step
    assert proofs.NOT_RUN not in {
        outcome
        for proof in table["proofs"]
        for step in proof["steps"]
        for outcome in (step["vulnerable"], step["fixed"])
    }


# ---------------------------------------------------------------------------
# What a run without memory is complete without
# ---------------------------------------------------------------------------


def _deployed(memory: bool, memory_ids: dict[str, str] | None = None) -> lab.Lab:
    names = naming.Names(RUN_ID)
    return lab.Lab(
        names=names,
        region=fake_tools.REGION,
        account=fake_tools.ACCOUNT,
        variant="vulnerable",
        dialect="cloudformation",
        runtime_ids={"agent_a": "a", "agent_b": "b"},
        memory_ids=memory_ids or {},
        interpreter_id="i",
        passrole_interpreter_id="",
        secret_arns={"interpreter": "x", "passrole": "y"},
        role_names=frozenset({names.shared_role, names.passrole_target_role}),
        memory=memory,
    )


def test_a_lab_without_memory_is_complete_without_one_and_a_lab_with_memory_is_not() -> None:
    _deployed(False).require_complete()
    with pytest.raises(lab.LabStateError) as incomplete:
        _deployed(True).require_complete()
    assert "the memory of agent_a" in str(incomplete.value)
    with pytest.raises(lab.LabStateError):
        _deployed(False).memory_id("agent_a")


# ---------------------------------------------------------------------------
# Inventory, teardown and the recording
# ---------------------------------------------------------------------------


def test_inventory_and_teardown_of_a_run_without_memory_miss_nothing(tools: Tools) -> None:
    _deploy("vulnerable", memory=False)
    listed = run_script(BIN / "inventory.sh", *BASE_ARGUMENTS)
    assert listed.returncode == 3, listed.stdout + listed.stderr
    assert "agentcore-memory" not in listed.stdout
    assert "missing" not in listed.stdout.lower() and "not found" not in listed.stdout.lower()
    done = run_script(BIN / "teardown-cloudformation.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "memory" not in done.stdout.lower().replace("without memory", "")
    assert "delete-memory" not in " ".join(tools.operations())
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 0
    assert _loaded(out_dir() / RUN_ID / "run.json")["state"] == "torn-down"


def test_a_memory_that_a_run_without_memory_did_not_create_is_still_listed_and_deleted(
    tools: Tools,
) -> None:
    """A stray with the run's name is found, as ever: the record only says none is expected."""
    tools.deploy("vulnerable", memory=False)
    world = tools.world
    stray = f"tc_aclab_{RUN_ID}_memory_a-Stray00000"
    world["memories"].append(
        {
            "id": stray,
            "arn": f"arn:aws:bedrock-agentcore:{fake_tools.REGION}:{fake_tools.ACCOUNT}"
            f":memory/{stray}",
            "status": "ACTIVE",
            "tags": fake_tools.lab_tags(RUN_ID),
        }
    )
    tools.world = world
    listed = run_script(BIN / "inventory.sh", *BASE_ARGUMENTS)
    assert listed.returncode == 3 and stray in listed.stdout, listed.stdout
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert tools.world["memories"] == []


def test_the_recording_for_the_collector_works_without_memory(tools: Tools) -> None:
    tools.deploy("vulnerable", memory=False)
    recorded = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert recorded.returncode == 0, recorded.stdout + recorded.stderr


def test_the_overdue_listing_and_the_record_say_how_many_proofs_can_run(tools: Tools) -> None:
    written = write_record(memory=False)
    assert "without memory (5 of 7 proofs can run in this run;" in record.describe(written)
    assert "memory-read and memory-write are not run" in record.describe(written)
    listed = run_script(BIN / "overdue.sh", "--out-dir", str(out_dir()))
    assert "without memory (5 of 7 proofs can run" in listed.stdout, listed.stdout + listed.stderr
    with_memory = write_record(memory=True)
    assert "memory" not in record.describe(with_memory)


def test_a_not_run_proof_is_held_to_the_record_without_asking_aws(tools: Tools) -> None:
    """The region and the stack are read from the record: no transcript for a wrong one."""
    tools.deploy("vulnerable", memory=False)
    tools.forget()
    wrong_stack = _prove("memory-read", "fixed")
    assert wrong_stack.returncode == 2, wrong_stack.stdout + wrong_stack.stderr
    assert "run record says the stack" in wrong_stack.stderr
    other_region = run_script(
        PROOF_DIR / "prove-memory-read.sh",
        "--profile",
        "tc-lab-test",
        "--region",
        "us-east-1",
        "--run-id",
        RUN_ID,
        "--stack",
        "vulnerable",
        ACK_FLAG,
    )
    assert other_region.returncode == 2, other_region.stdout + other_region.stderr
    assert "is recorded in Region" in other_region.stderr
    assert tools.calls() == []
    assert not (out_dir() / RUN_ID / "transcripts").exists()


# ---------------------------------------------------------------------------
# What it costs
# ---------------------------------------------------------------------------


def test_the_estimate_of_a_run_without_memory_leaves_the_memory_proofs_out() -> None:
    assert costs.proof_sessions(True) == costs.SESSIONS_PER_PROOF_RUN == 26
    assert costs.proof_sessions(False) == 18
    assert costs.proof_run_usd_typical(False) < costs.proof_run_usd_typical(True)
    assert costs.proof_run_usd_ceiling(False) < costs.proof_run_usd_ceiling(True)
    page = (LAB_DIR / "COSTS.md").read_text(encoding="utf-8")
    shown = costs.render_cost(memory=False)
    typical, ceiling = costs.proof_run_usd_typical(False), costs.proof_run_usd_ceiling(False)
    for number in (f"${typical:.3f}", f"${ceiling:.2f}"):
        assert number in page and number in shown, number
    assert "18 sessions" in page and "8 sessions" in page
    assert "all seven proofs" not in shown
    assert "memory_a" in costs.render_plan("vulnerable", "p_", memory=True)
    assert "memory_a" not in costs.render_plan("vulnerable", "p_", memory=False)
    assert "memory_a" not in costs.render_plan("fixed", "p_", memory=False)

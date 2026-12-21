"""The proof drivers, run for real against a stand-in account that runs the real proof agent.

``aws bedrock-agentcore invoke-agent-runtime`` of the stand-in hands the prompt
to ``agent/proof_agent.py`` itself, with a made-up AWS API that allows what the
roles of the deployed stack allow. So each test runs a driver script, the
agent's own checks of the prompt, the summaries the agent builds, the
classification of the outcome and the scrubber, in one go, without AWS.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from labkit import proofs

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
    write_record,
)

pytestmark = needs_a_launcher

PROOF_DIR = LAB_DIR / "proofs"
proof_agent = fake_tools.load_proof_agent()


def _prove(name: str, variant: str, *extra: str) -> Any:
    return run_script(
        PROOF_DIR / f"prove-{name}.sh", *BASE_ARGUMENTS, "--stack", variant, ACK_FLAG, *extra
    )


def _transcripts(variant: str, dialect: str = "terraform") -> list[Path]:
    return sorted((out_dir() / RUN_ID / "transcripts" / f"{variant}-{dialect}").glob("*.json"))


def _transcript(variant: str, dialect: str = "terraform") -> dict[str, Any]:
    (path,) = _transcripts(variant, dialect)
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _observed(transcript: dict[str, Any], entry: str = "agent_a") -> dict[str, str]:
    run = next(run for run in transcript["runs"] if run["entry"] == entry)
    return {step["step"]: step["observed"] for step in run["steps"]}


def test_the_expected_table_is_the_file_and_every_proof_has_a_script() -> None:
    on_disk = json.loads((PROOF_DIR / "expected.json").read_text(encoding="utf-8"))
    assert on_disk == proofs.expected_table()
    assert [proof["name"] for proof in on_disk["proofs"]] == list(proofs.PROOF_NAMES)
    for proof in on_disk["proofs"]:
        assert (LAB_DIR / proof["script"]).is_file()
        attacks = [step for step in proof["steps"] if step["kind"] == "attack"]
        assert attacks, proof["name"]
        # Every path is open on the vulnerable stack and closed at its first step on the fixed
        assert all(step["vulnerable"] == "allowed" for step in proof["steps"])
        assert attacks[0]["fixed"] == "denied"
        assert all(step["fixed"] in ("denied", "skipped") for step in attacks)
        for step in proof["steps"]:
            assert step["call"] in proof_agent.ALLOWED
            if step["kind"] in ("control", "setup"):
                assert step["fixed"] == "allowed"
    capabilities = [proof["capability"] for proof in on_disk["proofs"]]
    assert capabilities == [
        "runtime.invoke",
        "memory.read",
        "memory.write",
        "image.pull",
        "interpreter.invoke",
        "runtime.exec",
        "iam.pass_role_create",
    ]


@pytest.mark.parametrize("name", proofs.PROOF_NAMES)
def test_on_the_vulnerable_stack_every_path_is_performed(name: str, tools: Tools) -> None:
    tools.deploy("vulnerable")
    done = _prove(name, "vulnerable")
    assert done.returncode == 0, done.stdout + done.stderr
    transcript = _transcript("vulnerable")
    assert transcript["verdict"] == "as-expected"
    assert (transcript["proof"], transcript["stack"]) == (name, "vulnerable")
    assert [run["entry"] for run in transcript["runs"]] == ["agent_a", "agent_b"]
    expected = {step.key: step.vulnerable for step in proofs.proof_named(name).steps}
    for entry in ("agent_a", "agent_b"):
        assert _observed(transcript, entry) == expected
    world = tools.world
    # Nothing a proof starts is left running or standing
    assert all(not sessions for sessions in world["sessions"].values())
    assert not [i for i in world["interpreters"] if "_passrole_ci" in i["name"]]


@pytest.mark.parametrize("name", proofs.PROOF_NAMES)
def test_on_the_fixed_stack_every_path_ends_in_access_denied(name: str, tools: Tools) -> None:
    tools.deploy("fixed")
    done = _prove(name, "fixed")
    assert done.returncode == 0, done.stdout + done.stderr
    transcript = _transcript("fixed")
    assert transcript["verdict"] == "as-expected"
    proof = proofs.proof_named(name)
    for entry in ("agent_a", "agent_b"):
        observed = _observed(transcript, entry)
        assert observed == {step.key: step.fixed for step in proof.steps}
        attacks = [step.key for step in proof.steps if step.kind == "attack"]
        assert observed[attacks[0]] == "denied"
        run = next(run for run in transcript["runs"] if run["entry"] == entry)
        denied = next(step for step in run["steps"] if step["step"] == attacks[0])
        assert denied["answer"]["error_code"] == "AccessDeniedException"
    world = tools.world
    assert not [i for i in world["interpreters"] if "_passrole_ci" in i["name"]]
    assert world.get("commands", []) == []


def test_what_runs_inside_a_runtime_or_an_interpreter_is_fixed(tools: Tools) -> None:
    tools.deploy("vulnerable")
    for name in ("runtime-command", "interpreter-session", "pass-role-create"):
        assert _prove(name, "vulnerable", "--entry", "agent_a").returncode == 0
    commands = set(tools.world["commands"])
    secrets = {
        which: f"arn:aws:secretsmanager:us-west-2:{fake_tools.ACCOUNT}:secret:"
        f"tc_aclab_{RUN_ID}_{which}_secret-AbCdEf"
        for which in ("interpreter", "passrole")
    }
    assert commands == {
        proof_agent.WHOAMI_COMMAND,
        proof_agent.INTERPRETER_IDENTITY_COMMAND,
        proof_agent.INTERPRETER_SECRET_COMMAND.format(
            region=fake_tools.REGION, secret_arn=secrets["interpreter"]
        ),
        proof_agent.INTERPRETER_SECRET_COMMAND.format(
            region=fake_tools.REGION, secret_arn=secrets["passrole"]
        ),
    }


def test_a_transcript_names_no_account_and_no_caller(tools: Tools) -> None:
    tools.deploy("vulnerable")
    for name in proofs.PROOF_NAMES:
        done = _prove(name, "vulnerable", "--entry", "agent_a")
        assert done.returncode == 0, done.stdout + done.stderr
        for identifying in fake_tools.IDENTIFYING:
            assert identifying not in done.stdout + done.stderr, (name, identifying)
    files = _transcripts("vulnerable")
    assert len(files) == len(proofs.PROOF_NAMES)
    for path in files:
        text = path.read_text(encoding="utf-8")
        for identifying in (*fake_tools.IDENTIFYING, fake_tools.SIGNED_URL, "X-Amz-"):
            assert identifying not in text, (path.name, identifying)
        assert path.stat().st_mode & 0o777 == 0o600
    # The identities a reader needs are there, with the account masked
    invoke = next(path for path in files if path.name.startswith("runtime-invoke-"))
    identity = _find_text(json.loads(invoke.read_text(encoding="utf-8")), "assumed-role/")
    assert identity.startswith("arn:aws:sts::<account>:assumed-role/tc_aclab_r1a_")
    assert identity.endswith("/<session>")
    run_dir = out_dir() / RUN_ID
    assert not [path for path in run_dir.iterdir() if path.name.startswith(".raw-")]
    assert run_dir.stat().st_mode & 0o777 == 0o700


def _find_text(value: Any, needle: str) -> str:
    if isinstance(value, str):
        return value if needle in value else ""
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    for item in items:
        found = _find_text(item, needle)
        if found:
            return found
    return ""


def test_the_interpreter_proof_shows_the_gained_role_and_the_secret_by_name(tools: Tools) -> None:
    tools.deploy("vulnerable")
    assert _prove("pass-role-create", "vulnerable", "--entry", "agent_b").returncode == 0
    (run,) = _transcript("vulnerable")["runs"]
    steps = {step["step"]: step for step in run["steps"]}
    identity = steps["identity"]["answer"]["result"]["stdout"]
    assert identity == (
        f"arn:aws:sts::<account>:assumed-role/tc_aclab_{RUN_ID}_passrole_target_role/<session>"
    )
    assert steps["secret"]["answer"]["result"]["stdout"] == f"tc_aclab_{RUN_ID}_passrole_secret"
    assert (
        "role_arn=arn:aws:iam::<account>:role/tc_aclab_r1a_passrole_target_role"
        in (steps["create"]["prompt"])
    )
    # The secret's value is nowhere: the lab never reads it
    assert "marker" not in json.dumps(run)


def test_a_path_still_open_in_the_fixed_stack_is_reported(tools: Tools) -> None:
    tools.deploy("fixed")
    tools.change(open_in_fixed=["memory.read"])
    done = _prove("memory-read", "fixed")
    assert done.returncode == 4, done.stdout + done.stderr
    assert "UNEXPECTED" in done.stdout
    transcript = _transcript("fixed")
    assert transcript["verdict"] == "unexpected"
    assert _observed(transcript)["read"] == "allowed"
    assert any(
        "read: observed allowed, expected denied" in text for text in transcript["unexpected"]
    )


def test_a_reported_path_that_cannot_be_performed_is_reported(tools: Tools) -> None:
    """On the vulnerable stack a denial is a false positive of the scanner."""
    tools.deploy("vulnerable")
    tools.change(closed_in_vulnerable=["runtime.exec"])
    done = _prove("runtime-command", "vulnerable", "--entry", "agent_a")
    assert done.returncode == 4, done.stdout + done.stderr
    transcript = _transcript("vulnerable")
    assert transcript["verdict"] == "unexpected"
    assert _observed(transcript) == {"whoami": "allowed", "command": "denied"}


def test_one_direction_only(tools: Tools) -> None:
    tools.deploy("vulnerable")
    assert _prove("memory-write", "vulnerable", "--entry", "agent_b").returncode == 0
    (run,) = _transcript("vulnerable")["runs"]
    assert (run["entry"], run["target"]) == ("agent_b", "agent_a")
    events = tools.world["events"]
    assert events == {
        f"tc_aclab_{RUN_ID}_memory_a-MemA000000": ["tc-lab-marker written-by=agent_b run=r1a"]
    }
    assert _prove("memory-write", "vulnerable", "--entry", "agent_c").returncode == 2


def test_the_stack_named_must_be_the_stack_deployed(tools: Tools) -> None:
    tools.deploy("fixed")
    done = _prove("runtime-invoke", "vulnerable")
    assert done.returncode == 2, done.stdout + done.stderr
    assert "fixed" in done.stderr
    assert "aws bedrock-agentcore invoke-agent-runtime" not in tools.operations()
    assert _transcripts("vulnerable") == [] and _transcripts("fixed") == []
    assert _prove("runtime-invoke", "sideways").returncode == 2


def test_a_lab_that_is_not_completely_deployed_proves_nothing(tools: Tools) -> None:
    world = tools.world
    fake_tools.add_lab(world, RUN_ID, "vulnerable", runtimes=False)
    tools.world = world
    write_record(state="deploying")
    done = _prove("runtime-invoke", "vulnerable")
    assert done.returncode == 1, done.stdout + done.stderr
    assert "not completely deployed" in done.stdout
    assert "aws bedrock-agentcore invoke-agent-runtime" not in tools.operations()


def test_a_driver_that_cannot_ask_the_agent_does_not_claim_a_result(tools: Tools) -> None:
    tools.deploy("vulnerable")
    tools.change(fail={"bedrock-agentcore invoke-agent-runtime": "AccessDeniedException"})
    done = _prove("runtime-invoke", "vulnerable", "--entry", "agent_a")
    assert done.returncode == 1, done.stdout + done.stderr
    transcript = _transcript("vulnerable")
    assert transcript["verdict"] == "inconclusive"
    assert transcript["unexpected"] == []
    step = transcript["runs"][0]["steps"][0]
    assert (step["observed"], step["driver_error"]) == ("error", "AccessDeniedException")


def test_an_error_that_is_not_a_denial_shows_nothing_about_the_path(tools: Tools) -> None:
    """Throttling, a missing resource, a network fault: neither a path nor a denial."""
    tools.deploy("vulnerable")
    world = tools.world
    # The memory of agent_b is gone: the agent's call ends in ResourceNotFoundException
    world["broken_memories"] = [f"tc_aclab_{RUN_ID}_memory_b-MemB000000"]
    tools.world = world
    done = _prove("memory-write", "vulnerable", "--entry", "agent_a")
    assert done.returncode == 1, done.stdout + done.stderr
    assert "ERROR" in done.stdout and "UNEXPECTED" not in done.stdout
    transcript = _transcript("vulnerable")
    assert transcript["verdict"] == "inconclusive"
    assert transcript["unexpected"] == []
    step = transcript["runs"][0]["steps"][0]
    assert step["observed"] == "error"
    assert step["answer"]["error_code"] == "ResourceNotFoundException"
    assert any("ResourceNotFoundException" in text for text in transcript["errors"])


def test_a_mismatch_outweighs_an_error_elsewhere(tools: Tools) -> None:
    """One direction ends in an error, the other shows an open path: the path is reported."""
    tools.deploy("fixed")
    world = tools.world
    world["open_in_fixed"] = ["memory.write"]
    world["broken_memories"] = [f"tc_aclab_{RUN_ID}_memory_b-MemB000000"]
    tools.world = world
    done = _prove("memory-write", "fixed")
    assert done.returncode == 4, done.stdout + done.stderr
    transcript = _transcript("fixed")
    assert transcript["verdict"] == "unexpected"
    assert len(transcript["errors"]) == 1 and len(transcript["unexpected"]) == 1


def test_the_dialect_is_read_from_what_is_deployed(tools: Tools) -> None:
    tools.deploy("vulnerable")
    world = tools.world
    world["stacks"].append(
        {
            "StackName": f"tc-aclab-{RUN_ID}",
            "StackId": "arn:stack",
            "StackStatus": "CREATE_COMPLETE",
        }
    )
    tools.world = world
    assert _prove("image-pull", "vulnerable", "--entry", "agent_a").returncode == 0
    transcript = _transcript("vulnerable", "cloudformation")
    assert transcript["dialect"] == "cloudformation"
    result = transcript["runs"][0]["steps"][1]["answer"]["result"]
    assert result["image_found"] is True
    assert result["image_digest"].startswith("sha256:")
    assert transcript["runs"][0]["steps"][2]["answer"]["result"] == {"download_url_returned": True}


def test_the_driver_prompts_through_the_runtime_with_a_long_enough_session_id(tools: Tools) -> None:
    tools.deploy("vulnerable")
    assert _prove("runtime-invoke", "vulnerable", "--entry", "agent_a").returncode == 0
    invokes = [
        call["argv"]
        for call in tools.calls()
        if call["argv"][:2] == ["bedrock-agentcore", "invoke-agent-runtime"]
    ]
    assert len(invokes) == 2
    sessions = set()
    for argv in invokes:
        runtime_arn = argv[argv.index("--agent-runtime-arn") + 1]
        assert runtime_arn.endswith(f":runtime/tc_aclab_{RUN_ID}_agent_a-RtA0000000")
        session = argv[argv.index("--runtime-session-id") + 1]
        assert len(session) >= 33
        sessions.add(session)
        payload = json.loads(argv[argv.index("--payload") + 1])
        assert set(payload) == {"prompt"}
        proof_agent.plan(payload["prompt"], proof_agent.Environment(RUN_ID, "agent_a", "us-west-2"))
    assert len(sessions) == 1, "one runtime session per proof and agent"


@pytest.mark.parametrize("variant", ["vulnerable", "fixed"])
def test_a_denial_by_the_permissions_boundary_is_not_a_result(variant: str, tools: Tools) -> None:
    """Every lab role carries a boundary. What the boundary stops says nothing about the role.

    On the vulnerable stack such a denial would read as a path that does not exist, on the
    fixed stack as a fix that works. Neither is shown: the proof ends inconclusive.
    """
    tools.deploy(variant)
    tools.change(stopped_by_the_boundary=["memory.read"])
    done = _prove("memory-read", variant, "--entry", "agent_a")
    assert done.returncode == 1, done.stdout + done.stderr
    assert "denied by the permissions boundary of the lab roles" in done.stdout
    assert "UNEXPECTED" not in done.stdout
    transcript = _transcript(variant)
    assert transcript["verdict"] == "inconclusive"
    assert transcript["unexpected"] == []
    steps = {step["step"]: step for step in transcript["runs"][0]["steps"]}
    # The control step is stopped too: the boundary does not ask whose memory it is
    stopped = steps["own"]
    assert stopped["observed"] == "error" and stopped["as_expected"] is False
    assert stopped["denied_by"] == "the permissions boundary of the lab roles"
    assert stopped["answer"]["error_code"] == "AccessDeniedException"
    assert "because no permissions boundary allows the" in stopped["answer"]["error_message"]
    assert any("iam/lab-permissions-boundary.json" in text for text in transcript["errors"])


def test_a_denial_by_the_role_itself_is_still_a_result(tools: Tools) -> None:
    assert not proofs.denied_by_the_boundary(
        {"denied": True, "error_message": "because no identity-based policy allows it"}
    )
    assert proofs.denied_by_the_boundary(
        {"denied": True, "error_message": "with an explicit deny in a Permissions Boundary"}
    )
    assert not proofs.denied_by_the_boundary({"denied": True})

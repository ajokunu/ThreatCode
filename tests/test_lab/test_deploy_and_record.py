"""The deploy scripts and the collector recording, against the stand-in tools.

A deploy stops for a line typed at a terminal, which the tests of the script
guards cover from the outside. Here the deploy functions are called directly
with a confirmation the test supplies, so that the steps after the
confirmation can be checked: their order, what each tool is given, and that
nothing identifying is printed or kept.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from labkit import deploy, guard

from tests.test_lab import fake_tools
from tests.test_lab.conftest import (
    ACK_FLAG,
    BASE_ARGUMENTS,
    LAB_DIR,
    PROFILE,
    RUN_ID,
    Tools,
    needs_a_launcher,
    out_dir,
    run_script,
    run_script_at_a_terminal,
    write_record,
)

pytestmark = needs_a_launcher

ACCOUNT = fake_tools.ACCOUNT
REGISTRY = f"{ACCOUNT}.dkr.ecr.{fake_tools.REGION}.amazonaws.com"
BIN = LAB_DIR / "bin"
PROOFS = LAB_DIR / "proofs"


class Session:
    """What a deploy said and what it asked to have confirmed."""

    def __init__(self, *, agree: bool = True) -> None:
        self.lines: list[str] = []
        self.asked: list[str] = []
        self.agree = agree

    def say(self, text: str = "") -> None:
        self.lines.append(text)

    def confirm(self, run_id: str, what: str) -> None:
        self.asked.append(f"{run_id}: {what}")
        if not self.agree:
            raise guard.Refusal("not confirmed. Nothing was changed.")

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def _settings() -> guard.Settings:
    return guard.Settings(
        profile=PROFILE,
        region=fake_tools.REGION,
        run_id=RUN_ID,
        out_dir=out_dir(),
        acknowledged=True,
    )


def _record() -> Any:
    from labkit import record

    found = record.load(_settings())
    assert found is not None
    return found


def _argv(tools: Tools, tool: str, *words: str) -> list[list[str]]:
    return [
        call["argv"]
        for call in tools.calls()
        if call["tool"] == tool and call["argv"][: len(words)] == list(words)
    ]


def _value(argv: list[str], option: str) -> str:
    return argv[argv.index(option) + 1]


CHANGING = {
    "aws cloudformation deploy",
    "aws secretsmanager put-secret-value",
    "terraform apply",
    "docker build",
    "docker login",
    "docker push",
}


def test_a_cloudformation_deploy_runs_its_steps_in_order(tools: Tools) -> None:
    session = Session()
    code = deploy.deploy_cloudformation(
        _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
    )
    assert code == 0, session.text
    assert session.asked == [f"{RUN_ID}: deploy the vulnerable stack"]
    operations = tools.operations()
    first_change = min(
        operations.index(operation) for operation in CHANGING if operation in operations
    )
    assert operations[0] == "aws sts get-caller-identity"
    # Everything before the confirmation only read
    assert not CHANGING & set(operations[:first_change])
    changing = [
        operation for operation in operations if operation in CHANGING or "docker" in operation
    ]
    assert changing == [
        "aws cloudformation deploy",
        "docker build",
        "docker login",
        "docker push",
        "docker push",
        "docker logout",
        "aws cloudformation deploy",
        "aws secretsmanager put-secret-value",
        "aws secretsmanager put-secret-value",
    ]
    first, second = _argv(tools, "aws", "cloudformation", "deploy")
    for argv in (first, second):
        assert _value(argv, "--template-file") == str(LAB_DIR / "cloudformation" / "vulnerable.yml")
        assert _value(argv, "--stack-name") == f"tc-aclab-{RUN_ID}"
        assert _value(argv, "--capabilities") == "CAPABILITY_NAMED_IAM"
        assert f"RunId={RUN_ID}" in argv and "ImageTag=v1" in argv
        assert "Project=threatcode-agentcore-lab" in argv
        assert f"RunId={RUN_ID}" in argv[argv.index("--tags") :]
        # When the run is to be torn down by, as the run record holds it
        assert f"ExpiresUtc={_record().expires_utc}" in argv[argv.index("--tags") :]
        assert _value(argv, "--profile") == PROFILE
    assert "DeployRuntimes=false" in first and "DeployRuntimes=true" in second

    (build,) = _argv(tools, "docker", "build")
    assert _value(build, "--platform") == "linux/arm64"
    assert "--provenance=false" in build
    assert _value(build, "--file") == str(LAB_DIR / "agent" / "Dockerfile")
    assert build[-1] == str(LAB_DIR)
    tags = [build[index + 1] for index, word in enumerate(build) if word == "--tag"]
    assert tags == [f"{REGISTRY}/tc_aclab_{RUN_ID}_agent_{letter}:v1" for letter in "ab"]

    world = tools.world
    assert world["images"] == {
        f"tc_aclab_{RUN_ID}_agent_a": "v1",
        f"tc_aclab_{RUN_ID}_agent_b": "v1",
    }
    assert len(world["runtimes"]) == 2
    assert world["secret_values"] == {
        f"tc_aclab_{RUN_ID}_interpreter_secret": (
            f"threatcode agentcore lab marker for {RUN_ID} interpreter, not a secret"
        ),
        f"tc_aclab_{RUN_ID}_passrole_secret": (
            f"threatcode agentcore lab marker for {RUN_ID} passrole, not a secret"
        ),
    }


def test_the_registry_password_goes_through_a_pipe_and_nowhere_else(tools: Tools) -> None:
    session = Session()
    assert (
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
        == 0
    )
    (login,) = [
        call for call in tools.calls() if call["tool"] == "docker" and call["argv"][0] == "login"
    ]
    assert login["password_from_stdin"] is True
    assert login["argv"] == ["login", "--username", "AWS", "--password-stdin", REGISTRY]
    for call in tools.calls():
        assert fake_tools.ECR_PASSWORD not in json.dumps(call)
    assert fake_tools.ECR_PASSWORD not in session.text


def test_what_a_deploy_prints_names_the_plan_the_cost_and_no_account(tools: Tools) -> None:
    session = Session(agree=False)
    with pytest.raises(guard.Refusal):
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
    text = session.text
    assert "PLAN: deploy the vulnerable stack with CloudFormation." in text
    assert f"tc_aclab_{RUN_ID}_shared_role" in text
    assert "ONE role for both agents" in text
    assert "WARNING" in text and "dedicated account that holds nothing else" in text
    # The warning names what the shared role may destroy, not only what it may read
    for destructive in ("DeleteEvent", "DeleteMemoryRecord", "DeleteCodeInterpreter", "WRITE"):
        assert destructive in text, destructive
    assert "is to be torn down by 20" in text and "calendar" in text
    assert "permissions boundary tc_aclab_permissions_boundary" in text
    assert "per hour" in text and "per day" in text and "$0.0011" in text
    assert "checked 2026-11-21" in text
    assert "account ending in 9999" in text
    for identifying in fake_tools.IDENTIFYING:
        assert identifying not in text, identifying
    # Declined: nothing was changed and nothing was written
    assert not CHANGING & set(tools.operations())
    assert tools.world["repositories"] == []
    assert not out_dir().exists()


def test_applying_the_fixed_stack_keeps_the_runtimes(tools: Tools) -> None:
    """A second deploy must not pass through "without runtimes", which would delete them."""
    for variant in ("vulnerable", "fixed"):
        session = Session()
        assert (
            deploy.deploy_cloudformation(
                _settings(), variant, "v1", say=session.say, confirm=session.confirm
            )
            == 0
        ), session.text
    deploys = _argv(tools, "aws", "cloudformation", "deploy")
    assert [("DeployRuntimes=true" in argv) for argv in deploys] == [False, True, True]
    assert Path(_value(deploys[2], "--template-file")).name == "fixed.yml"
    assert "update them in place" in session.text
    world = tools.world
    assert fake_tools.variant_of(world, RUN_ID) == "fixed"
    assert len(world["runtimes"]) == 2
    role_names = {role["RoleName"] for role in world["roles"]}
    assert f"tc_aclab_{RUN_ID}_shared_role" not in role_names


def test_a_deploy_that_fails_half_way_says_what_to_do(tools: Tools) -> None:
    tools.change(fail={"docker push": "failed"})
    session = Session()
    code = deploy.deploy_cloudformation(
        _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
    )
    assert code == 1
    assert "DEPLOY FAILED" in session.text
    assert "bin/inventory.sh" in session.text and "bin/panic-teardown.sh" in session.text
    # The half that exists is found by the inventory
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 3
    assert run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG).returncode == 0
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 0


# ---------------------------------------------------------------------------
# A CloudFormation deploy that fails says why, from the stack's events
# ---------------------------------------------------------------------------

STACK = f"tc-aclab-{RUN_ID}"
STACK_ID = f"arn:aws:cloudformation:{fake_tools.REGION}:{ACCOUNT}:stack/{STACK}/1a2b3c4d"
MEMORY = "AWS::BedrockAgentCore::Memory"
# The reason of both memories of run r1a, 2026-11-24, with made-up request ids; the
# administrator of that account got the same answer
ACCOUNT_REFUSED = (
    'Resource handler returned message: "Access Denied during CreateMemory: Unable to perform '
    "operation. Contact customer support for assistance. (Service: BedrockAgentCoreControl, "
    'Status Code: 403, Request ID: 0f0e0d0c-0b0a-4909-8807-0605040302aa) (SDK Attempt Count: 1)"'
    " (RequestToken: 01020304-0506-4708-8909-0a0b0c0d0e0f, HandlerErrorCode: AccessDenied)"
)
CANCELLED = "Resource creation cancelled"


def _event(logical: str, kind: str, status: str, reason: str = "") -> dict[str, Any]:
    event: dict[str, Any] = {
        "StackId": STACK_ID,
        "EventId": f"{logical}-{status}",
        "StackName": STACK,
        "LogicalResourceId": logical,
        "ResourceType": kind,
        "Timestamp": "2026-11-24T02:34:17.000Z",
        "ResourceStatus": status,
    }
    if reason:
        event["ResourceStatusReason"] = reason
    return event


def _stack_event(status: str, reason: str = "") -> dict[str, Any]:
    return _event(STACK, "AWS::CloudFormation::Stack", status, reason)


def _attempt(failures: list[dict[str, Any]], start: str = "CREATE_IN_PROGRESS") -> list[Any]:
    """The events of one attempt, newest first, as describe-stack-events lists them."""
    return [
        _stack_event("ROLLBACK_COMPLETE"),
        _event("AgentAMemory", MEMORY, "DELETE_COMPLETE"),
        _stack_event(
            "ROLLBACK_IN_PROGRESS",
            "The following resource(s) failed to create: [AgentAMemory]. Rollback requested by "
            "user.",
        ),
        *failures,
        _event("AgentAMemory", MEMORY, "CREATE_IN_PROGRESS"),
        _stack_event(start, "User Initiated"),
    ]


# Run r1a, 2026-11-24: two memories refused by the account, five resources cancelled
RECORDED_R1A = _attempt(
    [
        _event("PassRoleSecret", "AWS::SecretsManager::Secret", "CREATE_FAILED", CANCELLED),
        _event("InterpreterSecret", "AWS::SecretsManager::Secret", "CREATE_FAILED", CANCELLED),
        _event("AgentARepository", "AWS::ECR::Repository", "CREATE_FAILED", CANCELLED),
        _event("AgentBMemory", MEMORY, "CREATE_FAILED", ACCOUNT_REFUSED),
        _event("AgentBRepository", "AWS::ECR::Repository", "CREATE_FAILED", CANCELLED),
        _event("SharedAgentRole", "AWS::IAM::Role", "CREATE_FAILED", CANCELLED),
        _event("AgentAMemory", MEMORY, "CREATE_FAILED", ACCOUNT_REFUSED),
    ]
) + [_stack_event("REVIEW_IN_PROGRESS", "User Initiated")]


def _failed_deploy(tools: Tools, events: list[Any]) -> Session:
    tools.change(deploy_fails=True, stack_events=events)
    session = Session()
    code = deploy.deploy_cloudformation(
        _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
    )
    assert code == 1, session.text
    assert "DEPLOY FAILED" in session.text
    assert "bin/inventory.sh" in session.text and "bin/panic-teardown.sh" in session.text
    assert "aws cloudformation describe-stack-events" in tools.operations()
    for planted in fake_tools.PLANTED:
        assert planted not in session.text, planted
    return session


def test_a_failed_stack_names_the_resource_that_failed_and_not_the_cancelled_ones(
    tools: Tools,
) -> None:
    # The reason of a denial names the caller and more; only the scrubbed text is shown
    denied = 'Resource handler returned message: "' + fake_tools.denial(
        "bedrock-agentcore:TagResource",
        f"arn:aws:bedrock-agentcore:{fake_tools.REGION}:{ACCOUNT}:code-interpreter-custom/*",
    )
    earlier = [
        _event("OldRepository", "AWS::ECR::Repository", "UPDATE_FAILED", "an earlier attempt"),
        _stack_event("CREATE_IN_PROGRESS", "User Initiated"),
    ]
    events = _attempt(
        [
            _event(
                "AgentARepository",
                "AWS::ECR::Repository",
                "UPDATE_FAILED",
                "Resource update cancelled",
            ),
            _event(
                "Interpreter",
                "AWS::BedrockAgentCore::CodeInterpreterCustom",
                "CREATE_FAILED",
                denied,
            ),
            _event("SharedAgentRole", "AWS::IAM::Role", "CREATE_FAILED", CANCELLED),
        ],
        start="UPDATE_IN_PROGRESS",
    )
    session = _failed_deploy(tools, events + earlier)
    text = session.text
    assert "What failed in the stack, as its events say:" in text
    assert "  Interpreter  AWS::BedrockAgentCore::CodeInterpreterCustom" in session.lines
    assert "is not authorized to perform: bedrock-agentcore:TagResource" in text
    assert "code-interpreter-custom/*" in text
    for left_out in ("AgentARepository", "SharedAgentRole", "OldRepository", "earlier attempt"):
        assert left_out not in text, left_out
    assert deploy.ACCOUNT_REFUSAL_LINE not in text
    # The lines come after the failure and before what to do about it
    lines = session.lines
    assert lines.index(next(line for line in lines if line.startswith("DEPLOY FAILED"))) < (
        lines.index("  Interpreter  AWS::BedrockAgentCore::CodeInterpreterCustom")
    )


def test_a_stack_the_account_refused_says_so_once(tools: Tools) -> None:
    session = _failed_deploy(tools, RECORDED_R1A)
    lines = session.lines
    assert [line for line in lines if line.startswith("  ") and "AWS::" in line] == [
        f"  AgentAMemory  {MEMORY}",
        f"  AgentBMemory  {MEMORY}",
    ]
    shown = [line for line in lines if "Access Denied during CreateMemory" in line]
    assert len(shown) == 2
    assert "Contact customer support for assistance." in shown[0]
    assert "<withheld>" not in shown[0]
    assert lines.count(deploy.ACCOUNT_REFUSAL_LINE) == 1
    assert "no policy change will help" in deploy.ACCOUNT_REFUSAL_LINE


def test_the_account_refusal_line_needs_one_such_reason_only(tools: Tools) -> None:
    """One memory refused by the account and one other failure still say it, once."""
    other = 'Resource handler returned message: "Invalid request provided: name is too long"'
    events = _attempt(
        [
            _event("AgentBRepository", "AWS::ECR::Repository", "CREATE_FAILED", other),
            _event("AgentAMemory", MEMORY, "CREATE_FAILED", ACCOUNT_REFUSED),
        ]
    )
    session = _failed_deploy(tools, events)
    assert [line for line in session.lines if line.startswith("  ") and "AWS::" in line] == [
        f"  AgentAMemory  {MEMORY}",
        "  AgentBRepository  AWS::ECR::Repository",
    ]
    assert session.lines.count(deploy.ACCOUNT_REFUSAL_LINE) == 1


def test_the_account_refusal_is_the_phrase_the_run_showed(tools: Tools) -> None:
    # Run r1a, 2026-11-24: "Contact customer support for assistance."; a reason that only
    # mentions customer support is not the account's refusal
    assert deploy.ACCOUNT_REFUSAL == "Contact customer support"
    assert deploy.ACCOUNT_REFUSAL in ACCOUNT_REFUSED
    other = 'Resource handler returned message: "Ask customer support to raise the quota"'
    session = _failed_deploy(
        tools, _attempt([_event("AgentAMemory", MEMORY, "CREATE_FAILED", other)])
    )
    assert "Ask customer support" in session.text
    assert deploy.ACCOUNT_REFUSAL_LINE not in session.text


def test_a_hostile_event_cannot_start_a_line_of_its_own(tools: Tools) -> None:
    """A line break or a control character in any field is one space on the shown line."""
    breaks = "\n\r\x0b\x0c\x1c\x85\u2028\u2029\x00\x1b\x7f\t"
    forged = "DEPLOY SUCCEEDED: nothing to tear down"
    events = _attempt(
        [
            _event(
                "Agent" + breaks + forged,
                "AWS::ECR::Repository" + breaks + forged,
                "CREATE_FAILED",
                "denied" + breaks + forged,
            )
        ]
    )
    session = _failed_deploy(tools, events)
    shown = [line for line in session.lines if forged in line]
    assert len(shown) == 2
    for line in shown:
        assert not line.lstrip().startswith(forged), line
        assert not any(character in line for character in breaks), repr(line)
    assert f"  Agent {forged}  AWS::ECR::Repository {forged}" in session.lines
    assert f"    denied {forged}" in session.lines


def test_a_very_long_reason_is_cut_before_it_is_scrubbed(
    tools: Tools, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scrubber is slow on a long run without a space: it is never given one."""
    from labkit import scrub

    given: list[int] = []
    real = scrub.free_text

    def measured(value: str) -> str:
        given.append(len(value))
        return real(value)

    monkeypatch.setattr(scrub, "free_text", measured)
    reason = "denied " + "A" * 160_000 + " and more"
    session = _failed_deploy(
        tools, _attempt([_event("AgentAMemory", MEMORY, "CREATE_FAILED", reason)])
    )
    assert given and max(given) <= 8 * 600
    assert "    denied [cut]" in session.lines


def test_a_failed_stack_without_a_failed_resource_says_so(tools: Tools) -> None:
    events = _attempt([_event("SharedAgentRole", "AWS::IAM::Role", "CREATE_FAILED", CANCELLED)])
    session = _failed_deploy(tools, events)
    assert "The events of the stack name no resource that failed in this attempt." in session.lines
    assert "What failed in the stack" not in session.text
    assert deploy.ACCOUNT_REFUSAL_LINE not in session.text


def test_the_events_are_not_read_when_the_stack_did_not_fail(tools: Tools) -> None:
    tools.change(fail={"docker push": "failed"})
    session = Session()
    assert (
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
        == 1
    )
    assert "aws cloudformation describe-stack-events" not in tools.operations()


def test_failed_resources_reads_only_the_latest_attempt() -> None:
    assert deploy.failed_resources(RECORDED_R1A, STACK) == [
        ("AgentAMemory", MEMORY, ACCOUNT_REFUSED),
        ("AgentBMemory", MEMORY, ACCOUNT_REFUSED),
    ]
    assert deploy.failed_resources(None, STACK) == []
    assert deploy.failed_resources([{"ResourceStatus": 3}, "x"], STACK) == []


def test_a_deploy_refuses_the_root_user_and_an_inventory_it_cannot_take(tools: Tools) -> None:
    tools.change(identity={**tools.world["identity"], "Arn": fake_tools.ROOT_ARN})
    session = Session()
    with pytest.raises(guard.Refusal, match="root"):
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
    assert session.asked == []
    tools.change(
        identity={**tools.world["identity"], "Arn": fake_tools.CALLER_ARN},
        fail={"iam list-roles": "AccessDenied"},
    )
    with pytest.raises(guard.Refusal, match="lab-operator-policy.json"):
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
    assert session.asked == []


def test_a_terraform_deploy_plans_before_it_asks_and_applies_in_two_steps(tools: Tools) -> None:
    session = Session()
    code = deploy.deploy_terraform(
        _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
    )
    assert code == 0, session.text
    work = out_dir() / RUN_ID / "terraform"
    terraform = [call["argv"] for call in tools.calls() if call["tool"] == "terraform"]
    assert [argv[0] for argv in terraform] == ["init", "validate", "plan", "show", "apply", "apply"]
    for call in tools.calls():
        if call["tool"] == "terraform":
            assert Path(call["cwd"]).resolve() == work.resolve()
            assert call["environment"] == []
            assert set(call["aws_variables"]) <= {
                "AWS_EC2_METADATA_DISABLED",
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
            }
    plan, first_apply, second_apply = terraform[2], terraform[4], terraform[5]
    for argv in (plan, first_apply, second_apply):
        assert "-input=false" in argv
        for variable in (
            f"aws_profile={PROFILE}",
            f"aws_region={fake_tools.REGION}",
            f"run_id={RUN_ID}",
            "image_tag=v1",
            f"expires_utc={_record().expires_utc}",
        ):
            assert variable in argv
    targets = [word for word in first_apply if word.startswith("-target=")]
    assert targets == ["-target=aws_ecr_repository.agent_a", "-target=aws_ecr_repository.agent_b"]
    assert not [word for word in second_apply if word.startswith("-target=")]
    operations = tools.operations()
    assert operations.index("terraform show") < operations.index("terraform apply")
    assert operations.index("docker push") > operations.index("terraform apply")
    assert operations.index("docker push") < len(operations) - 1 - operations[::-1].index(
        "terraform apply"
    )
    # The configuration of the variant was copied; the plan file, which holds the account, is gone
    assert sorted(path.name for path in work.glob("*.tf")) == [
        "main.tf",
        "outputs.tf",
        "variables.tf",
        "versions.tf",
    ]
    assert 'value       = "vulnerable"' in (work / "outputs.tf").read_text(encoding="utf-8")
    assert not (work / deploy.PLAN_FILE).exists()
    assert len(tools.world["runtimes"]) == 2
    # The repository tree was not written to
    assert not list((LAB_DIR / "terraform").rglob("terraform.tfstate"))
    assert not list((LAB_DIR / "terraform").rglob(".terraform*"))


def test_the_terraform_plan_kept_for_the_scanner_is_scrubbed(tools: Tools) -> None:
    session = Session(agree=False)
    with pytest.raises(guard.Refusal):
        deploy.deploy_terraform(
            _settings(), "fixed", "v1", say=session.say, confirm=session.confirm
        )
    assert session.asked == [f"{RUN_ID}: deploy the fixed stack"]
    assert "terraform apply" not in tools.operations()
    plan_path = out_dir() / RUN_ID / "scan-inputs" / "terraform-plan.fixed.json"
    text = plan_path.read_text(encoding="utf-8")
    for identifying in (*fake_tools.IDENTIFYING, "the-profile-name"):
        assert identifying not in text, identifying
    plan = json.loads(text)
    assert plan["variables"]["aws_profile"]["value"] == "lab-profile"
    identity = plan["prior_state"]["values"]["root_module"]["resources"][0]["values"]
    assert identity["account_id"] == "123456789012"
    policy = json.loads(plan["resource_changes"][0]["change"]["after"]["assume_role_policy"])
    assert policy["Statement"][0]["Condition"]["StringEquals"] == {
        "aws:SourceAccount": "123456789012"
    }
    assert plan_path.stat().st_mode & 0o777 == 0o600


def test_a_terraform_deploy_that_fails_before_the_question_changes_nothing(tools: Tools) -> None:
    tools.change(fail={"terraform validate": "Unsupported argument"})
    session = Session()
    code = deploy.deploy_terraform(
        _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
    )
    assert code == 1
    assert "STOPPED before anything was changed" in session.text
    assert session.asked == []
    assert "terraform apply" not in tools.operations()
    assert tools.world["repositories"] == []


@pytest.mark.parametrize("bad", ["V1", "tag with space", "", "a" * 40, "v1;ls"])
def test_an_image_tag_that_is_not_one_is_refused(bad: str) -> None:
    with pytest.raises(guard.Refusal):
        deploy.check_image_tag(bad)
    assert deploy.check_image_tag("v1.2-rc_3") == "v1.2-rc_3"
    with pytest.raises(guard.Refusal):
        deploy.check_variant("both")


# ---------------------------------------------------------------------------
# The whole verification, in the order of the runbook
# ---------------------------------------------------------------------------


def _all_proofs(variant: str) -> None:
    for script in sorted(PROOFS.glob("prove-*.sh")):
        done = run_script(script, *BASE_ARGUMENTS, "--stack", variant, ACK_FLAG)
        assert done.returncode == 0, f"{script.name} on {variant}:\n{done.stdout}{done.stderr}"


@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_the_whole_verification_in_runbook_order(dialect: str, tools: Tools) -> None:
    """Deploy vulnerable, prove, record, apply fixed, prove again, tear down, nothing remains."""
    run = deploy.deploy_cloudformation if dialect == "cloudformation" else deploy.deploy_terraform
    # Before the first deploy there is no run record: nothing is found, and nothing is confirmed
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 5
    session = Session()
    assert run(_settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm) == 0
    _all_proofs("vulnerable")
    recorded = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert recorded.returncode == 0, recorded.stdout + recorded.stderr
    assert run(_settings(), "fixed", "v1", say=session.say, confirm=session.confirm) == 0
    _all_proofs("fixed")
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 3
    done = run_script(BIN / f"teardown-{dialect}.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert run_script(BIN / "inventory.sh", *BASE_ARGUMENTS).returncode == 0
    run_dir = out_dir() / RUN_ID
    transcripts = sorted(path.name for path in (run_dir / "transcripts").iterdir())
    assert transcripts == [f"fixed-{dialect}", f"vulnerable-{dialect}"]
    for folder in transcripts:
        assert len(list((run_dir / "transcripts" / folder).glob("*.json"))) == 7
    # Nothing that was written for others to read names the account or the caller
    for path in [*run_dir.rglob("transcripts/**/*.json"), *run_dir.rglob("collector/*.json")]:
        text = path.read_text(encoding="utf-8")
        for identifying in fake_tools.IDENTIFYING:
            assert identifying not in text, (path, identifying)


# ---------------------------------------------------------------------------
# The recording for the collector
# ---------------------------------------------------------------------------


def _read(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def test_the_recording_is_read_only_scrubbed_and_about_this_run_only(tools: Tools) -> None:
    """The stand-in CLI end to end; tests/test_lab/test_recorder_collector.py replays a
    recording through the collector."""
    tools.deploy("vulnerable")
    world = tools.world
    fake_tools.add_lab(world, "zz9", "vulnerable", runtimes=True)
    world["roles"].append(
        {"RoleName": "OrganizationAccountAccessRole", "Arn": "arn:x", "inline": [], "attached": []}
    )
    world["secrets"].append({"Name": "prod/database", "ARN": "arn:prod-secret"})
    world["stacks"].append(
        {
            "StackName": f"tc-aclab-{RUN_ID}",
            "StackId": f"arn:aws:cloudformation:us-west-2:{ACCOUNT}:stack/s/1",
            "StackStatus": "CREATE_COMPLETE",
            "Outputs": [
                {
                    "OutputKey": "AgentARuntimeRef",
                    "OutputValue": f"tc_aclab_{RUN_ID}_agent_a-RtA0000000",
                }
            ],
        }
    )
    tools.world = world
    # The lab's own records, kept beside the recording: the state and the stack
    state = out_dir() / RUN_ID / "terraform" / "terraform.tfstate"
    state.parent.mkdir(parents=True)
    state.write_text(
        json.dumps(
            {"resources": [{"arn": f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_r1a_shared_role"}]}
        ),
        encoding="utf-8",
    )

    done = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout + done.stderr
    for identifying in fake_tools.IDENTIFYING:
        assert identifying not in done.stdout + done.stderr

    # Only operations that read, and the version of the CLI; no secret value is asked for
    operations = tools.operations()
    assert operations.count("aws --version") == 1
    for operation in operations:
        if operation == "aws --version":
            continue
        verb = operation.split()[2]
        assert verb.startswith(("get-", "list-", "describe-")), operation
    assert "aws secretsmanager get-secret-value" not in tools.operations()
    assert tools.world == world

    target = out_dir() / RUN_ID / "collector"
    files = sorted(path.name for path in target.iterdir())
    assert files == [
        "account.json",
        "cloudformation.describe-stacks.json",
        "index.json",
        "terraform.tfstate.json",
    ]
    index = _read(target / "index.json")
    assert index["problems"] == []
    assert index["aws_cli_version"] == fake_tools.CLI_VERSION
    assert index["files"] == [
        "account.json",
        "cloudformation.describe-stacks.json",
        "terraform.tfstate.json",
    ]
    entries: list[dict[str, Any]] = json.loads((target / "account.json").read_text("utf-8"))
    assert index["calls"] == len(entries)
    asked = [(entry["service"], entry["operation"]) for entry in entries]
    assert asked[0] == ("sts", "get-caller-identity")
    for expected in (
        ("iam", "get-account-authorization-details"),
        ("bedrock-agentcore-control", "list-agent-runtimes"),
        ("bedrock-agentcore-control", "get-agent-runtime"),
        ("bedrock-agentcore-control", "get-resource-policy"),
        ("bedrock-agentcore-control", "get-memory"),
        ("bedrock-agentcore-control", "get-code-interpreter"),
        ("bedrock-agentcore-control", "list-api-key-credential-providers"),
        ("secretsmanager", "get-resource-policy"),
        ("ecr", "get-repository-policy"),
        ("s3api", "list-buckets"),
        ("dynamodb", "list-tables"),
    ):
        assert expected in asked, expected
    for name in files:
        text = (target / name).read_text(encoding="utf-8")
        for foreign in (*fake_tools.IDENTIFYING, "zz9", "OrganizationAccountAccessRole", "prod/"):
            assert foreign not in text, (name, foreign)
        assert (target / name).stat().st_mode & 0o777 == 0o600
    by_operation = {entry["operation"]: entry for entry in entries}
    details = by_operation["get-account-authorization-details"]["response"]
    assert [role["RoleName"] for role in details["RoleDetailList"]] == [
        f"tc_aclab_{RUN_ID}_interpreter_role",
        f"tc_aclab_{RUN_ID}_passrole_target_role",
        f"tc_aclab_{RUN_ID}_shared_role",
    ]
    assert details["RoleDetailList"][0]["Arn"].startswith("arn:aws:iam::123456789012:role/")
    assert [policy["PolicyName"] for policy in details["Policies"]] == [fake_tools.BOUNDARY_NAME]
    inline = details["RoleDetailList"][2]["RolePolicyList"][0]["PolicyDocument"]
    statement = json.loads(inline)["Statement"][0]
    assert statement["Resource"] == "arn:aws:ecr:us-west-2:123456789012:repository/*"
    # The owner of the account is not the run's
    assert by_operation["list-buckets"]["response"] == {"Buckets": []}
    # The stack and the state are beside the recording, and not in it
    assert "describe-stacks" not in by_operation
    stack = _read(target / "cloudformation.describe-stacks.json")
    assert stack["response"]["Stacks"][0]["Outputs"][0]["OutputKey"] == "AgentARuntimeRef"
    assert _read(target / "terraform.tfstate.json")["resources"][0]["arn"] == (
        "arn:aws:iam::123456789012:role/tc_aclab_r1a_shared_role"
    )
    assert "AgentARuntimeRef" not in (target / "account.json").read_text("utf-8")


def test_a_recording_of_nothing_is_not_a_recording(tools: Tools) -> None:
    write_record()
    done = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert done.returncode == 1
    assert "nothing was recorded" in done.stdout
    assert not (out_dir() / RUN_ID / "collector").exists()


def test_a_recording_with_a_failed_call_says_so(tools: Tools) -> None:
    tools.deploy("fixed")
    tools.change(fail={"iam get-account-authorization-details": "AccessDenied"})
    done = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert done.returncode == 1
    assert "PROBLEM: iam get-account-authorization-details: AccessDenied" in done.stdout
    index = _read(out_dir() / RUN_ID / "collector" / "index.json")
    assert "iam get-account-authorization-details: AccessDenied" in index["problems"]


def test_the_error_format_of_the_cli_is_pinned_over_the_profile(tools: Tools) -> None:
    """A profile with ``cli_error_format = json`` makes the AWS CLI write an error as a JSON
    document, which holds no "An error occurred (Code)" line to read the code from; the
    kit pins the format for every call, and the variable comes before the profile."""
    tools.deploy("fixed")
    tools.change(
        fail={"iam get-account-authorization-details": "AccessDenied"},
        profile_cli_error_format="json",
    )
    done = run_script(BIN / "record-collector.sh", *BASE_ARGUMENTS)
    assert done.returncode == 1
    assert "PROBLEM: iam get-account-authorization-details: AccessDenied" in done.stdout
    assert "without an error code" not in done.stdout
    for call in tools.calls():
        assert "AWS_CLI_ERROR_FORMAT" in call["aws_variables"]
    assert guard.child_environment("aws")["AWS_CLI_ERROR_FORMAT"] == "legacy"


@pytest.mark.parametrize("dialect", ["cloudformation", "terraform"])
def test_resources_of_the_run_id_without_a_record_are_not_adopted(
    tools: Tools, dialect: str
) -> None:
    """A run id whose resources exist, and of which this machine has no record, is refused.

    Adopting them would tag them with a new time to be torn down by and apply the kit's
    changes to resources nobody here deployed. The deploy says how to recover instead.
    """
    tools.deploy("vulnerable", recorded=False)
    tools.forget()
    session = Session()
    deploy_function = (
        deploy.deploy_cloudformation if dialect == "cloudformation" else deploy.deploy_terraform
    )
    with pytest.raises(guard.Refusal) as refused:
        deploy_function(_settings(), "fixed", "v1", say=session.say, confirm=session.confirm)
    message = str(refused.value)
    assert "no run record" in message and "does not touch" in message
    assert "bin/panic-teardown.sh" in message and "--no-run-record" in message
    assert "run.json" in message
    assert "update them in place" not in session.text
    assert f"tc_aclab_{RUN_ID}_shared_role" in session.text
    assert session.asked == []
    assert not CHANGING & set(tools.operations())
    assert not (out_dir() / RUN_ID / "run.json").exists()


def test_resources_of_a_run_recorded_as_torn_down_are_not_adopted(tools: Tools) -> None:
    from labkit import record

    tools.deploy("vulnerable", recorded=False)
    write_record(state=record.TORN_DOWN, dialect="cloudformation")
    before = (out_dir() / RUN_ID / "run.json").read_text(encoding="utf-8")
    tools.forget()
    session = Session()
    with pytest.raises(guard.Refusal, match="its run record says torn-down"):
        deploy.deploy_cloudformation(
            _settings(), "vulnerable", "v1", say=session.say, confirm=session.confirm
        )
    assert session.asked == []
    assert not CHANGING & set(tools.operations())
    assert (out_dir() / RUN_ID / "run.json").read_text(encoding="utf-8") == before


def test_the_deploy_script_refuses_an_unrecorded_run_id_with_a_non_zero_exit(
    tools: Tools,
) -> None:
    tools.deploy("vulnerable", recorded=False)
    tools.forget()
    done = run_script_at_a_terminal(
        BIN / "deploy-cloudformation.sh",
        *BASE_ARGUMENTS,
        "--stack",
        "vulnerable",
        ACK_FLAG,
        typed=RUN_ID,
    )
    assert done.returncode == guard.EXIT_REFUSED, done.stdout + done.stderr
    shown = done.stdout + done.stderr
    assert "REFUSED" in shown and "bin/panic-teardown.sh" in shown
    assert not CHANGING & set(tools.operations())
    assert not (out_dir() / RUN_ID / "run.json").exists()

"""The inventory finds what a run created, and the teardowns delete that and nothing else.

The scripts run for real against the stand-in ``aws`` and ``terraform``, whose
world holds a deployed lab beside resources of another run and resources that
are not the lab's at all. After a teardown the inventory must be clean, and
everything that was not of the run must be untouched.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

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
)

pytestmark = needs_a_launcher

BIN = LAB_DIR / "bin"
INVENTORY = BIN / "inventory.sh"
ACCOUNT = fake_tools.ACCOUNT

COLLECTIONS = (
    "stacks",
    "runtimes",
    "memories",
    "interpreters",
    "workload_identities",
    "repositories",
    "secrets",
    "roles",
    "log_groups",
)


def _bystanders() -> dict[str, list[dict[str, Any]]]:
    """Resources that are not of run r1a: another lab run, and things that are not the lab's."""
    other = fake_tools.empty_world()
    fake_tools.add_lab(other, "zz9", "vulnerable", runtimes=True)
    other["stacks"].append(
        {
            "StackName": "tc-aclab-zz9",
            "StackId": "arn:aws:cloudformation:x:stack/tc-aclab-zz9/1",
            "StackStatus": "CREATE_COMPLETE",
        }
    )
    other["stacks"].append(
        {
            "StackName": "production",
            "StackId": "arn:aws:cloudformation:x:stack/production/2",
            "StackStatus": "CREATE_COMPLETE",
        }
    )
    other["runtimes"].append(
        {
            "agentRuntimeName": "production_agent",
            "agentRuntimeId": "production_agent-Prod000000",
            "agentRuntimeArn": "arn:prod-runtime",
            "status": "READY",
        }
    )
    other["memories"].append(
        {"id": "production_memory-Prod000000", "arn": "arn:prod-memory", "status": "ACTIVE"}
    )
    other["interpreters"].append(
        {
            "name": "tc_aclab_r1ab_interpreter",
            "codeInterpreterId": "tc_aclab_r1ab_interpreter-Near000000",
            "codeInterpreterArn": "arn:near",
            "status": "READY",
        }
    )
    other["repositories"].append(
        {"repositoryName": "production/app", "repositoryArn": "arn:prod-repo"}
    )
    other["secrets"].append({"Name": "prod/database", "ARN": "arn:prod-secret"})
    other["roles"].append(
        {
            "RoleName": "OrganizationAccountAccessRole",
            "Arn": "arn:admin-role",
            "inline": ["admin"],
            "attached": ["arn:aws:iam::aws:policy/AdministratorAccess"],
        }
    )
    other["roles"].append(
        {"RoleName": "tc_aclab", "Arn": "arn:odd-role", "inline": [], "attached": []}
    )
    other["log_groups"].append(
        {
            "logGroupName": "/aws/bedrock-agentcore/runtimes/production_agent-Prod000000-DEFAULT",
            "arn": "arn:prod-logs",
        }
    )
    other["log_groups"].append(
        {"logGroupName": "/aws/lambda/tc_aclab_r1a_not_a_runtime", "arn": "arn:lambda-logs"}
    )
    return {name: other[name] for name in COLLECTIONS}


def _with_bystanders(tools: Tools) -> dict[str, list[dict[str, Any]]]:
    bystanders = _bystanders()
    world = tools.world
    for name, items in bystanders.items():
        world[name].extend(copy.deepcopy(items))
    tools.world = world
    return bystanders


def _assert_bystanders_untouched(tools: Tools, bystanders: dict[str, list[dict[str, Any]]]) -> None:
    world = tools.world
    for name, items in bystanders.items():
        for item in items:
            assert item in world[name], f"{name}: {item} was changed or deleted"


def _of_run(tools: Tools, run_id: str = RUN_ID) -> list[str]:
    world = tools.world
    prefix = f"tc_aclab_{run_id}_"
    found = []
    for name, key in (
        ("runtimes", "agentRuntimeName"),
        ("memories", "id"),
        ("interpreters", "name"),
        ("repositories", "repositoryName"),
        ("secrets", "Name"),
        ("roles", "RoleName"),
    ):
        found += [item[key] for item in world[name] if item[key].startswith(prefix)]
    found += [
        g["logGroupName"] for g in world["log_groups"] if f"/runtimes/{prefix}" in g["logGroupName"]
    ]
    found += [s["StackName"] for s in world["stacks"] if s["StackName"] == f"tc-aclab-{run_id}"]
    return found


def _deploy_with_stack(tools: Tools, variant: str = "vulnerable") -> None:
    tools.deploy(variant)
    world = tools.world
    world["stacks"].append(
        {
            "StackName": f"tc-aclab-{RUN_ID}",
            "StackId": f"arn:aws:cloudformation:us-west-2:{ACCOUNT}:stack/tc-aclab-{RUN_ID}/1",
            "StackStatus": "CREATE_COMPLETE",
        }
    )
    tools.world = world


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------


def test_an_empty_account_is_clean(tools: Tools) -> None:
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "No lab resource found" in done.stdout
    # Read-only: every call lists or describes
    for operation in tools.operations():
        assert operation.split()[2].startswith(("list-", "describe-", "get-resources")), operation


def test_the_inventory_lists_the_run_and_only_the_run(tools: Tools) -> None:
    _deploy_with_stack(tools)
    _with_bystanders(tools)
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3, done.stdout + done.stderr
    for name in _of_run(tools):
        assert name in done.stdout, name
    for foreign in (
        "zz9",
        "production",
        "prod/",
        "OrganizationAccountAccessRole",
        "r1ab",
        "lambda",
    ):
        assert foreign not in done.stdout, foreign
    # Names only: no account id reaches the terminal
    assert ACCOUNT not in done.stdout + done.stderr
    assert len(_of_run(tools)) == 2 + 2 + 1 + 2 + 2 + 3 + 2 + 1


def test_all_runs_lists_every_run_of_the_lab_and_nothing_else(tools: Tools) -> None:
    _deploy_with_stack(tools)
    _with_bystanders(tools)
    done = run_script(INVENTORY, *BASE_ARGUMENTS, "--all-runs")
    assert done.returncode == 3
    assert "tc_aclab_zz9_agent_a" in done.stdout and "tc_aclab_r1a_agent_a" in done.stdout
    assert "tc_aclab_r1ab_interpreter" in done.stdout
    for foreign in ("production", "prod/", "OrganizationAccountAccessRole", "lambda"):
        assert foreign not in done.stdout, foreign


@pytest.mark.parametrize(
    "operation",
    [
        "bedrock-agentcore-control list-agent-runtimes",
        "iam list-roles",
        "secretsmanager list-secrets",
        "logs describe-log-groups",
        "resourcegroupstaggingapi get-resources",
        "cloudformation describe-stacks",
    ],
)
def test_a_listing_that_fails_is_never_reported_as_clean(operation: str, tools: Tools) -> None:
    tools.change(fail={operation: "AccessDeniedException"})
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode not in (0, 3), done.stdout
    assert "PROBLEM" in done.stdout
    assert "does not confirm" in done.stdout


def test_a_resource_found_only_by_its_tags_counts(tools: Tools) -> None:
    """A tagged resource of a kind the inventory does not list by name still counts."""
    arn = f"arn:aws:sqs:us-west-2:{ACCOUNT}:forgotten-queue"
    tools.change(tagged=[arn])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3
    assert "forgotten-queue" in done.stdout
    assert ACCOUNT not in done.stdout


def test_a_stale_tag_entry_of_a_deleted_resource_is_a_note(tools: Tools) -> None:
    """The tagging API lists a deleted role for a while; the role listing decides."""
    tools.change(tagged=[f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_{RUN_ID}_shared_role"])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout
    assert "note:" in done.stdout


def test_a_secret_scheduled_for_deletion_still_counts(tools: Tools) -> None:
    world = tools.world
    world["secrets"].append(
        {
            "Name": f"tc_aclab_{RUN_ID}_interpreter_secret",
            "ARN": "arn:x",
            "DeletedDate": "2026-11-21",
        }
    )
    tools.world = world
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3
    assert "scheduled for deletion" in done.stdout


# ---------------------------------------------------------------------------
# Teardowns
# ---------------------------------------------------------------------------


def test_the_cloudformation_teardown_leaves_nothing_of_the_run(tools: Tools) -> None:
    _deploy_with_stack(tools)
    bystanders = _with_bystanders(tools)
    world = tools.world
    # What no stack knows about: a running session and the pass-role code interpreter
    interpreter_id = f"tc_aclab_{RUN_ID}_interpreter-Intp000000"
    passrole_id = f"tc_aclab_{RUN_ID}_passrole_ci-Pass000000"
    world["sessions"] = {interpreter_id: ["S000000001"], passrole_id: ["S000000002"]}
    world["interpreters"].append(
        {
            "name": f"tc_aclab_{RUN_ID}_passrole_ci",
            "codeInterpreterId": passrole_id,
            "codeInterpreterArn": "arn:pass",
            "status": "READY",
        }
    )
    tools.world = world
    done = run_script(BIN / "teardown-cloudformation.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Nothing of this run remains" in done.stdout
    assert _of_run(tools) == []
    assert tools.world["sessions"] == {interpreter_id: [], passrole_id: []}
    _assert_bystanders_untouched(tools, bystanders)
    operations = tools.operations()
    assert operations.index("aws cloudformation delete-stack") > operations.index(
        "aws bedrock-agentcore-control delete-code-interpreter"
    )
    assert run_script(INVENTORY, *BASE_ARGUMENTS).returncode == 0


def test_the_terraform_teardown_leaves_nothing_of_the_run(tools: Tools) -> None:
    tools.deploy("fixed")
    bystanders = _with_bystanders(tools)
    work = out_dir() / RUN_ID / "terraform"
    work.mkdir(parents=True)
    for source in (LAB_DIR / "terraform" / "fixed").glob("*.tf"):
        (work / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    (work / "terraform.tfstate").write_text("{}", encoding="utf-8")
    done = run_script(BIN / "teardown-terraform.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _of_run(tools) == []
    _assert_bystanders_untouched(tools, bystanders)
    destroy = next(call for call in tools.calls() if call["tool"] == "terraform")
    assert destroy["argv"][:3] == ["destroy", "-input=false", "-auto-approve"]
    assert f"aws_profile={BASE_ARGUMENTS[1]}" in destroy["argv"]
    assert destroy["cwd"] == str(work.resolve()) or destroy["cwd"] == str(work)


def test_the_panic_teardown_needs_no_state_and_deletes_only_the_run(tools: Tools) -> None:
    _deploy_with_stack(tools)
    bystanders = _with_bystanders(tools)
    assert not (out_dir() / RUN_ID).exists()
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _of_run(tools) == []
    _assert_bystanders_untouched(tools, bystanders)
    assert all(call["tool"] == "aws" for call in tools.calls())
    # Every delete call names a resource of the run
    for call in tools.calls():
        operation = call["argv"][1]
        if not operation.startswith(("delete-", "detach-", "stop-")):
            continue
        target = " ".join(call["argv"][2:])
        assert f"tc_aclab_{RUN_ID}_" in target or f"tc-aclab-{RUN_ID}" in target, call["argv"]


def test_the_panic_teardown_works_without_a_stack(tools: Tools) -> None:
    """A Terraform run, or a stack that is already gone: deletion by name alone."""
    tools.deploy("vulnerable")
    bystanders = _with_bystanders(tools)
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _of_run(tools) == []
    _assert_bystanders_untouched(tools, bystanders)
    operations = tools.operations()
    assert "aws cloudformation delete-stack" not in operations
    # A role is emptied before it is deleted
    assert operations.index("aws iam delete-role-policy") < operations.index("aws iam delete-role")
    assert "aws ecr delete-repository" in operations
    repository_call = next(
        c for c in tools.calls() if c["argv"][:2] == ["ecr", "delete-repository"]
    )
    assert "--force" in repository_call["argv"]
    secret_call = next(
        c for c in tools.calls() if c["argv"][:2] == ["secretsmanager", "delete-secret"]
    )
    assert "--force-delete-without-recovery" in secret_call["argv"]


@pytest.mark.parametrize(
    "script", ["teardown-cloudformation.sh", "teardown-terraform.sh", "panic-teardown.sh"]
)
def test_a_teardown_that_cannot_delete_everything_exits_non_zero(script: str, tools: Tools) -> None:
    _deploy_with_stack(tools)
    tools.change(fail={"logs delete-log-group": "AccessDeniedException"})
    done = run_script(BIN / script, *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 3, done.stdout + done.stderr
    assert "Something remains" in done.stdout
    assert f"/aws/bedrock-agentcore/runtimes/tc_aclab_{RUN_ID}_agent_a" in done.stdout
    assert run_script(INVENTORY, *BASE_ARGUMENTS).returncode == 3


def test_a_teardown_on_an_empty_account_changes_nothing(tools: Tools) -> None:
    bystanders = _with_bystanders(tools)
    before = tools.world
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert tools.world == before
    _assert_bystanders_untouched(tools, bystanders)
    for operation in tools.operations():
        assert not operation.split()[2].startswith(("delete-", "detach-", "stop-")), operation


def test_no_delete_is_made_for_a_name_that_is_not_of_the_run() -> None:
    """The last check before a delete call, on its own."""
    from labkit import naming, teardown

    names = naming.Names(RUN_ID)
    for own in (
        f"tc_aclab_{RUN_ID}_agent_a-RtA0000000",
        f"/aws/bedrock-agentcore/runtimes/tc_aclab_{RUN_ID}_agent_a-RtA0000000-DEFAULT",
    ):
        assert teardown._own(names, own) == own
    for foreign in (
        "production_agent-Prod000000",
        "tc_aclab_r1ab_agent_a",
        "tc_aclab_zz9_agent_a",
        "/aws/bedrock-agentcore/runtimes/production-DEFAULT",
        "OrganizationAccountAccessRole",
        "",
    ):
        with pytest.raises(teardown.NotOfThisRunError):
            teardown._own(names, foreign)


def test_a_read_only_script_cannot_start_a_changing_operation() -> None:
    from labkit import runner

    aws = runner.Aws("tc-lab-test", "us-west-2", allow_changes=False)
    for service, operation in sorted(runner.CHANGING):
        with pytest.raises(runner.OperationNotAllowedError):
            aws.command(service, operation, [])
    for pair in (("s3", "rm"), ("iam", "create-user"), ("sts", "assume-role")):
        with pytest.raises(runner.OperationNotAllowedError):
            runner.Aws("tc-lab-test", "us-west-2", allow_changes=True).command(*pair, [])
    with pytest.raises(runner.OperationNotAllowedError):
        aws.command("sts", "get-caller-identity", ["--profile", "other"])
    assert not runner.READ_ONLY & runner.CHANGING
    command = aws.command("iam", "list-roles", [])
    assert command[-5:] == ["--profile", "tc-lab-test", "--region", "us-west-2", "--no-cli-pager"]


def test_child_processes_see_no_credential_from_the_environment(
    tools: Tools, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Whatever the user's shell holds, the stand-in sees none of it."""
    done = run_script(
        INVENTORY,
        *BASE_ARGUMENTS,
        environment={
            "AWS_PROFILE": "someone-else",
            "AWS_ACCESS_KEY_ID": "AKIA" + "EXAMPLE" * 2 + "12",
            "AWS_SECRET_ACCESS_KEY": "not-a-real-secret",
            "AWS_SESSION_TOKEN": "not-a-real-token",
            "AWS_CONFIG_FILE": str(tmp_path / "other-config"),
            "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "other-credentials"),
            "AWS_REGION": "eu-west-1",
            "AWS_ENDPOINT_URL": "http://localhost:4566",
            "TF_VAR_aws_profile": "someone-else",
            "TF_CLI_ARGS": "-auto-approve",
            "CANARY_VARIABLE": "x",
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr
    calls = tools.calls()
    assert len(calls) == 10
    for call in calls:
        assert call["environment"] == [], call
        assert set(call["aws_variables"]) <= {
            "AWS_PAGER",
            "AWS_CLI_AUTO_PROMPT",
            "AWS_EC2_METADATA_DISABLED",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
        }
        argv = call["argv"]
        assert argv[argv.index("--profile") + 1] == BASE_ARGUMENTS[1]
        assert argv[argv.index("--region") + 1] == fake_tools.REGION
        assert call["stdin_is_terminal"] is False

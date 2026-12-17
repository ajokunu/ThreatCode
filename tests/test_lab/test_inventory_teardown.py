"""The inventory finds what a run created, and the teardowns delete that and nothing else.

The scripts run for real against the stand-in ``aws`` and ``terraform``, whose
world holds a deployed lab beside resources of another run and resources that
are not the lab's at all. After a teardown the inventory must be clean, and
everything that was not of the run must be untouched.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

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
    settings_for,
    write_record,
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
            "Tags": fake_tools.tag_list(fake_tools.lab_tags(RUN_ID)),
        }
    )
    tools.world = world


def _record_state() -> str:
    from labkit import record

    found = record.load(settings_for())
    assert found is not None
    return str(found.state)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------


def test_a_recorded_run_of_which_nothing_is_left_is_clean(tools: Tools) -> None:
    write_record()
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "No lab resource found" in done.stdout
    assert "nothing of this run remains" in done.stdout
    # Read-only: every call lists or describes, after asking who the caller is
    operations = tools.operations()
    assert operations[0] == "aws sts get-caller-identity"
    for operation in operations[1:]:
        assert operation.split()[2].startswith(("list-", "describe-", "get-resources")), operation
    # The record now says so, and the reminder and the overdue command go by it
    assert _record_state() == "torn-down"


def test_an_empty_region_without_a_run_record_is_never_called_clean(tools: Tools) -> None:
    """Without a record the inventory cannot know that it looked where the run lives."""
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 5, done.stdout + done.stderr
    assert "No lab resource found" in done.stdout
    assert "There is no run record" in done.stdout
    assert "does not confirm" in done.stdout
    assert "nothing of this run remains" not in done.stdout.lower()
    assert not (out_dir() / RUN_ID).exists()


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
    # 1 (EXIT_FAILED): neither 0, nothing remains, nor 3, what remains was listed
    assert done.returncode == 1, done.stdout
    assert "PROBLEM" in done.stdout
    assert "does not confirm" in done.stdout


def test_a_resource_found_only_by_its_tags_counts(tools: Tools) -> None:
    """A tagged resource of a kind the inventory does not list by name still counts."""
    write_record()
    arn = f"arn:aws:sqs:us-west-2:{ACCOUNT}:forgotten-zx81"
    tools.change(tagged=[arn])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3
    # Its service is told; its name has no shape that is known to be harmless
    assert "tagged-resource  sqs <withheld>" in done.stdout
    assert "aws resourcegroupstaggingapi get-resources" in done.stdout
    assert "zx81" not in done.stdout
    assert ACCOUNT not in done.stdout
    assert _record_state() == "deployed"


def test_the_tag_listing_asks_for_the_tags_of_this_run_and_trusts_no_wider_answer(
    tools: Tools,
) -> None:
    write_record()
    other = {
        "arn": f"arn:aws:sqs:us-west-2:{ACCOUNT}:queue-of-another-run",
        "tags": fake_tools.lab_tags("zz9"),
    }
    stranger = {"arn": f"arn:aws:sqs:us-west-2:{ACCOUNT}:untagged-queue", "tags": {}}
    tools.change(tagged=[other, stranger])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout
    (call,) = [
        c for c in tools.calls() if c["argv"][:2] == ["resourcegroupstaggingapi", "get-resources"]
    ]
    filters = call["argv"][call["argv"].index("--tag-filters") + 1 :][:2]
    assert filters == ["Key=Project,Values=threatcode-agentcore-lab", f"Key=RunId,Values={RUN_ID}"]
    # A tagging API that answers with more than was asked for is not taken on trust
    write_record()
    tools.change(tagging_ignores_filters=True)
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout
    assert "queue" not in done.stdout
    # Every run: the project tag alone is asked for, and both tagged queues count
    done = run_script(INVENTORY, *BASE_ARGUMENTS, "--all-runs")
    assert done.returncode == 3


def test_a_stale_tag_entry_of_a_deleted_resource_is_a_note(tools: Tools) -> None:
    """The tagging API lists a deleted role for a while; the role listing decides."""
    write_record()
    tools.change(tagged=[f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_{RUN_ID}_shared_role"])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout
    assert "note:" in done.stdout


def _runtime_arns(tools: Tools) -> list[str]:
    return [runtime["agentRuntimeArn"] for runtime in tools.world["runtimes"]]


def test_the_default_endpoint_of_a_live_runtime_is_neither_a_note_nor_a_finding(
    tools: Tools,
) -> None:
    """The tagging API lists a runtime's default endpoint; the runtime listing never does."""
    _deploy_with_stack(tools)
    arns = _runtime_arns(tools)
    assert arns
    tools.change(tagged=[f"{arn}/runtime-endpoint/DEFAULT" for arn in arns])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3, done.stdout + done.stderr  # the runtimes themselves are found
    assert "runtime-endpoint" not in done.stdout
    assert "still lists" not in done.stdout
    assert "tagged-resource" not in done.stdout


def test_a_default_endpoint_whose_runtime_the_service_no_longer_lists_is_still_a_note(
    tools: Tools,
) -> None:
    write_record()
    gone = (
        f"arn:aws:bedrock-agentcore:us-west-2:{ACCOUNT}:runtime/tc_aclab_{RUN_ID}_gone-Gone000000"
    )
    tools.change(tagged=[f"{gone}/runtime-endpoint/DEFAULT"])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "the tagging API still lists" in done.stdout
    assert "runtime-endpoint/DEFAULT, which the service itself no longer lists" in done.stdout
    assert "tagged-resource" not in done.stdout


def test_an_endpoint_under_a_found_runtime_is_not_taken_for_a_neighbour_of_the_same_prefix(
    tools: Tools,
) -> None:
    """Only an ARN below the found one plus a slash is part of it, not one that starts alike."""
    _deploy_with_stack(tools)
    arn = _runtime_arns(tools)[0]
    tools.change(tagged=[f"{arn}2/runtime-endpoint/DEFAULT"])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3, done.stdout + done.stderr
    assert "the tagging API still lists" in done.stdout


@pytest.mark.parametrize(
    ("kind", "arn_of"),
    [
        (
            "another endpoint of a found runtime",
            lambda world: f"{world['runtimes'][0]['agentRuntimeArn']}/runtime-endpoint/other",
        ),
        (
            "the default endpoint of a found runtime with something after it",
            lambda world: (
                f"{world['runtimes'][0]['agentRuntimeArn']}/runtime-endpoint/DEFAULT/deeper"
            ),
        ),
        (
            "the default endpoint path below a found repository",
            lambda world: f"{world['repositories'][0]['repositoryArn']}/runtime-endpoint/DEFAULT",
        ),
        (
            "the default endpoint path below a found role",
            lambda world: f"{world['roles'][0]['Arn']}/runtime-endpoint/DEFAULT",
        ),
        (
            "an item below a found repository",
            lambda world: f"{world['repositories'][0]['repositoryArn']}/child",
        ),
        (
            "an item below a found role",
            lambda world: f"{world['roles'][0]['Arn']}/child",
        ),
    ],
)
def test_only_the_default_endpoint_of_a_found_runtime_is_part_of_it(
    kind: str, arn_of: Callable[[dict[str, Any]], str], tools: Tools
) -> None:
    """Every other tagged item below a found resource is treated as before: a note.

    The rule was written for what run r2d showed, the default endpoint of a runtime, and
    reaches no further: an item that is another child, or below a repository or a role, still
    says that the tagging API lists what the service does not.
    """
    _deploy_with_stack(tools)
    tools.change(tagged=[arn_of(tools.world)])
    done = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert done.returncode == 3, (kind, done.stdout + done.stderr)  # the resources are found
    assert "the tagging API still lists" in done.stdout, kind
    assert "which the service itself no longer lists" in done.stdout, kind
    assert "tagged-resource" not in done.stdout, kind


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
            "tags": fake_tools.lab_tags(RUN_ID),
        }
    )
    tools.world = world
    done = run_script(BIN / "teardown-cloudformation.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Nothing of this run remains" in done.stdout
    assert "which the run record names as the Region of this run" in done.stdout
    assert _record_state() == "torn-down"
    # The service-linked role AWS made with the first runtime is account-wide: it is
    # mentioned, left in place, and not counted as something that remains
    assert "the service-linked role AWSServiceRoleForBedrockAgentCoreRuntimeIdentity exists" in (
        done.stdout
    )
    assert "the lab leaves it in place" in done.stdout
    assert tools.world["service_linked_role"] is True
    assert "create-service-linked-role" not in " ".join(tools.operations())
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
    assert destroy["argv"][-1] == "-no-color"
    assert f"aws_profile={BASE_ARGUMENTS[1]}" in destroy["argv"]
    # Every variable of the configuration is given: none of them has a default to fall back on
    assert any(word.startswith("expires_utc=20") for word in destroy["argv"])
    assert destroy["cwd"] == str(work.resolve()) or destroy["cwd"] == str(work)


def test_the_panic_teardown_needs_no_state_and_deletes_only_the_run(tools: Tools) -> None:
    _deploy_with_stack(tools)
    bystanders = _with_bystanders(tools)
    # No template and no Terraform state: the run record is all there is
    assert [path.name for path in (out_dir() / RUN_ID).iterdir()] == ["run.json"]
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
    write_record()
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
    write_record()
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
    assert len(calls) == 11
    for call in calls:
        assert call["environment"] == [], call
        assert set(call["aws_variables"]) <= {
            "AWS_PAGER",
            "AWS_CLI_AUTO_PROMPT",
            "AWS_CLI_ERROR_FORMAT",
            "AWS_EC2_METADATA_DISABLED",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
        }
        argv = call["argv"]
        assert argv[argv.index("--profile") + 1] == BASE_ARGUMENTS[1]
        assert argv[argv.index("--region") + 1] == fake_tools.REGION
        assert call["stdin_is_terminal"] is False


# ---------------------------------------------------------------------------
# What may be deleted: a name the lab creates, and the tags of the run
# ---------------------------------------------------------------------------


def _strangers_with_the_prefix(tools: Tools) -> dict[str, list[dict[str, Any]]]:
    """A role and a secret that somebody named with the run's prefix. The lab made neither."""
    world = tools.world
    strangers = {
        "roles": [
            {
                "RoleName": f"tc_aclab_{RUN_ID}_prod_admin",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/tc_aclab_{RUN_ID}_prod_admin",
                "inline": ["admin"],
                "attached": ["arn:aws:iam::aws:policy/AdministratorAccess"],
                # Even with the tags of the run: the name is not one the lab creates
                "tags": fake_tools.lab_tags(RUN_ID),
            }
        ],
        "secrets": [
            {
                "Name": f"tc_aclab_{RUN_ID}_customer_key",
                "ARN": f"arn:aws:secretsmanager:us-west-2:{ACCOUNT}:secret:x-AbCdEf",
                "Tags": fake_tools.tag_list(fake_tools.lab_tags(RUN_ID)),
            }
        ],
    }
    for name, items in strangers.items():
        world[name].extend(copy.deepcopy(items))
    tools.world = world
    return strangers


@pytest.mark.parametrize("script", ["panic-teardown.sh", "teardown-cloudformation.sh"])
def test_a_name_with_the_prefix_that_the_lab_does_not_create_is_left_alone(
    script: str, tools: Tools
) -> None:
    _deploy_with_stack(tools)
    strangers = _strangers_with_the_prefix(tools)
    done = run_script(BIN / script, *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 3, done.stdout + done.stderr
    _assert_bystanders_untouched(tools, strangers)
    # Everything the lab did create is gone
    left = _of_run(tools)
    assert sorted(left) == [f"tc_aclab_{RUN_ID}_customer_key", f"tc_aclab_{RUN_ID}_prod_admin"]
    assert "not a name the lab creates" in done.stdout
    for call in tools.calls():
        if call["argv"][1].startswith(("delete-", "detach-")):
            assert "prod_admin" not in " ".join(call["argv"]), call["argv"]
            assert "x-AbCdEf" not in " ".join(call["argv"]), call["argv"]
    # The record still says deployed: something is left to look at
    assert _record_state() == "deployed"
    listed = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert listed.returncode == 3
    # A name that only has the run's prefix is not a name of the lab: the scrubber withholds
    # what follows the prefix when it is not made of the kit's own words
    assert "iam-role  <withheld>  [not a name the lab creates]" in listed.stdout
    assert "prod_admin" not in listed.stdout
    assert "no teardown script deletes it" in listed.stdout


@pytest.mark.parametrize("tags", [{}, {"Project": "threatcode-agentcore-lab", "RunId": "zz9"}])
def test_a_lab_name_without_the_tags_of_the_run_is_left_alone(
    tags: dict[str, str], tools: Tools
) -> None:
    """The right name is not enough: the resource must carry both tags of this run."""
    tools.deploy("vulnerable")
    world = tools.world
    for role in world["roles"]:
        if role["RoleName"].endswith("_shared_role"):
            role["tags"] = tags
    for secret in world["secrets"]:
        if secret["Name"].endswith("_passrole_secret"):
            secret["Tags"] = fake_tools.tag_list(tags)
    for repository in world["repositories"]:
        if repository["repositoryName"].endswith("_agent_b"):
            repository["tags"] = tags
    for memory in world["memories"]:
        if "_memory_a-" in memory["id"]:
            memory["tags"] = tags
    tools.world = world
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 3, done.stdout + done.stderr
    assert sorted(_of_run(tools)) == [
        f"tc_aclab_{RUN_ID}_agent_b",
        f"tc_aclab_{RUN_ID}_memory_a-MemA000000",
        f"tc_aclab_{RUN_ID}_passrole_secret",
        f"tc_aclab_{RUN_ID}_shared_role",
    ]
    assert done.stdout.count(f"NOT deleted, it does not carry the tags of run {RUN_ID}") == 4
    deletes = [
        " ".join(call["argv"]) for call in tools.calls() if call["argv"][1].startswith("delete-")
    ]
    for kept in (
        "--role-name tc_aclab_r1a_shared_role",
        "secret:tc_aclab_r1a_passrole_secret",
        "--repository-name tc_aclab_r1a_agent_b",
        "MemA",
    ):
        assert not [line for line in deletes if kept in line], kept
    # What does carry the tags went: this is not a teardown that deleted nothing
    assert [line for line in deletes if "secret:tc_aclab_r1a_interpreter_secret" in line]
    assert [line for line in deletes if "--repository-name tc_aclab_r1a_agent_a" in line]


def test_a_stack_without_the_tags_of_the_run_is_not_deleted(tools: Tools) -> None:
    tools.deploy("vulnerable")
    world = tools.world
    world["stacks"].append(
        {
            "StackName": f"tc-aclab-{RUN_ID}",
            "StackId": f"arn:aws:cloudformation:us-west-2:{ACCOUNT}:stack/tc-aclab-{RUN_ID}/1",
            "StackStatus": "CREATE_COMPLETE",
            "Tags": [{"Key": "Project", "Value": "something-else"}],
        }
    )
    tools.world = world
    for script in ("teardown-cloudformation.sh", "panic-teardown.sh"):
        done = run_script(BIN / script, *BASE_ARGUMENTS, ACK_FLAG)
        assert done.returncode == 3, done.stdout + done.stderr
        assert f"stack tc-aclab-{RUN_ID}: NOT deleted" in done.stdout
        assert "aws cloudformation delete-stack" not in tools.operations()
    assert [stack["StackName"] for stack in tools.world["stacks"]] == [f"tc-aclab-{RUN_ID}"]


def test_what_the_lab_creates_is_known_by_name() -> None:
    from labkit import inventory, naming

    names = naming.Names(RUN_ID)
    prefix = f"tc_aclab_{RUN_ID}_"

    def found(kind: str, name: str) -> Any:
        return inventory.Found(kind, name, name)

    own = [
        (inventory.STACK, f"tc-aclab-{RUN_ID}"),
        (inventory.REPOSITORY, f"{prefix}agent_a"),
        (inventory.SECRET, f"{prefix}interpreter_secret"),
        (inventory.ROLE, f"{prefix}shared_role"),
        (inventory.ROLE, f"{prefix}agent_b_role"),
        (inventory.ROLE, f"{prefix}passrole_target_role"),
        (inventory.RUNTIME, f"{prefix}agent_a-RtA0000000"),
        (inventory.MEMORY, f"{prefix}memory_b-MemB000000"),
        (inventory.INTERPRETER, f"{prefix}interpreter-Intp000000"),
        (inventory.INTERPRETER, f"{prefix}passrole_ci-Pass000000"),
        (
            inventory.LOG_GROUP,
            f"/aws/bedrock-agentcore/runtimes/{prefix}agent_a-RtA0000000-DEFAULT",
        ),
        (inventory.WORKLOAD_IDENTITY, f"{prefix}agent_b-RtB0000000"),
    ]
    for kind, name in own:
        assert inventory.is_lab_resource(names, found(kind, name)), name
    foreign = [
        (inventory.ROLE, f"{prefix}prod_admin"),
        (inventory.ROLE, f"{prefix}shared_role_2"),
        (inventory.SECRET, f"{prefix}customer_key"),
        (inventory.REPOSITORY, f"{prefix}agent_c"),
        (inventory.RUNTIME, f"{prefix}agent_a"),  # an id has a suffix the service adds
        (inventory.RUNTIME, f"{prefix}agent_ab-RtA0000000"),
        (inventory.MEMORY, f"{prefix}memory_c-MemC000000"),
        (inventory.INTERPRETER, f"{prefix}other-Intp000000"),
        (inventory.LOG_GROUP, f"/aws/bedrock-agentcore/runtimes/{prefix}customer-DEFAULT"),
        (inventory.LOG_GROUP, f"/aws/lambda/{prefix}agent_a-x"),
        (inventory.STACK, "tc-aclab-zz9"),
        (inventory.TAGGED, "sqs queue"),
        (inventory.ROLE, "tc_aclab_zz9_shared_role"),
    ]
    for kind, name in foreign:
        assert not inventory.is_lab_resource(names, found(kind, name)), name
    assert names.carried_by(fake_tools.lab_tags(RUN_ID))
    assert names.carried_by({**fake_tools.lab_tags(RUN_ID), "ExpiresUtc": "2026-11-22T20:00:00Z"})
    for tags in ({}, {"RunId": RUN_ID}, fake_tools.lab_tags("zz9"), None, ["Project"]):
        assert not names.carried_by(tags)


def test_sessions_are_stopped_however_many_pages_the_listing_takes(tools: Tools) -> None:
    """The listing of sessions is not paged by the CLI: it is asked until it is empty."""
    from labkit import naming, runner, teardown

    tools.deploy("vulnerable")
    interpreter_id = f"tc_aclab_{RUN_ID}_interpreter-Intp000000"
    tools.change(sessions={interpreter_id: [f"S{n:09d}" for n in range(1, 8)]}, session_page=3)
    aws = runner.Aws("tc-lab-test", fake_tools.REGION, allow_changes=True)
    teardown.stop_interpreter_sessions(aws, naming.Names(RUN_ID), interpreter_id, lambda _: None)
    assert tools.world["sessions"] == {interpreter_id: []}
    assert tools.operations().count("aws bedrock-agentcore list-code-interpreter-sessions") == 4


# -- a code interpreter a lab role created under a name of its own --------------------------


def _foreign_interpreter(tools: Tools, name: str, tags: dict[str, str] | None) -> str:
    """A code interpreter with a name the lab does not use, as code in a lab runtime may make."""
    world = tools.world
    interpreter_id = f"{name}-Fgn0000000"
    item: dict[str, Any] = {
        "name": name,
        "codeInterpreterId": interpreter_id,
        "codeInterpreterArn": (
            f"arn:aws:bedrock-agentcore:us-west-2:{ACCOUNT}:code-interpreter-custom/{interpreter_id}"
        ),
        "status": "READY",
    }
    if tags is not None:
        item["tags"] = tags
    world["interpreters"].append(item)
    world["sessions"][interpreter_id] = ["S000000001"]
    tools.world = world
    return interpreter_id


def _interpreter_ids(tools: Tools) -> set[str]:
    return {item["codeInterpreterId"] for item in tools.world["interpreters"]}


@pytest.mark.parametrize("script", ["panic-teardown.sh", "teardown-cloudformation.sh"])
def test_a_code_interpreter_with_the_tags_of_the_run_is_found_and_removed_whatever_its_name(
    script: str, tools: Tools
) -> None:
    _deploy_with_stack(tools)
    foreign = _foreign_interpreter(tools, "scratchpad", fake_tools.lab_tags(RUN_ID))
    listed = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert listed.returncode == 3, listed.stdout + listed.stderr
    assert "found by the tags of the run, under a name the lab does not use" in listed.stdout
    done = run_script(BIN / script, *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert foreign not in _interpreter_ids(tools)
    # Its session was stopped before the delete, which a running session would refuse
    assert not tools.world["sessions"].get(foreign)
    assert run_script(INVENTORY, *BASE_ARGUMENTS).returncode == 0


@pytest.mark.parametrize(
    "tags",
    [None, {}, {"Project": "threatcode-agentcore-lab", "RunId": "zz9"}, {"RunId": RUN_ID}],
)
def test_a_code_interpreter_of_another_name_without_the_runs_tags_is_not_touched(
    tags: dict[str, str] | None, tools: Tools
) -> None:
    _deploy_with_stack(tools)
    foreign = _foreign_interpreter(tools, "someone_elses", tags)
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 0, done.stdout + done.stderr
    assert foreign in _interpreter_ids(tools)
    assert tools.world["sessions"].get(foreign) == ["S000000001"]
    for call in tools.calls():
        if call["argv"][1].startswith(("delete-", "stop-")):
            assert foreign not in " ".join(call["argv"]), call["argv"]
    listed = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert listed.returncode == 0, listed.stdout
    if not (tags or {}).get("Project"):
        # The operator may read the tags only of what carries the lab's Project tag
        assert "whose tags the lab identity may not read" in listed.stdout


def test_the_tagging_api_finds_such_a_code_interpreter_when_its_tags_cannot_be_read(
    tools: Tools,
) -> None:
    _deploy_with_stack(tools)
    foreign = _foreign_interpreter(tools, "scratchpad", fake_tools.lab_tags(RUN_ID))
    tools.change(fail={"bedrock-agentcore-control list-tags-for-resource": "AccessDeniedException"})
    listed = run_script(INVENTORY, *BASE_ARGUMENTS)
    assert listed.returncode == 3, listed.stdout + listed.stderr
    assert "agentcore-code-interpreter" in listed.stdout
    assert "found by the tags of the run" in listed.stdout
    # Its tags cannot be read again right before a delete, so it is left alone and reported
    done = run_script(BIN / "panic-teardown.sh", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 3, done.stdout + done.stderr
    assert foreign in _interpreter_ids(tools)


def test_a_code_interpreter_is_only_ever_deleted_with_the_runs_name_or_its_tags_read_now(
    tools: Tools,
) -> None:
    from labkit import inventory, naming, runner, teardown

    _deploy_with_stack(tools)
    foreign = _foreign_interpreter(tools, "scratchpad", {"Project": "threatcode-agentcore-lab"})
    aws = runner.Aws(PROFILE, fake_tools.REGION, allow_changes=True)
    # Tags of the run claimed by the caller, but not carried by the interpreter itself
    claimed = inventory.Found(
        inventory.INTERPRETER,
        "scratchpad",
        foreign,
        f"arn:aws:bedrock-agentcore:us-west-2:{ACCOUNT}:code-interpreter-custom/{foreign}",
        tags=fake_tools.lab_tags(RUN_ID),
    )
    said: list[str] = []
    problem = teardown.delete_interpreter(aws, naming.Names(RUN_ID), claimed, said.append)
    assert problem and "nor carries its tags" in problem, problem
    assert any("NOT deleted" in line for line in said), said
    with pytest.raises(teardown.NotOfThisRunError):
        teardown._own_interpreter(aws, naming.Names(RUN_ID), claimed)
    assert foreign in _interpreter_ids(tools)
    for call in tools.calls():
        assert call["argv"][1] != "delete-code-interpreter", call["argv"]

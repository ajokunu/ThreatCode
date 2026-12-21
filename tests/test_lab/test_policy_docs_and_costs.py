"""The operator policy, the documents and the cost estimate of the lab kit.

The policy must cover every AWS CLI operation the scripts can start and hold
nothing that neither the scripts nor CloudFormation and Terraform need. The
documents must say what the code does: the runbook names real scripts and
options, the cost page shows the numbers the deploy scripts print, and every
file of the kit keeps to the writing rules of the repository.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from labkit import cli, costs, guard, naming, proofs, runner

from tests.test_lab.conftest import LAB_DIR, REPO_DIR, iam_resource_matches, runs_in_the_lab_shell
from threatcode.agentcore import snapshots
from threatcode.iam.match import Tri, match_arn

# The operator policy, in two managed policies attached to the lab identity: one managed
# policy may hold no more than 6,144 characters. The second holds every statement on
# AgentCore and on the log groups AgentCore makes; the first holds all the rest.
POLICY_PATH = LAB_DIR / "iam" / "lab-operator-policy.json"
AGENTCORE_POLICY_PATH = LAB_DIR / "iam" / "lab-operator-agentcore-policy.json"
POLICY_PATHS = (POLICY_PATH, AGENTCORE_POLICY_PATH)
AGENTCORE_SERVICES = ("bedrock-agentcore:", "logs:")
BOUNDARY_PATH = LAB_DIR / "iam" / "lab-permissions-boundary.json"
BOUNDARY_ARN = f"arn:aws:iam::*:policy/{naming.BOUNDARY_POLICY_NAME}"
SERVICE_LINKED_ROLE_ARN = (
    f"arn:aws:iam::*:role/aws-service-role/{naming.SERVICE_LINKED_ROLE_SERVICE}/"
    f"{naming.SERVICE_LINKED_ROLE}"
)
DOCUMENTS = (LAB_DIR / "RUNBOOK.md", LAB_DIR / "COSTS.md", LAB_DIR / "iam" / "README.md")
TEST_DIR = Path(__file__).resolve().parent


def _policy_file(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def _policy() -> dict[str, Any]:
    """The operator policy as the lab identity holds it: the statements of both files."""
    statements = [
        statement for path in POLICY_PATHS for statement in _policy_file(path)["Statement"]
    ]
    return {"Version": "2012-10-17", "Statement": statements}


def _actions(statement: dict[str, Any]) -> list[str]:
    actions = statement["Action"]
    return [actions] if isinstance(actions, str) else list(actions)


def _resources(statement: dict[str, Any]) -> list[str]:
    resources = statement["Resource"]
    return [resources] if isinstance(resources, str) else list(resources)


def _granted() -> set[str]:
    return {action for statement in _policy()["Statement"] for action in _actions(statement)}


# What each AWS CLI operation of the scripts needs. For AgentCore the vendored service
# reference is asked as well, in the test below.
OPERATION_ACTIONS: dict[tuple[str, str], set[str]] = {
    ("sts", "get-caller-identity"): {"sts:GetCallerIdentity"},
    ("cloudformation", "describe-stacks"): {"cloudformation:DescribeStacks"},
    ("cloudformation", "describe-stack-events"): {"cloudformation:DescribeStackEvents"},
    ("cloudformation", "wait"): {"cloudformation:DescribeStacks"},
    ("cloudformation", "deploy"): {
        "cloudformation:CreateChangeSet",
        "cloudformation:DescribeChangeSet",
        "cloudformation:ExecuteChangeSet",
        "cloudformation:DescribeStacks",
        "cloudformation:GetTemplateSummary",
    },
    ("cloudformation", "delete-stack"): {"cloudformation:DeleteStack"},
    ("bedrock-agentcore-control", "list-agent-runtimes"): {"bedrock-agentcore:ListAgentRuntimes"},
    ("bedrock-agentcore-control", "get-agent-runtime"): {"bedrock-agentcore:GetAgentRuntime"},
    ("bedrock-agentcore-control", "list-agent-runtime-endpoints"): {
        "bedrock-agentcore:ListAgentRuntimeEndpoints"
    },
    ("bedrock-agentcore-control", "list-memories"): {"bedrock-agentcore:ListMemories"},
    ("bedrock-agentcore-control", "get-memory"): {"bedrock-agentcore:GetMemory"},
    ("bedrock-agentcore-control", "list-code-interpreters"): {
        "bedrock-agentcore:ListCodeInterpreters"
    },
    ("bedrock-agentcore-control", "get-code-interpreter"): {"bedrock-agentcore:GetCodeInterpreter"},
    ("bedrock-agentcore-control", "list-tags-for-resource"): {
        "bedrock-agentcore:ListTagsForResource"
    },
    ("bedrock-agentcore-control", "list-workload-identities"): {
        "bedrock-agentcore:ListWorkloadIdentities"
    },
    ("bedrock-agentcore-control", "delete-agent-runtime"): {"bedrock-agentcore:DeleteAgentRuntime"},
    ("bedrock-agentcore-control", "delete-memory"): {"bedrock-agentcore:DeleteMemory"},
    ("bedrock-agentcore-control", "delete-code-interpreter"): {
        "bedrock-agentcore:DeleteCodeInterpreter"
    },
    ("bedrock-agentcore-control", "delete-workload-identity"): {
        "bedrock-agentcore:DeleteWorkloadIdentity"
    },
    ("bedrock-agentcore", "list-code-interpreter-sessions"): {
        "bedrock-agentcore:ListCodeInterpreterSessions"
    },
    ("bedrock-agentcore", "stop-code-interpreter-session"): {
        "bedrock-agentcore:StopCodeInterpreterSession"
    },
    ("bedrock-agentcore", "invoke-agent-runtime"): {"bedrock-agentcore:InvokeAgentRuntime"},
    ("iam", "list-roles"): {"iam:ListRoles"},
    ("iam", "list-role-policies"): {"iam:ListRolePolicies"},
    ("iam", "list-attached-role-policies"): {"iam:ListAttachedRolePolicies"},
    ("iam", "list-role-tags"): {"iam:ListRoleTags"},
    ("iam", "get-policy"): {"iam:GetPolicy"},
    ("iam", "get-policy-version"): {"iam:GetPolicyVersion"},
    ("iam", "delete-role-policy"): {"iam:DeleteRolePolicy"},
    ("iam", "detach-role-policy"): {"iam:DetachRolePolicy"},
    ("iam", "delete-role"): {"iam:DeleteRole"},
    ("ecr", "describe-repositories"): {"ecr:DescribeRepositories"},
    ("ecr", "list-tags-for-resource"): {"ecr:ListTagsForResource"},
    ("ecr", "get-login-password"): {"ecr:GetAuthorizationToken"},
    ("ecr", "delete-repository"): {"ecr:DeleteRepository"},
    ("secretsmanager", "list-secrets"): {"secretsmanager:ListSecrets"},
    ("secretsmanager", "put-secret-value"): {"secretsmanager:PutSecretValue"},
    ("secretsmanager", "delete-secret"): {"secretsmanager:DeleteSecret"},
    ("logs", "describe-log-groups"): {"logs:DescribeLogGroups"},
    ("logs", "delete-log-group"): {"logs:DeleteLogGroup"},
    ("resourcegroupstaggingapi", "get-resources"): {"tag:GetResources"},
    # The calls of the collector that the recorder makes (labkit/collector.py); the test
    # below holds each to the collector's own allowlist
    ("iam", "get-account-authorization-details"): {"iam:GetAccountAuthorizationDetails"},
    ("bedrock-agentcore-control", "get-resource-policy"): {"bedrock-agentcore:GetResourcePolicy"},
    ("bedrock-agentcore-control", "list-harnesses"): {"bedrock-agentcore:ListHarnesses"},
    ("bedrock-agentcore-control", "get-harness"): {"bedrock-agentcore:GetHarness"},
    ("bedrock-agentcore-control", "list-gateways"): {"bedrock-agentcore:ListGateways"},
    ("bedrock-agentcore-control", "get-gateway"): {"bedrock-agentcore:GetGateway"},
    ("bedrock-agentcore-control", "list-gateway-targets"): {"bedrock-agentcore:ListGatewayTargets"},
    ("bedrock-agentcore-control", "get-gateway-target"): {"bedrock-agentcore:GetGatewayTarget"},
    ("bedrock-agentcore-control", "list-browsers"): {"bedrock-agentcore:ListBrowsers"},
    ("bedrock-agentcore-control", "get-browser"): {"bedrock-agentcore:GetBrowser"},
    ("bedrock-agentcore-control", "list-policy-engines"): {"bedrock-agentcore:ListPolicyEngines"},
    ("bedrock-agentcore-control", "get-policy-engine"): {"bedrock-agentcore:GetPolicyEngine"},
    ("bedrock-agentcore-control", "list-policies"): {"bedrock-agentcore:ListPolicies"},
    ("bedrock-agentcore-control", "list-oauth2-credential-providers"): {
        "bedrock-agentcore:ListOauth2CredentialProviders"
    },
    ("bedrock-agentcore-control", "list-api-key-credential-providers"): {
        "bedrock-agentcore:ListApiKeyCredentialProviders"
    },
    ("secretsmanager", "get-resource-policy"): {"secretsmanager:GetResourcePolicy"},
    ("ecr", "get-repository-policy"): {"ecr:GetRepositoryPolicy"},
    ("s3api", "list-buckets"): {"s3:ListAllMyBuckets"},
    ("s3api", "get-bucket-policy"): {"s3:GetBucketPolicy"},
    ("dynamodb", "list-tables"): {"dynamodb:ListTables"},
    ("dynamodb", "get-resource-policy"): {"dynamodb:GetResourcePolicy"},
    ("lambda", "get-function-configuration"): {"lambda:GetFunctionConfiguration"},
}

# Operations the recorder can start and the lab identity is not given, with the reason: no
# resource of a run leads to them, because the lab identity can create no harness, gateway,
# browser, policy engine, bucket, table or Lambda function, so they would be grants that are
# never used (tests/test_lab/test_recorder_collector.py checks that every grant for the
# collector is used). Two of them would also read an environment map, which can hold secret
# values. A recording that met one would say AccessDeniedException.
NOT_GRANTED: dict[tuple[str, str], str] = {
    ("bedrock-agentcore-control", "get-harness"): "no harness; an environment map",
    ("lambda", "get-function-configuration"): "no Lambda function; an environment map",
    ("bedrock-agentcore-control", "get-gateway"): "no gateway",
    ("bedrock-agentcore-control", "list-gateway-targets"): "no gateway",
    ("bedrock-agentcore-control", "get-gateway-target"): "no gateway",
    ("bedrock-agentcore-control", "get-browser"): "no browser",
    ("bedrock-agentcore-control", "get-policy-engine"): "no policy engine",
    ("bedrock-agentcore-control", "list-policies"): "no policy engine",
    ("s3api", "get-bucket-policy"): "no bucket",
    ("dynamodb", "get-resource-policy"): "no table",
}

# What CloudFormation and Terraform do with the caller's permissions to create, read,
# update and delete the lab's resources, and what ``docker push`` needs. This list is
# written from the AWS service reference and the tools' documented behaviour; it has not
# been confirmed by a deployment (see iam/README.md).
INFRASTRUCTURE_ACTIONS = {
    "cloudformation:DeleteChangeSet",
    "cloudformation:ValidateTemplate",
    "cloudformation:TagResource",
    "cloudformation:UntagResource",
    "iam:CreateRole",
    "iam:UpdateRole",
    "iam:UpdateAssumeRolePolicy",
    "iam:TagRole",
    "iam:UntagRole",
    "iam:PutRolePolicy",
    "iam:ListInstanceProfilesForRole",
    "iam:PassRole",
    # AWS creates the runtime identity service-linked role with the first runtime of an
    # account, with the permissions of whoever creates that runtime (service-linked-roles.html
    # of the AgentCore guide, read 2026-11-22)
    "iam:CreateServiceLinkedRole",
    "ecr:CreateRepository",
    "ecr:TagResource",
    "ecr:UntagResource",
    "ecr:PutLifecyclePolicy",
    "ecr:GetLifecyclePolicy",
    "ecr:DeleteLifecyclePolicy",
    "ecr:PutImageScanningConfiguration",
    "ecr:PutImageTagMutability",
    "ecr:BatchGetImage",
    "ecr:BatchCheckLayerAvailability",
    "ecr:InitiateLayerUpload",
    "ecr:UploadLayerPart",
    "ecr:CompleteLayerUpload",
    "ecr:PutImage",
    "secretsmanager:CreateSecret",
    "secretsmanager:UpdateSecret",
    "secretsmanager:TagResource",
    "secretsmanager:UntagResource",
    # CloudFormation and Terraform read what they manage: the recorder used to read these
    # too, and now reads what the collector reads instead
    "iam:GetRole",
    "iam:GetRolePolicy",
    "secretsmanager:DescribeSecret",
    "bedrock-agentcore:CreateAgentRuntime",
    "bedrock-agentcore:UpdateAgentRuntime",
    "bedrock-agentcore:CreateAgentRuntimeEndpoint",
    "bedrock-agentcore:GetAgentRuntimeEndpoint",
    "bedrock-agentcore:UpdateAgentRuntimeEndpoint",
    "bedrock-agentcore:DeleteAgentRuntimeEndpoint",
    "bedrock-agentcore:CreateMemory",
    "bedrock-agentcore:UpdateMemory",
    "bedrock-agentcore:CreateCodeInterpreter",
    "bedrock-agentcore:TagResource",
    "bedrock-agentcore:UntagResource",
    "bedrock-agentcore:CreateWorkloadIdentity",
    "bedrock-agentcore:GetWorkloadIdentity",
}
# Actions the vendored reference lists for an operation that the lab never triggers:
# it has no capacity provider, no memory strategy and no user id header
NOT_NEEDED = {
    "bedrock-agentcore:PassCapacityProvider",
    "bedrock-agentcore:UpdateMemoryRecordExpirySpecification",
    "bedrock-agentcore:InvokeAgentRuntimeForUser",
}
UNVENDORED_SERVICES = {"cloudformation", "logs", "tag"}


def test_the_policy_is_a_policy() -> None:
    for path in POLICY_PATHS:
        assert _policy_file(path)["Version"] == "2012-10-17", path.name
        # A customer managed policy holds at most 6,144 characters without white space
        assert len(re.sub(r"\s", "", path.read_text(encoding="utf-8"))) <= 6144, path.name
    policy = _policy()
    # No statement is in both files, and a Sid names one statement of the two
    sids = [statement["Sid"] for statement in policy["Statement"]]
    assert len(sids) == len(set(sids)) == 27
    for statement in policy["Statement"]:
        assert set(statement) <= {"Sid", "Effect", "Action", "Resource", "Condition"}
        assert statement["Effect"] == "Allow"
        assert re.fullmatch(r"[A-Za-z0-9]+", statement["Sid"])


def test_the_two_operator_policies_split_along_the_service() -> None:
    """A reader finds a statement by its service: AgentCore and its log groups, or the rest."""
    for statement in _policy_file(AGENTCORE_POLICY_PATH)["Statement"]:
        for action in _actions(statement):
            assert action.startswith(AGENTCORE_SERVICES), (statement["Sid"], action)
    for statement in _policy_file(POLICY_PATH)["Statement"]:
        for action in _actions(statement):
            assert not action.startswith(AGENTCORE_SERVICES), (statement["Sid"], action)
    # The names the administrator gives them, as iam/README.md has them
    readme = (LAB_DIR / "iam" / "README.md").read_text(encoding="utf-8")
    for name, path in (
        ("tc_aclab_operator", POLICY_PATH),
        ("tc_aclab_operator_agentcore", AGENTCORE_POLICY_PATH),
    ):
        assert f"--policy-name {name} --policy-document file://{path.name}" in readme


def test_every_operation_the_scripts_can_start_is_covered_by_the_policy() -> None:
    assert set(OPERATION_ACTIONS) == runner.READ_ONLY | runner.CHANGING
    granted = _granted()
    for operation, needed in OPERATION_ACTIONS.items():
        if operation in NOT_GRANTED:
            assert not needed & granted, f"{operation}: granted, though {NOT_GRANTED[operation]}"
            continue
        assert needed <= granted, f"{operation}: the policy lacks {sorted(needed - granted)}"


def test_the_policy_holds_what_the_vendored_reference_lists_for_agentcore_operations() -> None:
    """AWS says which actions authorize an operation; the policy must hold them."""
    granted = _granted()
    asked = 0
    operations = [
        "".join(part.capitalize() for part in operation.split("-"))
        for service, operation in sorted(runner.READ_ONLY | runner.CHANGING)
        if service.startswith("bedrock-agentcore") and (service, operation) not in NOT_GRANTED
    ]
    # What CloudFormation and Terraform call for the lab's resources
    operations += [
        "CreateAgentRuntime",
        "UpdateAgentRuntime",
        "CreateMemory",
        "CreateCodeInterpreter",
    ]
    for name in operations:
        operation = snapshots.iam_operation("bedrock-agentcore", name)
        assert operation is not None, name
        if not operation.actions_published:
            continue
        needed = set(operation.action_names) - NOT_NEEDED
        assert needed <= granted, f"{name}: the policy lacks {sorted(needed - granted)}"
        asked += 1
    assert asked >= 15


def test_the_policy_holds_nothing_without_a_reason() -> None:
    from_scripts = {
        action
        for operation, needed in OPERATION_ACTIONS.items()
        if operation not in NOT_GRANTED
        for action in needed
    }
    assert _granted() == from_scripts | INFRASTRUCTURE_ACTIONS
    assert not from_scripts & INFRASTRUCTURE_ACTIONS


def test_every_action_exists_and_sits_where_it_can_be_scoped() -> None:
    for statement in _policy()["Statement"]:
        wildcard = _resources(statement) == ["*"]
        for action in _actions(statement):
            assert "*" not in action and "?" not in action, action
            service = action.split(":", 1)[0]
            if service in UNVENDORED_SERVICES:
                continue
            assert snapshots.is_known_action(action), f"unknown action {action}"
            scope = snapshots.action_scope(action)
            if scope.scoping is snapshots.ActionScoping.WILDCARD_ONLY:
                assert wildcard, f"{action} takes no resource; it belongs in a * statement"
    in_wildcard_statements = {
        action
        for statement in _policy()["Statement"]
        if _resources(statement) == ["*"]
        for action in _actions(statement)
    }
    scopable = {
        action
        for action in in_wildcard_statements
        if action.split(":", 1)[0] not in UNVENDORED_SERVICES
        and snapshots.action_scope(action).scoping is snapshots.ActionScoping.RESOURCE_TYPES
    }
    # Listing every repository, and listing the workload identities (see the test below),
    # are the calls on * that could name a resource; and the two listings of credential
    # providers, which the reference scopes to a token vault: what AWS evaluates them on is
    # not known, and the collector's own policy grants them on * as well
    assert scopable == {
        "ecr:DescribeRepositories",
        "bedrock-agentcore:ListWorkloadIdentities",
        "bedrock-agentcore:ListOauth2CredentialProviders",
        "bedrock-agentcore:ListApiKeyCredentialProviders",
    }


# Options with which a call of the inventory names one resource instead of listing them
NAMES_ONE_RESOURCE = {"--resource-arn", "--stack-name"}
DOCUMENTATION_ACCOUNT = "123456789012"
# The resource AWS evaluates a listing on, where that is known, and where it is known from.
# A listing not named here must be granted on *: the service reference cannot tell what a
# listing is evaluated on, and a pattern written from it was wrong once (below).
LISTING_EVALUATED_ON: dict[tuple[str, str], tuple[str, str]] = {
    ("bedrock-agentcore-control", "list-workload-identities"): (
        f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:"
        "workload-identity-directory/default/workload-identity/*",
        "the AccessDeniedException of ListWorkloadIdentities in the first preflight of the"
        " lab identity, 2026-11-24 (iam/README.md); the policy granted it on the directory"
        " and on workload-identity/tc_aclab_*, which do not cover this ARN",
    ),
}


def _inventory_calls() -> set[tuple[str, str, tuple[str, ...]]]:
    """Every AWS CLI call in the inventory: service, operation and its literal options."""
    tree = ast.parse((LAB_DIR / "labkit" / "inventory.py").read_text(encoding="utf-8"))
    calls = set()
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"run", "run_or_none", "_listed"}
        ):
            continue
        texts = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
        if len(texts) < 2:
            continue  # the cache in _listed passes its own arguments on
        assert all(isinstance(text, str) for text in texts), ast.unparse(node)
        calls.add((texts[0], texts[1], tuple(texts[2:])))
    return calls


def test_every_listing_of_the_inventory_is_granted_on_what_aws_evaluates() -> None:
    listings = {
        (service, operation)
        for service, operation, options in _inventory_calls()
        if not NAMES_ONE_RESOURCE & set(options)
    }
    assert ("bedrock-agentcore-control", "list-workload-identities") in listings
    assert len(listings) >= 10
    assert set(LISTING_EVALUATED_ON) <= listings
    assert all(source for _evaluated, source in LISTING_EVALUATED_ON.values())
    statements = _policy()["Statement"]
    for operation in sorted(listings):
        evaluated = LISTING_EVALUATED_ON.get(operation, ("*", ""))[0]
        for action in OPERATION_ACTIONS[operation]:
            on = [
                _resources(statement)
                for statement in statements
                if action in _actions(statement) and "Condition" not in statement
            ]
            if evaluated == "*":
                assert ["*"] in on, f"{operation}: {action} is not granted on *"
            else:
                assert any(
                    match_arn(resource, evaluated) is Tri.YES
                    for resources in on
                    for resource in resources
                ), f"{operation}: {action} is not granted on {evaluated}"


# A code interpreter that a lab role created carries the lab's tags under whatever name it
# was given, so the teardown finds and deletes it by its tags: this one statement names
# every custom code interpreter, and only what carries the lab's tag is reached by it
ANY_CODE_INTERPRETER = "arn:aws:bedrock-agentcore:*:*:code-interpreter-custom/*"
BY_TAG_ONLY = {
    "TaggedInterpreters": (
        [
            "bedrock-agentcore:DeleteCodeInterpreter",
            "bedrock-agentcore:ListCodeInterpreterSessions",
            "bedrock-agentcore:StopCodeInterpreterSession",
            "bedrock-agentcore:ListTagsForResource",
        ],
        {"StringEquals": {f"aws:ResourceTag/{naming.PROJECT_TAG_KEY}": naming.PROJECT_TAG_VALUE}},
    ),
}


# The tags of a create are evaluated as bedrock-agentcore:TagResource on the kind's ARN with
# a literal * for the id, which no pattern with the lab's prefix matches. Source: the
# AccessDeniedException of a CreateCodeInterpreter with the tags Project and RunId, by the
# lab identity, in the lab account on 2026-11-24 (iam/README.md); runtimes and memories are
# created with tags the same way and are held to the same.
AGENTCORE_KINDS = ("runtime", "memory", "code-interpreter-custom")
TAGGED_AT_CREATE_ON = tuple(
    f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:{kind}/*"
    for kind in AGENTCORE_KINDS
)
# A resource of each kind that exists and is not the lab's
FOREIGN_AGENTCORE_RESOURCES = tuple(
    f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:{kind}/other_{kind[:3]}-AbC12dEf34"
    for kind in AGENTCORE_KINDS
)
# IAM writes the literal asterisk as ${*}: the statement names the ARN AWS checks and no
# resource that exists
CREATE_TIME_ARNS = [f"arn:aws:bedrock-agentcore:*:*:{kind}/${{*}}" for kind in AGENTCORE_KINDS]
BY_REQUEST_TAG = {
    "TagLabAgentCoreResourcesAsTheyAreCreated": (
        ["bedrock-agentcore:TagResource"],
        CREATE_TIME_ARNS,
        {"StringEquals": {f"aws:RequestTag/{naming.PROJECT_TAG_KEY}": naming.PROJECT_TAG_VALUE}},
    ),
}


def test_a_create_with_tags_may_tag_what_it_creates() -> None:
    by_sid = {statement["Sid"]: statement for statement in _policy()["Statement"]}
    for sid, (actions, resources, condition) in BY_REQUEST_TAG.items():
        statement = by_sid[sid]
        assert _actions(statement) == actions, sid
        assert _resources(statement) == resources, sid
        assert statement.get("Condition") == condition, sid
    documented = snapshots.iam_action("bedrock-agentcore:TagResource")
    assert documented is not None
    assert "aws:RequestTag/${TagKey}" in documented.condition_keys
    # Every create the stack makes with tags passes the tag check on what AWS evaluates,
    # held to the lab's Project tag that every resource of the stack carries
    for evaluated in TAGGED_AT_CREATE_ON:
        granting = [
            statement
            for statement in _policy()["Statement"]
            if "bedrock-agentcore:TagResource" in _actions(statement)
            and any(iam_resource_matches(resource, evaluated) for resource in _resources(statement))
        ]
        assert [statement["Sid"] for statement in granting] == list(BY_REQUEST_TAG), evaluated
    # The grants on the lab's names stay as they were
    for sid in ("LabRuntimesAndTheirEndpoints", "LabMemories", "LabInterpreters"):
        assert "bedrock-agentcore:TagResource" in _actions(by_sid[sid]), sid
        assert "Condition" not in by_sid[sid], sid


def test_no_tagging_statement_names_a_resource_that_is_not_the_labs() -> None:
    """Tagging at create time is granted on the ARN AWS checks, never on a pattern.

    A pattern such as ``code-interpreter-custom/*`` also matches every code interpreter of
    the account: with it the lab identity could tag one that is not the lab's and then
    delete it through ``TaggedInterpreters``, and a lab role could put its run's tags on it.
    """
    # The matcher tells the two apart, so a matcher that never matches cannot pass this
    for kind, evaluated, foreign in zip(
        AGENTCORE_KINDS, TAGGED_AT_CREATE_ON, FOREIGN_AGENTCORE_RESOURCES
    ):
        wide = f"arn:aws:bedrock-agentcore:*:*:{kind}/*"
        literal = f"arn:aws:bedrock-agentcore:*:*:{kind}/${{*}}"
        assert iam_resource_matches(wide, foreign) and iam_resource_matches(wide, evaluated)
        assert iam_resource_matches(literal, evaluated)
        assert not iam_resource_matches(literal, foreign)
        assert not iam_resource_matches(f"arn:aws:bedrock-agentcore:*:*:{kind}/tc_aclab_*", foreign)
    for path in (*POLICY_PATHS, BOUNDARY_PATH):
        for statement in _policy_file(path)["Statement"]:
            if "bedrock-agentcore:TagResource" not in _actions(statement):
                continue
            for foreign in FOREIGN_AGENTCORE_RESOURCES:
                assert not any(
                    iam_resource_matches(resource, foreign) for resource in _resources(statement)
                ), (path.name, statement["Sid"], foreign)


def test_code_interpreters_of_any_name_are_reached_by_their_tags_only() -> None:
    by_sid = {statement["Sid"]: statement for statement in _policy()["Statement"]}
    for sid, (actions, condition) in BY_TAG_ONLY.items():
        statement = by_sid[sid]
        assert _actions(statement) == actions, sid
        assert _resources(statement) == [ANY_CODE_INTERPRETER], sid
        assert statement.get("Condition") == condition, sid
        for action in actions:
            documented = snapshots.iam_action(action)
            assert documented is not None and "code-interpreter-custom" in (
                documented.resource_types
            ), action
            # Nothing that creates, tags or untags
            assert ":Create" not in action and ":TagResource" not in action, action
            assert ":UntagResource" not in action, action
    resource_type = snapshots.iam_resource_type("bedrock-agentcore", "code-interpreter-custom")
    assert resource_type is not None
    assert "aws:ResourceTag/${TagKey}" in resource_type.condition_keys
    # By name, without a tag, the operator may only read and tag a lab code interpreter
    assert set(_actions(by_sid["LabInterpreters"])) == {
        "bedrock-agentcore:GetCodeInterpreter",
        "bedrock-agentcore:TagResource",
        "bedrock-agentcore:UntagResource",
    }


def test_what_can_be_scoped_is_scoped_to_the_lab() -> None:
    for statement in _policy()["Statement"]:
        for resource in _resources(statement):
            if resource == "*":
                continue
            if statement["Sid"] in BY_TAG_ONLY and resource == ANY_CODE_INTERPRETER:
                continue  # held to its actions and condition just above
            if (
                statement["Sid"] in BY_REQUEST_TAG
                and resource in BY_REQUEST_TAG[statement["Sid"]][1]
            ):
                continue  # held to its action and condition just above
            if (statement["Sid"], resource) == (
                ENDPOINT_AT_CREATE_SID,
                ENDPOINT_AT_CREATE_ARN_POLICY,
            ):
                continue  # held to its one action and its one ARN, in the test of the endpoint
            assert (
                re.search(r"[:/]tc[_-]aclab[_-]\*", resource)
                or resource.endswith("workload-identity-directory/default")
                or resource in (BOUNDARY_ARN, SERVICE_LINKED_ROLE_ARN)
            ), f"{statement['Sid']}: {resource} is not limited to the lab's names"
    by_sid = {statement["Sid"]: statement for statement in _policy()["Statement"]}
    # The one service-linked role AWS creates for a runtime, and for that service only
    linked = by_sid["RuntimeIdentityServiceLinkedRole"]
    assert _actions(linked) == ["iam:CreateServiceLinkedRole"]
    assert _resources(linked) == [SERVICE_LINKED_ROLE_ARN]
    assert linked["Condition"] == {
        "StringEquals": {"iam:AWSServiceName": naming.SERVICE_LINKED_ROLE_SERVICE}
    }
    # The boundary can be read, to compare it with the one the kit ships, and nothing more
    assert set(_actions(by_sid["ReadTheBoundaryItself"])) == {
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
    }
    assert _resources(by_sid["ReadTheBoundaryItself"]) == [BOUNDARY_ARN]
    assert by_sid["PassLabRolesToAgentCoreOnly"]["Condition"] == {
        "StringEquals": {"iam:PassedToService": "bedrock-agentcore.amazonaws.com"}
    }
    assert by_sid["CreateTaggedLabAgentCoreResources"]["Condition"] == {
        "StringEquals": {f"aws:RequestTag/{naming.PROJECT_TAG_KEY}": naming.PROJECT_TAG_VALUE}
    }


def test_the_policy_withholds_what_an_administrator_would_have() -> None:
    granted = _granted()
    for forbidden in (
        "secretsmanager:GetSecretValue",
        "iam:AttachRolePolicy",
        "iam:CreatePolicy",
        "iam:CreateUser",
        "iam:CreateAccessKey",
        "iam:PutRolePermissionsBoundary",
        "iam:DeleteRolePermissionsBoundary",
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "sts:AssumeRole",
        "bedrock:InvokeModel",
        "bedrock-agentcore:InvokeAgentRuntimeCommand",
        "bedrock-agentcore:InvokeCodeInterpreter",
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:CreateEvent",
        "bedrock-agentcore:ListEvents",
    ):
        assert forbidden not in granted, forbidden
    for path in POLICY_PATHS:
        text = path.read_text(encoding="utf-8")
        assert "NotAction" not in text and "NotResource" not in text and '"Deny"' not in text


def _iam_reference() -> dict[str, dict[str, Any]]:
    """The vendored IAM service reference of IAM itself: action name to its entry."""
    path = REPO_DIR / "src" / "threatcode" / "agentcore" / "data" / "snapshots" / "iam" / "iam.json"
    loaded = json.loads(path.read_text(encoding="utf-8"))
    return {action["Name"]: action for action in loaded["Actions"]}


def test_every_role_the_operator_can_create_or_change_needs_the_boundary() -> None:
    """Without it the operator could make a role with any policy and hand it to AgentCore."""
    reference = _iam_reference()
    bounded = {"ArnLike": {"iam:PermissionsBoundary": BOUNDARY_ARN}}
    checked = set()
    for statement in _policy()["Statement"]:
        for action in _actions(statement):
            service, _, name = action.partition(":")
            if service != "iam":
                continue
            entry = reference[name]
            write = entry["Annotations"]["Properties"]["IsWrite"] or entry["Annotations"][
                "Properties"
            ].get("IsPermissionManagement")
            takes_the_key = "iam:PermissionsBoundary" in (entry.get("ActionConditionKeys") or [])
            if write and takes_the_key:
                # Every action that makes or changes a role, and can be held to a boundary, is
                assert statement.get("Condition") == bounded, f"{action} is not held to it"
                assert _resources(statement) == ["arn:aws:iam::*:role/tc_aclab_*"]
                checked.add(action)
    assert checked == {
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:UpdateRole",
        "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
    }
    # What is left of the write actions on roles cannot change what a role may do
    unbounded_writes = {
        action
        for statement in _policy()["Statement"]
        if statement.get("Condition") != bounded
        for action in _actions(statement)
        if action.startswith("iam:")
        and reference[action.split(":", 1)[1]]["Annotations"]["Properties"]["IsWrite"]
    }
    assert unbounded_writes == {
        "iam:TagRole",
        "iam:UntagRole",
        "iam:PassRole",
        "iam:CreateServiceLinkedRole",
    }
    # The operator can neither make the boundary nor take it off a role
    granted = _granted()
    for action in granted:
        assert "Policy" not in action or action in (
            "iam:UpdateAssumeRolePolicy",
            "iam:PutRolePolicy",
            "iam:GetRolePolicy",
            "iam:DeleteRolePolicy",
            "iam:DetachRolePolicy",
            "iam:GetPolicy",
            "iam:GetPolicyVersion",
            "ecr:PutLifecyclePolicy",
            "ecr:GetLifecyclePolicy",
            "ecr:DeleteLifecyclePolicy",
            "ecr:GetRepositoryPolicy",
            "secretsmanager:GetResourcePolicy",
            # The collector reads the resource policies of the lab's runtimes, and lists the
            # policy engines; it changes none
            "bedrock-agentcore:GetResourcePolicy",
            "bedrock-agentcore:ListPolicyEngines",
        ), action


# ---------------------------------------------------------------------------
# The permissions boundary of the lab roles
# ---------------------------------------------------------------------------

# What the roles of the templates say and the boundary withholds: the delete actions of the
# toolkit's statements, and the workload access tokens no proof asks for
WITHHELD_BY_THE_BOUNDARY = {
    "bedrock-agentcore:DeleteEvent",
    "bedrock-agentcore:DeleteMemoryRecord",
    "bedrock-agentcore:DeleteCodeInterpreter",
    "bedrock-agentcore:GetWorkloadAccessToken",
    "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
    "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
}
BOUNDARY_ON_EVERYTHING = {
    "logs:DescribeLogGroups",
    "xray:PutTraceSegments",
    "xray:PutTelemetryRecords",
    "xray:GetSamplingRules",
    "xray:GetSamplingTargets",
    "cloudwatch:PutMetricData",
    "ecr:GetAuthorizationToken",
    "bedrock-agentcore:CreateCodeInterpreter",
    "bedrock-agentcore:ListCodeInterpreters",
}


BOUNDARY_TAGGED_AT_CREATE = "arn:aws:bedrock-agentcore:*:*:code-interpreter-custom/${*}"


def _boundary() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(BOUNDARY_PATH.read_text(encoding="utf-8"))
    return loaded


def _boundary_actions() -> set[str]:
    return {action for statement in _boundary()["Statement"] for action in _actions(statement)}


def test_the_boundary_is_a_policy_that_confines_a_role_to_the_lab() -> None:
    boundary = _boundary()
    assert boundary["Version"] == "2012-10-17"
    sids = [statement["Sid"] for statement in boundary["Statement"]]
    assert len(sids) == len(set(sids)) == 12
    assert len(re.sub(r"\s", "", BOUNDARY_PATH.read_text(encoding="utf-8"))) <= 6144
    everywhere = set()
    for statement in boundary["Statement"]:
        assert set(statement) <= {"Sid", "Effect", "Action", "Resource", "Condition"}
        assert statement["Effect"] == "Allow"
        for action in _actions(statement):
            assert "*" not in action, action
            service = action.split(":", 1)[0]
            if service not in ("logs", "xray", "cloudwatch"):
                assert snapshots.is_known_action(action), action
            # Nothing that deletes, and nothing of IAM but handing a lab role to AgentCore
            assert ":Delete" not in action, action
            assert not action.startswith(("iam:", "sts:", "bedrock:")) or action == "iam:PassRole"
        for resource in _resources(statement):
            if resource == "*":
                everywhere |= set(_actions(statement))
            elif statement["Sid"] == "TagLabCodeInterpretersForTheRun" and "$" in resource:
                # Held to its action and condition below: AWS evaluates the tags of a create
                # on code-interpreter-custom/* with a literal *, written ${*}
                assert resource == BOUNDARY_TAGGED_AT_CREATE, resource
            else:
                assert re.search(r"[:/]tc_aclab_\*$", resource), (statement["Sid"], resource)
    # Only what takes no resource, or what AWS documents on * for any runtime, is on *
    assert everywhere == BOUNDARY_ON_EVERYTHING
    for action in everywhere:
        if action.split(":", 1)[0] == "bedrock-agentcore":
            scope = snapshots.action_scope(action)
            assert scope.scoping is snapshots.ActionScoping.WILDCARD_ONLY, action
    by_sid = {statement["Sid"]: statement for statement in boundary["Statement"]}
    assert by_sid["PassLabRolesToAgentCoreOnly"]["Condition"] == {
        "StringEquals": {"iam:PassedToService": "bedrock-agentcore.amazonaws.com"}
    }
    assert _resources(by_sid["ReadLabMarkerSecrets"]) == [
        "arn:aws:secretsmanager:*:*:secret:tc_aclab_*"
    ]
    # Nothing that creates a resource is allowed where the name of the resource is free,
    # unless the request carries the tags of the role's own run: a lab role cannot make
    # what the inventory and the teardown of its run would not find
    tagged_for_the_run = {
        "StringEquals": {
            f"aws:RequestTag/{naming.PROJECT_TAG_KEY}": naming.PROJECT_TAG_VALUE,
            f"aws:RequestTag/{naming.RUN_TAG_KEY}": f"${{aws:PrincipalTag/{naming.RUN_TAG_KEY}}}",
        }
    }
    creating = [
        statement
        for statement in boundary["Statement"]
        if any(":Create" in action for action in _actions(statement))
    ]
    assert creating
    for statement in creating:
        if "*" not in _resources(statement):
            continue  # the ARN holds the name, and the name is the lab's
        assert _actions(statement) == ["bedrock-agentcore:CreateCodeInterpreter"], statement
        assert statement["Condition"] == tagged_for_the_run, statement["Sid"]
        for action in _actions(statement):
            documented = snapshots.iam_action(action)
            assert documented is not None
            assert "aws:RequestTag/${TagKey}" in documented.condition_keys, action
    assert "Condition" not in by_sid["ListCodeInterpreters"]
    # Nor can a lab role change the tags of a lab code interpreter to hide it from its run
    tagging = [
        statement
        for statement in boundary["Statement"]
        if "bedrock-agentcore:TagResource" in _actions(statement)
    ]
    assert [statement["Sid"] for statement in tagging] == ["TagLabCodeInterpretersForTheRun"]
    assert _actions(tagging[0]) == ["bedrock-agentcore:TagResource"]
    # The tags of the run and no other key, on a lab code interpreter and on the one ARN AWS
    # checks when a create carries tags: no code interpreter that exists and is not the
    # lab's can be tagged, and what is tagged is found by the teardown of the role's run
    assert tagging[0]["Condition"] == {
        **tagged_for_the_run,
        "ForAllValues:StringEquals": {"aws:TagKeys": [naming.PROJECT_TAG_KEY, naming.RUN_TAG_KEY]},
    }
    assert _resources(tagging[0]) == [
        "arn:aws:bedrock-agentcore:*:*:code-interpreter-custom/tc_aclab_*",
        BOUNDARY_TAGGED_AT_CREATE,
    ]
    assert iam_resource_matches(BOUNDARY_TAGGED_AT_CREATE, TAGGED_AT_CREATE_ON[2])
    documented = snapshots.iam_action("bedrock-agentcore:TagResource")
    assert documented is not None and "aws:TagKeys" in documented.condition_keys
    # Every lab role carries the tag the condition reads; test_terraform holds the same for
    # every resource of the Terraform configurations
    from tests.test_lab.test_templates import _resources as template_resources
    from tests.test_lab.test_templates import _roles

    for variant in naming.VARIANTS:
        resources = template_resources(variant)
        for role in _roles(resources):
            tags = {
                tag["Key"]: tag["Value"] for tag in resources[role]["Properties"].get("Tags", [])
            }
            assert tags.get(naming.RUN_TAG_KEY) == {"Ref": "RunId"}, (variant, role)
    text = BOUNDARY_PATH.read_text(encoding="utf-8")
    assert "NotAction" not in text and "NotResource" not in text and '"Deny"' not in text


def test_the_boundary_allows_every_call_a_proof_makes() -> None:
    """A call the boundary stopped would look like a path that does not exist."""
    from tests.test_lab import fake_tools
    from tests.test_lab.test_templates import _resources as template_resources
    from tests.test_lab.test_templates import _roles, _statements

    allowed = _boundary_actions()
    agent = fake_tools.load_proof_agent()
    for call in agent.ALLOWED:
        assert call == "sts:GetCallerIdentity" or call in allowed, call
    for step in (step for proof in proofs.PROOFS for step in proof.steps):
        assert step.call == "sts:GetCallerIdentity" or step.call in allowed, step.call
    # What the roles inside the code interpreters do, and what creating one from an agent needs
    for needed in (
        "secretsmanager:GetSecretValue",
        "iam:PassRole",
        "bedrock-agentcore:TagResource",
    ):
        assert needed in allowed
    # Every statement of every lab role, in both stacks, is inside the boundary, but for the
    # actions the boundary withholds on purpose
    in_templates = set()
    for variant in naming.VARIANTS:
        resources = template_resources(variant)
        for role in _roles(resources):
            for statement in _statements(resources, role):
                in_templates |= set(_actions(statement))
    assert in_templates - allowed == WITHHELD_BY_THE_BOUNDARY
    assert allowed - in_templates == set()
    # No proof step and no call of the agent is one of the withheld actions
    assert not WITHHELD_BY_THE_BOUNDARY & set(agent.ALLOWED)


def test_the_deploy_compares_the_boundary_with_this_very_file() -> None:
    from labkit import deploy

    from tests.test_lab import fake_tools

    assert deploy.BOUNDARY_FILE == BOUNDARY_PATH
    assert fake_tools.shipped_boundary() == _boundary()
    assert fake_tools.BOUNDARY_NAME == naming.BOUNDARY_POLICY_NAME
    assert fake_tools.SERVICE_LINKED_ROLE == naming.SERVICE_LINKED_ROLE


def test_every_listed_operation_is_one_the_scripts_use() -> None:
    """The allowlists hold no operation that no script starts."""
    source = ""
    for path in sorted((LAB_DIR / "labkit").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if path.name == "runner.py":
            start = text.index("READ_ONLY: Final")
            end = text.index("_ERROR_LINE")
            text = text[:start] + text[end:]
        source += text
    for _service, operation in sorted(runner.READ_ONLY | runner.CHANGING):
        assert f'"{operation}"' in source, f"{operation} is listed and never started"
    for forbidden in ("get-secret-value", "create-access-key", "attach-role-policy", "assume-role"):
        assert forbidden not in source


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def _prose_lines(path: Path) -> list[tuple[int, str]]:
    """The lines of a Markdown file that are prose: no code, no table, no heading."""
    lines = []
    in_code = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if in_code or not line.strip() or line.lstrip().startswith(("|", "#")):
            continue
        lines.append((number, line))
    return lines


@pytest.mark.parametrize("path", DOCUMENTS, ids=lambda path: path.name)
def test_documents_have_one_sentence_per_line(path: Path) -> None:
    for number, line in _prose_lines(path):
        text = re.sub(r"`[^`]*`", "code", line.strip())
        text = text.replace(
            "(N. Virginia)", "(Virginia)"
        )  # the name of a Region, not a sentence end
        text = re.sub(r"^(?:[-*]|\d+\.)\s+", "", text)
        # A sentence ends and another begins on the same line
        assert not re.search(r"[.!?]\s+[A-Z]", text), f"{path.name}:{number}: {line.strip()}"


def _kit_files() -> list[Path]:
    files = [
        path for path in LAB_DIR.rglob("*") if path.is_file() and "__pycache__" not in path.parts
    ]
    files += [path for path in TEST_DIR.rglob("*.py") if "__pycache__" not in path.parts]
    return sorted(files)


def test_no_emoji_and_no_em_dash_anywhere_in_the_kit() -> None:
    assert len(_kit_files()) > 50
    for path in _kit_files():
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            for character in line:
                code = ord(character)
                assert code not in (0x2013, 0x2014, 0x2015), (
                    f"{path}:{number}: a dash that is not a hyphen"
                )
                assert not (0x1F000 <= code <= 0x1FAFF or 0x2600 <= code <= 0x27BF), (
                    f"{path}:{number}"
                )


def test_only_documentation_account_ids_are_written_out() -> None:
    allowed = {"123456789012", "111122223333", "444455556666"}
    for path in _kit_files():
        text = path.read_text(encoding="utf-8")
        for digits in re.findall(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])", text):
            assert digits in allowed, f"{path}: {digits} is not a documentation account id"
        # No home directory of a real person either; "jane" is the made-up one of a sample
        for user in re.findall(r"/(?:Users|home)/([A-Za-z0-9._-]+)/", text):
            assert user == "jane", f"{path}: a home directory path"


def test_the_runbook_names_real_scripts_options_and_proofs() -> None:
    text = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    mentioned = set(re.findall(r"\b((?:bin|proofs)/[a-z-]+\.sh)\b", text))
    on_disk = {
        f"{path.parent.name}/{path.name}"
        for folder in ("bin", "proofs")
        for path in (LAB_DIR / folder).glob("*.sh")
        if path.name != "_run.sh"
    }
    assert mentioned <= on_disk, mentioned - on_disk
    assert {name for name in on_disk if name.startswith("bin/")} <= mentioned
    for name in proofs.PROOF_NAMES:
        assert f"prove-{name}.sh" in text, name
        assert name in text
    assert guard.ACK_FLAG in text
    for option in (
        "--profile",
        "--region",
        "--run-id",
        "--stack vulnerable",
        "--stack fixed",
        "--entry agent_a",
    ):
        assert option in text, option
    for proof in proofs.PROOFS:
        assert proof.capability in text, proof.capability
    for heading in (
        "## Prerequisites",
        "## The commands, in order",
        "## What each proof shows",
        "## How long it takes",
        "## What it costs",
        "## How to stop at any point",
        "## What is recorded, and where",
        "## What is not yet known",
        "## Open questions",
    ):
        assert heading in text, heading
    assert "Exit code 0 means nothing of the run exists" in text
    assert guard.DEFAULT_OUT_DIR in text
    assert set(cli.COMMANDS) == {
        path.name[: -len(".sh")]
        for folder in ("bin", "proofs")
        for path in (LAB_DIR / folder).glob("*.sh")
    } - {"_run"}


def test_the_runbook_states_the_residual_risks_and_what_to_do() -> None:
    """The two risks the review of 2026-11-23 named, each with what the operator does about it."""
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    assert "## Residual risks" in runbook
    section = runbook.split("## Residual risks", 1)[1].split("\n## ", 1)[0]
    # A lab role that trusts anyone, capped by the boundary
    for needed in (
        "`tc_aclab_*` that trusts anyone",
        "`UpdateAssumeRolePolicy`",
        "no more than the boundary allows",
        "trust policy names `bedrock-agentcore.amazonaws.com` and nothing else",
        "panic teardown at once",
    ):
        assert needed in section, needed
    # A run record that is not protected, whose Region is trusted
    for needed in (
        "The run record has no integrity protection.",
        "every script trusts that Region",
        "never edit `run.json` by hand",
        "in every Region you used",
    ):
        assert needed in section, needed
    assert section.count("What to do:") >= 2


def test_the_cost_page_shows_the_numbers_the_scripts_print() -> None:
    page = (LAB_DIR / "COSTS.md").read_text(encoding="utf-8")
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    assert costs.PRICES_CHECKED in page and costs.PRICES_CHECKED in runbook
    for price in costs.PRICES:
        shown = f"${price.usd:.5f}".rstrip("0").rstrip(".")
        if "." in shown and len(shown.split(".")[1]) == 1:
            shown += "0"
        assert shown in page, (price.what, shown)
        assert price.source in page
        assert price.what in page
    hour, day = f"${costs.idle_usd_per_hour():.4f}", f"${costs.idle_usd_per_day():.3f}"
    typical, ceiling = (
        f"${costs.proof_run_usd_typical():.2f}",
        f"${costs.proof_run_usd_ceiling():.2f}",
    )
    assert (hour, day, typical, ceiling) == ("$0.0011", "$0.027", "$0.01", "$0.31")
    for number in (hour, day, typical, ceiling):
        assert number in page, number
        assert number in runbook, number
        assert number in costs.render_cost()
    assert f"{costs.SESSIONS_PER_PROOF_RUN} sessions" in page
    assert costs.SESSION_CAP_SECONDS == 300 and "300 second" in page
    # Thirteen sessions per entry agent: the steps of the seven proofs that start one
    assert costs.SESSIONS_PER_PROOF_RUN == 26


def test_the_agent_image_is_small_arm64_and_not_root() -> None:
    dockerfile = (LAB_DIR / "agent" / "Dockerfile").read_text(encoding="utf-8")
    # One FROM, pinned by digest: a tag alone can be moved to another image
    (base,) = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    image = r"public\.ecr\.aws/docker/library/python:3\.12\.[0-9]+-slim-[a-z]+"
    assert re.fullmatch(rf"FROM {image}@sha256:[0-9a-f]{{64}}", base), base
    assert "EXPOSE 8080" in dockerfile
    assert "USER 10001" in dockerfile
    copies = [line for line in dockerfile.splitlines() if line.startswith("COPY ")]
    assert copies == [
        "COPY requirements.txt /app/requirements.txt",
        "COPY agent/proof_agent.py agent/lab_whoami.py /app/",
    ]
    ignore = (LAB_DIR / ".dockerignore").read_text(encoding="utf-8").split()
    assert [line for line in ignore if not line.startswith("#")][-4:] == [
        "*",
        "!requirements.txt",
        "!agent/proof_agent.py",
        "!agent/lab_whoami.py",
    ]
    requirements = _requirements()
    # Exact versions, and the same one for the SDK and for the API models it reads
    pinned = {name: version for name, (version, _) in requirements.items()}
    assert pinned["boto3"] == pinned["botocore"]
    assert re.fullmatch(r"1\.[0-9]+\.[0-9]+", pinned["boto3"])
    # InvokeAgentRuntimeCommand came on 2026-03-17; a release from before it lacks the call
    assert tuple(int(part) for part in pinned["boto3"].split(".")) >= (1, 44, 0)
    assert "/app/lab_whoami.py" in fake_whoami_command()


# Everything boto3 and botocore 1.44 depend on, for the image's Python, without extras
IMAGE_PACKAGES = {
    "boto3",
    "botocore",
    "jmespath",
    "python-dateutil",
    "s3transfer",
    "six",
    "urllib3",
}
_REQUIREMENT = re.compile(
    r"(?P<name>[a-z0-9-]+)==(?P<version>[0-9][0-9a-z.]*)"
    r"(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})+)"
)


def _requirements() -> dict[str, tuple[str, list[str]]]:
    """The requirements of the image: each package, its version and its hashes."""
    text = (LAB_DIR / "requirements.txt").read_text(encoding="utf-8")
    joined = re.sub(r"\s*\\\n\s*", " ", text)
    found: dict[str, tuple[str, list[str]]] = {}
    for line in joined.splitlines():
        if not line or line.startswith("#"):
            continue
        match = _REQUIREMENT.fullmatch(line.strip())
        assert match, f"not pinned to a version and a hash: {line}"
        assert match.group("name") not in found, line
        hashes = re.findall(r"sha256:([0-9a-f]{64})", match.group("hashes"))
        found[match.group("name")] = (match.group("version"), hashes)
    return found


def test_every_package_of_the_image_is_pinned_by_version_and_hash() -> None:
    """A dependency resolved at build time could be any release; a hash pins the very file."""
    requirements = _requirements()
    assert set(requirements) == IMAGE_PACKAGES
    for name, (version, hashes) in requirements.items():
        assert re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:\.post[0-9]+)?", version), (name, version)
        # One wheel per package: every one of them is pure Python, the same on every platform
        assert len(hashes) == 1, name
    dockerfile = (LAB_DIR / "agent" / "Dockerfile").read_text(encoding="utf-8")
    (install,) = [line for line in dockerfile.splitlines() if "pip install" in line]
    for option in ("--require-hashes", "--only-binary :all:", "-r /app/requirements.txt"):
        assert option in install, option
    assert "--no-deps" not in install
    assert "pip check" in dockerfile
    text = (LAB_DIR / "requirements.txt").read_text(encoding="utf-8")
    assert "To regenerate" in text and "https://pypi.org/pypi/<package>/<version>/json" in text


def fake_whoami_command() -> str:
    from tests.test_lab import fake_tools

    command: str = fake_tools.load_proof_agent().WHOAMI_COMMAND
    return command


def test_the_code_of_the_kit_is_python_3_10_and_uses_the_standard_library_only() -> None:
    standard = {
        "__future__", "argparse", "collections", "dataclasses", "datetime", "functools",
        "hashlib", "hmac", "http", "json", "os", "pathlib", "re", "secrets", "shutil",
        "subprocess", "sys", "tempfile", "termios", "threading", "time", "traceback", "types",
        "typing", "uuid",
    }  # fmt: skip
    files = [*sorted((LAB_DIR / "labkit").glob("*.py")), LAB_DIR / "labctl.py"]
    files += sorted((LAB_DIR / "agent").glob("*.py"))
    assert len(files) == 19
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 10))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [(node.module or "").split(".")[0]]
            else:
                continue
            for module in modules:
                # boto3 is imported inside a function of the agent only, where it is installed
                allowed = (
                    standard
                    | {"labkit"}
                    | ({"boto3", "botocore"} if path.parent.name == "agent" else set())
                )
                assert module in allowed, f"{path.name} imports {module}"
    # The entry point must also parse on an older Python, to say that it is too old
    ast.parse((LAB_DIR / "labctl.py").read_text(encoding="utf-8"), feature_version=(3, 7))


@runs_in_the_lab_shell
def test_every_shell_script_parses(tmp_path: Path) -> None:
    scripts = sorted([*(LAB_DIR / "bin").glob("*.sh"), *(LAB_DIR / "proofs").glob("*.sh")])
    assert len(scripts) == 16
    for script in scripts:
        done = subprocess.run(
            ["bash", "-n", str(script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert done.returncode == 0, f"{script.name}: {done.stderr}"


def test_the_kit_owns_its_two_directories_and_nothing_else() -> None:
    assert LAB_DIR == REPO_DIR / "lab" / "agentcore"
    top = sorted(path.name for path in LAB_DIR.iterdir() if path.name != "__pycache__")
    assert top == [
        ".dockerignore",
        ".gitignore",
        "COSTS.md",
        "RUNBOOK.md",
        "agent",
        "bin",
        "cloudformation",
        "iam",
        "labctl.py",
        "labkit",
        "proofs",
        "requirements.txt",
        "terraform",
    ]


# ---------------------------------------------------------------------------
# A run deployed without memory: the sentence and the figures the docs state
# ---------------------------------------------------------------------------


def _what_the_words_of_a_run_without_memory_lack(runbook: str, page: str) -> list[str]:
    """What the runbook and the cost page do not say, or say wrongly, of a run without memory.

    The runbook's sentence of ``naming.proof_coverage`` and the cost lines of a run without
    memory are held to the code that prints them. Takes the texts so that a test can change
    one. Returns the phrases and figures that are missing or wrong; an empty list means the
    words are right.
    """
    lacking: list[str] = []

    def expect(holds: bool, what: str) -> None:
        if not holds:
            lacking.append(what)

    parts = runbook.split("## Running without memory", 1)
    section = parts[1].split("\n## ", 1)[0] if len(parts) == 2 else ""
    expect(len(parts) == 2, "the runbook's section on a run without memory")
    # The coverage sentence, as every summary prints it
    expect(
        f"`{naming.proof_coverage(False)}`" in section,
        "the coverage sentence of a run without memory",
    )
    five = naming.PROOF_COUNT - len(naming.MEMORY_PROOFS)
    expect(
        naming.proof_coverage(False).startswith(f"{five} of {naming.PROOF_COUNT} proofs"),
        "the code's coverage sentence of a run without memory",
    )
    expect(
        naming.proof_coverage(True) == f"All {naming.PROOF_COUNT} proofs can run in this run.",
        "the code's coverage sentence of a run with memory",
    )
    # The cost lines of the runbook and of the cost page, from the code that prices them
    typical, ceiling = (
        f"${costs.proof_run_usd_typical(memory=False):.3f}",
        f"${costs.proof_run_usd_ceiling(memory=False):.2f}",
    )
    expect((typical, ceiling) == ("$0.004", "$0.22"), "the code's figures of a run without memory")
    words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}
    expect(
        f"A run deployed without memory runs the {words[five]} proofs that need none: "
        f"about {typical}, and at most about {ceiling}." in runbook,
        "the runbook's cost sentence",
    )
    sessions = costs.proof_sessions(memory=False)
    expect(
        sessions == 18 and costs.MEMORY_PROOF_SESSIONS == 8,
        "the code's session counts of a run without memory",
    )
    expect(
        f"does not start the {costs.MEMORY_PROOF_SESSIONS} sessions of the two memory" in page,
        "the cost page's sentence on the sessions it does not start",
    )
    expect(
        f"Its {sessions} sessions cost about {typical} in the typical case and {ceiling} at "
        "the ceiling." in page,
        "the cost page's sentence on the sessions and their cost",
    )
    # What the deploy prints says the same
    printed = costs.render_cost(memory=False)
    expect(
        f"about {typical}, and at most about {ceiling}" in printed,
        "the cost the deploy prints",
    )
    return lacking


def test_the_docs_of_a_run_without_memory_state_what_the_code_prints() -> None:
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    page = (LAB_DIR / "COSTS.md").read_text(encoding="utf-8")

    assert _what_the_words_of_a_run_without_memory_lack(runbook, page) == []


@pytest.mark.parametrize(
    ("which", "old", "new", "reported"),
    [
        (
            "runbook",
            "5 of 7 proofs can run in this run",
            "6 of 7 proofs can run in this run",
            "the coverage sentence of a run without memory",
        ),
        (
            "runbook",
            "are not run: this run has no memory.",
            "are not run.",
            "the coverage sentence of a run without memory",
        ),
        (
            "runbook",
            "about $0.004, and at most about $0.22",
            "about $0.004, and at most about $0.2",
            "the runbook's cost sentence",
        ),
        (
            "runbook",
            "about $0.004, and at most",
            "about $0.04, and at most",
            "the runbook's cost sentence",
        ),
        (
            "page",
            "Its 18 sessions cost about $0.004",
            "Its 18 sessions cost about $0.005",
            "the cost page's sentence on the sessions and their cost",
        ),
        (
            "page",
            "$0.22 at the ceiling",
            "$0.31 at the ceiling",
            "the cost page's sentence on the sessions and their cost",
        ),
        (
            "page",
            "Its 18 sessions",
            "Its 26 sessions",
            "the cost page's sentence on the sessions and their cost",
        ),
        (
            "page",
            "does not start the 8 sessions",
            "does not start the 6 sessions",
            "the cost page's sentence on the sessions it does not start",
        ),
    ],
)
def test_the_docs_check_of_a_run_without_memory_reports_a_changed_sentence_or_figure(
    which: str, old: str, new: str, reported: str
) -> None:
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    page = (LAB_DIR / "COSTS.md").read_text(encoding="utf-8")
    target = runbook if which == "runbook" else page
    assert target.count(old) == 1, old
    changed = target.replace(old, new)

    lacking = _what_the_words_of_a_run_without_memory_lack(
        changed if which == "runbook" else runbook, changed if which == "page" else page
    )

    assert lacking == [reported]


# Run r2a, 2026-12-08: the stack's two runtimes were refused on
# bedrock-agentcore:CreateAgentRuntimeEndpoint, evaluated on the runtime kind's ARN with a
# literal * for the id, while AWS made each runtime's default endpoint. LabRuntimesAndTheirEndpoints
# names runtime/tc_aclab_*, which that ARN does not match. The statement that fixes it names
# the ARN of the refusal, with no condition: no runtime has the id *, so it allows the check
# of a create and nothing that exists, and CreateAgentRuntime stays held to the request tag.
ENDPOINT_ACTION = "bedrock-agentcore:CreateAgentRuntimeEndpoint"
ENDPOINT_AT_CREATE_ARN = f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:runtime/*"
ENDPOINT_AT_CREATE_SID = "CreateTheDefaultEndpointOfARuntimeAsItIsCreated"
ENDPOINT_AT_CREATE_ARN_POLICY = "arn:aws:bedrock-agentcore:*:*:runtime/${*}"
A_LAB_RUNTIME = (
    f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:"
    "runtime/tc_aclab_r1a_ticket-AbC12dEf34"
)


def _allows(statement: dict[str, Any], action: str, arn: str) -> bool:
    return action in _actions(statement) and any(
        iam_resource_matches(resource, arn) for resource in _resources(statement)
    )


def test_the_default_endpoint_of_a_runtime_may_be_created_as_the_runtime_is() -> None:
    statements = _policy_file(AGENTCORE_POLICY_PATH)["Statement"]
    # The refusal of run r2a, asked of the policy: some statement allows it
    on_the_refused_arn = [
        s for s in statements if _allows(s, ENDPOINT_ACTION, ENDPOINT_AT_CREATE_ARN)
    ]
    assert [s["Sid"] for s in on_the_refused_arn] == [ENDPOINT_AT_CREATE_SID]
    statement = on_the_refused_arn[0]
    # Exactly the one action on exactly the one ARN, held to no condition on purpose
    assert statement == {
        "Sid": ENDPOINT_AT_CREATE_SID,
        "Effect": "Allow",
        "Action": ENDPOINT_ACTION,
        "Resource": ENDPOINT_AT_CREATE_ARN_POLICY,
    }
    documented = snapshots.iam_action(ENDPOINT_ACTION)
    assert documented is not None and "runtime" in documented.resource_types
    # The lab's own runtimes keep the action, and a runtime that is not the lab's has it from no one
    assert _allows(
        next(s for s in statements if s["Sid"] == "LabRuntimesAndTheirEndpoints"),
        ENDPOINT_ACTION,
        A_LAB_RUNTIME,
    )
    assert not any(
        _allows(s, ENDPOINT_ACTION, FOREIGN_AGENTCORE_RESOURCES[0]) for s in _policy()["Statement"]
    )
    assert not iam_resource_matches(statement["Resource"], A_LAB_RUNTIME)
    assert not iam_resource_matches(statement["Resource"], FOREIGN_AGENTCORE_RESOURCES[0])
    # No lab role creates a runtime: the boundary holds nothing for the action
    boundary = _policy_file(BOUNDARY_PATH)["Statement"]
    assert not any(ENDPOINT_ACTION in _actions(s) for s in boundary)
    # CreateAgentRuntime itself stays held to the request tag
    held = next(s for s in statements if s["Sid"] == "CreateTaggedLabAgentCoreResources")
    assert "bedrock-agentcore:CreateAgentRuntime" in _actions(held)
    assert held["Condition"] == {
        "StringEquals": {f"aws:RequestTag/{naming.PROJECT_TAG_KEY}": naming.PROJECT_TAG_VALUE}
    }


def test_the_documents_say_what_the_endpoint_statement_does() -> None:
    """The sentences about the statement of run r2a name it, the ARN and the count of statements."""
    readme = (LAB_DIR / "iam" / "README.md").read_text(encoding="utf-8")
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    statements = _policy()["Statement"]
    assert f"It has {len(statements)} statements in two customer managed policies" in readme
    for text in (readme, runbook):
        assert f"`{ENDPOINT_AT_CREATE_SID}`" in text
        assert "`runtime/${*}`" in text
    assert "`CreateAgentRuntimeEndpoint` on exactly `runtime/${*}`" in readme
    assert ENDPOINT_AT_CREATE_ARN_POLICY.endswith("runtime/${*}")
    # The runbook says how an installed policy is brought up to a changed file
    assert "`aws iam create-policy-version --set-as-default`" in runbook


# Run r2b, 2026-12-09: with the endpoint statement installed, both runtimes were refused on
# bedrock-agentcore:TagResource, evaluated on the ARN of the runtime's workload identity with
# its real name: the runtime's name, a hyphen and ten characters that AgentCore adds. The
# statement that fixes it names that action on the pattern WorkloadIdentitiesOfLabRuntimes
# already uses for the identity of a lab runtime, with no condition: it is not known whether
# AgentCore presents the request tags to this check.
WORKLOAD_IDENTITY_TAG_ACTION = "bedrock-agentcore:TagResource"
WORKLOAD_IDENTITY_TAG_SID = "TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated"
WORKLOAD_IDENTITY_TAG_ARN_POLICY = (
    "arn:aws:bedrock-agentcore:*:*:workload-identity-directory/default/workload-identity/tc_aclab_*"
)
_WORKLOAD_IDENTITY_PREFIX = (
    f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:"
    "workload-identity-directory/default"
)
# The ARN of the refusal: the name of run r2b's first runtime, a hyphen, ten made-up characters
THE_WORKLOAD_IDENTITY_OF_R2B = (
    f"{_WORKLOAD_IDENTITY_PREFIX}/workload-identity/tc_aclab_r2b_agent_a-AbC12dEf34"
)
A_FOREIGN_WORKLOAD_IDENTITY = (
    f"{_WORKLOAD_IDENTITY_PREFIX}/workload-identity/other_agent-AbC12dEf34"
)


def test_the_workload_identity_of_a_runtime_may_be_tagged_as_the_runtime_is_created() -> None:
    statements = _policy()["Statement"]
    # The refusal of run r2b, asked of the operator policies: some statement allows it
    allowing = [
        s
        for s in statements
        if _allows(s, WORKLOAD_IDENTITY_TAG_ACTION, THE_WORKLOAD_IDENTITY_OF_R2B)
    ]
    assert [s["Sid"] for s in allowing] == [WORKLOAD_IDENTITY_TAG_SID]
    statement = allowing[0]
    # The one action, held to no condition on purpose; its resources are the two of
    # WorkloadIdentitiesOfLabRuntimes since run r2c, checked by the test of the directory below
    assert set(statement) == {"Sid", "Effect", "Action", "Resource"}
    assert statement["Action"] == WORKLOAD_IDENTITY_TAG_ACTION
    assert WORKLOAD_IDENTITY_TAG_ARN_POLICY in statement["Resource"]
    # The statement is in the AgentCore policy, with the other statements on AgentCore
    in_the_agentcore_policy = _policy_file(AGENTCORE_POLICY_PATH)["Statement"]
    assert statement in in_the_agentcore_policy
    # A workload identity that is not the lab's is not allowed; the directory is, since run r2c
    assert not any(
        _allows(s, WORKLOAD_IDENTITY_TAG_ACTION, A_FOREIGN_WORKLOAD_IDENTITY) for s in statements
    )
    assert any(
        _allows(s, WORKLOAD_IDENTITY_TAG_ACTION, _WORKLOAD_IDENTITY_PREFIX) for s in statements
    )
    # The lab's identity may not be untagged, and the new statement does not reach the
    # create, get or delete that WorkloadIdentitiesOfLabRuntimes holds
    assert not any(
        _allows(s, "bedrock-agentcore:UntagResource", THE_WORKLOAD_IDENTITY_OF_R2B)
        for s in statements
    )
    assert "bedrock-agentcore:TagResource" not in _actions(
        next(s for s in statements if s["Sid"] == "WorkloadIdentitiesOfLabRuntimes")
    )
    # The service reference takes TagResource on a workload identity
    documented = snapshots.iam_action(WORKLOAD_IDENTITY_TAG_ACTION)
    assert documented is not None and "workload-identity" in documented.resource_types
    # No statement of the three policies reads the tags of a workload identity, so tagging
    # one changes no grant: the only condition on a resource tag is on code interpreters
    for path in (*POLICY_PATHS, BOUNDARY_PATH):
        for other in _policy_file(path)["Statement"]:
            if any("workload-identity" in resource for resource in _resources(other)):
                assert "ResourceTag" not in json.dumps(other.get("Condition", {})), other["Sid"]
    # No lab role creates a runtime: the boundary holds nothing for it
    assert not any(
        any("workload-identity" in resource for resource in _resources(s))
        for s in _policy_file(BOUNDARY_PATH)["Statement"]
    )


def test_the_documents_say_what_the_workload_identity_statement_does() -> None:
    """The sentences about the statement of run r2b name it, its ARN, its date and the count."""
    readme = (LAB_DIR / "iam" / "README.md").read_text(encoding="utf-8")
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    changelog = (LAB_DIR.parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    statements = _policy()["Statement"]
    assert f"It has {len(statements)} statements in two customer managed policies" in readme
    resource = WORKLOAD_IDENTITY_TAG_ARN_POLICY.split(":")[-1]
    for text in (readme, runbook):
        assert f"`{WORKLOAD_IDENTITY_TAG_SID}`" in text
        assert f"`{resource}`" in text
    # Since run r2c the README names the directory before the identity pattern
    assert (
        "`TagResource` on exactly `workload-identity-directory/default` and `" + resource in readme
    )
    assert f"exactly `{resource}`" in changelog


# Run r2c, 2026-12-11: with the statement above installed, neither runtime was refused on the
# workload identity again, and both were then refused on bedrock-agentcore:TagResource,
# evaluated on the ARN of the workload identity directory, workload-identity-directory/default.
# The statement gains that one resource, with no condition: it is not known whether AgentCore
# presents the request tags to this check either.
WORKLOAD_IDENTITY_DIRECTORY_ARN_POLICY = (
    "arn:aws:bedrock-agentcore:*:*:workload-identity-directory/default"
)
THE_DIRECTORY_OF_R2C = _WORKLOAD_IDENTITY_PREFIX
ANOTHER_DIRECTORY = (
    f"arn:aws:bedrock-agentcore:us-east-1:{DOCUMENTATION_ACCOUNT}:workload-identity-directory/other"
)


def test_the_directory_of_the_workload_identities_may_be_tagged_as_a_runtime_is_created() -> None:
    statements = _policy()["Statement"]
    # The refusal of run r2c, asked of the operator policies: some statement allows it
    allowing = [
        s for s in statements if _allows(s, WORKLOAD_IDENTITY_TAG_ACTION, THE_DIRECTORY_OF_R2C)
    ]
    assert [s["Sid"] for s in allowing] == [WORKLOAD_IDENTITY_TAG_SID]
    # Exactly the one action on exactly the two resources, in the order of
    # WorkloadIdentitiesOfLabRuntimes, held to no condition on purpose
    assert allowing[0] == {
        "Sid": WORKLOAD_IDENTITY_TAG_SID,
        "Effect": "Allow",
        "Action": WORKLOAD_IDENTITY_TAG_ACTION,
        "Resource": [WORKLOAD_IDENTITY_DIRECTORY_ARN_POLICY, WORKLOAD_IDENTITY_TAG_ARN_POLICY],
    }
    identities = next(s for s in statements if s["Sid"] == "WorkloadIdentitiesOfLabRuntimes")
    assert allowing[0]["Resource"] == identities["Resource"]
    # The identity of a lab runtime is still allowed, a foreign identity and another directory
    # are not, and nothing may be untagged
    assert [
        s["Sid"]
        for s in statements
        if _allows(s, WORKLOAD_IDENTITY_TAG_ACTION, THE_WORKLOAD_IDENTITY_OF_R2B)
    ] == [WORKLOAD_IDENTITY_TAG_SID]
    for arn in (A_FOREIGN_WORKLOAD_IDENTITY, ANOTHER_DIRECTORY):
        assert not any(_allows(s, WORKLOAD_IDENTITY_TAG_ACTION, arn) for s in statements)
    for arn in (THE_DIRECTORY_OF_R2C, THE_WORKLOAD_IDENTITY_OF_R2B):
        assert not any(_allows(s, "bedrock-agentcore:UntagResource", arn) for s in statements)
    # The service reference takes TagResource on the directory
    documented = snapshots.iam_action(WORKLOAD_IDENTITY_TAG_ACTION)
    assert documented is not None
    assert "workload-identity-directory" in documented.resource_types
    # No statement of the three policies reads the tags of a directory or of an identity
    for path in (*POLICY_PATHS, BOUNDARY_PATH):
        for other in _policy_file(path)["Statement"]:
            if any("workload-identity" in resource for resource in _resources(other)):
                assert "ResourceTag" not in json.dumps(other.get("Condition", {})), other["Sid"]


def test_the_documents_say_what_the_directory_statement_does() -> None:
    """The sentences about the directory name the statement, its ARNs, its run and its date."""
    readme = (LAB_DIR / "iam" / "README.md").read_text(encoding="utf-8")
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    changelog = (LAB_DIR.parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    directory = WORKLOAD_IDENTITY_DIRECTORY_ARN_POLICY.split(":")[-1]
    identities = WORKLOAD_IDENTITY_TAG_ARN_POLICY.split(":")[-1]
    for text in (readme, runbook):
        assert f"`{WORKLOAD_IDENTITY_TAG_SID}`" in text
        assert f"`{directory}` and `{identities}`" in text
    assert f"`TagResource` on exactly `{directory}` and `{identities}`" in readme
    assert f"names `{directory}`" in changelog


# What the runs showed, as the documents say it. A sentence stands alone on its line, so a run id,
# its date and its finding are tied together by asserting the whole line, and a loose substring
# elsewhere in a file cannot stand for it. The dates are the ones the runs were made on.
RUN_DATES = {
    "r2a": "2026-12-08",
    "r2b": "2026-12-09",
    "r2c": "2026-12-11",
    "r2d": "2026-12-16",
    "r2e": "2026-12-16",
}

RUNBOOK_LIST = (
    (
        "Run `r2a`, on 2026-12-08, got one step further: its vulnerable deploy failed at the "
        "two runtimes, and the run was torn down at 00:07:55 UTC on 2026-12-09, before its "
        "deadline, and proved nothing about the runtimes."
    ),
    (
        "Run `r2b`, on 2026-12-09, went further: its vulnerable deploy failed at the same "
        "two runtimes, on another action, and the stack stood without them."
    ),
    (
        "Run `r2c`, on 2026-12-11, went one resource further: its vulnerable deploy failed "
        "at the same two runtimes, on the same action and another resource, and the stack "
        "stood without them."
    ),
    (
        "Run `r2d`, on 2026-12-16, was the first whose vulnerable deploy created both "
        "runtimes: no create-time check refused it, it ran the five proofs that need no "
        "memory on two images, and it was torn down at 20:50 UTC, before its deadline; its "
        "fixed stack was never deployed."
    ),
    (
        "Run `r2e`, on 2026-12-16, deployed the vulnerable stack and then the fixed stack "
        "over it, ran the five proofs that need no memory on each, and was torn down at "
        "22:16 UTC; each of the five ended as expected."
    ),
)

RUNBOOK_CONFIRMED = (
    (
        "Run `r2a`, on 2026-12-08, confirmed that a tagged `CreateCodeInterpreter` passes "
        "under the operator policy as it was: CloudFormation created the code interpreter "
        "with the lab's tags and it is `READY`."
    ),
    (
        "Both runtimes of `r2a` were refused on "
        "`bedrock-agentcore:CreateAgentRuntimeEndpoint`, evaluated on `runtime/*` with a "
        "literal `*` for the id: the template has no endpoint resource, every new runtime "
        "gets a default endpoint, and AWS checks the endpoint-creating action while the "
        "runtime is created."
    ),
    (
        "Run `r2b`, on 2026-12-09, with that statement installed, was not refused on "
        "`CreateAgentRuntimeEndpoint` again, and both runtimes were then refused on "
        "`bedrock-agentcore:TagResource`, evaluated on the ARN of the runtime's workload "
        "identity with its real name (the runtime's name, a hyphen and ten characters that "
        "AgentCore adds, and no literal `*`)."
    ),
    (
        "The service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity` was "
        "absent from the account at about 00:10 UTC on 2026-12-09, hours before the deploy "
        "began at 13:27 UTC, and existed after the run; the run does not say which call made "
        "it."
    ),
    (
        "Run `r2c`, on 2026-12-11, with that statement installed, was not refused on the "
        "workload identity's ARN again, and both runtimes were then refused on "
        "`bedrock-agentcore:TagResource`, evaluated on "
        "`workload-identity-directory/default`, the ARN of the identity's directory (access "
        "denied, the same for both runtimes)."
    ),
    (
        "Runs `r2d` and `r2e`, on 2026-12-16, were deployed with `--without-memory` into one "
        "dedicated account, in `us-east-1`, with CloudFormation, and the AgentCore operator "
        "policy installed for both was the kit's file as it was at commit `bfa7b577`, "
        "installed as that policy's fifth version before `r2d` and read back identical to "
        "the file."
    ),
    (
        "Neither run was refused at a create-time check of a runtime: the three statements "
        "for the checks of a create (`TagLabAgentCoreResourcesAsTheyAreCreated`, "
        "`CreateTheDefaultEndpointOfARuntimeAsItIsCreated` and "
        "`TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`) were enough for both runtimes, "
        "which CloudFormation created with the tags `Project` and `RunId` and which reached "
        "`READY`."
    ),
    (
        "A second deploy of the vulnerable stack in `r2d`, with `--image-tag v2`, ended with "
        "the stack `UPDATE_COMPLETE` and both runtimes updated in place and `READY`, with no "
        "refusal."
    ),
    (
        "The deploy of the fixed stack in `r2e` updated the stack in place with no refusal, "
        "and the shared role gave way to one role per agent."
    ),
    (
        "The typed confirmation refused the first try of the fixed deploy of `r2e` with the "
        'words "not confirmed: that is not the run id of this run".'
    ),
    (
        "Run `r2e` ran the five proofs that need no memory on the vulnerable stack from "
        "21:52 and then on the fixed one from 22:10, each from both entry agents, and every "
        "proof ended as expected with exit code 0."
    ),
    (
        "In `r2d` the first attempts cost two fixes, and each ended both interpreter proofs "
        "with exit code 4."
    ),
)

RUNBOOK_TAG_AND_MEMORY = (
    "Without the flag the tag is `v1`.",
    (
        "In `r2d`, a second deploy with `--image-tag v2` ended with the stack "
        "`UPDATE_COMPLETE` and both runtimes updated in place and `READY`."
    ),
    (
        "The deploy of the fixed stack in step 5 names the same tag as the last deploy of "
        "the vulnerable stack, and a run that never named a tag needs none there either."
    ),
    (
        "If the deploys of this run named an image tag, add the same `--image-tag` to the "
        'command above, as in `bin/deploy-cloudformation.sh "${LAB[@]}" --stack fixed '
        "--image-tag v2 $ACK`."
    ),
    (
        "A `not-run` record for each of the two stacks needs the two memory proofs run on "
        "each stack while that stack is deployed."
    ),
    (
        "Once the fixed stack is deployed, a memory proof with `--stack vulnerable` is "
        "refused, with exit code 2 and the words that the run record names the fixed stack, "
        "and no transcript is written: `r2e` ran them only after the fixed deploy, so it "
        "holds a `not-run` transcript for the fixed stack and none for the vulnerable one."
    ),
)

README_SENTENCES = (
    (
        "Run `r2a`, on 2026-12-08, confirmed that for a code interpreter: CloudFormation "
        "created it with the lab's tags under the operator policy as it stood, and it is "
        "`READY`."
    ),
    (
        "Both operator policies had been compared with the kit's files before that deploy: "
        "the default version of each was equal to its file."
    ),
    (
        "It also showed that a create can be refused on another action than `TagResource`: "
        "both runtimes were refused on `bedrock-agentcore:CreateAgentRuntimeEndpoint`, "
        "evaluated on `runtime/*` with a literal `*` for the id, because the template has no "
        "endpoint resource, every new runtime gets its default endpoint, and AWS checks the "
        "endpoint-creating action while the runtime is created."
    ),
    (
        "Run `r2b`, on 2026-12-09, was deployed with that statement installed (the "
        "vulnerable stack, CloudFormation)."
    ),
    (
        "Both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on "
        "the ARN of the runtime's workload identity with its real name: in `r2b` the "
        "refusal named the ARN of a workload identity for each runtime it tried to create, "
        "named after the runtime with a hyphen and ten characters that the service adds, "
        "and the check of its tagging came while the runtime was being created."
    ),
    (
        "The runs that created their runtimes had one workload identity per runtime: the "
        "inventory of `r2d` and the collector's recording of `r2e` list one for each of the "
        "two runtimes."
    ),
    (
        "The service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity` was "
        "absent from the account at about 00:10 UTC on 2026-12-09, hours before the deploy "
        "began at 13:27 UTC, and existed after the run; the run does not say which call made "
        "it."
    ),
    (
        "Run `r2c`, on 2026-12-11, was deployed with that statement installed (the "
        "vulnerable stack, CloudFormation)."
    ),
    (
        "Both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on "
        "`workload-identity-directory/default`, the ARN of the directory, with the answer "
        "that no identity-based policy allows the action (the handler's error code was "
        "access denied, the same for both runtimes)."
    ),
    (
        "Run `r2d`, on 2026-12-16, was deployed with the AgentCore operator policy as the "
        "kit's file stood at commit `bfa7b577`, installed as that policy's fifth version and "
        "read back identical to the file (the vulnerable stack, CloudFormation, without "
        "memory)."
    ),
    (
        "No create-time check refused either runtime, and both reached `READY`: the three "
        "statements for those checks, `TagLabAgentCoreResourcesAsTheyAreCreated`, "
        "`CreateTheDefaultEndpointOfARuntimeAsItIsCreated` and "
        "`TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`, were enough for both runtimes."
    ),
    (
        "Run `r2e`, on 2026-12-16, deployed the vulnerable stack and then the fixed stack "
        "over it with the same policy, with no refusal by AWS at a create, an update or a "
        "delete, and its five proofs that need no memory ended as expected on both stacks."
    ),
)

CHANGELOG_SENTENCES = (
    (
        "The operator policy lets the lab identity create the default endpoint that a new "
        "runtime gets, on exactly `runtime/${*}` with no condition, because the live run "
        "`r2a` refused both runtimes of the vulnerable stack on `CreateAgentRuntimeEndpoint` "
        "with a literal `*` for the id; the same run created a tagged code interpreter under "
        "the policy as it was."
    ),
    (
        "The operator policy also lets the lab identity tag the workload identity of a lab "
        "runtime as the runtime is created, on exactly "
        "`workload-identity-directory/default/workload-identity/tc_aclab_*` with no "
        "condition, because the live run `r2b` got past the endpoint check and then refused "
        "both runtimes of the vulnerable stack on `TagResource` for the identity AgentCore "
        "gives each runtime; the run showed nothing about a memory or about any later check."
    ),
    (
        "The same statement also names `workload-identity-directory/default`, because the "
        "live run `r2c` got past the identity and then refused both runtimes on "
        "`TagResource` for the directory of the identities; the operator may therefore tag "
        "that directory at any time, and the run showed nothing about the tags of the "
        "request, a memory, or any later check."
    ),
    (
        "The proof agent's two commands inside a code interpreter turn the AWS CLI's pager "
        "off with `--no-cli-pager`, because the live run `r2d` ended both interpreter proofs "
        "on `Unable to redirect output to pager` (exit code 253): the code interpreter has "
        "no `less`, the pager the AWS CLI starts; an image built before this change must be "
        "pushed again under a new tag."
    ),
    (
        "The secret command also names the Region with `--region`, because the live run "
        "`r2d` then ended both interpreter proofs on `You must specify a region` (exit code "
        "253): the code interpreter gives the AWS CLI credentials but no default Region; the "
        "run `r2e` ran both interpreter proofs to the end, and the secret command printed "
        "the secret's name."
    ),
    (
        "The live runs `r2d` and `r2e`, on 2026-12-16, in one dedicated account and one "
        "Region (`us-east-1`), with CloudFormation and `--without-memory`, created both "
        "runtimes with no refusal at a create-time check, updated the stack in place (both "
        "runtimes, for a new image tag, in `r2d`; the shared role giving way to one role per "
        "agent, as the fixed stack, in `r2e`), ran the five proofs that need no memory, and "
        "were torn down with the kit's scripts."
    ),
    (
        "In `r2e` each of the five proofs ended as expected on both stacks: every attack "
        "step was allowed on the vulnerable stack, and every one that was tried on the fixed "
        "stack was denied with an access denied error that said no identity-based policy "
        "allows the action, the later steps of the two interpreter proofs being skipped "
        "there."
    ),
    (
        "The collector ran against that account in both runs, as the lab operator: the "
        "snapshot ended incomplete, exit code 2, with four gaps, each a denied "
        "`iam:GetPolicy` of the AWS managed policy of a service-linked role outside the lab, "
        "and the replay of the recording passed."
    ),
    (
        "On a POSIX terminal, the typed confirmation of a deploy discards whatever was typed "
        "into the terminal before its prompt, so a key pressed while the plan was printing "
        "no longer spoils the confirmation and a line typed ahead can no longer confirm a "
        "plan nobody has read; the first try of the fixed deploy of `r2e` was refused "
        "because such a key was read with the run id."
    ),
    "Where the terminal's input cannot be flushed, the confirmation reads as it did before.",
    (
        "The inventory no longer reports the default endpoint of a runtime it found as a "
        "leftover, because that endpoint is part of the runtime; `r2d` printed that note for "
        "each of its live runtimes, and any other tagged item below a found resource is "
        "treated as before."
    ),
)


def _sentences(path: Path) -> set[str]:
    """Every line of a document without its indent and list marker: one sentence on each."""
    text = path.read_text(encoding="utf-8")
    return {line.strip().removeprefix("- ") for line in text.splitlines()}


def test_the_runbook_ties_each_run_to_its_date_and_its_finding() -> None:
    sentences = _sentences(LAB_DIR / "RUNBOOK.md")
    for sentence in (*RUNBOOK_LIST, *RUNBOOK_CONFIRMED, *RUNBOOK_TAG_AND_MEMORY):
        assert sentence in sentences, sentence
    # The list at the top of "What the first run showed" has one sentence for each run, in order
    runs = [
        re.match(r"Run `(r\d[a-z])`, on (\d{4}-\d\d-\d\d)", sentence) for sentence in RUNBOOK_LIST
    ]
    assert [match.groups() for match in runs if match] == [
        (run, date) for run, date in RUN_DATES.items()
    ]


def test_the_policy_readme_ties_each_run_to_its_date_and_its_finding() -> None:
    sentences = _sentences(LAB_DIR / "iam" / "README.md")
    for sentence in README_SENTENCES:
        assert sentence in sentences, sentence
    for sentence in README_SENTENCES:
        match = re.match(r"Run `(r\d[a-z])`, on (\d{4}-\d\d-\d\d)", sentence)
        if match:
            assert RUN_DATES[match.group(1)] == match.group(2), sentence


def test_the_changelog_ties_each_run_to_its_finding() -> None:
    sentences = _sentences(REPO_DIR / "CHANGELOG.md")
    for sentence in CHANGELOG_SENTENCES:
        assert sentence in sentences, sentence
    # The one sentence of the entry that carries a date names the runs it is about
    assert any(
        sentence.startswith("The live runs `r2d` and `r2e`, on 2026-12-16,")
        for sentence in CHANGELOG_SENTENCES
    )
    # The sentences of the lab's entry that say what each live run refused name the run
    # and the check it refused on
    refusals = {
        "r2a": "`CreateAgentRuntimeEndpoint`",
        "r2b": "`TagResource` for the identity AgentCore gives each runtime",
        "r2c": "`TagResource` for the directory of the identities",
        "r2d": "`Unable to redirect output to pager`",
    }
    for run, refused in refusals.items():
        assert any(
            f"the live run `{run}`" in sentence and refused in sentence
            for sentence in CHANGELOG_SENTENCES
        ), run


RUNBOOK_PROOF_RESULTS = (
    (
        "- Run `r2e` ran the five proofs that need no memory on the vulnerable stack "
        "from 21:52 and then on the fixed one from 22:10, each from both entry agents, "
        "and every proof ended as expected with exit code 0."
    ),
    "  On the vulnerable stack:",
    "  - `runtime-invoke` allowed `sts:GetCallerIdentity` and `InvokeAgentRuntime`.",
    (
        "  - `image-pull` allowed the agent's own image, the manifest of the other "
        "agent's image (`ecr:BatchGetImage`) and a layer link "
        "(`ecr:GetDownloadUrlForLayer`)."
    ),
    (
        "  - `interpreter-session` allowed `StartCodeInterpreterSession`, the identity "
        "command and the secret command, which printed the secret's name."
    ),
    "  - `runtime-command` allowed `sts:GetCallerIdentity` and `InvokeAgentRuntimeCommand`.",
    (
        "  - `pass-role-create` allowed `CreateCodeInterpreter`, "
        "`StartCodeInterpreterSession`, the identity command and the secret command, "
        "and the proof then deleted its session and its code interpreter."
    ),
    "  On the fixed stack:",
    "  - `runtime-invoke` allowed `sts:GetCallerIdentity` and denied `InvokeAgentRuntime`.",
    (
        "  - `image-pull` allowed the agent's own image and denied the other agent's "
        "manifest and the layer link."
    ),
    (
        "  - `interpreter-session` denied `StartCodeInterpreterSession`, and its later "
        "steps were skipped."
    ),
    "  - `runtime-command` allowed `sts:GetCallerIdentity` and denied `InvokeAgentRuntimeCommand`.",
    "  - `pass-role-create` denied `CreateCodeInterpreter`, and its later steps were skipped.",
    (
        "  Every denial said that no identity-based policy allows the action, and none "
        "named the permissions boundary."
    ),
    (
        "  `r2d` ran the same five proofs on the vulnerable stack, twice, and "
        "`runtime-invoke`, `image-pull` and `runtime-command` ended as expected both "
        "times."
    ),
)

RUNBOOK_RESULT_LINES = (
    (
        "On a POSIX terminal, whatever was typed into the terminal before that prompt "
        "appeared is discarded, so a key pressed while the plan was printing does not "
        "spoil the confirmation, and a line typed ahead cannot confirm a plan nobody "
        "has read."
    ),
    "Where the terminal's input cannot be flushed, the confirmation reads as it did before.",
    (
        "Run `r2e` took, by the times the run's records give, about 5 minutes for the "
        "vulnerable deploy, about 7 for the second try of the fixed deploy, about 1 to "
        "2 for the five proofs on each stack, and about 4 for the teardown."
    ),
    (
        "CloudFormation created and deleted the lab's roles as the lab operator in "
        "`r2d` and `r2e`, and swapped the shared role for one role per agent in `r2e`, "
        "with no refusal; it was not tried with Terraform."
    ),
    (
        "Inside a code interpreter in public network mode the AWS CLI had the "
        "credentials of the interpreter's role without being given any, and the "
        "interpreter has no `less`, the pager the AWS CLI starts, and sets no default "
        "Region."
    ),
    (
        "The inventory of `r2d`, taken after its second deploy, printed for each live "
        "runtime the note that the tagging API still lists `runtime-endpoint/DEFAULT`, "
        "which the service no longer lists, as is usual for some minutes after a "
        "delete, although nothing had been deleted."
    ),
    (
        "The collector step worked against the account as the lab operator, in `r2d` "
        "and in `r2e`: the recorder made 29 calls and exited 0, the snapshot made 33 "
        "calls and exited 2 as incomplete, with four gaps, and the replay test on the "
        "recording passed."
    ),
    (
        "`r2d` and `r2e` did exactly that: the recording made 29 calls and exited 0 (in "
        "`r2e`, with no problem listed in `index.json`), the snapshot made 33 calls and "
        "exited 2 with four gap lines, one for the AWS managed policy of each of four "
        "service-linked roles of the account, none of them the lab's."
    ),
    (
        "The policy that `threatcode agentcore policy` prints allows `iam:GetPolicy` "
        "and `iam:GetPolicyVersion` on every resource, among the other reads of the "
        "snapshot, so an identity that holds it may read those documents; no run has "
        "tried a snapshot with it."
    ),
)

README_RESULT_LINES = (
    (
        "The recording and the snapshot of the collector ran as the lab operator, and "
        "the snapshot ended incomplete with four gaps, each a denied `iam:GetPolicy` of "
        "an AWS managed policy of a service-linked role of the account that is no part "
        "of the lab; the policies of this directory do not allow that read, and the lab "
        "does not need it."
    ),
    (
        "The policy that `threatcode agentcore policy` prints allows `iam:GetPolicy` "
        "and `iam:GetPolicyVersion` on every resource, among the other reads of the "
        "snapshot, so an identity that holds it may read those documents; no run has "
        "tried a snapshot with it."
    ),
    (
        "The condition on the role actions relies on CloudFormation and Terraform "
        "sending the boundary with `CreateRole`, which both do when the role names "
        "one; CloudFormation created and deleted the lab roles under it in `r2d` and "
        "`r2e`, and swapped the shared role for one role per agent in `r2e`, with no "
        "refusal, and whether Terraform needs a role action that cannot be held to a "
        "boundary was not tried."
    ),
)

AGENTCORE_PAGE_LINES = (
    (
        "The lab performed five against one live account in run `r2e`: "
        "`runtime.invoke`, `image.pull`, `interpreter.invoke`, `runtime.exec` and "
        "`iam.pass_role_create.code_interpreter`, the one of the four members of "
        "`iam.pass_role_create` that creates a code interpreter."
    ),
    (
        "`live-proven` means that the attack call was allowed for an agent's execution "
        "role on the lab's vulnerable stack and denied on its fixed stack, in one "
        "account, one Region and one day, and nothing more: not every alternative "
        "action, not every gate, and not the caveats, which stay listed."
    ),
    (
        "A finding about the family `iam.pass_role_create` says `docs-derived` in "
        "`metadata.provenance` unless every member is `live-proven`, and "
        "`metadata.live_proven_ways` lists the members of the family that are, "
        "whichever of the ways the role of the finding holds."
    ),
    (
        "Both snapshots ended incomplete, with exit code 2 and four gaps, each a "
        "denied `iam:GetPolicy` of the AWS managed policy of one of four "
        "service-linked roles of the account, because that identity may not read AWS "
        "managed policies; the policy `threatcode agentcore policy` prints allows that "
        "read, and no run has tried it."
    ),
    (
        "Apart from those two snapshots and the replay of the two recordings of that "
        "account's answers, every call it makes, every answer it keeps and every file "
        "it writes has been tested only against answers written by hand and checked by "
        "botocore's own Stubber against the service models."
    ),
    (
        "Five of them, `runtime.invoke`, `image.pull`, `interpreter.invoke`, "
        "`runtime.exec` and `iam.pass_role_create.code_interpreter`, were performed "
        "against one live account by the proof lab in run `r2e`, on 2026-12-16, and "
        "are tagged `live-proven`; the others have not been proven against a live "
        "account."
    ),
    (
        "The tag covers the part the lab performed: on the vulnerable stack both "
        "agents share one role, so for `runtime.invoke` and `runtime.exec` the run "
        "could not tell a gained role from the caller's own (`runtime.exec` printed "
        "an identity and read no credentials); inside a code interpreter session the "
        "identity printed was the interpreter's role, and in the pass-role proof the "
        "passed role, and neither is the agents' role; and it varied no gate."
    ),
)


def test_the_runbook_says_what_each_proof_of_run_r2e_did_on_each_stack() -> None:
    """The per-proof results, as one block: a result moved to the other stack's list fails."""
    text = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    assert "\n".join(RUNBOOK_PROOF_RESULTS) in text
    sentences = _sentences(LAB_DIR / "RUNBOOK.md")
    for line in RUNBOOK_RESULT_LINES:
        assert line in sentences, line


def test_the_policy_readme_says_what_the_runs_showed_of_the_roles_and_of_the_snapshot() -> None:
    sentences = _sentences(LAB_DIR / "iam" / "README.md")
    for line in README_RESULT_LINES:
        assert line in sentences, line


def test_the_page_of_agent_paths_says_what_the_lab_performed_and_what_the_snapshots_showed() -> (
    None
):
    sentences = _sentences(REPO_DIR / "docs" / "agentcore.md")
    for line in AGENTCORE_PAGE_LINES:
        assert line in sentences, line


CHANGELOG_LIVE_PROVEN_LINE = (
    "Members of a family may differ in provenance: a finding about `iam.pass_role_create` "
    "says `docs-derived` unless every member is `live-proven`, and the new "
    "`metadata.live_proven_ways` lists the members of the family that are, whichever of "
    "the ways the role of the finding holds."
)


def test_the_changelog_says_what_live_proven_ways_lists() -> None:
    """The changelog says the same of ``metadata.live_proven_ways`` as the page does."""
    sentences = _sentences(REPO_DIR / "CHANGELOG.md")
    assert CHANGELOG_LIVE_PROVEN_LINE in sentences


def test_the_policy_the_collector_prints_allows_the_two_reads_the_documents_say_it_allows() -> None:
    """Three documents say that ``threatcode agentcore policy`` allows ``iam:GetPolicy`` and
    ``iam:GetPolicyVersion`` on every resource; this reads the policy they describe."""
    path = REPO_DIR / "src" / "threatcode" / "agentcore" / "data" / "collector-iam-policy.json"
    statements = json.loads(path.read_text(encoding="utf-8"))["Statement"]
    allowed = {
        action
        for statement in statements
        if statement["Effect"] == "Allow" and statement["Resource"] == "*"
        for action in _as_list(statement["Action"])
    }
    denied = {
        action
        for statement in statements
        if statement["Effect"] == "Deny"
        for action in _as_list(statement["Action"])
    }
    assert {"iam:GetPolicy", "iam:GetPolicyVersion"} <= allowed
    assert not {"iam:GetPolicy", "iam:GetPolicyVersion"} & denied
    assert not any(action in ("*", "iam:*", "iam:Get*") for action in allowed | denied)
    # The sentences that rely on it stand in the three documents
    needle = "allows `iam:GetPolicy` and `iam:GetPolicyVersion` on every resource"
    for document in (LAB_DIR / "RUNBOOK.md", LAB_DIR / "iam" / "README.md"):
        assert needle in document.read_text(encoding="utf-8"), document.name
    page = (REPO_DIR / "docs" / "agentcore.md").read_text(encoding="utf-8")
    assert "the policy `threatcode agentcore policy` prints allows that read" in page


def _as_list(value: str | list[str]) -> list[str]:
    return [value] if isinstance(value, str) else value


def test_the_kit_imports_termios_in_the_guard_only_and_inside_a_function() -> None:
    """``termios`` does not exist on Windows: a top-level import would break the module there."""
    files = [*sorted((LAB_DIR / "labkit").glob("*.py")), LAB_DIR / "labctl.py"]
    files += sorted((LAB_DIR / "agent").glob("*.py"))
    importers: dict[str, list[bool]] = {}
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        inside_function: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                inside_function |= {id(child) for child in ast.walk(node)}
        for node in ast.walk(tree):
            names = (
                [alias.name.split(".")[0] for alias in node.names]
                if isinstance(node, ast.Import)
                else [(node.module or "").split(".")[0]]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            if "termios" in names:
                importers.setdefault(path.name, []).append(id(node) in inside_function)
    assert importers == {"guard.py": [True]}


def test_the_documents_hold_no_sentence_that_the_runs_made_stale() -> None:
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    readme = (LAB_DIR / "iam" / "README.md").read_text(encoding="utf-8")
    changelog = (REPO_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    # Written ahead of the facts, or true of one statement only, or settled since
    for stale in (
        "only as far as the first step of a deploy",
        "until it was torn down",
        "went one check further",
        "the operator policy now allows `TagResource` on exactly "
        "`workload-identity-directory/default/workload-identity/tc_aclab_*`",
        "existed in the account after the run and not before it",
        "AgentCore gives every new runtime a workload identity",
        "the statement was the same in the version installed before",
        "both statements require them",
        "is not known yet either",
        "no script in it has been executed against AWS",
        "nothing has been timed",
        "no result of it is reported anywhere",
    ):
        for name, text in (("runbook", runbook), ("readme", readme), ("changelog", changelog)):
            assert stale not in text, f"{name}: {stale}"

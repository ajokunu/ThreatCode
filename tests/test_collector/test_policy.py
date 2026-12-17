"""The IAM policy that ships for the collector, and its drift against the allowlist."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from threatcode.agentcore import snapshots
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    IAM_PREFIX,
    NOT_CALLED,
    POLICY_FILE,
    allowed_actions,
    collector_policy,
    collector_policy_text,
    denied_actions,
    shipped_policy_text,
)
from threatcode.iam.evaluate import Certainty, PolicySet, decide
from threatcode.iam.policy import parse_policy

FORBIDDEN_ANNOTATIONS = {"IsWrite", "IsPermissionManagement", "IsDataPlane", "IsTaggingOnly"}
REGENERATE = (
    '.venv/bin/python -c "from threatcode.agentcore.collector.allowlist import '
    "collector_policy_text as t; open('src/threatcode/agentcore/data/"
    f"{POLICY_FILE}', 'w').write(t())\""
)
RESOURCE = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/agent-AbCdEf1234"


@pytest.fixture(scope="module")
def shipped() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(shipped_policy_text())
    return document


def statement(document: dict[str, Any], effect: str) -> dict[str, Any]:
    (found,) = [s for s in document["Statement"] if s["Effect"] == effect]
    return found


def test_the_shipped_file_is_generated_from_the_allowlist() -> None:
    assert shipped_policy_text() == collector_policy_text(), f"regenerate it: {REGENERATE}"


def test_allow_is_exactly_the_actions_of_the_allowlist(shipped: dict[str, Any]) -> None:
    allow = statement(shipped, "Allow")
    assert allow["Action"] == sorted(allowed_actions())
    from_reference = set()
    for spec in ALLOWLIST.values():
        operation = snapshots.iam_operation(IAM_PREFIX[spec.service], spec.operation)
        assert operation is not None
        from_reference.update(operation.action_names)
    assert set(allow["Action"]) == from_reference
    assert allow["Resource"] == "*"


def test_deny_is_exactly_the_not_called_list(shipped: dict[str, Any]) -> None:
    deny = statement(shipped, "Deny")
    assert deny["Action"] == sorted(denied_actions())
    assert set(deny["Action"]) == {a for entry in NOT_CALLED for a in entry.actions}
    assert deny["Resource"] == "*"
    assert all(entry.reason for entry in NOT_CALLED)


def test_the_policy_has_two_statements_and_no_condition(shipped: dict[str, Any]) -> None:
    assert shipped["Version"] == "2012-10-17"
    assert len(shipped["Statement"]) == 2
    assert all(set(s) == {"Sid", "Effect", "Action", "Resource"} for s in shipped["Statement"])


def test_allow_and_deny_do_not_overlap() -> None:
    assert not allowed_actions() & denied_actions()
    lowered = {a.lower() for a in allowed_actions()}
    assert not lowered & {a.lower() for a in denied_actions()}


def test_no_action_holds_a_wildcard(shipped: dict[str, Any]) -> None:
    for s in shipped["Statement"]:
        for action in s["Action"]:
            assert re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9]+", action), action


def test_every_action_is_in_the_vendored_reference() -> None:
    for action in allowed_actions() | denied_actions():
        entry = snapshots.iam_action(action)
        assert entry is not None, action
        assert entry.qualified_name == action, "spelled as AWS spells it"


def test_no_allowed_action_writes_manages_permissions_or_reads_data() -> None:
    for action in allowed_actions():
        entry = snapshots.iam_action(action)
        assert entry is not None
        assert not set(entry.annotations) & FORBIDDEN_ANNOTATIONS, action


def test_the_plan_s_secret_reads_are_denied() -> None:
    for action in (
        "secretsmanager:GetSecretValue",
        "bedrock-agentcore:GetResourceApiKey",
        "bedrock-agentcore:GetResourceOauth2Token",
        "bedrock-agentcore:GetResourcePaymentToken",
        "bedrock-agentcore:GetWorkloadAccessToken",
        "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
        "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
        "bedrock-agentcore:ListEvents",
        "bedrock-agentcore:RetrieveMemoryRecords",
        "ecr:GetAuthorizationToken",
        "lambda:GetFunction",
        "lambda:ListFunctions",
        "secretsmanager:DescribeSecret",
        "s3:GetObject",
        "dynamodb:Scan",
        "kms:Decrypt",
    ):
        assert action in denied_actions(), action


def test_the_policy_fits_a_managed_policy() -> None:
    # IAM counts the characters of a managed policy without white space: 6,144 at most
    compact = json.dumps(collector_policy(), separators=(",", ":"))
    assert len(compact) <= 6144


def test_the_evaluator_allows_every_allowlisted_action_for_certain(
    shipped: dict[str, Any],
) -> None:
    role = PolicySet(identity=(parse_policy(shipped, source="collector"),))
    for action in sorted(allowed_actions()):
        assert decide(role, action, RESOURCE).certainty is Certainty.DEFINITE, action


def test_the_evaluator_denies_every_not_called_action(shipped: dict[str, Any]) -> None:
    role = PolicySet(identity=(parse_policy(shipped, source="collector"),))
    for action in sorted(denied_actions()):
        decision = decide(role, action, RESOURCE)
        assert decision.certainty is None, action
    # And an action on neither list is not allowed either
    assert decide(role, "bedrock-agentcore:CreateAgentRuntime", RESOURCE).certainty is None
    assert decide(role, "bedrock-agentcore:InvokeAgentRuntime", RESOURCE).certainty is None

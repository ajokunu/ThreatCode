"""``iam:PassRole`` on every role is asked about each role only where a Deny may take it.

A role-level finding counts an update that names a role for certain only when the role
holds ``iam:PassRole`` for certain on every role (``RoleReaches._pass_role_taken``):
on a role the input does not name, and on each role of the input. Asking about each
role costs roles x roles questions, so it is asked only where a Deny of the role may
apply to ``iam:PassRole``, or a permissions boundary may leave it out. Many real roles
carry an unrelated Deny, such as one that refuses requests not sent over TLS; these
tests count the questions about ``iam:PassRole`` and hold them to a constant per role.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    STACK,
    allow,
    deny,
    get_att,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import access_iam
from threatcode.engine.hybrid import HybridEngine

UPDATE = "bedrock-agentcore:UpdateGateway"
PASS = "iam:PassRole"
TLS_ONLY = deny("s3:*", "*", Condition={"Bool": {"aws:SecureTransport": "false"}})


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def agents(count: int, *more: dict[str, Any]) -> dict[str, Any]:
    """``count`` agents, each with its own role that may update every gateway, and one gateway.

    A path asks about iam:PassRole on the role of each target, here the one gateway's,
    so what grows with the roles is the role-level question alone.
    """
    resources: dict[str, Any] = {
        "GatewayRole": role(),
        "Gateway": {
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {
                "Name": "tools-gateway",
                "AuthorizerType": "AWS_IAM",
                "ProtocolType": "MCP",
                "RoleArn": get_att("GatewayRole", "Arn"),
            },
        },
    }
    for index in range(count):
        resources[f"Role{index}"] = role(
            allow(UPDATE, sub(STACK + "gateway/*")), allow(PASS, "*"), *more
        )
        resources[f"Agent{index}"] = runtime(f"Role{index}")
    return template(**resources)


def pass_role_questions(
    engine: HybridEngine, monkeypatch: pytest.MonkeyPatch, data: dict[str, Any]
) -> Counter[str]:
    """How many questions about iam:PassRole each role asked."""
    asked: Counter[str] = Counter()
    decide = access_iam.Questions.decide

    def counted(
        self: access_iam.Questions, role: Any, action: str, *rest: Any, **named: Any
    ) -> Any:
        if action == PASS:
            asked[role.address] += 1
        return decide(self, role, action, *rest, **named)

    with monkeypatch.context() as patch:
        patch.setattr(access_iam.Questions, "decide", counted)
        scan(engine, data)
    return asked


class TestThePassRoleQuestions:
    @pytest.mark.parametrize("deny_of", ["nothing", "an unrelated Deny"])
    def test_each_role_asks_as_often_however_many_roles_there_are(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch, deny_of: str
    ) -> None:
        more = (TLS_ONLY,) if deny_of != "nothing" else ()
        per_role = {
            count: set(pass_role_questions(engine, monkeypatch, agents(count, *more)).values())
            for count in (4, 8, 16)
        }

        assert per_role[4] == per_role[8] == per_role[16]
        assert len(per_role[4]) == 1

    def test_a_deny_that_may_take_iam_pass_role_asks_about_each_role(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The control: the count is the one that grows where the Deny may apply."""
        named = deny(PASS, get_att("GatewayRole", "Arn"))
        four = pass_role_questions(engine, monkeypatch, agents(4, named))
        eight = pass_role_questions(engine, monkeypatch, agents(8, named))

        assert min(eight.values()) > max(four.values())

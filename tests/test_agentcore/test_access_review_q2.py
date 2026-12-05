"""Two branches review Q2 found unguarded (stream ACCESS-8, items 8-1 and 8-2).

8-1: in ``RoleReaches._pass_role_taken`` a Deny of ``iam:PassRole`` that only may apply
to a role of the input (one under a condition) has to keep the role-level finding
conditional, as it keeps the path that passes that role conditional. With the branch
dropped, the role-level finding became definite with nothing named while the path
stayed conditional.

8-2: in ``RoleReaches._further_on`` a second permission asked on several places of a
target counts as its weakest answer there. With the strongest instead, a further action
held for certain on the runtime and only under a condition on its endpoints made the
path definite. No target of the catalog with two places has a second permission today
(``InvokeAgentRuntimeForUser`` is an exception since stream ACCESS-7A), so the test makes
it one for the length of the test, as a table that names one would.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    allow,
    deny,
    get_att,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import capabilities
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, Threat

AC = "bedrock-agentcore:"
PASS_ROLE = "iam:PassRole"
REGION = {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def tampering(report: ThreatReport) -> dict[str, Threat]:
    """The control.tamper findings, by entry and target or by the role."""
    found: dict[str, Threat] = {}
    for threat in report.threats:
        if threat.metadata.get("capability") != "control.tamper":
            continue
        if threat.agent_path is not None:
            found[f"{threat.agent_path.entry}->{threat.agent_path.target}"] = threat
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            found[threat.resource_address] = threat
    return found


# -- 8-1: a Deny of iam:PassRole under a condition ---------------------------------------------

DENY_STATEMENT = "RA#Policies.0.PolicyDocument.Statement.1"


def pass_role_denied_under_a_condition() -> dict[str, Any]:
    """Review Q2's input: RA may update runtimes and pass any role, but not RB in eu-west-1.

    PassCapacityProvider is held as well, so that the update needs nothing else.
    """
    update = [AC + "UpdateAgentRuntime", AC + "PassCapacityProvider", PASS_ROLE]
    return template(
        RA=role(
            allow(update, "*"),
            deny(PASS_ROLE, get_att("RB", "Arn"), Condition=REGION),
            RoleName="agent-a",
        ),
        RB=role(allow("s3:ListBucket", "*"), RoleName="prod-b"),
        A=runtime("RA"),
        B=runtime("RB"),
    )


class TestADenyOfPassRoleThatMayApply:
    def test_the_role_level_finding_is_conditional_and_names_the_deny(
        self, engine: HybridEngine
    ) -> None:
        threat = tampering(scan(engine, pass_role_denied_under_a_condition()))["RA"]

        assert threat.metadata["certainty"] == "conditional"
        assert [entry["subject"] for entry in threat.metadata["assumptions"]] == [
            "update-without-pass-role",
            DENY_STATEMENT,
        ]

    def test_the_path_that_passes_the_role_agrees(self, engine: HybridEngine) -> None:
        """The path to B passes RB: conditional, the same Deny cited on iam:PassRole."""
        found = tampering(scan(engine, pass_role_denied_under_a_condition()))
        path = found["A->B"]

        assert path.metadata["certainty"] == found["RA"].metadata["certainty"] == "conditional"
        assert path.agent_path is not None
        (hop,) = path.agent_path.hops
        assert [assumption.subject for assumption in hop.assumptions] == [
            "update-without-pass-role"
        ]
        (passed,) = [cited for cited in hop.evidence if cited.action == PASS_ROLE]
        assert [assumption.subject for assumption in passed.assumptions] == [DENY_STATEMENT]

    def test_without_the_deny_both_are_definite(self, engine: HybridEngine) -> None:
        """The control: the Deny is what makes the two conditional."""
        data = pass_role_denied_under_a_condition()
        statements = data["Resources"]["RA"]["Properties"]["Policies"][0]["PolicyDocument"]
        statements["Statement"] = statements["Statement"][:1]

        found = tampering(scan(engine, data))

        for key in ("RA", "A->B"):
            assert found[key].metadata["certainty"] == "definite", key


# -- 8-2: the weakest answer of a second permission over the places of a target ------------------

INVOKE = AC + "InvokeAgentRuntime"
FOR_USER = AC + "InvokeAgentRuntimeForUser"
WITHOUT_FOR_USER = "call-without-bedrock-agentcore-invokeagentruntimeforuser"


@pytest.fixture
def for_user_is_a_second_permission(monkeypatch: pytest.MonkeyPatch) -> None:
    """``InvokeAgentRuntimeForUser`` as a second permission of ``InvokeAgentRuntime``.

    A runtime is asked about on its own ARN and under ``/runtime-endpoint/``: the one
    target of the catalog with two places.
    """
    item = capabilities.FurtherAction(INVOKE, FOR_USER)
    listed = capabilities.second_permissions
    monkeypatch.setattr(
        capabilities,
        "_WITHOUT",
        {**capabilities._WITHOUT, FOR_USER: capabilities._without(FOR_USER, (INVOKE,))},
    )
    monkeypatch.setattr(
        capabilities,
        "second_permissions",
        lambda action: (item,) if action.lower() == INVOKE.lower() else listed(action),
    )


def invoked(*for_user: dict[str, Any]) -> dict[str, Any]:
    """Review Q2's input: A may invoke every runtime; ``for_user`` holds the further action."""
    return template(
        RA=role(allow(INVOKE, "*"), *for_user),
        RB=role(allow("s3:ListBucket", "*")),
        A=runtime("RA"),
        B=runtime("RB"),
    )


def invoking(report: ThreatReport) -> Threat:
    (found,) = [
        threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.capability == "runtime.invoke"
        and (threat.agent_path.entry, threat.agent_path.target) == ("A", "B")
    ]
    return found


ON_THE_RUNTIME = allow(FOR_USER, get_att("B", "AgentRuntimeArn"))
ON_ITS_ENDPOINTS = allow(FOR_USER, sub("${B.AgentRuntimeArn}/runtime-endpoint/*"))


@pytest.mark.usefixtures("for_user_is_a_second_permission")
class TestASecondPermissionOnSeveralPlaces:
    def test_held_on_one_place_for_certain_and_on_the_other_under_a_condition(
        self, engine: HybridEngine
    ) -> None:
        """The weakest answer over the places counts: the path is conditional."""
        data = invoked(ON_THE_RUNTIME, {**ON_ITS_ENDPOINTS, "Condition": REGION})

        threat = invoking(scan(engine, data))

        assert threat.metadata["certainty"] == "conditional"
        assert threat.agent_path is not None
        cited = [entry.action for hop in threat.agent_path.hops for entry in hop.evidence]
        assert cited == [INVOKE, FOR_USER]

    def test_held_on_both_places_for_certain_it_is_definite(self, engine: HybridEngine) -> None:
        """The control: the condition is what makes the path conditional."""
        threat = invoking(scan(engine, invoked(ON_THE_RUNTIME, ON_ITS_ENDPOINTS)))

        assert threat.metadata["certainty"] == "definite"

    def test_held_on_one_place_only_it_rests_on_the_open_point(self, engine: HybridEngine) -> None:
        threat = invoking(scan(engine, invoked(ON_THE_RUNTIME)))

        assert threat.metadata["certainty"] == "conditional"
        assert threat.agent_path is not None
        points = [entry.subject for hop in threat.agent_path.hops for entry in hop.assumptions]
        assert points == [WITHOUT_FOR_USER]


# -- 8-5: what the JSON output says of a statement set aside ------------------------------------


class TestTheTextOfAStatementSetAside:
    def test_it_speaks_of_a_call_the_agent_makes_directly(self, engine: HybridEngine) -> None:
        """A service the agent can drive meets the condition with the role's credentials.

        So the text says that a call the agent makes directly does not meet it, not that
        a call with the role's own credentials does not (stream ACCESS-7B corrected the
        Markdown list; the JSON ``text`` followed in stream ACCESS-8).
        """
        data = template(
            Role=role(
                allow(
                    "s3:GetObject",
                    "*",
                    Condition={
                        "StringEquals": {"aws:CalledViaLast": "bedrock-agentcore.amazonaws.com"}
                    },
                )
            ),
            Agent=runtime("Role"),
        )

        (radius,) = scan(engine, data).agent_blast_radius
        (entry,) = radius.set_aside

        assert entry.text.endswith("a call the agent makes directly does not meet its condition.")
        assert "own credentials" not in entry.text
        assert radius.to_dict()["set_aside"][0]["text"] == entry.text

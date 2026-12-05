"""An update that names a role, on a role-level finding and on a path alike.

``UpdateAgentRuntime`` and ``UpdateGateway`` always name a role, so each counts for
certain only with ``iam:PassRole`` on that role (``capabilities.UPDATE_WITHOUT_PASS_ROLE``
says what it counts as without). A path knows the role: the one its target runs as. A
role-level finding has no one target, so the role is any role, and the update is
definite there only when the role holds ``iam:PassRole`` for certain on every role.

The labelling study of the corpus found role-level findings that cited such an update
as definite on roles whose only ``iam:PassRole`` is the managed policy's statement on
``role/*BedrockAgentCore*`` under a condition: the role-level code asked whether some
pattern for iam:PassRole exists and dropped the answer. Both kinds of finding now fold
the second permission in through one function (``access_reach.second_permission``).
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    CONDITIONAL,
    DEFINITE,
    STACK,
    allow,
    deny,
    get_att,
    ref,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import access_reach
from threatcode.agentcore.access import ActionGroup, GrantScope
from threatcode.agentcore.capabilities import UPDATE_WITHOUT_PASS_ROLE
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import (
    UNSCOPED_GRANT_RULE_PREFIX,
    AssumptionKind,
    GrantEvidence,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
    Threat,
)

AC = "bedrock-agentcore:"
UPDATE = AC + "UpdateAgentRuntime"
PASS = "iam:PassRole"
CAPACITY = AC + "PassCapacityProvider"
FULL_ACCESS = "arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"
RUNTIMES = sub(STACK + "runtime/*")
CONTROL = ("control.tamper", "control.self_modify")
NEEDS_PASS_ROLE = {AC + "UpdateAgentRuntime", AC + "UpdateGateway"}
PASSED_TO = {"StringEquals": {"iam:PassedToService": "bedrock-agentcore.amazonaws.com"}}
OPEN_POINT = UPDATE_WITHOUT_PASS_ROLE.id

# iam:PassRole as the corpus writes it, each beside an inline grant of the update alone
PASS_ROLE_CASES: dict[str, tuple[list[dict[str, Any]], str]] = {
    "on every role": ([allow(PASS, "*")], DEFINITE),
    "on every role of the account": (
        [allow(PASS, sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*"))],
        DEFINITE,
    ),
    "on a name pattern": ([allow(PASS, "arn:aws:iam::*:role/*BedrockAgentCore*")], CONDITIONAL),
    "under a condition": ([allow(PASS, "*", Condition=PASSED_TO)], CONDITIONAL),
    "the managed policy's statement": (
        [allow(PASS, "arn:aws:iam::*:role/*BedrockAgentCore*", Condition=PASSED_TO)],
        CONDITIONAL,
    ),
    "not at all": ([], CONDITIONAL),
}


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def two_agents(*statements: dict[str, Any], **properties: Any) -> dict[str, Any]:
    """Agent runs as Role, which holds ``statements``; Other runs as a role of its own.

    The role also holds ``PassCapacityProvider`` on every resource, last: the other
    permission the service reference lists for ``UpdateAgentRuntime``, so that what
    these tests vary is iam:PassRole alone.
    """
    return template(
        Role=role(*statements, allow(CAPACITY, "*"), **properties),
        Agent=runtime("Role"),
        OtherRole=role(),
        Other=runtime("OtherRole"),
    )


def role_level(report: ThreatReport) -> dict[str, Threat]:
    return {
        threat.metadata["capability"]: threat
        for threat in report.threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
        and threat.resource_address == "Role"
    }


def cited(threat: Threat) -> list[tuple[str, str]]:
    return [(entry["action"], entry["resource"]) for entry in threat.metadata["evidence"]]


def open_points(threat: Threat) -> list[str]:
    return [entry["subject"] for entry in threat.metadata.get("assumptions", [])]


def statement_points(threat: Threat) -> list[str]:
    return [
        entry["subject"]
        for evidence in threat.metadata["evidence"]
        for entry in evidence.get("assumptions", [])
    ]


class TestTheRoleLevelFinding:
    @pytest.mark.parametrize("capability", CONTROL)
    @pytest.mark.parametrize("case", sorted(PASS_ROLE_CASES))
    def test_an_update_alone_is_as_sure_as_iam_pass_role_on_every_role(
        self, engine: HybridEngine, case: str, capability: str
    ) -> None:
        passing, certainty = PASS_ROLE_CASES[case]
        finding = role_level(scan(engine, two_agents(allow(UPDATE, RUNTIMES), *passing)))[
            capability
        ]

        assert finding.metadata["certainty"] == certainty
        actions = [action for action, _ in cited(finding)]
        assert actions[0] == UPDATE
        if certainty == DEFINITE:
            # The statement that passes the role is cited beside the grant
            assert actions == [UPDATE, PASS, CAPACITY]
            assert "assumptions" not in finding.metadata
            assert "It holds if" not in finding.description
            return
        # Without iam:PassRole for certain on every role, the catalog's open point
        assert open_points(finding) == [OPEN_POINT]
        assert f"It holds if: {UPDATE_WITHOUT_PASS_ROLE.text}" in finding.description
        # The statement that allows iam:PassRole on some roles is cited, with its own
        # open points (its condition); none is cited where no statement allows it
        assert actions == ([UPDATE, PASS, CAPACITY] if passing else [UPDATE, CAPACITY])
        if "Condition" in (passing[0] if passing else {}):
            assert len(statement_points(finding)) == 1
        else:
            assert statement_points(finding) == []

    @pytest.mark.parametrize("capability", CONTROL)
    def test_the_managed_full_access_policy_cites_an_action_that_needs_nothing_else(
        self, engine: HybridEngine, capability: str
    ) -> None:
        # Its statement 0 allows bedrock-agentcore:* on every AgentCore ARN, and its only
        # iam:PassRole is on role/*BedrockAgentCore* under a condition
        finding = role_level(scan(engine, two_agents(ManagedPolicyArns=[FULL_ACCESS])))[capability]

        assert finding.metadata["certainty"] == DEFINITE
        ((action, _),) = cited(finding)
        assert action.startswith(AC) and action not in NEEDS_PASS_ROLE
        assert "assumptions" not in finding.metadata

    @pytest.mark.parametrize("capability", CONTROL)
    def test_a_role_with_every_agentcore_action_stays_definite(
        self, engine: HybridEngine, capability: str
    ) -> None:
        for passing in ([], [allow(PASS, "*")]):
            report = scan(engine, two_agents(allow(AC + "*", "*"), *passing))
            finding = role_level(report)[capability]

            assert finding.metadata["certainty"] == DEFINITE
            ((action, _),) = cited(finding)
            assert action not in NEEDS_PASS_ROLE

    def test_of_equally_sure_actions_one_that_needs_nothing_else_then_the_catalog_order(
        self, engine: HybridEngine
    ) -> None:
        gateways = sub(STACK + "gateway/*")
        sync = AC + "SynchronizeGatewayTargets"
        grants = [
            allow([AC + "UpdateGateway", AC + "UpdateGatewayTarget", sync], gateways),
            allow([AC + "CreateGatewayTarget", AC + "PutResourcePolicy"], gateways),
            allow([PASS, AC + "CreateGateway"], "*"),
        ]
        first = role_level(scan(engine, two_agents(*grants)))["control.tamper"]
        again = role_level(scan(engine, two_agents(*reversed(grants))))["control.tamper"]

        # All four are definite; PutResourcePolicy alone needs nothing beside it: the
        # service reference lists SynchronizeGatewayTargets for both target operations,
        # and iam:PassRole and CreateGateway for UpdateGateway
        assert first.metadata["certainty"] == DEFINITE
        assert [action for action, _ in cited(first)] == [AC + "PutResourcePolicy"]
        assert cited(again) == cited(first)
        # Without it all three need something beside them: the first of the catalog
        grants[1] = allow([AC + "CreateGatewayTarget"], gateways)
        second = role_level(scan(engine, two_agents(*grants)))["control.tamper"]
        assert second.metadata["certainty"] == DEFINITE
        assert [action for action, _ in cited(second)] == [
            AC + "UpdateGateway",
            PASS,
            AC + "CreateGateway",
        ]

    def test_of_two_kinds_held_as_surely_the_one_whose_action_needs_nothing_beside(
        self, engine: HybridEngine
    ) -> None:
        """Review P1, finding 4: the tie-break between kinds was not held by any test.

        UpdateAgentRuntime on every runtime with iam:PassRole and PassCapacityProvider on
        everything is as sure as UpdatePolicyEngine on every policy engine; the finding
        cites the one that needs no permission beside it, in either order of statements.
        """
        grants = [
            allow(UPDATE, RUNTIMES),
            allow(PASS, "*"),
            allow(AC + "UpdatePolicyEngine", sub(STACK + "policy-engine/*")),
        ]
        for order in (grants, list(reversed(grants))):
            finding = role_level(scan(engine, two_agents(*order)))["control.tamper"]

            assert finding.metadata["certainty"] == DEFINITE
            assert [action for action, _ in cited(finding)] == [AC + "UpdatePolicyEngine"]

    def test_of_two_updates_that_both_need_it_the_first_of_the_catalog(
        self, engine: HybridEngine
    ) -> None:
        grants = allow([AC + "UpdateGateway", UPDATE], "*")
        finding = role_level(scan(engine, two_agents(grants)))["control.tamper"]

        assert finding.metadata["certainty"] == CONDITIONAL
        assert [action for action, _ in cited(finding)] == [UPDATE, CAPACITY]


DENY_PASS_OTHER = deny(PASS, get_att("OtherRole", "Arn"))
DENY_PASS_PATTERN = deny(PASS, sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:role/prod-*"))
# The Deny statements above, as the role's policy holds them after the two Allows
DENY_SUBJECT = "Role#Policies.0.PolicyDocument.Statement.2"


class TestADenyOnSomeRole:
    """iam:PassRole is certain on every role only where no Deny takes it from any of them.

    Review P1, finding 1: with ``iam:PassRole`` allowed on ``*`` and denied on a role of
    the input, the role-level finding was definite and cited the update with the
    PassRole statement, while the path to the agent that runs as that role was
    conditional: only a role the input does not name was asked about.
    """

    @pytest.mark.parametrize("capability", CONTROL)
    def test_a_deny_on_a_role_of_the_input_leaves_the_role_level_finding_conditional(
        self, engine: HybridEngine, capability: str
    ) -> None:
        report = scan(
            engine, two_agents(allow(UPDATE, RUNTIMES), allow(PASS, "*"), DENY_PASS_OTHER)
        )
        finding = role_level(report)[capability]

        assert finding.metadata["certainty"] == CONDITIONAL
        # The grant, the PassRole statement beside it, and the Deny named as a reason
        assert [action for action, _ in cited(finding)] == [UPDATE, PASS, CAPACITY]
        assert open_points(finding) == [OPEN_POINT, DENY_SUBJECT]
        assert "A Deny statement takes iam:PassRole on" in finding.description

    def test_a_deny_on_a_role_of_the_input_matches_the_path_to_its_agent(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine, two_agents(allow(UPDATE, RUNTIMES), allow(PASS, "*"), DENY_PASS_OTHER)
        )

        path = path_hop(report)
        assert path.metadata["certainty"] == CONDITIONAL
        assert role_level(report)["control.tamper"].metadata["certainty"] == CONDITIONAL
        assert path.agent_path is not None
        assert [a.subject for hop in path.agent_path.hops for a in hop.assumptions] == [OPEN_POINT]

    def test_a_deny_on_the_role_that_asks_alone_still_counts(self, engine: HybridEngine) -> None:
        """The Deny is asked about each role: on Role it is not on OtherRole."""
        report = scan(
            engine,
            two_agents(
                allow(UPDATE, RUNTIMES), allow(PASS, "*"), deny(PASS, get_att("Role", "Arn"))
            ),
        )
        finding = role_level(report)["control.tamper"]

        assert finding.metadata["certainty"] == CONDITIONAL
        assert open_points(finding) == [OPEN_POINT, DENY_SUBJECT]
        # The path to Other, whose role the Deny does not name, stays definite
        assert path_hop(report).metadata["certainty"] == DEFINITE

    def test_a_deny_in_the_permissions_boundary_counts_as_well(self, engine: HybridEngine) -> None:
        data = two_agents(
            allow(UPDATE, RUNTIMES), allow(PASS, "*"), PermissionsBoundary=ref("Edge")
        )
        data["Resources"]["Edge"] = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [allow("*", "*"), DENY_PASS_OTHER],
                }
            },
        }
        finding = role_level(scan(engine, data))["control.tamper"]

        assert finding.metadata["certainty"] == CONDITIONAL
        assert open_points(finding) == [OPEN_POINT, "Role#PermissionsBoundary.Statement.1"]

    def test_a_deny_elsewhere_leaves_it_definite(self, engine: HybridEngine) -> None:
        """The control: a Deny of another action changes nothing."""
        report = scan(
            engine,
            two_agents(
                allow(UPDATE, RUNTIMES),
                allow(PASS, "*"),
                deny("iam:CreateRole", get_att("OtherRole", "Arn")),
            ),
        )
        finding = role_level(report)["control.tamper"]

        assert finding.metadata["certainty"] == DEFINITE
        assert "assumptions" not in finding.metadata


# -- One answer for a path and for a role -------------------------------------------------------


def path_hop(report: ThreatReport) -> Threat:
    (found,) = [
        threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.capability == "control.tamper"
        and (threat.agent_path.entry, threat.agent_path.target) == ("Agent", "Other")
    ]
    return found


class TestAPathAndARoleAgree:
    def test_the_fold_is_one_function(self) -> None:
        group = ActionGroup(
            (UPDATE, AC + "PutResourcePolicy"),
            with_pass_role=(UPDATE,),
            without_pass_role=PathAssumption(AssumptionKind.OPEN_QUESTION, "open", "text"),
        )
        statement = GrantEvidence(
            role="Role",
            policy="p",
            provenance=PolicyProvenance.RENDERED,
            statement_index=0,
            action=PASS,
            resource="*",
        )

        def passed(certainty: ReachCertainty) -> access_reach._Answer:
            return access_reach._Answer(
                PASS, certainty, GrantScope.UNSCOPED, statement, beside=True
            )

        fold = access_reach.second_permission
        assert fold(group, AC + "PutResourcePolicy", None) == access_reach.SecondPermission()
        assert not fold(group, AC + "PutResourcePolicy", passed(ReachCertainty.DEFINITE)).needed
        definite = fold(group, UPDATE, passed(ReachCertainty.DEFINITE))
        assert definite == access_reach.SecondPermission(beside=(passed(ReachCertainty.DEFINITE),))
        assert definite.needed
        conditional = fold(group, UPDATE, passed(ReachCertainty.CONDITIONAL))
        assert conditional is not None
        assert conditional.certainty is ReachCertainty.CONDITIONAL
        assert conditional.assumptions == (group.without_pass_role,)
        assert conditional.beside == (passed(ReachCertainty.CONDITIONAL),)
        for absent in (None, passed(ReachCertainty.UNKNOWN)):
            folded = fold(group, UPDATE, absent)
            assert folded == access_reach.SecondPermission(
                ReachCertainty.CONDITIONAL, (group.without_pass_role,)
            )
        # A group whose updates count only with the permission drops them without it
        strict = ActionGroup((UPDATE,), with_pass_role=(UPDATE,))
        assert fold(strict, UPDATE, passed(ReachCertainty.CONDITIONAL)) is None
        assert fold(strict, UPDATE, None) is None

    @pytest.mark.parametrize("case", ["on every role", "under a condition", "not at all"])
    def test_the_same_grant_gives_the_same_answer_on_the_path_and_the_role(
        self, engine: HybridEngine, case: str
    ) -> None:
        """Where the role the target runs as is answered as every role is."""
        passing, certainty = PASS_ROLE_CASES[case]
        report = scan(engine, two_agents(allow(UPDATE, RUNTIMES), *passing))
        finding = role_level(report)["control.tamper"]
        path = path_hop(report)
        (hop,) = path.agent_path.hops if path.agent_path is not None else pytest.fail("no path")

        assert path.metadata["certainty"] == finding.metadata["certainty"] == certainty
        assert [(e.action, e.resource) for e in hop.evidence] == cited(finding)
        assert [a.subject for a in hop.assumptions] == open_points(finding)
        assert [a.subject for e in hop.evidence for a in e.assumptions] == statement_points(finding)

    def test_a_deny_on_a_name_pattern_gives_the_same_answer_on_the_path_and_the_role(
        self, engine: HybridEngine
    ) -> None:
        """Whether the generated name of OtherRole begins with prod- cannot be told."""
        report = scan(
            engine, two_agents(allow(UPDATE, RUNTIMES), allow(PASS, "*"), DENY_PASS_PATTERN)
        )
        finding = role_level(report)["control.tamper"]
        path = path_hop(report)
        (hop,) = path.agent_path.hops if path.agent_path is not None else pytest.fail("no path")

        assert path.metadata["certainty"] == finding.metadata["certainty"] == CONDITIONAL
        assert [(e.action, e.resource) for e in hop.evidence] == cited(finding)
        assert [a.subject for a in hop.assumptions] == open_points(finding) == [OPEN_POINT]
        assert (
            [a.subject for e in hop.evidence for a in e.assumptions]
            == statement_points(finding)
            == [DENY_SUBJECT]
        )

    def test_a_name_pattern_differs_by_design(self, engine: HybridEngine) -> None:
        """A path knows the role its target runs as; a role-level finding does not."""
        named = allow(PASS, "arn:aws:iam::*:role/*BedrockAgentCore*")
        data = template(
            Role=role(allow(UPDATE, RUNTIMES), named, allow(CAPACITY, "*")),
            Agent=runtime("Role"),
            OtherRole=role(RoleName="OtherBedrockAgentCoreRole"),
            Other=runtime("OtherRole"),
        )
        report = scan(engine, data)

        assert path_hop(report).metadata["certainty"] == DEFINITE
        assert role_level(report)["control.tamper"].metadata["certainty"] == CONDITIONAL

"""Further actions the service reference lists for an operation (review P1, finding 3).

The vendored IAM service reference lists, for the API operation behind some actions
the catalog counts, further actions the catalog never named: ``UpdateGateway`` with
``CreateGateway``, the two gateway target operations with ``SynchronizeGatewayTargets``,
``UpdateAgentRuntime`` with ``PassCapacityProvider``, and others outside AgentCore. A
role that held only ``UpdateGatewayTarget`` on ``gateway/*`` got definite role-level
findings. Now every such action is accounted for (``capabilities.FURTHER_ACTIONS``): a
second permission, folded in as iam:PassRole is (``access_reach.second_permission``),
or an exception that names the fact which shows it to be needed by some requests only
and puts a sentence into the capability's caveats. ``check_catalog`` fails when the
reference lists one the table does not account for, so the next refresh of the
reference cannot bring the defect back.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    STACK,
    allow,
    get_att,
    role,
    runtime,
    scan,
    sub,
    template,
)
from tests.test_agentcore.test_access_policy_engine import (
    TF_GATEWAY,
    TF_HARNESS,
    TF_RUNTIME,
    plan_of,
    scan_plan,
)
from threatcode.agentcore import capabilities, facts, snapshots
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, Threat

AC = "bedrock-agentcore:"
UPDATE_TARGET = AC + "UpdateGatewayTarget"
SYNC = AC + "SynchronizeGatewayTargets"
WITHOUT_SYNC = "call-without-bedrock-agentcore-synchronizegatewaytargets"
GATEWAYS = sub(STACK + "gateway/*")


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


# -- The table and the reference ---------------------------------------------------------------


class TestTheTableAccountsForTheReference:
    def test_every_further_action_of_a_counted_action_is_accounted_for(self) -> None:
        assert capabilities.further_action_problems() == []
        assert capabilities.check_catalog() == []

    def test_a_further_action_the_next_reference_lists_is_caught(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listed = snapshots.iam_operation

        def refreshed(service: str, name: str) -> Any:
            found = listed(service, name)
            if (service, name) == ("secretsmanager", "GetSecretValue") and found is not None:
                return snapshots.IamOperation(
                    found.service,
                    found.name,
                    (
                        *found.authorized_actions,
                        snapshots.AuthorizedAction("secretsmanager", "NewlyListed"),
                    ),
                )
            return found

        monkeypatch.setattr(snapshots, "iam_operation", refreshed)

        for problems in (capabilities.further_action_problems(), capabilities.check_catalog()):
            assert any("secretsmanager:NewlyListed" in problem for problem in problems)

    def test_a_removed_entry_is_caught(self, monkeypatch: pytest.MonkeyPatch) -> None:
        kept = tuple(item for item in capabilities.FURTHER_ACTIONS if item.further != SYNC)
        monkeypatch.setattr(
            capabilities,
            "_FURTHER_OF",
            {
                action.lower(): tuple(item for item in kept if item.action == action)
                for action in dict.fromkeys(item.action for item in kept)
            },
        )

        problems = capabilities.further_action_problems()
        assert any(SYNC in problem and UPDATE_TARGET in problem for problem in problems)

    def test_an_exception_rests_on_a_verified_fact_and_is_a_caveat_of_its_capabilities(
        self,
    ) -> None:
        registry = facts.load_facts()
        exceptions = [item for item in capabilities.FURTHER_ACTIONS if not item.second]
        assert exceptions
        for item in exceptions:
            assert registry.get(item.some_requests) is not None, item
            assert item.some_requests in item.caveat
            for capability in capabilities.capabilities_naming(item.action):
                assert item.caveat in capability.caveats, (capability.id, item.further)

    def test_the_reviewers_four_are_second_permissions(self) -> None:
        seconds = {
            (item.action, item.further) for item in capabilities.FURTHER_ACTIONS if item.second
        }
        assert {
            (AC + "UpdateGateway", AC + "CreateGateway"),
            (AC + "CreateGatewayTarget", SYNC),
            (UPDATE_TARGET, SYNC),
            (AC + "UpdateAgentRuntime", AC + "PassCapacityProvider"),
        } <= seconds


# -- Through the engine ------------------------------------------------------------------------


def gateway_stack(*statements: dict[str, Any]) -> dict[str, Any]:
    """An agent whose role holds ``statements``, and a gateway of another role."""
    return template(
        Role=role(*statements),
        Agent=runtime("Role"),
        GatewayRole=role(),
        Gateway={
            "Type": "AWS::BedrockAgentCore::Gateway",
            "Properties": {
                "Name": "tools-gateway",
                "AuthorizerType": "AWS_IAM",
                "ProtocolType": "MCP",
                "RoleArn": get_att("GatewayRole", "Arn"),
            },
        },
    )


def tampering(report: ThreatReport) -> dict[str, Threat]:
    """The control.tamper findings, by the role or by entry and target."""
    found: dict[str, Threat] = {}
    for threat in report.threats:
        if threat.metadata.get("capability") != "control.tamper":
            continue
        if threat.path is not None:
            found[f"{threat.path.entry}->{threat.path.target}"] = threat
        elif threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX):
            found[threat.resource_address] = threat
    return found


def open_points(threat: Threat) -> list[str]:
    if threat.path is not None:
        return [a.subject for hop in threat.path.hops for a in hop.assumptions]
    return [entry["subject"] for entry in threat.metadata.get("assumptions", [])]


def cited(threat: Threat) -> list[str]:
    if threat.path is not None:
        return [e.action for hop in threat.path.hops for e in hop.evidence]
    return [entry["action"] for entry in threat.metadata["evidence"]]


class TestAGatewayTargetUpdate:
    def test_alone_it_is_conditional_on_the_path_and_the_role_alike(
        self, engine: HybridEngine
    ) -> None:
        found = tampering(scan(engine, gateway_stack(allow(UPDATE_TARGET, GATEWAYS))))

        for key in ("Agent->Gateway", "Role"):
            assert found[key].metadata["certainty"] == "conditional", key
            assert open_points(found[key]) == [WITHOUT_SYNC], key
            assert cited(found[key]) == [UPDATE_TARGET]
        assert "accepted without bedrock-agentcore:SynchronizeGatewayTargets" in (
            found["Role"].description
        )

    def test_with_the_further_action_it_is_definite_and_cites_both(
        self, engine: HybridEngine
    ) -> None:
        found = tampering(scan(engine, gateway_stack(allow([UPDATE_TARGET, SYNC], GATEWAYS))))

        for key in ("Agent->Gateway", "Role"):
            assert found[key].metadata["certainty"] == "definite", key
            assert open_points(found[key]) == []
            assert cited(found[key]) == [UPDATE_TARGET, SYNC]

    def test_the_further_action_on_some_gateways_only_is_cited_and_conditional(
        self, engine: HybridEngine
    ) -> None:
        """On a role-level finding the further action has to hold on every gateway."""
        data = gateway_stack(
            allow(UPDATE_TARGET, GATEWAYS),
            allow(SYNC, sub("${Gateway.GatewayArn}")),
        )
        found = tampering(scan(engine, data))

        assert found["Agent->Gateway"].metadata["certainty"] == "definite"
        assert found["Role"].metadata["certainty"] == "conditional"
        assert open_points(found["Role"]) == [WITHOUT_SYNC]

    @pytest.mark.parametrize("granted", [False, True])
    def test_in_a_plan_the_further_action_is_asked_as_well(
        self, engine: HybridEngine, granted: bool
    ) -> None:
        """Nothing in a plan that creates the role is certain, so the point stays named.

        Where the role holds the further action it is cited beside the grant, with
        what it rests on; where it does not, nothing is cited for it.
        """
        actions = (UPDATE_TARGET, SYNC) if granted else (UPDATE_TARGET,)
        found = tampering(scan_plan(engine, plan_of("AWS_IAM", actions=actions)))

        for entry in (TF_RUNTIME, TF_HARNESS):
            threat = found[f"{entry}->{TF_GATEWAY}"]
            assert threat.metadata["certainty"] == "conditional"
            assert WITHOUT_SYNC in open_points(threat), entry
            assert (SYNC in cited(threat)) is granted


ASSUME = "sts:AssumeRole"
FURTHER_OF_ASSUME = [item.further for item in capabilities.second_permissions(ASSUME)]


def assuming(*trusted: str) -> dict[str, Any]:
    """An agent whose role may do anything in STS, and a role that trusts it for ``trusted``.

    The role reads a secret the agent's own role cannot, so the path to it goes through
    the role.
    """
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": get_att("Role", "Arn")},
                "Action": list(trusted),
            }
        ],
    }
    admin: dict[str, Any] = {
        "AssumeRolePolicyDocument": trust,
        "Policies": [
            {
                "PolicyName": "vault",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        allow("secretsmanager:GetSecretValue", {"Ref": "Vault"}),
                    ],
                },
            }
        ],
    }
    return template(
        Role=role(allow("sts:*", "*")),
        Agent=runtime("Role"),
        Admin={"Type": "AWS::IAM::Role", "Properties": admin},
        Vault={"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": "vault"}},
    )


def assumed(report: ThreatReport) -> Any:
    """The hop into Admin on the agent's path to the vault through it."""
    (found,) = [
        hop
        for threat in report.threats
        if threat.path is not None and threat.path.target == "Vault"
        for hop in threat.path.hops
        if hop.capability == "sts.assume" and hop.destination == "Admin"
    ]
    return found


def hop_points(hop: Any) -> list[str]:
    return [assumption.subject for assumption in hop.assumptions]


class TestTheFurtherActionsOfAssumeRole:
    def test_a_trust_policy_that_allows_only_assume_role_leaves_the_session_tags_open(
        self, engine: HybridEngine
    ) -> None:
        """The further actions are asked of the trust policy, as sts:AssumeRole is."""
        hop = assumed(scan(engine, assuming(ASSUME)))

        assert hop.certainty.value == "conditional"
        assert "call-without-sts-tagsession" in hop_points(hop)

    def test_a_trust_policy_that_allows_them_all_is_definite(self, engine: HybridEngine) -> None:
        hop = assumed(scan(engine, assuming(ASSUME, *FURTHER_OF_ASSUME)))

        assert hop.certainty.value == "definite"
        assert hop_points(hop) == []

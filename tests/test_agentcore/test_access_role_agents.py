"""Who acts with a role, as a role-level finding says it.

A role-level finding names every entry that can act with its role. Readers of the corpus
took "It is the role of A, B" to mean that A and B run as the role, which is false for
an entry that gains the role through a hop (a command it runs in another runtime). The
description therefore names the entries that run as the role apart from those that act
as it through a hop, with the hop's capability and the resource it goes through, and
the metadata gains a key for the latter (``access.METADATA_AGENTS_THROUGH_A_HOP``).
``metadata.agents`` keeps its meaning: every entry that acts with the role.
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
from threatcode.agentcore import access
from threatcode.agentcore.access import ActsThrough, ThroughHop, UnscopedGrant
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport
from threatcode.models.threat import (
    UNSCOPED_GRANT_RULE_PREFIX,
    GrantEvidence,
    PolicyProvenance,
    ReachCertainty,
    Threat,
)

READ_SECRETS = allow("secretsmanager:GetSecretValue", "*")
EXEC = allow("bedrock-agentcore:InvokeAgentRuntimeCommand", sub(STACK + "runtime/*"))
INTERPRET = allow(
    [
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:InvokeCodeInterpreter",
    ],
    sub(STACK + "code-interpreter-custom/*"),
)


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def interpreter(role_name: str) -> dict[str, Any]:
    return {
        "Type": "AWS::BedrockAgentCore::CodeInterpreterCustom",
        "Properties": {
            "Name": "sandbox",
            "ExecutionRoleArn": get_att(role_name, "Arn"),
            "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
        },
    }


def secrets_finding(report: ThreatReport, role_address: str) -> Threat:
    (found,) = [
        threat
        for threat in report.threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
        and threat.resource_address == role_address
        and threat.metadata["capability"] == "secrets.read"
    ]
    return found


class TestTheDescriptionSaysWhoRunsAsTheRole:
    def test_one_agent_that_runs_as_the_role(self, engine: HybridEngine) -> None:
        report = scan(engine, template(Role=role(READ_SECRETS), Agent=runtime("Role")))
        finding = secrets_finding(report, "Role")

        assert "Agent runs as this role, so an attacker who controls it can use" in (
            finding.description
        )
        assert finding.metadata[access.METADATA_AGENTS] == ["Agent"]
        assert access.METADATA_AGENTS_THROUGH_A_HOP not in finding.metadata
        assert "It is the role of" not in finding.description

    def test_two_agents_that_run_as_the_role(self, engine: HybridEngine) -> None:
        data = template(Role=role(READ_SECRETS), One=runtime("Role"), Two=runtime("Role"))
        finding = secrets_finding(scan(engine, data), "Role")

        assert "One, Two run as this role, so an attacker who controls one of them" in (
            finding.description
        )
        assert access.METADATA_AGENTS_THROUGH_A_HOP not in finding.metadata

    def test_an_agent_that_acts_as_the_role_through_a_command_in_another_runtime(
        self, engine: HybridEngine
    ) -> None:
        data = template(
            TargetRole=role(READ_SECRETS),
            Target=runtime("TargetRole"),
            CallerRole=role(EXEC),
            Caller=runtime("CallerRole"),
        )
        finding = secrets_finding(scan(engine, data), "TargetRole")

        assert (
            "Target runs as this role; Caller can act as it through runtime.exec on Target, "
            "so an attacker who controls one of them can use"
        ) in finding.description
        # agents keeps its meaning: every entry that acts with the role
        assert finding.metadata[access.METADATA_AGENTS] == ["Caller", "Target"]
        assert finding.metadata[access.METADATA_AGENTS_THROUGH_A_HOP] == [
            {"agent": "Caller", "hops": [{"capability": "runtime.exec", "on": "Target"}]}
        ]

    def test_a_role_no_agent_runs_as(self, engine: HybridEngine) -> None:
        data = template(
            SandboxRole=role(READ_SECRETS),
            Sandbox=interpreter("SandboxRole"),
            AgentRole=role(INTERPRET),
            Agent=runtime("AgentRole"),
        )
        finding = secrets_finding(scan(engine, data), "SandboxRole")

        assert (
            "No agent runs as this role; Agent can act as it through interpreter.invoke "
            "on Sandbox, so an attacker who controls it can use"
        ) in finding.description
        assert finding.metadata[access.METADATA_AGENTS] == ["Agent"]
        assert finding.metadata[access.METADATA_AGENTS_THROUGH_A_HOP] == [
            {"agent": "Agent", "hops": [{"capability": "interpreter.invoke", "on": "Sandbox"}]}
        ]


class TestTheGrantSaysWhoActsThroughAHop:
    EVIDENCE = (
        GrantEvidence(
            role="Role",
            policy="p",
            provenance=PolicyProvenance.RENDERED,
            statement_index=0,
            action="secretsmanager:GetSecretValue",
            resource="*",
        ),
    )

    def grant(self, agents: tuple[str, ...], through: tuple[ActsThrough, ...]) -> UnscopedGrant:
        return UnscopedGrant(
            role="Role",
            capability="secrets.read",
            certainty=ReachCertainty.DEFINITE,
            evidence=self.EVIDENCE,
            agents=agents,
            through=through,
        )

    def test_the_entries_that_run_as_the_role_are_the_others(self) -> None:
        grant = self.grant(("A", "B"), (ActsThrough("B", (ThroughHop("runtime.exec", "A"),)),))

        assert grant.running_as == ("A",)
        assert grant.to_metadata()[access.METADATA_AGENTS] == ["A", "B"]

    def test_an_entry_through_a_hop_is_one_of_the_agents(self) -> None:
        with pytest.raises(ValueError, match="one of agents"):
            self.grant(("A",), (ActsThrough("B", (ThroughHop("runtime.exec", "A"),)),))

    def test_an_entry_acts_through_one_hop(self) -> None:
        with pytest.raises(ValueError, match="through one hop"):
            self.grant(
                ("A", "B"),
                (
                    ActsThrough("B", (ThroughHop("runtime.exec", "A"),)),
                    ActsThrough("B", (ThroughHop("sts.assume", by="R"),)),
                ),
            )

    def test_no_key_without_an_entry_through_a_hop(self) -> None:
        assert access.METADATA_AGENTS_THROUGH_A_HOP not in self.grant(("A",), ()).to_metadata()


# -- Every hop of a chain, in order (review P1, finding 5) --------------------------------------

ASSUMES_ADMIN = allow("sts:AssumeRole", get_att("AdminRole", "Arn"))
SESSION = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "sts:SetContext"]


def admin(trusted: str) -> dict[str, Any]:
    """A role that reads every secret and trusts the role ``trusted``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": get_att(trusted, "Arn")}, "Action": SESSION}
        ],
    }
    found = role(READ_SECRETS)
    found["Properties"]["AssumeRolePolicyDocument"] = trust
    return found


class TestTheDescriptionGivesTheWholeChain:
    def test_an_assumed_role_is_named_by_the_role_that_assumes_it(
        self, engine: HybridEngine
    ) -> None:
        data = template(
            AdminRole=admin("AgentRole"), AgentRole=role(ASSUMES_ADMIN), Agent=runtime("AgentRole")
        )
        finding = secrets_finding(scan(engine, data), "AdminRole")

        assert (
            "No agent runs as this role; Agent can act as it through sts.assume by "
            "AgentRole, so an attacker"
        ) in finding.description
        assert finding.metadata[access.METADATA_AGENTS_THROUGH_A_HOP] == [
            {"agent": "Agent", "hops": [{"capability": "sts.assume", "by": "AgentRole"}]}
        ]

    def test_a_chain_of_two_hops_gives_both_in_order(self, engine: HybridEngine) -> None:
        """The reviewer's chain: an agent, a code interpreter, then sts:AssumeRole."""
        data = template(
            AdminRole=admin("SandboxRole"),
            SandboxRole=role(ASSUMES_ADMIN),
            Sandbox=interpreter("SandboxRole"),
            AgentRole=role(INTERPRET),
            Agent=runtime("AgentRole"),
        )
        finding = secrets_finding(scan(engine, data), "AdminRole")

        assert (
            "No agent runs as this role; Agent can act as it through interpreter.invoke on "
            "Sandbox, then sts.assume by SandboxRole, so an attacker"
        ) in finding.description
        assert finding.metadata[access.METADATA_AGENTS_THROUGH_A_HOP] == [
            {
                "agent": "Agent",
                "hops": [
                    {"capability": "interpreter.invoke", "on": "Sandbox"},
                    {"capability": "sts.assume", "by": "SandboxRole"},
                ],
            }
        ]
        assert finding.metadata[access.METADATA_AGENTS] == ["Agent"]

    def test_a_hop_uses_a_resource_or_a_role_and_a_chain_has_one(self) -> None:
        with pytest.raises(ValueError, match="one of the two"):
            ThroughHop("sts.assume", on="A", by="R")
        with pytest.raises(ValueError, match="one of the two"):
            ThroughHop("sts.assume")
        with pytest.raises(ValueError, match="at least one hop"):
            ActsThrough("A", ())

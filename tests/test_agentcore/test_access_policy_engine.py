"""A call through a gateway also passes the gateway's policy engine, which is not evaluated.

ThreatCode does not evaluate Cedar. The labelling study found a definite
``AGENTCORE_PATH_GATEWAY_INVOKE`` on a gateway with no inbound auth whose policy engine
enforces its decisions and holds, beside a permit of everything, two ``forbid`` policies
under ``when`` clauses: nothing in the input shows that the call gets through. A
``gateway.invoke`` hop, from an anonymous gateway or through an IAM grant, is now
definite only when the gateway has no policy engine, the engine only logs, or the
engine and all its policies are in the input and every one is a readable permit of
everything (``access_adapters.policy_engine_assumption``). Otherwise it is conditional,
and the assumption names the engine and says that its policies are not evaluated.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    STACK,
    allow,
    get_att,
    paths,
    ref,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.threat import AssumptionKind, Threat

PERMIT_ALL = "permit(principal, action, resource);"
FORBID_WHEN = 'forbid(principal, action, resource) when { context.input.text like "*drop*" };'
FORBID_NARROW = 'forbid(principal, action == AgentCore::Action::"tools___delete", resource);'
OUTSIDE = "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/shared_engine-0123456789"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def gateway(authorizer: str, configuration: dict[str, Any] | None) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "Name": "tools-gateway",
        "AuthorizerType": authorizer,
        "ProtocolType": "MCP",
        "RoleArn": get_att("GatewayRole", "Arn"),
    }
    if configuration is not None:
        properties["PolicyEngineConfiguration"] = configuration
    return {"Type": "AWS::BedrockAgentCore::Gateway", "Properties": properties}


def policy(name: str, statement: str) -> dict[str, Any]:
    return {
        "Type": "AWS::BedrockAgentCore::Policy",
        "Properties": {
            "Name": name,
            "PolicyEngineId": get_att("Engine", "PolicyEngineId"),
            "Definition": {"Cedar": {"Statement": statement}},
        },
    }


def stack(
    authorizer: str, configuration: dict[str, Any] | None, *statements: str
) -> dict[str, Any]:
    """A gateway with one MCP target, an agent that may invoke it, and the engine given."""
    resources: dict[str, Any] = {
        "GatewayRole": role(),
        "Gateway": gateway(authorizer, configuration),
        "Tools": {
            "Type": "AWS::BedrockAgentCore::GatewayTarget",
            "Properties": {
                "Name": "tools",
                "GatewayIdentifier": ref("Gateway"),
                "CredentialProviderConfigurations": [
                    {"CredentialProviderType": "GATEWAY_IAM_ROLE"}
                ],
                "TargetConfiguration": {
                    "Mcp": {"McpServer": {"Endpoint": "https://mcp.example.com/mcp"}}
                },
            },
        },
        "Role": role(allow("bedrock-agentcore:InvokeGateway", sub(STACK + "gateway/*"))),
        "Agent": runtime("Role"),
    }
    if configuration is not None and "Ref" in str(configuration.get("Arn")):
        resources["Engine"] = {
            "Type": "AWS::BedrockAgentCore::PolicyEngine",
            "Properties": {"Name": "tools_engine"},
        }
        for index, statement in enumerate(statements):
            resources[f"Policy{index}"] = policy(f"policy_{index}", statement)
    return template(**resources)


def enforcing(mode: str = "ENFORCE") -> dict[str, Any]:
    return {"Arn": ref("Engine"), "Mode": mode}


def invokes(engine: HybridEngine, data: dict[str, Any]) -> dict[tuple[str, str], Threat]:
    report = scan(engine, data)
    found = {}
    for threat in report.threats:
        if threat.path is not None and threat.path.capability == "gateway.invoke":
            found[(threat.path.entry, threat.path.target)] = threat
    assert {key for key in found} == {
        (entry, target)
        for entry, target, capability, _, _ in paths(report)
        if capability == "gateway.invoke"
    }
    return found


def engine_points(threat: Threat) -> list[tuple[str, str]]:
    assert threat.path is not None
    return [
        (assumption.kind.value, assumption.subject)
        for hop in threat.path.hops
        for assumption in hop.assumptions
        if assumption.kind is AssumptionKind.LIMITED_BY and "policy engine" in assumption.text
    ]


# The anonymous gateway forwards to its target; the IAM gateway is invoked by the agent
OPEN = ("Gateway", "Tools")
CALLED = ("Agent", "Gateway")

CASES: dict[str, tuple[dict[str, Any] | None, tuple[str, ...], str, str]] = {
    "no engine": (None, (), "definite", ""),
    "log only": (enforcing("LOG_ONLY"), (FORBID_NARROW,), "definite", ""),
    "one permit of everything": (enforcing(), (PERMIT_ALL,), "definite", ""),
    "a permit and a forbid under a clause": (
        enforcing(),
        (PERMIT_ALL, FORBID_WHEN),
        "conditional",
        "Engine",
    ),
    "a narrow forbid without a clause": (
        enforcing(),
        (PERMIT_ALL, FORBID_NARROW),
        "conditional",
        "Engine",
    ),
    "no policy in the input": (enforcing(), (), "conditional", "Engine"),
    "an engine outside the input": (
        {"Arn": OUTSIDE, "Mode": "ENFORCE"},
        (),
        "conditional",
        OUTSIDE,
    ),
}


class TestTheCallThroughTheEngine:
    @pytest.mark.parametrize("case", sorted(CASES))
    def test_an_anonymous_gateway_forwards_as_surely_as_its_engine_shows(
        self, engine: HybridEngine, case: str
    ) -> None:
        configuration, statements, certainty, subject = CASES[case]
        found = invokes(engine, stack("NONE", configuration, *statements))

        threat = found[OPEN]
        assert threat.path is not None
        assert threat.path.certainty.value == certainty
        assert engine_points(threat) == ([("limited_by", subject)] if subject else [])

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_an_iam_grant_on_the_gateway_is_as_sure_as_its_engine_shows(
        self, engine: HybridEngine, case: str
    ) -> None:
        configuration, statements, certainty, subject = CASES[case]
        found = invokes(engine, stack("AWS_IAM", configuration, *statements))

        threat = found[CALLED]
        assert threat.path is not None
        assert threat.path.certainty.value == certainty
        assert engine_points(threat) == ([("limited_by", subject)] if subject else [])

    def test_the_assumption_says_that_the_policies_are_not_evaluated(
        self, engine: HybridEngine
    ) -> None:
        found = invokes(engine, stack("NONE", enforcing(), PERMIT_ALL, FORBID_WHEN))

        assert "Cedar policies are not evaluated" in found[OPEN].description

    def test_an_engine_outside_the_input_is_named_by_its_arn(self, engine: HybridEngine) -> None:
        found = invokes(engine, stack("NONE", {"Arn": OUTSIDE, "Mode": "ENFORCE"}))

        assert f"The policy engine {OUTSIDE} of Gateway" in found[OPEN].description
        assert "Cedar policies are not evaluated" in found[OPEN].description

    def test_a_policy_whose_engine_is_not_known_may_be_in_the_engine(
        self, engine: HybridEngine
    ) -> None:
        data = stack("NONE", enforcing(), PERMIT_ALL)
        data["Parameters"] = {"EngineId": {"Type": "String"}}
        stray = policy("stray", FORBID_NARROW)
        stray["Properties"]["PolicyEngineId"] = ref("EngineId")
        data["Resources"]["Stray"] = stray

        threat = invokes(engine, data)[OPEN]

        assert threat.path is not None
        assert threat.path.certainty.value == "conditional"

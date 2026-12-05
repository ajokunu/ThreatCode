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

import json
from pathlib import Path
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
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AssumptionKind, Threat
from threatcode.parsers.terraform_plan import TerraformPlanParser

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
    report = scan_plan(engine, data) if "planned_values" in data else scan(engine, data)
    found = {}
    for threat in report.threats:
        if threat.agent_path is not None and threat.agent_path.capability == "gateway.invoke":
            found[(threat.agent_path.entry, threat.agent_path.target)] = threat
    assert {key for key in found} == {
        (entry, target)
        for entry, target, capability, _, _ in paths(report)
        if capability == "gateway.invoke"
    }
    return found


def engine_points(threat: Threat) -> list[tuple[str, str]]:
    assert threat.agent_path is not None
    return [
        (assumption.kind.value, assumption.subject)
        for hop in threat.agent_path.hops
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
        assert threat.agent_path is not None
        assert threat.agent_path.certainty.value == certainty
        assert engine_points(threat) == ([("limited_by", subject)] if subject else [])

    @pytest.mark.parametrize("case", sorted(CASES))
    def test_an_iam_grant_on_the_gateway_is_as_sure_as_its_engine_shows(
        self, engine: HybridEngine, case: str
    ) -> None:
        configuration, statements, certainty, subject = CASES[case]
        found = invokes(engine, stack("AWS_IAM", configuration, *statements))

        threat = found[CALLED]
        assert threat.agent_path is not None
        assert threat.agent_path.certainty.value == certainty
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

        assert threat.agent_path is not None
        assert threat.agent_path.certainty.value == "conditional"


# -- The policy's own enforcement mode (review P2, finding 1) ----------------------------------
#
# A policy of an engine has its own enforcement mode beside the engine's mode on the
# gateway. A permit of everything that is only logged permits nothing, so the call
# through an engine that enforces rests on its other policies; a mode the input does not
# settle may be that one. Only a permit of everything whose own mode is ``ACTIVE`` lets a
# hop through the engine be definite.

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
TF_GATEWAY = "aws_bedrockagentcore_gateway.tools"
TF_TARGET = "aws_bedrockagentcore_gateway_target.partner_tools"
TF_ENGINE = "aws_bedrockagentcore_policy_engine.tools"
TF_POLICY = "aws_bedrockagentcore_policy.allow_order_lookup"
TF_RUNTIME = "aws_bedrockagentcore_agent_runtime.coordinator"
TF_HARNESS = "aws_bedrockagentcore_harness.research"


def scan_plan(engine: HybridEngine, plan: dict[str, Any]) -> ThreatReport:
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    return engine.analyze(graph, input_file="plan.json")


def with_harness(data: dict[str, Any]) -> dict[str, Any]:
    """The stack with a harness beside the runtime, running as a role with the same grant."""
    data["Resources"]["HarnessRole"] = role(
        allow("bedrock-agentcore:InvokeGateway", sub(STACK + "gateway/*"))
    )
    data["Resources"]["Harness"] = {
        "Type": "AWS::BedrockAgentCore::Harness",
        "Properties": {
            "HarnessName": "research_harness",
            "ExecutionRoleArn": get_att("HarnessRole", "Arn"),
            "Model": {"BedrockModelConfig": {"ModelId": "anthropic.claude-sonnet-4-20250514"}},
        },
    }
    return data


def policy_mode(authorizer: str, mode: object) -> dict[str, Any]:
    """A permit of everything in an engine that enforces, its own mode given (None: unset)."""
    data = with_harness(stack(authorizer, enforcing(), PERMIT_ALL))
    if mode is not None:
        data["Resources"]["Policy0"]["Properties"]["EnforcementMode"] = mode
    if isinstance(mode, dict):
        data["Parameters"] = {"Mode": {"Type": "String", "AllowedValues": ["ACTIVE", "LOG_ONLY"]}}
    return data


def _resources(plan: dict[str, Any], part: str) -> list[dict[str, Any]]:
    if part == "resource_changes":
        found: list[dict[str, Any]] = plan[part]
        return found
    if part == "prior_state":
        found = plan[part]["values"]["root_module"]["resources"]
        return found
    found = plan[part]["root_module"]["resources"]
    return found


def _at(plan: dict[str, Any], part: str, address: str) -> dict[str, Any]:
    (found,) = [r for r in _resources(plan, part) if r["address"] == address]
    return found


def plan_of(
    authorizer: str,
    gateway_mode: str = "ENFORCE",
    actions: tuple[str, ...] = ("bedrock-agentcore:InvokeGateway",),
) -> dict[str, Any]:
    """The plan of ``hardened_gateway`` and ``harness`` together, edited as a plan would read.

    The gateway takes ``authorizer`` and its engine is in ``gateway_mode``; the engine's
    one policy is a permit of everything, known at plan time; the runtime and the
    harness of ``harness`` both run as roles that may perform ``actions`` on everything,
    by default invoke every gateway.
    Terraform's ``aws_bedrockagentcore_policy`` has no enforcement mode argument, so
    the policy's own mode is never known in a plan.
    """
    plan: dict[str, Any] = json.loads(
        (FIXTURES / "hardened_gateway" / "plan.json").read_text(encoding="utf-8")
    )
    agents: dict[str, Any] = json.loads(
        (FIXTURES / "harness" / "plan.json").read_text(encoding="utf-8")
    )
    for values in (
        _at(plan, "planned_values", TF_GATEWAY)["values"],
        _at(plan, "resource_changes", TF_GATEWAY)["change"]["after"],
    ):
        values["authorizer_type"] = authorizer
        values["authorizer_configuration"] = []
        values["policy_engine_configuration"][0]["mode"] = gateway_mode
    expressions = _at(plan, "configuration", TF_GATEWAY)["expressions"]
    expressions["authorizer_type"] = {"constant_value": authorizer}
    expressions.pop("authorizer_configuration")
    expressions["policy_engine_configuration"][0]["mode"] = {"constant_value": gateway_mode}
    _at(plan, "planned_values", TF_POLICY)["values"]["definition"][0]["cedar"][0]["statement"] = (
        PERMIT_ALL
    )
    change = _at(plan, "resource_changes", TF_POLICY)["change"]
    change["after"]["definition"][0]["cedar"][0]["statement"] = PERMIT_ALL
    change["after_unknown"]["definition"] = [{"cedar": [{}]}]
    _at(plan, "configuration", TF_POLICY)["expressions"]["definition"] = [
        {"cedar": [{"statement": {"constant_value": PERMIT_ALL}}]}
    ]
    statement = {
        "actions": list(actions),
        "condition": [],
        "effect": None,
        "not_actions": None,
        "not_principals": [],
        "not_resources": None,
        "principals": [],
        "resources": ["*"],
        "sid": "InvokeGateways",
    }
    known = {
        "actions": [False for _ in actions],
        "condition": [],
        "not_principals": [],
        "principals": [],
        "resources": [False],
    }
    for name in ("coordinator", "research_harness"):
        document = f"data.aws_iam_policy_document.{name}"
        _at(agents, "planned_values", document)["values"]["statement"] = [statement]
        change = _at(agents, "resource_changes", document)["change"]
        change["after"]["statement"] = [statement]
        change["after_unknown"]["statement"] = [known]
        change["after_sensitive"]["statement"] = [known]
        _at(agents, "configuration", document)["expressions"]["statement"] = [
            {
                "actions": {"constant_value": statement["actions"]},
                "resources": {"constant_value": ["*"]},
                "sid": {"constant_value": "InvokeGateways"},
            }
        ]
    for part in ("planned_values", "resource_changes", "configuration", "prior_state"):
        have = {r["address"] for r in _resources(plan, part)}
        _resources(plan, part).extend(
            r for r in _resources(agents, part) if r["address"] not in have
        )
    plan["relevant_attributes"] = [*plan["relevant_attributes"], *agents["relevant_attributes"]]
    return plan


# (the policy's own mode, the certainty of the hop, whether the engine is named)
MODES: dict[str, tuple[object, str, bool]] = {
    "active": ("ACTIVE", "definite", False),
    "not set, which is active": (None, "definite", False),
    "only logged": ("LOG_ONLY", "conditional", True),
    "from a parameter": (ref("Mode"), "conditional", True),
}
# The hop through the gateway: the anonymous gateway forwards, the agents invoke it
HOPS = {"NONE": [OPEN], "AWS_IAM": [CALLED, ("Harness", "Gateway")]}


class TestThePolicysOwnMode:
    @pytest.mark.parametrize("authorizer", sorted(HOPS))
    @pytest.mark.parametrize("case", sorted(MODES))
    def test_a_permit_of_everything_counts_only_when_it_is_enforced(
        self, engine: HybridEngine, case: str, authorizer: str
    ) -> None:
        mode, certainty, named = MODES[case]
        found = invokes(engine, policy_mode(authorizer, mode))

        for hop in HOPS[authorizer]:
            threat = found[hop]
            assert threat.agent_path is not None
            assert threat.agent_path.certainty.value == certainty, (case, hop)
            assert engine_points(threat) == ([("limited_by", "Engine")] if named else [])

    def test_a_logged_permit_beside_an_active_one_still_leaves_the_hop_conditional(
        self, engine: HybridEngine
    ) -> None:
        """Every policy of the engine must be an enforced permit of everything."""
        data = stack("NONE", enforcing(), PERMIT_ALL, PERMIT_ALL)
        data["Resources"]["Policy1"]["Properties"]["EnforcementMode"] = "LOG_ONLY"

        threat = invokes(engine, data)[OPEN]

        assert threat.agent_path is not None
        assert threat.agent_path.certainty.value == "conditional"
        assert engine_points(threat) == [("limited_by", "Engine")]

    def test_a_permit_whose_engine_is_not_known_proves_nothing_of_an_empty_engine(
        self, engine: HybridEngine
    ) -> None:
        """The engine of the input holds no policy; a stray enforced permit may be elsewhere."""
        data = stack("NONE", enforcing())
        data["Resources"]["Engine"] = {
            "Type": "AWS::BedrockAgentCore::PolicyEngine",
            "Properties": {"Name": "tools_engine"},
        }
        data["Parameters"] = {"EngineId": {"Type": "String"}}
        stray = policy("stray", PERMIT_ALL)
        stray["Properties"]["PolicyEngineId"] = ref("EngineId")
        stray["Properties"]["EnforcementMode"] = "ACTIVE"
        data["Resources"]["Stray"] = stray

        threat = invokes(engine, data)[OPEN]

        assert threat.agent_path is not None
        assert threat.agent_path.certainty.value == "conditional"
        assert engine_points(threat) == [("limited_by", "Engine")]


class TestThePolicysModeInAPlan:
    """A plan never states a policy's own mode, so the engine is always an assumption."""

    @pytest.mark.parametrize(
        ("authorizer", "hops"),
        [
            ("NONE", [(TF_GATEWAY, TF_TARGET)]),
            ("AWS_IAM", [(TF_RUNTIME, TF_GATEWAY), (TF_HARNESS, TF_GATEWAY)]),
        ],
    )
    def test_a_permit_of_everything_whose_mode_is_unknown_names_the_engine(
        self, engine: HybridEngine, authorizer: str, hops: list[tuple[str, str]]
    ) -> None:
        found = invokes(engine, plan_of(authorizer))

        for hop in hops:
            threat = found[hop]
            assert threat.agent_path is not None
            assert threat.agent_path.certainty.value == "conditional"
            assert engine_points(threat) == [("limited_by", TF_ENGINE)], hop

    def test_the_control_an_engine_that_only_logs_names_no_engine(
        self, engine: HybridEngine
    ) -> None:
        """The plan is read: with the gateway's engine only logging, nothing is assumed of it."""
        found = invokes(engine, plan_of("AWS_IAM", gateway_mode="LOG_ONLY"))

        for hop in [(TF_RUNTIME, TF_GATEWAY), (TF_HARNESS, TF_GATEWAY)]:
            assert engine_points(found[hop]) == []

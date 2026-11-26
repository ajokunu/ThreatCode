"""A zone that rests on a fact is given only on a definite value of that fact.

The zone of an AgentCore gateway rests on whether it authenticates its callers, and that
of a gateway target on whether it is a remote MCP server (``ir.nodes.infer_trust_zone``).
Where that value is not known (a plan computes it, a template takes it from a parameter,
a snapshot did not collect it) the node is in its zone by kind or in the internet zone,
and the graph claims a trust-boundary crossing only where both would make it
(``ir.nodes.trust_zone_alternatives``, ``InfraGraph._mark_trust_boundary_crossings``).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import TrustZone, infer_trust_zone, trust_zone_alternatives
from threatcode.parsers import detect_and_parse

FIXTURES = Path(__file__).parent.parent / "fixtures" / "agentcore"

GATEWAY = "aws_bedrockagentcore_gateway.tools"
TARGET = "aws_bedrockagentcore_gateway_target.partner_tools"
ROLE = "aws_iam_role.gateway"


def _load(case: str, form: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / case / form).read_text(encoding="utf-8"))
    return data


def _graph(tmp_path: Path, data: dict[str, Any], name: str) -> InfraGraph:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return InfraGraph.from_parsed(detect_and_parse(path))


def _computed(plan: dict[str, Any], kind: str, attribute: str) -> dict[str, Any]:
    """``plan`` with ``attribute`` of every resource of ``kind`` known only after apply."""
    plan = copy.deepcopy(plan)
    for change in plan["resource_changes"]:
        if change["type"] == kind:
            change["change"]["after"].pop(attribute, None)
            change["change"]["after_unknown"][attribute] = True
    return plan


def _crossing(graph: InfraGraph, source: str, target: str) -> bool:
    return any(
        edge.source == source and edge.target == target
        for edge in graph.get_boundary_crossing_edges()
    )


def _boundary_threats(graph: InfraGraph) -> list[tuple[str, str, str]]:
    report = HybridEngine().analyze(graph, input_file="input")
    return sorted(
        (threat.resource_address, threat.title, threat.severity)
        for threat in report.threats
        if not threat.rule_id
    )


def test_a_gateway_whose_authorizer_type_a_plan_computes_claims_no_crossing_to_an_internet_target(
    tmp_path: Path,
) -> None:
    plan = _computed(
        _load("anonymous_gateway", "plan.json"), "aws_bedrockagentcore_gateway", "authorizer_type"
    )
    graph = _graph(tmp_path, plan, "plan.json")
    gateway, target = graph.nodes[GATEWAY], graph.nodes[TARGET]
    assert gateway.properties["_tc"]["inbound_auth"] == "unknown"
    # Not placed in the internet zone on that ground, and not certainly outside it
    assert gateway.trust_zone is TrustZone.DMZ
    assert gateway.zone_alternatives == frozenset({TrustZone.INTERNET})
    assert target.possible_zones == frozenset({TrustZone.INTERNET})
    # The target and the gateway may be in the same zone: no crossing is claimed
    assert not _crossing(graph, TARGET, GATEWAY)
    # The gateway and its role are in different zones whichever zone the gateway is in
    assert _crossing(graph, GATEWAY, ROLE)
    assert _boundary_threats(graph) == [
        (GATEWAY, "Trust boundary crossing: dmz -> management", "medium")
    ]


def test_a_target_whose_configuration_a_plan_computes_is_not_treated_as_a_remote_server(
    tmp_path: Path,
) -> None:
    plan = _computed(
        _load("anonymous_gateway", "plan.json"),
        "aws_bedrockagentcore_gateway_target",
        "target_configuration",
    )
    graph = _graph(tmp_path, plan, "plan.json")
    target = graph.nodes[TARGET]
    assert target.properties["_tc"]["target_kind"] == "unknown"
    assert target.trust_zone is TrustZone.PRIVATE
    assert target.zone_alternatives == frozenset({TrustZone.INTERNET})
    # The gateway authenticates nobody for certain: it is in the internet zone, and the
    # target may be too
    assert graph.nodes[GATEWAY].possible_zones == frozenset({TrustZone.INTERNET})
    assert not _crossing(graph, TARGET, GATEWAY)


def test_a_gateway_whose_authorizer_type_is_a_template_parameter_has_an_uncertain_zone(
    tmp_path: Path,
) -> None:
    template = _load("anonymous_gateway", "template.json")
    template.setdefault("Parameters", {})["AuthorizerType"] = {
        "Type": "String",
        "AllowedValues": ["NONE", "AWS_IAM", "CUSTOM_JWT"],
    }
    gateways = [
        name
        for name, resource in template["Resources"].items()
        if resource["Type"] == "AWS::BedrockAgentCore::Gateway"
    ]
    assert len(gateways) == 1
    template["Resources"][gateways[0]]["Properties"]["AuthorizerType"] = {"Ref": "AuthorizerType"}
    graph = _graph(tmp_path, template, "template.json")
    gateway = graph.nodes[gateways[0]]
    assert gateway.properties["_tc"]["inbound_auth"] == "unknown"
    assert gateway.trust_zone is TrustZone.DMZ
    assert gateway.zone_alternatives == frozenset({TrustZone.INTERNET})


def test_a_definite_value_places_the_node_as_before(tmp_path: Path) -> None:
    anonymous = _graph(tmp_path, _load("anonymous_gateway", "plan.json"), "anonymous.json")
    # A gateway with a definite NONE is in the internet zone, with no alternative
    assert anonymous.nodes[GATEWAY].trust_zone is TrustZone.INTERNET
    assert anonymous.nodes[GATEWAY].zone_alternatives == frozenset()
    assert anonymous.nodes[TARGET].trust_zone is TrustZone.INTERNET
    assert anonymous.nodes[TARGET].zone_alternatives == frozenset()
    assert _crossing(anonymous, GATEWAY, ROLE)
    assert not _crossing(anonymous, TARGET, GATEWAY)
    hardened = _graph(tmp_path, _load("hardened_gateway", "plan.json"), "hardened.json")
    # A gateway that authenticates its callers is in its zone by kind, for certain, and
    # the crossing from the remote server in front of it stays
    assert hardened.nodes[GATEWAY].trust_zone is TrustZone.DMZ
    assert hardened.nodes[GATEWAY].zone_alternatives == frozenset()
    assert _crossing(hardened, TARGET, GATEWAY)


def test_a_kind_whose_zone_rests_on_no_fact_has_no_alternative() -> None:
    for resource_type in (
        "aws_bedrockagentcore_agent_runtime",
        "aws_bedrockagentcore_memory",
        "aws_iam_role",
        "aws_s3_bucket",
    ):
        assert trust_zone_alternatives(resource_type, {}) == frozenset(), resource_type
    # A gateway or a target without the fact is in its zone by kind or in the internet
    for resource_type, zone in (
        ("aws_bedrockagentcore_gateway", TrustZone.DMZ),
        ("aws_bedrockagentcore_gateway_target", TrustZone.PRIVATE),
    ):
        assert infer_trust_zone(resource_type, {}) is zone
        assert trust_zone_alternatives(resource_type, {}) == frozenset({TrustZone.INTERNET})

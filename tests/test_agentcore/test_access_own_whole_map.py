"""An agent's whole map of environment variables known only after apply (ACCESS-17, W-1 of
review V6).

A Terraform plan that knows the map of an entry's environment variables only after apply
holds no value of a variable, and the map named nothing, so every resource the agent
reached was "not its own" at full confidence. ACCESS-16 left it so, because a map the
provider computes with no configuration is the provider's default. Review V6 found that
true of a harness (its provider plans an unset map as unknown) and not of a runtime (an
unset map is planned as null): a runtime map known only after apply was set by a person,
and the definite "not its own" was more than the input proves.

It is decided by what the input says, not by the type of the entry
(``access_adapters.environment_unstated``): a whole map known only after apply whose
configuration sets an expression (``UnknownReason.EXPRESSION_NOT_IN_PLAN``) is a value the
input does not state, and any variable of it could hold any value, so what the agent can do
to a resource it could name is conditional at most, under a ``not_own`` assumption, as for
a value of ACCESS-16 (O-1); one whose configuration sets nothing (``COMPUTED``) is the
provider's default and names nothing. A snapshot does not collect such a map: its scan says
so (``access.UnreadConfiguration``), never this. The plan a snapshot converts to marks the
map unknown with no configuration for it, so read as a plain plan it is the default.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_own_unmatched import assert_definite_not_own, rows
from tests.test_agentcore.test_access_region_rule import (
    HARNESS,
    RUNTIME,
    agent,
    analyze_plan,
    bucket,
    plan,
    table,
)
from threatcode.agentcore import access_adapters
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]

REPO = Path(__file__).resolve().parents[2]
SNAPSHOT = REPO / "tests" / "fixtures" / "agentcore_snapshot" / "shared_wildcard_role"
ENTRIES = {"runtime": RUNTIME, "harness": HARNESS}
BETA = "aws_s3_bucket.beta_two"
ORDERS = "aws_dynamodb_table.orders"
NOT_IN_PLAN = (
    "which is not known (known only after apply; the plan JSON records what the expression "
    "refers to, not its text)"
)


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def sentence(entry: str, target: str) -> str:
    return (
        f"A variable of the map of environment variables of {entry} could hold any value, as "
        f"the map is a value {NOT_IN_PLAN}, and {target} states a name that value could be, so "
        f"whether {target} is the agent's own cannot be told, and it is taken not to be."
    )


def set_by(entry: str, expression: Json) -> Json:
    """The configuration of an entry whose map of environment variables is ``expression``."""
    return {entry: {"environment_variables": expression}}


def whole_map(kind: str, configuration: Json | None, *targets: Json) -> Json:
    """A plan with an entry of ``kind`` whose map the plan knows only after apply."""
    return plan([*agent(None, True, kind), *targets], configuration)


def assert_conditional(report: ThreatReport, target: str, text: str, agent: str) -> None:
    for row in rows(report, target, agent):
        assert (row.own, row.certainty, row.own_undetermined) == (
            False,
            ReachCertainty.CONDITIONAL,
            text,
        )
    found = [
        threat
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.entry == agent
        and threat.agent_path.target == target
    ]
    assert found
    for threat in found:
        assert threat.agent_path.certainty is ReachCertainty.CONDITIONAL
        assert "may not be its own" in threat.title


@pytest.mark.parametrize("kind", sorted(ENTRIES))
def test_a_map_the_configuration_sets_could_hold_any_value(engine: HybridEngine, kind: str) -> None:
    entry = ENTRIES[kind]
    configuration = set_by(entry, {"references": ["var.environment"]})
    report = analyze_plan(
        engine, whole_map(kind, configuration, bucket("beta-two"), table("orders"))
    )
    for target in (BETA, ORDERS):
        assert_conditional(report, target, sentence(entry, target), entry)


@pytest.mark.parametrize("kind", sorted(ENTRIES))
def test_a_map_the_configuration_does_not_set_is_the_provider_s_default(
    engine: HybridEngine, kind: str
) -> None:
    """With no configuration, and with one that sets other arguments only."""
    entry = ENTRIES[kind]
    for configuration in (None, {entry: {"region": {"constant_value": "us-east-1"}}}):
        report = analyze_plan(engine, whole_map(kind, configuration, bucket("beta-two")))
        assert_definite_not_own(report, BETA, entry)


@pytest.mark.parametrize("kind", sorted(ENTRIES))
def test_what_the_expression_reads_settles_nothing_else(engine: HybridEngine, kind: str) -> None:
    """The bucket the map's expression reads is the agent's own by that reference; the map
    may hold other values as well, so another bucket is not known not to be its own."""
    entry = ENTRIES[kind]
    reads = {"references": ["aws_s3_bucket.alpha_one.bucket", "aws_s3_bucket.alpha_one"]}
    report = analyze_plan(
        engine,
        whole_map(kind, set_by(entry, reads), bucket("alpha-one"), bucket("beta-two")),
    )
    alpha = rows(report, "aws_s3_bucket.alpha_one", entry)
    assert {(row.own, row.own_undetermined) for row in alpha} == {(True, "")}
    assert_conditional(report, BETA, sentence(entry, BETA), entry)


def test_the_map_is_read_from_the_plan_by_its_reason() -> None:
    """What the two inputs are, as the plan parser reads them: one reason each."""
    for configuration, reason in (
        (
            set_by(RUNTIME, {"references": ["var.environment"]}),
            ir.UnknownReason.EXPRESSION_NOT_IN_PLAN,
        ),
        (None, ir.UnknownReason.COMPUTED),
    ):
        graph = InfraGraph.from_parsed(
            TerraformPlanParser(resolve=True).parse(
                whole_map("runtime", configuration, bucket("beta-two"))
            )
        )
        node = only_scope(graph).nodes[RUNTIME]
        value = node.attribute(("environment_variables",))
        assert isinstance(value, ir.Scalar)
        assert [
            segment.reason for segment in value.segments if isinstance(segment, ir.Unknown)
        ] == [reason]
        found = access_adapters.environment_unstated(node, only_scope(graph))
        assert (found is not None) is (reason is ir.UnknownReason.EXPRESSION_NOT_IN_PLAN)


def test_a_map_of_known_variables_is_not_one_value(engine: HybridEngine) -> None:
    """A map the plan holds, with an expression in the configuration, is read variable by
    variable as before."""
    configuration = set_by(RUNTIME, {"references": ["var.environment"]})
    report = analyze_plan(
        engine,
        plan([*agent({"MODEL": "anthropic.claude"}), bucket("beta-two")], configuration),
    )
    assert_definite_not_own(report, BETA, RUNTIME)


# -- A snapshot of a deployed account ------------------------------------------------------------


def withheld_map(tmp_path: Path) -> Path:
    """``shared_wildcard_role`` with the billing agent's map of environment variables not
    collected as a whole."""
    data: Json = json.loads((SNAPSHOT / "snapshot.json").read_text(encoding="utf-8"))
    for call in data["calls"]:
        if call["operation"] == "GetAgentRuntime" and call["parameters"][
            "agentRuntimeId"
        ].startswith("billing"):
            page = call["result"]["pages"][0]
            page["data"].pop("environmentVariables")
            page["withheld"] = [
                path for path in page["withheld"] if not path.startswith("environmentVariables")
            ] + ["environmentVariables"]
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


BILLING_AGENT = "aws_bedrockagentcore_agent_runtime.billing_agent"


def test_in_a_snapshot_the_map_was_not_collected(engine: HybridEngine, tmp_path: Path) -> None:
    path = withheld_map(tmp_path)
    report = engine.analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file=str(path))
    (radius,) = [entry for entry in report.agent_blast_radius if entry.agent == BILLING_AGENT]
    said = {row.own_undetermined for row in radius.reach if row.own_undetermined}
    assert said
    for text in said:
        assert text.startswith(f"The environment variables of {BILLING_AGENT} were not collected")
        assert "map of environment variables" not in text


def test_the_converted_plan_of_a_snapshot_leaves_the_map_to_the_provider(tmp_path: Path) -> None:
    """Read as a plain plan, the map the converter marks unknown has no configuration, so it
    is the provider's default and names nothing; read as a snapshot it was not collected."""
    snapshot = load_snapshot(withheld_map(tmp_path).read_bytes())
    converted = convert(snapshot).plan
    configured = {
        item["address"]
        for item in converted.get("configuration", {}).get("root_module", {}).get("resources", [])
        if "environment_variables" in item["expressions"]
    }
    assert configured == set()
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(converted))
    node = only_scope(graph).nodes[BILLING_AGENT]
    value = node.attribute(("environment_variables",))
    assert isinstance(value, ir.Scalar)
    assert [segment.reason for segment in value.segments if isinstance(segment, ir.Unknown)] == [
        ir.UnknownReason.COMPUTED
    ]
    assert access_adapters.environment_unstated(node, only_scope(graph)) is None

"""An agent's own resource on a deployed account: named by its id or its ARN.

On a deployed account an agent's environment usually holds the id or the ARN of its
memory, not its name. ``access.StatedNames.named_with`` takes a whole value of the
environment as naming a node also when it equals the node's id or ARN, where the input
states that identifier as text and every other node of the kind states its own, so
that none could have it. Every other part of the rule is the rule for names.

The cases are built from the snapshot of ``shared_wildcard_role``, whose two agents
share a role with a wildcard grant on every memory and whose environments name their
memories by id, converted to the plan the scan reads; the reverse cases edit that plan.
A template and a plan that creates its resources state no id or ARN as text, so the
rule names nothing in them (the recordings under ``tests/fixtures/golden`` hold that
nothing changed).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore import access_adapters
from threatcode.agentcore.access import StatedNames
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import dump_snapshot
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.markdown import format_markdown
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import Scalar
from threatcode.models.report import OwnNamedBy, OwnNamedByKind, OwnNamedWith, Reach, ThreatReport
from threatcode.parsers import detect_and_parse
from threatcode.parsers.terraform_plan import TerraformPlanParser

AGENT = "aws_bedrockagentcore_agent_runtime.billing_agent"
MEMORY = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
OTHER = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"
MEMORY_ID = "billing_memory-AbCdEf1234"
MEMORY_ARN = f"{cases.AGENTCORE}memory/{MEMORY_ID}"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def deployed() -> dict[str, Any]:
    plan: dict[str, Any] = convert(cases.build("shared_wildcard_role")).plan
    return copy.deepcopy(plan)


def change_of(plan: dict[str, Any], address: str) -> dict[str, Any]:
    (found,) = (c for c in plan["resource_changes"] if c["address"] == address)
    change: dict[str, Any] = found["change"]
    return change


def with_environment(value: str, plan: dict[str, Any] | None = None) -> dict[str, Any]:
    """The plan with the billing agent's one known variable holding ``value``."""
    plan = deployed() if plan is None else plan
    change_of(plan, AGENT)["after"]["environment_variables"] = {"MEMORY_ID": value}
    return plan


def graph_of(plan: dict[str, Any]) -> InfraGraph:
    return InfraGraph.from_parsed(TerraformPlanParser().parse(plan))


def scan(engine: HybridEngine, plan: dict[str, Any]) -> ThreatReport:
    return engine.analyze(graph_of(plan), input_file="snapshot.json")


def memory_rows(report: ThreatReport) -> Iterator[Reach]:
    (radius,) = (r for r in report.agent_blast_radius if r.agent == AGENT)
    yield from (row for row in radius.reach if row.capability == "memory.read")


def own_row(report: ThreatReport) -> Reach:
    (row,) = (row for row in memory_rows(report) if row.target == MEMORY)
    return row


def memory_paths(report: ThreatReport) -> set[str]:
    return {
        threat.agent_path.target
        for threat in report.threats
        if threat.agent_path is not None
        and threat.agent_path.entry == AGENT
        and threat.agent_path.capability == "memory.read"
    }


def by_memory_id(what: OwnNamedWith) -> tuple[OwnNamedBy, ...]:
    return (OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "MEMORY_ID", what),)


BY_MEMORY_ID = by_memory_id(OwnNamedWith.ID)


# -- What names the memory ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "what"),
    [
        (MEMORY_ID, OwnNamedWith.ID),
        (MEMORY_ARN, OwnNamedWith.ARN),
        ("billing_memory", OwnNamedWith.NAME),
    ],
    ids=["id", "arn", "name"],
)
def test_a_value_equal_to_the_memory_s_id_arn_or_name_makes_it_the_agent_s_own(
    engine: HybridEngine, value: str, what: OwnNamedWith
) -> None:
    plan = with_environment(value)
    assert StatedNames(only_scope(graph_of(plan))).named_with(value) == ((MEMORY, what),)
    report = scan(engine, plan)
    row = own_row(report)
    assert (row.own, row.own_named_by) == (True, by_memory_id(what))
    assert memory_paths(report) == {OTHER}


def test_the_snapshot_as_collected_names_each_agent_s_memory_by_its_id(
    engine: HybridEngine,
) -> None:
    """The four paths to an agent's own memory that step 4 pinned are gone."""
    parsed = detect_and_parse(cases.path_of("shared_wildcard_role"))
    report = engine.analyze(InfraGraph.from_parsed(parsed), input_file="snapshot.json")
    targets = {
        (threat.agent_path.entry, threat.agent_path.target)
        for threat in report.threats
        if threat.agent_path is not None and threat.agent_path.capability.startswith("memory.")
    }
    assert targets == {
        (AGENT, OTHER),
        ("aws_bedrockagentcore_agent_runtime.support_agent", MEMORY),
    }
    assert own_row(report).own_named_by == BY_MEMORY_ID


# -- What does not name it ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        MEMORY_ID[:-1],
        f"{MEMORY_ID}0",
        "billing_memory-AbCdEf",
        MEMORY_ARN.replace(cases.ACCOUNT, "210987654321"),
        MEMORY_ARN.replace(cases.REGION, "us-west-2"),
        f"{MEMORY_ARN}/",
        MEMORY_ARN.upper(),
    ],
    ids=[
        "prefix-of-the-id",
        "the-id-and-more",
        "the-name-and-part-of-the-suffix",
        "arn-of-another-account",
        "arn-of-another-region",
        "arn-and-more",
        "arn-in-other-case",
    ],
)
def test_a_value_that_is_not_the_whole_id_or_arn_names_nothing(
    engine: HybridEngine, value: str
) -> None:
    plan = with_environment(value)
    assert StatedNames(only_scope(graph_of(plan))).named_with(value) == ()
    report = scan(engine, plan)
    assert (own_row(report).own, own_row(report).own_named_by) == (False, ())
    assert memory_paths(report) == {MEMORY, OTHER}


def _unknown(attribute: str) -> Callable[[dict[str, Any]], None]:
    def change(found: dict[str, Any]) -> None:
        found["after"].pop(attribute, None)
        found["after_unknown"][attribute] = True

    return change


def _the_same(attribute: str, value: str) -> Callable[[dict[str, Any]], None]:
    def change(found: dict[str, Any]) -> None:
        found["after"][attribute] = value

    return change


@pytest.mark.parametrize(
    ("value", "change"),
    [
        (MEMORY_ID, _the_same("id", MEMORY_ID)),
        (MEMORY_ARN, _the_same("arn", MEMORY_ARN)),
    ],
    ids=[
        "second-memory-states-the-same-id",
        "second-memory-states-the-same-arn",
    ],
)
def test_a_second_memory_that_states_the_identifier_keeps_it_from_naming(
    engine: HybridEngine, value: str, change: Callable[[dict[str, Any]], None]
) -> None:
    plan = with_environment(value)
    change(change_of(plan, OTHER))
    assert StatedNames(only_scope(graph_of(plan))).named_with(value) == ()
    report = scan(engine, plan)
    assert own_row(report).own is False


@pytest.mark.parametrize(
    ("value", "change", "what"),
    [
        (MEMORY_ID, _unknown("id"), OwnNamedWith.ID),
        (MEMORY_ARN, _unknown("arn"), OwnNamedWith.ARN),
        (MEMORY_ID, _unknown("name"), OwnNamedWith.ID),
        (MEMORY_ARN, _unknown("name"), OwnNamedWith.ARN),
    ],
    ids=[
        "second-memory-id-unknown",
        "second-memory-arn-unknown",
        "second-memory-name-unknown-id",
        "second-memory-name-unknown-arn",
    ],
)
def test_what_a_second_memory_does_not_state_cannot_be_the_identifier(
    engine: HybridEngine, value: str, change: Callable[[dict[str, Any]], None], what: OwnNamedWith
) -> None:
    """Review V3: two memories never share an id or an ARN, an ARN is equal to nothing
    but an ARN, and a memory's name holds no ``-`` (the vendored pattern), which its id
    always does. What the second memory does not state is no rival."""
    plan = with_environment(value)
    change(change_of(plan, OTHER))
    assert StatedNames(only_scope(graph_of(plan))).named_with(value) == ((MEMORY, what),)
    report = scan(engine, plan)
    assert (own_row(report).own, own_row(report).own_named_by) == (True, by_memory_id(what))
    assert memory_paths(report) == {OTHER}


@pytest.mark.parametrize(
    ("value", "attribute", "what"),
    [(MEMORY_ID, "arn", OwnNamedWith.ID), (MEMORY_ARN, "id", OwnNamedWith.ARN)],
    ids=["id-while-arns-are-unknown", "arn-while-ids-are-unknown"],
)
def test_an_unknown_identifier_of_the_other_kind_does_not_block(
    value: str, attribute: str, what: OwnNamedWith
) -> None:
    """An id never holds a colon and an ARN always does: neither could be the other."""
    plan = with_environment(value)
    _unknown(attribute)(change_of(plan, OTHER))
    assert StatedNames(only_scope(graph_of(plan))).named_with(value) == ((MEMORY, what),)


def test_an_agent_and_another_agent_s_memory_are_never_own_by_identifier() -> None:
    plan = with_environment(f"{cases.AGENTCORE}runtime/support_agent-Ui56Op78As")
    assert (
        StatedNames(only_scope(graph_of(plan))).named_with(
            f"{cases.AGENTCORE}runtime/support_agent-Ui56Op78As"
        )
        == ()
    )
    assert StatedNames(only_scope(graph_of(plan))).named_with("support_memory-GhIjKl5678") == (
        (OTHER, OwnNamedWith.ID),
    )


# -- Inputs that state no id or ARN as text ------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    sorted(FIXTURES.glob("*/template.json")) + sorted(FIXTURES.glob("*/template.yaml")),
    ids=lambda path: f"{path.parent.name}/{path.name}",
)
def test_a_template_states_no_identifier(path: Path) -> None:
    graph = only_scope(InfraGraph.from_parsed(detect_and_parse(path)))
    for node in graph.nodes.values():
        for _, value in access_adapters.identifier_values_of(node):
            assert not isinstance(value, Scalar) or not value.text, node.address
    assert StatedNames(graph).by_identifier == {}


def test_a_plan_that_creates_its_resources_states_no_identifier_of_an_agentcore_target() -> None:
    graph = only_scope(
        InfraGraph.from_parsed(detect_and_parse(FIXTURES / "shared_wildcard_role" / "plan.json"))
    )
    names = StatedNames(graph)
    memories = [a for a in graph.nodes if a.startswith("aws_bedrockagentcore_memory.")]
    assert memories
    for address in memories:
        assert not any(address in kinds.get("memory", {}) for kinds in names.by_identifier.values())


# -- What the reach row says ------------------------------------------------------------------

HOLDS_TEXT = {"id": ", which holds its id", "arn": ", which holds its ARN", None: ""}


@pytest.mark.parametrize(
    ("value", "holds"),
    [(MEMORY_ID, "id"), (MEMORY_ARN, "arn"), ("billing_memory", None)],
    ids=["id", "arn", "name"],
)
def test_the_reach_row_of_a_snapshot_says_what_the_value_holds(
    tmp_path: Path, value: str, holds: str | None
) -> None:
    """Through a snapshot as the collector writes it: the JSON row gains ``holds`` for an
    id or an ARN and nothing for a name, and the Markdown says it beside the variable."""
    snapshot = cases.shared_wildcard_role(billing_memory=value).snapshot()
    path = tmp_path / "snapshot.json"
    path.write_bytes(dump_snapshot(snapshot))

    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", "json"])
    assert result.exit_code == 1, result.output  # the role's findings meet the default gate
    (radius,) = (r for r in json.loads(result.stdout)["agent_blast_radius"] if r["agent"] == AGENT)
    (row,) = (
        row
        for row in radius["reach"]
        if row["capability"] == "memory.read" and row["target"] == MEMORY
    )
    named = {"by": "environment_variable", "name": "MEMORY_ID"}
    assert row["own"] is True
    assert row["own_named_by"] == [named if holds is None else {**named, "holds": holds}]

    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", "markdown"])
    assert result.exit_code == 1, result.output  # the role's findings meet the default gate
    (line,) = (
        line
        for line in result.stdout.splitlines()
        if "memory.read" in line and MEMORY in line and "own resource" in line
    )
    assert line.endswith(
        f"| own resource, named by environment variable `MEMORY_ID`{HOLDS_TEXT[holds]} |"
    )


def test_markdown_escapes_the_name_of_a_variable_that_holds_an_id(engine: HybridEngine) -> None:
    # A name AWS would refuse, which a plan can still state: escaped like the rest
    plan = deployed()
    change_of(plan, AGENT)["after"]["environment_variables"] = {"A|`B": MEMORY_ID}
    text = format_markdown(scan(engine, plan))

    (line,) = (
        line
        for line in text.splitlines()
        if "memory.read" in line and MEMORY in line and "own resource" in line
    )
    assert line.endswith(
        "| own resource, named by environment variable ``A\\|`B``, which holds its id |"
    )


def test_markdown_says_what_each_of_two_variables_holds(engine: HybridEngine) -> None:
    plan = deployed()
    change_of(plan, AGENT)["after"]["environment_variables"] = {
        "MEMORY_ID": MEMORY_ID,
        "MEMORY_NAME": "billing_memory",
    }
    report = scan(engine, plan)
    assert own_row(report).own_named_by == (
        OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "MEMORY_ID", OwnNamedWith.ID),
        OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "MEMORY_NAME"),
    )
    (line,) = (
        line
        for line in format_markdown(report).splitlines()
        if "memory.read" in line and MEMORY in line and "own resource" in line
    )
    assert line.endswith(
        "| own resource, named by environment variable `MEMORY_ID`, which holds its id"
        " and environment variable `MEMORY_NAME` |"
    )


def test_only_an_environment_variable_holds_an_id_or_an_arn() -> None:
    assert OwnNamedBy(OwnNamedByKind.CONTAINER_URI).to_dict() == {"by": "container_uri"}
    for holds in (OwnNamedWith.ID, OwnNamedWith.ARN):
        with pytest.raises(ValueError, match="only an environment variable"):
            OwnNamedBy(OwnNamedByKind.CONTAINER_URI, holds=holds)
        named = OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "X", holds)
        assert named.to_dict() == {"by": "environment_variable", "name": "X", "holds": holds.value}
    assert OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, "X").to_dict() == {
        "by": "environment_variable",
        "name": "X",
    }

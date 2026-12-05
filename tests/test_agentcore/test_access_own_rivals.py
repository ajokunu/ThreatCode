"""What can keep a value from naming an agent's own resource (review V3, blocker).

A whole value of an agent's environment names a node of a kind when it equals the
node's name, id or ARN and no other node of the kind could carry the same text
(``access.StatedNames.rivalled``). Review V3 found the matched node's own unknown name
counted as a rival to its match by id, so that one memory whose name was not known
blocked every match by id of every memory: in the snapshot of ``shared_wildcard_role``
with the answer of ``GetMemory`` for the billing memory denied, the scan reported the
support agent reaching its own memory, by its id in the agent's environment, as a
definite path "which is not its own".

The rule now compares like with like: a node never rivals itself; an unknown id or ARN
rivals nothing; an unknown name rivals a match by ARN never, a match by id only where
the vendored pattern of the kind's names admits the value, and a match by name as
before.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from threatcode.agentcore import access_adapters, snapshots
from threatcode.agentcore.access import OpenNames, StatedNames
from threatcode.cli import cli
from threatcode.iam.policy import Known, PolicyValue, Unresolved
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import OwnNamedWith
from threatcode.parsers.terraform_plan import TerraformPlanParser

SNAPSHOT = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "agentcore_snapshot"
    / "shared_wildcard_role"
    / "snapshot.json"
)
BILLING = "aws_bedrockagentcore_agent_runtime.billing_agent"
SUPPORT = "aws_bedrockagentcore_agent_runtime.support_agent"
BILLING_MEMORY = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
SUPPORT_MEMORY = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"
BILLING_MEMORY_ID = "billing_memory-AbCdEf1234"

Json = dict[str, Any]
Path_ = tuple[str, str, str, str, str]


def _snapshot() -> Json:
    data: Json = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    return data


def _billing_memory_call(data: Json) -> Json:
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetMemory" and call["parameters"]["memoryId"] == BILLING_MEMORY_ID
    )
    found: Json = call
    return found


def denied() -> Json:
    """The reviewer's case: the read of the billing memory was denied."""
    data = _snapshot()
    _billing_memory_call(data)["result"] = {"outcome": "denied", "code": "AccessDeniedException"}
    return data


def name_withheld() -> Json:
    """Only the name of the billing memory is withheld."""
    data = _snapshot()
    (page,) = _billing_memory_call(data)["result"]["pages"]
    del page["data"]["memory"]["name"]
    page["withheld"] = ["memory.name"]
    return data


def scan(tmp_path: Path, data: Json) -> tuple[int, Json]:
    path = tmp_path / f"snapshot-{len(list(tmp_path.iterdir()))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", "json"])
    # The callers pin the code (2 is 1.0.0's code of an incomplete scan, the branch's 3); a
    # crash is never one of them
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    report: Json = json.loads(result.stdout)
    return result.exit_code, report


def paths(report: Json) -> set[Path_]:
    """Every path finding with its certainty and severity."""
    return {
        (
            threat["agent_path"]["entry"],
            threat["agent_path"]["target"],
            threat["agent_path"]["capability"],
            threat["agent_path"]["certainty"],
            threat["severity"],
        )
        for threat in report["threats"]
        if threat.get("agent_path")
    }


def own_memory(report: Json, agent: str, memory: str) -> bool:
    (radius,) = (r for r in report["agent_blast_radius"] if r["agent"] == agent)
    rows = [
        row
        for row in radius["reach"]
        if row["target"] == memory and row["capability"].startswith("memory.")
    ]
    assert rows
    owned = {row["own"] for row in rows}
    assert len(owned) == 1
    return owned.pop()


# -- The reviewer's case, through the command line ------------------------------------------------


def test_the_complete_snapshot_reports_each_agent_s_way_into_the_other_s_memory(
    tmp_path: Path,
) -> None:
    code, report = scan(tmp_path, _snapshot())
    assert code == 1
    memory = {path for path in paths(report) if path[2].startswith("memory.")}
    assert memory == {
        (BILLING, SUPPORT_MEMORY, "memory.read", "definite", "high"),
        (BILLING, SUPPORT_MEMORY, "memory.write", "definite", "high"),
        (SUPPORT, BILLING_MEMORY, "memory.read", "definite", "high"),
        (SUPPORT, BILLING_MEMORY, "memory.write", "definite", "high"),
    }
    assert len(paths(report)) == 10


@pytest.mark.parametrize("variant", [denied, name_withheld], ids=["denied", "name-withheld"])
def test_a_memory_whose_name_is_not_known_changes_no_finding(tmp_path: Path, variant: Any) -> None:
    """The billing memory's name is not known: each agent's memory, which its
    environment names by its id, is still its own, every path of the complete snapshot
    is reported and none is added, and the gap that names the billing memory ends the
    scan as incomplete. The support agent's paths to the billing memory are conditional
    (``access.UnreadConfiguration``): a value of its environment that the collector
    withheld (API_TOKEN) could be the billing memory's name, which was not collected;
    every other path has the certainty and severity it had."""
    _, complete = scan(tmp_path, _snapshot())
    code, report = scan(tmp_path, variant())
    doubted = {
        (SUPPORT, BILLING_MEMORY, capability, "conditional", "medium")
        for capability in ("memory.read", "memory.write")
    }
    assert paths(report) - doubted == {
        path for path in paths(complete) if (path[0], path[1]) != (SUPPORT, BILLING_MEMORY)
    }
    assert doubted <= paths(report)
    assert own_memory(report, SUPPORT, SUPPORT_MEMORY) is True
    assert own_memory(report, BILLING, BILLING_MEMORY) is True
    assert own_memory(report, SUPPORT, BILLING_MEMORY) is False
    if variant is denied:
        assert code == 2
        gaps = [gap for gap in report["not_evaluable"] if gap["reason"] == "not_collected"]
        assert [gap["address"] for gap in gaps] == [BILLING_MEMORY]


# -- The rule, on the plan the snapshot converts to ----------------------------------------------


def _plan() -> Json:
    from tests.test_collector import snapshot_cases as cases
    from threatcode.agentcore.collector.convert import convert

    plan: Json = convert(cases.build("shared_wildcard_role")).plan
    return copy.deepcopy(plan)


def _change(plan: Json, address: str) -> Json:
    (found,) = (c for c in plan["resource_changes"] if c["address"] == address)
    change: Json = found["change"]
    return change


def _unknown(plan: Json, address: str, attribute: str) -> None:
    change = _change(plan, address)
    change["after"].pop(attribute, None)
    change["after_unknown"][attribute] = True


def _names(plan: Json) -> StatedNames:
    return StatedNames(
        only_scope(InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan)))
    )


def test_a_node_is_never_a_rival_to_its_own_match() -> None:
    plan = _plan()
    _unknown(plan, BILLING_MEMORY, "name")
    names = _names(plan)
    assert names.named_with(BILLING_MEMORY_ID) == ((BILLING_MEMORY, OwnNamedWith.ID),)
    arn = _change(plan, BILLING_MEMORY)["after"]["arn"]
    assert names.named_with(arn) == ((BILLING_MEMORY, OwnNamedWith.ARN),)
    # The memory itself could be named so; no other memory could
    assert names.could_be_named("memory", BILLING_MEMORY_ID) is True
    assert names.could_be_named("memory", BILLING_MEMORY_ID, BILLING_MEMORY) is False


def test_two_memories_whose_names_are_not_known_are_each_named_by_their_ids() -> None:
    plan = _plan()
    _unknown(plan, BILLING_MEMORY, "name")
    _unknown(plan, SUPPORT_MEMORY, "name")
    names = _names(plan)
    assert names.named_with(BILLING_MEMORY_ID) == ((BILLING_MEMORY, OwnNamedWith.ID),)
    assert names.named_with("support_memory-GhIjKl5678") == ((SUPPORT_MEMORY, OwnNamedWith.ID),)


def test_a_memory_whose_name_is_not_known_still_rivals_a_match_by_name() -> None:
    """A match by name keeps its rule: another memory whose name is not known could
    have the name."""
    plan = _plan()
    _unknown(plan, SUPPORT_MEMORY, "name")
    assert _names(plan).named_with("billing_memory") == ()
    assert _names(_plan()).named_with("billing_memory") == ((BILLING_MEMORY, OwnNamedWith.NAME),)


def test_a_memory_whose_id_or_arn_is_not_known_rivals_nothing() -> None:
    plan = _plan()
    _unknown(plan, SUPPORT_MEMORY, "id")
    _unknown(plan, SUPPORT_MEMORY, "arn")
    _unknown(plan, SUPPORT_MEMORY, "name")
    names = _names(plan)
    assert names.named_with(BILLING_MEMORY_ID) == ((BILLING_MEMORY, OwnNamedWith.ID),)
    arn = _change(plan, BILLING_MEMORY)["after"]["arn"]
    assert names.named_with(arn) == ((BILLING_MEMORY, OwnNamedWith.ARN),)


def test_a_memory_whose_name_is_not_known_rivals_no_resource_of_another_kind() -> None:
    """Names of one kind rival names of that kind: a value that is a repository's stated
    name, or a secret's ARN, names it whatever a memory whose name is not known could
    be called."""
    plan = _plan()
    _unknown(plan, BILLING_MEMORY, "name")
    names = _names(plan)
    secret = "aws_secretsmanager_secret.analytics_warehouse_credentials"
    arn = _change(plan, secret)["after"]["arn"]
    assert names.named_with(arn) == ((secret, OwnNamedWith.ARN),)
    assert names.named_with("agents/billing") == (
        ("aws_ecr_repository.agents_billing", OwnNamedWith.NAME),
    )
    assert names.named_with(BILLING_MEMORY_ID) == ((BILLING_MEMORY, OwnNamedWith.ID),)


# -- The rule, on a kind whose names the vendored data gives no form ------------------------------


INTERPRETER = "aws_bedrockagentcore_code_interpreter.reports_interpreter"


def cases_agentcore() -> str:
    from tests.test_collector import snapshot_cases as cases

    return cases.AGENTCORE


INTERPRETER_ID = "reports_interpreter-Mn0pQr7St8"


def _interpreters(
    other_name: str | None, *, own_name_known: bool = True
) -> tuple[StatedNames, frozenset[str]]:
    """The snapshot's plan with a second code interpreter named ``other_name`` (None:
    its name is not known), and the code interpreters of its graph."""
    plan = _plan()
    other_address = "aws_bedrockagentcore_code_interpreter.other"
    identifier = "other_interpreter-Zz0pQr7St8"
    (change,) = (c for c in plan["resource_changes"] if c["address"] == INTERPRETER)
    (planned,) = (
        r for r in plan["planned_values"]["root_module"]["resources"] if r["address"] == INTERPRETER
    )
    for found, values, listed in (
        (change, lambda copied: copied["change"]["after"], plan["resource_changes"]),
        (
            planned,
            lambda copied: copied["values"],
            plan["planned_values"]["root_module"]["resources"],
        ),
    ):
        copied = copy.deepcopy(found)
        copied["address"], copied["name"] = other_address, "other"
        held = values(copied)
        held["code_interpreter_id"] = identifier
        held["code_interpreter_arn"] = held["code_interpreter_arn"].replace(
            INTERPRETER_ID, identifier
        )
        if other_name is None:
            held.pop("name")
        else:
            held["name"] = other_name
        listed.append(copied)
    if other_name is None:
        _change(plan, other_address)["after_unknown"]["name"] = True
    if not own_name_known:
        _unknown(plan, INTERPRETER, "name")
        planned.pop("name")
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    interpreters = frozenset(
        address
        for address, node in graph.nodes.items()
        if access_adapters.kind_of(node) == "code_interpreter"
    )
    return StatedNames(only_scope(graph)), interpreters


def test_without_a_vendored_form_another_unknown_name_could_be_the_id() -> None:
    """The vendored schema gives a code interpreter's name no pattern, so another
    interpreter whose name is not known could be named ``reports_interpreter-Mn0pQr7St8``."""
    named, interpreters = _interpreters("other_interpreter")
    assert interpreters == {INTERPRETER, "aws_bedrockagentcore_code_interpreter.other"}
    assert named.named_with(INTERPRETER_ID) == ((INTERPRETER, OwnNamedWith.ID),)
    unnamed, interpreters = _interpreters(None)
    assert len(interpreters) == 2
    assert unnamed.named_with(INTERPRETER_ID) == ()
    # Its own name, not known, is no rival to its id
    alone, _ = _interpreters("other_interpreter", own_name_known=False)
    assert alone.named_with(INTERPRETER_ID) == ((INTERPRETER, OwnNamedWith.ID),)
    # Its ARN is still named: no name is an ARN
    arn = f"{cases_agentcore()}code-interpreter-custom/{INTERPRETER_ID}"
    assert unnamed.named_with(arn) == ((INTERPRETER, OwnNamedWith.ARN),)


def test_the_name_patterns_are_those_of_the_vendored_schemas() -> None:
    memory = snapshots.property_info("AWS::BedrockAgentCore::Memory", "Name")
    repository = snapshots.property_info("AWS::ECR::Repository", "RepositoryName")
    assert memory is not None and memory.pattern
    assert repository is not None and repository.pattern
    assert access_adapters.name_pattern("memory") == memory.pattern
    assert access_adapters.name_pattern("aws_ecr_repository") == repository.pattern
    for kind in (
        "code_interpreter",
        "browser",
        "aws_secretsmanager_secret",
        "aws_s3_bucket",
        "aws_lambda_function",
        "aws_dynamodb_table",
        "no-such-kind",
    ):
        assert access_adapters.name_pattern(kind) is None, kind


@pytest.mark.parametrize(
    ("kind", "text", "could"),
    [
        ("memory", BILLING_MEMORY_ID, False),
        ("memory", "billing_memory", True),
        ("memory", "a" * 10_000 + "-", False),
        ("code_interpreter", INTERPRETER_ID, True),
        # A look-around is not read: the repository's pattern rules nothing out
        ("aws_ecr_repository", "Agents/Billing", True),
    ],
)
def test_the_form_of_a_name_rules_out_a_value_only_where_proven(
    kind: str, text: str, could: bool
) -> None:
    assert access_adapters.name_could_be_text(kind, text) is could


def test_an_open_name_of_no_node_in_particular_is_a_rival_to_every_node() -> None:
    names = OpenNames()
    names.add_anything()
    assert names.could_be("x", "a") is True
    names = OpenNames()
    names.add_anything("a")
    assert names.could_be("x") is True
    assert names.could_be("x", "a") is False
    assert names.could_be("x", "b") is True
    names = OpenNames()
    names.add(PolicyValue((Known("x"), Unresolved(ref="P"))), "a")
    assert names.could_be("xy", "a") is False
    assert names.could_be("xy", "b") is True
    names.add(PolicyValue((Known("x"), Unresolved(ref="Q"))))
    assert names.could_be("xy", "a") is True

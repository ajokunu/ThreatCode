"""A snapshot holds what the collector read and nothing else (review V4a, L-1).

The converter writes the attributes of its table (``convert.ATTRIBUTES``): each with the
value AWS answered, as null where AWS answered none, or marked unknown. A provider's
resource has more attributes, and of those the snapshot holds nothing. So in a snapshot
an attribute the converter wrote is known, or known not set, and every other attribute
was not collected: the snapshot parser opens the resolved properties of every resource
(``agentcore_snapshot.open_every_map``), with the keys written as null named as not set
(``MapValue.unset``). The three-valued matcher then leaves a condition on an attribute
the converter does not write undecided, for a builtin rule and a custom one alike, while
the same converted plan, read as a plan, reads such an attribute as literally not set.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector.convert import ATTRIBUTES, convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.cli import cli
from threatcode.engine.rules.loader import Rule
from threatcode.engine.rules.matcher import matches_rule
from threatcode.ir.graph import InfraGraph
from threatcode.ir.values import Unknown, UnknownReason
from threatcode.parsers.agentcore_snapshot import NOT_WRITTEN, AgentCoreSnapshotParser
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.terraform_plan import TerraformPlanParser

SNAPSHOTS = sorted(cases.FIXTURES.glob("*/snapshot.json"))
CASE = "lambda_target_modify"
FUNCTION = "aws_lambda_function"
SECRET = "aws_secretsmanager_secret"

# The two custom rules of review V4a: each reads an attribute the converter never writes
# and fires where it is not set
NO_TRACING = Rule(
    "CUSTOM_LAMBDA_NO_TRACING", "t", "d", "repudiation", "low", FUNCTION,
    {"tracing_config": {"not_exists": True}},
)  # fmt: skip
NO_RECOVERY = Rule(
    "CUSTOM_SECRET_NO_RECOVERY", "t", "d", "repudiation", "low", SECRET,
    {"recovery_window_in_days": {"not_exists": True}},
)  # fmt: skip
RULES_FILE = {
    "rules": [
        {
            "id": rule.id,
            "title": rule.title,
            "description": rule.description,
            "stride_category": rule.stride_category,
            "severity": rule.severity,
            "resource_type": rule.resource_type,
            "condition": rule.condition,
            "mitigation": "x",
        }
        for rule in (NO_TRACING, NO_RECOVERY)
    ]
}


def _snapshot(case: str) -> ParsedOutput:
    return AgentCoreSnapshotParser().parse(cases.path_of(case).read_text(encoding="utf-8"))


def _as_plan(case: str) -> ParsedOutput:
    """The plan the converter writes of a snapshot, read as a plan and nothing more."""
    raw = cases.path_of(case).read_bytes()
    return TerraformPlanParser().parse(convert(load_snapshot(raw)).plan)


def _fired(rule: Rule, parsed: ParsedOutput) -> set[str]:
    graph = InfraGraph.from_parsed(parsed)
    return {address for address, node in graph.nodes.items() if matches_rule(rule, node)}


def _addresses(parsed: ParsedOutput, kind: str) -> set[str]:
    return {resource.address for resource in parsed.resources if resource.resource_type == kind}


# -- What every resource of a snapshot holds -------------------------------------------------


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=[path.parent.name for path in SNAPSHOTS])
def test_a_written_attribute_is_known_and_every_other_one_not_collected(snapshot: Path) -> None:
    parsed = AgentCoreSnapshotParser().parse(snapshot.read_text(encoding="utf-8"))
    assert parsed.resources
    for resource in parsed.resources:
        resolved = resource.resolved
        assert resolved is not None and resolved.rest is not None, resource.address
        (part,) = resolved.rest.segments
        assert isinstance(part, Unknown), resource.address
        assert (part.reason, part.detail) == (UnknownReason.NOT_COLLECTED, NOT_WRITTEN)
        written = ATTRIBUTES[resource.resource_type]
        listed = set(resolved.keys())
        # What the converter wrote and the plan parser left out is what it wrote as null
        assert listed <= written, resource.address
        assert resolved.unset == written - listed, resource.address
        assert resolved.unset == {k for k, v in resource.properties.items() if v is None}
        for key in resolved.unset:
            assert resource.attribute(key) is None, (resource.address, key)


def test_the_cases_hold_keys_written_as_null() -> None:
    # Without them the test above would hold of a converter that writes no null
    nulls = {
        (resource.resource_type, key)
        for snapshot in SNAPSHOTS
        for resource in AgentCoreSnapshotParser()
        .parse(snapshot.read_text(encoding="utf-8"))
        .resources
        for key in (resource.resolved.unset if resource.resolved is not None else ())
    }
    assert {(SECRET, "kms_key_id"), (SECRET, "policy")} <= nulls
    assert ("aws_iam_role", "permissions_boundary") in nulls


# -- A custom rule on an attribute the converter never writes ---------------------------------


@pytest.mark.parametrize("rule", [NO_TRACING, NO_RECOVERY], ids=lambda rule: rule.id)
def test_a_custom_rule_on_an_attribute_never_written_is_silent_on_a_snapshot(rule: Rule) -> None:
    snapshot = _snapshot(CASE)
    assert _addresses(snapshot, rule.resource_type)
    assert _fired(rule, snapshot) == set()


@pytest.mark.parametrize("rule", [NO_TRACING, NO_RECOVERY], ids=lambda rule: rule.id)
def test_the_same_rule_fires_on_a_plan_where_the_attribute_is_not_set(rule: Rule) -> None:
    plan = _as_plan(CASE)
    assert _fired(rule, plan) == _addresses(plan, rule.resource_type) != set()


@pytest.mark.parametrize(
    "check", [{"exists": True}, {"not_exists": True}, {"exists": False}, {"not_exists": False}]
)
def test_exists_and_not_exists_on_an_attribute_never_written_are_silent(
    check: dict[str, Any],
) -> None:
    rule = Rule("CUSTOM", "t", "d", "repudiation", "low", FUNCTION, {"tracing_config": check})
    negated = Rule("CUSTOM", "t", "d", "repudiation", "low", FUNCTION, {"not": rule.condition})
    snapshot = _snapshot(CASE)
    assert _fired(rule, snapshot) == _fired(negated, snapshot) == set()
    # As a plan, one of the two holds on every function
    plan = _as_plan(CASE)
    assert _fired(rule, plan) | _fired(negated, plan) == _addresses(plan, FUNCTION)


# -- A key written as null is known not set ----------------------------------------------------


@pytest.mark.parametrize("attribute", ["kms_key_id", "policy"])
def test_an_attribute_written_as_null_is_known_not_set(attribute: str) -> None:
    snapshot = _snapshot(CASE)
    graph = InfraGraph.from_parsed(snapshot)
    (address,) = _addresses(snapshot, SECRET)
    node = graph.nodes[address]
    assert node.attribute(attribute) is None and node.holds_not_collected
    fires = Rule(
        "CUSTOM", "t", "d", "repudiation", "low", SECRET, {attribute: {"not_exists": True}}
    )
    assert _fired(fires, snapshot) == {address}


def _scan(*arguments: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *arguments, "--no-llm", "--format", "json"])


def test_a_scan_of_the_snapshot_reports_the_null_keys_and_no_custom_finding(
    tmp_path: Path,
) -> None:
    rules = tmp_path / "custom.yml"
    rules.write_text(json.dumps(RULES_FILE), encoding="utf-8")
    result = _scan(str(cases.path_of(CASE)), "--rules", str(rules))
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    found = {(threat["rule_id"], threat["resource_address"]) for threat in report["threats"]}
    (secret,) = _addresses(_snapshot(CASE), SECRET)
    assert {("SM_NO_KMS_KEY", secret), ("SM_NO_RESOURCE_POLICY", secret)} <= found
    assert not any(rule_id.startswith("CUSTOM_") for rule_id, _ in found)
    # No role became one that could not be evaluated: what IAM holds of each was read
    assert not [entry for entry in report["not_evaluable"] if entry["kind"] == "role"]


def test_a_scan_of_the_converted_plan_reports_the_custom_findings(tmp_path: Path) -> None:
    rules = tmp_path / "custom.yml"
    rules.write_text(json.dumps(RULES_FILE), encoding="utf-8")
    plan = tmp_path / "plan.json"
    raw = cases.path_of(CASE).read_bytes()
    plan.write_text(json.dumps(convert(load_snapshot(raw)).plan), encoding="utf-8")
    result = _scan(str(plan), "--rules", str(rules))
    report = json.loads(result.stdout)
    fired = {threat["rule_id"] for threat in report["threats"]}
    assert {NO_TRACING.id, NO_RECOVERY.id} <= fired, result.output


def test_relabelling_an_opened_resource_keeps_the_keys_known_not_set() -> None:
    """The snapshot parser relabels before it opens; relabelling a resource that is open
    already keeps what it knows all the same, so that the order of the steps is no
    condition of it."""
    from threatcode.agentcore.collector.convert import NotCollectedValue
    from threatcode.parsers.agentcore_snapshot import mark_not_collected, no_plan_reasons

    parsed = _snapshot(CASE)
    (resource,) = [r for r in parsed.resources if r.resource_type == SECRET]
    before = resource.resolved
    assert before is not None and before.unset
    no_plan_reasons(parsed)
    (listed, *_) = before.keys()
    value = NotCollectedValue(resource.address, (listed,), "the value", "a test")
    mark_not_collected(parsed, [value])
    mark_not_collected(parsed, [NotCollectedValue(resource.address, (), "all", "a test")])
    after = resource.resolved
    assert after is not None and after is not before
    assert after.unset == before.unset and after.rest is not None


@pytest.mark.xfail(
    strict=True,
    reason=(
        "access_adapters._name_properties reads a name under its CloudFormation and its "
        "Terraform property names on every node; on a snapshot, open beyond what the "
        "converter wrote, the CloudFormation name (Name) reads as not collected, and "
        "access._why_not_stated explains the withheld name by it. Fixed when the readers "
        "ask in the dialect of the graph (access_adapters._dialect)"
    ),
)
def test_why_a_withheld_name_is_not_known_is_the_reason_of_that_name(tmp_path: Path) -> None:
    from tests.test_agentcore import test_access_own_references as own
    from tests.test_agentcore.test_access_own_undetermined import BILLING, SUPPORT_MEMORY

    data = own._shared_wildcard_role("billing_memory")
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetMemory"
        and call["parameters"]["memoryId"] == "support_memory-GhIjKl5678"
    )
    (page,) = call["result"]["pages"]
    del page["data"]["memory"]["name"]
    page["withheld"] = ["memory.name"]
    report = own._snapshot_scan(tmp_path, data)
    (sentence,) = {
        row["own_undetermined"] for row in own._snapshot_rows(report, BILLING, SUPPORT_MEMORY)
    }
    assert "could have that text as its name, which is not known" in sentence
    assert NOT_WRITTEN not in sentence

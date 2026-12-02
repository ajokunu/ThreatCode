"""A choice (``Fn::If``) gives a fact only when every option of it gives the same answer.

An option that is unknown, of a shape the fact cannot read, or that names no resource of
the input (a literal, a parameter, ``Fn::ImportValue``) leaves the fact unknown: the
options that can be read do not decide alone. An option that sets nothing gives no
answer, so a property that reads a resource in one branch and is not set in the other
reads that resource (``TestReferences`` in ``test_normalize.py``).

The values are built here in the resolved shape both parsers hand to the hook, at every
path the fact table reads for a reference, and in both dialects; the counterexample the
property test of ``test_normalize_hostile.py`` found is pinned by name, and one template
goes through the command line.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore import test_normalize_support as support
from threatcode.agentcore import model, normalize, tc_facts
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import UNKNOWN, Dialect, derivation_plan
from threatcode.agentcore.tc_facts import DerivedFact, FactType, Reading
from threatcode.cli import cli
from threatcode.ir._build import text_scalar
from threatcode.ir.resolved import (
    Choice,
    ListValue,
    MapValue,
    NodeAttribute,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)

KINDS = tuple(kind for kind in Kind if kind is not Kind.OTHER)
NODE = "Node"
OTHER_NODE = "OtherNode"


def facts(kind: Kind, dialect: Dialect, resolved: MapValue) -> dict[str, Any]:
    """The facts the hook gives a resource of a kind for its resolved properties."""
    names = model.resource_type(kind)
    source = names.cloudformation if dialect is Dialect.CLOUDFORMATION else names.terraform
    found = support.facts_in(normalize.normalize(dialect, source, {}, resolved).properties)
    assert isinstance(found, dict)
    return found


def at(path: str, leaf: Value, dialect: Dialect) -> MapValue:
    """Properties that hold ``leaf`` at a path of the fact table, in a dialect's shape.

    In Terraform a nested block is a list with one item, as a plan writes it.
    """
    first, *rest = path.split(".")
    value = leaf
    for step in reversed(rest):
        if step == "*":
            value = ListValue((value,))
            continue
        mapping = MapValue(((step, value),))
        value = ListValue((mapping,)) if dialect is Dialect.TERRAFORM else mapping
    return MapValue(((first, value),))


def reference(address: str) -> Scalar:
    return Scalar((NodeAttribute(address, "Arn"),))


def unknown(reason: UnknownReason) -> Scalar:
    return Scalar((Unknown(reason),))


# The options of a choice beside a reference that leave the reference untold: a value that
# could not be read, one that is unknown and reads nothing (the counterexample), values
# CloudFormation fills in from outside the template, a literal, and a value of another shape
UNTOLD: dict[str, Value] = {
    "budget": unknown(UnknownReason.BUDGET),
    "transform": unknown(UnknownReason.TRANSFORM),
    "no unknown marks": unknown(UnknownReason.NO_UNKNOWN_MARKS),
    "expression not in plan": unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN),
    "parameter": unknown(UnknownReason.PARAMETER),
    "import": unknown(UnknownReason.IMPORT_VALUE),
    "literal": text_scalar("arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/other"),
    "open mapping": MapValue((), unknown(UnknownReason.BUDGET)),
    "list": ListValue((reference(NODE),)),
}


def _readings(fact_type: FactType) -> list[tuple[Dialect, Kind, DerivedFact, Reading]]:
    return [
        (dialect, kind, fact, reading)
        for dialect in Dialect
        for kind in KINDS
        for fact, reading in derivation_plan(dialect, kind)
        if fact.type is fact_type
    ]


def _id(dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading) -> str:
    return f"{dialect.value}-{kind.value}-{fact.name}-{reading.path}"


REFERENCES = [
    pytest.param(dialect, kind, fact, reading, id=_id(dialect, kind, fact, reading))
    for dialect, kind, fact, reading in _readings(FactType.REFERENCE)
]


def test_there_is_a_reference_reading_of_every_reference_fact_in_both_dialects() -> None:
    """So that the cases below cannot pass by covering nothing."""
    covered = {(dialect, fact.name) for dialect, _, fact, _ in _readings(FactType.REFERENCE)}
    names = {
        fact.name
        for fact in tc_facts.ALL_FACTS
        if fact.type is FactType.REFERENCE and fact.deriver is tc_facts.Deriver.PARSER
    }
    assert names
    assert covered == {(dialect, name) for dialect in Dialect for name in names}


@pytest.mark.parametrize(("dialect", "kind", "fact", "reading"), REFERENCES)
class TestAReferenceUnderAChoice:
    def test_the_reference_alone_names_its_node(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        assert facts(kind, dialect, at(reading.path, reference(NODE), dialect))[fact.name] == NODE

    def test_a_choice_of_a_reference_and_an_untold_option_is_unknown(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        for name, option in UNTOLD.items():
            for options in ((reference(NODE), option), (option, reference(NODE))):
                found = facts(kind, dialect, at(reading.path, Choice(options), dialect))
                assert found[fact.name] == UNKNOWN, name

    def test_a_choice_of_two_references_to_one_node_is_that_node(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        same = Choice((reference(NODE), Scalar((NodeAttribute(NODE, "Id"),))))
        assert facts(kind, dialect, at(reading.path, same, dialect))[fact.name] == NODE

    def test_a_choice_of_references_to_two_nodes_is_unknown(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        two = Choice((reference(NODE), reference(OTHER_NODE)))
        assert facts(kind, dialect, at(reading.path, two, dialect))[fact.name] == UNKNOWN

    def test_a_choice_of_a_reference_and_nothing_set_is_the_reference(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        for options in ((reference(NODE), None), (None, reference(NODE), None)):
            found = facts(kind, dialect, at(reading.path, Choice(options), dialect))
            assert found[fact.name] == NODE

    def test_a_choice_of_choices_is_read_the_same_way(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
    ) -> None:
        hole = UNTOLD["no unknown marks"]
        inner = Choice((reference(NODE), hole))
        found = facts(kind, dialect, at(reading.path, Choice((reference(NODE), inner)), dialect))
        assert found[fact.name] == UNKNOWN
        for inner in (Choice((reference(NODE), None)), Choice((None, None))):
            outer = Choice((reference(NODE), inner))
            assert facts(kind, dialect, at(reading.path, outer, dialect))[fact.name] == NODE


NESTED = [
    case
    for case in REFERENCES
    if "." in case.values[3].path and "*" not in case.values[3].path.split(".")
]


def test_there_are_nested_references_in_both_dialects() -> None:
    assert {case.values[0] for case in NESTED} == set(Dialect)


@pytest.mark.parametrize(("dialect", "kind", "fact", "reading"), NESTED)
def test_a_choice_of_a_block_that_reads_and_one_that_sets_nothing_is_the_reference(
    dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
) -> None:
    """The choice stands above the property, in the mapping or block that holds it."""
    first, *rest = reading.path.split(".")
    empty = MapValue(())
    holder = ListValue((empty,)) if dialect is Dialect.TERRAFORM else empty
    prefix = ".".join([first, *rest[:-1]])
    reads = at(reading.path, reference(NODE), dialect).get(first)
    sets_nothing = at(prefix, holder, dialect).get(first)
    for options in ((reads, sets_nothing), (sets_nothing, reads)):
        found = facts(kind, dialect, MapValue(((first, Choice(options)),)))
        assert found[fact.name] == NODE


def test_the_counterexample_of_the_property_test() -> None:
    """A runtime endpoint's runtime under a choice of a reference and an unknown.

    With a mapping as the other option the fact was unknown; with an unknown scalar, which
    says less, it was the referenced resource, because a value that reads nothing counted
    as no answer.
    """
    role = Scalar((NodeAttribute("Role", ""),))
    budget = MapValue((), unknown(UnknownReason.BUDGET))
    hole = unknown(UnknownReason.NO_UNKNOWN_MARKS)
    kind, dialect = Kind.RUNTIME_ENDPOINT, Dialect.CLOUDFORMATION

    for other in (budget, hole):
        resolved = MapValue((("AgentRuntimeId", Choice((role, other))),))
        assert facts(kind, dialect, resolved)["runtime"] == UNKNOWN, other


# -- Facts of literal text and facts of whether a value is set ------------------------------


def _first_per_kind(field: str) -> list[Any]:
    """One reading per kind and dialect that decides by ``field``, whose fact it alone decides."""
    cases: list[Any] = []
    for dialect in Dialect:
        for kind in KINDS:
            for fact, reading in derivation_plan(dialect, kind):
                if fact.type is FactType.REFERENCE or not getattr(reading, field):
                    continue
                leaf = _leaf(reading)
                decided = facts(kind, dialect, at(reading.path, leaf, dialect))[fact.name]
                if decided == UNKNOWN:
                    # Another reading of the fact leaves it undetermined here
                    continue
                cases.append(
                    pytest.param(
                        dialect, kind, fact, reading, decided, id=_id(dialect, kind, fact, reading)
                    )
                )
                break
    return cases


def _leaf(reading: Reading) -> Value:
    """A value that the reading decides on: its first literal, or any text."""
    return text_scalar(reading.values[0][0] if reading.values else "set")


LITERALS = _first_per_kind("values")
PRESENT = _first_per_kind("present")


def test_there_are_literal_and_presence_cases_in_both_dialects() -> None:
    """So that the cases below cannot pass by covering nothing."""
    for cases in (LITERALS, PRESENT):
        assert {case.values[0] for case in cases} == set(Dialect)


@pytest.mark.parametrize(("dialect", "kind", "fact", "reading", "decided"), LITERALS + PRESENT)
class TestAValueUnderAChoice:
    def test_a_choice_of_the_same_value_is_that_value(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading, decided: Any
    ) -> None:
        same = Choice((_leaf(reading), _leaf(reading)))
        assert facts(kind, dialect, at(reading.path, same, dialect))[fact.name] == decided

    def test_a_choice_of_a_value_and_an_untold_option_is_unknown(
        self, dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading, decided: Any
    ) -> None:
        for name in ("budget", "no unknown marks", "open mapping"):
            for options in ((_leaf(reading), UNTOLD[name]), (UNTOLD[name], _leaf(reading))):
                found = facts(kind, dialect, at(reading.path, Choice(options), dialect))
                assert found[fact.name] == UNKNOWN, (name, decided)


# -- Facts with a rule of their own that read a whole value ---------------------------------

_ANYONE = json.dumps(
    {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}
)
_WHOLE_VALUES: dict[str, Value] = {
    "has_literal_secret_env": MapValue(
        (("PAYMENTS_API_KEY", text_scalar("0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d")),)
    ),
    "permits_everything": text_scalar("permit(principal, action, resource);"),
    "allows_any_principal": text_scalar(_ANYONE),
}
WHOLE = [
    pytest.param(dialect, kind, fact, reading, id=_id(dialect, kind, fact, reading))
    for dialect in Dialect
    for kind in KINDS
    for fact, reading in derivation_plan(dialect, kind)
    if fact.name in _WHOLE_VALUES
]


@pytest.mark.parametrize(("dialect", "kind", "fact", "reading"), WHOLE)
def test_a_value_a_rule_reads_whole_is_judged_only_when_every_option_is(
    dialect: Dialect, kind: Kind, fact: DerivedFact, reading: Reading
) -> None:
    value = _WHOLE_VALUES[fact.name]
    assert facts(kind, dialect, at(reading.path, value, dialect))[fact.name] is True
    same = Choice((value, value))
    assert facts(kind, dialect, at(reading.path, same, dialect))[fact.name] is True
    for name in ("budget", "no unknown marks", "open mapping"):
        for options in ((value, UNTOLD[name]), (UNTOLD[name], value)):
            found = facts(kind, dialect, at(reading.path, Choice(options), dialect))
            assert found[fact.name] == UNKNOWN, name


# -- As a user runs it ----------------------------------------------------------------------


def _template(other_branch: Any, parameters: dict[str, Any]) -> dict[str, Any]:
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }

    def runtime(name: str, role: str) -> dict[str, Any]:
        uri = f"123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/{name}:latest"
        return {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": name,
                "RoleArn": {"Fn::GetAtt": [role, "Arn"]},
                "AgentRuntimeArtifact": {"ContainerConfiguration": {"ContainerUri": uri}},
                "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
            },
        }

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "bedrock-agentcore:InvokeAgentRuntime",
                "Resource": "*",
            }
        ],
    }
    role = {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"UseA": {"Type": "String", "Default": "yes"}, **parameters},
        "Conditions": {"Cond": {"Fn::Equals": [{"Ref": "UseA"}, "yes"]}},
        "Resources": {
            "RoleA": role,
            "RoleB": role,
            "RuntimeA": runtime("runtime_a", "RoleA"),
            "RuntimeB": runtime("runtime_b", "RoleB"),
            "Endpoint": {
                "Type": "AWS::BedrockAgentCore::RuntimeEndpoint",
                "Properties": {
                    "Name": "live",
                    "AgentRuntimeId": {"Fn::If": ["Cond", {"Ref": "RuntimeA"}, other_branch]},
                },
            },
            "EndpointPolicy": {
                "Type": "AWS::BedrockAgentCore::ResourcePolicy",
                "Properties": {
                    "ResourceArn": {"Fn::GetAtt": ["Endpoint", "AgentRuntimeEndpointArn"]},
                    "Policy": json.dumps(policy),
                },
            },
        },
    }


def _policy_findings(path: Path) -> list[str]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--format", "json", "--fail-on", "none"]
    )
    report = json.loads(result.stdout)
    # Under --fail-on none findings do not gate: 0, and never an input error
    assert result.exit_code == 0, (report["coverage"]["errors"], result.output)
    return [
        threat["resource_address"]
        for threat in report["threats"]
        if threat["rule_id"] == "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL"
    ]


@pytest.mark.parametrize(
    ("other_branch", "parameters"),
    [
        pytest.param({"Fn::ImportValue": "other"}, {}, id="import"),
        pytest.param({"Ref": "Other"}, {"Other": {"Type": "String"}}, id="parameter"),
    ],
)
def test_an_endpoint_whose_runtime_a_condition_chooses_is_not_judged_as_one_of_them(
    tmp_path: Path, other_branch: Any, parameters: dict[str, Any]
) -> None:
    """The policy of an endpoint that may belong to a runtime outside the template.

    Which inbound auth that runtime has the template does not say, so the rule that needs
    SigV4 on the resource does not fire. When both branches name RuntimeA it does.
    """
    path = tmp_path / "template.json"
    path.write_text(json.dumps(_template(other_branch, parameters)), encoding="utf-8")
    assert _policy_findings(path) == []

    path.write_text(json.dumps(_template({"Ref": "RuntimeA"}, parameters)), encoding="utf-8")
    assert _policy_findings(path) == ["EndpointPolicy"]

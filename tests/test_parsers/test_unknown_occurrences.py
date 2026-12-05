"""Two unknown parts are equal only when they are the same unknown text.

An unknown part says why it is unknown and what it reads, and neither says what its
text is. A Terraform plan records ``aws_s3_bucket.data.arn`` and
``"${aws_s3_bucket.data.arn}/*"`` as the same read: the two are different text, and a
consumer that compares them must not find them equal. Every unknown part is therefore
an occurrence of its own; only a template parameter and an imported value are the same
text wherever they stand.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from threatcode.ir.graph import InfraGraph
from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.resolved import (
    Occurrence,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    ValueState,
    elements,
    lookup,
    node_scope,
    state_of,
)
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = Path(__file__).parent.parent / "fixtures"
SERVERLESS = "AWS::Serverless-2016-10-31"


def resource(parsed: ParsedOutput, address: str) -> ParsedResource:
    return next(r for r in parsed.resources if r.address == address)


def the_unknown(value: Value | None) -> Unknown:
    assert isinstance(value, Scalar), value
    (segment,) = value.segments
    assert isinstance(segment, Unknown)
    return segment


def template(properties: dict[str, Any], **extra: Any) -> ParsedOutput:
    return CloudFormationParser(resolve=True).parse(
        {
            "Parameters": {"Stage": {"Type": "String"}, "Other": {"Type": "String"}},
            "Mappings": {"M": {"a": {"b": "c"}}},
            "Resources": {"Role": {"Type": "AWS::IAM::Role", "Properties": properties}},
            **extra,
        }
    )


class TestTerraform:
    @pytest.fixture(scope="class")
    @classmethod
    def assumed(cls) -> ParsedOutput:
        plan = json.loads(
            (FIXTURES / "terraform_refs/assumed_policies/plan.json").read_text(encoding="utf-8")
        )
        return TerraformPlanParser(resolve=True).parse(plan)

    def test_an_arn_and_a_pattern_built_on_it_are_not_the_same_value(
        self, assumed: ParsedOutput
    ) -> None:
        # Real output. The source has resources = [arn, "${arn}/*"]: one read, two texts
        policy = resource(assumed, "aws_iam_role_policy.plain")
        document = policy.resolution.policy_document("policy")
        assert isinstance(document, RecoveredDocument)
        bucket, objects = (
            member.value for member in elements(lookup(document.document, "Statement.0.Resource"))
        )
        assert the_unknown(bucket).reads == the_unknown(objects).reads
        assert bucket != objects
        assert hash(bucket) != hash(objects)
        assert len({bucket, objects}) == 2
        # Each is the value it is
        assert bucket == bucket and objects == objects  # noqa: PLR0124
        # What they read is the same node, which is why they must not be equal
        first, second = node_scope(bucket), node_scope(objects)
        assert first is not None and second is not None
        assert first.reference == second.reference

    def test_an_occurrence_names_its_resource_and_its_number(self, assumed: ParsedOutput) -> None:
        policy = resource(assumed, "aws_iam_role_policy.plain")
        occurrence = the_unknown(policy.resolution.attribute("policy")).occurrence
        assert isinstance(occurrence, Occurrence)
        assert occurrence.resource == "aws_iam_role_policy.plain"
        assert occurrence.below == ()
        others = [
            segment.occurrence
            for other in assumed.resources
            if other.resolution is not None
            for path in ("id", "policy", "arn")
            for segment in getattr(other.resolution.attribute(path), "segments", ())
            if isinstance(segment, Unknown)
        ]
        assert len(set(others)) == len(others) > 3

    def test_the_same_plan_gives_the_same_occurrences(self, assumed: ParsedOutput) -> None:
        plan = json.loads(
            (FIXTURES / "terraform_refs/assumed_policies/plan.json").read_text(encoding="utf-8")
        )
        again = TerraformPlanParser(resolve=True).parse(plan)
        for one, other in zip(assumed.resources, again.resources, strict=True):
            assert one.resolution == other.resolution

    def test_two_computed_attributes_of_one_resource_are_not_equal(
        self, assumed: ParsedOutput
    ) -> None:
        bucket = resource(assumed, "aws_s3_bucket.data")
        arn, identifier = bucket.resolution.attribute("arn"), bucket.resolution.attribute("id")
        assert state_of(arn) is state_of(identifier) is ValueState.UNKNOWN
        assert the_unknown(arn).reason is the_unknown(identifier).reason
        assert arn != identifier

    def test_a_plan_without_marks_gives_each_missing_key_its_own_unknown(self) -> None:
        plan = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_x.y",
                            "mode": "managed",
                            "type": "aws_x",
                            "name": "y",
                            "values": {"name": "y", "nested": {"a": 1}},
                        }
                    ]
                }
            }
        }
        thing = TerraformPlanParser(resolve=True).parse(plan).resources[0]
        first, second = thing.resolution.attribute("arn"), thing.resolution.attribute("id")
        assert the_unknown(first).reason is UnknownReason.NO_UNKNOWN_MARKS
        assert first != second
        assert thing.resolution.attribute("arn") == first
        # The mapping below has a rest of its own
        assert thing.resolution.attribute("nested.b") != thing.resolution.attribute("b")


class TestCloudFormation:
    def test_a_parameter_is_the_same_text_wherever_it_stands(self) -> None:
        role = resource(
            template({"A": {"Ref": "Stage"}, "B": {"Ref": "Stage"}, "C": {"Ref": "Other"}}),
            "Role",
        )
        assert role.resolution.attribute("A") == role.resolution.attribute("B")
        assert the_unknown(role.resolution.attribute("A")).occurrence is None
        assert role.resolution.attribute("A") != role.resolution.attribute("C")

    def test_an_import_under_a_known_name_is_the_same_text(self) -> None:
        role = resource(
            template(
                {
                    "A": {"Fn::ImportValue": "shared-arn"},
                    "B": {"Fn::ImportValue": "shared-arn"},
                    "C": {"Fn::ImportValue": {"Fn::Sub": "${Stage}-arn"}},
                    "D": {"Fn::ImportValue": {"Fn::Sub": "${Stage}-arn"}},
                }
            ),
            "Role",
        )
        assert role.resolution.attribute("A") == role.resolution.attribute("B")
        # A name that is built is not known: nothing says the two imports are the same
        assert role.resolution.attribute("C") != role.resolution.attribute("D")

    @pytest.mark.parametrize(
        "value",
        [
            {"Fn::FindInMap": ["M", "a", "b"]},
            {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            {"Ref": "Undefined"},
            "{{resolve:ssm:/name}}",
            {"Fn::Join": ["", ["a", {"Ref": "AWS::NoValue"}]]},
        ],
        ids=["find_in_map", "select", "undefined", "dynamic_reference", "not_documented"],
    )
    def test_what_is_written_the_same_way_twice_is_two_unknown_parts(self, value: Any) -> None:
        role = resource(template({"A": value, "B": value}), "Role")
        first, second = role.resolution.attribute("A"), role.resolution.attribute("B")
        assert state_of(first) is ValueState.UNKNOWN
        assert the_unknown(first).reason is the_unknown(second).reason
        assert the_unknown(first).detail == the_unknown(second).detail
        assert first != second

    def test_keys_that_a_transform_may_set_are_each_their_own_unknown(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": SERVERLESS,
                "Resources": {
                    "Fn": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {"Handler": "h"},
                    }
                },
            }
        )
        function = resource(parsed, "Fn")
        role, runtime = (
            function.resolution.attribute("Role"),
            function.resolution.attribute("Runtime"),
        )
        assert the_unknown(role).reason is UnknownReason.TRANSFORM
        assert role != runtime
        assert function.resolution.attribute("Role") == role
        below = the_unknown(role).occurrence
        assert below is not None and below.below == ("Role",)

    def test_what_lies_below_an_unknown_value_is_the_part_at_that_path(self) -> None:
        role = resource(template({"Policy": {"Fn::FindInMap": ["M", "a", "b"]}}), "Role")
        whole = role.resolution.attribute("Policy")
        statement, version = (
            role.resolution.attribute("Policy.Statement"),
            role.resolution.attribute("Policy.Version"),
        )
        assert state_of(statement) is ValueState.UNKNOWN
        assert statement != version and statement != whole
        assert role.resolution.attribute("Policy.Statement") == statement
        occurrence = the_unknown(statement).occurrence
        assert occurrence is not None and occurrence.below == ("Statement",)
        assert the_unknown(statement).reason is the_unknown(whole).reason

    def test_every_attribute_of_a_resource_that_is_unknown_as_a_whole_is_its_own(self) -> None:
        parsed = template({"RoleName": "r"}, Transform="MyMacro")
        role = resource(parsed, "Role")
        assert role.resolution.unresolved is not None
        assert role.resolution.attribute("RoleName") != role.resolution.attribute("Policies")
        assert role.resolution.attribute("Policies.0") != role.resolution.attribute("Policies.1")
        node = InfraGraph.from_parsed(parsed).get_node("Role")
        assert node is not None
        assert node.resolution.attribute("RoleName") == role.resolution.attribute("RoleName")

    def test_two_resources_do_not_share_an_unknown(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Mappings": {"M": {"a": {"b": "c"}}},
                "Resources": {
                    name: {
                        "Type": "AWS::IAM::Role",
                        "Properties": {"A": {"Fn::FindInMap": ["M", "a", "b"]}},
                    }
                    for name in ("One", "Two")
                },
            }
        )
        one, two = resource(parsed, "One"), resource(parsed, "Two")
        assert one.resolution.attribute("A") != two.resolution.attribute("A")
        first, second = (
            the_unknown(one.resolution.attribute("A")),
            the_unknown(two.resolution.attribute("A")),
        )
        assert first.occurrence == Occurrence("One", 0)
        assert second.occurrence == Occurrence("Two", 0)


class TestRawTerraform:
    def test_two_expressions_are_two_unknown_parts(self) -> None:
        parsed = TerraformHCLParser(resolve=True).parse(
            {"resource": [{"aws_x": {"y": {"a": "${var.a}", "b": "${var.a}", "n": 1}}}]}
        )
        (thing,) = parsed.resources
        assert state_of(thing.resolution.attribute("a")) is ValueState.UNKNOWN
        assert thing.resolution.attribute("a") != thing.resolution.attribute("b")
        assert thing.resolution.attribute("n") == thing.resolution.attribute("n")


class TestResourcesNoParserResolved:
    def test_a_resource_no_parser_resolved_has_no_resolution(self) -> None:
        # 1.0.0 resolves no unit without an AgentCore resource, and nothing is read from
        # raw properties in place of a resolution
        resource = ParsedResource(
            resource_type="custom_widget",
            address="custom_widget.a",
            name="a",
            provider="custom",
            properties=["oops"],  # type: ignore[arg-type]
        )
        assert resource.resolution is None

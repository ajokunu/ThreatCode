"""Tests for CloudFormation reference resolution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from threatcode.ir.edges import EdgeType
from threatcode.ir.graph import InfraGraph
from threatcode.ir.values import (
    MAX_ALTERNATIVES,
    Access,
    Certainty,
    Choice,
    Element,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    Scalar,
    Segment,
    Unknown,
    UnknownReason,
    Value,
    ValueState,
    budget_for,
    elements,
    text_scalar,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.cloudformation_refs import PSEUDO_PARAMETERS, TemplateResolver

FIXTURES = Path(__file__).parent.parent / "fixtures"
TWINS = [
    ("cloudformation_refs/policies.yml", "cloudformation_refs/policies.template.json"),
    ("agentcore/for_each_roles/template.yml", "agentcore/for_each_roles/template.json"),
]

TEMPLATE: dict[str, Any] = {
    "Parameters": {"Stage": {"Type": "String", "Default": "dev"}},
    "Resources": {
        "Bucket": {"Type": "AWS::S3::Bucket"},
        "Queue": {"Type": "AWS::SQS::Queue"},
        "Role": {"Type": "AWS::IAM::Role"},
    },
}

BUCKET_REF = NodeAttribute("Bucket", "", Access.REF)
BUCKET_ARN = NodeAttribute("Bucket", "Arn", Access.GET_ATT)
QUEUE_ARN = NodeAttribute("Queue", "Arn", Access.GET_ATT)
STAGE = Unknown(UnknownReason.PARAMETER, "Stage")


def _resolve(value: Any) -> Value | None:
    """Resolve one property value against TEMPLATE."""
    resolver = TemplateResolver(TEMPLATE, budget_for(value))
    return resolver.resolve_properties({"Property": value}).get("Property")


def _segments(value: Any) -> tuple[Segment, ...]:
    resolved = _resolve(value)
    assert isinstance(resolved, Scalar), resolved
    return resolved.segments


def _conditional(reference: NodeAttribute) -> NodeAttribute:
    return NodeAttribute(
        reference.address, reference.attribute, reference.access, Certainty.CONDITIONAL
    )


class TestRef:
    def test_ref_to_a_resource_records_that_ref_was_used(self) -> None:
        assert _segments({"Ref": "Bucket"}) == (BUCKET_REF,)

    def test_ref_to_a_parameter_is_unknown_even_with_a_default(self) -> None:
        assert _segments({"Ref": "Stage"}) == (STAGE,)

    @pytest.mark.parametrize("name", sorted(PSEUDO_PARAMETERS))
    def test_ref_to_a_pseudo_parameter_is_its_own_segment(self, name: str) -> None:
        assert _segments({"Ref": name}) == (PseudoParameter(name),)

    def test_no_value_removes_the_property(self) -> None:
        assert _resolve({"Ref": "AWS::NoValue"}) is None
        assert _resolve([{"Ref": "AWS::NoValue"}, "kept"]) == ListValue((text_scalar("kept"),))

    def test_ref_to_an_undefined_name_is_unknown(self) -> None:
        assert _segments({"Ref": "Missing"}) == (
            Unknown(UnknownReason.UNDEFINED_REFERENCE, "Missing"),
        )

    def test_ref_with_an_argument_that_is_not_a_name_is_malformed(self) -> None:
        assert _segments({"Ref": ["Bucket"]}) == (
            Unknown(UnknownReason.MALFORMED_INTRINSIC, "Ref"),
        )


class TestGetAtt:
    @pytest.mark.parametrize(
        "argument", [["Bucket", "Arn"], "Bucket.Arn"], ids=["list_form", "text_form"]
    )
    def test_both_forms_give_the_same_node_attribute(self, argument: Any) -> None:
        assert _segments({"Fn::GetAtt": argument}) == (BUCKET_ARN,)

    def test_only_the_first_dot_separates_resource_and_attribute(self) -> None:
        assert _segments({"Fn::GetAtt": "Bucket.Endpoint.Address"}) == (
            NodeAttribute("Bucket", "Endpoint.Address", Access.GET_ATT),
        )

    def test_get_att_on_an_undefined_resource_is_unknown(self) -> None:
        assert _segments({"Fn::GetAtt": ["Generated", "Arn"]}) == (
            Unknown(UnknownReason.UNDEFINED_REFERENCE, "Generated.Arn"),
        )

    def test_an_attribute_name_from_a_parameter_still_reads_the_resource(self) -> None:
        assert _segments({"Fn::GetAtt": ["Bucket", {"Ref": "Stage"}]}) == (
            Unknown(
                UnknownReason.UNSUPPORTED_INTRINSIC,
                "Fn::GetAtt",
                (NodeAttribute("Bucket", "", Access.GET_ATT),),
            ),
        )

    @pytest.mark.parametrize("argument", ["NoDot", ["one"], ["a", "b", "c"], 7, [3, "Arn"]])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::GetAtt": argument}) == (
            Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt"),
        )


class TestSub:
    def test_text_form_gives_literal_and_node_attribute_segments_in_order(self) -> None:
        assert _segments({"Fn::Sub": "arn:${AWS::Partition}:s3:::${Bucket}/${Stage}/*"}) == (
            Literal("arn:"),
            PseudoParameter("AWS::Partition"),
            Literal(":s3:::"),
            BUCKET_REF,
            Literal("/"),
            STAGE,
            Literal("/*"),
        )

    def test_a_dotted_name_is_get_att(self) -> None:
        assert _segments({"Fn::Sub": "${Bucket.Arn}/*"}) == (BUCKET_ARN, Literal("/*"))

    def test_an_exclamation_mark_keeps_the_variable_as_literal_text(self) -> None:
        assert _segments({"Fn::Sub": "arn:aws:s3:::home/${!aws:username}/*"}) == (
            Literal("arn:aws:s3:::home/${aws:username}/*"),
        )

    def test_the_variable_map_wins_over_template_names(self) -> None:
        value = {
            "Fn::Sub": [
                "${Bucket}:${Extra}:${Queue}",
                {"Bucket": "literal-name", "Extra": {"Fn::GetAtt": ["Queue", "Arn"]}},
            ]
        }
        assert _segments(value) == (
            Literal("literal-name:"),
            QUEUE_ARN,
            Literal(":"),
            NodeAttribute("Queue", "", Access.REF),
        )

    def test_text_without_variables_is_literal(self) -> None:
        assert _segments({"Fn::Sub": "plain"}) == (Literal("plain"),)

    @pytest.mark.parametrize("argument", [7, ["text", "not a map"], [7, {}], {"a": "b"}])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::Sub": argument}) == (
            Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),
        )


class TestJoin:
    def test_members_are_joined_with_the_delimiter(self) -> None:
        value = {"Fn::Join": [":", ["arn", {"Ref": "AWS::Partition"}, "s3", "", ""]]}
        assert _segments(value) == (
            Literal("arn:"),
            PseudoParameter("AWS::Partition"),
            Literal(":s3::"),
        )

    def test_join_over_get_att_gives_node_attribute_then_literal(self) -> None:
        value = {"Fn::Join": ["", [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/*"]]}
        assert _segments(value) == (BUCKET_ARN, Literal("/*"))

    def test_join_and_sub_spell_the_same_value_the_same_way(self) -> None:
        joined = {
            "Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ":s3:::", {"Ref": "Bucket"}]]
        }
        substituted = {"Fn::Sub": "arn:${AWS::Partition}:s3:::${Bucket}"}
        assert _resolve(joined) == _resolve(substituted)

    def test_a_member_list_that_comes_from_a_function_is_unknown_with_what_it_reads(self) -> None:
        value = {"Fn::Join": [",", {"Fn::Split": [",", {"Fn::GetAtt": ["Bucket", "Arn"]}]}]}
        assert _segments(value) == (
            Unknown(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::Join", (BUCKET_ARN,)),
        )

    @pytest.mark.parametrize("argument", ["text", [":"], [7, ["a"]], [":", ["a"], "extra"]])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::Join": argument}) == (
            Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),
        )


class TestIf:
    def test_both_branches_are_kept_and_marked_conditional(self) -> None:
        value = {"Fn::If": ["IsProd", {"Fn::GetAtt": ["Bucket", "Arn"]}, {"Ref": "Queue"}]}
        assert _resolve(value) == Choice(
            (
                Scalar((_conditional(BUCKET_ARN),)),
                Scalar((NodeAttribute("Queue", "", Access.REF, Certainty.CONDITIONAL),)),
            )
        )

    def test_a_no_value_branch_is_an_option_of_none(self) -> None:
        value = {"Fn::If": ["IsProd", "set", {"Ref": "AWS::NoValue"}]}
        assert _resolve(value) == Choice((text_scalar("set"), None))

    def test_two_no_value_branches_leave_the_property_unset(self) -> None:
        value = {"Fn::If": ["IsProd", {"Ref": "AWS::NoValue"}, {"Ref": "AWS::NoValue"}]}
        assert _resolve(value) is None

    def test_nested_ifs_are_one_choice(self) -> None:
        value = {"Fn::If": ["A", "x", {"Fn::If": ["B", "y", "z"]}]}
        assert _resolve(value) == Choice((text_scalar("x"), text_scalar("y"), text_scalar("z")))

    def test_an_if_inside_a_join_gives_one_scalar_per_branch(self) -> None:
        value = {
            "Fn::Join": [
                "",
                [{"Fn::GetAtt": ["Bucket", "Arn"]}, {"Fn::If": ["IsProd", "/prod/*", "/dev/*"]}],
            ]
        }
        assert _resolve(value) == Choice(
            (
                Scalar((BUCKET_ARN, Literal("/prod/*"))),
                Scalar((BUCKET_ARN, Literal("/dev/*"))),
            )
        )

    def test_members_of_a_list_under_an_if_are_not_definite(self) -> None:
        value = [
            {"Fn::GetAtt": ["Bucket", "Arn"]},
            {"Fn::If": ["IsProd", {"Fn::GetAtt": ["Queue", "Arn"]}, {"Ref": "AWS::NoValue"}]},
        ]
        assert elements(_resolve(value)) == (
            Element(Scalar((BUCKET_ARN,)), True),
            Element(Scalar((_conditional(QUEUE_ARN),)), False),
        )

    def test_more_combinations_than_are_followed_collapse_into_one_unknown(self) -> None:
        branches = MAX_ALTERNATIVES.bit_length()  # 2 ** branches > MAX_ALTERNATIVES
        members: list[Any] = [
            {"Fn::If": [f"C{i}", {"Fn::GetAtt": ["Bucket", "Arn"]}, f"literal{i}"]}
            for i in range(branches)
        ]
        segments = _segments({"Fn::Join": ["", members]})
        assert segments == (
            Unknown(UnknownReason.TOO_MANY_ALTERNATIVES, "Fn::Join", (_conditional(BUCKET_ARN),)),
        )

    @pytest.mark.parametrize("argument", ["IsProd", ["IsProd", "only one branch"], {}])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::If": argument}) == (
            Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::If"),
        )


class TestNotResolvableInsideTheTemplate:
    def test_import_value_names_the_export(self) -> None:
        assert _segments({"Fn::ImportValue": "shared-bucket-arn"}) == (
            Unknown(UnknownReason.IMPORT_VALUE, "shared-bucket-arn"),
        )

    def test_import_value_of_a_built_name_keeps_what_it_reads(self) -> None:
        value = {"Fn::ImportValue": {"Fn::Sub": "${Bucket}-arn"}}
        assert _segments(value) == (Unknown(UnknownReason.IMPORT_VALUE, "", (BUCKET_REF,)),)

    def test_find_in_map_names_the_map(self) -> None:
        assert _segments({"Fn::FindInMap": ["Accounts", "audit", "Id"]}) == (
            Unknown(UnknownReason.FIND_IN_MAP, "Accounts"),
        )

    @pytest.mark.parametrize(
        "function",
        ["Fn::Select", "Fn::Split", "Fn::Base64", "Fn::GetAZs", "Fn::Cidr", "Fn::ToJsonString"],
    )
    def test_other_functions_are_unknown_with_what_they_read(self, function: str) -> None:
        value = {function: [0, [{"Fn::GetAtt": ["Bucket", "Arn"]}, {"Ref": "Queue"}]]}
        assert _segments(value) == (
            Unknown(
                UnknownReason.UNSUPPORTED_INTRINSIC,
                function,
                (BUCKET_ARN, NodeAttribute("Queue", "", Access.REF)),
            ),
        )

    def test_an_unknown_part_keeps_its_place_between_literals(self) -> None:
        value = {"Fn::Join": ["", ["arn:aws:s3:::", {"Fn::ImportValue": "name"}, "/*"]]}
        assert _segments(value) == (
            Literal("arn:aws:s3:::"),
            Unknown(UnknownReason.IMPORT_VALUE, "name"),
            Literal("/*"),
        )


class TestPlainValues:
    def test_scalars_are_their_json_text(self) -> None:
        assert _resolve({"a": True, "b": 30, "c": "x", "d": None}) == MapValue(
            (("a", text_scalar("true")), ("b", text_scalar("30")), ("c", text_scalar("x")))
        )

    def test_a_statement_condition_is_a_mapping_not_an_intrinsic(self) -> None:
        value = {"Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}}}
        resolved = _resolve(value)
        assert isinstance(resolved, MapValue)
        assert resolved.keys() == ("Condition",)

    def test_a_mapping_with_more_than_one_key_is_never_an_intrinsic(self) -> None:
        resolved = _resolve({"Ref": "Bucket", "Other": "x"})
        assert resolved == MapValue((("Ref", text_scalar("Bucket")), ("Other", text_scalar("x"))))

    def test_properties_that_are_not_a_mapping_resolve_to_nothing(self) -> None:
        resolver = TemplateResolver(TEMPLATE, budget_for(TEMPLATE))
        assert resolver.resolve_properties("oops") == MapValue()
        assert resolver.resolve_properties(None) == MapValue()


# -- Fixtures ------------------------------------------------------------------------------


def _resource(parsed: ParsedOutput, address: str) -> ParsedResource:
    return next(r for r in parsed.resources if r.address == address)


@pytest.fixture(scope="module")
def policies() -> ParsedOutput:
    return detect_and_parse(FIXTURES / "cloudformation_refs" / "policies.yml")


@pytest.mark.parametrize(("yaml_twin", "json_twin"), TWINS)
def test_yaml_and_json_twins_resolve_to_identical_segments(yaml_twin: str, json_twin: str) -> None:
    short_form = detect_and_parse(FIXTURES / yaml_twin)
    cdk_shape = detect_and_parse(FIXTURES / json_twin)
    assert [r.address for r in short_form.resources] == [r.address for r in cdk_shape.resources]
    for ours, theirs in zip(short_form.resources, cdk_shape.resources):
        assert ours.resolved is not None
        assert ours.resolved == theirs.resolved, ours.address
        assert ours.references == theirs.references, ours.address
    # The twins are not the same text: the comparison is between two spellings
    assert any(r.references for r in short_form.resources)


class TestPolicyDocumentsInProperties:
    def test_inline_policy_resource_built_with_sub_over_get_att(
        self, policies: ParsedOutput
    ) -> None:
        role = _resource(policies, "AppRole")
        statement = ("Policies", 0, "PolicyDocument", "Statement", 0)
        assert role.attribute((*statement, "Resource", 0)) == Scalar(
            (
                NodeAttribute("DataBucket", "Arn", Access.GET_ATT),
                Literal("/"),
                Unknown(UnknownReason.PARAMETER, "Prefix"),
                Literal("/*"),
            )
        )
        assert role.attribute((*statement, "Resource", 1)) == Scalar(
            (
                Literal("arn:"),
                PseudoParameter("AWS::Partition"),
                Literal(":s3:::"),
                NodeAttribute("DataBucket", "", Access.REF),
            )
        )
        assert role.attribute((*statement, "Resource", 2)) == text_scalar(
            "arn:aws:s3:::home-bucket/${aws:username}/*"
        )
        assert role.attribute((*statement, "Action")) == ListValue(
            (text_scalar("s3:GetObject"), text_scalar("s3:PutObject"))
        )

    def test_bucket_policy_resource_built_with_join_over_get_att(
        self, policies: ParsedOutput
    ) -> None:
        policy = _resource(policies, "DataBucketPolicy")
        statement = ("PolicyDocument", "Statement", 0)
        assert policy.attribute((*statement, "Resource")) == Scalar(
            (NodeAttribute("DataBucket", "Arn", Access.GET_ATT), Literal("/*"))
        )
        assert policy.attribute((*statement, "Principal", "AWS")) == Scalar(
            (NodeAttribute("AppRole", "Arn", Access.GET_ATT),)
        )

    def test_statement_under_a_condition_is_a_choice(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        resource = role.attribute("Policies.0.PolicyDocument.Statement.1.Resource")
        queue = NodeAttribute("JobsQueue", "Arn", Access.GET_ATT, Certainty.CONDITIONAL)
        assert resource == Choice((Scalar((queue,)), None))
        assert elements(resource) == (Element(Scalar((queue,)), False),)

    def test_sub_with_a_variable_map(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        assert role.attribute("Policies.0.PolicyDocument.Statement.2.Resource") == Scalar(
            (
                Literal("arn:aws:logs:"),
                PseudoParameter("AWS::Region"),
                Literal(":"),
                PseudoParameter("AWS::AccountId"),
                Literal(":log-group:/app/"),
                NodeAttribute("JobsQueue", "QueueName", Access.GET_ATT),
                Literal(":*"),
            )
        )

    def test_condition_values_are_resolved(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        condition = ("Policies", 0, "PolicyDocument", "Statement", 3, "Condition")
        assert role.attribute((*condition, "ArnEquals", "kms:ResourceArn")) == Scalar(
            (NodeAttribute("DataKey", "Arn", Access.GET_ATT),)
        )
        assert role.attribute((*condition, "StringEquals", "aws:ResourceAccount")) == Scalar(
            (Unknown(UnknownReason.FIND_IN_MAP, "Accounts"),)
        )

    def test_import_value_is_unknown_with_a_reason(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        resource = role.attribute("Policies.0.PolicyDocument.Statement.4.Resource")
        assert resource == Scalar((Unknown(UnknownReason.IMPORT_VALUE, "shared-bucket-arn"),))

    def test_assume_role_policy_document(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        statement = ("AssumeRolePolicyDocument", "Statement", 0)
        assert role.attribute((*statement, "Principal", "Service")) == text_scalar(
            "ecs-tasks.amazonaws.com"
        )
        assert role.attribute(
            (*statement, "Condition", "StringEquals", "aws:SourceAccount")
        ) == Scalar((PseudoParameter("AWS::AccountId"),))

    def test_managed_policy_document_and_its_attachment(self, policies: ParsedOutput) -> None:
        managed = _resource(policies, "ReadPolicy")
        assert managed.attribute("PolicyDocument.Statement.0.Resource") == ListValue(
            (
                Scalar((NodeAttribute("DataBucket", "Arn", Access.GET_ATT),)),
                Scalar((NodeAttribute("DataBucket", "Arn", Access.GET_ATT), Literal("/*"))),
            )
        )
        role = _resource(policies, "AppRole")
        assert role.attribute("ManagedPolicyArns.0") == Scalar(
            (NodeAttribute("ReadPolicy", "", Access.REF),)
        )
        assert role.references[("ManagedPolicyArns", 0)] == (
            NodeAttribute("ReadPolicy", "", Access.REF),
        )

    def test_three_states(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        assert role.attribute_state("Policies.0.PolicyName") is ValueState.KNOWN
        assert role.attribute_state("ManagedPolicyArns.0") is ValueState.UNKNOWN
        assert role.attribute_state("PermissionsBoundary") is ValueState.ABSENT


class TestReferencesAndEdges:
    def test_references_name_the_path_and_the_node(self, policies: ParsedOutput) -> None:
        policy = _resource(policies, "WritePolicy")
        assert policy.references == {
            ("Roles", 0): (NodeAttribute("AppRole", "", Access.REF),),
            ("PolicyDocument", "Statement", 0, "Resource"): (
                NodeAttribute("JobsQueue", "Arn", Access.GET_ATT),
            ),
        }

    def test_each_agent_refers_to_its_own_role_and_memory_only(self) -> None:
        parsed = detect_and_parse(FIXTURES / "agentcore" / "for_each_roles" / "template.yml")
        for agent in ("Billing", "Support"):
            runtime = _resource(parsed, f"{agent}Runtime")
            assert runtime.references == {
                ("RoleArn",): (NodeAttribute(f"{agent}Role", "Arn", Access.GET_ATT),),
                ("EnvironmentVariables", "MEMORY_ID"): (
                    NodeAttribute(f"{agent}Memory", "MemoryId", Access.GET_ATT),
                ),
            }
            role = _resource(parsed, f"{agent}Role")
            assert {ref.address for refs in role.references.values() for ref in refs} == {
                f"{agent}Memory"
            }

    def test_references_do_not_become_dependency_edges(self, policies: ParsedOutput) -> None:
        # CloudFormation dependencies stay what DependsOn declares; see the parser docstring
        assert all(r.dependencies == [] for r in policies.resources)
        graph = InfraGraph.from_parsed(policies)
        assert [e for e in graph.edges if e.edge_type is EdgeType.DEPENDENCY] == []

    def test_depends_on_is_still_a_dependency(self) -> None:
        template = {
            "Resources": {
                "A": {"Type": "AWS::S3::Bucket"},
                "B": {
                    "Type": "AWS::SQS::Queue",
                    "DependsOn": "A",
                    "Properties": {"QueueName": {"Ref": "A"}},
                },
            }
        }
        parsed = CloudFormationParser().parse(template)
        b = _resource(parsed, "B")
        assert b.dependencies == ["A"]
        assert b.references == {("QueueName",): (NodeAttribute("A", "", Access.REF),)}

    def test_graph_nodes_carry_references_and_resolved_values(self, policies: ParsedOutput) -> None:
        graph = InfraGraph.from_parsed(policies)
        node = graph.get_node("DataBucketPolicy")
        assert node is not None
        assert node.references[("Bucket",)] == (NodeAttribute("DataBucket", "", Access.REF),)
        assert node.attribute_state("Bucket") is ValueState.UNKNOWN
        assert node.attribute_state("PolicyDocument.Version") is ValueState.KNOWN

    def test_two_resources_that_refer_to_each_other(self) -> None:
        template = {
            "Resources": {
                "A": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"Peer": {"Fn::GetAtt": ["B", "Arn"]}},
                },
                "B": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"Peer": {"Fn::GetAtt": ["A", "Arn"]}},
                },
            }
        }
        parsed = CloudFormationParser().parse(template)
        assert _resource(parsed, "A").references == {
            ("Peer",): (NodeAttribute("B", "Arn", Access.GET_ATT),)
        }
        assert _resource(parsed, "B").references == {
            ("Peer",): (NodeAttribute("A", "Arn", Access.GET_ATT),)
        }


class TestParserEdges:
    @pytest.mark.parametrize("properties", [7, "text", ["a"]])
    def test_properties_that_are_not_a_mapping_resolve_to_nothing(self, properties: Any) -> None:
        # The parser passes such properties on as it always did; nothing is resolved
        template = {"Resources": {"A": {"Type": "AWS::S3::Bucket", "Properties": properties}}}
        (resource,) = CloudFormationParser().parse(template).resources
        assert resource.properties == properties
        assert resource.resolved == MapValue()
        assert resource.references == {}

    @pytest.mark.parametrize("properties", [None, {}, [], "", 0])
    def test_empty_properties_are_no_properties(self, properties: Any) -> None:
        template = {"Resources": {"A": {"Type": "AWS::S3::Bucket", "Properties": properties}}}
        (resource,) = CloudFormationParser().parse(template).resources
        assert resource.properties == {}
        assert resource.resolved == MapValue()
        assert resource.references == {}

    def test_truncation_is_reported(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import threatcode.ir.values as values_module

        monkeypatch.setattr(values_module, "BASE_BUDGET", 5)
        monkeypatch.setattr(values_module, "BUDGET_PER_INPUT_VALUE", 0)
        template = {
            "Resources": {
                "A": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"Tags": [str(i) for i in range(50)]},
                }
            }
        }
        with caplog.at_level("WARNING"):
            parsed = CloudFormationParser().parse(template, source_path="big.yml")
        assert parsed.metadata["resolution_truncated"] is True
        assert "big.yml holds more values than are resolved" in caplog.text

    def test_an_ordinary_template_is_not_truncated(self, policies: ParsedOutput) -> None:
        assert "resolution_truncated" not in policies.metadata

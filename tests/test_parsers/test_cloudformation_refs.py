"""Tests for CloudFormation reference resolution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.values_support import (
    graph_sentences,
    graph_truncated,
    parse_resolved,
    truncated_nodes,
    unknown,
)
from threatcode.ir._build import (
    MAX_ALTERNATIVES,
    Complete,
    budget_for,
    text_scalar,
    whole_unknown,
)
from threatcode.ir.graph import InfraGraph
from threatcode.ir.policy_documents import DocumentChoice, OpaqueDocument, RenderedDocument
from threatcode.ir.resolved import (
    Access,
    Certainty,
    Choice,
    Element,
    GapReason,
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
    elements,
    lookup,
    reads_of,
)
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.cloudformation_refs import (
    LANGUAGE_EXTENSIONS,
    PSEUDO_PARAMETERS,
    SERVERLESS,
    TemplateResolver,
    holds_agentcore,
    template_transforms,
)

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
STAGE = unknown(UnknownReason.PARAMETER, "Stage")


def _properties(resolver: TemplateResolver, properties: Any) -> MapValue:
    """Resolve the properties of a resource that nothing writes into."""
    return resolver.resolve_properties(properties, "Role", Complete.STATED_IN_FULL)


def _resolve(value: Any) -> Value | None:
    """Resolve one property value against TEMPLATE."""
    resolver = TemplateResolver(TEMPLATE, budget_for(value))
    return _properties(resolver, {"Property": value}).get("Property")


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
            unknown(UnknownReason.UNDEFINED_REFERENCE, "Missing"),
        )

    def test_ref_with_an_argument_that_is_not_a_name_is_malformed(self) -> None:
        assert _segments({"Ref": ["Bucket"]}) == (
            unknown(UnknownReason.MALFORMED_INTRINSIC, "Ref"),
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
            unknown(UnknownReason.UNDEFINED_REFERENCE, "Generated.Arn"),
        )

    def test_an_attribute_name_from_a_parameter_still_reads_the_resource(self) -> None:
        assert _segments({"Fn::GetAtt": ["Bucket", {"Ref": "Stage"}]}) == (
            unknown(
                UnknownReason.UNSUPPORTED_INTRINSIC,
                "Fn::GetAtt",
                (NodeAttribute("Bucket", "", Access.GET_ATT),),
            ),
        )

    @pytest.mark.parametrize("argument", ["NoDot", ["one"], ["a", "b", "c"], 7, [3, "Arn"]])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::GetAtt": argument}) == (
            unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt"),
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
            unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),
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

    @pytest.mark.parametrize(
        "value",
        [
            {"Fn::Join": [",", ["a", {"Ref": "AWS::NoValue"}, "b"]]},
            {"Fn::Join": [",", [{"Ref": "AWS::NoValue"}]]},
            {"Fn::Sub": ["${A}-${B}", {"A": "a", "B": {"Ref": "AWS::NoValue"}}]},
            {"Fn::Sub": "a-${AWS::NoValue}-b"},
        ],
        ids=["join", "join_of_one", "sub_variable", "sub_text"],
    )
    def test_no_value_where_text_stands_is_not_documented_so_it_is_not_guessed(
        self, value: Any
    ) -> None:
        # CloudFormation may drop the member, its delimiter or the whole value: the
        # documentation of Fn::Join and of AWS::NoValue does not say
        (unknown,) = _segments(value)
        assert isinstance(unknown, Unknown)
        assert unknown.reason is UnknownReason.NOT_DOCUMENTED
        assert unknown.detail.startswith("AWS::NoValue inside Fn::")
        assert "does not state" in unknown.explanation

    def test_no_value_under_a_condition_makes_the_join_unknown_and_keeps_what_it_reads(
        self,
    ) -> None:
        member = {"Fn::If": ["IsProd", {"Fn::GetAtt": ["Queue", "Arn"]}, {"Ref": "AWS::NoValue"}]}
        (unknown,) = _segments({"Fn::Join": [",", [{"Ref": "Bucket"}, member, "b"]]})
        assert isinstance(unknown, Unknown)
        assert unknown.reason is UnknownReason.NOT_DOCUMENTED
        assert unknown.reads == (BUCKET_REF, _conditional(QUEUE_ARN))

    def test_a_member_list_that_comes_from_a_function_is_unknown_with_what_it_reads(self) -> None:
        value = {"Fn::Join": [",", {"Fn::Split": [",", {"Fn::GetAtt": ["Bucket", "Arn"]}]}]}
        assert _segments(value) == (
            unknown(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::Join", (BUCKET_ARN,)),
        )

    @pytest.mark.parametrize("argument", ["text", [":"], [7, ["a"]], [":", ["a"], "extra"]])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::Join": argument}) == (
            unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),
        )


class TestIf:
    def test_both_branches_are_kept_and_marked_conditional(self) -> None:
        value = {"Fn::If": ["IsProd", {"Fn::GetAtt": ["Bucket", "Arn"]}, {"Ref": "Queue"}]}
        assert _resolve(value) == Choice(
            (
                Scalar((_conditional(BUCKET_ARN),)),
                Scalar((NodeAttribute("Queue", "", Access.REF, Certainty.CONDITIONAL),)),
            ),
            "IsProd",
        )

    def test_a_no_value_branch_is_an_option_of_none(self) -> None:
        value = {"Fn::If": ["IsProd", "set", {"Ref": "AWS::NoValue"}]}
        assert _resolve(value) == Choice((text_scalar("set"), None), "IsProd")

    def test_two_no_value_branches_leave_the_property_unset(self) -> None:
        value = {"Fn::If": ["IsProd", {"Ref": "AWS::NoValue"}, {"Ref": "AWS::NoValue"}]}
        assert _resolve(value) is None

    def test_nested_ifs_are_one_choice(self) -> None:
        value = {"Fn::If": ["A", "x", {"Fn::If": ["B", "y", "z"]}]}
        # Of its own: one condition does not decide it (ir.Choice.condition)
        assert _resolve(value) == Choice((text_scalar("x"), text_scalar("y"), text_scalar("z")))

    def test_a_choice_names_its_condition_where_the_condition_alone_decides(self) -> None:
        """The true branch first, then the false one: the order the condition picks in."""
        assert _resolve({"Fn::If": ["A", "x", "y"]}) == Choice(
            (text_scalar("x"), text_scalar("y")), "A"
        )
        assert _resolve({"Fn::If": ["A", "y", "x"]}) == Choice(
            (text_scalar("y"), text_scalar("x")), "A"
        )
        # Equal branches, a nested choice and a name that is no text are choices of their own
        assert _resolve({"Fn::If": ["A", "x", "x"]}) == Choice((text_scalar("x"),))
        nested = _resolve({"Fn::If": ["A", {"Fn::If": ["B", "x", "y"]}, "z"]})
        assert isinstance(nested, Choice) and nested.condition == ""
        unnamed = _resolve({"Fn::If": [{"Ref": "P"}, "x", "y"]})
        assert isinstance(unnamed, Choice) and unnamed.condition == ""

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
            unknown(UnknownReason.TOO_MANY_ALTERNATIVES, "Fn::Join", (_conditional(BUCKET_ARN),)),
        )

    @pytest.mark.parametrize("argument", ["IsProd", ["IsProd", "only one branch"], {}])
    def test_other_shapes_are_malformed(self, argument: Any) -> None:
        assert _segments({"Fn::If": argument}) == (
            unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::If"),
        )


class TestNotResolvableInsideTheTemplate:
    def test_import_value_names_the_export(self) -> None:
        assert _segments({"Fn::ImportValue": "shared-bucket-arn"}) == (
            unknown(UnknownReason.IMPORT_VALUE, "shared-bucket-arn"),
        )

    def test_import_value_of_a_built_name_keeps_what_it_reads(self) -> None:
        value = {"Fn::ImportValue": {"Fn::Sub": "${Bucket}-arn"}}
        assert _segments(value) == (unknown(UnknownReason.IMPORT_VALUE, "", (BUCKET_REF,)),)

    def test_find_in_map_names_the_map(self) -> None:
        assert _segments({"Fn::FindInMap": ["Accounts", "audit", "Id"]}) == (
            unknown(UnknownReason.FIND_IN_MAP, "Accounts"),
        )

    @pytest.mark.parametrize(
        "function",
        ["Fn::Select", "Fn::Split", "Fn::Base64", "Fn::GetAZs", "Fn::Cidr", "Fn::ToJsonString"],
    )
    def test_other_functions_are_unknown_with_what_they_read(self, function: str) -> None:
        value = {function: [0, [{"Fn::GetAtt": ["Bucket", "Arn"]}, {"Ref": "Queue"}]]}
        assert _segments(value) == (
            unknown(
                UnknownReason.UNSUPPORTED_INTRINSIC,
                function,
                (BUCKET_ARN, NodeAttribute("Queue", "", Access.REF)),
            ),
        )

    def test_an_unknown_part_keeps_its_place_between_literals(self) -> None:
        value = {"Fn::Join": ["", ["arn:aws:s3:::", {"Fn::ImportValue": "name"}, "/*"]]}
        assert _segments(value) == (
            Literal("arn:aws:s3:::"),
            unknown(UnknownReason.IMPORT_VALUE, "name"),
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

    def test_properties_that_are_not_a_mapping_are_unknown_as_a_whole(self) -> None:
        resolver = TemplateResolver(TEMPLATE, budget_for(TEMPLATE))
        unresolved = whole_unknown(_properties(resolver, "oops"))
        assert unresolved is not None
        assert unresolved.reason is UnknownReason.MALFORMED_INPUT
        # Properties that are missing set nothing, and that is what the template shows
        assert _properties(resolver, None) == MapValue()


# -- Fixtures ------------------------------------------------------------------------------


def _resource(parsed: ParsedOutput, address: str) -> ParsedResource:
    return next(r for r in parsed.resources if r.address == address)


@pytest.fixture(scope="module")
def policies() -> ParsedOutput:
    return parse_resolved(FIXTURES / "cloudformation_refs" / "policies.yml")


@pytest.mark.parametrize(("yaml_twin", "json_twin"), TWINS)
def test_yaml_and_json_twins_resolve_to_identical_segments(yaml_twin: str, json_twin: str) -> None:
    short_form = parse_resolved(FIXTURES / yaml_twin)
    cdk_shape = parse_resolved(FIXTURES / json_twin)
    assert [r.address for r in short_form.resources] == [r.address for r in cdk_shape.resources]
    for ours, theirs in zip(short_form.resources, cdk_shape.resources):
        assert ours.resolution.resolved is not None
        assert ours.resolution.resolved == theirs.resolution.resolved, ours.address
        assert ours.resolution.reads == theirs.resolution.reads, ours.address
    # The twins are not the same text: the comparison is between two spellings
    assert any(r.resolution.reads for r in short_form.resources)


class TestPolicyDocumentsInProperties:
    def test_inline_policy_resource_built_with_sub_over_get_att(
        self, policies: ParsedOutput
    ) -> None:
        role = _resource(policies, "AppRole")
        statement = ("Policies", 0, "PolicyDocument", "Statement", 0)
        assert role.resolution.attribute((*statement, "Resource", 0)) == Scalar(
            (
                NodeAttribute("DataBucket", "Arn", Access.GET_ATT),
                Literal("/"),
                unknown(UnknownReason.PARAMETER, "Prefix"),
                Literal("/*"),
            )
        )
        assert role.resolution.attribute((*statement, "Resource", 1)) == Scalar(
            (
                Literal("arn:"),
                PseudoParameter("AWS::Partition"),
                Literal(":s3:::"),
                NodeAttribute("DataBucket", "", Access.REF),
            )
        )
        assert role.resolution.attribute((*statement, "Resource", 2)) == text_scalar(
            "arn:aws:s3:::home-bucket/${aws:username}/*"
        )
        assert role.resolution.attribute((*statement, "Action")) == ListValue(
            (text_scalar("s3:GetObject"), text_scalar("s3:PutObject"))
        )

    def test_bucket_policy_resource_built_with_join_over_get_att(
        self, policies: ParsedOutput
    ) -> None:
        policy = _resource(policies, "DataBucketPolicy")
        statement = ("PolicyDocument", "Statement", 0)
        assert policy.resolution.attribute((*statement, "Resource")) == Scalar(
            (NodeAttribute("DataBucket", "Arn", Access.GET_ATT), Literal("/*"))
        )
        assert policy.resolution.attribute((*statement, "Principal", "AWS")) == Scalar(
            (NodeAttribute("AppRole", "Arn", Access.GET_ATT),)
        )

    def test_statement_under_a_condition_is_a_choice(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        resource = role.resolution.attribute("Policies.0.PolicyDocument.Statement.1.Resource")
        queue = NodeAttribute("JobsQueue", "Arn", Access.GET_ATT, Certainty.CONDITIONAL)
        assert isinstance(resource, Choice) and resource.condition
        assert resource == Choice((Scalar((queue,)), None), resource.condition)
        assert elements(resource) == (Element(Scalar((queue,)), False),)

    def test_a_policy_document_under_a_condition_is_a_choice_of_documents(self) -> None:
        def document(action: str, resource: Any) -> dict[str, Any]:
            statement = {"Effect": "Allow", "Action": action, "Resource": resource}
            return {"Version": "2012-10-17", "Statement": [statement]}

        template = {
            "Conditions": {"IsProd": {"Fn::Equals": ["a", "b"]}},
            "Resources": {
                "Bucket": {"Type": "AWS::S3::Bucket"},
                "Policy": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {
                        "PolicyDocument": {
                            "Fn::If": [
                                "IsProd",
                                document("s3:GetObject", {"Fn::GetAtt": ["Bucket", "Arn"]}),
                                document("s3:*", "*"),
                            ]
                        },
                        "Optional": {
                            "Fn::If": ["IsProd", document("s3:*", "*"), {"Ref": "AWS::NoValue"}]
                        },
                    },
                },
            },
        }
        policy = _resource(CloudFormationParser(resolve=True).parse(template), "Policy")
        choice = policy.resolution.policy_document("PolicyDocument")
        assert isinstance(choice, DocumentChoice)
        narrow, wide = choice.options
        assert isinstance(narrow, RenderedDocument) and isinstance(wide, RenderedDocument)
        assert lookup(narrow.document, "Statement.0.Action") == text_scalar("s3:GetObject")
        assert lookup(narrow.document, "Statement.0.Resource") == Scalar(
            (_conditional(BUCKET_ARN),)
        )
        assert lookup(wide.document, "Statement.0.Action") == text_scalar("s3:*")
        assert lookup(wide.document, "Statement.0.Resource") == text_scalar("*")
        optional = policy.resolution.policy_document("Optional")
        assert isinstance(optional, DocumentChoice)
        assert isinstance(optional.options[0], RenderedDocument) and optional.options[1] is None

    def test_sub_with_a_variable_map(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        assert role.resolution.attribute(
            "Policies.0.PolicyDocument.Statement.2.Resource"
        ) == Scalar(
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
        assert role.resolution.attribute((*condition, "ArnEquals", "kms:ResourceArn")) == Scalar(
            (NodeAttribute("DataKey", "Arn", Access.GET_ATT),)
        )
        assert role.resolution.attribute(
            (*condition, "StringEquals", "aws:ResourceAccount")
        ) == Scalar((unknown(UnknownReason.FIND_IN_MAP, "Accounts"),))

    def test_import_value_is_unknown_with_a_reason(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        resource = role.resolution.attribute("Policies.0.PolicyDocument.Statement.4.Resource")
        assert resource == Scalar((unknown(UnknownReason.IMPORT_VALUE, "shared-bucket-arn"),))

    def test_assume_role_policy_document(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        statement = ("AssumeRolePolicyDocument", "Statement", 0)
        assert role.resolution.attribute((*statement, "Principal", "Service")) == text_scalar(
            "ecs-tasks.amazonaws.com"
        )
        assert role.resolution.attribute(
            (*statement, "Condition", "StringEquals", "aws:SourceAccount")
        ) == Scalar((PseudoParameter("AWS::AccountId"),))

    def test_managed_policy_document_and_its_attachment(self, policies: ParsedOutput) -> None:
        managed = _resource(policies, "ReadPolicy")
        assert managed.resolution.attribute("PolicyDocument.Statement.0.Resource") == ListValue(
            (
                Scalar((NodeAttribute("DataBucket", "Arn", Access.GET_ATT),)),
                Scalar((NodeAttribute("DataBucket", "Arn", Access.GET_ATT), Literal("/*"))),
            )
        )
        role = _resource(policies, "AppRole")
        assert role.resolution.attribute("ManagedPolicyArns.0") == Scalar(
            (NodeAttribute("ReadPolicy", "", Access.REF),)
        )
        assert role.resolution.reads[("ManagedPolicyArns", 0)] == (
            NodeAttribute("ReadPolicy", "", Access.REF),
        )

    def test_three_states(self, policies: ParsedOutput) -> None:
        role = _resource(policies, "AppRole")
        assert role.resolution.attribute_state("Policies.0.PolicyName") is ValueState.KNOWN
        assert role.resolution.attribute_state("ManagedPolicyArns.0") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("PermissionsBoundary") is ValueState.ABSENT


class TestReferencesAndEdges:
    def test_references_name_the_path_and_the_node(self, policies: ParsedOutput) -> None:
        policy = _resource(policies, "WritePolicy")
        assert policy.resolution.reads == {
            ("Roles", 0): (NodeAttribute("AppRole", "", Access.REF),),
            ("PolicyDocument", "Statement", 0, "Resource"): (
                NodeAttribute("JobsQueue", "Arn", Access.GET_ATT),
            ),
        }

    def test_each_agent_refers_to_its_own_role_and_memory_only(self) -> None:
        parsed = parse_resolved(FIXTURES / "agentcore" / "for_each_roles" / "template.yml")
        for agent in ("Billing", "Support"):
            runtime = _resource(parsed, f"{agent}Runtime")
            assert runtime.resolution.reads == {
                ("RoleArn",): (NodeAttribute(f"{agent}Role", "Arn", Access.GET_ATT),),
                ("EnvironmentVariables", "MEMORY_ID"): (
                    NodeAttribute(f"{agent}Memory", "MemoryId", Access.GET_ATT),
                ),
            }
            role = _resource(parsed, f"{agent}Role")
            assert {ref.address for refs in role.resolution.reads.values() for ref in refs} == {
                f"{agent}Memory"
            }

    def test_references_do_not_become_dependency_edges(self, policies: ParsedOutput) -> None:
        # CloudFormation dependencies stay what DependsOn declares; see the parser docstring
        assert all(r.resolution.dependencies == [] for r in policies.resources)

    def test_the_resolution_adds_no_edge_and_changes_no_property(
        self, policies: ParsedOutput
    ) -> None:
        # 1.0.0's references drive the graph's edges, and its translated properties are
        # what the rules read: the resolution beside them changes neither
        unresolved = CloudFormationParser(resolve=False).parse_file(
            FIXTURES / "cloudformation_refs" / "policies.yml"
        )
        assert unresolved.resolution is None
        assert all(r.resolution is None for r in unresolved.resources)
        assert [r.properties for r in unresolved.resources] == [
            r.properties for r in policies.resources
        ]
        assert [r.references for r in unresolved.resources] == [
            r.references for r in policies.resources
        ]
        edges = [(e.source, e.target, e.edge_type) for e in InfraGraph.from_parsed(policies).edges]
        assert edges == [
            (e.source, e.target, e.edge_type) for e in InfraGraph.from_parsed(unresolved).edges
        ]

    def test_a_resource_with_a_condition_exists_only_under_it(self) -> None:
        template = {
            "Conditions": {"IsProd": {"Fn::Equals": ["a", "b"]}},
            "Resources": {
                "Always": {"Type": "AWS::S3::Bucket"},
                "Sometimes": {"Type": "AWS::S3::Bucket", "Condition": "IsProd"},
                "Oddly": {"Type": "AWS::S3::Bucket", "Condition": {"Fn::Equals": ["a", "a"]}},
                "After": {"Type": "AWS::SQS::Queue", "DependsOn": ["Sometimes", "Always"]},
                "Reader": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"RoleName": {"Ref": "Sometimes"}},
                },
            },
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        always, sometimes = _resource(parsed, "Always"), _resource(parsed, "Sometimes")
        assert (
            always.resolution.existence is Certainty.DEFINITE and always.resolution.condition == ""
        )
        assert (
            sometimes.resolution.existence is Certainty.CONDITIONAL
            and sometimes.resolution.condition == "IsProd"
        )
        # A condition that is not a name still means that the resource may not exist
        oddly = _resource(parsed, "Oddly")
        assert (
            oddly.resolution.existence is Certainty.CONDITIONAL and oddly.resolution.condition == ""
        )
        # The reference itself is stated; whether its target exists is read from the target
        assert _resource(parsed, "Reader").resolution.reads_at("RoleName") == (
            NodeAttribute("Sometimes", "", Access.REF),
        )
        graph = InfraGraph.from_parsed(parsed)
        node = graph.get_node("Sometimes")
        assert node is not None
        assert (
            node.resolution.existence is Certainty.CONDITIONAL
            and node.resolution.condition == "IsProd"
        )
        # A dependency on a resource that may not exist is there only if the resource
        # is; 1.0.0's edges carry no certainty, so the resolution says it
        after = _resource(parsed, "After").resolution
        assert after.dependencies == ["Sometimes", "Always"]
        assert after.dependency_certainty == {"Sometimes": Certainty.CONDITIONAL}

    def test_gaps_are_typed(self) -> None:
        template = {
            "Transform": [LANGUAGE_EXTENSIONS, SERVERLESS],
            "Resources": {
                "Bucket": {"Type": "AWS::S3::Bucket", "Properties": ["oops"]},
                "Other": {"Type": "AWS::S3::Bucket", "Properties": 7},
                "Odd": "not a resource",
                "Fn::ForEach::Topics": ["N", ["A"], {"Topic${N}": {"Type": "AWS::SNS::Topic"}}],
            },
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        by_reason = {gap.reason: gap for gap in parsed.resolution.gaps}
        assert set(by_reason) == {
            GapReason.SERVERLESS_GENERATED,
            GapReason.FOR_EACH_GENERATED,
            GapReason.ENTRIES_NOT_RESOURCES,
            GapReason.PROPERTIES_NOT_READABLE,
        }
        assert by_reason[GapReason.FOR_EACH_GENERATED].detail == "Fn::ForEach::Topics"
        unreadable = by_reason[GapReason.PROPERTIES_NOT_READABLE]
        assert (unreadable.count, unreadable.detail) == (2, "Bucket")
        assert by_reason[GapReason.ENTRIES_NOT_RESOURCES].count == 1
        # The graph has the unit's resolution
        graph = InfraGraph.from_parsed(parsed)
        assert graph.unit_resolutions == {"unit1": parsed.resolution}
        macro = CloudFormationParser(resolve=True).parse(
            {"Transform": "MyMacro", "Resources": {"B": {"Type": "AWS::S3::Bucket"}}}
        )
        assert [(gap.reason, gap.detail) for gap in macro.resolution.gaps] == [
            (GapReason.TEMPLATE_REWRITTEN, "MyMacro")
        ]
        plain = CloudFormationParser(resolve=True).parse(
            {"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}
        )
        assert plain.resolution.gaps == []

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
        parsed = CloudFormationParser(resolve=True).parse(template)
        b = _resource(parsed, "B")
        assert b.resolution.dependencies == ["A"]
        assert b.resolution.reads == {("QueueName",): (NodeAttribute("A", "", Access.REF),)}

    def test_graph_nodes_carry_references_and_resolved_values(self, policies: ParsedOutput) -> None:
        graph = InfraGraph.from_parsed(policies)
        node = graph.get_node("DataBucketPolicy")
        assert node is not None
        assert node.resolution.reads[("Bucket",)] == (NodeAttribute("DataBucket", "", Access.REF),)
        assert node.resolution.attribute_state("Bucket") is ValueState.UNKNOWN
        assert node.resolution.attribute_state("PolicyDocument.Version") is ValueState.KNOWN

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
        parsed = CloudFormationParser(resolve=True).parse(template)
        assert _resource(parsed, "A").resolution.reads == {
            ("Peer",): (NodeAttribute("B", "Arn", Access.GET_ATT),)
        }
        assert _resource(parsed, "B").resolution.reads == {
            ("Peer",): (NodeAttribute("A", "Arn", Access.GET_ATT),)
        }


class TestParserEdges:
    @pytest.mark.parametrize("properties", [7, "text", ["a"], [{"BucketName": "x"}], True])
    def test_properties_that_are_not_a_mapping_make_the_resource_unknown(
        self, properties: Any
    ) -> None:
        # They cannot be read, which does not show that nothing is set. 1.0.0 skips the
        # resource (cfn.skipped_resource); its stand-in is unknown as a whole, so that what
        # names it reads as a resource that cannot be read and not as one that is missing
        template = {
            "Resources": {
                "A": {"Type": "AWS::S3::Bucket", "Properties": properties},
                "B": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": "q"}},
            }
        }
        parsed = CloudFormationParser(resolve=True).parse(template, source_path="stack.yml")
        assert [resource.address for resource in parsed.resources] == ["B"]
        assert "cfn.skipped_resource" in [diagnostic.code for diagnostic in parsed.diagnostics]
        assert parsed.resolution is not None
        (stand_in,) = parsed.resolution.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == (
            "A",
            "AWS::S3::Bucket",
            "aws_s3_bucket",
        )
        resolution = stand_in.resolution
        assert resolution.unresolved is not None
        assert resolution.unresolved.reason is UnknownReason.MALFORMED_INPUT
        assert resolution.attribute_state("BucketName") is ValueState.UNKNOWN
        assert resolution.reads == {}
        assert not resolution.truncated
        assert [gap.sentence for gap in parsed.resolution.gaps] == [
            "the Properties of 1 of 2 resources are not a mapping (the first is A): they "
            "cannot be read, so these resources are reported as unknown, not as resources "
            "that set nothing"
        ]
        # The resource beside it is read as usual
        assert _resource(parsed, "B").resolution.attribute_state("QueueName") is ValueState.KNOWN
        assert (
            _resource(parsed, "B").resolution.attribute_state("KmsMasterKeyId") is ValueState.ABSENT
        )

    def test_an_entry_whose_type_is_not_text_gets_a_stand_in(self) -> None:
        # Every entry 1.0.0 skips gets one, whatever its type holds (amendment A9 of the port
        # to 1.0.0)
        template = {
            "Resources": {
                "A": {"Type": {"Fn::Rain::Module": "m.yml"}, "Properties": 7},
                "B": {"Type": "AWS::SQS::Queue"},
            }
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        assert parsed.resolution is not None
        (stand_in,) = parsed.resolution.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == ("A", "", "")
        assert [resource.address for resource in parsed.resources] == ["B"]

    @pytest.mark.parametrize("properties", [7, "text", ["a"], [{"BucketName": "x"}], True])
    def test_properties_that_are_not_a_mapping_do_not_break_the_graph(
        self, properties: Any
    ) -> None:
        template = {
            "Resources": {
                "A": {"Type": "AWS::S3::Bucket", "Properties": properties},
                "B": {"Type": "AWS::SQS::Queue", "DependsOn": "A"},
            }
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        graph = InfraGraph.from_parsed(parsed)
        # 1.0.0 skips the resource; the unit's stand-in keeps it for the analysis
        assert graph.get_node("A") is None
        (unit,) = graph.unit_resolutions.values()
        assert unit is parsed.resolution
        (stand_in,) = unit.stand_ins
        assert stand_in.address == "A"
        assert stand_in.resolution.policy_document("PolicyDocument") == OpaqueDocument(
            UnknownReason.MALFORMED_INPUT, "Properties is not a mapping"
        )
        assert "not a mapping" in graph_sentences(graph)[0]

    @pytest.mark.parametrize("definition", ["text", 7, ["Type"], None])
    def test_an_entry_of_resources_that_is_not_a_mapping_is_named_as_a_gap(
        self, definition: Any
    ) -> None:
        template = {
            "Resources": {
                "Odd": definition,
                "Role": {"Type": "AWS::IAM::Role", "Properties": {"RoleName": {"Ref": "Odd"}}},
            }
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        # The entry is not a resource that can be read; 1.0.0 skips it, the unit holds a
        # stand-in for it without a type (amendment A9 of the port to 1.0.0), and the gap names it
        assert [resource.address for resource in parsed.resources] == ["Role"]
        assert parsed.resolution is not None
        assert [item.address for item in parsed.resolution.stand_ins] == ["Odd"]
        assert [gap.sentence for gap in parsed.resolution.gaps] == [
            "Resources holds 1 entries that are not a mapping (the first is Odd): they are "
            "not resources that can be read and were not analyzed"
        ]
        # A reference to it is to nothing the template defines: unknown, with the reason
        name = _resource(parsed, "Role").resolution.attribute("RoleName")
        assert name == Scalar((unknown(UnknownReason.UNDEFINED_REFERENCE, "Odd"),))

    def test_properties_that_are_a_reference_keep_what_they_read(self) -> None:
        template = {
            "Resources": {
                "A": {"Type": "AWS::S3::Bucket", "Properties": {"Ref": "B"}},
                "B": {"Type": "AWS::SQS::Queue"},
            }
        }
        resource = _resource(CloudFormationParser(resolve=True).parse(template), "A")
        assert resource.resolution.unresolved == unknown(
            UnknownReason.MALFORMED_INPUT,
            "Properties is not a mapping",
            (NodeAttribute("B", "", Access.REF),),
        )
        assert resource.resolution.reads == {(): (NodeAttribute("B", "", Access.REF),)}

    @pytest.mark.parametrize("properties", [None, {}])
    def test_empty_properties_are_no_properties(self, properties: Any) -> None:
        template = {"Resources": {"A": {"Type": "AWS::S3::Bucket", "Properties": properties}}}
        (resource,) = CloudFormationParser(resolve=True).parse(template).resources
        assert resource.resolution.resolved == MapValue()
        assert resource.resolution.unresolved is None
        assert resource.resolution.attribute_state("BucketName") is ValueState.ABSENT
        assert resource.resolution.reads == {}

    @pytest.mark.parametrize("properties", [[], "", 0])
    def test_empty_properties_of_the_wrong_type_are_not_no_properties(
        self, properties: Any
    ) -> None:
        template = {"Resources": {"A": {"Type": "AWS::S3::Bucket", "Properties": properties}}}
        parsed = CloudFormationParser(resolve=True).parse(template)
        assert parsed.resources == [] and parsed.resolution is not None
        (stand_in,) = parsed.resolution.stand_ins
        assert stand_in.resolution.unresolved is not None
        assert stand_in.resolution.attribute_state("BucketName") is ValueState.UNKNOWN

    def test_truncation_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import threatcode.ir._build as build_module

        monkeypatch.setattr(build_module, "BASE_BUDGET", 5)
        monkeypatch.setattr(build_module, "BUDGET_PER_INPUT_VALUE", 0)
        template = {
            "Resources": {
                "A": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"Tags": [str(i) for i in range(50)]},
                }
            }
        }
        parsed = CloudFormationParser(resolve=True).parse(template, source_path="big.yml")
        assert parsed.resolution.truncated is True
        assert parsed.resources[0].resolution.truncated

    def test_an_ordinary_template_is_not_truncated(self, policies: ParsedOutput) -> None:
        assert not policies.resolution.truncated


# -- What a transform writes is unknown, never absent -------------------------------------------

INCLUDE = {"Fn::Transform": {"Name": "AWS::Include", "Parameters": {"Location": "s3://b/role.yml"}}}
FOR_EACH = {
    "Fn::ForEach::Policies": [
        "Name",
        ["Read", "Write"],
        {"Policy${Name}": {"Fn::GetAtt": ["Bucket", "Arn"]}},
    ]
}


def _role(properties: Any, **template: Any) -> ParsedOutput:
    """A template with one role that has the given properties, beside a bucket."""
    document = {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "data"}},
            "Role": {"Type": "AWS::IAM::Role", "Properties": properties},
        },
        **template,
    }
    return CloudFormationParser(resolve=True).parse(document)


def _transform(resolved: Value | None) -> Unknown:
    """The unknown part that says a transform writes a value."""
    assert isinstance(resolved, Scalar), resolved
    (unknown,) = resolved.segments
    assert isinstance(unknown, Unknown)
    assert unknown.reason is UnknownReason.TRANSFORM
    return unknown


class TestTransforms:
    def test_properties_that_a_transform_writes_make_the_resource_unknown_not_empty(self) -> None:
        role = _resource(_role(INCLUDE), "Role")
        assert role.resolution.resolved != MapValue()
        assert role.resolution.unresolved == unknown(UnknownReason.TRANSFORM, "AWS::Include")
        for path in ("Policies", "Policies.0.PolicyDocument", "AssumeRolePolicyDocument"):
            assert role.resolution.attribute_state(path) is ValueState.UNKNOWN, path
        opaque = role.resolution.policy_document("Policies.0.PolicyDocument")
        assert isinstance(opaque, OpaqueDocument)
        assert opaque.reason is UnknownReason.TRANSFORM

    def test_a_transform_beside_stated_properties_makes_all_of_them_unknown(self) -> None:
        # The macro receives the mapping it is a key of and returns what replaces it
        role = _resource(
            _role({**INCLUDE, "RoleName": "app", "Arn": {"Fn::GetAtt": ["Bucket", "Arn"]}}), "Role"
        )
        assert role.resolution.unresolved == unknown(
            UnknownReason.TRANSFORM, "AWS::Include", (_conditional(BUCKET_ARN),)
        )
        assert role.resolution.attribute_state("RoleName") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Policies") is ValueState.UNKNOWN
        # What it refers to as written is kept, as a reference that may not survive
        assert role.resolution.reads == {(): (_conditional(BUCKET_ARN),)}

    def test_a_transform_inside_a_property_makes_that_mapping_unknown_and_nothing_else(
        self,
    ) -> None:
        role = _resource(
            _role({"RoleName": "app", "Tags": {**INCLUDE, "Stated": "yes"}, "Path": "/"}), "Role"
        )
        assert role.resolution.unresolved is None
        assert role.resolution.attribute_state("RoleName") is ValueState.KNOWN
        assert _transform(role.resolution.attribute("Tags")).detail == "AWS::Include"
        assert role.resolution.attribute_state("Tags.Stated") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Tags.Added") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Policies") is ValueState.ABSENT

    @pytest.mark.parametrize(
        "transform",
        [{"Name": "MyMacro"}, "MyMacro", {"Parameters": {}}, None, 7],
        ids=["mapping", "text", "no_name", "null", "number"],
    )
    def test_a_transform_of_any_shape_is_never_absent(self, transform: Any) -> None:
        role = _resource(_role({"Fn::Transform": transform, "RoleName": "app"}), "Role")
        assert role.resolution.unresolved is not None
        assert role.resolution.unresolved.reason is UnknownReason.TRANSFORM
        assert role.resolution.attribute_state("Policies") is ValueState.UNKNOWN

    def test_a_transform_beside_the_properties_makes_the_resource_unknown(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Resources": {
                    "Role": {
                        "Type": "AWS::IAM::Role",
                        "Fn::Transform": {"Name": "AWS::Include"},
                        "Properties": {"RoleName": "app"},
                    }
                }
            }
        )
        role = _resource(parsed, "Role")
        assert role.resolution.unresolved is not None
        assert role.resolution.attribute_state("RoleName") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Policies") is ValueState.UNKNOWN

    def test_a_for_each_key_makes_the_mapping_open_and_keeps_what_it_states(self) -> None:
        role = _resource(_role({**FOR_EACH, "RoleName": "app"}), "Role")
        assert role.resolution.unresolved is None
        assert role.resolution.attribute_state("RoleName") is ValueState.KNOWN
        generated = _transform(role.resolution.attribute("Policies"))
        assert generated.detail == "Fn::ForEach::Policies"
        # What the body refers to holds for each generated key, which may be none
        assert generated.reads == (_conditional(BUCKET_ARN),)
        assert role.resolution.attribute_state("PolicyRead") is ValueState.UNKNOWN
        assert role.resolution.resolved is not None
        assert role.resolution.resolved.keys() == ("RoleName",)
        assert role.resolution.reads == {(): (_conditional(BUCKET_ARN),)}

    def test_properties_that_are_only_a_for_each_are_unknown_as_a_whole(self) -> None:
        role = _resource(_role(FOR_EACH), "Role")
        assert role.resolution.unresolved is not None
        assert role.resolution.unresolved.detail == "Fn::ForEach::Policies"
        assert role.resolution.attribute_state("Policies") is ValueState.UNKNOWN

    def test_a_for_each_inside_a_property_opens_only_that_mapping(self) -> None:
        role = _resource(_role({"RoleName": "app", "Tags": {**FOR_EACH, "Stated": "yes"}}), "Role")
        assert role.resolution.attribute_state("Tags.Stated") is ValueState.KNOWN
        assert role.resolution.attribute_state("Tags.Generated") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Tags") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Policies") is ValueState.ABSENT

    def test_a_for_each_in_resources_is_reported_as_a_gap(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": LANGUAGE_EXTENSIONS,
                "Resources": {
                    "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "data"}},
                    "Fn::ForEach::Topics": [
                        "Name",
                        ["a", "b"],
                        {"Topic${Name}": {"Type": "AWS::SNS::Topic"}},
                    ],
                },
            }
        )
        assert [r.address for r in parsed.resources] == ["Bucket"]
        (gap,) = [gap.sentence for gap in parsed.resolution.gaps]
        assert "Fn::ForEach::Topics" in gap and "not analyzed" in gap
        # The extensions only expand what they add: the bucket is as stated
        assert (
            _resource(parsed, "Bucket").resolution.attribute_state("BucketName") is ValueState.KNOWN
        )
        assert graph_sentences(InfraGraph.from_parsed(parsed)) == [gap]

    @pytest.mark.parametrize(
        "function",
        [{"Fn::Length": ["a", "b"]}, {"Fn::ToJsonString": {"a": "b"}}],
        ids=["length", "to_json_string"],
    )
    def test_the_functions_of_the_language_extensions_are_unknown(self, function: Any) -> None:
        role = _resource(_role({"Value": function}, Transform=LANGUAGE_EXTENSIONS), "Role")
        assert role.resolution.attribute_state("Value") is ValueState.UNKNOWN

    @pytest.mark.parametrize(
        "declared",
        ["MyMacro", ["MyMacro"], [LANGUAGE_EXTENSIONS, "MyMacro"], {"Name": "AWS::Include"}, [7]],
        ids=["text", "list", "after_a_scoped_one", "include", "unreadable"],
    )
    def test_a_macro_over_the_template_makes_every_resource_unknown(self, declared: Any) -> None:
        parsed = _role(
            {"RoleName": "app", "Arn": {"Fn::GetAtt": ["Bucket", "Arn"]}}, Transform=declared
        )
        for resource in parsed.resources:
            assert resource.resolution.unresolved is not None, resource.address
            assert resource.resolution.unresolved.reason is UnknownReason.TRANSFORM
            assert resource.resolution.attribute_state("RoleName") is ValueState.UNKNOWN
            assert resource.resolution.attribute_state("Policies") is ValueState.UNKNOWN
        assert _resource(parsed, "Role").resolution.reads == {(): (_conditional(BUCKET_ARN),)}
        assert "can rewrite any part of it" in [gap.sentence for gap in parsed.resolution.gaps][0]

    @pytest.mark.parametrize("section", ["template", "resources"])
    def test_a_transform_key_over_the_template_or_its_resources_does_the_same(
        self, section: str
    ) -> None:
        document: dict[str, Any] = {
            "Resources": {"Role": {"Type": "AWS::IAM::Role", "Properties": {"RoleName": "app"}}}
        }
        target = document if section == "template" else document["Resources"]
        target["Fn::Transform"] = {"Name": "AWS::Include", "Parameters": {"Location": "s3://b/x"}}
        parsed = CloudFormationParser(resolve=True).parse(document)
        # The transform is not a resource, and the role it may rewrite is unknown
        assert [r.address for r in parsed.resources] == ["Role"]
        assert (
            _resource(parsed, "Role").resolution.attribute_state("RoleName") is ValueState.UNKNOWN
        )
        assert [gap.sentence for gap in parsed.resolution.gaps]

    def test_the_language_extensions_alone_leave_ordinary_resources_as_stated(self) -> None:
        parsed = _role({"RoleName": "app"}, Transform=LANGUAGE_EXTENSIONS)
        role = _resource(parsed, "Role")
        assert role.resolution.attribute_state("RoleName") is ValueState.KNOWN
        assert role.resolution.attribute_state("Policies") is ValueState.ABSENT
        assert parsed.resolution.gaps == []

    def test_the_serverless_transform_opens_serverless_resources_only(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": SERVERLESS,
                "Resources": {
                    "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "data"}},
                    "Function": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {"Handler": "app.handler", "Policies": ["AmazonS3ReadOnly"]},
                    },
                },
            }
        )
        function = _resource(parsed, "Function")
        assert function.resolution.unresolved is None
        assert function.resolution.attribute_state("Handler") is ValueState.KNOWN
        assert function.resolution.attribute_state("Policies.0") is ValueState.KNOWN
        # What the resource does not state is set by the transform, so it is not absent
        assert _transform(function.resolution.attribute("Role")).detail == SERVERLESS
        assert function.resolution.attribute_state("Runtime") is ValueState.UNKNOWN
        # A resource that no serverless resource refers to is left as stated
        bucket = _resource(parsed, "Bucket")
        assert bucket.resolution.attribute_state("BucketName") is ValueState.KNOWN
        assert bucket.resolution.attribute_state("VersioningConfiguration") is ValueState.ABSENT
        assert "generated resources" in [gap.sentence for gap in parsed.resolution.gaps][0]

    @pytest.mark.parametrize(
        ("condition", "existence"),
        [("IsProd", Certainty.CONDITIONAL), (None, Certainty.DEFINITE)],
    )
    def test_a_generated_resource_exists_under_the_condition_of_its_source(
        self, condition: str | None, existence: Certainty
    ) -> None:
        function: dict[str, Any] = {
            "Type": "AWS::Serverless::Function",
            "Properties": {"Handler": "app.handler", "Runtime": "python3.12"},
        }
        if condition is not None:
            function["Condition"] = condition
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": SERVERLESS,
                "Conditions": {"IsProd": {"Fn::Equals": ["a", "b"]}},
                "Resources": {
                    "Fun": function,
                    "After": {"Type": "AWS::SQS::Queue", "DependsOn": "FunRole"},
                },
            }
        )
        role = _resource(parsed, "FunRole")
        assert role.meta["sam_origin"] == "Fun"
        assert role.resolution.unresolved is not None
        assert role.resolution.existence is existence
        assert role.resolution.condition == (condition or "")
        # What depends on it is there only if it is
        expected = {} if condition is None else {"FunRole": Certainty.CONDITIONAL}
        assert _resource(parsed, "After").resolution.dependency_certainty == expected

    def test_a_generated_resource_without_a_source_exists_only_conditionally(self) -> None:
        # The implicit API of an Api event names a serverless resource that the template
        # does not hold, so nothing shows that it exists; every source here is definite
        event = {"Type": "Api", "Properties": {"Path": "/", "Method": "get"}}
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": SERVERLESS,
                "Resources": {
                    "Fun": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {"Handler": "app.handler", "Events": {"Get": event}},
                    },
                    "After": {"Type": "AWS::SQS::Queue", "DependsOn": "ServerlessRestApi"},
                },
            }
        )
        api = _resource(parsed, "ServerlessRestApi")
        assert api.meta["sam_origin"] == "ServerlessRestApi"
        assert api.resolution.unresolved is not None
        assert (api.resolution.existence, api.resolution.condition) == (Certainty.CONDITIONAL, "")
        assert _resource(parsed, "After").resolution.dependency_certainty == {
            "ServerlessRestApi": Certainty.CONDITIONAL
        }
        # A sibling that the same expansion generated from a source the template holds
        # exists as its source does
        assert _resource(parsed, "FunRole").resolution.existence is Certainty.DEFINITE

    def _served(self, **extra: Any) -> ParsedOutput:
        """A function with an S3 event on one bucket; the transform writes into that bucket."""
        return CloudFormationParser(resolve=True).parse(
            {
                "Transform": SERVERLESS,
                "Resources": {
                    "Uploads": {
                        "Type": "AWS::S3::Bucket",
                        "Properties": {
                            "BucketName": "uploads",
                            "NotificationConfiguration": {
                                "TopicConfigurations": [{"Event": "s3:ObjectRemoved:*"}]
                            },
                            "Tags": [{"Key": "team", "Value": "data"}],
                        },
                    },
                    "Archive": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "old"}},
                    "Function": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {
                            "Handler": "app.handler",
                            "Events": {
                                "Created": {
                                    "Type": "S3",
                                    "Properties": {
                                        "Bucket": {"Ref": "Uploads"},
                                        "Events": "s3:ObjectCreated:*",
                                    },
                                }
                            },
                        },
                    },
                },
                **extra,
            }
        )

    def test_a_resource_a_serverless_resource_refers_to_is_open_at_every_level(self) -> None:
        # The deployed bucket has a NotificationConfiguration.LambdaConfigurations that
        # the template does not state: the S3 event source writes it into the bucket
        parsed = self._served()
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.unresolved is None
        added = uploads.resolution.attribute("NotificationConfiguration.LambdaConfigurations")
        assert _transform(added).detail == (
            f"{SERVERLESS} can write into a resource that a serverless resource refers to"
        )
        for path in (
            "NotificationConfiguration",
            "NotificationConfiguration.LambdaConfigurations",
            "NotificationConfiguration.TopicConfigurations",
            "NotificationConfiguration.TopicConfigurations.1",
            "NotificationConfiguration.TopicConfigurations.0.Filter",
            "Tags",
            "Tags.1",
            "VersioningConfiguration",
        ):
            assert uploads.resolution.attribute_state(path) is ValueState.UNKNOWN, path
        # What the template states is still what it states
        for path in (
            "BucketName",
            "NotificationConfiguration.TopicConfigurations.0.Event",
            "Tags.0.Key",
        ):
            assert uploads.resolution.attribute_state(path) is ValueState.KNOWN, path
        assert "writes into a resource" in [gap.sentence for gap in parsed.resolution.gaps][0]

    def test_a_resource_no_serverless_resource_refers_to_is_left_as_stated(self) -> None:
        archive = _resource(self._served(), "Archive")
        assert archive.resolution.resolved == MapValue((("BucketName", text_scalar("old")),))
        assert archive.resolution.attribute_state("NotificationConfiguration") is ValueState.ABSENT

    def test_without_the_serverless_transform_a_reference_opens_nothing(self) -> None:
        # The type alone does nothing: CloudFormation rejects it without the transform
        parsed = self._served(Transform=LANGUAGE_EXTENSIONS)
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.attribute_state("NotificationConfiguration") is ValueState.KNOWN
        assert uploads.resolution.attribute_state("VersioningConfiguration") is ValueState.ABSENT

    def test_a_linked_resource_is_never_absent_under_any_budget(self) -> None:
        full = self._served()
        template = {
            "Transform": SERVERLESS,
            "Resources": {
                "Uploads": {"Type": "AWS::S3::Bucket", "Properties": {"Tags": [{"Key": "k"}]}},
                "Function": {
                    "Type": "AWS::Serverless::Function",
                    "Properties": {"Environment": {"Variables": {"B": {"Ref": "Uploads"}}}},
                },
            },
        }
        assert full.resolution.truncated is False
        cut_seen = False
        for limit in range(60):
            parsed = CloudFormationParser(budget_limit=limit, resolve=True).parse(template)
            uploads = _resource(parsed, "Uploads")
            for path in ("Tags", "Tags.1", "Tags.0.Value", "NotificationConfiguration"):
                assert uploads.resolution.attribute_state(path) is ValueState.UNKNOWN, (limit, path)
            cut_seen = cut_seen or bool(parsed.resolution.truncated)
            if not parsed.resolution.truncated:
                assert uploads.resolution.attribute_state("Tags.0.Key") is ValueState.KNOWN
        assert cut_seen

    def test_globals_make_a_serverless_resource_unknown_as_a_whole(self) -> None:
        # Globals are merged into the mappings and lists a resource states, too
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": [SERVERLESS],
                "Globals": {"Function": {"Environment": {"Variables": {"STAGE": "prod"}}}},
                "Resources": {
                    "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "data"}},
                    "Function": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {
                            "Handler": "app.handler",
                            "Environment": {"Variables": {"TABLE": {"Ref": "Bucket"}}},
                        },
                    },
                },
            }
        )
        function = _resource(parsed, "Function")
        assert function.resolution.unresolved is not None
        assert "Globals" in function.resolution.unresolved.detail
        assert (
            function.resolution.attribute_state("Environment.Variables.STAGE") is ValueState.UNKNOWN
        )
        assert function.resolution.attribute_state("Handler") is ValueState.UNKNOWN
        assert function.resolution.reads == {(): (_conditional(BUCKET_REF),)}
        assert (
            _resource(parsed, "Bucket").resolution.attribute_state("BucketName") is ValueState.KNOWN
        )

    def test_a_serverless_resource_with_a_for_each_keeps_the_reason_it_already_has(self) -> None:
        parsed = CloudFormationParser(resolve=True).parse(
            {
                "Transform": [LANGUAGE_EXTENSIONS, SERVERLESS],
                "Resources": {
                    "Bucket": {"Type": "AWS::S3::Bucket"},
                    "Function": {
                        "Type": "AWS::Serverless::Function",
                        "Properties": {**FOR_EACH, "Handler": "app.handler"},
                    },
                },
            }
        )
        function = _resource(parsed, "Function")
        assert function.resolution.attribute_state("Handler") is ValueState.KNOWN
        assert (
            _transform(function.resolution.attribute("Runtime")).detail == "Fn::ForEach::Policies"
        )

    # What generates serverless resources, beside a bucket that one of them may write into
    S3_EVENT = {
        "Type": "AWS::Serverless::Function",
        "Properties": {
            "Handler": "app.handler",
            "Events": {
                "Up": {
                    "Type": "S3",
                    "Properties": {"Bucket": {"Ref": "Uploads"}, "Events": "s3:ObjectCreated:*"},
                }
            },
        },
    }

    def _beside_buckets(self, transform: Any = None, **entries: Any) -> ParsedOutput:
        """``entries`` in Resources beside two buckets, under both transforms."""
        return CloudFormationParser(resolve=True).parse(
            {
                "Transform": transform or [LANGUAGE_EXTENSIONS, SERVERLESS],
                "Resources": {
                    "Uploads": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "up"}},
                    "Archive": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "old"}},
                    **entries,
                },
            }
        )

    def test_a_function_that_for_each_generates_opens_the_bucket_it_refers_to(self) -> None:
        # Every generated function has an S3 event on Uploads: the serverless transform
        # writes a NotificationConfiguration into that bucket
        parsed = self._beside_buckets(
            **{"Fn::ForEach::Fns": ["N", ["A", "B"], {"Fn${N}": self.S3_EVENT}]}
        )
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.attribute_state("NotificationConfiguration") is ValueState.UNKNOWN
        assert uploads.resolution.attribute_state("BucketName") is ValueState.KNOWN
        # The same template with the function written out, for comparison
        plain = _resource(self._beside_buckets(Fn=self.S3_EVENT), "Uploads")
        assert plain.resolution.resolved == uploads.resolution.resolved
        # A bucket that nothing generated refers to is still as stated
        archive = _resource(parsed, "Archive")
        assert archive.resolution.attribute_state("NotificationConfiguration") is ValueState.ABSENT

    @pytest.mark.parametrize(
        "bucket",
        [
            # The loop variable builds the name: CloudFormation replaces ${N} first
            {"Ref": "Bucket${N}"},
            {"Fn::GetAtt": ["Bucket${N}", "Arn"]},
            {"Fn::Sub": "${Bucket${N}}"},
            # With the language extensions a function may stand where a name does
            {"Ref": {"Fn::Sub": "Bucket${N}"}},
            {"Fn::GetAtt": [{"Fn::Sub": "Bucket${N}"}, "Arn"]},
            # A call of the wrong shape may hold any reference
            {"Fn::Join": ["", [{"Ref": "Uploads"}], "extra"]},
            {"Fn::If": ["Condition", {"Ref": "Uploads"}]},
            {"Fn::Sub": [{"Ref": "Uploads"}]},
            # A macro can add references of its own
            {"Fn::Transform": {"Name": "Refs"}},
        ],
    )
    def test_a_generated_reference_that_names_no_resource_opens_every_resource(
        self, bucket: Any
    ) -> None:
        event = {"Type": "S3", "Properties": {"Bucket": bucket, "Events": "s3:ObjectCreated:*"}}
        function = {"Type": "AWS::Serverless::Function", "Properties": {"Events": {"Up": event}}}
        parsed = self._beside_buckets(
            **{"Fn::ForEach::Fns": ["N", ["A", "B"], {"Fn${N}": function}]}
        )
        for name in ("Uploads", "Archive"):
            bucket_resource = _resource(parsed, name)
            assert bucket_resource.resolution.attribute_state("NotificationConfiguration") is (
                ValueState.UNKNOWN
            ), name
            assert bucket_resource.resolution.attribute_state("BucketName") is ValueState.KNOWN

    @pytest.mark.parametrize(
        "entries",
        [
            # An entry that is not shown to be one ordinary resource may be a serverless one
            {"Odd": [S3_EVENT]},
            # A macro over the definition can make any type of it, and add references
            {"Macro": {"Type": "AWS::SNS::Topic", "Fn::Transform": {"Name": "Retype"}}},
        ],
    )
    def test_an_entry_that_is_not_shown_to_be_ordinary_counts_as_serverless(
        self, entries: Any
    ) -> None:
        parsed = self._beside_buckets(**entries)
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.attribute_state("NotificationConfiguration") is ValueState.UNKNOWN

    def test_what_globals_refer_to_is_what_every_serverless_resource_refers_to(self) -> None:
        template = {
            "Transform": SERVERLESS,
            "Globals": {"Function": {"Environment": {"Variables": {"B": {"Ref": "Uploads"}}}}},
            "Resources": {
                "Uploads": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "up"}},
                "Archive": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "old"}},
                "Fn": {"Type": "AWS::Serverless::Function", "Properties": {"Handler": "h"}},
            },
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.attribute_state("NotificationConfiguration") is ValueState.UNKNOWN
        archive = _resource(parsed, "Archive")
        assert archive.resolution.attribute_state("NotificationConfiguration") is ValueState.ABSENT

    def test_generated_ordinary_resources_open_only_what_they_name(self) -> None:
        topic = {"Type": "AWS::SNS::Topic", "Properties": {"KmsMasterKeyId": {"Ref": "Uploads"}}}
        parsed = self._beside_buckets(
            **{"Fn::ForEach::Topics": ["N", ["A", "B"], {"Topic${N}": topic}]}
        )
        # Whether what is generated is serverless is not shown, so what it names is open
        uploads = _resource(parsed, "Uploads")
        assert uploads.resolution.attribute_state("NotificationConfiguration") is ValueState.UNKNOWN
        archive = _resource(parsed, "Archive")
        assert archive.resolution.attribute_state("NotificationConfiguration") is ValueState.ABSENT
        # Without the serverless transform nothing writes into a resource that is named
        alone = self._beside_buckets(
            LANGUAGE_EXTENSIONS, **{"Fn::ForEach::Topics": ["N", ["A"], {"Topic${N}": topic}]}
        )
        assert _resource(alone, "Uploads").resolution.attribute_state(
            "NotificationConfiguration"
        ) is (ValueState.ABSENT)

    def test_no_value_in_place_of_the_properties_sets_nothing(self) -> None:
        role = _resource(_role({"Ref": "AWS::NoValue"}), "Role")
        assert role.resolution.resolved == MapValue()
        assert role.resolution.unresolved is None
        assert role.resolution.attribute_state("Policies") is ValueState.ABSENT

    def test_what_the_transforms_of_a_template_mean(self) -> None:
        assert template_transforms({}).names == ()
        scoped = template_transforms({"Transform": [LANGUAGE_EXTENSIONS, SERVERLESS]})
        assert scoped.rewriting == () and scoped.serverless and not scoped.serverless_globals
        macro = template_transforms({"Transform": ["A", {"Name": "B"}, "A"]})
        assert macro.names == ("A", "B", "A")
        assert macro.rewriting == ("A", "B")


class TestDynamicReferences:
    """{{resolve:...}} is replaced when the stack is deployed: its text is not the value."""

    def _dynamic(self, detail: str = "", *reads: NodeAttribute) -> Unknown:
        return unknown(UnknownReason.DYNAMIC_REFERENCE, detail, reads)

    def test_a_dynamic_reference_is_unknown_not_the_text_the_template_states(self) -> None:
        secret = "{{resolve:secretsmanager:prod/db:SecretString:password}}"
        assert _segments(secret) == (self._dynamic("secretsmanager:prod/db:SecretString:password"),)
        role = _resource(_role({"Password": secret, "Plain": "{{not}} one"}), "Role")
        assert role.resolution.attribute_state("Password") is ValueState.UNKNOWN
        assert role.resolution.attribute_state("Plain") is ValueState.KNOWN
        assert "resolve" in UnknownReason.DYNAMIC_REFERENCE.explanation

    def test_the_text_around_a_reference_stays(self) -> None:
        assert _segments("postgres://app:{{resolve:ssm-secure:/db/password}}@db/app") == (
            Literal("postgres://app:"),
            self._dynamic("ssm-secure:/db/password"),
            Literal("@db/app"),
        )
        assert _segments("{{resolve:ssm:/a}}-{{resolve:ssm:/b}}") == (
            self._dynamic("ssm:/a"),
            Literal("-"),
            self._dynamic("ssm:/b"),
        )

    def test_a_reference_put_together_from_text_is_found_in_the_whole(self) -> None:
        joined = {"Fn::Join": ["", ["{{resolve:ssm:", "/a/b", "}}"]]}
        assert _segments(joined) == (self._dynamic("ssm:/a/b"),)
        substituted = {"Fn::Sub": "a-{{resolve:ssm:/x}}-${AWS::Region}"}
        assert _segments(substituted) == (
            Literal("a-"),
            self._dynamic("ssm:/x"),
            Literal("-"),
            PseudoParameter("AWS::Region"),
        )

    @pytest.mark.parametrize(
        "value",
        [
            {"Fn::Join": ["", ["{{resolve:ssm:", {"Ref": "Stage"}, "}}"]]},
            {"Fn::Sub": "{{resolve:ssm:/${Bucket}/x}}"},
            "{{resolve:ssm:/never/closed",
            {"Fn::Join": ["", ["x{{resolve:ssm:/a}}y{{resolve:ssm:", {"Ref": "Bucket"}]]},
        ],
        ids=["around_a_parameter", "around_a_resource", "not_closed", "second_one_open"],
    )
    def test_a_reference_that_cannot_be_placed_makes_the_whole_value_unknown(
        self, value: Any
    ) -> None:
        (segment,) = _segments(value)
        assert isinstance(segment, Unknown)
        assert segment.reason is UnknownReason.DYNAMIC_REFERENCE

    def test_what_the_value_reads_is_kept(self) -> None:
        assert _segments({"Fn::Sub": "{{resolve:ssm:/${Bucket}/x}}"}) == (
            self._dynamic("", BUCKET_REF),
        )

    def test_a_number_or_a_boolean_is_never_a_reference(self) -> None:
        assert _resolve(7) == text_scalar("7")
        assert _resolve(True) == text_scalar("true")


# -- The budget: what is not resolved is unknown, and the truncation is visible -----------------


def _wide_template(resources: int) -> dict[str, Any]:
    """Roles that each hold a policy; the last one allows everything."""
    names = [f"Role{index}" for index in range(resources)]
    return {
        "Resources": {
            name: {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": name,
                    "Policies": [
                        {
                            "PolicyName": "inline",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "*" if name == names[-1] else "s3:GetObject",
                                        "Resource": [
                                            {"Fn::Sub": f"arn:aws:s3:::{peer}/*"} for peer in names
                                        ],
                                    }
                                ],
                            },
                        }
                    ],
                },
            }
            for name in names
        }
    }


class TestBudgetNeverHides:
    DOCUMENT = "Policies.0.PolicyDocument"

    def test_a_policy_past_the_budget_is_unknown_not_absent(self) -> None:
        template = _wide_template(30)
        full = CloudFormationParser(resolve=True).parse(template)
        last = _resource(full, "Role29")
        assert last.resolution.attribute(f"{self.DOCUMENT}.Statement.0.Action") == text_scalar("*")
        assert not full.resolution.truncated

        cut = CloudFormationParser(budget_limit=400, resolve=True).parse(template)
        assert cut.resolution.truncated is True
        last = _resource(cut, "Role29")
        assert last.resolution.resolved != MapValue()
        assert last.resolution.attribute_state("Policies") is ValueState.UNKNOWN
        assert (
            last.resolution.attribute_state(f"{self.DOCUMENT}.Statement.0.Action")
            is ValueState.UNKNOWN
        )
        assert last.resolution.unresolved == unknown(UnknownReason.BUDGET)
        opaque = last.resolution.policy_document(self.DOCUMENT)
        assert isinstance(opaque, OpaqueDocument)
        assert opaque.reason is UnknownReason.BUDGET

    def test_the_resources_before_the_cut_are_whole_and_the_others_are_marked(self) -> None:
        cut = CloudFormationParser(budget_limit=400, resolve=True).parse(_wide_template(30))
        states = [resource.resolution.truncated for resource in cut.resources]
        first_cut = states.index(True)
        assert 0 < first_cut < len(states)
        assert states == [False] * first_cut + [True] * (len(states) - first_cut)
        whole = cut.resources[first_cut - 1]
        document = whole.resolution.policy_document(self.DOCUMENT)
        assert isinstance(document, RenderedDocument)
        assert lookup(document.document, "Statement.0.Action") == text_scalar("s3:GetObject")
        # The resource the budget ran out in is cut short, not emptied
        partial = cut.resources[first_cut]
        assert partial.resolution.attribute_state("RoleName") is not ValueState.ABSENT
        assert partial.resolution.attribute_state(self.DOCUMENT) is ValueState.UNKNOWN

    def test_the_truncation_reaches_the_graph(self) -> None:
        cut = CloudFormationParser(budget_limit=400, resolve=True).parse(_wide_template(30))
        graph = InfraGraph.from_parsed(cut)
        assert graph_truncated(graph)
        truncated = truncated_nodes(graph)
        assert [node.id for node in truncated] == [
            r.address for r in cut.resources if r.resolution.truncated
        ]
        node = graph.get_node("Role29")
        assert node is not None and node.resolution.truncated
        assert node.resolution.unresolved == unknown(UnknownReason.BUDGET)
        # Nothing of this is in the serialized graph, which the goldens record
        assert "truncated" not in str(graph.to_dict())

    def test_a_template_within_the_budget_marks_nothing(self) -> None:
        full = CloudFormationParser(resolve=True).parse(_wide_template(30))
        assert not any(resource.resolution.truncated for resource in full.resources)
        graph = InfraGraph.from_parsed(full)
        assert truncated_nodes(graph) == []
        assert not graph_truncated(graph)

    @pytest.mark.parametrize("limit", [0, 1, 2, 5, 17, 60, 200, 399])
    def test_no_stated_property_reads_as_absent_under_any_small_budget(self, limit: int) -> None:
        template = _wide_template(12)
        cut = CloudFormationParser(budget_limit=limit, resolve=True).parse(template)
        for resource in cut.resources:
            for path in ("RoleName", "Policies", "Policies.0.PolicyName", self.DOCUMENT):
                assert resource.resolution.attribute_state(path) is not ValueState.ABSENT, (
                    limit,
                    path,
                )

    def test_a_join_past_the_budget_is_unknown(self) -> None:
        value = {"Fn::Join": ["", [{"Ref": "Bucket"}, "/", {"Ref": "Queue"}, "/*"]]}
        resolver = TemplateResolver(TEMPLATE, budget_for(value, 4))
        resolved = _properties(resolver, {"Value": value, "After": "x"})
        assert lookup(resolved, "Value") is not None
        assert _unknown_reasons(lookup(resolved, "Value")) == {UnknownReason.BUDGET}
        assert lookup(resolved, "After") is not None


def _unknown_reasons(value: Value | None) -> set[UnknownReason]:
    assert isinstance(value, Scalar)
    return {segment.reason for segment in value.segments if isinstance(segment, Unknown)}


class TestWideJoins:
    def test_a_join_of_many_members_is_one_literal(self) -> None:
        members = [f"m{index}" for index in range(2_000)]
        resolved = _resolve({"Fn::Join": [",", members]})
        assert resolved == text_scalar(",".join(members))

    def test_a_join_of_references_keeps_every_segment_in_order(self) -> None:
        members: list[Any] = []
        for index in range(300):
            members.extend([f"t{index}", {"Ref": "Bucket"}])
        segments = _segments({"Fn::Join": ["-", members]})
        assert len(segments) == 600
        assert segments[0] == Literal("t0-")
        assert segments[1] == BUCKET_REF
        assert segments[-1] == BUCKET_REF
        assert reads_of(Scalar(segments)) == (BUCKET_REF,)

    def test_alternatives_inside_a_wide_join_are_all_kept(self) -> None:
        condition = {"Fn::If": ["IsProd", "prod", "dev"]}
        members = [*("x" for _ in range(200)), condition, *("y" for _ in range(200))]
        resolved = _resolve({"Fn::Join": ["", members]})
        assert resolved == Choice(
            (
                text_scalar("x" * 200 + "prod" + "y" * 200),
                text_scalar("x" * 200 + "dev" + "y" * 200),
            )
        )


RUNTIME_TYPE = "AWS::BedrockAgentCore::Runtime"


class TestWhereAnAgentIsLookedFor:
    """``holds_agentcore`` reads a type only where a resource type stands."""

    def test_a_type_key_inside_properties_is_no_resource(self) -> None:
        template = {
            "Resources": {
                "B": {"Type": "AWS::S3::Bucket", "Properties": {"X": {"Type": RUNTIME_TYPE}}}
            }
        }
        assert not holds_agentcore(template)
        assert CloudFormationParser().parse(template).resolution is None

    @pytest.mark.parametrize(
        "resources",
        [
            {"A": {"Type": RUNTIME_TYPE}},
            # An entry 1.0.0 skips
            {"A": {"Type": RUNTIME_TYPE, "Properties": 7}},
            {"Fn::ForEach::Agents": ["N", ["A"], {"Agent${N}": {"Type": RUNTIME_TYPE}}]},
            {
                "Fn::ForEach::Outer": [
                    "N",
                    ["A"],
                    {"Fn::ForEach::Inner": ["M", ["B"], {"Agent${N}${M}": {"Type": RUNTIME_TYPE}}]},
                ]
            },
        ],
        ids=["entry", "skipped_entry", "for_each", "nested_for_each"],
    )
    def test_an_agent_where_a_type_stands_is_found(self, resources: dict[str, Any]) -> None:
        template = {"Transform": LANGUAGE_EXTENSIONS, "Resources": resources}
        assert holds_agentcore(template)
        assert CloudFormationParser().parse(template).resolution is not None

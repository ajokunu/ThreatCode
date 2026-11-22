"""``policy_value`` and ``node_arn``: resolved values as the IAM evaluator takes them."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.test_iam.test_roles_support import TERRAFORM_PLAN, graph_of, resource
from threatcode import iam
from threatcode.iam.policy import Known, PolicyValue, Unresolved
from threatcode.iam.roles import (
    ARN,
    ConvertedValue,
    ValuePosition,
    node_arn,
    node_reference,
    policy_value,
    split_node_reference,
)
from threatcode.ir import values as ir
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import AssumptionKind

OTHER = ValuePosition.OTHER
RESOURCE = ValuePosition.RESOURCE


def template() -> InfraGraph:
    return graph_of(
        resource("aws_iam_role", "Role"),
        resource("aws_bedrockagentcore_memory", "Memory"),
        resource("aws_bedrockagentcore_runtime", "Runtime"),
        resource("aws_lambda_function", "Function"),
        resource("aws_ssm_parameter", "Parameter"),
        resource("custom_lookup", "Lookup"),
    )


def plan() -> InfraGraph:
    return graph_of(
        resource("aws_iam_role", "aws_iam_role.agent"),
        resource("aws_iam_role", 'aws_iam_role.each["a"]'),
        resource("aws_iam_role", 'aws_iam_role.each["b"]'),
        resource("aws_bedrockagentcore_memory", "aws_bedrockagentcore_memory.m"),
        resource("aws_sqs_queue", "aws_sqs_queue.jobs"),
        resource("null_resource", "null_resource.x"),
        format_type=TERRAFORM_PLAN,
    )


def scalar(*segments: ir.Segment) -> ir.Scalar:
    return ir.Scalar(tuple(segments))


def ref(address: str) -> ir.NodeAttribute:
    return ir.NodeAttribute(address, "", ir.Access.REF)


def getatt(address: str, attribute: str) -> ir.NodeAttribute:
    return ir.NodeAttribute(address, attribute, ir.Access.GET_ATT)


def unknown(reason: ir.UnknownReason, detail: str = "", *reads: ir.Read) -> ir.Unknown:
    return ir.Unknown(reason, detail, tuple(reads))


def computed(*reads: ir.Read) -> ir.Scalar:
    return scalar(unknown(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN, "", *reads))


def read(address: str, attribute: str = "", certain: bool = True) -> ir.NodeAttribute:
    return ir.NodeAttribute(
        address,
        attribute,
        ir.Access.ATTRIBUTE if attribute else ir.Access.OBJECT,
        ir.Certainty.DEFINITE if certain else ir.Certainty.CONDITIONAL,
    )


def node(address: str, attribute: str, colons: int | None, literal: bool = True) -> Unresolved:
    return Unresolved(node_reference(address, attribute), colons, literal, node=True)


TEMPLATE_SEGMENTS = [
    (ir.Literal("arn:aws:s3:::bucket/*"), Known("arn:aws:s3:::bucket/*")),
    (ir.PseudoParameter("AWS::AccountId"), Unresolved("pseudo:AWS::AccountId", 0, True, False)),
    (ir.PseudoParameter("AWS::Region"), Unresolved("pseudo:AWS::Region", 0, True, False)),
    (ir.PseudoParameter("AWS::Partition"), Unresolved("pseudo:AWS::Partition", 0, True, False)),
    (ir.PseudoParameter("AWS::StackId"), Unresolved("pseudo:AWS::StackId", 5, True, False)),
    (ir.PseudoParameter("AWS::NoValue"), Unresolved("pseudo:AWS::NoValue", None, False, False)),
    (ref("Role"), node("Role", "name", 0)),
    (getatt("Role", "Arn"), node("Role", "arn", 5)),
    (getatt("Role", "RoleId"), node("Role", "id", 0)),
    (ref("Memory"), node("Memory", "arn", 5)),
    (getatt("Memory", "MemoryArn"), node("Memory", "arn", 5)),
    (getatt("Memory", "MemoryId"), node("Memory", "id", 0)),
    (ref("Runtime"), node("Runtime", "ref", None)),
    (getatt("Runtime", "AgentRuntimeArn"), node("Runtime", "arn", 5)),
    (getatt("Function", "Arn"), node("Function", "arn", 6)),
    # what the table does not know may be text a person typed: never literal
    (getatt("Parameter", "Value"), node("Parameter", "attr:Value", None, literal=False)),
    (ref("Parameter"), node("Parameter", "ref", None, literal=False)),
    (getatt("Lookup", "Arn"), node("Lookup", "attr:Arn", None, literal=False)),
    # a reference to something that is not a node of the graph
    (ref("Gone"), Unresolved()),
    (getatt("Gone", "Arn"), Unresolved()),
    # a parameter and an import are named and promise nothing
    (
        unknown(ir.UnknownReason.PARAMETER, "Environment"),
        Unresolved("param:Environment", None, False, False),
    ),
    (
        unknown(ir.UnknownReason.IMPORT_VALUE, "SharedRoleArn"),
        Unresolved("import:SharedRoleArn", None, False, False),
    ),
    (unknown(ir.UnknownReason.IMPORT_VALUE), Unresolved()),
    (unknown(ir.UnknownReason.PARAMETER), Unresolved()),
    (unknown(ir.UnknownReason.FIND_IN_MAP, "Map"), Unresolved()),
    (unknown(ir.UnknownReason.DYNAMIC_REFERENCE), Unresolved()),
    (unknown(ir.UnknownReason.TRANSFORM, "", getatt("Role", "Arn")), Unresolved()),
    (unknown(ir.UnknownReason.BUDGET), Unresolved()),
]


class TestTemplateSegments:
    @pytest.mark.parametrize(("segment", "expected"), TEMPLATE_SEGMENTS)
    def test_each_kind_of_segment_gets_its_name_and_flags(
        self, segment: ir.Segment, expected: iam.Segment
    ) -> None:
        # Text on both sides, so that the segment under test is not the whole value
        found = policy_value(scalar(ir.Literal("<"), segment, ir.Literal(">")), template(), OTHER)

        assert found.value.segments in (
            (Known("<"), expected, Known(">")),
            (Known("<" + expected.text + ">"),) if isinstance(expected, Known) else (),
        )
        assert found.assumptions == ()
        assert found.unknown_reach == ()

    def test_a_template_reference_is_the_same_whatever_the_position(self) -> None:
        value = scalar(getatt("Memory", "MemoryArn"))

        assert len({policy_value(value, template(), position) for position in ValuePosition}) == 1

    def test_text_is_merged_and_the_segments_keep_their_order(self) -> None:
        value = scalar(
            ir.Literal("arn:"),
            ir.PseudoParameter("AWS::Partition"),
            ir.Literal(":bedrock-agentcore:"),
            ir.PseudoParameter("AWS::Region"),
            ir.Literal(":"),
            ir.PseudoParameter("AWS::AccountId"),
            ir.Literal(":memory"),
            ir.Literal("/"),
            getatt("Memory", "MemoryId"),
            ir.Literal("/*"),
        )

        found = policy_value(value, template(), RESOURCE).value

        assert str(found) == (
            "arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:"
            "<pseudo:AWS::AccountId>:memory/<node:Memory#id>/*"
        )
        assert Known(":memory/") in found.segments

    def test_the_empty_scalar_is_empty_text(self) -> None:
        assert policy_value(ir.Scalar(), template(), OTHER) == ConvertedValue(PolicyValue(()))
        assert policy_value(ir.Scalar(), template(), OTHER).value.text == ""

    def test_a_policy_variable_in_known_text_stays_text(self) -> None:
        found = policy_value(
            scalar(ir.Literal("arn:aws:s3:::b/${aws:username}/*")), template(), RESOURCE
        )

        assert found.value.text == "arn:aws:s3:::b/${aws:username}/*"

    def test_a_reference_under_a_condition_says_so(self) -> None:
        conditional = ir.NodeAttribute(
            "Memory", "MemoryArn", ir.Access.GET_ATT, ir.Certainty.CONDITIONAL
        )

        found = policy_value(scalar(conditional, ir.Literal("/*")), template(), RESOURCE)

        assert found.value.segments == (node("Memory", "arn", 5), Known("/*"))
        assert [(entry.kind, entry.subject) for entry in found.assumptions] == [
            (AssumptionKind.CONDITIONAL_REFERENCE, "node:Memory#arn")
        ]

    def test_a_conditional_reference_to_nothing_assumes_nothing(self) -> None:
        gone = ir.NodeAttribute("Gone", "Arn", ir.Access.GET_ATT, ir.Certainty.CONDITIONAL)

        assert policy_value(scalar(gone), template(), RESOURCE) == ConvertedValue(
            PolicyValue((Unresolved(),))
        )


class TestPlanValues:
    def test_a_value_the_plan_knows_is_text(self) -> None:
        found = policy_value(
            scalar(ir.Literal("arn:aws:iam::123456789012:role/agent")), plan(), RESOURCE
        )

        assert found == ConvertedValue(PolicyValue.known("arn:aws:iam::123456789012:role/agent"))

    @pytest.mark.parametrize(
        ("reads", "position", "expected"),
        [
            ((read("aws_iam_role.agent", "arn"),), RESOURCE, node("aws_iam_role.agent", "arn", 5)),
            ((read("aws_iam_role.agent", "arn"),), OTHER, node("aws_iam_role.agent", "arn", 5)),
            ((read("aws_iam_role.agent", "name"),), OTHER, node("aws_iam_role.agent", "name", 0)),
            ((read("aws_iam_role.agent", "id"),), OTHER, node("aws_iam_role.agent", "name", 0)),
            (
                (read("aws_bedrockagentcore_memory.m", "arn"),),
                RESOURCE,
                node("aws_bedrockagentcore_memory.m", "arn", 5),
            ),
            (
                (read("aws_sqs_queue.jobs", "arn"),),
                RESOURCE,
                node("aws_sqs_queue.jobs", "arn", None),
            ),
            (
                (read("aws_sqs_queue.jobs", "url"),),
                RESOURCE,
                node("aws_sqs_queue.jobs", "attr:url", None, literal=False),
            ),
            # a read that does not name the attribute is the ARN where an ARN is expected
            ((read("aws_iam_role.agent"),), RESOURCE, node("aws_iam_role.agent", "arn", 5)),
            (
                (read("aws_iam_role.agent"),),
                ValuePosition.PRINCIPAL,
                node("aws_iam_role.agent", "arn", 5),
            ),
            (
                (read("aws_iam_role.agent"),),
                ValuePosition.ARN,
                node("aws_iam_role.agent", "arn", 5),
            ),
            ((read("aws_sqs_queue.jobs"),), RESOURCE, node("aws_sqs_queue.jobs", "arn", None)),
            # and promises nothing anywhere else, or for a type that has no ARN to promise
            (
                (read("aws_iam_role.agent"),),
                OTHER,
                node("aws_iam_role.agent", "object", None, False),
            ),
            ((read("null_resource.x"),), RESOURCE, node("null_resource.x", "object", None, False)),
        ],
    )
    def test_a_computed_read_is_the_attribute_it_reads_on_an_assumption(
        self, reads: tuple[ir.Read, ...], position: ValuePosition, expected: Unresolved
    ) -> None:
        found = policy_value(computed(*reads), plan(), position)

        assert found.value.segments == (expected,)
        assert [(entry.kind, entry.subject) for entry in found.assumptions] == [
            (AssumptionKind.COMPUTED_READ, expected.ref)
        ]
        assert found.unknown_reach == ()

    def test_the_instance_of_the_same_key_is_two_assumptions_and_lists_what_else_it_may_be(
        self,
    ) -> None:
        instances = ('aws_iam_role.each["a"]', 'aws_iam_role.each["b"]')
        reach = ir.AnyInstance("aws_iam_role.each", instances)

        found = policy_value(computed(read(instances[0], certain=False), reach), plan(), RESOURCE)

        assert found.value.segments == (node(instances[0], "arn", 5),)
        assert [entry.kind for entry in found.assumptions] == [
            AssumptionKind.COMPUTED_READ,
            AssumptionKind.CONDITIONAL_REFERENCE,
        ]
        # The tuple of the resolver itself: listing it costs nothing per value
        assert found.unknown_reach is instances

    def test_several_blocks_of_unknown_reach_are_listed_once_each(self) -> None:
        first = ir.AnyInstance(
            "aws_iam_role.each", ('aws_iam_role.each["a"]', 'aws_iam_role.each["b"]')
        )
        second = ir.AnyInstance("module.m", ('aws_iam_role.each["b"]', "aws_iam_role.agent"))

        found = policy_value(
            computed(read("aws_iam_role.agent", "arn"), first, second), plan(), OTHER
        )

        assert found.unknown_reach == (
            'aws_iam_role.each["a"]',
            'aws_iam_role.each["b"]',
            "aws_iam_role.agent",
        )

    @pytest.mark.parametrize(
        "value",
        [
            computed(),
            computed(read("aws_iam_role.agent", "arn"), read("aws_sqs_queue.jobs", "arn")),
            computed(
                read("aws_iam_role.agent", "arn"),
                ir.Unfollowed(ir.UnknownReason.LOCAL_VALUE, "local.x"),
            ),
            computed(read("aws_iam_role.gone", "arn")),
            computed(ir.AnyInstance("aws_iam_role.each", ('aws_iam_role.each["a"]',))),
            scalar(unknown(ir.UnknownReason.COMPUTED, "", read("aws_iam_role.agent", "arn"))),
            scalar(unknown(ir.UnknownReason.HCL_NOT_EVALUATED)),
            scalar(unknown(ir.UnknownReason.WRITE_ONLY)),
            scalar(unknown(ir.UnknownReason.BUDGET)),
        ],
    )
    def test_any_other_unknown_value_promises_nothing(self, value: ir.Scalar) -> None:
        assert policy_value(value, plan(), RESOURCE) == ConvertedValue(PolicyValue((Unresolved(),)))

    def test_a_computed_part_inside_text_is_not_taken_for_the_attribute(self) -> None:
        """Only a value that is one unknown part can be the attribute it reads."""
        value = scalar(
            ir.Literal("arn:"),
            unknown(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN, "", read("aws_iam_role.agent", "arn")),
        )

        assert policy_value(value, plan(), RESOURCE).value.segments == (Known("arn:"), Unresolved())


class TestWhatTheNamesProve:
    """The conversions of both dialects meet the ARN of the node in the evaluator."""

    def decide(self, graph: InfraGraph, pattern: ConvertedValue, address: str) -> iam.Decision:
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "bedrock-agentcore:GetMemory",
                    "Resource": [pattern.value],
                }
            ],
        }
        policies = iam.PolicySet(identity=(iam.parse_policy(document, source="p"),))
        target = graph.get_node(address)
        assert target is not None
        return iam.decide(policies, "bedrock-agentcore:GetMemory", node_arn(target))

    @pytest.mark.parametrize("written", [ref("Memory"), getatt("Memory", "MemoryArn")])
    def test_a_template_grant_on_a_node_is_definite_on_it(self, written: ir.NodeAttribute) -> None:
        graph = template()

        decision = self.decide(graph, policy_value(scalar(written), graph, RESOURCE), "Memory")

        assert decision.certainty is iam.Certainty.DEFINITE
        scope = iam.classify_resource(decision.decisive[0].matched[0])
        assert scope.kind is iam.ScopeKind.REFERENCE
        assert split_node_reference(scope.reference) == ("Memory", ARN)

    def test_a_plan_grant_on_a_node_meets_it_and_carries_its_assumption(self) -> None:
        graph = plan()
        pattern = policy_value(
            computed(read("aws_bedrockagentcore_memory.m", "arn")), graph, RESOURCE
        )

        decision = self.decide(graph, pattern, "aws_bedrockagentcore_memory.m")

        assert decision.certainty is iam.Certainty.DEFINITE
        assert pattern.assumptions, "the caller must make whatever rests on it conditional"

    def test_a_grant_on_one_node_is_not_definite_on_another(self) -> None:
        graph = template()
        pattern = policy_value(scalar(getatt("Role", "Arn")), graph, RESOURCE)

        assert self.decide(graph, pattern, "Memory").certainty is not iam.Certainty.DEFINITE

    @pytest.mark.parametrize(
        "written",
        [
            unknown(ir.UnknownReason.PARAMETER, "MemoryArn"),
            unknown(ir.UnknownReason.IMPORT_VALUE, "MemoryArn"),
            getatt("Parameter", "Value"),
            getatt("Lookup", "Arn"),
        ],
    )
    def test_text_a_person_may_have_typed_never_proves_a_scope(self, written: ir.Segment) -> None:
        """A parameter may hold "*": a grant on it is never scoped to one resource."""
        graph = template()
        pattern = policy_value(scalar(written), graph, RESOURCE)

        assert all(
            not part.literal for part in pattern.value.segments if isinstance(part, Unresolved)
        )
        assert iam.classify_resource(pattern.value).kind is iam.ScopeKind.UNKNOWN
        assert self.decide(graph, pattern, "Memory").certainty is iam.Certainty.UNKNOWN


class TestNodeArn:
    @pytest.mark.parametrize(
        ("resource_type", "colons"),
        [
            ("aws_iam_role", 5),
            ("aws_lambda_function", 6),
            ("aws_secretsmanager_secret", 6),
            ("aws_bedrockagentcore_memory", 5),
            ("aws_bedrockagentcore_runtime", 5),
            ("aws_bedrockagentcore_agent_runtime", 5),
            ("aws_iam_managed_policy", 5),
        ],
    )
    def test_a_node_of_the_table_is_its_arn_reference(
        self, resource_type: str, colons: int
    ) -> None:
        graph = graph_of(resource(resource_type, "X"))
        found = graph.get_node("X")
        assert found is not None

        assert node_arn(found) == PolicyValue((node("X", "arn", colons),))

    @pytest.mark.parametrize(
        "resource_type",
        ["aws_sqs_queue", "aws_bedrockagentcore_gateway_target", "aws_iam_policy", "custom_x", ""],
    )
    def test_a_node_without_an_arn_in_the_table_matches_nothing_for_certain(
        self, resource_type: str
    ) -> None:
        graph = graph_of(resource(resource_type, "X"))
        found = graph.get_node("X")
        assert found is not None

        assert node_arn(found) == PolicyValue((Unresolved(),))

    def test_an_arn_the_plan_states_is_that_text(self) -> None:
        arn = "arn:aws:iam::123456789012:role/existing"
        graph = graph_of(
            resource("aws_iam_role", "aws_iam_role.existing", {"arn": arn, "name": "existing"}),
            format_type=TERRAFORM_PLAN,
        )
        found = graph.get_node("aws_iam_role.existing")
        assert found is not None

        assert node_arn(found) == PolicyValue.known(arn)

    def test_text_that_is_no_arn_is_not_taken_for_one(self) -> None:
        graph = graph_of(
            resource("aws_iam_role", "aws_iam_role.odd", {"arn": "not-an-arn"}),
            format_type=TERRAFORM_PLAN,
        )
        found = graph.get_node("aws_iam_role.odd")
        assert found is not None

        assert node_arn(found) == PolicyValue((node("aws_iam_role.odd", "arn", 5),))


ADDRESSES = st.sampled_from(["Role", "Memory", "Runtime", "Parameter", "Gone", "", "a#b", "%23"])
TEXT = st.text(max_size=12)
NODE_READS = st.builds(
    ir.NodeAttribute,
    ADDRESSES,
    TEXT,
    st.sampled_from(list(ir.Access)),
    st.sampled_from(list(ir.Certainty)),
)
READS = st.one_of(
    NODE_READS,
    st.builds(ir.AnyInstance, TEXT, st.lists(ADDRESSES, max_size=3).map(tuple)),
    st.builds(ir.Unfollowed, st.sampled_from(list(ir.UnknownReason)), TEXT),
)
SEGMENTS = st.one_of(
    st.builds(ir.Literal, TEXT),
    st.builds(
        ir.PseudoParameter, st.sampled_from(["AWS::Region", "AWS::StackId", "AWS::NoValue", ""])
    ),
    NODE_READS,
    st.builds(
        ir.Unknown,
        st.sampled_from(list(ir.UnknownReason)),
        TEXT,
        st.lists(READS, max_size=3).map(tuple),
    ),
)
SCALARS = st.lists(SEGMENTS, max_size=5).map(lambda parts: ir.Scalar(tuple(parts)))


class TestConversionNeverFails:
    @given(value=SCALARS, position=st.sampled_from(list(ValuePosition)))
    def test_any_scalar_converts_to_a_canonical_value(
        self, value: ir.Scalar, position: ValuePosition
    ) -> None:
        graph = template()

        found = policy_value(value, graph, position)

        assert found == policy_value(value, graph, position)
        assert found.value == PolicyValue(found.value.segments)
        for part in found.value.segments:
            if isinstance(part, Unresolved) and part.literal:
                # Only what AWS generates is literal: a node attribute or a pseudo parameter
                assert part.node or part.ref.startswith("pseudo:")
            if isinstance(part, Unresolved) and part.node:
                named = split_node_reference(part.ref)
                assert named is not None and graph.get_node(named[0]) is not None
        if found.assumptions:
            assert not found.value.is_known

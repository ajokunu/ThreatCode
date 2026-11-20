"""Tests for resolved property values (``threatcode.ir.values``)."""

from __future__ import annotations

from typing import Any

import pytest

from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.values import (
    BASE_BUDGET,
    BUDGET_PER_INPUT_VALUE,
    MAX_VALUE_DEPTH,
    OVER_BUDGET,
    TOO_DEEP,
    Access,
    Certainty,
    Choice,
    Element,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    ResolutionBudget,
    Scalar,
    Unknown,
    UnknownReason,
    ValueState,
    attribute_value,
    budget_for,
    collect_references,
    count_distinct_values,
    elements,
    format_path,
    literal_value,
    lookup,
    node_attributes,
    parse_path,
    scalar,
    state_of,
    text_scalar,
)
from threatcode.parsers.base import ParsedResource

BUCKET_ARN = NodeAttribute("Bucket", "Arn", Access.GET_ATT)
ROLE_REF = NodeAttribute("Role", "", Access.REF)
PARAMETER = Unknown(UnknownReason.PARAMETER, "Stage")


def _budget() -> ResolutionBudget:
    return ResolutionBudget(10_000)


class TestScalar:
    def test_text_is_the_joined_literals(self) -> None:
        assert Scalar((Literal("arn:"), Literal("aws"))).text == "arn:aws"

    def test_no_segments_is_the_empty_string(self) -> None:
        assert Scalar().text == ""
        assert text_scalar("") == Scalar()

    @pytest.mark.parametrize(
        "segment", [BUCKET_ARN, PseudoParameter("AWS::Region"), PARAMETER], ids=type
    )
    def test_text_is_none_when_a_segment_is_not_literal(self, segment: Any) -> None:
        assert Scalar((Literal("a"), segment)).text is None

    def test_normal_form_merges_neighbouring_literals_and_drops_empty_ones(self) -> None:
        built = scalar([Literal("arn:"), Literal(""), Literal("aws:"), BUCKET_ARN, Literal("/*")])
        assert built == Scalar((Literal("arn:aws:"), BUCKET_ARN, Literal("/*")))

    def test_every_unknown_reason_has_an_explanation(self) -> None:
        for reason in UnknownReason:
            assert reason.explanation
            assert "\u2014" not in reason.explanation  # the long dash is not used


class TestState:
    def test_absent(self) -> None:
        assert state_of(None) is ValueState.ABSENT

    def test_known_when_every_leaf_is_literal(self) -> None:
        value = MapValue((("a", ListValue((text_scalar("x"), Scalar()))),))
        assert state_of(value) is ValueState.KNOWN

    @pytest.mark.parametrize(
        "leaf",
        [
            Scalar((BUCKET_ARN,)),
            Scalar((Literal("arn:"), PseudoParameter("AWS::Partition"))),
            Scalar((PARAMETER,)),
            Choice((text_scalar("a"), text_scalar("b"))),
            Choice((text_scalar("a"), None)),
        ],
    )
    def test_unknown_when_any_part_is_decided_later(self, leaf: Any) -> None:
        assert state_of(leaf) is ValueState.UNKNOWN
        assert state_of(MapValue((("deep", ListValue((text_scalar("x"), leaf))),))) is (
            ValueState.UNKNOWN
        )


class TestLookup:
    TREE = MapValue(
        (
            (
                "Policies",
                ListValue(
                    (
                        MapValue(
                            (
                                ("PolicyName", text_scalar("inline")),
                                ("Resource", Scalar((BUCKET_ARN, Literal("/*")))),
                            )
                        ),
                    )
                ),
            ),
            ("0", text_scalar("a key that looks like an index")),
            ("dotted.key", text_scalar("only reachable as parts")),
            ("Computed", Scalar((Unknown(UnknownReason.COMPUTED),))),
        )
    )

    def test_dotted_text_and_parts_name_the_same_place(self) -> None:
        by_text = lookup(self.TREE, "Policies.0.PolicyName")
        by_parts = lookup(self.TREE, ("Policies", 0, "PolicyName"))
        assert by_text == by_parts == text_scalar("inline")

    def test_the_container_decides_whether_a_part_is_an_index(self) -> None:
        assert lookup(self.TREE, "0") == text_scalar("a key that looks like an index")
        assert lookup(self.TREE, ("Policies", "0", "PolicyName")) == text_scalar("inline")

    def test_a_key_with_a_dot_needs_parts(self) -> None:
        assert lookup(self.TREE, "dotted.key") is None
        assert lookup(self.TREE, ("dotted.key",)) == text_scalar("only reachable as parts")

    @pytest.mark.parametrize(
        "path", ["Missing", "Policies.1", "Policies.x", "Policies.-1", "Policies.0.Missing"]
    )
    def test_nothing_set_is_none(self, path: str) -> None:
        assert lookup(self.TREE, path) is None

    def test_below_a_known_leaf_nothing_is_set(self) -> None:
        assert lookup(self.TREE, "Policies.0.PolicyName.deeper") is None

    def test_below_an_unknown_leaf_everything_is_unknown_not_absent(self) -> None:
        found = lookup(self.TREE, "Computed.ingress.0.cidr_blocks")
        assert found == Scalar((Unknown(UnknownReason.COMPUTED),))
        assert state_of(found) is ValueState.UNKNOWN

    def test_the_empty_path_is_the_value_itself(self) -> None:
        assert lookup(self.TREE, "") is self.TREE
        assert lookup(self.TREE, ()) is self.TREE

    def test_lookup_goes_into_each_option_of_a_choice(self) -> None:
        tree = MapValue(
            (
                (
                    "Config",
                    Choice(
                        (
                            MapValue((("Mode", text_scalar("VPC")),)),
                            MapValue((("Mode", text_scalar("PUBLIC")),)),
                        )
                    ),
                ),
            )
        )
        assert lookup(tree, "Config.Mode") == Choice((text_scalar("VPC"), text_scalar("PUBLIC")))

    def test_options_that_agree_are_one_value(self) -> None:
        same = MapValue((("Mode", text_scalar("VPC")),))
        tree = MapValue((("Config", Choice((same, MapValue((("Mode", text_scalar("VPC")),))))),))
        assert lookup(tree, "Config.Mode") == text_scalar("VPC")

    def test_an_option_without_the_path_stays_a_choice_with_none(self) -> None:
        tree = MapValue((("Config", Choice((MapValue((("Mode", text_scalar("VPC")),)), None))),))
        assert lookup(tree, "Config.Mode") == Choice((text_scalar("VPC"), None))
        assert lookup(tree, "Config.Missing") is None

    def test_paths_round_trip_through_text(self) -> None:
        assert parse_path("a.0.b") == ("a", "0", "b")
        assert parse_path(("a", 0, "b")) == ("a", 0, "b")
        assert format_path(("a", 0, "b")) == "a.0.b"


class TestElements:
    def test_a_single_value_is_one_member(self) -> None:
        assert elements(text_scalar("s3:GetObject")) == (
            Element(text_scalar("s3:GetObject"), True),
        )

    def test_a_list_gives_its_members_in_order(self) -> None:
        value = ListValue((text_scalar("a"), ListValue((text_scalar("b"),)), text_scalar("c")))
        assert [e.value.text for e in elements(value) if isinstance(e.value, Scalar)] == [
            "a",
            "b",
            "c",
        ]

    def test_a_choice_gives_the_union_of_its_options_marked_not_definite(self) -> None:
        value = ListValue(
            (
                text_scalar("always"),
                Choice((text_scalar("in prod"), None)),
                Choice((ListValue((text_scalar("x"), text_scalar("y"))), text_scalar("z"))),
            )
        )
        assert elements(value) == (
            Element(text_scalar("always"), True),
            Element(text_scalar("in prod"), False),
            Element(text_scalar("x"), False),
            Element(text_scalar("y"), False),
            Element(text_scalar("z"), False),
        )

    def test_nothing_set_has_no_members(self) -> None:
        assert elements(None) == ()

    def test_a_statement_is_a_member_too(self) -> None:
        statement = MapValue((("Effect", text_scalar("Allow")),))
        assert elements(ListValue((statement,))) == (Element(statement, True),)


class TestReferences:
    def test_node_attributes_cover_segments_and_what_unknown_parts_read(self) -> None:
        value = MapValue(
            (
                ("a", Scalar((Literal("x"), BUCKET_ARN))),
                ("b", Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (ROLE_REF,)),))),
                ("c", ListValue((Scalar((BUCKET_ARN,)),))),
            )
        )
        assert node_attributes(value) == (BUCKET_ARN, ROLE_REF)

    def test_references_are_recorded_at_the_path_of_the_leaf(self) -> None:
        value = MapValue(
            (
                ("Role", Scalar((ROLE_REF,))),
                ("Statement", ListValue((MapValue((("Resource", Scalar((BUCKET_ARN,))),)),))),
                ("Plain", text_scalar("no reference")),
            )
        )
        assert collect_references(value) == {
            ("Role",): (ROLE_REF,),
            ("Statement", 0, "Resource"): (BUCKET_ARN,),
        }

    def test_everything_inside_a_choice_is_recorded_at_the_choice(self) -> None:
        conditional = NodeAttribute("Queue", "Arn", Access.GET_ATT, Certainty.CONDITIONAL)
        value = MapValue(
            (("Resource", Choice((MapValue((("x", Scalar((conditional,))),)), None))),)
        )
        assert collect_references(value) == {("Resource",): (conditional,)}


class TestLiteralValue:
    def test_plain_data_becomes_a_known_tree(self) -> None:
        value = literal_value({"a": [1, True, "x", 1.5], "b": {"c": None}, "d": None}, _budget())
        assert value == MapValue(
            (
                (
                    "a",
                    ListValue(
                        (
                            text_scalar("1"),
                            text_scalar("true"),
                            text_scalar("x"),
                            text_scalar("1.5"),
                        )
                    ),
                ),
                ("b", MapValue()),
            )
        )
        assert state_of(value) is ValueState.KNOWN

    def test_none_is_not_set(self) -> None:
        assert literal_value(None, _budget()) is None

    def test_a_null_list_member_keeps_its_place(self) -> None:
        assert literal_value(["a", None, "c"], _budget()) == ListValue(
            (text_scalar("a"), Scalar(), text_scalar("c"))
        )

    def test_deep_nesting_ends_in_one_unknown_leaf(self) -> None:
        data: Any = "bottom"
        for _ in range(MAX_VALUE_DEPTH + 20):
            data = [data]
        value = literal_value(data, _budget())
        depth = 0
        while isinstance(value, ListValue):
            value = value.items[0]
            depth += 1
        assert value == TOO_DEEP
        assert depth == MAX_VALUE_DEPTH

    def test_the_budget_cuts_a_wide_value_short(self) -> None:
        budget = ResolutionBudget(10)
        value = literal_value(list(range(1_000)), budget)
        assert isinstance(value, ListValue)
        assert budget.exhausted
        assert len(value.items) <= 11
        assert value.items[-1] == OVER_BUDGET


class TestBudget:
    def test_spending_past_the_limit_fails_from_then_on(self) -> None:
        budget = ResolutionBudget(3)
        assert budget.spend(2)
        assert not budget.spend(2)
        assert budget.exhausted
        assert not budget.spend(1)

    def test_shared_and_self_containing_values_are_counted_once(self) -> None:
        shared = ["x"] * 10
        data: dict[str, Any] = {"a": shared, "b": shared, "c": [shared, shared]}
        data["self"] = data
        # The two outer containers, the shared list once with its ten members, and one
        # visit for every further way of reaching a container
        assert count_distinct_values(data) == 2 + 1 + 10 + 4
        assert budget_for(data).spend(BASE_BUDGET + BUDGET_PER_INPUT_VALUE * 17)
        assert not budget_for(data).spend(BASE_BUDGET + BUDGET_PER_INPUT_VALUE * 17 + 1)


class TestAttributeOnResourcesAndNodes:
    RESOLVED = MapValue(
        (
            ("role_arn", Scalar((Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (ROLE_REF,)),))),
            ("name", text_scalar("agent")),
        )
    )

    def test_parsed_resource_reads_its_resolved_properties(self) -> None:
        resource = ParsedResource(
            resource_type="aws_bedrockagentcore_agent_runtime",
            address="aws_bedrockagentcore_agent_runtime.a",
            name="a",
            provider="aws",
            properties={"name": "agent"},
            resolved=self.RESOLVED,
        )
        assert resource.attribute_state("name") is ValueState.KNOWN
        assert resource.attribute_state("role_arn") is ValueState.UNKNOWN
        assert resource.attribute_state("description") is ValueState.ABSENT
        assert resource.attribute("name") == text_scalar("agent")

    def test_a_resource_without_resolution_is_read_from_its_raw_properties(self) -> None:
        resource = ParsedResource(
            resource_type="kubernetes_deployment",
            address="deployment/web",
            name="web",
            provider="kubernetes",
            properties={"spec": {"replicas": 2, "containers": [{"image": "nginx"}]}, "x": None},
        )
        assert resource.resolved is None
        assert resource.references == {}
        assert resource.attribute("spec.replicas") == text_scalar("2")
        assert resource.attribute(("spec", "containers", 0, "image")) == text_scalar("nginx")
        assert resource.attribute_state("spec.containers.1") is ValueState.ABSENT
        assert resource.attribute_state("x") is ValueState.ABSENT
        assert resource.attribute_state("spec.replicas.deeper") is ValueState.ABSENT

    def test_infra_node_has_the_same_lookup(self) -> None:
        node = InfraNode(
            id="a",
            resource_type="t",
            name="a",
            category=NodeCategory.UNKNOWN,
            trust_zone=TrustZone.PRIVATE,
            properties={"name": "agent"},
            resolved=self.RESOLVED,
            references={("role_arn",): (ROLE_REF,)},
        )
        assert node.attribute_state("role_arn") is ValueState.UNKNOWN
        assert node.attribute_state("missing") is ValueState.ABSENT
        assert node.attribute("name") == text_scalar("agent")
        assert node.references[("role_arn",)] == (ROLE_REF,)

    def test_defaults_are_empty(self) -> None:
        node = InfraNode(
            id="a",
            resource_type="t",
            name="a",
            category=NodeCategory.UNKNOWN,
            trust_zone=TrustZone.PRIVATE,
        )
        assert node.references == {}
        assert node.resolved is None
        assert attribute_value(None, {}, "anything") is None

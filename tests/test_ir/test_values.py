"""Tests for resolved property values (``threatcode.ir.resolved``)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.values_support import (
    OVER_BUDGET,
    TOO_DEEP,
    unknown,
    unknown_map,
)
from threatcode.ir._build import (
    BASE_BUDGET,
    BUDGET_PER_INPUT_VALUE,
    MAX_VALUE_DEPTH,
    Complete,
    ResolutionBudget,
    Unknowns,
    budget_for,
    collect_references,
    count_distinct_values,
    literal_value,
    node_attributes,
    opened_map,
    scalar,
    size_of,
    strongest,
    text_scalar,
    unreadable_properties,
    weaken,
    whole_unknown,
)
from threatcode.ir.attributes import Resolution
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.policy_documents import (
    DocumentChoice,
    OpaqueDocument,
    Provenance,
    RecoveredDocument,
    RenderedDocument,
    policy_document,
)
from threatcode.ir.resolved import (
    Access,
    AnyInstance,
    Certainty,
    Choice,
    Element,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    NodeKey,
    NodeScope,
    Occurrence,
    PseudoParameter,
    Scalar,
    Unfollowed,
    Unknown,
    UnknownReason,
    ValueState,
    elements,
    format_path,
    lookup,
    node_scope,
    path_key,
    reads_of,
    state_of,
)
from threatcode.parsers.base import ParsedResource

BUCKET_ARN = NodeAttribute("Bucket", "Arn", Access.GET_ATT)
ROLE_REF = NodeAttribute("Role", "", Access.REF)
PARAMETER = unknown(UnknownReason.PARAMETER, "Stage")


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
            ("Computed", Scalar((unknown(UnknownReason.COMPUTED),))),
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
        assert found == Scalar((unknown(UnknownReason.COMPUTED),))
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
        assert path_key("a.0.b") == path_key(("a", 0, "b")) == path_key(["a", "0", "b"])
        assert path_key("a.0.b") == ("a", "0", "b")
        assert path_key("") == path_key(()) == ()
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
                ("b", Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (ROLE_REF,)),))),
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


class TestAListWithAMemberThatMayBeRemoved:
    """``Fn::If`` with ``AWS::NoValue`` as a list member: the members after it move up."""

    A, B, D, E = (text_scalar(text) for text in "abde")
    LIST = ListValue((A, Choice((B, None)), D, E))

    def test_before_the_member_an_index_is_the_stated_member(self) -> None:
        assert lookup(self.LIST, "0") == self.A

    def test_at_the_member_stands_itself_or_the_next_one(self) -> None:
        assert lookup(self.LIST, "1") == Choice((self.B, self.D))

    def test_after_the_member_an_index_is_one_of_two_members_never_one_known_value(self) -> None:
        # Stated third, "d" is deployed second when "b" is removed
        assert lookup(self.LIST, "2") == Choice((self.D, self.E))
        assert state_of(lookup(self.LIST, "2")) is ValueState.UNKNOWN

    def test_the_last_index_may_be_past_the_end(self) -> None:
        assert lookup(self.LIST, "3") == Choice((self.E, None))
        assert lookup(self.LIST, "4") is None

    def test_two_removable_members(self) -> None:
        both = ListValue((Choice((None, self.A)), Choice((self.B, None)), self.D))
        assert lookup(both, "0") == Choice((self.A, self.B, self.D))
        assert lookup(both, "1") == Choice((self.B, self.D, None))
        assert lookup(both, "2") == Choice((self.D, None))
        assert lookup(both, "3") is None

    def test_a_path_goes_on_below_each_member_that_can_stand_there(self) -> None:
        maps = ListValue(
            (
                Choice((MapValue((("Key", self.A),)), None)),
                MapValue((("Key", self.B),)),
            )
        )
        assert lookup(maps, "0.Key") == Choice((self.A, self.B))
        assert lookup(maps, "1.Key") == Choice((self.B, None))

    def test_a_member_that_is_a_choice_of_values_moves_nothing(self) -> None:
        plain = ListValue((Choice((self.A, self.B)), self.D))
        assert lookup(plain, "1") == self.D

    def test_the_members_are_read_without_positions(self) -> None:
        assert [element.value for element in elements(self.LIST)] == [
            self.A,
            self.B,
            self.D,
            self.E,
        ]
        assert [element.definite for element in elements(self.LIST)] == [True, False, True, True]


class TestLiteralValue:
    def test_plain_data_becomes_a_known_tree(self) -> None:
        value = literal_value(
            {"a": [1, True, "x", 1.5], "b": {"c": None}, "d": None}, _budget(), Unknowns("x")
        )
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
        assert literal_value(None, _budget(), Unknowns("x")) is None

    def test_a_null_list_member_keeps_its_place_and_is_no_text(self) -> None:
        # null is not the empty string: the member is there, and what it holds is not known
        null = Scalar((unknown(UnknownReason.MALFORMED_INPUT, "a null member of a list"),))
        assert literal_value(["a", None, "c"], _budget(), Unknowns("x")) == ListValue(
            (text_scalar("a"), null, text_scalar("c"))
        )

    def test_deep_nesting_ends_in_one_unknown_leaf(self) -> None:
        data: Any = "bottom"
        for _ in range(MAX_VALUE_DEPTH + 20):
            data = [data]
        value = literal_value(data, _budget(), Unknowns("x"))
        depth = 0
        while isinstance(value, ListValue):
            value = value.items[0]
            depth += 1
        assert value == TOO_DEEP
        assert depth == MAX_VALUE_DEPTH

    def test_the_budget_cuts_a_wide_value_short(self) -> None:
        budget = ResolutionBudget(10)
        value = literal_value(list(range(1_000)), budget, Unknowns("x"))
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
            ("role_arn", Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (ROLE_REF,)),))),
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
            resolution=Resolution(
                address="aws_bedrockagentcore_agent_runtime.a", resolved=self.RESOLVED
            ),
        )
        assert resource.resolution.attribute_state("name") is ValueState.KNOWN
        assert resource.resolution.attribute_state("role_arn") is ValueState.UNKNOWN
        assert resource.resolution.attribute_state("description") is ValueState.ABSENT
        assert resource.resolution.attribute("name") == text_scalar("agent")

    def test_a_resource_without_resolution_reads_nothing(self) -> None:
        # 1.0.0 resolves no unit without an AgentCore resource: its resources carry no
        # resolution, and nothing is read from their raw properties in its place
        resource = ParsedResource(
            resource_type="kubernetes_deployment",
            address="deployment/web",
            name="web",
            provider="kubernetes",
            properties={"spec": {"replicas": 2}},
        )
        assert resource.resolution is None

    def test_properties_that_are_not_a_mapping_are_unknown_not_absent(self) -> None:
        # What a parser says of a resource whose properties cannot be read: that does not
        # show that nothing is set
        resolution = Resolution(address="custom_widget.a", resolved=unreadable_properties("a"))
        unreadable = unknown(
            UnknownReason.MALFORMED_INPUT, "the properties of the resource are not a mapping"
        )
        assert resolution.unresolved == unreadable
        assert "does not have the documented shape" in unreadable.explanation
        for path in ("spec", "spec.replicas", ("containers", 0, "image")):
            assert resolution.attribute(path) == Scalar((unreadable,)), path
            assert resolution.attribute_state(path) is ValueState.UNKNOWN, path
        document = resolution.policy_document("policy")
        assert isinstance(document, OpaqueDocument)
        assert document.reason is UnknownReason.MALFORMED_INPUT

    def test_infra_node_has_the_same_lookup(self) -> None:
        node = InfraNode(
            id="a",
            resource_type="t",
            name="a",
            category=NodeCategory.UNKNOWN,
            trust_zone=TrustZone.PRIVATE,
            properties={"name": "agent"},
            resolution=Resolution(
                address="a", resolved=self.RESOLVED, reads={("role_arn",): (ROLE_REF,)}
            ),
        )
        assert node.resolution.attribute_state("role_arn") is ValueState.UNKNOWN
        assert node.resolution.attribute_state("missing") is ValueState.ABSENT
        assert node.resolution.attribute("name") == text_scalar("agent")
        assert node.resolution.reads[("role_arn",)] == (ROLE_REF,)

    def test_defaults_are_empty(self) -> None:
        node = InfraNode(
            id="a",
            resource_type="t",
            name="a",
            category=NodeCategory.UNKNOWN,
            trust_zone=TrustZone.PRIVATE,
        )
        assert node.resolution is None
        resolution = Resolution(address="a", resolved=MapValue())
        assert resolution.reads == {} and resolution.dependencies == []
        assert resolution.attribute("anything") is None


# -- Open containers: a key that is not listed is unknown, not absent -------------------------

TRANSFORMED = Scalar((unknown(UnknownReason.TRANSFORM, "Fn::ForEach::Topics"),))


class TestOpenContainers:
    OPEN = MapValue((("RoleName", text_scalar("app")),), TRANSFORMED)

    def test_a_key_an_open_mapping_does_not_list_is_unknown(self) -> None:
        assert self.OPEN.get("Policies") == TRANSFORMED
        assert lookup(self.OPEN, "Policies") == TRANSFORMED
        assert state_of(lookup(self.OPEN, "Policies.0.PolicyDocument")) is ValueState.UNKNOWN

    def test_a_key_a_closed_mapping_does_not_list_is_absent(self) -> None:
        closed = MapValue(self.OPEN.entries)
        assert closed.get("Policies") is None
        assert state_of(lookup(closed, "Policies")) is ValueState.ABSENT

    def test_what_an_open_mapping_lists_keeps_its_own_state(self) -> None:
        assert self.OPEN.keys() == ("RoleName",)
        assert state_of(lookup(self.OPEN, "RoleName")) is ValueState.KNOWN

    def test_an_open_container_is_never_known_as_a_whole(self) -> None:
        assert state_of(self.OPEN) is ValueState.UNKNOWN
        assert state_of(MapValue((("a", self.OPEN),))) is ValueState.UNKNOWN
        assert state_of(ListValue((text_scalar("a"),), OVER_BUDGET)) is ValueState.UNKNOWN
        assert state_of(ListValue((text_scalar("a"),))) is ValueState.KNOWN

    def test_an_index_past_the_items_of_an_open_list_is_unknown(self) -> None:
        cut = ListValue((text_scalar("a"),), OVER_BUDGET)
        assert lookup(cut, "0") == text_scalar("a")
        assert lookup(cut, "1") == OVER_BUDGET
        assert lookup(cut, (7, "deeper")) == OVER_BUDGET
        assert lookup(cut, "-1") is None
        assert lookup(ListValue((text_scalar("a"),)), "1") is None

    def test_the_rest_of_an_open_list_is_its_last_member(self) -> None:
        cut = ListValue((text_scalar("a"), text_scalar("b")), OVER_BUDGET)
        assert elements(cut) == (
            Element(text_scalar("a"), True),
            Element(text_scalar("b"), True),
            Element(OVER_BUDGET, True),
        )

    def test_what_the_rest_reads_is_read_by_the_container(self) -> None:
        rest = Scalar((unknown(UnknownReason.TRANSFORM, "macro", (BUCKET_ARN,)),))
        value = MapValue((("a", Scalar((ROLE_REF,))),), rest)
        assert reads_of(value) == (ROLE_REF, BUCKET_ARN)
        assert collect_references(MapValue((("Inner", value),))) == {
            ("Inner",): (BUCKET_ARN,),
            ("Inner", "a"): (ROLE_REF,),
        }
        assert size_of(value) > size_of(MapValue(value.entries))

    def test_a_value_cut_short_by_the_budget_is_open_not_shorter(self) -> None:
        data = {f"k{index}": index for index in range(50)}
        for limit in range(51):
            value = literal_value(data, ResolutionBudget(limit), Unknowns("x"))
            for key in data:
                assert state_of(lookup(value, key)) is not ValueState.ABSENT, (limit, key)
        members = list(range(50))
        for limit in range(51):
            value = literal_value(members, ResolutionBudget(limit), Unknowns("x"))
            for index in range(50):
                assert state_of(lookup(value, (index,))) is not ValueState.ABSENT, (limit, index)

    def test_the_budget_reason_is_carried_by_what_was_cut(self) -> None:
        value = literal_value({"a": {"b": 1, "c": 2}, "d": 3}, ResolutionBudget(3), Unknowns("x"))
        assert lookup(value, "a.b") == text_scalar("1")
        for path in ("a.c", "d"):
            found = lookup(value, path)
            assert isinstance(found, Scalar)
            (unknown,) = found.segments
            assert isinstance(unknown, Unknown) and unknown.reason is UnknownReason.BUDGET


# -- An open mapping that knows some keys it does not list are not set ----------------------


class TestKeysKnownNotSet:
    """``MapValue.unset``: a snapshot states the attributes the collector read, a value or
    "none" for each, and holds nothing of any other (review V4a, L-1)."""

    CLOSED = MapValue((("arn", text_scalar("arn:aws:secretsmanager:x")),))
    OPENED = opened_map(
        CLOSED,
        "aws_secretsmanager_secret.s",
        UnknownReason.NOT_COLLECTED,
        "not written",
        ("kms_key_id", "policy"),
        Complete.PLANNED,
    )

    def test_a_listed_key_has_its_value_a_key_not_set_none_and_any_other_the_rest(self) -> None:
        opened = self.OPENED
        assert opened.unset == frozenset({"kms_key_id", "policy"})
        assert opened.get("arn") == text_scalar("arn:aws:secretsmanager:x")
        assert opened.get("kms_key_id") is None and opened.get("policy") is None
        rest = opened.get("recovery_window_in_days")
        assert isinstance(rest, Scalar)
        (part,) = rest.segments
        assert isinstance(part, Unknown) and part.reason is UnknownReason.NOT_COLLECTED
        assert part.occurrence == Occurrence(
            "aws_secretsmanager_secret.s", -1, ("recovery_window_in_days",)
        )

    def test_lookup_and_state_read_it_the_same_way(self) -> None:
        opened = self.OPENED
        assert state_of(lookup(opened, "kms_key_id")) is ValueState.ABSENT
        assert lookup(opened, "kms_key_id.0.anything") is None
        assert state_of(lookup(opened, "tracing_config")) is ValueState.UNKNOWN
        assert state_of(lookup(opened, "tracing_config.0.mode")) is ValueState.UNKNOWN
        assert state_of(lookup(opened, "arn")) is ValueState.KNOWN
        # Open, so never known as a whole; and it lists only what is set
        assert state_of(opened) is ValueState.UNKNOWN
        assert opened.keys() == ("arn",)

    def test_each_key_it_does_not_hold_is_an_unknown_of_its_own(self) -> None:
        assert self.OPENED.get("a") != self.OPENED.get("b")
        other = opened_map(
            self.CLOSED,
            "aws_secretsmanager_secret.t",
            UnknownReason.NOT_COLLECTED,
            "not written",
            (),
            Complete.PLANNED,
        )
        assert other.get("a") != self.OPENED.get("a")

    def test_the_keys_not_set_are_part_of_what_the_mapping_is(self) -> None:
        without = MapValue(self.OPENED.entries, self.OPENED.rest)
        assert without != self.OPENED
        assert len({without, self.OPENED}) == 2
        assert without.get("policy") is not None

    def test_a_mapping_that_names_no_key_not_set_hashes_as_before(self) -> None:
        # What every plan and template mapping hashes to, and so the order it takes in a
        # set, is what it was before the field existed
        for value in (self.CLOSED, MapValue(self.OPENED.entries, self.OPENED.rest)):
            assert hash(value) == hash((MapValue, value.entries, value.rest))
        assert hash(self.OPENED) == hash(
            (MapValue, self.OPENED.entries, self.OPENED.rest, self.OPENED.unset)
        )

    def test_a_closed_mapping_names_no_key_not_set(self) -> None:
        with pytest.raises(ValueError, match="closed"):
            MapValue(self.CLOSED.entries, None, frozenset({"policy"}))

    def test_a_listed_key_is_not_also_not_set(self) -> None:
        with pytest.raises(ValueError, match="lists"):
            MapValue(self.CLOSED.entries, self.OPENED.rest, frozenset({"arn"}))

    def test_the_maker_needs_a_proof_and_a_closed_mapping_and_keeps_what_is_listed(
        self,
    ) -> None:
        with pytest.raises(TypeError):
            opened_map(self.CLOSED, "r", UnknownReason.NOT_COLLECTED, "", (), None)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            opened_map(self.OPENED, "r", UnknownReason.NOT_COLLECTED, "", (), Complete.PLANNED)
        # A key the mapping lists keeps its value, whatever the keys not set say
        kept = opened_map(
            self.CLOSED, "r", UnknownReason.NOT_COLLECTED, "", ("arn", "x"), Complete.PLANNED
        )
        assert kept.unset == frozenset({"x"}) and kept.get("arn") == self.CLOSED.get("arn")

    def test_a_mapping_with_keys_not_set_is_not_unknown_as_a_whole(self) -> None:
        empty = opened_map(
            MapValue(), "r", UnknownReason.NOT_COLLECTED, "", ("policy",), Complete.PLANNED
        )
        assert whole_unknown(empty) is None
        bare = MapValue((), empty.rest)
        assert whole_unknown(bare) is not None

    def test_every_way_of_a_choice_keeps_the_keys_not_set(self) -> None:
        # Imported here: the IAM documents read the report model of port step 9
        from threatcode.iam.documents import ways_of

        choice = Choice((text_scalar("a"), None), "IsProd")
        value = MapValue((("mode", choice),), self.OPENED.rest, frozenset({"policy"}))
        ways = ways_of(value)
        assert ways is not None and len(ways) == 2
        for way in ways:
            assert isinstance(way, MapValue) and way.unset == frozenset({"policy"})
            assert way.get("policy") is None
        # The way in which the key is not set leaves it out: on an open mapping that reads
        # as the rest, unknown, never as "set"
        assert state_of(lookup(ways[1], "mode")) is ValueState.UNKNOWN


# -- A resource that is unknown as a whole ------------------------------------------------------


class TestWholeUnknown:
    def test_every_attribute_of_a_resource_that_is_unknown_as_a_whole_is_unknown(self) -> None:
        resolved = unknown_map(UnknownReason.TRANSFORM, "AWS::Include", (BUCKET_ARN,))
        resource = ParsedResource(
            resource_type="aws_iam_role",
            address="Role",
            name="Role",
            provider="aws",
            properties={"Fn::Transform": {"Name": "AWS::Include"}},
            resolution=Resolution(
                address="Role", resolved=resolved, reads=collect_references(resolved)
            ),
        )
        unresolved = resource.resolution.unresolved
        assert unresolved == unknown(UnknownReason.TRANSFORM, "AWS::Include", (BUCKET_ARN,))
        assert "transform" in unresolved.explanation and "AWS::Include" in unresolved.explanation
        for path in ("Policies", "Policies.0.PolicyDocument.Statement", "AssumeRolePolicyDocument"):
            assert resource.resolution.attribute_state(path) is ValueState.UNKNOWN, path
        # What it reads as written is kept, at the path of the resource itself
        assert resource.resolution.reads == {(): (BUCKET_ARN,)}

    def test_a_resource_with_resolved_properties_is_not_unknown_as_a_whole(self) -> None:
        assert whole_unknown(None) is None
        assert whole_unknown(MapValue()) is None
        assert whole_unknown(MapValue((("a", text_scalar("x")),))) is None
        # Open, but with entries: only what it does not list is unknown
        assert whole_unknown(MapValue((("a", text_scalar("x")),), TRANSFORMED)) is None

    def test_the_state_is_readable_on_a_graph_node(self) -> None:
        node = InfraNode(
            id="Role",
            resource_type="aws_iam_role",
            name="Role",
            category=NodeCategory.IAM,
            trust_zone=TrustZone.MANAGEMENT,
            resolution=Resolution(
                address="Role", resolved=unknown_map(UnknownReason.BUDGET), truncated=True
            ),
        )
        assert node.resolution.unresolved == unknown(UnknownReason.BUDGET)
        assert node.resolution.attribute_state("anything.at.all") is ValueState.UNKNOWN


# -- Reads: identity apart from certainty, unknown reach, what was not followed ----------------

MEMORY = 'aws_bedrockagentcore_memory.agent["billing"]'
OWN = NodeAttribute(MEMORY, "", Access.OBJECT, Certainty.CONDITIONAL)
REACH = AnyInstance(
    "aws_bedrockagentcore_memory.agent",
    (MEMORY, 'aws_bedrockagentcore_memory.agent["support"]'),
)
LOCAL = Unfollowed(UnknownReason.LOCAL_VALUE, "local.role_arn")


class TestReads:
    def test_the_key_of_a_reference_leaves_its_certainty_out(self) -> None:
        definite = NodeAttribute("Bucket", "Arn", Access.GET_ATT)
        conditional = NodeAttribute("Bucket", "Arn", Access.GET_ATT, Certainty.CONDITIONAL)
        assert definite != conditional
        assert definite.key == conditional.key == NodeKey("Bucket", "Arn", Access.GET_ATT)
        assert len({definite, conditional}) == 2
        assert len({definite.key, conditional.key}) == 1
        by_key = {read.key: read.certainty for read in (conditional, definite)}
        assert by_key == {NodeKey("Bucket", "Arn", Access.GET_ATT): Certainty.DEFINITE}

    def test_the_key_tells_a_ref_from_another_attribute_of_the_same_node(self) -> None:
        assert ROLE_REF.key != NodeAttribute("Role", "Arn", Access.GET_ATT).key
        assert ROLE_REF.key.address == "Role"

    def test_strongest_keeps_one_read_per_key_and_the_surest_of_them(self) -> None:
        definite = NodeAttribute("Bucket", "Arn", Access.GET_ATT)
        assert strongest([weaken(definite), ROLE_REF, definite, REACH, LOCAL, REACH]) == (
            definite,
            ROLE_REF,
            REACH,
            LOCAL,
        )
        assert strongest([definite, weaken(definite)]) == (definite,)
        assert weaken(REACH) is REACH and weaken(LOCAL) is LOCAL

    def test_unknown_reach_is_equal_by_its_instances_and_hashed_by_its_block(self) -> None:
        same = AnyInstance(REACH.block, tuple(REACH.addresses))
        other = AnyInstance(REACH.block, (MEMORY,))
        assert same == REACH and hash(same) == hash(REACH)
        assert other != REACH and hash(other) == hash(REACH)

    def test_reads_of_a_value_keep_what_node_attributes_leave_out(self) -> None:
        value = Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (OWN, REACH, LOCAL)),))
        assert reads_of(value) == (OWN, REACH, LOCAL)
        assert node_attributes(value) == (OWN,)
        assert collect_references(MapValue((("role_arn", value),))) == {
            ("role_arn",): (OWN, REACH, LOCAL)
        }

    def test_a_resource_lists_its_unknown_reach(self) -> None:
        resource = ParsedResource(
            resource_type="aws_iam_role_policy",
            address='aws_iam_role_policy.agent["billing"]',
            name="agent",
            provider="aws",
            resolution=Resolution(
                address='aws_iam_role_policy.agent["billing"]',
                resolved=MapValue(),
                reads={("policy",): (OWN, REACH), ("role",): (ROLE_REF,), ("x",): (REACH,)},
            ),
        )
        assert resource.resolution.unknown_reach() == (REACH,)
        assert Resolution("a", MapValue()).unknown_reach() == ()

    def test_an_unknown_part_explains_itself(self) -> None:
        plain = unknown(UnknownReason.BUDGET)
        assert plain.explanation == UnknownReason.BUDGET.explanation
        detailed = unknown(UnknownReason.PARAMETER, "Stage")
        assert detailed.explanation.endswith("(Stage)")


# -- A value that stands for one node: definite only where the input proves it ------------------


class TestNodeScope:
    def test_a_cloudformation_reference_that_is_the_whole_value_is_definite(self) -> None:
        assert node_scope(Scalar((BUCKET_ARN,))) == NodeScope(BUCKET_ARN, Certainty.DEFINITE)

    def test_a_reference_under_a_condition_is_conditional(self) -> None:
        conditional = NodeAttribute("Bucket", "Arn", Access.GET_ATT, Certainty.CONDITIONAL)
        assert node_scope(Scalar((conditional,))) == NodeScope(conditional, Certainty.CONDITIONAL)

    def test_a_terraform_value_that_reads_one_node_is_never_definite(self) -> None:
        # aws_s3_bucket.data.arn and "${substr(aws_s3_bucket.data.arn, 0, 13)}*" are the
        # same reads in a plan, and the second one is every bucket
        read = NodeAttribute("aws_s3_bucket.data", "arn", Access.ATTRIBUTE, Certainty.DEFINITE)
        for reason in (UnknownReason.EXPRESSION_NOT_IN_PLAN, UnknownReason.NO_UNKNOWN_MARKS):
            scope = node_scope(Scalar((unknown(reason, "", (read,)),)))
            assert scope == NodeScope(read, Certainty.CONDITIONAL), reason

    def test_unknown_reach_comes_with_the_scope(self) -> None:
        value = Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (OWN, REACH)),))
        assert node_scope(value) == NodeScope(OWN, Certainty.CONDITIONAL, (REACH,))

    @pytest.mark.parametrize(
        "value",
        [
            None,
            text_scalar("arn:aws:s3:::example"),
            Scalar((BUCKET_ARN, Literal("/*"))),
            Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (BUCKET_ARN, ROLE_REF)),)),
            Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (BUCKET_ARN, LOCAL)),)),
            Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (REACH,)),)),
            Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN),)),
            Scalar((unknown(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::Select", (BUCKET_ARN,)),)),
            Scalar((unknown(UnknownReason.PARAMETER, "Stage"),)),
            ListValue((Scalar((BUCKET_ARN,)),)),
            Choice((Scalar((BUCKET_ARN,)), None)),
        ],
        ids=[
            "absent",
            "text",
            "a_node_and_more_text",
            "two_nodes",
            "a_node_and_a_read_that_was_not_followed",
            "only_unknown_reach",
            "computed",
            "a_function_over_a_node",
            "parameter",
            "list",
            "choice",
        ],
    )
    def test_what_is_not_one_node(self, value: Any) -> None:
        assert node_scope(value) is None


# -- Policy documents: one way to read them, with where they come from --------------------------

POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject"}]}
POLICY_TREE = MapValue(
    (
        ("Version", text_scalar("2012-10-17")),
        (
            "Statement",
            ListValue(
                (
                    MapValue(
                        (("Effect", text_scalar("Allow")), ("Action", text_scalar("s3:GetObject")))
                    ),
                )
            ),
        ),
    )
)
COMPUTED_POLICY = Scalar((unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (BUCKET_ARN,)),))
RECOVERED = RecoveredDocument(POLICY_TREE, "data.aws_iam_policy_document.read", "assumed unchanged")


class TestPolicyDocument:
    def test_text_that_is_known_is_a_rendered_document(self) -> None:
        document = policy_document(text_scalar(json.dumps(POLICY)))
        assert document == RenderedDocument(POLICY_TREE)
        assert document.provenance is Provenance.RENDERED
        assert document.certainty is Certainty.DEFINITE

    def test_a_mapping_the_template_states_is_a_rendered_document_with_its_segments(self) -> None:
        tree = MapValue(
            (("Statement", ListValue((MapValue((("Resource", Scalar((BUCKET_ARN,))),)),))),)
        )
        document = policy_document(tree)
        assert isinstance(document, RenderedDocument)
        assert document.document is tree
        assert lookup(document.document, "Statement.0.Resource") == Scalar((BUCKET_ARN,))

    def test_a_recovered_document_is_handed_over_as_assumed_never_as_definite(self) -> None:
        document = policy_document(COMPUTED_POLICY, RECOVERED)
        assert document is RECOVERED
        assert document.provenance is Provenance.RECOVERED_ASSUMED
        assert document.certainty is Certainty.CONDITIONAL
        assert document.assumption == "assumed unchanged"
        assert document.source == "data.aws_iam_policy_document.read"

    def test_text_the_input_holds_wins_over_a_recovered_document(self) -> None:
        other = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*"}]}
        document = policy_document(text_scalar(json.dumps(other)), RECOVERED)
        assert isinstance(document, RenderedDocument)
        assert lookup(document.document, "Statement.0.Action") == text_scalar("s3:*")

    def test_an_unknown_value_without_a_recovered_document_is_opaque_with_its_reason(self) -> None:
        document = policy_document(COMPUTED_POLICY)
        assert document == OpaqueDocument(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (BUCKET_ARN,))
        assert document.provenance is Provenance.OPAQUE
        assert document.explanation == UnknownReason.EXPRESSION_NOT_IN_PLAN.explanation

    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            (text_scalar("not json"), UnknownReason.MALFORMED_POLICY),
            (text_scalar('["a", "list"]'), UnknownReason.MALFORMED_POLICY),
            (text_scalar(""), UnknownReason.MALFORMED_POLICY),
            (ListValue((POLICY_TREE,)), UnknownReason.MALFORMED_POLICY),
            (Scalar((Literal('{"Resource": "'), BUCKET_ARN, Literal('"}'))), None),
            (OVER_BUDGET, UnknownReason.BUDGET),
        ],
        ids=[
            "not_json",
            "json_list",
            "empty",
            "list",
            "text_around_a_reference",
            "budget",
        ],
    )
    def test_what_cannot_be_read_as_a_document_is_opaque(self, value: Any, reason: Any) -> None:
        document = policy_document(value)
        assert isinstance(document, OpaqueDocument)
        assert document.explanation
        if reason is not None:
            assert document.reason is reason

    def test_a_choice_of_values_is_a_choice_of_documents(self) -> None:
        other = MapValue((("Statement", ListValue()),))
        document = policy_document(Choice((POLICY_TREE, other, None)))
        assert document == DocumentChoice(
            (RenderedDocument(POLICY_TREE), RenderedDocument(other), None)
        )
        assert document.provenance is Provenance.CHOICE
        # Which option applies is decided at deploy time: nothing in it is certain
        assert document.certainty is Certainty.CONDITIONAL

    def test_each_option_of_a_choice_is_read_like_a_value_of_its_own(self) -> None:
        document = policy_document(
            Choice((text_scalar(json.dumps(POLICY)), text_scalar("not json"), COMPUTED_POLICY))
        )
        assert isinstance(document, DocumentChoice)
        rendered, malformed, computed = document.options
        assert rendered == RenderedDocument(POLICY_TREE)
        assert isinstance(malformed, OpaqueDocument)
        assert malformed.reason is UnknownReason.MALFORMED_POLICY
        assert computed == OpaqueDocument(UnknownReason.EXPRESSION_NOT_IN_PLAN, "", (BUCKET_ARN,))

    def test_an_opaque_document_keeps_what_the_value_reads(self) -> None:
        document = policy_document(Scalar((Literal('{"Resource": "'), BUCKET_ARN, Literal('"}'))))
        assert isinstance(document, OpaqueDocument)
        assert document.reads == (BUCKET_ARN,)

    def test_an_attribute_that_is_not_set_holds_no_document(self) -> None:
        assert policy_document(None) is None
        assert policy_document(None, RECOVERED) is None

    def test_resources_and_nodes_read_documents_the_same_way(self) -> None:
        resolved = MapValue(
            (("policy", COMPUTED_POLICY), ("trust", text_scalar(json.dumps(POLICY))))
        )
        resource = ParsedResource(
            resource_type="aws_iam_role_policy",
            address="aws_iam_role_policy.read",
            name="read",
            provider="aws",
            resolution=Resolution(
                address="aws_iam_role_policy.read",
                resolved=resolved,
                recovered_policies={("policy",): RECOVERED},
            ),
        )
        node = InfraNode(
            id="aws_iam_role_policy.read",
            resource_type="aws_iam_role_policy",
            name="read",
            category=NodeCategory.IAM,
            trust_zone=TrustZone.MANAGEMENT,
            resolution=Resolution(
                address="aws_iam_role_policy.read",
                resolved=resolved,
                recovered_policies={("policy",): RECOVERED},
            ),
        )
        for owner in (resource, node):
            assert owner.resolution.policy_document("policy") is RECOVERED
            assert owner.resolution.policy_document(("policy",)) is RECOVERED
            assert owner.resolution.policy_document("trust") == RenderedDocument(POLICY_TREE)
            assert owner.resolution.policy_document("missing") is None
            # The assumed document is not part of the resolved properties
            assert owner.resolution.attribute_state("policy") is ValueState.UNKNOWN
            assert (
                owner.resolution.attribute_state("policy.Statement.0.Action") is ValueState.UNKNOWN
            )


class TestANamedChoice:
    """``Choice.condition``: the choices one condition decides fall the same way."""

    def test_without_a_name_a_choice_is_one_of_its_own(self) -> None:
        options = (text_scalar("a"), text_scalar("b"))
        assert Choice(options).condition == ""
        assert Choice(options) == Choice(options, "")

    def test_the_name_tells_two_choices_apart(self) -> None:
        options = (text_scalar("a"), text_scalar("b"))
        named = {Choice(options), Choice(options, "Prod"), Choice(options, "Large")}
        assert len(named) == 3
        assert Choice(options, "Prod") == Choice(options, "Prod")
        assert hash(Choice(options, "Prod")) == hash(Choice(options, "Prod"))
        # The order says which option the condition picks when true
        assert Choice(options, "Prod") != Choice(tuple(reversed(options)), "Prod")

    @pytest.mark.parametrize("count", [1, 3])
    def test_a_named_choice_has_two_options(self, count: int) -> None:
        with pytest.raises(ValueError, match="two options"):
            Choice(tuple(text_scalar(str(n)) for n in range(count)), "Prod")

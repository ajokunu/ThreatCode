"""What a ``dynamic`` block generates is in the planned values and not in the configuration.

The fixture ``terraform_refs/dynamic_statements`` is real ``terraform show -json``
output. A plan lists every block of a resource in its planned values, while its
configuration holds only the blocks that are written out: what a generated block reads
is nowhere in the plan. A value in a block that may be generated therefore reads
something that could not be followed (reason "dynamic_block"), never what the block
beside it reads.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.values_support import parse_resolved
from threatcode.ir._build import (
    text_scalar,
)
from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.resolved import (
    Access,
    Certainty,
    MapValue,
    NodeAttribute,
    Scalar,
    Unfollowed,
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

FIXTURE = Path(__file__).parent.parent / "fixtures" / "terraform_refs" / "dynamic_statements"

GENERATED_STATEMENT = Unfollowed(UnknownReason.DYNAMIC_BLOCK, "statement")
GENERATED_INGRESS = Unfollowed(UnknownReason.DYNAMIC_BLOCK, "ingress")
BUCKET_A = "aws_s3_bucket.a"
BUCKET_B = "aws_s3_bucket.b"


def bucket_a(certainty: Certainty = Certainty.DEFINITE) -> NodeAttribute:
    return NodeAttribute(BUCKET_A, "arn", Access.ATTRIBUTE, certainty)


@pytest.fixture(scope="module")
def plan() -> ParsedOutput:
    return parse_resolved(FIXTURE / "plan.json")


def resource(parsed: ParsedOutput, address: str) -> ParsedResource:
    return next(r for r in parsed.resources if r.address == address)


def statements(parsed: ParsedOutput, name: str) -> list[MapValue]:
    """The statements of the document recovered for one role policy of the fixture."""
    policy = resource(parsed, f"aws_iam_role_policy.{name}")
    assert policy.resolution.attribute_state("policy") is ValueState.UNKNOWN
    document = policy.resolution.policy_document("policy")
    assert isinstance(document, RecoveredDocument), document
    found = [member.value for member in elements(document.document.get("Statement"))]
    assert all(isinstance(statement, MapValue) for statement in found)
    return [statement for statement in found if isinstance(statement, MapValue)]


def only_unknown(value: Value | None) -> Unknown:
    """The unknown part of a value that is one unknown member."""
    (member,) = elements(value)
    assert isinstance(member.value, Scalar)
    (segment,) = member.value.segments
    assert isinstance(segment, Unknown)
    return segment


def actions(statement: MapValue) -> list[Value]:
    return [member.value for member in elements(statement.get("Action"))]


class TestWhatThePlanHolds:
    def test_the_configuration_names_only_what_is_written_out(self) -> None:
        # The premise, on real output: bucket b is read by generated blocks only, and
        # the configuration of the plan does not name it anywhere
        document = json.loads((FIXTURE / "plan.json").read_text(encoding="utf-8"))
        named = _references(document["configuration"])
        assert not any(name.startswith(BUCKET_B) for name in named)
        assert f"{BUCKET_A}.arn" in named
        source = (FIXTURE / "main.tf").read_text(encoding="utf-8")
        assert "aws_s3_bucket.b.arn" in source


def _references(node: object) -> list[str]:
    """Every name that an expression of a configuration refers to."""
    if isinstance(node, dict):
        found = [name for name in node.get("references", []) if isinstance(name, str)]
        return found + [name for child in node.values() for name in _references(child)]
    if isinstance(node, list):
        return [name for child in node for name in _references(child)]
    return []


class TestGeneratedStatements:
    def test_the_written_statement_reads_its_bucket_and_the_generated_ones_do_not(
        self, plan: ParsedOutput
    ) -> None:
        written, first, second = statements(plan, "written_first")
        assert actions(written) == [text_scalar("s3:GetObject")]
        assert only_unknown(written.get("Resource")).reads == (bucket_a(),)
        for generated in (first, second):
            # What the statement allows is planned; on what, the plan does not say
            assert actions(generated) == [text_scalar("s3:PutObject")]
            unknown = only_unknown(generated.get("Resource"))
            assert unknown.reads == (GENERATED_STATEMENT,)
            assert BUCKET_A not in unknown.explanation
            (resource_value,) = elements(generated.get("Resource"))
            assert node_scope(resource_value.value) is None

    def test_the_written_statement_is_found_wherever_it_stands(self, plan: ParsedOutput) -> None:
        # The dynamic block comes first in the source: the one configuration block
        # describes the last planned statement, not the first
        first, second, written = statements(plan, "generated_first")
        assert actions(written) == [text_scalar("s3:GetObject")]
        assert only_unknown(written.get("Resource")).reads == (bucket_a(),)
        for generated in (first, second):
            assert actions(generated) == [text_scalar("s3:PutObject")]
            assert only_unknown(generated.get("Resource")).reads == (GENERATED_STATEMENT,)

    def test_statements_that_look_alike_are_all_uncertain(self, plan: ParsedOutput) -> None:
        # A generated statement has the constants of the written one: any of the three
        # may be the written one, and any may be generated
        for statement in statements(plan, "alike"):
            unknown = only_unknown(statement.get("Resource"))
            assert unknown.reads == (bucket_a(Certainty.CONDITIONAL), GENERATED_STATEMENT)
            (resource_value,) = elements(statement.get("Resource"))
            assert node_scope(resource_value.value) is None

    def test_statements_that_are_all_generated_read_nothing_the_plan_names(
        self, plan: ParsedOutput
    ) -> None:
        for statement in statements(plan, "only_generated"):
            unknown = only_unknown(statement.get("Resource"))
            assert unknown.reason is UnknownReason.COMPUTED
            assert unknown.reads == ()

    @pytest.mark.parametrize(
        ("name", "reads"),
        [
            ("written_first", (bucket_a(), GENERATED_STATEMENT)),
            ("generated_first", (bucket_a(), GENERATED_STATEMENT)),
            ("alike", (bucket_a(), GENERATED_STATEMENT)),
            ("only_generated", (GENERATED_STATEMENT,)),
        ],
    )
    def test_the_policy_says_that_it_reads_more_than_the_plan_names(
        self, plan: ParsedOutput, name: str, reads: tuple[object, ...]
    ) -> None:
        # Bucket b cannot appear: the plan does not hold it. That something is missing
        # does appear, as a read that was not followed
        policy = resource(plan, f"aws_iam_role_policy.{name}")
        assert policy.resolution.reads[("policy",)] == reads
        assert BUCKET_B not in policy.resolution.dependencies
        unknown = only_unknown(policy.resolution.attribute("policy"))
        assert GENERATED_STATEMENT in unknown.reads
        assert node_scope(policy.resolution.attribute("policy")) is None


class TestGeneratedBlocksOfAnAttribute:
    """``ingress`` of a security group is an attribute that is written as blocks."""

    def test_one_expression_stands_for_all_the_blocks(self) -> None:
        document = json.loads((FIXTURE / "plan.json").read_text(encoding="utf-8"))
        (web,) = [
            block
            for block in document["configuration"]["root_module"]["resources"]
            if block["address"] == "aws_security_group.web"
        ]
        # One written block and one dynamic block: the plan names the first only
        assert web["expressions"]["ingress"] == {
            "references": ["aws_security_group.admin.id", "aws_security_group.admin"]
        }

    def test_a_rule_does_not_stand_for_the_group_of_the_rule_beside_it(
        self, plan: ParsedOutput
    ) -> None:
        web = resource(plan, "aws_security_group.web")
        admin = NodeAttribute("aws_security_group.admin", "id")
        assert web.resolution.reads[("ingress",)] == (admin, GENERATED_INGRESS)
        assert web.resolution.dependencies == ["aws_security_group.admin"]
        descriptions = [
            lookup(web.resolution.attribute("ingress"), f"{index}.description")
            for index in range(3)
        ]
        assert descriptions == [text_scalar("admin"), text_scalar("peer"), text_scalar("peer")]
        for index in range(3):
            groups = web.resolution.attribute(f"ingress.{index}.security_groups")
            assert state_of(groups) is ValueState.UNKNOWN
            assert only_unknown(groups).reads == (admin, GENERATED_INGRESS)
            # Two of the three rules read the peer group, which the plan does not name
            assert node_scope(groups) is None

"""The one module that asks the IAM evaluator: shapes, policy views, assumptions, questions."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

import pytest

from tests.test_agentcore.test_access_fakes import (
    AC,
    ACCOUNT,
    MEMORY_READ,
    PARTITION,
    REGION,
    Stack,
    allow,
    child_arn,
    deny,
    direct,
    document,
    node_arn,
    paths_of,
    pattern,
    run,
    trusting,
    under,
)
from threatcode import iam
from threatcode.agentcore import access_iam
from threatcode.agentcore.access_iam import (
    EVERY_RESOURCE,
    PatternKind,
    PatternShape,
    Questions,
    StatedArns,
    StepBudget,
    proposed_assumptions,
    references_in,
    shape_of,
    trusted_principals,
)
from threatcode.iam.policy import OpaquePolicy, PolicyValue, Unresolved
from threatcode.iam.roles import (
    ACCOUNT_REFERENCE,
    PARTITION_REFERENCE,
    REGION_REFERENCE,
    RoleModel,
    parameter_segment,
)
from threatcode.models.threat import AssumptionKind, PolicyProvenance, ReachCertainty

READ = MEMORY_READ[0]
MEMORY_A = node_arn("memory", "MemoryA")
MEMORY_B = node_arn("memory", "MemoryB")
ANCHORED = PatternKind.ANCHORED


class TestShapes:
    @pytest.mark.parametrize(
        ("written", "shape"),
        [
            (PolicyValue.known("*"), PatternShape(PatternKind.EVERYTHING)),
            (PolicyValue.known("**"), PatternShape(PatternKind.EVERYTHING)),
            (pattern(AC, "memory/*"), PatternShape(PatternKind.GLOB)),
            (PolicyValue.known("arn:aws:s3:::bucket/?"), PatternShape(PatternKind.GLOB)),
            (PolicyValue.known("arn:aws:s3:::bucket"), PatternShape(PatternKind.LITERAL)),
            (pattern(AC, "memory/shared"), PatternShape(PatternKind.LITERAL)),
            (MEMORY_A, PatternShape(ANCHORED, "MemoryA", exact=True)),
            (under(MEMORY_A, "/*"), PatternShape(ANCHORED, "MemoryA", exact=False)),
            (under(MEMORY_A, ":alias"), PatternShape(ANCHORED, "MemoryA", exact=False)),
            # A glob that begins as a node does says which node; it is still a glob
            (under(MEMORY_A, "*"), PatternShape(PatternKind.GLOB, "MemoryA")),
            (under(MEMORY_A, "-archive/*"), PatternShape(PatternKind.GLOB, "MemoryA")),
            (PolicyValue.of("*", *MEMORY_A.segments), PatternShape(PatternKind.GLOB)),
            (PolicyValue((parameter_segment("Arn"),)), PatternShape(PatternKind.UNKNOWN)),
            (PolicyValue.unresolved(), PatternShape(PatternKind.UNKNOWN)),
            (
                PolicyValue((*MEMORY_A.segments, *MEMORY_B.segments)),
                PatternShape(PatternKind.UNKNOWN),
            ),
        ],
    )
    def test_how_a_pattern_is_written(self, written: PolicyValue, shape: PatternShape) -> None:
        assert shape_of(written) == shape

    def test_a_reference_that_names_no_node_is_not_an_anchor(self) -> None:
        odd = PolicyValue((iam.Unresolved("custom:thing", 5, literal=True, node=True),))

        assert shape_of(odd) == PatternShape(PatternKind.UNKNOWN)

    @pytest.mark.parametrize(
        ("kind", "written", "shape"),
        [
            ("reference", MEMORY_A, PatternShape(ANCHORED, "MemoryA", exact=True)),
            ("reference_in_text", MEMORY_A, PatternShape(ANCHORED, "MemoryA", exact=True)),
            (
                "reference_in_text",
                under(MEMORY_A, ":alias"),
                PatternShape(ANCHORED, "MemoryA", exact=False),
            ),
            (
                "reference_subresources",
                under(MEMORY_A, "/*"),
                PatternShape(ANCHORED, "MemoryA", exact=False),
            ),
            (
                "reference_suffix",
                under(MEMORY_A, "/*"),
                PatternShape(ANCHORED, "MemoryA", exact=False),
            ),
            ("everything", MEMORY_A, PatternShape(PatternKind.EVERYTHING)),
            ("a_kind_of_a_later_release", MEMORY_A, PatternShape(PatternKind.UNKNOWN)),
        ],
    )
    def test_the_kinds_of_the_second_iam_fix_round_are_read_by_value(
        self, monkeypatch: pytest.MonkeyPatch, kind: str, written: PolicyValue, shape: PatternShape
    ) -> None:
        class Kind(Enum):
            IT = kind

        @dataclass
        class Scope:
            kind: Kind = Kind.IT
            reference: str = "node:MemoryA#id"
            suffix: PolicyValue = PolicyValue.of("/*")

        monkeypatch.setattr(access_iam.iam, "classify_resource", lambda pattern: Scope())

        assert shape_of(written) == shape

    def test_the_nodes_a_value_names(self) -> None:
        policy = PolicyValue.of(
            "arn:", PARTITION, f":{AC}:", REGION, ":", ACCOUNT, ":policy-engine/"
        )
        child = PolicyValue(
            (*policy.segments, *node_arn("memory", "Engine").segments[-1:], *MEMORY_B.segments[-1:])
        )

        assert references_in(child) == {"Engine", "MemoryB"}
        assert references_in(PolicyValue.known("arn:aws:s3:::b")) == frozenset()
        assert references_in(PolicyValue.unresolved()) == frozenset()


class TestProposedAssumptions:
    def proposed(
        self, *patterns: str, bound: frozenset[str] = frozenset()
    ) -> list[list[tuple[str, str]]]:
        found = proposed_assumptions([PolicyValue.known(text) for text in patterns], bound)
        return [[(entry.ref, entry.text) for entry in assumed] for assumed in found]

    def test_the_account_and_region_a_pattern_writes_out(self) -> None:
        assert self.proposed(
            "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*",
            bound=frozenset({PARTITION_REFERENCE}),
        ) == [[(REGION_REFERENCE, "us-east-1"), (ACCOUNT_REFERENCE, "123456789012")]]

    def test_the_partition_too_when_it_is_not_known(self) -> None:
        assert self.proposed("arn:aws-cn:ecr:cn-north-1:123456789012:repository/*") == [
            [
                (PARTITION_REFERENCE, "aws-cn"),
                (REGION_REFERENCE, "cn-north-1"),
                (ACCOUNT_REFERENCE, "123456789012"),
            ]
        ]

    def test_one_set_per_distinct_place_in_the_order_of_the_patterns(self) -> None:
        bound = frozenset({PARTITION_REFERENCE})

        assert self.proposed(
            "arn:aws:ecr:eu-west-1:111122223333:repository/a",
            "arn:aws:ecr:us-east-1:123456789012:repository/*",
            "arn:aws:ecr:eu-west-1:111122223333:repository/b",
            bound=bound,
        ) == [
            [(REGION_REFERENCE, "eu-west-1"), (ACCOUNT_REFERENCE, "111122223333")],
            [(REGION_REFERENCE, "us-east-1"), (ACCOUNT_REFERENCE, "123456789012")],
        ]

    @pytest.mark.parametrize(
        "text",
        [
            "*",
            "arn:aws:s3:::bucket/*",
            "arn:aws:ecr:*:*:repository/*",
            "arn:aws:ecr:us-*:1234*:repository/*",
            "arn:aws:ecr",
            "not-an-arn:aws:ecr:us-east-1:123456789012:repository/*",
            "arn:aws:ecr:US-EAST-1:12345678901:repository/*",
            "arn:aws:ecr:${aws:region}:1234567890123:x",
            "",
        ],
    )
    def test_what_names_no_place_proposes_nothing(self, text: str) -> None:
        assert self.proposed(text, bound=frozenset({PARTITION_REFERENCE})) == []

    def test_a_field_that_is_a_reference_is_not_assumed(self) -> None:
        mixed = PolicyValue.of("arn:", PARTITION, ":ecr:", REGION, ":123456789012:repository/*")

        found = proposed_assumptions([mixed], frozenset())

        assert [[entry.ref for entry in assumed] for assumed in found] == [[ACCOUNT_REFERENCE]]

    def test_an_account_that_is_no_account_id_is_not_assumed(self) -> None:
        owned_by_aws = (
            "arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/aws.codeinterpreter.v1"
        )

        assert self.proposed(owned_by_aws, bound=frozenset({PARTITION_REFERENCE})) == [
            [(REGION_REFERENCE, "us-east-1")]
        ]

    def test_a_region_only(self) -> None:
        assert self.proposed(
            "arn:aws:s3:us-east-1::accesspoint", bound=frozenset({PARTITION_REFERENCE})
        ) == [[(REGION_REFERENCE, "us-east-1")]]

    def test_what_is_bound_is_never_assumed(self) -> None:
        everything = frozenset({PARTITION_REFERENCE, REGION_REFERENCE, ACCOUNT_REFERENCE})

        assert self.proposed("arn:aws:ecr:us-east-1:123456789012:r/*", bound=everything) == []


def role_of(stack: Stack, address: str = "Role") -> RoleModel:
    model = stack.roles().get(address)
    assert model is not None
    return model


def questions(stack: Stack) -> Questions:
    from threatcode.agentcore.access import analysis_premises

    return Questions(analysis_premises(stack.graph(), arns=stack.arns()))


class TestQuestions:
    def stack(self, *statements: dict[str, Any]) -> Stack:
        stack = Stack()
        stack.memory("MemoryA")
        stack.memory("MemoryB")
        stack.role("Role", list(statements))
        return stack

    def test_listing_an_action_is_asked_once(self) -> None:
        stack = self.stack(allow(READ, [pattern(AC, "memory/*")], sid="Read"))
        asking = questions(stack)
        role = role_of(stack)
        budget = StepBudget()

        (first,) = asking.listed(role, READ, budget)
        again = asking.listed(role, READ, budget)

        assert asking.operations == 1
        assert again == (first,)
        assert (first.role, first.policy, first.index, first.sid) == (
            "Role",
            "Role#Policies.0.PolicyDocument",
            0,
            "Read",
        )
        assert first.certainty is ReachCertainty.DEFINITE
        assert [str(found) for found in first.patterns][0].endswith(":memory/*")
        assert first.provenance is PolicyProvenance.RENDERED

    def test_an_action_no_statement_allows_lists_nothing(self) -> None:
        stack = self.stack(allow(READ, [pattern(AC, "memory/*")]))

        assert questions(stack).listed(role_of(stack), "s3:GetObject", StepBudget()) == ()

    def test_a_decision_cites_the_pattern_that_matched(self) -> None:
        stack = self.stack(allow(READ, [MEMORY_A, pattern(AC, "memory/*")]))
        asking = questions(stack)

        cited = asking.decide(role_of(stack), READ, MEMORY_B, StepBudget(), node="MemoryB")

        assert cited is not None
        (entry,) = cited
        assert [str(found) for found in entry.patterns] == [str(pattern(AC, "memory/*"))]
        evidence = entry.evidence(str(entry.patterns[0]))
        assert (evidence.action, evidence.statement_index, evidence.assumptions) == (READ, 0, ())

    def test_a_request_outside_what_the_policies_allow_is_none(self) -> None:
        stack = self.stack(allow(READ, [MEMORY_A]))
        asking = questions(stack)
        role = role_of(stack)

        assert asking.decide(role, READ, MEMORY_B, StepBudget(), node="MemoryB") is None
        assert asking.decide(role, "s3:GetObject", MEMORY_A, StepBudget(), node="MemoryA") is None

    def test_only_an_unreadable_policy_that_may_allow_is_an_empty_answer(self) -> None:
        stack = Stack()
        stack.memory("MemoryA")
        stack.role("Role", opaque=("it is computed",))

        cited = questions(stack).decide(role_of(stack), READ, MEMORY_A, StepBudget())

        assert cited == ()

    def test_each_set_of_assumptions_is_tried_until_one_settles_the_answer(self) -> None:
        other = "arn:aws:bedrock-agentcore:eu-west-1:111122223333:memory/none"
        own = "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*"
        stack = self.stack(allow(READ, [other]), allow(READ, [own]))
        asking = questions(stack)
        role = role_of(stack)
        budget = StepBudget()

        cited = asking.decide(role, READ, MEMORY_A, budget, node="MemoryA")

        assert cited is not None
        best = max(cited, key=lambda entry: entry.certainty.rank)
        assert best.certainty is ReachCertainty.CONDITIONAL
        assert [(entry.kind, entry.subject) for entry in best.assumptions] == [
            (AssumptionKind.REFERENCE_VALUE, REGION_REFERENCE),
            (AssumptionKind.REFERENCE_VALUE, ACCOUNT_REFERENCE),
        ]
        assert "us-east-1" in best.assumptions[0].text
        # One question to list the action, one under each of the two sets
        assert asking.operations == 3

    def test_an_answer_that_is_settled_is_not_asked_under_other_assumptions(self) -> None:
        other = "arn:aws:bedrock-agentcore:eu-west-1:111122223333:memory/none"
        stack = self.stack(allow(READ, [other]), allow(READ, [pattern(AC, "memory/*")]))
        asking = questions(stack)

        cited = asking.decide(role_of(stack), READ, MEMORY_A, StepBudget(), node="MemoryA")

        assert cited is not None
        assert max(entry.certainty.rank for entry in cited) == ReachCertainty.DEFINITE.rank
        assert asking.operations == 2

    def test_the_budget_of_the_role_is_charged_and_ends_the_questions(self) -> None:
        stack = self.stack(allow(READ, [pattern(AC, "memory/*")]))
        asking = questions(stack)
        role = role_of(stack)
        budget = StepBudget(10_000)

        asking.decide(role, READ, MEMORY_A, budget, node="MemoryA")

        assert budget.remaining < 10_000
        with pytest.raises(access_iam.LimitExceeded):
            asking.decide(role, READ, MEMORY_B, StepBudget(3), node="MemoryB")

    def test_a_trust_policy_that_trusts_the_service(self) -> None:
        stack = Stack()
        stack.role("Plain")
        condition = {"StringEquals": {"aws:SourceAccount": "123456789012"}}
        stack.role("Guarded", trust=[trusting({"Service": "x.amazonaws.com"}, Condition=condition)])
        asking = questions(stack)

        plain = asking.trusts(
            role_of(stack, "Plain"), "bedrock-agentcore.amazonaws.com", StepBudget()
        )
        other = asking.trusts(role_of(stack, "Plain"), "lambda.amazonaws.com", StepBudget())
        guarded = asking.trusts(role_of(stack, "Guarded"), "x.amazonaws.com", StepBudget())

        assert plain is not None and other is None and guarded is not None
        (entry,) = plain
        assert (entry.role, entry.policy, entry.resource_less, entry.certainty) == (
            "Plain",
            "Plain#AssumeRolePolicyDocument",
            True,
            ReachCertainty.DEFINITE,
        )
        assert guarded[0].certainty is ReachCertainty.CONDITIONAL
        assert "aws:SourceAccount" in guarded[0].assumptions[0].text
        assert asking.operations == 3

    def test_the_principals_a_trust_policy_names(self) -> None:
        role = PolicyValue.known("arn:aws:iam::123456789012:role/other")
        trust = document(
            "T",
            [
                trusting({"AWS": [role, "arn:aws:iam::123456789012:root"]}),
                trusting({"Service": "ec2.amazonaws.com"}),
                {**trusting({"AWS": "arn:aws:iam::123456789012:role/denied"}), "Effect": "Deny"},
            ],
        )

        assert [str(found) for found in trusted_principals(trust)] == [
            "arn:aws:iam::123456789012:role/other",
            "arn:aws:iam::123456789012:root",
        ]
        assert trusted_principals(OpaquePolicy("unreadable", "T")) == ()


class TestTwoNodesAreTwoResources:
    """What the evaluator cannot know and the analysis adds: see the module docstring."""

    def stack(self, *statements: dict[str, Any], boundary: Any = None) -> Stack:
        stack = Stack()
        stack.memory("MemoryA")
        stack.memory("MemoryB")
        stack.role("Role", list(statements), boundary=boundary)
        stack.runtime("Agent", "Role")
        return stack

    def test_the_evaluator_alone_cannot_tell_two_nodes_apart(self) -> None:
        policies = iam.PolicySet(identity=(document("P", [allow(READ, [MEMORY_A])]),))

        assert iam.decide(policies, READ, MEMORY_B).certainty is iam.Certainty.UNKNOWN

    def test_a_grant_on_one_node_grants_nothing_on_another(self) -> None:
        analysis = run(self.stack(allow(READ, [MEMORY_A])))

        assert {(row.target, row.certainty) for row in analysis.blast_radius[0].reach} == {
            ("MemoryA", ReachCertainty.DEFINITE)
        }

    def test_a_deny_on_one_node_leaves_the_others_definite(self) -> None:
        analysis = run(self.stack(allow(READ, [pattern(AC, "memory/*")]), deny(READ, [MEMORY_A])))

        assert paths_of(analysis) == {direct("Agent", "MemoryB", "access", "memory.read")}

    def test_a_deny_on_the_arn_of_one_node_and_more_leaves_both_nodes_definite(self) -> None:
        """The ARN of a memory followed by ``/`` is neither that memory nor another one.

        ``${MemoryA}/*`` never matches MemoryA, whose ARN ends where the pattern goes on.
        It never matches MemoryB either: that would take MemoryB's id to be MemoryA's id,
        a ``/`` and more, and the vendored schema gives a memory id a pattern with no
        ``/`` in it (``access_adapters.identifier_admits_slash``), so ``/`` continues a
        memory (``access_adapters.continued_by``) and the Deny is confined to MemoryA and
        what would lie under it. Before that fact was read, MemoryB was left conditional
        on the possibility of a memory id with a slash.
        """
        analysis = run(
            self.stack(allow(READ, [pattern(AC, "memory/*")]), deny(READ, [under(MEMORY_A, "/*")]))
        )

        assert paths_of(analysis) == {
            direct("Agent", "MemoryA", "access", "memory.read"),
            direct("Agent", "MemoryB", "access", "memory.read"),
        }

    def test_a_deny_on_the_arn_of_one_node_followed_by_a_glob_leaves_the_other_conditional(
        self,
    ) -> None:
        # ${MemoryA}* matches every memory whose id begins with MemoryA's id: MemoryB may
        # be one of them, so the Deny may apply to it, and MemoryA is denied for certain
        analysis = run(
            self.stack(allow(READ, [pattern(AC, "memory/*")]), deny(READ, [under(MEMORY_A, "*")]))
        )

        assert paths_of(analysis) == {
            direct("Agent", "MemoryB", "access", "memory.read", "conditional"),
        }

    def test_a_boundary_scoped_to_one_node_voids_the_grant_on_the_others(self) -> None:
        # It allows the read of that node for certain, so that read is definite
        analysis = run(
            self.stack(allow(READ, [pattern(AC, "memory/*")]), boundary=[allow(READ, [MEMORY_A])])
        )

        assert paths_of(analysis) == {direct("Agent", "MemoryA", "access", "memory.read")}

    def test_the_boundary_statement_is_cited_where_the_input_wrote_it(self) -> None:
        # The question about MemoryA is put without the statement that is about MemoryB
        # alone; the statement that lets the read through is still cited as the second
        boundary = [
            allow(READ, [MEMORY_B], Sid="OnlyB"),
            allow(READ, [MEMORY_A], Sid="OnlyA"),
        ]
        analysis = run(self.stack(allow(READ, [pattern(AC, "memory/*")]), boundary=boundary))
        by_target = {path.target: path for path in analysis.paths}
        (evidence,) = by_target["MemoryA"].hops[0].evidence
        assert evidence.boundary is not None
        assert (evidence.boundary.statement_index, evidence.boundary.sid) == (1, "OnlyA")
        (evidence,) = by_target["MemoryB"].hops[0].evidence
        assert evidence.boundary is not None
        assert (evidence.boundary.statement_index, evidence.boundary.sid) == (0, "OnlyB")

    def test_an_exclusion_of_one_node_excludes_nothing_of_the_others(self) -> None:
        excluding = {"Effect": "Allow", "Action": READ, "NotResource": [MEMORY_A]}

        analysis = run(self.stack(excluding))

        assert paths_of(analysis) == {direct("Agent", "MemoryB", "access", "memory.read")}
        (evidence,) = analysis.paths[0].hops[0].evidence
        assert evidence.resource.startswith("NotResource: arn:")

    def test_a_statement_is_cited_where_the_input_wrote_it(self) -> None:
        analysis = run(
            self.stack(
                allow(READ, [MEMORY_A]),
                allow(READ, [pattern(AC, "memory/*")], Condition={"Bool": {"aws:x": "true"}}),
                allow(READ, [MEMORY_A]),
                allow(READ, [pattern(AC, "memory/a*")]),
                deny(READ, [pattern(AC, "memory/*")], Condition={"Bool": {"aws:y": "true"}}),
            )
        )
        path = next(path for path in analysis.paths if path.target == "MemoryB")
        (evidence,) = path.hops[0].evidence

        # Statements 0 and 2 are about another node and are left out of the question;
        # the answer still names statements 1 and 4 by their own positions
        assert evidence.statement_index == 1
        subjects = {entry.subject for entry in evidence.assumptions}
        assert subjects == {
            "Role#Policies.0.PolicyDocument.Statement.1",
            "Role#Policies.0.PolicyDocument.Statement.4",
        }

    def test_a_pattern_on_the_node_itself_does_not_cover_what_lies_under_it(self) -> None:
        stack = Stack()
        stack.role("Role")
        stack.runtime("Target")
        target = stack.arn("Target")
        invoke = f"{AC}:InvokeAgentRuntime"
        stack.role("Role", [allow(invoke, [target])])
        stack.runtime("Agent", "Role")

        assert run(stack).blast_radius[0].reach == ()

        stack.role("Role", [allow(invoke, [under(target, "/runtime-endpoint/*")])])
        assert run(stack).blast_radius[0].reach == ()

        stack.role("Role", [allow(invoke, [target, under(target, "/runtime-endpoint/*")])])
        assert [row.target for row in run(stack).blast_radius[0].reach] == ["Target"]


ENGINE = node_arn("policy_engine", "Engine")
POLICY = child_arn(ENGINE, "/policy/", "Policy")
SIBLING = child_arn(ENGINE, "/policy/", "Sibling")


class TestWhatAQuestionKeeps:
    """Which anchored patterns can be about a question; the rest is left out of it."""

    @pytest.mark.parametrize(
        ("written", "anchor"),
        [
            (MEMORY_A, (frozenset({"MemoryA"}), True)),
            (under(MEMORY_A, "/*"), (frozenset({"MemoryA"}), False)),
            (POLICY, (frozenset({"Engine", "Policy"}), True)),
            (pattern(AC, "memory/*"), None),
            (PolicyValue.known("arn:aws:s3:::bucket"), None),
            (PolicyValue.known("*"), None),
            # A wildcard after two references may match more than one resource
            (under(POLICY, "/*"), None),
            (under(POLICY, "-suffix"), (frozenset({"Engine", "Policy"}), True)),
            # Text that may hold a wildcard: nothing can be said
            (PolicyValue((*POLICY.segments, parameter_segment("Tail"))), None),
            (PolicyValue((parameter_segment("Arn"),)), None),
            (PolicyValue.unresolved(), None),
        ],
    )
    def test_what_a_pattern_is_anchored_to(self, written: PolicyValue, anchor: Any) -> None:
        assert access_iam._anchor_of(written) == anchor

    @pytest.mark.parametrize(
        ("anchor", "node", "parents", "under_node", "kept"),
        [
            # A pattern on exactly one node
            (({"A"}, True), "A", (), False, True),
            (({"A"}, True), "A", (), True, False),
            (({"A"}, True), "B", (), False, False),
            (({"A"}, True), "B", ("A",), False, False),
            (({"A"}, True), "", (), False, False),
            # A pattern on what lies under one node
            (({"A"}, False), "A", (), False, False),
            (({"A"}, False), "A", (), True, True),
            (({"A"}, False), "B", ("A",), False, True),
            (({"A"}, False), "B", ("A",), True, True),
            (({"A"}, False), "B", (), False, False),
            # One resource named by its parent and itself
            (({"E", "P"}, True), "P", ("E",), False, True),
            (({"E", "P"}, True), "P", ("E",), True, False),
            (({"E", "P"}, True), "S", ("E",), False, False),
            (({"E", "P"}, True), "E", (), False, False),
            (({"E", "P"}, True), "P", (), False, False),
            (({"E", "P"}, True), "P", ("E", "X"), False, True),
        ],
    )
    def test_whether_it_can_be_about_a_question(
        self,
        anchor: tuple[set[str], bool],
        node: str,
        parents: tuple[str, ...],
        under_node: bool,
        kept: bool,
    ) -> None:
        asked = access_iam._Asked(node, frozenset(parents), under_node)

        assert asked.keeps((frozenset(anchor[0]), anchor[1])) is kept

    def test_a_question_about_a_sibling_does_not_see_the_pattern(self) -> None:
        policies = iam.PolicySet(identity=(document("P", [allow(READ, [POLICY])]),))

        # The evaluator alone says "maybe" for the sibling; the analysis leaves the
        # pattern out, because two nodes are two resources
        assert iam.decide(policies, READ, SIBLING).certainty is iam.Certainty.UNKNOWN
        assert iam.decide(policies, READ, POLICY).certainty is iam.Certainty.DEFINITE


def _reference(ref: str, colons: int = 0) -> Unresolved:
    return Unresolved(ref, colons, literal=True)


class TestTheBindingsOfAQuestion:
    """A question is put with the bindings its values can touch, and no others."""

    NODES = ("A", "B", "C")

    def premises(self) -> iam.Premises:
        """The ARN of each node written out around its name, and the name stated."""
        bindings = [iam.Binding(PARTITION_REFERENCE, "aws")]
        for address in self.NODES:
            written = PolicyValue.of(
                "arn:",
                _reference(PARTITION_REFERENCE),
                ":svc:::thing/",
                _reference(f"node:{address}#name"),
            )
            bindings.append(iam.Binding(f"node:{address}#arn", written))
            bindings.append(iam.Binding(f"node:{address}#name", address.lower()))
        return iam.Premises(bindings=tuple(bindings))

    def arn(self, address: str) -> PolicyValue:
        return PolicyValue((_reference(f"node:{address}#arn", 5),))

    def bound(
        self,
        monkeypatch: pytest.MonkeyPatch,
        statements: list[dict[str, Any]],
        resource: PolicyValue,
    ) -> tuple[set[str], iam.Certainty | None]:
        """The references bound in the premises of a question, and its answer."""
        stack = Stack()
        stack.role("Role", statements)
        asking = Questions(self.premises())
        given: list[iam.Premises] = []
        answers: list[iam.Decision] = []
        real = iam.decide

        def decide(*args: Any, **kwargs: Any) -> iam.Decision:
            given.append(kwargs["premises"])
            answers.append(real(*args, **kwargs))
            return answers[-1]

        monkeypatch.setattr(iam, "decide", decide)
        asking.decide(role_of(stack), READ, resource, StepBudget())
        assert given
        return {binding.ref for premises in given for binding in premises.bindings}, answers[
            -1
        ].certainty

    def test_the_node_asked_about_brings_what_its_arn_is_made_of(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        wide = [allow(READ, ["arn:aws:svc:::thing/*"])]

        bound, certainty = self.bound(monkeypatch, wide, self.arn("A"))

        assert bound == {"node:A#arn", "node:A#name", PARTITION_REFERENCE}
        # The pattern in text covers the node, which only the composed ARN can show
        assert certainty is iam.Certainty.DEFINITE

    def test_a_node_the_policy_names_is_bound_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        named = [allow(READ, [self.arn("B")])]

        bound, certainty = self.bound(monkeypatch, named, self.arn("A"))

        assert bound == {
            "node:A#arn",
            "node:A#name",
            "node:B#arn",
            "node:B#name",
            PARTITION_REFERENCE,
        }
        # thing/a is not thing/b: the names are stated
        assert certainty is None

    def test_a_name_typed_into_a_pattern_meets_the_node(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        typed = [allow(READ, ["arn:aws:svc:::thing/a"])]

        assert self.bound(monkeypatch, typed, self.arn("A"))[1] is iam.Certainty.DEFINITE
        assert self.bound(monkeypatch, typed, self.arn("C"))[1] is None

    def test_a_question_that_names_no_node_is_given_the_binding_of_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        wide = [allow(READ, ["*"])]
        parameter = PolicyValue((parameter_segment("SomeArn"),))

        for resource in (PolicyValue.known("arn:aws:svc:::thing/x"), parameter):
            bound, certainty = self.bound(monkeypatch, wide, resource)
            # The ARN of the role itself names the partition, and nothing names a node
            assert bound <= {PARTITION_REFERENCE}
            assert certainty is iam.Certainty.DEFINITE

    def test_the_premises_of_equal_needs_are_made_once(self) -> None:
        asking = Questions(self.premises())

        first = asking._with(frozenset({"node:A#arn"}))

        assert asking._with(frozenset({"node:A#arn", "node:A#name", "unbound"})) is first
        assert asking._with(frozenset({"node:B#arn"})) is not first
        # In the order of the premises of the analysis, whatever order they are asked in
        both = asking._with(frozenset({"node:C#arn", "node:A#name"}))
        assert [binding.ref for binding in both.bindings] == [
            PARTITION_REFERENCE,
            "node:A#name",
            "node:C#arn",
            "node:C#name",
        ]

    def test_every_value_of_a_policy_is_looked_at(self) -> None:
        def at(name: str) -> PolicyValue:
            return PolicyValue.of("arn:aws:svc:::", _reference(name))

        policy = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": at("principal")},
                        "Action": "sts:AssumeRole",
                        "Condition": {"ArnLike": {"aws:SourceArn": [at("one"), at("two")]}},
                    },
                    {"Effect": "Deny", "Action": "svc:Read", "NotResource": at("excluded")},
                ],
            }
        )
        boundary = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": at("boundary")}],
            }
        )

        assert access_iam.references_of(policy) == {"principal", "one", "two", "excluded"}
        assert access_iam.references_of(
            iam.PolicySet(identity=(policy,), boundary=boundary), at("asked"), None
        ) == {"principal", "one", "two", "excluded", "boundary", "asked"}
        assert access_iam.references_of(OpaquePolicy("why"), "text", 3) == set()


class TestTheAccountOfAResource:
    @pytest.mark.parametrize(
        ("written", "own"),
        [
            (pattern("secretsmanager", "secret:name"), True),
            (pattern("iam", "role/name", region=False), True),
            (MEMORY_A, True),
            (PolicyValue.known("arn:aws:secretsmanager:us-east-1:123456789012:secret:x"), False),
            (PolicyValue.known("arn:aws:s3:::bucket"), False),
            (pattern("s3", "bucket", region=False, account=False), False),
            (
                PolicyValue.known("arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/x"),
                False,
            ),
            (PolicyValue.of("arn:aws:ecr:us-east-1:", parameter_segment("Account"), ":r/x"), False),
            (PolicyValue.of("arn:aws:ecr:us-east-1:1", ACCOUNT, ":repository/x"), False),
            (PolicyValue.known("*"), False),
            (PolicyValue.known("not:an:arn"), False),
            (PolicyValue.unresolved(), False),
        ],
    )
    def test_only_the_account_reference_itself_is_the_inputs_own_account(
        self, written: PolicyValue, own: bool
    ) -> None:
        assert access_iam.in_own_account(written) is own


def test_the_resource_of_an_action_without_a_resource_type() -> None:
    assert EVERY_RESOURCE == PolicyValue.known("*")
    for name in access_iam.__all__:
        assert hasattr(access_iam, name), name


def _asking(*bound: iam.Binding) -> Questions:
    """Questions under the premises of an input that is deployed to the partition ``aws``."""
    partition = iam.Binding(PARTITION_REFERENCE, "aws")
    return Questions(iam.Premises(bindings=(partition, *bound)))


def _form(resource: str, service: str = AC) -> PolicyValue:
    """The ARN of a resource the input does not name: an anonymous name after ``resource``."""
    written = pattern(service, resource)
    return PolicyValue((*written.segments, Unresolved("", 0, literal=True)))


class TestWhatAPatternIsConfinedTo:
    """``Questions.confined_to``: everything the pattern can match lies inside one resource.

    The ARN itself, or the ARN and a character that starts what lies under a resource
    of that kind. A pattern that merely begins as the ARN does also names the
    resources whose names begin so, and is a wildcard.
    """

    BUCKET = PolicyValue.of(
        "arn:", PARTITION, ":s3:::", Unresolved("node:Data#name", 0, True, True)
    )
    TEXT = "arn:aws:s3:::agent-data"
    NAMED = iam.Binding("node:Data#name", "agent-data")
    # What the ARN formats say starts something under a bucket: its objects
    OBJECTS = frozenset({"/"})

    @pytest.mark.parametrize(
        ("written", "confined"),
        [
            (BUCKET, True),
            (under(BUCKET, "/*"), True),
            (under(BUCKET, "/reports/q1.csv"), True),
            (under(BUCKET, "/reports/*"), True),
            (PolicyValue.known(TEXT), True),
            (PolicyValue.known(TEXT + "/*"), True),
            (PolicyValue.known(TEXT + "/?"), True),
            # The nearest forms that are not: each also names another bucket
            (under(BUCKET, "*"), False),
            (under(BUCKET, "?"), False),
            (under(BUCKET, "-archive/*"), False),
            (under(BUCKET, ":*"), False),
            (PolicyValue.known(TEXT + "*"), False),
            (PolicyValue.known(TEXT + "-archive/*"), False),
            (PolicyValue.known("arn:aws:s3:::agent-*"), False),
            (PolicyValue.known("arn:aws:s3:::agent-dat?"), False),
            (PolicyValue.known("arn:aws:s3:::other"), False),
            (PolicyValue.known("arn:aws:s3:::*"), False),
            (PolicyValue.known("*"), False),
            (PolicyValue.of("*", *BUCKET.segments), False),
            (PolicyValue((parameter_segment("Bucket"),)), False),
        ],
    )
    def test_against_a_bucket_whose_name_the_input_states(
        self, written: PolicyValue, confined: bool
    ) -> None:
        asking = _asking(self.NAMED)

        found = asking.confined_to(written, self.BUCKET, StepBudget(), continued=self.OBJECTS)

        assert found is confined

    def test_under_a_kind_nothing_lies_under_only_the_arn_itself_is_confined(self) -> None:
        asking = _asking(self.NAMED)

        assert asking.confined_to(PolicyValue.known(self.TEXT), self.BUCKET, StepBudget())
        assert not asking.confined_to(under(self.BUCKET, "/*"), self.BUCKET, StepBudget())
        assert not asking.confined_to(under(self.BUCKET, "*"), self.BUCKET, StepBudget())

    def test_a_resource_whose_id_begins_no_other_is_confined_by_a_star_too(self) -> None:
        asking = _asking(self.NAMED)

        assert asking.confined_to(under(self.BUCKET, "*"), self.BUCKET, StepBudget(), sealed=True)
        assert not asking.confined_to(
            PolicyValue.known("arn:aws:s3:::agent-*"), self.BUCKET, StepBudget(), sealed=True
        )

    def test_text_does_not_name_a_node_whose_name_the_input_does_not_state(self) -> None:
        asking = _asking()

        assert not asking.confined_to(
            PolicyValue.known(self.TEXT), self.BUCKET, StepBudget(), continued=self.OBJECTS
        )
        assert asking.confined_to(
            under(self.BUCKET, "/*"), self.BUCKET, StepBudget(), continued=self.OBJECTS
        )

    def test_a_pattern_that_writes_out_a_place_is_confined_if_the_input_is_there(self) -> None:
        function = PolicyValue.of(
            "arn:", PARTITION, ":lambda:", REGION, ":", ACCOUNT, ":function:helper"
        )
        typed = "arn:aws:lambda:us-east-1:123456789012:function:helper"
        asking = _asking()
        versions = frozenset({":"})

        def confined(written: str) -> bool:
            return asking.confined_to(
                PolicyValue.known(written), function, StepBudget(), continued=versions
            )

        assert confined(typed)
        assert confined(typed + ":*")
        assert confined(typed + ":7")
        # ``helper-two`` and ``helper/x`` are other functions, or none
        assert not confined(typed + "*")
        assert not confined(typed + "-*")
        assert not confined(typed + "/*")
        assert not confined(typed.replace("helper", "help*"))

    SECRET = PolicyValue.of(
        "arn:",
        PARTITION,
        ":secretsmanager:",
        REGION,
        ":",
        ACCOUNT,
        ":secret:prod/db-",
        Unresolved("node:Vault#attr:generated-suffix", 0, True, True),
    )
    STEM = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db"

    @pytest.mark.parametrize(
        ("suffix", "confined"),
        [
            ("-??????", True),
            ("-AbCdEf", True),
            ("-AbCd??", True),
            # Each of these also names ``prod/db-replica-AbCdEf`` or ``prod/dbx-AbCdEf``
            ("-*", False),
            ("*", False),
            ("-?????*", False),
            ("-???????", False),
            ("-?????", False),
            ("-replica-??????", False),
            ("", False),
        ],
    )
    def test_a_secret_is_its_name_and_the_six_characters_aws_adds(
        self, suffix: str, confined: bool
    ) -> None:
        asking = _asking()

        found = asking.confined_to(PolicyValue.known(self.STEM + suffix), self.SECRET, StepBudget())

        assert found is confined

    def test_a_reference_to_the_suffix_is_the_secret_itself(self) -> None:
        assert _asking().confined_to(self.SECRET, self.SECRET, StepBudget())

    def test_an_arn_whose_text_would_read_as_a_wildcard_confines_nothing(self) -> None:
        """A name the input states as ``agent-*`` is no one bucket: nothing is confined to it.

        Without the check the ARN ``agent-*`` and ``/*`` would cover the objects of
        every bucket whose name begins with ``agent-``, and each would count as
        written for this node.
        """
        asking = _asking(iam.Binding("node:Data#name", "agent-*"))
        objects = PolicyValue.known("arn:aws:s3:::agent-x/*")

        assert not asking.confined_to(objects, self.BUCKET, StepBudget(), continued=self.OBJECTS)
        assert not asking.confined_to(
            under(self.BUCKET, "/*"), self.BUCKET, StepBudget(), continued=self.OBJECTS
        )
        # The same pattern is confined to the bucket that is named as it writes
        named = _asking(iam.Binding("node:Data#name", "agent-x"))
        assert named.confined_to(objects, self.BUCKET, StepBudget(), continued=self.OBJECTS)


class TestWhatAPatternNames:
    """``Questions.names``: whether a pattern can name a resource of an ARN form (F1)."""

    MEMORY = _form("memory/")
    SECRET = _form("secret:", "secretsmanager")
    YES, NO, MAYBE = iam.Tri.YES, iam.Tri.NO, iam.Tri.MAYBE

    @pytest.mark.parametrize(
        ("written", "answer"),
        [
            ("*", YES),
            ("arn:aws:bedrock-agentcore:*", YES),
            ("arn:aws:*", YES),
            ("arn:aws:bedrock-agentcore:*:*:memory/*", YES),
            ("arn:aws:bedrock-agentcore:eu-west-1:111122223333:memory/*", YES),
            ("arn:aws:bedrock-agentcore:eu-west-1:111122223333:*", YES),
            ("arn:aws:bedrock-agentcore:*:*:mem?ry/*", YES),
            ("arn:aws:bedrock-agentcore:*:*:gateway/*", NO),
            ("arn:aws:bedrock-agentcore:*:*:memory", NO),
            ("arn:aws:secretsmanager:*", NO),
            ("arn:aws-cn:bedrock-agentcore:*:*:memory/*", NO),
            # Some memories and not others: shown to name one by an example
            ("arn:aws:bedrock-agentcore:*:*:memory/prod-*", YES),
            ("arn:aws:bedrock-agentcore:*:*:memory/*-prod", YES),
            ("arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/pro?-*", YES),
            # A name with a slash in it, a path under a memory: not shown, not ruled out
            ("arn:aws:bedrock-agentcore:*:*:memory/team/*", MAYBE),
            ("arn:aws:bedrock-agentcore:*:*:memory/*/records/*", MAYBE),
            ("arn:aws:bedrock-agentcore:us-*", MAYBE),
            ("arn:aws:bedrock-agentcore:eu-west-1:111122223333:memory/notes-0123456789", MAYBE),
            ("*-prod-*", MAYBE),
        ],
    )
    def test_against_the_form_of_a_memory(self, written: str, answer: iam.Tri) -> None:
        assert _asking().names(PolicyValue.known(written), self.MEMORY, StepBudget()) is answer

    def test_a_pattern_written_with_the_place_of_the_stack(self) -> None:
        asking = _asking()

        assert asking.names(pattern(AC, "memory/*"), self.MEMORY, StepBudget()) is self.YES
        assert asking.names(pattern(AC, "gateway/*"), self.MEMORY, StepBudget()) is self.NO
        assert asking.names(pattern(AC, "memory/*"), self.SECRET, StepBudget()) is self.NO

    def test_a_wildcard_runs_across_the_colon_of_a_resource_path(self) -> None:
        asking = _asking()

        for written in ("arn:aws:secretsmanager:*", "arn:aws:secretsmanager:*:*:secret:*"):
            value = PolicyValue.known(written)
            assert asking.names(value, self.SECRET, StepBudget()) is self.YES

    def test_a_star_that_ends_a_pattern_reaches_what_lies_under_such_a_resource(self) -> None:
        asking = _asking()
        endpoint = PolicyValue.of(
            *_form("runtime/").segments, "/runtime-endpoint/", Unresolved("", 0, True)
        )
        objects = PolicyValue.of(
            "arn:", PARTITION, ":s3:::", Unresolved("", 0, True), "/", Unresolved("", 0, True)
        )

        assert str(endpoint).endswith(":runtime/<unresolved>/runtime-endpoint/<unresolved>")
        for written, form in (
            ("arn:aws:bedrock-agentcore:*:*:runtime/prod-*", endpoint),
            ("arn:aws:s3:::logs-*", objects),
            ("arn:aws:s3:::logs-archive/*", objects),
        ):
            assert asking.names(PolicyValue.known(written), form, StepBudget()) is self.YES
        # The other way round, a pattern for the endpoints is not shown to name a runtime
        deeper = PolicyValue.known("arn:aws:bedrock-agentcore:*:*:runtime/*/runtime-endpoint/*")
        assert asking.names(deeper, _form("runtime/"), StepBudget()) is self.MAYBE

    def test_whether_a_pattern_covers_every_resource_of_a_form(self) -> None:
        asking = _asking()
        memories = PolicyValue.known("arn:aws:bedrock-agentcore:*:*:memory/*")
        some = PolicyValue.known("arn:aws:bedrock-agentcore:*:*:memory/prod-*")
        gateways = PolicyValue.known("arn:aws:bedrock-agentcore:*:*:gateway/*")

        for excluded in (False, True):
            assert asking.covers(memories, self.MEMORY, StepBudget(), excluded=excluded)
            assert not asking.covers(some, self.MEMORY, StepBudget(), excluded=excluded)
            assert not asking.covers(gateways, self.MEMORY, StepBudget(), excluded=excluded)

    def test_text_the_input_does_not_state_is_not_decided(self) -> None:
        stack_name = Unresolved("pseudo:AWS::StackName", 0, literal=True)
        written = PolicyValue.of("arn:aws:bedrock-agentcore:*:*:", stack_name, "/*")

        assert _asking().names(written, self.MEMORY, StepBudget()) is self.MAYBE
        assert _asking().names(written, self.SECRET, StepBudget()) is self.NO


class TestNodesThatAreOneResource:
    """``Questions.same_resource``: only an ARN the input states in full makes two nodes one."""

    def test_which_nodes_are_one_resource(self) -> None:
        text = "arn:aws:s3:::orders"
        asking = _asking()

        asking.same_resource(
            {
                "Typed": PolicyValue.known(text),
                "WithThePartition": PolicyValue.of("arn:", PARTITION, ":s3:::orders"),
                "Another": PolicyValue.known("arn:aws:s3:::invoices"),
                # Nothing is known of these two: equal as values, and no one resource
                "UnknownA": PolicyValue.unresolved(),
                "UnknownB": PolicyValue.unresolved(),
                # Each holds its own reference: its own resource
                "MemoryA": MEMORY_A,
                "MemoryB": MEMORY_B,
            }
        )

        about = {name: asking._about(name, frozenset(), False).same for name in asking._same}
        assert about == {
            "Typed": frozenset({"WithThePartition"}),
            "WithThePartition": frozenset({"Typed"}),
        }
        assert asking._about("UnknownA", frozenset(), False).same == frozenset()
        assert asking._about("MemoryA", frozenset(), False).same == frozenset()

    def test_a_pattern_anchored_to_one_of_them_is_kept_for_the_other(self) -> None:
        asked = access_iam._Asked("Second", same=frozenset({"First"}))

        assert asked.keeps((frozenset({"First"}), True))
        assert not asked.keeps((frozenset({"Third"}), True))
        assert not access_iam._Asked("Second").keeps((frozenset({"First"}), True))


class TestAnArnAndAWildcard:
    """``_anchor_of``: the ARN of a node no other ARN begins with, followed by a wildcard."""

    RUNTIME = PolicyValue((Unresolved("node:RuntimeA#arn", 5, True, True),))

    def test_it_is_anchored_to_a_node_no_other_arn_begins_as(self) -> None:
        written = under(self.RUNTIME, "*")

        assert access_iam._anchor_of(written) is None
        assert access_iam._anchor_of(written, frozenset({"RuntimeA"})) == (
            frozenset({"RuntimeA"}),
            None,
        )
        assert access_iam._anchor_of(written, frozenset({"RuntimeB"})) is None

    def test_only_the_arn_reference_itself_counts(self) -> None:
        sealed = frozenset({"MemoryA"})

        # Spelled out around the id, or with text before it: not said to be the ARN
        assert access_iam._anchor_of(under(MEMORY_A, "*"), sealed) is None
        assert access_iam._anchor_of(PolicyValue.of("x", *self.RUNTIME.segments, "*")) is None

    def test_such_a_pattern_is_about_the_node_and_what_lies_under_it(self) -> None:
        anchor = (frozenset({"RuntimeA"}), None)

        assert access_iam._Asked("RuntimeA").keeps(anchor)
        assert access_iam._Asked("RuntimeA", under=True).keeps(anchor)
        assert not access_iam._Asked("RuntimeB").keeps(anchor)
        assert not access_iam._Asked("RuntimeB", under=True).keeps(anchor)
        # What lies under a parent of what is asked about is still matched by it
        assert access_iam._Asked("Endpoint", frozenset({"RuntimeA"})).keeps(anchor)


class TestArnsTheInputStatesAsText:
    """``StatedArns`` and ``shape_of`` with it: text that is the ARN of a node names the node.

    A plan over deployed infrastructure holds the ARN of what exists as text. A pattern
    that is such a text, or begins with one, is read as the same pattern written with a
    reference to the node.
    """

    RUNTIME = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/agent-0123456789"
    ENGINE = "arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/guard-0123456789"
    POLICY = f"{ENGINE}/policy/rule-0123456789"
    SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:finance/ledger-Q2v8Lm"
    STATED = StatedArns({RUNTIME: "Runtime", ENGINE: "Engine", POLICY: "Policy", SECRET: "Secret"})

    @pytest.mark.parametrize(
        ("written", "shape"),
        [
            # The ARN alone names the node and nothing else
            (RUNTIME, PatternShape(ANCHORED, "Runtime", exact=True)),
            # Followed by a separator: something under the node, one thing or all
            (f"{RUNTIME}/runtime-endpoint/*", PatternShape(ANCHORED, "Runtime", exact=False)),
            (f"{RUNTIME}/runtime-endpoint/live", PatternShape(ANCHORED, "Runtime", exact=False)),
            (f"{SECRET}:AWSCURRENT", PatternShape(ANCHORED, "Secret", exact=False)),
            # Followed by a wildcard: a glob that begins as the node does
            (f"{RUNTIME}*", PatternShape(PatternKind.GLOB, "Runtime")),
            (f"{RUNTIME}?", PatternShape(PatternKind.GLOB, "Runtime")),
            # Text that only starts with the same characters is another resource
            (f"{RUNTIME}zz", PatternShape(PatternKind.LITERAL)),
            (f"{RUNTIME}zz/*", PatternShape(PatternKind.GLOB)),
            (RUNTIME[:-1], PatternShape(PatternKind.LITERAL)),
            (f"{RUNTIME[:-3]}*", PatternShape(PatternKind.GLOB)),
            # The longest ARN the text begins with is the node it is about
            (POLICY, PatternShape(ANCHORED, "Policy", exact=True)),
            (f"{ENGINE}/policy/*", PatternShape(ANCHORED, "Engine", exact=False)),
            (f"{ENGINE}/policy/other-0123456789", PatternShape(ANCHORED, "Engine", exact=False)),
            (ENGINE, PatternShape(ANCHORED, "Engine", exact=True)),
            # Every resource is every resource
            ("*", PatternShape(PatternKind.EVERYTHING)),
        ],
    )
    def test_how_text_is_read_with_the_stated_arns(self, written: str, shape: PatternShape) -> None:
        assert shape_of(PolicyValue.known(written), self.STATED) == shape

    @pytest.mark.parametrize("written", [RUNTIME, f"{RUNTIME}/runtime-endpoint/*", f"{RUNTIME}*"])
    def test_without_the_table_text_names_no_node(self, written: str) -> None:
        assert shape_of(PolicyValue.known(written)).node == ""
        assert shape_of(PolicyValue.known(written), StatedArns()).node == ""

    def test_a_reference_is_read_as_before(self) -> None:
        assert shape_of(MEMORY_A, self.STATED) == PatternShape(ANCHORED, "MemoryA", exact=True)
        mixed = PolicyValue.of(self.RUNTIME, parameter_segment("Suffix"))
        assert shape_of(mixed, self.STATED) == PatternShape(PatternKind.UNKNOWN)

    def test_the_nodes_whose_arn_a_text_begins_with(self) -> None:
        assert self.STATED.holders(self.POLICY) == (
            ("Engine", "/policy/rule-0123456789"),
            ("Policy", ""),
        )
        assert self.STATED.holders(f"{self.RUNTIME}/x") == (("Runtime", "/x"),)
        assert self.STATED.holders(f"{self.RUNTIME}x") == ()
        assert self.STATED.holders("arn:aws:s3:::bucket") == ()
        assert self.STATED.node(self.RUNTIME) == "Runtime"
        assert self.STATED.node(f"{self.RUNTIME}/x") == ""

    def test_text_that_would_be_a_wildcard_is_no_stated_arn(self) -> None:
        stated = StatedArns({"arn:aws:s3:::*": "Any", "": "Empty", "arn:aws:s3:::logs": "Logs"})

        assert stated.node("arn:aws:s3:::*") == "" and stated.node("") == ""
        assert stated.node("arn:aws:s3:::logs") == "Logs"
        assert shape_of(PolicyValue.known("arn:aws:s3:::*"), stated) == PatternShape(
            PatternKind.GLOB
        )

    def test_one_text_for_two_nodes_stands_for_the_first_by_address(self) -> None:
        asking = _asking()
        asking.same_resource(
            {
                "Second": PolicyValue.known(self.RUNTIME),
                "First": PolicyValue.known(self.RUNTIME),
                "Bucket": PolicyValue.of("arn:", PARTITION, ":s3:::orders"),
                "MemoryA": MEMORY_A,
            }
        )

        assert asking.stated.node(self.RUNTIME) == "First"
        # The partition is bound, so the ARN of the bucket is text as well
        assert asking.stated.node("arn:aws:s3:::orders") == "Bucket"
        assert asking.shape(PolicyValue.known(f"{self.RUNTIME}/x")) == PatternShape(
            ANCHORED, "First", exact=False
        )
        # A question about the second keeps what is anchored to the first
        assert asking._about("Second", frozenset(), False).keeps((frozenset({"First"}), True))

    def test_the_arn_and_a_wildcard_is_anchored_to_a_node_no_other_arn_begins_as(self) -> None:
        written = PolicyValue.known(f"{self.RUNTIME}*")
        sealed = frozenset({"Runtime"})

        assert access_iam._anchor_of(written, sealed, self.STATED) == (sealed, None)
        assert access_iam._anchor_of(written, frozenset(), self.STATED) is None
        assert access_iam._anchor_of(written, sealed) is None
        engine = PolicyValue.known(f"{self.ENGINE}*")
        assert access_iam._anchor_of(engine, sealed, self.STATED) is None

    def test_the_text_of_an_arn_is_an_anchor_like_a_reference(self) -> None:
        exact = access_iam._anchor_of(PolicyValue.known(self.RUNTIME), stated=self.STATED)
        beneath = access_iam._anchor_of(PolicyValue.known(f"{self.RUNTIME}/x"), stated=self.STATED)

        assert exact == (frozenset({"Runtime"}), True)
        assert beneath == (frozenset({"Runtime"}), False)
        assert access_iam._anchor_of(PolicyValue.known(self.RUNTIME)) is None

    def test_the_lookup_follows_the_lengths_in_the_table_and_not_the_text(self) -> None:
        """A long text full of separators costs as many lookups as the table has lengths."""
        text = self.RUNTIME + "/x" * 200_000

        assert self.STATED.holders(text) == (("Runtime", "/x" * 200_000),)

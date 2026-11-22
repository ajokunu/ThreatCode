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
            (under(MEMORY_A, "*"), PatternShape(PatternKind.GLOB)),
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

    def test_a_deny_on_what_lies_under_one_node_leaves_the_others_definite(self) -> None:
        analysis = run(
            self.stack(allow(READ, [pattern(AC, "memory/*")]), deny(READ, [under(MEMORY_A, "/*")]))
        )

        assert paths_of(analysis) == {
            direct("Agent", "MemoryA", "access", "memory.read"),
            direct("Agent", "MemoryB", "access", "memory.read"),
        }

    def test_a_boundary_scoped_to_one_node_voids_the_grant_on_the_others(self) -> None:
        analysis = run(
            self.stack(allow(READ, [pattern(AC, "memory/*")]), boundary=[allow(READ, [MEMORY_A])])
        )

        assert paths_of(analysis) == {
            direct("Agent", "MemoryA", "access", "memory.read", "conditional")
        }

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

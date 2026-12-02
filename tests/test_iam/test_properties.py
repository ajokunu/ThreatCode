"""Property tests for the IAM evaluator and parser.

The policies are drawn from a small universe of actions, resources and
patterns, so that statements collide often and every request in the universe
can be checked for every example.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from typing import Any, NamedTuple

from hypothesis import given
from hypothesis import strategies as st

from tests.test_iam.builders import (
    ACCOUNT,
    CONDITIONAL,
    DEFINITE,
    PROPERTY,
    RANK,
    ROLE,
    UNKNOWN,
    allow,
    document,
    policy,
    reference_action_match,
    reference_deny_match,
    reference_exclusion_match,
    reference_match,
)
from threatcode.iam import (
    AnonymousCaller,
    Assumption,
    Binding,
    Certainty,
    Grant,
    OpaquePolicy,
    Policy,
    PolicyParseError,
    PolicySet,
    PolicyValue,
    Premises,
    ScopeKind,
    ServiceCaller,
    Tri,
    Unresolved,
    classify_resource,
    decide,
    grants,
    has_wildcard,
    load_policy,
    match_arn,
    parse_policy,
    propose_assumptions,
    trust,
)

ACTIONS = ["s3:GetObject", "s3:PutObject", "iam:PassRole", "ec2:RunInstances"]
RESOURCES = [
    "arn:aws:s3:::a/x",
    "arn:aws:s3:::a/y",
    "arn:aws:s3:::b/x",
    "arn:aws:iam::123456789012:role/r",
]
REQUESTS = [(action, resource) for action in ACTIONS for resource in RESOURCES]
ACTION_PATTERNS = [
    "*",
    "s3:*",
    "s3:Get*",
    "s3:?etObject",
    "S3:GETOBJECT",
    "*Object",
    "iam:PassRole",
    "iam:*",
    "ec2:Run*",
]
RESOURCE_PATTERNS = [
    "*",
    "arn:aws:s3:::*",
    "arn:aws:s3:*",
    "arn:aws:s3:::a/*",
    "arn:aws:s3:::a/x",
    "arn:aws:s3:::?/x",
    "arn:aws:s3:::*/x",
    "arn:aws:iam::*:role/*",
    "arn:aws:iam::123456789012:role/r",
    # Matches the role ARN only if its star takes a colon, which is settled for the
    # Resource element of an Allow and left open for a NotResource element and for
    # the Resource element of a Deny
    "arn:aws:iam:*:role/r",
]
CONDITIONS = [
    None,
    None,
    None,
    {"Bool": {"aws:SecureTransport": "true"}},
    {"ForAllValues:StringEquals": {"aws:TagKeys": ["team"]}},
]

Statements = list[dict[str, Any]]


class World(NamedTuple):
    """The statements of a role's identity policies and of its boundary, if any."""

    identity: list[Statements]
    boundary: Statements | None

    def policies(self) -> PolicySet:
        return PolicySet(
            identity=tuple(
                policy(*statements, source=f"identity-{index}")
                for index, statements in enumerate(self.identity)
            ),
            boundary=None if self.boundary is None else policy(*self.boundary, source="boundary"),
            caller=ROLE,
        )

    def with_statement(self, where: int, statement: dict[str, Any]) -> World:
        """A copy with a statement appended to an identity policy, or to the boundary (-1)."""
        changed = copy.deepcopy(self)
        target = changed.boundary if where < 0 else changed.identity[where]
        assert target is not None
        target.append(statement)
        return changed

    def places(self) -> list[int]:
        return list(range(len(self.identity))) + ([-1] if self.boundary is not None else [])


@st.composite
def statements(draw: st.DrawFn, effect: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"Effect": effect or draw(st.sampled_from(["Allow", "Deny"]))}
    action_key = draw(st.sampled_from(["Action", "Action", "Action", "NotAction"]))
    body[action_key] = draw(st.lists(st.sampled_from(ACTION_PATTERNS), min_size=1, max_size=2))
    resource_key = draw(st.sampled_from(["Resource", "Resource", "Resource", "NotResource"]))
    body[resource_key] = draw(st.lists(st.sampled_from(RESOURCE_PATTERNS), min_size=1, max_size=2))
    condition = draw(st.sampled_from(CONDITIONS))
    if condition is not None:
        body["Condition"] = condition
    return body


STATEMENT_LISTS = st.lists(statements(), max_size=4)
WORLDS = st.builds(
    World,
    identity=st.lists(STATEMENT_LISTS, min_size=1, max_size=2),
    boundary=st.one_of(st.none(), st.none(), STATEMENT_LISTS),
)


def verdicts(policies: PolicySet) -> dict[tuple[str, str], Certainty | None]:
    return {
        (action, resource): decide(policies, action, resource).certainty
        for action, resource in REQUESTS
    }


def grants_by_statement(policies: PolicySet) -> dict[tuple[str, Any], Certainty]:
    return {
        (action, grant.statement): grant.certainty
        for action in ACTIONS
        for grant in grants(policies, action)
    }


def scopes_by_statement(policies: PolicySet) -> dict[tuple[str, Any], Grant]:
    return {
        (action, grant.statement): grant for action in ACTIONS for grant in grants(policies, action)
    }


def without_boundary(grant: Grant) -> Grant:
    """The grant without the boundary statement it names (``Grant.boundary``)."""
    return replace(grant, boundary=None)


def unbounded(decision: Any) -> Any:
    """The decision with no grant naming a boundary statement."""
    return replace(decision, grants=tuple(map(without_boundary, decision.grants)))


def scope_holds(grant: Grant, resource: str) -> Tri:
    """Whether a concrete ARN is inside a grant's scope."""
    matched = max(
        match_arn(pattern, resource, not_resource=grant.not_resource)
        for pattern in grant.resources or ()
    )
    return Tri(Tri.YES - matched) if grant.not_resource else matched


class TestMonotonicity:
    @PROPERTY
    @given(WORLDS, statements(effect="Deny"), st.data())
    def test_adding_a_deny_never_widens(
        self, world: World, extra: dict[str, Any], data: st.DataObject
    ) -> None:
        where = data.draw(st.sampled_from(world.places()))
        before, after = world.policies(), world.with_statement(where, extra).policies()

        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            assert RANK[now[request]] <= RANK[was[request]], request

        had, has = grants_by_statement(before), grants_by_statement(after)
        for key, certainty in has.items():
            assert key in had, key
            assert RANK[certainty] <= RANK[had[key]], key

    @PROPERTY
    @given(WORLDS, statements(effect="Allow"), st.data())
    def test_adding_an_allow_never_narrows(
        self, world: World, extra: dict[str, Any], data: st.DataObject
    ) -> None:
        where = data.draw(st.sampled_from(world.places()))
        before, after = world.policies(), world.with_statement(where, extra).policies()

        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            assert RANK[now[request]] >= RANK[was[request]], request

        had, has = grants_by_statement(before), grants_by_statement(after)
        for key, certainty in had.items():
            assert key in has, key
            assert RANK[has[key]] >= RANK[certainty], key

    @PROPERTY
    @given(WORLDS, st.data())
    def test_statement_order_is_irrelevant(self, world: World, data: st.DataObject) -> None:
        shuffled = World(
            identity=data.draw(
                st.permutations([data.draw(st.permutations(s)) for s in world.identity])
            ),
            boundary=None if world.boundary is None else data.draw(st.permutations(world.boundary)),
        )
        before, after = world.policies(), shuffled.policies()
        assert verdicts(before) == verdicts(after)

        def scopes(policies: PolicySet) -> list[list[tuple[Any, ...]]]:
            return [
                sorted(
                    (g.certainty.value, str(g.resources), g.not_resource, str(g.conditions))
                    for g in grants(policies, action)
                )
                for action in ACTIONS
            ]

        assert scopes(before) == scopes(after)


class TestUnknownValues:
    @PROPERTY
    @given(WORLDS, st.data())
    def test_an_unresolved_policy_value_never_removes_may_and_never_adds_must(
        self, world: World, data: st.DataObject
    ) -> None:
        slots = value_slots(world)
        if not slots:
            return
        before = verdicts(world.policies())

        blurred = copy.deepcopy(world)
        statement, key, index = value_slots(blurred)[data.draw(st.integers(0, len(slots) - 1))]
        # What is known about the text does not change what it may be in a pattern
        statement[key][index] = PolicyValue.of(
            Unresolved(colons=data.draw(st.sampled_from([None, 0, 5])))
        )
        after = verdicts(blurred.policies())

        for request in REQUESTS:
            if before[request] is not None:
                assert after[request] is not None, request
            if after[request] is DEFINITE:
                assert before[request] is DEFINITE, request

    @PROPERTY
    @given(WORLDS)
    def test_an_unresolved_request_never_removes_may_and_never_adds_must(
        self, world: World
    ) -> None:
        policies = world.policies()
        concrete = verdicts(policies)
        for action in ACTIONS:
            blurred = decide(policies, action, PolicyValue.unresolved()).certainty
            for resource in RESOURCES:
                if concrete[(action, resource)] is not None:
                    assert blurred is not None, (action, resource)
                if blurred is DEFINITE:
                    assert concrete[(action, resource)] is DEFINITE, (action, resource)


class TestGrantsAgreeWithDecisions:
    @PROPERTY
    @given(WORLDS)
    def test_a_definite_grant_means_every_arn_in_its_scope_is_definitely_allowed(
        self, world: World
    ) -> None:
        policies = world.policies()
        for action in ACTIONS:
            for grant in grants(policies, action):
                if grant.certainty is not DEFINITE:
                    continue
                for resource in RESOURCES:
                    if scope_holds(grant, resource) is Tri.YES:
                        assert decide(policies, action, resource).must, (action, resource)

    @PROPERTY
    @given(WORLDS)
    def test_everything_that_may_be_allowed_is_inside_some_grant(self, world: World) -> None:
        policies = world.policies()
        for action, resource in REQUESTS:
            decision = decide(policies, action, resource)
            if decision.may:
                assert any(
                    scope_holds(grant, resource) is not Tri.NO for grant in grants(policies, action)
                ), (action, resource)


class TestWhatProducedTheAnswer:
    @PROPERTY
    @given(WORLDS)
    def test_a_grant_names_exactly_the_patterns_that_match_the_request(self, world: World) -> None:
        policies = world.policies()
        for action, resource in REQUESTS:
            decision = decide(policies, action, resource)
            assert bool(decision.decisive) is decision.may, (action, resource)
            for grant in decision.grants:
                assert grant.resources is not None
                if grant.not_resource:
                    assert grant.matched == ()
                    continue
                hits = [p for p in grant.resources if match_arn(p, resource) is Tri.YES]
                assert hits and list(grant.matched) == hits, (action, resource)

    @PROPERTY
    @given(WORLDS)
    def test_the_kind_of_a_matched_pattern_says_how_far_the_grant_reaches(
        self, world: World
    ) -> None:
        policies = world.policies()
        for action, resource in REQUESTS:
            for grant in decide(policies, action, resource).grants:
                for pattern in grant.matched:
                    kind = classify_resource(pattern).kind
                    reach = [r for r in RESOURCES if match_arn(pattern, r) is Tri.YES]
                    if kind is ScopeKind.EVERYTHING:
                        assert reach == RESOURCES
                    elif kind is ScopeKind.LITERAL:
                        assert reach == [resource] and pattern.text == resource
                    else:
                        assert kind is ScopeKind.GLOB and has_wildcard(pattern)


def value_slots(world: World) -> list[tuple[dict[str, Any], str, int]]:
    """Every action and resource value of a world, as (statement, element, index)."""
    return [
        (statement, key, index)
        for statement_list in [*world.identity, *([world.boundary] if world.boundary else [])]
        for statement in statement_list
        for key in ("Action", "NotAction", "Resource", "NotResource")
        for index in range(len(statement.get(key, [])))
    ]


class TestPremises:
    """One value of a world is replaced by a reference to the text it had."""

    @staticmethod
    def referring(world: World, data: st.DataObject) -> tuple[World, str] | None:
        if not value_slots(world):
            return None
        blurred = copy.deepcopy(world)
        slots = value_slots(blurred)
        statement, key, index = slots[data.draw(st.integers(0, len(slots) - 1))]
        text = statement[key][index]
        before, after = data.draw(st.sampled_from([("", ""), ("", text[-1]), (text[0], "")]))
        middle = text[len(before) : len(text) - len(after)]
        statement[key][index] = PolicyValue.of(before, Unresolved("R"), after)
        return blurred, middle

    @PROPERTY
    @given(WORLDS, st.data())
    def test_a_binding_gives_the_answer_that_the_text_itself_gives(
        self, world: World, data: st.DataObject
    ) -> None:
        drawn = self.referring(world, data)
        if drawn is None:
            return
        blurred, text = drawn
        bound = Premises(bindings=(Binding("R", text),))
        written, policies = world.policies(), blurred.policies()
        for action, resource in REQUESTS:
            got = decide(policies, action, resource, premises=bound)
            assert got.certainty is decide(written, action, resource).certainty, (action, resource)
            assert got.assumptions == ()
        for action in ACTIONS:
            assert [g.certainty for g in grants(policies, action, premises=bound)] == [
                g.certainty for g in grants(written, action)
            ], action

    @PROPERTY
    @given(WORLDS, st.data())
    def test_a_composed_binding_gives_the_answer_that_the_value_written_out_gives(
        self, world: World, data: st.DataObject
    ) -> None:
        # The text that R stands for is cut in three, and its middle is a reference
        # of its own: R is bound to text, Q, text. Substitution by hand is the
        # same world with that composed value written where R stands
        drawn = self.referring(world, data)
        if drawn is None:
            return
        blurred, text = drawn
        start = data.draw(st.integers(0, len(text)))
        stop = data.draw(st.integers(start, len(text)))
        middle = text[start:stop]
        plain = not has_wildcard(middle) and data.draw(st.booleans())
        composed = PolicyValue.of(text[:start], Unresolved("Q", literal=plain), text[stop:])
        written = copy.deepcopy(blurred)
        for statement, key, index in value_slots(written):
            value = statement[key][index]
            if isinstance(value, PolicyValue):
                statement[key][index] = PolicyValue(
                    tuple(
                        part
                        for segment in value.segments
                        for part in (
                            composed.segments if segment == Unresolved("R") else (segment,)
                        )
                    )
                )
        policies, by_hand, original = blurred.policies(), written.policies(), world.policies()
        half = Premises(bindings=(Binding("R", composed),))
        # With Q bound as well, in either order, it is the world it was made from
        whole = [
            Premises(bindings=(Binding("R", composed), Binding("Q", middle))),
            Premises(bindings=(Binding("Q", middle), Binding("R", composed))),
        ]
        for action, resource in REQUESTS:
            got = decide(policies, action, resource, premises=half)
            assert got.certainty is decide(by_hand, action, resource).certainty, (action, resource)
            assert got.assumptions == ()
            truth = decide(original, action, resource).certainty
            for premises in whole:
                assert decide(policies, action, resource, premises=premises).certainty is truth
        for action in ACTIONS:
            assert [g.certainty for g in grants(policies, action, premises=half)] == [
                g.certainty for g in grants(by_hand, action)
            ], action
            assert [g.certainty for g in grants(policies, action, premises=whole[0])] == [
                g.certainty for g in grants(original, action)
            ], action

    @PROPERTY
    @given(WORLDS, st.sampled_from(RESOURCES), st.data())
    def test_a_composed_binding_in_the_request_gives_the_answer_that_the_arn_itself_gives(
        self, world: World, resource: str, data: st.DataObject
    ) -> None:
        # The request is one reference, bound to the ARN in two pieces around a
        # second reference, which is bound to the piece it stands for
        start = data.draw(st.integers(0, len(resource)))
        stop = data.draw(st.integers(start, len(resource)))
        target = PolicyValue.of(Unresolved("T", literal=True))
        spelled = PolicyValue.of(resource[:start], Unresolved("U", literal=True), resource[stop:])
        bound = Premises(bindings=(Binding("T", spelled), Binding("U", resource[start:stop])))
        policies = world.policies()
        for action in ACTIONS:
            got = decide(policies, action, target, premises=bound)
            assert got.certainty is decide(policies, action, resource).certainty, action
            # Half bound, the request is an ARN with an unknown piece: never more certain
            half = decide(policies, action, target, premises=Premises((Binding("T", spelled),)))
            written = decide(policies, action, spelled)
            assert half.certainty is written.certainty, action

    @PROPERTY
    @given(WORLDS, st.sampled_from(RESOURCES), st.sampled_from(["", "arn:aws:", "arn:aws:s3:::a"]))
    def test_a_binding_in_the_request_gives_the_answer_that_the_arn_itself_gives(
        self, world: World, resource: str, known: str
    ) -> None:
        if not resource.startswith(known):
            return
        policies = world.policies()
        target = PolicyValue.of(known, Unresolved("T", literal=True))
        bound = Premises(bindings=(Binding("T", resource[len(known) :]),))
        for action in ACTIONS:
            got = decide(policies, action, target, premises=bound)
            assert got.certainty is decide(policies, action, resource).certainty, action

    @PROPERTY
    @given(WORLDS, st.data(), st.booleans(), st.booleans())
    def test_a_reference_shared_with_the_request_never_removes_may_and_never_adds_must(
        self, world: World, data: st.DataObject, in_policy: bool, in_request: bool
    ) -> None:
        # One resource value of the policy and the ARN of the request are the same
        # reference. Only text without a wildcard can be promised to be literal.
        slots = [slot for slot in value_slots(world) if slot[1].endswith("Resource")]
        if not slots:
            return
        chosen = data.draw(st.integers(0, len(slots) - 1))
        text = slots[chosen][0][slots[chosen][1]][slots[chosen][2]]
        plain = not has_wildcard(text)
        blurred = copy.deepcopy(world)
        statement, key, index = [s for s in value_slots(blurred) if s[1].endswith("Resource")][
            chosen
        ]
        statement[key][index] = PolicyValue.of(Unresolved("R", literal=plain and in_policy))
        request = PolicyValue.of(Unresolved("R", literal=plain and in_request))
        written, policies = world.policies(), blurred.policies()
        for action in ACTIONS:
            truth = decide(written, action, text).certainty
            got = decide(policies, action, request).certainty
            if got is DEFINITE:
                assert truth is DEFINITE, action
            if truth is not None:
                assert got is not None, action

    @PROPERTY
    @given(WORLDS, st.data())
    def test_an_assumption_never_makes_an_answer_definite_and_never_lowers_one(
        self, world: World, data: st.DataObject
    ) -> None:
        drawn = self.referring(world, data)
        if drawn is None:
            return
        blurred, text = drawn
        supposed = Assumption("R", text)
        premises = Premises(assumptions=(supposed, Assumption("Idle", "x")))
        written, policies = world.policies(), blurred.policies()
        for action, resource in REQUESTS:
            plain = decide(policies, action, resource)
            assumed = decide(policies, action, resource, premises=premises)
            if assumed.certainty is DEFINITE:
                assert plain.certainty is DEFINITE, (action, resource)
            assert RANK[assumed.certainty] >= RANK[plain.certainty], (action, resource)
            under = decide(written, action, resource).certainty
            if plain.certainty is UNKNOWN and under in (CONDITIONAL, DEFINITE):
                # It holds if the assumption does: conditional, and the assumption is named
                assert assumed.certainty is CONDITIONAL, (action, resource)
                assert assumed.assumptions == (supposed,)
                assert all(g.assumptions == (supposed,) for g in assumed.decisive)
            else:
                assert assumed.certainty is plain.certainty, (action, resource)
                assert assumed.assumptions == ()

    @PROPERTY
    @given(WORLDS, st.data())
    def test_an_assumption_raises_a_grant_to_conditional_or_leaves_it_alone(
        self, world: World, data: st.DataObject
    ) -> None:
        drawn = self.referring(world, data)
        if drawn is None:
            return
        blurred, text = drawn
        supposed = Assumption("R", text)
        policies = blurred.policies()
        for action in ACTIONS:
            plain = {g.statement: g for g in grants(policies, action)}
            assumed = grants(policies, action, premises=Premises(assumptions=(supposed,)))
            assert [g.statement for g in assumed] == list(plain)
            for grant in assumed:
                before = plain[grant.statement].certainty
                if grant.assumptions:
                    assert grant.assumptions == (supposed,)
                    assert (before, grant.certainty) == (UNKNOWN, CONDITIONAL)
                else:
                    assert grant.certainty is before


class TestAllowOnlyUnreadablePolicy:
    @PROPERTY
    @given(WORLDS)
    def test_adding_one_never_lowers_certainty_and_never_removes_reach(self, world: World) -> None:
        before = world.policies()
        unreadable = OpaquePolicy(reason="not vendored", source="managed", allow_only=True)
        after = PolicySet((*before.identity, unreadable), before.boundary, before.caller)
        widest = world.with_statement(0, allow("*")).policies()

        was, now, at_most = verdicts(before), verdicts(after), verdicts(widest)
        for request in REQUESTS:
            assert RANK[now[request]] >= RANK[was[request]], request
            # Its reach is every request that an Allow of everything would reach
            assert (now[request] is None) is (at_most[request] is None), request
            if was[request] in (None, UNKNOWN) and now[request] is not None:
                assert now[request] is UNKNOWN, request

        had, has = grants_by_statement(before), grants_by_statement(after)
        for key, certainty in had.items():
            assert has[key] is certainty, key
        assert all(c is UNKNOWN for key, c in has.items() if key not in had)

    @PROPERTY
    @given(WORLDS)
    def test_one_that_may_hold_a_deny_leaves_nothing_definite(self, world: World) -> None:
        before = world.policies()
        unreadable = OpaquePolicy(reason="not vendored", source="managed")
        after = PolicySet((*before.identity, unreadable), before.boundary, before.caller)
        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            assert now[request] is not DEFINITE, request
            assert now[request] is not None or was[request] is None, request


def naive_verdict(world: World, action: str, resource: str) -> Certainty | None:
    """IAM evaluation for fully known policies, written out the long way.

    A statement applies, does not apply, or may apply: the last when its
    ``NotResource`` patterns, or the ``Resource`` patterns of a Deny, match
    the resource under one reading of the colon rule and not under the other.
    """

    def applies(statement: dict[str, Any]) -> Tri:
        if "Action" in statement:
            action_hit = any(reference_action_match(p, action) for p in statement["Action"])
        else:
            action_hit = not any(reference_action_match(p, action) for p in statement["NotAction"])
        if not action_hit:
            return Tri.NO
        if "Resource" in statement and statement["Effect"] == "Deny":
            return max(reference_deny_match(p, resource) for p in statement["Resource"])
        if "Resource" in statement:
            hit = any(reference_match(p, resource) for p in statement["Resource"])
            return Tri.YES if hit else Tri.NO
        excluded = max(reference_exclusion_match(p, resource) for p in statement["NotResource"])
        return Tri(Tri.YES - excluded)

    def certainty(statement: dict[str, Any]) -> Certainty:
        if applies(statement) is Tri.MAYBE:
            return UNKNOWN
        return CONDITIONAL if "Condition" in statement else DEFINITE

    everything = [s for statement_list in world.identity for s in statement_list]
    everything += world.boundary or []
    hits = [s for s in everything if applies(s) is not Tri.NO]
    denies = [s for s in hits if s["Effect"] == "Deny"]
    if any("Condition" not in s and applies(s) is Tri.YES for s in denies):
        return None

    identity_allows = [
        s
        for statements in world.identity
        for s in statements
        if s["Effect"] == "Allow" and applies(s) is not Tri.NO
    ]
    if not identity_allows:
        return None
    best = max((certainty(s) for s in identity_allows), key=RANK.__getitem__)
    capped = bool(denies)
    if world.boundary is not None:
        opening = [s for s in world.boundary if s["Effect"] == "Allow" and s in hits]
        if not opening:
            return None
        # The boundary is one more set of statements that must allow: it caps the
        # answer unless one of its Allow statements applies for certain
        if not any(certainty(s) is DEFINITE for s in opening):
            capped = True
    # A cap takes a definite answer to conditional and leaves an unknown one alone
    return CONDITIONAL if capped and best is DEFINITE else best


class TestAgainstNaiveEvaluation:
    @PROPERTY
    @given(WORLDS)
    def test_decisions_equal_the_naive_evaluation(self, world: World) -> None:
        got = verdicts(world.policies())
        for action, resource in REQUESTS:
            assert got[(action, resource)] is naive_verdict(world, action, resource), (
                action,
                resource,
            )


# A world that always has a boundary, and one that never has
BOUNDED_WORLDS = st.builds(
    World, identity=st.lists(STATEMENT_LISTS, min_size=1, max_size=2), boundary=STATEMENT_LISTS
)
FREE_WORLDS = st.builds(
    World, identity=st.lists(STATEMENT_LISTS, min_size=1, max_size=2), boundary=st.none()
)
SESSION_ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/agent/session"
PRINCIPALS: list[Any] = [
    "*",
    {"AWS": ROLE.arn.text},
    {"AWS": ACCOUNT},
    {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
    {"AWS": SESSION_ARN},
    {"AWS": f"arn:aws:iam::{ACCOUNT}:role/other"},
    {"AWS": "999999999999"},
    {"Service": "lambda.amazonaws.com"},
]


@st.composite
def resource_statements(draw: st.DrawFn) -> dict[str, Any]:
    """A statement of a resource policy: one of ``statements`` with someone it names."""
    body = dict(draw(statements()))
    if draw(st.integers(0, 5)) == 0:
        body["NotPrincipal"] = draw(st.sampled_from(PRINCIPALS[1:]))
    else:
        body["Principal"] = draw(st.sampled_from(PRINCIPALS))
    return body


RESOURCE_POLICIES = st.lists(resource_statements(), min_size=1, max_size=3)


def attached_verdicts(policies: PolicySet, attached: Policy) -> dict[tuple[str, str], Any]:
    return {
        (action, resource): decide(policies, action, resource, resource_policy=attached)
        for action, resource in REQUESTS
    }


def granted_by_resource_policy(decision: Any) -> set[Any]:
    return {
        grant.statement for grant in decision.grants if grant.statement.slot.value == "resource"
    }


class TestPermissionsBoundary:
    """A boundary is one more set of statements that must allow, and nothing else."""

    @PROPERTY
    @given(BOUNDED_WORLDS)
    def test_decisions_under_a_boundary_equal_the_naive_evaluation(self, world: World) -> None:
        got = verdicts(world.policies())
        for action, resource in REQUESTS:
            assert got[(action, resource)] is naive_verdict(world, action, resource), (
                action,
                resource,
            )

    @PROPERTY
    @given(FREE_WORLDS, STATEMENT_LISTS)
    def test_adding_a_boundary_never_widens(self, world: World, boundary: Statements) -> None:
        before, after = world.policies(), World(world.identity, boundary).policies()
        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            assert RANK[now[request]] <= RANK[was[request]], request
        had, has = grants_by_statement(before), grants_by_statement(after)
        for key, certainty in has.items():
            assert key in had, key
            assert RANK[certainty] <= RANK[had[key]], key

    @PROPERTY
    @given(BOUNDED_WORLDS, st.integers(0, 4))
    def test_a_boundary_that_allows_everything_changes_nothing(
        self, world: World, place: int
    ) -> None:
        # Whatever else it allows, and wherever the statement stands among the others
        assert world.boundary is not None
        others = [s for s in world.boundary if s["Effect"] == "Allow"]
        boundary = [*others[:place], allow("*"), *others[place:]]
        bare, opened = World(world.identity, None).policies(), World(world.identity, boundary)
        # Each grant names a statement of the boundary that lets it through (the first
        # that does, which may be one before the added one), and nothing else changes
        for action, resource in REQUESTS:
            bounded = decide(opened.policies(), action, resource)
            assert all(
                grant.boundary is not None and grant.boundary.policy == "boundary"
                for grant in bounded.grants
            )
            assert unbounded(bounded) == decide(bare, action, resource)
        for action in ACTIONS:
            listed = grants(opened.policies(), action)
            assert all(
                grant.boundary is not None and grant.boundary.policy == "boundary"
                for grant in listed
            )
            assert tuple(map(without_boundary, listed)) == grants(bare, action)

    @PROPERTY
    @given(BOUNDED_WORLDS)
    def test_a_deny_of_a_boundary_that_allows_everything_is_a_deny_like_any_other(
        self, world: World
    ) -> None:
        # The same Deny statements in an identity policy of their own give every answer
        assert world.boundary is not None
        denies = [s for s in world.boundary if s["Effect"] == "Deny"]
        inside = World(world.identity, [allow("*"), *denies]).policies()
        beside = World([*world.identity, denies], None).policies()
        assert verdicts(inside) == verdicts(beside)
        certain, also = grants_by_statement(inside), grants_by_statement(beside)
        assert certain == also

    @PROPERTY
    @given(BOUNDED_WORLDS, statements(effect="Deny"))
    def test_a_deny_added_to_the_boundary_never_widens(
        self, world: World, extra: dict[str, Any]
    ) -> None:
        before, after = world.policies(), world.with_statement(-1, extra).policies()
        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            assert RANK[now[request]] <= RANK[was[request]], request
        had, has = grants_by_statement(before), grants_by_statement(after)
        for key, certainty in has.items():
            assert key in had, key
            assert RANK[certainty] <= RANK[had[key]], key

    @PROPERTY
    @given(BOUNDED_WORLDS, st.data())
    def test_an_unknown_value_in_the_boundary_never_removes_may_and_never_adds_must(
        self, world: World, data: st.DataObject
    ) -> None:
        assert world.boundary is not None
        slots = [slot for slot in value_slots(world) if any(slot[0] is s for s in world.boundary)]
        if not slots:
            return
        before, had = verdicts(world.policies()), scopes_by_statement(world.policies())

        blurred = copy.deepcopy(world)
        assert blurred.boundary is not None
        kept = [
            slot for slot in value_slots(blurred) if any(slot[0] is s for s in blurred.boundary)
        ]
        statement, key, index = kept[data.draw(st.integers(0, len(slots) - 1))]
        statement[key][index] = PolicyValue.of(
            Unresolved(colons=data.draw(st.sampled_from([None, 0, 5])))
        )
        after, has = verdicts(blurred.policies()), scopes_by_statement(blurred.policies())

        for request in REQUESTS:
            if before[request] is not None:
                assert after[request] is not None, request
            if after[request] is DEFINITE:
                assert before[request] is DEFINITE, request
        # The same over whole scopes: no grant goes, and none becomes certain
        for key, grant in had.items():
            assert key in has, key
        for key, grant in has.items():
            if grant.certainty is DEFINITE:
                assert key in had and had[key].certainty is DEFINITE, key

    @PROPERTY
    @given(FREE_WORLDS, STATEMENT_LISTS, RESOURCE_POLICIES)
    def test_beside_a_resource_policy_a_boundary_never_widens_and_takes_no_grant_of_it(
        self, world: World, boundary: Statements, attached_statements: Statements
    ) -> None:
        attached = policy(*attached_statements, source="attached")
        before = attached_verdicts(world.policies(), attached)
        bounded = World(world.identity, boundary)
        after = attached_verdicts(bounded.policies(), attached)
        denying = any(s["Effect"] == "Deny" for s in boundary)
        for request in REQUESTS:
            was, now = before[request], after[request]
            assert RANK[now.certainty] <= RANK[was.certainty], request
            if now.certainty is not None and not denying:
                # What the resource policy grants is capped at most, never removed
                assert granted_by_resource_policy(now) == granted_by_resource_policy(was), request
        # And one that allows everything changes nothing
        opened = World(world.identity, [allow("*")]).policies()
        opened_verdicts = attached_verdicts(opened, attached)
        assert {request: unbounded(found) for request, found in opened_verdicts.items()} == before

    @PROPERTY
    @given(FREE_WORLDS, STATEMENT_LISTS, RESOURCE_POLICIES)
    def test_what_a_resource_policy_grants_stays_in_may_under_a_boundary_without_a_deny(
        self, world: World, boundary: Statements, attached_statements: Statements
    ) -> None:
        attached = policy(*attached_statements, source="attached")
        allowing = [s for s in boundary if s["Effect"] == "Allow"]
        before = attached_verdicts(world.policies(), attached)
        after = attached_verdicts(World(world.identity, allowing).policies(), attached)
        for request in REQUESTS:
            if granted_by_resource_policy(before[request]):
                assert after[request].may, request
                assert granted_by_resource_policy(after[request]) == granted_by_resource_policy(
                    before[request]
                ), request


class TestTheAccountOfTheResource:
    @PROPERTY
    @given(WORLDS)
    def test_another_account_takes_definite_away_and_nothing_else(self, world: World) -> None:
        policies = world.policies()
        for action, resource in REQUESTS:
            plain = decide(policies, action, resource)
            own = decide(policies, action, resource, resource_account=ACCOUNT)
            other = decide(policies, action, resource, resource_account="111122223333")
            unsure = decide(policies, action, resource, resource_account=PolicyValue.unresolved())
            # The role's own account: the answer that is given without the account
            assert own.same_account is Tri.YES
            assert (own.certainty, own.grants) == (plain.certainty, plain.grants)
            # Another account, or one that is not known: conditional at most, and
            # everything that was in MAY is still there
            for told, same in ((other, Tri.NO), (unsure, Tri.MAYBE)):
                assert told.same_account is same
                assert told.may is plain.may, (action, resource)
                capped = CONDITIONAL if plain.certainty is DEFINITE else plain.certainty
                assert told.certainty is capped, (action, resource)
                assert all(grant.certainty is not DEFINITE for grant in told.grants)
                assert told.denied_by == plain.denied_by


# An ARN in six fields, and what a policy and a request may write in each of them
FIELDS = ["arn", "aws", "sqs", "us-east-1", "123456789012", "queue/orders"]
FIELD_REFS = [Unresolved(f"F{index}", colons=0, literal=True) for index in range(len(FIELDS))]
WHOLE_ARN = Unresolved("Queue.Arn", colons=5, literal=True, node=True)
SEND = "sqs:SendMessage"


@st.composite
def spellings(draw: st.DrawFn) -> tuple[PolicyValue, PolicyValue, list[str]]:
    """A pattern and an ARN that spell one queue differently, and how each field is written.

    A field of the ARN is its text or a reference to it. A field of the
    pattern is the text, a star, the text with a star for its end, another
    text, or, where the ARN has the text, a reference of its own.
    """
    if draw(st.integers(0, 9)) == 0:
        whole = draw(st.sampled_from([":".join(FIELDS), ":".join(FIELDS[:5]) + ":queue/*"]))
        return PolicyValue.known(whole), PolicyValue.of(WHOLE_ARN), ["whole"]
    shapes: list[str | Unresolved] = []
    texts: list[str | Unresolved] = []
    how: list[str] = []
    for index, field in enumerate(FIELDS):
        by_reference = draw(st.booleans())
        written = draw(
            st.sampled_from(["text", "text", "text", "star", "partial", "other", "reference"])
        )
        if written == "reference" and by_reference:
            written = "text"
        shape: str | Unresolved = {
            "text": field,
            "star": "*",
            "partial": field[:2] + "*",
            "other": field + "x",
            "reference": FIELD_REFS[index],
        }[written]
        how.append(f"{written}/{'reference' if by_reference else 'text'}")
        for parts, part in ((shapes, shape), (texts, FIELD_REFS[index] if by_reference else field)):
            if parts:
                parts.append(":")
            parts.append(part)
    return PolicyValue.of(*shapes), PolicyValue.of(*texts), how


def as_facts(assumptions: tuple[Assumption, ...]) -> Premises:
    """The assumptions taken as facts: the world in which every one of them is true."""
    return Premises(bindings=tuple(Binding(entry.ref, entry.text) for entry in assumptions))


class TestProposedAssumptions:
    @PROPERTY
    @given(spellings())
    def test_what_is_proposed_is_sufficient_and_nothing_of_it_can_be_left_out(
        self, drawn: tuple[PolicyValue, PolicyValue, list[str]]
    ) -> None:
        pattern, resource, how = drawn
        proposed = propose_assumptions(pattern, resource)
        as_it_is = match_arn(pattern, resource)
        # Nothing to propose exactly when the pattern matches as it is, and no
        # proposal at all when it cannot match
        assert (proposed == ()) is (as_it_is is Tri.YES), how
        if as_it_is is Tri.NO:
            assert proposed is None, how
        if not proposed:
            return
        # Each one names a reference of the pattern or the ARN, and none names two
        refs = [entry.ref for entry in proposed]
        named = {
            part.ref
            for value in (pattern, resource)
            for part in value.segments
            if isinstance(part, Unresolved)
        }
        assert len(set(refs)) == len(refs) and set(refs) <= named, how
        # Sufficient: were they all true, the pattern would match for certain
        world = as_facts(proposed)
        subject = PolicySet(identity=(policy(allow(SEND, pattern)),), caller=ROLE)
        assert decide(subject, SEND, resource, premises=world).certainty is DEFINITE, how
        # Minimal: without any one of them it would not
        for left_out in proposed:
            fewer = as_facts(tuple(entry for entry in proposed if entry != left_out))
            assert decide(subject, SEND, resource, premises=fewer).certainty is UNKNOWN, how
        # It only proposes: the answer under them is conditional and names them all
        supposed = decide(subject, SEND, resource, premises=Premises(assumptions=proposed))
        assert supposed.certainty is CONDITIONAL, how
        assert supposed.assumptions == proposed, how
        assert decide(subject, SEND, resource).certainty is UNKNOWN, how

    @PROPERTY
    @given(st.lists(st.booleans(), min_size=len(FIELDS), max_size=len(FIELDS)), st.booleans())
    def test_text_against_references_proposes_every_field_that_is_a_reference(
        self, by_reference: list[bool], in_pattern: bool
    ) -> None:
        # One side spells the ARN out, the other writes some fields by reference:
        # each of those references has to be the text of its field, and no other
        parts: list[str | Unresolved] = []
        for index, field in enumerate(FIELDS):
            parts += [":"] if parts else []
            parts.append(FIELD_REFS[index] if by_reference[index] else field)
        mixed, spelled = PolicyValue.of(*parts), ":".join(FIELDS)
        pattern, resource = (mixed, spelled) if in_pattern else (spelled, mixed)
        expected = tuple(
            Assumption(FIELD_REFS[index].ref, field)
            for index, field in enumerate(FIELDS)
            if by_reference[index]
        )
        assert propose_assumptions(pattern, resource) == expected
        # What the premises already settle is not proposed again
        for index, entry in enumerate(expected):
            rest = expected[:index] + expected[index + 1 :]
            assert propose_assumptions(pattern, resource, premises=as_facts((entry,))) == rest
            supposing = Premises(assumptions=(entry,))
            assert propose_assumptions(pattern, resource, premises=supposing) == rest


SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(),
    st.text(max_size=12),
    st.dates(),
    st.sampled_from(
        [
            "Allow",
            "Deny",
            "*",
            "2012-10-17",
            "s3:GetObject",
            "arn:aws:s3:::b/${aws:username}/*",
            "${",
            10**400,
            PolicyValue.unresolved("ref"),
            PolicyValue.known("Allow"),
        ]
    ),
)
KEYS = st.one_of(
    st.sampled_from(
        [
            "Version",
            "Id",
            "Statement",
            "Sid",
            "Effect",
            "Principal",
            "NotPrincipal",
            "Action",
            "NotAction",
            "Resource",
            "NotResource",
            "Condition",
            "AWS",
            "Service",
            "StringEquals",
            "aws:SourceArn",
        ]
    ),
    st.text(max_size=4),
)
JSON_LIKE = st.recursive(
    SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=4), st.dictionaries(KEYS, children, max_size=5)
    ),
    max_leaves=25,
)


@st.composite
def nearly_valid(draw: st.DrawFn) -> Any:
    """A valid document with one part swapped for arbitrary data."""
    body = document(*draw(st.lists(statements(), min_size=1, max_size=3)))
    for statement in body["Statement"]:
        if draw(st.booleans()):
            statement["Principal"] = draw(
                st.sampled_from(["*", {"AWS": "*"}, {"Service": "x.amazonaws.com"}])
            )
    junk = draw(JSON_LIKE)
    target = draw(st.sampled_from([body, *body["Statement"]]))
    target[draw(KEYS)] = junk
    return body


def assert_can_be_evaluated(parsed: Any) -> None:
    """Run every evaluator entry point over a policy in every slot."""
    request = ("s3:GetObject", "arn:aws:s3:::a/x")
    decide(PolicySet(identity=(parsed,), caller=ROLE), *request)
    decide(PolicySet(identity=(policy(allow("*")),), boundary=parsed), *request)
    decide(PolicySet(caller=ROLE), *request, resource_policy=parsed)
    grants(PolicySet(identity=(parsed,), boundary=parsed), "s3:GetObject")
    for caller in (ServiceCaller("x.amazonaws.com"), AnonymousCaller(), ROLE):
        trust(parsed, caller).source_arn  # noqa: B018


class TestArbitraryInput:
    @PROPERTY
    @given(st.one_of(JSON_LIKE, nearly_valid()))
    def test_parse_raises_only_its_own_error(self, raw: Any) -> None:
        try:
            parsed = parse_policy(raw)
        except PolicyParseError:
            return
        assert isinstance(parsed, Policy)
        assert_can_be_evaluated(parsed)

    @PROPERTY
    @given(st.one_of(JSON_LIKE, nearly_valid()))
    def test_parse_of_json_text_raises_only_its_own_error(self, raw: Any) -> None:
        text = json.dumps(raw, default=str)
        try:
            parsed = parse_policy(text)
        except PolicyParseError:
            return
        assert isinstance(parsed, Policy)
        assert_can_be_evaluated(parsed)

    @PROPERTY
    @given(st.text(max_size=200))
    def test_parse_of_arbitrary_text_raises_only_its_own_error(self, text: str) -> None:
        try:
            assert isinstance(parse_policy(text), Policy)
        except PolicyParseError:
            pass

    @PROPERTY
    @given(st.one_of(JSON_LIKE, nearly_valid()))
    def test_load_never_raises_and_the_result_can_be_evaluated(self, raw: Any) -> None:
        assert_can_be_evaluated(load_policy(raw))

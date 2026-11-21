"""Property tests for the IAM evaluator and parser.

The policies are drawn from a small universe of actions, resources and
patterns, so that statements collide often and every request in the universe
can be checked for every example.
"""

from __future__ import annotations

import copy
import json
from typing import Any, NamedTuple

from hypothesis import given
from hypothesis import strategies as st

from tests.test_iam.builders import (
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
    # Matches the role ARN only if its star takes a colon, which is settled for a
    # Resource element and left open for a NotResource element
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
    ``NotResource`` patterns match the resource under one reading of the colon
    rule and not under the other.
    """

    def applies(statement: dict[str, Any]) -> Tri:
        if "Action" in statement:
            action_hit = any(reference_action_match(p, action) for p in statement["Action"])
        else:
            action_hit = not any(reference_action_match(p, action) for p in statement["NotAction"])
        if not action_hit:
            return Tri.NO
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
        if not any(s["Effect"] == "Allow" and s in hits for s in world.boundary):
            return None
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


def exercise(parsed: Any) -> None:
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
        exercise(parsed)

    @PROPERTY
    @given(st.one_of(JSON_LIKE, nearly_valid()))
    def test_parse_of_json_text_raises_only_its_own_error(self, raw: Any) -> None:
        text = json.dumps(raw, default=str)
        try:
            parsed = parse_policy(text)
        except PolicyParseError:
            return
        assert isinstance(parsed, Policy)
        exercise(parsed)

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
        exercise(load_policy(raw))

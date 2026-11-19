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
    allow,
    document,
    reference_action_match,
    reference_match,
)
from threatcode.iam import (
    AnonymousCaller,
    Certainty,
    Grant,
    Policy,
    PolicyParseError,
    PolicySet,
    PolicyValue,
    ServiceCaller,
    Tri,
    decide,
    grants,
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
                parse_policy(document(*statements), source=f"identity-{index}")
                for index, statements in enumerate(self.identity)
            ),
            boundary=(
                None
                if self.boundary is None
                else parse_policy(document(*self.boundary), source="boundary")
            ),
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
    matched = max(match_arn(pattern, resource) for pattern in grant.resources or ())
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
        slots = [
            (statement, key, index)
            for statement_list in [*world.identity, *([world.boundary] if world.boundary else [])]
            for statement in statement_list
            for key in ("Action", "NotAction", "Resource", "NotResource")
            for index in range(len(statement.get(key, [])))
        ]
        if not slots:
            return
        before = verdicts(world.policies())

        blurred = copy.deepcopy(world)
        blurred_slots = [
            (statement, key, index)
            for statement_list in [*blurred.identity, *([blurred.boundary] or [])]
            if statement_list is not None
            for statement in statement_list
            for key in ("Action", "NotAction", "Resource", "NotResource")
            for index in range(len(statement.get(key, [])))
        ]
        statement, key, index = blurred_slots[data.draw(st.integers(0, len(slots) - 1))]
        statement[key][index] = PolicyValue.unresolved()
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


def naive_verdict(world: World, action: str, resource: str) -> Certainty | None:
    """IAM evaluation for fully known policies, written out the long way."""

    def applies(statement: dict[str, Any]) -> bool:
        if "Action" in statement:
            action_hit = any(reference_action_match(p, action) for p in statement["Action"])
        else:
            action_hit = not any(reference_action_match(p, action) for p in statement["NotAction"])
        if "Resource" in statement:
            resource_hit = any(reference_match(p, resource) for p in statement["Resource"])
        else:
            resource_hit = not any(reference_match(p, resource) for p in statement["NotResource"])
        return action_hit and resource_hit

    everything = [s for statement_list in world.identity for s in statement_list]
    everything += world.boundary or []
    hits = [s for s in everything if applies(s)]
    if any(s["Effect"] == "Deny" and "Condition" not in s for s in hits):
        return None

    identity_allows = [
        s
        for statements in world.identity
        for s in statements
        if s["Effect"] == "Allow" and applies(s)
    ]
    if not identity_allows:
        return None
    best = DEFINITE if any("Condition" not in s for s in identity_allows) else CONDITIONAL
    if world.boundary is not None:
        if not any(s["Effect"] == "Allow" and applies(s) for s in world.boundary):
            return None
        best = CONDITIONAL
    if any(s["Effect"] == "Deny" for s in hits):
        best = CONDITIONAL
    return best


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
    decide(PolicySet(identity=(parse_policy(allow("*")),), boundary=parsed), *request)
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

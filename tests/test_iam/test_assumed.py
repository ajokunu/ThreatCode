"""A statement that holds only under an assumption: ``Statement.assumed``.

Whoever builds a policy for the evaluator may know that a statement is in the policy,
or says what it says, only if something the input does not settle is true. The flag
says so, and the evaluator then proves nothing with the statement: an Allow of it is
conditional at most, and a Deny of it may apply and takes nothing away.
"""

from __future__ import annotations

import copy
from dataclasses import replace
from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from tests.test_iam.builders import (
    CONDITIONAL,
    DEFINITE,
    PROPERTY,
    ROLE,
    ROLE_ARN,
    UNKNOWN,
    allow,
    deny,
    document,
    policy,
)
from tests.test_iam.test_properties import (
    ACTIONS,
    REQUESTS,
    WORLDS,
    World,
    grants_by_statement,
    verdicts,
)
from threatcode.iam import (
    Assumption,
    Binding,
    Policy,
    PolicyDocument,
    PolicySet,
    PolicySlot,
    PolicyValue,
    Premises,
    ServiceCaller,
    Statement,
    StatementRef,
    Unresolved,
    decide,
    grants,
    parse_policy,
    pass_role,
    trust,
)

GET = "s3:GetObject"
OBJECT = "arn:aws:s3:::bucket/key"
SERVICE = "bedrock-agentcore.amazonaws.com"
SECURE = {"Bool": {"aws:SecureTransport": "true"}}
TARGET_ROLE = "arn:aws:iam::123456789012:role/target"


def assumed(found: Policy, *indexes: int) -> Policy:
    """``found`` with the statements at ``indexes`` marked, or all of them without any."""
    wanted = set(indexes) if indexes else set(range(len(found.statements)))
    statements = tuple(
        replace(statement, assumed=True) if index in wanted else statement
        for index, statement in enumerate(found.statements)
    )
    return replace(found, statements=statements)


def role_of(*documents: PolicyDocument, boundary: PolicyDocument | None = None) -> PolicySet:
    return PolicySet(identity=documents, boundary=boundary, caller=ROLE)


def trusting(*statements: dict[str, Any]) -> Policy:
    return parse_policy(document(*statements), source="trust")


SERVICE_TRUST = {"Effect": "Allow", "Principal": {"Service": SERVICE}, "Action": "sts:AssumeRole"}


class TestTheFlag:
    def test_the_parser_never_sets_it(self) -> None:
        (only,) = policy(allow(GET)).statements

        assert only.assumed is False
        assert only.unconditional

    def test_a_statement_that_is_assumed_is_not_unconditional(self) -> None:
        (only,) = assumed(policy(allow(GET))).statements

        assert only.assumed
        assert not only.unconditional

    def test_it_is_not_a_condition_of_the_statement(self) -> None:
        (plain,) = policy(allow(GET)).statements
        (marked,) = assumed(policy(allow(GET))).statements

        assert marked.conditions == plain.conditions == ()
        assert not marked.condition_unresolved
        assert replace(marked, assumed=False) == plain
        assert marked != plain

    def test_a_statement_built_by_hand_takes_it_by_name(self) -> None:
        (plain,) = policy(allow(GET)).statements

        built = Statement(plain.effect, plain.actions, resources=plain.resources, assumed=True)

        assert built == replace(plain, assumed=True)


class TestAllow:
    def test_an_allow_that_is_assumed_is_conditional(self) -> None:
        plain = policy(allow(GET))

        assert decide(role_of(plain), GET, OBJECT).certainty is DEFINITE
        assert decide(role_of(assumed(plain)), GET, OBJECT).certainty is CONDITIONAL

    def test_the_grant_says_that_its_statement_is_assumed_and_lists_no_condition(self) -> None:
        (asked,) = decide(role_of(assumed(policy(allow(GET)))), GET, OBJECT).grants
        (scoped,) = grants(role_of(assumed(policy(allow(GET)))), GET)
        (plain,) = grants(role_of(policy(allow(GET))), GET)

        assert asked.assumed and scoped.assumed
        assert asked.conditions == scoped.conditions == ()
        assert not asked.condition_unresolved
        assert scoped.certainty is CONDITIONAL
        assert not plain.assumed

    def test_a_condition_of_the_policy_beside_it_changes_nothing(self) -> None:
        marked = assumed(policy(allow(GET, Condition=SECURE)))

        (grant,) = decide(role_of(marked), GET, OBJECT).grants

        assert grant.certainty is CONDITIONAL
        assert [clause.key for clause in grant.conditions] == ["aws:SecureTransport"]

    def test_what_is_unknown_without_the_mark_stays_unknown(self) -> None:
        unresolved_condition = assumed(
            policy(allow(GET, Condition=PolicyValue.unresolved("Conditions")))
        )
        unresolved_resource = assumed(policy(allow(GET, PolicyValue.unresolved("Bucket"))))

        assert decide(role_of(unresolved_condition), GET, OBJECT).certainty is UNKNOWN
        assert decide(role_of(unresolved_resource), GET, OBJECT).certainty is UNKNOWN

    def test_the_mark_is_about_one_statement(self) -> None:
        mixed = assumed(policy(allow(GET), allow("s3:PutObject")), 1)

        assert decide(role_of(mixed), GET, OBJECT).certainty is DEFINITE
        assert decide(role_of(mixed), "s3:PutObject", OBJECT).certainty is CONDITIONAL

    def test_a_statement_that_is_certain_beside_it_still_answers_definite(self) -> None:
        both = assumed(policy(allow(GET), allow("s3:*")), 1)

        decision = decide(role_of(both), GET, OBJECT)

        assert decision.certainty is DEFINITE
        assert sorted((grant.assumed, grant.certainty.value) for grant in decision.grants) == [
            (False, "definite"),
            (True, "conditional"),
        ]


class TestDeny:
    def test_a_deny_that_is_assumed_may_apply_and_takes_nothing_away(self) -> None:
        plain = policy(allow(GET), deny(GET))
        marked = assumed(plain, 1)

        blocked = decide(role_of(plain), GET, OBJECT)
        capped = decide(role_of(marked), GET, OBJECT)

        assert blocked.certainty is None
        assert blocked.denied_by == (StatementRef(PolicySlot.IDENTITY, "inline", 1),)
        assert capped.certainty is CONDITIONAL
        assert capped.denied_by == ()
        (grant,) = capped.grants
        assert grant.limited_by == (StatementRef(PolicySlot.IDENTITY, "inline", 1),)
        assert not grant.assumed

    def test_the_scope_of_a_grant_is_kept_when_such_a_deny_covers_all_of_it(self) -> None:
        plain = policy(allow(GET), deny(GET))

        assert grants(role_of(plain), GET) == ()
        (grant,) = grants(role_of(assumed(plain, 1)), GET)
        assert grant.certainty is CONDITIONAL
        assert grant.limited_by == (StatementRef(PolicySlot.IDENTITY, "inline", 1),)

    def test_a_deny_of_the_resource_policy_that_is_assumed_does_not_block(self) -> None:
        attached = parse_policy(
            document(deny(GET, OBJECT, Principal={"AWS": ROLE_ARN})), source="bucket"
        )
        identity = role_of(policy(allow(GET)))

        blocked = decide(identity, GET, OBJECT, resource_policy=attached)
        capped = decide(identity, GET, OBJECT, resource_policy=assumed(attached))

        assert blocked.certainty is None
        assert capped.certainty is CONDITIONAL


class TestTrust:
    def test_a_trust_that_is_assumed_is_conditional(self) -> None:
        plain = trusting(SERVICE_TRUST)

        assert trust(plain, ServiceCaller(SERVICE)).certainty is DEFINITE
        decision = trust(assumed(plain), ServiceCaller(SERVICE))
        assert decision.certainty is CONDITIONAL
        (grant,) = decision.grants
        assert grant.assumed and grant.conditions == ()

    def test_the_mark_does_not_pin_the_source_of_a_request(self) -> None:
        decision = trust(assumed(trusting(SERVICE_TRUST)), ServiceCaller(SERVICE))

        assert decision.guarded_by("aws:SourceAccount") is False
        assert decision.source_arn is False

    def test_a_deny_of_the_trust_policy_that_is_assumed_does_not_block(self) -> None:
        plain = trusting(SERVICE_TRUST, {**SERVICE_TRUST, "Effect": "Deny"})

        assert trust(plain, ServiceCaller(SERVICE)).certainty is None
        assert trust(assumed(plain, 1), ServiceCaller(SERVICE)).certainty is CONDITIONAL


class TestPassRole:
    LAUNCH = "bedrock-agentcore:CreateAgentRuntime"

    def ask(self, identity: Policy, trusted: Policy) -> Any:
        return pass_role(
            role_of(identity),
            role_arn=TARGET_ROLE,
            trust_policy=trusted,
            service=SERVICE,
            launch_actions=(self.LAUNCH,),
        )

    def test_one_leg_that_is_assumed_makes_the_whole_answer_conditional(self) -> None:
        identity = policy(allow("iam:PassRole", TARGET_ROLE), allow(self.LAUNCH))
        trusted = trusting(SERVICE_TRUST)

        assert self.ask(identity, trusted).certainty is DEFINITE
        assert self.ask(assumed(identity, 0), trusted).certainty is CONDITIONAL
        assert self.ask(assumed(identity, 1), trusted).certainty is CONDITIONAL
        assert self.ask(identity, assumed(trusted)).certainty is CONDITIONAL


class TestPremises:
    REFERENCE = PolicyValue((Unresolved("Bucket.Arn", colons=5, literal=True, node=True),))

    def test_a_fact_about_a_reference_does_not_make_an_assumed_statement_certain(self) -> None:
        marked = assumed(policy(allow(GET, self.REFERENCE)))
        facts = Premises(bindings=(Binding("Bucket.Arn", OBJECT),))

        assert decide(role_of(marked), GET, OBJECT, premises=facts).certainty is CONDITIONAL

    def test_a_supposition_raises_it_to_conditional_as_any_other(self) -> None:
        marked = assumed(policy(allow(GET, self.REFERENCE)))
        supposed = Premises(assumptions=(Assumption("Bucket.Arn", OBJECT),))

        assert decide(role_of(marked), GET, OBJECT).certainty is UNKNOWN
        decision = decide(role_of(marked), GET, OBJECT, premises=supposed)
        assert decision.certainty is CONDITIONAL
        assert decision.assumptions == supposed.assumptions


# -- Properties -------------------------------------------------------------------------------

# One statement of a world: the position of its policy among the identity policies, or
# -1 for the boundary, and its index in that policy
Place = tuple[int, int]


def every_place(world: World) -> list[Place]:
    found = [
        (position, index)
        for position, statements in enumerate(world.identity)
        for index in range(len(statements))
    ]
    return found + [(-1, index) for index in range(len(world.boundary or ()))]


def marked_at(policies: PolicySet, places: set[Place]) -> PolicySet:
    """The policies with the statements at ``places`` marked as assumed."""

    def marked(position: int, found: PolicyDocument) -> PolicyDocument:
        indexes = [index for at, index in places if at == position]
        if not indexes or not isinstance(found, Policy):
            return found
        return assumed(found, *indexes)

    return PolicySet(
        identity=tuple(marked(position, found) for position, found in enumerate(policies.identity)),
        boundary=None if policies.boundary is None else marked(-1, policies.boundary),
        caller=policies.caller,
    )


def under_a_condition(world: World, places: set[Place]) -> World:
    """The world in which the statements at ``places`` carry a condition of the policy."""
    changed = copy.deepcopy(world)
    for position, index in places:
        statements = changed.boundary if position < 0 else changed.identity[position]
        assert statements is not None
        statements[index].setdefault("Condition", SECURE)
    return changed


def some_places(world: World, data: st.DataObject) -> set[Place]:
    """Some of the statements of a world, none when it holds none."""
    places = every_place(world)
    return set(data.draw(st.lists(st.sampled_from(places)))) if places else set()


class TestAnAssumedStatementProvesNothing:
    @PROPERTY
    @given(WORLDS, st.data())
    def test_no_grant_of_an_assumed_statement_is_definite(
        self, world: World, data: st.DataObject
    ) -> None:
        places = some_places(world, data)
        policies = marked_at(world.policies(), places)

        for action, resource in REQUESTS:
            for grant in decide(policies, action, resource).grants:
                assert grant.assumed is (_place(grant.statement) in places), grant
                assert not (grant.assumed and grant.certainty is DEFINITE), grant
        for action in ACTIONS:
            for grant in grants(policies, action):
                assert not (grant.assumed and grant.certainty is DEFINITE), grant

    @PROPERTY
    @given(WORLDS)
    def test_a_role_whose_every_allow_is_assumed_has_no_definite_answer(self, world: World) -> None:
        allows = {
            (position, index)
            for position, statements in enumerate(world.identity)
            for index, statement in enumerate(statements)
            if statement["Effect"] == "Allow"
        }
        policies = marked_at(world.policies(), allows)

        assert DEFINITE not in verdicts(policies).values()
        assert DEFINITE not in grants_by_statement(policies).values()

    @PROPERTY
    @given(WORLDS, st.data())
    def test_marking_never_adds_must_and_never_removes_may(
        self, world: World, data: st.DataObject
    ) -> None:
        before = world.policies()
        after = marked_at(before, some_places(world, data))

        was, now = verdicts(before), verdicts(after)
        for request in REQUESTS:
            # MUST only shrinks, MAY only grows
            assert not (now[request] is DEFINITE and was[request] is not DEFINITE), request
            assert not (now[request] is None and was[request] is not None), request

    @PROPERTY
    @given(WORLDS, st.data())
    def test_it_answers_as_a_condition_on_the_statement_would(
        self, world: World, data: st.DataObject
    ) -> None:
        """The oracle for the flag: a condition, which the recorded cases cover."""
        places = some_places(world, data)
        marked = marked_at(world.policies(), places)
        conditioned = under_a_condition(world, places).policies()

        assert verdicts(marked) == verdicts(conditioned)
        assert grants_by_statement(marked) == grants_by_statement(conditioned)


def _place(ref: StatementRef) -> Place | None:
    """The place of the statement a grant names; see ``World.policies`` for the labels."""
    if ref.index is None:
        return None
    if ref.slot is PolicySlot.BOUNDARY:
        return (-1, ref.index)
    return (int(ref.policy.rsplit("-", 1)[-1]), ref.index)

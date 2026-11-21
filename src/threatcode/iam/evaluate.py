"""Static evaluation of IAM policies: what a role must and may be allowed to do.

The evaluator answers for one role, from its identity policies, an optional
permissions boundary and, per request, the policy attached to the resource:

- ``decide``: is this action on this ARN allowed, because of which statements
  and which of their resource patterns;
- ``grants``: for this action, which Allow statements apply and what resource
  scope each one covers;
- ``trust``: does a trust policy trust a service, a role or anyone, and does
  it pin the source of the request;
- ``pass_role``: can the role hand another role to a service.

Every answer carries a :class:`Certainty`, and two sets follow from it. MUST is
what is ``definite``; MAY is everything that has any certainty at all. The
contract, in both directions:

- every ``definite`` decision is one AWS allows, whatever the request context;
- everything AWS allows has a certainty, so nothing outside MAY is allowed.

When the evaluator is in doubt it keeps the request in MAY and out of MUST.
The rules that follow from that:

- An Allow with a ``Condition`` block is ``conditional``. Conditions are not
  evaluated, because there is no request context to evaluate them against.
- An Allow that depends on unresolved text is ``unknown``.
- An explicit Deny removes a request from MAY only when it has no condition
  and provably covers the request. A Deny with a condition, or one that may
  cover the request, caps the answer at ``conditional``.
- A permissions boundary that cannot allow the request voids the identity
  grants. Where it can, the answer is capped at ``conditional``.
- A policy that could not be read (``OpaquePolicy``), or that has a statement
  its place does not permit, may allow anything and may deny anything: it adds
  ``unknown`` reach and caps everything else at ``conditional``. One that is
  known to hold no Deny (``allow_only``) adds the same reach and caps nothing.
- Within one account an Allow in either the identity policies or the resource
  policy is enough. That holds for a resource policy that names the caller's
  account and not the caller as well: AWS allows such a request without any
  identity grant (recorded for S3 objects, an S3 bucket and an SQS queue, see
  ``_decide``). The grant is marked ``delegated``.
- KMS keys and role assumption work the other way round: the key policy or
  trust policy must allow the request, by naming the caller, or by naming the
  account and thereby switching the caller's identity policies on. For those
  actions an identity grant is ``conditional`` until the resource policy is
  passed in, and so is a trust that is asked about without its policy. A
  trust policy that names only the account is ``conditional`` at most.
- ``NotPrincipal`` is only what AWS documents it to be: part of a Deny in a
  resource policy. In an Allow it proves nothing, and a trust policy that
  uses it is treated as unreadable; see ``_usable`` for the source.

:class:`Premises` say what a query may take as given about unresolved
references. A binding is a fact: its text is read in place of the reference,
as if the policy had been written with it. An assumption is not: an answer
that holds only when the assumptions are true is ``conditional``, never
``definite`` and never ``unknown``, and names the assumptions it rests on.

``DECLINED`` lists what is not modeled. Each item can only take access away
from a role (or, for KMS grants and ACLs, add access that no policy shows), so
read ``definite`` as "allowed by the policies given".

The work of one call is bounded by its :class:`StepBudget`, by default
``QUERY_STEP_BUDGET`` steps: every comparison of two values costs at least one
step, however early it is settled. A call that needs more, or that meets a
value over the size cap, raises ``MatchLimitError`` from every function here.
A role whose evaluation raises was not evaluated; it must not be reported as
having no reach.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import TypeAlias

from threatcode.iam.match import (
    ArnSet,
    MatchLimitError,
    StepBudget,
    Tri,
    any_of,
    arn_set_covers,
    arn_sets_overlap,
    has_wildcard,
    match_action,
    match_arn,
    negate,
    texts_equal,
)
from threatcode.iam.policy import (
    MAX_PATTERN_LENGTH,
    ConditionClause,
    Effect,
    Known,
    OpaquePolicy,
    PolicyDocument,
    PolicyValue,
    Principal,
    PrincipalKind,
    Segment,
    Statement,
    Unresolved,
)

DECLINED: tuple[str, ...] = (
    "Service control policies and resource control policies: an organization can deny "
    "what the role's own policies allow.",
    "Session policies: a policy passed when the role is assumed can narrow the session.",
    "Service-side session scoping: a service can hand a workload credentials that are "
    "narrower than the role.",
    "Cross-account evaluation: the caller and the resource are taken to be in one account.",
    "Condition evaluation: Condition blocks are classified, not evaluated against a request.",
    "Authorization outside IAM policies: KMS grants, Lake Formation permissions, S3 ACLs "
    "and Block Public Access, VPC endpoint policies.",
)


class Certainty(str, Enum):
    """How sure an Allow is. ``DEFINITE`` is MUST; all three are MAY."""

    DEFINITE = "definite"
    CONDITIONAL = "conditional"
    UNKNOWN = "unknown"


class PolicySlot(str, Enum):
    """The place a policy holds in an evaluation."""

    IDENTITY = "identity"
    RESOURCE = "resource"
    BOUNDARY = "boundary"
    TRUST = "trust"


@dataclass(frozen=True)
class StatementRef:
    """Names one statement, or a whole policy when ``index`` is None."""

    slot: PolicySlot
    policy: str
    index: int | None
    sid: str | None = None


@dataclass(frozen=True)
class RoleCaller:
    """An IAM role making a request.

    ``account`` is taken from ``arn`` when the ARN is literal enough to hold
    it; pass it when the ARN is a reference.
    """

    arn: PolicyValue
    account: PolicyValue | None = None


@dataclass(frozen=True)
class ServiceCaller:
    """An AWS service principal such as ``bedrock-agentcore.amazonaws.com``."""

    service: str


@dataclass(frozen=True)
class AnonymousCaller:
    """Anyone at all; only the wildcard principal matches."""


Caller: TypeAlias = RoleCaller | ServiceCaller | AnonymousCaller


@dataclass(frozen=True)
class PolicySet:
    """The policies attached to one role.

    ``caller`` identifies the role so that resource policies can be matched
    against it; without it only a wildcard principal is a definite match.
    """

    identity: tuple[PolicyDocument, ...] = ()
    boundary: PolicyDocument | None = None
    caller: RoleCaller | None = None


@dataclass(frozen=True)
class Binding:
    """A reference whose text is known: a fact.

    Wherever an unresolved segment carries ``ref``, the evaluator reads
    ``text`` in its place, exactly as if the policy had been written with it:
    in a pattern a ``*`` in the text is a wildcard, in an ARN it is an
    asterisk. Two kinds of text are not written into a pattern, and the
    segment then stays what it was, an unknown: text with ``${``, which is a
    policy variable or not depending on the version of the policy, and text
    with a wildcard character for a segment that is marked ``literal``.
    """

    ref: str
    text: str


@dataclass(frozen=True)
class Assumption:
    """A reference that may be assumed equal to a literal: not a fact.

    For example "the stack is deployed to the region this policy names". An
    answer that needs it is ``conditional`` and lists it.
    """

    ref: str
    text: str


@dataclass(frozen=True)
class Premises:
    """What a query may take as given about unresolved references.

    ``bindings`` are facts. ``assumptions`` are suppositions: they are looked
    at only where the answer would otherwise be ``unknown``, they can raise it
    to ``conditional`` and no further, and they never lower an answer or take
    a request out of MAY.

    A reference has one text, so naming one twice, in either list, is an
    error, as is an empty ``ref``: an anonymous reference equals nothing.
    """

    bindings: tuple[Binding, ...] = ()
    assumptions: tuple[Assumption, ...] = ()

    def __post_init__(self) -> None:
        seen: set[str] = set()
        refs = [entry.ref for entry in self.bindings]
        refs += [entry.ref for entry in self.assumptions]
        for ref in refs:
            if not ref:
                raise ValueError("a binding or an assumption has to name its reference")
            if ref in seen:
                raise ValueError(f"reference {ref!r} is bound or assumed more than once")
            seen.add(ref)


@dataclass(frozen=True)
class Grant:
    """One Allow statement that applies, and how sure that is.

    From ``grants`` the certainty is that of the statement over its whole
    scope: ``definite`` means every ARN the scope matches is definitely
    allowed. From ``decide`` and ``trust`` it is the certainty for the one
    request that was asked about.

    ``statement`` names the statement. ``resources`` are its patterns, or the
    excluded patterns when ``not_resource`` is set; None means the statement
    has no Resource element and applies to the resource its policy is attached
    to. ``matched`` are the patterns among ``resources`` that the request
    matched, each as strongly as the grant's certainty says: the patterns that
    produced the answer. It is empty for a grant from ``grants``, which has no
    request, for an exclusion, and for a statement without Resource. Pass a
    pattern to ``classify_resource`` to learn whether it is scoped to one
    resource.

    ``delegated`` marks a grant made to the caller's account as a whole.
    ``limited_by`` names what capped the certainty: Deny statements, the
    permissions boundary, a policy that could not be read, or a policy that
    was not given (an empty policy label in the resource or trust slot).
    ``assumptions`` are the assumptions without which the grant would be
    ``unknown``; with them it is ``conditional``. They are the ones this grant
    needs, so two grants of one answer may name different ones.
    """

    statement: StatementRef
    certainty: Certainty
    resources: tuple[PolicyValue, ...] | None = None
    not_resource: bool = False
    conditions: tuple[ConditionClause, ...] = ()
    condition_unresolved: bool = False
    delegated: bool = False
    limited_by: tuple[StatementRef, ...] = ()
    matched: tuple[PolicyValue, ...] = ()
    assumptions: tuple[Assumption, ...] = ()

    @property
    def wildcard(self) -> bool:
        """True when the scope is a pattern or an exclusion, not named resources."""
        return self.not_resource or any(has_wildcard(p) for p in self.resources or ())

    @property
    def unresolved(self) -> bool:
        """True when part of the scope is unresolved text."""
        return any(not pattern.is_known for pattern in self.resources or ())

    @property
    def opaque(self) -> bool:
        """True when the grant stands for a policy that could not be read."""
        return self.statement.index is None


@dataclass(frozen=True)
class Decision:
    """The answer to "is this action on this resource allowed".

    ``certainty`` is None when the request is outside MAY. ``grants`` are the
    Allow statements behind the answer and ``decisive`` the ones that give it
    its certainty. ``denied_by`` says what removed a request that would
    otherwise have been allowed: explicit Deny statements, or a permissions
    boundary that cannot allow it. ``assumptions`` are the assumptions the
    answer rests on; they are only ever given with ``conditional``. Where
    several grants hold under different assumptions these are the ones of the
    grant that needs the fewest, and each grant names its own.
    """

    action: str
    resource: PolicyValue
    certainty: Certainty | None
    grants: tuple[Grant, ...] = ()
    denied_by: tuple[StatementRef, ...] = ()
    assumptions: tuple[Assumption, ...] = ()

    @property
    def must(self) -> bool:
        """True when AWS allows the request whatever its context."""
        return self.certainty is Certainty.DEFINITE

    @property
    def may(self) -> bool:
        """True when the request cannot be ruled out."""
        return self.certainty is not None

    @property
    def decisive(self) -> tuple[Grant, ...]:
        """The grants as certain as the decision: what produced the answer.

        Each names its statement in ``statement`` and the resource patterns
        that matched in ``matched``.
        """
        return tuple(grant for grant in self.grants if grant.certainty is self.certainty)


@dataclass(frozen=True)
class TrustDecision:
    """The answer to "does this trust policy trust this caller"."""

    certainty: Certainty | None
    grants: tuple[Grant, ...] = ()
    denied_by: tuple[StatementRef, ...] = ()
    assumptions: tuple[Assumption, ...] = ()

    def guarded_by(self, key: str) -> bool | None:
        """Whether every statement that trusts the caller pins ``key``.

        True when each one has a clause that limits the key to chosen values
        and fails when the key is absent. False when at least one has no such
        clause. None when there is no trust to judge, or when a statement
        without such a clause has conditions that are unresolved.
        """
        if not self.grants:
            return None
        undecided = False
        for grant in self.grants:
            if any(clause.restricts(key) for clause in grant.conditions):
                continue
            if not grant.condition_unresolved:
                return False
            undecided = True
        return None if undecided else True

    @property
    def source_account(self) -> bool | None:
        """Whether the trust pins ``aws:SourceAccount``; see ``guarded_by``."""
        return self.guarded_by("aws:SourceAccount")

    @property
    def source_arn(self) -> bool | None:
        """Whether the trust pins ``aws:SourceArn``; see ``guarded_by``."""
        return self.guarded_by("aws:SourceArn")


@dataclass(frozen=True)
class PassRoleDecision:
    """Whether a role can hand another role to a service.

    All three legs must hold: ``iam:PassRole`` on the target role, one of the
    service's create or update actions, and the target role trusting the
    service. ``certainty`` is that of the weakest leg, or None when a leg
    fails. ``launch_action`` is the create or update action with the strongest
    grant.
    """

    certainty: Certainty | None
    pass_role: Decision
    launch_action: str | None
    launch_grants: tuple[Grant, ...]
    trust: TrustDecision

    @property
    def assumptions(self) -> tuple[Assumption, ...]:
        """The assumptions the three legs rest on, each once.

        The launch leg rests on its strongest grant, and of several on the one
        that needs the fewest assumptions.
        """
        launch = _strongest(grant.certainty for grant in self.launch_grants)
        strongest = [grant.assumptions for grant in self.launch_grants if grant.certainty is launch]
        needed = min(strongest, key=len, default=())
        named = (*self.pass_role.assumptions, *needed, *self.trust.assumptions)
        return tuple(dict.fromkeys(named))


def decide(
    policies: PolicySet,
    action: str,
    resource: PolicyValue | str,
    *,
    resource_policy: PolicyDocument | None = None,
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> Decision:
    """Decide whether the role may perform ``action`` on ``resource``.

    ``action`` is one concrete action name. ``resource`` is the literal ARN; it
    may hold unresolved segments, and a segment that shares its ``ref`` with a
    policy's resource matches it exactly when one of the two is marked
    ``literal`` (see ``Unresolved``). ``resource_policy`` is the policy
    attached to that resource, if any. For ``sts:AssumeRole`` pass the target
    role's trust policy, and for KMS the key policy. ``premises`` say what is
    known and what may be assumed about references; see :class:`Premises`.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    target = PolicyValue.wrap(resource)
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES

    def evaluate(world: _World) -> tuple[_Found, list[StatementRef]]:
        return _decide(world, policies, target, resource_policy)

    found, denied = evaluate(_World(steps, action, facts))
    granted, named = _supposing(found, facts, steps, action, lambda world: evaluate(world)[0])
    certainty = _strongest(grant.certainty for grant in granted)
    blocked = () if granted else tuple(denied)
    return Decision(action, target, certainty, tuple(granted), blocked, named)


def grants(
    policies: PolicySet,
    action: str,
    *,
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> tuple[Grant, ...]:
    """List the identity-policy Allow statements that apply to ``action``.

    Each grant carries the statement's resource scope, its conditions and a
    certainty for the scope as a whole. A grant is dropped when an
    unconditional Deny covers its whole scope or the permissions boundary
    cannot allow any of it, and is capped at ``conditional`` when a Deny or
    the boundary may apply to part of it. Pass each pattern of
    ``Grant.resources`` to ``classify_resource`` to tell a grant scoped to one
    resource from a wildcard grant; ``Grant.wildcard`` is the short form.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES

    def evaluate(world: _World) -> _Found:
        return _grants(world, policies)

    found = evaluate(_World(steps, action, facts))
    granted, _ = _supposing(found, facts, steps, action, evaluate, each=True)
    return tuple(granted)


def trust(
    policy: PolicyDocument | None,
    caller: Caller,
    *,
    action: str = "sts:AssumeRole",
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> TrustDecision:
    """Decide whether a role's trust policy trusts ``caller``.

    Use :class:`ServiceCaller` to ask about a service principal and
    :class:`AnonymousCaller` to ask whether the role is open to anyone.

    For a :class:`RoleCaller` this reads the trust policy alone. A grant with
    ``delegated`` set trusts the caller's account, which lets the caller in
    only if its own identity policies allow the action too, so it is
    ``conditional`` at most. To ask whether one role can assume another, call
    ``decide`` with the action, the target role ARN and the trust policy as
    ``resource_policy``; that applies both sides.

    None for ``policy`` means that the trust policy is not given, not that the
    role has none: every role has one. The answer is then ``conditional``, as
    it is from ``decide`` for an action whose resource policy is not given,
    and the one grant names the missing policy (an empty label in the trust
    slot).

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    if policy is None:
        not_given = Grant(_TRUST_POLICY_NOT_GIVEN, Certainty.CONDITIONAL, condition_unresolved=True)
        return TrustDecision(Certainty.CONDITIONAL, (not_given,))
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES
    document = _usable(policy, PolicySlot.TRUST)

    def evaluate(world: _World) -> tuple[_Found, list[StatementRef]]:
        return _trust(world, document, caller)

    found, denied = evaluate(_World(steps, action, facts))
    granted, named = _supposing(found, facts, steps, action, lambda world: evaluate(world)[0])
    certainty = _strongest(grant.certainty for grant in granted)
    return TrustDecision(certainty, tuple(granted), tuple(denied), named)


def pass_role(
    policies: PolicySet,
    *,
    role_arn: PolicyValue | str,
    trust_policy: PolicyDocument | None,
    service: str,
    launch_actions: Sequence[str],
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> PassRoleDecision:
    """Decide whether the role can pass ``role_arn`` to ``service``.

    ``trust_policy`` is the trust policy of the role being passed and
    ``launch_actions`` are the service's actions that accept a role, such as
    its create and update calls. The launch leg asks whether any of them is
    granted on any scope, since the resource it creates does not exist yet.
    With no trust policy given, the trust leg is ``conditional``; see
    ``trust``.

    Raises:
        ValueError: if a launch action contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    steps = budget if budget is not None else StepBudget()
    passing = decide(policies, "iam:PassRole", role_arn, premises=premises, budget=steps)

    launch_action: str | None = None
    launch_grants: tuple[Grant, ...] = ()
    launch_certainty: Certainty | None = None
    for action in launch_actions:
        found = grants(policies, action, premises=premises, budget=steps)
        best = _strongest(grant.certainty for grant in found)
        if best is not None and (launch_certainty is None or _stronger(best, launch_certainty)):
            launch_action, launch_grants, launch_certainty = action, found, best

    trusted = trust(trust_policy, ServiceCaller(service), premises=premises, budget=steps)
    certainty: Certainty | None = None
    if (
        passing.certainty is not None
        and launch_certainty is not None
        and trusted.certainty is not None
    ):
        certainty = _weakest(passing.certainty, launch_certainty, trusted.certainty)
    return PassRoleDecision(certainty, passing, launch_action, launch_grants, trusted)


_RANK = {Certainty.UNKNOWN: 0, Certainty.CONDITIONAL: 1, Certainty.DEFINITE: 2}
_NO_PREMISES = Premises()
# What building one grant costs, in steps: about as much as that many comparisons
_GRANT_STEPS = 4
_RESOURCE_POLICY_NOT_GIVEN = StatementRef(PolicySlot.RESOURCE, "", None)
_TRUST_POLICY_NOT_GIVEN = StatementRef(PolicySlot.TRUST, "", None)
_NOTHING_KNOWN = PolicyValue.unresolved()
# What a policy that could not be read might hold on the Allow side
_OPAQUE_ALLOW = Statement(
    effect=Effect.ALLOW,
    actions=(_NOTHING_KNOWN,),
    resources=(_NOTHING_KNOWN,),
    principals=(Principal(PrincipalKind.UNRESOLVED, _NOTHING_KNOWN),),
    condition_unresolved=True,
)
# Trust-policy actions; the trust policy must allow each of them
_ASSUME_ACTIONS = frozenset(
    {
        "sts:assumerole",
        "sts:assumerolewithsaml",
        "sts:assumerolewithwebidentity",
        "sts:tagsession",
        "sts:setsourceidentity",
    }
)

_Applies: TypeAlias = Callable[[PolicySlot, Statement], Tri]


class _World:
    """One reading of the references, and what has been worked out under it.

    ``texts`` maps a reference to the text it is taken to have: the bindings,
    and in a supposed world the assumptions too. Statements are read through
    ``statement``, which puts those texts in place. What a statement's Action
    element says about the action of the query, and its Resource patterns
    prepared for comparison, are worked out once however often they are asked
    for. ``used`` collects the references whose text was put in place.

    A world lives for one call. Its memory is keyed by the identity of the
    statement and keeps the statement, so an identity cannot be handed out
    again while the world is alive. What it works out it pays for from
    ``steps``, the budget of the call.
    """

    __slots__ = ("_acts", "_scopes", "_statements", "action", "steps", "texts", "used")

    def __init__(
        self,
        steps: StepBudget,
        action: str,
        facts: Premises,
        assumed: Sequence[Assumption] = (),
    ) -> None:
        self.steps = steps
        self.action = action
        self.texts = {binding.ref: binding.text for binding in facts.bindings}
        self.texts.update((assumption.ref, assumption.text) for assumption in assumed)
        self.used: set[str] = set()
        self._statements: dict[int, tuple[Statement, Statement]] = {}
        self._acts: dict[int, tuple[Statement, Tri]] = {}
        self._scopes: dict[int, tuple[Statement, ArnSet]] = {}

    def value(self, value: PolicyValue, *, pattern: bool) -> PolicyValue:
        """``value`` with the texts of this world in place of its references.

        In a pattern the text is read as pattern text, wildcards included,
        which is what writing it into the policy would mean. Two kinds of text
        are not put in place there, and the segment stays unresolved, which
        is the careful reading in both directions: text with ``${``, which the
        policy language reads as a variable or as itself depending on a
        version that a statement does not carry, and text with a wildcard
        character where the segment is marked ``literal``, because a pattern
        cannot spell one literally.

        Raises:
            MatchLimitError: if the texts make the value larger than the cap.
                It is raised before the value is built, so that a long text
                in many places costs nothing.
        """
        if not self.texts or value.is_known:
            return value
        self.steps.charge(len(value.segments))
        parts: list[Segment] = []
        size = value.size
        changed = False
        for segment in value.segments:
            if isinstance(segment, Unresolved):
                text = self.texts.get(segment.ref)
                if text is not None and not (pattern and _kept_out(text, segment)):
                    size += len(text) - 1
                    if size > MAX_PATTERN_LENGTH:
                        raise MatchLimitError(
                            f"with {segment.ref!r} in place a value is over the cap of "
                            f"{MAX_PATTERN_LENGTH}"
                        )
                    parts.append(Known(text))
                    self.used.add(segment.ref)
                    changed = True
                    continue
            parts.append(segment)
        return PolicyValue(tuple(parts)) if changed else value

    def statement(self, statement: Statement) -> Statement:
        """The statement as this world reads it."""
        if not self.texts:
            return statement
        held = self._statements.get(id(statement))
        if held is not None:
            return held[1]
        resources, principals = statement.resources, statement.principals
        # Reading a value is work, whether or not it holds a reference
        self.steps.charge(len(statement.actions) + len(resources or ()) + len(principals or ()))
        read = replace(
            statement,
            actions=tuple(self.value(value, pattern=True) for value in statement.actions),
            resources=(
                None
                if resources is None
                else tuple(self.value(value, pattern=True) for value in resources)
            ),
            principals=(
                None
                if principals is None
                else tuple(
                    # A principal is no pattern, but "*" alone is everyone: text that a
                    # literal segment cannot be is kept out of it as out of a pattern
                    replace(principal, value=self.value(principal.value, pattern=True))
                    for principal in principals
                )
            ),
        )
        self._statements[id(statement)] = (statement, read)
        return read

    def caller(self, caller: Caller | None) -> Caller | None:
        """The caller as this world reads it, with its account worked out once."""
        if not isinstance(caller, RoleCaller):
            return caller
        arn = self.value(caller.arn, pattern=False)
        if caller.account is not None:
            return RoleCaller(arn, self.value(caller.account, pattern=False))
        self.steps.charge(len(arn.segments))
        return RoleCaller(arn, _account_of(arn))

    def acts(self, statement: Statement) -> Tri:
        """Whether the statement's Action element applies to the action of this query."""
        held = self._acts.get(id(statement))
        if held is not None:
            return held[1]
        read = self.statement(statement)
        matched = any_of(
            match_action(pattern, self.action, budget=self.steps) for pattern in read.actions
        )
        if read.not_action:
            matched = negate(matched)
        self._acts[id(statement)] = (statement, matched)
        return matched

    def scope(self, statement: Statement) -> ArnSet:
        """The statement's Resource patterns, prepared for comparison."""
        held = self._scopes.get(id(statement))
        if held is not None:
            return held[1]
        read = self.statement(statement)
        prepared = ArnSet(read.resources or (), not_resource=read.not_resource, budget=self.steps)
        self._scopes[id(statement)] = (statement, prepared)
        return prepared


def _kept_out(text: str, segment: Unresolved) -> bool:
    """Whether ``text`` cannot be written into a pattern in place of ``segment``."""
    return "${" in text or (segment.literal and ("*" in text or "?" in text))


# What tells the grants of one answer apart, in every world: the slot of the
# policy, the place of that policy among the policies of its slot, and the
# index of the statement (-1 for a policy as a whole). The label of a policy is
# no use for this, since two policies may carry the same one.
_Key: TypeAlias = tuple[PolicySlot, int, int]
_Found: TypeAlias = list[tuple[_Key, Grant]]


def _key(ref: StatementRef, position: int = 0) -> _Key:
    return ref.slot, position, -1 if ref.index is None else ref.index


def _each(found: _Found, change: Callable[[Grant], Grant]) -> _Found:
    return [(key, change(grant)) for key, grant in found]


def _supposing(
    plain: _Found,
    facts: Premises,
    steps: StepBudget,
    action: str,
    evaluate: Callable[[_World], _Found],
    *,
    each: bool = False,
) -> tuple[list[Grant], tuple[Assumption, ...]]:
    """Raise grants from ``unknown`` to ``conditional`` where the assumptions settle them.

    ``plain`` is the answer without assumptions and ``evaluate`` works the same
    question out in another world. The answer is evaluated once more with every
    assumption taken as a fact. A grant that is ``unknown`` in ``plain`` and
    better than that there holds under the assumptions; it becomes
    ``conditional``. Nothing else changes: a grant that the assumptions would
    weaken or remove stays as it is, because they are not facts.

    Each raised grant names the assumptions it needs and no others: they are
    left out one at a time, and one stays out when the grant is still raised
    without it. No set of assumptions is evaluated twice.

    Without ``each`` the answer is the strongest grant, so nothing is looked
    at unless every grant is ``unknown``: an assumption cannot raise the
    answer otherwise. With ``each`` the answer is the list of grants, and
    every ``unknown`` one is looked at.

    Returns the grants, and the assumptions of the raised grant that needs the
    fewest: what an answer that is its strongest grant rests on.
    """
    granted = [grant for _, grant in plain]
    if not facts.assumptions:
        return granted, ()
    unsettled = {key for key, grant in plain if grant.certainty is Certainty.UNKNOWN}
    if not unsettled or (not each and len(unsettled) < len(plain)):
        return granted, ()

    def settled(assumed: tuple[Assumption, ...]) -> tuple[dict[_Key, Grant], set[str]]:
        world = _World(steps, action, facts, assumed)
        raised: dict[_Key, Grant] = {}
        for key, grant in evaluate(world):
            if grant.certainty is not Certainty.UNKNOWN and key in unsettled:
                # A statement can grant by name and by account; the first is the one by name
                raised.setdefault(key, grant)
        return raised, world.used

    everything, used = settled(facts.assumptions)
    # An assumption whose text was put nowhere changes nothing when it is left out
    kept = tuple(assumption for assumption in facts.assumptions if assumption.ref in used)
    if not everything or not kept:
        return granted, ()
    worlds = {kept: everything}

    def needed(key: _Key) -> tuple[Assumption, ...]:
        fewest = kept
        for candidate in kept:
            fewer = tuple(assumption for assumption in fewest if assumption != candidate)
            if not fewer:
                # Without any assumption the grant is unknown: that is what plain says
                continue
            if fewer not in worlds:
                worlds[fewer] = settled(fewer)[0]
            if key in worlds[fewer]:
                fewest = fewer
        return fewest

    rests = {key: needed(key) for key in everything}
    named = min(rests.values(), key=len)
    return [
        replace(worlds[rests[key]][key], certainty=Certainty.CONDITIONAL, assumptions=rests[key])
        if key in rests
        else grant
        for key, grant in plain
    ], named


def _decide(
    world: _World,
    policies: PolicySet,
    target: PolicyValue,
    resource_policy: PolicyDocument | None,
) -> tuple[_Found, list[StatementRef]]:
    """The grants for one request in one world, and what removed them if there are none."""
    action = world.action
    aim = world.value(target, pattern=False)
    caller = world.caller(policies.caller)
    gated = _gated_by_resource_policy(action)
    identity = [_usable(document, PolicySlot.IDENTITY) for document in policies.identity]
    boundary = (
        None if policies.boundary is None else _usable(policies.boundary, PolicySlot.BOUNDARY)
    )
    attached = (
        None
        if resource_policy is None
        else _usable(
            resource_policy, PolicySlot.RESOURCE, as_trust=action.lower() in _ASSUME_ACTIONS
        )
    )

    def base(statement: Statement, collect: bool = False) -> tuple[Tri, tuple[PolicyValue, ...]]:
        acted = world.acts(statement)
        if acted is Tri.NO:
            return Tri.NO, ()
        reached, which = _resource_match(world, statement, aim, collect)
        return min(acted, reached), which

    def applies(slot: PolicySlot, statement: Statement) -> Tri:
        matched = base(statement)[0]
        if matched is Tri.NO or slot is not PolicySlot.RESOURCE:
            return matched
        return min(matched, max(_caller_match(world, statement, caller)))

    blockers, limits = _denials(_slotted(identity, boundary, attached), applies)
    if blockers:
        return [], blockers

    found: _Found = []
    for position, document in enumerate(identity):
        for ref, statement in _allow_statements(PolicySlot.IDENTITY, document):
            matched, which = base(statement, True)
            certainty = _allow_certainty(matched, statement)
            if certainty is not None:
                grant = _grant(world, ref, statement, certainty, matched=which)
                found.append((_key(ref, position), grant))

    denied: list[StatementRef] = []
    if boundary is not None:
        # The boundary caps every grant, a resource-policy grant included: one made
        # to the role ARN is limited by it, one made to the session is not
        limits.insert(0, _whole(PolicySlot.BOUNDARY, boundary))
        if not _boundary_open(boundary, applies):
            if found:
                denied.append(_whole(PolicySlot.BOUNDARY, boundary))
            found = []

    named: _Found = []
    by_account: _Found = []
    delegations: list[Certainty] = []
    if attached is not None:
        for ref, statement in _allow_statements(PolicySlot.RESOURCE, attached):
            matched, which = base(statement, True)
            if matched is Tri.NO:
                continue
            direct, account = _caller_match(world, statement, caller)
            direct_certainty = _allow_certainty(min(matched, direct), statement)
            account_certainty = _allow_certainty(min(matched, account), statement)
            if direct_certainty is not None:
                grant = _grant(world, ref, statement, direct_certainty, matched=which)
                named.append((_key(ref), grant))
            if account_certainty is not None:
                delegations.append(account_certainty)
                if direct_certainty is None or _stronger(account_certainty, direct_certainty):
                    grant = _grant(
                        world, ref, statement, account_certainty, delegated=True, matched=which
                    )
                    by_account.append((_key(ref), grant))

    if not gated:
        # Naming the account of the caller is enough, with no identity grant: the
        # recorded cases resource-policy-s3-role-allow-account-root and
        # -account-id, -s3-user-allow-account-root and -account-id,
        # -sqs-allow-account-root and -s3-bucket-allow-account-root are allowed.
        # The IAM User Guide ("Policy evaluation for requests within a single
        # account", read 2026-11-20): "If either the identity-based policy or the
        # resource-based policy within the same account allows the request and
        # the other doesn't, the request is still allowed."
        found += named + by_account
    elif attached is None:
        found = _each(found, lambda grant: _capped(grant, (_RESOURCE_POLICY_NOT_GIVEN,)))
    else:
        # The identity policies count only as far as the resource policy delegates
        delegation = _strongest(delegations)
        if delegation is None:
            found = named
        else:
            through = delegation
            found = [
                *_each(found, lambda g: replace(g, certainty=_weakest(g.certainty, through))),
                *named,
            ]

    if limits:
        capping = tuple(limits)
        # Every grant is held against every limit
        world.steps.charge(len(found) * len(capping))
        found = _each(found, lambda grant: _capped(grant, capping))
    return found, denied


def _grants(world: _World, policies: PolicySet) -> _Found:
    """The identity grants for the action of ``world``, each over its whole scope."""
    identity = [_usable(document, PolicySlot.IDENTITY) for document in policies.identity]
    boundary = (
        None if policies.boundary is None else _usable(policies.boundary, PolicySlot.BOUNDARY)
    )
    gated = _gated_by_resource_policy(world.action)

    # What may deny, in the order the policies give it: each Deny statement whose
    # Action element can apply, with how surely it does, and each policy that
    # could not be read. Working this out once keeps the cost of a grant to the
    # statements that can touch it, whatever else the policies hold.
    deniers: list[tuple[StatementRef, Statement | None, Tri]] = []
    for slot, document in _slotted(identity, boundary, None):
        if isinstance(document, OpaquePolicy):
            if not document.allow_only:
                deniers.append((_whole(slot, document), None, Tri.MAYBE))
            continue
        for index, statement in enumerate(document.statements):
            if statement.effect is Effect.DENY:
                acted = world.acts(statement)
                if acted is not Tri.NO:
                    ref = StatementRef(slot, document.source, index, statement.sid)
                    deniers.append((ref, statement, acted))
    # The boundary's Allow statements that can apply; None when it cannot be read
    openers: list[Statement] | None = None
    if boundary is not None and not isinstance(boundary, OpaquePolicy):
        openers = [
            statement
            for statement in boundary.statements
            if statement.effect is Effect.ALLOW and world.acts(statement) is not Tri.NO
        ]

    found: _Found = []
    for position, document in enumerate(identity):
        for ref, statement in _allow_statements(PolicySlot.IDENTITY, document):
            certainty = _allow_certainty(world.acts(statement), statement)
            if certainty is None:
                continue
            if openers is not None and not any(
                _scope_relation(world, opener, statement) is not Tri.NO for opener in openers
            ):
                continue
            limits = _scope_limits(world, statement, deniers)
            if limits is None:
                continue
            if boundary is not None:
                limits.insert(0, _whole(PolicySlot.BOUNDARY, boundary))
            if gated:
                limits.append(_RESOURCE_POLICY_NOT_GIVEN)
            world.steps.charge(len(limits))
            grant = _grant(world, ref, statement, certainty)
            found.append((_key(ref, position), _capped(grant, tuple(limits)) if limits else grant))
    return found


def _scope_limits(
    world: _World,
    scope: Statement,
    deniers: Sequence[tuple[StatementRef, Statement | None, Tri]],
) -> list[StatementRef] | None:
    """What may deny part of the scope of ``scope``; None when a Deny covers all of it."""
    limits: list[StatementRef] = []
    for ref, deny, acted in deniers:
        if deny is None:
            limits.append(ref)
            continue
        related = min(acted, _scope_relation(world, deny, scope))
        if related is Tri.NO:
            continue
        if related is Tri.YES and deny.unconditional:
            return None
        limits.append(ref)
    return limits


def _trust(
    world: _World, document: PolicyDocument, caller: Caller
) -> tuple[_Found, list[StatementRef]]:
    """The statements of a trust policy that trust ``caller``, or what denies it."""
    who = world.caller(caller)

    def applies(slot: PolicySlot, statement: Statement) -> Tri:
        acted = world.acts(statement)
        if acted is Tri.NO:
            return Tri.NO
        return min(acted, max(_caller_match(world, statement, who)))

    blockers, limits = _denials([(PolicySlot.TRUST, document)], applies)
    if blockers:
        return [], blockers

    found: _Found = []
    for ref, statement in _allow_statements(PolicySlot.TRUST, document):
        acted = world.acts(statement)
        if acted is Tri.NO:
            continue
        direct, account = _caller_match(world, statement, who)
        named = _allow_certainty(min(acted, direct), statement)
        through = _allow_certainty(min(acted, account), statement)
        # Naming the account only switches the caller's own identity policies on,
        # which this question does not look at, so that is never MUST
        if through is not None:
            through = _weakest(through, Certainty.CONDITIONAL)
        if through is not None and (named is None or _stronger(through, named)):
            grant = _grant(world, ref, statement, through, delegated=True)
        elif named is not None:
            grant = _grant(world, ref, statement, named)
        else:
            continue
        world.steps.charge(len(limits))
        found.append((_key(ref), _capped(grant, tuple(limits)) if limits else grant))
    return found, []


def _weakest(*certainties: Certainty) -> Certainty:
    return min(certainties, key=_RANK.__getitem__)


def _strongest(certainties: Iterable[Certainty]) -> Certainty | None:
    return max(certainties, key=_RANK.__getitem__, default=None)


def _stronger(first: Certainty, second: Certainty) -> bool:
    return _RANK[first] > _RANK[second]


def _require_concrete(action: str) -> None:
    if "*" in action or "?" in action:
        raise ValueError(f"expected one action name, got the pattern {action!r}")


def _gated_by_resource_policy(action: str) -> bool:
    """True for actions that the resource's own policy must allow.

    A KMS key policy and a role trust policy are not alternatives to the
    caller's identity policies; without them an identity Allow has no effect.
    """
    name = action.lower()
    return name.startswith("kms:") or name in _ASSUME_ACTIONS


def _usable(
    document: PolicyDocument, slot: PolicySlot, *, as_trust: bool = False
) -> PolicyDocument:
    """The document, or an opaque one when a statement does not fit ``slot``.

    AWS rejects such a policy, so what it would do is not defined; treating it
    as unreadable keeps both sets sound.

    That includes ``NotPrincipal`` in a trust policy, also when the trust
    policy is passed as the resource policy of a role assumption
    (``as_trust``). The IAM User Guide, "AWS JSON policy elements:
    NotPrincipal" (read 2026-11-20,
    docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html),
    says: "NotPrincipal must be used with "Effect":"Deny". Using it with
    "Effect":"Allow" is not supported." Its key points say: "You cannot use
    the NotPrincipal element in an IAM identity-based policy nor in an IAM
    role trust policy." So nothing documented says what a role with such a
    trust policy does, with either effect, and reading the statement as
    "every caller but these" would report a trust that AWS does not promise.
    ``_caller_match`` covers the Allow form in other resource policies.
    """
    if isinstance(document, OpaquePolicy):
        return document
    takes_principal = slot in (PolicySlot.RESOURCE, PolicySlot.TRUST)
    for index, statement in enumerate(document.statements):
        problem = ""
        if takes_principal and statement.principals is None:
            problem = "has no Principal element"
        elif not takes_principal and statement.principals is not None:
            problem = "has a Principal element"
        elif not takes_principal and statement.resources is None:
            problem = "has no Resource element"
        elif slot is PolicySlot.TRUST and statement.resources is not None:
            problem = "has a Resource element"
        elif (slot is PolicySlot.TRUST or as_trust) and statement.not_principal:
            problem = "uses NotPrincipal"
        if problem:
            place = PolicySlot.TRUST if statement.not_principal and as_trust else slot
            reason = f"statement {index} {problem}, which is not valid in a {place.value} policy"
            return OpaquePolicy(reason=reason, source=document.source)
    return document


def _slotted(
    identity: Sequence[PolicyDocument],
    boundary: PolicyDocument | None,
    attached: PolicyDocument | None,
) -> list[tuple[PolicySlot, PolicyDocument]]:
    documents = [(PolicySlot.IDENTITY, document) for document in identity]
    if boundary is not None:
        documents.append((PolicySlot.BOUNDARY, boundary))
    if attached is not None:
        documents.append((PolicySlot.RESOURCE, attached))
    return documents


def _whole(slot: PolicySlot, document: PolicyDocument) -> StatementRef:
    return StatementRef(slot, document.source, None)


def _allow_statements(
    slot: PolicySlot, document: PolicyDocument
) -> list[tuple[StatementRef, Statement]]:
    if isinstance(document, OpaquePolicy):
        return [(_whole(slot, document), _OPAQUE_ALLOW)]
    return [
        (StatementRef(slot, document.source, index, statement.sid), statement)
        for index, statement in enumerate(document.statements)
        if statement.effect is Effect.ALLOW
    ]


def _denials(
    documents: Iterable[tuple[PolicySlot, PolicyDocument]], applies: _Applies
) -> tuple[list[StatementRef], list[StatementRef]]:
    """Sort what may deny into blockers (certain) and limits (possible).

    A policy that could not be read is a limit, unless it is known to hold no
    Deny statement.
    """
    blockers: list[StatementRef] = []
    limits: list[StatementRef] = []
    for slot, document in documents:
        if isinstance(document, OpaquePolicy):
            if not document.allow_only:
                limits.append(_whole(slot, document))
            continue
        for index, statement in enumerate(document.statements):
            if statement.effect is not Effect.DENY:
                continue
            matched = applies(slot, statement)
            if matched is Tri.NO:
                continue
            ref = StatementRef(slot, document.source, index, statement.sid)
            if matched is Tri.YES and statement.unconditional:
                blockers.append(ref)
            else:
                limits.append(ref)
    return blockers, limits


def _boundary_open(boundary: PolicyDocument, applies: _Applies) -> bool:
    """False only when no Allow statement of the boundary can apply."""
    if isinstance(boundary, OpaquePolicy):
        return True
    return any(
        statement.effect is Effect.ALLOW and applies(PolicySlot.BOUNDARY, statement) is not Tri.NO
        for statement in boundary.statements
    )


def _allow_certainty(matched: Tri, statement: Statement) -> Certainty | None:
    if matched is Tri.NO:
        return None
    if matched is Tri.MAYBE or statement.condition_unresolved:
        return Certainty.UNKNOWN
    return Certainty.CONDITIONAL if statement.conditions else Certainty.DEFINITE


def _grant(
    world: _World,
    ref: StatementRef,
    statement: Statement,
    certainty: Certainty,
    *,
    delegated: bool = False,
    matched: tuple[PolicyValue, ...] = (),
) -> Grant:
    """A grant for ``statement``. Writing one down is work too, and is paid for."""
    world.steps.charge(_GRANT_STEPS)
    return Grant(
        statement=ref,
        certainty=certainty,
        resources=statement.resources,
        not_resource=statement.not_resource,
        conditions=statement.conditions,
        condition_unresolved=statement.condition_unresolved,
        delegated=delegated,
        matched=matched,
    )


def _capped(grant: Grant, limits: tuple[StatementRef, ...]) -> Grant:
    """The grant held to ``conditional`` at most, with what limits it written down."""
    others = tuple(limit for limit in limits if limit != grant.statement)
    return replace(
        grant,
        certainty=_weakest(grant.certainty, Certainty.CONDITIONAL),
        limited_by=grant.limited_by + others,
    )


def _resource_match(
    world: _World, statement: Statement, target: PolicyValue, collect: bool
) -> tuple[Tri, tuple[PolicyValue, ...]]:
    """How the statement's Resource element matches ``target``, and through which patterns.

    With ``collect`` the patterns that match as strongly as the element does
    are returned as the statement writes them. An exclusion and a statement
    without the element name none. Without ``collect`` the first certain match
    ends the search.

    The patterns of a ``NotResource`` element are matched by the colon rule of
    that element, under which a match can be ``MAYBE`` although all the text
    is known; see ``arn_wildcard_crosses_colon``.
    """
    read = world.statement(statement)
    if read.resources is None:
        return Tri.YES, ()
    steps = world.steps
    if read.not_resource or not collect:
        excluding = read.not_resource
        matched = any_of(
            match_arn(pattern, target, not_resource=excluding, budget=steps)
            for pattern in read.resources
        )
        return (negate(matched) if excluding else matched), ()
    best = Tri.NO
    which: list[PolicyValue] = []
    for written, pattern in zip(statement.resources or (), read.resources):
        matched = match_arn(pattern, target, budget=steps)
        if matched > best:
            best, which = matched, [written]
        elif matched is best and best is not Tri.NO:
            which.append(written)
    return best, tuple(which)


def _scope_relation(world: _World, outer: Statement, inner: Statement) -> Tri:
    """How the resource scope of ``outer`` relates to that of ``inner``.

    ``YES``: it provably covers all of it. ``NO``: the two provably share
    nothing. ``MAYBE``: anything else.
    """
    steps = world.steps
    wide, narrow = world.scope(outer), world.scope(inner)
    outer_excludes, inner_excludes = outer.not_resource, inner.not_resource

    if not outer_excludes and not inner_excludes:
        if arn_set_covers(wide, narrow, budget=steps):
            return Tri.YES
        return Tri.MAYBE if arn_sets_overlap(wide, narrow, budget=steps) else Tri.NO
    if not outer_excludes:
        # inner is everything except narrow
        if wide.everything:
            return Tri.YES
        return Tri.NO if arn_set_covers(narrow, wide, budget=steps) else Tri.MAYBE
    if not inner_excludes:
        # outer is everything except wide
        if not arn_sets_overlap(wide, narrow, budget=steps):
            return Tri.YES
        return Tri.NO if arn_set_covers(wide, narrow, budget=steps) else Tri.MAYBE
    # Both are exclusions: outer covers inner when it excludes no more than inner does
    if arn_set_covers(narrow, wide, budget=steps):
        return Tri.YES
    return Tri.NO if wide.everything or narrow.everything else Tri.MAYBE


def _caller_match(world: _World, statement: Statement, caller: Caller | None) -> tuple[Tri, Tri]:
    """How a statement's principals match the caller: by name, and by account.

    For ``NotPrincipal`` in a Deny the statement applies for certain only when
    the caller matches nothing in the list and the list names an ``AWS``
    principal, which is the kind a role is. A partial match stays ``MAYBE``,
    because AWS compares the list with the session, the role and the account
    at once. A list without an ``AWS`` entry stays ``MAYBE`` because the two
    sources disagree on it: the IAM User Guide ("AWS JSON policy elements:
    NotPrincipal", read 2026-11-21) says the element denies "access to all
    principals except the principal specified", an AWS service among them,
    while the policy simulator leaves a role and a user alone when the list
    holds services only (recorded:
    resource-policy-s3-role-deny-not-principal-service and
    resource-policy-s3-user-deny-not-principal-service). With a role or an
    account in the list it denies a caller that is not listed
    (resource-policy-s3-role-deny-not-principal-other-role). The simulator
    denies a listed caller as well (...-deny-not-principal-caller and
    -caller-and-account), which the guide says is spared; ``MAYBE`` holds for
    both.

    The caller of a statement with ``NotPrincipal`` is a role, or not given:
    ``decide`` asks for a role, and ``trust`` treats a trust policy with the
    element as unreadable before it gets here (``_usable``).

    ``NotPrincipal`` in an Allow never applies for certain. AWS documents the
    element for Deny only and calls its use with Allow not supported (see
    ``_usable`` for the source), so nothing says what a service does with such
    a statement. It may still let the caller in, which keeps the request in
    MAY, and that is all that can be said.
    """
    read = world.statement(statement)
    if read.not_principal and read.effect is Effect.ALLOW:
        return Tri.MAYBE, Tri.NO
    direct = account = Tri.NO
    principals = read.principals or ()
    world.steps.charge(len(principals))
    for principal in principals:
        named, delegated = _principal_match(principal, caller, world.steps)
        direct = max(direct, named)
        account = max(account, delegated)
    if read.not_principal:
        spared = max(direct, account) is not Tri.NO
        names_a_role_or_account = any(p.kind is PrincipalKind.AWS for p in principals)
        return (Tri.MAYBE if spared or not names_a_role_or_account else Tri.YES), Tri.NO
    return direct, account


def _principal_match(
    principal: Principal, caller: Caller | None, steps: StepBudget
) -> tuple[Tri, Tri]:
    if principal.is_anyone:
        # Whether the wildcard reaches a service acting on its own is not documented
        return (Tri.MAYBE if isinstance(caller, ServiceCaller) else Tri.YES), Tri.NO
    if principal.kind is PrincipalKind.UNRESOLVED or caller is None:
        return Tri.MAYBE, Tri.MAYBE
    known = principal.value.text
    might_be_wildcard = principal.kind is PrincipalKind.AWS and known is None
    if isinstance(caller, AnonymousCaller):
        return (Tri.MAYBE if might_be_wildcard else Tri.NO), Tri.NO
    if isinstance(caller, ServiceCaller):
        if principal.kind is not PrincipalKind.SERVICE:
            return (Tri.MAYBE if might_be_wildcard else Tri.NO), Tri.NO
        if known is None:
            return Tri.MAYBE, Tri.NO
        return (Tri.YES if known.lower() == caller.service.lower() else Tri.NO), Tri.NO
    if principal.kind in (PrincipalKind.SERVICE, PrincipalKind.FEDERATED):
        return Tri.NO, Tri.NO
    if principal.kind is PrincipalKind.CANONICAL_USER:
        # A canonical user id names an account, but not one we can compare
        return Tri.NO, Tri.MAYBE
    return _aws_principal_match(principal.value, caller, steps)


def _aws_principal_match(
    value: PolicyValue, caller: RoleCaller, steps: StepBudget
) -> tuple[Tri, Tri]:
    """Match an ``AWS`` principal value against a role, by name and by account.

    Principal ARNs are compared as literal text; AWS does not allow a wildcard
    inside one. ``caller`` comes from ``_World.caller``, which has worked its
    account out where the ARN shows it.
    """
    steps.charge(len(value.segments))
    form, account = _principal_form(value)
    own = caller.account
    if form == "user":
        return Tri.NO, Tri.NO
    if form == "role":
        same = texts_equal(value, caller.arn, budget=steps)
        if same is Tri.NO and _differ_only_by_case(value, caller.arn):
            # IAM names are unique whatever their case; how a policy ARN in another
            # case resolves is not documented, so neither rule it in nor out
            same = Tri.MAYBE
        return same, Tri.NO
    if form == "account":
        return Tri.NO, (Tri.MAYBE if own is None else texts_equal(account, own, budget=steps))
    if form == "session":
        # The session name is chosen at run time; only a foreign account rules it out
        if own is not None and texts_equal(account, own, budget=steps) is Tri.NO:
            return Tri.NO, Tri.NO
        return Tri.MAYBE, Tri.NO
    if texts_equal(value, caller.arn, budget=steps) is Tri.YES:
        return Tri.YES, Tri.NO
    if own is not None and texts_equal(value, own, budget=steps) is Tri.YES:
        return Tri.NO, Tri.YES
    return Tri.MAYBE, Tri.MAYBE


def _differ_only_by_case(first: PolicyValue, second: PolicyValue) -> bool:
    one, two = first.text, second.text
    return one is not None and two is not None and one.lower() == two.lower()


def _principal_form(value: PolicyValue) -> tuple[str, PolicyValue]:
    """Classify an ``AWS`` principal value, with its account id where it has one.

    The forms are ``account`` (an account id or root ARN), ``role``, ``user``,
    ``session`` (an STS session ARN) and ``other`` (anything else, including a
    value that is wholly unresolved).
    """
    fields = _colon_fields(value)
    if len(fields) == 1:
        text = fields[0].text
        if text is not None and len(text) == 12 and text.isascii() and text.isdigit():
            return "account", fields[0]
        return "other", value
    if len(fields) < 6 or fields[0].text != "arn":
        return "other", value
    service, account, resource = fields[2].text, fields[4], fields[5]
    first = resource.segments[0] if resource.segments else Known("")
    head = first.text if isinstance(first, Known) else ""
    if service == "iam" and len(fields) == 6 and resource.text == "root":
        return "account", account
    if service == "iam" and head.startswith("role/"):
        return "role", account
    if service == "iam" and head.startswith("user/"):
        return "user", account
    if service == "sts" and head.startswith(("assumed-role/", "federated-user/")):
        return "session", account
    return "other", value


def _account_of(arn: PolicyValue) -> PolicyValue | None:
    fields = _colon_fields(arn)
    if len(fields) >= 6 and fields[0].text == "arn":
        return fields[4]
    return None


def _colon_fields(value: PolicyValue) -> list[PolicyValue]:
    """Split a value at the colons in its known text, into seven fields at most.

    An ARN has six fields; a seventh tells text with more colons from one. The
    last field takes whatever is left, so text that is mostly colons costs no
    more to split than any other.
    """
    limit = 7
    fields: list[list[Segment]] = [[]]
    for segment in value.segments:
        if isinstance(segment, Unresolved):
            fields[-1].append(segment)
            continue
        first, *rest = segment.text.split(":", limit - len(fields))
        fields[-1].append(Known(first))
        fields.extend([Known(piece)] for piece in rest)
    return [PolicyValue(tuple(parts)) for parts in fields]

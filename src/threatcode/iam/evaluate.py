"""Static evaluation of IAM policies: what a role must and may be allowed to do.

The evaluator answers for one role, from its identity policies, an optional
permissions boundary and, per request, the policy attached to the resource:

- ``decide``: is this action on this ARN allowed, and because of which
  statements;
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
  ``unknown`` reach and caps everything else at ``conditional``.
- Within one account an Allow in either the identity policies or the resource
  policy is enough. A resource policy that names only the account, not the
  caller, is capped at ``conditional`` because for some services it only
  delegates to the account's identity policies.
- KMS keys and role assumption work the other way round: the key policy or
  trust policy must allow the request, by naming the caller, or by naming the
  account and thereby switching the caller's identity policies on. For those
  actions an identity grant is ``conditional`` until the resource policy is
  passed in.

``DECLINED`` lists what is not modeled. Each item can only take access away
from a role (or, for KMS grants and ACLs, add access that no policy shows), so
read ``definite`` as "allowed by the policies given".

A match that hits a size or step limit raises ``MatchLimitError`` from every
function here. A role whose evaluation raises was not evaluated; it must not be
reported as having no reach.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import TypeAlias

from threatcode.iam.match import (
    StepBudget,
    Tri,
    any_of,
    arn_covers,
    arns_overlap,
    has_wildcard,
    match_action,
    match_arn,
    negate,
    texts_equal,
)
from threatcode.iam.policy import (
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
class Grant:
    """One Allow statement that applies, and how sure that is.

    From ``grants`` the certainty is that of the statement over its whole
    scope: ``definite`` means every ARN the scope matches is definitely
    allowed. From ``decide`` and ``trust`` it is the certainty for the one
    request that was asked about.

    ``resources`` are the statement's patterns, or the excluded patterns when
    ``not_resource`` is set; None means the statement has no Resource element
    and applies to the resource its policy is attached to. ``delegated`` marks
    a grant made to the caller's account as a whole. ``limited_by`` names what
    capped the certainty: Deny statements, the permissions boundary, a policy
    that could not be read, or a resource policy that was not given (an empty
    policy label in the resource slot).
    """

    statement: StatementRef
    certainty: Certainty
    resources: tuple[PolicyValue, ...] | None = None
    not_resource: bool = False
    conditions: tuple[ConditionClause, ...] = ()
    condition_unresolved: bool = False
    delegated: bool = False
    limited_by: tuple[StatementRef, ...] = ()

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
    Allow statements behind the answer. ``denied_by`` says what removed a
    request that would otherwise have been allowed: explicit Deny statements,
    or a permissions boundary that cannot allow it.
    """

    action: str
    resource: PolicyValue
    certainty: Certainty | None
    grants: tuple[Grant, ...] = ()
    denied_by: tuple[StatementRef, ...] = ()

    @property
    def must(self) -> bool:
        """True when AWS allows the request whatever its context."""
        return self.certainty is Certainty.DEFINITE

    @property
    def may(self) -> bool:
        """True when the request cannot be ruled out."""
        return self.certainty is not None


@dataclass(frozen=True)
class TrustDecision:
    """The answer to "does this trust policy trust this caller"."""

    certainty: Certainty | None
    grants: tuple[Grant, ...] = ()
    denied_by: tuple[StatementRef, ...] = ()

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


def decide(
    policies: PolicySet,
    action: str,
    resource: PolicyValue | str,
    *,
    resource_policy: PolicyDocument | None = None,
    budget: StepBudget | None = None,
) -> Decision:
    """Decide whether the role may perform ``action`` on ``resource``.

    ``action`` is one concrete action name. ``resource`` is the literal ARN; it
    may hold unresolved segments, and a segment that shares its ``ref`` with a
    policy's resource matches it exactly. ``resource_policy`` is the policy
    attached to that resource, if any. For ``sts:AssumeRole`` pass the target
    role's trust policy, and for KMS the key policy.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    target = PolicyValue.wrap(resource)
    steps = budget if budget is not None else StepBudget()
    identity = [_usable(document, PolicySlot.IDENTITY) for document in policies.identity]
    boundary = (
        None if policies.boundary is None else _usable(policies.boundary, PolicySlot.BOUNDARY)
    )
    attached = None if resource_policy is None else _usable(resource_policy, PolicySlot.RESOURCE)

    def base(statement: Statement) -> Tri:
        matched = _action_match(statement, action, steps)
        if matched is Tri.NO:
            return Tri.NO
        return min(matched, _resource_match(statement, target, steps))

    def applies(slot: PolicySlot, statement: Statement) -> Tri:
        matched = base(statement)
        if matched is Tri.NO or slot is not PolicySlot.RESOURCE:
            return matched
        return min(matched, max(_caller_match(statement, policies.caller, steps)))

    documents = _slotted(identity, boundary, attached)
    blockers, limits = _denials(documents, applies)
    if blockers:
        return Decision(action, target, None, (), tuple(blockers))

    found: list[Grant] = []
    for document in identity:
        for ref, statement in _allow_statements(PolicySlot.IDENTITY, document):
            certainty = _allow_certainty(base(statement), statement)
            if certainty is not None:
                found.append(_grant(ref, statement, certainty))

    denied: list[StatementRef] = []
    if boundary is not None:
        # The boundary caps every grant, a resource-policy grant included: one made
        # to the role ARN is limited by it, one made to the session is not
        limits.insert(0, _whole(PolicySlot.BOUNDARY, boundary))
        if not _boundary_open(boundary, applies):
            if found:
                denied.append(_whole(PolicySlot.BOUNDARY, boundary))
            found = []

    named: list[Grant] = []
    by_account: list[Grant] = []
    delegations: list[Certainty] = []
    if attached is not None:
        for ref, statement in _allow_statements(PolicySlot.RESOURCE, attached):
            matched = base(statement)
            if matched is Tri.NO:
                continue
            direct, account = _caller_match(statement, policies.caller, steps)
            direct_certainty = _allow_certainty(min(matched, direct), statement)
            account_certainty = _allow_certainty(min(matched, account), statement)
            if direct_certainty is not None:
                named.append(_grant(ref, statement, direct_certainty))
            if account_certainty is not None:
                delegations.append(account_certainty)
                if direct_certainty is None or _stronger(account_certainty, direct_certainty):
                    by_account.append(_grant(ref, statement, account_certainty, delegated=True))

    if not _gated_by_resource_policy(action):
        # Naming the account may be enough or may only delegate; do not claim MUST
        found += named + [_capped(grant, ()) for grant in by_account]
    elif attached is None:
        found = [_capped(grant, (_RESOURCE_POLICY_NOT_GIVEN,)) for grant in found]
    else:
        # The identity policies count only as far as the resource policy delegates
        delegation = _strongest(delegations)
        if delegation is None:
            found = named
        else:
            through = delegation
            found = [replace(g, certainty=_weakest(g.certainty, through)) for g in found] + named

    if limits:
        found = [_capped(grant, tuple(limits)) for grant in found]
    certainty = _strongest(grant.certainty for grant in found)
    return Decision(action, target, certainty, tuple(found), () if found else tuple(denied))


def grants(
    policies: PolicySet, action: str, *, budget: StepBudget | None = None
) -> tuple[Grant, ...]:
    """List the identity-policy Allow statements that apply to ``action``.

    Each grant carries the statement's resource scope, its conditions and a
    certainty for the scope as a whole. A grant is dropped when an
    unconditional Deny covers its whole scope or the permissions boundary
    cannot allow any of it, and is capped at ``conditional`` when a Deny or
    the boundary may apply to part of it. Use ``Grant.wildcard`` to tell a
    grant scoped to named resources from a wildcard grant.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    steps = budget if budget is not None else StepBudget()
    identity = [_usable(document, PolicySlot.IDENTITY) for document in policies.identity]
    boundary = (
        None if policies.boundary is None else _usable(policies.boundary, PolicySlot.BOUNDARY)
    )
    documents = _slotted(identity, boundary, None)
    gated = _gated_by_resource_policy(action)

    found: list[Grant] = []
    for document in identity:
        for ref, statement in _allow_statements(PolicySlot.IDENTITY, document):
            certainty = _allow_certainty(_action_match(statement, action, steps), statement)
            if certainty is None:
                continue
            applies = _over_scope(action, statement, steps)
            if boundary is not None and not _boundary_open(boundary, applies):
                continue
            blockers, limits = _denials(documents, applies)
            if blockers:
                continue
            if boundary is not None:
                limits.insert(0, _whole(PolicySlot.BOUNDARY, boundary))
            if gated:
                limits.append(_RESOURCE_POLICY_NOT_GIVEN)
            grant = _grant(ref, statement, certainty)
            found.append(_capped(grant, tuple(limits)) if limits else grant)
    return tuple(found)


def trust(
    policy: PolicyDocument | None,
    caller: Caller,
    *,
    action: str = "sts:AssumeRole",
    budget: StepBudget | None = None,
) -> TrustDecision:
    """Decide whether a role's trust policy trusts ``caller``.

    Use :class:`ServiceCaller` to ask about a service principal and
    :class:`AnonymousCaller` to ask whether the role is open to anyone.

    For a :class:`RoleCaller` this reads the trust policy alone. A grant with
    ``delegated`` set trusts the caller's account, which lets the caller in
    only if its own identity policies allow the action too. To ask whether one
    role can assume another, call ``decide`` with the action, the target role
    ARN and the trust policy as ``resource_policy``; that applies both sides.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    if policy is None:
        return TrustDecision(None)
    steps = budget if budget is not None else StepBudget()
    document = _usable(policy, PolicySlot.TRUST)

    def applies(slot: PolicySlot, statement: Statement) -> Tri:
        matched = _action_match(statement, action, steps)
        if matched is Tri.NO:
            return Tri.NO
        return min(matched, max(_caller_match(statement, caller, steps)))

    blockers, limits = _denials([(PolicySlot.TRUST, document)], applies)
    if blockers:
        return TrustDecision(None, (), tuple(blockers))

    found: list[Grant] = []
    for ref, statement in _allow_statements(PolicySlot.TRUST, document):
        matched = _action_match(statement, action, steps)
        if matched is Tri.NO:
            continue
        direct, account = _caller_match(statement, caller, steps)
        certainty = _allow_certainty(min(matched, max(direct, account)), statement)
        if certainty is None:
            continue
        grant = _grant(ref, statement, certainty, delegated=account > direct)
        found.append(_capped(grant, tuple(limits)) if limits else grant)
    return TrustDecision(_strongest(grant.certainty for grant in found), tuple(found))


def pass_role(
    policies: PolicySet,
    *,
    role_arn: PolicyValue | str,
    trust_policy: PolicyDocument | None,
    service: str,
    launch_actions: Sequence[str],
    budget: StepBudget | None = None,
) -> PassRoleDecision:
    """Decide whether the role can pass ``role_arn`` to ``service``.

    ``trust_policy`` is the trust policy of the role being passed and
    ``launch_actions`` are the service's actions that accept a role, such as
    its create and update calls. The launch leg asks whether any of them is
    granted on any scope, since the resource it creates does not exist yet.

    Raises:
        ValueError: if a launch action contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    steps = budget if budget is not None else StepBudget()
    passing = decide(policies, "iam:PassRole", role_arn, budget=steps)

    launch_action: str | None = None
    launch_grants: tuple[Grant, ...] = ()
    launch_certainty: Certainty | None = None
    for action in launch_actions:
        found = grants(policies, action, budget=steps)
        best = _strongest(grant.certainty for grant in found)
        if best is not None and (launch_certainty is None or _stronger(best, launch_certainty)):
            launch_action, launch_grants, launch_certainty = action, found, best

    trusted = trust(trust_policy, ServiceCaller(service), budget=steps)
    certainty: Certainty | None = None
    if (
        passing.certainty is not None
        and launch_certainty is not None
        and trusted.certainty is not None
    ):
        certainty = _weakest(passing.certainty, launch_certainty, trusted.certainty)
    return PassRoleDecision(certainty, passing, launch_action, launch_grants, trusted)


_RANK = {Certainty.UNKNOWN: 0, Certainty.CONDITIONAL: 1, Certainty.DEFINITE: 2}
_RESOURCE_POLICY_NOT_GIVEN = StatementRef(PolicySlot.RESOURCE, "", None)
_NOTHING_KNOWN = PolicyValue.unresolved()
_EVERYTHING = PolicyValue.known("*")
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


def _usable(document: PolicyDocument, slot: PolicySlot) -> PolicyDocument:
    """The document, or an opaque one when a statement does not fit ``slot``.

    AWS rejects such a policy, so what it would do is not defined; treating it
    as unreadable keeps both sets sound.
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
        if problem:
            reason = f"statement {index} {problem}, which is not valid in a {slot.value} policy"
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
    """Sort what may deny into blockers (certain) and limits (possible)."""
    blockers: list[StatementRef] = []
    limits: list[StatementRef] = []
    for slot, document in documents:
        if isinstance(document, OpaquePolicy):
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
    ref: StatementRef, statement: Statement, certainty: Certainty, *, delegated: bool = False
) -> Grant:
    return Grant(
        statement=ref,
        certainty=certainty,
        resources=statement.resources,
        not_resource=statement.not_resource,
        conditions=statement.conditions,
        condition_unresolved=statement.condition_unresolved,
        delegated=delegated,
    )


def _capped(grant: Grant, limits: tuple[StatementRef, ...]) -> Grant:
    """The grant held to ``conditional`` at most, with what limits it written down."""
    others = tuple(limit for limit in limits if limit != grant.statement)
    return replace(
        grant,
        certainty=_weakest(grant.certainty, Certainty.CONDITIONAL),
        limited_by=grant.limited_by + others,
    )


def _action_match(statement: Statement, action: str, steps: StepBudget) -> Tri:
    matched = any_of(match_action(pattern, action, budget=steps) for pattern in statement.actions)
    return negate(matched) if statement.not_action else matched


def _resource_match(statement: Statement, target: PolicyValue, steps: StepBudget) -> Tri:
    if statement.resources is None:
        return Tri.YES
    matched = any_of(match_arn(pattern, target, budget=steps) for pattern in statement.resources)
    return negate(matched) if statement.not_resource else matched


def _over_scope(action: str, scope: Statement, steps: StepBudget) -> _Applies:
    """How another statement applies to ``action`` over the whole of ``scope``."""

    def applies(slot: PolicySlot, statement: Statement) -> Tri:
        matched = _action_match(statement, action, steps)
        if matched is Tri.NO:
            return Tri.NO
        return min(matched, _scope_relation(statement, scope, steps))

    return applies


def _scope_relation(outer: Statement, inner: Statement, steps: StepBudget) -> Tri:
    """How the resource scope of ``outer`` relates to that of ``inner``.

    ``YES``: it provably covers all of it. ``NO``: the two provably share
    nothing. ``MAYBE``: anything else.
    """
    wide = outer.resources or ()
    narrow = inner.resources or ()

    def covered(patterns: Sequence[PolicyValue], by: Sequence[PolicyValue]) -> bool:
        return all(any(arn_covers(o, p, budget=steps) for o in by) for p in patterns)

    def disjoint() -> bool:
        return not any(arns_overlap(o, n, budget=steps) for o in wide for n in narrow)

    if not outer.not_resource and not inner.not_resource:
        if covered(narrow, wide):
            return Tri.YES
        return Tri.NO if disjoint() else Tri.MAYBE
    if not outer.not_resource:
        # inner is everything except narrow
        if covered((_EVERYTHING,), wide):
            return Tri.YES
        return Tri.NO if covered(wide, narrow) else Tri.MAYBE
    if not inner.not_resource:
        # outer is everything except wide
        if disjoint():
            return Tri.YES
        return Tri.NO if covered(narrow, wide) else Tri.MAYBE
    # Both are exclusions: outer covers inner when it excludes no more than inner does
    if covered(wide, narrow):
        return Tri.YES
    everything = any(arn_covers(p, _EVERYTHING, budget=steps) for p in (*wide, *narrow))
    return Tri.NO if everything else Tri.MAYBE


def _caller_match(
    statement: Statement, caller: Caller | None, steps: StepBudget
) -> tuple[Tri, Tri]:
    """How a statement's principals match the caller: by name, and by account.

    For ``NotPrincipal`` the statement applies for certain only when the caller
    matches nothing in the list. A partial match stays ``MAYBE``, because AWS
    compares the list with the session, the role and the account at once.
    """
    direct = account = Tri.NO
    for principal in statement.principals or ():
        named, delegated = _principal_match(principal, caller, steps)
        direct = max(direct, named)
        account = max(account, delegated)
    if statement.not_principal:
        return (Tri.YES if max(direct, account) is Tri.NO else Tri.MAYBE), Tri.NO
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
    inside one.
    """
    form, account = _principal_form(value)
    own = caller.account if caller.account is not None else _account_of(caller.arn)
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
    """Split a value at the colons in its known text."""
    fields: list[list[Segment]] = [[]]
    for segment in value.segments:
        if isinstance(segment, Unresolved):
            fields[-1].append(segment)
            continue
        first, *rest = segment.text.split(":")
        fields[-1].append(Known(first))
        fields.extend([Known(piece)] for piece in rest)
    return [PolicyValue(tuple(parts)) for parts in fields]

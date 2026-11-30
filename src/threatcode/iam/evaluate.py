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

``propose_assumptions`` is a helper beside them: for a pattern and an ARN that
may match, which references would have to equal which text.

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
- A statement that holds only under an assumption of whoever built the policy
  (``Statement.assumed``) proves nothing: its Allow is ``conditional`` at
  most, and its Deny is one that may apply, whatever else it says.
- An explicit Deny removes a request from MAY only when it has no condition
  and provably covers the request. A Deny with a condition, or one that may
  cover the request, caps the answer at ``conditional``. A Deny covers a
  request provably when its pattern matches under every reading the colon
  rule leaves open; where the readings differ it may cover it, which is the
  case when a wildcard of the Deny has to match a colon and is not a ``*`` at
  the end of the pattern (``threatcode.iam.match``, the two open points).
- A permissions boundary is one more set of statements that must allow. One
  that allows the request for certain takes nothing from the answer, one that
  may allow it caps the answer at ``conditional``, and one that cannot allow
  it voids the identity grants; see "The permissions boundary" below.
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
as if the policy had been written with it. The text may be a composed value,
text and references together, which is how a caller says that two spellings
of one resource are the same, for example an ARN by reference and that ARN
written out around a name. An assumption is not a fact: an answer that holds
only when the assumptions are true is ``conditional``, never ``definite`` and
never ``unknown``, and names the assumptions it rests on.
``propose_assumptions`` says which assumptions would make a pattern match an
ARN; it proposes them and takes none.

The permissions boundary. A role may carry one (``PolicySet.boundary``). It
enters a decision in the ways listed here and in no other. The sources are
three pages of the IAM User Guide, read 2026-11-22, all under
docs.aws.amazon.com/IAM/latest/UserGuide/: "Permissions boundaries for IAM
entities" (access_policies_boundaries.html, B below), "How AWS enforcement
code logic evaluates requests to allow or deny access"
(reference_policies_evaluation-logic_policy-eval-denyallow.html, E below) and
"AWS JSON policy elements: Principal"
(reference_policies_elements_principal.html, P below). The recorded cases are
those of ``tests/fixtures/iam_oracle``.

1. It grants nothing. B: "it limits the user's permissions but does not
   provide permissions on its own." A request that only the boundary allows
   is outside MAY (recorded: boundary-s3-object-alone).
2. Its Deny statements deny like those of any other policy, whatever would
   allow the request: an identity policy, or a resource policy that names the
   role, a session or the account. E, "Deny evaluation": "The AWS enforcement
   code evaluates all policies within the account that apply to the request.
   These include AWS Organizations SCPs and RCPs, resource-based policies,
   identity-based policies, IAM permissions boundaries, and session policies.
   In all those policies, the enforcement code looks for a Deny statement
   that applies to the request." B: "An explicit deny in either of these
   policies overrides the allow." So a Deny of the boundary is read by the
   Deny rule above: it removes a request it provably covers, and one with a
   condition, or one that may cover the request, caps the answer at
   ``conditional`` (recorded: boundary-s3-object-deny).
3. Its Allow statements have to allow what the identity policies allow. E,
   "IAM permissions boundaries": "If the policy that is used to set the
   permissions boundary does not allow the requested action, then the request
   is implicitly denied. The enforcement code returns a final decision of
   Deny. If there is no permissions boundary, or if the permissions boundary
   allows the requested action, the code evaluation continues." B: "The
   effective permissions are the intersection of both policy types." The
   statements of a boundary are read exactly as those of an identity policy,
   because it is one: B, "You can use an AWS managed policy or a customer
   managed policy to set the boundary for an IAM entity (user or role)." So:

   - An Allow of the boundary applies for certain when its ``Action`` or
     ``NotAction`` element and its ``Resource`` or ``NotResource`` element
     match the request for certain, it has no ``Condition`` and it rests on
     no assumption: what makes an identity Allow ``definite``. The boundary
     then takes nothing from the answer, a grant that is ``definite``
     without it is ``definite`` with it, and the grant names the first such
     statement (``Grant.boundary``) (recorded: boundary-s3-object-wide,
     -both-exact, -narrow-action, -narrow-resource, -not-action and
     -not-resource, and the same for DynamoDB tables and IAM roles).
   - An Allow of the boundary that may apply, where none applies for
     certain, caps the answer at ``conditional``. That is one with a
     ``Condition`` block, whose outcome depends on a request context that is
     not known here (recorded: boundary-s3-object-condition-none is denied
     and -met is allowed); one with a policy variable or other unresolved
     text in a pattern; one whose ``NotResource`` pattern matches under one
     reading of the colon rule and not under the other; and one that is
     ``assumed``.
   - When no Allow of the boundary can apply, the identity grants are void,
     and the request is outside MAY unless a resource policy allows it
     (recorded: boundary-s3-object-other-service).
   - A boundary that could not be read (``OpaquePolicy``) may allow and may
     deny, so it caps every answer at ``conditional`` and removes nothing.

4. A resource policy beside a boundary. What the guide says depends on whom
   the resource policy names:

   - The role, by its ARN. B: "Resource-based policies that grant permissions
     to an IAM role ARN are limited by an implicit deny in a permissions
     boundary or session policy." P: "When you specify a role principal in a
     resource-based policy, the effective permissions for the principal are
     limited by any policy types that limit permissions for the role. This
     includes session policies and permissions boundaries."
   - A session of the role, by its ARN. B: "Permissions granted directly to
     a session are not limited by an implicit deny in an identity-based
     policy, a permissions boundary, or session policy." The name of a
     session is chosen at run time, so such a grant is ``unknown`` with and
     without a boundary (``_aws_principal_match``).
   - The account. P: "This delegates authority to the account." That is no
     grant made "directly to the IAM user or the session principal that is
     making the request" (E), the only grants E exempts from an implicit
     deny of the boundary.
   - Everyone. E: "Permissions boundaries and session policies do not limit
     permissions granted using the aws:PrincipalArn condition key with a
     wildcard(*) in the Principal element, unless the identity-based
     policies contain an explicit deny."

   The policy simulator makes none of these distinctions: it allows a grant
   to the role ARN, to the account and to ``*`` under a boundary that allows
   nothing of the kind, and says with each answer that the boundary does not
   allow it (recorded: resource-policy-s3-role-boundary-shut-caller,
   -account-root and -star). Where the guide and the recording disagree, the
   evaluator takes neither as proven. Under a boundary that allows the
   request for certain they agree, and a resource-policy grant is as certain
   as it is without the boundary (recorded:
   resource-policy-s3-role-boundary-open-caller). Under any other boundary a
   resource-policy grant is ``conditional`` at most and is never removed: in
   MAY, as the simulator and a grant that the boundary does not limit need
   it, and out of MUST, as the guide needs it for a grant to the role ARN.
5. A boundary changes one more thing, in a resource policy. B: "The
   NotPrincipal element with a Deny effect will always deny any IAM
   principal that has a permissions boundary policy attached, regardless of
   the values specified in the NotPrincipal element." The evaluator never
   reads such a Deny as sparing a caller for certain (``_caller_match``), so
   with or without a boundary no answer is ``definite`` because the caller
   is listed.

What a boundary does not limit: a grant made directly to a session (4), and
any other principal. It belongs to one role (B: "The permissions boundary for
an IAM entity (user or role) sets the maximum permissions that the entity can
have"), so it says nothing about what another role may do, also when this
role can assume or pass that role.

``DECLINED`` lists what is not modeled. Each item can only take access away
from a role (or, for KMS grants and ACLs, add access that no policy shows), so
read ``definite`` as "allowed by the policies given". One of them is the
account: the role and the resource are taken to be in one. ``decide`` can be
told the account of the resource, and then answers ``definite`` only when
that is the account of the role for certain.

The work of one call is bounded by its :class:`StepBudget`, by default
``QUERY_STEP_BUDGET`` steps. Every question costs a step, every look at a
policy costs a step and one more for each of its statements, and every
comparison of two values costs at least one, however early it is settled. What
a call has worked out once it does not work out again, but it pays for looking
it up: a policy that is listed fifty thousand times is paid for fifty thousand
times, although its statements are matched once. Premises are paid for by the
entry in every reading of them, and a composed binding by the segments it
puts together. A role may hold ``MAX_POLICIES`` policies, the permissions
boundary included. A call that needs more steps than it has, or that meets a
role with more policies or a value over the size cap, raises
``MatchLimitError`` from every function here. A role whose evaluation raises
was not evaluated; it must not be reported as having no reach.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from functools import lru_cache
from typing import Final, TypeAlias

from threatcode.agentcore import snapshots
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
    MAX_POLICIES,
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
    "Cross-account evaluation: the caller and the resource are taken to be in one account. "
    "Told the account of the resource, the evaluator answers definite only when that is the "
    "account of the caller for certain.",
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

    A role may hold ``MAX_POLICIES`` policies, ``identity`` and ``boundary``
    counted together. A set with more can be built, but every question about
    it raises ``MatchLimitError``: the role was not evaluated.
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

    ``text`` is plain text or a composed value: text and references in any
    order. A composed binding says that two spellings name the same thing,
    for example that the ARN of a bucket is ``arn:aws:s3:::`` followed by its
    name, so that a policy written one way and a request written the other
    compare as equal in one question. The references inside a composed value
    are read under the same premises: one that is bound or assumed is replaced
    in turn, and one that is not stays the unknown it is, with what its own
    segment says of it. The rule about what is not written into a pattern
    looks at the known text of the composed value once that is done.
    """

    ref: str
    text: PolicyValue | str


@dataclass(frozen=True)
class Assumption:
    """A reference that may be assumed equal to a literal: not a fact.

    For example "the stack is deployed to the region this policy names". An
    answer that needs it is ``conditional`` and lists it.
    ``propose_assumptions`` finds the ones a pattern would need.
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
    error, as is an empty ``ref``: an anonymous reference equals nothing. A
    composed binding that holds its own reference, directly or through other
    bindings, is an error too: no text is equal to itself with more around it.
    """

    bindings: tuple[Binding, ...] = ()
    assumptions: tuple[Assumption, ...] = ()
    # The bindings in an order in which each comes after the ones its value holds
    _ordered: tuple[Binding, ...] = field(default=(), init=False, repr=False, compare=False)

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
        object.__setattr__(self, "_ordered", _in_order(self.bindings))


def _in_order(bindings: tuple[Binding, ...]) -> tuple[Binding, ...]:
    """The bindings sorted so that each follows the bindings its composed value holds.

    Raises:
        ValueError: if no such order exists, because a binding holds itself.
    """
    by_ref = {binding.ref: binding for binding in bindings}
    composed = {
        binding.ref: binding.text for binding in bindings if isinstance(binding.text, PolicyValue)
    }
    # For each composed binding, the composed bindings it waits for, and who waits for it
    waits: dict[str, set[str]] = {}
    awaited: dict[str, list[str]] = {}
    for ref, value in composed.items():
        held = {
            part.ref
            for part in value.segments
            if isinstance(part, Unresolved) and part.ref in composed
        }
        waits[ref] = held
        for other in held:
            awaited.setdefault(other, []).append(ref)
    ready = [ref for ref, held in waits.items() if not held]
    ordered = [binding for binding in bindings if binding.ref not in composed]
    while ready:
        ref = ready.pop()
        ordered.append(by_ref[ref])
        for waiting in awaited.get(ref, ()):
            waits[waiting].discard(ref)
            if not waits[waiting]:
                ready.append(waiting)
    if len(ordered) < len(bindings):
        stuck = min(ref for ref, held in waits.items() if held)
        raise ValueError(
            f"reference {stuck!r} is bound to a value that holds itself, directly or through "
            "other bindings"
        )
    return tuple(ordered)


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
    pattern to ``classify_resource`` to learn what it is: every resource, a
    wildcard, or one resource, and for that one the text that names it. A
    pattern without a wildcard that matched the ARN of the request for
    certain is that ARN and no other.

    ``assumed`` is ``Statement.assumed`` of the statement: the grant holds
    only under an assumption of whoever built the policy, so it is never
    ``definite``. It is not a condition of the policy and is not listed among
    ``conditions``.

    ``delegated`` marks a grant made to the caller's account as a whole.
    ``limited_by`` names what capped the certainty: Deny statements, a
    permissions boundary that does not allow for certain what the grant
    allows (the boundary as a whole, no statement of it), a policy that could
    not be read, or a policy that was not given (an empty policy label in the
    resource or trust slot). A boundary that allows it for certain is not
    named there: it caps nothing. ``boundary`` names it instead: the Allow
    statement of the permissions boundary that lets the grant through for
    certain, the first in the boundary that does, in the world the answer of
    the grant comes from. It is None when there is no boundary and when the
    boundary does not let the grant through for certain, which ``limited_by``
    then says. One cap is not named here, because it is no
    statement and holds for every grant of a decision alike: a resource that
    is not known to be in the account of the role, which
    ``Decision.same_account`` reports.
    ``assumptions`` are the assumptions without which the grant would be
    ``unknown``; with them it is ``conditional``. They are the ones this grant
    needs, so two grants of one answer may name different ones.

    ``scope_doubt`` is set by ``grants`` only: why the scope of the statement may
    hold no resource that the action can take, which makes the grant ``unknown``
    (see "Statements that may allow the action nowhere" in ``grants``). Empty when
    the scope provably holds one, and for every grant of ``decide`` and ``trust``,
    which are asked about one request.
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
    assumed: bool = False
    boundary: StatementRef | None = None
    scope_doubt: str = ""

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

    ``same_account`` is None unless ``decide`` was given the account of the
    resource. Then it says whether that is the account of the role: ``YES``
    when both are the same text for certain, ``NO`` when they are known to
    differ, ``MAYBE`` when that cannot be told. Unless it is ``YES`` no grant
    of the decision is ``definite``, whatever else the grant says of itself.
    """

    action: str
    resource: PolicyValue
    certainty: Certainty | None
    grants: tuple[Grant, ...] = ()
    denied_by: tuple[StatementRef, ...] = ()
    assumptions: tuple[Assumption, ...] = ()
    same_account: Tri | None = None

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
        and fails when the key is absent; ``ConditionClause.restricts`` says
        what such a value is. A wildcard that leaves the account open is no
        such value, and neither is text that is not known. False when at
        least one statement has no clause on the key that could pin it. None
        when there is no trust to judge, and when it cannot be told of some
        statement: its clause on the key holds a value that is unresolved or
        fixes the account under one reading of the operator only, or its
        conditions are unresolved. Only True says that the source is pinned.
        """
        if not self.grants:
            return None
        undecided = False
        for grant in self.grants:
            pins = [clause.restricts(key) for clause in grant.conditions]
            if True in pins:
                continue
            if None not in pins and not grant.condition_unresolved:
                return False
            undecided = True
        return None if undecided else True

    @property
    def source_account(self) -> bool | None:
        """Whether the trust pins ``aws:SourceAccount`` to chosen accounts; see ``guarded_by``."""
        return self.guarded_by("aws:SourceAccount")

    @property
    def source_arn(self) -> bool | None:
        """Whether the trust pins ``aws:SourceArn`` to at least an account; see ``guarded_by``."""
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
    resource_account: PolicyValue | str | None = None,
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

    ``resource_account`` is the account that owns the resource, as an account
    id or a reference to one. Without it the role and the resource are taken
    to be in one account, which is what every rule here is written for (see
    ``DECLINED``). With it the two accounts are compared as text, under the
    bindings of ``premises`` and not under its assumptions. Unless they are
    the same for certain, the same id or the same reference, no grant is
    ``definite``: a grant that would be is ``conditional``. That holds when
    the accounts are known to differ and when it cannot be told, for instance
    when the account of the role is not known. Across accounts AWS wants an
    Allow on both sides, in the identity policies and in the policy of the
    resource (recorded: ``beyond-cross-account-identity-side-only`` and
    ``-resource-side-only`` are denied, ``-both-sides-allow`` is allowed).
    That evaluation is not modeled: the grants are those of one account, kept
    in MAY and out of MUST. ``Decision.same_account`` says what was found.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    target = _sized(resource, "the resource")
    owner = None
    if resource_account is not None:
        owner = _sized(resource_account, "the account of the resource")
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES
    given = _documents(policies, steps, resource_policy, action)

    def evaluate(world: _World) -> tuple[_Found, list[StatementRef]]:
        return _decide(world, given, policies.caller, target)

    plain = _World(steps, action, facts)
    found, denied = evaluate(plain)
    granted, named = _supposing(found, facts, steps, action, lambda world: evaluate(world)[0])
    same: Tri | None = None
    if owner is not None:
        same = _same_account(plain, policies.caller, owner)
        if same is not Tri.YES:
            # A rule for one account proves nothing about two
            granted = [
                replace(grant, certainty=_weakest(grant.certainty, Certainty.CONDITIONAL))
                for grant in granted
            ]
    certainty = _strongest(grant.certainty for grant in granted)
    blocked = () if granted else tuple(denied)
    return Decision(action, target, certainty, tuple(granted), blocked, named, same)


def grants(
    policies: PolicySet,
    action: str,
    *,
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> tuple[Grant, ...]:
    """List the identity-policy Allow statements that apply to ``action``.

    Each grant carries the statement's resource scope, its conditions and a
    certainty for the scope as a whole. A grant is dropped when its scope is
    empty (``NotResource`` with ``*``: every resource but every resource), when
    its scope provably holds no resource the action can take (below), when
    an unconditional Deny covers its whole scope, or when the permissions
    boundary cannot allow any of it.

    Statements that may allow the action nowhere. AWS matches the patterns of a
    statement against the ARN of the request, and the request of an action names
    a resource of one of the types the action takes. So a statement grants the
    action only where its scope holds such a resource: ``NotResource:
    "arn:aws:bedrock-agentcore:*"`` allows
    ``bedrock-agentcore:GetWorkloadAccessTokenForUserId`` on no ARN it can be
    asked for, in the ``aws`` partition. The resource types and their ARN formats
    are those of the vendored service reference (``threatcode.agentcore.snapshots``),
    with the partition read as the reference ``PARTITION_REF`` (the partition of
    the deployment, ``threatcode.iam.roles.PARTITION_REFERENCE``): a binding or an
    assumption of it is used, and without one the partition is open.

    - A ``NotResource`` statement is a grant as certain as its other elements make
      it only when it provably leaves a resource of the action out of its patterns:
      an ARN of one of the formats, with an invented name in each part that names a
      resource and the region and account open, that no pattern matches under any
      reading. It is dropped when its patterns provably cover every ARN of each
      service the formats belong to (``arn:aws:bedrock-agentcore:*``, ``arn:*``):
      that holds whatever resource types of the service the reference may leave
      out. Anything in between is ``unknown``, with ``Grant.scope_doubt`` saying
      why: patterns that cover the action in one partition and not in another, or
      cover the listed types of a service and not all of it (``arn:aws:s3:::*``
      leaves the ARNs of S3 access points out).
    - For an action that the reference lists without a resource type, or does not
      list, what the request names is not known. The IAM User Guide has a statement
      write ``"Resource": "*"`` for an action that takes no resource
      (reference_policies_elements_resource.html) and says nothing of
      ``NotResource``; the policy simulator cannot be asked without an ARN, so no
      recording settles it; and ``threatcode.agentcore.capabilities`` has one such
      action (``ConnectBrowserAutomationStream``) granted on the ARN of a browser. So
      the statement is a grant as certain as its other elements make it when its
      patterns provably match neither ``*`` nor an invented ARN of the service the
      action is named for, and ``unknown`` otherwise.
    - A ``Resource`` statement written as ARNs is dropped when none of its patterns
      can match an ARN in the partition, under any reading: one written for
      another partition than the bound one, where a role cannot reach. Nothing else
      about it changes. Patterns for resources of another type are not looked at,
      because the reference is not known to list every type an action takes.

    ``decide`` needs none of this: it is asked about one ARN, and matches the
    patterns against it. It is capped at ``conditional`` when a Deny may
    apply to part of it, and under a permissions boundary unless one Allow
    statement of the boundary that applies for certain covers the whole
    scope. Pass each pattern of
    ``Grant.resources`` to ``classify_resource`` to tell a grant on one
    resource from a wildcard grant, and to get the text that names that
    resource; ``Grant.wildcard`` is the short form.

    Raises:
        ValueError: if ``action`` contains a wildcard.
        MatchLimitError: if matching exceeds a size or step limit.
    """
    _require_concrete(action)
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES
    given = _documents(policies, steps)

    def evaluate(world: _World) -> _Found:
        return _grants(world, given)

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
    steps = budget if budget is not None else StepBudget()
    # Asking is work, also when the answer needs no policy
    steps.charge()
    _sized_caller(caller)
    if policy is None:
        not_given = Grant(_TRUST_POLICY_NOT_GIVEN, Certainty.CONDITIONAL, condition_unresolved=True)
        return TrustDecision(Certainty.CONDITIONAL, (not_given,))
    facts = premises if premises is not None else _NO_PREMISES
    document = _usable(policy, PolicySlot.TRUST, steps)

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


def propose_assumptions(
    pattern: PolicyValue | str,
    resource: PolicyValue | str,
    *,
    premises: Premises | None = None,
    budget: StepBudget | None = None,
) -> tuple[Assumption, ...] | None:
    """Propose the assumptions under which a ``Resource`` pattern matches an ARN for certain.

    For a grant that is ``unknown`` because its pattern and the ARN of the
    request spell something differently, one in text and the other by
    reference: a policy names a region and an account, and the request names
    the pseudo parameters of the stack. This says which references would have
    to equal which text for the pattern to match: ``AWS::Region`` the region
    the pattern names, and so on. A caller need not read that out of the
    pattern itself.

    The two values are read under ``premises``, bindings and assumptions
    alike, and compared field by field between their colons. Where a field of
    one is text without a wildcard and the same field of the other is one
    reference, with or without text around it, the reference is proposed to
    equal the part of the text that it stands for. A reference with a known
    number of colons is held against as many fields as it spans, so a whole
    ARN by reference is proposed to equal a whole ARN in text. A reference
    that ``premises`` already name is not proposed again.

    It only proposes. An assumption is no fact, the caller decides which of
    them to pass on in ``Premises.assumptions``, and an answer that rests on
    one is ``conditional`` and names it. The pattern is read as the
    ``Resource`` pattern of an Allow statement.

    Returns:
        An empty tuple when the pattern matches as it is. Otherwise the
        assumptions to add to ``premises``: with all of them the pattern
        matches the ARN for certain, and without any one of them it does not.
        None when the pattern cannot match, or when no assumptions of this
        kind make it match: where a reference meets a wildcard, another
        reference or nothing, there is no text to propose.

    Raises:
        MatchLimitError: if a value is over the size cap or the work exceeds
            the step budget.
    """
    written = _sized(pattern, "the pattern")
    target = _sized(resource, "the resource")
    steps = budget if budget is not None else StepBudget()
    facts = premises if premises is not None else _NO_PREMISES

    def read(extra: tuple[Assumption, ...]) -> tuple[PolicyValue, PolicyValue]:
        world = _World(steps, "", facts, (*facts.assumptions, *extra))
        return world.value(written, pattern=True), world.value(target, pattern=False)

    def matches(extra: tuple[Assumption, ...]) -> Tri:
        shape, text = read(extra)
        return match_arn(shape, text, budget=steps)

    as_it_is = matches(())
    if as_it_is is not Tri.MAYBE:
        return () if as_it_is is Tri.YES else None
    taken = {binding.ref for binding in facts.bindings}
    taken.update(assumption.ref for assumption in facts.assumptions)
    proposed = _aligned(*read(()), taken, steps)
    if not proposed or matches(proposed) is not Tri.YES:
        return None
    # Leave out what the match does not need, until nothing more can go
    shrinking = True
    while shrinking:
        shrinking = False
        for candidate in proposed:
            fewer = tuple(entry for entry in proposed if entry != candidate)
            if matches(fewer) is Tri.YES:
                proposed, shrinking = fewer, True
    return proposed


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
    and in a supposed world the assumptions too. A composed binding is worked
    out when the world is made, with the texts of the references it holds
    already in place, once as it reads in literal text and once as it reads in
    a pattern (``patterns``), where some text is kept out. Statements are read
    through ``statement``, which puts those texts in place. What a statement's
    Action element says about the action of the query, and its Resource
    patterns prepared for comparison, are worked out once however often they
    are asked for. ``used`` collects the references whose text was put in
    place, those inside a composed binding included.

    A world lives for one call. Its memory is keyed by the identity of the
    statement and keeps the statement, so an identity cannot be handed out
    again while the world is alive. What it works out it pays for from
    ``steps``, the budget of the call, and so it does for every look at a
    statement, remembered or not: ``statements`` charges for each statement of
    a policy that is walked through, and ``acts`` for each time it is asked.
    Setting a world up costs a step for each binding and assumption it reads,
    and for a composed binding two more for each of its segments.
    """

    __slots__ = (
        "_acts",
        "_reaches",
        "_spaces",
        "_scopes",
        "_statements",
        "action",
        "patterns",
        "steps",
        "texts",
        "used",
    )

    def __init__(
        self,
        steps: StepBudget,
        action: str,
        facts: Premises,
        assumed: Sequence[Assumption] = (),
    ) -> None:
        self.steps = steps
        self.action = action
        steps.charge(1 + len(facts.bindings) + len(assumed))
        self.texts: dict[str, _Text] = {}
        self.patterns: dict[str, _Text] = {}
        for assumption in assumed:
            self.texts[assumption.ref] = self.patterns[assumption.ref] = _plain(assumption.text)
        # In the order of the premises a composed value finds what it holds in place
        for binding in facts._ordered:
            if isinstance(binding.text, str):
                self.texts[binding.ref] = self.patterns[binding.ref] = _plain(binding.text)
                continue
            steps.charge(2 * len(binding.text.segments))
            self.texts[binding.ref] = _composed(binding.text, self.texts, False, steps)
            self.patterns[binding.ref] = _composed(binding.text, self.patterns, True, steps)
        self.used: set[str] = set()
        self._statements: dict[int, tuple[Statement, Statement]] = {}
        self._acts: dict[int, tuple[Statement, Tri]] = {}
        self._scopes: dict[int, tuple[Statement, ArnSet]] = {}
        # For ``_reach``: the ARN formats of the action as this world reads them, and
        # the answer for each scope, by what the scope says
        self._spaces: dict[str, ArnSet] = {}
        self._reaches: dict[tuple[bool, tuple[PolicyValue, ...]], tuple[Tri, str]] = {}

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

        A composed binding is put in place as the segments it is made of,
        with its own references read the same way before that.

        Raises:
            MatchLimitError: if the texts make the value larger than the cap.
                It is raised before the value is built, so that a long text
                in many places costs nothing.
        """
        if not self.texts or value.is_known:
            return value
        self.steps.charge(len(value.segments))
        read, used = _in_place(value, self.patterns if pattern else self.texts, pattern)
        self.used |= used
        return read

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

    def statements(self, document: PolicyDocument) -> tuple[Statement, ...]:
        """The statements of a policy, paid for: a step for the policy and one for each.

        Every walk through a policy goes through here, so a policy costs what
        it holds each time it is looked at, however often the same one is
        listed and whatever is remembered about its statements. The charge
        comes first: a policy too large for what is left is not walked at all.
        """
        self.steps.charge(1 + _statement_count(document))
        return () if isinstance(document, OpaquePolicy) else document.statements

    def acts(self, statement: Statement) -> Tri:
        """Whether the statement's Action element applies to the action of this query.

        Asking costs a step, also when the answer is remembered.
        """
        self.steps.charge()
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
        prepared = ArnSet(
            read.resources or (),
            not_resource=read.not_resource,
            deny=read.effect is Effect.DENY,
            budget=self.steps,
        )
        self._scopes[id(statement)] = (statement, prepared)
        return prepared


@dataclass(frozen=True)
class _Text:
    """What a reference is taken to be in one world: text, or a composed value.

    ``value`` is None when the composed value is larger than the size cap with
    the texts of its own references in place; reading it anywhere is refused.
    ``needs`` are the references whose text went into it. ``variable`` and
    ``wild`` say what its known text holds that a pattern may not take: a
    ``${``, and a wildcard character.
    """

    value: PolicyValue | None
    needs: frozenset[str] = frozenset()
    variable: bool = False
    wild: bool = False


def _plain(text: str) -> _Text:
    """Plain text as what a reference is taken to be."""
    return _Text(PolicyValue.known(text), variable="${" in text, wild="*" in text or "?" in text)


def _composed(
    value: PolicyValue, texts: dict[str, _Text], pattern: bool, steps: StepBudget
) -> _Text:
    """A composed value as what a reference is taken to be, read under ``texts``.

    What is put together is paid for by the segment: a value of two references
    can stand for as many segments as the size cap allows. One that turns out
    larger than the cap costs as much as the cap.
    """
    try:
        read, needs = _in_place(value, texts, pattern)
    except MatchLimitError:
        steps.charge(MAX_PATTERN_LENGTH)
        return _Text(None)
    steps.charge(len(read.segments))
    known = [part.text for part in read.segments if isinstance(part, Known)]
    return _Text(
        read,
        frozenset(needs),
        variable=any("${" in text for text in known),
        wild=any("*" in text or "?" in text for text in known),
    )


def _in_place(
    value: PolicyValue, texts: dict[str, _Text], pattern: bool
) -> tuple[PolicyValue, set[str]]:
    """``value`` with ``texts`` in place of its references, and the references that were used.

    Raises:
        MatchLimitError: if that makes the value larger than the size cap.
    """
    parts: list[Segment] = []
    size = value.size
    used: set[str] = set()
    for segment in value.segments:
        if isinstance(segment, Unresolved):
            text = texts.get(segment.ref)
            if text is not None and not (pattern and _kept_out(text, segment)):
                # A reference takes one place in the size of a value, its text its own
                size += MAX_PATTERN_LENGTH if text.value is None else text.value.size - 1
                if text.value is None or size > MAX_PATTERN_LENGTH:
                    raise MatchLimitError(
                        f"with {segment.ref!r} in place a value is over the cap of "
                        f"{MAX_PATTERN_LENGTH}"
                    )
                parts.extend(text.value.segments)
                used.add(segment.ref)
                used |= text.needs
                continue
        parts.append(segment)
    return (PolicyValue(tuple(parts)) if used else value), used


def _kept_out(text: _Text, segment: Unresolved) -> bool:
    """Whether ``text`` cannot be written into a pattern in place of ``segment``."""
    return text.variable or (segment.literal and text.wild)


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
    # Sorting the grants and the assumptions is work as well
    steps.charge(len(plain) + len(facts.assumptions))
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
            # Each try reads the list once, whether or not its world is on file
            steps.charge(1 + len(fewest))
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
    given: _Documents,
    role: RoleCaller | None,
    target: PolicyValue,
) -> tuple[_Found, list[StatementRef]]:
    """The grants for one request in one world, and what removed them if there are none."""
    action = world.action
    aim = world.value(target, pattern=False)
    caller = world.caller(role)
    gated = _gated_by_resource_policy(action)
    identity, boundary, attached = given.identity, given.boundary, given.attached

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

    blockers, limits = _denials(world, _slotted(identity, boundary, attached), applies)
    if blockers:
        return [], blockers

    found = _identity_grants(world, identity, base)
    denied: list[StatementRef] = []
    # The Allow statement of the boundary that lets every grant of this answer through
    passed_by: StatementRef | None = None
    if boundary is not None:
        found, denied, passed_by = _within_boundary(world, boundary, applies, found, limits)
    found = _with_resource_policy(world, attached, gated, base, caller, found)

    if limits:
        capping = tuple(limits)
        # Every grant is held against every limit
        world.steps.charge(len(found) * len(capping))
        found = _each(found, lambda grant: _capped(grant, capping))
    if passed_by is not None:
        opener = passed_by
        found = _each(found, lambda grant: replace(grant, boundary=opener))
    return found, denied


# How a statement matches the request of ``_decide``: by action and resource, with
# the resource patterns that matched when the second argument asks for them
_Base: TypeAlias = Callable[[Statement, bool], tuple[Tri, tuple[PolicyValue, ...]]]


def _identity_grants(world: _World, identity: Sequence[PolicyDocument], base: _Base) -> _Found:
    """The grants of the identity policies for the request of ``base``."""
    found: _Found = []
    for position, document in enumerate(identity):
        for ref, statement in _allow_statements(world, PolicySlot.IDENTITY, document):
            matched, which = base(statement, True)
            certainty = _allow_certainty(matched, statement)
            if certainty is not None:
                grant = _grant(world, ref, statement, certainty, matched=which)
                found.append((_key(ref, position), grant))
    return found


def _within_boundary(
    world: _World,
    boundary: PolicyDocument,
    applies: _Applies,
    found: _Found,
    limits: list[StatementRef],
) -> tuple[_Found, list[StatementRef], StatementRef | None]:
    """The identity grants the permissions boundary lets through.

    Returns the grants, the boundary when it denied them, and its Allow statement
    that lets every grant through. A boundary that is not known to allow the request
    is put first in ``limits``.
    """
    denied: list[StatementRef] = []
    allowed, passed_by = _boundary_allows(world, boundary, applies)
    if allowed is not Tri.YES:
        # A boundary that is not known to allow the request caps every grant, a
        # resource-policy grant included: one made to the role ARN or to the
        # account is limited by it, one made to the session is not, and which
        # of them a request uses is not known here (module docstring, rule 4)
        limits.insert(0, _whole(PolicySlot.BOUNDARY, boundary))
    if allowed is Tri.NO:
        if found:
            denied.append(_whole(PolicySlot.BOUNDARY, boundary))
        found = []
    return found, denied, passed_by


def _with_resource_policy(
    world: _World,
    attached: PolicyDocument | None,
    gated: bool,
    base: _Base,
    caller: Caller | None,
    found: _Found,
) -> _Found:
    """The identity grants ``found`` joined with those of the resource policy."""
    named: _Found = []
    by_account: _Found = []
    delegations: list[Certainty] = []
    if attached is not None:
        for ref, statement in _allow_statements(world, PolicySlot.RESOURCE, attached):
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
    return found


def _grants(world: _World, given: _Documents) -> _Found:
    """The identity grants for the action of ``world``, each over its whole scope."""
    identity, boundary = given.identity, given.boundary
    gated = _gated_by_resource_policy(world.action)
    deniers = _deniers(world, identity, boundary)
    openers = _openers(world, boundary)
    found: _Found = []
    for position, document in enumerate(identity):
        for ref, statement in _allow_statements(world, PolicySlot.IDENTITY, document):
            grant = _scope_grant(world, ref, statement, boundary, gated, deniers, openers)
            if grant is not None:
                found.append((_key(ref, position), grant))
    return found


# A Deny statement that may apply to the action of ``_grants``, with how surely it
# does, or a policy that could not be read (no statement, ``MAYBE``)
_Denier: TypeAlias = tuple[StatementRef, Statement | None, Tri]
# An Allow statement of the boundary that can apply, with its reference when it
# applies for certain
_Opener: TypeAlias = tuple[Statement, StatementRef | None]


def _deniers(
    world: _World, identity: Sequence[PolicyDocument], boundary: PolicyDocument | None
) -> list[_Denier]:
    """What may deny the action of ``world``, in the order the policies give it.

    Each Deny statement whose Action element can apply, with how surely it does, and
    each policy that could not be read. Working this out once keeps the cost of a
    grant to the statements that can touch it, whatever else the policies hold.
    """
    deniers: list[_Denier] = []
    for slot, document in _slotted(identity, boundary, None):
        held = world.statements(document)
        if isinstance(document, OpaquePolicy):
            if not document.allow_only:
                deniers.append((_whole(slot, document), None, Tri.MAYBE))
            continue
        for index, statement in enumerate(held):
            if statement.effect is Effect.DENY:
                acted = world.acts(statement)
                if acted is not Tri.NO:
                    ref = StatementRef(slot, document.source, index, statement.sid)
                    deniers.append((ref, statement, acted))
    return deniers


def _openers(world: _World, boundary: PolicyDocument | None) -> list[_Opener] | None:
    """The boundary's Allow statements that can apply to the action of ``world``.

    Each comes with its reference when it applies for certain, whatever the request
    context. None when there is no boundary or it cannot be read.
    """
    if boundary is None or isinstance(boundary, OpaquePolicy):
        return None
    openers: list[_Opener] = []
    for index, statement in enumerate(world.statements(boundary)):
        if statement.effect is Effect.ALLOW:
            acted = world.acts(statement)
            if acted is not Tri.NO:
                certain = None
                if _allow_certainty(acted, statement) is Certainty.DEFINITE:
                    certain = StatementRef(
                        PolicySlot.BOUNDARY, boundary.source, index, statement.sid
                    )
                openers.append((statement, certain))
    return openers


def _scope_grant(
    world: _World,
    ref: StatementRef,
    statement: Statement,
    boundary: PolicyDocument | None,
    gated: bool,
    deniers: Sequence[_Denier],
    openers: Sequence[_Opener] | None,
) -> Grant | None:
    """The grant of one identity Allow statement over its whole scope, if any."""
    certainty = _allow_certainty(world.acts(statement), statement)
    if certainty is None:
        return None
    if statement.not_resource and world.scope(statement).everything:
        # Every resource but every resource is none: the statement allows
        # nothing (recorded: not-resource-s3-allow-03 is denied on every ARN)
        return None
    reach, doubt = _reach(world, statement)
    if reach is Tri.NO:
        return None
    if reach is Tri.MAYBE:
        certainty = _weakest(certainty, Certainty.UNKNOWN)
    bound: StatementRef | None = None
    through: StatementRef | None = None
    if boundary is not None:
        allowed, through = _boundary_covers(world, openers, statement)
        if allowed is Tri.NO:
            return None
        if allowed is Tri.MAYBE:
            bound = _whole(PolicySlot.BOUNDARY, boundary)
    limits = _scope_limits(world, statement, deniers)
    if limits is None:
        return None
    if bound is not None:
        limits.insert(0, bound)
    if gated:
        limits.append(_RESOURCE_POLICY_NOT_GIVEN)
    world.steps.charge(len(limits))
    grant = _grant(world, ref, statement, certainty)
    if through is not None:
        grant = replace(grant, boundary=through)
    if doubt:
        grant = replace(grant, scope_doubt=doubt)
    return _capped(grant, tuple(limits)) if limits else grant


# The reference that stands for the partition of the deployment. It is
# ``threatcode.iam.roles.PARTITION_REFERENCE``, spelled out here because that
# module imports this one; a test holds the two to be the same.
PARTITION_REF: Final = "pseudo:AWS::Partition"
_PARTITION: Final = Unresolved(PARTITION_REF, 0, True)
# Region and account of a resource the statement is held against: any of them
_OPEN_PART: Final = Unresolved("", 0, True)
_OPEN_PARTS: Final = frozenset({"Region", "Account"})
# Names for the parts of a format that name a resource, tried in turn: a pattern
# that happens to match the first may leave the second out
_INVENTED_NAMES: Final = ("threatcode-witness", "0")


@dataclass(frozen=True)
class _Space:
    """The ARNs an action can take, from the vendored service reference.

    ``services`` stand for every ARN of a service of the ARN formats, one pattern
    for each service, in the partition ``_PARTITION``. They hold every ARN the action
    can take whatever resource types of that service the reference may leave out:
    the reference lists the command actions of a runtime for the runtime and its
    endpoint only, and one write-up reports that the ARN of a harness is accepted
    too (``threatcode.agentcore.capabilities``). Empty for an action without formats.

    ``witnesses`` are requests a ``NotResource`` statement may leave out, in groups: a
    statement provably leaves a resource of the action out when it matches no member
    of some group. With formats each group is one ARN of one format, for each invented
    name: the parts that name a resource hold the name, the region and the account
    are open. Without formats the request is not known, so a group holds every reading
    of it: ``*``, which the IAM User Guide has a statement write for an action that
    takes no resource, and an ARN of the service the action is named for, as
    ``threatcode.agentcore.capabilities`` has it for ``ConnectBrowserAutomationStream``.

    ``unlisted`` says why the action has no formats; empty when it has.
    """

    services: tuple[PolicyValue, ...] = ()
    witnesses: tuple[tuple[PolicyValue, ...], ...] = ()
    unlisted: str = ""


@lru_cache(maxsize=512)
def _space(action: str) -> _Space:
    """The resource space of ``action``; see ``grants`` for what it is used for."""
    prefix = action.split(":", 1)[0]
    unlisted = f"the vendored service reference does not list {action}"
    try:
        scope = snapshots.action_scope(action)
    except snapshots.SnapshotError:
        # A service whose reference is not vendored, or a name that is no action
        scope = None
    if scope is not None and scope.known and not scope.arn_formats:
        unlisted = f"the vendored service reference lists no resource type for {action}"
    if scope is None or not scope.arn_formats:
        unread = (
            tuple(
                (PolicyValue.known("*"), _from_format(f"arn:${{Partition}}:{prefix}:{_ANY}", name))
                for name in _INVENTED_NAMES
            )
            if prefix and prefix != action
            else ()
        )
        return _Space(witnesses=unread, unlisted=unlisted)
    services = dict.fromkeys(text.split(":")[2] for text in scope.arn_formats)
    witnesses = tuple(
        (_from_format(text, name),) for name in _INVENTED_NAMES for text in scope.arn_formats
    )
    return _Space(tuple(_any_arn(f":{service}:*") for service in services), witnesses)


# The region, account and resource of an ARN of a service, as a format writes them
_ANY: Final = "${Region}:${Account}:${Resource}"


def _any_arn(rest: str) -> PolicyValue:
    """The pattern ``arn:`` + the partition + ``rest``."""
    return PolicyValue((Known("arn:"), _PARTITION, Known(rest)))


# Every ARN in the partition of the deployment
_IN_THE_PARTITION: Final = _any_arn(":*")


def _from_format(text: str, name: str) -> PolicyValue:
    """One ARN of an ARN format of the reference.

    ``${Partition}`` becomes ``_PARTITION``, the region and the account are open text
    without a colon, and every other variable is ``name``.
    """
    segments: list[Segment] = []
    rest = text
    while True:
        opening = rest.find("${")
        closing = rest.find("}", opening + 2) if opening >= 0 else -1
        if closing < 0:
            segments.append(Known(rest))
            break
        segments.append(Known(rest[:opening]))
        variable = rest[opening + 2 : closing]
        if variable == "Partition":
            segments.append(_PARTITION)
        elif variable in _OPEN_PARTS:
            segments.append(_OPEN_PART)
        else:
            segments.append(Known(name))
        rest = rest[closing + 1 :]
    return PolicyValue(tuple(segment for segment in segments if segment != Known("")))


def _written_as_an_arn(pattern: PolicyValue) -> bool:
    """Whether a pattern is known to begin with ``arn:``."""
    first = pattern.segments[0] if pattern.segments else None
    return isinstance(first, Known) and first.text.startswith("arn:")


def _reach(world: _World, statement: Statement) -> tuple[Tri, str]:
    """Whether the scope of an Allow holds a resource the action can take, and if not why.

    ``YES``: provably, or nothing is claimed (a statement without Resource, a
    ``Resource`` statement that may match an ARN in the partition). ``NO``: provably
    not. ``MAYBE``: a ``NotResource`` statement that cannot be told either way, with
    the reason. See ``grants``.
    """
    read = world.statement(statement)
    if read.resources is None:
        return Tri.YES, ""
    # Worked out once for each scope, and paid for each time it is asked
    world.steps.charge()
    key = (read.not_resource, read.resources)
    held = world._reaches.get(key)
    if held is None:
        held = world._reaches[key] = _reach_of(world, statement, read)
    return held


def _prepared(world: _World, name: str, patterns: Sequence[PolicyValue]) -> ArnSet:
    """Patterns of the resource space as this world reads them, prepared once."""
    held = world._spaces.get(name)
    if held is None:
        world.steps.charge(len(patterns))
        held = world._spaces[name] = ArnSet(
            [world.value(value, pattern=True) for value in patterns], budget=world.steps
        )
    return held


def _reach_of(world: _World, statement: Statement, read: Statement) -> tuple[Tri, str]:
    """``_reach`` worked out for one scope."""
    steps = world.steps
    resources = read.resources or ()
    scope = world.scope(statement)
    if not read.not_resource:
        if not all(_written_as_an_arn(pattern) for pattern in resources):
            # Text that is no ARN and not "*" is refused by IAM
            # (recorded: malformed-resource-not-an-arn); nothing is claimed about it here
            return Tri.YES, ""
        partition = _prepared(world, "partition", (_IN_THE_PARTITION,))
        return (Tri.YES, "") if arn_sets_overlap(scope, partition, budget=steps) else (Tri.NO, "")
    space = _space(world.action)
    if space.services and arn_set_covers(
        scope, _prepared(world, "services", space.services), budget=steps
    ):
        return Tri.NO, ""
    for group in space.witnesses:
        if all(
            match_arn(pattern, world.value(witness, pattern=False), not_resource=True, budget=steps)
            is Tri.NO
            for witness in group
            for pattern in resources
        ):
            return Tri.YES, ""
    if space.unlisted:
        return Tri.MAYBE, (
            f"{space.unlisted}, and the NotResource patterns may cover what it is asked for"
        )
    return Tri.MAYBE, (
        f"the NotResource patterns may cover every ARN {world.action} takes (in the "
        "partition of the deployment, where that is not known, or under one reading of "
        "the wildcards)"
    )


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

    def applies(slot: PolicySlot, statement: Statement) -> Tri:  # noqa: ARG001 - as _denials calls it
        acted = world.acts(statement)
        if acted is Tri.NO:
            return Tri.NO
        return min(acted, max(_caller_match(world, statement, who)))

    blockers, limits = _denials(world, [(PolicySlot.TRUST, document)], applies)
    if blockers:
        return [], blockers

    found: _Found = []
    for ref, statement in _allow_statements(world, PolicySlot.TRUST, document):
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


def _same_account(world: _World, role: RoleCaller | None, owner: PolicyValue) -> Tri:
    """Whether the account that owns a resource is the account of the role.

    ``YES`` only when both are the same text for certain. A role whose account
    is not known is not known to be in any account.
    """
    caller = world.caller(role)
    if not isinstance(caller, RoleCaller) or caller.account is None:
        return Tri.MAYBE
    return texts_equal(world.value(owner, pattern=False), caller.account, budget=world.steps)


# The pieces of a value between two colons, and how many fields they span: one,
# and one more for every colon inside a reference among them
_Field: TypeAlias = tuple[list[Segment], int]


def _fields(value: PolicyValue) -> list[_Field]:
    """A value cut at the colons of its known text.

    A reference is one piece of the field it stands in. One that holds colons
    makes its field span that many more, and one whose count is not known is
    taken to hold none. Either is a guess where the text may be a wildcard,
    and ``propose_assumptions`` checks what comes of it before it answers.
    """
    fields: list[_Field] = []
    pieces: list[Segment] = []
    span = 1
    for segment in value.segments:
        if isinstance(segment, Unresolved):
            pieces.append(segment)
            span += segment.colons or 0
            continue
        first, *rest = segment.text.split(":")
        pieces.append(Known(first))
        for piece in rest:
            fields.append((pieces, span))
            pieces, span = [Known(piece)], 1
    fields.append((pieces, span))
    return fields


def _aligned(
    pattern: PolicyValue, resource: PolicyValue, taken: set[str], steps: StepBudget
) -> tuple[Assumption, ...]:
    """What the references of one value would have to be, going by the text of the other.

    The fields of both are paired in order, a field that spans several with as
    many of the other side. Where two pairs want different text for one
    reference the first is kept; no assumption makes both true, which the
    caller finds when it holds the proposal against the matcher.
    """
    steps.charge(pattern.size + resource.size)
    shapes, texts = _fields(pattern), _fields(resource)
    wanted: dict[str, str] = {}
    i = j = 0
    while i < len(shapes) and j < len(texts):
        (left, left_span), (right, right_span) = shapes[i], texts[j]
        i, j = i + 1, j + 1
        # Take fields from the side that is behind until both cover the same ones
        while left_span != right_span:
            behind, at = (shapes, i) if left_span < right_span else (texts, j)
            if at == len(behind):
                return _assumptions(wanted)
            pieces, span = behind[at]
            if left_span < right_span:
                left, left_span, i = [*left, Known(":"), *pieces], left_span + span, i + 1
            else:
                right, right_span, j = [*right, Known(":"), *pieces], right_span + span, j + 1
        shape, text = PolicyValue(tuple(left)), PolicyValue(tuple(right))
        if has_wildcard(shape):
            continue
        for one, other in ((shape, text), (text, shape)):
            found = _standing_for(one, other)
            if found is not None and found[0] and found[0] not in taken:
                wanted.setdefault(*found)
    return _assumptions(wanted)


def _assumptions(wanted: dict[str, str]) -> tuple[Assumption, ...]:
    return tuple(Assumption(ref, text) for ref, text in wanted.items())


def _standing_for(template: PolicyValue, text: PolicyValue) -> tuple[str, str] | None:
    """The reference of ``template`` and the part of ``text`` it stands for.

    ``template`` is one reference with or without known text around it and
    ``text`` is known text that starts and ends with that text. None for any
    other pair. The part has as many colons as the reference is said to hold:
    ``_aligned`` pairs a field with as many fields as it spans.
    """
    whole = text.text
    unknown = [part for part in template.segments if isinstance(part, Unresolved)]
    if whole is None or len(unknown) != 1:
        return None
    (reference,) = unknown
    parts = template.segments
    before = parts[0].text if isinstance(parts[0], Known) else ""
    after = parts[-1].text if isinstance(parts[-1], Known) else ""
    if len(whole) < len(before) + len(after):
        return None
    if not whole.startswith(before) or not whole.endswith(after):
        return None
    return reference.ref, whole[len(before) : len(whole) - len(after)]


def _weakest(*certainties: Certainty) -> Certainty:
    return min(certainties, key=_RANK.__getitem__)


def _strongest(certainties: Iterable[Certainty]) -> Certainty | None:
    return max(certainties, key=_RANK.__getitem__, default=None)


def _stronger(first: Certainty, second: Certainty) -> bool:
    return _RANK[first] > _RANK[second]


def _require_concrete(action: str) -> None:
    if len(action) > MAX_PATTERN_LENGTH:
        raise MatchLimitError(
            f"the action has {len(action)} characters, the cap is {MAX_PATTERN_LENGTH}"
        )
    if "*" in action or "?" in action:
        raise ValueError(f"expected one action name, got the pattern {action!r}")


def _sized(value: PolicyValue | str, what: str) -> PolicyValue:
    """``value`` as a policy value, refused before it is looked at when it is over the cap."""
    size = len(value) if isinstance(value, str) else value.size
    if size > MAX_PATTERN_LENGTH:
        raise MatchLimitError(f"{what} is of size {size}, the cap is {MAX_PATTERN_LENGTH}")
    return PolicyValue.wrap(value)


def _sized_caller(caller: Caller | None) -> None:
    """Refuse a caller whose name is over the cap: it is read once in every world."""
    if isinstance(caller, RoleCaller):
        _sized(caller.arn, "the ARN of the caller")
        if caller.account is not None:
            _sized(caller.account, "the account of the caller")
    elif isinstance(caller, ServiceCaller):
        _sized(caller.service, "the service principal of the caller")


@dataclass(frozen=True)
class _Documents:
    """The policies of one question, each one fit for its place; see ``_usable``."""

    identity: tuple[PolicyDocument, ...]
    boundary: PolicyDocument | None
    attached: PolicyDocument | None


def _documents(
    policies: PolicySet,
    steps: StepBudget,
    resource_policy: PolicyDocument | None = None,
    action: str = "",
) -> _Documents:
    """The policies a question about a role is answered from, counted and paid for.

    This is where the number of policies is held to ``MAX_POLICIES``, before
    any policy is looked at. It is worked out once for a call, whatever the
    number of worlds the call needs; the question itself is paid for by the
    world it is asked in.

    Raises:
        MatchLimitError: if the role holds more policies than the cap, if its
            caller is named by a value over the size cap, or if the budget
            does not cover looking at every statement once.
    """
    held = len(policies.identity) + (policies.boundary is not None)
    if held > MAX_POLICIES:
        raise MatchLimitError(f"the role holds {held} policies, the cap is {MAX_POLICIES}")
    _sized_caller(policies.caller)
    # A policy that is listed again is charged again and not looked over again.
    # The list keeps every policy alive, so no identity is handed out twice.
    seen: dict[int, PolicyDocument] = {}
    identity: list[PolicyDocument] = []
    for document in policies.identity:
        fit = seen.get(id(document))
        if fit is None:
            fit = seen[id(document)] = _usable(document, PolicySlot.IDENTITY, steps)
        else:
            steps.charge(1 + _statement_count(document))
        identity.append(fit)
    return _Documents(
        identity=tuple(identity),
        boundary=(
            None
            if policies.boundary is None
            else _usable(policies.boundary, PolicySlot.BOUNDARY, steps)
        ),
        attached=(
            None
            if resource_policy is None
            else _usable(
                resource_policy,
                PolicySlot.RESOURCE,
                steps,
                as_trust=action.lower() in _ASSUME_ACTIONS,
            )
        ),
    )


def _gated_by_resource_policy(action: str) -> bool:
    """True for actions that the resource's own policy must allow.

    A KMS key policy and a role trust policy are not alternatives to the
    caller's identity policies; without them an identity Allow has no effect.
    """
    name = action.lower()
    return name.startswith("kms:") or name in _ASSUME_ACTIONS


def _statement_count(document: PolicyDocument) -> int:
    return 0 if isinstance(document, OpaquePolicy) else len(document.statements)


def _usable(
    document: PolicyDocument, slot: PolicySlot, steps: StepBudget, *, as_trust: bool = False
) -> PolicyDocument:
    """The document, or an opaque one when a statement does not fit ``slot``.

    AWS rejects such a policy, so what it would do is not defined; treating it
    as unreadable keeps both sets sound. Looking a policy over costs a step
    and one for each of its statements, paid before the first is looked at.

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
    steps.charge(1 + _statement_count(document))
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
    world: _World, slot: PolicySlot, document: PolicyDocument
) -> list[tuple[StatementRef, Statement]]:
    held = world.statements(document)
    if isinstance(document, OpaquePolicy):
        return [(_whole(slot, document), _OPAQUE_ALLOW)]
    return [
        (StatementRef(slot, document.source, index, statement.sid), statement)
        for index, statement in enumerate(held)
        if statement.effect is Effect.ALLOW
    ]


def _denials(
    world: _World, documents: Iterable[tuple[PolicySlot, PolicyDocument]], applies: _Applies
) -> tuple[list[StatementRef], list[StatementRef]]:
    """Sort what may deny into blockers (certain) and limits (possible).

    A policy that could not be read is a limit, unless it is known to hold no
    Deny statement.
    """
    blockers: list[StatementRef] = []
    limits: list[StatementRef] = []
    for slot, document in documents:
        held = world.statements(document)
        if isinstance(document, OpaquePolicy):
            if not document.allow_only:
                limits.append(_whole(slot, document))
            continue
        for index, statement in enumerate(held):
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


def _boundary_allows(
    world: _World, boundary: PolicyDocument, applies: _Applies
) -> tuple[Tri, StatementRef | None]:
    """How surely the permissions boundary allows the request of ``applies``.

    ``YES``: one of its Allow statements applies for certain, whatever the
    request context: its Action and Resource elements match for certain, it
    has no condition and rests on no assumption. That is the test an identity
    Allow has to pass to be ``definite`` (``_allow_certainty``), and the
    boundary then takes nothing away: the only other thing it can do is deny
    explicitly, and ``_denials`` has looked at its Deny statements already.
    ``NO``: no Allow statement of it can apply. ``MAYBE``: anything else,
    which a boundary that cannot be read always is. With ``YES`` comes the
    first statement that applies for certain, which ``Grant.boundary`` names;
    with the other two, None.
    """
    held = world.statements(boundary)
    if isinstance(boundary, OpaquePolicy):
        return Tri.MAYBE, None
    allowed = Tri.NO
    for index, statement in enumerate(held):
        if statement.effect is not Effect.ALLOW:
            continue
        certainty = _allow_certainty(applies(PolicySlot.BOUNDARY, statement), statement)
        if certainty is Certainty.DEFINITE:
            return Tri.YES, StatementRef(PolicySlot.BOUNDARY, boundary.source, index, statement.sid)
        if certainty is not None:
            allowed = Tri.MAYBE
    return allowed, None


def _boundary_covers(
    world: _World,
    openers: Sequence[tuple[Statement, StatementRef | None]] | None,
    scope: Statement,
) -> tuple[Tri, StatementRef | None]:
    """How surely the permissions boundary allows everything in the scope of ``scope``.

    ``openers`` are the Allow statements of the boundary that can apply to the
    action, each with its reference where it applies for certain and None
    where it does not; None stands for a boundary that cannot be read.
    ``YES``: one statement that applies for certain provably covers the whole
    scope, and it comes with the answer; the other two come with None. Two statements that cover it
    between them are not looked for, so they give ``MAYBE``: careful, never
    wrong. ``NO``: no statement shares anything with the scope. Every
    statement that is looked at costs a step, whatever comparing it costs.
    """
    if openers is None:
        return Tri.MAYBE, None
    allowed = Tri.NO
    for opener, certain in openers:
        world.steps.charge()
        related = _scope_relation(world, opener, scope)
        if related is Tri.YES and certain is not None:
            return Tri.YES, certain
        if related is not Tri.NO:
            allowed = Tri.MAYBE
    return allowed, None


def _allow_certainty(matched: Tri, statement: Statement) -> Certainty | None:
    if matched is Tri.NO:
        return None
    if matched is Tri.MAYBE or statement.condition_unresolved:
        return Certainty.UNKNOWN
    if statement.conditions or statement.assumed:
        # Under a condition of the policy, or under an assumption of whoever built it
        return Certainty.CONDITIONAL
    return Certainty.DEFINITE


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
        assumed=statement.assumed,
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

    The patterns of a ``NotResource`` element and those of a Deny statement
    are matched by the colon rule of their place, under which a match can be
    ``MAYBE`` although all the text is known; see
    ``arn_wildcard_crosses_colon``. A Deny that may cover the request is then
    a limit and not a blocker: the request stays in MAY and out of MUST.
    """
    read = world.statement(statement)
    if read.resources is None:
        return Tri.YES, ()
    excluding, denying = read.not_resource, read.effect is Effect.DENY

    def matches(pattern: PolicyValue) -> Tri:
        return match_arn(pattern, target, not_resource=excluding, deny=denying, budget=world.steps)

    if excluding or not collect:
        matched = any_of(matches(pattern) for pattern in read.resources)
        return (negate(matched) if excluding else matched), ()
    best = Tri.NO
    which: list[PolicyValue] = []
    for written, pattern in zip(statement.resources or (), read.resources, strict=True):
        matched = matches(pattern)
        if matched > best:
            best, which = matched, [written]
        elif matched is best and best is not Tri.NO:
            which.append(written)
    return best, tuple(which)


def _scope_relation(world: _World, outer: Statement, inner: Statement) -> Tri:
    """How the resource scope of ``outer`` relates to that of ``inner``.

    ``YES``: it provably covers all of it. ``NO``: the two provably share
    nothing. ``MAYBE``: anything else.

    One answer costs nothing here: a scope of everything covers an exclusion
    at a glance. Both callers pay for it another way: the boundary check pays
    a step for every statement it holds against a scope, and a Deny that
    answers so either ends the search or is charged as a limit of the grant.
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

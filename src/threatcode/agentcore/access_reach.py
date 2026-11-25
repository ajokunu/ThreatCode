"""What one role holds: each capability of the catalog, on each target it reaches.

This is the first half of the access analysis and knows nothing of entry points. For a
role it answers, once, however many entries act with the role: on which targets does
each capability hold, how surely, through which statements, and how wide are they
(``Held``); and for which capabilities does the role hold a wildcard grant
(``WildcardHold``). ``access_paths`` then walks from each entry over what its roles
hold.

How the questions are kept few is the subject of the module docstring of
``threatcode.agentcore.access``; in short:

- an action is listed once per role (``Questions.listed``), and a capability one of
  whose groups of actions no statement allows costs nothing more;
- a role whose statements for a capability are all anchored to nodes is asked about
  those nodes only, and about their children, never about every node of the kind;
- a role with a statement that can cover any node is asked about each target of the
  capability's kinds, once per action and place, which is the one product the
  analysis has.

What the capability catalog says beyond "these actions on that target" is applied
here, each as the catalog words it: where an action is asked (``Place``), what a
scoped grant of an action without a resource type counts as (``ActionGroup.unlisted``),
what an update that names a role needs (``with_pass_role``), a target the sources do
not settle (``Capability.assumed``), the resource policy of a target, and a target
that the input creates only under a condition.

Two questions about a pattern are put to the IAM matcher and to nothing else, so that
neither rests on how a pattern happens to be spelled:

- whether a pattern that matched a resource is confined to it (``_Asked._scope_of``):
  a literal ARN that names it, and that ARN followed by what starts a resource under
  it, are grants on that one resource, as a reference to a node is, whether the
  resource is a node of the input or one the input does not create;
- whether a wildcard can name a target of a capability at all (``_unscoped``): the
  role-level finding is raised for the capabilities whose targets the pattern can
  name, in every place the capability asks on, and for no other.

A role that the evaluator cannot finish (``EVALUATION_LIMIT``) or that the analysis
fails on (``ANALYSIS_ERROR``) keeps what was worked out before the failure and says
that it is not the whole of it.

A hold that depends on a policy which could not be read says so (``Held.unread``): the
trust policy of the role it would gain leaves it at unknown certainty, and a resource
policy on its target leaves it conditional. It is never dropped for that, so that
whoever walks over the holds can list what was not evaluated.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Final

from threatcode.agentcore import capabilities as catalog_data
from threatcode.agentcore.access import (
    OPEN_GATEWAY_CAPABILITY,
    ActionGroup,
    Capability,
    CapabilityCatalog,
    Elsewhere,
    Gate,
    GrantScope,
    Place,
    Relation,
    Target,
    TargetKind,
    external_target_id,
    gate_state,
    grant_scope,
    targets,
)
from threatcode.agentcore.access_adapters import (
    AttachedPolicies,
    NodeArns,
    PolicyEngines,
    arn_format_of,
    continued_by,
    cut_above,
    kind_of,
    policy_engine_assumption,
    spelled,
    suffix_added,
    suffix_segment,
    while_it_exists,
)
from threatcode.agentcore.access_catalog import open_question
from threatcode.agentcore.access_iam import (
    ASSUME_ROLE,
    GENERATED_SUFFIX_LENGTH,
    PASS_ROLE,
    ROLE_STEP_BUDGET,
    Admission,
    CallerPin,
    Cited,
    LimitExceeded,
    PatternKind,
    Questions,
    StepBudget,
    account_of,
    in_own_account,
    other_account,
    references_in,
    trusted_principals,
)
from threatcode.iam.match import Tri, any_of, match_action, negate
from threatcode.iam.policy import (
    Effect,
    Known,
    OpaquePolicy,
    Policy,
    PolicyValue,
    Segment,
    Statement,
)
from threatcode.iam.roles import RoleAssembly, RoleModel, RolePolicy
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.ir.values import ListValue, MapValue, Scalar, ValueState
from threatcode.models.report import (
    GrantSetAside,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
)
from threatcode.models.threat import (
    AssumptionKind,
    DenySetAside,
    GrantEvidence,
    PathAssumption,
    ReachCertainty,
    weakest_certainty,
)

__all__ = [
    "Held",
    "RoleReach",
    "RoleReaches",
    "DeniedAnswer",
    "SecondPermission",
    "Unread",
    "UnreadKind",
    "WildcardHold",
    "external_kind",
    "second_permission",
]

_DETAIL_LENGTH: Final = 200
# A bucket, and where its versioning is stated: in CloudFormation and in Terraform
_BUCKET_TYPE: Final = "aws_s3_bucket"
_BUCKET_VERSIONING_PATHS: Final = ("VersioningConfiguration", "versioning")
# What a bucket states that implies, or may imply, that it is versioned, in both
# dialects. Object Lock works only in a versioned bucket (fact
# aws.s3.object-lock-needs-versioning): the bucket's property, its Object Lock
# configuration block, and Terraform's argument and block of the same names.
_BUCKET_OBJECT_LOCK_PATHS: Final = (
    "ObjectLockEnabled",
    "ObjectLockConfiguration",
    "object_lock_enabled",
    "object_lock_configuration",
)
# A replication rule names a source bucket (its own) and a destination bucket (any,
# by ARN). No page read for the project says whether either has to be versioned, so a
# replication rule anywhere in the input keeps every bucket from being shown
# unversioned.
_BUCKET_REPLICATION_PATHS: Final = ("ReplicationConfiguration", "replication_configuration")
# The separate Terraform resources that may version a bucket, or imply that it is: one
# of them anywhere in the input keeps every bucket from being shown unversioned, as the
# bucket each names is not compared
_BUCKET_VERSIONED_BY_TYPES: Final = frozenset(
    {
        "aws_s3_bucket_versioning",
        "aws_s3_bucket_object_lock_configuration",
        "aws_s3_bucket_replication_configuration",
    }
)
_WILDCARD_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB)
# What can be confined to one node without being a reference to it: text, and a glob
_CONFINABLE_KINDS: Final = (PatternKind.LITERAL, PatternKind.GLOB)
_WIDE_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB, PatternKind.LITERAL)
_ROLE_KIND: Final = "aws_iam_role"
# The IAM resource type of a role, as the vendored service reference names it
_IAM_ROLE: Final = "iam:role"


class UnreadKind(str, Enum):
    """Which policy a hold depends on could not be read."""

    # The trust policy of the role the hold would gain: whether that role trusts the
    # caller, or the service it is passed to, is not known, so the hold is not decided
    TRUST = "trust policy"
    # A resource policy on the target, which the input states and which could not be
    # read: it may deny the request, so the hold is conditional
    RESOURCE_POLICY = "resource policy"


@dataclass(frozen=True)
class Unread:
    """A policy that a hold depends on and that could not be read.

    The hold is never dropped for it, and never definite on it. ``policy`` is the
    policy. For ``TRUST``, ``but_for`` says how surely everything else the hold needs
    holds: definite means that the policy is the one thing left open.
    """

    kind: UnreadKind
    policy: RolePolicy
    but_for: ReachCertainty = ReachCertainty.UNKNOWN


@dataclass(frozen=True)
class Held:
    """A role holds a capability on a target.

    ``certainty`` is that of the weakest thing the hold needs that is the same for
    every principal: the grants and the gates of the target. ``scope`` is that of the
    grants on the target. ``evidence`` lists the statements, one per action and
    resource asked; it is empty exactly when the certainty is unknown, which is
    inventory and cites nothing. ``assumptions`` are those of the gates.

    ``unread`` are the policies the hold depends on that could not be read. A hold
    that the trust policy of its target leaves open is of unknown certainty, and
    whoever walks over it lists that role as not evaluated: a hop that cannot be
    decided is neither a path nor absent.

    ``set_aside`` names the Deny statements of the target's resource policies that
    were read and take nothing away (``access_iam.applies_only_without_tls``).
    """

    capability: Capability
    target: Target
    certainty: ReachCertainty
    scope: GrantScope
    evidence: tuple[GrantEvidence, ...] = ()
    assumptions: tuple[PathAssumption, ...] = ()
    unread: tuple[Unread, ...] = ()
    set_aside: tuple[DenySetAside, ...] = ()


@dataclass(frozen=True)
class WildcardHold:
    """A role holds a capability through grants that are not confined to named resources.

    ``assumptions`` are what a conditional hold rests on beyond what its statements say
    of themselves (those are on the evidence): the open points of the capability
    catalog that the hold meets. A definite hold has none.
    """

    capability: str
    certainty: ReachCertainty
    evidence: tuple[GrantEvidence, ...]
    assumptions: tuple[PathAssumption, ...] = ()


@dataclass(frozen=True)
class RoleReach:
    """Everything one role holds, and what kept the analysis from working it out in full.

    ``held`` is in the order of the catalog and, within a capability, of the target
    addresses, node targets before external ones. ``gaps`` are the failures of the
    evaluation itself; what the input left unreadable is in ``RoleModel.not_evaluable``.
    """

    held: tuple[Held, ...] = ()
    wildcards: tuple[WildcardHold, ...] = ()
    gaps: tuple[NotEvaluable, ...] = ()


@dataclass(frozen=True)
class _Answer:
    """One action on one resource: how surely, how wide, and the statement to cite.

    ``assumptions`` are what the answer rests on beyond what its statement says of
    itself: an open point of the catalog, a resource policy that may deny. ``beside``
    marks an answer about another resource than the target (the role an update names):
    it says nothing about which targets the capability reaches and has no part in the
    scope of the hop. ``unread`` are the policies the answer depends on that could not
    be read (``Unread``). ``set_aside`` are the Deny statements of a resource policy
    that were read and take nothing away (``Held.set_aside``).
    """

    action: str
    certainty: ReachCertainty
    scope: GrantScope
    evidence: GrantEvidence | None
    assumptions: tuple[PathAssumption, ...] = ()
    beside: bool = False
    unread: tuple[Unread, ...] = ()
    set_aside: tuple[DenySetAside, ...] = ()

    @property
    def but_for(self) -> ReachCertainty:
        """How sure the answer is once a trust policy that could not be read allows it."""
        open_trust = [part.but_for for part in self.unread if part.kind is UnreadKind.TRUST]
        return weakest_certainty(open_trust) if open_trust else self.certainty

    def under(self, assumption: PathAssumption) -> _Answer:
        """The answer where it holds only under ``assumption``: conditional at most."""
        certainty = weakest_certainty((self.certainty, ReachCertainty.CONDITIONAL))
        resting = tuple(dict.fromkeys((*self.assumptions, assumption)))
        return replace(self, certainty=certainty, assumptions=resting)


@dataclass(frozen=True)
class SecondPermission:
    """What an action needs beside its target, folded into how surely it counts.

    ``certainty`` caps the action; ``assumptions`` are what it rests on beyond the
    answers about the second permissions; ``beside`` are those answers, to cite beside
    the grant and to count with their own certainty and open points.
    ``second_permission`` is the one place that works it out, for path findings and
    role-level findings alike.
    """

    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()
    beside: tuple[_Answer, ...] = ()

    @property
    def needed(self) -> bool:
        """Whether the action needs a second permission at all."""
        return self is not _NO_SECOND_PERMISSION


_NO_SECOND_PERMISSION: Final = SecondPermission()


@dataclass(frozen=True)
class FurtherAnswer:
    """The answer about one second permission of the catalog other than iam:PassRole.

    ``without`` is the catalog's open point for a call without it
    (``capabilities.FurtherAction.without``); ``answer`` is None where nothing allows it.
    """

    without: PathAssumption
    answer: _Answer | None


@dataclass(frozen=True)
class DeniedAnswer:
    """Whether a Deny of a deny-only further action takes the action it goes with away.

    ``denied`` is the catalog's open point for a call where such a Deny may apply
    (``capabilities.FurtherAction.denied``); ``admission`` is what
    ``Questions.denied`` answers: ``YES`` where no Deny of it applies, ``NO`` where one
    applies for certain, ``MAYBE`` naming each Deny that may apply.
    """

    denied: PathAssumption
    admission: Admission


def second_permission(
    group: ActionGroup | None,
    action: str,
    passed: _Answer | None,
    further: Sequence[FurtherAnswer] = (),
    denied: Sequence[DeniedAnswer] = (),
) -> SecondPermission | None:
    """How an action of a group counts once the permissions it needs beside it are in.

    An update that always names a role (``ActionGroup.with_pass_role``) counts as the
    evaluator says of it only with ``iam:PassRole`` for certain on the role it names
    (``passed``). Otherwise it counts under the catalog's open point
    (``ActionGroup.without_pass_role``), conditional at most; where iam:PassRole is
    allowed only conditionally, that answer is cited beside the grant and what it rests
    on is added. None when the catalog lets such an update count only with the
    permission and it is not there for certain.

    Each further action the service reference lists for the action's operation and no
    fact shows to be needed by some requests only (``capabilities.FURTHER_ACTIONS``)
    is handled the same way, one ``FurtherAnswer`` each: certain only where the role
    holds it for certain, else conditional under its open point, with an answer that
    allows it on some resources cited beside. An action that needs nothing beside it
    counts as it is.

    Each further action a fact shows to be needed by no request whose explicit Deny
    still stops the action (``capabilities.FurtherKind.DENY_ONLY``) is one
    ``DeniedAnswer``: where a Deny of it applies for certain the action gives nothing
    (None), where one may apply the action counts conditionally, resting on each Deny
    named and on the catalog's open point, and where none does it changes nothing.

    ``passed`` and ``further`` are about the role the target runs as and the target
    for a path finding, and about every role and every resource of the kind for a
    role-level finding, which has no one target (``RoleReaches._pass_any_role``): the
    same answers in give the same fold out.

    ``group`` is None for an action asked beside the target (``Elsewhere``: a create
    action, ``ecr:GetAuthorizationToken``), which names no role; its further actions
    are folded the same way (``RoleReaches._way``).
    """
    needs_role = group is not None and action in group.with_pass_role
    if any(item.admission.answer is Tri.NO for item in denied):
        return None
    taking = [item for item in denied if item.admission.answer is not Tri.YES]
    if not needs_role and not further and not taking:
        return _NO_SECOND_PERMISSION
    certainty = ReachCertainty.DEFINITE
    assumptions: list[PathAssumption] = []
    for item in taking:
        certainty = ReachCertainty.CONDITIONAL
        assumptions.extend((*item.admission.because, item.denied))
    beside: list[_Answer] = []
    asked: list[tuple[PathAssumption | None, _Answer | None]] = []
    if needs_role and group is not None:
        asked.append((group.without_pass_role, passed))
    asked.extend((item.without, item.answer) for item in further)
    for without, answer in asked:
        if answer is not None and answer.certainty is ReachCertainty.DEFINITE:
            beside.append(answer)
            continue
        if without is None:
            return None
        certainty = ReachCertainty.CONDITIONAL
        assumptions.append(without)
        if answer is not None and answer.certainty is not ReachCertainty.UNKNOWN:
            beside.append(answer)
    return SecondPermission(certainty, tuple(assumptions), tuple(beside))


@dataclass(frozen=True)
class _Form:
    """The ARN of a resource the input does not name, in one place a capability asks on.

    ``shared`` says that the place is what a target lies under: a directory of workload
    identities, a token vault, a policy engine. One such resource holds many targets,
    so naming it by text confines a grant to no one target.
    """

    arn: PolicyValue
    shared: bool = False


@dataclass(frozen=True)
class _Side:
    """What a capability needs beside its target, for one role: the way that holds best."""

    certainty: ReachCertainty = ReachCertainty.DEFINITE
    evidence: tuple[GrantEvidence, ...] = ()
    assumptions: tuple[PathAssumption, ...] = ()


@dataclass(frozen=True)
class _Where:
    """One resource an action is asked on: its ARN, and what the question is about.

    ``key`` tells the places of one target apart. ``node`` is the node the ARN is of,
    empty when it is of none; ``parents`` are the nodes that ARN names besides, and
    ``under`` says that the resource lies under the node. ``account`` is the account a
    resource the input does not create is in, as its ARN names it.
    """

    key: str
    resource: PolicyValue
    node: str = ""
    parents: frozenset[str] = frozenset()
    under: bool = False
    account: PolicyValue | None = None


def _shown(patterns: Sequence[PolicyValue]) -> str:
    return ", ".join(str(pattern) for pattern in patterns)


def _weakest(certainties: Iterable[ReachCertainty]) -> ReachCertainty:
    return weakest_certainty((ReachCertainty.DEFINITE, *certainties))


def _narrowest(scopes: Iterable[GrantScope]) -> GrantScope:
    return min(scopes, key=lambda scope: scope.width, default=GrantScope.UNDETERMINED)


def _unique(evidence: Iterable[GrantEvidence | None]) -> tuple[GrantEvidence, ...]:
    return tuple(dict.fromkeys(entry for entry in evidence if entry is not None))


def _is_assume(action: str) -> bool:
    return action.lower() == ASSUME_ROLE.lower()


def _detail(error: BaseException) -> str:
    text = f"{type(error).__name__}: {error}"
    return text if len(text) <= _DETAIL_LENGTH else text[: _DETAIL_LENGTH - 3] + "..."


class _Asked:
    """The answers about one role, each worked out once."""

    def __init__(self, role: RoleModel, questions: Questions) -> None:
        self.role = role
        self.questions = questions
        self.budget = StepBudget(ROLE_STEP_BUDGET)
        self._listed: dict[str, tuple[Cited, ...]] = {}
        self._answers: dict[tuple[str, str, str, bool], _Answer | None] = {}
        self._elsewhere: dict[tuple[str, PolicyValue, bool], _Answer | None] = {}
        self._admitted: dict[tuple[str, str], Admission] = {}
        self._denied: dict[tuple[str, str, str, bool], Admission] = {}
        self._denied_elsewhere: dict[tuple[str, PolicyValue], Admission] = {}
        # The literal patterns that matched a node: they name that node, not something
        # the input does not create
        self.named: set[str] = set()
        # The patterns that are confined to a node they matched: grants on that node,
        # however they are spelled, and no wildcard grants of the role
        self.confined: set[PolicyValue] = set()
        # A secret outside the input that ``name-??????`` names is the target the
        # pattern writes; by that text, its ARN with a reference for the characters AWS
        # adds, which is what a pattern is confined to (``RoleReaches._suffixed_outside``)
        self.suffixed: dict[PolicyValue, PolicyValue] = {}

    def listed(self, action: str) -> tuple[Cited, ...]:
        found = self._listed.get(action)
        if found is None:
            found = self.questions.listed(self.role, action, self.budget)
            self._listed[action] = found
        return found

    def allows(self, group: ActionGroup) -> tuple[str, ...]:
        """The actions of a group that a statement of the role may allow.

        A role can be assumed without a grant of its own, when the trust policy of the
        target names it; every other action needs a statement that allows it.
        """
        return tuple(
            action for action in group.actions if self.listed(action) or _is_assume(action)
        )

    def on(
        self,
        action: str,
        target: Target,
        where: _Where,
        *,
        arn: PolicyValue | None = None,
        assumed_role: RoleModel | None = None,
        unlisted: PathAssumption | None = None,
    ) -> _Answer | None:
        """The answer for ``action`` on one place of ``target``.

        ``arn`` is the ARN of a target that is a node: what a pattern has to be confined
        to for the grant to count as one written for that node.
        """
        key = (action, target.address, where.key, unlisted is not None)
        if key in self._answers:
            return self._answers[key]
        cited = self.questions.decide(
            self.role,
            action,
            where.resource,
            self.budget,
            node=where.node,
            parents=where.parents,
            under=where.under,
            assumed_role=assumed_role,
            resource_account=where.account,
        )
        answer = self._best(action, cited, target, unlisted, arn)
        if (
            cited is not None
            and assumed_role is not None
            and isinstance(assumed_role.trust.document, OpaquePolicy)
            and (answer is None or answer.certainty is ReachCertainty.UNKNOWN)
        ):
            # Only the trust policy of the role, which could not be read, says whether
            # the role lets this one in: not decided, and never "not allowed"
            answer = self._open_trust(action, assumed_role, where)
        self._answers[key] = answer
        return answer

    def _open_trust(self, action: str, assumed_role: RoleModel, where: _Where) -> _Answer:
        """The answer for assuming a role whose trust policy could not be read.

        Unknown, with the policy named. It says as well whether the role that asks
        allows the request for its part, so that the trust policy is the one thing left
        open (``Questions.allowed_but_for_trust``).
        """
        proven = self.questions.allowed_but_for_trust(
            self.role,
            action,
            where.resource,
            self.budget,
            node=where.node,
            parents=where.parents,
            under=where.under,
        )
        but_for = ReachCertainty.DEFINITE if proven else ReachCertainty.UNKNOWN
        part = Unread(UnreadKind.TRUST, assumed_role.trust, but_for)
        return _Answer(action, ReachCertainty.UNKNOWN, GrantScope.TARGET, None, unread=(part,))

    def elsewhere(
        self, action: str, resource: PolicyValue, unlisted: PathAssumption | None = None
    ) -> _Answer | None:
        """The answer for ``action`` on a resource that is no target."""
        key = (action, resource, unlisted is not None)
        if key in self._elsewhere:
            return self._elsewhere[key]
        cited = self.questions.decide(self.role, action, resource, self.budget)
        answer = self._best(action, cited, None, unlisted, None)
        self._elsewhere[key] = answer
        return answer

    def admitted(
        self, action: str, target: Target, where: _Where, policies: AttachedPolicies
    ) -> Admission:
        """Whether the resource policies of a node target let the role use ``action`` on it."""
        key = (action, target.address)
        found = self._admitted.get(key)
        if found is None:
            pin = CallerPin(policies.pin_operators, policies.pin_key)
            found = self.questions.admitted(
                self.role,
                action,
                where.resource,
                policies.of(target.address),
                pin,
                self.budget,
                node=where.node,
                parents=where.parents,
                under=where.under,
                maybe=[(found.policy, found.why) for found in policies.maybe_on(target.address)],
            )
            self._admitted[key] = found
        return found

    def denied(
        self, action: str, target: Target, where: _Where, policies: AttachedPolicies | None
    ) -> Admission:
        """Whether a Deny takes ``action`` away on one place of ``target`` (``Questions.denied``).

        With ``policies``, the resource policies of the node target are asked as well.
        """
        key = (action, target.address, where.key, policies is not None)
        found = self._denied.get(key)
        if found is None:
            attached: tuple[RolePolicy, ...] = ()
            maybe: list[tuple[RolePolicy, PathAssumption]] = []
            pin = None
            if policies is not None:
                attached = policies.of(target.address)
                maybe = [(item.policy, item.why) for item in policies.maybe_on(target.address)]
                pin = CallerPin(policies.pin_operators, policies.pin_key)
            found = self.questions.denied(
                self.role,
                action,
                where.resource,
                self.budget,
                node=where.node,
                parents=where.parents,
                under=where.under,
                policies=attached,
                pin=pin,
                maybe=maybe,
            )
            self._denied[key] = found
        return found

    def denied_elsewhere(self, action: str, resource: PolicyValue) -> Admission:
        """Whether a Deny takes ``action`` away on a resource that is no target."""
        key = (action, resource)
        found = self._denied_elsewhere.get(key)
        if found is None:
            found = self.questions.denied(self.role, action, resource, self.budget)
            self._denied_elsewhere[key] = found
        return found

    def _best(
        self,
        action: str,
        cited: tuple[Cited, ...] | None,
        target: Target | None,
        unlisted: PathAssumption | None,
        arn: PolicyValue | None,
    ) -> _Answer | None:
        """The statement to cite: the surest, of those the widest, of those the first.

        None when nothing readable allows the request: it is outside what the policies
        may allow, or only a policy that could not be read may allow it. Such a policy
        adds nothing to the reach; its role says that it was not evaluated in full.

        ``unlisted`` is set for an action without a resource type: a statement on ``*``
        counts as the evaluator says, any other one only under that assumption.
        """
        best: _Answer | None = None
        for entry in sorted(cited or (), key=lambda found: found.order):
            scope, shown = self._scope_of(entry, target, arn)
            if entry.certainty is not ReachCertainty.UNKNOWN and target is not None:
                self._note_named(entry, target)
            certainty = entry.certainty
            resting: tuple[PathAssumption, ...] = ()
            if unlisted is not None and not _on_everything(entry, self.questions):
                certainty = weakest_certainty((certainty, ReachCertainty.CONDITIONAL))
                resting = (unlisted,)
            if best is None or (certainty.rank, scope.width) > (
                best.certainty.rank,
                best.scope.width,
            ):
                evidence = None
                if certainty is not ReachCertainty.UNKNOWN:
                    evidence = entry.evidence(shown)
                best = _Answer(action, certainty, scope, evidence, resting if evidence else ())
        return best

    def _note_named(self, entry: Cited, target: Target) -> None:
        if target.kind is not TargetKind.NODE or entry.not_resource:
            return
        for pattern in entry.patterns:
            if self.questions.shape(pattern).kind is PatternKind.LITERAL:
                self.named.add(str(pattern))

    def is_confined(
        self, pattern: PolicyValue, arn: PolicyValue, kind: str, node: str = ""
    ) -> bool:
        """Whether text or a glob covers nothing but the resource of ``arn`` and what lies under it.

        The matcher says (``Questions.confined_to``), with what the ARN formats say
        lies under a resource of ``kind``. ``node`` is the address of the resource
        when it is a node of the input. A pattern that is confined to one resource is
        remembered: it is a grant on that resource and no wildcard grant.
        """
        if self.questions.shape(pattern).kind not in _CONFINABLE_KINDS:
            return False
        if not self.questions.confined_to(
            pattern,
            arn,
            self.budget,
            continued=continued_by(kind),
            sealed=bool(node) and self.questions.is_sealed(node),
        ):
            return False
        self.confined.add(pattern)
        return True

    def _scope_of(
        self, entry: Cited, target: Target | None, arn: PolicyValue | None
    ) -> tuple[GrantScope, str]:
        """The scope of a cited statement seen from a target, and the pattern to show."""
        if entry.not_resource:
            return GrantScope.UNSCOPED, f"NotResource: {_shown(entry.patterns)}"
        if entry.resource_less:
            # A statement of the target's own trust policy is about the target and nothing else
            return GrantScope.TARGET, ""
        if target is None:
            return GrantScope.UNSCOPED, _shown(entry.patterns[:1])
        widest: GrantScope | None = None
        shown = ""
        for pattern in entry.patterns:
            # Text or a glob that the matcher proves to cover this node and nothing
            # beside it is a grant on this node, as a reference to it is
            node = target.address if target.kind is TargetKind.NODE else ""
            confined = arn is not None and self.is_confined(
                pattern, self.suffixed.get(arn, arn), target.resource_kind, node
            )
            scope = grant_scope(
                pattern, target, confined=confined, shape=self.questions.shape(pattern)
            )
            if scope is None:
                # A pattern that matched although it is anchored to another node names
                # what lies under a parent of the target: every policy of an engine,
                # not this policy alone
                scope = GrantScope.UNSCOPED
            if widest is None or scope.width > widest.width:
                widest, shown = scope, str(pattern)
        if widest is None:
            return GrantScope.UNDETERMINED, ""
        return widest, shown


def _on_everything(entry: Cited, questions: Questions) -> bool:
    """Whether a cited statement names every resource: a pattern of it is ``*``."""
    if entry.not_resource:
        return False
    return any(
        questions.shape(pattern).kind is PatternKind.EVERYTHING for pattern in entry.patterns
    )


_GATE_TEXTS: Final[Mapping[Gate, str]] = {
    Gate.TARGET_USES_IAM_INBOUND_AUTH: (
        "The inbound auth of the target is not known; it is taken to accept requests "
        "signed with IAM credentials."
    ),
    Gate.TARGET_HAS_EXECUTION_ROLE: (
        "Whether the target has an execution role is not known; it is taken to have one."
    ),
}


class RoleReaches:
    """The reach of every role of one analysis, each worked out when first asked for."""

    def __init__(
        self,
        graph: InfraGraph,
        roles: RoleAssembly,
        catalog: CapabilityCatalog,
        arns: NodeArns,
        questions: Questions,
        policies: AttachedPolicies | None = None,
    ) -> None:
        self._nodes: dict[str, InfraNode] = graph.nodes
        # Whether something in the input may version any bucket; worked out once
        self._versioned_anywhere: bool | None = None
        self._roles = roles
        self._capabilities = tuple(catalog.capabilities())
        self._arns = arns
        self._questions = questions
        self._policies = policies if policies is not None else AttachedPolicies({})
        self._by_kind: dict[str, list[Target]] = {}
        for target in targets(graph, catalog):
            self._by_kind.setdefault(target.resource_kind, []).append(target)
        self._resources: dict[str, PolicyValue] = {}
        self._spelled: dict[str, PolicyValue] = {}
        self._related: dict[str, frozenset[str]] = {}
        self._children: dict[str, dict[str, list[Target]]] = {}
        self._by_spelling: dict[PolicyValue, str] | None = None
        self._trusting: dict[PolicyValue, list[str]] | None = None
        self._trust_unread: list[str] = []
        self._forms_of: dict[tuple[str, str], tuple[_Form, ...] | None] = {}
        self._reach: dict[str, RoleReach] = {}
        self._aside: dict[str, tuple[GrantSetAside, ...]] = {}
        # The policies of each policy engine, read once, and the answer for each gateway
        self._engines: PolicyEngines | None = None
        self._engine_of: dict[str, PathAssumption | None] = {}
        # Why iam:PassRole is not certain on some role of the input, by asking role
        self._taken: dict[str, tuple[PathAssumption, ...]] = {}
        # Every action a capability counts, on its targets and beside them, for telling
        # what a statement that was set aside would have given
        self._counted: tuple[tuple[str, frozenset[str]], ...] = tuple(
            (capability.id, _counted_actions(capability)) for capability in self._capabilities
        )

    def of(self, role: RoleModel) -> RoleReach:
        """What ``role`` holds. Never raises: a failure is a gap of the reach."""
        found = self._reach.get(role.address)
        if found is None:
            found = self._evaluate(role)
            self._reach[role.address] = found
        return found

    def set_aside(self, role: RoleModel) -> tuple[GrantSetAside, ...]:
        """The Allow statements of ``role`` that allow a call only when a service makes it.

        The ones ``Questions.set_aside`` names, each with the capabilities for which it
        allows at least one action the capability counts, on its targets or beside
        them, where the action element may match (``Tri.MAYBE`` counts: a grant that
        was read is not hidden because a value of it is unknown). A statement that
        allows no such action is left out. Sorted by policy label and position.
        """
        found = self._aside.get(role.address)
        if found is None:
            listed: list[GrantSetAside] = []
            for aside in self._questions.set_aside(role):
                statement = _statement_at(role, aside.policy, aside.statement_index)
                given = tuple(
                    sorted(
                        capability
                        for capability, actions in self._counted
                        if any(_acts(statement, action) for action in actions)
                    )
                )
                if given:
                    listed.append(
                        GrantSetAside(
                            role=aside.role,
                            policy=aside.policy,
                            statement_index=aside.statement_index,
                            service=aside.service,
                            capabilities=given,
                            text=aside.text,
                            sid=aside.sid,
                        )
                    )
            found = tuple(sorted(listed, key=lambda entry: (entry.policy, entry.statement_index)))
            self._aside[role.address] = found
        return found

    # -- one role ---------------------------------------------------------------------------

    def _evaluate(self, role: RoleModel) -> RoleReach:
        asked = _Asked(role, self._questions)
        held: list[Held] = []
        wildcards: list[WildcardHold] = []
        gaps: list[NotEvaluable] = []
        try:
            for capability in self._capabilities:
                found, wildcard = self._capability(asked, capability)
                held.extend(found)
                if wildcard is not None:
                    wildcards.append(wildcard)
        except LimitExceeded as error:
            gaps.append(self._gap(role, NotEvaluableReason.EVALUATION_LIMIT, error))
        except Exception as error:
            # A defect of the analysis, or of something it was handed, must be a gap
            # that every report shows and not a role without findings
            gaps.append(self._gap(role, NotEvaluableReason.ANALYSIS_ERROR, error))
        return RoleReach(tuple(held), tuple(wildcards), tuple(gaps))

    @staticmethod
    def _gap(role: RoleModel, reason: NotEvaluableReason, error: BaseException) -> NotEvaluable:
        return NotEvaluable(role.address, NotEvaluableKind.ROLE, reason, _detail(error))

    def _capability(
        self, asked: _Asked, capability: Capability
    ) -> tuple[list[Held], WildcardHold | None]:
        # A kind is worth asking about when a statement may allow an action of every
        # group the capability needs there
        kinds = [
            kind
            for kind in capability.target_kinds
            if (groups := capability.needs(kind)) and all(asked.allows(group) for group in groups)
        ]
        if not kinds:
            return [], None
        side = self._side(asked, capability)
        if side is None:
            return [], None

        found: dict[str, Held] = {}
        for kind in kinds:
            for target in self._candidates(asked, capability, kind):
                held = self._on(asked, capability, target, side)
                if held is not None:
                    found[target.address] = held
        ordered = [found[address] for address in sorted(found)]
        ordered.extend(self._external(asked, capability, kinds, side))
        return ordered, self._wildcard(asked, capability, kinds, side)

    # -- what a capability needs beside its target --------------------------------------------

    def _side(self, asked: _Asked, capability: Capability) -> _Side | None:
        """The way of the capability that holds best; None when none of them holds."""
        best: _Side | None = None
        for way in capability.ways or ((),):
            found = self._way(asked, way)
            if found is not None and (best is None or found.certainty.rank > best.certainty.rank):
                best = found
        return best

    def _way(self, asked: _Asked, way: Sequence[Elsewhere]) -> _Side | None:
        """None when something the way needs elsewhere is not allowed.

        Each action counts as ``second_permission`` folds it with the further actions
        the catalog records for it (``capabilities.FURTHER_ACTIONS``), as an action
        asked on the target does: a create is certain only where the role holds each
        of them for certain. Of the actions of a requirement the surest counts; of
        equally sure ones, one that needs nothing beside it, then by scope as
        ``_rank`` orders, then the first in the catalog's order.
        """
        certainties: list[ReachCertainty] = []
        evidence: list[GrantEvidence | None] = []
        assumptions: list[PathAssumption] = []
        for requirement in way:
            best: list[_Answer] | None = None
            best_rank: tuple[int, bool, int] | None = None
            for action in requirement.any_of:
                answers: list[_Answer] = []
                for resource in requirement.resources:
                    answer = asked.elsewhere(action, resource, requirement.unlisted)
                    if answer is None:
                        break
                    answers.append(answer)
                else:
                    further = [
                        FurtherAnswer(
                            open_question(item.without),
                            self._further_beside(asked, item, requirement.resources),
                        )
                        for item in catalog_data.second_permissions(action)
                    ]
                    denied = [
                        DeniedAnswer(
                            open_question(item.denied),
                            self._as_far_as_known(
                                item,
                                None,
                                _taken_together(
                                    asked.denied_elsewhere(item.further, resource)
                                    for resource in requirement.resources
                                ),
                            ),
                        )
                        for item in catalog_data.denying_actions(action)
                    ]
                    folded = second_permission(None, action, None, further, denied)
                    if folded is None:
                        continue
                    for assumption in folded.assumptions:
                        answers[0] = answers[0].under(assumption)
                    # The answers about the further actions count for certainty, not
                    # for the scope of the grant (``_scope``)
                    found = [*answers, *folded.beside]
                    certainty, width = _rank(found)
                    rank = (certainty, not folded.needed, width)
                    if best_rank is None or rank > best_rank:
                        best, best_rank = found, rank
            if best is None:
                return None
            certainties.extend(answer.certainty for answer in best)
            evidence.extend(answer.evidence for answer in best)
            assumptions.extend(entry for answer in best for entry in answer.assumptions)
        return _Side(_weakest(certainties), _unique(evidence), tuple(dict.fromkeys(assumptions)))

    # -- the targets to ask about -------------------------------------------------------------

    def _resource(self, target: Target) -> PolicyValue:
        """The ARN a target is asked about."""
        found = self._resources.get(target.address)
        if found is None:
            found = self._arns.arn(self._nodes[target.address])
            self._resources[target.address] = found
        return found

    def _written_out(self, address: str) -> PolicyValue:
        """The ARN of a node written out; see ``NodeArns.spelled``."""
        found = self._spelled.get(address)
        if found is None:
            found = self._arns.spelled(self._nodes[address])
            self._spelled[address] = found
        return found

    def _parents_of(self, address: str) -> frozenset[str]:
        """The other nodes the ARN of a node names: the policy engine of a policy.

        By reference, where the ARN is written out around the id of the node above;
        and by text, where the input states the ARN, or the part of it before the
        node's own id, and that text continues the stated ARN of another node.
        """
        found = self._related.get(address)
        if found is None:
            written = self._written_out(address)
            above = set(references_in(written))
            read = self._questions.read(written)
            first = read.segments[0] if read.segments else None
            stated = first.text if isinstance(first, Known) else ""
            if stated:
                above.update(node for node, rest in self._questions.stated.holders(stated) if rest)
            found = frozenset(above - {address})
            self._related[address] = found
        return found

    def _parents(self, target: Target) -> frozenset[str]:
        return self._parents_of(target.address)

    def _node_spelled(self, arn: PolicyValue) -> str:
        """The address of the node whose ARN, written out, is ``arn``; empty when none is.

        An ARN that is text is the node the input states that text for.
        """
        stated = self._questions.read(arn).text
        if stated:
            return self._questions.stated.node(stated)
        if self._by_spelling is None:
            self._by_spelling = {}
            for address in sorted(self._nodes):
                written = self._written_out(address)
                if len(written.segments) > 1:
                    self._by_spelling.setdefault(written, address)
        return self._by_spelling.get(arn, "")

    def _by_relation(self, kind: str) -> dict[str, list[Target]]:
        """The targets of a kind by each node they are related to."""
        index = self._children.get(kind)
        if index is None:
            index = {}
            for target in self._by_kind.get(kind, ()):
                for address in (target.address, *sorted(self._parents(target))):
                    index.setdefault(address, []).append(target)
            self._children[kind] = index
        return index

    def _trusted_by(self, role: RoleModel) -> list[str]:
        """The roles whose trust policy names ``role``, or may name it.

        Those whose trust policy names it by the reference of its ARN, and every other
        role whose trust policy could not be read: such a policy may name any role, and
        a role that is named needs no grant of its own. So each of them is asked about,
        and the answer is "not decided" (``_Asked._open_trust``), never silence.
        """
        if self._trusting is None:
            self._trusting = {}
            for other in self._roles.roles:
                if isinstance(other.trust.document, OpaquePolicy):
                    self._trust_unread.append(other.address)
                for principal in trusted_principals(other.trust.document):
                    self._trusting.setdefault(principal, []).append(other.address)
        named = self._trusting.get(role.arn, [])
        return [*named, *(other for other in self._trust_unread if other != role.address)]

    def _candidates(self, asked: _Asked, capability: Capability, kind: str) -> list[Target]:
        """The node targets of a kind the role's statements for the capability can be about.

        Every target of the kind when, for each group of actions, a statement of one of
        its actions can cover any node; otherwise the targets the statements are
        anchored to, with the targets whose ARN names such a node: for each group those
        of any of its actions, and over the groups those common to all.
        """
        index = self._by_relation(kind)
        known: dict[str, Target] = {}

        def about(action: str) -> set[str] | None:
            """The targets the statements for one action can be about; None for any."""
            anchors = _anchors(asked.listed(action), self._questions)
            if anchors is None:
                return None
            if _is_assume(action):
                anchors = anchors | set(self._trusted_by(asked.role))
            found: set[str] = set()
            for address in anchors:
                for target in index.get(address, ()):
                    known[target.address] = target
                    found.add(target.address)
            return found

        named: set[str] | None = None
        for group in capability.needs(kind):
            union: set[str] | None = set()
            for action in asked.allows(group):
                found = about(action)
                if found is None or union is None:
                    union = None
                else:
                    union |= found
            if union is not None:
                named = union if named is None else named & union
        if named is None:
            return sorted(self._by_kind.get(kind, ()), key=lambda target: target.address)
        return [known[address] for address in sorted(named)]

    # -- one target ---------------------------------------------------------------------------

    def _gates(
        self, capability: Capability, target: Target
    ) -> tuple[ReachCertainty, tuple[PathAssumption, ...]] | None:
        """What the gates of the target say; None when one says that the hop does not exist.

        Only the gates a fact of the target decides. Whose the target is depends on the
        entry, which the traversal decides, and the resource policy on the role and the
        action, which ``_unit`` asks.
        """
        certainty = ReachCertainty.DEFINITE
        assumptions: list[PathAssumption] = []
        for gate in capability.gates:
            text = _GATE_TEXTS.get(gate)
            if text is None:
                continue
            state = Tri.MAYBE
            if target.kind is TargetKind.NODE:
                state = gate_state(gate, self._nodes[target.address])
            if state is Tri.NO:
                return None
            if state is Tri.MAYBE:
                certainty = ReachCertainty.CONDITIONAL
                assumptions.append(PathAssumption(AssumptionKind.GATE, target.address, text))
        if capability.id == OPEN_GATEWAY_CAPABILITY and target.kind is TargetKind.NODE:
            # A call through a gateway also passes its policy engine, whose Cedar
            # policies are not evaluated
            engine = self.engine_assumption(target.address)
            if engine is not None:
                certainty = ReachCertainty.CONDITIONAL
                assumptions.append(engine)
        return certainty, tuple(assumptions)

    def engine_assumption(self, gateway: str) -> PathAssumption | None:
        """``policy_engine_assumption`` for one gateway of the graph, the policies indexed
        once per analysis and the answer kept per gateway. The hop that invokes a gateway
        and the hop an open gateway forwards both ask here."""
        if gateway not in self._engine_of:
            if self._engines is None:
                self._engines = PolicyEngines.of(self._nodes)
            self._engine_of[gateway] = policy_engine_assumption(
                self._nodes[gateway], self._nodes, self._engines
            )
        return self._engine_of[gateway]

    def _wheres(
        self, capability: Capability, target: Target, literal: PolicyValue | None
    ) -> list[_Where]:
        """Every resource the actions of a capability are asked on, for one target.

        ``literal`` is the ARN of a target the input does not create; a node target is
        asked about by the ARN the policies of the input refer to it by.
        """
        found: list[_Where] = []
        node = target.address if literal is None else ""
        parents = self._parents(target) if literal is None else frozenset()
        arn = self._resource(target) if literal is None else literal
        account = account_of(literal) if literal is not None else None
        for place in capability.places(target.resource_kind):
            found.append(self._where(place, arn, node, parents, account))
        return found

    def _where(
        self,
        place: Place,
        arn: PolicyValue,
        node: str,
        parents: frozenset[str],
        account: PolicyValue | None,
    ) -> _Where:
        if place.relation is Relation.ITSELF:
            return _Where("", arn, node, parents, account=account)
        if place.relation is Relation.UNDER:
            suffix = place.suffix if place.suffix is not None else PolicyValue(())
            under = PolicyValue((*arn.segments, *suffix.segments))
            return _Where(f"under {suffix}", under, node, parents, under=True, account=account)
        key = f"above {place.keep}"
        written = self._written_out(node) if node else arn
        above = cut_above(written, place.keep)
        if above is None:
            # What the target lies under cannot be named: only a wildcard covers it
            return _Where(key, PolicyValue.unresolved(), account=account)
        holder = self._node_spelled(above) if node else ""
        if holder:
            # The resource above is a node of the input: asked about as that node
            return _Where(
                key, self._arns.arn(self._nodes[holder]), holder, self._parents_of(holder)
            )
        return _Where(key, above, account=account)

    def _unit(
        self,
        asked: _Asked,
        capability: Capability,
        group: ActionGroup,
        action: str,
        target: Target,
        wheres: Sequence[_Where],
        literal: PolicyValue | None = None,
    ) -> list[_Answer] | None:
        """The answers for one action: on every place it is asked for the target.

        ``literal`` is the ARN of a target the input does not create.

        None when the action does not hold on the target: a place it is not allowed
        on, a resource policy that denies it, or an update that names a role without
        the permission to pass that role where the catalog does not let it count.
        """
        assumed = self._roles.get(target.address) if _is_assume(action) else None
        # What a pattern has to be confined to: the ARN written out, which shows what
        # of it AWS added to a stated name
        arn = self._written_out(target.address) if target.kind is TargetKind.NODE else literal
        answers: list[_Answer] = []
        for where in wheres:
            answer = asked.on(
                action, target, where, arn=arn, assumed_role=assumed, unlisted=group.unlisted
            )
            if answer is None:
                return None
            answers.append(answer)
        if not answers:
            return None
        passed = self._pass_role(asked, target) if action in group.with_pass_role else None
        further = [
            FurtherAnswer(
                open_question(item.without),
                self._further_on(asked, capability, item, target, wheres, arn),
            )
            for item in catalog_data.second_permissions(action)
        ]
        resource_policies = (
            self._policies
            if Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER in capability.gates
            and target.kind is TargetKind.NODE
            else None
        )
        denied = [
            DeniedAnswer(
                open_question(item.denied),
                self._as_far_as_known(
                    item,
                    target,
                    _taken_together(
                        asked.denied(item.further, target, where, resource_policies)
                        for where in wheres
                    ),
                ),
            )
            for item in catalog_data.denying_actions(action)
        ]
        folded = second_permission(group, action, passed, further, denied)
        if folded is None:
            return None
        for assumption in folded.assumptions:
            answers[0] = answers[0].under(assumption)
        answers.extend(folded.beside)
        if (
            Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER in capability.gates
            and target.kind is TargetKind.NODE
        ):
            admitted = asked.admitted(action, target, wheres[0], self._policies)
            if admitted.answer is Tri.NO:
                return None
            if admitted.set_aside:
                answers[0] = replace(answers[0], set_aside=admitted.set_aside)
            if admitted.answer is Tri.MAYBE:
                # The statements, policies and attachments it rests on, each by name
                for because in admitted.because:
                    answers[0] = answers[0].under(because)
                # One the input states and that could not be read is among the reasons
                unread = tuple(
                    Unread(UnreadKind.RESOURCE_POLICY, policy)
                    for policy in self._policies.unreadable_on(target.address)
                )
                if unread:
                    answers[0] = replace(answers[0], unread=(*answers[0].unread, *unread))
        return answers

    def _pass_role(self, asked: _Asked, target: Target) -> _Answer | None:
        """``iam:PassRole`` on the role a node target runs as; None when it is not allowed.

        A target whose role the input does not settle runs as each role it may be, and
        the permission has to hold for all of them. None for a target that is no node
        and for one the input binds no role to: nothing is shown then.
        """
        if target.kind is not TargetKind.NODE:
            return None
        bound = self._roles.roles_of(target.address)
        if not bound:
            return None
        found: list[_Answer] = []
        for role, binding in bound:
            role_target = Target(role.address, TargetKind.NODE, _ROLE_KIND)
            where = _Where("", role.arn, role.address, self._parents_of(role.address))
            answer = asked.on(PASS_ROLE, role_target, where)
            if answer is None:
                return None
            if binding.certainty is not ReachCertainty.DEFINITE:
                for assumption in binding.assumptions:
                    answer = answer.under(assumption)
            found.append(answer)
        weakest = min(found, key=lambda answer: answer.certainty.rank)
        resting = tuple(dict.fromkeys(entry for answer in found for entry in answer.assumptions))
        return replace(weakest, assumptions=resting, beside=True)

    def _further_on(
        self,
        asked: _Asked,
        capability: Capability,
        further: catalog_data.FurtherAction,
        target: Target,
        wheres: Sequence[_Where],
        arn: PolicyValue | None,
    ) -> _Answer | None:
        """A second permission of the catalog, for a path: where it is asked beside the action.

        On the target's places as the action is asked there (``AskedOn.THE_TARGET``), the
        role the target is, for ``sts:AssumeRole``, with its trust policy; on ``*``; or on
        a resource of its own type that the input does not name. On the target, the
        resource policy of a target that can carry one has to admit it as well, as it
        has to admit the action. None where it is not allowed. The answer is about
        another permission than the target's: ``beside``.
        """
        if further.asked_on is not catalog_data.AskedOn.THE_TARGET:
            return self._further_elsewhere(asked, further)
        # A further action of sts:AssumeRole is asked of the trust policy as well
        assumed = self._roles.get(target.address) if _is_assume(further.action) else None
        found: list[_Answer] = []
        for where in wheres:
            answer = asked.on(further.further, target, where, arn=arn, assumed_role=assumed)
            if answer is None:
                return None
            found.append(answer)
        if not found:
            return None
        weakest = min(found, key=lambda answer: answer.certainty.rank)
        resting = tuple(dict.fromkeys(entry for answer in found for entry in answer.assumptions))
        answer = replace(weakest, assumptions=resting, beside=True)
        if (
            Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER in capability.gates
            and target.kind is TargetKind.NODE
        ):
            admitted = asked.admitted(further.further, target, wheres[0], self._policies)
            if admitted.answer is Tri.NO:
                return None
            if admitted.answer is Tri.MAYBE:
                for because in admitted.because:
                    answer = answer.under(because)
        return answer

    def _further_beside(
        self,
        asked: _Asked,
        further: catalog_data.FurtherAction,
        resources: Sequence[PolicyValue],
    ) -> _Answer | None:
        """A second permission of an action asked beside the target (``Elsewhere``).

        Where it is asked on the target, on the resources the action itself is asked on
        (for a create, the ARN of what it makes), the weakest answer of them; elsewhere
        as for a path (``_further_elsewhere``). None where it is not allowed.
        """
        if further.asked_on is not catalog_data.AskedOn.THE_TARGET:
            return self._further_elsewhere(asked, further)
        found: list[_Answer] = []
        for resource in resources:
            answer = asked.elsewhere(further.further, resource)
            if answer is None:
                return None
            found.append(answer)
        if not found:
            return None
        weakest = min(found, key=lambda answer: answer.certainty.rank)
        resting = tuple(dict.fromkeys(entry for answer in found for entry in answer.assumptions))
        return replace(weakest, assumptions=resting, beside=True)

    def _further_elsewhere(
        self, asked: _Asked, further: catalog_data.FurtherAction
    ) -> _Answer | None:
        """A second permission asked on ``*`` or on a resource of its own type, unnamed."""
        if further.asked_on is catalog_data.AskedOn.ANY_RESOURCE:
            resource = PolicyValue.of("*")
        else:
            try:
                resource = spelled(arn_format_of(further.resource_type))
            except LookupError:
                return None
        answer = asked.elsewhere(further.further, resource)
        return replace(answer, beside=True) if answer is not None else None

    def _on(
        self,
        asked: _Asked,
        capability: Capability,
        target: Target,
        side: _Side,
        literal: PolicyValue | None = None,
    ) -> Held | None:
        """The hold of the capability on one target; None when it does not hold there."""
        gates = self._gates(capability, target)
        if gates is None:
            return None
        wheres = self._wheres(capability, target, literal)

        answers: list[_Answer] = []
        for group in capability.needs(target.resource_kind):
            best: list[_Answer] | None = None
            for action in asked.allows(group):
                unit = self._unit(asked, capability, group, action, target, wheres, literal)
                if unit is not None and (best is None or _rank(unit) > _rank(best)):
                    best = unit
            if best is None:
                return None
            answers.extend(best)
        if not answers:
            return None

        evidence: list[GrantEvidence | None] = [answer.evidence for answer in answers]
        assumptions = [entry for answer in answers for entry in answer.assumptions]
        evidence.extend(side.evidence)
        assumptions.extend(side.assumptions)
        service = capability.passes_role_to
        if service is not None:
            trust = self._trust(asked, target, service)
            if trust is None:
                return None
            answers.append(trust)
            evidence.append(trust.evidence)

        gate_certainty, gate_assumptions = gates
        # What the hold needs beside the answers about its actions
        certainties = [side.certainty, gate_certainty]
        assumptions.extend(gate_assumptions)
        # What no source settles about a target of this kind, and a target that is
        # there only under a condition of the template: conditional at most
        conditional = [capability.assumed(target.resource_kind)]
        if target.kind is TargetKind.NODE:
            conditional.append(while_it_exists(self._nodes[target.address]))
        for assumption in conditional:
            if assumption is not None:
                certainties.append(ReachCertainty.CONDITIONAL)
                assumptions.append(assumption)

        certainty = _weakest((*certainties, *(answer.certainty for answer in answers)))
        scope = _scope(answers)
        unread = tuple(dict.fromkeys(part for answer in answers for part in answer.unread))
        if certainty is ReachCertainty.UNKNOWN:
            # A trust policy that could not be read leaves the hold open. How surely
            # everything else holds is the weakest of the rest, with each answer that
            # policy keeps open counted as it would be if the policy allowed it
            rest = _weakest((*certainties, *(answer.but_for for answer in answers)))
            unread = tuple(
                replace(part, but_for=rest) if part.kind is UnreadKind.TRUST else part
                for part in unread
            )
            return Held(capability, target, certainty, scope, unread=unread)
        resting: tuple[PathAssumption, ...] = ()
        if certainty is ReachCertainty.CONDITIONAL:
            resting = tuple(dict.fromkeys(assumptions))
        aside = tuple(dict.fromkeys(entry for answer in answers for entry in answer.set_aside))
        return Held(capability, target, certainty, scope, _unique(evidence), resting, unread, aside)

    def _trust(self, asked: _Asked, target: Target, service: str) -> _Answer | None:
        """Whether the role that is passed trusts the service; None when it does not."""
        model = self._roles.get(target.address)
        unknown = _Answer(ASSUME_ROLE, ReachCertainty.UNKNOWN, GrantScope.TARGET, None, beside=True)
        if model is None:
            # Nothing is known of the trust policy of a role the input does not create
            return unknown
        if isinstance(model.trust.document, OpaquePolicy):
            # It may trust the service: not decided. Were it to trust it for certain,
            # this leg of the hop would be certain
            part = Unread(UnreadKind.TRUST, model.trust, ReachCertainty.DEFINITE)
            return replace(unknown, unread=(part,))
        cited = self._questions.trusts(model, service, asked.budget)
        if cited is None:
            return None
        best: Cited | None = None
        for entry in sorted(cited, key=lambda found: found.order):
            if best is None or entry.certainty.rank > best.certainty.rank:
                best = entry
        if best is None or best.certainty is ReachCertainty.UNKNOWN:
            return unknown
        return _Answer(
            ASSUME_ROLE, best.certainty, GrantScope.TARGET, best.evidence(""), beside=True
        )

    # -- what the input does not create -------------------------------------------------------

    def _external(
        self, asked: _Asked, capability: Capability, kinds: Sequence[str], side: _Side
    ) -> list[Held]:
        """One target for each scope that names something the input does not create.

        A literal ARN that matched no node and has the form of a target of the
        capability (``external_kind``) is asked about like a node, as the resource it
        names. A scope whose text is not known, and that names no node either, is one
        target of unknown certainty.
        """
        literal: dict[str, PolicyValue] = {}
        unknown: dict[str, PolicyValue] = {}
        actions = dict.fromkeys(
            action
            for kind in kinds
            for group in capability.needs(kind)
            for action in asked.allows(group)
        )
        for action in actions:
            for cited in asked.listed(action):
                if cited.not_resource:
                    continue
                for pattern in cited.patterns:
                    shape = asked.questions.shape(pattern)
                    kind = shape.kind
                    if kind is PatternKind.LITERAL:
                        literal.setdefault(str(pattern), pattern)
                    elif kind is PatternKind.GLOB:
                        # A glob that stays inside one resource the input does not
                        # create is a grant on that resource, and no wildcard grant
                        one = self._one_outside(asked, capability, kinds, pattern)
                        if one is not None:
                            literal.setdefault(str(one), one)
                    elif kind is PatternKind.UNKNOWN and not references_in(pattern):
                        # One that names a node was asked about that node
                        unknown.setdefault(str(pattern), pattern)
        held: list[Held] = []
        for text in sorted(literal):
            if not text or text in asked.named:
                continue
            named = external_kind(capability, literal[text], asked.questions, asked.budget)
            if named is None:
                # A resource of another type: an action of the capability lists it and
                # acts on something else
                continue
            target = Target(
                external_target_id(named, text), TargetKind.EXTERNAL, named, literal[text]
            )
            found = self._on(asked, capability, target, side, literal[text])
            if found is None:
                continue
            if found.certainty is ReachCertainty.DEFINITE and not in_own_account(literal[text]):
                # The evaluator takes the role and the resource to be in one account
                found = replace(
                    found,
                    certainty=ReachCertainty.CONDITIONAL,
                    assumptions=(*found.assumptions, other_account(target.address)),
                )
            held.append(found)
        label = "/".join(capability.target_kinds)
        for text in sorted(unknown):
            if text:
                target = Target(external_target_id(label, text), TargetKind.EXTERNAL, label)
                held.append(
                    Held(capability, target, ReachCertainty.UNKNOWN, GrantScope.UNDETERMINED)
                )
        return held

    def _one_outside(
        self, asked: _Asked, capability: Capability, kinds: Sequence[str], pattern: PolicyValue
    ) -> PolicyValue | None:
        """The one resource the input does not create that a glob is confined to; None for none.

        A glob that names what lies under one resource names that resource by the text
        before it: ``arn:aws:s3:::their-bucket/*`` is the objects of one bucket. The
        resource is the text of the pattern up to a character that starts something
        under a resource of the kind (``continued_by``), where that text holds no
        wildcard, is the ARN of a resource of the kind (``Questions.is_a``), and the
        pattern is confined to it (``Questions.confined_to``). ``other-*/*`` names no
        one bucket and stays a wildcard.

        A secret is named the same way by its name followed by a hyphen and as many
        question marks as AWS adds characters there (``_suffixed_outside``):
        ``secret:other/db-??????`` is the one secret ``other/db``, and it is the
        resource, written as the pattern writes it.
        """
        read = asked.questions.read(pattern)
        last = read.segments[-1] if read.segments else None
        if not isinstance(last, Known):
            return None
        before = read.segments[:-1]
        marks = [last.text.find(mark) for mark in "*?" if mark in last.text]
        if not marks or any(not isinstance(part, Known) and not part.ref for part in before):
            return None
        head = last.text[: min(marks)]
        for kind in kinds:
            form = capability.probe(kind)
            if form is not None and suffix_added(kind):
                one = self._suffixed_outside(asked, pattern, form, kind, (*before, Known(head)))
                if one is not None:
                    return one
            starts = continued_by(kind)
            if form is None or not starts:
                continue
            for cut, char in enumerate(head):
                if char not in starts:
                    continue
                one = PolicyValue.of(*before, head[:cut])
                if self._node_spelled(one):
                    # A node of the input, which was asked about as that node
                    return None
                if asked.questions.is_a(one, form, asked.budget) and asked.is_confined(
                    pattern, one, kind
                ):
                    return one
        return None

    def _suffixed_outside(
        self,
        asked: _Asked,
        pattern: PolicyValue,
        form: PolicyValue,
        kind: str,
        stem: tuple[Segment, ...],
    ) -> PolicyValue | None:
        """The one resource the input does not create that ``name-??????`` names; else None.

        ``stem`` is the pattern as ``_one_outside`` read it, up to its first wildcard.
        The stem ends in the hyphen that the characters AWS adds follow, is the start
        of the ARN of a resource of the kind (the stem and a sample of those characters
        is one, as ``external_kind`` reads a literal ARN: ``Questions.names`` does not
        rule it out), and the pattern is confined to the resource whose ARN is the stem
        and those characters (``Questions.confined_to``, which reads them from
        ``suffix_segment``). That the pattern is the stem and one question mark for
        each of those characters, and nothing else, is the rule of ``confined_to`` for
        a secret, and it is not checked twice. A pattern that was confined to a node
        already is about that node. The resource is returned as the pattern writes it,
        which is its one name.
        """
        if pattern in asked.confined:
            return None
        head = stem[-1]
        if not (isinstance(head, Known) and head.text.endswith("-")):
            # Without the hyphen the question marks stand for it as well, and no secret
            # has a name that is the stem: the pattern is a glob over others
            return None
        sample = PolicyValue.of(*stem, "x" * GENERATED_SUFFIX_LENGTH)
        if self._node_spelled(sample) or (
            asked.questions.names(sample, form, asked.budget) is Tri.NO
        ):
            return None
        whole = PolicyValue((*stem, suffix_segment(_OUTSIDE)))
        if not asked.is_confined(pattern, whole, kind):
            return None
        asked.suffixed[pattern] = whole
        return pattern

    # -- the role-level grant -----------------------------------------------------------------

    def _wildcard(
        self, asked: _Asked, capability: Capability, kinds: Sequence[str], side: _Side
    ) -> WildcardHold | None:
        """The capability held through wildcard grants on every action it needs, if it is.

        For one of its kinds: the surest, and of equally sure ones the first whose cited
        actions need no permission beside them. A group of actions is held by a wildcard when
        statements that are not confined to named resources allow one of its actions in
        every place the capability asks on, on resources of that kind (``_unscoped``).
        """
        if side.certainty is ReachCertainty.UNKNOWN:
            return None
        best: tuple[tuple[int, bool], WildcardHold] | None = None
        for kind in kinds:
            found = self._wildcard_on(asked, capability, kind, side)
            if found is None:
                continue
            hold, seconded = found
            # The surest; of equally sure ones, one whose cited action needs nothing
            # beside it, then the first kind
            rank = (hold.certainty.rank, not seconded)
            if best is None or rank > best[0]:
                best = (rank, hold)
        return best[1] if best is not None else None

    def _forms(self, capability: Capability, kind: str) -> tuple[_Form, ...] | None:
        """The ARN of a resource of a kind the input does not name, in each place asked on.

        ``Capability.probe`` written out for every place of the kind: the resource
        itself, what lies under it, what it lies under. None when the catalog knows no
        ARN format for the kind.
        """
        key = (capability.id, kind)
        if key not in self._forms_of:
            probe = capability.probe(kind)
            forms: tuple[_Form, ...] | None = None
            if probe is not None:
                found: dict[PolicyValue, _Form] = {}
                for place in capability.places(kind):
                    form = self._where(place, probe, "", frozenset(), None).resource
                    found.setdefault(form, _Form(form, place.relation is Relation.ABOVE))
                forms = tuple(found.values())
            self._forms_of[key] = forms
        return self._forms_of[key]

    def _confined_to_a_node(self, asked: _Asked, pattern: PolicyValue) -> bool:
        """Whether a glob is a grant on one node of the input and no wildcard grant.

        One that matched a node and is confined to it was found when the node was asked
        about. One that begins as a node does is held against that node here, so that
        the answer does not depend on whether a hop to the node exists.
        """
        if pattern in asked.confined:
            return True
        node = self._nodes.get(asked.questions.shape(pattern).node)
        if node is None:
            return False
        kind = kind_of(node) or node.resource_type
        return asked.is_confined(pattern, self._written_out(node.id), kind, node.id)

    def _covering(
        self, asked: _Asked, cited: Cited, form: _Form | None
    ) -> tuple[ReachCertainty, GrantEvidence, PathAssumption | None] | None:
        """How surely a statement grants its action on unnamed resources of the form ``form``.

        None when it does not: no pattern of it is a wildcard, every wildcard of it is
        confined to a node of the input, or none can name a resource of that form. A
        wildcard that provably names a resource of the form counts as the statement
        does. One of which that cannot be told counts as conditional, and the evidence
        says so (``Questions.names``). ``form`` is None when no ARN format is known:
        only ``*`` is known to cover such a resource.

        Where the form is that of what a target lies under (``_Form.shared``), a
        literal ARN of that form counts as well: one directory, vault or engine named
        by text holds every target under it, so it confines the grant to no one target.

        An exclusion (``NotResource``) grants its action on everything it does not
        name: it counts as it stands unless an excluded pattern covers every resource
        of the form, which takes the whole kind out.
        """
        questions, budget = asked.questions, asked.budget
        if cited.not_resource:
            if form is not None and any(
                questions.covers(pattern, form.arn, budget, excluded=True)
                for pattern in cited.patterns
            ):
                return None
            return cited.certainty, cited.evidence(f"NotResource: {_shown(cited.patterns)}"), None
        undecided: PolicyValue | None = None
        for pattern in cited.patterns:
            kind = questions.shape(pattern).kind
            if kind is PatternKind.EVERYTHING:
                return cited.certainty, cited.evidence(str(pattern)), None
            if kind is PatternKind.LITERAL:
                if form is not None and form.shared and questions.is_a(pattern, form.arn, budget):
                    return self._in_its_partition(asked, cited, pattern)
                continue
            if kind is not PatternKind.GLOB or self._confined_to_a_node(asked, pattern):
                continue
            named = Tri.MAYBE if form is None else questions.names(pattern, form.arn, budget)
            if named is Tri.YES:
                return self._in_its_partition(asked, cited, pattern)
            if named is Tri.MAYBE and undecided is None:
                undecided = pattern
        if undecided is None:
            return None
        # The open point is about what the finding is, not about what the statement
        # says of itself: it goes on the finding, beside the open points of the catalog
        certainty = weakest_certainty((cited.certainty, ReachCertainty.CONDITIONAL))
        return certainty, cited.evidence(str(undecided)), _may_name(undecided)

    @staticmethod
    def _in_its_partition(
        asked: _Asked, cited: Cited, pattern: PolicyValue
    ) -> tuple[ReachCertainty, GrantEvidence, PathAssumption | None]:
        """A statement that names resources of a kind by ``pattern``, as sure as it is.

        As sure as the statement, unless the pattern writes out a partition the input
        does not bind: it then grants something only if the input is deployed there,
        which is conditional and named (``Questions.partition_taken``).
        """
        taken = asked.questions.partition_taken(pattern)
        if taken is None:
            return cited.certainty, cited.evidence(str(pattern)), None
        certainty = weakest_certainty((cited.certainty, ReachCertainty.CONDITIONAL))
        return certainty, cited.evidence(str(pattern)), taken

    def _unscoped(
        self, asked: _Asked, action: str, forms: Sequence[_Form] | None
    ) -> (
        tuple[
            ReachCertainty,
            tuple[GrantEvidence, ...],
            tuple[Cited, ...],
            tuple[PathAssumption, ...],
        ]
        | None
    ):
        """The wildcard grants through which a role holds one action on unnamed resources.

        ``forms`` are the ARN forms the action is asked on (``_forms``), and the action
        has to be granted on each of them, by the same statement or by several: for
        each form the surest statement, and of equally sure ones the first. The answer
        is the weakest certainty among them, the statements as evidence, the
        statements themselves, and the patterns of which it could not be told whether
        they name such a resource, as what the answer rests on. None when a form is
        covered by no such grant.
        """
        certainties: list[ReachCertainty] = []
        evidence: list[GrantEvidence] = []
        statements: list[Cited] = []
        undecided: list[PathAssumption] = []
        for form in forms if forms is not None else (None,):
            best: tuple[ReachCertainty, GrantEvidence, PathAssumption | None, Cited] | None = None
            for cited in sorted(asked.listed(action), key=lambda found: found.order):
                if cited.certainty is ReachCertainty.UNKNOWN:
                    continue
                covering = self._covering(asked, cited, form)
                if covering is not None and (best is None or covering[0].rank > best[0].rank):
                    best = (*covering, cited)
            if best is None:
                return None
            certainties.append(best[0])
            evidence.append(best[1])
            statements.append(best[3])
            if best[2] is not None:
                undecided.append(best[2])
        return (
            _weakest(certainties),
            _unique(evidence),
            tuple(dict.fromkeys(statements)),
            tuple(dict.fromkeys(undecided)),
        )

    def _wildcard_on(
        self, asked: _Asked, capability: Capability, kind: str, side: _Side
    ) -> tuple[WildcardHold, bool] | None:
        """The wildcard hold of a capability on one kind, with everything it rests on.

        What makes the hold conditional beyond its statements is named, each by the
        assumption the catalog words for it: a scoped grant of an action without a
        resource type, an update that names a role without iam:PassRole for certain on
        every role (``second_permission``, with the iam:PassRole statement cited beside
        the grant where there is one), a kind of target no source settles, and what the
        capability needs beside its target. A conditional hold that names nothing cannot
        leave here. The second element says whether an action it cites needs a
        permission beside it.
        """
        forms = self._forms(capability, kind)
        certainties: list[ReachCertainty] = [side.certainty]
        evidence: list[GrantEvidence | None] = []
        resting: list[PathAssumption] = list(side.assumptions)
        # Whether an action the hold cites needs a permission beside it
        seconded = False
        for group in capability.needs(kind):
            chosen: (
                tuple[
                    tuple[int, bool],
                    ReachCertainty,
                    tuple[GrantEvidence, ...],
                    tuple[PathAssumption, ...],
                ]
                | None
            ) = None
            for action in asked.allows(group):
                found = self._unscoped(asked, action, forms)
                if found is None:
                    continue
                certainty, cited_as, statements, undecided = found
                reasons: list[PathAssumption] = list(undecided)
                if group.unlisted is not None and not all(
                    _on_everything(cited, asked.questions) for cited in statements
                ):
                    # A scoped grant of an action without a resource type
                    reasons.append(group.unlisted)
                # An update that names a role: on whichever role, since the finding has
                # no one target, folded in as for a path (``second_permission``)
                passed = self._pass_any_role(asked) if action in group.with_pass_role else None
                further = [
                    FurtherAnswer(
                        open_question(item.without), self._further_anywhere(asked, item, forms)
                    )
                    for item in catalog_data.second_permissions(action)
                ]
                denied = [
                    DeniedAnswer(
                        open_question(item.denied), self._denied_anywhere(asked, item, forms)
                    )
                    for item in catalog_data.denying_actions(action)
                ]
                folded = second_permission(group, action, passed, further, denied)
                if folded is None:
                    continue
                reasons.extend(folded.assumptions)
                certainty = weakest_certainty((certainty, folded.certainty))
                for beside in folded.beside:
                    cited_as = _unique((*cited_as, beside.evidence))
                    reasons.extend(beside.assumptions)
                    certainty = weakest_certainty((certainty, beside.certainty))
                if reasons:
                    certainty = weakest_certainty((certainty, ReachCertainty.CONDITIONAL))
                # The surest action; of equally sure ones, one that needs nothing beside
                # it, then the first in the catalog's order
                rank = (certainty.rank, not folded.needed)
                if chosen is None or rank > chosen[0]:
                    chosen = (rank, certainty, cited_as, tuple(reasons))
            if chosen is None:
                return None
            seconded = seconded or not chosen[0][1]
            certainties.append(chosen[1])
            evidence.extend(chosen[2])
            resting.extend(chosen[3])
        open_point = capability.assumed(kind)
        if open_point is not None:
            certainties.append(ReachCertainty.CONDITIONAL)
            resting.append(open_point)
        if not evidence:
            return None
        certainty = _weakest(certainties)
        cited = _unique((*evidence, *side.evidence))
        if certainty is not ReachCertainty.CONDITIONAL:
            return WildcardHold(capability.id, certainty, cited), seconded
        if not resting and not any(entry.assumptions for entry in cited):
            resting.append(_NOT_FOR_CERTAIN)
        hold = WildcardHold(capability.id, certainty, cited, tuple(dict.fromkeys(resting)))
        return hold, seconded

    def _pass_any_role(self, asked: _Asked) -> _Answer | None:
        """``iam:PassRole`` for a role-level finding, which has no one target: on any role.

        The role an update names is the role of the target it changes, and a role-level
        finding has no one target, so the permission counts for certain only where it
        holds for certain on every role: the evaluator's answer for the ARN of a role
        the input does not name (``_role_forms``) is definite, which a pattern that
        covers every role with no condition and nothing unresolved gives. Where it is
        not, the statement through which the role holds the permission on roles it does
        not name (``_unscoped``) is the answer, conditional at most and with what it
        rests on; a pattern on some names only (``role/*BedrockAgentCore*``) does not
        show that the target's role is among them. None when no statement allows it on
        a role the input does not name.
        """
        forms = _role_forms()
        if forms is None:
            return None
        every = asked.elsewhere(PASS_ROLE, forms[0].arn)
        if every is not None and every.certainty is ReachCertainty.DEFINITE:
            taken = self._pass_role_taken(asked)
            if not taken:
                return replace(every, beside=True)
            # Allowed for certain on a role the input does not name, and not on one it
            # does: conditional, with what takes it away there
            return replace(
                every,
                certainty=ReachCertainty.CONDITIONAL,
                assumptions=tuple(dict.fromkeys((*every.assumptions, *taken))),
                beside=True,
            )
        found = self._unscoped(asked, PASS_ROLE, forms)
        if found is None:
            return None
        certainty, cited_as, _, undecided = found
        return _Answer(
            PASS_ROLE,
            weakest_certainty((certainty, ReachCertainty.CONDITIONAL)),
            GrantScope.UNSCOPED,
            cited_as[0] if cited_as else None,
            assumptions=undecided,
            beside=True,
        )

    def _as_far_as_known(
        self, further: catalog_data.FurtherAction, target: Target | None, found: Admission
    ) -> Admission:
        """A Deny that applies for certain, as far as the requests it is known to stop go.

        AWS's sentence on a Deny of ``s3:DeleteObjectVersion`` is about unversioned
        objects (``catalog_data.DenyStops.UNVERSIONED_OBJECTS``): on a bucket the input
        does not show to be unversioned, and where there is no one bucket, such a Deny
        makes the delete conditional, naming it and the open point
        ``FurtherAction.versioned``, and takes nothing away.
        """
        if found.answer is not Tri.NO or further.stops is catalog_data.DenyStops.EVERY:
            return found
        if target is not None and target.kind is TargetKind.NODE:
            if self._shows_unversioned(target.address):
                return found
        return Admission(Tri.MAYBE, (*found.because, open_question(further.versioned)))

    def _shows_unversioned(self, address: str) -> bool:
        """Whether the input shows the bucket at ``address`` to have never been versioned.

        Only a bucket whose versioning is absent, which the input positively shows
        (``ValueState.ABSENT``), and where nothing in the input implies or may imply
        that it is versioned: no Object Lock on the bucket (``_BUCKET_OBJECT_LOCK_PATHS``),
        no replication rule anywhere (``_BUCKET_REPLICATION_PATHS``) and no separate
        resource that may version a bucket (``_BUCKET_VERSIONED_BY_TYPES``). A Terraform
        plan reads the bucket's ``versioning`` from the provider, unknown until apply,
        and a suspended bucket was versioned once.
        """
        node = self._nodes.get(address)
        if node is None or node.resource_type != _BUCKET_TYPE:
            return False
        if self._versioned_anywhere is None:
            self._versioned_anywhere = any(
                other.resource_type in _BUCKET_VERSIONED_BY_TYPES
                or (
                    other.resource_type == _BUCKET_TYPE
                    and any(_may_be_set(other, path) for path in _BUCKET_REPLICATION_PATHS)
                )
                for other in self._nodes.values()
            )
        if self._versioned_anywhere:
            return False
        if any(_may_be_set(node, path) for path in _BUCKET_OBJECT_LOCK_PATHS):
            return False
        return all(
            node.attribute_state(path) is ValueState.ABSENT for path in _BUCKET_VERSIONING_PATHS
        )

    def _denied_anywhere(
        self, asked: _Asked, further: catalog_data.FurtherAction, forms: Sequence[_Form] | None
    ) -> Admission:
        """Whether a Deny of a deny-only further action applies, for a role-level finding.

        Asked on the ARN forms of the kind (``_forms``), as the action itself is. A kind
        with no ARN form has no resource to ask on: a Deny of the further action, or a
        permissions boundary, of the role may then apply (``_may_take_away``).
        """
        if forms is None:
            if not _may_take_away(asked.role, further.further):
                return Admission(Tri.YES)
            return Admission(
                Tri.MAYBE,
                (
                    PathAssumption(
                        AssumptionKind.LIMITED_BY,
                        asked.role.address,
                        f"The policies of the role may deny {further.further}.",
                    ),
                ),
            )
        return self._as_far_as_known(
            further,
            None,
            _taken_together(asked.denied_elsewhere(further.further, form.arn) for form in forms),
        )

    def _further_anywhere(
        self, asked: _Asked, further: catalog_data.FurtherAction, forms: Sequence[_Form] | None
    ) -> _Answer | None:
        """A second permission of the catalog, for a role-level finding: on any resource.

        On the ARN forms of the kind (``_forms``) where it is asked on the target, through
        the statement that grants it on all of them (``_unscoped``), as the action itself
        is; elsewhere as for a path (``_further_elsewhere``). None where it is not allowed.
        """
        if further.asked_on is not catalog_data.AskedOn.THE_TARGET:
            return self._further_elsewhere(asked, further)
        found = self._unscoped(asked, further.further, forms)
        if found is None:
            return None
        certainty, cited_as, _, undecided = found
        return _Answer(
            further.further,
            certainty,
            GrantScope.UNSCOPED,
            cited_as[0] if cited_as else None,
            assumptions=undecided,
            beside=True,
        )

    def _pass_role_taken(self, asked: _Asked) -> tuple[PathAssumption, ...]:
        """Why ``iam:PassRole`` is not certain on some role of the input; empty when it is.

        Asked only once the permission is certain on a role the input does not name
        (``_pass_any_role``): a pattern that covers every role then covers each role of
        the input as well, and only a Deny or the permissions boundary can take it away
        there. A role with neither is not asked about each role. Otherwise each role of
        the input is asked about, as a path asks about the role its target runs as
        (``_pass_role``): a Deny that applies for certain is named by
        ``Questions.denied_by``, one that may apply by what the answer rests on.
        """
        role = asked.role
        if role.address in self._taken:
            return self._taken[role.address]
        found: list[PathAssumption] = []
        if _may_take_away(role, PASS_ROLE):
            for other in self._roles.roles:
                other_target = Target(other.address, TargetKind.NODE, _ROLE_KIND)
                parents = self._parents_of(other.address)
                where = _Where("", other.arn, other.address, parents)
                answer = asked.on(PASS_ROLE, other_target, where)
                if answer is None:
                    denied = self._questions.denied_by(
                        role,
                        PASS_ROLE,
                        other.arn,
                        asked.budget,
                        node=other.address,
                        parents=parents,
                    )
                    found.extend(
                        denied
                        or (
                            PathAssumption(
                                AssumptionKind.LIMITED_BY,
                                other.address,
                                f"{PASS_ROLE} is not allowed on {other.address}.",
                            ),
                        )
                    )
                elif answer.certainty is not ReachCertainty.DEFINITE:
                    stated = answer.evidence.assumptions if answer.evidence is not None else ()
                    found.extend((*stated, *answer.assumptions))
        taken = tuple(dict.fromkeys(found))
        self._taken[role.address] = taken
        return taken


# What a conditional hold rests on when nothing else names it. Every way a hold becomes
# conditional names its reason, so this is never shown; it is there so that a finding
# is never conditional without a word about why.
_NOT_FOR_CERTAIN: Final = PathAssumption(
    AssumptionKind.LIMITED_BY,
    "",
    "The statements of the role do not show for certain that the grant holds.",
)

# The address the characters AWS adds to the name of a resource outside the input are
# read under (``access_adapters.suffix_segment``): no node of the input has it
_OUTSIDE: Final = "<outside the input>"


_ROLE_FORMS: list[tuple[_Form, ...] | None] = []


def _taken_together(answers: Iterable[Admission]) -> Admission:
    """The answers about a Deny on several places, as one: ``NO`` if any is, ``MAYBE`` if any
    is, with all they rest on, else ``YES``."""
    because: list[PathAssumption] = []
    maybe = False
    for answer in answers:
        if answer.answer is Tri.NO:
            return answer
        if answer.answer is Tri.MAYBE:
            maybe = True
            because.extend(answer.because)
    if not maybe:
        return Admission(Tri.YES)
    return Admission(Tri.MAYBE, tuple(dict.fromkeys(because)))


def _may_be_set(node: InfraNode, path: str) -> bool:
    """Whether the property of ``node`` at ``path`` is, or may be, set to something.

    Not where the input shows that it is not: the property is absent, it is known
    ``false`` (a boolean, as the JSON text of the value), or it is a known empty list or
    mapping (how a plan states a block that is not there). Anything else, a value
    decided later or one option of ``Fn::If`` included, may set it.
    """
    value = node.attribute(path)
    if value is None:
        return False
    if node.attribute_state(path) is not ValueState.KNOWN:
        return True
    if isinstance(value, Scalar):
        return (value.text or "").lower() != "false"
    if isinstance(value, ListValue):
        return bool(value.items)
    if isinstance(value, MapValue):
        return bool(value.entries)
    return True


def _may_take_away(role: RoleModel, action: str) -> bool:
    """Whether a policy of ``role`` may take ``action`` away: a Deny of it, or a boundary.

    A Deny statement counts when its action element may apply to ``action`` (``_acts``:
    a wildcard, or a ``NotAction`` that does not leave it out), in any way the
    conditions of the template can fall. Over-approximate by design: True sends
    ``_pass_role_taken`` to ask about each role. A policy that could not be read and
    may deny already keeps the answer on a role the input does not name from being
    definite, so it never gets here.
    """
    if role.boundary is not None:
        return True
    return any(
        isinstance(document, Policy)
        and any(
            statement.effect is Effect.DENY and _acts(statement, action)
            for statement in document.statements
        )
        for policy in role.identity
        for document in (policy.document, *policy.alternatives)
    )


def _role_forms() -> tuple[_Form, ...] | None:
    """The ARN of a role the input does not name; None when the reference has no format."""
    if not _ROLE_FORMS:
        try:
            _ROLE_FORMS.append((_Form(spelled(arn_format_of(_IAM_ROLE))),))
        except LookupError:
            _ROLE_FORMS.append(None)
    return _ROLE_FORMS[0]


def _may_name(pattern: PolicyValue) -> PathAssumption:
    """Why a wildcard of which it cannot be told whether it names a kind is conditional."""
    return PathAssumption(
        AssumptionKind.REFERENCE_VALUE,
        str(pattern),
        f"Whether the pattern {pattern} can name a resource of this kind cannot be told "
        "from the pattern; it is taken to name one.",
    )


def external_kind(
    capability: Capability, literal: PolicyValue, questions: Questions, budget: StepBudget
) -> str | None:
    """The kind of target a literal ARN is, when the capability applies to such a resource.

    A statement that names a resource by text which is no node of the input reaches
    something the input does not create. It is a target of the capability only when it
    can be the ARN of a resource of one of the capability's kinds: the first kind
    whose ARN form (``Capability.probe``) the matcher does not rule out for it. The
    ARN of a gateway is no memory, and the ARN of a workload identity directory is no
    workload identity. The text is compared as the evaluator reads it, so an ARN that
    a template writes with the partition, region and account of the stack is read as
    the same ARN typed out is. A kind the catalog knows no ARN format for cannot be
    ruled out. None for text that is no target of the capability.
    """
    for kind in capability.target_kinds:
        probe = capability.probe(kind)
        if probe is None or questions.names(literal, probe, budget) is not Tri.NO:
            return kind
    return None


def _scope(answers: Sequence[_Answer]) -> GrantScope:
    """The scope of a group of answers: the narrowest of those about the target."""
    return _narrowest(answer.scope for answer in answers if not answer.beside)


def _rank(answers: Sequence[_Answer]) -> tuple[int, int]:
    """How good a group of answers is: by its weakest certainty, then its narrowest scope."""
    certainty = _weakest(answer.certainty for answer in answers)
    return certainty.rank, _scope(answers).width


def _anchors(listed: Sequence[Cited], questions: Questions) -> set[str] | None:
    """The nodes the statements name; None when one can cover any node.

    A pattern anchored to a node names that node, by reference or by the text the
    input states for its ARN. A pattern that cannot be classified may still name nodes
    (the id of an engine and the id of one of its policies); it is asked about those,
    and the evaluator says whether it matches.
    """
    named: set[str] = set()
    for cited in listed:
        if cited.not_resource:
            return None
        for pattern in cited.patterns:
            shape = questions.shape(pattern)
            if shape.kind in _WIDE_KINDS:
                return None
            if shape.kind is PatternKind.ANCHORED:
                named.add(shape.node)
            else:
                named.update(references_in(pattern))
    return named


def _counted_actions(capability: Capability) -> frozenset[str]:
    """Every action ``capability`` counts: of its groups on every kind, and of its ways."""
    on_targets = (
        action
        for kind in capability.target_kinds
        for group in capability.needs(kind)
        for action in group.actions
    )
    beside = (action for way in capability.ways for need in way for action in need.any_of)
    return frozenset((*on_targets, *beside))


def _statement_at(role: RoleModel, label: str, index: int) -> Statement:
    """The statement at ``index`` of the identity policy ``label`` of ``role``.

    ``Questions.set_aside`` names a statement by the label of its policy and its
    position in the document as the input gives it, which is the document the role
    holds.
    """
    policy = role.policy(label)
    if policy is None or not isinstance(policy.document, Policy):
        raise LookupError(f"role {role.address!r} has no readable policy {label!r}")
    statements = policy.document.statements
    if not 0 <= index < len(statements):
        raise LookupError(f"policy {label!r} of {role.address!r} has no statement {index}")
    return statements[index]


def _acts(statement: Statement, action: str) -> bool:
    """Whether the action element of ``statement`` may apply to ``action``."""
    matched = any_of(match_action(pattern, action) for pattern in statement.actions)
    if statement.not_action:
        matched = negate(matched)
    return matched is not Tri.NO

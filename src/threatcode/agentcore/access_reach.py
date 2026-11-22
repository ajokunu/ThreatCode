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

- whether a pattern that matched a node is confined to that node (``_Asked._scope_of``):
  a literal ARN that names the node and the ARN of the node followed by a wildcard are
  grants on that node, as a reference to it is;
- whether a wildcard can name a target of a capability at all (``_unscoped``): the
  role-level finding is raised for the capabilities whose targets the pattern can
  name, in every place the capability asks on, and for no other.

A role that the evaluator cannot finish (``EVALUATION_LIMIT``) or that the analysis
fails on (``ANALYSIS_ERROR``) keeps what was worked out before the failure and says
that it is not the whole of it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final

from threatcode.agentcore.access import (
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
    arn_format_of,
    cut_above,
    spelled,
    while_it_exists,
)
from threatcode.agentcore.access_iam import (
    ASSUME_ROLE,
    PASS_ROLE,
    ROLE_STEP_BUDGET,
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
from threatcode.iam.match import Tri
from threatcode.iam.policy import PolicyValue
from threatcode.iam.roles import RoleAssembly, RoleModel
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import (
    AssumptionKind,
    GrantEvidence,
    PathAssumption,
    ReachCertainty,
    weakest_certainty,
)

__all__ = ["Held", "RoleReach", "RoleReaches", "WildcardHold", "external_kind"]

_DETAIL_LENGTH: Final = 200
_WILDCARD_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB)
# What can be confined to one node without being a reference to it: text, and a glob
_CONFINABLE_KINDS: Final = (PatternKind.LITERAL, PatternKind.GLOB)
_WIDE_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB, PatternKind.LITERAL)
_ROLE_KIND: Final = "aws_iam_role"
# The IAM resource type of a role, as the vendored service reference names it
_IAM_ROLE: Final = "iam:role"


@dataclass(frozen=True)
class Held:
    """A role holds a capability on a target.

    ``certainty`` is that of the weakest thing the hold needs that is the same for
    every principal: the grants and the gates of the target. ``scope`` is that of the
    grants on the target. ``evidence`` lists the statements, one per action and
    resource asked; it is empty exactly when the certainty is unknown, which is
    inventory and cites nothing. ``assumptions`` are those of the gates.
    """

    capability: Capability
    target: Target
    certainty: ReachCertainty
    scope: GrantScope
    evidence: tuple[GrantEvidence, ...] = ()
    assumptions: tuple[PathAssumption, ...] = ()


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
    scope of the hop.
    """

    action: str
    certainty: ReachCertainty
    scope: GrantScope
    evidence: GrantEvidence | None
    assumptions: tuple[PathAssumption, ...] = ()
    beside: bool = False

    def under(self, assumption: PathAssumption) -> _Answer:
        """The answer where it holds only under ``assumption``: conditional at most."""
        certainty = weakest_certainty((self.certainty, ReachCertainty.CONDITIONAL))
        resting = tuple(dict.fromkeys((*self.assumptions, assumption)))
        return replace(self, certainty=certainty, assumptions=resting)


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
        self._admitted: dict[tuple[str, str], Tri] = {}
        # The literal patterns that matched a node: they name that node, not something
        # the input does not create
        self.named: set[str] = set()
        # The patterns that are confined to a node they matched: grants on that node,
        # however they are spelled, and no wildcard grants of the role
        self.confined: set[PolicyValue] = set()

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
        self._answers[key] = answer
        return answer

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
    ) -> Tri:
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
            )
            if found is Tri.YES and policies.anywhere:
                # A policy the input attaches somewhere it does not settle may be here
                found = Tri.MAYBE
            self._admitted[key] = found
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

    def is_confined(self, pattern: PolicyValue, arn: PolicyValue) -> bool:
        """Whether text or a glob covers nothing but the node of ``arn`` and what continues it.

        The matcher says (``Questions.confined_to``). A pattern that is confined to a
        node is remembered: it is a grant on that node and no wildcard grant.
        """
        if self.questions.shape(pattern).kind not in _CONFINABLE_KINDS:
            return False
        if not self.questions.confined_to(pattern, arn, self.budget):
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
            confined = arn is not None and self.is_confined(pattern, arn)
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
_RESOURCE_POLICY_TEXT: Final = (
    "A resource policy that is or may be attached to the target may deny the request; it "
    "is taken not to."
)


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
        self._forms_of: dict[tuple[str, str], tuple[_Form, ...] | None] = {}
        self._reach: dict[str, RoleReach] = {}

    def of(self, role: RoleModel) -> RoleReach:
        """What ``role`` holds. Never raises: a failure is a gap of the reach."""
        found = self._reach.get(role.address)
        if found is None:
            found = self._evaluate(role)
            self._reach[role.address] = found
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
        """None when something the way needs elsewhere is not allowed."""
        certainties: list[ReachCertainty] = []
        evidence: list[GrantEvidence | None] = []
        assumptions: list[PathAssumption] = []
        for requirement in way:
            best: list[_Answer] | None = None
            for action in requirement.any_of:
                answers: list[_Answer] = []
                for resource in requirement.resources:
                    answer = asked.elsewhere(action, resource, requirement.unlisted)
                    if answer is None:
                        break
                    answers.append(answer)
                else:
                    if best is None or _rank(answers) > _rank(best):
                        best = answers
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
        and by text, where the input states the ARN and it continues the stated ARN of
        another node.
        """
        found = self._related.get(address)
        if found is None:
            written = self._written_out(address)
            above = set(references_in(written))
            stated = self._questions.read(written).text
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
        """The roles whose trust policy names ``role`` by the reference of its ARN."""
        if self._trusting is None:
            self._trusting = {}
            for other in self._roles.roles:
                for principal in trusted_principals(other.trust.document):
                    self._trusting.setdefault(principal, []).append(other.address)
        return self._trusting.get(role.arn, [])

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
        return certainty, tuple(assumptions)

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
    ) -> list[_Answer] | None:
        """The answers for one action: on every place it is asked for the target.

        None when the action does not hold on the target: a place it is not allowed
        on, a resource policy that denies it, or an update that names a role without
        the permission to pass that role where the catalog does not let it count.
        """
        assumed = self._roles.get(target.address) if _is_assume(action) else None
        # What a pattern has to be confined to: the ARN written out, which shows what
        # of it AWS added to a stated name
        arn = self._written_out(target.address) if target.kind is TargetKind.NODE else None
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
        if action in group.with_pass_role:
            passed = self._pass_role(asked, target)
            if passed is not None and passed.certainty is not ReachCertainty.UNKNOWN:
                answers.append(passed)
            elif group.without_pass_role is None:
                return None
            else:
                answers[0] = answers[0].under(group.without_pass_role)
        if (
            Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER in capability.gates
            and target.kind is TargetKind.NODE
        ):
            admitted = asked.admitted(action, target, wheres[0], self._policies)
            if admitted is Tri.NO:
                return None
            if admitted is Tri.MAYBE:
                gate = PathAssumption(AssumptionKind.GATE, target.address, _RESOURCE_POLICY_TEXT)
                answers[0] = answers[0].under(gate)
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
                unit = self._unit(asked, capability, group, action, target, wheres)
                if unit is not None and (best is None or _rank(unit) > _rank(best)):
                    best = unit
            if best is None:
                return None
            answers.extend(best)
        if not answers:
            return None

        certainties = [answer.certainty for answer in answers]
        evidence: list[GrantEvidence | None] = [answer.evidence for answer in answers]
        assumptions = [entry for answer in answers for entry in answer.assumptions]
        certainties.append(side.certainty)
        evidence.extend(side.evidence)
        assumptions.extend(side.assumptions)
        service = capability.passes_role_to
        if service is not None:
            trust = self._trust(asked, target, service)
            if trust is None:
                return None
            certainties.append(trust.certainty)
            evidence.append(trust.evidence)

        gate_certainty, gate_assumptions = gates
        certainties.append(gate_certainty)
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

        certainty = _weakest(certainties)
        scope = _scope(answers)
        if certainty is ReachCertainty.UNKNOWN:
            return Held(capability, target, certainty, scope)
        resting: tuple[PathAssumption, ...] = ()
        if certainty is ReachCertainty.CONDITIONAL:
            resting = tuple(dict.fromkeys(assumptions))
        return Held(capability, target, certainty, scope, _unique(evidence), resting)

    def _trust(self, asked: _Asked, target: Target, service: str) -> _Answer | None:
        """Whether the role that is passed trusts the service; None when it does not."""
        model = self._roles.get(target.address)
        unknown = _Answer(ASSUME_ROLE, ReachCertainty.UNKNOWN, GrantScope.TARGET, None)
        if model is None:
            # Nothing is known of the trust policy of a role the input does not create
            return unknown
        cited = self._questions.trusts(model, service, asked.budget)
        if cited is None:
            return None
        best: Cited | None = None
        for entry in sorted(cited, key=lambda found: found.order):
            if best is None or entry.certainty.rank > best.certainty.rank:
                best = entry
        if best is None or best.certainty is ReachCertainty.UNKNOWN:
            return unknown
        return _Answer(ASSUME_ROLE, best.certainty, GrantScope.TARGET, best.evidence(""))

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
                    kind = asked.questions.shape(pattern).kind
                    if kind is PatternKind.LITERAL:
                        literal.setdefault(str(pattern), pattern)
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
            target = Target(external_target_id(named, text), TargetKind.EXTERNAL, named)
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

    # -- the role-level grant -----------------------------------------------------------------

    def _wildcard(
        self, asked: _Asked, capability: Capability, kinds: Sequence[str], side: _Side
    ) -> WildcardHold | None:
        """The capability held through wildcard grants on every action it needs, if it is.

        For one of its kinds: the surest. A group of actions is held by a wildcard when
        statements that are not confined to named resources allow one of its actions in
        every place the capability asks on, on resources of that kind (``_unscoped``).
        """
        if side.certainty is ReachCertainty.UNKNOWN:
            return None
        best: WildcardHold | None = None
        for kind in kinds:
            found = self._wildcard_on(asked, capability, kind, side)
            if found is not None and (best is None or found.certainty.rank > best.certainty.rank):
                best = found
        return best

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
        return node is not None and asked.is_confined(pattern, self._written_out(node.id))

    def _covering(
        self, asked: _Asked, cited: Cited, form: _Form | None
    ) -> tuple[ReachCertainty, GrantEvidence] | None:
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
            return cited.certainty, cited.evidence(f"NotResource: {_shown(cited.patterns)}")
        undecided: PolicyValue | None = None
        for pattern in cited.patterns:
            kind = questions.shape(pattern).kind
            if kind is PatternKind.EVERYTHING:
                return cited.certainty, cited.evidence(str(pattern))
            if kind is PatternKind.LITERAL:
                if form is not None and form.shared and questions.is_a(pattern, form.arn, budget):
                    return cited.certainty, cited.evidence(str(pattern))
                continue
            if kind is not PatternKind.GLOB or self._confined_to_a_node(asked, pattern):
                continue
            named = Tri.MAYBE if form is None else questions.names(pattern, form.arn, budget)
            if named is Tri.YES:
                return cited.certainty, cited.evidence(str(pattern))
            if named is Tri.MAYBE and undecided is None:
                undecided = pattern
        if undecided is None:
            return None
        certainty = weakest_certainty((cited.certainty, ReachCertainty.CONDITIONAL))
        evidence = cited.evidence(str(undecided))
        resting = tuple(dict.fromkeys((*evidence.assumptions, _may_name(undecided))))
        return certainty, replace(evidence, assumptions=resting)

    def _unscoped(
        self, asked: _Asked, action: str, forms: Sequence[_Form] | None
    ) -> tuple[ReachCertainty, tuple[GrantEvidence, ...], tuple[Cited, ...]] | None:
        """The wildcard grants through which a role holds one action on unnamed resources.

        ``forms`` are the ARN forms the action is asked on (``_forms``), and the action
        has to be granted on each of them, by the same statement or by several: for
        each form the surest statement, and of equally sure ones the first. The answer
        is the weakest certainty among them, the statements as evidence, and the
        statements themselves. None when a form is covered by no such grant.
        """
        certainties: list[ReachCertainty] = []
        evidence: list[GrantEvidence] = []
        statements: list[Cited] = []
        for form in forms if forms is not None else (None,):
            best: tuple[ReachCertainty, GrantEvidence, Cited] | None = None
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
            statements.append(best[2])
        return _weakest(certainties), _unique(evidence), tuple(dict.fromkeys(statements))

    def _wildcard_on(
        self, asked: _Asked, capability: Capability, kind: str, side: _Side
    ) -> WildcardHold | None:
        """The wildcard hold of a capability on one kind, with everything it rests on.

        What makes the hold conditional beyond its statements is named, each by the
        assumption the catalog words for it: a scoped grant of an action without a
        resource type, an update that names a role without a wildcard to pass it, a
        kind of target no source settles, and what the capability needs beside its
        target. A conditional hold that names nothing cannot leave here.
        """
        forms = self._forms(capability, kind)
        certainties: list[ReachCertainty] = [side.certainty]
        evidence: list[GrantEvidence | None] = []
        resting: list[PathAssumption] = list(side.assumptions)
        for group in capability.needs(kind):
            chosen: (
                tuple[ReachCertainty, tuple[GrantEvidence, ...], tuple[PathAssumption, ...]] | None
            ) = None
            for action in asked.allows(group):
                found = self._unscoped(asked, action, forms)
                if found is None:
                    continue
                certainty, cited_as, statements = found
                reasons: list[PathAssumption] = []
                if group.unlisted is not None and not all(
                    _on_everything(cited, asked.questions) for cited in statements
                ):
                    # A scoped grant of an action without a resource type
                    reasons.append(group.unlisted)
                if (
                    action in group.with_pass_role
                    and self._unscoped(asked, PASS_ROLE, _role_forms()) is None
                ):
                    # An update that names a role, without a wildcard to pass it
                    if group.without_pass_role is None:
                        continue
                    reasons.append(group.without_pass_role)
                if reasons:
                    certainty = weakest_certainty((certainty, ReachCertainty.CONDITIONAL))
                if chosen is None or certainty.rank > chosen[0].rank:
                    chosen = (certainty, cited_as, tuple(reasons))
            if chosen is None:
                return None
            certainties.append(chosen[0])
            evidence.extend(chosen[1])
            resting.extend(chosen[2])
        open_point = capability.assumed(kind)
        if open_point is not None:
            certainties.append(ReachCertainty.CONDITIONAL)
            resting.append(open_point)
        if not evidence:
            return None
        certainty = _weakest(certainties)
        cited = _unique((*evidence, *side.evidence))
        if certainty is not ReachCertainty.CONDITIONAL:
            return WildcardHold(capability.id, certainty, cited)
        if not resting and not any(entry.assumptions for entry in cited):
            resting.append(_NOT_FOR_CERTAIN)
        return WildcardHold(capability.id, certainty, cited, tuple(dict.fromkeys(resting)))


# What a conditional hold rests on when nothing else names it. Every way a hold becomes
# conditional names its reason, so this is never shown; it is there so that a finding
# is never conditional without a word about why.
_NOT_FOR_CERTAIN: Final = PathAssumption(
    AssumptionKind.LIMITED_BY,
    "",
    "The statements of the role do not show for certain that the grant holds.",
)

_ROLE_FORMS: list[tuple[_Form, ...] | None] = []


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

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
  whose actions no statement allows costs nothing more;
- a role whose statements for a capability are all anchored to nodes is asked about
  those nodes only, and about their children, never about every node of the kind;
- a role with a statement that can cover any node is asked about each target of the
  capability's kinds, once per action, which is the one product the analysis has.

A role that the evaluator cannot finish (``EVALUATION_LIMIT``) or that the analysis
fails on (``ANALYSIS_ERROR``) keeps what was worked out before the failure and says
that it is not the whole of it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final

from threatcode.agentcore.access import (
    Capability,
    CapabilityCatalog,
    Gate,
    GrantScope,
    Target,
    TargetKind,
    external_target_id,
    gate_state,
    grant_scope,
    targets,
)
from threatcode.agentcore.access_adapters import NodeArns
from threatcode.agentcore.access_iam import (
    ASSUME_ROLE,
    ROLE_STEP_BUDGET,
    Cited,
    LimitExceeded,
    PatternKind,
    Questions,
    StepBudget,
    in_own_account,
    references_in,
    shape_of,
    trusted_principals,
)
from threatcode.iam.match import Tri
from threatcode.iam.policy import Known, PolicyValue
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

__all__ = ["Held", "RoleReach", "RoleReaches", "WildcardHold"]

_DETAIL_LENGTH: Final = 200
_WILDCARD_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB)
_WIDE_KINDS: Final = (PatternKind.EVERYTHING, PatternKind.GLOB, PatternKind.LITERAL)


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
    """A role holds a capability through grants that are not confined to named resources."""

    capability: str
    certainty: ReachCertainty
    evidence: tuple[GrantEvidence, ...]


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
    """One action on one resource: how surely, how wide, and the statement to cite."""

    action: str
    certainty: ReachCertainty
    scope: GrantScope
    evidence: GrantEvidence | None


@dataclass(frozen=True)
class _Side:
    """What a capability needs beside its target, for one role."""

    certainty: ReachCertainty = ReachCertainty.DEFINITE
    evidence: tuple[GrantEvidence, ...] = ()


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
        self._answers: dict[tuple[str, str, str], _Answer | None] = {}
        self._elsewhere: dict[tuple[str, PolicyValue], _Answer | None] = {}
        # The literal patterns that matched a node: they name that node, not something
        # the input does not create
        self.named: set[str] = set()

    def listed(self, action: str) -> tuple[Cited, ...]:
        found = self._listed.get(action)
        if found is None:
            found = self.questions.listed(self.role, action, self.budget)
            self._listed[action] = found
        return found

    def on(
        self,
        action: str,
        target: Target,
        resource: PolicyValue,
        suffix: str,
        parents: frozenset[str] | None,
        assumed_role: RoleModel | None,
    ) -> _Answer | None:
        """The answer for ``action`` on the ARN of ``target`` followed by ``suffix``.

        ``parents`` are the nodes the ARN of a node target names; None for a target
        that is no node.
        """
        key = (action, target.address, suffix)
        if key in self._answers:
            return self._answers[key]
        asked = PolicyValue((*resource.segments, Known(suffix))) if suffix else resource
        cited = self.questions.decide(
            self.role,
            action,
            asked,
            self.budget,
            node=target.address if parents is not None else "",
            parents=parents or frozenset(),
            under=bool(suffix),
            assumed_role=assumed_role,
        )
        answer = self._best(action, cited, target)
        self._answers[key] = answer
        return answer

    def elsewhere(self, action: str, resource: PolicyValue) -> _Answer | None:
        """The answer for ``action`` on a resource that is no target."""
        key = (action, resource)
        if key in self._elsewhere:
            return self._elsewhere[key]
        cited = self.questions.decide(self.role, action, resource, self.budget)
        answer = self._best(action, cited, None)
        self._elsewhere[key] = answer
        return answer

    def _best(
        self, action: str, cited: tuple[Cited, ...] | None, target: Target | None
    ) -> _Answer | None:
        """The statement to cite: the surest, of those the widest, of those the first.

        None when nothing readable allows the request: it is outside what the policies
        may allow, or only a policy that could not be read may allow it. Such a policy
        adds nothing to the reach; its role says that it was not evaluated in full.
        """
        best: _Answer | None = None
        for entry in sorted(cited or (), key=lambda found: found.order):
            scope, shown = _scope_of(entry, target)
            if entry.certainty is not ReachCertainty.UNKNOWN and target is not None:
                self._note_named(entry, target)
            if best is None or (entry.certainty.rank, scope.width) > (
                best.certainty.rank,
                best.scope.width,
            ):
                evidence = None
                if entry.certainty is not ReachCertainty.UNKNOWN:
                    evidence = entry.evidence(shown)
                best = _Answer(action, entry.certainty, scope, evidence)
        return best

    def _note_named(self, entry: Cited, target: Target) -> None:
        if target.kind is not TargetKind.NODE or entry.not_resource:
            return
        for pattern in entry.patterns:
            if shape_of(pattern).kind is PatternKind.LITERAL:
                self.named.add(str(pattern))


def _scope_of(entry: Cited, target: Target | None) -> tuple[GrantScope, str]:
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
        # A pattern that matched although it is anchored to another node names what lies
        # under a parent of the target: every policy of an engine, not this policy alone
        scope = grant_scope(pattern, target)
        if scope is None:
            scope = GrantScope.UNSCOPED
        if widest is None or scope.width > widest.width:
            widest, shown = scope, str(pattern)
    if widest is None:
        return GrantScope.UNDETERMINED, ""
    return widest, shown


_OTHER_ACCOUNT: Final = (
    "The resource is not created by the input and may be in another account, where its "
    "own policy has to allow the request as well."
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
    ) -> None:
        self._nodes: dict[str, InfraNode] = graph.nodes
        self._roles = roles
        self._capabilities = tuple(catalog.capabilities())
        self._arns = arns
        self._questions = questions
        self._by_kind: dict[str, list[Target]] = {}
        for target in targets(graph, catalog):
            self._by_kind.setdefault(target.resource_kind, []).append(target)
        self._resources: dict[str, PolicyValue] = {}
        self._related: dict[str, frozenset[str]] = {}
        self._children: dict[str, dict[str, list[Target]]] = {}
        self._trusting: dict[PolicyValue, list[str]] | None = None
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
        needed = capability.all_of
        if not needed and not capability.any_of:
            return [], None
        # A role can be assumed without a grant of its own, when the trust policy of
        # the target names it; every other action needs a statement that allows it
        if any(not asked.listed(action) and not _is_assume(action) for action in needed):
            return [], None
        alternatives = tuple(action for action in capability.any_of if asked.listed(action))
        if capability.any_of and not alternatives:
            return [], None
        side = self._side(asked, capability)
        if side is None:
            return [], None

        held: list[Held] = []
        for target in self._candidates(asked, capability, alternatives):
            found = self._on(asked, capability, target, alternatives, side)
            if found is not None:
                held.append(found)
        held.extend(self._external(asked, capability, alternatives, side))
        return held, self._wildcard(asked, capability, alternatives, side)

    # -- what a capability needs beside its target --------------------------------------------

    def _side(self, asked: _Asked, capability: Capability) -> _Side | None:
        """None when something the capability needs elsewhere is not allowed."""
        certainties: list[ReachCertainty] = []
        evidence: list[GrantEvidence | None] = []
        for requirement in capability.elsewhere:
            best: list[_Answer] | None = None
            for action in requirement.any_of:
                answers: list[_Answer] = []
                for resource in requirement.resources:
                    answer = asked.elsewhere(action, resource)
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
        return _Side(_weakest(certainties), _unique(evidence))

    # -- the targets to ask about -------------------------------------------------------------

    def _resource(self, target: Target) -> PolicyValue:
        """The ARN a target is asked about."""
        found = self._resources.get(target.address)
        if found is None:
            found = self._arns.arn(self._nodes[target.address])
            self._resources[target.address] = found
        return found

    def _parents(self, target: Target) -> frozenset[str]:
        """The other nodes the ARN of a target names: the policy engine of a policy."""
        found = self._related.get(target.address)
        if found is None:
            found = references_in(self._resource(target)) - {target.address}
            self._related[target.address] = found
        return found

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

    def _candidates(
        self, asked: _Asked, capability: Capability, alternatives: tuple[str, ...]
    ) -> list[Target]:
        """The node targets the role's statements for the capability can be about.

        Every target of the capability's kinds when a statement of each action can
        cover any node; otherwise the targets the statements are anchored to, with the
        targets whose ARN names such a node: those of every action of ``all_of``, and
        of one of the alternatives.
        """
        kinds = capability.target_kinds
        known: dict[str, Target] = {}

        def about(action: str) -> set[str] | None:
            """The targets the statements for one action can be about; None for any."""
            anchors = _anchors(asked.listed(action))
            if anchors is None:
                return None
            if _is_assume(action):
                anchors = anchors | set(self._trusted_by(asked.role))
            found: set[str] = set()
            for kind in kinds:
                index = self._by_relation(kind)
                for address in anchors:
                    for target in index.get(address, ()):
                        known[target.address] = target
                        found.add(target.address)
            return found

        named: set[str] | None = None
        for action in capability.all_of:
            found = about(action)
            if found is not None:
                named = found if named is None else named & found
        if alternatives:
            union: set[str] | None = set()
            for action in alternatives:
                found = about(action)
                if found is None or union is None:
                    union = None
                else:
                    union |= found
            if union is not None:
                named = union if named is None else named & union
        if named is None:
            every = {
                target.address: target for kind in kinds for target in self._by_kind.get(kind, ())
            }
            return [every[address] for address in sorted(every)]
        return [known[address] for address in sorted(named)]

    # -- one target ---------------------------------------------------------------------------

    def _gates(
        self, capability: Capability, target: Target
    ) -> tuple[ReachCertainty, tuple[PathAssumption, ...]] | None:
        """What the gates of the target say; None when one says that the hop does not exist."""
        certainty = ReachCertainty.DEFINITE
        assumptions: list[PathAssumption] = []
        for gate in capability.gates:
            text = _GATE_TEXTS.get(gate)
            if text is None:
                # Whose the target is depends on the entry; the traversal decides it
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

    def _unit(
        self,
        asked: _Asked,
        capability: Capability,
        action: str,
        target: Target,
        resource: PolicyValue,
        parents: frozenset[str] | None,
    ) -> list[_Answer] | None:
        """The answers for one action: on the target and on each of its sub-resources."""
        assumed = self._roles.get(target.address) if _is_assume(action) else None
        answers: list[_Answer] = []
        for suffix in ("", *capability.sub_resources.get(target.resource_kind, ())):
            answer = asked.on(action, target, resource, suffix, parents, assumed)
            if answer is None:
                return None
            answers.append(answer)
        return answers

    def _on(
        self,
        asked: _Asked,
        capability: Capability,
        target: Target,
        alternatives: tuple[str, ...],
        side: _Side,
        resource: PolicyValue | None = None,
    ) -> Held | None:
        """The hold of the capability on one target; None when it does not hold there."""
        gates = self._gates(capability, target)
        if gates is None:
            return None
        parents: frozenset[str] | None = None
        if resource is None:
            resource = self._resource(target)
            parents = self._parents(target)

        answers: list[_Answer] = []
        for action in capability.all_of:
            unit = self._unit(asked, capability, action, target, resource, parents)
            if unit is None:
                return None
            answers.extend(unit)
        if alternatives:
            best: list[_Answer] | None = None
            for action in alternatives:
                unit = self._unit(asked, capability, action, target, resource, parents)
                if unit is not None and (best is None or _rank(unit) > _rank(best)):
                    best = unit
            if best is None:
                return None
            answers.extend(best)

        certainties = [answer.certainty for answer in answers]
        evidence: list[GrantEvidence | None] = [answer.evidence for answer in answers]
        certainties.append(side.certainty)
        evidence.extend(side.evidence)
        service = capability.passes_role_to
        if service is not None:
            trust = self._trust(asked, target, service)
            if trust is None:
                return None
            certainties.append(trust.certainty)
            evidence.append(trust.evidence)

        gate_certainty, assumptions = gates
        certainty = _weakest((*certainties, gate_certainty))
        scope = _narrowest(answer.scope for answer in answers)
        if certainty is ReachCertainty.UNKNOWN:
            return Held(capability, target, certainty, scope)
        return Held(capability, target, certainty, scope, _unique(evidence), assumptions)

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
        self, asked: _Asked, capability: Capability, alternatives: tuple[str, ...], side: _Side
    ) -> list[Held]:
        """One target for each scope that names something the input does not create.

        A literal ARN that matched no node is asked about like a node, as the resource
        it names. A scope whose text is not known, and that names no node either, is one
        target of unknown certainty.
        """
        literal: dict[str, PolicyValue] = {}
        unknown: dict[str, PolicyValue] = {}
        for action in (*capability.all_of, *alternatives):
            for cited in asked.listed(action):
                if cited.not_resource:
                    continue
                for pattern in cited.patterns:
                    kind = shape_of(pattern).kind
                    if kind is PatternKind.LITERAL:
                        literal.setdefault(str(pattern), pattern)
                    elif kind is PatternKind.UNKNOWN and not references_in(pattern):
                        # One that names a node was asked about that node
                        unknown.setdefault(str(pattern), pattern)
        label = "/".join(capability.target_kinds)
        held: list[Held] = []
        for text in sorted(literal):
            if not text or text in asked.named:
                continue
            target = Target(external_target_id(label, text), TargetKind.EXTERNAL, label)
            found = self._on(asked, capability, target, alternatives, side, literal[text])
            if found is None:
                continue
            if found.certainty is ReachCertainty.DEFINITE and not in_own_account(literal[text]):
                # The evaluator takes the role and the resource to be in one account
                elsewhere = PathAssumption(
                    AssumptionKind.LIMITED_BY, target.address, _OTHER_ACCOUNT
                )
                found = replace(
                    found,
                    certainty=ReachCertainty.CONDITIONAL,
                    assumptions=(*found.assumptions, elsewhere),
                )
            held.append(found)
        for text in sorted(unknown):
            if text:
                target = Target(external_target_id(label, text), TargetKind.EXTERNAL, label)
                held.append(
                    Held(capability, target, ReachCertainty.UNKNOWN, GrantScope.UNDETERMINED)
                )
        return held

    # -- the role-level grant -----------------------------------------------------------------

    def _wildcard(
        self, asked: _Asked, capability: Capability, alternatives: tuple[str, ...], side: _Side
    ) -> WildcardHold | None:
        """The capability held through wildcard grants on every action it needs, if it is."""
        if side.certainty is ReachCertainty.UNKNOWN:
            return None
        chosen: list[tuple[Cited, str]] = []
        for action in capability.all_of:
            best = _widest(asked.listed(action))
            if best is None:
                return None
            chosen.append(best)
        if alternatives:
            found = [_widest(asked.listed(action)) for action in alternatives]
            usable = [entry for entry in found if entry is not None]
            if not usable:
                return None
            chosen.append(max(usable, key=lambda entry: entry[0].certainty.rank))
        if not chosen:
            return None
        certainty = _weakest((*(cited.certainty for cited, _ in chosen), side.certainty))
        evidence = _unique((*(cited.evidence(shown) for cited, shown in chosen), *side.evidence))
        return WildcardHold(capability.id, certainty, evidence)


def _rank(answers: Sequence[_Answer]) -> tuple[int, int]:
    """How good a group of answers is: by its weakest certainty, then its narrowest scope."""
    certainty = _weakest(answer.certainty for answer in answers)
    return certainty.rank, _narrowest(answer.scope for answer in answers).width


def _anchors(listed: Sequence[Cited]) -> set[str] | None:
    """The nodes the statements name by reference; None when one can cover any node.

    A pattern anchored to a node names that node. A pattern that cannot be classified
    may still name nodes (the id of an engine and the id of one of its policies); it
    is asked about those, and the evaluator says whether it matches.
    """
    named: set[str] = set()
    for cited in listed:
        if cited.not_resource:
            return None
        for pattern in cited.patterns:
            shape = shape_of(pattern)
            if shape.kind in _WIDE_KINDS:
                return None
            if shape.kind is PatternKind.ANCHORED:
                named.add(shape.node)
            else:
                named.update(references_in(pattern))
    return named


def _widest(listed: Sequence[Cited]) -> tuple[Cited, str] | None:
    """The surest statement that is not confined to named resources, and its pattern."""
    best: tuple[Cited, str] | None = None
    for cited in sorted(listed, key=lambda found: found.order):
        if cited.certainty is ReachCertainty.UNKNOWN:
            continue
        if cited.not_resource:
            shown = f"NotResource: {_shown(cited.patterns)}"
        else:
            wild = [p for p in cited.patterns if shape_of(p).kind in _WILDCARD_KINDS]
            if not wild:
                continue
            shown = str(wild[0])
        if best is None or cited.certainty.rank > best[0].certainty.rank:
            best = (cited, shown)
    return best

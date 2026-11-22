"""From each entry point over what its roles hold: paths, findings, blast radius.

This is the second half of the access analysis. ``access_reach`` says what a role
holds; this module starts at each entry, acts with the entry's own roles and with the
roles it gains through ``ASSUME`` hops, and decides for everything it reaches whether
it is a finding or inventory.

The walk of one entry settles each role once, by the best path that leads to it
(``AttackPath.order_key``: the surest, then the shortest). Extending a path never
makes it surer or shorter, so the roles can be taken in the order of their best paths
from a queue, and what is settled stays settled.

Nothing here asks the evaluator: the reach of a role is worked out once and shared by
every entry that acts with it. What one entry costs is the number of things its roles
hold, which ``MAX_REACH_VISITS`` caps over all entries.

An agent acts with its role: whoever controls its prompt has its credentials. A gateway
that anyone can call is another kind of entry. Its caller holds no credentials at all
and gets what the gateway forwards: one hop to each of its targets, allowed by no
statement and resting on the open access itself (``OpenAccess``). The role of the
gateway is not in the caller's hands. It signs what the tools do, so it bounds what a
tool can do for its caller, and what it reaches is reported on the assumption that a
tool makes the request (``GATEWAY_TOOL``): conditional, never definite.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Final

from threatcode.agentcore import access_adapters as adapters
from threatcode.agentcore.access import (
    MAX_ASSUME_DEPTH,
    MAX_LISTED_REACH_PER_ENTRY,
    MAX_PATH_THREATS_PER_ENTRY,
    MAX_REACH_VISITS,
    OPEN_GATEWAY_CAPABILITY,
    AccessAnalysis,
    Capability,
    CapabilityCatalog,
    EntryPoint,
    Gate,
    GrantScope,
    Target,
    TargetKind,
    UnscopedGrant,
    analysis_premises,
    entry_points,
    is_direct_finding,
    is_escalation_finding,
    is_unscoped_grant_finding,
    own_targets,
    role_is_shared,
)
from threatcode.agentcore.access_adapters import NodeArns
from threatcode.agentcore.access_iam import Questions
from threatcode.agentcore.access_reach import Held, RoleReaches
from threatcode.iam.policy import PolicyValue
from threatcode.iam.roles import RoleAssembly, RoleModel, UnresolvedRole
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    AgentBlastRadius,
    AggregatedReach,
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    Reach,
)
from threatcode.models.threat import (
    AssumptionKind,
    AttackPath,
    HopKind,
    OpenAccess,
    PathAssumption,
    PathClass,
    PathHop,
    ReachCertainty,
    path_rule_id,
    path_threat_id,
    weakest_certainty,
)

__all__ = ["merge_gaps", "run"]

_DETAIL_LENGTH: Final = 200

# What orders candidate paths: the fields of AttackPath.order_key
_OrderKey = tuple[int, int, str, str, str, tuple[str, ...]]
# What orders the states of one entry: the same without the entry, and the role
_StateKey = tuple[int, int, str, str, tuple[str, ...], str]


@dataclass(frozen=True)
class _State:
    """An entry acting with a role: the hops that led to it, and how it is bound to it.

    ``source`` is the resource whose credentials are used: the entry itself, the
    resource a hop ran code in, or the role a hop assumed or passed. ``certainty`` and
    ``assumptions`` are those of the binding of the source to the role.
    """

    role: RoleModel
    source: str
    prefix: tuple[PathHop, ...] = ()
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()

    @property
    def path_certainty(self) -> ReachCertainty:
        return weakest_certainty((ReachCertainty.DEFINITE, *(hop.certainty for hop in self.prefix)))

    @property
    def destinations(self) -> tuple[str, ...]:
        return tuple(hop.destination for hop in self.prefix)


class _Candidate:
    """One thing a state reaches with at least conditional certainty.

    ``key`` is the order key of the path that ends in it. One is made for everything a
    role holds, for every entry that acts with the role, so it is a plain object with
    slots and the certainties are worked out by rank where it is made.
    """

    __slots__ = ("held", "hop_certainty", "hops", "key", "own", "path_certainty", "state")

    def __init__(
        self,
        key: _OrderKey,
        held: Held,
        state: _State,
        hop_certainty: ReachCertainty,
        path_certainty: ReachCertainty,
        own: bool,
        hops: int,
    ) -> None:
        self.key = key
        self.held = held
        self.state = state
        self.hop_certainty = hop_certainty
        self.path_certainty = path_certainty
        self.own = own
        self.hops = hops

    @property
    def row(self) -> tuple[str, str, str]:
        """What a row of the blast radius is sorted by: capability, target and role."""
        return self.held.capability.id, self.held.target.address, self.state.role.address

    @property
    def order(self) -> tuple[_OrderKey, str]:
        """What orders the candidates of one entry: the order key of the path, then the role.

        The order key ends in the destinations of the hops, so two candidates share it
        only when the same hops end in a resource that runs as more than one role. An
        entry acts with a role once, and a role holds a capability on a target once, so
        no two candidates of one entry are equal in key and role: the order is total,
        and which of two equals is reported never rests on where the walk found them.
        """
        return self.key, self.state.role.address


# A row of the blast radius before it is made: whether no threat reports it, then its
# capability, target and role, its certainty, its hops, and whether the target is own
_Row = tuple[bool, str, str, str, ReachCertainty, int, bool]

_BY_RANK: Final = (ReachCertainty.UNKNOWN, ReachCertainty.CONDITIONAL, ReachCertainty.DEFINITE)


def _rank(certainty: ReachCertainty) -> int:
    """``ReachCertainty.rank``, for the loop that runs once per thing an entry reaches."""
    if certainty is ReachCertainty.DEFINITE:
        return 2
    return 1 if certainty is ReachCertainty.CONDITIONAL else 0


@dataclass
class _EntryResult:
    """What the walk of one entry found."""

    radius: AgentBlastRadius
    paths: list[AttackPath] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    gaps: list[NotEvaluable] = field(default_factory=list)


def merge_gaps(gaps: Iterable[NotEvaluable]) -> tuple[NotEvaluable, ...]:
    """Each resource or role once per reason, in the order of address, kind and reason.

    Where one reason was recorded several times for one address (two policies of a role
    that could not be read), the details are joined.
    """
    details: dict[tuple[str, str, str], list[str]] = {}
    first: dict[tuple[str, str, str], NotEvaluable] = {}
    for gap in gaps:
        key = (gap.address, gap.kind.value, gap.reason.value)
        first.setdefault(key, gap)
        known = details.setdefault(key, [])
        if gap.detail and gap.detail not in known:
            known.append(gap.detail)
    return tuple(
        NotEvaluable(
            first[key].address, first[key].kind, first[key].reason, "; ".join(sorted(details[key]))
        )
        for key in sorted(first)
    )


def _unresolved_gap(unresolved: UnresolvedRole) -> NotEvaluable:
    """The gap of a resource that runs as a role the graph cannot name."""
    attribute = ".".join(str(part) for part in unresolved.attribute)
    detail = f"the role is named by {attribute}" if attribute else "the role cannot be named"
    if unresolved.text:
        detail += f" as {unresolved.text}"
    if unresolved.candidates:
        detail += f"; it may be one of {', '.join(unresolved.candidates)}"
    if len(detail) > _DETAIL_LENGTH:
        detail = detail[: _DETAIL_LENGTH - 3] + "..."
    return NotEvaluable(unresolved.resource, NotEvaluableKind.ROLE, unresolved.reason, detail)


class _Walker:
    """Walks every entry of one analysis over the reach of the roles."""

    def __init__(
        self,
        graph: InfraGraph,
        roles: RoleAssembly,
        entries: Sequence[EntryPoint],
        reaches: RoleReaches,
        open_gateway: Capability | None = None,
    ) -> None:
        self._graph = graph
        self._roles = roles
        self._entries = entries
        self._reaches = reaches
        # The capability a gateway without inbound auth gives its caller; None when the
        # catalog has none, and then such a gateway is walked for its role alone
        self._open_gateway = open_gateway
        self._unresolved: dict[str, list[UnresolvedRole]] = {}
        for unresolved in roles.unresolved:
            self._unresolved.setdefault(unresolved.resource, []).append(unresolved)
        self._shared: dict[str, bool] = {}
        self._agents: dict[str, bool] = {}
        self._own_gates: dict[str, tuple[bool, bool]] = {}
        self.visits = 0

    # -- facts the walk looks up --------------------------------------------------------------

    def _is_shared(self, role: RoleModel) -> bool:
        shared = self._shared.get(role.address)
        if shared is None:
            shared = role_is_shared(role, self._entries)
            self._shared[role.address] = shared
        return shared

    def _is_agent(self, target: Target) -> bool:
        """Whether a target is an agent: a runtime or a harness of the input."""
        if target.kind is not TargetKind.NODE:
            return False
        agent = self._agents.get(target.address)
        if agent is None:
            node = self._graph.get_node(target.address)
            agent = node is not None and adapters.kind_of(node) in adapters.AGENT_KINDS
            self._agents[target.address] = agent
        return agent

    def _gained(
        self, target: Target
    ) -> list[tuple[RoleModel, ReachCertainty, tuple[PathAssumption, ...]]]:
        """The roles an ASSUME hop to ``target`` gains, each with how sure the binding is."""
        if target.kind is not TargetKind.NODE:
            return []
        itself = self._roles.get(target.address)
        if itself is not None:
            return [(itself, ReachCertainty.DEFINITE, ())]
        return [
            (role, binding.certainty, binding.assumptions)
            for role, binding in self._roles.roles_of(target.address)
        ]

    def _whose(self, held: Held) -> tuple[bool, bool]:
        """Whether the capability is about the entry's own targets only, or others' only."""
        capability = held.capability
        found = self._own_gates.get(capability.id)
        if found is None:
            gates = capability.gates
            found = (Gate.TARGET_IS_OWN in gates, Gate.TARGET_IS_NOT_OWN in gates)
            self._own_gates[capability.id] = found
        return found

    def _unnamed(self, resource: str) -> list[NotEvaluable]:
        return [_unresolved_gap(unresolved) for unresolved in self._unresolved.get(resource, ())]

    def _forwarded(self, entry: EntryPoint) -> list[AttackPath]:
        """The paths an open gateway gives whoever calls it: one to each of its targets.

        The hop needs no grant, so it cites none: it rests on the gateway taking
        requests without credentials. It is as sure as the entry and as the target's
        belonging to the gateway, and conditional where the target is created under a
        condition.
        """
        capability = self._open_gateway
        if capability is None or entry.kind is not EntryKind.GATEWAY:
            return []
        opened = OpenAccess(
            resource=entry.address,
            fact=adapters.INBOUND_AUTH_FACT,
            value=adapters.NO_INBOUND_AUTH,
            text=(
                f"{entry.address} has no inbound auth: it forwards the request of anyone "
                "to its targets, and no credentials are needed."
            ),
        )
        paths: list[AttackPath] = []
        for forwarded in adapters.open_gateway_targets(self._graph, entry.address):
            assumptions = [*entry.assumptions, *forwarded.assumptions]
            node = self._graph.get_node(forwarded.address)
            there = adapters.while_it_exists(node) if node is not None else None
            if there is not None:
                assumptions.append(there)
            certainty = ReachCertainty.CONDITIONAL if assumptions else ReachCertainty.DEFINITE
            hop = PathHop(
                source=entry.address,
                destination=forwarded.address,
                kind=capability.hop,
                capability=capability.id,
                certainty=certainty,
                evidence=(),
                assumptions=tuple(dict.fromkeys(assumptions)),
                open_access=opened,
            )
            paths.append(AttackPath(entry.address, forwarded.address, capability.id, (hop,)))
        return paths

    @staticmethod
    def _through_a_tool(entry: EntryPoint) -> PathAssumption | None:
        """What the reach of a gateway's role rests on, for whoever calls the gateway."""
        if entry.kind is not EntryKind.GATEWAY:
            return None
        return PathAssumption(
            AssumptionKind.GATEWAY_TOOL,
            entry.address,
            f"Whoever calls {entry.address} acts through its tools and not with its role. "
            "The role bounds what a tool can do, so this holds where a tool of the gateway "
            "makes the request for its caller.",
        )

    # -- one entry ----------------------------------------------------------------------------

    def walk(self, entry: EntryPoint) -> _EntryResult:
        """The paths and the blast radius of one entry. Never raises."""
        if self.visits >= MAX_REACH_VISITS:
            return self._not_walked(
                entry,
                NotEvaluableReason.EVALUATION_LIMIT,
                f"the analysis looked at {MAX_REACH_VISITS} hops before it came to this entry",
            )
        try:
            return self._walk(entry)
        except Exception as error:
            # A defect must be a gap that every report shows, not an entry without findings
            detail = f"{type(error).__name__}: {error}"
            if len(detail) > _DETAIL_LENGTH:
                detail = detail[: _DETAIL_LENGTH - 3] + "..."
            return self._not_walked(entry, NotEvaluableReason.ANALYSIS_ERROR, detail)

    @staticmethod
    def _not_walked(entry: EntryPoint, reason: NotEvaluableReason, detail: str) -> _EntryResult:
        gap = NotEvaluable(entry.address, NotEvaluableKind.ROLE, reason, detail)
        radius = AgentBlastRadius(entry.address, entry.kind, truncated=True, not_evaluable=(gap,))
        return _EntryResult(radius, gaps=[gap])

    def _hop(self, entry: EntryPoint, candidate: _Candidate) -> PathHop:
        """The hop of a candidate, with everything its certainty rests on."""
        state, held = candidate.state, candidate.held
        assumptions: list[PathAssumption] = []
        if candidate.hop_certainty is not ReachCertainty.DEFINITE:
            if not state.prefix:
                assumptions.extend(entry.assumptions)
            assumptions.extend(state.assumptions)
            assumptions.extend(held.assumptions)
        return PathHop(
            source=state.source,
            destination=held.target.address,
            kind=held.capability.hop,
            capability=held.capability.id,
            certainty=candidate.hop_certainty,
            evidence=held.evidence,
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    def _walk(self, entry: EntryPoint) -> _EntryResult:
        own = own_targets(entry, self._graph)
        gaps: list[NotEvaluable] = self._unnamed(entry.address)
        queue: list[tuple[_StateKey, int, _State]] = []
        pushed = 0

        def push(state: _State) -> None:
            # The order key of the path that leads to the state, then the role, so that
            # the order is total; the count only keeps states from being compared
            nonlocal pushed
            last = state.prefix[-1] if state.prefix else None
            key = (
                -state.path_certainty.rank,
                len(state.prefix),
                last.destination if last is not None else "",
                last.capability if last is not None else "",
                state.destinations,
                state.role.address,
            )
            heapq.heappush(queue, (key, pushed, state))
            pushed += 1

        tool = self._through_a_tool(entry)
        for role, binding in self._roles.roles_of(entry.address):
            certainty, assumptions = binding.certainty, binding.assumptions
            if tool is not None:
                certainty = ReachCertainty.CONDITIONAL
                assumptions = (*assumptions, tool)
            push(_State(role, entry.address, (), certainty, assumptions))
        if not queue and not gaps:
            gaps.append(
                NotEvaluable(
                    entry.address,
                    NotEvaluableKind.ROLE,
                    NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
                    "the input binds no role to this resource",
                )
            )

        settled: dict[str, _State] = {}
        candidates: list[_Candidate] = []
        unknown: list[tuple[Held, _State, bool]] = []
        cut: set[str] = set()
        while queue:
            _, _, state = heapq.heappop(queue)
            if state.role.address in settled:
                continue
            settled[state.role.address] = state
            reach = self._reaches.of(state.role)
            gaps.extend(state.role.not_evaluable)
            gaps.extend(reach.gaps)
            self.visits += len(reach.held)
            depth = len(state.prefix)
            # What every hop from this state is at most: the binding of its source to
            # the role, and for the first hop the entry; and what every path through it
            # is at most: that and the hops that led here
            hop_limit = _rank(state.certainty)
            if not state.prefix:
                hop_limit = min(hop_limit, _rank(entry.certainty))
            path_limit = min(hop_limit, _rank(state.path_certainty))
            destinations = state.destinations
            for held in reach.held:
                target = held.target.address
                is_own = target in own
                only_own, only_others = self._whose(held)
                if (only_own and not is_own) or (only_others and is_own):
                    continue
                held_rank = _rank(held.certainty)
                if held_rank == 0:
                    unknown.append((held, state, is_own))
                    continue
                path_rank = min(held_rank, path_limit)
                key = (
                    -path_rank,
                    depth + 1,
                    entry.address,
                    target,
                    held.capability.id,
                    (*destinations, target),
                )
                candidate = _Candidate(
                    key,
                    held,
                    state,
                    _BY_RANK[min(held_rank, hop_limit)],
                    _BY_RANK[path_rank],
                    is_own,
                    depth + 1,
                )
                candidates.append(candidate)
                if held.capability.hop is not HopKind.ASSUME:
                    continue
                gained = self._gained(held.target)
                gaps.extend(self._unnamed(target))
                if not gained:
                    continue
                if depth + 1 > MAX_ASSUME_DEPTH:
                    cut.update(role.address for role, _, _ in gained)
                    continue
                prefix = (*state.prefix, self._hop(entry, candidate))
                for role, certainty, assumptions in gained:
                    if role.address not in settled:
                        push(_State(role, target, prefix, certainty, assumptions))

        # -- findings: one per target and capability, the first by order key ------------------
        by_goal: dict[tuple[str, str], list[_Candidate]] = {}
        for candidate in candidates:
            goal = (candidate.held.target.address, candidate.held.capability.id)
            by_goal.setdefault(goal, []).append(candidate)
        findings: list[_Candidate] = []
        for goal in by_goal:
            ordered = sorted(by_goal[goal], key=lambda found: found.order)
            for candidate in ordered:
                if self._is_finding(candidate, ordered):
                    findings.append(candidate)
                    break
        # What a threat reports: the paths that rest on a role, and for an open gateway
        # the ones that rest on nothing but its being open. Each with the row of the
        # blast radius it is listed in: capability, target and role.
        found: list[tuple[_OrderKey, AttackPath, tuple[str, str, str]]] = []
        for candidate in findings:
            held = candidate.held
            hops = (*candidate.state.prefix, self._hop(entry, candidate))
            path = AttackPath(entry.address, held.target.address, held.capability.id, hops)
            found.append((candidate.key, path, candidate.row))
        opened = self._forwarded(entry)
        for path in opened:
            found.append((path.order_key(), path, (path.capability, path.target, "")))
        # One finding per target and capability, and a forwarded path ends in a target
        # of the gateway, which no capability of a role ends in: the keys are distinct
        found.sort(key=lambda entry_: entry_[0])

        paths: list[AttackPath] = []
        threat_ids: dict[tuple[str, str, str], str] = {}
        for _, path, listed_as in found[:MAX_PATH_THREATS_PER_ENTRY]:
            paths.append(path)
            rule_id = path_rule_id(PathClass.PATH, path.capability)
            threat_ids[listed_as] = path_threat_id(
                rule_id, entry.address, path.target, path.capability
            )

        # -- the blast radius -------------------------------------------------------------------
        # Rows are sorted and cut before they are made: an entry on a wildcard reaches
        # far more than is listed. The ones a threat reports come first.
        rows: list[_Row] = []
        for candidate in candidates:
            reached = candidate.row
            rows.append(
                (
                    reached not in threat_ids,
                    *reached,
                    candidate.path_certainty,
                    candidate.hops,
                    candidate.own,
                )
            )
        for path in opened:
            reached = (path.capability, path.target, "")
            rows.append((reached not in threat_ids, *reached, path.certainty, 1, False))
        for held, state, is_own in unknown:
            rows.append(
                (
                    True,
                    held.capability.id,
                    held.target.address,
                    state.role.address,
                    ReachCertainty.UNKNOWN,
                    len(state.prefix) + 1,
                    is_own,
                )
            )
        rows.sort(key=lambda row: row[:4])
        listed = [
            Reach(
                capability=row[1],
                target=row[2],
                certainty=row[4],
                role=row[3],
                hops=row[5],
                own=row[6],
                threat_id=threat_ids.get(row[1:4], ""),
            )
            for row in sorted(rows[:MAX_LISTED_REACH_PER_ENTRY], key=lambda row: row[1:4])
        ]
        counted: dict[tuple[str, str], tuple[int, int]] = {}
        for row in rows[MAX_LISTED_REACH_PER_ENTRY:]:
            count, best = counted.get((row[3], row[1]), (0, 0))
            counted[(row[3], row[1])] = (count + 1, max(best, _rank(row[4])))
        aggregated = tuple(
            AggregatedReach(
                role=by_role, capability=capability, targets=count, certainty=_BY_RANK[best]
            )
            for (by_role, capability), (count, best) in sorted(counted.items())
        )
        truncated = (
            len(found) > MAX_PATH_THREATS_PER_ENTRY
            or len(rows) > MAX_LISTED_REACH_PER_ENTRY
            or any(address not in settled for address in cut)
        )
        entry_gaps = merge_gaps(gaps)
        radius = AgentBlastRadius(
            agent=entry.address,
            kind=entry.kind,
            roles=tuple(settled),
            reach=tuple(listed),
            aggregated=aggregated,
            truncated=truncated,
            not_evaluable=entry_gaps,
        )
        return _EntryResult(radius, paths, list(settled), list(entry_gaps))

    def _is_finding(self, candidate: _Candidate, ordered: Sequence[_Candidate]) -> bool:
        """Whether a candidate is a path threat; ``ordered`` are those of the same goal."""
        held = candidate.held
        hop = held.capability.hop
        into_agent = hop is HopKind.ASSUME and self._is_agent(held.target)
        if candidate.hops == 1:
            return is_direct_finding(
                own=candidate.own,
                hop=hop,
                certainty=candidate.path_certainty,
                scope=held.scope,
                shared=self._is_shared(candidate.state.role),
                into_agent=into_agent,
            )
        # Only a way with fewer hops counts against this one. A way of the same length
        # is its equal, and the first of the equals by ``_Candidate.order`` is the one
        # reported: two interpreters that lead to one secret are one finding, and never
        # none because each was held against the other.
        shorter = [other.path_certainty for other in ordered if other.hops < candidate.hops]
        without = max(shorter, key=lambda certainty: certainty.rank, default=None)
        return is_escalation_finding(
            own=candidate.own,
            hop=hop,
            certainty=candidate.path_certainty,
            without=without,
            into_agent=into_agent,
        )


def _written_out(graph: InfraGraph, arns: NodeArns) -> dict[str, PolicyValue]:
    """The ARN of every node, written out, for telling which nodes are one resource.

    Nodes for which the input states one and the same ARN are one resource under
    several addresses (``Questions.same_resource``). A node whose ARN cannot be written
    out is left out here and is nobody's twin: the failure is met again, and reported
    as a gap of the role, where the node is asked about.
    """
    found: dict[str, PolicyValue] = {}
    for address, node in graph.nodes.items():
        try:
            found[address] = arns.spelled(node)
        except Exception:
            continue
    return found


def run(
    graph: InfraGraph,
    roles: RoleAssembly,
    catalog: CapabilityCatalog,
    arns: NodeArns | None = None,
) -> AccessAnalysis:
    """The analysis; ``threatcode.agentcore.access.analyze`` is its public name."""
    entries = entry_points(graph, roles)
    if not entries:
        return AccessAnalysis()
    source: NodeArns = arns if arns is not None else adapters.RoleArns()
    questions = Questions(analysis_premises(graph, arns=source))
    questions.same_resource(_written_out(graph, source))
    questions.no_arn_begins_as(
        address
        for address, node in graph.nodes.items()
        if adapters.kind_of(node) in adapters.SEALED_KINDS
    )
    policies = adapters.resource_policies(graph)
    reaches = RoleReaches(graph, roles, catalog, source, questions, policies)
    walker = _Walker(graph, roles, entries, reaches, catalog.get(OPEN_GATEWAY_CAPABILITY))

    paths: list[AttackPath] = []
    radii: list[AgentBlastRadius] = []
    gaps: list[NotEvaluable] = []
    agents: dict[str, list[str]] = {}
    for entry in entries:
        result = walker.walk(entry)
        paths.extend(result.paths)
        radii.append(result.radius)
        gaps.extend(result.gaps)
        for address in result.roles:
            agents.setdefault(address, []).append(entry.address)

    unscoped: list[UnscopedGrant] = []
    for address in sorted(agents):
        role = roles.get(address)
        if role is None:
            continue
        for hold in sorted(reaches.of(role).wildcards, key=lambda found: found.capability):
            if is_unscoped_grant_finding(
                certainty=hold.certainty, scope=GrantScope.UNSCOPED, reached_from_entry=True
            ):
                unscoped.append(
                    UnscopedGrant(
                        role=address,
                        capability=hold.capability,
                        certainty=hold.certainty,
                        evidence=hold.evidence,
                        agents=tuple(sorted(agents[address])),
                        assumptions=hold.assumptions,
                    )
                )
    return AccessAnalysis(
        entries=tuple(entries),
        paths=tuple(paths),
        unscoped=tuple(unscoped),
        not_evaluable=merge_gaps(gaps),
        blast_radius=tuple(radii),
        operations=questions.operations,
    )

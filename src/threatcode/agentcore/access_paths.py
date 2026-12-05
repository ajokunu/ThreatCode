"""From each entry point over what its roles hold: paths, findings, blast radius.

This is the second half of the access analysis. ``access_reach`` says what a role
holds; this module starts at each entry, acts with the entry's own roles and with the
roles it gains through ``ASSUME`` hops, and decides for everything it reaches whether
it is a finding or inventory.

The walk of one entry settles each role once, by the best path that leads to it
(``AgentPath.order_key``: the surest, then the shortest). Extending a path never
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

What could not be read
======================

Nothing the walk depends on and cannot read is dropped without a word, and nothing is
definite on it. Each such policy is a gap of one role (``_Part``), named once however
many paths it concerns, with what it leaves open:

- a role the entry acts with, an identity policy or the permissions boundary of which
  could not be read: what the entry reaches with the role is a lower bound;
- a role the entry would gain by a hop that the trust policy of the role decides
  (assuming it, or creating a resource that runs as it), when that policy could not be
  read: the hop is of unknown certainty, it is not followed, and the role is listed
  with the hop it leaves open and with whether everything else the hop needs holds;
- a role whose hop into a target is conditional on a resource policy that could not
  be read;
- a role that an entry runs as, or that it gains by running code in a resource that
  runs as the role, when the trust policy of the role could not be read: whether the
  service can use the role at all rests on that policy, so every path that acts with
  the role and every role-level finding of the role is conditional and names it
  (``unread_trust``).

Where the input states the document (``RolePolicy.stated``, which the role assembly
decides) the gap is filed under ``POLICY_UNREADABLE``, which makes the scan
incomplete: the input is there and was not analyzed. Where it does not, the gap keeps
the reason the role assembly gave it. A target of an open gateway whose gateway the
input does not settle is listed as reach of unknown certainty.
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
    ActsThrough,
    Capability,
    CapabilityCatalog,
    EntryPoint,
    Gate,
    GrantScope,
    Ownership,
    StatedNames,
    Target,
    TargetKind,
    ThroughHop,
    UnscopedGrant,
    analysis_premises,
    entry_points,
    is_direct_finding,
    is_escalation_finding,
    is_unscoped_grant_finding,
    ownership,
    role_is_shared,
)
from threatcode.agentcore.access_adapters import NodeArns
from threatcode.agentcore.access_iam import Questions
from threatcode.agentcore.access_reach import Held, RoleReaches, UnreadKind
from threatcode.agentcore.access_scope import AccessScope
from threatcode.iam import assembly as iam_assembly
from threatcode.iam.policy import OpaquePolicy, PolicyValue
from threatcode.iam.roles import RoleAssembly, RoleModel, RolePolicy, UnresolvedRole
from threatcode.models.report import (
    AgentBlastRadius,
    AggregatedReach,
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    OwnNamedBy,
    Reach,
)
from threatcode.models.threat import (
    AgentHop,
    AgentPath,
    AssumptionKind,
    HopKind,
    OpenAccess,
    PathAssumption,
    PathClass,
    ReachCertainty,
    path_rule_id,
    path_threat_id,
    weakest_certainty,
)

__all__ = ["merge_gaps", "run"]

_DETAIL_LENGTH: Final = 200

# What orders candidate paths: the fields of AgentPath.order_key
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
    prefix: tuple[AgentHop, ...] = ()
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()
    # The hops of ``prefix`` as the role-level finding names them: each with what it uses
    chain: tuple[ThroughHop, ...] = ()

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

    ``doubt`` is the assumption under which a target whose owner cannot be told is
    taken not to be the entry's own (``Ownership.doubt``), and None otherwise. It bounds
    the path that ends in the target and the hop it ends with, which are conditional at
    most: ``hop_certainty`` and ``path_certainty`` are so bounded, and ``through`` is the
    certainty of the hop without it, which a path that goes on from the target has, for
    what lies beyond it does not rest on whose the target is.
    """

    __slots__ = (
        "doubt",
        "held",
        "hop_certainty",
        "hops",
        "key",
        "own",
        "path_certainty",
        "state",
        "through",
    )

    def __init__(
        self,
        key: _OrderKey,
        held: Held,
        state: _State,
        hop_certainty: ReachCertainty,
        path_certainty: ReachCertainty,
        own: bool,
        hops: int,
        doubt: PathAssumption | None = None,
        through: ReachCertainty | None = None,
    ) -> None:
        self.key = key
        self.held = held
        self.state = state
        self.hop_certainty = hop_certainty
        self.path_certainty = path_certainty
        self.own = own
        self.hops = hops
        self.doubt = doubt
        self.through = hop_certainty if through is None else through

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
# capability, target and role, its certainty, its hops, whether the target is own, and
# why, where only a literal value makes it so (``Ownership.reason``), and for a path to a
# target whose owner cannot be told the sentence of its assumption (``_Candidate.doubt``)
_Row = tuple[bool, str, str, str, ReachCertainty, int, bool, tuple[OwnNamedBy, ...], str]

_BY_RANK: Final = (ReachCertainty.UNKNOWN, ReachCertainty.CONDITIONAL, ReachCertainty.DEFINITE)


def _rank(certainty: ReachCertainty) -> int:
    """``ReachCertainty.rank``, for the loop that runs once per thing an entry reaches."""
    if certainty is ReachCertainty.DEFINITE:
        return 2
    return 1 if certainty is ReachCertainty.CONDITIONAL else 0


# The most things one gap names as left open before it counts the rest
_MAX_LEFT_OPEN: Final = 3

_IDENTITY: Final = "identity policy"
_BOUNDARY: Final = "permissions boundary"
_TRUST: Final = UnreadKind.TRUST.value
_RESOURCE_POLICY: Final = UnreadKind.RESOURCE_POLICY.value


@dataclass(frozen=True)
class _Part:
    """A policy that could not be read, as a gap of the role it leaves not evaluated.

    ``role`` is the address the gap is filed under and ``reason`` its reason. ``what``
    names the policy and says why it could not be read. ``replaces`` is the entry the
    role assembly filed for the same policy, which this one stands in for, so that one
    policy is one entry; None when the assembly filed none.
    """

    role: str
    reason: NotEvaluableReason
    what: str
    replaces: NotEvaluable | None = None

    def gap(self, left_open: Sequence[str] = ()) -> NotEvaluable:
        """The entry, with what the policy leaves open: the first few, then a count."""
        detail = self.what
        named = list(dict.fromkeys(left_open))
        if named:
            shown = ", ".join(named[:_MAX_LEFT_OPEN])
            more = len(named) - _MAX_LEFT_OPEN
            if more > 0:
                shown += f", and {more} more"
            detail += f", which leaves open {shown}"
        return NotEvaluable(self.role, NotEvaluableKind.ROLE, self.reason, detail)


# The reason the role assembly files the gap of a policy under, by slot, where the input
# does not hold the document (``threatcode.iam.assembly.why_opaque`` takes it)
_PART_REASONS: Final = {
    _IDENTITY: NotEvaluableReason.POLICY_OPAQUE,
    _BOUNDARY: NotEvaluableReason.BOUNDARY_OPAQUE,
    _TRUST: NotEvaluableReason.TRUST_POLICY_OPAQUE,
}


def _own_part(role: RoleModel, slot: str, policy: RolePolicy) -> _Part:
    """The gap a policy of ``role`` that could not be read leaves on that role.

    Where the input holds the document (``RolePolicy.stated``) the gap is one of input
    that was not analyzed and says what the policy leaves open. Otherwise it keeps the
    reason and the words the role assembly files it under. The entry of the assembly is
    written again here as the assembly writes it: the reason is the one
    ``threatcode.iam.assembly.why_opaque`` gives, the detail the label of the policy
    and the reason of its document, so that it can be taken out for this one; should
    the two ever differ, both are listed, which says the same thing twice and hides
    nothing.

    A policy that a read of the account did not return (``RolePolicy.not_collected``)
    gets ``NOT_COLLECTED`` from ``why_opaque`` in every slot, and its detail is the label
    and what was not collected, as the assembly files it, so that the role has that one
    reason wherever it is listed.
    """
    if policy.not_collected:
        detail = f"{policy.label}: {policy.not_collected}"
        reason = iam_assembly.why_opaque(policy, _PART_REASONS[slot])
        filed_as = NotEvaluable(role.address, NotEvaluableKind.ROLE, reason, detail)
        return _Part(role.address, reason, detail, filed_as)
    document = policy.document
    why = document.reason if isinstance(document, OpaquePolicy) else ""
    filed = iam_assembly.why_opaque(policy, _PART_REASONS[slot])
    if slot == _BOUNDARY:
        detail = why
        what = f"the permissions boundary of the role is in the input and cannot be read ({why})"
    else:
        detail = f"{policy.label}: {why}"
        what = f"the {slot} {policy.label} is in the input and cannot be read ({why})"
    replaces = NotEvaluable(role.address, NotEvaluableKind.ROLE, filed, detail)
    if policy.stated:
        return _Part(role.address, filed, what, replaces)
    return _Part(role.address, filed, detail, replaces)


def unread_trust(role: RoleModel) -> PathAssumption | None:
    """What a resource's running as ``role`` rests on; None where nothing is unread.

    A resource runs as its role only if the trust policy of the role lets the service
    of the resource assume it. Where that policy could not be read, nothing that rests
    on the role is definite: the paths of an entry that acts with it, the roles it
    gains by running code in another resource that runs as it, and the role-level
    findings of the role. Each is conditional and names the trust policy. A trust
    policy that can be read is not judged here.
    """
    if not isinstance(role.trust.document, OpaquePolicy):
        return None
    return PathAssumption(
        AssumptionKind.LIMITED_BY,
        role.trust.label,
        "The trust policy of the role could not be read; it is taken to let the "
        "service of the resource that runs as the role assume it.",
    )


def _running_as(
    role: RoleModel, certainty: ReachCertainty, assumptions: tuple[PathAssumption, ...]
) -> tuple[ReachCertainty, tuple[PathAssumption, ...]]:
    """A binding of a resource to ``role``, at most conditional where its trust is unread."""
    unread = unread_trust(role)
    if unread is None:
        return certainty, assumptions
    capped = weakest_certainty((certainty, ReachCertainty.CONDITIONAL))
    return capped, tuple(dict.fromkeys((*assumptions, unread)))


@dataclass
class _EntryResult:
    """What the walk of one entry found.

    ``gaps`` are the gaps that say all there is to say by themselves. ``unread`` are
    the policies that could not be read, each with what it leaves open for this entry:
    the gap of such a policy is written once per report, with what it leaves open for
    every entry (``run``).
    """

    radius: AgentBlastRadius
    paths: list[AgentPath] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    # The roles the entry acts with only through hops: the hops, in order
    gained: dict[str, tuple[ThroughHop, ...]] = field(default_factory=dict)
    gaps: list[NotEvaluable] = field(default_factory=list)
    unread: dict[_Part, list[str]] = field(default_factory=dict)


# A path a threat reports: its order key, the path, the row of the blast radius it is
# listed in (capability, target and role), and how severe its capability is
_Found = tuple[_OrderKey, AgentPath, tuple[str, str, str], int]


@dataclass
class _Walk:
    """What the walk of one entry has found so far (``_Walker._walk``)."""

    entry: EntryPoint
    own: Ownership
    gaps: list[NotEvaluable]
    # Why each own target the walk meets is the entry's own, by target address
    own_named_by: dict[str, tuple[OwnNamedBy, ...]] = field(default_factory=dict)
    queue: list[tuple[_StateKey, int, _State]] = field(default_factory=list)
    pushed: int = 0
    settled: dict[str, _State] = field(default_factory=dict)
    candidates: list[_Candidate] = field(default_factory=list)
    unknown: list[tuple[Held, _State, bool]] = field(default_factory=list)
    cut: set[str] = field(default_factory=set)
    # The policies that could not be read, each with what it leaves open here
    unread: dict[_Part, list[str]] = field(default_factory=dict)
    # The hops a trust policy that could not be read leaves open: the role, the hop
    blocked: list[tuple[RoleModel, str]] = field(default_factory=list)

    def push(self, state: _State) -> None:
        # The order key of the path that leads to the state, then the role, so that
        # the order is total; the count only keeps states from being compared
        last = state.prefix[-1] if state.prefix else None
        key = (
            -state.path_certainty.rank,
            len(state.prefix),
            last.destination if last is not None else "",
            last.capability if last is not None else "",
            state.destinations,
            state.role.address,
        )
        heapq.heappush(self.queue, (key, self.pushed, state))
        self.pushed += 1


def _kept_paths(
    entry: EntryPoint, found: list[_Found]
) -> tuple[list[AgentPath], dict[tuple[str, str, str], str]]:
    """The paths a threat reports, up to the cap, and the threat id of each, by its row.

    Past the cap, what is kept is what matters most: the most severe capability first,
    then the surest path, then the shortest. Among equals the capabilities take turns,
    the first path of each before the second of any, each in the order of the order key,
    which ends in the addresses. An entry on a wildcard reaches every node of every kind,
    and a cut by address alone would keep fifty ways to run a command in another agent
    and drop the one path that reads a secret. The paths that are kept are reported in
    the order they always were.
    """
    turns: dict[tuple[str, int, int], int] = {}
    weighed: list[tuple[tuple[int, int, int, int], int]] = []
    for index, (order, path, _, severity) in enumerate(found):
        level = (path.capability, order[0], order[1])
        turns[level] = turns.get(level, 0) + 1
        weighed.append(((-severity, order[0], order[1], turns[level]), index))
    first = sorted(index for _, index in sorted(weighed)[:MAX_PATH_THREATS_PER_ENTRY])
    kept = [found[index] for index in first]
    paths: list[AgentPath] = []
    threat_ids: dict[tuple[str, str, str], str] = {}
    for _, path, listed_as, _ in kept:
        paths.append(path)
        rule_id = path_rule_id(PathClass.PATH, path.capability)
        threat_ids[listed_as] = path_threat_id(rule_id, entry.address, path.target, path.capability)
    return paths, threat_ids


def merge_gaps(gaps: Iterable[NotEvaluable]) -> tuple[NotEvaluable, ...]:
    """Each resource or role once per reason, in the order of address, kind and reason.

    Where one reason was recorded several times for one address (two policies of a role
    that could not be read), the details are joined, in their sorted order, and each
    part of them once where it first comes. A gap merged before holds its parts joined
    already, so merging it again with one of them adds nothing. The parts are not
    sorted: one detail may hold ``"; "`` itself, and its words stay in their order.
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
        NotEvaluable(first[key].address, first[key].kind, first[key].reason, _joined(details[key]))
        for key in sorted(first)
    )


def _joined(details: Iterable[str]) -> str:
    """The details joined with ``"; "``, in sorted order, with each part once."""
    parts = (part for detail in sorted(details) for part in detail.split(_PART_SEPARATOR))
    return _PART_SEPARATOR.join(dict.fromkeys(parts))


_PART_SEPARATOR: Final = "; "


def _unresolved_gap(unresolved: UnresolvedRole) -> NotEvaluable:
    """The gap of a resource that runs as a role the graph cannot name.

    For a role property a read of the account did not return, the detail says only
    that: why it was not collected is the sentence of the resource's own gap, which the
    snapshot states for every value it did not collect and with which this one merges
    (``merge_gaps``), and each sentence of a gap is said once.
    """
    attribute = ".".join(str(part) for part in unresolved.attribute)
    detail = f"the role is named by {attribute}" if attribute else "the role cannot be named"
    if unresolved.reason is NotEvaluableReason.NOT_COLLECTED:
        detail += ", which was not collected"
    elif unresolved.reason is NotEvaluableReason.RESOLUTION_TRUNCATED:
        detail += ", which was not read: the resolution budget ran out before it was resolved"
    elif unresolved.text:
        detail += f" as {unresolved.text}"
    if unresolved.candidates:
        detail += f"; it may be one of {', '.join(unresolved.candidates)}"
    if len(detail) > _DETAIL_LENGTH:
        detail = detail[: _DETAIL_LENGTH - 3] + "..."
    # A role property a read of the account did not return is a gap of the resource,
    # which the input holds and did not collect in full, not of a role
    kind = (
        NotEvaluableKind.RESOURCE
        if unresolved.reason is NotEvaluableReason.NOT_COLLECTED
        else NotEvaluableKind.ROLE
    )
    return NotEvaluable(unresolved.resource, kind, unresolved.reason, detail)


class _Walker:
    """Walks every entry of one analysis over the reach of the roles."""

    def __init__(
        self,
        graph: AccessScope,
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
        self._parts: dict[str, tuple[tuple[NotEvaluable, ...], dict[str, _Part]]] = {}
        # The names the nodes state, read once for every entry (``access.ownership``)
        self._names = StatedNames(graph)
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
        # A resource runs as its role only where the trust policy lets it
        return [
            (role, *_running_as(role, binding.certainty, binding.assumptions))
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
        """The gaps of a resource whose role the role assembly could not name.

        A role property that holds a value of the wrong type is listed with the resource
        itself (``access_phase.resource_gaps``), as input that was not analyzed; the
        entry the assembly files for it, which reads such a value as a name it cannot
        resolve, is not listed beside it.
        """
        unresolved = self._unresolved.get(resource, ())
        misread = self._misread(resource) if unresolved else frozenset()
        return [
            _unresolved_gap(entry)
            for entry in unresolved
            if ".".join(str(part) for part in entry.attribute) not in misread
        ]

    def _misread(self, resource: str) -> frozenset[str]:
        """The properties of a resource that name one resource and hold another type."""
        node = self._graph.nodes.get(resource)
        if node is None:
            return frozenset()
        return frozenset(path for path, _ in adapters.misread_references(node, self._graph))

    def _gaps_of(self, role: RoleModel) -> tuple[tuple[NotEvaluable, ...], dict[str, _Part]]:
        """The gaps of a role, and its policies that the input states and that could not be read.

        The second by the slot of each policy and its label. The first are the gaps as
        the role assembly files them, without the ones those policies stand in for.
        """
        found = self._parts.get(role.address)
        if found is None:
            slots = [(_IDENTITY, policy) for policy in role.identity]
            if role.boundary is not None:
                slots.append((_BOUNDARY, role.boundary))
            slots.append((_TRUST, role.trust))
            parts: dict[str, _Part] = {}
            for slot, policy in slots:
                if policy.stated:
                    parts[f"{slot} {policy.label}"] = _own_part(role, slot, policy)
            replaced = {part.replaces for part in parts.values()}
            plain = tuple(gap for gap in role.not_evaluable if gap not in replaced)
            found = (plain, parts)
            self._parts[role.address] = found
        return found

    def _trust_part(self, role: RoleModel) -> _Part:
        """The gap the trust policy of a role leaves when it could not be read."""
        _, parts = self._gaps_of(role)
        stated = parts.get(f"{_TRUST} {role.trust.label}")
        return stated if stated is not None else _own_part(role, _TRUST, role.trust)

    def _forwarded(self, entry: EntryPoint) -> list[AgentPath]:
        """The paths an open gateway gives whoever calls it: one to each of its targets.

        The hop needs no grant, so it cites none: it rests on the gateway taking
        requests without credentials. It is as sure as the entry and as the target's
        belonging to the gateway, and conditional where the target is created under a
        condition or the gateway's policy engine may stop the call
        (``access_adapters.policy_engine_assumption``, through the index of policy engines
        the analysis shares: ``RoleReaches.engine_assumption``).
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
        paths: list[AgentPath] = []
        gateway = self._graph.get_node(entry.address)
        engine = self._reaches.engine_assumption(entry.address) if gateway is not None else None
        for forwarded in adapters.open_gateway_targets(self._graph, entry.address):
            if forwarded.undecided:
                continue
            assumptions = [*entry.assumptions, *forwarded.assumptions]
            if engine is not None:
                # The gateway's policy engine may stop the call (Cedar is not evaluated)
                assumptions.append(engine)
            node = self._graph.get_node(forwarded.address)
            there = adapters.while_it_exists(node) if node is not None else None
            if there is not None:
                assumptions.append(there)
            certainty = ReachCertainty.CONDITIONAL if assumptions else ReachCertainty.DEFINITE
            hop = AgentHop(
                source=entry.address,
                destination=forwarded.address,
                kind=capability.hop,
                capability=capability.id,
                certainty=certainty,
                evidence=(),
                assumptions=tuple(dict.fromkeys(assumptions)),
                open_access=opened,
            )
            paths.append(AgentPath(entry.address, forwarded.address, capability.id, (hop,)))
        return paths

    def _maybe_forwarded(self, entry: EntryPoint) -> list[str]:
        """The targets an open gateway may forward to: the input does not settle whose they are."""
        if self._open_gateway is None or entry.kind is not EntryKind.GATEWAY:
            return []
        return [
            forwarded.address
            for forwarded in adapters.open_gateway_targets(self._graph, entry.address)
            if forwarded.undecided
        ]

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
        except Exception as error:  # noqa: BLE001 - a failure is a gap of its entry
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

    def _hop(self, entry: EntryPoint, candidate: _Candidate, *, last: bool = True) -> AgentHop:
        """The hop of a candidate, with everything its certainty rests on.

        ``last`` for the hop a path ends with, which whose the target is bounds
        (``_Candidate.doubt``); not for one that a path goes on from."""
        state, held = candidate.state, candidate.held
        certainty = candidate.hop_certainty if last else candidate.through
        assumptions: list[PathAssumption] = []
        if certainty is not ReachCertainty.DEFINITE:
            if not state.prefix:
                assumptions.extend(entry.assumptions)
            assumptions.extend(state.assumptions)
            assumptions.extend(held.assumptions)
            if last and candidate.doubt is not None:
                assumptions.append(candidate.doubt)
        return AgentHop(
            source=state.source,
            destination=held.target.address,
            kind=held.capability.hop,
            capability=held.capability.id,
            certainty=certainty,
            evidence=held.evidence,
            assumptions=tuple(dict.fromkeys(assumptions)),
            set_aside=held.set_aside,
        )

    def _walk(self, entry: EntryPoint) -> _EntryResult:
        walk = _Walk(
            entry, ownership(entry, self._graph, self._names), self._unnamed(entry.address)
        )
        self._start(walk)
        while walk.queue:
            _, _, state = heapq.heappop(walk.queue)
            if state.role.address in walk.settled:
                continue
            walk.settled[state.role.address] = state
            self._visit(walk, state)
        for open_role, how in walk.blocked:
            # A role the entry acts with already is not one it has yet to gain
            if open_role.address not in walk.settled:
                trust = self._trust_part(open_role)
                self._note(walk, open_role, (), "", trust.replaces)
                walk.unread.setdefault(trust, []).append(how)
        found, opened = self._found_paths(entry, self._findings(walk.candidates))
        paths, threat_ids = _kept_paths(entry, found)
        radius = self._radius(walk, found, opened, threat_ids)
        settled = walk.settled
        through = {address: state.chain for address, state in settled.items() if state.prefix}
        return _EntryResult(radius, paths, list(settled), through, walk.gaps, walk.unread)

    def _start(self, walk: _Walk) -> None:
        """Queue the roles the entry runs as; a gap where the input binds none."""
        entry = walk.entry
        tool = self._through_a_tool(entry)
        for role, binding in self._roles.roles_of(entry.address):
            certainty, assumptions = _running_as(role, binding.certainty, binding.assumptions)
            if tool is not None:
                certainty = ReachCertainty.CONDITIONAL
                assumptions = (*assumptions, tool)
            walk.push(_State(role, entry.address, (), certainty, assumptions))
        if not walk.queue and not walk.gaps and not self._misread(entry.address):
            # A role property of the wrong type is listed with the resource already
            walk.gaps.append(
                NotEvaluable(
                    entry.address,
                    NotEvaluableKind.ROLE,
                    NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
                    "the input binds no role to this resource",
                )
            )

    def _note(
        self,
        walk: _Walk,
        role: RoleModel,
        slots: tuple[str, ...],
        left_open: str,
        without: NotEvaluable | None = None,
    ) -> None:
        """List a role with its gaps; its unread policies of ``slots`` leave ``left_open``.

        ``without`` is a gap of the role that another entry stands in for.
        """
        plain, parts = self._gaps_of(role)
        walk.gaps.extend(gap for gap in plain if gap != without)
        for key, part in parts.items():
            noted = walk.unread.setdefault(part, [])
            if key.startswith(slots):
                noted.append(left_open)

    def _visit(self, walk: _Walk, state: _State) -> None:
        """What a role the walk settled reaches: a candidate per hop, and the roles it gains."""
        entry = walk.entry
        reach = self._reaches.of(state.role)
        # What the role holds is a lower bound where a policy of it could not be read
        self._note(
            walk, state.role, (_IDENTITY, _BOUNDARY), f"what {entry.address} reaches with this role"
        )
        if unread_trust(state.role) is not None:
            runs = "runs" if state.source == entry.address else "gains"
            self._note(
                walk,
                state.role,
                (_TRUST,),
                f"whether {entry.address} {runs} this role at all, which is reported "
                "as conditional",
            )
        walk.gaps.extend(reach.gaps)
        self.visits += len(reach.held)
        # What every hop from this state is at most: the binding of its source to
        # the role, and for the first hop the entry; and what every path through it
        # is at most: that and the hops that led here
        hop_limit = _rank(state.certainty)
        if not state.prefix:
            hop_limit = min(hop_limit, _rank(entry.certainty))
        path_limit = min(hop_limit, _rank(state.path_certainty))
        for held in reach.held:
            self._consider(walk, state, held, hop_limit, path_limit)

    def _consider(
        self, walk: _Walk, state: _State, held: Held, hop_limit: int, path_limit: int
    ) -> None:
        """One hop of a settled role: a candidate, a row of unknown certainty, or nothing."""
        entry = walk.entry
        own = walk.own
        depth = len(state.prefix)
        target = held.target.address
        is_own = own.owns(held.target)
        if is_own:
            walk.own_named_by[target] = own.reason(held.target)
        # A target whose owner cannot be told is taken not to be the entry's own,
        # under an assumption that bounds what ends in it at conditional
        doubt = None if is_own else own.doubt(held.target)
        only_own, only_others = self._whose(held)
        if (only_own and not is_own) or (only_others and is_own):
            return
        held_rank = _rank(held.certainty)
        if held_rank == 0:
            walk.unknown.append((held, state, is_own))
            self._block(walk, state, held, path_limit)
            return
        for part in held.unread:
            if part.kind is UnreadKind.RESOURCE_POLICY:
                # The hop is conditional on a policy that could not be read
                why = part.policy.document
                reason = why.reason if isinstance(why, OpaquePolicy) else ""
                policy = _Part(
                    state.role.address,
                    NotEvaluableReason.POLICY_UNREADABLE,
                    f"the {_RESOURCE_POLICY} {part.policy.label} is in the input and "
                    f"cannot be read ({reason})",
                )
                walk.unread.setdefault(policy, []).append(
                    f"whether {entry.address} may use {held.capability.id} on {target}, "
                    "which is reported as conditional"
                )
        through_rank = min(held_rank, hop_limit)
        if doubt is not None:
            held_rank = min(held_rank, _rank(ReachCertainty.CONDITIONAL))
        path_rank = min(held_rank, path_limit)
        key = (
            -path_rank,
            depth + 1,
            entry.address,
            target,
            held.capability.id,
            (*state.destinations, target),
        )
        candidate = _Candidate(
            key,
            held,
            state,
            _BY_RANK[min(held_rank, hop_limit)],
            _BY_RANK[path_rank],
            is_own,
            depth + 1,
            doubt,
            _BY_RANK[through_rank],
        )
        walk.candidates.append(candidate)
        if held.capability.hop is HopKind.ASSUME:
            self._gain(walk, state, candidate)

    def _block(self, walk: _Walk, state: _State, held: Held, path_limit: int) -> None:
        """List the role a hop of unknown certainty would gain where its trust policy
        could not be read, with the hop it leaves open: neither followed nor dropped."""
        entry = walk.entry
        for part in held.unread:
            open_role = self._roles.get(held.target.address)
            if part.kind is not UnreadKind.TRUST or open_role is None:
                continue
            how = f"whether {entry.address} gains this role by {held.capability.id}"
            if state.source != entry.address:
                how += f" from {state.source}"
            if min(_rank(part.but_for), path_limit) == _rank(ReachCertainty.DEFINITE):
                how += " (everything else that hop needs holds for certain)"
            walk.blocked.append((open_role, how))

    def _gain(self, walk: _Walk, state: _State, candidate: _Candidate) -> None:
        """Queue the roles an assume hop gains, up to the depth of a chain."""
        held = candidate.held
        target = held.target.address
        depth = len(state.prefix)
        gained = self._gained(held.target)
        walk.gaps.extend(self._unnamed(target))
        if not gained:
            return
        if depth + 1 > MAX_ASSUME_DEPTH:
            walk.cut.update(role.address for role, _, _ in gained)
            return
        prefix = (*state.prefix, self._hop(walk.entry, candidate, last=False))
        for role, certainty, assumptions in gained:
            if role.address not in walk.settled:
                # A hop that gains the role itself is made by the role it starts
                # from; one that gains it at a resource uses that resource
                used = (
                    ThroughHop(held.capability.id, by=state.role.address)
                    if target == role.address
                    else ThroughHop(held.capability.id, on=target)
                )
                chain = (*state.chain, used)
                walk.push(_State(role, target, prefix, certainty, assumptions, chain))

    def _findings(self, candidates: list[_Candidate]) -> list[_Candidate]:
        """One finding per target and capability, the first by order key."""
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
        return findings

    def _found_paths(
        self, entry: EntryPoint, findings: list[_Candidate]
    ) -> tuple[list[_Found], list[AgentPath]]:
        """What a threat reports, in order: the paths that rest on a role, and for an open
        gateway the ones that rest on nothing but its being open; and those last ones."""
        # Each with the row of the blast radius it is listed in: capability, target and
        # role. The last entry of each is how severe the capability is, for the cap
        found: list[_Found] = []
        for candidate in findings:
            held = candidate.held
            hops = (*candidate.state.prefix, self._hop(entry, candidate))
            path = AgentPath(entry.address, held.target.address, held.capability.id, hops)
            found.append((candidate.key, path, candidate.row, held.capability.severity.rank))
        opened = self._forwarded(entry)
        for path in opened:
            severity = self._open_gateway.severity.rank if self._open_gateway is not None else 0
            found.append((path.order_key(), path, (path.capability, path.target, ""), severity))
        # One finding per target and capability, and a forwarded path ends in a target
        # of the gateway, which no capability of a role ends in: the keys are distinct
        found.sort(key=lambda entry_: entry_[0])
        return found, opened

    def _radius(
        self,
        walk: _Walk,
        found: list[_Found],
        opened: list[AgentPath],
        threat_ids: dict[tuple[str, str, str], str],
    ) -> AgentBlastRadius:
        """The blast radius of the entry."""
        entry = walk.entry
        rows = self._rows(walk, opened, threat_ids)
        listed = [
            Reach(
                capability=row[1],
                target=row[2],
                certainty=row[4],
                role=row[3],
                hops=row[5],
                own=row[6],
                threat_id=threat_ids.get(row[1:4], ""),
                own_named_by=row[7],
                own_undetermined=row[8],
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
        settled = walk.settled
        truncated = (
            len(found) > MAX_PATH_THREATS_PER_ENTRY
            or len(rows) > MAX_LISTED_REACH_PER_ENTRY
            or any(address not in settled for address in walk.cut)
        )
        entry_gaps = merge_gaps(
            (*walk.gaps, *(part.gap(left) for part, left in walk.unread.items()))
        )
        return AgentBlastRadius(
            agent=entry.address,
            kind=entry.kind,
            roles=tuple(settled),
            reach=tuple(listed),
            aggregated=aggregated,
            truncated=truncated,
            not_evaluable=entry_gaps,
            # The grants of the entry's roles that only a service can use: listed, not
            # counted, by role in the order of ``roles``
            set_aside=tuple(
                aside for state in settled.values() for aside in self._reaches.set_aside(state.role)
            ),
        )

    def _rows(
        self,
        walk: _Walk,
        opened: list[AgentPath],
        threat_ids: dict[tuple[str, str, str], str],
    ) -> list[_Row]:
        """The rows of the blast radius, sorted, the ones a threat reports first.

        Rows are sorted and cut before they are made: an entry on a wildcard reaches far
        more than is listed.
        """
        own_named_by = walk.own_named_by
        rows: list[_Row] = []
        for candidate in walk.candidates:
            reached = candidate.row
            rows.append(
                (
                    reached not in threat_ids,
                    *reached,
                    candidate.path_certainty,
                    candidate.hops,
                    candidate.own,
                    own_named_by.get(reached[1], ()) if candidate.own else (),
                    candidate.doubt.text if candidate.doubt is not None else "",
                )
            )
        for path in opened:
            reached = (path.capability, path.target, "")
            rows.append((reached not in threat_ids, *reached, path.certainty, 1, False, (), ""))
        if self._open_gateway is not None:
            for address in self._maybe_forwarded(walk.entry):
                capability = self._open_gateway.id
                rows.append(
                    (True, capability, address, "", ReachCertainty.UNKNOWN, 1, False, (), "")
                )
        for held, state, is_own in walk.unknown:
            rows.append(
                (
                    True,
                    held.capability.id,
                    held.target.address,
                    state.role.address,
                    ReachCertainty.UNKNOWN,
                    len(state.prefix) + 1,
                    is_own,
                    own_named_by.get(held.target.address, ()) if is_own else (),
                    "",
                )
            )
        rows.sort(key=lambda row: row[:4])
        return rows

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


def _written_out(graph: AccessScope, arns: NodeArns) -> dict[str, PolicyValue]:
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
        except Exception:  # noqa: BLE001, S112 - a node that cannot be read is not listed
            continue
    return found


def run(
    graph: AccessScope,
    roles: RoleAssembly,
    catalog: CapabilityCatalog,
    arns: NodeArns | None = None,
) -> AccessAnalysis:
    """The analysis; ``threatcode.agentcore.access.analyze`` is its public name."""
    entries = entry_points(graph, roles)
    if not entries:
        return AccessAnalysis()
    source: NodeArns = arns if arns is not None else adapters.RoleArns(graph.nodes)
    questions = Questions(analysis_premises(graph, arns=source))
    questions.same_resource(
        _written_out(graph, source),
        {
            address: adapters.continued_by(adapters.kind_of(node) or node.resource_type)
            for address, node in graph.nodes.items()
        },
    )
    questions.no_arn_begins_as(
        address
        for address, node in graph.nodes.items()
        if adapters.kind_of(node) in adapters.SEALED_KINDS
    )
    policies = adapters.resource_policies(graph)
    reaches = RoleReaches(graph, roles, catalog, source, questions, policies)
    walker = _Walker(graph, roles, entries, reaches, catalog.get(OPEN_GATEWAY_CAPABILITY))

    paths: list[AgentPath] = []
    radii: list[AgentBlastRadius] = []
    gaps: list[NotEvaluable] = []
    unread: dict[_Part, list[str]] = {}
    agents: dict[str, list[str]] = {}
    through: dict[str, list[ActsThrough]] = {}
    for entry in entries:
        result = walker.walk(entry)
        paths.extend(result.paths)
        radii.append(result.radius)
        gaps.extend(result.gaps)
        for part, left_open in result.unread.items():
            unread.setdefault(part, []).extend(left_open)
        for address in result.roles:
            agents.setdefault(address, []).append(entry.address)
            hop = result.gained.get(address)
            if hop is not None:
                through.setdefault(address, []).append(ActsThrough(entry.address, hop))

    unscoped: list[UnscopedGrant] = []
    for address in sorted(agents):
        role = roles.get(address)
        if role is None:
            continue
        for hold in sorted(reaches.of(role).wildcards, key=lambda found: found.capability):
            if is_unscoped_grant_finding(
                certainty=hold.certainty, scope=GrantScope.UNSCOPED, reached_from_entry=True
            ):
                # The finding rests on the role's being used, as a path does
                certainty, assumptions = _running_as(role, hold.certainty, hold.assumptions)
                unscoped.append(
                    UnscopedGrant(
                        role=address,
                        capability=hold.capability,
                        certainty=certainty,
                        evidence=hold.evidence,
                        agents=tuple(sorted(agents[address])),
                        assumptions=assumptions,
                        through=tuple(
                            sorted(through.get(address, ()), key=lambda found: found.agent)
                        ),
                    )
                )
    return AccessAnalysis(
        entries=tuple(entries),
        paths=tuple(paths),
        unscoped=tuple(unscoped),
        # A policy that could not be read is one entry, with what it leaves open for
        # every entry point
        not_evaluable=merge_gaps((*gaps, *(part.gap(left) for part, left in unread.items()))),
        blast_radius=tuple(radii),
        operations=questions.operations,
        set_aside=tuple(
            sorted(
                (
                    aside
                    for address in sorted(agents)
                    if (held := roles.get(address)) is not None
                    for aside in questions.set_aside(held)
                ),
                key=lambda aside: (aside.role, aside.policy, aside.statement_index),
            )
        ),
    )

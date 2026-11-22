"""Access analysis: what an agent that is already prompt-injected can reach.

Every agent runtime and every harness is taken to be under the control of whoever
controls its prompt, and every gateway without inbound auth is open to anyone. The
analysis asks what such an entry point can do with the IAM role it runs as, and with
the roles it can gain from there, and reports the answer hop by hop.

This module is the interface of that analysis: its types, its caps, the predicate that
tells a finding from inventory, and the signatures stream ACCESS implements. The id
recipe of an external target and the serialization of a role-level finding are
implemented; everything else raises ``NotImplementedError`` until that stream lands.

The model
=========

Access lives in a graph of its own: entry point, role, grant, target. It is never
added to the edges of ``InfraGraph``, because that graph merges edges between the same
pair of nodes, reports a boundary crossing for each, and drops edges past its limit.

- Entry points (``entry_points``): every node whose ``_tc.kind`` is runtime or harness,
  and every gateway whose inbound auth is ``none``. A graph without such a node has no
  entry, so nothing here changes what is reported for it.
- A principal is an entry point acting with a role: its own (``RoleAssembly.roles_of``)
  or one it gained through ``ASSUME`` hops. Any role reached from an entry is
  evaluated, whatever resource it belongs to.
- Capabilities come from the catalog (``CapabilityCatalog``; the real one is
  ``threatcode.agentcore.capabilities`` of stream KNOW, which this module does not
  import). A capability names the actions a principal needs, the kinds of resource it
  applies to, whether using it gains a role (``HopKind.ASSUME``) or acts on the target
  (``HopKind.INFLUENCE``), and its gates.
- Targets (``targets``): the nodes of the kinds the catalog names, and one external
  target for each scope that names something the input does not create.

How a role's reach is worked out, so that the cost grows with roles plus targets and
not with their product, and so that a grant on one node is never tested against the
others:

1. For each role, once, and for each action of each capability: ``iam.grants`` lists
   the Allow statements that apply. Each resource pattern is classified
   (``grant_scope``). A pattern anchored to one node by reference reaches that node and
   no other; a pattern that is not anchored is tested with ``iam.decide`` against the
   targets of the capability's kinds; a pattern that names something by text which is
   no node of the input reaches one external target.
2. The ARN a target is asked about is ``threatcode.iam.roles.node_arn``, with the
   premises of ``analysis_premises``. Nothing else builds a ``PolicyValue`` for a node.
3. A capability that needs several actions holds when each holds on the same target;
   its certainty is that of the weakest. ``iam:PassRole`` capabilities are asked with
   ``iam.pass_role``, and ``sts:AssumeRole`` with the trust policy of the target role
   as the resource policy.
4. The certainty of a grant is the answer of the evaluator, capped by
   ``RolePolicy.certainty_cap`` of the policy the statement is in: a recovered
   document and a Terraform computed read are at best conditional. Every conditional
   answer names why (``PathAssumption``).
5. A role whose evaluation raises ``iam.MatchLimitError`` is not evaluable
   (``EVALUATION_LIMIT``); any other error on one role is ``ANALYSIS_ERROR``. Neither
   stops the analysis, and neither is reported as a role that reaches nothing.

Hops
====

A hop exists when the grants hold and no gate says no:

- ``Gate.TARGET_USES_IAM_INBOUND_AUTH``: a runtime or harness that takes JWT inbound
  auth rejects the IAM invoke and exec actions, so those hops do not exist; inbound
  auth that is not known makes them conditional.
- ``Gate.TARGET_HAS_EXECUTION_ROLE``: a code interpreter or a browser hands out a role
  only when one is attached; without one there is nothing to gain and the hop does not
  exist; not known makes it conditional.

The certainty of a hop is that of the weakest of: its grants, the binding of the
source to the role it acts with (``BoundResource.certainty``; a Terraform computed
read is conditional), its gates, and, for the first hop, the entry itself
(``EntryPoint.certainty``).

Only ``ASSUME`` hops are followed, breadth first, to at most ``MAX_ASSUME_DEPTH`` of
them. Each role is entered once per entry, by its best path (``AttackPath.order_key``).

What is a finding
=================

Everything an entry reaches is listed in its blast radius (``AgentBlastRadius``). A
reach is also a path threat when one of the two predicates says so:

- ``is_direct_finding``: one hop, with the entry's own role.
- ``is_escalation_finding``: several hops, through roles the entry gained.

A reach of unknown certainty is never a path threat. Beside the paths, a grant that is
not scoped to named resources raises one finding per role and capability
(``is_unscoped_grant_finding``), and every role that was not evaluated in full raises
one finding of severity info and one ``NotEvaluable`` entry per reason.

Per entry at most ``MAX_PATH_THREATS_PER_ENTRY`` paths become threats, the first by
``AttackPath.order_key``, and at most ``MAX_LISTED_REACH_PER_ENTRY`` reaches are listed
one by one. What is past a cap is counted per role and capability
(``AggregatedReach``), and the entry's blast radius is marked ``truncated``; the same
mark is set when the depth cap stopped a traversal that had an ``ASSUME`` hop left to
follow.

Where it runs
=============

``HybridEngine.analyze`` in ``threatcode/engine/hybrid.py`` calls ``analyze`` after the
boundary phase and before the LLM phase, with ``graph.roles`` and the real catalog,
adds ``threats(...)`` to the report, sets ``ThreatReport.agent_blast_radius`` and
extends ``ThreatReport.not_evaluable``. The engine also lists there every resource it
reports as ``RESOURCE_NOT_EVALUABLE`` and every resource that carries the normalizer's
problem fact. Stream ACCESS makes that edit, after the second step 4 fix round has
merged.

The result is deterministic: it does not depend on the order of the nodes, on the
names of logical ids beyond their use as addresses, or on the hash seed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, Protocol

from threatcode.iam.evaluate import Premises
from threatcode.iam.match import Tri
from threatcode.iam.policy import PolicyValue
from threatcode.iam.roles import RoleAssembly, RoleModel
from threatcode.models.report import AgentBlastRadius, EntryKind, NotEvaluable
from threatcode.models.threat import (
    AttackPath,
    GrantEvidence,
    HopKind,
    PathAssumption,
    PathClass,
    ReachCertainty,
    Severity,
    Threat,
)

if TYPE_CHECKING:
    from threatcode.ir.graph import InfraGraph
    from threatcode.ir.nodes import InfraNode

__all__ = [
    "EXTERNAL_TARGET_PREFIX",
    "MAX_ASSUME_DEPTH",
    "MAX_LISTED_REACH_PER_ENTRY",
    "MAX_PATH_THREATS_PER_ENTRY",
    "METADATA_AGENTS",
    "METADATA_CAPABILITY",
    "METADATA_CERTAINTY",
    "METADATA_CLASS",
    "METADATA_EVIDENCE",
    "METADATA_REASONS",
    "AccessAnalysis",
    "Capability",
    "CapabilityCatalog",
    "EntryPoint",
    "Gate",
    "GrantScope",
    "Target",
    "TargetKind",
    "UnscopedGrant",
    "analysis_premises",
    "analyze",
    "entry_points",
    "external_target_id",
    "gate_state",
    "grant_scope",
    "is_direct_finding",
    "is_escalation_finding",
    "is_unscoped_grant_finding",
    "own_targets",
    "role_is_shared",
    "targets",
    "threats",
]

# -- Caps --------------------------------------------------------------------------------------

# The most ASSUME hops one path may hold. Real chains are one to three long (a code
# interpreter, then a role it may assume, then a role that one may pass); a path of
# five hops is the longest a reader can still follow. The cap bounds the length of a
# report, not the cost: each role is entered once per entry.
MAX_ASSUME_DEPTH: Final = 4

# The most path threats one entry raises. A role with a wildcard grant reaches every
# node of a kind; past this number the remainder is counted, not listed, and the
# unscoped grant itself is reported once per role and capability whatever the count.
MAX_PATH_THREATS_PER_ENTRY: Final = 50

# The most reaches listed one by one in the blast radius of one entry
MAX_LISTED_REACH_PER_ENTRY: Final = 200

# -- Keys of Threat.metadata on the threats of the analysis ------------------------------------

# Every threat of the analysis: the PathClass value, the capability id (absent for a
# role that is not evaluable) and the ReachCertainty value (absent likewise). The
# catalog's own metadata of the capability (owasp, mitre, references, facts, whether it
# is live-proven or docs-derived) is copied beside them under its own keys.
METADATA_CLASS: Final = "path_class"
METADATA_CAPABILITY: Final = "capability"
METADATA_CERTAINTY: Final = "certainty"
# PathClass.UNSCOPED_GRANT: the grants as GrantEvidence.to_dict(), and the addresses
# of the entries that act with the role
METADATA_EVIDENCE: Final = "evidence"
METADATA_AGENTS: Final = "agents"
# PathClass.ROLE_NOT_EVALUABLE: the gaps of the role as NotEvaluable.to_dict()
METADATA_REASONS: Final = "reasons"

# -- The capability catalog, as the analysis sees it -------------------------------------------


class Gate(str, Enum):
    """A fact of the target that decides whether a hop exists; see ``gate_state``."""

    # The target takes IAM (SigV4) inbound auth. With JWT inbound auth the IAM invoke
    # and exec actions are rejected (fact research.beyondtrust.jwt-not-reachable).
    TARGET_USES_IAM_INBOUND_AUTH = "target_uses_iam_inbound_auth"
    # The target has an execution role attached. A code interpreter or a browser
    # without one has no credentials to expose (fact research.beyondtrust.role-optional).
    TARGET_HAS_EXECUTION_ROLE = "target_has_execution_role"


class Capability(Protocol):
    """One thing a principal can do, as the catalog describes it.

    The real entries are those of ``threatcode.agentcore.capabilities``; stream ACCESS
    adapts them to this shape where the names differ.
    """

    @property
    def id(self) -> str:
        """The capability id, for example ``memory.read``; see ``path_rule_id``."""
        ...

    @property
    def hop(self) -> HopKind:
        """``ASSUME`` when using the capability gains the role of the target."""
        ...

    @property
    def severity(self) -> Severity:
        """The severity of a definite path that ends in this capability."""
        ...

    @property
    def target_kinds(self) -> tuple[str, ...]:
        """The kinds of resource the capability applies to, as the catalog names them."""
        ...

    @property
    def all_of(self) -> tuple[str, ...]:
        """The IAM actions the principal needs, every one of them, on the same target."""
        ...

    @property
    def any_of(self) -> tuple[str, ...]:
        """IAM actions of which one is enough, beside ``all_of``; empty when none."""
        ...

    @property
    def gates(self) -> tuple[Gate, ...]:
        """What must hold of the target for the hop to exist."""
        ...

    @property
    def passes_role_to(self) -> str | None:
        """The service principal a create-and-pass-role capability hands a role to.

        None for every other capability. When it is set, ``all_of`` holds
        ``iam:PassRole`` and the create actions, the target is the role that is passed,
        and that role has to trust the service.
        """
        ...

    @property
    def metadata(self) -> Mapping[str, Any]:
        """What a threat about the capability carries: owasp, mitre, references, facts."""
        ...


class CapabilityCatalog(Protocol):
    """The capabilities the analysis asks about."""

    def capabilities(self) -> Sequence[Capability]:
        """Every capability, in a fixed order."""
        ...

    def get(self, capability_id: str) -> Capability | None:
        """The capability with this id; None when the catalog has none."""
        ...


# -- Entry points and targets ------------------------------------------------------------------


@dataclass(frozen=True)
class EntryPoint:
    """Where an attacker starts: a node taken to be under their control.

    ``certainty`` is definite for a runtime, a harness and a gateway whose inbound auth
    is ``none`` for certain. A gateway whose inbound auth the input does not determine
    is an entry of conditional certainty with a ``GATE`` assumption, and every path
    from it is conditional at best. A gateway that has inbound auth for certain is no
    entry.
    """

    address: str
    kind: EntryKind
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("an entry point of unknown certainty is not an entry point")
        if (self.certainty is ReachCertainty.DEFINITE) is bool(self.assumptions):
            raise ValueError("an entry is conditional exactly when it rests on an assumption")


class TargetKind(str, Enum):
    """Whether a target is a node of the input."""

    NODE = "node"
    # Something the input does not create: a scope that names it by literal ARN, by a
    # parameter or by an import. One target per such scope, never every node of a kind.
    EXTERNAL = "external"


EXTERNAL_TARGET_PREFIX: Final = "external:"


def external_target_id(resource_kind: str, scope: str) -> str:
    """The id of an external target: ``external:<resource kind>:<scope as text>``.

    ``resource_kind`` is the catalog's name for what the capability applies to and
    ``scope`` the resource pattern as text (``str`` of the ``PolicyValue``), so the same
    scope gives the same target wherever it is granted. The id stands where a node
    address stands in a path, a reach and a threat id. An address the input chose can
    start with the same prefix; ``Target.kind`` tells the two apart, the text does not.

    Raises:
        ValueError: if the kind is empty or holds a colon, or the scope is empty.
    """
    if not resource_kind or ":" in resource_kind:
        raise ValueError(f"{resource_kind!r} is not the name of a resource kind")
    if not scope:
        raise ValueError("an external target is named by the scope that reaches it")
    return f"{EXTERNAL_TARGET_PREFIX}{resource_kind}:{scope}"


@dataclass(frozen=True)
class Target:
    """Something a capability can be used on.

    ``address`` is the node address, or ``external_target_id(...)`` for an external
    target. ``resource_kind`` is the catalog's name for what it is.
    """

    address: str
    kind: TargetKind
    resource_kind: str


# -- The finding predicate ---------------------------------------------------------------------


class GrantScope(str, Enum):
    """What a resource pattern of a grant covers, seen from one target it reaches."""

    # The pattern is anchored to the target by reference and covers nothing but the
    # target and its sub-resources: the grant was written for exactly this node
    TARGET = "target"
    # The pattern can cover resources other than the target: `*`, a wildcard that is
    # not confined to the target, or a resource named by text and not by reference
    # (an external scope)
    UNSCOPED = "unscoped"
    # Part of the pattern is not known (a parameter, an import, an unknown value), so
    # what it covers cannot be said: reach of unknown certainty
    UNDETERMINED = "undetermined"


def grant_scope(pattern: PolicyValue, target: Target) -> GrantScope | None:
    """Classify one resource pattern of a grant against one target. Stream ACCESS.

    The answer follows from ``iam.classify_resource(pattern)`` and
    ``threatcode.iam.roles.split_node_reference``:

    - the pattern is nothing but a reference to the target, or that reference with
      text around it that spells the target's own ARN, or followed by a sub-resource
      suffix: ``TARGET``;
    - the pattern is anchored the same way to another node: None, it grants nothing on
      this target;
    - everything, a glob, or literal text: ``UNSCOPED``;
    - a pattern the classifier cannot tell: ``UNDETERMINED``.

    ``NotResource`` is always ``UNSCOPED``. A pure function of its arguments.
    """
    raise NotImplementedError("stream ACCESS: grant_scope")


def own_targets(entry: EntryPoint, graph: InfraGraph) -> frozenset[str]:
    """The addresses that are the entry's own: reach to them is inventory. Stream ACCESS.

    The entry itself, and every node its properties refer to directly: each
    ``NodeAttribute`` read in ``InfraNode.references`` of the entry, definite or
    conditional (the role it runs as, its memory, its image repository). A conditional
    reference counts, because a Terraform plan has no other kind; unknown reach
    (``AnyInstance``) and reads that were not followed do not. References of other
    nodes to the entry do not make them its own, and neither does a second step: what
    the entry's memory refers to is not the entry's.
    """
    raise NotImplementedError("stream ACCESS: own_targets")


def role_is_shared(role: RoleModel, entries: Sequence[EntryPoint]) -> bool:
    """Whether two or more entry points run as the role. Stream ACCESS.

    Counts the entries among ``role.bound``, with definite and conditional bindings
    alike. Resources that are no entry (a code interpreter, a Lambda function) do not
    count: the predicate is about one agent acting on what was granted to another.
    """
    raise NotImplementedError("stream ACCESS: role_is_shared")


def gate_state(gate: Gate, target: InfraNode) -> Tri:
    """Whether a gate holds of a target: yes, no, or cannot tell. Stream ACCESS.

    Read from the derived facts of the node: ``inbound_auth`` for
    ``TARGET_USES_IAM_INBOUND_AUTH`` (``aws_iam`` is yes, any other definite value is
    no) and ``has_execution_role`` for ``TARGET_HAS_EXECUTION_ROLE``. A fact that is
    unknown or missing is ``MAYBE``, which makes the hop conditional with a ``GATE``
    assumption; ``NO`` means the hop does not exist. A node of a kind the gate does not
    apply to is ``YES``.
    """
    raise NotImplementedError("stream ACCESS: gate_state")


def is_direct_finding(
    *, own: bool, hop: HopKind, certainty: ReachCertainty, scope: GrantScope, shared: bool
) -> bool:
    """Whether a reach in one hop, with the entry's own role, is a path threat. Stream ACCESS.

    ``own`` says the target is one of ``own_targets``; ``hop`` is the kind of the hop;
    ``certainty`` its certainty; ``scope`` the widest ``GrantScope`` among the grants it
    rests on (``UNSCOPED`` over ``TARGET``); ``shared`` is ``role_is_shared`` of the
    entry's role.

    True exactly when all of these hold:

    - the target is not the entry's own;
    - the certainty is definite or conditional;
    - the hop is an ``INFLUENCE`` hop: gaining a role is not a finding by itself, what
      the gained role adds is (``is_escalation_finding``);
    - the grant is ``UNSCOPED``, or the role is shared.

    So a grant written for exactly this node, on a role only this entry runs as, is
    inventory: someone gave this agent this resource. The same grant on a role two
    agents run as is a finding for the agent the resource is not the own of.
    """
    raise NotImplementedError("stream ACCESS: is_direct_finding")


def is_escalation_finding(
    *, own: bool, hop: HopKind, certainty: ReachCertainty, without: ReachCertainty | None
) -> bool:
    """Whether a reach through gained roles is a path threat. Stream ACCESS.

    For a path of two or more hops. ``own``, ``hop`` and ``certainty`` are those of the
    target, the last hop and the whole path. ``without`` is the best certainty with
    which the entry reaches the same target with the same capability in fewer hops,
    None when it does not.

    True exactly when all of these hold:

    - the target is not the entry's own;
    - the certainty of the path is definite or conditional;
    - the last hop is an ``INFLUENCE`` hop;
    - the entry could not do it in fewer hops, or only less surely: ``without`` is None
      or ranks below ``certainty``.

    The scope of the grants does not matter here: the gained role may hold a grant
    written for exactly that node, and the finding is that the entry reaches it at all.
    A gained role that adds nothing the entry could not do raises nothing; the hop that
    gains it stays inventory.
    """
    raise NotImplementedError("stream ACCESS: is_escalation_finding")


def is_unscoped_grant_finding(
    *, certainty: ReachCertainty, scope: GrantScope, reached_from_entry: bool
) -> bool:
    """Whether a role's grant for a capability raises the role-level finding. Stream ACCESS.

    True exactly when the role is one an entry acts with (its own or a gained one), the
    capability holds on a scope that is ``UNSCOPED``, and the certainty is definite or
    conditional. One finding per role and capability, whether the scope covers no node
    of the input or a thousand. A role no entry reaches raises nothing.
    """
    raise NotImplementedError("stream ACCESS: is_unscoped_grant_finding")


# -- The analysis ------------------------------------------------------------------------------


@dataclass(frozen=True)
class UnscopedGrant:
    """A role holds a capability on a scope that is not confined to named resources.

    ``role`` is the address of the role, ``evidence`` the grants (one per action the
    capability needs), ``certainty`` that of the weakest, and ``agents`` the addresses
    of the entries that act with the role, sorted.
    """

    role: str
    capability: str
    certainty: ReachCertainty
    evidence: tuple[GrantEvidence, ...]
    agents: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("a grant of unknown certainty is not a finding")
        if not self.evidence:
            raise ValueError("an unscoped grant needs the statement it is in as evidence")
        if not self.agents:
            raise ValueError("a role no entry acts with raises no finding")

    def to_metadata(self) -> dict[str, Any]:
        """The entries of ``Threat.metadata`` that carry this finding."""
        return {
            METADATA_CLASS: PathClass.UNSCOPED_GRANT.value,
            METADATA_CAPABILITY: self.capability,
            METADATA_CERTAINTY: self.certainty.value,
            METADATA_EVIDENCE: [entry.to_dict() for entry in self.evidence],
            METADATA_AGENTS: list(self.agents),
        }


@dataclass(frozen=True)
class AccessAnalysis:
    """What ``analyze`` found.

    ``entries`` are the entry points, sorted by address. ``paths`` are the path
    findings, at most ``MAX_PATH_THREATS_PER_ENTRY`` per entry and one per entry,
    target and capability, sorted by entry and then by ``AttackPath.order_key``.
    ``unscoped`` are the role-level findings, sorted by role and capability.
    ``not_evaluable`` lists the roles that were not evaluated in full, one entry per
    role and reason, sorted. ``blast_radius`` has one entry per entry point, in the
    order of ``entries``. ``operations`` counts the questions put to the IAM evaluator
    (``grants``, ``decide``, ``trust``, ``pass_role``); the scaling test asserts on it.
    """

    entries: tuple[EntryPoint, ...] = ()
    paths: tuple[AttackPath, ...] = ()
    unscoped: tuple[UnscopedGrant, ...] = ()
    not_evaluable: tuple[NotEvaluable, ...] = ()
    blast_radius: tuple[AgentBlastRadius, ...] = ()
    operations: int = 0


def entry_points(graph: InfraGraph, roles: RoleAssembly) -> tuple[EntryPoint, ...]:
    """The entry points of a graph, sorted by address; see ``EntryPoint``. Stream ACCESS.

    Read from the derived facts of each node: its kind, and for a gateway its inbound
    auth. An entry whose role is not in ``roles`` is still an entry: it has an empty
    reach and a ``NotEvaluable`` entry that says why.
    """
    raise NotImplementedError("stream ACCESS: entry_points")


def targets(graph: InfraGraph, catalog: CapabilityCatalog) -> tuple[Target, ...]:
    """The nodes a capability of the catalog applies to, sorted by address. Stream ACCESS.

    External targets are not listed here; they come out of the scopes of the grants.
    """
    raise NotImplementedError("stream ACCESS: targets")


def analysis_premises(graph: InfraGraph) -> Premises:
    """What every question to the evaluator may take as given. Stream ACCESS.

    Bindings, which are facts and do not lower a certainty:

    - for each node that is a target, its ARN reference bound to the composed form of
      its ARN (the ARN format of its type with ``PARTITION_REFERENCE``,
      ``REGION_REFERENCE`` and ``ACCOUNT_REFERENCE`` and the id or name reference of
      the node), so that a policy that spells the ARN out matches the node as one that
      names it by reference does;
    - ``PARTITION_REFERENCE`` bound to the one partition the literal ARNs of the input
      name, and to ``aws`` when they name none. A role can never reach a resource of
      another partition, so a statement that names another partition than the
      deployment's grants nothing, and a template is taken to be deployed where its own
      ARNs point. When the literal ARNs name more than one partition, nothing is bound.

    Never bound: the account and the region. A literal account or region in a pattern
    matches a node only under an assumption that it is the deployment's own
    (``iam.Assumption`` on ``ACCOUNT_REFERENCE`` or ``REGION_REFERENCE``), which makes
    the answer conditional and names the assumption. Assumptions are offered only for
    these two references and for the partition when it is not bound; never for a node
    reference, a parameter or an import.
    """
    raise NotImplementedError("stream ACCESS: analysis_premises")


def analyze(graph: InfraGraph, roles: RoleAssembly, catalog: CapabilityCatalog) -> AccessAnalysis:
    """Work out what every entry point of ``graph`` can reach. Stream ACCESS.

    The module docstring is the specification: the model, how a role's reach is worked
    out, when a hop exists and how sure it is, the two finding predicates, the
    role-level finding, the caps and what happens past them.

    It never raises for a graph the parsers can produce and a catalog that passes its
    own checks: a role it fails on is listed as not evaluable. A graph without an entry
    point gives an empty result without asking the evaluator anything. The number of
    questions to the evaluator grows linearly with the number of roles plus the number
    of targets.
    """
    raise NotImplementedError("stream ACCESS: analyze")


def threats(
    analysis: AccessAnalysis, catalog: CapabilityCatalog, graph: InfraGraph
) -> list[Threat]:
    """The threats of an analysis, in a fixed order. Stream ACCESS.

    Every threat has the source ``ThreatSource.PATH``, the rule id of its class
    (``path_rule_id``) and the id ``path_threat_id`` gives for what its docstring says
    each class passes.

    - A path: ``Threat.path`` is the path; the severity is ``path_severity`` of the
      capability's severity and the path's certainty, the confidence
      ``path_confidence``; ``resource_address`` and ``resource_type`` are those of the
      entry; the metadata holds the class, the capability, the certainty and the
      catalog's metadata of the capability.
    - An unscoped grant: ``resource_address`` is the role; severity and confidence by
      the same mapping; the metadata is ``UnscopedGrant.to_metadata()`` and the
      catalog's metadata.
    - A role that is not evaluable: one threat per role, severity info, confidence
      1.0, ``resource_address`` the role, or the resource that names it when the role
      is no node of the input; ``METADATA_REASONS`` lists its gaps.

    The order: paths as in ``analysis.paths``, then unscoped grants, then the roles
    that are not evaluable.
    """
    raise NotImplementedError("stream ACCESS: threats")

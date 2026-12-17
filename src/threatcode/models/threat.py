"""Threat model data structures.

Beside the threat itself this module holds the typed evidence of an agent-path finding of
the AgentCore access analysis (``AgentPath`` and its hops), how sure a reach is
(``ReachCertainty``) with the fixed mapping from certainty to confidence and severity,
and the recipes for the rule id and the threat id of the findings that analysis
produces. The analysis itself is ``threatcode.agentcore.access``; nothing here computes
a path. An agent path is not one of the internet attack paths of
``threatcode.models.attack_path``: it starts at an agent taken to be prompt-injected.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final

from threatcode.constants import VALID_STRIDE_CATEGORIES

logger = logging.getLogger(__name__)

_SEVERITY_RANKS: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

VALID_EVIDENCE: frozenset[str] = frozenset({"config", "design", "scanner"})
"""Where the facts behind a finding came from.

``config`` is a configuration file read as written, ``design`` is a declared
design input (a diagram or an architecture description) and ``scanner`` is a
result ingested from another tool.
"""


@functools.total_ordering
class _RankOrdered:
    """Orders members by ``rank``.

    ``Severity`` mixes in ``str``, which already defines all four rich
    comparison operators on the string value. ``functools.total_ordering``
    only fills in operators a class does not define, so it has to run on a
    plain base class that comes first in the MRO instead of on ``Severity``
    itself, or the inherited string comparisons would win.
    """

    @property
    def rank(self) -> int:
        raise NotImplementedError

    def __eq__(self, other: object) -> bool:
        if isinstance(other, _RankOrdered):
            return self.rank == other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _RankOrdered):
            return NotImplemented
        return self.rank < other.rank

    def __hash__(self) -> int:
        return hash(self.rank)


class Severity(_RankOrdered, str, Enum):
    """How serious a threat is, from critical down to info."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANKS[self.value]

    def __hash__(self) -> int:
        return hash(self.value)


class ThreatSource(str, Enum):
    RULE = "rule"
    LLM = "llm"
    BOUNDARY = "boundary"
    SECRET = "secret"  # noqa: S105 - a finding source name, not a credential
    SCANNER = "scanner"
    # Found by the AgentCore access analysis: an agent path, an unscoped grant of a role,
    # or a role that could not be evaluated; see PathClass
    AGENT_PATH = "agent_path"


def hash_id(seed: str) -> str:
    """Stable 12 hex character identifier derived from a seed string."""
    return hashlib.sha256(seed.encode()).hexdigest()[:12]


_SEVERITIES_BY_RANK: Final = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


def lower_severity(severity: Severity) -> Severity:
    """The severity one level below ``severity``; info stays info."""
    return _SEVERITIES_BY_RANK[max(0, severity.rank - 1)]


# -- Certainty of a reach ------------------------------------------------------------------


class ReachCertainty(str, Enum):
    """How sure it is that a principal can do something to a target.

    The values are those of ``threatcode.iam.Certainty``, so an answer of the IAM
    evaluator converts with ``ReachCertainty(certainty.value)``.

    - ``DEFINITE``: the input shows it, whatever the request context: AWS allows it.
    - ``CONDITIONAL``: it holds when the assumptions listed with it are true (a
      ``Condition`` block is met, no Deny applies, a reference has the value a pattern
      names, a recovered policy is the one deployed).
    - ``UNKNOWN``: it cannot be ruled out and nothing more is known. Unknown reach is
      inventory: it is listed in the blast radius of an agent and is never a path threat.
    """

    DEFINITE = "definite"
    CONDITIONAL = "conditional"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """2 for definite, 1 for conditional, 0 for unknown."""
        return _CERTAINTY_RANKS[self.value]


_CERTAINTY_RANKS: Final = {"definite": 2, "conditional": 1, "unknown": 0}

# The confidence of a path threat, by the certainty of its path
DEFINITE_CONFIDENCE: Final = 1.0
CONDITIONAL_CONFIDENCE: Final = 0.6


def weakest_certainty(certainties: Iterable[ReachCertainty]) -> ReachCertainty:
    """The least sure of ``certainties``: what a chain of them amounts to.

    Raises:
        ValueError: if there are none, because nothing is not "definite".
    """
    found = list(certainties)
    if not found:
        raise ValueError("the weakest of no certainties is not defined")
    return min(found, key=lambda certainty: certainty.rank)


def path_confidence(certainty: ReachCertainty) -> float:
    """The confidence of a path threat: 1.0 when definite, 0.6 when conditional.

    Raises:
        ValueError: for ``UNKNOWN``, because unknown reach is never a path threat.
    """
    if certainty is ReachCertainty.DEFINITE:
        return DEFINITE_CONFIDENCE
    if certainty is ReachCertainty.CONDITIONAL:
        return CONDITIONAL_CONFIDENCE
    raise ValueError("unknown reach is never a path threat, so it has no confidence")


def path_severity(base: Severity, certainty: ReachCertainty) -> Severity:
    """The severity of a path threat whose capability has the severity ``base``.

    A definite path keeps ``base``; a conditional one is one level lower.

    Raises:
        ValueError: for ``UNKNOWN``, because unknown reach is never a path threat.
    """
    if certainty is ReachCertainty.DEFINITE:
        return base
    if certainty is ReachCertainty.CONDITIONAL:
        return lower_severity(base)
    raise ValueError("unknown reach is never a path threat, so it has no severity")


# -- Evidence of a hop -----------------------------------------------------------------------


class HopKind(str, Enum):
    """What a hop gives the principal that takes it."""

    # The principal ends up acting with the role of the destination: it runs code where
    # that role's credentials are served (a code interpreter, a shell command in another
    # runtime), assumes the role, passes it to a resource it creates, or changes the
    # code of a function that runs as it. Only these hops are followed further.
    ASSUME = "assume"
    # The principal acts on another agent, or on what another agent acts on, and gains
    # no role: it invokes it, writes what it remembers, changes its configuration.
    # Always the last hop of a path.
    INFLUENCE = "influence"
    # The principal uses the role it has in hand on a resource and gains no role: a
    # terminal read or write of data. It reads a memory or a secret, pulls an image.
    # Always the last hop of a path.
    ACCESS = "access"


class PolicyProvenance(str, Enum):
    """Where the policy that holds a statement comes from."""

    # The input holds the document: a mapping in a CloudFormation template, JSON text
    # in a Terraform plan. Its statements are what will be deployed.
    RENDERED = "rendered"
    # Rebuilt from an aws_iam_policy_document data source because the plan holds no
    # text. An assumption: every grant from it is at best conditional.
    RECOVERED_ASSUMED = "recovered_assumed"
    # An AWS managed policy whose document ships with ThreatCode, as of the snapshot date
    VENDORED = "vendored"
    # A policy that exists and cannot be read. It has no statements to cite; what it
    # may allow is unknown reach.
    OPAQUE = "opaque"
    # A customer managed policy that the input names and does not define, whose document
    # the user supplied (``threatcode scan --managed-policy``). The user states that it
    # is the document deployed, as the input states its own: it proves what it says.
    SUPPLIED = "supplied"

    @property
    def certainty_cap(self) -> ReachCertainty:
        """The most a grant from a policy of this provenance can be.

        Definite for a rendered or vendored policy, conditional for a recovered one,
        unknown for an opaque one.
        """
        return _PROVENANCE_CAPS[self.value]


_PROVENANCE_CAPS: Final = {
    "rendered": ReachCertainty.DEFINITE,
    "vendored": ReachCertainty.DEFINITE,
    "recovered_assumed": ReachCertainty.CONDITIONAL,
    "opaque": ReachCertainty.UNKNOWN,
    "supplied": ReachCertainty.DEFINITE,
}


class AssumptionKind(str, Enum):
    """Why a grant, a binding or a hop is conditional and not definite."""

    # The statement has a Condition block; conditions are not evaluated
    CONDITION = "condition"
    # Something else may take the grant away or has to agree with it: a Deny that may
    # apply, a permissions boundary, a policy that could not be read or was not given
    LIMITED_BY = "limited_by"
    # A reference is taken to have the value a pattern names, for example the region
    # and account of the stack for a literal region and account in an ARN
    REFERENCE_VALUE = "reference_value"
    # The policy was rebuilt from an aws_iam_policy_document data source and is taken
    # to be assigned unchanged
    RECOVERED_DOCUMENT = "recovered_document"
    # A Terraform value that is unknown at plan time and reads one attribute of one
    # node is taken to be exactly that attribute
    COMPUTED_READ = "computed_read"
    # A reference that holds under a condition or is inferred: a branch of Fn::If, the
    # instance of the same key of a for_each resource
    CONDITIONAL_REFERENCE = "conditional_reference"
    # A configuration gate whose state the input does not show: the inbound auth of a
    # runtime, whether a code interpreter has an execution role
    GATE = "gate"
    # A point no published source settles, which the capability catalog names: whether
    # the service authorizes an action on the ARN a statement names, for one. The
    # subject is the id of the open point in the catalog.
    OPEN_QUESTION = "open_question"
    # The entry is a gateway that anyone can call. Its caller acts through the tools of
    # the gateway and not with its role: the role bounds what a tool can do, and the
    # reach holds where a tool makes the request for its caller.
    GATEWAY_TOOL = "gateway_tool"
    # A value of the entry's configuration equals an identifier of the target, and another
    # resource could carry the same text: whether the target is the entry's own cannot be
    # told, and it is taken not to be. The subject is the address of the target.
    NOT_OWN = "not_own"


@dataclass(frozen=True)
class PathAssumption:
    """One thing that has to be true for a conditional answer to hold.

    ``subject`` names what the assumption is about, in the form its kind uses: the
    label of a statement or policy, the name of a reference, the address of a data
    source or of a node. ``text`` is one sentence a report can show.
    """

    kind: AssumptionKind
    subject: str
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind.value, "subject": self.subject, "text": self.text}


def _supplied_check(provenance: PolicyProvenance, supplied_from: str, what: str) -> None:
    if (provenance is PolicyProvenance.SUPPLIED) is not bool(supplied_from):
        raise ValueError(f"{what} names the file it was supplied in exactly when it was supplied")


@dataclass(frozen=True)
class BoundaryEvidence:
    """The statement of a permissions boundary that lets a grant through for certain.

    A role with a permissions boundary is allowed a request only when the boundary
    allows it as well (``threatcode.iam.evaluate``, "The permissions boundary"). A grant
    that is definite under a boundary names the Allow statement of the boundary that
    lets it through, so that the evidence shows the boundary was read. ``policy`` is the
    label of the boundary as ``threatcode.iam.roles.RolePolicy.label`` gives it,
    ``provenance`` where its document comes from, ``statement_index`` the position of
    the statement from 0 and ``sid`` its ``Sid``. ``supplied_from`` is the file the
    document was supplied in (``PolicyProvenance.SUPPLIED``), and empty otherwise.
    """

    policy: str
    provenance: PolicyProvenance
    statement_index: int
    sid: str | None = None
    supplied_from: str = ""

    def __post_init__(self) -> None:
        if self.provenance is PolicyProvenance.OPAQUE:
            raise ValueError("an opaque policy has no statement to cite as evidence")
        if self.statement_index < 0:
            raise ValueError("a statement index counts from 0")
        _supplied_check(self.provenance, self.supplied_from, "a boundary statement")

    def to_dict(self) -> dict[str, Any]:
        found: dict[str, Any] = {
            "policy": self.policy,
            "provenance": self.provenance.value,
            "statement_index": self.statement_index,
            "sid": self.sid,
        }
        if self.supplied_from:
            found["supplied_from"] = self.supplied_from
        return found


@dataclass(frozen=True)
class GrantEvidence:
    """One Allow statement a hop rests on: which role, which policy, which statement.

    A hop that needs several actions (starting a session and invoking in it; PassRole,
    a create action and the trust of the passed role) has one entry per action.

    ``role`` is the address of the role whose policy holds the statement; for a trust
    statement that is the role being assumed or passed. ``policy`` is the label of the
    policy as ``threatcode.iam.roles.RolePolicy.label`` gives it, and ``provenance``
    says where that policy comes from. ``statement_index`` is the position of the
    statement in its policy, from 0, and ``sid`` its ``Sid`` when it has one.
    ``action`` is the concrete action that was asked about, not the pattern that
    granted it. ``resource`` is the resource pattern of the statement that matched, as
    text, with every part that is not known written as ``<name of the reference>``; it
    is empty for a statement without a ``Resource`` element, such as a trust
    statement. ``assumptions`` are what this grant needs to hold; a grant that is
    definite has none.

    ``supplied_from`` is the file the document of the policy was supplied in
    (``PolicyProvenance.SUPPLIED``), and empty for every other provenance.
    ``boundary`` is the statement of the role's permissions boundary that lets the
    grant through for certain, and None when the role has no boundary or the boundary
    does not let it through for certain (an assumption then says so). Both keys are
    written by ``to_dict`` only when they are set.
    """

    role: str
    policy: str
    provenance: PolicyProvenance
    statement_index: int
    action: str
    resource: str
    sid: str | None = None
    assumptions: tuple[PathAssumption, ...] = ()
    supplied_from: str = ""
    boundary: BoundaryEvidence | None = None

    def __post_init__(self) -> None:
        if self.provenance is PolicyProvenance.OPAQUE:
            raise ValueError("an opaque policy has no statement to cite as evidence")
        if self.statement_index < 0:
            raise ValueError("a statement index counts from 0")
        _supplied_check(self.provenance, self.supplied_from, "a grant")

    def to_dict(self) -> dict[str, Any]:
        found: dict[str, Any] = {
            "role": self.role,
            "policy": self.policy,
            "provenance": self.provenance.value,
            "statement_index": self.statement_index,
            "sid": self.sid,
            "action": self.action,
            "resource": self.resource,
            "assumptions": [assumption.to_dict() for assumption in self.assumptions],
        }
        if self.supplied_from:
            found["supplied_from"] = self.supplied_from
        if self.boundary is not None:
            found["boundary"] = self.boundary.to_dict()
        return found


@dataclass(frozen=True)
class DenySetAside:
    """A Deny statement of a resource policy that the analysis set aside for a hop.

    A Deny whose one condition says the request was not sent over TLS applies to no
    request the caller sends over TLS, and whoever controls the agent sends it so
    (``threatcode.agentcore.access_iam``). It takes nothing away, and the hop does not
    rest on an assumption about it: the statement is named here so that a reader sees
    it was read. ``policy`` is the label of the resource policy, ``statement_index``
    the position of the statement in it, from 0, ``sid`` its ``Sid`` when it has one,
    and ``text`` one sentence a report can show.
    """

    policy: str
    statement_index: int
    text: str
    sid: str | None = None

    def __post_init__(self) -> None:
        if not self.policy or not self.text or self.statement_index < 0:
            raise ValueError("a Deny set aside names its policy and statement and says why")

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "statement_index": self.statement_index,
            "sid": self.sid,
            "text": self.text,
        }


@dataclass(frozen=True)
class OpenAccess:
    """What a hop rests on when it needs no grant: a resource that asks for no credentials.

    A gateway without inbound auth forwards the request of anyone to its targets, so
    the hop from that gateway to a target is allowed by no IAM statement and by no
    role: it is allowed by how the gateway is configured. ``resource`` is the address
    of the resource that lets anyone in, ``fact`` the derived fact that shows it
    (``threatcode.agentcore.tc_facts``) and ``value`` what the fact holds, as it is
    stored. ``text`` says the same in one sentence a report can show.
    """

    resource: str
    fact: str
    value: str
    text: str

    def __post_init__(self) -> None:
        if not self.resource or not self.fact or not self.value or not self.text:
            raise ValueError("open access names the resource, the fact, its value and says so")

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "fact": self.fact,
            "value": self.value,
            "text": self.text,
        }


@dataclass(frozen=True)
class AgentHop:
    """One step of an agent path.

    ``source`` and ``destination`` are node addresses; a destination that is not a node
    of the input is an external target id (``threatcode.agentcore.access.Target``).
    ``capability`` is the id of the capability the hop uses, from the capability
    catalog. ``certainty`` is that of the weakest thing the hop needs: its grants, the
    binding of the source to its role, its gates.

    A hop rests on one of two things, and says which. ``evidence`` lists the grants of
    a hop a role is allowed to take, at least one. ``open_access`` stands in their
    place for a hop that needs no credentials at all (``OpenAccess``): such a hop cites
    no statement, because none allows it. A hop has one or the other, never neither.

    ``assumptions`` are those of the hop that are not about one grant: a gate, the
    binding of a resource to its role. A hop that is definite has no assumption, here
    or on its evidence. ``set_aside`` names the Deny statements of resource policies
    that were read and take nothing away from the hop (``DenySetAside``); they are no
    assumptions.
    """

    source: str
    destination: str
    kind: HopKind
    capability: str
    certainty: ReachCertainty
    evidence: tuple[GrantEvidence, ...]
    assumptions: tuple[PathAssumption, ...] = ()
    open_access: OpenAccess | None = None
    set_aside: tuple[DenySetAside, ...] = ()

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("unknown reach is never a hop of a path")
        if not self.evidence and self.open_access is None:
            raise ValueError(
                "a hop needs the grant it rests on as evidence, or the open access that "
                "makes a grant unnecessary"
            )
        if self.evidence and self.open_access is not None:
            raise ValueError("a hop that needs no credentials cites no grant")
        if self.certainty is ReachCertainty.DEFINITE and (
            self.assumptions or any(entry.assumptions for entry in self.evidence)
        ):
            raise ValueError("a hop that rests on an assumption is conditional, not definite")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "source": self.source,
            "destination": self.destination,
            "kind": self.kind.value,
            "capability": self.capability,
            "certainty": self.certainty.value,
            "evidence": [entry.to_dict() for entry in self.evidence],
            "assumptions": [assumption.to_dict() for assumption in self.assumptions],
        }
        if self.open_access is not None:
            # Only where it is set: a hop that rests on grants serializes as it always did
            data["open_access"] = self.open_access.to_dict()
        if self.set_aside:
            # Only where it is set, as above
            data["set_aside"] = [entry.to_dict() for entry in self.set_aside]
        return data


@dataclass(frozen=True)
class AgentPath:
    """What an entry point can do to a target, hop by hop.

    ``entry`` is the address of the entry point: a runtime or a harness, taken to be
    prompt-injected, or a gateway that anyone can call. ``target`` is the address of
    what is reached, or an external target id. ``capability`` is what the entry can do
    to the target: the capability of the last hop. Every hop before the last is an
    ``ASSUME`` hop, each starts where the one before ended, the first starts at the
    entry and the last ends at the target.
    """

    entry: str
    target: str
    capability: str
    hops: tuple[AgentHop, ...]

    def __post_init__(self) -> None:
        if not self.hops:
            raise ValueError("a path has at least one hop")
        if self.hops[0].source != self.entry:
            raise ValueError("the first hop of a path starts at its entry")
        if self.hops[-1].destination != self.target:
            raise ValueError("the last hop of a path ends at its target")
        if self.hops[-1].capability != self.capability:
            raise ValueError("the capability of a path is that of its last hop")
        for before, after in zip(self.hops, self.hops[1:], strict=False):
            if before.kind is not HopKind.ASSUME:
                raise ValueError("only an assume hop can be followed by another hop")
            if before.destination != after.source:
                raise ValueError("a hop starts where the hop before it ended")

    @property
    def certainty(self) -> ReachCertainty:
        """The certainty of the path: that of its weakest hop."""
        return weakest_certainty(hop.certainty for hop in self.hops)

    def order_key(self) -> tuple[int, int, str, str, str, tuple[str, ...]]:
        """The key that orders candidate paths: surest first, then fewest hops.

        The rest of the key (entry, target, capability, the destinations of the hops)
        makes the order total, so that which paths are kept under a cap does not depend
        on the order in which they were found.
        """
        return (
            -self.certainty.rank,
            len(self.hops),
            self.entry,
            self.target,
            self.capability,
            tuple(hop.destination for hop in self.hops),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry,
            "target": self.target,
            "capability": self.capability,
            "certainty": self.certainty.value,
            "hops": [hop.to_dict() for hop in self.hops],
        }


# -- Rule ids and threat ids of the access analysis -------------------------------------------


class PathClass(str, Enum):
    """The classes of finding the access analysis produces; each has its rule ids."""

    # An entry point reaches a target that is not its own: one finding per entry,
    # target and capability, with the path as evidence (Threat.agent_path)
    PATH = "path"
    # A role holds a grant that is not scoped to named resources: one finding per role
    # and capability, however many targets it covers
    UNSCOPED_GRANT = "unscoped_grant"
    # A role could not be evaluated, in whole or in part: one finding per role, of
    # severity info, so that the gap is in every output format
    ROLE_NOT_EVALUABLE = "role_not_evaluable"


PATH_RULE_PREFIX: Final = "AGENTCORE_PATH_"
UNSCOPED_GRANT_RULE_PREFIX: Final = "AGENTCORE_UNSCOPED_"
ROLE_NOT_EVALUABLE_RULE_ID: Final = "AGENTCORE_ROLE_NOT_EVALUABLE"

# What stands in for the target in the threat id of a finding about a role as a whole
NO_TARGET: Final = ""

_CAPABILITY_ID: Final = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
_THREAT_ID_LENGTH: Final = 12


def path_rule_id(path_class: PathClass, capability: str = "") -> str:
    """The rule id of a finding of the access analysis. It never changes for a class.

    - ``PATH``: ``AGENTCORE_PATH_`` and the capability id in upper case with each dot
      as an underscore: ``memory.read`` gives ``AGENTCORE_PATH_MEMORY_READ``. The class
      of a path is the capability of its last hop, whatever hops lead to it.
    - ``UNSCOPED_GRANT``: ``AGENTCORE_UNSCOPED_`` and the capability the same way.
    - ``ROLE_NOT_EVALUABLE``: ``AGENTCORE_ROLE_NOT_EVALUABLE``; it takes no capability.

    A capability id is lower-case words of letters, digits and underscores joined by
    dots, as the capability catalog writes them. Two ids that differ only in a dot
    against an underscore (``a.b_c`` and ``a_b.c``) would share a rule id; the catalog
    must not hold such a pair.

    Raises:
        ValueError: if the capability is not such an id, is missing where the class
            needs one, or is given where the class takes none.
    """
    if path_class is PathClass.ROLE_NOT_EVALUABLE:
        if capability:
            raise ValueError("the rule id of a role that is not evaluable takes no capability")
        return ROLE_NOT_EVALUABLE_RULE_ID
    if _CAPABILITY_ID.fullmatch(capability) is None:
        raise ValueError(f"{capability!r} is not a capability id such as 'memory.read'")
    prefix = PATH_RULE_PREFIX if path_class is PathClass.PATH else UNSCOPED_GRANT_RULE_PREFIX
    return prefix + capability.upper().replace(".", "_")


def path_threat_id(rule_id: str, entry: str, target: str, capability: str) -> str:
    """The id of a threat of the access analysis: stable across runs and machines.

    It is the first 12 hexadecimal digits of the SHA-256 of the four parts, written as
    a JSON array after the word "path", so that no choice of addresses makes two
    different findings share their parts. What each class passes:

    - ``PATH``: the entry address, the target address or external target id, and the
      capability id. The hops are not part of the id: of several paths from one entry
      to one target with one capability only the first by ``AgentPath.order_key`` is
      reported, so a path that becomes shorter or surer keeps its id.
    - ``UNSCOPED_GRANT``: the role address as ``entry``, ``NO_TARGET``, the capability.
    - ``ROLE_NOT_EVALUABLE``: the role address as ``entry``, or, for a role that is not
      a node of the input, the address of the resource that names it (one finding per
      such resource); ``NO_TARGET``; and an empty capability.
    """
    seed = json.dumps(
        ["path", rule_id, entry, target, capability], ensure_ascii=True, separators=(",", ":")
    )
    return hashlib.sha256(seed.encode("ascii")).hexdigest()[:_THREAT_ID_LENGTH]


@dataclass
class Threat:
    """One finding: what is wrong, where it is, and how to fix it."""

    id: str
    title: str
    description: str
    stride_category: str
    severity: Severity
    source: ThreatSource
    resource_type: str
    resource_address: str
    mitigation: str = ""
    rule_id: str = ""
    confidence: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)
    mitre_techniques: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    # Source location of the evidence in the scanned file.
    location_file: str = ""
    location_start_line: int | None = None
    location_end_line: int | None = None
    # Stable identity of the finding across runs, set by the producer.
    fingerprint: str = ""
    # One of VALID_EVIDENCE.
    evidence: str = "config"
    # Name of the tool an ingested finding came from.
    tool: str = ""
    # Other identifiers of the same issue, such as CVE and GHSA ids.
    aliases: list[str] = field(default_factory=list)
    # The other endpoint of a boundary or flow finding.
    target_address: str = ""
    # Severity after context (internet reachability, data classification,
    # intentional exposure); ``severity`` stays the base severity of the rule.
    effective_severity: Severity | None = None
    severity_reason: str = ""
    # Ids of the attack paths this finding enables.
    path_ids: list[str] = field(default_factory=list)
    root_cause: str = ""
    # The agent path behind a finding of class PathClass.PATH; None for every other
    # threat. Serialized as "agent_path" only when it is set.
    agent_path: AgentPath | None = None

    def __post_init__(self) -> None:
        if self.stride_category not in VALID_STRIDE_CATEGORIES:
            raise ValueError(
                f"Unknown stride_category '{self.stride_category}' on threat '{self.title}'; "
                f"expected one of {sorted(VALID_STRIDE_CATEGORIES)}"
            )
        if self.evidence not in VALID_EVIDENCE:
            raise ValueError(
                f"Unknown evidence '{self.evidence}' on threat '{self.title}'; "
                f"expected one of {sorted(VALID_EVIDENCE)}"
            )

        # Validate and clamp confidence to valid range
        if not isinstance(self.confidence, (int, float)):
            logger.warning(
                "Invalid confidence type %s, defaulting to 1.0",
                type(self.confidence).__name__,
            )
            self.confidence = 1.0
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "stride_category": self.stride_category,
            "severity": self.severity.value,
            "source": self.source.value,
            "resource_type": self.resource_type,
            "resource_address": self.resource_address,
            "mitigation": self.mitigation,
            "rule_id": self.rule_id,
            "confidence": self.confidence,
            "metadata": self.metadata,
            "mitre_techniques": self.mitre_techniques,
            "mitre_tactics": self.mitre_tactics,
        }
        # Contract fields are emitted only when they differ from their defaults,
        # so output that does not use them stays byte-identical.
        if self.location_file:
            data["location_file"] = self.location_file
        if self.location_start_line is not None:
            data["location_start_line"] = self.location_start_line
        if self.location_end_line is not None:
            data["location_end_line"] = self.location_end_line
        if self.fingerprint:
            data["fingerprint"] = self.fingerprint
        if self.evidence != "config":
            data["evidence"] = self.evidence
        if self.tool:
            data["tool"] = self.tool
        if self.aliases:
            data["aliases"] = list(self.aliases)
        if self.target_address:
            data["target_address"] = self.target_address
        if self.effective_severity is not None:
            data["effective_severity"] = self.effective_severity.value
        if self.severity_reason:
            data["severity_reason"] = self.severity_reason
        if self.path_ids:
            data["path_ids"] = list(self.path_ids)
        if self.root_cause:
            data["root_cause"] = self.root_cause
        if self.agent_path is not None:
            data["agent_path"] = self.agent_path.to_dict()
        return data

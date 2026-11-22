"""Threat report aggregate.

Beside the threats a report can carry two things the access analysis and the engine add,
both serialized only when they hold something, so that every other report serializes as
it always did:

- ``agent_blast_radius``: for every agent, what it can reach, findings and inventory
  alike (``AgentBlastRadius``);
- ``not_evaluable``: the resources and roles that were not evaluated, in whole or in
  part (``NotEvaluable``). A report that lists any is incomplete: the absence of a
  finding on what it lists says nothing. Filtering threats by severity leaves the list
  alone, so the exit code of a scan can rest on it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from threatcode.models.threat import ReachCertainty, Severity, Threat


class NotEvaluableKind(str, Enum):
    """What was not evaluated."""

    # A resource: no rule could be evaluated on it, or not on all of it
    RESOURCE = "resource"
    # An IAM role: what it can reach is not known, or not in full
    ROLE = "role"


class NotEvaluableReason(str, Enum):
    """Why a resource or a role was not evaluated, in whole or in part.

    The first group is said of resources and the second of roles. A role can have
    several reasons; each says which part of its reach is missing.
    """

    # -- resources ---------------------------------------------------------------------
    # The properties of the resource are not a mapping, so they cannot be read
    PROPERTIES_UNREADABLE = "properties_unreadable"
    # The resolution budget ran out before the resource was resolved in full
    RESOLUTION_TRUNCATED = "resolution_truncated"
    # A transform or macro writes the resource, so what the input states is not what
    # is deployed
    REWRITTEN_BY_TRANSFORM = "rewritten_by_transform"
    # The derived facts of the resource could not be worked out (the normalizer failed
    # on it); every fact of it reads as unknown
    NORMALIZATION_FAILED = "normalization_failed"

    # -- roles -------------------------------------------------------------------------
    # A resource runs as a role the input does not create: a literal ARN, a parameter,
    # an import, a data source. Nothing of that role can be read.
    ROLE_NOT_IN_INPUT = "role_not_in_input"
    # The attribute that names the role of a resource cannot be resolved to one role
    ROLE_REFERENCE_UNKNOWN = "role_reference_unknown"
    # An identity policy of the role cannot be read (a jsonencode over a computed
    # value, a raw HCL expression, text built around references, a document AWS would
    # refuse). What it allows is unknown, and what the other policies allow is at most
    # conditional, because it may deny it.
    POLICY_OPAQUE = "policy_opaque"
    # The trust policy of the role cannot be read, so who can assume it or pass it is
    # not known
    TRUST_POLICY_OPAQUE = "trust_policy_opaque"
    # The role has a permissions boundary that cannot be read or is not in the input
    BOUNDARY_OPAQUE = "boundary_opaque"
    # An AWS managed policy is attached whose document is not vendored and which holds
    # no Deny according to the index: what it allows is unknown, the rest stands
    MANAGED_POLICY_NOT_VENDORED = "managed_policy_not_vendored"
    # A managed policy is attached of which nothing can be said: it holds a Deny
    # according to the index, the index does not list it, it is customer managed and
    # not in the input, or its ARN is not known. What it allows is unknown and what
    # the other policies allow is at most conditional.
    MANAGED_POLICY_UNKNOWN = "managed_policy_unknown"
    # The input attaches a policy somewhere that cannot be resolved, so it may be
    # attached to this role
    ATTACHMENT_UNRESOLVED = "attachment_unresolved"
    # The policies of the role are larger than a size limit of the IAM evaluator, or
    # evaluating them took more steps than its budget
    EVALUATION_LIMIT = "evaluation_limit"
    # The analysis failed on the role in a way it does not account for. Reported so
    # that a defect in the analysis is a visible gap and not a role without findings.
    ANALYSIS_ERROR = "analysis_error"


@dataclass(frozen=True)
class NotEvaluable:
    """One resource or role that was not evaluated, and why.

    ``address`` is the node address. For a role that is not a node of the input it is
    the address of the resource that names the role, and ``detail`` says how it names
    it. ``detail`` is one clause for a report: which policy, which attribute, which
    limit.
    """

    address: str
    kind: NotEvaluableKind
    reason: NotEvaluableReason
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "kind": self.kind.value,
            "reason": self.reason.value,
            "detail": self.detail,
        }


class EntryKind(str, Enum):
    """The kinds of entry point of the access analysis.

    The values are the ``_tc.kind`` values of these resource kinds.
    """

    # An agent runtime: taken to be prompt-injected
    RUNTIME = "runtime"
    # A harness: taken to be prompt-injected
    HARNESS = "harness"
    # A gateway that anyone can call (inbound auth NONE)
    GATEWAY = "gateway"


@dataclass(frozen=True)
class Reach:
    """One thing an agent can do to one target.

    ``target`` is a node address or an external target id. ``role`` is the address of
    the role whose grant gives the reach: the agent's own role when ``hops`` is 1, the
    last role gained otherwise. ``own`` says that the target is the agent itself or a
    node its properties refer to directly, which makes the reach inventory. ``threat_id``
    is the id of the path threat that reports this reach, and empty when no threat
    does: for an own target, for a grant scoped to exactly the target, for unknown
    certainty, and for a reach past the cap on path threats.
    """

    capability: str
    target: str
    certainty: ReachCertainty
    role: str
    hops: int = 1
    own: bool = False
    threat_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability,
            "target": self.target,
            "certainty": self.certainty.value,
            "role": self.role,
            "hops": self.hops,
            "own": self.own,
            "threat_id": self.threat_id,
        }


@dataclass(frozen=True)
class AggregatedReach:
    """Reach that is not listed target by target, because a cap was reached.

    ``targets`` is the number of targets the role reaches with the capability beyond
    those listed in ``AgentBlastRadius.reach``, and ``certainty`` the surest of them.
    """

    role: str
    capability: str
    targets: int
    certainty: ReachCertainty

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "capability": self.capability,
            "targets": self.targets,
            "certainty": self.certainty.value,
        }


@dataclass(frozen=True)
class AgentBlastRadius:
    """What one agent can reach if it is prompt-injected, or called by anyone.

    ``agent`` is the address of the entry point and ``kind`` what it is. ``roles`` are
    the addresses of the roles it acts with, its own first, then the ones it can gain
    through assume hops in the order they were gained. ``reach`` lists what it can do,
    sorted by capability, target and role; ``aggregated`` holds what a cap kept out of
    ``reach``, and ``truncated`` is True exactly when a cap (on assume depth, on path
    threats, on listed reach) cut something. ``not_evaluable`` names the roles among
    ``roles``, and the role of the agent itself when it is not in the input, that were
    not evaluated in full: what is listed is then a lower bound.
    """

    agent: str
    kind: EntryKind
    roles: tuple[str, ...] = ()
    reach: tuple[Reach, ...] = ()
    aggregated: tuple[AggregatedReach, ...] = ()
    truncated: bool = False
    not_evaluable: tuple[NotEvaluable, ...] = ()

    def by_capability(self) -> dict[str, tuple[Reach, ...]]:
        """The reach grouped by capability id, in the order of ``reach``."""
        grouped: dict[str, list[Reach]] = {}
        for entry in self.reach:
            grouped.setdefault(entry.capability, []).append(entry)
        return {capability: tuple(entries) for capability, entries in grouped.items()}

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "kind": self.kind.value,
            "roles": list(self.roles),
            "reach": [entry.to_dict() for entry in self.reach],
            "aggregated": [entry.to_dict() for entry in self.aggregated],
            "truncated": self.truncated,
            "not_evaluable": [entry.to_dict() for entry in self.not_evaluable],
        }


@dataclass
class ThreatReport:
    threats: list[Threat] = field(default_factory=list)
    scanned_resources: int = 0
    input_file: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version: str = ""
    # One entry per agent, in the order of the agents' addresses; empty when the input
    # holds no agent. Serialized only when it is not empty.
    agent_blast_radius: list[AgentBlastRadius] = field(default_factory=list)
    # The resources and roles that were not evaluated, each once per reason, in the
    # order of address, kind and reason. Serialized only when it is not empty.
    not_evaluable: list[NotEvaluable] = field(default_factory=list)

    def add(self, threat: Threat) -> None:
        self.threats.append(threat)

    def filter_by_severity(self, min_severity: Severity) -> list[Threat]:
        return [t for t in self.threats if t.severity >= min_severity]

    @property
    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for t in self.threats:
            counts[t.severity.value] = counts.get(t.severity.value, 0) + 1
        return counts

    @property
    def incomplete(self) -> bool:
        """True when a resource or a role was not evaluated: the scan is incomplete.

        This is what the scan-incomplete exit code rests on. It reads ``not_evaluable``
        and not the threats, so a severity filter that drops the info-severity findings
        about those resources and roles does not make the scan look complete.
        """
        return bool(self.not_evaluable)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": self.version,
            "timestamp": self.timestamp,
            "input_file": self.input_file,
            "scanned_resources": self.scanned_resources,
            "summary": self.summary,
            "total_threats": len(self.threats),
            "threats": [t.to_dict() for t in self.threats],
        }
        if self.agent_blast_radius:
            data["agent_blast_radius"] = [entry.to_dict() for entry in self.agent_blast_radius]
        if self.not_evaluable:
            data["not_evaluable"] = [entry.to_dict() for entry in self.not_evaluable]
        return data

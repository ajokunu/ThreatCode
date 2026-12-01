"""Threat report aggregate and the coverage block that says what a scan did not analyse.

Beside the threats a report can carry two things the AgentCore access analysis adds, both
serialized only when they hold something, so that every other report serializes as it
always did:

- ``agent_blast_radius``: for every agent, what it can reach, findings and inventory
  alike (``AgentBlastRadius``);
- ``not_evaluable``: the resources and roles that were not evaluated, in whole or in
  part (``NotEvaluable``). The absence of a finding on what it lists says nothing.
  Every entry has a reason, and every reason is of one of two classes
  (``NotEvaluableClass``): the input is there and could not be analyzed, or the answer
  lies outside the input. A report with an entry of the first class is incomplete
  (``ThreatReport.incomplete``). Filtering threats by severity leaves the list alone.

A row of the blast radius whose finding the scan removed (a suppression, the baseline or
``--min-severity``) keeps its ``threat_id`` and is written with ``left_out``, the cause
(``LeftOut``); the report keeps the causes in ``ThreatReport.left_out``, which is not
serialized and reaches no format except through those rows.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, ClassVar, Final

from threatcode.exceptions import ConfigError
from threatcode.models.attack_path import AttackPath
from threatcode.models.threat import ReachCertainty, Severity, Threat

SOURCE_DATE_EPOCH_ENV = "SOURCE_DATE_EPOCH"

# How many not-infrastructure paths a coverage block lists; the count is always complete.
NOT_IAC_PATH_LIMIT = 20


def current_timestamp() -> str:
    """ISO 8601 UTC time of now, or of ``SOURCE_DATE_EPOCH`` when that variable is set.

    ``SOURCE_DATE_EPOCH`` is the reproducible-builds convention: set it and two scans of the same
    input write byte-identical reports.

    Raises:
        ConfigError: ``SOURCE_DATE_EPOCH`` is set but is not an integer number of seconds.
    """
    raw = os.environ.get(SOURCE_DATE_EPOCH_ENV, "").strip()
    if not raw:
        return datetime.now(timezone.utc).isoformat()
    try:
        moment = datetime.fromtimestamp(int(raw), tz=timezone.utc)
    except (ValueError, OverflowError, OSError) as exc:
        raise ConfigError(
            f"{SOURCE_DATE_EPOCH_ENV} must be an integer number of seconds, got '{raw}'"
        ) from exc
    return moment.isoformat()


def threat_severity(threat: Threat) -> Severity:
    """The severity gates, filters and reports use: effective when set, else the base severity."""
    return threat.effective_severity if threat.effective_severity is not None else threat.severity


class NotEvaluableKind(str, Enum):
    """What was not evaluated."""

    # A resource: what the rules found on it, and what they did not find, does not say
    # what it sets, in whole or in part
    RESOURCE = "resource"
    # An IAM role: what it can reach is not known, or not in full
    ROLE = "role"
    # A kind of resource, named in words (``S3 buckets``): what a snapshot of a deployed
    # account does not hold of every resource of that kind (``SETTINGS_NOT_COLLECTED``).
    # It is no resource and no role, and is never counted among them
    RESOURCE_KIND = "resource_kind"


class NotEvaluableClass(str, Enum):
    """The two classes of reasons for which something was not evaluated.

    They differ in whether a scan of the same input can close the gap, and only the
    first makes a scan incomplete, which is what the scan-incomplete exit code says.
    """

    # The input holds the resource or the role, and it could not be analyzed: its
    # properties cannot be read, a budget ran out, a limit of the evaluator was met,
    # the analysis failed on it, a read of the account it was collected from did not
    # return. Correcting the input (collecting it again), or ThreatCode, closes the
    # gap, and until then "no finding" says nothing.
    INPUT_NOT_ANALYZED = "input_not_analyzed"
    # The answer lies outside the input or beyond static analysis: a role or a policy
    # the input only names, a document that is computed when the plan is applied, what
    # a transform writes. No scan of this input can close the gap. It is reported and
    # never makes a scan incomplete: a pipeline that fails on it could not be made to
    # pass.
    OUTSIDE_THE_INPUT = "outside_the_input"


class NotEvaluableReason(str, Enum):
    """Why a resource or a role was not evaluated, in whole or in part.

    The first group is said of resources and the second of roles. A role can have
    several reasons; each says which part of its reach is missing. ``reason_class``
    says of each reason which of the two classes it is of.
    """

    # -- resources ---------------------------------------------------------------------
    # The properties of the resource are not a mapping, so they cannot be read. The
    # rules are evaluated on it as on a resource that sets nothing.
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
    # A policy document of the role that the input holds itself cannot be read: text
    # that is no JSON, a document that is no policy, one AWS would refuse whatever the
    # values the input leaves open turn out to be. The input is there and was not
    # analyzed. The identity policies, the permissions boundary and the trust policy
    # are filed under it alike, with the policy named in the detail; the role assembly
    # decides it (``threatcode.iam.assembly``), and a document whose text the input
    # does not hold keeps the reason of its part (the one above and the two below).
    POLICY_UNREADABLE = "policy_unreadable"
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

    # -- resources and roles of an input collected from a deployed account -------------
    # A read of the account did not return its answer: it was refused, it failed, it
    # was throttled or its pages were cut short. Said of a resource (or of a label for
    # what a list would have named) whose part the input does not hold, and of a role
    # whose policies it does not hold, which may then allow and deny anything. Reading
    # the account again with the permissions the read needs closes the gap.
    NOT_COLLECTED = "not_collected"
    # A snapshot does not hold, by design, settings of this kind of resource that rules
    # read: the collector never reads them (encryption, versioning, logging and the like),
    # so the rules on them decide nothing, or it withholds their values but where one
    # equals the name of a resource it collected that an agent can own (an agent's
    # environment values), so the rules on them are evaluated on those values only. Said
    # once per kind, of a label in words ("S3 buckets") with the kind ``RESOURCE_KIND``,
    # and only of a snapshot. No scan of a snapshot can close it, and a complete
    # collection is still complete: it is of the class of what lies outside the input.
    SETTINGS_NOT_COLLECTED = "settings_not_collected"

    @property
    def reason_class(self) -> NotEvaluableClass:
        """Which of the two classes the reason is of; see ``NotEvaluableClass``.

        A reason that the table below does not list, because it was added without one,
        is of the first class: a gap nobody has classified must not read as a complete
        scan.
        """
        return _REASON_CLASSES.get(self, NotEvaluableClass.INPUT_NOT_ANALYZED)

    @property
    def leaves_scan_incomplete(self) -> bool:
        """True when an entry with this reason makes a scan incomplete."""
        return self.reason_class is NotEvaluableClass.INPUT_NOT_ANALYZED


# The class of every reason. This is the one place that says it: the exit code of a
# scan, the per-file result of ``fs`` and ``repo`` and the role pass all read it here.
_REASON_CLASSES: Final[Mapping[NotEvaluableReason, NotEvaluableClass]] = MappingProxyType(
    {
        NotEvaluableReason.PROPERTIES_UNREADABLE: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.RESOLUTION_TRUNCATED: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.NORMALIZATION_FAILED: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.EVALUATION_LIMIT: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.ANALYSIS_ERROR: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.POLICY_UNREADABLE: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.NOT_COLLECTED: NotEvaluableClass.INPUT_NOT_ANALYZED,
        NotEvaluableReason.REWRITTEN_BY_TRANSFORM: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.ROLE_NOT_IN_INPUT: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.ROLE_REFERENCE_UNKNOWN: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.POLICY_OPAQUE: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.TRUST_POLICY_OPAQUE: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.BOUNDARY_OPAQUE: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.MANAGED_POLICY_UNKNOWN: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.ATTACHMENT_UNRESOLVED: NotEvaluableClass.OUTSIDE_THE_INPUT,
        NotEvaluableReason.SETTINGS_NOT_COLLECTED: NotEvaluableClass.OUTSIDE_THE_INPUT,
    }
)


@dataclass(frozen=True)
class NotEvaluable:
    """One resource or role that was not evaluated, and why.

    ``address`` is the node address. For a role that is not a node of the input it is
    the address of the resource that names the role, and ``detail`` says how it names
    it. ``detail`` is one clause for a report: which policy, which attribute, which
    limit. The class of the reason (``NotEvaluableReason.reason_class``) is written
    out with the entry, so that a reader of a report can tell a scan that is
    incomplete from one whose answer lies outside the input.
    """

    address: str
    kind: NotEvaluableKind
    reason: NotEvaluableReason
    detail: str = ""

    @property
    def leaves_scan_incomplete(self) -> bool:
        """True when the entry makes the scan incomplete; see ``NotEvaluableClass``."""
        return self.reason.leaves_scan_incomplete

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "kind": self.kind.value,
            "reason": self.reason.value,
            "reason_class": self.reason.reason_class.value,
            "detail": self.detail,
        }


class LeftOut(str, Enum):
    """Why a finding is not in the report: the step of the scan that removed it.

    The scan removes findings in this order: suppressions, then the baseline (which sees only
    what suppressions kept), then ``--min-severity``. A finding to which two causes apply is
    removed by the first of them and carries that one, so each removed finding is counted once,
    under the same cause, in the coverage block (``suppressed``, ``baselined``,
    ``hidden_findings``).
    """

    # An entry of the ignore file matched it
    SUPPRESSED = "suppressed"
    # The baseline holds its fingerprint
    BASELINED = "baselined"
    # Its severity is below the one ``--min-severity`` names
    MIN_SEVERITY = "min_severity"

    def words(self, min_severity: str = "") -> str:
        """The cause in words, as Markdown and text print it; ``min_severity`` is the minimum."""
        if self is LeftOut.SUPPRESSED:
            return "suppressed"
        if self is LeftOut.BASELINED:
            return "in the baseline"
        return f"below {min_severity or 'the minimum severity'}"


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


class OwnNamedByKind(str, Enum):
    """What of an agent's configuration names a target as its own by a literal value."""

    # One of the environment variables the agent passes to its code holds, as its whole
    # value, the name the target's ARN is built from
    ENVIRONMENT_VARIABLE = "environment_variable"
    # The URI of the agent's container image pulls from the target, a repository
    CONTAINER_URI = "container_uri"


class OwnNamedWith(str, Enum):
    """What of a target the whole value of an environment variable equals (``OwnNamedBy``)."""

    # The name the target's ARN is built from
    NAME = "name"
    # The id the input states for the target as text, as a plan over deployed
    # infrastructure and a snapshot of a deployed account do
    ID = "id"
    # The ARN the input states for the target as text
    ARN = "arn"


@dataclass(frozen=True)
class OwnNamedBy:
    """One reason a target is an agent's own by a literal value: ``name`` is the name of
    the environment variable, and empty for the container URI. ``holds`` says what of the
    target the variable's value equals: its name, its id or its ARN. A container URI names
    a repository by its name only."""

    by: OwnNamedByKind
    name: str = ""
    holds: OwnNamedWith = OwnNamedWith.NAME

    def __post_init__(self) -> None:
        if self.by is not OwnNamedByKind.ENVIRONMENT_VARIABLE and (
            self.holds is not OwnNamedWith.NAME
        ):
            raise ValueError("only an environment variable names a target by its id or its ARN")

    def to_dict(self) -> dict[str, str]:
        found = {"by": self.by.value}
        if self.name:
            found["name"] = self.name
        # Written only for an id or an ARN, so that a row named by a name stays as it was
        if self.holds is not OwnNamedWith.NAME:
            found["holds"] = self.holds.value
        return found


@dataclass(frozen=True)
class Reach:
    """One thing an agent can do to one target.

    ``target`` is a node address or an external target id. ``role`` is the address of
    the role whose grant gives the reach: the agent's own role when ``hops`` is 1, the
    last role gained otherwise. ``own`` says that the target is one of the agent's own
    targets, which makes the reach inventory: the agent itself, or a node its
    properties refer to directly that is not itself a runtime, a harness or a gateway.
    Another agent, and a gateway, is never the agent's own. ``threat_id``
    is the id of the path threat that reports this reach, and empty when no threat
    does: for an own target, for a grant scoped to exactly the target, for unknown
    certainty, and for a reach past the cap on path threats. ``own_named_by`` says why
    an own target is the agent's own when only a literal value of the agent's
    configuration makes it so (``OwnNamedBy``), and is empty otherwise: for every
    target that is not own, and for one the agent's properties refer to.
    ``own_undetermined`` is, for a target whose owner cannot be told and that is taken
    not to be the agent's own, the sentence that says why (the text of the path's
    ``not_own`` assumption), and is empty for every other target.
    """

    capability: str
    target: str
    certainty: ReachCertainty
    role: str
    hops: int = 1
    own: bool = False
    threat_id: str = ""
    own_named_by: tuple[OwnNamedBy, ...] = ()
    own_undetermined: str = ""

    def to_dict(self, left_out: LeftOut | None = None) -> dict[str, Any]:
        """The row; ``left_out`` is why the report does not hold its finding, if it does not."""
        return {
            "capability": self.capability,
            "target": self.target,
            "certainty": self.certainty.value,
            "role": self.role,
            "hops": self.hops,
            "own": self.own,
            "threat_id": self.threat_id,
            # Written only where it says something, so that every other row stays as it was
            **({"left_out": left_out.value} if left_out is not None and self.threat_id else {}),
            **(
                {"own_named_by": [named.to_dict() for named in self.own_named_by]}
                if self.own_named_by
                else {}
            ),
            **({"own_undetermined": self.own_undetermined} if self.own_undetermined else {}),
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
class GrantSetAside:
    """An Allow statement of a role that allows a call only when a named service makes it.

    The condition of the statement requires ``aws:CalledVia``, ``aws:CalledViaFirst``
    or ``aws:CalledViaLast`` to name a service principal, and AWS sets those keys only
    when a service makes the call for the role. A call the agent makes directly gets
    nothing from it; a service the agent can drive may use it on the agent's behalf,
    with the agent's credentials, and the scanner lists it and does not follow that
    route. So no reach and no finding rests on it
    (``threatcode.agentcore.access_iam.allowed_only_through_a_service``). It is named
    here so that a reader sees the grant was read and why it was not counted; it is no
    finding and changes no count.

    ``role`` is the address of the role, ``policy`` the label of the policy as the
    evidence of a finding names it, ``statement_index`` the position of the statement
    in it, from 0, ``sid`` its ``Sid`` when it has one, ``service`` the service the
    condition names (several joined by " or "), ``capabilities`` the ids of the
    capabilities of the catalog for which the statement names at least one action the
    capability counts, on its targets or beside them (the ECR token of ``image.pull``),
    sorted and at least one, and ``text`` one sentence a report can show. The
    capabilities are read from the statement's actions alone: they say which
    capabilities its actions count for, not that it would have given one, since its
    resources and the other actions a capability needs are not asked.
    """

    role: str
    policy: str
    statement_index: int
    service: str
    capabilities: tuple[str, ...]
    text: str
    sid: str | None = None

    def __post_init__(self) -> None:
        if not self.role or not self.policy or not self.service or not self.text:
            raise ValueError("a grant set aside names its role, policy and service and says why")
        if self.statement_index < 0:
            raise ValueError("the position of a statement is counted from 0")
        if not self.capabilities:
            raise ValueError("a grant set aside is listed for the capabilities it would give")
        if list(self.capabilities) != sorted(set(self.capabilities)):
            raise ValueError("the capabilities of a grant set aside are sorted, each once")

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "policy": self.policy,
            "statement_index": self.statement_index,
            "sid": self.sid,
            "service": self.service,
            "capabilities": list(self.capabilities),
            "text": self.text,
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

    ``set_aside`` lists, for the roles among ``roles``, the Allow statements that were
    not counted because they allow a call only when a named service makes it
    (``GrantSetAside``), by role in the order of ``roles``, then by policy label and
    statement position. A statement that allows no action of any capability is not
    listed. It is no finding and changes no count. ``to_dict`` writes the key only when
    the list is not empty, so a block without one serializes as it always did.
    """

    agent: str
    kind: EntryKind
    roles: tuple[str, ...] = ()
    reach: tuple[Reach, ...] = ()
    aggregated: tuple[AggregatedReach, ...] = ()
    truncated: bool = False
    not_evaluable: tuple[NotEvaluable, ...] = ()
    set_aside: tuple[GrantSetAside, ...] = ()

    def by_capability(self) -> dict[str, tuple[Reach, ...]]:
        """The reach grouped by capability id, in the order of ``reach``."""
        grouped: dict[str, list[Reach]] = {}
        for entry in self.reach:
            grouped.setdefault(entry.capability, []).append(entry)
        return {capability: tuple(entries) for capability, entries in grouped.items()}

    def to_dict(self, left_out: Mapping[str, LeftOut] = MappingProxyType({})) -> dict[str, Any]:
        """The block; ``left_out`` maps the id of each finding the report does not hold to why."""
        data: dict[str, Any] = {
            "agent": self.agent,
            "kind": self.kind.value,
            "roles": list(self.roles),
            "reach": [entry.to_dict(left_out.get(entry.threat_id)) for entry in self.reach],
            "aggregated": [entry.to_dict() for entry in self.aggregated],
            "truncated": self.truncated,
            "not_evaluable": [entry.to_dict() for entry in self.not_evaluable],
        }
        if self.set_aside:
            # Only where it is set: a block without one serializes as it always did
            data["set_aside"] = [entry.to_dict() for entry in self.set_aside]
        return data


@dataclass
class Coverage:
    """What a scan read, what it could not analyse and what it set aside.

    A scan that looks clean while a file failed to parse is worse than a failed scan, so this block
    is part of every report.
    ``errors`` are input errors (each makes the scan exit 2); ``gaps`` are warning diagnostics the
    parsers and the graph recorded (an unanalysed module call, a Helm fallback render, unknown plan
    values, an unresolved intrinsic, a skipped document).
    """

    files_discovered: int = 0
    units_parsed: int = 0
    not_iac_count: int = 0
    # The first NOT_IAC_PATH_LIMIT root-relative paths of candidates no parser recognised.
    not_iac_paths: list[str] = field(default_factory=list)
    symlinks_skipped: int = 0
    # Named pipes, sockets and devices met while walking; they are never opened.
    special_files_skipped: int = 0
    # Input errors: {file, code, message}.
    errors: list[dict[str, str]] = field(default_factory=list)
    # Warning diagnostics as dicts: {level, code, message, file?, line?}.
    gaps: list[dict[str, Any]] = field(default_factory=list)
    # How many rule evaluations raised; the detail is in the report's rule_errors.
    rule_errors: int = 0
    # Findings and attack paths removed by .threatcodeignore entries.
    suppressed: int = 0
    # Findings and attack paths removed because the baseline already contains them.
    baselined: int = 0
    # How many of ``suppressed`` and ``baselined`` are attack paths; the rest are findings.
    suppressed_paths: int = 0
    baselined_paths: int = 0
    # What ``--min-severity`` left out of ``threats`` and ``attack_paths``, and the severity it cut
    # at. The gate saw all of it, so a report that hides findings has to say so.
    hidden_findings: int = 0
    hidden_paths: int = 0
    min_severity: str = ""

    @property
    def has_gaps(self) -> bool:
        """True when part of the input was not analysed in full (gaps or failed rules)."""
        return bool(self.gaps) or self.rule_errors > 0

    def note_not_iac(self, relpath: str) -> None:
        self.not_iac_count += 1
        if len(self.not_iac_paths) < NOT_IAC_PATH_LIMIT:
            self.not_iac_paths.append(relpath)

    def to_dict(self) -> dict[str, Any]:
        data = self._base_dict()
        # Emitted only when they differ from their defaults, so a report that sets nothing aside
        # and hides nothing is byte-identical to one from before these fields existed
        if self.suppressed_paths:
            data["suppressed_paths"] = self.suppressed_paths
        if self.baselined_paths:
            data["baselined_paths"] = self.baselined_paths
        if self.hidden_findings or self.hidden_paths:
            data["hidden"] = {
                "min_severity": self.min_severity,
                "findings": self.hidden_findings,
                "attack_paths": self.hidden_paths,
            }
        return data

    def _base_dict(self) -> dict[str, Any]:
        return {
            "files_discovered": self.files_discovered,
            "units_parsed": self.units_parsed,
            "not_iac": {"count": self.not_iac_count, "paths": list(self.not_iac_paths)},
            "symlinks_skipped": self.symlinks_skipped,
            "special_files_skipped": self.special_files_skipped,
            "errors": [dict(e) for e in self.errors],
            "gaps": [dict(g) for g in self.gaps],
            "rule_errors": self.rule_errors,
            "suppressed": self.suppressed,
            "baselined": self.baselined,
        }


@dataclass
class ThreatReport:
    """The result of a scan: every threat, the attack paths and what was covered."""

    # Version of the report document contract, written to every report as schema_version.
    SCHEMA_VERSION: ClassVar[str] = "2"

    threats: list[Threat] = field(default_factory=list)
    scanned_resources: int = 0
    input_file: str = ""
    # ISO 8601 UTC; the empty string means "leave it out" (scan --no-timestamp).
    timestamp: str = field(default_factory=current_timestamp)
    version: str = ""
    attack_paths: list[AttackPath] = field(default_factory=list)
    # LLM phase status: provider, model, status (ran, skipped or failed), error
    # and threat_count. None until the LLM phase has been evaluated.
    llm: dict[str, Any] | None = None
    # Rule evaluations that raised: {rule_id, node_id, error}.
    rule_errors: list[dict[str, str]] = field(default_factory=list)
    coverage: Coverage = field(default_factory=Coverage)
    # The inputs relative to the scan root, as they were before ``input_file`` became the paths as
    # typed. SARIF and Bitbucket anchor a result that has no location of its own at the first one,
    # and SARIF names its alert category after them. Not serialized.
    input_paths: list[str] = field(default_factory=list)
    # One entry per agent of the AgentCore access analysis, in the order of the agents'
    # addresses; empty when the input holds no agent. Serialized only when it is not empty.
    agent_blast_radius: list[AgentBlastRadius] = field(default_factory=list)
    # The resources and roles the AgentCore access analysis did not evaluate, each once
    # per reason, in the order of address, kind and reason. Serialized only when it is
    # not empty.
    not_evaluable: list[NotEvaluable] = field(default_factory=list)
    # Why each finding the scan removed is not in ``threats``, by threat id (``LeftOut``),
    # filled where the scan removes findings. Not serialized: it reaches a format only through
    # the rows of ``agent_blast_radius`` that cite such a finding (``left_out_causes``).
    left_out: dict[str, LeftOut] = field(default_factory=dict, repr=False, compare=False)

    def add(self, threat: Threat) -> None:
        self.threats.append(threat)

    def filter_by_severity(self, min_severity: Severity) -> list[Threat]:
        return [t for t in self.threats if threat_severity(t) >= min_severity]

    def duplicate_ids(self) -> list[str]:
        """Ids that more than one threat carries, sorted; empty when every id is unique.

        A threat id names one finding in the diff, in ``enabled_by`` and in a suppression, so two
        threats that share one would be merged or hidden together.
        """
        seen: set[str] = set()
        repeated: set[str] = set()
        for threat in self.threats:
            (repeated if threat.id in seen else seen).add(threat.id)
        return sorted(repeated)

    @property
    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for t in self.threats:
            key = threat_severity(t).value
            counts[key] = counts.get(key, 0) + 1
        return counts

    @property
    def incomplete(self) -> bool:
        """True when input that is there was not analyzed by the AgentCore analysis.

        That is a report with an entry in ``not_evaluable`` whose reason is of the class
        ``INPUT_NOT_ANALYZED``. An entry of the other class, whose answer lies outside the
        input, is reported and leaves the scan complete; see ``NotEvaluableClass``. It
        reads ``not_evaluable`` and not the threats, so a severity filter that drops the
        info-severity findings about those resources and roles does not make the scan
        look complete.
        """
        return any(entry.leaves_scan_incomplete for entry in self.not_evaluable)

    def unanalyzed(self) -> list[NotEvaluable]:
        """The entries that make the scan incomplete, in the order of ``not_evaluable``."""
        return [entry for entry in self.not_evaluable if entry.leaves_scan_incomplete]

    def left_out_causes(self) -> dict[str, LeftOut]:
        """The cause of each removed finding whose id no threat of the report carries.

        A row of ``agent_blast_radius`` that cites such an id says the cause; a finding of the
        report is never said to be left out, and a removed finding without a recorded cause (a
        report built outside the scan pipeline) gets no cause.
        """
        if not self.left_out:
            return {}
        shown = {threat.id for threat in self.threats}
        return {key: cause for key, cause in self.left_out.items() if key not in shown}

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.SCHEMA_VERSION,
            "version": self.version,
        }
        if self.timestamp:
            data["timestamp"] = self.timestamp
        data.update(
            {
                "input_file": self.input_file,
                "scanned_resources": self.scanned_resources,
                "summary": self.summary,
                "total_threats": len(self.threats),
                "threats": [t.to_dict() for t in self.threats],
                "attack_paths": [p.to_dict() for p in self.attack_paths],
                "coverage": self.coverage.to_dict(),
            }
        )
        if self.agent_blast_radius:
            causes = self.left_out_causes()
            data["agent_blast_radius"] = [
                entry.to_dict(causes) for entry in self.agent_blast_radius
            ]
        if self.not_evaluable:
            data["not_evaluable"] = [entry.to_dict() for entry in self.not_evaluable]
        # A skipped LLM phase is tracked in memory but not serialized.
        if self.llm is not None and self.llm.get("status") != "skipped":
            data["llm"] = dict(self.llm)
        if self.rule_errors:
            data["rule_errors"] = [dict(e) for e in self.rule_errors]
        return data

"""The findings of the access analysis as threats.

``threatcode.agentcore.access.threats`` is the public name of ``render``; its docstring
says what each class of finding carries. This module holds the wording. The title of a
threat is the same for every finding of one rule id, so that a format that groups by
rule (SARIF) has one title per rule; the entry, the target and the hops are in the
description and, for a path, in ``Threat.agent_path``.

``render`` raises when a finding cannot be written, which is a defect. The engine
writes the findings with ``render_each``: there a finding that cannot be written is
left out alone, and the agent or role it was about is listed as not evaluated
(``ANALYSIS_ERROR``), so that the defect is a gap every report shows and neither a
crash that hides every other finding nor a finding that is silently missing.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import Enum
from typing import Any, Final

from threatcode.agentcore.access import (
    METADATA_CAPABILITY,
    METADATA_CERTAINTY,
    METADATA_CLASS,
    METADATA_REASONS,
    AccessAnalysis,
    Capability,
    CapabilityCatalog,
    UnscopedGrant,
)
from threatcode.agentcore.access_paths import merge_gaps
from threatcode.agentcore.access_scope import ScopeNode
from threatcode.constants import VALID_STRIDE_CATEGORIES
from threatcode.engine.mitre import tactics_for_techniques
from threatcode.iam.roles import CHOICE_NOT_JUDGED
from threatcode.models.report import (
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
)
from threatcode.models.threat import (
    NO_TARGET,
    ROLE_NOT_EVALUABLE_RULE_ID,
    AgentPath,
    AssumptionKind,
    GrantEvidence,
    HopKind,
    PathAssumption,
    PathClass,
    ReachCertainty,
    Severity,
    Threat,
    ThreatSource,
    path_confidence,
    path_rule_id,
    path_severity,
    path_threat_id,
)

__all__ = ["failure", "render", "render_each"]

# The metadata key 1.0.0's fingerprint reads in place of the resource address
_FINGERPRINT_HINT: Final = "fingerprint_hint"

_DETAIL_LENGTH: Final = 200

# The severity of a finding about a capability the catalog no longer holds. It cannot
# happen with the catalog the analysis ran with; a threat is still better than none.
_FALLBACK_SEVERITY: Final = Severity.MEDIUM

_STRIDE_BY_HOP: Final[Mapping[HopKind, str]] = {
    HopKind.ASSUME: "elevation_of_privilege",
    HopKind.INFLUENCE: "tampering",
    HopKind.ACCESS: "information_disclosure",
}
_ROLE_TYPE: Final = "aws_iam_role"


def _plain(value: object) -> Any:
    """``value`` as plain JSON data: what a catalog holds as read-only views, copied."""
    if isinstance(value, Mapping):
        return {str(key): _plain(entry) for key, entry in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        entries = [_plain(entry) for entry in value]
        return sorted(entries, key=repr) if isinstance(value, (set, frozenset)) else entries
    if isinstance(value, Enum):
        return value.value
    return value


def _catalog_metadata(capability: Capability | None) -> dict[str, Any]:
    if capability is None:
        return {}
    copied = _plain(capability.metadata)
    return copied if isinstance(copied, dict) else {}


def _strings(value: object) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [entry for entry in value if isinstance(entry, str)]
    return []


def _mitre(metadata: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The ATT&CK techniques and tactics a capability names, as a rule's metadata does."""
    mitre = metadata.get("mitre")
    if not isinstance(mitre, Mapping):
        return [], []
    techniques = _strings(mitre.get("techniques"))
    tactics = _strings(mitre.get("tactics"))
    if techniques and not tactics:
        tactics = tactics_for_techniques(techniques)
    return techniques, tactics


def _stride(metadata: Mapping[str, Any], hop: HopKind | None) -> str:
    stated = metadata.get("stride")
    if isinstance(stated, str) and stated in VALID_STRIDE_CATEGORIES:
        return stated
    return _STRIDE_BY_HOP[hop] if hop is not None else "elevation_of_privilege"


def _summary(metadata: Mapping[str, Any]) -> str:
    summary = metadata.get("summary")
    return f" {summary.strip()}" if isinstance(summary, str) and summary.strip() else ""


def _resource_type(nodes: Mapping[str, ScopeNode], address: str) -> str:
    """The type a finding on ``address`` names: the graph's type of the resource."""
    node = nodes.get(address)
    return node.report_type if node is not None else ""


def _cited(evidence: tuple[GrantEvidence, ...]) -> str:
    """The statements a hop rests on, each with where its document came from.

    A document the user supplied names its file, and a grant that a permissions
    boundary lets through for certain names the statement of the boundary that does.
    """
    parts = []
    for entry in evidence:
        where = f"statement {entry.statement_index} of {entry.policy}{_from(entry.supplied_from)}"
        boundary = entry.boundary
        if boundary is not None:
            where += (
                f", let through by statement {boundary.statement_index} of the permissions "
                f"boundary {boundary.policy}{_from(boundary.supplied_from)}"
            )
        on = f" on {entry.resource}" if entry.resource else ""
        parts.append(f"{entry.action}{on} ({where})")
    return "; ".join(parts)


def _from(supplied_from: str) -> str:
    return f" as supplied in {supplied_from}" if supplied_from else ""


def _conditions(assumptions: list[PathAssumption]) -> str:
    texts = list(dict.fromkeys(assumption.text for assumption in assumptions))
    return f" It holds if: {' '.join(texts)}" if texts else ""


def _path_threat(
    path: AgentPath,
    capability: Capability | None,
    kinds: Mapping[str, EntryKind],
    nodes: Mapping[str, ScopeNode],
) -> Threat:
    metadata = _catalog_metadata(capability)
    certainty = path.certainty
    base = capability.severity if capability is not None else _FALLBACK_SEVERITY
    rule_id = path_rule_id(PathClass.PATH, path.capability)
    if kinds.get(path.entry) is EntryKind.GATEWAY:
        start = f"{path.entry} accepts requests from anyone."
    else:
        start = f"{path.entry} is an agent and is taken to be prompt-injected."
    steps = []
    assumptions: list[PathAssumption] = []
    for number, hop in enumerate(path.hops, start=1):
        if hop.open_access is not None:
            # No statement allows the hop, because none is needed
            rests_on = f"no grant is needed: {hop.open_access.text}"
        else:
            rests_on = f"allowed by {_cited(hop.evidence)}."
        steps.append(
            f"{number}. {hop.source} -> {hop.destination}: {hop.capability} "
            f"({hop.kind.value}, {hop.certainty.value}), {rests_on}"
        )
        assumptions.extend(hop.assumptions)
        for entry in hop.evidence:
            assumptions.extend(entry.assumptions)
    # Whose the target is: not the agent's own, or not known, where a value of the agent
    # equals an identifier of the target and another resource could carry the same text
    # (``Ownership.undetermined``), which an assumption of the last hop then says
    undetermined = any(
        assumption.kind is AssumptionKind.NOT_OWN for assumption in path.hops[-1].assumptions
    )
    if kinds.get(path.entry) is EntryKind.GATEWAY:
        whose = ""
    elif undetermined:
        whose = ", which may not be its own"
    else:
        whose = ", which is not its own"
    description = (
        f"{start} Whoever controls it can use {path.capability} on {path.target}{whose}."
        f"{_summary(metadata)} Hops: {' '.join(steps)}{_conditions(assumptions)}"
    )
    reaches = "may not be its own" if undetermined else "is not its own"
    techniques, tactics = _mitre(metadata)
    metadata.update(
        {
            METADATA_CLASS: PathClass.PATH.value,
            METADATA_CAPABILITY: path.capability,
            METADATA_CERTAINTY: certainty.value,
            # Two paths of one entry with one capability to two targets share the rule id
            # and the entry, so the fingerprint needs the target as well
            _FINGERPRINT_HINT: f"{path.entry} -> {path.target}",
        }
    )
    return Threat(
        id=path_threat_id(rule_id, path.entry, path.target, path.capability),
        title=f"Agent reaches a resource that {reaches} ({path.capability})",
        description=description,
        stride_category=_stride(metadata, path.hops[-1].kind),
        severity=path_severity(base, certainty),
        source=ThreatSource.AGENT_PATH,
        resource_type=_resource_type(nodes, path.entry),
        resource_address=path.entry,
        mitigation=(
            "Grant the role of the agent only the resources the agent needs, named by "
            "reference to each resource and not by a wildcard, give each agent a role of "
            "its own, and remove the statements cited above where the agent does not "
            "need them."
        ),
        rule_id=rule_id,
        confidence=path_confidence(certainty),
        metadata=metadata,
        mitre_techniques=techniques,
        mitre_tactics=tactics,
        target_address=path.target,
        agent_path=path,
    )


def _who_acts(grant: UnscopedGrant) -> str:
    """Which agents run as the role, and which act as it through hops, each hop in order.

    A hop is named by its capability and by what it uses: the resource whose role it
    gains (``on``), or the role that makes it where it gains a role itself (``by``).
    """
    running = grant.running_as
    parts: list[str] = []
    if running:
        verb = "runs" if len(running) == 1 else "run"
        parts.append(f"{', '.join(running)} {verb} as this role")
    else:
        parts.append("No agent runs as this role")
    for entry in grant.through:
        hops = ", then ".join(
            f"{hop.capability} on {hop.on}" if hop.on else f"{hop.capability} by {hop.by}"
            for hop in entry.hops
        )
        parts.append(f"{entry.agent} can act as it through {hops}")
    return "; ".join(parts)


def _unscoped_threat(
    grant: UnscopedGrant, capability: Capability | None, nodes: Mapping[str, ScopeNode]
) -> Threat:
    metadata = _catalog_metadata(capability)
    base = capability.severity if capability is not None else _FALLBACK_SEVERITY
    rule_id = path_rule_id(PathClass.UNSCOPED_GRANT, grant.capability)
    assumptions = [*grant.assumptions]
    assumptions.extend(assumption for entry in grant.evidence for assumption in entry.assumptions)
    description = (
        f"The role {grant.role} holds {grant.capability} through a grant that is not "
        f"confined to named resources: {_cited(grant.evidence)}.{_summary(metadata)} "
        f"{_who_acts(grant)}, so an attacker who controls "
        f"{'it' if len(grant.agents) == 1 else 'one of them'} can use the grant on every "
        f"resource the pattern covers, in this input and outside it.{_conditions(assumptions)}"
    )
    techniques, tactics = _mitre(metadata)
    metadata.update(grant.to_metadata())
    return Threat(
        id=path_threat_id(rule_id, grant.role, NO_TARGET, grant.capability),
        title=f"Role of an agent holds a grant on a wildcard ({grant.capability})",
        description=description,
        stride_category=_stride(metadata, None),
        severity=path_severity(base, grant.certainty),
        source=ThreatSource.AGENT_PATH,
        resource_type=_resource_type(nodes, grant.role),
        resource_address=grant.role,
        mitigation=(
            "Replace the wildcard by the ARNs of the resources the role needs, each named "
            "by reference to the resource."
        ),
        rule_id=rule_id,
        confidence=path_confidence(grant.certainty),
        metadata=metadata,
        mitre_techniques=techniques,
        mitre_tactics=tactics,
    )


def _not_evaluable_threat(
    address: str, gaps: list[NotEvaluable], nodes: Mapping[str, ScopeNode]
) -> Threat:
    resource_type = _resource_type(nodes, address)
    node = nodes.get(address)
    is_role = node is not None and node.resource_type == _ROLE_TYPE
    whose = f"the role {address}" if is_role else f"the role of {address}"
    reasons = []
    for gap in gaps:
        reason = gap.reason.value.replace("_", " ")
        reasons.append(f"{reason} ({gap.detail})" if gap.detail else reason)
    mitigation = (
        "Give the scanner the policies it could not read: write them into the same "
        "input, attach AWS managed policies whose documents are known, or scan the "
        "plan after the values it lacks are known."
    )
    description = (
        f"What {whose} allows could not be worked out in full: {'; '.join(reasons)}. "
        "What is reported about the agents that act with it is a lower bound, and the "
        "absence of a path through it says nothing."
    )
    if gaps and all(gap.detail.endswith(CHOICE_NOT_JUDGED) for gap in gaps):
        # Only the trust policy was not judged: what the role allows was worked out
        description = (
            f"The trust policy of {whose} is a choice between documents (Fn::If), which "
            "the AgentCore role rules do not judge. What the role allows was worked out, "
            "and the paths of the agents that run as it or gain it are listed."
        )
        mitigation = (
            "Write the trust policy as one document, so that the AgentCore role rules judge it."
        )
    return Threat(
        id=path_threat_id(ROLE_NOT_EVALUABLE_RULE_ID, address, NO_TARGET, ""),
        title="Role of an agent could not be evaluated in full",
        description=description,
        stride_category="information_disclosure",
        severity=Severity.INFO,
        source=ThreatSource.AGENT_PATH,
        resource_type=resource_type,
        resource_address=address,
        mitigation=mitigation,
        rule_id=ROLE_NOT_EVALUABLE_RULE_ID,
        confidence=path_confidence(ReachCertainty.DEFINITE),
        metadata={
            METADATA_CLASS: PathClass.ROLE_NOT_EVALUABLE.value,
            METADATA_REASONS: [gap.to_dict() for gap in gaps],
        },
    )


def render(
    analysis: AccessAnalysis, catalog: CapabilityCatalog, nodes: Mapping[str, ScopeNode]
) -> list[Threat]:
    """The threats of an analysis: paths, then unscoped grants, then roles not evaluable.

    ``nodes`` are the resources of the input by the address the analysis names them.
    """
    kinds = {entry.address: entry.kind for entry in analysis.entries}
    found = [
        _path_threat(path, catalog.get(path.capability), kinds, nodes) for path in analysis.paths
    ]
    found.extend(
        _unscoped_threat(grant, catalog.get(grant.capability), nodes) for grant in analysis.unscoped
    )
    found.extend(
        _not_evaluable_threat(address, gaps, nodes)
        for address, gaps in _by_address(analysis.not_evaluable)
    )
    return found


def _by_address(gaps: Iterable[NotEvaluable]) -> list[tuple[str, list[NotEvaluable]]]:
    """The gaps of each address, in the order of the addresses."""
    by_address: dict[str, list[NotEvaluable]] = {}
    for gap in gaps:
        by_address.setdefault(gap.address, []).append(gap)
    return sorted(by_address.items())


def failure(address: str, what: str, error: BaseException) -> NotEvaluable:
    """The gap a failure of the analysis leaves for the agent or role at ``address``.

    ``what`` says in a few words what failed.

    The reason is ``ANALYSIS_ERROR``, which is of the class that makes a scan
    incomplete: the input holds the agent, and what it reaches was not worked out or
    not written down. The detail names what failed and the error, cut to a length a
    report can show.
    """
    detail = f"{what} failed: {type(error).__name__}: {error}"
    if len(detail) > _DETAIL_LENGTH:
        detail = detail[: _DETAIL_LENGTH - 3] + "..."
    return NotEvaluable(address, NotEvaluableKind.ROLE, NotEvaluableReason.ANALYSIS_ERROR, detail)


def render_each(
    analysis: AccessAnalysis, catalog: CapabilityCatalog, nodes: Mapping[str, ScopeNode]
) -> tuple[list[Threat], tuple[NotEvaluable, ...]]:
    """The threats of an analysis, each written by itself, and everything not evaluated.

    The same threats in the same order as ``render`` when every finding can be written.
    A path or an unscoped grant that cannot be written is left out, and a gap says so
    for its entry or its role (``failure``); the other findings are written as they
    are. The second value holds the gaps of the analysis with those gaps added, merged
    (``access_paths.merge_gaps``): it is what the report lists as not evaluated. Each
    address in it has its finding of severity info; should that finding itself not be
    writable, the entry is still in the list, which is what the exit code reads.

    Never raises.
    """
    found: list[Threat] = []
    gaps: list[NotEvaluable] = list(analysis.not_evaluable)
    kinds: dict[str, EntryKind] = {}
    try:
        kinds = {entry.address: entry.kind for entry in analysis.entries}
    except Exception as error:  # noqa: BLE001 - each entry is listed as not analyzed
        gaps.extend(
            failure(entry.address, "reading the graph for the findings", error)
            for entry in analysis.entries
        )
    for path in analysis.paths:
        try:
            found.append(_path_threat(path, catalog.get(path.capability), kinds, nodes))
        except Exception as error:  # noqa: BLE001 - a finding not written is a gap of its entry
            what = f"writing the finding for {path.capability} on {path.target}"
            gaps.append(failure(path.entry, what, error))
    for grant in analysis.unscoped:
        try:
            found.append(_unscoped_threat(grant, catalog.get(grant.capability), nodes))
        except Exception as error:  # noqa: BLE001 - a finding not written is a gap of its role
            what = f"writing the finding for the unscoped grant of {grant.capability}"
            gaps.append(failure(grant.role, what, error))
    listed = merge_gaps(gaps)
    for address, about in _by_address(listed):
        try:
            found.append(_not_evaluable_threat(address, about, nodes))
        except Exception:  # noqa: BLE001, S112 - the entry stays listed, which the scan reads
            # The entry is in the list of what was not evaluated, which decides whether
            # the scan is complete; the finding of severity info only repeats it
            continue
    return found, listed

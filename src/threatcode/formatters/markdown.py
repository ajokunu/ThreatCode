"""Markdown output formatter for PR comments.

What the report says agrees with what it shows. A report that lists what was not
evaluated says so at the top, and one that is incomplete never says "No threats
detected." The findings the agent blast radius cites are in the report as the engine
returned it; a row whose finding a severity filter left out says so, and is not
"reported above".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

from threatcode.formatters._utils import escape_md as _escape_md
from threatcode.formatters._utils import escape_md_block, md_code_span
from threatcode.formatters.coverage import gap_sentence, is_kind_entry, kind_word
from threatcode.formatters.severity_filter import SeverityFilter
from threatcode.models.report import (
    AgentBlastRadius,
    NotEvaluable,
    OwnNamedByKind,
    OwnNamedWith,
    Reach,
    ThreatReport,
)
from threatcode.models.threat import (
    AttackPath,
    GrantEvidence,
    PathAssumption,
    PathHop,
    ReachCertainty,
    Threat,
    ThreatSource,
)

# The keys of Threat.metadata that carry the data of a finding about a role as a whole
# (threatcode.agentcore.access: METADATA_AGENTS, METADATA_EVIDENCE, METADATA_REASONS).
# The formatters read the output model only, so the names are repeated here; a test
# holds them equal.
_METADATA_AGENTS = "agents"
_METADATA_EVIDENCE = "evidence"
_METADATA_REASONS = "reasons"


def format_markdown(report: ThreatReport, *, severity_filter: SeverityFilter | None = None) -> str:
    """Format threat report as Markdown suitable for PR comments.

    ``severity_filter`` is the filter ``report.threats`` went through, if any: a report
    that it emptied says so instead of "No threats detected."
    """
    lines: list[str] = []

    lines.append("# ThreatCode Threat Model Report")
    lines.append("")
    lines.append(f"**Scanned resources:** {report.scanned_resources}")
    lines.append(f"**Total threats:** {len(report.threats)}")
    lines.append(f"**Timestamp:** {report.timestamp}")
    if report.not_evaluable:
        lines.append(
            f'**Not evaluated:** {_escape_md(gap_sentence(report))} See "Not evaluated" below.'
        )
    lines.append("")

    # Summary table
    if report.summary:
        lines.append("## Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = report.summary.get(sev, 0)
            if count > 0:
                icon = _severity_icon(sev)
                lines.append(f"| {icon} {sev.capitalize()} | {count} |")
        lines.append("")

    # Group threats by STRIDE category
    by_stride: dict[str, list[Threat]] = {}
    for t in report.threats:
        by_stride.setdefault(t.stride_category, []).append(t)

    for category, threats in sorted(by_stride.items()):
        lines.append(f"## {category.replace('_', ' ').title()}")
        lines.append("")

        for t in sorted(threats, key=lambda x: -x.severity.rank):
            icon = _severity_icon(t.severity.value)
            lines.append(f"### {icon} {_escape_md(t.title)}")
            lines.append("")
            lines.append(
                f"**Severity:** {t.severity.value.capitalize()} | "
                f"**Resource:** {md_code_span(t.resource_address)} | "
                f"**Source:** {t.source.value}"
            )
            if t.mitre_techniques:
                technique_links = ", ".join(t.mitre_techniques)
                lines.append(f"**MITRE ATT&CK:** {technique_links}")
            lines.append("")
            # The description is a block of its own, so it may keep its line breaks.
            # The title and the mitigation sit inside a heading and a quote, which a
            # line break would end, so theirs become spaces.
            lines.append(escape_md_block(t.description))
            lines.append("")
            if t.source is ThreatSource.PATH:
                lines.extend(_path_evidence(t))
            if t.mitigation:
                lines.append(f"> **Mitigation:** {_escape_md(t.mitigation.strip())}")
                lines.append("")

    shown = {threat.id for threat in report.threats}
    left_out = any(
        reach.threat_id and reach.threat_id not in shown
        for agent in report.agent_blast_radius
        for reach in agent.reach
    )
    if not report.threats:
        lines.append(
            _no_threats_line(
                incomplete=report.incomplete, left_out=left_out, severity_filter=severity_filter
            )
        )
        lines.append("")

    if report.agent_blast_radius:
        lines.extend(_blast_radius_section(report.agent_blast_radius, shown, left_out=left_out))
    if report.not_evaluable:
        lines.extend(_not_evaluated_section(report.not_evaluable))

    return "\n".join(lines)


# -- Findings of the access analysis -----------------------------------------------------------
#
# Every value below comes from the scanned input (an address, a policy label, a resource
# pattern) or from text written about it, so each goes through one of the helpers of
# _utils: a code span for what is quoted exactly, escape_md for prose. A table cell gets
# the code span made for a table, where a pipe needs a backslash.


def _code(value: object, *, in_table: bool = False) -> str:
    """``value`` as inline code; a dash when there is nothing to show."""
    return md_code_span(str(value), in_table=in_table) or "-"


def _row(cells: Iterable[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _table(header: tuple[str, ...], rows: Iterable[Iterable[str]]) -> list[str]:
    """A table and the empty line after it. The cells are already escaped."""
    return [_row(header), _row("---" for _ in header), *(_row(row) for row in rows), ""]


def _path_evidence(threat: Threat) -> list[str]:
    """What a finding of the access analysis rests on, below its description.

    For a path: the hops, and what the path assumes when it is conditional. For a
    finding about a role as a whole: the agents that act with the role and its grants,
    or the gaps that kept the role from being evaluated.
    """
    lines: list[str] = []
    if threat.path is not None:
        lines.extend(_attack_path(threat.id, threat.path))
    agents = _strings(threat.metadata.get(_METADATA_AGENTS))
    if agents:
        lines.append(f"**Agents that act with this role:** {', '.join(map(_code, agents))}")
        lines.append("")
    grants = _mappings(threat.metadata.get(_METADATA_EVIDENCE))
    if grants:
        lines.extend(
            _table(
                ("Action", "Resource", "Role", "Policy", "Statement"),
                (_grant_cells(grant) for grant in grants),
            )
        )
    gaps = _mappings(threat.metadata.get(_METADATA_REASONS))
    if gaps:
        lines.extend(
            _table(
                ("Not evaluated", "Reason", "Detail"),
                (
                    (
                        _code(gap.get("address", ""), in_table=True),
                        _escape_md(_words(gap.get("reason", ""))),
                        _escape_md(str(gap.get("detail", ""))),
                    )
                    for gap in gaps
                ),
            )
        )
    return lines


def _attack_path(threat_id: str, path: AttackPath) -> list[str]:
    hops = len(path.hops)
    chain = " -> ".join(
        _code(stop) for stop in (path.entry, *(hop.destination for hop in path.hops))
    )
    lines = [
        f"**Attack path** {_code(threat_id)} ({path.certainty.value}, "
        f"{hops} hop{'' if hops == 1 else 's'}): {chain}",
        "",
    ]
    lines.extend(
        _table(
            ("Hop", "From", "To", "Kind", "Capability", "Certainty", "Allowed by"),
            (
                (
                    str(number),
                    _code(hop.source, in_table=True),
                    _code(hop.destination, in_table=True),
                    _escape_md(hop.kind.value),
                    _code(hop.capability, in_table=True),
                    hop.certainty.value,
                    _allowed_by(hop),
                )
                for number, hop in enumerate(path.hops, start=1)
            ),
        )
    )
    lines.extend(_set_aside(path))
    assumptions = _assumptions(path)
    if assumptions:
        lines.append("The path holds when all of this is true:")
        lines.append("")
        for assumption in assumptions:
            lines.append(f"- {_escape_md(assumption.text)} ({_code(assumption.subject)})")
        lines.append("")
    return lines


def _set_aside(path: AttackPath) -> list[str]:
    """The Deny statements a hop passes because they take nothing away, one line each.

    The text is the one ``DenySetAside`` carries, the one the JSON report shows. A path
    with no such statement gets no line, so its report does not change.
    """
    lines = [
        f"- Hop {number}: statement {entry.statement_index}"
        f"{f' {_code(entry.sid)}' if entry.sid else ''} of {_code(entry.policy)} "
        f"was set aside. {_escape_md(entry.text)}"
        for number, hop in enumerate(path.hops, start=1)
        for entry in hop.set_aside
    ]
    return [*lines, ""] if lines else []


def _assumptions(path: AttackPath) -> list[PathAssumption]:
    """What a conditional path rests on, each assumption once, in the order of the hops."""
    found: dict[PathAssumption, None] = {}
    for hop in path.hops:
        for assumption in hop.assumptions:
            found.setdefault(assumption)
        for grant in hop.evidence:
            for assumption in grant.assumptions:
                found.setdefault(assumption)
    return list(found)


def _allowed_by(hop: PathHop) -> str:
    """What a hop rests on, in a table cell: its grants, or that it needs none."""
    if hop.open_access is not None:
        return f"No grant is needed: {_escape_md(hop.open_access.text)}"
    return "; ".join(_grant_sentence(grant) for grant in hop.evidence)


def _grant_sentence(grant: GrantEvidence) -> str:
    """One grant in a table cell: the action, what it is allowed on, and by which statement."""
    on = f" on {_code(grant.resource, in_table=True)}" if grant.resource else ""
    sid = f" {_code(grant.sid, in_table=True)}" if grant.sid else ""
    return (
        f"{_code(grant.action, in_table=True)}{on}, statement {grant.statement_index}{sid} of "
        f"{_code(grant.policy, in_table=True)}"
    )


def _grant_cells(grant: dict[str, Any]) -> tuple[str, ...]:
    """The cells of one grant of a role-level finding (``GrantEvidence.to_dict()``)."""
    statement = _escape_md(str(grant.get("statement_index", "")))
    if grant.get("sid"):
        statement += f" {_code(grant['sid'], in_table=True)}"
    return (
        _code(grant.get("action", ""), in_table=True),
        _code(grant.get("resource", ""), in_table=True),
        _code(grant.get("role", ""), in_table=True),
        _code(grant.get("policy", ""), in_table=True),
        statement,
    )


def _strings(value: object) -> list[str]:
    """``value`` when it is a list of text, as the metadata of a finding should hold."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _mappings(value: object) -> list[dict[str, Any]]:
    """``value`` when it is a list of mappings, as the metadata of a finding should hold."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _words(value: object) -> str:
    """An enum value as words: ``managed_policy_not_vendored`` reads better with spaces."""
    return str(value).replace("_", " ")


def _no_threats_line(
    *, incomplete: bool, left_out: bool, severity_filter: SeverityFilter | None
) -> str:
    """What a report without threats says in their place: never "clean" when it is not."""
    filtered = severity_filter is not None and severity_filter.left_out > 0
    if not incomplete and not left_out and not filtered:
        return "No threats detected."
    if severity_filter is not None and filtered:
        count = severity_filter.left_out
        parts = [
            f"No threats at or above {severity_filter.minimum.value} severity are shown. "
            f"The severity filter left out {count} finding{'' if count == 1 else 's'} "
            "below it."
        ]
    else:
        parts = ["No threats are shown."]
    if left_out:
        parts.append("A filter left out the findings the agent blast radius below cites.")
    if incomplete:
        parts.append(
            'The scan is incomplete: what is listed under "Not evaluated" was not analyzed.'
        )
    return " ".join(parts)


def _blast_radius_section(
    agents: list[AgentBlastRadius], shown: set[str], *, left_out: bool
) -> list[str]:
    """The blast radius of each agent. ``shown`` are the ids of the threats of the report."""
    where = (
        "A row with a finding is reported above as an attack path, unless it is marked as "
        "left out by a filter; every other row is inventory."
        if left_out
        else "A row with a finding is reported above as an attack path; every other row is "
        "inventory."
    )
    lines = [
        "## Agent blast radius",
        "",
        "What each agent can reach if it is prompt-injected, or called by anyone when it is "
        f"a gateway without inbound auth. {where}",
        "",
    ]
    for agent in agents:
        lines.append(f"### {_code(agent.agent)} ({_escape_md(agent.kind.value)})")
        lines.append("")
        if agent.roles:
            lines.append(f"**Roles:** {', '.join(map(_code, agent.roles))}")
            lines.append("")
        if agent.reach:
            lines.extend(
                _table(
                    ("Capability", "Target", "Certainty", "Role", "Hops", "Finding"),
                    (_reach_cells(reach, shown) for reach in agent.reach),
                )
            )
        else:
            lines.append("Nothing this agent can reach is listed.")
            lines.append("")
        if agent.truncated:
            lines.append(
                "**The listing is cut short.** A cap on depth or on the number of entries was "
                "reached, so this agent reaches more than the table shows."
            )
            lines.append("")
        if agent.aggregated:
            lines.extend(
                _table(
                    ("Role", "Capability", "Further targets", "Surest"),
                    (
                        (
                            _code(entry.role, in_table=True),
                            _code(entry.capability, in_table=True),
                            str(entry.targets),
                            entry.certainty.value,
                        )
                        for entry in agent.aggregated
                    ),
                )
            )
        lines.extend(_grants_set_aside(agent))
        if agent.not_evaluable:
            lines.append(
                "**Not evaluated in full.** What is listed for this agent is a lower bound."
            )
            lines.append("")
            lines.extend(_not_evaluated_table(agent.not_evaluable))
    return lines


def _grants_set_aside(agent: AgentBlastRadius) -> list[str]:
    """The grants of the agent's roles that only a service can use, one line each.

    They are no reach and no finding (``AgentBlastRadius.set_aside``). A block with
    none gets no line, so its report does not change.
    """
    if not agent.set_aside:
        return []
    lines = [
        "**Not counted.** These statements allow a call only when the named service makes "
        "it. A call the agent makes directly gets nothing from them; a service the agent "
        "can drive may use them on the agent's behalf, and the scanner lists them and does "
        "not follow that route. Each names actions that count for the capabilities shown:",
        "",
    ]
    for entry in agent.set_aside:
        sid = f" {_code(entry.sid)}" if entry.sid else ""
        lines.append(
            f"- Role {_code(entry.role)}, statement {entry.statement_index}{sid} of "
            f"{_code(entry.policy)}: only through {_code(entry.service)}; it names actions "
            f"that count for {', '.join(map(_code, entry.capabilities))}."
        )
    lines.append("")
    return lines


def _reach_cells(reach: Reach, shown: set[str]) -> tuple[str, ...]:
    if reach.threat_id:
        finding = _code(reach.threat_id, in_table=True)
        if reach.threat_id not in shown:
            finding += " (left out by a filter)"
    elif reach.own:
        finding = "own resource" + _own_named_by(reach)
    elif reach.certainty is ReachCertainty.UNKNOWN:
        finding = "unknown reach"
    else:
        finding = "-"
    if reach.own_undetermined:
        finding += f"; {_escape_md(reach.own_undetermined)}"
    return (
        _code(reach.capability, in_table=True),
        _code(reach.target, in_table=True),
        reach.certainty.value,
        _code(reach.role, in_table=True),
        str(reach.hops),
        finding,
    )


def _own_named_by(reach: Reach) -> str:
    """Why an own target is the agent's own, where only a literal value makes it so:
    empty for a target the agent refers to (``Reach.own_named_by``)."""
    reasons = [
        f"environment variable {_code(named.name, in_table=True)}{_HOLDS[named.holds]}"
        if named.by is OwnNamedByKind.ENVIRONMENT_VARIABLE
        else "the container URI"
        for named in reach.own_named_by
    ]
    return f", named by {' and '.join(reasons)}" if reasons else ""


# What a variable that names a target by more than its name holds (``OwnNamedBy.holds``);
# a variable that holds the target's name is said as before
_HOLDS: Final[Mapping[OwnNamedWith, str]] = {
    OwnNamedWith.NAME: "",
    OwnNamedWith.ID: ", which holds its id",
    OwnNamedWith.ARN: ", which holds its ARN",
}


def _not_evaluated_section(entries: list[NotEvaluable]) -> list[str]:
    """The section of what was not evaluated; one that lists a kind of resource
    (``coverage.is_kind_entry``) says so, and every other is as it always was."""
    named = (
        "These resources, roles and kinds of resource were"
        if any(is_kind_entry(entry) for entry in entries)
        else "These resources and roles were"
    )
    return [
        "## Not evaluated",
        "",
        f"{named} not evaluated, in whole or in part. The absence of "
        "a finding on them says nothing about what they allow.",
        "",
        *_not_evaluated_table(entries),
    ]


def _not_evaluated_table(entries: Iterable[NotEvaluable]) -> list[str]:
    listed = list(entries)
    first = (
        "Resource, role or kind"
        if any(is_kind_entry(entry) for entry in listed)
        else "Resource or role"
    )
    return _table(
        (first, "Kind", "Reason", "Detail"),
        (
            (
                _code(entry.address, in_table=True),
                kind_word(entry),
                _words(entry.reason.value),
                _escape_md(entry.detail),
            )
            for entry in listed
        ),
    )


def _severity_icon(severity: str) -> str:
    return {
        "critical": ":red_circle:",
        "high": ":orange_circle:",
        "medium": ":yellow_circle:",
        "low": ":blue_circle:",
        "info": ":white_circle:",
    }.get(severity, "")

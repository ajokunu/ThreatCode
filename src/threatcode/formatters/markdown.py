"""Markdown report, written to be posted as a pull request comment.

The report reads in the order a reviewer needs it:

1. a title, a hidden marker line (so a CI step can find its own comment and edit it in place) and
   a one-line verdict;
2. the severity table;
3. the attack paths, each as ordered hops, with a Mermaid flowchart of the hops;
4. a table of the top risks across all categories;
5. the findings, one section per STRIDE category with the category that holds the worst finding
   first, and findings that share a root cause on one resource collapsed into one entry; a finding
   of the AgentCore access analysis shows its agent path hop by hop, or the grants of its role;
6. the blast radius of every agent, when the input holds one (at most a third of the budget,
   shared out among the parts of each agent's block, each of which counts the rows it left
   out); a row whose finding the scan removed says why: ``(left out of this report:
   suppressed)``, ``(... : in the baseline)`` or ``(... : below high)`` for
   ``--min-severity high``, and a row whose finding this report's own budget left out says
   ``(not shown in this Markdown; see the JSON report)``;
7. what the scan could not analyse, and the state of the LLM phase.

An attack path says what each hop does in words (``sends traffic on HTTPS 443``, ``assumes the
role``), lists the findings that enable it once (a finding that enabled the hop before is not
repeated) and, when it starts with hops an earlier path already lists, says so instead of
repeating them.

GitHub rejects a comment over 65,536 characters, so the report is capped at ``MAX_CHARS`` (60,000).
When findings do not fit, the most severe are kept and a footer says how many were left out.
The report has no timestamp when the scan was run without one, so two runs over the same input
produce the same comment and an update in place shows no change.

Everything that comes from the scanned input goes through ``md_inline`` or ``md_code``, so a
hostile resource name or model output cannot start a heading, a list, a table row or an
@-mention.
A URL in running text becomes a code span rather than carrying an invisible character, so it can
be copied as it is and never turns into a link.
Severities are plain text labels such as ``[HIGH]``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

from threatcode.engine.mitre import TECHNIQUE_DB
from threatcode.formatters._utils import (
    STRIDE_ORDER,
    md_code,
    md_inline,
    plural,
    severity_counts,
    severity_label,
    stride_label,
    technique_url,
    threat_source,
    truncate,
    verdict_line,
)
from threatcode.formatters.diagram_labels import (
    Enabler,
    edge_phrase,
    hop_enablers,
    humanize_tokens,
    ordered_attack_paths,
    shared_prefix_length,
)
from threatcode.formatters.mermaid import attack_path_flowchart
from threatcode.models.attack_path import AttackPath
from threatcode.models.report import (
    AgentBlastRadius,
    GrantSetAside,
    OwnNamedByKind,
    OwnNamedWith,
    Reach,
    ThreatReport,
    threat_severity,
)
from threatcode.models.threat import (
    AgentHop,
    AgentPath,
    GrantEvidence,
    PathAssumption,
    ReachCertainty,
    Severity,
    Threat,
    ThreatSource,
)

if TYPE_CHECKING:
    from threatcode.ir.graph import InfraGraph

__all__ = ["MARKER", "MAX_CHARS", "format_markdown"]

MARKER = "<!-- threatcode-report -->"
# GitHub's limit for a comment is 65,536 characters; the rest is headroom.
MAX_CHARS = 60_000
TOP_RISKS = 10
MAX_PATHS = 10
MAX_PATH_DIAGRAMS = 5
MAX_LISTED = 10
_TITLE_LIMIT = 200
_DESCRIPTION_LIMIT = 1500
_MITIGATION_LIMIT = 800
_SUB_BULLET_LIMIT = 300
# A severity reason can name the whole route from the internet; cutting it leaves an open bracket
_REASON_LIMIT = 600
_RESERVE = 200
# Fewer leading hops than this are not worth collapsing into a reference to an earlier path
_MIN_SHARED_HOPS = 2
# The agent blast radius takes at most this share (one in three) of ``max_chars``, and an agent
# lists at most this many rows of each kind (reach, aggregated reach, grants set aside, entries
# not evaluated); the JSON report has every one
_AGENT_SHARE = 3
MAX_REACH_ROWS = 40
# A name in the fixed lines of an agent's block (its heading) is cut to this many characters, so
# those lines stay short whatever the input names
_AGENT_NAME_LIMIT = 300
# Room kept at the end of the agent section for the line that counts the agents not listed
_MORE_AGENTS_RESERVE = 60
# What a row of the blast radius says when its finding is in the report but this Markdown's
# own budget left it out
_NOT_SHOWN_HERE = " (not shown in this Markdown; see the JSON report)"
# The keys of Threat.metadata that carry the data of a finding about a role as a whole
# (threatcode.agentcore.access: METADATA_AGENTS, METADATA_EVIDENCE, METADATA_REASONS). The
# formatters read the output model only, so the names are repeated here; a test holds them equal.
_METADATA_AGENTS: Final = "agents"
_METADATA_EVIDENCE: Final = "evidence"
_METADATA_REASONS: Final = "reasons"


# Where each finding sits: threat id -> (file, start line); "" when nothing knows.
_Places = dict[str, tuple[str, int | None]]


def _prose(text: str, *, limit: int | None = None) -> str:
    """Untrusted running text as inline Markdown.

    The engine's edge type tokens (``network_flow``) read as words, and ``md_inline`` puts each
    web address, handle and issue number in a code span, which copies exactly.
    """
    return md_inline(humanize_tokens(text), limit=limit)


@dataclass
class _Entry:
    """One finding, or the findings of one resource that share a root cause."""

    threats: list[Threat]
    grouped: bool = False
    places: _Places = field(default_factory=dict)

    @property
    def first(self) -> Threat:
        return self.threats[0]

    @property
    def severity(self) -> Severity:
        return max(threat_severity(t) for t in self.threats)

    @property
    def sort_key(self) -> tuple[int, str, str, str]:
        first = self.first
        return (-self.severity.rank, first.resource_address, first.title, first.id)


def format_markdown(
    report: ThreatReport,
    graph: InfraGraph | None = None,
    *,
    max_chars: int = MAX_CHARS,
    top_risks: int = TOP_RISKS,
) -> str:
    """Format a report as Markdown for a pull request comment, at most ``max_chars`` long."""
    places: _Places = {}
    for threat in report.threats:
        file, line, _end = threat_source(threat, graph)
        places[threat.id] = (file, line)
    entries = _entries(report.threats, places)
    head = _head(report, entries, top_risks)
    agent_budget = max_chars // _AGENT_SHARE
    coverage = _coverage(report)
    # The agent section is sized as if no finding it cites were shown here, the longest it can
    # be, and written once the findings are chosen; written so it is never longer
    tail = _agent_section(report, agent_budget) + coverage
    budget = max_chars - len(head) - len(tail) - _RESERVE
    chosen, omitted = _select(entries, budget)
    if report.agent_blast_radius:
        in_markdown = {threat.id for entry in chosen for threat in entry.threats}
        tail = _agent_section(report, agent_budget, in_markdown) + coverage
    body = _sections(chosen)
    footer = ""
    if omitted:
        footer = (
            f"_{plural(omitted, 'more threat')} omitted to keep this report under "
            f"{max_chars:,} characters; see the full report artifact._\n"
        )
    out = head + body + tail + footer
    if len(out) > max_chars:
        out = _hard_cap(head + tail, max_chars)
    return out


# ── grouping and selection ────────────────────────────────────────────


def _entries(threats: Sequence[Threat], places: _Places) -> list[_Entry]:
    """Findings as entries, most severe first; a shared root cause on one resource is one entry."""
    groups: dict[tuple[str, str], list[Threat]] = {}
    singles: list[Threat] = []
    for threat in threats:
        if threat.root_cause:
            groups.setdefault((threat.resource_address, threat.root_cause), []).append(threat)
        else:
            singles.append(threat)
    entries = [_Entry([t], places=places) for t in singles]
    for members in groups.values():
        ordered = sorted(members, key=lambda t: (-threat_severity(t).rank, t.title, t.id))
        entries.append(_Entry(ordered, grouped=len(ordered) > 1, places=places))
    entries.sort(key=lambda e: e.sort_key)
    return entries


def _select(entries: list[_Entry], budget: int) -> tuple[list[_Entry], int]:
    """The leading entries (most severe first) that fit ``budget``, and the threats left over."""
    chosen: list[_Entry] = []
    used = 0
    opened: set[str] = set()
    for index, entry in enumerate(entries):
        category = entry.first.stride_category
        cost = sum(len(line) + 1 for line in _entry_lines(entry))
        if category not in opened:
            cost += len(_section_heading(category)) + 2
        if used + cost > budget:
            return chosen, sum(len(e.threats) for e in entries[index:])
        used += cost
        opened.add(category)
        chosen.append(entry)
    return chosen, 0


def _hard_cap(rest: str, max_chars: int) -> str:
    """Last resort when the fixed parts alone are too long: cut at a line and close any fence."""
    note = f"\n_Report cut at {max_chars:,} characters; see the full report artifact._\n"
    cut = rest[: max(max_chars - len(note) - 8, 0)]
    cut = cut[: cut.rfind("\n")] if "\n" in cut else cut
    if cut.count("```") % 2:
        cut += "\n```"
    return cut + note


# ── head ──────────────────────────────────────────────────────────────


def _head(report: ThreatReport, entries: list[_Entry], top_risks: int) -> str:
    lines: list[str] = ["# ThreatCode Threat Model Report", MARKER, ""]
    lines.append(f"- **Verdict:** {verdict_line(report)}")
    if report.input_file:
        lines.append(f"- **Input:** {md_code(report.input_file)}")
    lines.append(f"- **Scanned resources:** {report.scanned_resources}")
    total = f"{len(report.threats)}"
    if entries and len(entries) < len(report.threats):
        total += f" ({plural(len(entries), 'entry', 'entries')} after grouping by root cause)"
    lines.append(f"- **Total threats:** {total}")
    if report.timestamp:
        lines.append(f"- **Timestamp:** {md_inline(report.timestamp)}")
    lines.append("")

    counts = severity_counts(report.threats)
    if counts:
        lines += ["## Summary", "", "| Severity | Count |", "|----------|-------|"]
        lines += [f"| {severity_label(name)} | {count} |" for name, count in counts.items()]
        lines.append("")

    lines += _attack_path_section(report)
    if not report.threats and _cites_left_out(report):
        lines += [
            "No threats are shown: the findings the agent blast radius below cites are left out "
            "of this report.",
            "",
        ]
    elif not report.threats and report.incomplete:
        lines += ["No threats are shown, and the scan is incomplete: see Coverage.", ""]
    elif not report.threats:
        lines += ["No threats detected.", ""]
    elif entries:
        lines += _top_risks(entries[:top_risks])
    return "\n".join(lines) + "\n"


def _attack_path_section(report: ThreatReport) -> list[str]:
    paths = ordered_attack_paths(report.attack_paths)
    if not paths:
        return []
    by_id = {t.id: t for t in report.threats}
    lines = ["## Attack paths", ""]
    lines.append(
        f"{plural(len(paths), 'path')} from an exposed entry point to a sensitive target, "
        "most severe first."
    )
    lines.append("")
    shown = paths[:MAX_PATHS]
    for number, path in enumerate(shown, start=1):
        lines += _path_lines(number, path, by_id, shown[: number - 1])
    if len(paths) > len(shown):
        lines += [f"_{len(paths) - len(shown)} more attack paths are in the JSON report._", ""]
    diagram = attack_path_flowchart(shown, limit=MAX_PATH_DIAGRAMS)
    if diagram:
        lines += [
            "_The diagram draws the hops of these paths only. "
            "`threatcode scan -f mermaid` draws the whole graph._",
            "",
            "```mermaid",
            diagram.rstrip("\n"),
            "```",
            "",
        ]
    return lines


def _path_lines(
    number: int, path: AttackPath, by_id: dict[str, Threat], earlier: Sequence[AttackPath] = ()
) -> list[str]:
    hops = path.hops
    lines = [
        f"### {number}. {severity_label(path.severity)} {md_code(path.entry)} to "
        f"{md_code(path.target)} ({plural(max(len(hops) - 1, 0), 'hop')})",
        "",
    ]
    if path.rationale:
        lines += [_prose(path.rationale, limit=_DESCRIPTION_LIMIT), ""]
    shared, source = shared_prefix_length(path, earlier)
    if shared < _MIN_SHARED_HOPS:
        shared = 0
    if shared:
        named = ", ".join(md_code(hop.node_id) for hop in hops[:shared])
        span = "Hop 1" if shared == 1 else f"Hops 1 to {shared}"
        lines += [f"{span} are the same as in path {source + 1}: {named}.", ""]
    enablers = hop_enablers(path, by_id)
    for index, hop in enumerate(hops, start=1):
        if index <= shared:
            continue
        zone = f" ({md_inline(hop.zone)} zone)" if hop.zone else ""
        line = f"{index}. {md_code(hop.node_id)}{zone}"
        if hop.edge_type_to_next:
            target_type = hops[index].resource_type if index < len(hops) else ""
            phrase = edge_phrase(hop.edge_type_to_next, via=hop.via, target_type=target_type)
            line += f", then {_prose(phrase)}"
        if hop.techniques:
            line += f"; ATT&CK {_technique_links(hop.techniques)}"
        lines.append(line)
        lines += [_enabler_line(enabler) for enabler in enablers[index - 1]]
    lines.append("")
    return lines


def _enabler_line(enabler: Enabler) -> str:
    if not enabler.known or enabler.severity is None:
        return f"   - enabled by finding {md_code(enabler.threat_id)}"
    return (
        f"   - enabled by {severity_label(enabler.severity)} "
        f"{_prose(enabler.title, limit=_TITLE_LIMIT)} ({md_code(enabler.label)})"
    )


def _top_risks(entries: list[_Entry]) -> list[str]:
    lines = [
        f"## Top risks ({len(entries)})",
        "",
        "| # | Severity | Finding | Resource | ATT&CK |",
        "|---|----------|---------|----------|--------|",
    ]
    for number, entry in enumerate(entries, start=1):
        first = entry.first
        techniques = _technique_links(_techniques(entry))
        lines.append(
            f"| {number} | {severity_label(entry.severity)} | {_entry_title(entry)} | "
            f"{md_code(first.resource_address, table=True)} | {techniques} |"
        )
    lines.append("")
    return lines


# ── findings ──────────────────────────────────────────────────────────


def _section_heading(category: str) -> str:
    return f"## {stride_label(category)}"


def _sections(entries: list[_Entry]) -> str:
    by_category: dict[str, list[_Entry]] = {}
    for entry in entries:
        by_category.setdefault(entry.first.stride_category, []).append(entry)
    lines: list[str] = []
    for category in _category_order(by_category):
        lines += [_section_heading(category), ""]
        for entry in by_category[category]:
            lines += _entry_lines(entry)
    return "\n".join(lines) + "\n" if lines else ""


def _category_order(by_category: dict[str, list[_Entry]]) -> list[str]:
    """STRIDE categories with the worst finding first, then in the order STRIDE names them.

    A reader of a pull request comment looks for what to fix first, and the only critical finding
    of a scan should not be in the last section.
    """

    def key(category: str) -> tuple[int, int, str]:
        worst = max(entry.severity.rank for entry in by_category[category])
        place = STRIDE_ORDER.index(category) if category in STRIDE_ORDER else len(STRIDE_ORDER)
        return (-worst, place, category)

    return sorted(by_category, key=key)


def _entry_title(entry: _Entry) -> str:
    if entry.grouped:
        cause = entry.first.root_cause.replace("_", " ").replace("-", " ").strip()
        return (
            f"{md_inline(cause[:1].upper() + cause[1:], limit=80)} ({len(entry.threats)} findings)"
        )
    return _prose(entry.first.title, limit=_TITLE_LIMIT)


def _entry_heading(entry: _Entry) -> str:
    """The heading of a finding: its severity and title, and the resource unless the title names it.

    A boundary crossing is titled with both of its resources, so repeating one of them at the end
    only makes the heading longer; the facts line under it names the resource anyway.
    """
    first = entry.first
    heading = f"### {severity_label(entry.severity)} {_entry_title(entry)}"
    if not entry.grouped and first.resource_address and first.resource_address in first.title:
        return heading
    return f"{heading} - {md_code(first.resource_address)}"


def _entry_lines(entry: _Entry) -> list[str]:
    first = entry.first
    lines = [_entry_heading(entry), ""]
    if entry.grouped:
        facts = (
            f"**Severity:** {entry.severity.value.capitalize()} | "
            f"**Resource:** {md_code(first.resource_address)} | "
            f"**Findings:** {len(entry.threats)} sharing one root cause"
        )
        lines += [facts + _location_part(first, entry.places), ""]
        for threat in entry.threats:
            lines.append(_sub_bullet(threat))
        lines.append("")
        return lines

    lines += [_facts_line(first, entry.places), ""]
    techniques = _techniques(entry)
    if techniques:
        lines += [f"**MITRE ATT&CK:** {_technique_links(techniques)}", ""]
    if first.description.strip():
        lines += [_prose(first.description, limit=_DESCRIPTION_LIMIT), ""]
    if first.source is ThreatSource.AGENT_PATH:
        lines += _agent_evidence(first)
    if first.mitigation.strip():
        mitigation = _prose(first.mitigation, limit=_MITIGATION_LIMIT)
        lines += [f"> **Mitigation:** {mitigation}", ""]
    return lines


def _severity_text(threat: Threat) -> str:
    """``Medium (base low, raised one level because the data store is tagged ...)``.

    The engine words a reason as ``raised one level: <why>``; written out after the base severity
    that is a second colon in one line, so it becomes a clause with ``because``.
    """
    effective = threat_severity(threat)
    text = effective.value.capitalize()
    if effective == threat.severity:
        return text
    reasons = [_because(part) for part in threat.severity_reason.split("; ") if part.strip()]
    reason = f", {_prose('; '.join(reasons), limit=_REASON_LIMIT)}" if reasons else ""
    return f"{text} (base {threat.severity.value}{reason})"


def _because(reason: str) -> str:
    """``raised one level: marked intentional: tag x`` as ``raised one level because ...``."""
    change, _, why = reason.partition(": ")
    if not why:
        return change
    head, _, rest = why.partition(": ")
    return f"{change} because {head}" + (f" ({rest})" if rest else "")


def _facts_line(threat: Threat, places: _Places) -> str:
    severity = _severity_text(threat)
    source = threat.source.value
    if threat.source is ThreatSource.LLM:
        source += " (advisory)"
    parts = [
        f"**Severity:** {severity}",
        f"**Resource:** {md_code(threat.resource_address)}",
        f"**Source:** {md_inline(source)}",
    ]
    if threat.rule_id:
        parts.append(f"**Rule:** {md_code(threat.rule_id)}")
    return " | ".join(parts) + _location_part(threat, places)


def _location_part(threat: Threat, places: _Places) -> str:
    file, line = places.get(threat.id, (threat.location_file, threat.location_start_line))
    if not file:
        return ""
    where = f"{file}:{line}" if line else file
    return f" | **Location:** {md_code(where)}"


def _sub_bullet(threat: Threat) -> str:
    label = f" ({md_code(threat.rule_id)})" if threat.rule_id else ""
    title = _prose(threat.title, limit=_TITLE_LIMIT)
    text = f"- {severity_label(threat_severity(threat))} {title}{label}"
    if threat.mitigation.strip():
        text += f": {_prose(threat.mitigation, limit=_SUB_BULLET_LIMIT)}"
    return text


def _techniques(entry: _Entry) -> list[str]:
    seen: dict[str, None] = {}
    for threat in entry.threats:
        for technique in threat.mitre_techniques:
            seen.setdefault(technique, None)
    return list(seen)


def _technique_links(technique_ids: Sequence[str]) -> str:
    """ATT&CK ids as links to attack.mitre.org; an id the data does not know stays plain text."""
    links: list[str] = []
    for technique in technique_ids:
        url = technique_url(technique)
        if url and technique in TECHNIQUE_DB:
            links.append(f"[{technique}]({url})")
        else:
            links.append(md_inline(technique, limit=40))
    return ", ".join(links)


# ── agents ────────────────────────────────────────────────────────────
#
# What the AgentCore access analysis found: the hops of an agent path and the grants of a role
# under each of its findings, and the blast radius of every agent in a section of its own.
# Every value comes from the scanned input or from text written about it, so each goes through
# ``md_code`` (what is quoted exactly) or ``md_inline`` (prose); a table cell gets the code span
# made for a table. A report without an agent has none of it.


def _code(value: object, *, table: bool = False) -> str:
    """``value`` as inline code; a dash when there is nothing to show."""
    return md_code(str(value), table=table) or "-"


def _row(cells: Iterable[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _table(header: tuple[str, ...], rows: Iterable[Iterable[str]]) -> list[str]:
    """A table and the empty line after it; the cells are already escaped."""
    return [_row(header), _row("---" for _ in header), *(_row(row) for row in rows), ""]


def _agent_evidence(threat: Threat) -> list[str]:
    """What a finding of the access analysis rests on, under its description.

    For an agent path: the hops, the Deny statements set aside and what the path assumes. For
    a finding about a role as a whole: the agents that act with the role and its grants, or
    what kept the role from being evaluated.
    """
    lines: list[str] = []
    if threat.agent_path is not None:
        lines += _agent_path_lines(threat.id, threat.agent_path)
    agents = _strings(threat.metadata.get(_METADATA_AGENTS))
    if agents:
        lines += [f"**Agents that act with this role:** {', '.join(map(_code, agents))}", ""]
    grants = _mappings(threat.metadata.get(_METADATA_EVIDENCE))
    if grants:
        lines += _table(
            ("Action", "Resource", "Role", "Policy", "Statement"),
            (_grant_cells(grant) for grant in grants),
        )
    gaps = _mappings(threat.metadata.get(_METADATA_REASONS))
    if gaps:
        lines += _table(
            ("Not evaluated", "Reason", "Detail"),
            (
                (
                    _code(gap.get("address", ""), table=True),
                    md_inline(_words(gap.get("reason", ""))),
                    md_inline(str(gap.get("detail", ""))),
                )
                for gap in gaps
            ),
        )
    return lines


def _agent_path_lines(threat_id: str, path: AgentPath) -> list[str]:
    stops = (path.entry, *(hop.destination for hop in path.hops))
    lines = [
        f"**Agent path** {_code(threat_id)} ({path.certainty.value}, "
        f"{plural(len(path.hops), 'hop')}): {' -> '.join(map(_code, stops))}",
        "",
    ]
    lines += _table(
        ("Hop", "From", "To", "Kind", "Capability", "Certainty", "Allowed by"),
        (
            (
                str(number),
                _code(hop.source, table=True),
                _code(hop.destination, table=True),
                md_inline(hop.kind.value),
                _code(hop.capability, table=True),
                hop.certainty.value,
                _allowed_by(hop),
            )
            for number, hop in enumerate(path.hops, start=1)
        ),
    )
    lines += _denies_set_aside(path)
    assumptions = _assumptions(path)
    if assumptions:
        lines += ["The path holds when all of this is true:", ""]
        lines += [f"- {md_inline(item.text)} ({_code(item.subject)})" for item in assumptions]
        lines.append("")
    return lines


def _denies_set_aside(path: AgentPath) -> list[str]:
    """The Deny statements a hop passes because they take nothing away, one line each."""
    lines = [
        f"- Hop {number}: statement {entry.statement_index}"
        f"{f' {_code(entry.sid)}' if entry.sid else ''} of {_code(entry.policy)} "
        f"was set aside. {md_inline(entry.text)}"
        for number, hop in enumerate(path.hops, start=1)
        for entry in hop.set_aside
    ]
    return [*lines, ""] if lines else []


def _assumptions(path: AgentPath) -> list[PathAssumption]:
    """What a conditional path rests on, each assumption once, in the order of the hops."""
    found: dict[PathAssumption, None] = {}
    for hop in path.hops:
        for assumption in hop.assumptions:
            found.setdefault(assumption)
        for grant in hop.evidence:
            for assumption in grant.assumptions:
                found.setdefault(assumption)
    return list(found)


def _allowed_by(hop: AgentHop) -> str:
    """What a hop rests on, in a table cell: its grants, or that it needs none."""
    if hop.open_access is not None:
        return f"No grant is needed: {md_inline(hop.open_access.text)}"
    return "; ".join(_grant_sentence(grant) for grant in hop.evidence)


def _grant_sentence(grant: GrantEvidence) -> str:
    """One grant in a table cell: the action, what it is allowed on, and by which statement."""
    on = f" on {_code(grant.resource, table=True)}" if grant.resource else ""
    sid = f" {_code(grant.sid, table=True)}" if grant.sid else ""
    return (
        f"{_code(grant.action, table=True)}{on}, statement {grant.statement_index}{sid} of "
        f"{_code(grant.policy, table=True)}"
    )


def _grant_cells(grant: dict[str, Any]) -> tuple[str, ...]:
    """The cells of one grant of a finding about a role (``GrantEvidence.to_dict()``)."""
    statement = md_inline(str(grant.get("statement_index", "")))
    if grant.get("sid"):
        statement += f" {_code(grant['sid'], table=True)}"
    return (
        _code(grant.get("action", ""), table=True),
        _code(grant.get("resource", ""), table=True),
        _code(grant.get("role", ""), table=True),
        _code(grant.get("policy", ""), table=True),
        statement,
    )


def _strings(value: object) -> list[str]:
    """``value`` when it is a list of text, as the metadata of a finding should hold."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _mappings(value: object) -> list[dict[str, Any]]:
    """``value`` when it is a list of mappings, as the metadata of a finding should hold."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _words(value: object) -> str:
    """An enum value as words: ``managed_policy_not_vendored`` reads better with spaces."""
    return str(value).replace("_", " ")


def _cites_left_out(report: ThreatReport) -> bool:
    """True when a row of the blast radius cites a finding the report does not hold."""
    shown = {threat.id for threat in report.threats}
    return any(
        reach.threat_id and reach.threat_id not in shown
        for agent in report.agent_blast_radius
        for reach in agent.reach
    )


def _agent_section(report: ThreatReport, budget: int, in_markdown: set[str] | None = None) -> str:
    """The blast radius of each agent, in at most ``budget`` characters; empty without agents.

    The agents are listed in the order of the report. Each part of an agent's block (its roles,
    reach, aggregated reach, grants set aside and entries not evaluated) gets a share of what
    is left and says how many rows it left out; an agent after the first that does not fit
    whole is counted in a last line. The first agent is always listed, cut to what is left.
    The JSON report has every row and every agent.

    ``in_markdown`` holds the ids of the findings this Markdown shows: a row whose finding the
    report holds but this Markdown left out says so. None sizes the section for the longest
    case, every such finding left out; which rows are listed is decided by that longest text,
    so the section written with the real ids is never longer than the one sized without them.
    """
    agents = report.agent_blast_radius
    if not agents:
        return ""
    rows = _RowWords(
        in_report=frozenset(threat.id for threat in report.threats),
        in_markdown=None if in_markdown is None else frozenset(in_markdown),
        why={
            threat_id: cause.words(report.coverage.min_severity or "")
            for threat_id, cause in report.left_out_causes().items()
        },
    )
    lines = [
        "## Agent blast radius",
        "",
        "What each agent can reach if it is prompt-injected, or called by anyone when it is a "
        "gateway without inbound auth. A row with a finding is an agent path, reported above "
        "unless the row says it is left out of this report or not shown in this Markdown; every "
        "other row is inventory.",
        "",
    ]
    used = _cost(lines)
    for number, agent in enumerate(agents):
        block, cut = _agent_block(agent, rows, budget - used - _MORE_AGENTS_RESERVE)
        if number and cut:
            more = len(agents) - number
            lines += [f"_{plural(more, 'more agent')} in the JSON report._", ""]
            break
        lines += block
        used += _cost(block)
    return "\n".join(lines) + "\n"


def _cost(lines: Iterable[str]) -> int:
    """The characters ``lines`` take in the report, a line break after each."""
    return sum(len(line) + 1 for line in lines)


@dataclass(frozen=True)
class _RowWords:
    """What a row of the blast radius says about its finding.

    ``in_report`` holds the ids of the report's findings, ``in_markdown`` those this Markdown
    shows (None while the section is sized) and ``why`` the cause, by id, of a finding the
    report left out.
    """

    in_report: frozenset[str]
    in_markdown: frozenset[str] | None
    why: Mapping[str, str]

    def note(self, threat_id: str, *, longest: bool = False) -> str:
        """What follows the cited id: why the finding is not shown, or nothing."""
        if threat_id not in self.in_report:
            cause = self.why.get(threat_id)
            return f" (left out of this report: {cause})" if cause else " (left out of this report)"
        if longest or self.in_markdown is None or threat_id not in self.in_markdown:
            return _NOT_SHOWN_HERE
        return ""


@dataclass
class _Part:
    """One part of an agent's block: lines that are always written, then rows while they fit.

    ``rows`` pairs each row's text with the length it is counted at (``_RowWords.note``, the
    longest); ``more`` is the line for the rows left out, given their number.
    """

    head: list[str]
    rows: list[tuple[str, int]]
    more: Callable[[int], str]
    tail: list[str] = field(default_factory=list)
    # The header of the table the rows are in, written only when a row is
    table: list[str] = field(default_factory=list)

    def fixed_cost(self) -> int:
        """The lines written whatever fits, with the longest line for the rows left out."""
        cost = _cost(self.head) + _cost(self.table) + _cost(self.tail)
        if self.rows:
            cost += _cost([self.more(len(self.rows)), ""])
        return cost

    def fit(self, share: int) -> tuple[list[str], int, bool]:
        """The part in ``share`` characters besides its fixed lines: its lines, the characters
        its rows took, and whether the share (not the row cap) left a row out."""
        shown: list[str] = []
        used = 0
        for text, cost in self.rows[:MAX_REACH_ROWS]:
            if used + cost > share:
                break
            shown.append(text)
            used += cost
        left = len(self.rows) - len(shown)
        lines = list(self.head)
        if shown:
            lines += [*self.table, *shown, *self.tail]
        if left:
            lines += [self.more(left), ""]
        return lines, used, len(shown) < min(len(self.rows), MAX_REACH_ROWS)


@dataclass
class _InlinePart(_Part):
    """A part whose rows are written on one line after ``head[0]``, separated by commas."""

    def fixed_cost(self) -> int:
        return len(self.head[0]) + len(self.more(len(self.rows))) + 1 + _cost(self.tail)

    def fit(self, share: int) -> tuple[list[str], int, bool]:
        shown: list[str] = []
        used = 0
        for text, cost in self.rows[:MAX_REACH_ROWS]:
            if used + cost + 1 > share:
                break
            shown.append(text)
            used += cost + 1
        left = len(self.rows) - len(shown)
        line = self.head[0] + ", ".join(shown)
        if left and shown:
            line += ", " + self.more(left)
        elif left:
            # Not "N more" when none is listed; the text is shorter, so the cost holds
            line += self.more(left).replace(" more ", " ", 1)
        return [line, *self.tail], used, len(shown) < min(len(self.rows), MAX_REACH_ROWS)


def _agent_block(agent: AgentBlastRadius, words: _RowWords, room: int) -> tuple[list[str], bool]:
    """One agent's block in about ``room`` characters, and whether ``room`` left a row out.

    The heading and the fixed lines of each part are written whatever ``room`` is; what is left
    is shared out part by part in order, and a part that needs less than its share leaves the
    rest to the parts after it.
    """
    lines = [
        f"### {_code(truncate(agent.agent, _AGENT_NAME_LIMIT))} ({md_inline(agent.kind.value)})",
        "",
    ]
    parts = _agent_parts(agent, words)
    left = room - _cost(lines) - sum(part.fixed_cost() for part in parts if part is not None)
    cut = False
    pending = sum(1 for part in parts if part is not None and part.rows)
    for part in parts:
        if part is None:
            continue
        share = max(left, 0) // pending if part.rows else 0
        part_lines, used, short = part.fit(share)
        lines += part_lines
        left -= used
        pending -= 1 if part.rows else 0
        cut = cut or short
    return lines, cut


def _agent_parts(agent: AgentBlastRadius, words: _RowWords) -> list[_Part | None]:
    """The parts of an agent's block in the order they are written; None for one it has not."""

    def rows(texts: Iterable[tuple[str, str]]) -> list[tuple[str, int]]:
        return [(text, len(longest) + 1) for text, longest in texts]

    def same(text: str) -> tuple[str, str]:
        return text, text

    def more_rows(what: str, many: str | None = None) -> Callable[[int], str]:
        return lambda count: f"_{plural(count, what, many)} in the JSON report._"

    roles = _InlinePart(
        head=["**Roles:** "],
        rows=rows(same(_code(role)) for role in agent.roles),
        more=lambda count: f"{plural(count, 'more role')} in the JSON report",
        tail=[""],
    )
    if agent.reach:
        reach = _Part(
            head=[],
            table=_table(("Capability", "Target", "Certainty", "Role", "Hops", "Finding"), ())[:2],
            rows=rows(
                (
                    _row(_reach_cells(reach, words)),
                    _row(_reach_cells(reach, words, longest=True)),
                )
                for reach in agent.reach
            ),
            more=more_rows("more row"),
            tail=[""],
        )
    else:
        reach = _Part(head=["Nothing this agent can reach is listed.", ""], rows=[], more=str)
    truncated = _Part(
        head=[
            "**The listing is cut short.** A cap on depth or on the number of entries was "
            "reached, so this agent reaches more than the table shows.",
            "",
        ],
        rows=[],
        more=str,
    )
    aggregated = _Part(
        head=[],
        table=_table(("Role", "Capability", "Further targets", "Surest"), ())[:2],
        rows=rows(
            same(
                _row(
                    (
                        _code(entry.role, table=True),
                        _code(entry.capability, table=True),
                        str(entry.targets),
                        entry.certainty.value,
                    )
                )
            )
            for entry in agent.aggregated
        ),
        more=more_rows("more aggregated row"),
        tail=[""],
    )
    set_aside = _Part(
        head=[
            "**Not counted.** These statements allow a call only when the named service makes "
            "it. A call the agent makes directly gets nothing from them; a service the agent "
            "can drive may use them on the agent's behalf, and the scanner lists them and does "
            "not follow that route. Each names actions that count for the capabilities shown:",
            "",
        ],
        rows=rows(same(_set_aside_line(entry)) for entry in agent.set_aside),
        more=more_rows("more statement not counted", "more statements not counted"),
        tail=[""],
    )
    not_evaluable = _Part(
        head=[
            "**Not evaluated in full.** What is listed for this agent is a lower bound.",
            "",
        ],
        table=_table(("Resource or role", "Kind", "Reason", "Detail"), ())[:2],
        rows=rows(
            same(
                _row(
                    (
                        _code(entry.address, table=True),
                        _words(entry.kind.value),
                        _words(entry.reason.value),
                        md_inline(entry.detail),
                    )
                )
            )
            for entry in agent.not_evaluable
        ),
        more=more_rows("more entry not evaluated", "more entries not evaluated"),
        tail=[""],
    )
    return [
        roles if agent.roles else None,
        reach,
        truncated if agent.truncated else None,
        aggregated if agent.aggregated else None,
        set_aside if agent.set_aside else None,
        not_evaluable if agent.not_evaluable else None,
    ]


def _set_aside_line(entry: GrantSetAside) -> str:
    """A grant of the agent's roles that only a service can use (``AgentBlastRadius.set_aside``)."""
    sid = f" {_code(entry.sid)}" if entry.sid else ""
    return (
        f"- Role {_code(entry.role)}, statement {entry.statement_index}{sid} of "
        f"{_code(entry.policy)}: only through {_code(entry.service)}; it names actions "
        f"that count for {', '.join(map(_code, entry.capabilities))}."
    )


def _reach_cells(reach: Reach, words: _RowWords, *, longest: bool = False) -> tuple[str, ...]:
    """The cells of a row of reach; ``longest`` writes the longest the finding cell can be."""
    if reach.threat_id:
        finding = _code(reach.threat_id, table=True) + words.note(reach.threat_id, longest=longest)
    elif reach.own:
        finding = "own resource" + _own_named_by(reach)
    elif reach.certainty is ReachCertainty.UNKNOWN:
        finding = "unknown reach"
    else:
        finding = "-"
    if reach.own_undetermined:
        finding += f"; {md_inline(reach.own_undetermined)}"
    return (
        _code(reach.capability, table=True),
        _code(reach.target, table=True),
        reach.certainty.value,
        _code(reach.role, table=True),
        str(reach.hops),
        finding,
    )


# What a variable that names a target by more than its name holds (``OwnNamedBy.holds``)
_HOLDS: Final[Mapping[OwnNamedWith, str]] = {
    OwnNamedWith.NAME: "",
    OwnNamedWith.ID: ", which holds its id",
    OwnNamedWith.ARN: ", which holds its ARN",
}


def _own_named_by(reach: Reach) -> str:
    """Why an own target is the agent's own where only a literal value makes it so: empty for
    a target the agent refers to (``Reach.own_named_by``)."""
    reasons = [
        f"environment variable {_code(named.name, table=True)}{_HOLDS[named.holds]}"
        if named.by is OwnNamedByKind.ENVIRONMENT_VARIABLE
        else "the container URI"
        for named in reach.own_named_by
    ]
    return f", named by {' and '.join(reasons)}" if reasons else ""


# ── coverage ──────────────────────────────────────────────────────────


def _coverage(report: ThreatReport) -> str:
    cov = report.coverage
    lines = ["## Coverage", ""]
    head = (
        f"{plural(cov.files_discovered, 'file')} discovered, {plural(cov.units_parsed, 'unit')} "
        f"parsed"
    )
    if cov.not_iac_count:
        head += f", {cov.not_iac_count} not infrastructure"
    lines.append(f"- {head}")
    if cov.suppressed or cov.baselined:
        lines.append(f"- Set aside: {cov.suppressed} suppressed, {cov.baselined} baselined")
    if cov.errors:
        lines.append(f"- **Input errors ({len(cov.errors)}):**")
        for err in cov.errors[:MAX_LISTED]:
            where = md_code(err.get("file", "")) + ": " if err.get("file") else ""
            lines.append(f"  - {where}{_prose(err.get('message', ''), limit=300)}")
        _more(lines, len(cov.errors))
    if cov.gaps:
        lines.append(f"- **Coverage gaps ({len(cov.gaps)}):** part of the input was not analysed")
        for gap in cov.gaps[:MAX_LISTED]:
            where = md_code(str(gap["file"])) + ": " if gap.get("file") else ""
            code = md_code(str(gap.get("code", "")))
            lines.append(f"  - {code} {where}{_prose(str(gap.get('message', '')), limit=300)}")
        _more(lines, len(cov.gaps))
    if cov.rule_errors:
        lines.append(f"- Rule errors: {plural(cov.rule_errors, 'rule evaluation')} failed")
    if not (cov.errors or cov.gaps or cov.rule_errors):
        lines.append("- No input errors or coverage gaps were recorded.")
    lines += _llm_lines(report)
    lines.append("")
    return "\n".join(lines) + "\n"


def _more(lines: list[str], total: int) -> None:
    if total > MAX_LISTED:
        lines.append(f"  - ... and {total - MAX_LISTED} more (see coverage in the JSON report)")


def _llm_lines(report: ThreatReport) -> list[str]:
    llm = report.llm
    if not llm:
        return []
    status = str(llm.get("status", ""))
    where = "/".join(str(llm[k]) for k in ("provider", "model") if llm.get(k))
    where = f" ({md_inline(where)})" if where else ""
    if status == "ran":
        count = int(llm.get("threat_count", 0) or 0)
        return [
            f"- LLM analysis ran{where}: {plural(count, 'advisory finding')}. "
            "LLM findings never fail the gate."
        ]
    if status == "failed":
        error = _prose(str(llm.get("error", "")), limit=300)
        return [f"- **LLM analysis failed**{where}: {error}. Only rule-based findings are shown."]
    return []

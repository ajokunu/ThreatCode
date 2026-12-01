"""The Agents section of the text report (port step 11).

An input with an agent gets one section after the findings: each agent with its roles, one line
per agent path (what it reaches that is not its own, with the finding's id), and a count of what
else it reaches. A report without an agent has no such section.
"""

from __future__ import annotations

from dataclasses import replace

from tests.test_formatters import agent_reports
from threatcode.formatters import RenderOptions
from threatcode.formatters.text import format_text
from threatcode.ir.graph import InfraGraph
from threatcode.models.analysis import AnalysisResult
from threatcode.models.report import ThreatReport


def _text(report: ThreatReport) -> str:
    analysis = AnalysisResult(graph=InfraGraph(), report=report)
    return format_text(analysis, RenderOptions(width=120))


def _section(text: str) -> list[str]:
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith("Agents ("))
    end = next(index for index, line in enumerate(lines) if line.startswith("Coverage:"))
    return lines[start : end - 1]


def test_each_agent_with_its_paths_and_the_rest_counted() -> None:
    report = agent_reports.agent_report()
    direct, escalation = report.threats[:2]
    assert _section(_text(report)) == [
        "Agents (2), 2 agent paths (what an agent taken to be prompt-injected reaches that is not "
        "its own):",
        "  RuntimeA (runtime), roles: SharedRole, InterpreterRole",
        f"    memory.read on MemoryB (definite, 1 hop; {direct.id})",
        f"    secrets.read on Secret (conditional, 2 hops; {escalation.id})",
        "    Also reaches: 1 own resource, 1 target of unknown reach; the listing is cut short by "
        "a cap",
        "    Not evaluated in full: InterpreterRole (managed policy not vendored), so this is a "
        "lower bound",
        "  RuntimeB (runtime), roles: SharedRole",
        "    Also reaches: 1 own resource",
    ]


def test_a_path_left_out_of_the_report_says_so() -> None:
    report = agent_reports.agent_report()
    direct = report.threats[0]
    report.threats = report.threats[1:]
    assert f"    memory.read on MemoryB (definite, 1 hop; {direct.id}, left out)" in _section(
        _text(report)
    )


def test_an_escape_sequence_in_an_address_is_shown_not_run() -> None:
    report = agent_reports.agent_report()
    agent = replace(report.agent_blast_radius[1], agent="Runtime\x1b[31mB")
    report.agent_blast_radius = [report.agent_blast_radius[0], agent]
    text = _text(report)
    assert "\x1b" not in text
    assert "  Runtime\\x1b[31mB (runtime), roles: SharedRole" in _section(text)


def test_no_section_without_agents() -> None:
    report = agent_reports.agent_report()
    report.agent_blast_radius = []
    assert "Agents (" not in _text(report)


def test_no_terminal_escape_reaches_the_screen_from_a_target_or_an_entry() -> None:
    """A target of a row and an entry not evaluated are input text: a control character in
    either is shown as its escape, never sent to the terminal (A25 6)."""
    report = agent_reports.agent_report()
    first = report.agent_blast_radius[0]
    reach = tuple(
        replace(row, target="Memory\x1b]0;owned\x07B") if row.threat_id else row
        for row in first.reach
    )
    gaps = (replace(first.not_evaluable[0], address="Role\x1b[2JX"),)
    report.agent_blast_radius = [
        replace(first, reach=reach, not_evaluable=gaps),
        *report.agent_blast_radius[1:],
    ]
    section = "\n".join(_section(_text(report)))
    assert "\x1b" not in section
    assert "\x07" not in section
    assert "Memory\\x1b]0;owned\\x07B" in section
    assert "Not evaluated in full: Role\\x1b[2JX" in section

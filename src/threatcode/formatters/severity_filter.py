"""What a report says about the severity filter it went through.

``scan --min-severity`` drops findings from the report after the engine returned it.
A report that leaves findings out says so, in every format, and one that left nothing
out says nothing, so its bytes are those of a scan without a filter. ``SeverityFilter``
carries the two numbers every format needs; ``None``, or a filter with ``left_out`` of
0, is "nothing was left out".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity


@dataclass(frozen=True)
class SeverityFilter:
    """The severity filter a report went through, as the report's text needs to know it.

    ``minimum`` is the lowest severity kept and ``left_out`` how many findings the filter
    dropped from the report as the engine returned it.
    """

    minimum: Severity
    left_out: int

    def to_dict(self) -> dict[str, Any]:
        """The two values as the JSON and SARIF reports write them."""
        return {"min_severity": self.minimum.value, "left_out": self.left_out}

    def sentence(self) -> str:
        """One sentence that says how many findings the filter left out."""
        if self.left_out == 1:
            return f"1 finding below {self.minimum.value} is not shown."
        return f"{self.left_out} findings below {self.minimum.value} are not shown."


def active_filter(severity_filter: SeverityFilter | None) -> SeverityFilter | None:
    """``severity_filter`` when it left at least one finding out, else None."""
    if severity_filter is not None and severity_filter.left_out > 0:
        return severity_filter
    return None


def left_out_threat_ids(report: ThreatReport) -> set[str]:
    """The ids of path findings that the agent blast radius cites and the report lacks."""
    shown = {threat.id for threat in report.threats}
    return {
        reach.threat_id
        for agent in report.agent_blast_radius
        for reach in agent.reach
        if reach.threat_id and reach.threat_id not in shown
    }


def mark_left_out_rows(agents: list[dict[str, Any]], left_out: set[str]) -> None:
    """Set ``left_out_by_filter`` on each row of ``agents`` whose finding is in ``left_out``.

    ``agents`` are blocks of the blast radius as ``AgentBlastRadius.to_dict`` writes
    them. A row that is not in ``left_out`` is left as it is, without the key.
    """
    for agent in agents:
        for row in agent["reach"]:
            if row["threat_id"] in left_out:
                row["left_out_by_filter"] = True

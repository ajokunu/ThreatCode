"""Raw JSON output formatter."""

from __future__ import annotations

import json
from typing import Any

from threatcode.formatters.severity_filter import (
    SeverityFilter,
    active_filter,
    left_out_threat_ids,
    mark_left_out_rows,
)
from threatcode.models.report import ThreatReport


def report_dict(
    report: ThreatReport, severity_filter: SeverityFilter | None = None
) -> dict[str, Any]:
    """The report as the plain data ``format_json`` writes.

    When a severity filter left at least one finding out, the report has a top-level
    ``filter`` object with ``min_severity`` and ``left_out``, and every row of the agent
    blast radius whose finding was left out has ``left_out_by_filter`` set to true. A
    report that no filter changed has neither, so its bytes do not change.
    """
    data = report.to_dict()
    active = active_filter(severity_filter)
    if active is None:
        return data
    data["filter"] = active.to_dict()
    mark_left_out_rows(data.get("agent_blast_radius", []), left_out_threat_ids(report))
    return data


def format_json(
    report: ThreatReport, indent: int = 2, *, severity_filter: SeverityFilter | None = None
) -> str:
    """Format threat report as JSON string."""
    return json.dumps(report_dict(report, severity_filter), indent=indent, sort_keys=False)

"""Bitbucket Code Insights report + annotations formatter.

The report fails when a finding it shows is high or critical, or when the scan is
incomplete and the user did not accept that (``allow_unanalyzed``, the option of
``scan`` of that name); otherwise it passes. The result does not follow the exit code
of ``scan``, which is 1 for a finding of any severity: a scan that is complete, or
whose gaps the user accepted, and whose findings are all medium or lower passes here
and exits with 1.

What was not evaluated (``ThreatReport.not_evaluable``) is named in the details of the
report and counted in its data, and each entry the annotations do not already report
through its own finding (which a severity filter drops) gets an annotation of its own.
A report without such entries is written exactly as before.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from threatcode.formatters.coverage import (
    counted_entries,
    gap_label,
    gap_reported,
    gap_sentence,
    kind_word,
)
from threatcode.formatters.severity_filter import SeverityFilter, active_filter
from threatcode.models.report import NotEvaluable, ThreatReport
from threatcode.models.threat import Severity, Threat

# Bitbucket API limits: summary 450 chars, details 2000 chars
_MAX_SUMMARY = 450
_MAX_DETAILS = 2000
# The most of the details the hops of a path finding may take
_MAX_PATH_LINE = 500


def format_bitbucket(
    report: ThreatReport,
    indent: int = 2,
    *,
    allow_unanalyzed: bool = False,
    severity_filter: SeverityFilter | None = None,
) -> str:
    """Format as Bitbucket Code Insights JSON (report + annotations).

    ``allow_unanalyzed`` says that the user accepted an incomplete scan: the gaps are
    still named, and no longer fail the report by themselves. When a severity filter
    left at least one finding out, the details say how many; the result is the one of
    the findings that are shown, filter or not.
    """
    output = {
        "report": _build_report(
            report, allow_unanalyzed=allow_unanalyzed, severity_filter=severity_filter
        ),
        "annotations": _build_annotations(report),
    }
    return json.dumps(output, indent=indent, sort_keys=False)


def _build_report(
    report: ThreatReport, *, allow_unanalyzed: bool, severity_filter: SeverityFilter | None
) -> dict[str, Any]:
    """Build Code Insights report payload."""
    # An incomplete scan does not pass unless the user accepted it: what it did not
    # analyze may hold anything
    failed = (report.incomplete and not allow_unanalyzed) or any(
        t.severity in (Severity.CRITICAL, Severity.HIGH) for t in report.threats
    )
    details = f"Scanned {report.scanned_resources} resources, found {len(report.threats)} threats."
    active = active_filter(severity_filter)
    if active is not None:
        # Before the list of gaps: a cut of the details drops the end of the list
        details = f"{details} {active.sentence()}"
    data: list[dict[str, Any]] = [
        {"title": "Total Threats", "type": "NUMBER", "value": len(report.threats)},
        {"title": "Critical", "type": "NUMBER", "value": report.summary.get("critical", 0)},
        {"title": "High", "type": "NUMBER", "value": report.summary.get("high", 0)},
        {"title": "Medium", "type": "NUMBER", "value": report.summary.get("medium", 0)},
        {"title": "Resources Scanned", "type": "NUMBER", "value": report.scanned_resources},
    ]
    if report.not_evaluable:
        listing = "; ".join(gap_label(entry) for entry in report.not_evaluable)
        details = f"{details} {gap_sentence(report)} Not evaluated: {listing}"
        if len(details) > _MAX_DETAILS:
            details = details[: _MAX_DETAILS - 3] + "..."
        data.append(
            {"title": "Not Evaluated", "type": "NUMBER", "value": len(counted_entries(report))}
        )
        data.append({"title": "Scan Complete", "type": "BOOLEAN", "value": not report.incomplete})

    return {
        "title": "ThreatCode STRIDE Threat Model",
        "details": details,
        "report_type": "SECURITY",
        "reporter": "ThreatCode",
        "result": "FAILED" if failed else "PASSED",
        "data": data,
    }


def _build_annotations(report: ThreatReport) -> list[dict[str, Any]]:
    """Build Code Insights annotations."""
    annotations: list[dict[str, Any]] = []
    for threat in report.threats:
        summary = threat.title[:_MAX_SUMMARY]
        details = _details(threat)
        annotations.append(
            {
                "external_id": threat.id,
                "annotation_type": "VULNERABILITY",
                "summary": summary,
                "details": details,
                "severity": _to_bb_severity(threat.severity),
                "path": threat.resource_address,
                "line": 1,
            }
        )
    for entry in report.not_evaluable:
        if not gap_reported(entry, report.threats):
            annotations.append(_gap_annotation(entry))
    return annotations


def _gap_annotation(entry: NotEvaluable) -> dict[str, Any]:
    """The annotation of an entry of ``not_evaluable`` whose own finding is not shown.

    Its id is derived from the address, the kind and the reason, so it is stable across
    runs and unique in the report.
    """
    seed = json.dumps(
        ["not_evaluated", entry.address, entry.kind.value, entry.reason.value],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    detail = f" ({entry.detail})" if entry.detail else ""
    scope = (
        "The scan is incomplete." if entry.leaves_scan_incomplete else "Reported as a lower bound."
    )
    return {
        "external_id": "not-evaluated-" + hashlib.sha256(seed.encode("ascii")).hexdigest()[:12],
        "annotation_type": "BUG",
        "summary": f"Not evaluated: {gap_label(entry)}"[:_MAX_SUMMARY],
        "details": (
            f"{entry.address} ({kind_word(entry)}) was not evaluated: "
            f"{entry.reason.value.replace('_', ' ')}{detail}. The absence of a finding on it "
            f"says nothing about what it allows. {scope}"
        )[:_MAX_DETAILS],
        "severity": "LOW",
        "path": entry.address,
        "line": 1,
    }


def _details(threat: Threat) -> str:
    """The details of an annotation: the description, and for a path finding its hops.

    An annotation is all a reviewer sees of a finding, so the hops of an attack path
    are added as one line, from the entry to the target. The description is cut to
    leave room for it within the limit.
    """
    description = threat.description.strip()
    if threat.path is None:
        return description[:_MAX_DETAILS]
    path = threat.path
    stops = " -> ".join([path.entry, *(hop.destination for hop in path.hops)])
    line = f"Path ({path.certainty.value}): {stops}"[:_MAX_PATH_LINE]
    if not description:
        return line
    return f"{description[: _MAX_DETAILS - len(line) - 2]}\n\n{line}"


_BB_SEVERITIES: dict[Severity, str] = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "LOW",
}


def _to_bb_severity(severity: Severity) -> str:
    return _BB_SEVERITIES.get(severity, "MEDIUM")

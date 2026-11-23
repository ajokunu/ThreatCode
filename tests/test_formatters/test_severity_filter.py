"""What each report says when ``--min-severity`` left findings out.

The report the engine returned has two path findings that the agent blast radius cites.
A filter at ``critical`` drops one of them, so a row of the blast radius cites an id that
``threats`` no longer holds. JSON, SARIF and Bitbucket say so; a filter that left nothing
out, or no filter, changes none of them by one byte.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import jsonschema
import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_sarif_agents import _errors, validator  # noqa: F401
from threatcode.formatters.bitbucket import format_bitbucket
from threatcode.formatters.json_out import format_json
from threatcode.formatters.sarif import format_sarif
from threatcode.formatters.severity_filter import SeverityFilter
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity


def _filtered(minimum: Severity = Severity.CRITICAL) -> tuple[ThreatReport, SeverityFilter]:
    """The report and the filter, as ``scan --min-severity`` makes them."""
    report = agent_reports.agent_report()
    # One of the two path findings is critical, so that a filter at critical keeps it
    report.threats[1] = replace(report.threats[1], severity=Severity.CRITICAL)
    before = len(report.threats)
    report.threats = report.filter_by_severity(minimum)
    return report, SeverityFilter(minimum, before - len(report.threats))


def _rows(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for agent in document["agent_blast_radius"] for row in agent["reach"]]


class TestJson:
    def test_the_filter_is_a_top_level_object(self) -> None:
        report, severity_filter = _filtered()
        assert severity_filter.left_out > 0

        document = json.loads(format_json(report, severity_filter=severity_filter))

        assert document["filter"] == {
            "min_severity": "critical",
            "left_out": severity_filter.left_out,
        }

    def test_a_row_whose_finding_is_left_out_can_be_told_apart(self) -> None:
        report, severity_filter = _filtered()
        shown = {threat["id"] for threat in json.loads(format_json(report))["threats"]}

        rows = _rows(json.loads(format_json(report, severity_filter=severity_filter)))

        cited = [row for row in rows if row["threat_id"]]
        assert any(row["threat_id"] not in shown for row in cited)
        assert any(row["threat_id"] in shown for row in cited)
        for row in rows:
            gone = bool(row["threat_id"]) and row["threat_id"] not in shown
            # The key is there for these rows only, and is true
            assert row.get("left_out_by_filter") is (True if gone else None), row

    @pytest.mark.parametrize("given", ["none", "left_out_0"])
    def test_without_a_filter_that_left_something_out_not_one_byte_changes(
        self, given: str
    ) -> None:
        report = agent_reports.agent_report()
        severity_filter = None if given == "none" else SeverityFilter(Severity.CRITICAL, 0)

        text = format_json(report, severity_filter=severity_filter)

        assert text == format_json(report)
        assert '"filter"' not in text
        assert "left_out_by_filter" not in text

    def test_a_row_is_never_flagged_without_a_filter_that_left_something_out(self) -> None:
        # The report shows a subset of what the rows cite, but no filter says it did that
        report = agent_reports.agent_report()
        report.threats = report.threats[1:]

        assert "left_out_by_filter" not in format_json(report)


class TestSarif:
    def test_the_run_carries_the_filter_in_its_properties(
        self,
        validator: jsonschema.Draft4Validator,  # noqa: F811
    ) -> None:
        report, severity_filter = _filtered()

        document = json.loads(format_sarif(report, severity_filter=severity_filter))

        assert document["runs"][0]["properties"] == {
            "min_severity": "critical",
            "left_out": severity_filter.left_out,
        }
        assert _errors(validator, document) == []

    @pytest.mark.parametrize("given", ["none", "left_out_0"])
    def test_without_a_filter_that_left_something_out_not_one_byte_changes(
        self, given: str
    ) -> None:
        report = agent_reports.agent_report()
        severity_filter = None if given == "none" else SeverityFilter(Severity.CRITICAL, 0)

        text = format_sarif(report, severity_filter=severity_filter)

        assert text == format_sarif(report)
        assert "properties" not in json.loads(text)["runs"][0]


class TestBitbucket:
    def test_the_details_say_how_many_findings_are_not_shown(self) -> None:
        report, severity_filter = _filtered()

        details = json.loads(format_bitbucket(report, severity_filter=severity_filter))["report"][
            "details"
        ]

        assert details.startswith(
            f"Scanned 9 resources, found 1 threats. {severity_filter.left_out} findings "
            "below critical are not shown. "
        )

    def test_one_finding_is_said_in_the_singular(self) -> None:
        report, _ = _filtered()

        details = json.loads(
            format_bitbucket(report, severity_filter=SeverityFilter(Severity.HIGH, 1))
        )["report"]["details"]

        assert " 1 finding below high is not shown. " in details

    @pytest.mark.parametrize("minimum", [Severity.CRITICAL, Severity.HIGH])
    def test_the_result_does_not_change(self, minimum: Severity) -> None:
        report, severity_filter = _filtered(minimum)

        with_filter = json.loads(format_bitbucket(report, severity_filter=severity_filter))
        without = json.loads(format_bitbucket(report))

        assert with_filter["report"]["result"] == without["report"]["result"]
        assert with_filter["report"]["data"] == without["report"]["data"]
        assert with_filter["annotations"] == without["annotations"]

    def test_the_sentence_survives_a_long_list_of_gaps(self) -> None:
        report, severity_filter = _filtered()
        report.not_evaluable = report.not_evaluable * 80

        details = json.loads(format_bitbucket(report, severity_filter=severity_filter))["report"][
            "details"
        ]

        assert len(details) <= 2000
        assert f"{severity_filter.left_out} findings below critical are not shown." in details

    @pytest.mark.parametrize("given", ["none", "left_out_0"])
    def test_without_a_filter_that_left_something_out_not_one_byte_changes(
        self, given: str
    ) -> None:
        report = agent_reports.agent_report()
        severity_filter = None if given == "none" else SeverityFilter(Severity.CRITICAL, 0)

        assert format_bitbucket(report, severity_filter=severity_filter) == format_bitbucket(report)
        assert "not shown" not in format_bitbucket(report, severity_filter=severity_filter)

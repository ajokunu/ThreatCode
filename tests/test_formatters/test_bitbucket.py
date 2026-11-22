"""Tests for threatcode.formatters.bitbucket."""

from __future__ import annotations

import json
from pathlib import Path

from threatcode.formatters.bitbucket import format_bitbucket
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat, ThreatSource


def _make_report(severity: Severity) -> ThreatReport:
    report = ThreatReport(scanned_resources=3)
    report.add(
        Threat(
            id="t1",
            title="Test Threat",
            description="Description",
            stride_category="tampering",
            severity=severity,
            source=ThreatSource.RULE,
            resource_type="aws_s3_bucket",
            resource_address="aws_s3_bucket.test",
        )
    )
    return report


class TestFormatBitbucket:
    def test_output_is_valid_json(self) -> None:
        output = format_bitbucket(_make_report(Severity.HIGH))
        data = json.loads(output)
        assert "report" in data
        assert "annotations" in data

    def test_report_fields(self) -> None:
        data = json.loads(format_bitbucket(_make_report(Severity.MEDIUM)))
        assert data["report"]["title"] == "ThreatCode STRIDE Threat Model"
        assert data["report"]["report_type"] == "SECURITY"

    def test_failed_on_critical(self) -> None:
        data = json.loads(format_bitbucket(_make_report(Severity.CRITICAL)))
        assert data["report"]["result"] == "FAILED"

    def test_passed_on_low(self) -> None:
        data = json.loads(format_bitbucket(_make_report(Severity.LOW)))
        assert data["report"]["result"] == "PASSED"

    def test_annotations_match_threats(self) -> None:
        data = json.loads(format_bitbucket(_make_report(Severity.HIGH)))
        assert len(data["annotations"]) == 1
        assert data["annotations"][0]["external_id"] == "t1"


class TestResultRule:
    """The rule the module docstring states, against the exit code of ``scan``."""

    @staticmethod
    def _incomplete(severity: Severity) -> ThreatReport:
        from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason

        report = _make_report(severity)
        report.not_evaluable = [
            NotEvaluable(
                "Queue", NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE
            )
        ]
        assert report.incomplete
        return report

    def test_the_table(self) -> None:
        for severity in Severity:
            high = severity in (Severity.CRITICAL, Severity.HIGH)
            for incomplete in (False, True):
                for allow in (False, True):
                    report = self._incomplete(severity) if incomplete else _make_report(severity)
                    result = json.loads(format_bitbucket(report, allow_unanalyzed=allow))
                    failed = high or (incomplete and not allow)
                    expected = "FAILED" if failed else "PASSED"
                    assert result["report"]["result"] == expected, (severity, incomplete, allow)

    def test_a_low_finding_on_an_accepted_incomplete_scan_passes_and_exits_with_1(
        self, tmp_path: Path
    ) -> None:
        from click.testing import CliRunner

        from threatcode.cli import cli

        template = tmp_path / "stack.json"
        # Properties that are not a mapping leave the scan incomplete
        template.write_text(
            json.dumps(
                {
                    "AWSTemplateFormatVersion": "2010-09-09",
                    "Resources": {
                        "Queue": {"Type": "AWS::SQS::Queue", "Properties": "broken"},
                    },
                }
            ),
            encoding="utf-8",
        )
        args = ["scan", str(template), "--no-llm", "-f", "bitbucket", "--allow-unanalyzed"]
        result = CliRunner().invoke(cli, args)

        data = json.loads(result.stdout)
        severities = {annotation["severity"] for annotation in data["annotations"]}
        assert severities and severities <= {"LOW", "MEDIUM"}, severities
        assert data["report"]["result"] == "PASSED"
        assert result.exit_code == 1

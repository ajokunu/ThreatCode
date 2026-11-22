"""A resource that was not evaluated must not let a scan pass: the contract, not yet met.

The merge of the reference-resolution branch brought two guarantees together. One side:
a file ThreatCode could not analyze never reads as clean (``fs`` exits with 3 and names
it). The other: a resource whose ``Properties`` are not a mapping no longer stops the
scan; it is reported as ``RESOURCE_NOT_EVALUABLE`` at severity info. Together, a
severity filter drops that finding and the scan exits 0 with nothing reported.

Both hold once a resource that is not evaluable ends the scan with the scan-incomplete
code, which is what ``threatcode.cli._scan_exit_code`` specifies and stream OUTPUT
implements. Until then each test here is a strict xfail limited to ``AssertionError``;
the stream that makes them pass removes the markers.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from threatcode.cli import EXIT_INCOMPLETE_SCAN, cli

# Recognized as CloudFormation; the one resource has properties that cannot be read
UNREADABLE_PROPERTIES = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  Queue:\n"
    "    Type: AWS::SQS::Queue\n"
    "    Properties:\n"
    "      - QueueName: jobs\n"
)

NOT_YET = pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a resource that is not evaluable does not end the scan with the scan-incomplete "
    "code yet; stream OUTPUT implements cli._scan_exit_code (plans/agentcore-interfaces.md)",
)


def _template(tmp_path: Path) -> Path:
    path = tmp_path / "stack.yml"
    path.write_text(UNREADABLE_PROPERTIES, encoding="utf-8")
    return path


def test_the_scan_reports_the_resource_it_could_not_evaluate(tmp_path: Path) -> None:
    """What holds today, and the setup of the tests below: the gap is a finding."""
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli, ["scan", str(_template(tmp_path)), "--no-llm", "--output", str(out)]
    )

    assert result.exit_code != 0, result.output
    assert "RESOURCE_NOT_EVALUABLE" in out.read_text(encoding="utf-8")


@NOT_YET
def test_scan_does_not_exit_clean_when_a_severity_filter_hides_the_gap(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(_template(tmp_path)),
            "--no-llm",
            "--min-severity",
            "critical",
            "--output",
            str(out),
        ],
    )

    assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output


@NOT_YET
def test_fs_does_not_exit_clean_when_a_severity_filter_hides_the_gap(tmp_path: Path) -> None:
    _template(tmp_path)
    out = tmp_path.parent / f"{tmp_path.name}-fs.json"
    result = CliRunner().invoke(
        cli,
        [
            "fs",
            str(tmp_path),
            "--scanners",
            "misconfig",
            "--no-llm",
            "--severity",
            "critical",
            "--output",
            str(out),
        ],
    )

    assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output

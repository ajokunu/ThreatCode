"""A resource that was not evaluated must not let a scan pass.

The merge of the reference-resolution branch brought two guarantees together. One side:
a file ThreatCode could not analyze never reads as clean (``fs`` exits with 3 and names
it). The other: a resource whose ``Properties`` are not a mapping no longer stops the
scan; it is reported as ``RESOURCE_NOT_EVALUABLE`` at severity info. Together, a
severity filter dropped that finding and the scan exited 0 with nothing reported.

Both hold now that a resource that is not evaluable ends the scan with the
scan-incomplete code (``threatcode.cli._scan_exit_code``): the exit code rests on
``ThreatReport.not_evaluable``, which no severity filter touches and which the engine
fills itself (``threatcode.engine.hybrid``).

A second merge brought a third guarantee: the rules are evaluated on such a resource as
on one that sets nothing, so that no finding it always had is lost. The findings do not
make the scan complete: ``TestThroughTheInstalledCommand`` runs the command as a user
does, in a process of its own, and holds it to the exit code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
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


SOURCE = Path(__file__).parent.parent.parent / "src"


def _scan(template: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    """Run ``threatcode scan`` on ``template`` in a process of its own."""
    command = [sys.executable, "-m", "threatcode", "scan", str(template), "--no-llm", *flags]
    environment = {**os.environ, "PYTHONPATH": str(SOURCE)}
    return subprocess.run(
        command, capture_output=True, text=True, timeout=120, check=False, env=environment
    )


class TestThroughTheInstalledCommand:
    """A resource whose ``Properties`` are not a mapping, from the command line to the exit code."""

    @pytest.mark.parametrize(
        ("flags", "expected"),
        [
            # The filter keeps the findings the rules make on a queue that sets nothing
            # and drops the info finding about the gap: the scan is incomplete all the same
            (["--min-severity", "low"], EXIT_INCOMPLETE_SCAN),
            (["--min-severity", "critical"], EXIT_INCOMPLETE_SCAN),
            ([], EXIT_INCOMPLETE_SCAN),
            # Allowed: the exit code is that of the findings that are left
            (["--min-severity", "low", "--allow-unanalyzed"], 1),
            (["--min-severity", "critical", "--allow-unanalyzed"], 0),
        ],
        ids=["low", "critical", "unfiltered", "low_allowed", "critical_allowed"],
    )
    def test_the_exit_code(self, tmp_path: Path, flags: list[str], expected: int) -> None:
        done = _scan(_template(tmp_path), *flags)

        assert done.returncode == expected, done.stderr
        report = json.loads(done.stdout)
        # Whatever the flags, the resource is listed in the output and named on stderr
        assert report["not_evaluable"] == [
            {
                "address": "Queue",
                "kind": "resource",
                "reason": "properties_unreadable",
                "reason_class": "input_not_analyzed",
                "detail": "Properties is not a mapping",
            }
        ]
        assert "1 resource could not be evaluated: Queue (properties_unreadable)" in done.stderr
        incomplete = "The scan is incomplete, so the exit code is 3." in done.stderr
        assert incomplete is (expected == EXIT_INCOMPLETE_SCAN)

    def test_the_findings_the_resource_always_had_are_reported_beside_the_gap(
        self, tmp_path: Path
    ) -> None:
        done = _scan(_template(tmp_path), "--min-severity", "low")

        found = {threat["rule_id"] for threat in json.loads(done.stdout)["threats"]}
        # Evaluated as a queue that sets nothing; the info finding about the gap is filtered
        assert "SQS_NO_ENCRYPTION" in found
        assert "RESOURCE_NOT_EVALUABLE" not in found

    def test_a_template_that_can_be_read_is_not_incomplete(self, tmp_path: Path) -> None:
        path = tmp_path / "stack.yml"
        path.write_text(
            UNREADABLE_PROPERTIES.replace("      - QueueName: jobs", "      QueueName: jobs"),
            encoding="utf-8",
        )

        done = _scan(path, "--min-severity", "low")

        assert done.returncode == 1, done.stderr
        assert "not_evaluable" not in json.loads(done.stdout)
        assert "could not be evaluated" not in done.stderr

"""A resource or a role the AgentCore analysis could not evaluate must not let a scan pass.

On the branch before the port a scan that left such a thing out ended with its own code,
3, unless ``--allow-unanalyzed`` waived it. ThreatCode 1.0.0 already has the meaning: 2
is an input error, a scan that is incomplete (``pipeline.compute_exit_code``). So each
entry of ``ThreatReport.not_evaluable`` whose reason is of the class
``input_not_analyzed`` becomes an input error under the code ``agentcore.<reason>``
(``pipeline._agent_coverage``), ahead of every finding and under any filter, and an entry
whose answer lies outside the input becomes a warning gap, which fails only ``--strict``.
There is no waiver, as 1.0.0 has none for input errors.

A resource of an input without AgentCore whose ``Properties`` are not a mapping is 1.0.0's
``cfn.skipped_resource`` gap, as it always was; only an agent or its role may not vanish
quietly. ``TestThroughTheInstalledCommand`` runs the command as a user does, in a process
of its own.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.pipeline import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE

FIXTURES = Path(__file__).parent.parent / "fixtures" / "agentcore"
SHARED = FIXTURES / "shared_wildcard_role" / "template.json"
ROLE = "AgentRoleF4A42D6B"
# The input error that names the role, as coverage.errors and stderr say it
NAMED = f"role {ROLE} was not evaluated (properties_unreadable)"

# Recognized as CloudFormation; the one resource has properties that cannot be read
UNREADABLE_QUEUE = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  Queue:\n"
    "    Type: AWS::SQS::Queue\n"
    "    Properties:\n"
    "      QueueName: jobs\n"
    "  Broken:\n"
    "    Type: AWS::SQS::Queue\n"
    "    Properties:\n"
    "      - QueueName: other\n"
)


def _unreadable_role(tmp_path: Path) -> Path:
    """The shared role fixture with the role both agents run as made unreadable."""
    data: dict[str, Any] = json.loads(SHARED.read_text(encoding="utf-8"))
    data["Resources"][ROLE]["Properties"] = [1]
    path = tmp_path / "template.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _invoke(*args: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *args, "--no-llm"])


@pytest.mark.parametrize(
    "flags",
    [
        [],
        ["--min-severity", "critical"],
        ["--fail-on", "none"],
        ["--fail-on", "critical", "--min-severity", "critical"],
    ],
    ids=["unfiltered", "min_severity", "fail_on_none", "both"],
)
def test_no_filter_makes_the_scan_pass(tmp_path: Path, flags: list[str]) -> None:
    out = tmp_path / "report.json"
    result = _invoke(str(_unreadable_role(tmp_path)), "-f", "json", "-o", str(out), *flags)

    assert result.exit_code == EXIT_USAGE, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    errors = report["coverage"]["errors"]
    assert {error["code"] for error in errors} == {"agentcore.properties_unreadable"}
    assert any(error["message"].startswith(NAMED) for error in errors)
    assert all(error["file"] == "template.json" for error in errors)
    assert "scan incomplete" in result.stderr
    assert NAMED in result.stderr


def test_the_readable_fixture_exits_on_its_findings(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    result = _invoke(str(SHARED), "-f", "json", "-o", str(out))

    assert result.exit_code == EXIT_FINDINGS, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["coverage"]["errors"] == []
    assert "not_evaluable" not in report


def test_a_baseline_of_an_incomplete_scan_is_not_written(tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    result = _invoke(
        str(_unreadable_role(tmp_path)),
        "-f",
        "json",
        "-o",
        os.devnull,
        "--write-baseline",
        str(baseline),
    )

    assert result.exit_code == EXIT_USAGE, result.output
    assert not baseline.exists()


def test_what_lies_outside_the_input_is_a_gap_that_fails_only_strict(tmp_path: Path) -> None:
    """computed_policy: each role's policy is a parameter, set when the stack is deployed."""
    path = FIXTURES / "computed_policy" / "template.json"
    out = tmp_path / "report.json"

    result = _invoke(str(path), "-f", "json", "-o", str(out))
    report = json.loads(out.read_text(encoding="utf-8"))
    assert result.exit_code == EXIT_OK, result.output
    assert report["coverage"]["errors"] == []
    gaps = [gap for gap in report["coverage"]["gaps"] if gap["code"].startswith("agentcore.")]
    assert [(gap["code"], gap["level"], gap["file"]) for gap in gaps] == [
        ("agentcore.policy_opaque", "warning", "template.json")
    ]

    strict = _invoke(str(path), "-f", "json", "-o", str(out), "--strict")
    assert strict.exit_code == EXIT_USAGE, strict.output


def test_an_unreadable_resource_without_agentcore_stays_a_coverage_gap(tmp_path: Path) -> None:
    path = tmp_path / "stack.yml"
    path.write_text(UNREADABLE_QUEUE, encoding="utf-8")
    out = tmp_path / "report.json"

    result = _invoke(str(path), "-f", "json", "-o", str(out), "--fail-on", "none")

    assert result.exit_code == EXIT_OK, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert [gap["code"] for gap in report["coverage"]["gaps"]] == ["cfn.skipped_resource"]
    assert "not_evaluable" not in report


POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    }
)


def test_a_managed_policy_key_that_matches_nothing_is_an_input_error(tmp_path: Path) -> None:
    """Known only once every input was read: the report is written and the scan is incomplete."""
    document = tmp_path / "policy.json"
    document.write_text(POLICY, encoding="utf-8")
    out = tmp_path / "report.json"

    result = _invoke(
        str(SHARED), "-f", "json", "-o", str(out), "--managed-policy", f"GHOST={document}"
    )

    assert result.exit_code == EXIT_USAGE, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    (error,) = report["coverage"]["errors"]
    assert error["code"] == "agentcore.managed_policy_unmatched"
    assert error["message"].startswith("--managed-policy: the key GHOST: no role of the input")
    assert "scan incomplete" in result.stderr
    # The paths are still reported: the key changes nothing it does not match
    assert [threat for threat in report["threats"] if threat.get("agent_path")]


@pytest.mark.parametrize("option", ["GHOST", "GHOST=", "=policy.json"])
def test_a_malformed_managed_policy_option_is_a_usage_error(tmp_path: Path, option: str) -> None:
    out = tmp_path / "report.json"

    result = _invoke(str(SHARED), "-f", "json", "-o", str(out), "--managed-policy", option)

    assert result.exit_code == EXIT_USAGE, result.output
    assert "--managed-policy" in result.stderr
    assert not out.exists()


EVERY_ROLE = "role (every role of the input) was not evaluated (not_collected)"


def test_a_notice_about_every_role_is_filed_under_each_input_it_holds_for(tmp_path: Path) -> None:
    """Two snapshots whose read of IAM was denied, beside a template that is complete.

    The template's label comes first, so a notice that names no node, filed under the
    first input with an agent, would land on the one input it is not about.
    """
    from tests.test_collector import snapshot_cases as cases
    from threatcode.agentcore.collector.snapshot import dump_snapshot

    for name in ("a", "b", "c"):
        (tmp_path / name).mkdir()
    (tmp_path / "a" / "template.json").write_bytes(SHARED.read_bytes())
    for name in ("b", "c"):
        (tmp_path / name / "snapshot.json").write_bytes(dump_snapshot(cases.build("iam_denied")))
    out = tmp_path / "report.json"

    result = _invoke(str(tmp_path), "-f", "json", "-o", str(out), "-q")

    assert result.exit_code == EXIT_USAGE, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    snapshots = ["b/snapshot.json", "c/snapshot.json"]
    # Once per input it holds for, as an input error
    filed = [
        error["file"]
        for error in report["coverage"]["errors"]
        if error["message"].startswith(EVERY_ROLE)
    ]
    assert sorted(filed) == snapshots
    # The report merges it into one entry
    assert [entry["address"] for entry in report["not_evaluable"]].count(
        "(every role of the input)"
    ) == 1
    # A kind of resource whose settings a snapshot does not hold: once per snapshot, as a gap
    kinds = [
        gap["file"]
        for gap in report["coverage"]["gaps"]
        if gap["code"] == "agentcore.settings_not_collected"
        and "resource_kind ECR repositories " in gap["message"]
    ]
    assert sorted(kinds) == snapshots
    # Nothing of the agent analysis is filed under the complete template
    assert not [
        entry
        for entry in (*report["coverage"]["errors"], *report["coverage"]["gaps"])
        if entry["code"].startswith("agentcore.") and entry["file"] == "a/template.json"
    ]


SOURCE = Path(__file__).parent.parent.parent / "src"


def _scan(template: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    """Run ``threatcode scan`` on ``template`` in a process of its own."""
    command = [sys.executable, "-m", "threatcode", "scan", str(template), "--no-llm", *flags]
    environment = {**os.environ, "PYTHONPATH": str(SOURCE)}
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
        env=environment,
    )


class TestThroughTheInstalledCommand:
    """The role both agents run as cannot be read, from the command line to the exit code."""

    @pytest.mark.parametrize(
        "flags",
        [["--min-severity", "low"], ["--min-severity", "critical"], []],
        ids=["low", "critical", "unfiltered"],
    )
    def test_the_exit_code(self, tmp_path: Path, flags: list[str]) -> None:
        done = _scan(_unreadable_role(tmp_path), "-f", "json", *flags)

        assert done.returncode == EXIT_USAGE, done.stderr
        report = json.loads(done.stdout)
        # Whatever the flags, the role is listed in the output and named on stderr
        assert {
            (entry["address"], entry["kind"], entry["reason"], entry["reason_class"])
            for entry in report["not_evaluable"]
        } >= {(ROLE, "role", "properties_unreadable", "input_not_analyzed")}
        assert NAMED in done.stderr
        assert done.stderr.rstrip().splitlines()[-1].startswith("Error: scan incomplete")

"""Tests for threatcode.cli."""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import click
import pytest
from click.testing import CliRunner

from tests.test_formatters import agent_reports
from threatcode.cli import (
    EXIT_INCOMPLETE_SCAN,
    _agent_summary_line,
    _not_evaluated_line,
    _scan_exit_code,
    cli,
)
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableClass,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Severity

if TYPE_CHECKING:
    from tests.conftest import FakeLLMServer

FIXTURES_DIR = Path(__file__).parent / "fixtures"
K8S_FIXTURE = FIXTURES_DIR / "kubernetes" / "insecure_deployment.yml"


class TestScanCommand:
    def test_scan_json_output(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--format",
                "json",
            ],
        )
        # Exit code 1 means threats were found (expected for insecure fixture)
        assert result.exit_code in (0, 1)
        assert '"threats"' in result.output

    def test_scan_markdown_output(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--format",
                "markdown",
            ],
        )
        assert result.exit_code in (0, 1)
        assert "ThreatCode" in result.output

    def test_scan_sarif_output(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--format",
                "sarif",
            ],
        )
        assert result.exit_code in (0, 1)
        assert "sarifLog" in result.output or "$schema" in result.output

    def test_scan_nonexistent_file(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "/nonexistent/file.json", "--no-llm"])
        assert result.exit_code != 0

    def test_scan_with_min_severity_filter(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--min-severity",
                "critical",
                "--format",
                "json",
            ],
        )
        assert result.exit_code in (0, 1)

    def test_scan_write_to_file(self, tmp_path: Path) -> None:
        out_file = tmp_path / "output.json"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--format",
                "json",
                "--output",
                str(out_file),
            ],
        )
        assert result.exit_code in (0, 1)
        assert out_file.exists()
        assert '"threats"' in out_file.read_text()

    def test_scan_secure_fixture_runs_successfully(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "multi_service_secure.plan.json"),
                "--no-llm",
                "--format",
                "json",
            ],
        )
        # Boundary threats may still be generated, so exit code 0 or 1
        assert result.exit_code in (0, 1)
        assert '"threats"' in result.output

    def test_scan_bitbucket_format(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple_s3.plan.json"),
                "--no-llm",
                "--format",
                "bitbucket",
            ],
        )
        assert result.exit_code in (0, 1)
        assert '"report"' in result.output

    def test_scan_hcl_file(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                str(FIXTURES_DIR / "terraform" / "simple.tf"),
                "--no-llm",
                "--format",
                "json",
            ],
        )
        assert result.exit_code in (0, 1)


class TestScanLLMConfig:
    """scan with the ollama/local providers and the allow_local_network opt-in."""

    def _scan(self, tmp_path: Path, config_yaml: str) -> tuple[int, str]:
        config_file = tmp_path / "threatcode.yml"
        config_file.write_text(config_yaml)
        result = CliRunner().invoke(cli, ["scan", str(K8S_FIXTURE), "-c", str(config_file)])
        return result.exit_code, result.output

    def test_ollama_on_localhost_without_opt_in_is_a_clean_error(self, tmp_path: Path) -> None:
        exit_code, output = self._scan(
            tmp_path,
            "llm:\n  provider: ollama\n  base_url: http://localhost:11434\n  model: llama3.2\n",
        )
        assert exit_code == 1
        assert "Error: invalid LLM configuration: Unsafe URL scheme 'http'" in output
        assert "llm.allow_local_network: true" in output
        assert "Traceback" not in output

    def test_opt_in_rejected_for_openai_provider(self, tmp_path: Path) -> None:
        exit_code, output = self._scan(
            tmp_path,
            "llm:\n  provider: openai\n  base_url: http://localhost:11434\n"
            "  allow_local_network: true\n",
        )
        assert exit_code == 1
        assert "llm: allow_local_network requires provider 'ollama' or 'local'" in output
        assert "Traceback" not in output

    def test_missing_base_url_is_a_clean_error(self, tmp_path: Path) -> None:
        exit_code, output = self._scan(
            tmp_path, "llm:\n  provider: ollama\n  allow_local_network: true\n"
        )
        assert exit_code == 1
        assert "provider 'ollama' requires llm.base_url" in output

    def test_missing_config_file_is_a_clean_error(self, tmp_path: Path) -> None:
        result = CliRunner().invoke(
            cli, ["scan", str(K8S_FIXTURE), "-c", str(tmp_path / "missing.yml")]
        )
        assert result.exit_code == 1
        assert "Error: Config file not found" in result.output
        assert "Traceback" not in result.output

    def test_metadata_endpoint_still_blocked_with_opt_in(self, tmp_path: Path) -> None:
        exit_code, output = self._scan(
            tmp_path,
            "llm:\n  provider: local\n  base_url: http://169.254.169.254\n"
            "  allow_local_network: true\n",
        )
        assert exit_code == 1
        assert "link-local" in output

    def test_ollama_with_opt_in_reaches_local_server(
        self, tmp_path: Path, fake_llm_server: FakeLLMServer
    ) -> None:
        fake_llm_server.reply = json.dumps(
            {
                "threats": [
                    {
                        "title": "Local model marker threat",
                        "description": "Returned by the fake local model server.",
                        "stride_category": "elevation_of_privilege",
                        "severity": "high",
                        "resource_address": "Deployment/insecure-app",
                    }
                ]
            }
        )
        exit_code, output = self._scan(
            tmp_path,
            f"llm:\n  provider: ollama\n  base_url: {fake_llm_server.base_url}\n"
            "  model: llama3.2\n  allow_local_network: true\n",
        )
        assert exit_code == 1  # the insecure fixture has rule findings
        assert len(fake_llm_server.requests) == 1
        assert fake_llm_server.requests[0]["body"]["model"] == "llama3.2"
        assert "Local model marker threat" in output
        assert "LLM analysis failed" not in output

    def test_unreachable_local_server_falls_back_to_rules(self, tmp_path: Path) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        exit_code, output = self._scan(
            tmp_path,
            f"llm:\n  provider: ollama\n  base_url: http://127.0.0.1:{port}\n"
            "  allow_local_network: true\n",
        )
        assert exit_code == 1  # rule findings still reported
        assert '"threats"' in output
        assert "Traceback" not in output


class TestDiffCommand:
    def test_diff_json_output(self, tmp_path: Path) -> None:
        import json

        threat1 = {
            "id": "t1",
            "title": "Threat 1",
            "severity": "high",
            "resource_address": "a.b",
        }
        report = {"input_file": "test.json", "threats": [threat1]}
        baseline = tmp_path / "baseline.json"
        current = tmp_path / "current.json"
        baseline.write_text(json.dumps(report))
        threat2 = {
            "id": "t2",
            "title": "New Threat",
            "severity": "medium",
            "resource_address": "c.d",
        }
        report["threats"].append(threat2)
        current.write_text(json.dumps(report))

        runner = CliRunner()
        result = runner.invoke(cli, ["diff", str(baseline), str(current), "--format", "json"])
        assert result.exit_code == 0
        assert '"added"' in result.output

    def test_diff_markdown_output(self, tmp_path: Path) -> None:
        import json

        report = {"threats": []}
        baseline = tmp_path / "baseline.json"
        current = tmp_path / "current.json"
        baseline.write_text(json.dumps(report))
        current.write_text(json.dumps(report))

        runner = CliRunner()
        result = runner.invoke(cli, ["diff", str(baseline), str(current), "--format", "markdown"])
        assert result.exit_code == 0
        assert "Threat Model Diff" in result.output


class TestVersionOption:
    def test_version_flag(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "threatcode" in result.output


# -- The exit code of scan, and what it prints about agents and gaps ---------------------------

SIMPLE_PLAN = FIXTURES_DIR / "terraform" / "simple_s3.plan.json"

# Recognized as CloudFormation; the one resource has properties that cannot be read
UNREADABLE_PROPERTIES = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  Queue:\n"
    "    Type: AWS::SQS::Queue\n"
    "    Properties:\n"
    "      - QueueName: jobs\n"
)

EXPLANATION = "The scan is incomplete, so the exit code is 3."


RESOURCE_REASONS = {
    NotEvaluableReason.PROPERTIES_UNREADABLE,
    NotEvaluableReason.RESOLUTION_TRUNCATED,
    NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
    NotEvaluableReason.NORMALIZATION_FAILED,
}


def _gap(reason: NotEvaluableReason) -> NotEvaluable:
    kind = NotEvaluableKind.RESOURCE if reason in RESOURCE_REASONS else NotEvaluableKind.ROLE
    return NotEvaluable("Thing", kind, reason, "why")


def _run_scan(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    """Run ``threatcode scan`` in-process and return (exit code, stdout, stderr)."""
    code = 0
    try:
        cli.main(args=["scan", *args], prog_name="threatcode", standalone_mode=False)
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture
def engine_returns(monkeypatch: pytest.MonkeyPatch) -> Callable[[ThreatReport], None]:
    """Make the engine return a report built by hand, whatever file is scanned."""
    from threatcode.engine.hybrid import HybridEngine

    def install(report: ThreatReport) -> None:
        def analyze(self: HybridEngine, graph: object, input_file: str = "") -> ThreatReport:
            return report

        monkeypatch.setattr(HybridEngine, "analyze", analyze)

    return install


class TestScanExitCodeFunction:
    """0: nothing found. 1: findings. 3: something the input holds was not evaluated."""

    @pytest.mark.parametrize(
        ("reasons", "has_findings", "allow_unanalyzed", "expected"),
        [
            ([], False, False, 0),
            ([], True, False, 1),
            ([NotEvaluableReason.PROPERTIES_UNREADABLE], False, False, 3),
            ([NotEvaluableReason.PROPERTIES_UNREADABLE], True, False, 3),
            ([NotEvaluableReason.PROPERTIES_UNREADABLE], False, True, 0),
            ([NotEvaluableReason.PROPERTIES_UNREADABLE], True, True, 1),
            ([NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED], False, False, 0),
            ([NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED], True, False, 1),
            (
                [
                    NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
                    NotEvaluableReason.EVALUATION_LIMIT,
                ],
                True,
                False,
                3,
            ),
        ],
        ids=[
            "clean",
            "findings",
            "gap",
            "gap_and_findings",
            "allowed_gap",
            "allowed_gap_and_findings",
            "outside_the_input",
            "outside_the_input_and_findings",
            "both_classes",
        ],
    )
    def test_table(
        self,
        reasons: list[NotEvaluableReason],
        has_findings: bool,
        allow_unanalyzed: bool,
        expected: int,
    ) -> None:
        report = ThreatReport(not_evaluable=[_gap(reason) for reason in reasons])
        code = _scan_exit_code(report, has_findings=has_findings, allow_unanalyzed=allow_unanalyzed)
        assert code == expected

    @pytest.mark.parametrize("reason", list(NotEvaluableReason), ids=lambda r: r.value)
    def test_only_input_that_was_not_analyzed_ends_the_scan(
        self, reason: NotEvaluableReason
    ) -> None:
        """The class of the reason decides (``NotEvaluableReason.reason_class``)."""
        report = ThreatReport(not_evaluable=[_gap(reason)])
        code = _scan_exit_code(report, has_findings=False, allow_unanalyzed=False)
        expected = reason.reason_class is NotEvaluableClass.INPUT_NOT_ANALYZED
        assert code == (EXIT_INCOMPLETE_SCAN if expected else 0)

    def test_a_reason_nobody_classified_ends_the_scan(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unexplained gap must not read as a complete scan."""
        from threatcode.models import report as report_model

        reason = NotEvaluableReason.POLICY_OPAQUE
        unlisted = {
            key: kind for key, kind in report_model._REASON_CLASSES.items() if key is not reason
        }
        monkeypatch.setattr(report_model, "_REASON_CLASSES", unlisted)
        report = ThreatReport(not_evaluable=[_gap(reason)])
        code = _scan_exit_code(report, has_findings=False, allow_unanalyzed=False)
        assert code == EXIT_INCOMPLETE_SCAN

    def test_the_threats_do_not_decide(self) -> None:
        """A report whose info findings were filtered away is as incomplete as before."""
        report = agent_reports.agent_report(resource_gap=True)
        report.threats = report.filter_by_severity(Severity.CRITICAL)
        assert report.threats == []
        assert _scan_exit_code(report, has_findings=False, allow_unanalyzed=False) == 3


class TestScanExitCode:
    """The same table through the command, on a template with an unreadable resource."""

    @pytest.fixture
    def template(self, tmp_path: Path) -> str:
        path = tmp_path / "stack.yml"
        path.write_text(UNREADABLE_PROPERTIES, encoding="utf-8")
        return str(path)

    @pytest.mark.parametrize(
        ("flags", "expected"),
        [
            ([], 3),
            (["--min-severity", "low"], 3),
            (["--min-severity", "critical"], 3),
            (["--allow-unanalyzed"], 1),
            # The rules are evaluated on the queue as on one that sets nothing: what
            # they find is at least low, and nothing of it is critical
            (["--allow-unanalyzed", "--min-severity", "low"], 1),
            (["--allow-unanalyzed", "--min-severity", "critical"], 0),
            (["--scanners", "misconfig,secret"], 3),
            (["--scanners", "misconfig,secret", "--min-severity", "low"], 3),
            (["--scanners", "misconfig,secret", "--min-severity", "critical"], 3),
            (["--scanners", "misconfig,secret", "--allow-unanalyzed"], 1),
            (
                ["--scanners", "misconfig,secret", "--allow-unanalyzed", "--min-severity", "low"],
                1,
            ),
            (
                [
                    "--scanners",
                    "misconfig,secret",
                    "--allow-unanalyzed",
                    "--min-severity",
                    "critical",
                ],
                0,
            ),
        ],
        ids=[
            "gap",
            "gap_filtered_low",
            "gap_filtered",
            "allowed",
            "allowed_filtered_low",
            "allowed_filtered",
            "multi_scanner",
            "multi_scanner_filtered_low",
            "multi_scanner_filtered",
            "multi_scanner_allowed",
            "multi_scanner_allowed_filtered_low",
            "multi_scanner_allowed_filtered",
        ],
    )
    def test_exit_code(
        self, capsys: pytest.CaptureFixture[str], template: str, flags: list[str], expected: int
    ) -> None:
        code, stdout, stderr = _run_scan(capsys, template, "--no-llm", *flags)

        assert code == expected
        # With or without the flag and the filter, the resource is named in both places
        assert "1 resource could not be evaluated: Queue (properties_unreadable)" in stderr
        report = json.loads(stdout)
        listed = report.get("misconfig", report)["not_evaluable"]
        assert listed == [
            {
                "address": "Queue",
                "kind": "resource",
                "reason": "properties_unreadable",
                "reason_class": "input_not_analyzed",
                "detail": "Properties is not a mapping",
            }
        ]
        # Only an exit code of 3 is explained
        assert (EXPLANATION in stderr) == (expected == 3)

    @pytest.mark.parametrize(
        "output_format", ["sarif", "markdown", "bitbucket", "matrix", "diagram"]
    )
    def test_every_format_exits_with_the_same_code(
        self, capsys: pytest.CaptureFixture[str], template: str, output_format: str
    ) -> None:
        code, _stdout, stderr = _run_scan(
            capsys, template, "--no-llm", "--format", output_format, "--min-severity", "high"
        )
        assert code == EXIT_INCOMPLETE_SCAN
        assert EXPLANATION in stderr

    def test_a_scan_that_evaluated_everything_is_unchanged(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, stdout, stderr = _run_scan(capsys, str(SIMPLE_PLAN), "--no-llm")
        assert code == 1
        assert "not_evaluable" not in json.loads(stdout)
        assert "could not be evaluated" not in stderr and EXPLANATION not in stderr

    def test_a_gap_outside_the_input_is_reported_and_does_not_end_the_scan(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        """A managed policy that is not vendored: an info finding, never exit code 3."""
        engine_returns(agent_reports.agent_report())

        code, stdout, stderr = _run_scan(capsys, str(SIMPLE_PLAN), "--no-llm")
        assert code == 1
        assert json.loads(stdout)["not_evaluable"] == [agent_reports.ROLE_GAP.to_dict()]
        assert "could not be evaluated" not in stderr and EXPLANATION not in stderr

    def test_a_gap_outside_the_input_leaves_a_filtered_scan_clean(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        engine_returns(agent_reports.agent_report())
        code, _stdout, stderr = _run_scan(
            capsys, str(SIMPLE_PLAN), "--no-llm", "--min-severity", "critical"
        )
        assert code == 0 and EXPLANATION not in stderr

    def test_a_role_that_was_not_analyzed_ends_the_scan(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        report = agent_reports.agent_report()
        limit = replace(agent_reports.ROLE_GAP, reason=NotEvaluableReason.EVALUATION_LIMIT)
        failed = replace(limit, reason=NotEvaluableReason.ANALYSIS_ERROR)
        report.not_evaluable = [agent_reports.ROLE_GAP, limit, failed, agent_reports.RESOURCE_GAP]
        engine_returns(report)

        code, _stdout, stderr = _run_scan(capsys, str(SIMPLE_PLAN), "--no-llm")
        assert code == EXIT_INCOMPLETE_SCAN
        # One name per role or resource, with every reason that ends the scan and no other
        assert (
            "1 role and 1 resource could not be evaluated: "
            "InterpreterRole (evaluation_limit, analysis_error), Queue (properties_unreadable)\n"
        ) in stderr
        assert "managed_policy_not_vendored" not in stderr

    def test_help_documents_the_exit_codes_and_the_flag(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit):
            cli.main(args=["scan", "--help"], prog_name="threatcode")
        text = " ".join(capsys.readouterr().out.split())
        assert "Exit codes:" in text
        assert "0 nothing was found" in text
        assert "1 findings, or an error before the scan could run" in text
        assert "2 usage error, such as an unknown option" in text
        assert (
            "3 the scan is incomplete: a resource or a role that the input holds could not "
            "be evaluated, with or without findings" in text
        )
        assert "--allow-unanalyzed" in text
        assert (
            "Do not exit with code 3 when a resource or a role in the input could not be "
            "evaluated" in text
        )

    def test_usage_error_is_exit_code_2(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.main(args=["scan", str(SIMPLE_PLAN), "--no-such-option"], prog_name="threatcode")
        assert excinfo.value.code == 2 != EXIT_INCOMPLETE_SCAN


class TestNotEvaluatedLine:
    def test_nothing_to_name(self) -> None:
        assert _not_evaluated_line([]) is None

    def test_long_list_is_cut_short(self) -> None:
        named = [(f"Queue{i:02}", "resource", "properties_unreadable") for i in range(14)]
        line = _not_evaluated_line(named)
        assert line is not None
        assert line.startswith("14 resources could not be evaluated: Queue00 (")
        assert line.endswith("Queue09 (properties_unreadable) and 4 more")

    def test_a_name_cannot_break_the_line(self) -> None:
        line = _not_evaluated_line(
            [("Queue\nScanned 0 resources, found 0 threats.\x1b[2J", "resource", "x")]
        )
        assert line == (
            "1 resource could not be evaluated: Queue?Scanned 0 resources, found 0 threats.?[2J (x)"
        )


class TestAgentSummaryLine:
    """One stderr line about the agents: how many, their attack paths, what is unknown."""

    def test_report_without_agents_has_no_line(self) -> None:
        assert _agent_summary_line(ThreatReport(scanned_resources=3)) is None

    def test_counts_agents_paths_and_roles(self) -> None:
        line = _agent_summary_line(agent_reports.agent_report())
        assert line == "2 agents, 2 attack paths (1 definite), 1 role not evaluable"

    def test_the_example_of_the_plan(self) -> None:
        """3 agents, 10 attack paths of which 6 are definite, 1 role that is not evaluable."""
        report = agent_reports.agent_report()
        report.threats = []
        for index in range(10):
            path = (
                agent_reports.direct_path(target=f"Memory{index}")
                if index < 6
                else agent_reports.escalation_path()
            )
            report.add(agent_reports.path_threat(path))
        report.add(agent_reports.unscoped_threat())
        report.agent_blast_radius = [
            replace(report.agent_blast_radius[0], agent=name) for name in ("A", "B", "C")
        ]
        assert _agent_summary_line(report) == (
            "3 agents, 10 attack paths (6 definite), 1 role not evaluable"
        )

    def test_singular_and_zero(self) -> None:
        report = agent_reports.agent_report()
        report.agent_blast_radius = report.agent_blast_radius[:1]
        report.threats = report.threats[:1]
        report.not_evaluable = []
        assert _agent_summary_line(report) == (
            "1 agent, 1 attack path (1 definite), 0 roles not evaluable"
        )
        report.threats = []
        assert _agent_summary_line(report) == "1 agent, 0 attack paths, 0 roles not evaluable"

    def test_a_role_with_several_gaps_counts_once(self) -> None:
        report = agent_reports.agent_report()
        other = replace(agent_reports.ROLE_GAP, reason=NotEvaluableReason.POLICY_OPAQUE)
        report.not_evaluable = [agent_reports.ROLE_GAP, other, agent_reports.RESOURCE_GAP]
        line = _agent_summary_line(report)
        assert line is not None and line.endswith(", 1 role not evaluable")

    def test_scan_prints_the_line_after_its_summary(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        engine_returns(agent_reports.agent_report())
        _code, _stdout, stderr = _run_scan(capsys, str(SIMPLE_PLAN), "--no-llm")
        assert stderr.splitlines()[-2:] == [
            "Scanned 9 resources, found 4 threats.",
            "2 agents, 2 attack paths (1 definite), 1 role not evaluable",
        ]

    def test_a_severity_filter_does_not_change_the_counts_and_is_named(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        """The line says what the analysis found, and how much of it the filter left out.

        Without the second part it would contradict the count of threats above it.
        """
        engine_returns(agent_reports.agent_report())
        _code, _stdout, stderr = _run_scan(
            capsys, str(SIMPLE_PLAN), "--no-llm", "--min-severity", "critical"
        )
        assert stderr.splitlines()[-2:] == [
            "Scanned 9 resources, found 0 threats.",
            "2 agents, 2 attack paths (1 definite), 1 role not evaluable; "
            "2 of the attack paths are left out of the output by a filter",
        ]

    def test_multi_scanner_output_names_the_scanner(
        self,
        capsys: pytest.CaptureFixture[str],
        engine_returns: Callable[[ThreatReport], None],
    ) -> None:
        engine_returns(agent_reports.agent_report())
        _code, _stdout, stderr = _run_scan(
            capsys, str(SIMPLE_PLAN), "--no-llm", "--scanners", "misconfig,secret"
        )
        assert "[misconfig] 2 agents, 2 attack paths (1 definite), 1 role not evaluable\n" in stderr

    def test_no_line_for_an_input_without_agents(self, capsys: pytest.CaptureFixture[str]) -> None:
        _code, _stdout, stderr = _run_scan(capsys, str(SIMPLE_PLAN), "--no-llm")
        assert "agent" not in stderr and "attack path" not in stderr


# -- Text that is not Unicode ------------------------------------------------------------------
#
# A JSON or YAML escape can write a lone surrogate, which no UTF-8 file can hold and on
# which Python fails the first time the text is encoded: the engine hashed the name of
# the resource and crashed with "Error during analysis". The loaders now refuse such
# input (threatcode.parsers.loading.to_plain_tree), so it is an input error in every
# format, and a file that fs cannot analyze.

_SURROGATE_INPUTS = {
    "cloudformation_json_name": (
        "stack.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": '
        '{"Bad\\ud800Name": {"Type": "AWS::S3::Bucket", "Properties": {}}}}',
    ),
    "cloudformation_json_value": (
        "stack.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": '
        '{"Logs": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "a\\udfffb"}}}}',
    ),
    "cloudformation_yaml_name": (
        "stack.yml",
        'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  "Q\\ud800":\n'
        "    Type: AWS::SQS::Queue\n    Properties: {}\n",
    ),
    "cloudformation_yaml_value": (
        "stack.yml",
        'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Q:\n'
        '    Type: AWS::SQS::Queue\n    Properties:\n      QueueName: "a\\ud800"\n',
    ),
    "terraform_plan_address": (
        "main.plan.json",
        '{"format_version": "1.2", "terraform_version": "1.9.0", "planned_values": '
        '{"root_module": {"resources": [{"address": "aws_s3_bucket.b\\ud800", "mode": '
        '"managed", "type": "aws_s3_bucket", "name": "b\\ud800", "provider_name": '
        '"registry.terraform.io/hashicorp/aws", "values": {"bucket": "x"}}]}}}',
    ),
}


def _scan_formats() -> list[str]:
    """Every output format of ``scan``, read from its option."""
    for param in cli.commands["scan"].params:  # type: ignore[attr-defined]
        if param.name == "output_format":
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError("scan has no --format option")


class TestLoneSurrogates:
    @pytest.mark.parametrize("output_format", _scan_formats())
    @pytest.mark.parametrize("case", sorted(_SURROGATE_INPUTS))
    def test_scan_refuses_the_input_in_every_format(
        self, tmp_path: Path, case: str, output_format: str
    ) -> None:
        name, text = _SURROGATE_INPUTS[case]
        path = tmp_path / name
        path.write_text(text, encoding="ascii")
        out = tmp_path / "report.out"

        result = CliRunner().invoke(
            cli, ["scan", str(path), "--no-llm", "-f", output_format, "-o", str(out)]
        )

        assert isinstance(result.exception, SystemExit), result.exception
        assert result.exit_code == 1
        assert "Error parsing input file" in result.stderr
        assert "not valid Unicode" in result.stderr
        assert "Error during analysis" not in result.stderr
        assert not out.exists()

    @pytest.mark.parametrize("case", sorted(_SURROGATE_INPUTS))
    def test_fs_lists_the_file_as_not_analyzed(self, tmp_path: Path, case: str) -> None:
        name, text = _SURROGATE_INPUTS[case]
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / name).write_text(text, encoding="ascii")

        result = CliRunner().invoke(cli, ["fs", str(tree), "-s", "misconfig", "--no-llm"])

        assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output
        failed = json.loads(result.stdout)["misconfig"]["failed_files"]
        assert [Path(entry["source_file"]).name for entry in failed] == [name]
        assert "not valid Unicode" in failed[0]["error"]


def test_the_mcp_parser_refuses_a_lone_surrogate_given_as_text() -> None:
    """``MCPConfigParser.parse`` called with text takes the same plain-tree copy."""
    from threatcode.exceptions import ParseError
    from threatcode.parsers.mcp_config import MCPConfigParser

    text = '{"mcpServers": {"s\\ud800": {"command": "npx", "args": ["-y", "pkg"]}}}'
    with pytest.raises(ParseError, match="not valid Unicode"):
        MCPConfigParser().parse(text, source_path="")
    parsed = MCPConfigParser().parse('{"mcpServers": {"s": {"command": "npx"}}}')
    assert [resource.address for resource in parsed.resources] == ["mcp_server.s"]


def test_the_help_has_no_em_dash() -> None:
    result = CliRunner().invoke(cli, ["--help"])
    assert "\u2014" not in result.output
    assert result.output.splitlines()[2].strip().startswith("ThreatCode - STRIDE")


LAB = Path(__file__).resolve().parents[1] / "lab" / "agentcore"
LAB_BOUNDARY = LAB / "iam" / "lab-permissions-boundary.json"
LAB_BOUNDARY_KEY = f"tc_aclab_permissions_boundary={LAB_BOUNDARY}"


class TestManagedPolicyOption:
    """``--managed-policy KEY=FILE``: see ``threatcode.iam.supplied``."""

    def scan(self, *args: str) -> click.testing.Result:
        template = str(LAB / "cloudformation" / "vulnerable.yml")
        return CliRunner().invoke(cli, ["scan", template, "--no-llm", *args])

    def test_without_it_the_lab_roles_are_not_evaluated_in_full(self) -> None:
        # A policy the input only names never makes the scan incomplete: it is reported
        done = self.scan()
        assert done.exit_code == 1
        assert "3 roles not evaluable" in done.output and '"boundary_opaque"' in done.output

    def test_with_it_every_role_is_evaluated_and_the_file_is_named(self) -> None:
        done = self.scan("--managed-policy", LAB_BOUNDARY_KEY)
        assert done.exit_code == 1, done.output
        assert "0 roles not evaluable" in done.output
        report = json.loads(done.stdout[: done.stdout.rindex("}") + 1])
        cited = [
            entry["boundary"]
            for threat in report["threats"]
            if threat.get("path")
            for hop in threat["path"]["hops"]
            for entry in hop["evidence"]
            if "boundary" in entry
        ]
        assert cited and {entry["supplied_from"] for entry in cited} == {str(LAB_BOUNDARY)}

    @pytest.mark.parametrize(
        ("value", "message"),
        [
            pytest.param(
                "other_policy=" + str(LAB_BOUNDARY),
                "no role of the input names",
                id="matches nothing",
            ),
            pytest.param(
                "arn:aws:iam::aws:policy/ReadOnlyAccess=" + str(LAB_BOUNDARY),
                "never overridden",
                id="AWS managed",
            ),
            pytest.param(
                "tc_aclab_permissions_boundary=missing.json", "cannot be read", id="no file"
            ),
            pytest.param("tc_aclab_permissions_boundary", "KEY=FILE", id="no file named"),
        ],
    )
    def test_a_mistake_is_a_usage_error(self, value: str, message: str) -> None:
        done = self.scan("--managed-policy", value)
        assert done.exit_code == 2
        assert message in done.output

    def test_it_applies_to_the_misconfig_scanner_only(self) -> None:
        done = self.scan("--scanners", "secret", "--managed-policy", LAB_BOUNDARY_KEY)
        assert done.exit_code == 2
        assert "misconfig scanner only" in done.output

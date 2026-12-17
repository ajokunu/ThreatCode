"""Every output format shows what was not evaluated, whatever the severity filter.

The rule: whatever was not evaluated is always shown, and a scan that is incomplete never
renders as passed or clean (the sentences are in ``threatcode.formatters._utils``). The exit code
already rests on ``ThreatReport.not_evaluable``; these tests hold the output to it.

They run the command as a user does, because the severity filter is applied by the
command and not by the formatters. The formats and the severities are read from the
options of the commands, and ``CHECKS`` must have a check for every format: a format
added later fails ``test_every_format_has_a_check`` until it gets one.

Two inputs:

- ``INCOMPLETE``: a resource whose properties cannot be read (the input is there and
  was not analyzed, so the scan is incomplete) beside an agent runtime whose role the
  input does not create (the answer lies outside the input);
- ``OUTSIDE_ONLY``: the runtime alone. The gap is shown, and the scan is complete, so
  it must not render as incomplete either.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

import click
import pytest
from click.testing import CliRunner

from threatcode.cli import cli

QUEUE = "Queue"
RUNTIME = "ForeignRuntime"

_RUNTIME = (
    "  ForeignRuntime:\n"
    "    Type: AWS::BedrockAgentCore::Runtime\n"
    "    Properties:\n"
    "      AgentRuntimeName: foreign_agent\n"
    "      RoleArn: arn:aws:iam::123456789012:role/elsewhere\n"
    "      AgentRuntimeArtifact:\n"
    "        ContainerConfiguration:\n"
    "          ContainerUri: 123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest\n"
    "      NetworkConfiguration:\n"
    "        NetworkMode: PUBLIC\n"
)
_QUEUE = "  Queue:\n    Type: AWS::SQS::Queue\n    Properties:\n      - QueueName: jobs\n"
_HEAD = 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n'

INCOMPLETE = _HEAD + _QUEUE + _RUNTIME
OUTSIDE_ONLY = _HEAD + _RUNTIME


@dataclass(frozen=True)
class Case:
    """What a scan of one input must show: every gap by name, and whether it is complete."""

    template: str
    gaps: tuple[str, ...]
    incomplete: bool


CASES = {
    "incomplete": Case(INCOMPLETE, (QUEUE, RUNTIME), incomplete=True),
    "outside_only": Case(OUTSIDE_ONLY, (RUNTIME,), incomplete=False),
}

# 1.0.0's exit code of a scan with an input error
EXIT_INCOMPLETE_SCAN = 2


def _choices(command: str, option: str) -> list[str]:
    params = cli.commands[command].params  # type: ignore[attr-defined]
    for param in params:
        if param.name == option:
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError(f"{command} has no option {option}")


def _flat(text: str) -> str:
    """The words of a text format, whatever width it wrapped its lines at."""
    return " ".join(text.split())


# -- One check per format -----------------------------------------------------------------------
#
# Markdown, SARIF and text name what was not evaluated through 1.0.0's coverage, which the scan
# fills: an input error for what makes the scan incomplete, a warning gap for the rest
# (``pipeline._agent_coverage``). The ATT&CK layer, Mermaid, the diagram and Bitbucket's data
# render no coverage in 1.0.0 and name the entries of ``not_evaluable`` themselves.


def _check_json(output: str, case: Case) -> None:
    data = json.loads(output)
    listed = {entry["address"]: entry["reason_class"] for entry in data["not_evaluable"]}
    assert set(listed) == set(case.gaps)
    assert ("input_not_analyzed" in listed.values()) is case.incomplete
    codes = [error["code"] for error in data["coverage"]["errors"]]
    assert any(code.startswith("agentcore.") for code in codes) is case.incomplete


def _check_sarif(output: str, case: Case) -> None:
    notifications = json.loads(output)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    ours = [n for n in notifications if n["descriptor"]["id"].startswith("agentcore.")]
    for gap in case.gaps:
        assert any(f" {gap} was not evaluated" in n["message"]["text"] for n in ours), gap
    # SARIF's "error" says the results are incomplete
    assert any(n["level"] == "error" for n in ours) is case.incomplete


def _check_markdown(output: str, case: Case) -> None:
    coverage = output.split("## Coverage", 1)[1]
    for gap in case.gaps:
        assert f" {gap} was not evaluated" in coverage, gap
    assert ("**Verdict:** incomplete" in output) is case.incomplete
    if case.incomplete:
        assert "No threats detected." not in output


def _check_text(output: str, case: Case) -> None:
    flat = _flat(output)
    for gap in case.gaps:
        assert f" {gap} was not evaluated" in flat, gap
    assert ("Verdict: incomplete" in flat) is case.incomplete


def _check_bitbucket(output: str, case: Case) -> None:
    data = json.loads(output)
    report = data["report"]
    for gap in case.gaps:
        assert gap in report["details"]
    scan_complete = {item["title"]: item["value"] for item in report["data"]}["Scan Complete"]
    assert scan_complete is not case.incomplete
    if case.incomplete:
        assert report["result"] == "FAILED"
    # Every gap has an annotation: its own finding's, or one of its own under a filter
    annotated = " ".join(
        annotation["summary"] + annotation["details"] for annotation in data["annotations"]
    )
    for gap in case.gaps:
        assert gap in annotated, gap


def _check_navigator(output: str, case: Case) -> None:
    layer = json.loads(output)
    assert ("The scan is incomplete" in layer["description"]) is case.incomplete
    metadata = {(item["name"], item["value"]) for item in layer["metadata"]}
    assert ("scan_complete", "false" if case.incomplete else "true") in metadata
    named = " ".join(value for name, value in metadata if name == "not_evaluated")
    for gap in case.gaps:
        assert gap in named


def _check_mermaid(output: str, case: Case) -> None:
    comments = [line.strip() for line in output.splitlines() if line.strip().startswith("%%")]
    state = "scan incomplete" if case.incomplete else "lower bound"
    for gap in case.gaps:
        assert any(line.startswith(f"%% Not evaluated ({state}): {gap} (") for line in comments)


def _check_diagram(output: str, case: Case) -> None:
    root = ElementTree.fromstring(output)
    ns = "{http://www.w3.org/2000/svg}"
    sections = [g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated"]
    assert len(sections) == 1
    assert sections[0].get("data-incomplete") == ("true" if case.incomplete else "false")
    texts = " ".join(text.text or "" for text in sections[0].iter(f"{ns}text"))
    for gap in case.gaps:
        assert gap in texts
    flags = [g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated-flag"]
    flag = " ".join(text.text or "" for text in flags[0].iter(f"{ns}text"))
    assert flag.startswith("Scan incomplete" if case.incomplete else "Not evaluated in full")


CHECKS: dict[str, Callable[[str, Case], None]] = {
    "json": _check_json,
    "sarif": _check_sarif,
    "markdown": _check_markdown,
    "bitbucket": _check_bitbucket,
    "navigator": _check_navigator,
    "mermaid": _check_mermaid,
    "diagram": _check_diagram,
    "text": _check_text,
}


def test_every_format_has_a_check() -> None:
    """A format added to ``scan`` must get a check here before this test passes."""
    assert set(CHECKS) == set(_choices("scan", "output_format"))


@pytest.mark.parametrize("severity", _choices("scan", "min_severity"))
@pytest.mark.parametrize("output_format", _choices("scan", "output_format"))
@pytest.mark.parametrize("case_name", sorted(CASES))
def test_every_format_shows_every_gap(
    tmp_path: Path, case_name: str, output_format: str, severity: str
) -> None:
    case = CASES[case_name]
    template = tmp_path / "stack.yml"
    template.write_text(case.template, encoding="utf-8")
    out = tmp_path / f"report.{output_format}"
    args = [
        "scan",
        str(template),
        "--no-llm",
        "--format",
        output_format,
        "--min-severity",
        severity,
        "--output",
        str(out),
    ]

    result = CliRunner().invoke(cli, args)

    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    if case.incomplete:
        assert result.exit_code == EXIT_INCOMPLETE_SCAN
    CHECKS[output_format](out.read_text(encoding="utf-8"), case)


@pytest.mark.parametrize("case_name", sorted(CASES))
def test_a_directory_scan_shows_every_gap(tmp_path: Path, case_name: str) -> None:
    """A directory is scanned as one (1.0.0 removed the branch's ``fs`` and ``repo``)."""
    case = CASES[case_name]
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "stack.yml").write_text(case.template, encoding="utf-8")
    out = tmp_path / "result.json"

    result = CliRunner().invoke(cli, ["scan", str(tree), "--no-llm", "-f", "json", "-o", str(out)])

    if case.incomplete:
        assert result.exit_code == EXIT_INCOMPLETE_SCAN
    _check_json(out.read_text(encoding="utf-8"), case)

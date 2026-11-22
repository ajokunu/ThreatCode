"""Every output format shows what was not evaluated, whatever the severity filter.

The rule (``threatcode.formatters.coverage``): whatever was not evaluated is always
shown, and a scan that is incomplete never renders as passed or clean. The exit code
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
from dataclasses import dataclass, replace
from pathlib import Path
from xml.etree import ElementTree

import click
import pytest
from click.testing import CliRunner

from threatcode.cli import EXIT_INCOMPLETE_SCAN, cli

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
    # The scan ran with --allow-unanalyzed, and its exit code
    allow: bool = False
    exit_code: int = 0


CASES = {
    "incomplete": Case(INCOMPLETE, (QUEUE, RUNTIME), incomplete=True),
    "outside_only": Case(OUTSIDE_ONLY, (RUNTIME,), incomplete=False),
}


def _choices(command: str, option: str) -> list[str]:
    params = cli.commands[command].params  # type: ignore[attr-defined]
    for param in params:
        if param.name == option:
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError(f"{command} has no option {option}")


# -- One check per format -----------------------------------------------------------------------


def _check_json(output: str, case: Case) -> None:
    data = json.loads(output)
    listed = {entry["address"]: entry["reason_class"] for entry in data["not_evaluable"]}
    assert set(listed) == set(case.gaps)
    assert ("input_not_analyzed" in listed.values()) is case.incomplete


def _check_sarif(output: str, case: Case) -> None:
    notifications = json.loads(output)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    named = {n["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] for n in notifications}
    assert named == set(case.gaps)
    # SARIF's "error" says the results are incomplete
    assert any(n["level"] == "error" for n in notifications) is case.incomplete


def _check_markdown(output: str, case: Case) -> None:
    section = output.split("## Not evaluated", 1)[1]
    for gap in case.gaps:
        assert f"`{gap}`" in section
    assert "**Not evaluated:**" in output
    assert ("The scan is incomplete" in output) is case.incomplete
    if case.incomplete:
        assert "No threats detected." not in output


def _check_bitbucket(output: str, case: Case) -> None:
    data = json.loads(output)
    report = data["report"]
    for gap in case.gaps:
        assert gap in report["details"]
    scan_complete = {item["title"]: item["value"] for item in report["data"]}["Scan Complete"]
    assert scan_complete is not case.incomplete
    if case.incomplete and not case.allow:
        assert report["result"] == "FAILED"
    if case.allow and case.exit_code == 0:
        # The user accepted the gaps: the result follows the exit code
        assert report["result"] == "PASSED"
    # Every gap has an annotation: its own finding's, or one of its own under a filter
    annotated = {annotation["path"] for annotation in data["annotations"]}
    assert set(case.gaps) <= annotated


def _check_matrix(output: str, case: Case) -> None:
    layer = json.loads(output)
    assert ("The scan is incomplete" in layer["description"]) is case.incomplete
    metadata = {(item["name"], item["value"]) for item in layer["metadata"]}
    assert ("scan_complete", "false" if case.incomplete else "true") in metadata
    named = " ".join(value for name, value in metadata if name == "not_evaluated")
    for gap in case.gaps:
        assert gap in named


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
    "matrix": _check_matrix,
    "diagram": _check_diagram,
}


def test_every_format_has_a_check() -> None:
    """A format added to ``scan`` must get a check here before this test passes."""
    assert set(CHECKS) == set(_choices("scan", "output_format"))


@pytest.mark.parametrize("allow", [False, True], ids=["default", "allow-unanalyzed"])
@pytest.mark.parametrize("severity", _choices("scan", "min_severity"))
@pytest.mark.parametrize("output_format", _choices("scan", "output_format"))
@pytest.mark.parametrize("case_name", sorted(CASES))
def test_every_format_shows_every_gap(
    tmp_path: Path, case_name: str, output_format: str, severity: str, allow: bool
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
    if allow:
        args.append("--allow-unanalyzed")

    result = CliRunner().invoke(cli, args)

    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    if case.incomplete and not allow:
        assert result.exit_code == EXIT_INCOMPLETE_SCAN
    seen = replace(case, allow=allow, exit_code=result.exit_code)
    CHECKS[output_format](out.read_text(encoding="utf-8"), seen)


@pytest.mark.parametrize("severity", _choices("fs", "severity"))
@pytest.mark.parametrize("output_format", _choices("fs", "output_format"))
@pytest.mark.parametrize("case_name", sorted(CASES))
def test_fs_shows_every_gap(
    tmp_path: Path, case_name: str, output_format: str, severity: str
) -> None:
    """``fs`` and ``repo`` share the result of ``scan_filesystem``; it has one format."""
    assert output_format == "json"
    case = CASES[case_name]
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "stack.yml").write_text(case.template, encoding="utf-8")
    out = tmp_path / "result.json"

    result = CliRunner().invoke(
        cli,
        ["fs", str(tree), "-s", "misconfig", "--no-llm", "--severity", severity, "-o", str(out)],
    )

    if case.incomplete:
        assert result.exit_code == EXIT_INCOMPLETE_SCAN
    section = json.loads(out.read_text(encoding="utf-8"))["misconfig"]
    listed = {entry["address"]: entry["scan_incomplete"] for entry in section["not_evaluable"]}
    assert set(listed) == set(case.gaps)
    assert any(listed.values()) is case.incomplete
    assert bool(section["resources_not_evaluable"]) is case.incomplete


def test_repo_has_the_formats_of_fs() -> None:
    """``repo`` writes the result of ``fs``, so the walk over ``fs`` covers it."""
    assert _choices("repo", "output_format") == _choices("fs", "output_format")

"""No report can fail to be written, and none holds text that is not Unicode.

A lone surrogate (a code point between U+D800 and U+DFFF that is not half of a pair) can
reach a report from a decode the loaders do not see, a database or a model's answer.
Python fails on it the first time the text is encoded, which was the write of the
report: ``scan --format markdown`` ended in a traceback and wrote nothing, and the JSON
formats wrote ``\\ud800`` escapes that strict JSON readers refuse.

``threatcode.formatters.report_text`` is the guarantee, applied where a report leaves
the program (``threatcode.cli._emit_output``). These tests feed the commands a report
and a graph that hold such text in every field, through the real ``scan``, ``fs`` and
``repo`` commands, and read every output back with readers that refuse it.
"""

from __future__ import annotations

import json
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from tests.test_formatters import agent_reports
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.report_text import report_text
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import NodeCategory, TrustZone
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat, ThreatSource

# Lone surrogates of both halves, a pair in the wrong order, a valid pair written as its
# two halves, the controls of C0 and C1, the escape that starts a terminal sequence,
# line and paragraph separators, a byte order mark, the two noncharacters at the end of
# the plane, a lone surrogate written as JSON escape text, and backticks and an at sign
HOSTILE = (
    "\ud800|\udfff|\udc00\ud800|\U0001d400|\x00\x01\x07\x08\x0b\x0c\x1b[31m\x7f"
    "\x85\x9b|\u2028\u2029|\ufeff|\ufffe\uffff|\\ud800|`x``|@octocat"
)

# What the lone surrogates of HOSTILE are replaced with, in order
_LONE_IN_HOSTILE = 4

# The formats of scan whose output is JSON; the others are Markdown and SVG
JSON_FORMATS = frozenset({"json", "sarif", "bitbucket", "matrix"})

TEMPLATE = (
    '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": '
    '{"Logs": {"Type": "AWS::S3::Bucket", "Properties": {}}}}'
)


def hostile_report() -> ThreatReport:
    """``agent_reports.hostile_report`` with every other text field hostile as well."""
    report = agent_reports.hostile_report(HOSTILE)
    value = f"alpha{HOSTILE}omega"
    report.input_file = value
    report.version = value
    for source in (ThreatSource.RULE, ThreatSource.LLM, ThreatSource.PATH):
        report.add(
            Threat(
                id=value + source.value,
                title=value,
                description=value,
                stride_category=value,
                severity=Severity.MEDIUM,
                source=source,
                resource_type=value,
                resource_address=value,
                mitigation=value,
                rule_id=value,
                metadata={value: value, "list": [value, {value: value}]},
                mitre_techniques=[value],
                mitre_tactics=[value],
            )
        )
    return report


def hostile_graph() -> InfraGraph:
    """A graph whose node ids, names and types are hostile, for the diagram."""
    value = f"alpha{HOSTILE}omega"
    nodes = (
        (value, agent_reports.RUNTIME_TYPE, NodeCategory.COMPUTE, TrustZone.PRIVATE),
        (value + "2", value, NodeCategory.STORAGE, TrustZone.DATA),
    )
    return agent_reports._graph(nodes, ())


@pytest.fixture
def hostile_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every analysis returns the hostile report, over the hostile graph."""

    def analyze(self: HybridEngine, graph: InfraGraph, input_file: str = "") -> ThreatReport:
        return hostile_report()

    def from_parsed(cls: type[InfraGraph], parsed: object, **options: object) -> InfraGraph:
        return hostile_graph()

    monkeypatch.setattr(HybridEngine, "analyze", analyze)
    monkeypatch.setattr(InfraGraph, "from_parsed", classmethod(from_parsed))


def _scan_formats() -> list[str]:
    for param in cli.commands["scan"].params:  # type: ignore[attr-defined]
        if param.name == "output_format":
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError("scan has no --format option")


def _strings(value: Any) -> list[str]:
    """Every key and string in a decoded JSON value."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            found.extend(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def strict_json(text: str) -> Any:
    """Decode JSON and refuse a lone surrogate, raw or as an escape.

    Python's decoder accepts ``"\\ud800"`` and returns a lone surrogate, so every string
    it returns is encoded as UTF-8, which fails on one.
    """
    data = json.loads(text)
    for found in _strings(data):
        found.encode("utf-8")
    return data


def assert_valid_text(text: str, output_format: str) -> None:
    """The output holds no lone surrogate, and a JSON or SVG output is well formed."""
    text.encode("utf-8")
    if output_format in JSON_FORMATS:
        shown = "\n".join(_strings(strict_json(text)))
    else:
        shown = text
        if output_format == "diagram":
            ET.fromstring(text)
    assert "\ufffd" in shown, "the hostile text did not reach the output"


def _invoke(args: list[str]) -> Any:
    result = CliRunner().invoke(cli, args)
    # An exit code is a decision of the command; anything else is a crash
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result


class TestReportText:
    def test_a_lone_surrogate_becomes_the_replacement_character(self) -> None:
        assert report_text("a\ud800b\udfff", json_text=False) == "a\ufffdb\ufffd"
        assert report_text("\udc00\ud800", json_text=False) == "\ufffd\ufffd"

    def test_a_valid_pair_is_one_character(self) -> None:
        assert report_text("\U0001d400", json_text=False) == "\U0001d400"
        assert report_text("\U0001d400", json_text=False) == "\U0001d400"

    def test_a_lone_surrogate_escape_in_json_becomes_the_replacement_escape(self) -> None:
        text = json.dumps({"k\ud800": ["\udfff", "\udc00\ud800", "x\ud83d"]})
        cleaned = report_text(text, json_text=True)
        assert "\\ud8" not in cleaned and "\\udc" not in cleaned and "\\udf" not in cleaned
        assert strict_json(cleaned) == {"k\ufffd": ["\ufffd", "\ufffd\ufffd", "x\ufffd"]}

    def test_a_pair_of_escapes_stays(self) -> None:
        text = json.dumps(["\U0001f600", "\U0001d400"])
        assert report_text(text, json_text=True) == text

    def test_an_escaped_backslash_before_u_is_text(self) -> None:
        # The text \ud800 (six characters) and the same after one and two backslashes:
        # in JSON each backslash is written twice, so no "u" here follows an escape
        for written in ("\\ud800", "\\\\ud800", "\\\\\\ud800"):
            text = json.dumps([written])
            assert report_text(text, json_text=True) == text
            assert strict_json(text) == [written]

    def test_text_that_is_valid_is_returned_unchanged(self) -> None:
        text = "caf\u00e9 \\ud800 \U0001f600 \x1b"
        assert report_text(text, json_text=False) == text
        valid_json = json.dumps({"caf\u00e9": ["\U0001f600", "\\ud800", "\x1b"]})
        assert report_text(valid_json, json_text=True) == valid_json

    def test_markdown_escape_text_is_not_rewritten_as_json(self) -> None:
        # In a text format, \ud800 written in the input is six characters of text
        assert report_text("\\ud800", json_text=False) == "\\ud800"


@pytest.mark.usefixtures("hostile_engine")
class TestEveryCommandWritesValidText:
    @pytest.mark.parametrize("to_file", [True, False], ids=["file", "stdout"])
    @pytest.mark.parametrize("output_format", _scan_formats())
    def test_scan(self, tmp_path: Path, output_format: str, to_file: bool) -> None:
        template = tmp_path / "stack.json"
        template.write_text(TEMPLATE, encoding="utf-8")
        out = tmp_path / "report.out"
        args = ["scan", str(template), "--no-llm", "-f", output_format]
        result = _invoke(args + (["-o", str(out)] if to_file else []))

        text = out.read_bytes().decode("utf-8") if to_file else result.stdout
        assert_valid_text(text, output_format)
        # Findings, and a gap of the class that does not leave the scan incomplete
        assert result.exit_code == 1, result.stderr

    def test_scan_with_several_scanners(self, tmp_path: Path) -> None:
        template = tmp_path / "stack.json"
        template.write_text(TEMPLATE, encoding="utf-8")
        result = _invoke(["scan", str(template), "--no-llm", "-s", "misconfig,secret"])
        assert_valid_text(result.stdout, "json")

    @pytest.mark.parametrize("to_file", [True, False], ids=["file", "stdout"])
    def test_fs(self, tmp_path: Path, to_file: bool) -> None:
        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "stack.json").write_text(TEMPLATE, encoding="utf-8")
        out = tmp_path / "report.json"
        args = ["fs", str(tree), "-s", "misconfig", "--no-llm"]
        result = _invoke(args + (["-o", str(out)] if to_file else []))

        text = out.read_bytes().decode("utf-8") if to_file else result.stdout
        assert_valid_text(text, "json")
        assert strict_json(text)["misconfig"]["findings"]

    def test_repo(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        source = tmp_path / "source"
        source.mkdir()
        (source / "stack.json").write_text(TEMPLATE, encoding="utf-8")

        def clone(url: str, dest: str, *, branch: str | None = None) -> None:
            shutil.copytree(source, dest, dirs_exist_ok=True)

        monkeypatch.setattr("threatcode.scanner.repo._clone_repo", clone)
        result = _invoke(["repo", "https://example.com/r.git", "-s", "misconfig", "--no-llm"])

        assert_valid_text(result.stdout, "json")
        assert strict_json(result.stdout)["misconfig"]["findings"]


def test_the_hostile_text_holds_what_the_tests_say() -> None:
    lone = [
        index
        for index, char in enumerate(HOSTILE)
        if "\ud800" <= char <= "\udfff"
        and not (
            "\ud800" <= char <= "\udbff"
            and index + 1 < len(HOSTILE)
            and "\udc00" <= HOSTILE[index + 1] <= "\udfff"
        )
        and not (
            "\udc00" <= char <= "\udfff"
            and index > 0
            and "\ud800" <= HOSTILE[index - 1] <= "\udbff"
        )
    ]
    assert len(lone) == _LONE_IN_HOSTILE
    assert report_text(HOSTILE, json_text=False).count("\ufffd") == _LONE_IN_HOSTILE


@pytest.mark.parametrize(
    "golden",
    sorted((Path(__file__).resolve().parents[1] / "fixtures" / "golden").iterdir()),
    ids=lambda path: path.name,
)
def test_every_recorded_report_leaves_unchanged(golden: Path) -> None:
    """The exit layer changes nothing in a report that holds valid text."""
    text = golden.read_text(encoding="utf-8")
    assert report_text(text, json_text=golden.suffix == ".json") == text

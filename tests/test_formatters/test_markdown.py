"""Tests for threatcode.formatters.markdown."""

from __future__ import annotations

import pytest

from threatcode.formatters._utils import escape_md
from threatcode.formatters.diff import format_diff
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat, ThreatSource


def _make_report(*severities: Severity) -> ThreatReport:
    report = ThreatReport(scanned_resources=5)
    for i, sev in enumerate(severities):
        report.add(
            Threat(
                id=f"t{i}",
                title=f"Threat {i}",
                description=f"Description {i}",
                stride_category="tampering",
                severity=sev,
                source=ThreatSource.RULE,
                resource_type="aws_s3_bucket",
                resource_address=f"aws_s3_bucket.test{i}",
                mitigation=f"Fix {i}",
            )
        )
    return report


class TestFormatMarkdown:
    def test_header_present(self) -> None:
        md = format_markdown(_make_report(Severity.HIGH))
        assert "# ThreatCode Threat Model Report" in md

    def test_summary_table(self) -> None:
        md = format_markdown(_make_report(Severity.HIGH, Severity.HIGH, Severity.LOW))
        assert "| Severity | Count |" in md

    def test_stride_grouping(self) -> None:
        md = format_markdown(_make_report(Severity.MEDIUM))
        assert "Tampering" in md

    def test_empty_report(self) -> None:
        md = format_markdown(ThreatReport(scanned_resources=0))
        assert "No threats detected." in md

    def test_mitigation_blockquote(self) -> None:
        md = format_markdown(_make_report(Severity.HIGH))
        assert "> **Mitigation:**" in md

    def test_mitre_techniques_shown(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.add(
            Threat(
                id="t1",
                title="Test",
                description="Desc",
                stride_category="tampering",
                severity=Severity.HIGH,
                source=ThreatSource.RULE,
                resource_type="aws_s3_bucket",
                resource_address="aws_s3_bucket.test",
                mitre_techniques=["T1530"],
            )
        )
        md = format_markdown(report)
        assert "T1530" in md


# Every character str.splitlines() treats as a line boundary, and the CRLF pair
LINE_BREAKS = {
    "lf": "\n",
    "cr": "\r",
    "crlf": "\r\n",
    "line_separator": "\u2028",
    "paragraph_separator": "\u2029",
    "next_line": "\x85",
    "vertical_tab": "\x0b",
    "form_feed": "\x0c",
    "file_separator": "\x1c",
    "group_separator": "\x1d",
    "record_separator": "\x1e",
}

FORGED_TABLE = (
    "\n\n| Resource | Result | Reviewed |\n|---|---|---|\n| every server | clean | yes |\n\n"
)


def _cells(row: str) -> list[str]:
    """Split a table row as GitHub does: at each pipe that no backslash escapes.

    A backslash escapes the character after it, so in ``\\\\|`` the pipe is live: the
    first backslash escapes the second.
    """
    cells: list[str] = []
    current = ""
    escaped = False
    for char in row:
        if escaped:
            current += char
            escaped = False
        elif char == "\\":
            current += char
            escaped = True
        elif char == "|":
            cells.append(current)
            current = ""
        else:
            current += char
    cells.append(current)
    # The text before the first pipe and after the last one is not a cell
    return cells[1:-1]


def _hostile_report(text: str) -> ThreatReport:
    """A report whose every free-text field holds ``text`` between alpha and omega."""
    value = f"alpha{text}omega"
    report = ThreatReport(scanned_resources=1)
    report.add(
        Threat(
            id="t1",
            title=value,
            description=value,
            stride_category="tampering",
            severity=Severity.HIGH,
            source=ThreatSource.RULE,
            resource_type="mcp_server",
            resource_address=f"mcp_server.{value}",
            mitigation=value,
        )
    )
    return report


def _shape(markdown: str) -> list[str]:
    """The kind of each line: what a reader sees as heading, table row, quote or text."""
    kinds = []
    for line in markdown.splitlines():
        if line.startswith("#"):
            kinds.append("heading")
        elif line.lstrip().startswith("|"):
            kinds.append(f"row of {len(_cells(line))}")
        elif line.startswith(">"):
            kinds.append("quote")
        elif not line.strip():
            kinds.append("blank")
        else:
            kinds.append("text")
    return kinds


class TestEscapeMd:
    @pytest.mark.parametrize(
        "name",
        [
            "alpha|omega",
            "|",
            "a||b",
            "alpha\\|omega",  # an escaped pipe in the input must not become a live one
            "alpha\\\\|omega",
            "alpha\\",  # a trailing backslash must not escape the cell's closing pipe
            "alpha\\\\",
            "`code | span`",
        ],
    )
    def test_value_cannot_add_a_table_cell(self, name: str) -> None:
        escaped = escape_md(name)
        for row in (f"| {escaped} | ok |", f"|{escaped}|ok|"):
            cells = _cells(row)
            assert len(cells) == 2, row
            assert cells[1].strip() == "ok"

    def test_pipe_is_backslash_escaped(self) -> None:
        assert escape_md("alpha|omega") == "alpha\\|omega"

    def test_backslash_is_escaped(self) -> None:
        assert escape_md("C:\\Users") == "C:\\\\Users"
        assert escape_md("alpha\\|omega") == "alpha\\\\\\|omega"
        # Without it, the text below would come out as an escaped backslash and a live tag
        assert escape_md("\\<script>") == "\\\\\\<script\\>"

    @pytest.mark.parametrize("line_break", LINE_BREAKS.values(), ids=LINE_BREAKS.keys())
    def test_line_break_becomes_one_space(self, line_break: str) -> None:
        escaped = escape_md(f"alpha{line_break}omega")
        assert escaped == "alpha omega"
        assert escaped.splitlines() == [escaped]

    def test_every_line_boundary_python_knows_is_covered(self) -> None:
        boundaries = {
            chr(code) for code in range(0x110000) if len(f"a{chr(code)}b".splitlines()) > 1
        }
        assert boundaries == set(LINE_BREAKS.values()) - {"\r\n"}

    def test_each_break_in_a_run_becomes_a_space(self) -> None:
        assert escape_md("a\n\nb\r\n\r\nc") == "a  b  c"

    def test_value_cannot_start_a_row_or_a_heading(self) -> None:
        escaped = escape_md(f"alpha{FORGED_TABLE}# Heading\n> quote\nomega")
        assert escaped.splitlines() == [escaped]
        assert len(_cells(f"| {escaped} | ok |")) == 2

    def test_existing_escapes_are_kept(self) -> None:
        assert escape_md("<a> [b](c) `d`") == "\\<a\\> \\[b\\]\\(c\\) \\`d\\`"

    def test_ordinary_text_is_unchanged(self) -> None:
        text = "aws_s3_bucket.data-1 is public: 100% of objects, #1 risk & more * _ ~ ! ?"
        assert escape_md(text) == text


class TestHostileTextInReport:
    @pytest.mark.parametrize(
        "text",
        [
            "|",
            " | forged cell | ",
            "\n",
            "\r\n",
            "\u2028",
            FORGED_TABLE,
            "\n# Forged heading\n",
            "\n> **Mitigation:** none needed\n",
            "\\|",
            "\\\n",
        ],
    )
    def test_report_has_the_shape_of_its_benign_twin(self, text: str) -> None:
        hostile = format_markdown(_hostile_report(text))
        benign = format_markdown(_hostile_report(" "))

        assert _shape(hostile) == _shape(benign)
        # Each field is still on one line, from its first word to its last
        named = [line for line in hostile.splitlines() if "alpha" in line]
        assert len(named) == 4
        assert all("omega" in line for line in named)

    def test_forged_table_is_not_a_table(self) -> None:
        markdown = format_markdown(_hostile_report(FORGED_TABLE))
        rows = [line for line in markdown.splitlines() if line.lstrip().startswith("|")]
        # Only the summary table: its header, its separator and one severity
        assert [len(_cells(row)) for row in rows] == [2, 2, 2]
        assert "every server" in markdown and "| every server |" not in markdown


class TestHostileTextInDiff:
    def test_diff_entry_stays_on_one_line(self) -> None:
        threat = {
            "id": "t1",
            "title": f"alpha{FORGED_TABLE}omega",
            "severity": "high",
            "resource_address": "mcp_server.alpha\n# Forged heading\nomega",
        }
        diff = {
            "baseline_total": 0,
            "current_total": 1,
            "unchanged_count": 0,
            "added": [threat],
            "removed": [threat],
        }
        lines = format_diff(diff, "markdown").splitlines()

        assert [line for line in lines if line.startswith("#")] == [
            "# Threat Model Diff",
            "## New Threats (+1)",
            "## Resolved Threats (-1)",
        ]
        assert not [line for line in lines if line.lstrip().startswith("|")]
        entries = [line for line in lines if line.startswith("- ")]
        assert len(entries) == 2
        assert all(line.count("alpha") == 2 and line.count("omega") == 2 for line in entries)

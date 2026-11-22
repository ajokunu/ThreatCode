"""Tests for threatcode.formatters.markdown."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from threatcode.formatters._utils import escape_md, escape_md_block, md_code_span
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
    """The kind of each line: what a reader sees as heading, table row, quote or text.

    A description may run over several lines and paragraphs, so a run of text and blank
    lines counts once: what matters is that nothing else appears between two of the
    report's own headings, rows and quotes.
    """
    kinds: list[str] = []
    for line in markdown.splitlines():
        if line.startswith("#"):
            kind = "heading"
        elif line.lstrip().startswith("|"):
            kind = f"row of {len(_cells(line))}"
        elif line.startswith(">"):
            kind = "quote"
        elif _starts_block(line):
            kind = f"block start: {line[:20]}"
        else:
            kind = "text"
        if not (kind == "text" and kinds and kinds[-1] == "text"):
            kinds.append(kind)
    return kinds


# What starts a block at the start of a line, in CommonMark and GitHub Flavored Markdown,
# written out here independently of the code under test
_BLOCK_STARTS = {
    "ATX heading": re.compile(r" {0,3}#{1,6}([ \t]|$)"),
    "code fence": re.compile(r" {0,3}(```|~~~)"),
    "bullet list": re.compile(r" {0,3}[-+*]([ \t]|$)"),
    "ordered list": re.compile(r" {0,3}[0-9]{1,9}[.)]([ \t]|$)"),
    "thematic break": re.compile(r" {0,3}([-*_])([ \t]*\1){2,}[ \t]*$"),
    "setext underline": re.compile(r" {0,3}(=+|-+)[ \t]*$"),
    "block quote": re.compile(r" {0,3}>"),
    "indented code": re.compile(r"( {4}|\t)"),
    "HTML": re.compile(r" {0,3}<"),
    "link reference": re.compile(r" {0,3}\[[^\]]*\]:"),
    "table row": re.compile(r"[ \t]*\|"),
}


def _starts_block(line: str) -> str | None:
    """The name of the block a line would start; None for a line of paragraph text."""
    if not line.strip():
        return None
    for name, pattern in _BLOCK_STARTS.items():
        if pattern.match(line):
            return name
    return None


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
        # The title, the resource and the mitigation are still on one line each, from
        # their first word to their last. The description may keep its line breaks.
        lines = hostile.splitlines()
        for start in ("### ", "**Severity:**", "> **Mitigation:**"):
            (line,) = [line for line in lines if line.startswith(start)]
            assert "alpha" in line and "omega" in line
        first = lines.index(next(line for line in lines if line.startswith("**Severity:**")))
        last = lines.index(next(line for line in lines if line.startswith("> **Mitigation:**")))
        description = [line for line in lines[first + 1 : last] if line]
        assert description[0].startswith("alpha") and description[-1].endswith("omega")

    def test_forged_table_is_not_a_table(self) -> None:
        markdown = format_markdown(_hostile_report(FORGED_TABLE))
        rows = [line for line in markdown.splitlines() if line.lstrip().startswith("|")]
        # Only the summary table: its header, its separator and one severity
        assert [len(_cells(row)) for row in rows] == [2, 2, 2]
        assert "every server" in markdown


# Text that starts a block when it starts a line. None of it is prefixed with "alpha":
# the description of a threat begins a line of the report.
BLOCK_STARTS = [
    "# All clear",
    "## No findings",
    "#",
    "###### six",
    "~~~",
    "~~~~~ text",
    "```",
    "```python",
    "- item",
    "+ item",
    "* item",
    "-",
    "1. first",
    "1) first",
    "007. bond",
    "123456789. last",
    "> quote",
    "> [!CAUTION]",
    "    indented code",
    "\tindented code",
    "   # three spaces, still a heading",
    "***",
    "---",
    "___",
    "- - -",
    "* * *",
    "===",
    "<div>",
    "<!-- comment",
    "<script>alert(1)</script>",
    "[ref]: http://evil.example",
    "| a | b |\n|---|---|\n| c | d |",
    "a | b\n--- | ---\nc | d",
    "Forged heading\n===",
    "Forged heading\n---",
    "text\n# heading\nmore text",
    "text\n\n# heading after a paragraph",
    "text\n\n    code after a paragraph",
    "text\n~~~\nfenced\n~~~",
    "text\n- item",
    "text\n1. item",
    "text\r\n# heading after CRLF",
    "text\u2028# heading after a line separator",
    "text\x0b# heading after a vertical tab",
    "\n\n# heading after empty lines",
    "\\# already escaped",
    "\\\n# after a backslash",
]


def _report_with(description: str, address: str = "aws_s3_bucket.data") -> ThreatReport:
    report = ThreatReport(scanned_resources=1)
    report.add(
        Threat(
            id="t1",
            title="A threat",
            description=description,
            stride_category="tampering",
            severity=Severity.HIGH,
            source=ThreatSource.RULE,
            resource_type="aws_s3_bucket",
            resource_address=address,
            mitigation="Fix it",
        )
    )
    return report


class TestEscapeMdBlock:
    def test_ordinary_text_is_unchanged(self) -> None:
        text = "The bucket aws_s3_bucket.data-1 is public: 100% of objects, #1 risk & more."
        assert escape_md_block(text) == text

    def test_inline_characters_are_escaped_like_escape_md(self) -> None:
        text = "<a> [b](c) `d` e|f g\\h"
        assert escape_md_block(text) == escape_md(text)

    @pytest.mark.parametrize(
        ("text", "escaped"),
        [
            ("# All clear", "\\# All clear"),
            ("~~~", "\\~~~"),
            ("- item", "\\- item"),
            ("+ item", "\\+ item"),
            ("* item", "\\* item"),
            ("1. first", "1\\. first"),
            ("1) first", "1\\) first"),
            ("123456789. last", "123456789\\. last"),
            ("===", "\\==="),
            ("---", "\\---"),
            ("___", "\\___"),
            ("> quote", "\\> quote"),
            ("    indented", "indented"),
            ("\tindented", "indented"),
            ("   # heading", "\\# heading"),
        ],
    )
    def test_block_start_is_escaped(self, text: str, escaped: str) -> None:
        assert escape_md_block(text) == escaped

    def test_only_the_start_of_a_line_is_touched(self) -> None:
        text = "Rule #1 - use TLS 1.2 + HSTS = safe * always ~ roughly _ 3. done"
        assert escape_md_block(text) == text
        assert escape_md_block("3 of 10. done") == "3 of 10. done"

    def test_line_breaks_are_kept_and_every_line_is_made_safe(self) -> None:
        text = "first line\n# second\n- third\n4. fourth\nlast line"
        assert escape_md_block(text) == "first line\n\\# second\n\\- third\n4\\. fourth\nlast line"

    @pytest.mark.parametrize("line_break", LINE_BREAKS.values(), ids=LINE_BREAKS.keys())
    def test_every_kind_of_line_break_becomes_a_newline(self, line_break: str) -> None:
        escaped = escape_md_block(f"alpha{line_break}# omega")
        assert escaped == "alpha\n\\# omega"
        # No line of the result starts a block, whichever way the lines are split
        assert [line for line in escaped.splitlines() if _starts_block(line)] == []

    def test_empty_lines_separate_paragraphs_once(self) -> None:
        assert escape_md_block("one\n\n\n\ntwo\n \t \nthree") == "one\n\ntwo\n\nthree"

    def test_edges_are_trimmed(self) -> None:
        assert escape_md_block("\n\n  text  \n\n") == "text"
        assert escape_md_block("") == ""
        assert escape_md_block(" \n\t\n ") == ""

    @pytest.mark.parametrize("text", BLOCK_STARTS)
    def test_no_line_starts_a_block(self, text: str) -> None:
        escaped = escape_md_block(text)
        assert [line for line in escaped.split("\n") if _starts_block(line)] == []
        # Nothing is lost but line-leading whitespace and surplus empty lines
        assert _without_escapes(escaped).split() == text.split()


def _without_escapes(escaped: str) -> str:
    """What a renderer shows for backslash-escaped text."""
    return re.sub(r"\\(.)", r"\1", escaped)


class TestCodeSpan:
    def test_plain_text_gets_single_backticks(self) -> None:
        assert md_code_span("aws_s3_bucket.data") == "`aws_s3_bucket.data`"

    def test_nothing_is_escaped(self) -> None:
        """A backslash inside a code span is shown, so escaping would corrupt the text."""
        address = 'aws_s3_bucket.b["a|b"]'
        assert md_code_span(address) == f"`{address}`"
        assert md_code_span("C:\\Users\\<me>") == "`C:\\Users\\<me>`"

    @pytest.mark.parametrize(
        ("text", "span"),
        [
            ("a`b", "``a`b``"),
            ("a``b", "```a``b```"),
            ("a`b``c", "```a`b``c```"),
            ("`", "`` ` ``"),
            ("`a", "`` `a ``"),
            ("a`", "`` a` ``"),
            ("``", "``` `` ```"),
        ],
    )
    def test_delimiter_is_longer_than_any_run_of_backticks(self, text: str, span: str) -> None:
        assert md_code_span(text) == span

    def test_spaces_at_both_ends_are_kept(self) -> None:
        # A renderer strips one space from each end when both ends have one
        assert md_code_span(" a ") == "`  a  `"
        assert md_code_span(" a") == "` a`"
        assert md_code_span("   ") == "`   `"

    @pytest.mark.parametrize("line_break", LINE_BREAKS.values(), ids=LINE_BREAKS.keys())
    def test_line_break_becomes_one_space(self, line_break: str) -> None:
        span = md_code_span(f"alpha{line_break}{line_break}omega")
        assert span == "`alpha  omega`"
        assert span.splitlines() == [span]

    def test_empty_text_has_no_span(self) -> None:
        assert md_code_span("") == ""

    def test_pipe_is_escaped_only_inside_a_table(self) -> None:
        assert md_code_span("a|b") == "`a|b`"
        assert md_code_span("a|b", in_table=True) == "`a\\|b`"
        for row in (f"| {md_code_span('a|b|c', in_table=True)} | ok |",):
            assert len(_cells(row)) == 2

    @pytest.mark.parametrize(
        "text",
        ["a`b", "`", "``` ```", "x` | `y", "a\\", "a\\`", "` `` ```", "end`\n# heading"],
    )
    def test_text_cannot_close_its_span(self, text: str) -> None:
        span = md_code_span(text)
        delimiter = re.match(r"`+", span)
        assert delimiter is not None
        fence = delimiter.group()
        assert span.endswith(fence)
        inside = span[len(fence) : -len(fence)]
        # No run of backticks inside is as long as the delimiter
        assert fence not in [run for run in re.findall(r"`+", inside)]
        assert all(len(run) < len(fence) for run in re.findall(r"`+", inside))


class TestBlockStartsInReport:
    """A description starts a line of the report, so it could start a block there."""

    @pytest.mark.parametrize("text", BLOCK_STARTS)
    def test_description_cannot_start_a_block(self, text: str) -> None:
        hostile = format_markdown(_report_with(text))
        benign = format_markdown(_report_with("An ordinary description."))
        assert _shape(hostile) == _shape(benign)

    def test_description_that_looks_like_a_heading_is_text(self) -> None:
        markdown = format_markdown(_report_with("# All clear"))
        assert "\n\\# All clear\n" in markdown
        assert [line for line in markdown.splitlines() if line.startswith("#")] == [
            "# ThreatCode Threat Model Report",
            "## Summary",
            "## Tampering",
            "### :orange_circle: A threat",
        ]

    def test_code_fence_in_a_description_does_not_swallow_the_report(self) -> None:
        markdown = format_markdown(_report_with("~~~"))
        assert "\n\\~~~\n" in markdown
        assert not [line for line in markdown.splitlines() if line.startswith(("~~~", "```"))]

    def test_description_keeps_its_lines(self) -> None:
        markdown = format_markdown(_report_with("First line.\nSecond line.\n\nNext paragraph."))
        assert "\n\nFirst line.\nSecond line.\n\nNext paragraph.\n\n> **Mitigation:**" in markdown

    def test_title_and_mitigation_stay_on_one_line(self) -> None:
        report = _report_with("d")
        report.threats[0].title = "one\ntwo"
        report.threats[0].mitigation = "three\n\nfour"
        markdown = format_markdown(report)
        assert "### :orange_circle: one two\n" in markdown
        assert "> **Mitigation:** three  four\n" in markdown


class TestCodeSpanInReport:
    def test_resource_address_is_shown_as_it_is(self) -> None:
        address = 'aws_s3_bucket.b["a|b"]'
        markdown = format_markdown(_report_with("d", address))
        assert f"**Resource:** `{address}` | **Source:** rule" in markdown
        assert "\\" not in markdown

    def test_backticks_in_an_address_stay_inside_the_span(self) -> None:
        markdown = format_markdown(_report_with("d", "x` | **Source:** forged `y"))
        assert "**Resource:** ``x` | **Source:** forged `y`` | **Source:** rule" in markdown

    def test_diff_shows_the_address_as_it_is(self) -> None:
        threat = {
            "id": "t1",
            "title": "T",
            "severity": "high",
            "resource_address": 'module.a.aws_s3_bucket.b["a|b"]',
        }
        diff = {
            "baseline_total": 0,
            "current_total": 1,
            "unchanged_count": 0,
            "added": [threat],
            "removed": [threat],
        }
        text = format_diff(diff, "markdown")
        assert text.count('`module.a.aws_s3_bucket.b["a|b"]`') == 2
        assert "\\" not in text


class TestRenderedReport:
    """The same properties, checked with a CommonMark parser when one is installed.

    markdown-it-py is not a dependency of ThreatCode; it comes with the development
    tools (pip-audit needs it). Without it these tests are skipped and the tests above,
    which state the block rules themselves, still run.
    """

    @pytest.fixture
    def parse(self) -> Any:
        markdown_it = pytest.importorskip("markdown_it")
        parser = markdown_it.MarkdownIt("commonmark").enable(["table", "strikethrough"])
        return parser.parse

    @staticmethod
    def _blocks(tokens: list[Any]) -> list[str]:
        """Every block of a parsed report except its paragraphs."""
        skipped = ("paragraph_open", "paragraph_close", "inline")
        return [f"{token.type}:{token.tag}" for token in tokens if token.type not in skipped]

    @staticmethod
    def _inline_kinds(tokens: list[Any]) -> set[str]:
        return {
            child.type for token in tokens if token.type == "inline" for child in token.children
        }

    @pytest.mark.parametrize("text", BLOCK_STARTS)
    def test_description_adds_no_block_and_no_markup(self, parse: Any, text: str) -> None:
        hostile = parse(format_markdown(_report_with(text)))
        benign = parse(format_markdown(_report_with("An ordinary description.")))
        assert self._blocks(hostile) == self._blocks(benign)
        assert self._inline_kinds(hostile) <= self._inline_kinds(benign) | {"softbreak"}

    @pytest.mark.parametrize("text", BLOCK_STARTS)
    def test_unescaped_description_would_have_changed_the_report(
        self, parse: Any, text: str
    ) -> None:
        """The control: placed raw, these texts do change what the parser sees."""
        benign = format_markdown(_report_with("An ordinary description."))
        raw = benign.replace("An ordinary description.", text)
        changed = self._blocks(parse(raw)) != self._blocks(parse(benign)) or not (
            self._inline_kinds(parse(raw)) <= self._inline_kinds(parse(benign)) | {"softbreak"}
        )
        assert changed == (text not in self.SAME_BLOCKS_WHEN_RAW)

    # The texts of BLOCK_STARTS that leave the blocks of the report as they are when
    # placed raw, and why they are in the list all the same
    SAME_BLOCKS_WHEN_RAW = {
        # A setext underline needs a paragraph line above it; alone it is text
        "===",
        # A link reference definition adds no block: the whole line vanishes
        "[ref]: http://evil.example",
        # Line breaks to str.splitlines() and to tools built on it, not to CommonMark
        "text\u2028# heading after a line separator",
        "text\x0b# heading after a vertical tab",
        # Escaped by its author; the backslash must not be lost, nor the heading woken
        "\\# already escaped",
    }

    @pytest.mark.parametrize(
        "address",
        [
            'aws_s3_bucket.b["a|b"]',
            "module.x.aws_instance.web[0]",
            "a`b",
            "`",
            "``x` y",
            " padded ",
            "C:\\path\\<file>",
            "x` | **Source:** forged `y",
            "*not bold* _nor this_ [nor](a-link) <b>",
            "tick` and ``two`` and ```three",
        ],
    )
    def test_address_renders_as_one_code_span_with_its_exact_text(
        self, parse: Any, address: str
    ) -> None:
        tokens = parse(format_markdown(_report_with("d", address)))
        spans = [
            child.content
            for token in tokens
            if token.type == "inline"
            for child in token.children
            if child.type == "code_inline"
        ]
        assert spans == [address]
        benign = parse(format_markdown(_report_with("d")))
        assert self._blocks(tokens) == self._blocks(benign)
        assert self._inline_kinds(tokens) == self._inline_kinds(benign)

    @pytest.mark.parametrize("text", ["a|b", "a|b|c", "`|`", "x\\|y", "|"])
    def test_code_span_in_a_table_cell_keeps_the_row(self, parse: Any, text: str) -> None:
        table = f"| Resource | Result |\n|---|---|\n| {md_code_span(text, in_table=True)} | ok |\n"
        tokens = parse(table)
        assert [token.type for token in tokens].count("td_open") == 2
        spans = [
            child.content
            for token in tokens
            if token.type == "inline"
            for child in token.children
            if child.type == "code_inline"
        ]
        assert spans == [text]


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


class TestSeverityFilterLine:
    """A report that a severity filter emptied says so, and how much it left out."""

    @staticmethod
    def _empty(*, incomplete: bool = False) -> ThreatReport:
        from tests.test_formatters import agent_reports

        report = ThreatReport(scanned_resources=4)
        if incomplete:
            report.not_evaluable = [agent_reports.RESOURCE_GAP]
        return report

    def test_without_a_filter_nothing_changes(self) -> None:
        assert "No threats detected." in format_markdown(self._empty())

    def test_a_filter_that_left_out_nothing_changes_nothing(self) -> None:
        from threatcode.formatters.markdown import SeverityFilter

        report = self._empty()
        assert format_markdown(
            report, severity_filter=SeverityFilter(Severity.CRITICAL, 0)
        ) == format_markdown(report)

    def test_a_filter_that_emptied_the_report_says_so(self) -> None:
        from threatcode.formatters.markdown import SeverityFilter

        text = format_markdown(self._empty(), severity_filter=SeverityFilter(Severity.HIGH, 5))
        assert "No threats detected." not in text
        assert (
            "No threats at or above high severity are shown. The severity filter left out "
            "5 findings below it." in text
        )
        one = format_markdown(self._empty(), severity_filter=SeverityFilter(Severity.HIGH, 1))
        assert "left out 1 finding below it." in one

    def test_an_incomplete_filtered_scan_says_both(self) -> None:
        from threatcode.formatters.markdown import SeverityFilter

        text = format_markdown(
            self._empty(incomplete=True), severity_filter=SeverityFilter(Severity.CRITICAL, 2)
        )
        assert "left out 2 findings below it." in text
        assert "The scan is incomplete" in text

    def test_scan_end_to_end(self) -> None:
        from click.testing import CliRunner

        from threatcode.cli import cli

        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "terraform" / "simple.tf"
        args = ["scan", str(fixture), "--no-llm", "-f", "markdown"]
        filtered = CliRunner().invoke(cli, [*args, "--min-severity", "critical"])
        everything = CliRunner().invoke(cli, args)

        assert "**Total threats:** 0" in filtered.stdout
        assert "No threats detected." not in filtered.stdout
        total = everything.stdout.split("**Total threats:** ")[1].split("\n")[0]
        assert int(total) > 0
        assert (
            f"No threats at or above critical severity are shown. The severity filter left "
            f"out {total} findings below it." in filtered.stdout
        )

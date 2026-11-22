"""No text from the input renders as a mention when a Markdown report is posted.

GitHub and Bitbucket notify the account behind ``@name`` in a comment. A report is
posted to pull requests, and a resource name, a Sid, a policy detail or a model's
finding can say anything, so text from the input never renders as a mention: a token
that has the shape of a mention is put in a code span of its own, where neither service
looks for one, and a character reference that renders as an at sign is escaped
(``threatcode.formatters._utils.defuse_mentions``, whose docstring cites the shape each
service documents). No invisible character is added: the token stays visible and copies
as the text it is.

The text of ThreatCode's own rules is defused as well: a rule names
``@wonderwhy-er/desktop-commander``, which would notify that account in every report.
"""

from __future__ import annotations

import html
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.test_formatters import agent_reports
from threatcode.formatters._utils import defuse_mentions, escape_md, escape_md_block
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat, ThreatSource

# The names a hostile input would use: a user, a team, an enterprise user, a Bitbucket
# account by e-mail and by account id, a name after a backslash, and the character
# references of an at sign
HOSTILE = (
    "@octocat",
    "@github/security",
    "@octo_shortcode",
    "@manthony@atlassian.com",
    "@{557058:5f1e2b3c-aaaa-bbbb}",
    "\\@octocat",
    "&#64;octocat",
    "&#064;octocat",
    "&#x40;octocat",
    "&#X40;octocat",
    "&commat;octocat",
    "ping @octocat please",
    "`@octocat`",
    "a`@octocat",
    "@octocat`",
    "x _@octocat_ y",
    "_a_@octocat",
)

# Characters that are invisible or have no width; none may appear that the input did
# not hold
INVISIBLE = ("⁠", "​", "‌", "‍", "﻿")

_BACKTICKS = re.compile(r"`+")
# An at sign a name follows, where the renderer would see it: not in code, and not
# after a letter or a digit
_LIVE_MENTION = re.compile(r"(?<![0-9A-Za-z])@[0-9A-Za-z{]")
_LIVE_REFERENCE = re.compile(r"(?<!\\)&(#0*64;|#[xX]0*40;|commat;)")


def _without_code_spans(markdown: str) -> str:
    """``markdown`` with each code span replaced by a space.

    A code span opens at a run of backticks that no backslash escapes and closes at the
    next run of exactly as many; inside it a backslash is an ordinary character. A run
    that nothing closes is text.
    """
    kept: list[str] = []
    position = 0
    while position < len(markdown):
        char = markdown[position]
        if char == "\\":
            kept.append(markdown[position : position + 2])
            position += 2
            continue
        run = _BACKTICKS.match(markdown, position)
        if run is None:
            kept.append(char)
            position += 1
            continue
        closer = next(
            (
                later
                for later in _BACKTICKS.finditer(markdown, run.end())
                if len(later.group()) == len(run.group())
            ),
            None,
        )
        if closer is None:
            kept.append(run.group())
            position = run.end()
        else:
            kept.append(" ")
            position = closer.end()
    return "".join(kept)


def _live(markdown: str) -> list[str]:
    """The mentions a renderer would find in ``markdown``, outside code spans."""
    prose = _without_code_spans(markdown)
    return _LIVE_MENTION.findall(prose) + _LIVE_REFERENCE.findall(prose)


@pytest.fixture
def rendered_prose() -> Any:
    """The text a CommonMark renderer shows outside code, when markdown-it-py is installed.

    It comes with the development tools and is not a dependency of ThreatCode; without
    it the tests that use it are skipped and the ones on ``_live`` still run.
    """
    markdown_it = pytest.importorskip("markdown_it")
    parser = markdown_it.MarkdownIt("commonmark").enable(["table"])

    def prose(markdown: str) -> str:
        rendered = parser.render(markdown)
        outside_code = re.sub(r"<code>.*?</code>", " ", rendered, flags=re.DOTALL)
        return html.unescape(re.sub(r"<[^>]+>", " ", outside_code))

    return prose


@pytest.mark.parametrize("name", HOSTILE)
def test_no_value_of_the_input_renders_as_a_mention(name: str) -> None:
    text = format_markdown(agent_reports.hostile_report(f" {name} "))
    assert _live(text) == []
    # The name is still there to read
    readable = re.sub(r"[^0-9A-Za-z]", "", name.rsplit(";", 1)[-1])
    assert readable in re.sub(r"[^0-9A-Za-z]", "", text)


@pytest.mark.parametrize("name", HOSTILE)
def test_no_value_renders_as_a_mention_in_commonmark(rendered_prose: Any, name: str) -> None:
    prose = rendered_prose(format_markdown(agent_reports.hostile_report(f" {name} ")))
    assert _LIVE_MENTION.findall(prose) == []


@pytest.mark.parametrize("name", HOSTILE)
def test_the_open_access_sentence_of_a_gateway(name: str) -> None:
    report = agent_reports.open_gateway_report()
    for threat in report.threats:
        if threat.path is not None:
            hops = tuple(
                replace(hop, open_access=replace(hop.open_access, text=f"called by {name}"))
                if hop.open_access is not None
                else hop
                for hop in threat.path.hops
            )
            threat.path = replace(threat.path, hops=hops)
    assert _live(format_markdown(report)) == []


@pytest.mark.parametrize("source", [ThreatSource.LLM, ThreatSource.PATH])
def test_findings_not_written_by_threatcode_are_defused(source: ThreatSource) -> None:
    report = ThreatReport(scanned_resources=1)
    report.add(
        Threat(
            id="x",
            title="Ask @octocat",
            description="Written by @octocat\nand &#64;octocat",
            stride_category="spoofing",
            severity=Severity.HIGH,
            source=source,
            resource_type="aws_s3_bucket",
            resource_address="aws_s3_bucket.b",
            mitigation="Tell @octocat",
        )
    )
    assert _live(format_markdown(report)) == []


def test_the_text_of_a_rule_is_defused_too() -> None:
    """Rule text reaches pull requests as well; ``@version`` would notify an account."""
    report = ThreatReport(scanned_resources=1)
    report.add(
        Threat(
            id="x",
            title="Package @wonderwhy-er/desktop-commander",
            description="no @version",
            stride_category="tampering",
            severity=Severity.MEDIUM,
            source=ThreatSource.RULE,
            resource_type="mcp_server",
            resource_address="mcp_server.a",
            mitigation="Pin npx -y package@1.2.3",
        )
    )
    text = format_markdown(report)
    assert _live(text) == []
    assert "`@wonderwhy-er/desktop-commander`" in text
    assert "no `@version`" in text and "package@1.2.3" in text


class TestTokens:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("hi @octocat", "hi `@octocat`"),
            ("@octocat.", "`@octocat`."),
            ("see @a.b-c_d, then", "see `@a.b-c_d`, then"),
            ("@github/security", "`@github/security`"),
            ("@manthony@atlassian.com", "`@manthony@atlassian.com`"),
            ("Hi @{557058:abc-1}", "Hi `@{557058:abc-1}`"),
            ("(@octocat)", "\\(`@octocat`\\)"),
            ("\\@octocat", "\\\\`@octocat`"),
            ("x _@octocat_ y", "x _`@octocat_` y"),
            ("_a_@octocat", "_a_`@octocat`"),
        ],
    )
    def test_a_mention_goes_into_a_code_span(self, text: str, expected: str) -> None:
        assert escape_md(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "mail a@example.com",
            "npx -y package@1.2.3",
            "image@sha256:abc",
            "https://user:secret@host.example/path",
            "arn:aws:iam::123456789012:role/x@y",
            "a @ b",
            "@-x",
            "@ alone",
        ],
    )
    def test_an_at_sign_that_is_not_a_mention_is_left_alone(self, text: str) -> None:
        assert escape_md(text) == text

    def test_the_block_escape_does_the_same(self) -> None:
        assert escape_md_block("hi\n@octocat") == "hi\n`@octocat`"

    def test_references_are_escaped(self) -> None:
        assert defuse_mentions("&#64;a &#x40;b &commat;c &amp;") == (
            "\\&#64;a \\&#x40;b \\&commat;c &amp;"
        )

    def test_text_already_in_a_code_span_is_left_alone(self) -> None:
        assert defuse_mentions("`@a` and ``x`@b`` and @c") == "`@a` and ``x`@b`` and `@c`"

    def test_an_escaped_at_sign_loses_its_escape_in_the_span(self) -> None:
        # Markdown "\@a" renders as "@a"; in a code span the backslash would show
        assert defuse_mentions("\\@a") == "`@a`"
        assert defuse_mentions("\\\\@a") == "\\\\`@a`"

    def test_a_backtick_next_to_the_token_cannot_join_its_delimiter(
        self, rendered_prose: Any
    ) -> None:
        for text in ("a`@d", "@d`", "``@d``x`", "`@d"):
            defused = defuse_mentions(text)
            assert _LIVE_MENTION.findall(rendered_prose(defused)) == [], defused

    def test_a_backtick_next_to_the_token_is_escaped(self) -> None:
        """The exact text, for when no CommonMark renderer is installed."""
        assert defuse_mentions("a`@d") == "a\\``@d`"
        assert defuse_mentions("@d`") == "`@d`\\`"
        assert _live(defuse_mentions("a`@d")) == [] and _live(defuse_mentions("@d`")) == []

    def test_a_token_with_backticks_cannot_close_its_span(self, rendered_prose: Any) -> None:
        """The span is ``md_code_span``'s: its delimiter is longer than any run inside."""
        for text in ("@a`b", "@a``b`", "x @o`c`t`o"):
            markdown = escape_md(text)
            assert _LIVE_MENTION.findall(rendered_prose(markdown)) == [], markdown

    def test_no_invisible_character_is_added(self) -> None:
        for name in HOSTILE:
            for text in (escape_md(name), escape_md_block(name), defuse_mentions(name)):
                assert not any(char in text for char in INVISIBLE), text


def test_no_recorded_report_holds_an_invisible_character() -> None:
    """Every recorded report, of every format; their inputs hold none."""
    goldens = sorted((Path(__file__).resolve().parents[1] / "fixtures" / "golden").iterdir())
    assert goldens
    for golden in goldens:
        text = golden.read_text(encoding="utf-8")
        assert not any(char in text for char in INVISIBLE), golden.name


def test_no_format_adds_an_invisible_character() -> None:
    import json

    from threatcode.formatters.attack_navigator import format_attack_navigator
    from threatcode.formatters.bitbucket import format_bitbucket
    from threatcode.formatters.diagram import format_diagram
    from threatcode.formatters.json_out import format_json
    from threatcode.formatters.sarif import format_sarif

    report = agent_reports.hostile_report(" ".join(HOSTILE))
    outputs = [
        format_markdown(report),
        format_json(report),
        format_sarif(report),
        format_bitbucket(report),
        format_attack_navigator(report),
        format_diagram(report, agent_reports.agent_graph()),
    ]
    for output in outputs:
        assert not any(char in output for char in INVISIBLE)
        # Nor as a JSON escape
        assert not any(json.dumps(char)[1:-1] in output for char in INVISIBLE)

"""No text from the input renders as a mention when a Markdown report is posted.

GitHub and Bitbucket notify the account behind ``@name`` in a comment. A report is
posted to pull requests, and a resource name, a Sid, a policy detail or a model's
finding can say anything, so text from the input never renders as a mention.

1.0.0 decides how (``threatcode.formatters._utils.md_inline``): a zero-width joiner after
an at sign that a name follows, and every ``&`` escaped, so a character reference of an
at sign shows as the text it is; a value quoted exactly is a code span, where neither
service looks for a mention. The port widened 1.0.0's at sign to Bitbucket's
``@{<account id>}``. The branch's own escaping, which put a mention in a code span and
added no invisible character, is replaced by 1.0.0's, so its tests of that escaping are
not ported.

The text of ThreatCode's own rules is defused as well: a rule names
``@wonderwhy-er/desktop-commander``, which would notify that account in every report.
"""

from __future__ import annotations

import html
import re
from dataclasses import replace
from typing import Any

import pytest

from tests.test_formatters import agent_reports
from threatcode.formatters._utils import ZERO_WIDTH_JOINER, md_inline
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
        if threat.agent_path is not None:
            hops = tuple(
                replace(hop, open_access=replace(hop.open_access, text=f"called by {name}"))
                if hop.open_access is not None
                else hop
                for hop in threat.agent_path.hops
            )
            threat.agent_path = replace(threat.agent_path, hops=hops)
    assert _live(format_markdown(report)) == []


@pytest.mark.parametrize("source", [ThreatSource.LLM, ThreatSource.AGENT_PATH])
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
    assert f"@{ZERO_WIDTH_JOINER}wonderwhy-er/desktop-commander" in text
    assert f"no @{ZERO_WIDTH_JOINER}version" in text and "package@1.2.3" in text


class TestTokens:
    @pytest.mark.parametrize(
        "text",
        [
            "hi @octocat",
            "@octocat.",
            "@github/security",
            "@manthony@atlassian.com",
            "Hi @{557058:abc-1}",
            "(@octocat)",
            "\\@octocat",
            "_a_@octocat",
        ],
    )
    def test_a_mention_is_defused(self, text: str) -> None:
        assert _live(md_inline(text)) == []
        assert f"@{ZERO_WIDTH_JOINER}" in md_inline(text)

    @pytest.mark.parametrize(
        "text",
        [
            "mail a@example.com",
            "npx -y package@1.2.3",
            "image@sha256:abc",
            "arn:aws:iam::123456789012:role/x@y",
            "a @ b",
            "@ alone",
        ],
    )
    def test_an_at_sign_that_is_not_a_mention_is_left_alone(self, text: str) -> None:
        assert ZERO_WIDTH_JOINER not in md_inline(text)

    def test_references_are_shown_as_text(self) -> None:
        assert _live(md_inline("&#64;a &#x40;b &commat;c")) == []

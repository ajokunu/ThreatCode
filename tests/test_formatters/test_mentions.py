"""No text from the input renders as a mention when a Markdown report is posted.

GitHub and Bitbucket notify the account behind ``@name`` in a comment. A report is
posted to pull requests, and a resource name, a Sid, a policy detail or a model's
finding can say anything, so text from the input never renders as a mention: the at
sign is followed by a word joiner (U+2060), and a character reference that renders as
an at sign is escaped (``threatcode.formatters._utils.defuse_mentions``). Inside a code
span nothing renders as a mention, so addresses shown as code keep their at signs.

The text of ThreatCode's own rules is defused as well: a rule names
``@wonderwhy-er/desktop-commander``, which would notify that account in every report.
"""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from tests.test_formatters import agent_reports
from threatcode.formatters._utils import defuse_mentions, escape_md, escape_md_block
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat, ThreatSource

# The names a hostile input would use: a user, a team, a name after a backslash, and
# the character references of an at sign
HOSTILE = (
    "@octocat",
    "@github/security",
    "\\@octocat",
    "&#64;octocat",
    "&#064;octocat",
    "&#x40;octocat",
    "&#X40;octocat",
    "&commat;octocat",
    "ping @octocat please",
)

_CODE_SPAN = re.compile(r"(`+).+?\1")
# An at sign a name follows, where the renderer would see it: not escaped, not in code
_LIVE_MENTION = re.compile(r"(?<![\w`])@[0-9A-Za-z]")
_LIVE_REFERENCE = re.compile(r"(?<!\\)&(#0*64;|#[xX]0*40;|commat;)")


def _live(markdown: str) -> list[str]:
    """The mentions a renderer would find in ``markdown``, outside code spans."""
    prose = _CODE_SPAN.sub("", markdown)
    return _LIVE_MENTION.findall(prose) + _LIVE_REFERENCE.findall(prose)


@pytest.mark.parametrize("name", HOSTILE)
def test_no_value_of_the_input_renders_as_a_mention(name: str) -> None:
    text = format_markdown(agent_reports.hostile_report(f" {name} "))
    assert _live(text) == []
    # The value is still there, readable
    assert name.rsplit(";", 1)[-1].lstrip("@\\").split()[0] in _CODE_SPAN.sub("", text)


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
    assert "no @\u2060version" in text and "package@\u20601.2.3" in text


class TestHelpers:
    def test_a_word_joiner_follows_the_at_sign(self) -> None:
        assert escape_md("hi @octocat") == "hi @⁠octocat"
        assert escape_md_block("hi\n@octocat") == "hi\n@⁠octocat"

    def test_references_are_escaped(self) -> None:
        assert defuse_mentions("&#64;a &#x40;b &commat;c &amp;") == (
            "\\&#64;a \\&#x40;b \\&commat;c &amp;"
        )

    def test_an_at_sign_no_name_follows_is_left_alone(self) -> None:
        assert escape_md("a @ b") == "a @ b"

    def test_the_joiner_sits_between_the_at_sign_and_the_name(self) -> None:
        """Exact characters: U+0040, U+2060, then the name; nothing after the name."""
        assert [hex(ord(ch)) for ch in escape_md("@ab")] == ["0x40", "0x2060", "0x61", "0x62"]
        assert escape_md("x @ab y").encode("utf-8") == b"x @\xe2\x81\xa0ab y"

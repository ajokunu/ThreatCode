"""Shared utilities for formatters.

Text from a scanned file (a resource name, a description from a rule or a model) is
untrusted, and Markdown gives it three kinds of place to go. Each has its own function,
because what is safe depends on the place:

- ``escape_md`` for text inside a line that the report writes: a heading, a table
  cell, a list item, a quote;
- ``escape_md_block`` for text that is a block of its own, where each of its lines
  starts a line of the report;
- ``md_code_span`` for text shown as inline code, where a backslash escapes nothing.

GitHub and Bitbucket also turn ``@name`` into a mention, which notifies the account of
that name when a report is posted to a pull request. A backslash escape or a character
reference changes how ``@`` is written in the Markdown and not, once rendered, the text
a mention is looked for in, so these functions do not rely on escaping it: they put an
invisible word joiner (U+2060) between every ``@`` and the name that follows it
(``@octocat`` becomes ``@``, U+2060, ``octocat``), so that no name follows the ``@``,
and escape the references that render as ``@``. This holds for every text, the text of
ThreatCode's own rules included; inside a code span nothing is a mention.
"""

from __future__ import annotations

import re

# The characters that open HTML, links and code spans, the pipe that separates table
# cells, and the backslash itself: a backslash followed by a pipe in the input must not
# come out as an escaped backslash followed by a live pipe.
_MD_SPECIAL = re.compile(r"([\\<>\[\]()`|])")

# Every character that str.splitlines() treats as a line boundary: LF, CR, the Unicode
# line and paragraph separators (U+2028, U+2029), NEL (U+0085), vertical tab, form feed
# and the file, group and record separators. CRLF counts as one break.
_LINE_BREAK = re.compile("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85  ]")

# What can start a block when it starts a line, in CommonMark and GitHub Flavored
# Markdown, and is not already escaped by _MD_SPECIAL:
#   #        an ATX heading
#   - + *    a bullet list item; three or more - or * are a thematic break
#   _        a thematic break
#   = -      the underline that turns the paragraph above into a setext heading
#   ~        a fenced code block, which would swallow the rest of the report
# A backslash in front makes each an ordinary character.
_BLOCK_START = re.compile(r"[#+\-*=~_]")

# A number followed by a period starts an ordered list item. The other form, a number
# followed by a parenthesis, never survives _MD_SPECIAL.
_ORDERED_ITEM_START = re.compile(r"([0-9]+)\.")

_BACKTICK_RUN = re.compile(r"`+")

# An at sign that a user or team name can follow, which renders as a mention
_MENTION = re.compile(r"@(?=[0-9A-Za-z])")
# Invisible, and not a letter or digit, so no name follows the at sign any more
_WORD_JOINER = "\u2060"
# The character references that render as an at sign (decimal, hexadecimal, named)
_AT_REFERENCE = re.compile(r"&(?=#0*64;|#[xX]0*40;|commat;)")


def defuse_mentions(text: str) -> str:
    """Make sure no at sign in ``text`` renders as a mention.

    A word joiner follows every at sign that a name could follow, and the ampersand of a
    character reference that renders as an at sign is backslash-escaped, so the
    reference renders as the text it is.
    """
    return _MENTION.sub("@" + _WORD_JOINER, _AT_REFERENCE.sub(r"\\&", text))


def escape_md(text: str) -> str:
    """Make ``text`` safe to place inside a line of Markdown, including a table cell.

    The characters that open HTML, links and code spans are backslash-escaped, and so
    are the pipe, so a value cannot add a table cell, and the backslash. Each line break
    becomes one space, so a value cannot end the line it is on and start a table row, a
    heading or a block of its own.

    The result is safe after other text on the same line. On a line of its own it could
    still start a block; use ``escape_md_block`` there.

    An ``@`` cannot start a mention (``defuse_mentions``).
    """
    return defuse_mentions(_MD_SPECIAL.sub(r"\\\1", _LINE_BREAK.sub(" ", text)))


def escape_md_block(text: str) -> str:
    """Make ``text`` safe to place as a block of its own: one or more paragraphs.

    The line breaks of the text are kept, since a paragraph may span lines; every kind
    of line break becomes a plain newline, and a run of empty lines becomes one, which
    separates two paragraphs. Each line is escaped like ``escape_md`` escapes text, and
    then cannot start a block either: leading whitespace is dropped, because four
    spaces or a tab start a code block, and a first character that would start a
    heading, a list, a thematic break, a setext underline or a code fence is
    backslash-escaped.

    The result has no empty line at its start or end; it is empty when ``text`` holds
    only whitespace. Mentions are handled as ``escape_md`` handles them.
    """
    lines: list[str] = []
    for raw_line in _LINE_BREAK.split(text):
        line = _escape_line_start(_MD_SPECIAL.sub(r"\\\1", raw_line.strip()))
        if line or (lines and lines[-1]):
            lines.append(line)
    if lines and not lines[-1]:
        lines.pop()
    return defuse_mentions("\n".join(lines))


def _escape_line_start(line: str) -> str:
    """Escape what would start a block at the start of an escaped, stripped line."""
    if _BLOCK_START.match(line):
        return "\\" + line
    numbered = _ORDERED_ITEM_START.match(line)
    if numbered:
        return f"{numbered.group(1)}\\.{line[numbered.end() :]}"
    return line


def md_code_span(text: str, *, in_table: bool = False) -> str:
    """Show ``text`` as inline code, exactly as it is.

    Inside a code span every character stands for itself, the backslash included, so
    nothing is escaped. What keeps the text inside the span is the delimiter: one
    backtick more than the longest run of backticks in the text, which the text
    therefore cannot close. Each line break becomes one space, because an empty line
    would end the paragraph and leave the span unclosed.

    Args:
        text: The text to show.
        in_table: The span goes into a table cell. GitHub Flavored Markdown splits a
            row at every pipe, even inside a code span, unless a backslash precedes it,
            and drops that backslash when it renders the cell.

    Returns:
        The code span, or an empty string when ``text`` is empty: a code span cannot be
        empty, and a bare pair of backticks could pair up with others on the page.
    """
    flat = _LINE_BREAK.sub(" ", text)
    if not flat:
        return ""
    if in_table:
        flat = flat.replace("|", "\\|")
    longest_run = max((len(run) for run in _BACKTICK_RUN.findall(flat)), default=0)
    delimiter = "`" * (longest_run + 1)
    # A space on each side is stripped by the renderer. It keeps a backtick at either
    # end of the text apart from the delimiter, and keeps the text's own spaces when it
    # has one at both ends, of which the renderer would otherwise strip one each. Text
    # that is nothing but spaces is left alone by the renderer.
    edges = flat[0] + flat[-1]
    padding = " " if "`" in edges or (edges == "  " and flat.strip(" ")) else ""
    return f"{delimiter}{padding}{flat}{padding}{delimiter}"

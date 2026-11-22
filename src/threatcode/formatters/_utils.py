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
a mention is looked for in, so these functions do not rely on escaping it. Inside a
code span nothing is a mention, on either service, so ``escape_md`` and
``escape_md_block`` put every token that has the shape of a mention in a code span of
its own (``defuse_mentions``): it stays visible, and copies as the text it is, with no
character added. This holds for every text, the text of ThreatCode's own rules
included.

What has the shape of a mention, from the documentation of both services:

- GitHub: "typing @ plus their username or team name", and for a team
  "@organization/team-name"
  (https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax#mentioning-people-and-teams).
  A username holds "only alphanumeric characters and dashes", and on GitHub.com an
  enterprise adds "an underscore and your enterprise's shortcode"
  (https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication).
- Bitbucket Cloud: "@accountname or @emailaddress", with the examples ``@tutorials``
  and ``@manthony@atlassian.com``
  (https://support.atlassian.com/bitbucket-cloud/docs/markup-comments/), and
  ``@{<AID>}`` with an Atlassian account id
  (https://support.atlassian.com/bitbucket-cloud/kb/how-to-mention-users-in-pull-request-comments-through-the-bitbucket-cloud-rest-api/).

So a token is an ``@`` that no letter or digit precedes, followed by a
letter or a digit and then letters, digits, ``_``, ``-`` and inner dots, optionally a
``/`` and a team name, optionally a second ``@`` and a domain; or an ``@`` followed by
``{`` and an account id. The set is wider than any one service needs, because a token
put in a code span that would not have been a mention costs nothing, and one left out
notifies someone. An ``@`` that a letter or a digit precedes (an e-mail address,
``package@1.2.3``, a URL with credentials) is not a mention on either service and is
left as it is. An underscore in front does not count: Markdown can read it as the end
of an emphasis (``_a_@octocat`` renders as an emphasized ``a`` followed by
``@octocat``), and the at sign then starts a text of its own. The character
references that render as ``@`` are escaped.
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

# A token that has the shape of a mention; see the module docstring. The parts of a
# name: letters, digits, underscores and hyphens, with dots only between them, so the
# period that ends a sentence stays out of the token.
_NAME = r"[0-9A-Za-z](?:[0-9A-Za-z_\-]|\.(?=[0-9A-Za-z_\-]))*"
# The backslashes in front of the at sign are part of the match: an odd number escapes
# the at sign, which then renders as an at sign, and the last of them has to go when the
# token moves into a code span, where a backslash is an ordinary character.
_MENTION = re.compile(
    rf"(?<![0-9A-Za-z\\])(?P<slashes>\\*)"
    rf"(?P<token>@(?:{_NAME}(?:/{_NAME})?(?:@{_NAME})?|\{{[0-9A-Za-z:_\-]*\}}?))"
)
# A backtick that no backslash escapes
_RAW_BACKTICK = re.compile(r"(?<!\\)((?:\\\\)*)`")
# The character references that render as an at sign (decimal, hexadecimal, named)
_AT_REFERENCE = re.compile(r"&(?=#0*64;|#[xX]0*40;|commat;)")


def defuse_mentions(text: str) -> str:
    """Make sure no at sign in ``text`` renders as a mention.

    ``text`` is Markdown: every token that has the shape of a mention and is not in a
    code span already is put in a code span of its own, and the ampersand of a
    character reference that renders as an at sign is backslash-escaped, so the
    reference renders as the text it is. A code span of the text is left as it is.
    """
    parts: list[str] = []
    for chunk, in_code in _code_span_chunks(text):
        if in_code:
            parts.append(chunk)
            continue
        defused = _AT_REFERENCE.sub(r"\\&", chunk)
        if _MENTION.search(defused) is None:
            parts.append(defused)
            continue
        # A backtick outside a code span is one that nothing closes, and renders as
        # itself; escaped, it renders the same, and cannot join the delimiter of a span
        # put next to it
        defused = _RAW_BACKTICK.sub(r"\1\\`", defused)
        parts.append(_MENTION.sub(_mention_span, defused))
    return "".join(parts)


def _mention_span(found: re.Match[str]) -> str:
    slashes = found.group("slashes")
    if len(slashes) % 2:
        # The last backslash escaped the at sign
        slashes = slashes[:-1]
    return slashes + md_code_span(found.group("token"))


def _code_span_chunks(text: str) -> list[tuple[str, bool]]:
    """Split Markdown text into its code spans and the text between them.

    As CommonMark reads them: a run of backticks that no backslash escapes opens a code
    span, which the next run of exactly as many backticks closes; inside the span a
    backslash is an ordinary character. A run that nothing closes is text.
    """
    chunks: list[tuple[str, bool]] = []
    start = position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if char == "\\":
            position += 2
            continue
        if char != "`":
            position += 1
            continue
        opener_end = position
        while opener_end < length and text[opener_end] == "`":
            opener_end += 1
        width = opener_end - position
        closer = opener_end
        closed = -1
        while closer < length:
            if text[closer] != "`":
                closer += 1
                continue
            run_end = closer
            while run_end < length and text[run_end] == "`":
                run_end += 1
            if run_end - closer == width:
                closed = run_end
                break
            closer = run_end
        if closed < 0:
            position = opener_end
            continue
        if start < position:
            chunks.append((text[start:position], False))
        chunks.append((text[position:closed], True))
        start = position = closed
    if start < length:
        chunks.append((text[start:], False))
    return chunks


def escape_md(text: str) -> str:
    """Make ``text`` safe to place inside a line of Markdown, including a table cell.

    The characters that open HTML, links and code spans are backslash-escaped, and so
    are the pipe, so a value cannot add a table cell, and the backslash. Each line break
    becomes one space, so a value cannot end the line it is on and start a table row, a
    heading or a block of its own.

    The result is safe after other text on the same line. On a line of its own it could
    still start a block; use ``escape_md_block`` there.

    A token that has the shape of a mention is put in a code span
    (``defuse_mentions``).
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

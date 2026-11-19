"""Shared utilities for formatters."""

from __future__ import annotations

import re

# The characters that open HTML, links and code spans, the pipe that separates table
# cells, and the backslash itself: a backslash followed by a pipe in the input must not
# come out as an escaped backslash followed by a live pipe.
_MD_SPECIAL = re.compile(r"([\\<>\[\]()`|])")

# Every character that str.splitlines() treats as a line boundary: LF, CR, the Unicode
# line and paragraph separators (U+2028, U+2029), NEL (U+0085), vertical tab, form feed
# and the file, group and record separators. CRLF counts as one break.
_LINE_BREAK = re.compile("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def escape_md(text: str) -> str:
    """Make ``text`` safe to place inside a line of Markdown, including a table cell.

    The characters that open HTML, links and code spans are backslash-escaped, and so
    are the pipe, so a value cannot add a table cell, and the backslash. Each line break
    becomes one space, so a value cannot end the line it is on and start a table row, a
    heading or a block of its own.
    """
    return _MD_SPECIAL.sub(r"\\\1", _LINE_BREAK.sub(" ", text))

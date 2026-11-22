"""The text of a report as it leaves the program: always valid Unicode.

A report quotes its input: names, addresses, policy statements, rule descriptions,
messages a model wrote. Python text can hold a lone surrogate (a code point between
U+D800 and U+DFFF that is not half of a pair), which no UTF-8 file can hold, so the
write of such a report fails part way and leaves no report. The loaders refuse a lone
surrogate where they read the input (``threatcode.parsers.loading``), and this module is
the guarantee for everything else that can reach a report: a decode the loaders do not
see, a vulnerability database, a model's answer, a future formatter.

``report_text`` is applied to every report at the one place where it is written or
printed (``threatcode.cli``). It replaces each lone surrogate with U+FFFD, the
replacement character, and leaves everything else as it is, so a report that holds
none comes out byte for byte as the formatter wrote it. A JSON report (JSON, SARIF,
Bitbucket, the ATT&CK matrix, a directory scan) can also hold a lone surrogate written
as an escape, ``\\ud800``, which Python's JSON encoder writes for one by default and
which strict JSON readers refuse; those escapes are replaced with ``\\ufffd``.

Only lone surrogates are replaced. A valid pair, raw or as two escapes, is one
character outside the Basic Multilingual Plane and stays. Control characters are not
touched here: the JSON encoder escapes them, and each text format handles them where it
writes the text (``threatcode.formatters._utils``, ``threatcode.formatters.diagram``).
"""

from __future__ import annotations

import re
from typing import Final

REPLACEMENT: Final = "\ufffd"

# A high surrogate followed by a low one is a pair; any other surrogate is lone. The
# pair is tried first, so a pair is never split.
_RAW_SURROGATE: Final = re.compile("[\ud800-\udbff][\udc00-\udfff]|[\ud800-\udfff]")

# Every backslash in JSON text starts an escape, inside a string, and nothing else: the
# backslash is not allowed anywhere else. Matching escapes from the left therefore
# consumes ``\\`` as one escape, and a ``u`` that follows it is plain text. The
# alternatives, in order: a pair of surrogate escapes, a lone surrogate escape, any
# other escape (kept as it is).
_JSON_ESCAPE: Final = re.compile(
    r"\\u(?:d[89ab][0-9a-f]{2}\\ud[c-f][0-9a-f]{2})"
    r"|(?P<lone>\\ud[89a-f][0-9a-f]{2})"
    r"|\\(?:u[0-9a-f]{4}|[^u])",
    re.IGNORECASE,
)


def report_text(text: str, *, json_text: bool) -> str:
    """Return ``text`` with every lone surrogate replaced by U+FFFD.

    Args:
        text: The report as a formatter wrote it.
        json_text: The report is JSON, so a lone surrogate can also be written as a
            ``\\u`` escape; such escapes become ``\\ufffd``.
    """
    if not text.isascii():
        text = _RAW_SURROGATE.sub(_keep_pair, text)
    if json_text and "\\u" in text:
        text = _JSON_ESCAPE.sub(_replace_lone_escape, text)
    return text


def _keep_pair(match: re.Match[str]) -> str:
    found = match.group()
    if len(found) == 2:
        # A pair is one character; Python joins the halves when it encodes the text
        return found.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    return REPLACEMENT


def _replace_lone_escape(match: re.Match[str]) -> str:
    return "\\ufffd" if match.group("lone") is not None else match.group()

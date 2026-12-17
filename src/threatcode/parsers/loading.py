"""Plain trees: JSON text inside the input, and the walk that copies loaded data.

Files are loaded by ``threatcode.parsers`` (JSON) and ``threatcode.parsers._yaml``
(YAML). Two things that read the input later need more than that load gives them:

- JSON that the input holds as a string (a policy document, the ``jsonencode`` result a
  Terraform plan records) is decoded only after the file was loaded. ``load_json_text``
  decodes it and checks it as a file is checked: no lone surrogate, bounded nesting, and
  a node budget for its length.
- Code that walks a loaded value without limits of its own needs a copy with no object
  shared between two places. ``to_plain_tree`` makes it: ``dict`` with ``str`` keys,
  ``list``, ``str``, ``int``, ``float``, ``bool`` and ``None``.

A YAML alias makes every use of an anchor the one object the anchor built, so a few
hundred bytes of YAML can describe billions of values ("billion laughs"), or a value that
contains itself. Loading such a document is cheap and the cost lands on the first code
that walks the result. ``to_plain_tree`` is such a walk, and it runs under the node
budget, a depth cap and cycle detection, so it is cut off after work proportional to the
size of the input.
"""

from __future__ import annotations

import base64
import datetime
import itertools
import json
from collections.abc import Callable, Iterable, Iterator
from typing import Any, Final

from threatcode.exceptions import ParseError

# -- Limits ------------------------------------------------------------------------------

# The node budget: the most values (containers and scalars, counted every time the walk
# reaches one) that an input may hold once its aliases are followed. It is one value per
# character of input, and never less than MIN_NODE_BUDGET. The YAML loader applies the
# same number to merge keys: the most key-value pairs that merges may copy into mappings.
#
# One per character, because no input without aliases can hold that many: every value
# takes at least one character of its own and one to separate it from the next, in JSON
# and in YAML. So the budget never rejects a file for being large, whatever the file size
# limit admits. It only limits how far aliases may multiply what was written. The
# fixtures in this repository hold one value per 12 to 50 characters, so honest reuse
# through aliases has room to expand a document more than tenfold, and an alias bomb,
# which expands by a factor of millions, is cut off after work proportional to its size.
#
# The floor is for small files, where one value per character would be too strict: thirty
# short lines that each reuse a fifty-value block through an alias are legitimate and
# hold more values than characters. 100,000 is far more than honest reuse reaches in a
# file that small, and the walk counts that far in a small fraction of a second, so a
# bomb of a few hundred bytes is rejected almost at once.
MIN_NODE_BUDGET: Final = 100_000


def node_budget(input_length: int) -> int:
    """The most values an input of ``input_length`` characters may hold."""
    return max(MIN_NODE_BUDGET, input_length)


# The deepest nesting of containers an input may have; the top-level value is level 1.
#
# The loaders admit far more than recursive code can follow: json.loads, which
# MAX_JSON_DEPTH bounds below, and PyYAML about 490, while code that walks properties
# recursively has the interpreter's 1,000 frames to do it in.
# 200 is below what every loader admits, so the limit is the same on every Python
# version, and it leaves a recursive walker five frames per level. Real input is far
# shallower: the deepest fixture in this repository has 15 levels, and a Terraform plan
# adds two levels per nested module, so even the 50 nested modules the plan parser
# follows fit.
MAX_INPUT_DEPTH: Final = 200

_BUDGET_REASON: Final = "which is the limit that guards against alias bombs"

# The deepest nesting of arrays and objects a JSON text may have, counted in the text that
# is decoded before json.loads runs. How deep json.loads itself goes is the interpreter's:
# on Python 3.10 and 3.11 it raises RecursionError at the recursion limit less the frames
# in use (about 970 levels in a scan), on 3.12 and 3.13 near 10,000 levels, and from 3.14
# it follows the native stack, past 100,000. The limit is one number for every Python,
# chosen below the weakest interpreter's own, so that the limit, the message and the exit
# code are the same on every version, and 3.10 and 3.11 keep about 170 levels of headroom
# for a call made deeper than a scan makes it. It refuses input that 1.0.0 read: from 801
# to about 970 levels on 3.10 and 3.11, and to many thousands from 3.12 on.
# Real input is far shallower (see MAX_INPUT_DEPTH).
MAX_JSON_DEPTH: Final = 800

# What every reader of a JSON file says when it refuses one, after its own prefix
JSON_TOO_DEEP: Final = f"nesting is too deep (more than {MAX_JSON_DEPTH} levels)"
# ...and when json.loads ran out of stack under the limit (3.10 and 3.11, deep in a call)
JSON_TOO_DEEP_FOR_THE_STACK: Final = "nesting is too deep for Python's recursion limit"

# The text is counted in pieces of this many characters, so that the memory the count takes
# does not grow with the text
_CHUNK: Final = 16 * 1024
# Every byte but a quote and the four brackets is deleted; an opening bracket becomes 1 and
# a closing one -1 (255 read as a signed byte)
_STEPS: Final = bytes.maketrans(b"[{]}", b"\x01\x01\xff\xff")
_NOT_COUNTED: Final = bytes(set(range(256)) - set(b'"[{]}'))


class JSONTooDeepError(ValueError):
    """A JSON text nests deeper than ``MAX_JSON_DEPTH``, or deeper than the stack lets
    ``json.loads`` follow; the message says which, without the reader's prefix."""


def json_too_deep(text: str) -> bool:
    """Whether arrays and objects in the JSON text nest deeper than ``MAX_JSON_DEPTH``.

    It reads the text, not a decoded value, so it never recurses. A bracket inside a string
    does not count: without its escaped backslashes and quotes, a JSON text has its strings
    between the odd and the even quotes. The text is read in pieces of ``_CHUNK``
    characters, with the state that crosses a piece carried over (inside a string or not,
    and a backslash that escapes the first character of the next piece). So the memory it
    takes does not grow with the text: it is what the parts of one piece take, under 1 MiB
    (tests/test_parsers/test_json_depth.py). It stops at the first piece that passes the
    limit. Every step within a piece runs in C: on text that is mostly short strings
    holding brackets it takes two to three times as long as ``json.loads``, on other text
    about as long or less. Text that is not JSON is counted
    the same way, so a reader counts the text it decodes (``loads_within_depth``).
    """
    if text.count("[") + text.count("{") <= MAX_JSON_DEPTH:
        return False
    depth = 0
    in_string = False
    carried = b""
    for start in range(0, len(text), _CHUNK):
        piece = carried + text[start : start + _CHUNK].encode("utf-8", "surrogatepass")
        # A run of backslashes at the end escapes in pairs; an odd one left over escapes the
        # first character of the next piece, so it goes there
        carried = b"\\" if (len(piece) - len(piece.rstrip(b"\\"))) % 2 else b""
        if carried:
            piece = piece[:-1]
        steps = piece.replace(b"\\\\", b"").replace(b'\\"', b"").translate(_STEPS, _NOT_COUNTED)
        if in_string or b'"' in steps:
            parts = steps.split(b'"')
            # The parts outside a string are every other one, from the first one outside
            steps = b"".join(parts[1 if in_string else 0 :: 2])
            in_string ^= len(parts) % 2 == 0
        if steps:
            deepest = max(itertools.accumulate(memoryview(steps).cast("b"), initial=depth))
            if deepest > MAX_JSON_DEPTH:
                return True
            depth += steps.count(1) - steps.count(255)
    return False


def loads_within_depth(text: str, **kwargs: Any) -> Any:
    """``json.loads(text, **kwargs)`` of a text whose nesting was counted first.

    Raises:
        JSONTooDeepError: The text nests deeper than ``MAX_JSON_DEPTH``, or ``json.loads``
            ran out of stack under it.
        json.JSONDecodeError: The text is not JSON.
    """
    if json_too_deep(text):
        raise JSONTooDeepError(JSON_TOO_DEEP)
    try:
        return json.loads(text, **kwargs)
    except RecursionError as e:
        raise JSONTooDeepError(JSON_TOO_DEEP_FOR_THE_STACK) from e


def loads_json_or_jsonc(text: str, strip: Callable[[str], str]) -> Any:
    """Decode a text as JSON, or else as JSONC: without the comments and trailing commas
    that ``strip`` removes (``mcp_config.strip_jsonc``), as VS Code's ``mcp.json`` may hold.

    Each text is counted as it is decoded, so a comment can neither cause a refusal nor
    hide depth: brackets in a comment are not in the text without comments, and a quote in
    a comment, which pairs with a quote of the JSON in the text as written, is not either.

    Raises:
        JSONTooDeepError: The text that was decoded nests too deep.
        json.JSONDecodeError: Neither text is JSON. The error is that of the text as
            written, unless that text counts too deep to decode: then it is the error of
            the text without comments, whose lines are the same.
    """
    written: json.JSONDecodeError | None = None
    try:
        return loads_within_depth(text)
    except json.JSONDecodeError as e:
        written = e
    except JSONTooDeepError:
        # Its comments may hold the brackets: the text without them is what counts
        pass
    try:
        return loads_within_depth(strip(text))
    except json.JSONDecodeError as e:
        raise (written or e) from None


# -- JSON text inside the input ------------------------------------------------------------


def load_json_text(
    text: str,
    *,
    object_pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
) -> Any:
    """Decode JSON text that the input holds as a string, as a plain tree.

    A policy document given as a string, the ``jsonencode`` result a Terraform plan
    records, and an MCP client config are JSON inside the input, read only after the
    file itself was loaded. Their escapes are decoded here, so this is where a ``\\u``
    escape can first become a lone surrogate. The result goes through ``to_plain_tree``
    under the node budget for the length of ``text``.

    Args:
        text: The JSON text.
        object_pairs_hook: Passed to ``json.loads``; an exception it raises propagates
            unchanged.

    Raises:
        ParseError: The text is not valid JSON, holds an integer too long for Python to
            convert, is nested too deeply, holds more values than its node budget
            allows, or holds a lone surrogate.
    """
    try:
        data = loads_within_depth(text, object_pairs_hook=object_pairs_hook)
    except ValueError as e:
        # json.JSONDecodeError, JSONTooDeepError, or an integer literal too long for Python
        # to convert
        raise ParseError(f"Invalid JSON: {e}") from e
    return to_plain_tree(data, max_nodes=node_budget(len(text)))


# -- Plain tree ----------------------------------------------------------------------------


def to_plain_tree(
    data: object,
    *,
    max_nodes: int,
    max_depth: int = MAX_INPUT_DEPTH,
) -> Any:
    """Copy loaded YAML or JSON data into a plain tree.

    The copy holds only ``dict`` (with ``str`` keys), ``list``, ``str``, ``int``,
    ``float``, ``bool`` and ``None``, and no container appears in it twice, so code that
    walks it needs no limits of its own. What JSON cannot express is written the way a
    JSON twin of the document would hold it:

    - a date or timestamp becomes its ISO 8601 text (PyYAML turns an unquoted
      ``2012-10-17`` into a ``datetime.date``);
    - a mapping key that is not a string becomes the text JSON would use for it;
    - a ``!!binary`` value becomes its base64 text, and a ``!!set`` a sorted list.

    Integers are left as they are.

    A surrogate pair that YAML escapes write as two halves is joined into its one
    character, as the JSON decoder does it. Text that is not Unicode is refused: a lone
    surrogate (``\\ud800``), which a JSON escape or a YAML escape can write and no UTF-8
    file can hold. Python carries it in a
    ``str`` and fails on it the first time the text is encoded, wherever that is, so it
    is refused here, in a key or in a value, before anything reads it. Replacing it
    would make two names that differ only in it one name, and the later would hide the
    earlier.

    The walk is iterative, so its depth is not bounded by the interpreter's recursion
    limit, and it counts every value it reaches, including each further visit to the
    target of an alias. That is what stops an alias bomb: its values are few in memory
    and many only when walked.

    Raises:
        ParseError: The data holds more than ``max_nodes`` values, is nested more than
            ``max_depth`` levels deep, contains itself, holds a value of a type that
            neither loader produces, or holds text with a lone surrogate.
    """
    return _copy_plain((data,), max_nodes=max_nodes, max_depth=max_depth)[0]


def _copy_plain(values: Iterable[object], *, max_nodes: int, max_depth: int) -> list[Any]:
    """Copy each of ``values`` as ``to_plain_tree`` describes, under one node budget.

    Each value is a top-level value: the list that is returned costs the input neither
    a value of its budget nor a level of nesting.
    """
    result: list[Any] = []
    # One frame per container being copied: what is left of the source container, the
    # copy being filled, and the source's id(). The first frame holds the top-level values.
    stack: list[tuple[Iterator[Any], Any, int]] = [(iter(values), result, 0)]
    # id() of every source container between the top-level value and the current one. A
    # container that turns up again while it is still open contains itself. Sharing
    # without a cycle is fine, and each visit gets its own copy.
    open_ids: set[int] = set()
    nodes = 0

    while stack:
        children, copy, source_id = stack[-1]
        is_mapping = copy.__class__ is dict
        for child in children:
            if is_mapping:
                key, value = child
                if key.__class__ is not str:
                    key = plain_key(key)
                key = _require_unicode(key)
            else:
                value = child

            nodes += 1
            if nodes > max_nodes:
                raise ParseError(
                    f"input holds more than {max_nodes:,} values once YAML aliases are "
                    f"followed, {_BUDGET_REASON}"
                )

            kind = value.__class__
            descend = False
            plain: Any
            if kind is str:
                plain = _require_unicode(value)
            elif kind is int or kind is bool or kind is float or value is None:
                plain = value
            else:
                opened = _open_container(value)
                if opened is None:
                    plain = _plain_scalar(value)
                else:
                    if len(stack) > max_depth:
                        raise ParseError(f"input is nested more than {max_depth} levels deep")
                    value_id = id(value)
                    if value_id in open_ids:
                        raise ParseError(
                            "input contains itself: a YAML alias refers to a value it is part of"
                        )
                    open_ids.add(value_id)
                    grandchildren, plain = opened
                    stack.append((grandchildren, plain, value_id))
                    descend = True

            if is_mapping:
                copy[key] = plain
            else:
                copy.append(plain)
            if descend:
                # Copy the content of the container just opened before the rest of this one
                break
        else:
            stack.pop()
            open_ids.discard(source_id)

    return result


def _require_unicode(text: str) -> str:
    """Return ``text`` with its surrogate pairs joined; refuse a lone surrogate.

    A surrogate pair is two code points that UTF-16 uses to write one character outside
    the Basic Multilingual Plane, and both JSON and YAML can write it as two ``\\u``
    escapes (``\\ud835\\udc00`` is U+1D400). Python's JSON decoder joins such a pair
    into the one character; PyYAML keeps the two halves. YAML 1.2 is a superset of JSON
    and a CloudFormation template written as JSON may be read through the YAML loader,
    so the pair is joined here and the same text gives the same tree on both paths.

    A high surrogate that no low one follows, a low one that no high one precedes, and
    a pair in the wrong order are lone surrogates; see ``to_plain_tree``.
    """
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        pass
    try:
        # UTF-16 writes a pair as the two halves, so decoding them back joins every
        # valid pair and fails on any surrogate that is not half of one
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeDecodeError as e:
        position = _first_lone_surrogate(text)
        raise ParseError(
            f"input holds text that is not valid Unicode: a lone surrogate "
            f"(U+{ord(text[position]):04X}) in {text[:position][-40:]!r}..."
        ) from e


def refuse_lone_surrogates(data: object) -> None:
    """Refuse decoded JSON that holds a lone surrogate, in a key or in a value.

    ``json.loads`` joins a surrogate pair written as two escapes, so any surrogate left
    in its result is a lone one. It is walked without recursion; JSON shares nothing and
    holds no cycle, so the walk is linear in the size of the value.

    Raises:
        ParseError: Some text in ``data`` holds a lone surrogate.
    """
    stack: list[object] = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            _require_unicode(item)
        elif isinstance(item, dict):
            for key, value in item.items():
                _require_unicode(key)
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(item)


def _first_lone_surrogate(text: str) -> int:
    """The index of the first surrogate in ``text`` that is not half of a valid pair."""
    position = 0
    length = len(text)
    while position < length:
        code = ord(text[position])
        if (
            0xD800 <= code <= 0xDBFF
            and position + 1 < length
            and 0xDC00 <= ord(text[position + 1]) <= 0xDFFF
        ):
            position += 2
            continue
        if 0xD800 <= code <= 0xDFFF:
            return position
        position += 1
    raise AssertionError("text has no lone surrogate")


def _open_container(value: object) -> tuple[Iterator[Any], dict[str, Any] | list[Any]] | None:
    """Return an iterator over a container's content and an empty copy to fill.

    Returns None for a value that is not a container.
    """
    if isinstance(value, dict):
        return iter(value.items()), {}
    if isinstance(value, (list, tuple)):
        # PyYAML builds tuples for the pairs of !!omap and !!pairs
        return iter(value), []
    if isinstance(value, (set, frozenset)):
        # A !!set has no order; sort it so that two runs give the same list
        return iter(sorted(value, key=set_order)), []
    return None


def set_order(member: object) -> tuple[str, str]:
    """The sort key of a set member: its type, then its text, so mixed types sort too."""
    return type(member).__name__, str(member)


def _plain_scalar(value: object) -> str:
    """Return the text for a scalar that JSON cannot express."""
    # datetime is a subclass of date, and both print ISO 8601 text
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    raise ParseError(f"input holds a value of unsupported type {type(value).__name__}")


def plain_key(key: object) -> str:
    """Return the text JSON would use for a mapping key that is not a string.

    Two keys that end up with the same text, such as ``1`` and ``"1"``, leave one entry;
    the later one wins, as it does for a key that YAML input repeats.
    """
    if key is None:
        return "null"
    if key is True:
        return "true"
    if key is False:
        return "false"
    if isinstance(key, (int, float)):
        return repr(key)
    return _plain_scalar(key)

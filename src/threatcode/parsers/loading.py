"""Hardened loading of YAML and JSON input.

``detect_and_parse`` reads every YAML and JSON input through this module, so the parsers
and everything behind them (the graph, the rules, the formatters) only ever see a plain
tree: ``dict`` with ``str`` keys, ``list``, ``str``, ``int``, ``float``, ``bool`` and
``None``, with no object shared between two places.

Two properties of YAML make that necessary:

- CloudFormation templates use short-form intrinsic function tags such as ``!Ref`` and
  ``!GetAtt``, which a plain safe loader rejects. ``CloudFormationLoader`` maps an exact
  allowlist of them to their long form and rejects every other tag.
- PyYAML makes every alias point at the one object its anchor built. A few hundred bytes
  can therefore describe billions of values ("billion laughs"), or a value that contains
  itself. Loading such a file is cheap; the cost lands on the first code that walks the
  result. ``to_plain_tree`` is that first walk, and it runs under a node budget, a depth
  cap and cycle detection.
"""

from __future__ import annotations

import base64
import datetime
from collections.abc import Iterator
from types import MappingProxyType
from typing import Any, Final

import yaml

from threatcode.exceptions import ParseError, UnsupportedFormatError

# -- Limits ------------------------------------------------------------------------------

# The node budget: the most values (containers and scalars, counted every time the walk
# reaches one) that an input may hold once its aliases are followed. It is one value per
# character of input, and never less than MIN_NODE_BUDGET.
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
# The loaders admit far more than recursive code can follow: json.loads returns about
# 1,000 levels on Python 3.10 and about 10,000 from 3.12 on, and PyYAML about 490, while
# code that walks properties recursively has the interpreter's 1,000 frames to do it in.
# 200 is below what every loader admits, so the limit is the same on every Python
# version, and it leaves a recursive walker five frames per level. Real input is far
# shallower: the deepest fixture in this repository has 15 levels, and a Terraform plan
# adds two levels per nested module, so even the 50 nested modules the plan parser
# follows fit.
MAX_INPUT_DEPTH: Final = 200

# -- CloudFormation short-form tags --------------------------------------------------------

_FN_NAMES: Final = (
    "And",
    "Base64",
    "Cidr",
    "Equals",
    "FindInMap",
    "GetAtt",
    "GetAZs",
    "If",
    "ImportValue",
    "Join",
    "Length",
    "Not",
    "Or",
    "Select",
    "Split",
    "Sub",
    "ToJsonString",
    "Transform",
)

# Every tag the loader accepts, mapped to the key of its long form: ``!Ref x`` loads as
# ``{"Ref": "x"}`` and ``!Sub x`` as ``{"Fn::Sub": "x"}``. The list is exact on purpose;
# a tag that is not in it is an error, never a guess.
CFN_TAGS: Final = MappingProxyType(
    {
        "!Ref": "Ref",
        "!Condition": "Condition",
        **{f"!{name}": f"Fn::{name}" for name in _FN_NAMES},
    }
)


class CloudFormationLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` plus the CloudFormation short-form intrinsic function tags.

    The format of an input is detected from its parsed content, so every YAML input is
    read with this loader, not only CloudFormation templates.

    The constructors are registered on this class alone. PyYAML copies the constructor
    table of the parent class the first time a subclass registers one, so
    ``yaml.SafeLoader``, which the rule loader and the config loader use, keeps rejecting
    these tags like any other unknown tag.
    """


def _construct_intrinsic(loader: yaml.SafeLoader, node: yaml.Node) -> dict[str, Any]:
    """Build the long form of a short-form intrinsic: a one-key mapping."""
    key = CFN_TAGS[node.tag]
    value: Any
    if isinstance(node, yaml.ScalarNode):
        # An explicitly tagged scalar is not resolved further, so this is always a str
        value = loader.construct_scalar(node)
        if key == "Fn::GetAtt":
            value = _split_get_att(value)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
    else:
        # PyYAML has no fourth kind of node; refuse one instead of guessing
        raise yaml.constructor.ConstructorError(
            None, None, f"unexpected kind of node for the tag {node.tag!r}", node.start_mark
        )
    return {key: value}


def _split_get_att(value: Any) -> Any:
    """Turn ``Resource.Attribute`` into ``["Resource", "Attribute"]``.

    Only the first dot separates the two: an attribute name may hold dots itself, as in
    ``Database.Endpoint.Address``. A value without a dot is left as it is.
    """
    if isinstance(value, str) and "." in value:
        resource, attribute = value.split(".", 1)
        return [resource, attribute]
    return value


def _reject_unknown_tag(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    accepted = ", ".join(sorted(CFN_TAGS))
    raise yaml.constructor.ConstructorError(
        None,
        None,
        f"unsupported YAML tag {node.tag!r}; the only tags accepted are the CloudFormation "
        f"intrinsic function tags ({accepted})",
        node.start_mark,
    )


for _tag in CFN_TAGS:
    CloudFormationLoader.add_constructor(_tag, _construct_intrinsic)
# The constructor registered under None is the fallback for a tag with no constructor
CloudFormationLoader.add_constructor(None, _reject_unknown_tag)


def load_yaml_documents(content: str) -> list[Any]:
    """Load every document of a YAML stream, without the empty ones.

    The result is what PyYAML built: it can still share objects between aliases, hold
    dates and so on. Pass it through ``to_plain_tree`` before walking it.

    Raises:
        UnsupportedFormatError: The text is not valid YAML or uses a tag that is not an
            allowlisted CloudFormation tag.
        ParseError: The text is nested too deeply to load.
    """
    try:
        # A list, so that every document is loaded inside this try block
        return [
            doc for doc in yaml.load_all(content, Loader=CloudFormationLoader) if doc is not None
        ]
    except RecursionError as e:
        raise ParseError("YAML input is nested too deeply to load") from e
    except (yaml.YAMLError, ValueError) as e:
        # PyYAML lets a ValueError through for a scalar that looks like a timestamp or
        # an integer but is not a valid one, such as 2012-13-45
        raise UnsupportedFormatError(f"Invalid YAML: {e}") from e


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

    The walk is iterative, so its depth is not bounded by the interpreter's recursion
    limit, and it counts every value it reaches, including each further visit to the
    target of an alias. That is what stops an alias bomb: its values are few in memory
    and many only when walked.

    Raises:
        ParseError: The data holds more than ``max_nodes`` values, is nested more than
            ``max_depth`` levels deep, contains itself, or holds a value of a type that
            neither loader produces.
    """
    result: list[Any] = []
    # One frame per container being copied: what is left of the source container, the
    # copy being filled, and the source's id(). The first frame holds the top-level value.
    stack: list[tuple[Iterator[Any], Any, int]] = [(iter((data,)), result, 0)]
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
                    key = _plain_key(key)
            else:
                value = child

            nodes += 1
            if nodes > max_nodes:
                raise ParseError(
                    f"input holds more than {max_nodes:,} values once YAML aliases are "
                    "followed, which is the limit that guards against alias bombs"
                )

            kind = value.__class__
            descend = False
            if kind is str or kind is int or kind is bool or kind is float or value is None:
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

    return result[0]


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
        return iter(sorted(value, key=_set_order)), []
    return None


def _set_order(member: object) -> tuple[str, str]:
    return type(member).__name__, str(member)


def _plain_scalar(value: object) -> str:
    """Return the text for a scalar that JSON cannot express."""
    # datetime is a subclass of date, and both print ISO 8601 text
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    raise ParseError(f"input holds a value of unsupported type {type(value).__name__}")


def _plain_key(key: object) -> str:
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

"""Addresses and reference names of Terraform plan JSON.

Two kinds of text name things in a plan:

- the address of a resource instance in ``planned_values`` and ``resource_changes``,
  such as ``module.agent["billing"].aws_iam_role.this`` or ``aws_instance.web[0]``;
- the names an expression of ``configuration`` refers to, such as
  ``aws_iam_role.agent.arn``, ``module.storage.bucket_arn``, ``var.name`` or ``each.key``.

Both are split into tokens here, names and instance keys, so that a key that holds dots,
brackets or quotes is read as one key.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal, TypeGuard

# The key of a resource or module instance: a for_each key, a count index, or None
Key = str | int | None
# The module instance a resource lives in: (module call name, instance key) from the root
ModulePath = tuple[tuple[str, Key], ...]
# Whether a block is a resource the plan manages or a data source it reads
Mode = Literal["managed", "data"]
# What a reference of an expression names. "other" is everything that refers to no
# resource: path.module, terraform.workspace, self, and names that are malformed.
TraversalKind = Literal[
    "resource", "module", "var", "local", "each_key", "each_value", "count_index", "other"
]


@dataclass(frozen=True)
class PlannedInstance:
    """One resource instance of ``planned_values``."""

    address: str
    module: ModulePath
    mode: Mode
    type: str
    name: str
    key: Key
    values: Mapping[str, Any]
    # False when the plan holds values for the instance that are not an object: they
    # cannot be read, which does not show that nothing is set
    readable: bool = True


@dataclass(frozen=True)
class Index:
    """An instance key in brackets: ``[0]`` or ``["name"]``."""

    key: str | int


Token = str | Index

_ESCAPES: Final = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
_HEX_ESCAPES: Final = {"x": 2, "u": 4, "U": 8}


def tokenize(text: str) -> tuple[Token, ...] | None:
    """Split ``module.a["k"].aws_x.y[0].attr`` into names and indexes; None if malformed."""
    scanned = _scan(text)
    return tuple(token for token, _ in scanned) if scanned is not None else None


def _scan(text: str) -> list[tuple[Token, int]] | None:
    """The tokens of an address or reference name, each with the offset it starts at."""
    tokens: list[tuple[Token, int]] = []
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        start = position
        if char == ".":
            position += 1
        elif char == "[":
            if text.startswith('["', position):
                key, position = _quoted(text, position + 2)
                if key is None or not text.startswith("]", position):
                    return None
                tokens.append((Index(key), start))
                position += 1
            else:
                end = text.find("]", position)
                if end < 0:
                    return None
                raw = text[position + 1 : end]
                tokens.append((Index(int(raw) if raw.isascii() and raw.isdigit() else raw), start))
                position = end + 1
        else:
            end = position
            while end < length and text[end] not in ".[":
                end += 1
            tokens.append((text[position:end], start))
            position = end
    return tokens


def block_address(address: str) -> str:
    """The address of the block an instance belongs to: its address without its own key.

    ``module.agent["billing"].aws_iam_role.this[0]`` gives
    ``module.agent["billing"].aws_iam_role.this``: the keys of the module instances stay,
    because each module instance holds its own block. An address that cannot be read is
    returned as it is.
    """
    scanned = _scan(address)
    if scanned is None or len(scanned) < 3:
        return address
    last, start = scanned[-1]
    name, kind = scanned[-2][0], scanned[-3][0]
    if isinstance(last, Index) and isinstance(name, str) and isinstance(kind, str):
        return address[:start]
    return address


def _quoted(text: str, position: int) -> tuple[str | None, int]:
    """Read a quoted key up to its closing quote; return it and the position after.

    The key is None when it cannot be read, as for a ``\\u`` escape of a surrogate,
    which is not a character.
    """
    chars: list[str] = []
    length = len(text)
    while position < length:
        char = text[position]
        if char == '"':
            return "".join(chars), position + 1
        if char == "\\" and position + 1 < length:
            escape = text[position + 1]
            digits = _HEX_ESCAPES.get(escape)
            if digits is not None:
                code = text[position + 2 : position + 2 + digits]
                try:
                    character = chr(int(code, 16))
                except (ValueError, OverflowError):
                    return None, position
                if "\ud800" <= character <= "\udfff":
                    return None, position
                chars.append(character)
                position += 2 + digits
            else:
                chars.append(_ESCAPES.get(escape, escape))
                position += 2
        else:
            chars.append(char)
            position += 1
    return None, position


def parse_instance_address(address: str) -> tuple[ModulePath, Mode, str, str, Key] | None:
    """Split a planned address into module path, mode, type, name and instance key."""
    tokens = tokenize(address)
    if tokens is None:
        return None
    module: list[tuple[str, Key]] = []
    position = 0
    while position + 1 < len(tokens) and tokens[position] == "module":
        name = tokens[position + 1]
        if not isinstance(name, str):
            return None
        position += 2
        key: Key = None
        if position < len(tokens):
            index = tokens[position]
            if isinstance(index, Index):
                key = index.key
                position += 1
        module.append((name, key))
    rest = tokens[position:]
    mode: Mode = "managed"
    if rest and rest[0] == "data":
        mode = "data"
        rest = rest[1:]
    if len(rest) not in (2, 3):
        return None
    kind, name = rest[0], rest[1]
    if not isinstance(kind, str) or not isinstance(name, str):
        return None
    key = None
    if len(rest) == 3:
        index = rest[2]
        if not isinstance(index, Index):
            return None
        key = index.key
    return tuple(module), mode, kind, name, key


def planned_instance(resource: Mapping[str, Any]) -> PlannedInstance:
    """Describe one entry of ``planned_values``; its address decides where it lives."""
    address = resource.get("address")
    address = address if isinstance(address, str) else ""
    values = resource.get("values")
    kind = resource.get("type")
    name = resource.get("name")
    parsed = parse_instance_address(address)
    module: ModulePath = ()
    mode: Mode = "data" if resource.get("mode") == "data" else "managed"
    key: Key = None
    if parsed is not None:
        module, mode, parsed_kind, parsed_name, key = parsed
        kind = kind if isinstance(kind, str) and kind else parsed_kind
        name = name if isinstance(name, str) and name else parsed_name
    # The key as Terraform states it wins over the one spelled in the address
    index = resource.get("index")
    if isinstance(index, (str, int)) and not isinstance(index, bool):
        key = index
    return PlannedInstance(
        address=address,
        module=module,
        mode=mode,
        type=kind if isinstance(kind, str) else "",
        name=name if isinstance(name, str) else "",
        key=key,
        values=values if isinstance(values, Mapping) else {},
        readable=values is None or isinstance(values, Mapping),
    )


@dataclass(frozen=True)
class Traversal:
    """One reference of an expression, as its most specific spelling."""

    kind: TraversalKind
    mode: Mode = "managed"
    type: str = ""
    name: str = ""
    index: Index | None = None
    # What follows the resource, module call or variable: attribute names and indexes
    rest: tuple[Token, ...] = ()
    # The name as the plan wrote it, for messages; two spellings of one reference are equal
    source: str = field(default="", compare=False)


def parse_traversals(references: object) -> list[Traversal]:
    """Group the reference names of one expression into the references it makes.

    Terraform writes every reference as its full traversal followed by each shorter
    prefix: ``aws_x.y["k"].arn``, ``aws_x.y["k"]``, ``aws_x.y``. A name that is a proper
    prefix of the one before it belongs to the same reference; any other name starts a
    new one.
    """
    found: list[Traversal] = []
    previous: tuple[Token, ...] | None = None
    for name in references if isinstance(references, list) else ():
        tokens = tokenize(name) if isinstance(name, str) else None
        if not tokens:
            previous = None
            continue
        if (
            previous is not None
            and len(tokens) < len(previous)
            and previous[: len(tokens)] == tokens
        ):
            previous = tokens
            continue
        previous = tokens
        found.append(parse_traversal(tokens, name))
    return found


def parse_traversal(tokens: tuple[Token, ...], source: str = "") -> Traversal:
    """Read the tokens of one reference name; ``tokens`` must not be empty."""
    head = tokens[0]
    second = tokens[1] if len(tokens) > 1 else None
    if head in ("var", "local", "module"):
        if not isinstance(second, str):
            return Traversal("other", source=source)
        if head == "var":
            return Traversal("var", name=second, rest=tokens[2:], source=source)
        if head == "local":
            return Traversal("local", name=second, source=source)
        index, rest = split_index(tokens[2:])
        return Traversal("module", name=second, index=index, rest=rest, source=source)
    if head == "each":
        if second == "key":
            return Traversal("each_key", source=source)
        if second == "value":
            return Traversal("each_value", rest=tokens[2:], source=source)
        return Traversal("other", source=source)
    if head == "count":
        return Traversal("count_index" if second == "index" else "other", source=source)
    if head in ("path", "terraform", "self", "ephemeral"):
        return Traversal("other", source=source)
    mode: Mode = "managed"
    if head == "data":
        mode = "data"
        tokens = tokens[1:]
    if len(tokens) >= 2 and isinstance(tokens[0], str) and isinstance(tokens[1], str):
        index, rest = split_index(tokens[2:])
        return Traversal(
            "resource",
            mode=mode,
            type=tokens[0],
            name=tokens[1],
            index=index,
            rest=rest,
            source=source,
        )
    return Traversal("other", source=source)


def split_index(tokens: tuple[Token, ...]) -> tuple[Index | None, tuple[Token, ...]]:
    """Take the instance key off the front of a run of tokens, if it starts with one."""
    if tokens and isinstance(tokens[0], Index):
        return tokens[0], tokens[1:]
    return None, tokens


def attribute_of(rest: Sequence[Token]) -> str:
    """The attribute a traversal names: ``arn``, or ``endpoint.0.address``."""
    return ".".join(str(token.key) if isinstance(token, Index) else token for token in rest)


def is_expression(node: object) -> TypeGuard[Mapping[str, Any]]:
    """Whether a node of ``expressions`` is one argument, not a nested block.

    An argument is a mapping with ``constant_value`` or with ``references``, a list of
    names; a nested block is a list of mappings from argument name to node.
    """
    if not isinstance(node, Mapping):
        return False
    if "constant_value" in node:
        return True
    references = node.get("references")
    return isinstance(references, list) and all(isinstance(name, str) for name in references)

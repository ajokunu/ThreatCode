"""Resolved property values: what an attribute holds once its references are followed.

A parser keeps the properties of a resource as it found them (``properties``). For the
two dialects that can refer from one resource to another, CloudFormation and Terraform
plans, it also resolves them into the types of this module, so that a consumer can ask of
any attribute path whether its value is known, unknown or absent, and what it refers to.

A resolved value is a small tree:

- ``Scalar``: a leaf, written as an ordered run of segments that concatenate to its text;
- ``ListValue`` and ``MapValue``: containers;
- ``Choice``: one of several values, where the input decides at deploy time
  (CloudFormation ``Fn::If``). An option of ``None`` means "the property is not set".

A segment is one of:

- ``Literal``: text the input states;
- ``NodeAttribute``: an attribute of another resource of the same input, by node address
  and attribute name. Its text exists only once the resource is deployed, so it is never
  guessed here: ``access`` records how it was written, because a CloudFormation ``Ref``
  is a name for some resource types and an ARN for others;
- ``PseudoParameter``: a CloudFormation pseudo parameter such as ``AWS::AccountId``;
- ``Unknown``: a part that cannot be resolved from the input, with the reason and the
  node attributes it is computed from (``reads``).

Two invariants make the tree safe to consume:

- The segments of a scalar are exact and in order. Whatever cannot be placed exactly is
  inside an ``Unknown`` segment. A Terraform plan records what an expression refers to
  but not its text, so an attribute that is unknown at plan time is one ``Unknown``
  segment whose ``reads`` lists those references: the value may be the attribute itself,
  a string built around it, or the result of a function applied to it.
- A scalar is known exactly when every segment is a ``Literal``.

This module depends on nothing else in ThreatCode, so parsers and the graph can both
import it.
"""

from __future__ import annotations

import functools
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Final

# -- Limits ------------------------------------------------------------------------------

# The deepest nesting of containers that is resolved. The loaders admit 200 levels and
# resolution is recursive, with several interpreter frames per level; real properties
# nest about 15 levels. A value below this depth becomes one unknown leaf.
MAX_VALUE_DEPTH: Final = 100

# The most alternatives one scalar may have through nested Fn::If. Each Fn::If inside an
# Fn::Join or Fn::Sub doubles them; past this cap the scalar is one unknown segment.
MAX_ALTERNATIVES: Final = 16

# The resolution budget: resolving may create this many values, plus a multiple of the
# number of distinct values in the input. Resolution of honest input is linear, so the
# budget never limits it; it bounds what references that fan out (a counted resource that
# refers to every instance of another) or shared input values can multiply.
BASE_BUDGET: Final = 200_000
BUDGET_PER_INPUT_VALUE: Final = 8
# Counting the input stops here; no input that the loaders accept holds more values.
_MAX_COUNTED_VALUES: Final = 50_000_000


class ResolutionBudget:
    """A count of values that resolution may still create."""

    __slots__ = ("_remaining", "exhausted")

    def __init__(self, limit: int) -> None:
        self._remaining = max(0, limit)
        self.exhausted = False

    def spend(self, amount: int = 1) -> bool:
        """Take ``amount`` from the budget; False, from then on, once it is used up."""
        if self.exhausted or self._remaining < amount:
            self.exhausted = True
            self._remaining = 0
            return False
        self._remaining -= amount
        return True


def budget_for(data: object) -> ResolutionBudget:
    """The budget for resolving ``data``, sized by the distinct values it holds."""
    return ResolutionBudget(BASE_BUDGET + BUDGET_PER_INPUT_VALUE * count_distinct_values(data))


def count_distinct_values(data: object) -> int:
    """Count the values in ``data``, each container once however often it is shared.

    A container that is reachable twice, or that contains itself, is one value here and
    many to a walker, which is the difference the resolution budget cuts off.
    """
    seen: set[int] = set()
    stack: list[object] = [data]
    count = 0
    while stack and count < _MAX_COUNTED_VALUES:
        value = stack.pop()
        count += 1
        if isinstance(value, Mapping):
            if id(value) not in seen:
                seen.add(id(value))
                stack.extend(value.values())
        elif isinstance(value, (list, tuple)):
            if id(value) not in seen:
                seen.add(id(value))
                stack.extend(value)
    return count


# -- Segments ------------------------------------------------------------------------------


class Certainty(str, Enum):
    """How sure a reference to a node is."""

    # The input states the reference
    DEFINITE = "definite"
    # The reference holds under a condition (Fn::If), or it is inferred: Terraform plans
    # do not record index expressions, so "aws_iam_role.agent[each.key]" is paired with
    # the instance of the same key, and an index that cannot be paired reaches every
    # instance
    CONDITIONAL = "conditional"


class Access(str, Enum):
    """How an attribute of a node was referred to."""

    # CloudFormation Ref: the physical id of the resource, which is a name for some
    # resource types and an ARN for others
    REF = "ref"
    # CloudFormation Fn::GetAtt
    GET_ATT = "getatt"
    # Terraform: a named attribute, as in aws_iam_role.agent.arn
    ATTRIBUTE = "attribute"
    # Terraform: the resource as a whole, or an attribute the plan does not name (a
    # splat, a for expression, or an instance picked by a computed index)
    OBJECT = "object"


class UnknownReason(str, Enum):
    """Why a part of a value cannot be resolved from the input."""

    PARAMETER = "parameter"
    IMPORT_VALUE = "import_value"
    FIND_IN_MAP = "find_in_map"
    UNSUPPORTED_INTRINSIC = "unsupported_intrinsic"
    MALFORMED_INTRINSIC = "malformed_intrinsic"
    UNDEFINED_REFERENCE = "undefined_reference"
    COMPUTED = "computed"
    EXPRESSION_NOT_IN_PLAN = "expression_not_in_plan"
    HCL_NOT_EVALUATED = "hcl_not_evaluated"
    TOO_MANY_ALTERNATIVES = "too_many_alternatives"
    TOO_DEEP = "too_deep"
    BUDGET = "budget"

    @property
    def explanation(self) -> str:
        """One clause that says why, for a report."""
        return _EXPLANATIONS[self]


_EXPLANATIONS: Final[Mapping[UnknownReason, str]] = {
    UnknownReason.PARAMETER: "a template parameter, set when the stack is deployed",
    UnknownReason.IMPORT_VALUE: "imported from another stack with Fn::ImportValue",
    UnknownReason.FIND_IN_MAP: "looked up with Fn::FindInMap, which is not evaluated",
    UnknownReason.UNSUPPORTED_INTRINSIC: "built with an intrinsic function that is not evaluated",
    UnknownReason.MALFORMED_INTRINSIC: (
        "an intrinsic function whose arguments do not have the documented shape"
    ),
    UnknownReason.UNDEFINED_REFERENCE: "a reference to a name the template does not define",
    UnknownReason.COMPUTED: (
        "known only after apply, and the plan records no expression for it: the provider "
        "computes it, or a dynamic block sets it"
    ),
    UnknownReason.EXPRESSION_NOT_IN_PLAN: (
        "known only after apply; the plan JSON records what the expression refers to, not its text"
    ),
    UnknownReason.HCL_NOT_EVALUATED: (
        "an HCL expression; raw .tf files are not evaluated, scan the plan JSON "
        "(terraform show -json) instead"
    ),
    UnknownReason.TOO_MANY_ALTERNATIVES: "more Fn::If combinations than are followed",
    UnknownReason.TOO_DEEP: "nested more deeply than values are resolved",
    UnknownReason.BUDGET: "the input holds more values than are resolved",
}


@dataclass(frozen=True)
class Literal:
    """Text the input states."""

    text: str


@dataclass(frozen=True)
class NodeAttribute:
    """An attribute of another resource of the same input.

    ``address`` is the node address (``InfraNode.id``). ``attribute`` is the attribute
    name as written, with dots for nested names (``Endpoint.Address``); it is empty for a
    CloudFormation ``Ref`` and for a Terraform reference to a whole resource.
    """

    address: str
    attribute: str = ""
    access: Access = Access.ATTRIBUTE
    certainty: Certainty = Certainty.DEFINITE


@dataclass(frozen=True)
class PseudoParameter:
    """A CloudFormation pseudo parameter, such as ``AWS::AccountId``."""

    name: str


@dataclass(frozen=True)
class Unknown:
    """A part of a value that the input does not determine.

    ``detail`` names what was unresolved (a parameter, an export, a function). ``reads``
    lists the node attributes the part is computed from, in no order: they are not text
    that stands at this position.
    """

    reason: UnknownReason
    detail: str = ""
    reads: tuple[NodeAttribute, ...] = ()


Segment = Literal | NodeAttribute | PseudoParameter | Unknown


# -- Values --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Scalar:
    """A leaf value: the segments that concatenate to its text.

    A boolean or a number is its JSON text (``true``, ``30``); the typed value stays in
    the raw properties. No segments at all is the empty string.
    """

    segments: tuple[Segment, ...] = ()

    @property
    def text(self) -> str | None:
        """The text of the value when the input states all of it, else None."""
        parts: list[str] = []
        for segment in self.segments:
            if not isinstance(segment, Literal):
                return None
            parts.append(segment.text)
        return "".join(parts)


@dataclass(frozen=True)
class ListValue:
    items: tuple[Value, ...] = ()


@dataclass(frozen=True)
class MapValue:
    """A mapping with string keys, in the order of the input."""

    entries: tuple[tuple[str, Value], ...] = ()

    @functools.cached_property
    def _index(self) -> dict[str, Value]:
        return dict(self.entries)

    def get(self, key: str) -> Value | None:
        return self._index.get(key)

    def keys(self) -> tuple[str, ...]:
        return tuple(key for key, _ in self.entries)


@dataclass(frozen=True)
class Choice:
    """One of several values; which one is decided when the input is deployed.

    ``None`` as an option means that the property is not set in that case
    (``AWS::NoValue``). Node attributes inside an option carry conditional certainty.
    """

    options: tuple[Value | None, ...]


Value = Scalar | ListValue | MapValue | Choice

EMPTY_MAP: Final = MapValue()

# What stands in for a value that is not resolved because a limit was reached
TOO_DEEP: Final = Scalar((Unknown(UnknownReason.TOO_DEEP),))
OVER_BUDGET: Final = Scalar((Unknown(UnknownReason.BUDGET),))


class ValueState(str, Enum):
    """The three states an attribute can be in."""

    # Set, and the input states its whole value
    KNOWN = "known"
    # Set, but at least part of the value is decided later: a reference to another
    # resource, a parameter, an attribute the provider computes, a condition
    UNKNOWN = "unknown"
    # Not set
    ABSENT = "absent"


def state_of(value: Value | None) -> ValueState:
    """Tell whether a looked-up value is known, unknown or absent."""
    if value is None:
        return ValueState.ABSENT
    stack: list[Value] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            if any(not isinstance(segment, Literal) for segment in current.segments):
                return ValueState.UNKNOWN
        elif isinstance(current, ListValue):
            stack.extend(current.items)
        elif isinstance(current, MapValue):
            stack.extend(child for _, child in current.entries)
        else:
            return ValueState.UNKNOWN
    return ValueState.KNOWN


# -- Paths and lookup ----------------------------------------------------------------------

# One step of an attribute path: a mapping key, or an index into a list
PathPart = str | int
# The path of an attribute inside the properties of a resource, for example
# ("Policies", 0, "PolicyDocument", "Statement", 0, "Resource")
AttributePath = tuple[PathPart, ...]


def parse_path(path: str | Sequence[PathPart]) -> AttributePath:
    """Read a path given as parts, or as dotted text in the syntax of rule conditions.

    Dotted text cannot name a mapping key that holds a dot; give such a path as parts.
    """
    if isinstance(path, str):
        return tuple(path.split(".")) if path else ()
    return tuple(path)


def format_path(path: Sequence[PathPart]) -> str:
    """Write a path as dotted text, for messages."""
    return ".".join(str(part) for part in path)


def lookup(value: Value | None, path: str | Sequence[PathPart]) -> Value | None:
    """Return the value at ``path`` below ``value``; None when nothing is set there.

    A path that continues below a leaf that is not known returns that leaf: what lies
    below an unknown value is unknown, not absent. Below a ``Choice`` the result is the
    choice between what each option holds at the rest of the path.
    """
    return _lookup(value, parse_path(path), 0)


def _lookup(value: Value | None, parts: AttributePath, start: int) -> Value | None:
    current = value
    for position in range(start, len(parts)):
        part = parts[position]
        if current is None:
            return None
        if isinstance(current, MapValue):
            current = current.get(str(part))
        elif isinstance(current, ListValue):
            index = _list_index(part)
            if index is None or index >= len(current.items):
                return None
            current = current.items[index]
        elif isinstance(current, Choice):
            return _choice(tuple(_lookup(option, parts, position) for option in current.options))
        else:
            return current if state_of(current) is ValueState.UNKNOWN else None
    return current


def _list_index(part: PathPart) -> int | None:
    if isinstance(part, int):
        return part if part >= 0 else None
    return int(part) if part.isascii() and part.isdigit() else None


def _choice(options: tuple[Value | None, ...]) -> Value | None:
    """A choice between ``options``, without repeats; a single value when all agree."""
    unique: list[Value | None] = []
    for option in options:
        if option not in unique:
            unique.append(option)
    if len(unique) == 1:
        return unique[0]
    return Choice(tuple(unique))


def attribute_value(
    resolved: MapValue | None, properties: Mapping[str, object], path: str | Sequence[PathPart]
) -> Value | None:
    """Look up ``path`` in the resolved properties of a resource.

    A resource whose parser resolves nothing (``resolved`` is None) is read from its raw
    ``properties``, where every value that is set is known.
    """
    parts = parse_path(path)
    if resolved is not None:
        return lookup(resolved, parts)
    current: object = properties
    for part in parts:
        if isinstance(current, Mapping):
            current = current.get(str(part))
        elif isinstance(current, (list, tuple)):
            index = _list_index(part)
            if index is None or index >= len(current):
                return None
            current = current[index]
        else:
            return None
    return literal_value(current, budget_for(current))


# -- Building and reading trees ------------------------------------------------------------


def literal_text(value: str | bool | int | float) -> str:
    """The text of a plain scalar: JSON text for a boolean or a number."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return repr(value)


def text_scalar(text: str) -> Scalar:
    """A scalar that holds ``text`` and nothing else."""
    return Scalar((Literal(text),)) if text else Scalar()


def scalar(segments: Iterable[Segment]) -> Scalar:
    """A scalar in its one normal form: neighbouring literals merged, empty ones dropped.

    Two spellings of the same value, such as ``Fn::Join`` and ``Fn::Sub``, give equal
    scalars.
    """
    merged: list[Segment] = []
    for segment in segments:
        if isinstance(segment, Literal):
            if not segment.text:
                continue
            if merged and isinstance(merged[-1], Literal):
                merged[-1] = Literal(merged[-1].text + segment.text)
                continue
        merged.append(segment)
    return Scalar(tuple(merged))


def literal_value(data: object, budget: ResolutionBudget, _depth: int = 0) -> Value | None:
    """Turn plain data, in which nothing refers to anything, into a value.

    ``None`` is "not set" and gives None, also as an entry of a mapping. Inside a list a
    ``None`` keeps its place as an empty scalar, so that indexes stay those of the input.
    """
    if data is None:
        return None
    if not budget.spend():
        return OVER_BUDGET
    if isinstance(data, (str, bool, int, float)):
        return text_scalar(literal_text(data))
    if _depth >= MAX_VALUE_DEPTH:
        return TOO_DEEP
    if isinstance(data, Mapping):
        entries: list[tuple[str, Value]] = []
        for key, child in data.items():
            value = literal_value(child, budget, _depth + 1)
            if value is not None:
                entries.append((str(key), value))
            if budget.exhausted:
                break
        return MapValue(tuple(entries))
    if isinstance(data, (list, tuple)):
        items: list[Value] = []
        for child in data:
            value = literal_value(child, budget, _depth + 1)
            items.append(value if value is not None else Scalar())
            if budget.exhausted:
                break
        return ListValue(tuple(items))
    # A type neither loader produces (a date from a caller's own YAML load, for one)
    return text_scalar(str(data))


@dataclass(frozen=True)
class Element:
    """One member of a value read as a list; see ``elements``."""

    value: Scalar | MapValue
    # False when the member is there only under a condition (an option of a Choice)
    definite: bool


def elements(value: Value | None) -> tuple[Element, ...]:
    """Read a value the way IAM reads Action, Resource or Statement: one or many.

    A list gives its members, a single value gives itself, and a ``Choice`` gives the
    union of the members of its options, marked as not definite.
    """
    found: list[Element] = []
    stack: list[tuple[Value | None, bool]] = [(value, True)]
    while stack:
        current, definite = stack.pop()
        if current is None:
            continue
        if isinstance(current, ListValue):
            stack.extend((item, definite) for item in reversed(current.items))
        elif isinstance(current, Choice):
            stack.extend((option, False) for option in reversed(current.options))
        else:
            found.append(Element(current, definite))
    return tuple(found)


def node_attributes(value: Value | None) -> tuple[NodeAttribute, ...]:
    """Every node attribute a value refers to, once each, in order of first appearance.

    That covers the segments of its scalars and what its unknown segments read.
    """
    found: dict[NodeAttribute, None] = {}
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if isinstance(current, Scalar):
            for segment in current.segments:
                if isinstance(segment, NodeAttribute):
                    found.setdefault(segment)
                elif isinstance(segment, Unknown):
                    for read in segment.reads:
                        found.setdefault(read)
        elif isinstance(current, ListValue):
            stack.extend(reversed(current.items))
        elif isinstance(current, MapValue):
            stack.extend(child for _, child in reversed(current.entries))
        else:
            stack.extend(reversed(current.options))
    return tuple(found)


def size_of(value: Value | None) -> int:
    """The number of values and segments a tree holds, each shared part counted once."""
    seen: set[int] = set()
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, Scalar):
            seen.update(id(segment) for segment in current.segments)
        elif isinstance(current, ListValue):
            stack.extend(current.items)
        elif isinstance(current, MapValue):
            stack.extend(child for _, child in current.entries)
        else:
            stack.extend(current.options)
    return len(seen)


def collect_references(
    value: Value | None,
) -> dict[AttributePath, tuple[NodeAttribute, ...]]:
    """Map each attribute path of a resolved tree to the node attributes it refers to.

    A path is that of the leaf that holds the reference. Everything inside a ``Choice``
    is recorded at the path of the choice, because the paths below it differ per option.
    """
    references: dict[AttributePath, tuple[NodeAttribute, ...]] = {}
    stack: list[tuple[AttributePath, Value | None]] = [((), value)]
    while stack:
        path, current = stack.pop()
        if isinstance(current, ListValue):
            stack.extend(
                ((*path, index), item) for index, item in reversed(list(enumerate(current.items)))
            )
        elif isinstance(current, MapValue):
            stack.extend(((*path, key), child) for key, child in reversed(current.entries))
        elif current is not None:
            found = node_attributes(current)
            if found:
                references[path] = found
    return references

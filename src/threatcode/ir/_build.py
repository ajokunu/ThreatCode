"""Building resolved values: what the parsers use, and nothing a consumer reads.

``threatcode.ir.resolved`` holds the types of resolved values and the functions that read
them; that is the interface. This module holds what makes values: the resolution
budget, the limits, and the makers through which every value passes. It is private:
consumers of resolved values do not import it, and its names may change with the
parsers.

Three things are made in one place each, so that the rule of resolution (see
``threatcode.ir.resolved``) cannot be broken where a parser happens to build a value:

- Known text. A ``Literal`` is made by ``known`` and ``known_scalar`` only, and each
  call names its ``Proof``: the input states the text as a literal, Terraform planned
  it, or the provider renders it from stated text by a documented rule. Text that an
  expression would produce is not a literal, and there is no way to make one of it.
- Unknown parts. An ``Unknown`` is made by the ``Unknowns`` of its resource only, which
  gives each one the occurrence it is: two unknown parts are never equal because they
  were written the same way. The other makers are ``opened_map`` and ``opened_list``,
  whose unknown part takes the serial -1 of its resource, which ``Unknowns`` never
  gives, at the path of the container it opens.
- What is not set. A value that is not set is ``absent(...)``, and a mapping or list
  that lists everything that is set in it is ``closed_map(...)`` or
  ``closed_list(...)``. Each call names its ``Complete`` proof: why the input
  positively shows that nothing else is set. Every other container is open, with the
  unknown part that says why; an open mapping that still knows some keys it does not
  list are not set is ``opened_map(...)``, which names its proof for them as well.

``tests/test_ir/test_build_discipline.py`` reads the source of the parsers and fails
when one of them makes a ``Literal``, an ``Unknown`` or a closed container in any
other way.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from enum import Enum
from typing import Final, TypeVar

from threatcode.exceptions import ParseError
from threatcode.ir.resolved import (
    AttributePath,
    Certainty,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    Occurrence,
    PathPart,
    Read,
    Scalar,
    Segment,
    Unknown,
    UnknownReason,
    Value,
    lookup,
    path_key,
    reads_of,
)
from threatcode.parsers.loading import load_json_text

_V = TypeVar("_V")

# -- Limits ------------------------------------------------------------------------------

# The deepest nesting of containers that is resolved. The loaders admit 200 levels and
# resolution is recursive, with several interpreter frames per level; real properties
# nest about 15 levels. A value below this depth becomes one unknown leaf.
MAX_VALUE_DEPTH: Final = 100


# The most alternatives one scalar may have through nested Fn::If. Each Fn::If inside an
# Fn::Join or Fn::Sub doubles them; past this cap the scalar is one unknown segment.
MAX_ALTERNATIVES: Final = 16

# The resolution budget, in units: one per value that resolution creates and one per
# reference it follows. A resolver may spend BASE_BUDGET units plus
# BUDGET_PER_INPUT_VALUE for every distinct value of the input.
#
# The second part pays for everything that is linear in the input. Measured on the
# fixtures and on built inputs of several megabytes: a real Terraform plan costs 0.3 to
# 0.5 units per input value (most of a plan is not walked), a CloudFormation template
# 0.7 to 0.8, a value passed through thousands of modules 2.3, and an Fn::Join of
# 80,000 members 3. Eight per value leaves a wide margin over all of them.
#
# The first part pays for what is not linear in honest input. An expression that reaches
# every instance of a counted resource costs one unit per instance, for every resource
# that holds such an expression: 300 roles that each list 1,000 buckets three times are
# 908,500 units in a 330 KB plan, which a base of 200,000 cut short. Four million units
# cover that plan four times over, and a fan-out of 2,000 by 2,000. An Fn::Sub with
# many variables is the other case: three units per variable in one input value, at
# most 600,000 for a template of the largest size CloudFormation accepts (1 MB).
#
# What the budget stops is input that is built to multiply: a value shared many times
# over, or fan-out far beyond what a deployment holds. A unit takes between 0.1 and 5
# microseconds; the costliest input found for its size (2,000 instances of one block
# that each name 2,000 resources, 1 MB) spends the base part in about six seconds.
#
# When the budget runs out nothing is dropped: every value that was not resolved is
# unknown with the reason BUDGET, and the resource is marked as truncated.
BASE_BUDGET: Final = 4_000_000
BUDGET_PER_INPUT_VALUE: Final = 8
# Counting the input stops here; no input that the loaders accept holds more values.
_MAX_COUNTED_VALUES: Final = 50_000_000


class ResolutionBudget:
    """A count of units that resolution may still spend."""

    __slots__ = ("_remaining", "exhausted", "limit")

    def __init__(self, limit: int) -> None:
        self.limit = max(0, limit)
        self._remaining = self.limit
        self.exhausted = False

    def spend(self, amount: int = 1) -> bool:
        """Take ``amount`` from the budget; False, from then on, once it is used up."""
        if self.exhausted or self._remaining < amount:
            self.exhausted = True
            self._remaining = 0
            return False
        self._remaining -= amount
        return True

    @property
    def spent(self) -> int:
        """The units taken so far; the whole limit once the budget is used up."""
        return self.limit - self._remaining

    def as_metadata(self) -> dict[str, int]:
        """What a parser reports about the work of resolution, for ``ParsedOutput.metadata``.

        ``resolution_steps`` are the units spent and ``resolution_step_limit`` the
        units there were: the work resolution did is bounded by the first, which never
        exceeds the second.
        """
        return {"resolution_steps": self.spent, "resolution_step_limit": self.limit}


def budget_for(data: object, limit: int | None = None) -> ResolutionBudget:
    """The budget for resolving ``data``: ``limit`` units, or sized by its distinct values."""
    if limit is not None:
        return ResolutionBudget(limit)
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


# -- Known text: one maker ---------------------------------------------------------------------


class Proof(Enum):
    """Why a piece of text is exactly what will be deployed."""

    # The input states the text as a literal: a scalar of a template, a string token of
    # an HCL file, a constant. Text that a function builds from such literals in a way
    # the resolver evaluates exactly (Fn::Join, Fn::Sub) is made of them.
    STATED = "stated"
    # Terraform planned the value: it is in the planned values of a plan, where
    # after_unknown marks nothing of it
    PLANNED = "planned"
    # The provider renders the text from stated or planned text by a documented rule
    # that is applied here (a policy variable written as "&{...}")
    RENDERED = "rendered"


def known(text: str, proof: Proof) -> Literal:
    """A piece of known text. The one place a ``Literal`` is made; ``proof`` says why."""
    if not isinstance(proof, Proof):
        raise TypeError("known text needs a Proof")
    return Literal(text)


def known_scalar(value: str | bool | int | float, proof: Proof) -> Scalar:
    """A scalar that holds one plain value and nothing else; see ``known``."""
    text = literal_text(value)
    return Scalar((known(text, proof),)) if text else Scalar()


def literal_text(value: str | bool | int | float) -> str:
    """The text of a plain scalar: JSON text for a boolean or a number."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return repr(value)


def text_scalar(text: str) -> Scalar:
    """A scalar that holds ``text`` as stated text. For tests and for plain data."""
    return known_scalar(text, Proof.STATED)


def scalar(segments: Iterable[Segment]) -> Scalar:
    """A scalar in its one normal form: neighbouring literals merged, empty ones dropped.

    Two spellings of the same value, such as ``Fn::Join`` and ``Fn::Sub``, give equal
    scalars. The cost is linear in the text: a run of literals is joined once. Joining
    known text gives known text, so the literal it makes needs no proof of its own.
    """
    merged: list[Segment] = []
    run: list[str] = []
    for segment in segments:
        if isinstance(segment, Literal):
            if segment.text:
                run.append(segment.text)
            continue
        if run:
            merged.append(Literal("".join(run)))
            run = []
        merged.append(segment)
    if run:
        merged.append(Literal("".join(run)))
    return Scalar(tuple(merged))


# -- Unknown parts: one maker per resource ---------------------------------------------------

# The reasons under which a part is the same text wherever it stands, given its name: a
# template parameter, and a value imported under a known export name
_SAME_WHEREVER_IT_STANDS: Final = frozenset({UnknownReason.PARAMETER, UnknownReason.IMPORT_VALUE})


class Unknowns:
    """Makes the unknown parts of one resource. The one place an ``Unknown`` is made.

    Each part gets the occurrence it is: the address of the resource and its number
    among the unknown parts of that resource, in the order in which they are made. The
    order follows the input, so the same input gives the same occurrences. A part that
    is the same text wherever it stands (a parameter, an import with a known name) gets
    none: it is identified by its reason and its name.
    """

    __slots__ = ("_made", "resource")

    def __init__(self, resource: str) -> None:
        self.resource = resource
        self._made = 0

    def part(self, reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> Unknown:
        """One unknown part."""
        found = tuple(reads)
        if reason in _SAME_WHEREVER_IT_STANDS and detail and not found:
            return Unknown(reason, detail)
        occurrence = Occurrence(self.resource, self._made)
        self._made += 1
        return Unknown(reason, detail, found, occurrence)

    def scalar(self, reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> Scalar:
        """A value that is one unknown part."""
        return Scalar((self.part(reason, detail, reads),))

    def whole(
        self, reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()
    ) -> MapValue:
        """The resolved properties of a resource that is unknown as a whole."""
        return MapValue((), self.scalar(reason, detail, reads))

    def over_budget(self) -> Scalar:
        """What stands in for a value that the resolution budget did not reach."""
        return self.scalar(UnknownReason.BUDGET)

    def too_deep(self) -> Scalar:
        """What stands in for a value that is nested more deeply than values are resolved."""
        return self.scalar(UnknownReason.TOO_DEEP)


def unreadable_properties(resource: str) -> MapValue:
    """The resolved properties of a resource whose properties are not a mapping.

    For a parser that resolves nothing itself; see ``attribute_value`` and ``InfraGraph``.
    """
    return Unknowns(resource).whole(
        UnknownReason.MALFORMED_INPUT, "the properties of the resource are not a mapping"
    )


def whole_unknown(resolved: MapValue | None) -> Unknown | None:
    """Why a resource is unknown as a whole; None when it is not.

    A resource is unknown as a whole when its resolved properties list nothing, name no
    key as not set and are open: every attribute of it then reads as unknown, for this
    reason.
    """
    if resolved is None or resolved.entries or resolved.unset or resolved.rest is None:
        return None
    for segment in resolved.rest.segments:
        if isinstance(segment, Unknown):
            return segment
    return None


# -- What is not set: one place ----------------------------------------------------------------


class Complete(Enum):
    """Why the input positively shows that nothing more is set than what is listed."""

    # The input states "no value" at this place: null, or AWS::NoValue
    NO_VALUE = "no_value"
    # A template states the container in full, and nothing in scope can add to it: no
    # transform rewrites the resource or writes into it, no Fn::ForEach generates keys
    # into the mapping, and the container was read to its end
    STATED_IN_FULL = "stated_in_full"
    # Terraform planned the container and marks nothing more of it as unknown: the
    # instance has after_unknown, and what the configuration sets beyond a planned null
    # was looked for
    PLANNED = "planned"
    # The container was read whole from text or data that the input holds: JSON text of
    # a plan, an HCL body or object without a dynamic block, the raw properties a parser
    # hands over
    READ_WHOLE = "read_whole"
    # The container was put together here from containers that are complete themselves
    # (the IAM shape of a policy document data source)
    BUILT = "built"


def absent(proof: Complete) -> Value | None:
    """A value that is not set: always None. The one way to say so; ``proof`` says why."""
    if not isinstance(proof, Complete):
        raise TypeError("an absent value needs a Complete proof")
    return None


def closed_map(entries: Iterable[tuple[str, Value]], proof: Complete) -> MapValue:
    """A mapping in which a key that is not listed is not set; ``proof`` says what shows it."""
    if not isinstance(proof, Complete):
        raise TypeError("a closed mapping needs a Complete proof")
    return MapValue(tuple(entries), None)


def closed_list(items: Iterable[Value], proof: Complete) -> ListValue:
    """A list that holds nothing past its items; ``proof`` says what shows it."""
    if not isinstance(proof, Complete):
        raise TypeError("a closed list needs a Complete proof")
    return ListValue(tuple(items), None)


def open_map(entries: Iterable[tuple[str, Value]], rest: Scalar) -> MapValue:
    """A mapping in which a key that is not listed is unknown, for the reason ``rest`` gives."""
    return MapValue(tuple(entries), rest)


# The serial of the unknown part that ``opened_map`` makes: ``Unknowns`` numbers the parts
# of a resource from 0, so no part a parser made of the same resource is this one
_OPENED_SERIAL: Final = -1


def opened_map(
    closed: MapValue,
    resource: str,
    reason: UnknownReason,
    detail: str,
    unset: Iterable[str],
    proof: Complete,
    *,
    below: Sequence[PathPart] = (),
) -> MapValue:
    """The closed mapping ``closed`` of ``resource`` opened: a key it does not list is
    unknown, for ``reason`` with ``detail``, except the keys of ``unset``, which ``proof``
    shows are not set (``MapValue.unset``). A key it lists keeps its value.

    For a parser that reads a closed mapping made from a source that holds only part of
    what is set: the keys it lists and those of ``unset`` are what the source states, and
    nothing is known of any other. ``below`` is the path of the mapping in the
    properties of ``resource``, empty for the properties themselves. The unknown part is
    an occurrence of its own of ``resource`` at that path, and each key that is not
    listed is one of its own below it, so that no two keys of two mappings of one
    resource are the same unknown text.
    """
    if not isinstance(proof, Complete):
        raise TypeError("keys that are not set need a Complete proof")
    if closed.rest is not None:
        raise ValueError("only a closed mapping is opened")
    part = Unknown(reason, detail, (), _opened_occurrence(resource, below))
    listed = set(closed.keys())
    return MapValue(
        closed.entries, Scalar((part,)), frozenset(key for key in unset if key not in listed)
    )


def opened_list(
    closed: ListValue,
    resource: str,
    reason: UnknownReason,
    detail: str,
    *,
    below: Sequence[PathPart],
) -> ListValue:
    """The closed list ``closed`` at the path ``below`` of ``resource`` opened: its items
    are what the source states, and an index past them is unknown, for ``reason`` with
    ``detail``, an occurrence of its own at that index (``opened_map``)."""
    if closed.rest is not None:
        raise ValueError("only a closed list is opened")
    part = Unknown(reason, detail, (), _opened_occurrence(resource, below))
    return ListValue(closed.items, Scalar((part,)))


def _opened_occurrence(resource: str, below: Sequence[PathPart]) -> Occurrence:
    return Occurrence(resource, _OPENED_SERIAL, path_key(below))


def open_list(items: Iterable[Value], rest: Scalar) -> ListValue:
    """A list whose members past its items are unknown, for the reason ``rest`` gives."""
    return ListValue(tuple(items), rest)


# -- Reads ---------------------------------------------------------------------------------------


def strongest(reads: Iterable[Read]) -> tuple[Read, ...]:
    """Each read once, in order of first appearance; a node reference definite if it ever is."""
    found: dict[object, Read] = {}
    for read in reads:
        identity: object = read.key if isinstance(read, NodeAttribute) else read
        known = found.get(identity)
        if known is None or (
            isinstance(known, NodeAttribute)
            and isinstance(read, NodeAttribute)
            and known.certainty is Certainty.CONDITIONAL
            and read.certainty is Certainty.DEFINITE
        ):
            found[identity] = read
    return tuple(found.values())


def weaken(read: Read) -> Read:
    """The same read with conditional certainty, where it has a certainty."""
    if isinstance(read, NodeAttribute) and read.certainty is Certainty.DEFINITE:
        return replace(read, certainty=Certainty.CONDITIONAL)
    return read


def unique_values(values: Iterable[_V]) -> tuple[_V, ...]:
    """Each of ``values`` once, in order of first appearance.

    One lookup per value: values keep their hash, so the cost does not grow with the
    number of values already seen nor, for values that differ, with their size.
    """
    return tuple(dict.fromkeys(values))


# -- Plain data ----------------------------------------------------------------------------------


def literal_value(
    data: object,
    budget: ResolutionBudget,
    unknowns: Unknowns,
    proof: Proof = Proof.STATED,
    _depth: int = 0,
) -> Value | None:
    """Turn plain data, in which nothing refers to anything, into a value.

    ``None`` is "not set" and gives None, also as an entry of a mapping. A ``None``
    inside a list is no value that could be written out, and it keeps its place so
    that indexes stay those of the input: it is an unknown member. When the budget
    runs out, what was not turned is unknown: a container that was cut short is open.
    """
    # One unit per value that is looked at, a null included: a list of nulls is work too
    if not budget.spend():
        return unknowns.over_budget()
    if data is None:
        return absent(Complete.NO_VALUE)
    if isinstance(data, (str, bool, int, float)):
        return known_scalar(data, proof)
    if _depth >= MAX_VALUE_DEPTH:
        return unknowns.too_deep()
    if isinstance(data, Mapping):
        entries: list[tuple[str, Value]] = []
        for key, child in data.items():
            if budget.exhausted:
                return open_map(entries, unknowns.over_budget())
            value = literal_value(child, budget, unknowns, proof, _depth + 1)
            if value is not None:
                entries.append((str(key), value))
        return closed_map(entries, Complete.READ_WHOLE)
    if isinstance(data, (list, tuple)):
        items: list[Value] = []
        for child in data:
            if budget.exhausted:
                return open_list(items, unknowns.over_budget())
            value = literal_value(child, budget, unknowns, proof, _depth + 1)
            if value is None:
                value = unknowns.scalar(UnknownReason.MALFORMED_INPUT, "a null member of a list")
            items.append(value)
        return closed_list(items, Complete.READ_WHOLE)
    # A type neither loader produces (a date from a caller's own YAML load, for one)
    return known_scalar(str(data), proof)


def parse_policy_json(
    text: str,
    budget: ResolutionBudget | None = None,
    unknowns: Unknowns | None = None,
    proof: Proof = Proof.PLANNED,
) -> MapValue | None:
    """Read a policy document held as JSON text; None when the text is not an object."""
    try:
        data = load_json_text(text)
    except ParseError:
        return None
    if not isinstance(data, dict):
        return None
    value = literal_value(
        data,
        budget if budget is not None else budget_for(data),
        unknowns if unknowns is not None else Unknowns(""),
        proof,
    )
    return value if isinstance(value, MapValue) else None


def attribute_value(
    resolved: MapValue | None,
    properties: Mapping[str, object],
    path: str | Sequence[PathPart],
    resource: str = "",
) -> Value | None:
    """Look up ``path`` in the resolved properties of a resource.

    A resource whose parser resolves nothing (``resolved`` is None) is read from its raw
    ``properties``, where every value that is set is known. Properties that are not a
    mapping cannot be read, which does not show that nothing is set: every path is then
    unknown, with the reason "malformed_input".
    """
    parts = path_key(path)
    if resolved is not None:
        return lookup(resolved, parts)
    if not isinstance(properties, Mapping):
        unreadable = unreadable_properties(resource)
        return lookup(unreadable, parts) if parts else unreadable.rest
    current: object = properties
    for part in parts:
        if isinstance(current, Mapping):
            current = current.get(part)
        elif isinstance(current, (list, tuple)):
            index = int(part) if part.isascii() and part.isdigit() else None
            if index is None or index >= len(current):
                return absent(Complete.READ_WHOLE)
            current = current[index]
        else:
            return absent(Complete.READ_WHOLE)
    return literal_value(current, budget_for(current), Unknowns(resource))


# -- Reading trees, for the parsers ----------------------------------------------------------------


def node_attributes(value: Value | None) -> tuple[NodeAttribute, ...]:
    """The reads of a value that name one node; see ``reads_of`` for all of them.

    A caller that needs to know what a value may reach must use ``reads_of``: unknown
    reach (``AnyInstance``) and reads that were not followed are not node attributes.
    """
    return tuple(read for read in reads_of(value) if isinstance(read, NodeAttribute))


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
            stack.append(current.rest)
            stack.extend(current.items)
        elif isinstance(current, MapValue):
            stack.append(current.rest)
            stack.extend(child for _, child in current.entries)
        else:
            stack.extend(current.options)
    return len(seen)


def collect_references(value: Value | None) -> dict[AttributePath, tuple[Read, ...]]:
    """Map each attribute path of a resolved tree to what the value there reads.

    A path is that of the leaf that holds the reference. Everything inside a ``Choice``
    is recorded at the path of the choice, because the paths below it differ per option.
    What the ``rest`` of an open container reads is recorded at the path of the
    container, which is the empty path for a resource that is unknown as a whole.
    """
    references: dict[AttributePath, tuple[Read, ...]] = {}
    stack: list[tuple[AttributePath, Value | None]] = [((), value)]
    while stack:
        path, current = stack.pop()
        if isinstance(current, ListValue):
            _record_rest(references, path, current.rest)
            stack.extend(
                ((*path, index), item) for index, item in reversed(list(enumerate(current.items)))
            )
        elif isinstance(current, MapValue):
            _record_rest(references, path, current.rest)
            stack.extend(((*path, key), child) for key, child in reversed(current.entries))
        elif current is not None:
            found = reads_of(current)
            if found:
                references[path] = found
    return references


def _record_rest(
    references: dict[AttributePath, tuple[Read, ...]], path: AttributePath, rest: Scalar | None
) -> None:
    found = reads_of(rest)
    if found:
        references[path] = found

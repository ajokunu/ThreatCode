"""Expected values for tests of resolved values.

An unknown part of a resolved value is an occurrence of its own
(``threatcode.ir.resolved.Occurrence``): two of them are equal only when they are the
same unknown text, so an unknown part that a test writes down would never equal the one
a parser made. ``unknown`` makes the expected part instead: it equals any unknown part
with the same reason, detail and reads, whatever occurrence that is. Tests that are
about occurrences compare real parts.
"""

from __future__ import annotations

from collections.abc import Iterable

from threatcode.ir.resolved import MapValue, Read, Scalar, Unknown, UnknownReason


class AnyOccurrence(Unknown):
    """An unknown part that equals every unknown part with its reason, detail and reads."""

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Unknown):
            return NotImplemented
        mine = (self.reason, self.detail, self.reads)
        return mine == (other.reason, other.detail, other.reads)

    def __hash__(self) -> int:
        return hash((self.reason, self.detail, self.reads))


def unknown(reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> AnyOccurrence:
    """The unknown part a test expects, whichever occurrence it turns out to be."""
    return AnyOccurrence(reason, detail, tuple(reads))


def unknown_map(reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> MapValue:
    """The expected resolved properties of a resource that is unknown as a whole."""
    return MapValue((), Scalar((unknown(reason, detail, reads),)))


# What stands in for a value that was not resolved because a limit was reached
TOO_DEEP = Scalar((unknown(UnknownReason.TOO_DEEP),))
OVER_BUDGET = Scalar((unknown(UnknownReason.BUDGET),))
# A resource that sets nothing
EMPTY_MAP = MapValue()
# A resource whose properties are not a mapping, where no parser said more
UNREADABLE_PROPERTIES = unknown_map(
    UnknownReason.MALFORMED_INPUT, "the properties of the resource are not a mapping"
)


def plain(value: object) -> object:
    """A real value with every unknown part replaced by one that equals any occurrence.

    For comparing two values that a parser made where the occurrences differ by design
    (two resources, two inputs).
    """
    from threatcode.ir.resolved import Choice, ListValue

    if isinstance(value, Unknown):
        return unknown(value.reason, value.detail, value.reads)
    if isinstance(value, Scalar):
        return Scalar(tuple(plain(segment) for segment in value.segments))  # type: ignore[misc]
    if isinstance(value, ListValue):
        rest = plain(value.rest)
        return ListValue(tuple(plain(item) for item in value.items), rest)  # type: ignore[arg-type,misc]
    if isinstance(value, MapValue):
        rest = plain(value.rest)
        return MapValue(
            tuple((key, plain(child)) for key, child in value.entries),  # type: ignore[misc]
            rest,  # type: ignore[arg-type]
        )
    if isinstance(value, Choice):
        return Choice(tuple(plain(option) for option in value.options))  # type: ignore[misc]
    return value

"""Expected values for tests of resolved values.

An unknown part of a resolved value is an occurrence of its own
(``threatcode.ir.resolved.Occurrence``): two of them are equal only when they are the
same unknown text, so an unknown part that a test writes down would never equal the one
a parser made. ``unknown`` makes the expected part instead: it equals any unknown part
with the same reason, detail and reads, whatever occurrence that is. Tests that are
about occurrences compare real parts.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.ir.resolved import MapValue, Read, Scalar, Unknown, UnknownReason
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser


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


def parse_resolved(path: Path) -> ParsedOutput:
    """Parse a file or a Terraform directory as ``detect_and_parse`` does, with every unit
    resolved: a unit without an AgentCore resource gets a resolution only when its parser
    is asked for one (``resolve=True``)."""
    parsed = detect_and_parse(path)
    if parsed.resolution is not None:
        return parsed
    if parsed.format_type == "cloudformation":
        return CloudFormationParser(resolve=True).parse_file(path)
    if parsed.format_type == "terraform_plan":
        text = path.read_text(encoding="utf-8")
        return TerraformPlanParser(resolve=True).parse(json.loads(text), str(path), text)
    if parsed.format_type == "terraform_hcl":
        hcl = TerraformHCLParser(resolve=True)
        return hcl.parse_directory(path) if path.is_dir() else hcl.parse_file(path)
    raise AssertionError(f"{path} is not an input that is resolved: {parsed.format_type}")


def graph_truncated(graph: InfraGraph) -> bool:
    """Whether the resolution budget ran out on a unit of the graph."""
    return any(unit.truncated for unit in graph.unit_resolutions.values())


def graph_sentences(graph: InfraGraph) -> list[str]:
    """The gaps of every resolved unit of the graph, in words, in unit order."""
    return [sentence for unit in graph.unit_resolutions.values() for sentence in unit.sentences]


def truncated_nodes(graph: InfraGraph) -> list[InfraNode]:
    """The nodes on which the resolution budget ran out."""
    return [
        node
        for node in graph.nodes.values()
        if node.resolution is not None and node.resolution.truncated
    ]


def stated_resources(parsed: ParsedOutput, template: object) -> list[ParsedResource]:
    """The resources of a parsed template that the template states.

    1.0.0 writes out what the AWS SAM transform generates (``<Function>Role`` and the
    like); the template does not state those, and their resolution is unknown as a whole.
    """
    stated = template.get("Resources") if isinstance(template, dict) else None
    names = stated if isinstance(stated, dict) else {}
    return [resource for resource in parsed.resources if resource.address in names]

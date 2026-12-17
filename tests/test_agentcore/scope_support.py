"""Inputs built by hand for the AgentCore analysis, and the scope it reads them through.

The analysis runs on each input that holds an AgentCore resource
(``InfraGraph.access_scopes``), which the parsers mark with a ``UnitResolution``. An
input a test builds by hand is marked the same way here, so that the role pass and the
access phase run on it as on a parsed one; without the mark they would not run and every
"nothing is reached" would hold for no reason.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from threatcode.agentcore.access_scope import AccessScope
from threatcode.ir.attributes import UnitResolution
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import Gap
from threatcode.parsers.base import ParsedOutput, ParsedResource


def resolved_output(
    resources: Iterable[ParsedResource],
    format_type: str = "test",
    *,
    gaps: Sequence[Gap] = (),
    truncated: bool = False,
    **fields: Any,
) -> ParsedOutput:
    """A parse output the analysis reads, as a parser hands over one with an AgentCore resource."""
    resolution = UnitResolution(format_type=format_type, gaps=list(gaps), truncated=truncated)
    return ParsedOutput(
        resources=list(resources), format_type=format_type, resolution=resolution, **fields
    )


def resolved_graph(
    resources: Iterable[ParsedResource], format_type: str = "test", **fields: Any
) -> InfraGraph:
    """The graph of ``resolved_output``."""
    return InfraGraph.from_parsed(resolved_output(resources, format_type, **fields))


def only_scope(graph: InfraGraph | AccessScope) -> AccessScope:
    """The one input of ``graph`` that the analysis reads; a scope is its own."""
    if isinstance(graph, AccessScope):
        return graph
    (scope,) = graph.access_scopes
    return scope


def scope_of(
    resources: Iterable[ParsedResource], format_type: str = "test", **fields: Any
) -> AccessScope:
    """The scope of an input built from ``resources``, with its role pass done."""
    return only_scope(resolved_graph(resources, format_type, **fields))

"""The access phase of the engine: run the analysis and put its results on the report.

``HybridEngine.analyze`` calls ``run`` after the boundary phase. The phase adds the
threats of the access analysis, sets the blast radius of every agent, and lists what
was not evaluated: the roles the analysis could not evaluate in full, every resource
whose properties could not be read (the engine reports those as
``RESOURCE_NOT_EVALUABLE``), and every resource the normalizer failed on.

For a graph without an AgentCore entry point the analysis finds nothing and asks
nothing, so the phase changes a report only where a resource was not evaluated.
"""

from __future__ import annotations

from threatcode.agentcore import access_adapters as adapters
from threatcode.agentcore.access import analyze, threats
from threatcode.agentcore.access_paths import merge_gaps
from threatcode.engine.rules.matcher import could_not_be_read
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Threat

__all__ = ["resource_gaps", "run"]


def resource_gaps(graph: InfraGraph) -> list[NotEvaluable]:
    """The resources of a graph that were not evaluated, in the order of their addresses.

    A resource whose properties could not be read, which is what the engine reports as
    ``RESOURCE_NOT_EVALUABLE``, and a resource that carries the problem fact of the
    normalizer.
    """
    found: list[NotEvaluable] = []
    for address, node in sorted(graph.nodes.items()):
        unreadable = could_not_be_read(node)
        if unreadable is not None:
            found.append(
                NotEvaluable(
                    address,
                    NotEvaluableKind.RESOURCE,
                    NotEvaluableReason.PROPERTIES_UNREADABLE,
                    unreadable.detail or unreadable.reason.explanation,
                )
            )
        problem = adapters.normalization_problem(node)
        if problem is not None:
            found.append(
                NotEvaluable(
                    address,
                    NotEvaluableKind.RESOURCE,
                    NotEvaluableReason.NORMALIZATION_FAILED,
                    problem,
                )
            )
    return found


def run(graph: InfraGraph, report: ThreatReport) -> list[Threat]:
    """Run the access analysis on ``graph`` and put what it finds on ``report``.

    Returns the threats it added, in the order of ``access.threats``.
    """
    catalog = adapters.default_catalog()
    analysis = analyze(graph, adapters.graph_roles(graph), catalog)
    found = threats(analysis, catalog, graph)
    for threat in found:
        report.add(threat)
    report.agent_blast_radius = list(analysis.blast_radius)
    report.not_evaluable = list(
        merge_gaps((*report.not_evaluable, *analysis.not_evaluable, *resource_gaps(graph)))
    )
    return found

"""The access phase of the engine: run the analysis and put its results on the report.

``HybridEngine.analyze`` calls ``run`` after 1.0.0's attack paths and before the LLM
phase, so no pass of 1.0.0 rescales the severity of what it finds or tags it as enabling
an attack path. The phase runs the analysis once per input that holds an AgentCore
resource (``InfraGraph.access_scopes``, see ``threatcode.agentcore.access_scope``), adds
its threats, sets the blast radius of every agent, and lists what was not evaluated: the
roles the analysis could not evaluate in full, in a coverage gap each role whose trust
policy a limit of the scanner left unread and that no row of the analysis names
(``access_scope.unread_roles``), every resource whose properties could not
be read, every resource the normalizer failed on, and in an input collected from a
deployed account every read that did not return its answer
(``NotEvaluableReason.NOT_COLLECTED``) and each kind of resource whose settings the
builtin rules read and the snapshot does not hold in full
(``NotEvaluableReason.SETTINGS_NOT_COLLECTED``, ``unread_settings.settings_gaps``).
Everything it writes names the graph's ids (``access_scope.qualify``). It also runs the
AgentCore rules on the blocks of each input that 1.0.0 left out
(``agentcore.left_out_rules``), which are no nodes of the graph.

For a graph without an AgentCore entry point the analysis finds nothing and asks
nothing, so the phase changes a report only where a resource was not evaluated; a graph
without an AgentCore input is left as it is.

The phase never raises, and a failure inside it never reads as a clean result. It has
four stages per input, and each is held by itself:

1. The analysis (the catalog, the roles of the input, the premises, the walk). When it
   fails as a whole, no agent of the input was analyzed: every entry point is listed
   with an empty blast radius that is marked ``truncated`` and with a gap of the reason
   ``ANALYSIS_ERROR`` that names the error. Should even the entry points not be
   readable, every runtime, harness and gateway of the input is listed that way.
2. The findings, each written by itself (``access_threats.render_each``): one that
   cannot be written leaves a gap for its entry or its role and takes no other with it.
3. The resources that were not evaluated, each read by itself: one the check fails on
   is itself listed as not evaluated.
4. The report: the threats are added, the blast radius is set and the gaps are merged
   into ``ThreatReport.not_evaluable``.

``ANALYSIS_ERROR`` is of the class of reasons that make a scan incomplete
(``NotEvaluableClass.INPUT_NOT_ANALYZED``): the input holds the agent and it was not
analyzed. Such a scan shows a finding of severity info for each agent concerned, and
keeps every finding of the phases before it and of the stages that did not fail.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from threatcode.agentcore import access_adapters as adapters
from threatcode.agentcore import access_threats, left_out_rules, unread_settings
from threatcode.agentcore.access import (
    AccessAnalysis,
    CapabilityCatalog,
    EntryPoint,
    analyze,
    entry_points,
)
from threatcode.agentcore.access_paths import merge_gaps
from threatcode.agentcore.access_scope import AccessScope, ScopeNode, qualify, unread_gaps
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import GapReason
from threatcode.models.report import (
    AgentBlastRadius,
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Threat

__all__ = ["resource_gaps", "run"]

_DETAIL_LENGTH: Final = 200
# What a gap is filed under when not even the agents of the input can be named
_WHOLE_INPUT: Final = "(every agent of the input)"
# What a gap about the policies of every role is filed under
_EVERY_ROLE: Final = "(every role of the input)"
_ENTRY_KINDS: Final[Mapping[str, EntryKind]] = {kind.value: kind for kind in EntryKind}


def _detail(error: BaseException) -> str:
    text = f"{type(error).__name__}: {error}"
    return text if len(text) <= _DETAIL_LENGTH else text[: _DETAIL_LENGTH - 3] + "..."


def _resource_gap(address: str, node: ScopeNode, graph: AccessScope) -> list[NotEvaluable]:
    """What says that one resource was not evaluated; empty for one that was."""
    found: list[NotEvaluable] = []
    unreadable = adapters.could_not_be_read(node)
    if unreadable is not None:
        found.append(
            NotEvaluable(
                address,
                NotEvaluableKind.RESOURCE,
                NotEvaluableReason.PROPERTIES_UNREADABLE,
                unreadable.detail or unreadable.reason.explanation,
            )
        )
    for path, held in adapters.misread_references(node, graph):
        found.append(
            NotEvaluable(
                address,
                NotEvaluableKind.RESOURCE,
                NotEvaluableReason.PROPERTIES_UNREADABLE,
                f"{path} holds {held} where it names one resource, so what it names cannot be read",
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


def resource_gaps(graph: AccessScope) -> list[NotEvaluable]:
    """The resources of a graph that were not evaluated, in the order of their addresses.

    A resource whose properties could not be read (a stand-in for an entry 1.0.0
    skipped, ``AccessScope``); a property that names one resource and holds a value of
    another type, such as a list (``access_adapters.misread_references``); and a
    resource that carries the problem fact of the normalizer. Each is input that is
    there and was not analyzed. Last, what a read of a deployed account did not return
    (``_not_collected``). A resource on which the check itself fails was not evaluated either:
    it is listed with the reason ``PROPERTIES_UNREADABLE`` and the error. Never raises.
    """
    found: list[NotEvaluable] = []
    for address, node in sorted(graph.nodes.items()):
        try:
            found.extend(_resource_gap(address, node, graph))
        except Exception as error:  # noqa: BLE001 - the resource is listed as not evaluated
            found.append(
                NotEvaluable(
                    address,
                    NotEvaluableKind.RESOURCE,
                    NotEvaluableReason.PROPERTIES_UNREADABLE,
                    f"the resource could not be checked: {_detail(error)}",
                )
            )
    found.extend(_not_collected(graph))
    return found


def _not_collected(graph: AccessScope) -> list[NotEvaluable]:
    """One entry for each read of a deployed account that did not return its answer.

    Each gap of the graph that says so (``ir.Gap.not_collected``) is listed by its
    subject, whether or not the graph holds a node of that address and whether or not
    an agent reaches it: a resource or a label for what a list would have named, and a
    role, or every role of the input for a read of the whole account. The role
    assembly lists the same entry for each role it concerns (``threatcode.iam.assembly``),
    with the same detail, so the two are one entry once merged.
    """
    found: list[NotEvaluable] = []
    for gap in graph.gaps:
        about = gap.not_collected
        if about is None:
            continue
        if gap.reason is GapReason.POLICIES_NOT_COLLECTED:
            address, kind = about.subject or _EVERY_ROLE, NotEvaluableKind.ROLE
        else:
            address, kind = about.subject, NotEvaluableKind.RESOURCE
        found.append(NotEvaluable(address, kind, NotEvaluableReason.NOT_COLLECTED, about.detail))
    return found


def _entries(graph: AccessScope) -> tuple[EntryPoint, ...]:
    """The entry points of a graph for a report about an analysis that failed.

    Those the analysis would have started from. When they cannot be read either,
    every runtime, harness and gateway of the graph: an agent too many is listed as not
    analyzed sooner than one too few. A node whose kind cannot be read is not listed
    here; ``resource_gaps`` reads every node by itself and lists it.
    """
    try:
        return entry_points(graph, adapters.graph_roles(graph))
    except Exception:  # noqa: BLE001 - entries that cannot be read are named by kind
        found: list[EntryPoint] = []
        for address, node in sorted(graph.nodes.items()):
            try:
                kind = _ENTRY_KINDS.get(adapters.kind_of(node) or "")
            except Exception:  # noqa: BLE001, S112 - a node whose kind cannot be read is listed by resource_gaps
                continue
            if kind is not None:
                found.append(EntryPoint(address, kind))
        return tuple(found)


def _not_analyzed(graph: AccessScope, error: BaseException) -> AccessAnalysis:
    """What stands in for the analysis when it failed as a whole.

    Every entry point with an empty blast radius that is marked ``truncated``, and one
    gap per entry that says the analysis failed and why. No path and no role-level
    finding: nothing was worked out. A graph without an entry point gives an empty
    result, as an analysis of it does: there was nothing to analyze.
    """
    entries = _entries(graph)
    gaps = tuple(
        access_threats.failure(entry.address, "the access analysis", error) for entry in entries
    )
    radii = tuple(
        AgentBlastRadius(entry.address, entry.kind, truncated=True, not_evaluable=(gap,))
        for entry, gap in zip(entries, gaps, strict=True)
    )
    return AccessAnalysis(entries=entries, not_evaluable=gaps, blast_radius=radii)


def _scope_result(
    scope: AccessScope,
) -> tuple[list[Threat], tuple[AgentBlastRadius, ...], tuple[NotEvaluable, ...]]:
    """The threats, the blast radius and the gaps of one input, in the graph's ids."""
    catalog: CapabilityCatalog = adapters.EmptyCatalog()
    try:
        catalog = adapters.default_catalog()
        analysis = analyze(scope, adapters.graph_roles(scope), catalog)
    except Exception as error:  # noqa: BLE001 - a failure is reported, never a clean result
        # A defect, or an input the analysis does not account for: every agent of the
        # input is reported as not analyzed, and the scan is incomplete
        analysis = _not_analyzed(scope, error)
    analysis = qualify(analysis, scope, analysis.paths)
    nodes = {scope.graph_id(address): node for address, node in scope.nodes.items()}
    found, listed = access_threats.render_each(analysis, catalog, nodes)
    # Of an input read from a snapshot, each kind of resource it holds whose settings the
    # builtin rules read and the snapshot does not hold in full; said of no other input
    types = (node.resource_type for node in scope.nodes.values())
    settings = unread_settings.settings_gaps(scope.format_type, types)
    gaps = (*listed, *qualify(resource_gaps(scope), scope), *settings)
    return found, analysis.blast_radius, gaps


def _failed(scope: AccessScope, error: BaseException) -> tuple[NotEvaluable, ...]:
    """What stands for an input whose phase failed: its agents, by no more than their names."""
    try:
        return qualify(_not_analyzed(scope, error).not_evaluable, scope)
    except Exception as failed:  # noqa: BLE001 - the input is still listed as not analyzed
        return (access_threats.failure(_WHOLE_INPUT, "the access phase", failed),)


def run(graph: InfraGraph, report: ThreatReport) -> list[Threat]:
    """Run the access analysis on every AgentCore input of ``graph``; put it on ``report``.

    Returns the threats it added, input by input in the order of the inputs, each in the
    order of ``access.threats``. The blast radius lists the agents of each input in that
    order, and ``not_evaluable`` is merged over all of them. Never raises: the module
    docstring says what a failure of each stage leaves on the report. The one exception
    is an AgentCore rule that raises on a block left out under
    ``THREATCODE_STRICT_RULES=1``, which re-raises as 1.0.0's rule phase does
    (``left_out_rules.findings``).
    """
    found: list[Threat] = []
    radius: list[AgentBlastRadius] = []
    gaps: list[NotEvaluable] = list(report.not_evaluable)
    for scope in graph.access_scopes:
        try:
            threats, agents, listed = _scope_result(scope)
        except Exception as error:  # noqa: BLE001 - nothing above is meant to raise
            # Should it, the scan must still not read as complete
            listed = _failed(scope, error)
            threats, agents = [], ()
        # Kept on the scope, so that an entry that names no node is filed under each
        # input it holds for (``pipeline._agent_coverage``)
        scope.not_evaluable = merge_gaps(listed)
        # A role whose trust policy a limit of the scanner left unread is named: by a row
        # of the analysis, else by a gap, never by both (``access_scope.unread_roles``)
        named = {entry.address for entry in listed}
        unread = [role for role in scope.unread if scope.graph_id(role.key) not in named]
        graph.diagnostics.extend(unread_gaps(unread, scope.label))
        found.extend(threats)
        # The AgentCore rules on the blocks of the input that 1.0.0 left out; after the
        # rule phase, so no pass of 1.0.0 rescales their severities
        found.extend(left_out_rules.findings(scope, report))
        radius.extend(agents)
        gaps.extend(listed)
    for threat in found:
        report.add(threat)
    report.agent_blast_radius = [*report.agent_blast_radius, *radius]
    report.not_evaluable = list(merge_gaps(gaps))
    return found

"""The access phase of the engine: run the analysis and put its results on the report.

``HybridEngine.analyze`` calls ``run`` after the boundary phase. The phase adds the
threats of the access analysis, sets the blast radius of every agent, and lists what
was not evaluated: the roles the analysis could not evaluate in full, every resource
whose properties could not be read (the engine reports those as
``RESOURCE_NOT_EVALUABLE``), every resource the normalizer failed on, and in an input
collected from a deployed account every read that did not return its answer
(``NotEvaluableReason.NOT_COLLECTED``) and each kind whose settings the collector never
reads (``NotEvaluableReason.SETTINGS_NOT_COLLECTED``).

For a graph without an AgentCore entry point the analysis finds nothing and asks
nothing, so the phase changes a report only where a resource was not evaluated.

The phase never raises, and a failure inside it never reads as a clean result. It has
four stages, and each is held by itself:

1. The analysis (the catalog, the roles of the graph, the premises, the walk). When it
   fails as a whole, no agent of the input was analyzed: every entry point is listed
   with an empty blast radius that is marked ``truncated`` and with a gap of the reason
   ``ANALYSIS_ERROR`` that names the error. Should even the entry points not be
   readable, every runtime, harness and gateway of the graph is listed that way.
2. The findings, each written by itself (``access_threats.render_each``): one that
   cannot be written leaves a gap for its entry or its role and takes no other with it.
3. The resources that were not evaluated, each read by itself: one the check fails on
   is itself listed as not evaluated.
4. The report: the threats are added, the blast radius is set and the gaps are merged
   into ``ThreatReport.not_evaluable``.

``ANALYSIS_ERROR`` is of the class of reasons that make a scan incomplete
(``NotEvaluableClass.INPUT_NOT_ANALYZED``): the input holds the agent and it was not
analyzed. So such a scan ends with the scan-incomplete exit code, shows a finding of
severity info for each agent concerned, and keeps every finding of the phases before
it and of the stages that did not fail.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from threatcode.agentcore import access_adapters as adapters
from threatcode.agentcore import access_threats
from threatcode.agentcore.access import (
    AccessAnalysis,
    CapabilityCatalog,
    EntryPoint,
    analyze,
    entry_points,
)
from threatcode.agentcore.access_paths import merge_gaps
from threatcode.agentcore.collector import convert
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import can_hold_without, could_not_be_read
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.ir.values import GapReason
from threatcode.models.report import (
    AgentBlastRadius,
    EntryKind,
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Threat
from threatcode.parsers.agentcore_snapshot import FORMAT_TYPE as SNAPSHOT_FORMAT

__all__ = ["UnreadSettings", "paths_read", "resource_gaps", "run", "settings_not_collected"]

_DETAIL_LENGTH: Final = 200
# What a gap is filed under when not even the agents of the input can be named
_WHOLE_INPUT: Final = "(every agent of the input)"
# What a gap about the policies of every role is filed under
_EVERY_ROLE: Final = "(every role of the input)"
_ENTRY_KINDS: Final[Mapping[str, EntryKind]] = {kind.value: kind for kind in EntryKind}


def _detail(error: BaseException) -> str:
    text = f"{type(error).__name__}: {error}"
    return text if len(text) <= _DETAIL_LENGTH else text[: _DETAIL_LENGTH - 3] + "..."


def _resource_gap(address: str, node: InfraNode, graph: InfraGraph) -> list[NotEvaluable]:
    """What says that one resource was not evaluated; empty for one that was."""
    found: list[NotEvaluable] = []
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


def resource_gaps(graph: InfraGraph) -> list[NotEvaluable]:
    """The resources of a graph that were not evaluated, in the order of their addresses.

    A resource whose properties could not be read, which is what the engine reports as
    ``RESOURCE_NOT_EVALUABLE``; a property that names one resource and holds a value of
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
        except Exception as error:
            found.append(
                NotEvaluable(
                    address,
                    NotEvaluableKind.RESOURCE,
                    NotEvaluableReason.PROPERTIES_UNREADABLE,
                    f"the resource could not be checked: {_detail(error)}",
                )
            )
    found.extend(_not_collected(graph))
    found.extend(_settings_not_collected(graph))
    return found


# The combinators of a rule condition, in the order the matcher looks for them
# (``engine.rules.matcher._detect_operator``): the first a dict holds is the one evaluated
_COMBINATORS: Final = ("all_of", "any_of", "none_of", "not")


def paths_read(condition: object) -> frozenset[str]:
    """The property paths a rule condition reads, dotted as the condition writes them.

    Every key of a flat dict of property conditions, and the path of its
    ``property_path`` check, under each combinator (``all_of``, ``any_of``, ``none_of``,
    ``not``) at any depth: what ``evaluate_condition`` may look at, whatever it finds. A
    dict with an operator is read as the matcher reads it, by that operator alone
    (tests/test_engine/test_paths_read.py holds the two together).
    """
    found: set[str] = set()
    pending: list[object] = [condition]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
            continue
        if not isinstance(current, dict):
            continue
        op = next((name for name in _COMBINATORS if name in current), None)
        if op:
            pending.append(current[op])
            continue
        for key, check in current.items():
            if isinstance(key, str):
                found.add(key)
            if isinstance(check, dict) and isinstance(check.get("property_path"), str):
                found.add(check["property_path"])
    return frozenset(found)


@dataclass(frozen=True)
class UnreadSettings:
    """The settings of one kind that builtin rules read and a snapshot never holds:
    ``kind`` in words for a reader, the ``attributes`` (``convert.NOT_READ``), the rules
    that read them and cannot fire without them (``not_evaluated``: every way such a
    rule can fire needs one of the settings), and the rules that read them and can also
    fire on what was collected (``on_collected``: evaluated on the collected values
    only). Both are derived from the conditions of the rules
    (``engine.rules.matcher.can_hold_without``)."""

    kind: str
    attributes: tuple[str, ...]
    not_evaluated: tuple[str, ...]
    on_collected: tuple[str, ...] = ()

    @property
    def rules(self) -> tuple[str, ...]:
        """Every rule that reads one of the settings, in the order of their ids."""
        return tuple(sorted((*self.not_evaluated, *self.on_collected)))

    @property
    def detail(self) -> str:
        """What the entry says: the settings, then each list of rules that is not empty."""
        said = (
            f"the settings of {self.kind} ({', '.join(self.attributes)}) are not in a "
            "snapshot, because the collector does not read them, so "
        )
        lists: list[str] = []
        if self.not_evaluated:
            lists.append(f"the rules on them were not evaluated: {', '.join(self.not_evaluated)}")
        if self.on_collected:
            lists.append(
                "the rules on them that can also fire on collected settings were evaluated on "
                f"the collected values only: {', '.join(self.on_collected)}"
            )
        return said + "; ".join(lists)


@functools.cache
def settings_not_collected() -> Mapping[str, UnreadSettings]:
    """By Terraform type the converter writes, the settings that a builtin rule reads and
    the converter never fills (``convert.NOT_READ``), with the rules that read them.

    Derived from the rules and the converter, never typed: a type is here exactly when a
    builtin rule that applies to it (by the prefix ``matches_rule`` compares) reads an
    attribute of it that ``NOT_READ`` holds. Such a rule is not evaluated where its
    condition cannot be true with those attributes undecided, and is evaluated on the
    collected values only where it can (``can_hold_without``), as ``S3_PUBLIC_ACCESS``
    can on a bucket's policy. Its words are ``convert.SETTINGS_WORDS``; a type without
    them is a mistake of the converter, refused here.
    """
    rules = load_builtin_rules()
    found: dict[str, UnreadSettings] = {}
    for type_name, unread in sorted(convert.NOT_READ.items()):
        attributes: set[str] = set()
        not_evaluated: set[str] = set()
        on_collected: set[str] = set()

        def never(path: str, unread: frozenset[str] = unread) -> bool:
            return path.split(".", 1)[0] in unread

        for rule in rules:
            if not type_name.startswith(rule.resource_type):
                continue
            read = {path.split(".", 1)[0] for path in paths_read(rule.condition)} & unread
            if read:
                attributes |= read
                held = can_hold_without(rule.condition, never)
                (on_collected if held else not_evaluated).add(rule.id)
        if not attributes:
            continue
        words = convert.SETTINGS_WORDS.get(type_name)
        if words is None:
            raise AssertionError(f"{type_name} has settings a rule reads and no words for them")
        found[type_name] = UnreadSettings(
            words,
            tuple(sorted(attributes)),
            tuple(sorted(not_evaluated)),
            tuple(sorted(on_collected)),
        )
    return MappingProxyType(found)


def _settings_not_collected(graph: InfraGraph) -> list[NotEvaluable]:
    """In a snapshot of a deployed account, one entry for each kind the graph holds whose
    settings builtin rules read and the collector does not (``settings_not_collected``).

    Of the class of what lies outside the input: no scan of the snapshot can close it,
    so it never makes the scan incomplete. Said of no other input: a plan and a template
    state what they set.
    """
    if graph.format_type != SNAPSHOT_FORMAT:
        return []
    held = {node.resource_type for node in graph.nodes.values()}
    return [
        NotEvaluable(
            unread.kind,
            NotEvaluableKind.RESOURCE,
            NotEvaluableReason.SETTINGS_NOT_COLLECTED,
            unread.detail,
        )
        for type_name, unread in settings_not_collected().items()
        if type_name in held
    ]


def _not_collected(graph: InfraGraph) -> list[NotEvaluable]:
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


def _entries(graph: InfraGraph) -> tuple[EntryPoint, ...]:
    """The entry points of a graph for a report about an analysis that failed.

    Those the analysis would have started from. When they cannot be read either,
    every runtime, harness and gateway of the graph: an agent too many is listed as not
    analyzed sooner than one too few. A node whose kind cannot be read is not listed
    here; ``resource_gaps`` reads every node by itself and lists it.
    """
    try:
        return entry_points(graph, adapters.graph_roles(graph))
    except Exception:
        found: list[EntryPoint] = []
        for address, node in sorted(graph.nodes.items()):
            try:
                kind = _ENTRY_KINDS.get(adapters.kind_of(node) or "")
            except Exception:
                continue
            if kind is not None:
                found.append(EntryPoint(address, kind))
        return tuple(found)


def _not_analyzed(graph: InfraGraph, error: BaseException) -> AccessAnalysis:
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
        for entry, gap in zip(entries, gaps)
    )
    return AccessAnalysis(entries=entries, not_evaluable=gaps, blast_radius=radii)


def _run(graph: InfraGraph, report: ThreatReport) -> list[Threat]:
    catalog: CapabilityCatalog = adapters.EmptyCatalog()
    try:
        catalog = adapters.default_catalog()
        analysis = analyze(graph, adapters.graph_roles(graph), catalog)
    except Exception as error:
        # A defect, or an input the analysis does not account for: every agent of the
        # input is reported as not analyzed, and the scan is incomplete
        analysis = _not_analyzed(graph, error)
    found, listed = access_threats.render_each(analysis, catalog, graph)
    for threat in found:
        report.add(threat)
    report.agent_blast_radius = list(analysis.blast_radius)
    report.not_evaluable = list(merge_gaps((*report.not_evaluable, *listed, *resource_gaps(graph))))
    return found


def run(graph: InfraGraph, report: ThreatReport) -> list[Threat]:
    """Run the access analysis on ``graph`` and put what it finds on ``report``.

    Returns the threats it added, in the order of ``access.threats``. Never raises: the
    module docstring says what a failure of each stage leaves on the report.
    """
    before = len(report.threats)
    try:
        return _run(graph, report)
    except Exception as error:
        # Nothing above is meant to raise. Should it, the scan must still not read as
        # complete: the agents are listed with no more than their names need
        gaps = list(report.not_evaluable)
        try:
            gaps.extend(_not_analyzed(graph, error).not_evaluable)
        except Exception as failed:
            gaps.append(access_threats.failure(_WHOLE_INPUT, "the access phase", failed))
        report.not_evaluable = gaps
        return report.threats[before:]

"""Hybrid threat engine: rules -> boundaries -> LLM -> merge."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable
from typing import TYPE_CHECKING

from threatcode.agentcore import access_phase
from threatcode.engine.mitre import BOUNDARY_TACTICS, BOUNDARY_TECHNIQUES, tactics_for_techniques
from threatcode.engine.rules.loader import Rule, load_all_rules
from threatcode.engine.rules.matcher import could_not_be_read, matches_rule
from threatcode.engine.stride import StrideCategory
from threatcode.exceptions import LLMError
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.ir.values import Unknown
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Severity, Threat, ThreatSource

if TYPE_CHECKING:
    from pathlib import Path

    from threatcode.config import ThreatCodeConfig
    from threatcode.engine.llm.client import BaseLLMClient

logger = logging.getLogger(__name__)

# The rule id of the finding for a resource whose properties could not be read, so that
# the rules were evaluated on nothing. It is not a rule of the rule files.
NOT_EVALUABLE_RULE_ID = "RESOURCE_NOT_EVALUABLE"


class HybridEngine:
    """Orchestrates rule-based and LLM-augmented threat analysis."""

    def __init__(
        self,
        config: ThreatCodeConfig | None = None,
        extra_rule_paths: list[Path] | None = None,
        llm_client: BaseLLMClient | None = None,
    ) -> None:
        self._rules = load_all_rules(extra_rule_paths)
        self._llm_client = llm_client
        self._config = config

    def analyze(self, graph: InfraGraph, input_file: str = "") -> ThreatReport:
        """Run full analysis pipeline."""
        from threatcode import __version__

        logger.info(
            "Analysis started: resources=%d, rules=%d, llm_enabled=%s",
            graph.node_count,
            len(self._rules),
            self._llm_client is not None,
        )

        report = ThreatReport(
            scanned_resources=graph.node_count,
            input_file=input_file,
            version=__version__,
        )

        # Phase 1: Rule-based threats
        rule_threats = self._run_rules(graph)
        for t in rule_threats:
            report.add(t)

        # -- Resources that could not be read: begin ---------------------------------------
        # Listed where no severity filter reaches, so that a scan with such a resource
        # is incomplete whatever findings are shown; see ThreatReport.incomplete
        _list_not_evaluable(report, _unreadable_resources(graph))
        # -- Resources that could not be read: end -----------------------------------------

        # Phase 2: Trust boundary crossing threats
        boundary_threats = self._run_boundary_analysis(graph)
        for t in boundary_threats:
            report.add(t)

        # >>> stream ACCESS: what every agent can reach, hop by hop (agentcore.access)
        access_threats = access_phase.run(graph, report)
        # <<< stream ACCESS

        # Phase 3: LLM-augmented analysis (if client available)
        llm_threats: list[Threat] = []
        if self._llm_client is not None:
            try:
                llm_threats = self._run_llm_analysis(graph, rule_threats)
                for t in llm_threats:
                    report.add(t)
            except LLMError as e:
                # Expected failures (server down, bad response): one line, no traceback.
                logger.warning("LLM analysis failed (%s) - returning rule-based results only", e)
            except Exception:
                logger.exception("LLM analysis failed - returning rule-based results only")

        logger.info(
            "Analysis complete: total_threats=%d (rule=%d, boundary=%d, path=%d, llm=%d)",
            len(report.threats),
            len(rule_threats),
            len(boundary_threats),
            len(access_threats),
            len(report.threats) - len(rule_threats) - len(boundary_threats) - len(access_threats),
        )

        return report

    def _run_rules(self, graph: InfraGraph) -> list[Threat]:
        """Evaluate all rules against all nodes.

        A node whose properties could not be read has no properties to match on. The
        rules are evaluated on it all the same, as on a node that sets nothing: that is
        what a scan reported for such a node before properties were resolved, and no
        finding may be lost. It gets one more finding, which says that it could not be
        evaluated, so that what the rules say about it is not read as the whole story:
        a resource nothing could be read of is not a resource that sets nothing.
        """
        threats: list[Threat] = []
        for node in graph.nodes.values():
            for rule in self._rules:
                if matches_rule(rule, node):
                    threat = _rule_to_threat(rule, node)
                    threats.append(threat)
            unreadable = could_not_be_read(node)
            if unreadable is not None:
                threats.append(_not_evaluable_threat(node, unreadable))
        return threats

    def _run_boundary_analysis(self, graph: InfraGraph) -> list[Threat]:
        """Generate threats for trust boundary crossings."""
        threats: list[Threat] = []
        for edge in graph.get_boundary_crossing_edges():
            src = graph.get_node(edge.source)
            tgt = graph.get_node(edge.target)
            if not src or not tgt:
                continue

            src_zone = edge.metadata.get("source_zone", "unknown")
            tgt_zone = edge.metadata.get("target_zone", "unknown")
            threat_id = _hash_id(f"BOUNDARY_{edge.source}_{edge.target}")

            threats.append(
                Threat(
                    id=threat_id,
                    title=f"Trust boundary crossing: {src_zone} -> {tgt_zone}",
                    description=(
                        f"Data flows from {src.id} ({src_zone} zone) to "
                        f"{tgt.id} ({tgt_zone} zone), crossing a trust boundary. "
                        f"This flow should be authenticated, encrypted, and validated."
                    ),
                    stride_category=StrideCategory.TAMPERING.value,
                    severity=_boundary_severity(src_zone, tgt_zone),
                    source=ThreatSource.BOUNDARY,
                    resource_type=src.resource_type,
                    resource_address=src.id,
                    mitigation=(
                        "Ensure all data crossing trust boundaries is encrypted in transit "
                        "(TLS/mTLS), authenticated, and validated at the receiving end."
                    ),
                    mitre_techniques=list(BOUNDARY_TECHNIQUES),
                    mitre_tactics=list(BOUNDARY_TACTICS),
                )
            )
        return threats

    def _run_llm_analysis(self, graph: InfraGraph, existing_threats: list[Threat]) -> list[Threat]:
        """Run LLM-augmented threat analysis."""
        if self._llm_client is None:
            return []

        from threatcode.engine.llm.parser import parse_llm_threats
        from threatcode.engine.llm.prompts import build_analysis_prompt
        from threatcode.engine.llm.redactor import Redactor

        strategy = "placeholder"
        if self._config and self._config.redaction:
            strategy = self._config.redaction.strategy
        redactor = Redactor(strategy=strategy)
        graph_data = graph.to_dict()
        redacted_data = redactor.redact(graph_data)
        existing_ids = {t.rule_id for t in existing_threats if t.rule_id}

        prompt = build_analysis_prompt(redacted_data, existing_ids)
        response = self._llm_client.analyze(prompt)

        raw_threats = parse_llm_threats(response)

        # Build set of known resource addresses for validation
        known_addresses = set(graph.nodes.keys())

        threats: list[Threat] = []
        for raw in raw_threats:
            # Unredact LLM-sourced fields that may contain redacted placeholders
            address = redactor.unredact_string(raw.get("resource_address", ""))
            raw["title"] = redactor.unredact_string(raw.get("title", ""))
            raw["description"] = redactor.unredact_string(raw.get("description", ""))
            raw["mitigation"] = redactor.unredact_string(raw.get("mitigation", ""))
            confidence = raw.get("confidence", 0.7)

            # Cap confidence if resource_address is not in the graph
            if address and address not in known_addresses:
                logger.debug(
                    "LLM threat references unknown resource '%s' — capping confidence at 0.5",
                    address,
                )
                confidence = min(confidence, 0.5)

            techniques = raw.get("mitre_techniques", [])
            tactics = raw.get("mitre_tactics", [])
            if techniques and not tactics:
                tactics = tactics_for_techniques(techniques)
            try:
                sev = Severity(raw.get("severity", "medium"))
            except ValueError:
                sev = Severity.MEDIUM
            threats.append(
                Threat(
                    id=_hash_id(f"LLM_{address}_{raw.get('title', '')}"),
                    title=raw.get("title", "LLM-identified threat"),
                    description=raw.get("description", ""),
                    stride_category=raw.get("stride_category", "tampering"),
                    severity=sev,
                    source=ThreatSource.LLM,
                    resource_type=raw.get("resource_type", ""),
                    resource_address=address,
                    mitigation=raw.get("mitigation", ""),
                    confidence=confidence,
                    mitre_techniques=techniques,
                    mitre_tactics=tactics,
                )
            )
        return threats


def _rule_to_threat(rule: Rule, node: InfraNode) -> Threat:
    threat_id = _hash_id(f"{rule.id}_{node.id}")
    mitre = rule.metadata.get("mitre", {})
    techniques = mitre.get("techniques", [])
    tactics = mitre.get("tactics", [])
    if techniques and not tactics:
        tactics = tactics_for_techniques(techniques)
    return Threat(
        id=threat_id,
        title=rule.title,
        description=rule.description,
        stride_category=rule.stride_category,
        severity=Severity(rule.severity),
        source=ThreatSource.RULE,
        resource_type=node.resource_type,
        resource_address=node.id,
        mitigation=rule.mitigation,
        rule_id=rule.id,
        metadata=rule.metadata,
        mitre_techniques=techniques,
        mitre_tactics=tactics,
    )


def _not_evaluable_threat(node: InfraNode, unreadable: Unknown) -> Threat:
    """The finding for a node whose properties could not be read.

    A gap in what was checked has no STRIDE category of its own; it carries the one the
    threat model falls back to.
    """
    return Threat(
        id=_hash_id(f"{NOT_EVALUABLE_RULE_ID}_{node.id}"),
        title="Resource could not be evaluated",
        description=(
            f"The properties of {node.id} could not be read "
            f"({unreadable.detail or unreadable.reason.explanation}). The rules were "
            "evaluated on it as on a resource that sets nothing, so the other findings on "
            "it, and their absence, say nothing about what it sets."
        ),
        stride_category=StrideCategory.INFORMATION_DISCLOSURE.value,
        severity=Severity.INFO,
        source=ThreatSource.RULE,
        resource_type=node.resource_type,
        resource_address=node.id,
        mitigation=(
            "Correct the input so that the properties of the resource are a mapping of "
            "property names to values, then scan again."
        ),
        rule_id=NOT_EVALUABLE_RULE_ID,
        metadata={"reason": unreadable.reason.value, "detail": unreadable.detail},
    )


def _unreadable_resources(graph: InfraGraph) -> list[NotEvaluable]:
    """One entry for each node whose properties could not be read.

    These are the nodes that get the ``RESOURCE_NOT_EVALUABLE`` finding. The finding is
    of severity info and a severity filter drops it; the entry stays.
    """
    entries: list[NotEvaluable] = []
    for node in graph.nodes.values():
        unreadable = could_not_be_read(node)
        if unreadable is not None:
            entries.append(
                NotEvaluable(
                    address=node.id,
                    kind=NotEvaluableKind.RESOURCE,
                    reason=NotEvaluableReason.PROPERTIES_UNREADABLE,
                    detail=unreadable.detail or unreadable.reason.explanation,
                )
            )
    return entries


def _list_not_evaluable(report: ThreatReport, entries: Iterable[NotEvaluable]) -> None:
    """Add entries to ``report.not_evaluable``: each once, in the order the report keeps.

    That order is by address, kind and reason, whoever adds an entry and when.
    """
    listed = {*report.not_evaluable, *entries}
    report.not_evaluable = sorted(
        listed,
        key=lambda entry: (entry.address, entry.kind.value, entry.reason.value, entry.detail),
    )


def _hash_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:12]


def _boundary_severity(src_zone: str, tgt_zone: str) -> Severity:
    """Higher severity for more sensitive boundary crossings."""
    high_risk = {
        ("internet", "private"),
        ("internet", "data"),
        ("dmz", "data"),
        ("internet", "management"),
    }
    pair = (src_zone, tgt_zone)
    reverse = (tgt_zone, src_zone)
    if pair in high_risk or reverse in high_risk:
        return Severity.HIGH
    return Severity.MEDIUM

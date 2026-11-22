"""The access phase of the engine: what it adds to a report, and what it leaves alone."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.test_access_fakes import CATALOG, Stack
from tests.test_agentcore.test_access_shapes import shared_wildcard_role
from threatcode.agentcore import access_adapters, access_phase
from threatcode.agentcore.normalize import PROBLEM_FACT, TC_KEY
from threatcode.engine.hybrid import NOT_EVALUABLE_RULE_ID, HybridEngine
from threatcode.iam.roles import RoleAssembly
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import ROLE_NOT_EVALUABLE_RULE_ID, ThreatSource
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedOutput, ParsedResource

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def graph_of(*resources: ParsedResource) -> InfraGraph:
    return InfraGraph.from_parsed(ParsedOutput(resources=list(resources), format_type="test"))


def wired(monkeypatch: pytest.MonkeyPatch, stack: Stack) -> InfraGraph:
    """The graph of a stack with the parts of the other streams stood in for."""
    monkeypatch.setattr(access_adapters, "default_catalog", lambda: CATALOG)
    monkeypatch.setattr(access_adapters, "RoleArns", stack.arns)
    graph = stack.graph()
    # What stream ROLES adds to a graph
    graph.roles = stack.roles()  # type: ignore[attr-defined]
    return graph


class TestWithoutAgentCore:
    @pytest.mark.parametrize(
        "fixture",
        [
            "terraform/simple_s3.plan.json",
            "terraform/multi_service_insecure.plan.json",
            "cloudformation/insecure_stack.yml",
        ],
    )
    def test_a_report_about_other_resources_is_what_it_was(self, fixture: str) -> None:
        path = FIXTURES / fixture
        graph = InfraGraph.from_parsed(detect_and_parse(path))

        report = HybridEngine().analyze(graph)

        assert not [threat for threat in report.threats if threat.source is ThreatSource.PATH]
        assert report.agent_blast_radius == []
        assert report.not_evaluable == []
        assert not report.incomplete
        assert set(report.to_dict()) == {
            "version",
            "timestamp",
            "input_file",
            "scanned_resources",
            "summary",
            "total_threats",
            "threats",
        }

    def test_the_phase_adds_nothing_and_returns_nothing(self) -> None:
        graph = graph_of(ParsedResource("aws_s3_bucket", "aws_s3_bucket.a", "a", "aws", {}))
        report = ThreatReport()

        assert access_phase.run(graph, report) == []
        assert (report.threats, report.agent_blast_radius, report.not_evaluable) == ([], [], [])


class TestWhatWasNotEvaluated:
    def test_a_resource_whose_properties_could_not_be_read_is_listed(self) -> None:
        unreadable: Any = ["QueueName", "jobs"]
        graph = graph_of(
            ParsedResource("aws_sqs_queue", "Queue", "Queue", "aws", unreadable),
            ParsedResource("aws_s3_bucket", "Bucket", "Bucket", "aws", {}),
        )

        report = HybridEngine().analyze(graph)

        (gap,) = report.not_evaluable
        assert (gap.address, gap.kind, gap.reason) == (
            "Queue",
            NotEvaluableKind.RESOURCE,
            NotEvaluableReason.PROPERTIES_UNREADABLE,
        )
        assert gap.detail
        assert report.incomplete
        # The finding the engine raises for it is still there
        assert [
            threat.resource_address
            for threat in report.threats
            if threat.rule_id == NOT_EVALUABLE_RULE_ID
        ] == ["Queue"]
        assert report.to_dict()["not_evaluable"] == [gap.to_dict()]

    def test_a_resource_the_normalizer_failed_on_is_listed(self) -> None:
        facts = {"kind": "memory", PROBLEM_FACT: "the encryption block is not a mapping"}
        graph = graph_of(
            ParsedResource("aws_bedrockagentcore_memory", "M", "M", "aws", {TC_KEY: facts})
        )

        assert access_phase.resource_gaps(graph) == [
            NotEvaluable(
                "M",
                NotEvaluableKind.RESOURCE,
                NotEvaluableReason.NORMALIZATION_FAILED,
                "the encryption block is not a mapping",
            )
        ]

    def test_what_a_report_already_lists_is_kept_and_listed_once(self) -> None:
        known = NotEvaluable(
            "Queue", NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE
        )
        earlier = NotEvaluable(
            "Alpha", NotEvaluableKind.RESOURCE, NotEvaluableReason.RESOLUTION_TRUNCATED
        )
        unreadable: Any = "text"
        graph = graph_of(ParsedResource("aws_sqs_queue", "Queue", "Queue", "aws", unreadable))
        report = ThreatReport(not_evaluable=[known, earlier])

        access_phase.run(graph, report)

        assert [(gap.address, gap.reason.value) for gap in report.not_evaluable] == [
            ("Alpha", "resolution_truncated"),
            ("Queue", "properties_unreadable"),
        ]


class TestWithAgents:
    def test_the_paths_the_role_findings_and_the_blast_radius_are_on_the_report(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        graph = wired(monkeypatch, shared_wildcard_role())

        report = HybridEngine().analyze(graph, input_file="stack.json")

        found = [threat for threat in report.threats if threat.source is ThreatSource.PATH]
        assert len(found) == 15
        assert sum(1 for threat in found if threat.path is not None) == 10
        assert [radius.agent for radius in report.agent_blast_radius] == [
            "BillingRuntime",
            "SupportRuntime",
        ]
        assert report.not_evaluable == []
        data = report.to_dict()
        assert len(data["agent_blast_radius"]) == 2
        assert "not_evaluable" not in data

    def test_the_threats_of_the_analysis_come_after_the_rule_and_boundary_threats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        graph = wired(monkeypatch, shared_wildcard_role())

        report = HybridEngine().analyze(graph)

        sources = [threat.source for threat in report.threats]
        first = sources.index(ThreatSource.PATH)
        assert set(sources[first:]) == {ThreatSource.PATH}
        assert ThreatSource.PATH not in sources[:first]

    def test_the_log_counts_them(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        graph = wired(monkeypatch, shared_wildcard_role())

        with caplog.at_level(logging.INFO, logger="threatcode.engine.hybrid"):
            HybridEngine().analyze(graph)

        (line,) = [record.getMessage() for record in caplog.records if "complete" in record.msg]
        assert "path=15, llm=0)" in line

    def test_a_role_whose_policy_lies_outside_the_input_is_listed_and_the_scan_is_complete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stack = Stack()
        stack.role("NotesRole", opaque=("the policy is a parameter of the stack",))
        stack.runtime("NotesRuntime", "NotesRole")
        graph = wired(monkeypatch, stack)

        report = HybridEngine().analyze(graph)

        assert [(gap.address, gap.kind, gap.reason) for gap in report.not_evaluable] == [
            ("NotesRole", NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE)
        ]
        # No scan of this input can read the policy: reported, and not an incomplete scan
        assert not report.incomplete
        assert [
            threat.rule_id for threat in report.threats if threat.source is ThreatSource.PATH
        ] == [ROLE_NOT_EVALUABLE_RULE_ID]
        assert report.agent_blast_radius[0].not_evaluable == tuple(report.not_evaluable)

    def test_a_role_that_is_in_the_input_and_was_not_analyzed_makes_the_report_incomplete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stack = Stack()
        stack.role("NotesRole", gaps=(NotEvaluableReason.EVALUATION_LIMIT,))
        stack.runtime("NotesRuntime", "NotesRole")
        graph = wired(monkeypatch, stack)

        report = HybridEngine().analyze(graph)

        assert [(gap.address, gap.reason) for gap in report.not_evaluable] == [
            ("NotesRole", NotEvaluableReason.EVALUATION_LIMIT)
        ]
        assert report.incomplete
        assert report.unanalyzed() == report.not_evaluable


class TestBeforeTheOtherStreamsLand:
    def test_a_graph_without_a_role_assembly_has_no_roles(self) -> None:
        class Bare:
            """A graph as it was before the role stream: it carries no assembly."""

        bare: Any = Bare()

        assert access_adapters.graph_roles(bare) == RoleAssembly()
        assert isinstance(access_adapters.graph_roles(shared_wildcard_role().graph()), RoleAssembly)

    def test_a_role_assembly_on_the_graph_is_used(self) -> None:
        stack = shared_wildcard_role()
        graph = stack.graph()
        graph.roles = stack.roles()  # type: ignore[attr-defined]

        assert access_adapters.graph_roles(graph) is graph.roles  # type: ignore[attr-defined]

    def test_something_else_under_that_name_is_not_taken_for_one(self) -> None:
        graph = shared_wildcard_role().graph()
        graph.roles = ["AgentRole"]  # type: ignore[attr-defined]

        assert access_adapters.graph_roles(graph) == RoleAssembly()

    def test_the_catalog_is_empty_until_the_knowledge_stream_lands(self) -> None:
        catalog = access_adapters.default_catalog()

        if not list(catalog.capabilities()):
            assert catalog.get("memory.read") is None

    def test_an_agent_is_still_listed_and_its_role_reported_as_not_known(self) -> None:
        graph = shared_wildcard_role().graph()

        report = HybridEngine().analyze(graph)

        assert [radius.agent for radius in report.agent_blast_radius] == [
            "BillingRuntime",
            "SupportRuntime",
        ]
        assert {gap.reason for gap in report.not_evaluable} == {
            NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
        }
        found = [threat for threat in report.threats if threat.source is ThreatSource.PATH]
        assert {threat.rule_id for threat in found} == {ROLE_NOT_EVALUABLE_RULE_ID}

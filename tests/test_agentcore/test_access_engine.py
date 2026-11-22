"""The access phase of the engine: what it adds to a report, and what it leaves alone."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.test_access_fakes import CATALOG, Stack
from tests.test_agentcore.test_access_shapes import shared_wildcard_role
from threatcode.agentcore import (
    access_adapters,
    access_paths,
    access_phase,
    access_reach,
    access_threats,
)
from threatcode.agentcore.normalize import PROBLEM_FACT, TC_KEY
from threatcode.cli import cli
from threatcode.engine.hybrid import NOT_EVALUABLE_RULE_ID, HybridEngine
from threatcode.iam.roles import RoleAssembly
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import (
    ROLE_NOT_EVALUABLE_RULE_ID,
    UNSCOPED_GRANT_RULE_PREFIX,
    Severity,
    Threat,
    ThreatSource,
)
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


SHARED = FIXTURES / "agentcore" / "shared_wildcard_role" / "template.json"
BILLING = "BillingAgentRuntimeB8EACD0B"
SUPPORT = "SupportAgentRuntime36676EF7"
AGENT_ROLE = "AgentRoleF4A42D6B"


class InjectedError(RuntimeError):
    """What a defect of the analysis raises in these tests."""


def failing(*_: Any, **__: Any) -> Any:
    raise InjectedError("injected for the test")


def shared() -> InfraGraph:
    return InfraGraph.from_parsed(detect_and_parse(SHARED))


def other_threats(report: ThreatReport) -> list[tuple[str, str]]:
    """What the phases before the access phase found: rule and boundary threats."""
    return sorted(
        (threat.rule_id, threat.resource_address)
        for threat in report.threats
        if threat.source is not ThreatSource.PATH
    )


def not_analyzed(report: ThreatReport) -> dict[str, list[str]]:
    """The addresses whose analysis failed, each with the details of its gaps."""
    found: dict[str, list[str]] = {}
    for gap in report.not_evaluable:
        if gap.reason is NotEvaluableReason.ANALYSIS_ERROR:
            assert gap.kind is NotEvaluableKind.ROLE
            found.setdefault(gap.address, []).append(gap.detail)
    return found


def info_findings(report: ThreatReport) -> set[str]:
    return {
        threat.resource_address
        for threat in report.threats
        if threat.rule_id == ROLE_NOT_EVALUABLE_RULE_ID and threat.severity == Severity.INFO
    }


@pytest.fixture(scope="module")
def clean() -> ThreatReport:
    """The report of the shared role fixture when nothing fails."""
    return HybridEngine().analyze(shared())


class TestAFailureInThePhase:
    """A defect in the access phase is a gap every report shows (review, item 6).

    Each test injects a fault at one stage of the phase and runs the real engine on a
    real template. Whatever fails, the scan does not crash, the findings of the other
    phases are all there, and the report is incomplete: it never reads as clean.
    """

    # Where the analysis as a whole can fail: nothing is known of any agent then
    WHOLE = [
        (access_adapters, "default_catalog"),
        (access_adapters, "graph_roles"),
        (access_paths, "analysis_premises"),
        (access_adapters, "resource_policies"),
        (access_paths, "RoleReaches"),
        (access_paths, "_Walker"),
    ]

    @pytest.mark.parametrize(
        ("module", "name"), WHOLE, ids=[f"{module.__name__}.{name}" for module, name in WHOLE]
    )
    def test_a_failure_of_the_analysis_lists_every_agent_as_not_analyzed(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport, module: Any, name: str
    ) -> None:
        monkeypatch.setattr(module, name, failing)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert report.incomplete
        gaps = not_analyzed(report)
        assert sorted(gaps) == [BILLING, SUPPORT]
        for details in gaps.values():
            assert details == ["the access analysis failed: InjectedError: injected for the test"]
        # One finding of severity info per agent, so that every format shows the gap
        assert info_findings(report) == {BILLING, SUPPORT}
        assert [(radius.agent, radius.truncated) for radius in report.agent_blast_radius] == [
            (BILLING, True),
            (SUPPORT, True),
        ]
        assert all(radius.reach == () for radius in report.agent_blast_radius)
        assert all(radius.not_evaluable for radius in report.agent_blast_radius)
        # Nothing was worked out, so nothing is claimed
        assert not [threat for threat in report.threats if threat.path is not None]

    def test_when_the_entry_points_cannot_be_read_every_agent_is_named_by_its_kind(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        monkeypatch.setattr(access_paths, "entry_points", failing)
        monkeypatch.setattr(access_phase, "entry_points", failing)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert report.incomplete
        assert sorted(not_analyzed(report)) == [BILLING, SUPPORT]
        assert info_findings(report) == {BILLING, SUPPORT}

    def test_a_failure_on_one_role_leaves_the_other_roles_and_agents_as_they_are(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        evaluate = access_reach.RoleReaches._capability

        def on_one_role(self: Any, asked: Any, capability: Any) -> Any:
            if asked.role.address == AGENT_ROLE and capability.id == "memory.write":
                raise InjectedError("injected for the test")
            return evaluate(self, asked, capability)

        monkeypatch.setattr(access_reach.RoleReaches, "_capability", on_one_role)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert report.incomplete
        assert list(not_analyzed(report)) == [AGENT_ROLE]
        # What was worked out before the failure is reported, and it is a lower bound
        found = {threat.path.capability for threat in report.threats if threat.path is not None}
        assert "runtime.invoke" in found and "memory.read" in found
        assert "memory.write" not in found

    def test_a_path_that_cannot_be_written_takes_no_other_finding_with_it(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        write = access_threats._path_threat

        def one_fails(path: Any, *rest: Any) -> Threat:
            if path.entry == BILLING and path.capability == "memory.read":
                raise InjectedError("injected for the test")
            return write(path, *rest)

        monkeypatch.setattr(access_threats, "_path_threat", one_fails)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        written = [threat for threat in report.threats if threat.path is not None]
        assert len(written) == 9
        assert report.incomplete
        (detail,) = not_analyzed(report)[BILLING]
        assert detail.startswith("writing the finding for memory.read on ")
        assert detail.endswith("failed: InjectedError: injected for the test")
        assert info_findings(report) == {BILLING}
        # The role-level findings and the blast radius are as they were
        assert (
            len([t for t in report.threats if t.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)])
            == 5
        )
        assert report.agent_blast_radius == clean.agent_blast_radius

    def test_a_role_level_finding_that_cannot_be_written_is_a_gap_of_its_role(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        monkeypatch.setattr(access_threats, "_unscoped_threat", failing)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert len([threat for threat in report.threats if threat.path is not None]) == 10
        assert report.incomplete
        assert len(not_analyzed(report)[AGENT_ROLE]) == 1
        assert "the unscoped grant of" in not_analyzed(report)[AGENT_ROLE][0]
        assert info_findings(report) == {AGENT_ROLE}

    def test_when_the_finding_about_a_gap_cannot_be_written_the_gap_is_still_listed(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        monkeypatch.setattr(access_paths, "analysis_premises", failing)
        monkeypatch.setattr(access_threats, "_not_evaluable_threat", failing)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert info_findings(report) == set()
        # The list is what the exit code reads, and it holds both agents
        assert sorted(not_analyzed(report)) == [BILLING, SUPPORT]
        assert report.incomplete

    def test_a_resource_the_check_fails_on_is_listed_as_not_evaluated(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        check = access_phase.could_not_be_read

        def on_one_resource(node: Any) -> Any:
            if node.id == BILLING:
                raise InjectedError("injected for the test")
            return check(node)

        monkeypatch.setattr(access_phase, "could_not_be_read", on_one_resource)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert len([threat for threat in report.threats if threat.path is not None]) == 10
        assert [
            (gap.address, gap.kind, gap.reason, gap.detail) for gap in report.not_evaluable
        ] == [
            (
                BILLING,
                NotEvaluableKind.RESOURCE,
                NotEvaluableReason.PROPERTIES_UNREADABLE,
                "the resource could not be checked: InjectedError: injected for the test",
            )
        ]
        assert report.incomplete

    def test_a_failure_nothing_accounts_for_still_leaves_the_scan_incomplete(
        self, monkeypatch: pytest.MonkeyPatch, clean: ThreatReport
    ) -> None:
        monkeypatch.setattr(access_threats, "render_each", failing)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert sorted(not_analyzed(report)) == [BILLING, SUPPORT]
        assert report.incomplete

    def test_a_graph_without_an_agent_has_nothing_that_was_not_analyzed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(access_adapters, "default_catalog", failing)
        graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / "terraform/simple_s3.plan.json"))

        report = HybridEngine().analyze(graph)

        # No agent, so there was nothing to analyze: the report is what it always was
        assert report.not_evaluable == [] and report.agent_blast_radius == []
        assert not report.incomplete

    def test_the_scan_ends_with_the_exit_code_of_an_incomplete_scan(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(access_paths, "analysis_premises", failing)
        code = 0
        try:
            cli.main(
                args=["scan", str(SHARED), "--no-llm"],
                prog_name="threatcode",
                standalone_mode=False,
            )
        except SystemExit as exit_:
            code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()

        assert code == 3
        assert BILLING in captured.err and SUPPORT in captured.err
        assert "2 agents, 0 attack paths, 2 roles not evaluable" in captured.err

    def test_the_phase_itself_never_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(access_threats, "render_each", failing)
        monkeypatch.setattr(access_phase, "_not_analyzed", failing)
        report = ThreatReport()

        assert access_phase.run(shared(), report) == []
        (gap,) = report.not_evaluable
        assert gap.reason is NotEvaluableReason.ANALYSIS_ERROR and report.incomplete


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

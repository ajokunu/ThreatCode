"""The access phase of the engine: what it adds to a report, and what it leaves alone."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope, resolved_graph, resolved_output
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
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.roles import RoleAssembly
from threatcode.ir._build import Unknowns
from threatcode.ir.attributes import Resolution, StandIn
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import UnknownReason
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
from threatcode.parsers._cfn_properties import RAW_KEY
from threatcode.parsers.base import ParsedResource

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def graph_of(*resources: ParsedResource) -> InfraGraph:
    return resolved_graph(resources)


def graph_with_unreadable(address: str, *resources: ParsedResource) -> InfraGraph:
    """A graph whose input holds a resource that cannot be read: 1.0.0 skips it, and the
    input's resolution holds a stand-in for it, unknown as a whole (``StandIn``)."""
    resolved = Unknowns(address).whole(UnknownReason.MALFORMED_INPUT, "Properties: [..]")
    stand_in = StandIn(
        address, "AWS::SQS::Queue", "aws_sqs_queue", Resolution(address=address, resolved=resolved)
    )
    parsed = resolved_output(resources, "cloudformation")
    assert parsed.resolution is not None
    parsed.resolution.stand_ins.append(stand_in)
    return InfraGraph.from_parsed(parsed)


def wired(monkeypatch: pytest.MonkeyPatch, stack: Stack) -> InfraGraph:
    """The graph of a stack with the parts of the other streams stood in for."""
    monkeypatch.setattr(access_adapters, "default_catalog", lambda: CATALOG)
    # The engine hands the ARNs the nodes of the graph; the stand-in has no use for them
    monkeypatch.setattr(access_adapters, "RoleArns", lambda _nodes=None: stack.arns())
    graph = stack.infra_graph()
    # What the role pass adds to the input
    only_scope(graph).roles = stack.roles()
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

        assert not [threat for threat in report.threats if threat.source is ThreatSource.AGENT_PATH]
        assert report.agent_blast_radius == []
        assert report.not_evaluable == []
        assert not report.incomplete
        assert set(report.to_dict()) == {
            "schema_version",
            "version",
            "timestamp",
            "input_file",
            "scanned_resources",
            "summary",
            "total_threats",
            "threats",
            "attack_paths",
            "coverage",
        }

    def test_the_phase_adds_nothing_and_returns_nothing(self) -> None:
        graph = graph_of(ParsedResource("aws_s3_bucket", "aws_s3_bucket.a", "a", "aws", {}))
        report = ThreatReport()

        assert access_phase.run(graph, report) == []
        assert (report.threats, report.agent_blast_radius, report.not_evaluable) == ([], [], [])


class TestWhatWasNotEvaluated:
    def test_a_resource_whose_properties_could_not_be_read_is_listed(self) -> None:
        graph = graph_with_unreadable(
            "Queue", ParsedResource("aws_s3_bucket", "Bucket", "Bucket", "aws", {})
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
        assert report.to_dict()["not_evaluable"] == [gap.to_dict()]

    def test_a_resource_the_normalizer_failed_on_is_listed(self) -> None:
        facts = {"kind": "memory", PROBLEM_FACT: "the encryption block is not a mapping"}
        graph = graph_of(
            ParsedResource("aws_bedrockagentcore_memory", "M", "M", "aws", {TC_KEY: facts})
        )

        assert access_phase.resource_gaps(only_scope(graph)) == [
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
        graph = graph_with_unreadable("Queue")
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

        found = [threat for threat in report.threats if threat.source is ThreatSource.AGENT_PATH]
        assert len(found) == 15
        assert sum(1 for threat in found if threat.agent_path is not None) == 10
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
        first = sources.index(ThreatSource.AGENT_PATH)
        assert set(sources[first:]) == {ThreatSource.AGENT_PATH}
        assert ThreatSource.AGENT_PATH not in sources[:first]

    def test_the_log_counts_them(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        graph = wired(monkeypatch, shared_wildcard_role())

        with caplog.at_level(logging.INFO, logger="threatcode.engine.hybrid"):
            HybridEngine().analyze(graph)

        (line,) = [record.getMessage() for record in caplog.records if "complete" in record.msg]
        assert "agent path=15, llm=0)" in line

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
            threat.rule_id for threat in report.threats if threat.source is ThreatSource.AGENT_PATH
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
        assert [e for e in report.not_evaluable if e.leaves_scan_incomplete] == report.not_evaluable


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
        if threat.source is not ThreatSource.AGENT_PATH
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
        assert not [threat for threat in report.threats if threat.agent_path is not None]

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
        found = {
            threat.agent_path.capability
            for threat in report.threats
            if threat.agent_path is not None
        }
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
        written = [threat for threat in report.threats if threat.agent_path is not None]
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
        assert len([threat for threat in report.threats if threat.agent_path is not None]) == 10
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
        check = access_adapters.could_not_be_read

        def on_one_resource(node: Any) -> Any:
            if node.id == BILLING:
                raise InjectedError("injected for the test")
            return check(node)

        monkeypatch.setattr(access_adapters, "could_not_be_read", on_one_resource)

        report = HybridEngine().analyze(shared())

        assert other_threats(report) == other_threats(clean)
        assert len([threat for threat in report.threats if threat.agent_path is not None]) == 10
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
            # Without standalone mode click returns the code ctx.exit was given
            returned = cli.main(
                args=["scan", str(SHARED), "--no-llm"],
                prog_name="threatcode",
                standalone_mode=False,
            )
            code = returned if isinstance(returned, int) else 0
        except SystemExit as exit_:
            code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()

        # 1.0.0's exit code of an input error (step 10; the branch's 3)
        assert code == 2
        assert BILLING in captured.err and SUPPORT in captured.err
        assert "2 agents, 0 agent paths, 2 roles not evaluable" in captured.err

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
        graph = shared_wildcard_role().infra_graph()

        report = HybridEngine().analyze(graph)

        assert [radius.agent for radius in report.agent_blast_radius] == [
            "BillingRuntime",
            "SupportRuntime",
        ]
        assert {gap.reason for gap in report.not_evaluable} == {
            NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
        }
        found = [threat for threat in report.threats if threat.source is ThreatSource.AGENT_PATH]
        assert {threat.rule_id for threat in found} == {ROLE_NOT_EVALUABLE_RULE_ID}


# -- Properties built to be expensive ------------------------------------------------------------


class Counted(list[Any]):
    """A list that counts how often it is looked into, and stops a walk that never ends.

    A walk that looks into a shared value once for every way that leads to it looks
    into the lists of an alias bomb 2 ** 40 times. Past ``LIMIT`` looks the walk is
    stopped with an error, so a test of it fails where it would otherwise never return.
    """

    looks = 0
    LIMIT = 100_000

    def __iter__(self) -> Any:
        Counted.looks += 1
        if Counted.looks > Counted.LIMIT:
            raise AssertionError("the properties were walked more often than they hold values")
        return super().__iter__()


@pytest.fixture
def counted() -> type[Counted]:
    Counted.looks = 0
    return Counted


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def partition_bound(graph: InfraGraph) -> object:
    from threatcode.agentcore import access
    from threatcode.iam.roles import PARTITION_REFERENCE

    premises = access.analysis_premises(only_scope(graph))
    bound = {binding.ref: binding.text for binding in premises.bindings}
    return bound.get(PARTITION_REFERENCE)


class TestPropertiesBuiltToBeExpensive:
    """The access phase costs what the properties hold in memory, however they are shaped.

    The value goes into the template's raw properties (``_cfn``), which the analysis reads
    (``access_scope.ScopeNode``).

    Properties that a caller hands over without copying them can share one value many
    times over (a YAML alias bomb is 41 lists that read as 2 ** 40 leaves), nest it to
    any depth, or contain themselves. The one place of the phase that reads every
    property is where it asks which partition the input names
    (``threatcode.iam.roles.deployment_partition``, which role assembly asks as well).
    Each test puts such a value into the properties of the nodes of a real graph and
    runs the engine; the phase must end, analyze every agent, and read each list once.
    """

    # The phase takes a tenth of a second on this input; the bound is there to fail a
    # run that does not end, and is far above what a busy machine needs
    SECONDS = 60.0

    def _run(self, engine: HybridEngine, graph: InfraGraph) -> ThreatReport:
        """The access phase alone: the parsers hand 1.0.0's phases plain trees only."""
        import time

        start = time.perf_counter()
        report = ThreatReport()
        access_phase.run(graph, report)
        assert time.perf_counter() - start < self.SECONDS
        return report

    def test_a_value_shared_many_times_over_is_read_once(
        self, engine: HybridEngine, clean: ThreatReport, counted: type[Counted]
    ) -> None:
        """41 lists in memory, 2 ** 40 leaves for a walk that does not know it was there."""
        bomb: Any = counted(["arn:aws-cn:s3:::elsewhere"])
        for _ in range(40):
            bomb = counted([bomb, bomb])
        graph = shared()
        for node in graph.nodes.values():
            node.properties[RAW_KEY]["Tags"] = bomb

        report = self._run(engine, graph)

        assert not_analyzed(report) == {}
        assert [entry.agent for entry in report.agent_blast_radius] == [
            entry.agent for entry in clean.agent_blast_radius
        ]
        assert partition_bound(graph) == "aws-cn"
        # Each of the 41 lists once per reading of the properties, not once per leaf
        assert counted.looks <= 41 * 8

    def test_a_wide_graph_of_shared_values_is_read_once(
        self, engine: HybridEngine, clean: ThreatReport, counted: type[Counted]
    ) -> None:
        """Many values that each hold all the others before them, on every node."""
        shared_values: list[Any] = [counted(["arn:aws-us-gov:s3:::elsewhere"])]
        for _ in range(300):
            shared_values.append(counted(shared_values))
        graph = shared()
        for node in graph.nodes.values():
            node.properties[RAW_KEY]["Tags"] = {
                "All": shared_values,
                "Again": counted(shared_values),
            }

        report = self._run(engine, graph)

        assert not_analyzed(report) == {}
        assert len(report.agent_blast_radius) == len(clean.agent_blast_radius)
        assert partition_bound(graph) == "aws-us-gov"
        assert counted.looks <= 302 * 8

    def test_a_value_nested_deeper_than_the_interpreter_recurses_is_read(
        self, engine: HybridEngine, clean: ThreatReport
    ) -> None:
        deep: Any = ["arn:aws-cn:s3:::at-the-bottom"]
        for _ in range(100_000):
            deep = [deep]
        graph = shared()
        next(iter(graph.nodes.values())).properties[RAW_KEY]["Tags"] = deep

        report = self._run(engine, graph)

        assert not_analyzed(report) == {}
        assert len(report.agent_blast_radius) == len(clean.agent_blast_radius)
        # The ARN at the bottom was reached: it is the one partition the input names
        assert partition_bound(graph) == "aws-cn"

    def test_properties_that_contain_themselves_are_read_once(
        self, engine: HybridEngine, clean: ThreatReport, counted: type[Counted]
    ) -> None:
        loop: Any = counted(["arn:aws-cn:s3:::elsewhere"])
        loop.append(loop)
        loop.append({"Self": loop, "Items": counted([loop, loop])})
        graph = shared()
        for node in graph.nodes.values():
            node.properties[RAW_KEY]["Tags"] = loop

        report = self._run(engine, graph)

        assert not_analyzed(report) == {}
        assert len(report.agent_blast_radius) == len(clean.agent_blast_radius)
        assert partition_bound(graph) == "aws-cn"
        assert counted.looks <= 2 * 8

    def test_the_findings_are_what_they_are_without_the_expensive_value(
        self, engine: HybridEngine, clean: ThreatReport, counted: type[Counted]
    ) -> None:
        """The value names no partition and no resource: nothing about the agents changes."""
        bomb: Any = counted(["no ARN here"])
        for _ in range(40):
            bomb = counted([bomb, bomb])
        graph = shared()
        for node in graph.nodes.values():
            node.properties[RAW_KEY]["Tags"] = bomb

        report = self._run(engine, graph)

        def paths(found: ThreatReport) -> list[tuple[str, str]]:
            return sorted(
                (t.rule_id, t.id) for t in found.threats if t.source is ThreatSource.AGENT_PATH
            )

        assert paths(report) == paths(clean)
        assert not_analyzed(report) == {}


# -- A fact key that the configuration of a plan assigns -----------------------------------------


def said_of(engine: HybridEngine, graph: InfraGraph) -> dict[str, Any]:
    """What a scan says: the edges of the graph and every threat, by rule and resource."""
    report = engine.analyze(graph)
    return {
        "edges": sorted(
            (edge.source, edge.target, edge.edge_type.value, edge.crosses_trust_boundary)
            for edge in graph.edges
        ),
        "threats": sorted(
            (threat.rule_id or threat.source.value, threat.resource_address, threat.title)
            for threat in report.threats
        ),
        "paths": sorted(t.id for t in report.threats if t.source is ThreatSource.AGENT_PATH),
    }


class TestAFactKeyTheConfigurationAssigns:
    """``_tc`` holds derived facts. An input that writes one states no fact.

    The values under a ``_tc`` of the input are dropped by the normalizer. In a
    Terraform plan the configuration can assign the key as well, with an expression
    that reads another resource. The plan parser takes such an argument out before the
    resolver reads the configuration, so the resolution gets no dependency from it and
    the analysis no fact. 1.0.0's reference extraction reads the plan as it is: the
    expression stays in the references and makes 1.0.0's dependency edge, as on 1.0.0,
    because an edge is not a fact (amendment A14 c of plans/port-1.0.0.md, as decided
    for a template in ``test_reserved_keys``).
    """

    GATEWAY = "anonymous_gateway"
    ROLE = "aws_iam_role.gateway"
    TARGET = "aws_bedrockagentcore_gateway_target.partner_tools"
    # The edges 1.0.0 (add7139) makes of the planted plan, the role's edge to the target
    # among them
    EDGES_1_0_0: tuple[tuple[str, str, str], ...] = (
        ("aws_bedrockagentcore_gateway.tools", "aws_iam_role.gateway", "dependency"),
        ("aws_bedrockagentcore_gateway.tools", "aws_iam_role.gateway", "iam_binding"),
        (TARGET, "aws_bedrockagentcore_gateway.tools", "dependency"),
        ("aws_iam_role.gateway", TARGET, "dependency"),
        ("aws_iam_role.gateway", "aws_iam_role_policy.gateway", "iam_binding"),
        ("aws_iam_role_policy.gateway", "aws_iam_role.gateway", "dependency"),
        ("aws_iam_role_policy.gateway", "aws_iam_role.gateway", "iam_binding"),
    )

    @staticmethod
    def _plan(name: str) -> dict[str, Any]:
        from tests.test_agentcore import test_normalize_support as support

        return support.loaded(name, "plan.json")

    @staticmethod
    def _graph(plan: dict[str, Any], *, resolve: bool = True) -> InfraGraph:
        from threatcode.parsers.terraform_plan import TerraformPlanParser

        return InfraGraph.from_parsed(TerraformPlanParser(resolve=resolve).parse(plan))

    def _planted(self) -> dict[str, Any]:
        """The role is given a ``_tc`` that reads the target: a read the stack does not have."""
        plan = self._plan(self.GATEWAY)
        reads = {"references": [f"{self.TARGET}.target_id", self.TARGET]}
        for resource in plan["configuration"]["root_module"]["resources"]:
            if resource["address"] == self.ROLE:
                resource["expressions"][TC_KEY] = reads
        for resource in plan["planned_values"]["root_module"]["resources"]:
            if resource["address"] == self.ROLE:
                resource["values"][TC_KEY] = {"kind": "runtime", "inbound_auth": "none"}
        for change in plan["resource_changes"]:
            if change["address"] == self.ROLE:
                change["change"]["after_unknown"][TC_KEY] = True
        return plan

    @staticmethod
    def _agentcore(said: dict[str, Any]) -> list[Any]:
        """The findings of the AgentCore rules and of the agent analysis."""
        return [
            threat
            for threat in said["threats"]
            if threat[0].startswith("AGENTCORE_") or threat[0] == ThreatSource.AGENT_PATH.value
        ]

    def test_it_states_no_fact_and_keeps_1_0_0s_edge(self, engine: HybridEngine) -> None:
        from threatcode.parsers.terraform_plan import TerraformPlanParser

        clean = said_of(engine, self._graph(self._plan(self.GATEWAY)))
        output = TerraformPlanParser(resolve=True).parse(self._planted())
        graph = InfraGraph.from_parsed(output)
        planted = said_of(engine, graph)

        assert self._agentcore(planted) == self._agentcore(clean)
        assert planted["paths"] == clean["paths"]
        assert sorted((e.source, e.target, e.edge_type.value) for e in graph.edges) == sorted(
            self.EDGES_1_0_0
        )
        (role,) = [resource for resource in output.resources if resource.address == self.ROLE]
        assert role.references[TC_KEY] == [self.TARGET]
        assert role.resolution is not None
        assert self.TARGET not in role.resolution.dependencies
        assert not [path for path in role.resolution.reads if str(path[0]).startswith(TC_KEY)]

    def test_the_edges_are_those_without_the_resolution(self) -> None:
        resolved = self._graph(self._planted())
        unresolved = self._graph(self._planted(), resolve=False)
        assert sorted((e.source, e.target, e.edge_type.value) for e in resolved.edges) == sorted(
            (e.source, e.target, e.edge_type.value) for e in unresolved.edges
        )

    def test_a_real_argument_that_reads_the_same_resource_is_still_a_dependency(self) -> None:
        """The control: the read counts when an argument of the resource makes it."""
        plan = self._plan(self.GATEWAY)
        for resource in plan["configuration"]["root_module"]["resources"]:
            if resource["address"] == self.ROLE:
                resource["expressions"]["description"] = {
                    "references": [f"{self.TARGET}.target_id", self.TARGET]
                }

        graph = self._graph(plan)

        assert (self.ROLE, self.TARGET) in {(edge.source, edge.target) for edge in graph.edges}

    def test_it_adds_nothing_inside_a_module_either(self, engine: HybridEngine) -> None:
        plan = self._plan("nested_module")
        planted = self._plan("nested_module")
        agent = planted["configuration"]["root_module"]["module_calls"]["agent"]["module"]
        inner = agent["module_calls"]["role"]["module"]
        (role,) = [r for r in inner["resources"] if r["address"] == "aws_iam_role.this"]
        key = "aws_kms_key.memory"
        role["expressions"][TC_KEY] = {"references": [f"{key}.arn", key]}
        (memory,) = [r for r in agent["resources"] if r["type"] == "aws_bedrockagentcore_memory"]
        memory["expressions"][TC_KEY] = {"references": ["var.name"]}

        assert said_of(engine, self._graph(planted)) == said_of(engine, self._graph(plan))

    def test_the_plan_that_was_handed_over_is_not_changed(self) -> None:
        import copy

        from threatcode.parsers import terraform_plan

        planted = self._planted()
        before = copy.deepcopy(planted)

        cleaned = terraform_plan._without_planted_arguments(planted)

        assert planted == before
        assert cleaned is not planted
        (role,) = [
            resource
            for resource in cleaned["configuration"]["root_module"]["resources"]
            if resource["address"] == self.ROLE
        ]
        assert TC_KEY not in role["expressions"] and "name" in role["expressions"]
        # Everything that holds no such key is shared, not copied
        assert cleaned["planned_values"] is planted["planned_values"]

    def test_a_plan_without_the_key_is_handed_on_as_it_is(self) -> None:
        from threatcode.parsers import terraform_plan

        for name in ("anonymous_gateway", "nested_module", "deployed_stack"):
            plan = self._plan(name)
            assert terraform_plan._without_planted_arguments(plan) is plan
        for odd in ({}, {"configuration": 5}, {"configuration": {"root_module": []}}):
            assert terraform_plan._without_planted_arguments(odd) is odd

    def test_a_module_that_many_calls_share_or_that_holds_itself_is_read_once(self) -> None:
        """A configuration built in memory: 60 calls of one module at every level, and a loop."""
        from threatcode.parsers import terraform_plan

        leaf: dict[str, Any] = {
            "resources": [{"address": "aws_a.x", "expressions": {TC_KEY: {"references": ["a.b"]}}}]
        }
        module: dict[str, Any] = leaf
        for _ in range(30):
            module = {"module_calls": {f"call{n}": {"module": module} for n in range(60)}}
        loop: dict[str, Any] = {"resources": [], "module_calls": {}}
        loop["module_calls"]["again"] = {"module": loop}
        module["module_calls"]["loop"] = {"module": loop}

        cleaned = terraform_plan._without_planted_arguments(
            {"configuration": {"root_module": module}}
        )

        found = cleaned["configuration"]["root_module"]
        for _ in range(30):
            found = found["module_calls"]["call0"]["module"]
        assert found["resources"] == [{"address": "aws_a.x", "expressions": {}}]
        assert leaf["resources"][0]["expressions"] != {}

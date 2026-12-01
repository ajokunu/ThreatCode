"""What a read of a deployed account did not return: the not-collected gaps.

A parser over what was collected from an account says that a read did not return its
answer with ``Gap.role_policies_not_collected`` (what IAM holds about one role, or about
every role) and ``Gap.resource_not_collected`` (a resource, an attribute of one, or a
list of resources). The tests here hold what each must do, on the plan of the
``deployed_stack`` fixture with gaps added the way such a parser adds them:

- the gap is typed: the two reasons carry what was not collected, and nothing else does;
- a role whose policies were not collected holds a policy that may allow and deny
  anything, so what it reaches is never definite, and the facts that rest on its own
  documents are unknown; a role the gap does not name is left as it was;
- a resource gap reaches no role;
- every gap is listed by name with ``NOT_COLLECTED``, also where no agent reaches it and
  where the graph holds nothing at all, and the scan is incomplete;
- ``threatcode scan`` ends with the scan-incomplete exit code and every output format
  that lists what was not evaluated names the subject and the reason.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.scope_support import only_scope, resolved_graph
from threatcode.agentcore.normalize import TC_KEY
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters import DEPRECATED_FORMATS
from threatcode.iam.policy import OpaquePolicy
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import Gap, GapReason, NotCollected
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableClass,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import ReachCertainty
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.terraform_plan import TerraformPlanParser
from threatcode.pipeline import EXIT_USAGE as EXIT_INCOMPLETE_SCAN
from threatcode.values import is_unknown

FIXTURE = "deployed_stack"
PLAN = "plan.json"
OPS_ROLE = "aws_iam_role.ops"
LEDGER_ROLE = "aws_iam_role.ledger"
OPS = "aws_bedrockagentcore_agent_runtime.ops"
LEDGER = "aws_bedrockagentcore_agent_runtime.ledger"
SECRET = "aws_secretsmanager_secret.ledger"
EVERY_ROLE = "(every role of the input)"
DENIED = "iam:GetAccountAuthorizationDetails was denied (AccessDenied)"
WHAT_IAM = "what IAM holds about the role"


def role_gap(role: str = OPS_ROLE) -> Gap:
    return Gap.role_policies_not_collected(role, WHAT_IAM, DENIED)


def resource_gap(subject: str = LEDGER) -> Gap:
    return Gap.resource_not_collected(
        subject, "the environment variables", "bedrock-agentcore:GetAgentRuntime was throttled"
    )


def parsed(*gaps: Gap) -> ParsedOutput:
    """The fixture's plan with ``gaps`` added, on a copy: the parsed plan is shared."""
    found = support.parsed(FIXTURE, PLAN)
    assert found.resolution is not None
    resolution = replace(found.resolution, gaps=[*found.resolution.gaps, *gaps])
    return replace(found, resolution=resolution)


def graph(*gaps: Gap) -> InfraGraph:
    return InfraGraph.from_parsed(parsed(*gaps))


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def scan(engine: HybridEngine, *gaps: Gap) -> ThreatReport:
    return engine.analyze(graph(*gaps), input_file=PLAN)


def listed(report: ThreatReport) -> set[tuple[str, NotEvaluableKind]]:
    return {
        (entry.address, entry.kind)
        for entry in report.not_evaluable
        if entry.reason is NotEvaluableReason.NOT_COLLECTED
    }


def secret_path_certainty(report: ThreatReport) -> ReachCertainty | None:
    for threat in report.threats:
        path = threat.agent_path
        if path is not None and path.entry == OPS and path.target == SECRET:
            return path.certainty
    return None


# -- The gap ---------------------------------------------------------------------------------


class TestTheGap:
    def test_a_role_gap_names_the_role_and_says_what_and_why(self) -> None:
        gap = role_gap()

        assert gap.reason is GapReason.POLICIES_NOT_COLLECTED
        assert gap.not_collected == NotCollected(OPS_ROLE, WHAT_IAM, DENIED)
        assert gap.detail == OPS_ROLE and gap.count == 1
        assert OPS_ROLE in gap.sentence and DENIED in gap.sentence
        assert gap.not_collected.detail == f"{WHAT_IAM} was not collected: {DENIED}"

    def test_a_role_gap_without_a_role_is_about_every_role(self) -> None:
        gap = role_gap("")

        assert gap.not_collected is not None and gap.not_collected.subject == ""
        assert gap.count == 0 and "every role" in gap.sentence

    def test_a_resource_gap_names_its_subject(self) -> None:
        gap = resource_gap()

        assert gap.reason is GapReason.NOT_COLLECTED
        assert gap.not_collected is not None and gap.not_collected.subject == LEDGER
        assert gap.detail == LEDGER and LEDGER in gap.sentence

    def test_a_resource_gap_has_to_name_its_subject(self) -> None:
        with pytest.raises(ValueError, match="names its subject"):
            Gap.resource_not_collected("", "the targets", "the list was denied")

    @pytest.mark.parametrize(("what", "because"), [("", "denied"), ("the targets", "")])
    def test_a_gap_says_what_was_not_collected_and_why(self, what: str, because: str) -> None:
        with pytest.raises(ValueError, match="says what and why"):
            Gap.resource_not_collected(LEDGER, what, because)
        with pytest.raises(ValueError, match="says what and why"):
            Gap.role_policies_not_collected(OPS_ROLE, what, because)

    @pytest.mark.parametrize("reason", [GapReason.NOT_COLLECTED, GapReason.POLICIES_NOT_COLLECTED])
    def test_a_not_collected_reason_carries_what_was_not_collected(self, reason: GapReason) -> None:
        with pytest.raises(ValueError, match="exactly when"):
            Gap(reason, "A read did not return.", LEDGER, 1)

    @pytest.mark.parametrize(
        "reason",
        [
            r
            for r in GapReason
            if r not in (GapReason.NOT_COLLECTED, GapReason.POLICIES_NOT_COLLECTED)
        ],
    )
    def test_no_other_reason_carries_it(self, reason: GapReason) -> None:
        with pytest.raises(ValueError, match="exactly when"):
            Gap(reason, "s", "d", 0, NotCollected(LEDGER, "the targets", "denied"))
        # The gaps the other parsers write are as they were
        assert Gap(reason, "s", "d", 2).not_collected is None


# -- The roles -------------------------------------------------------------------------------


class TestTheRoles:
    def reasons(self, found: InfraGraph, address: str) -> tuple[NotEvaluableReason, ...]:
        role = only_scope(found).roles.get(address)
        assert role is not None
        return role.reasons()

    def test_a_role_whose_policies_were_not_collected_may_hold_anything(self) -> None:
        found = graph(role_gap())
        role = only_scope(found).roles.get(OPS_ROLE)
        assert role is not None

        assert NotEvaluableReason.NOT_COLLECTED in role.reasons()
        (entry,) = [e for e in role.not_evaluable if e.reason is NotEvaluableReason.NOT_COLLECTED]
        assert entry == NotEvaluable(
            OPS_ROLE,
            NotEvaluableKind.ROLE,
            NotEvaluableReason.NOT_COLLECTED,
            f"{WHAT_IAM} was not collected: {DENIED}",
        )
        opaque = [p for p in role.identity if isinstance(p.document, OpaquePolicy)]
        assert len(opaque) == 1 and DENIED in opaque[0].document.reason

    def test_a_role_the_gap_does_not_name_is_left_as_it_was(self) -> None:
        before = only_scope(graph()).roles.get(LEDGER_ROLE)
        after = only_scope(graph(role_gap())).roles.get(LEDGER_ROLE)

        assert before is not None and after == before
        assert NotEvaluableReason.NOT_COLLECTED not in after.reasons()

    def test_a_gap_about_every_role_reaches_each_of_them(self) -> None:
        found = graph(role_gap(""))

        for address in (OPS_ROLE, LEDGER_ROLE):
            assert NotEvaluableReason.NOT_COLLECTED in self.reasons(found, address)

    def test_a_resource_gap_reaches_no_role(self) -> None:
        before, after = graph(), graph(resource_gap(), resource_gap(OPS_ROLE))

        for address in (OPS_ROLE, LEDGER_ROLE):
            assert only_scope(after).roles.get(address) == only_scope(before).roles.get(address)

    def test_two_reads_of_one_role_are_both_named(self) -> None:
        other = Gap.role_policies_not_collected(OPS_ROLE, "a managed policy", "GetPolicy failed")
        role = only_scope(graph(role_gap(), other, role_gap(""))).roles.get(OPS_ROLE)
        assert role is not None

        details = {
            e.detail for e in role.not_evaluable if e.reason is NotEvaluableReason.NOT_COLLECTED
        }
        assert details == {
            f"{WHAT_IAM} was not collected: {DENIED}",
            "a managed policy was not collected: GetPolicy failed",
        }
        assert sum(isinstance(p.document, OpaquePolicy) for p in role.identity) == 1

    def test_the_facts_on_the_role_s_own_documents_are_unknown(self) -> None:
        def facts(found: InfraGraph) -> dict[str, Any]:
            properties: Any = found.nodes[OPS_ROLE].properties
            return dict(properties.get(TC_KEY, {}))

        before, after = facts(graph()), facts(graph(role_gap()))

        # The fact grants_all_actions is gone with the branch's iam.yml (port step 7):
        # 1.0.0's IAM rules read its enrichment's derived.allows_all_actions instead
        assert before.get("attaches_full_access_policy") is False
        assert is_unknown(after["attaches_full_access_policy"])


# -- The report ------------------------------------------------------------------------------


class TestTheReport:
    def test_without_a_gap_the_path_is_definite_and_the_scan_complete(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine)

        assert secret_path_certainty(report) is ReachCertainty.DEFINITE
        assert listed(report) == set()

    def test_a_role_not_collected_is_never_read_as_holding_nothing(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, role_gap())

        assert secret_path_certainty(report) is not ReachCertainty.DEFINITE
        assert (OPS_ROLE, NotEvaluableKind.ROLE) in listed(report)
        assert report.incomplete

    def test_a_gap_about_every_role_is_listed_by_itself_and_for_each_role(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, role_gap(""))

        assert listed(report) >= {
            (EVERY_ROLE, NotEvaluableKind.ROLE),
            (OPS_ROLE, NotEvaluableKind.ROLE),
            (LEDGER_ROLE, NotEvaluableKind.ROLE),
        }
        assert report.incomplete

    def test_one_entry_per_role_and_reason_however_it_is_found(self, engine: HybridEngine) -> None:
        report = scan(engine, role_gap())

        entries = [
            e
            for e in report.not_evaluable
            if e.address == OPS_ROLE and e.reason is NotEvaluableReason.NOT_COLLECTED
        ]
        assert len(entries) == 1
        assert entries[0].detail == f"{WHAT_IAM} was not collected: {DENIED}"

    def test_a_resource_gap_is_listed_and_leaves_the_paths_alone(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, resource_gap())

        assert listed(report) == {(LEDGER, NotEvaluableKind.RESOURCE)}
        assert secret_path_certainty(report) is ReachCertainty.DEFINITE
        assert report.incomplete
        (entry,) = [e for e in report.not_evaluable if e.address == LEDGER]
        assert entry.to_dict() == {
            "address": LEDGER,
            "kind": "resource",
            "reason": "not_collected",
            "reason_class": "input_not_analyzed",
            "detail": "the environment variables was not collected: "
            "bedrock-agentcore:GetAgentRuntime was throttled",
        }

    def test_a_subject_no_agent_reaches_and_no_node_holds_is_listed(
        self, engine: HybridEngine
    ) -> None:
        gaps = (
            role_gap("aws_iam_role.elsewhere"),
            Gap.resource_not_collected(
                "agent runtimes (ListAgentRuntimes)", "the list", "it was denied"
            ),
        )
        report = scan(engine, *gaps)

        assert listed(report) == {
            ("aws_iam_role.elsewhere", NotEvaluableKind.ROLE),
            ("agent runtimes (ListAgentRuntimes)", NotEvaluableKind.RESOURCE),
        }

    @pytest.mark.parametrize("gap", [role_gap(""), role_gap(), resource_gap()])
    def test_an_input_that_holds_nothing_else_is_incomplete(
        self, engine: HybridEngine, gap: Gap
    ) -> None:
        """No resource, no role, no agent: the read that failed is still a visible gap."""
        report = engine.analyze(resolved_graph([], "agentcore_snapshot", gaps=[gap]))

        assert len(listed(report)) == 1
        assert report.incomplete

    def test_the_reason_is_of_the_class_that_leaves_a_scan_incomplete(self) -> None:
        assert NotEvaluableReason.NOT_COLLECTED.reason_class is NotEvaluableClass.INPUT_NOT_ANALYZED


# -- The command line ------------------------------------------------------------------------

SCAN_FORMATS: tuple[str, ...] = next(
    tuple(parameter.type.choices)  # type: ignore[attr-defined]
    for parameter in cli.commands["scan"].params  # type: ignore[attr-defined]
    if parameter.name == "output_format"
)
# The formats that list what was not evaluated, with the subject as each writes it
SUBJECT = "aws_iam_role.elsewhere"
LISTING = {"json", "sarif", "markdown", "bitbucket", "diagram", "matrix"}


@pytest.fixture
def plan_with_gaps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The fixture's plan, read by a parser that adds the gaps a collected input has."""
    original = TerraformPlanParser.parse

    def parse(self: TerraformPlanParser, *args: Any, **kwargs: Any) -> ParsedOutput:
        found = original(self, *args, **kwargs)
        # On 1.0.0 the gaps of an input are its resolution's
        assert found.resolution is not None
        found.resolution.gaps.extend([role_gap(SUBJECT), resource_gap()])
        return found

    monkeypatch.setattr(TerraformPlanParser, "parse", parse)
    path = tmp_path / PLAN
    path.write_text(json.dumps(support.loaded(FIXTURE, PLAN)), encoding="utf-8")
    yield path


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = 0
    try:
        # Without standalone mode click returns the code ctx.exit was given
        returned = cli.main(args=list(args), prog_name="threatcode", standalone_mode=False)
        code = returned if isinstance(returned, int) else 0
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestTheCommand:
    def test_every_format_that_lists_gaps_is_covered(self) -> None:
        # matrix is 1.0.0's deprecated name of navigator, which scan still takes
        assert {DEPRECATED_FORMATS.get(name, name) for name in LISTING} <= set(SCAN_FORMATS)

    @pytest.mark.parametrize("output_format", sorted(LISTING))
    def test_scan_is_incomplete_and_names_each_gap(
        self, capsys: pytest.CaptureFixture[str], plan_with_gaps: Path, output_format: str
    ) -> None:
        code, stdout, stderr = run(
            capsys, "scan", str(plan_with_gaps), "--no-llm", "--format", output_format
        )

        assert code == EXIT_INCOMPLETE_SCAN
        for subject in (SUBJECT, LEDGER):
            assert subject in stdout, (output_format, subject)
        # The reason as each writes it, its value or its value as words, and not only
        # the words of the detail
        shown = stdout.replace("was not collected", "").replace("not_collected", "not collected")
        assert "not collected" in shown
        assert SUBJECT in stderr  # the last lines name what leaves the scan incomplete

    def test_the_json_report_lists_each_gap_with_its_class(
        self, capsys: pytest.CaptureFixture[str], plan_with_gaps: Path
    ) -> None:
        _, stdout, _ = run(capsys, "scan", str(plan_with_gaps), "--no-llm", "--format", "json")
        entries = {
            (entry["address"], entry["kind"]): entry
            for entry in json.loads(stdout)["not_evaluable"]
            if entry["reason"] == "not_collected"
        }

        assert set(entries) == {(SUBJECT, "role"), (LEDGER, "resource")}
        assert {entry["reason_class"] for entry in entries.values()} == {"input_not_analyzed"}

    def test_no_filter_turns_the_exit_code_off(
        self, capsys: pytest.CaptureFixture[str], plan_with_gaps: Path
    ) -> None:
        # The branch's --allow-unanalyzed never shipped, and 1.0.0 has no waiver for an
        # input error (step 10): the filters that hide every finding leave the scan incomplete
        options = ("--fail-on", "critical", "--min-severity", "critical")
        code, _, _ = run(capsys, "scan", str(plan_with_gaps), "--no-llm", *options)

        assert code == EXIT_INCOMPLETE_SCAN

    def test_a_scan_of_the_directory_counts_the_gaps_as_leaving_the_scan_incomplete(
        self, capsys: pytest.CaptureFixture[str], plan_with_gaps: Path
    ) -> None:
        # The branch's fs command is 1.0.0's scan of a directory
        code, stdout, _ = run(
            capsys, "scan", str(plan_with_gaps.parent), "--no-llm", "--format", "json"
        )
        report = json.loads(stdout)

        assert code == EXIT_INCOMPLETE_SCAN
        named = {
            entry["address"]
            for entry in report["not_evaluable"]
            if entry["reason"] == "not_collected"
            and entry["reason_class"] == NotEvaluableClass.INPUT_NOT_ANALYZED.value
        }
        assert named == {SUBJECT, LEDGER}
        errors = [e for e in report["coverage"]["errors"] if e["code"] == "agentcore.not_collected"]
        assert len(errors) >= 2

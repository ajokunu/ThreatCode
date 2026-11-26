"""The sentences about gaps and agents, and how Bitbucket and the matrix carry them.

``test_every_format_shows_gaps.py`` holds every format to the rule end to end; these
tests pin the parts: the wording, the counts, the annotations Bitbucket adds, and that
a report with nothing of this is written exactly as before.
"""

from __future__ import annotations

import json
from dataclasses import replace
from xml.etree import ElementTree

from tests.test_formatters import agent_reports
from threatcode.engine.hybrid import NOT_EVALUABLE_RULE_ID
from threatcode.formatters.attack_navigator import format_attack_navigator
from threatcode.formatters.bitbucket import format_bitbucket
from threatcode.formatters.coverage import (
    GAP_RULE_IDS,
    RESOURCE_NOT_EVALUABLE_RULE_ID,
    AgentCounts,
    gap_label,
    gap_sentence,
    kind_word,
    listed,
)
from threatcode.formatters.diagram import format_diagram
from threatcode.formatters.markdown import format_markdown
from threatcode.formatters.sarif import format_sarif
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Severity, Threat, ThreatSource


def _rule_threat(severity: Severity = Severity.MEDIUM) -> Threat:
    return Threat(
        id="abc123",
        title="Bucket is public",
        description="Anyone can list it.",
        stride_category="information_disclosure",
        severity=severity,
        source=ThreatSource.RULE,
        resource_type="aws_s3_bucket",
        resource_address="aws_s3_bucket.logs",
        mitigation="Block public access.",
        rule_id="S3_PUBLIC",
    )


def _plain_report() -> ThreatReport:
    report = ThreatReport(
        scanned_resources=4, input_file="main.tf", timestamp="2026-01-01T00:00:00+00:00"
    )
    report.add(_rule_threat())
    return report


def test_the_rule_id_is_the_engines() -> None:
    assert RESOURCE_NOT_EVALUABLE_RULE_ID == NOT_EVALUABLE_RULE_ID


class TestGapSentence:
    def test_nothing_for_a_report_without_gaps(self) -> None:
        assert gap_sentence(_plain_report()) == ""

    def test_an_incomplete_scan_says_so_and_counts_what_was_not_analyzed(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        assert gap_sentence(report) == (
            "The scan is incomplete: 1 resource in the input could not be analyzed, and the "
            "absence of a finding on what was not analyzed says nothing "
            "(1 resource and 1 role not evaluated in all)."
        )

    def test_a_gap_outside_the_input_is_a_lower_bound_and_not_incomplete(self) -> None:
        sentence = gap_sentence(agent_reports.agent_report())
        assert sentence == (
            "1 role not evaluated in full: the answer lies outside the input, so what is "
            "reported for them is a lower bound."
        )
        assert "incomplete" not in sentence

    def test_an_address_with_several_reasons_counts_once(self) -> None:
        report = agent_reports.agent_report()
        report.not_evaluable = [
            agent_reports.ROLE_GAP,
            replace(agent_reports.ROLE_GAP, detail="another policy"),
        ]
        assert gap_sentence(report).startswith("1 role not evaluated")

    def test_the_label(self) -> None:
        assert gap_label(agent_reports.RESOURCE_GAP) == ("Queue (resource, properties unreadable)")


def _kind(name: str) -> NotEvaluable:
    return NotEvaluable(
        name,
        NotEvaluableKind.RESOURCE_KIND,
        NotEvaluableReason.SETTINGS_NOT_COLLECTED,
        f"the settings of {name} are not in a snapshot",
    )


# A rule on those settings was not evaluated, or was evaluated on the collected values only
# (``access_phase.UnreadSettings``): "not in full" holds of both (ACCESS-14, K-2)
_ONE_KIND = (
    "Some settings of one kind of resource (Lambda functions) are not in a snapshot, "
    "so the rules on them were not evaluated in full."
)
_TWO_KINDS = (
    "Some settings of 2 kinds of resource (Lambda functions, Secrets Manager secrets) "
    "are not in a snapshot, so the rules on them were not evaluated in full."
)


class TestKindsAreNotResources:
    """An entry whose address is a kind in words is said once per kind, never counted."""

    def test_one_kind_alone(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [_kind("Lambda functions")]
        assert gap_sentence(report) == _ONE_KIND

    def test_two_kinds_alone(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [_kind("Lambda functions"), _kind("Secrets Manager secrets")]
        sentence = gap_sentence(report)
        assert sentence == _TWO_KINDS
        assert "resources not evaluated" not in sentence

    def test_a_repeated_kind_is_named_once(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [_kind("Lambda functions"), _kind("Lambda functions")]
        assert gap_sentence(report) == _ONE_KIND

    def test_beside_the_sentence_on_resources_and_roles(self) -> None:
        report = agent_reports.agent_report()
        base = gap_sentence(report)
        report.not_evaluable = [*report.not_evaluable, _kind("Lambda functions")]
        assert gap_sentence(report) == f"{base} {_ONE_KIND}"
        assert base.startswith("1 role not evaluated in full")

    def test_in_an_incomplete_scan_the_count_leaves_the_kinds_out(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        base = gap_sentence(report)
        report.not_evaluable = [
            *report.not_evaluable,
            _kind("Lambda functions"),
            _kind("Secrets Manager secrets"),
        ]
        assert report.incomplete
        assert "(1 resource and 1 role not evaluated in all)." in base
        assert gap_sentence(report) == f"{base} {_TWO_KINDS}"

    def test_only_kinds_never_make_a_scan_incomplete(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [_kind("S3 buckets")]
        assert "incomplete" not in gap_sentence(report)

    def test_bitbucket_does_not_count_a_kind_as_not_evaluated(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [_kind("Lambda functions"), agent_reports.ROLE_GAP]
        payload = json.loads(format_bitbucket(report))["report"]
        data = {item["title"]: item["value"] for item in payload["data"]}
        assert data["Not Evaluated"] == 1
        assert _ONE_KIND in payload["details"]

    def test_markdown_matrix_and_diagram_carry_the_sentence(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [_kind("Lambda functions"), _kind("Secrets Manager secrets")]
        assert _TWO_KINDS.replace("(", "\\(").replace(")", "\\)") in format_markdown(report)
        assert _TWO_KINDS in json.loads(format_attack_navigator(report))["description"]
        root = ElementTree.fromstring(format_diagram(report, agent_reports.agent_graph()))
        ns = "{http://www.w3.org/2000/svg}"
        section = next(g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated")
        words = " ".join(
            text.text or ""
            for text in section
            if text.tag == f"{ns}text" and text.get("font-size") == "9"
        )
        assert words == _TWO_KINDS


class TestAKindIsNoResource:
    """A kind of resource is named as one, with the words of its JSON ``kind``
    (``resource_kind``) in every format, and counted apart from the resources and the roles
    (ACCESS-14, K-2; COLLECTOR-FIX-11, L-4)."""

    def test_the_label_of_a_kind(self) -> None:
        assert gap_label(_kind("S3 buckets")) == (
            "S3 buckets (resource kind, settings not collected)"
        )
        assert gap_label(agent_reports.RESOURCE_GAP) == "Queue (resource, properties unreadable)"

    def test_the_word_for_what_an_entry_names(self) -> None:
        assert kind_word(_kind("S3 buckets")) == "resource kind"
        assert kind_word(agent_reports.RESOURCE_GAP) == "resource"
        assert kind_word(agent_reports.ROLE_GAP) == "role"

    def test_the_json_kind_of_a_kind(self) -> None:
        assert _kind("S3 buckets").to_dict()["kind"] == "resource_kind"

    def test_what_names_a_kind_is_its_kind_not_its_reason(self) -> None:
        """An entry of the reason with another kind is counted as what it names."""
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [replace(_kind("S3 buckets"), kind=NotEvaluableKind.RESOURCE)]
        assert listed(report) == "1"
        assert kind_word(report.not_evaluable[0]) == "resource"

    def test_bitbucket_and_the_matrix_label_a_kind_with_its_own_word(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [_kind("S3 buckets")]
        bitbucket = format_bitbucket(report)
        matrix = format_attack_navigator(report)
        for text in (bitbucket, matrix):
            assert "S3 buckets (resource kind, settings not collected)" in text
            assert "S3 buckets (resource," not in text
        annotation = json.loads(bitbucket)["annotations"][0]
        assert annotation["details"].startswith("S3 buckets (resource kind) was not evaluated: ")

    def test_markdown_and_sarif_name_a_kind_as_one(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [_kind("S3 buckets")]
        assert "| `S3 buckets` | resource kind | settings not collected |" in format_markdown(
            report
        )
        (notification,) = json.loads(format_sarif(report))["runs"][0]["invocations"][0][
            "toolExecutionNotifications"
        ]
        assert notification["message"]["text"].startswith("S3 buckets (resource kind) was not")
        assert notification["properties"]["kind"] == "resource_kind"
        (location,) = notification["locations"][0]["logicalLocations"]
        assert location == {"fullyQualifiedName": "S3 buckets", "kind": "type"}

    def test_the_headings_name_kinds_only_where_a_kind_is_listed(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [agent_reports.ROLE_GAP]
        plain_markdown = format_markdown(report)
        plain_sarif = json.loads(format_sarif(report))["runs"][0]["tool"]["driver"]
        report.not_evaluable = [agent_reports.ROLE_GAP, _kind("S3 buckets")]
        markdown = format_markdown(report)
        sarif = json.loads(format_sarif(report))["runs"][0]["tool"]["driver"]

        assert "These resources and roles were not evaluated" in plain_markdown
        assert "| Resource or role | Kind | Reason | Detail |" in plain_markdown
        assert "These resources, roles and kinds of resource were not evaluated" in markdown
        assert "| Resource, role or kind | Kind | Reason | Detail |" in markdown
        (plain,) = plain_sarif["notifications"]
        (descriptor,) = sarif["notifications"]
        assert plain["shortDescription"]["text"] == "A resource or a role was not evaluated"
        assert descriptor["id"] == plain["id"]
        assert descriptor["shortDescription"]["text"] == (
            "A resource, a role or a kind of resource was not evaluated"
        )

    def test_what_is_listed_counts_resources_and_roles_once_and_kinds_apart(self) -> None:
        report = ThreatReport(scanned_resources=1)
        assert listed(report) == ""
        report.not_evaluable = [
            agent_reports.ROLE_GAP,
            replace(agent_reports.ROLE_GAP, detail="another policy"),
        ]
        assert listed(report) == "1"
        report.not_evaluable = [_kind("S3 buckets"), _kind("S3 buckets")]
        assert listed(report) == "1 kind of resource"
        report.not_evaluable = [
            agent_reports.ROLE_GAP,
            agent_reports.RESOURCE_GAP,
            _kind("S3 buckets"),
            _kind("Lambda functions"),
        ]
        assert listed(report) == "1 resource and 1 role, and 2 kinds of resource,"

    def _pill_and_rows(self, report: ThreatReport) -> tuple[str, list[str]]:
        root = ElementTree.fromstring(format_diagram(report, agent_reports.agent_graph()))
        ns = "{http://www.w3.org/2000/svg}"
        (flag,) = [g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated-flag"]
        (label,) = [text.text or "" for text in flag.iter(f"{ns}text")]
        rows = [
            [text.text or "" for text in row.iter(f"{ns}text")][1]
            for row in root.iter(f"{ns}g")
            if row.get("class") == "not-evaluated-row"
        ]
        return label, rows

    def test_the_diagram_pill_counts_as_the_sentence_does(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [_kind("Lambda functions"), _kind("Secrets Manager secrets")]
        label, rows = self._pill_and_rows(report)
        assert label == "Not evaluated in full: 2 kinds of resource listed below"
        assert rows == ["resource kind", "resource kind"]
        report.not_evaluable = [
            agent_reports.ROLE_GAP,
            replace(agent_reports.ROLE_GAP, detail="another policy"),
            _kind("Lambda functions"),
        ]
        label, rows = self._pill_and_rows(report)
        assert label == "Not evaluated in full: 1 role, and 1 kind of resource, listed below"
        assert rows == ["role", "role", "resource kind"]

    def test_the_diagram_pill_of_resources_and_roles_is_as_before(self) -> None:
        report = ThreatReport(scanned_resources=1, timestamp="t")
        report.not_evaluable = [agent_reports.ROLE_GAP]
        label, rows = self._pill_and_rows(report)
        assert label == "Not evaluated in full: 1 listed below"
        assert rows == ["role"]


class TestAgentCounts:
    def test_none_without_agents(self) -> None:
        assert AgentCounts.of(_plain_report()) is None

    def test_the_counts_of_a_report(self) -> None:
        counts = AgentCounts.of(agent_reports.agent_report())
        assert counts == AgentCounts(agents=2, attack_paths=2, definite=1, roles_not_evaluable=1)

    def test_the_line_names_what_a_filter_left_out(self) -> None:
        counts = AgentCounts(agents=3, attack_paths=10, definite=6, roles_not_evaluable=1)
        assert counts.line(shown=10) == (
            "3 agents, 10 attack paths (6 definite), 1 role not evaluable"
        )
        assert counts.line(shown=9) == (
            "3 agents, 10 attack paths (6 definite), 1 role not evaluable; "
            "1 of the attack paths is left out of the output by a filter"
        )
        assert counts.line(shown=0).endswith(
            "; 10 of the attack paths are left out of the output by a filter"
        )

    def test_sums_and_round_trips(self) -> None:
        one = AgentCounts(agents=1, attack_paths=2, definite=1, roles_not_evaluable=0)
        two = AgentCounts(agents=2, attack_paths=3, definite=0, roles_not_evaluable=1)
        assert one.plus(two) == AgentCounts(
            agents=3, attack_paths=5, definite=1, roles_not_evaluable=1
        )
        assert AgentCounts.from_dict(one.to_dict()) == one

    def test_from_dict_reads_junk_as_zero(self) -> None:
        assert AgentCounts.from_dict({"agents": "3", "definite": True}) == AgentCounts(
            agents=0, attack_paths=0, definite=0, roles_not_evaluable=0
        )


class TestBitbucket:
    def test_an_incomplete_scan_fails_without_a_high_finding(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [agent_reports.RESOURCE_GAP]
        payload = json.loads(format_bitbucket(report))
        assert payload["report"]["result"] == "FAILED"
        assert "Queue (resource, properties unreadable)" in payload["report"]["details"]

    def test_a_gap_outside_the_input_does_not_fail_the_report(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [agent_reports.ROLE_GAP]
        payload = json.loads(format_bitbucket(report))
        assert payload["report"]["result"] == "PASSED"
        data = {item["title"]: item["value"] for item in payload["report"]["data"]}
        assert data["Not Evaluated"] == 1 and data["Scan Complete"] is True

    def test_a_gap_whose_finding_is_shown_gets_no_second_annotation(self) -> None:
        report = agent_reports.agent_report()
        paths = [a["path"] for a in json.loads(format_bitbucket(report))["annotations"]]
        assert paths.count("InterpreterRole") == 1

    def test_a_gap_whose_finding_a_filter_dropped_gets_its_own_annotation(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        report.threats = report.filter_by_severity(Severity.HIGH)
        annotations = json.loads(format_bitbucket(report))["annotations"]
        gaps = [a for a in annotations if a["external_id"].startswith("not-evaluated-")]
        assert [a["path"] for a in gaps] == ["InterpreterRole", "Queue"]
        assert len({a["external_id"] for a in annotations}) == len(annotations)
        again = json.loads(format_bitbucket(report))["annotations"]
        assert again == annotations

    def test_a_gap_is_reported_only_by_its_own_finding(self) -> None:
        """The finding of one gap does not stand for another.

        Through ``scan`` every gap finding has severity info, so a severity filter keeps
        all of them or none, and nothing else drops findings one by one. A caller of
        ``format_bitbucket`` can (suppressing a finding by its id is the use), and so
        can a future option: a gap whose finding is gone then needs its annotation
        although the finding of another gap is still there.
        """
        report = agent_reports.agent_report(resource_gap=True)
        # The role's gap has its finding; the queue's finding is not in the report
        shown = {t.resource_address for t in report.threats if t.rule_id in GAP_RULE_IDS}
        assert shown == {"InterpreterRole"}
        assert {entry.address for entry in report.not_evaluable} == {"InterpreterRole", "Queue"}
        annotations = json.loads(format_bitbucket(report))["annotations"]
        gaps = [a for a in annotations if a["external_id"].startswith("not-evaluated-")]
        assert [a["path"] for a in gaps] == ["Queue"]

    def test_the_details_stay_within_the_limit(self) -> None:
        report = ThreatReport(scanned_resources=1)
        report.not_evaluable = [
            replace(agent_reports.RESOURCE_GAP, address=f"Queue{i:04d}" + "x" * 80)
            for i in range(60)
        ]
        payload = json.loads(format_bitbucket(report))
        assert len(payload["report"]["details"]) <= 2000


class TestMatrix:
    def test_names_each_gap_and_says_the_scan_is_incomplete(self) -> None:
        layer = json.loads(format_attack_navigator(agent_reports.agent_report(resource_gap=True)))
        assert "The scan is incomplete" in layer["description"]
        assert layer["metadata"] == [
            {"name": "scan_complete", "value": "false"},
            {
                "name": "not_evaluated",
                "value": "InterpreterRole (role, managed policy not vendored)",
            },
            {"name": "not_evaluated", "value": "Queue (resource, properties unreadable)"},
        ]


class TestReportWithoutGapsOrAgents:
    """A report with neither is written exactly as before this work."""

    def test_bitbucket(self) -> None:
        payload = json.loads(format_bitbucket(_plain_report()))
        assert payload["report"]["details"] == "Scanned 4 resources, found 1 threats."
        assert [item["title"] for item in payload["report"]["data"]] == [
            "Total Threats",
            "Critical",
            "High",
            "Medium",
            "Resources Scanned",
        ]
        assert payload["report"]["result"] == "PASSED"
        assert len(payload["annotations"]) == 1

    def test_matrix(self) -> None:
        layer = json.loads(format_attack_navigator(_plain_report()))
        assert "metadata" not in layer
        assert layer["description"] == (
            "Auto-generated from ThreatCode scan of main.tf. "
            "1 threats mapped to 0 ATT&CK techniques."
        )

    def test_markdown(self) -> None:
        text = format_markdown(_plain_report())
        assert "Not evaluated" not in text and "incomplete" not in text
        empty = format_markdown(ThreatReport(scanned_resources=1, timestamp="t"))
        assert "No threats detected." in empty

    def test_diagram(self) -> None:
        svg = format_diagram(_plain_report(), agent_reports.agent_graph())
        assert "not-evaluated" not in svg and "Scan incomplete" not in svg


class TestDiagramSection:
    def test_both_sentences_of_an_incomplete_scan_with_kinds_are_not_cut(self) -> None:
        report = ThreatReport(scanned_resources=2, timestamp="t")
        report.not_evaluable = [
            agent_reports.RESOURCE_GAP,
            agent_reports.ROLE_GAP,
            _kind("Lambda functions"),
            _kind("Secrets Manager secrets"),
        ]
        two_nodes = agent_reports._graph(agent_reports._NODES[:2], ())
        root = ElementTree.fromstring(format_diagram(report, two_nodes))
        ns = "{http://www.w3.org/2000/svg}"
        section = next(g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated")
        sentence = [
            text.text or ""
            for text in section
            if text.tag == f"{ns}text" and text.get("font-size") == "9"
        ]
        assert " ".join(sentence) == gap_sentence(report)
        assert _TWO_KINDS in gap_sentence(report)

    def test_the_sentence_wraps_on_a_narrow_canvas_and_is_not_cut(self) -> None:
        report = ThreatReport(scanned_resources=2, timestamp="t")
        report.not_evaluable = [agent_reports.RESOURCE_GAP, agent_reports.ROLE_GAP]
        # Two nodes: the canvas has its least width
        two_nodes = agent_reports._graph(agent_reports._NODES[:2], ())
        root = ElementTree.fromstring(format_diagram(report, two_nodes))
        ns = "{http://www.w3.org/2000/svg}"
        section = next(g for g in root.iter(f"{ns}g") if g.get("class") == "not-evaluated")
        assert root.get("width") == "900"
        sentence = [
            text.text or ""
            for text in section
            if text.tag == f"{ns}text" and text.get("font-size") == "9"
        ]
        assert len(sentence) == 2
        assert " ".join(sentence) == gap_sentence(report)

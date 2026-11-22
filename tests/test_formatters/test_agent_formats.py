"""Every output format renders a report of the access analysis.

One report holds each thing the analysis adds: a path, a path of several hops, a
finding about a role as a whole, a role that is not evaluable, an agent whose blast
radius a cap cut short, and both classes of "not evaluable". It goes through the
dispatch ``threatcode scan`` uses, in every format, here; what each format then says is
pinned by the tests of that format (Markdown, SARIF and the diagram have their own
modules).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_markdown_agents import HOSTILE
from threatcode.cli import _format_output
from threatcode.formatters.attack_navigator import format_attack_navigator
from threatcode.formatters.bitbucket import format_bitbucket
from threatcode.formatters.diff import compute_diff, format_diff
from threatcode.formatters.json_out import format_json
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ThreatSource

FORMATS = ["json", "sarif", "markdown", "bitbucket", "matrix", "diagram"]

REPO_ROOT = Path(__file__).parent.parent.parent

# Prints one digest per format for the reports with every class of finding
_DIGEST_SCRIPT = """
import hashlib
from tests.test_formatters import agent_reports
from threatcode.cli import _format_output

reports = (agent_reports.shared_role_report(), agent_reports.agent_report(resource_gap=True))
for output_format in ["json", "sarif", "markdown", "bitbucket", "matrix", "diagram"]:
    digest = hashlib.sha256()
    for report in reports:
        output = _format_output(report, output_format, graph=agent_reports.agent_graph())
        digest.update(output.encode("utf-8"))
    print(digest.hexdigest())
"""


class TestEveryFormat:
    @pytest.mark.parametrize("output_format", FORMATS)
    def test_report_with_every_class_of_finding(self, output_format: str) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        assert {threat.source for threat in report.threats} == {ThreatSource.PATH}
        assert any(agent.truncated for agent in report.agent_blast_radius)

        output = _format_output(report, output_format, graph=agent_reports.agent_graph())

        if output_format == "markdown":
            assert output.startswith("# ThreatCode Threat Model Report")
        elif output_format == "diagram":
            ElementTree.fromstring(output)
        else:
            json.loads(output)
        # Each format names the entry of the paths somewhere
        if output_format != "matrix":
            assert "RuntimeA" in output

    @pytest.mark.parametrize("output_format", FORMATS)
    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_hostile_names(self, output_format: str, name: str) -> None:
        report = agent_reports.hostile_report(HOSTILE[name])
        output = _format_output(report, output_format, graph=agent_reports.agent_graph())
        if output_format == "diagram":
            ElementTree.fromstring(output)
        elif output_format != "markdown":
            json.loads(output)

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_report_whose_findings_were_filtered_away(self, output_format: str) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        report.threats = []
        assert _format_output(report, output_format, graph=agent_reports.agent_graph())

    def test_output_is_the_same_under_every_hash_seed(self) -> None:
        """Each format, rendered in fresh interpreters with different hash seeds."""
        digests = {
            seed: subprocess.run(
                [sys.executable, "-c", _DIGEST_SCRIPT],
                cwd=REPO_ROOT,
                env={
                    **os.environ,
                    "PYTHONHASHSEED": seed,
                    "PYTHONPATH": os.pathsep.join([str(REPO_ROOT / "src"), str(REPO_ROOT)]),
                },
                capture_output=True,
                text=True,
                check=True,
            ).stdout.split()
            for seed in ("0", "1", "4242")
        }
        assert len(digests["0"]) == len(FORMATS)
        assert digests["0"] == digests["1"] == digests["4242"]


class TestAHopThatNeedsNoGrant:
    """An open gateway forwards to its targets without credentials: the hop cites no grant."""

    @pytest.mark.parametrize("output_format", FORMATS)
    def test_every_format_renders_it(self, output_format: str) -> None:
        report = agent_reports.open_gateway_report()

        output = _format_output(report, output_format, graph=agent_reports.agent_graph())

        if output_format == "diagram":
            ElementTree.fromstring(output)
        elif output_format != "markdown":
            json.loads(output)
        if output_format != "matrix":
            assert "ToolsGateway" in output

    def test_json_carries_the_open_access_in_place_of_grants(self) -> None:
        data = json.loads(format_json(agent_reports.open_gateway_report()))

        (hop,) = data["threats"][0]["path"]["hops"]
        assert hop["evidence"] == []
        assert hop["open_access"] == agent_reports.OPEN_GATEWAY.to_dict()
        assert data["agent_blast_radius"][0]["reach"][0]["role"] == ""

    def test_a_hop_that_rests_on_grants_has_no_such_key(self) -> None:
        data = json.loads(format_json(agent_reports.agent_report()))

        for threat in data["threats"]:
            for hop in threat.get("path", {}).get("hops", []):
                assert "open_access" not in hop

    def test_markdown_says_that_no_grant_is_needed(self) -> None:
        output = _format_output(agent_reports.open_gateway_report(), "markdown")

        (row,) = [line for line in output.splitlines() if line.startswith("| 1 |")]
        assert "No grant is needed: ToolsGateway has no inbound auth" in row
        assert "statement" not in row

    def test_sarif_says_it_in_the_hop_of_the_code_flow(self) -> None:
        sarif = json.loads(_format_output(agent_reports.open_gateway_report(), "sarif"))

        (result,) = sarif["runs"][0]["results"]
        locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
        text = locations[-1]["location"]["message"]["text"]
        assert "no grant is needed, ToolsGateway takes requests from anyone" in text
        assert "allowed by" not in text

    def test_the_diagram_says_it_in_the_tooltip_of_the_step(self) -> None:
        report = agent_reports.open_gateway_report()

        svg = _format_output(report, "diagram", graph=agent_reports.gateway_graph())

        ElementTree.fromstring(svg)
        assert "No grant is needed: the source takes requests from anyone" in svg
        assert "Allowed by:" not in svg
        # ... while a hop that rests on grants names them
        other = _format_output(
            agent_reports.agent_report(), "diagram", graph=agent_reports.agent_graph()
        )
        assert "Allowed by:" in other and "No grant is needed" not in other

    def test_bitbucket_names_the_hop(self) -> None:
        data = json.loads(_format_output(agent_reports.open_gateway_report(), "bitbucket"))

        details = data["annotations"][0]["details"]
        assert "Path (definite): ToolsGateway -> PartnerTools" in details


class TestJson:
    def test_a_path_finding_carries_its_path(self) -> None:
        report = agent_reports.agent_report()
        data = json.loads(format_json(report))

        assert data == report.to_dict()
        escalation = data["threats"][1]
        assert escalation["source"] == "path"
        assert escalation["path"]["entry"] == "RuntimeA"
        assert escalation["path"]["target"] == "Secret"
        assert escalation["path"]["certainty"] == "conditional"
        assert [
            (hop["source"], hop["destination"], hop["kind"]) for hop in escalation["path"]["hops"]
        ] == [
            ("RuntimeA", "Interpreter", "assume"),
            ("Interpreter", "Secret", "influence"),
        ]
        assert escalation["path"]["hops"][0]["evidence"][0]["action"] == (
            "bedrock-agentcore:StartCodeInterpreterSession"
        )
        # Only a path finding has one
        assert ["path" in threat for threat in data["threats"]] == [True, True, False, False]

    def test_the_blast_radius_block(self) -> None:
        data = json.loads(format_json(agent_reports.agent_report()))
        runtime_a, runtime_b = data["agent_blast_radius"]

        assert (runtime_a["agent"], runtime_a["kind"]) == ("RuntimeA", "runtime")
        assert runtime_a["roles"] == ["SharedRole", "InterpreterRole"]
        assert runtime_a["truncated"] is True
        assert runtime_a["aggregated"] == [
            {
                "role": "SharedRole",
                "capability": "image.pull",
                "targets": 37,
                "certainty": "definite",
            }
        ]
        assert [reach["target"] for reach in runtime_a["reach"]] == [
            "MemoryA",
            "MemoryB",
            "Secret",
            "external:secret:arn:aws:secretsmanager:*",
        ]
        # A reach that is a finding names the finding
        ids = {threat["id"] for threat in data["threats"]}
        assert {reach["threat_id"] for reach in runtime_a["reach"]} - {""} <= ids
        assert runtime_a["not_evaluable"] == [agent_reports.ROLE_GAP.to_dict()]
        assert runtime_b["truncated"] is False

    def test_what_was_not_evaluated(self) -> None:
        data = json.loads(format_json(agent_reports.agent_report(resource_gap=True)))
        assert data["not_evaluable"] == [
            agent_reports.ROLE_GAP.to_dict(),
            agent_reports.RESOURCE_GAP.to_dict(),
        ]

    def test_a_report_without_agents_has_none_of_the_keys(self) -> None:
        data = json.loads(format_json(ThreatReport(scanned_resources=1)))
        assert set(data) == {
            "version",
            "timestamp",
            "input_file",
            "scanned_resources",
            "summary",
            "total_threats",
            "threats",
        }


class TestBitbucket:
    def test_a_path_finding_names_its_hops(self) -> None:
        report = agent_reports.agent_report()
        annotations = json.loads(format_bitbucket(report))["annotations"]

        assert [annotation["external_id"] for annotation in annotations] == [
            threat.id for threat in report.threats
        ]
        assert annotations[0]["details"] == (
            "If RuntimeA is prompt-injected it can use memory.read on MemoryB.\n\n"
            "Path (definite): RuntimeA -> MemoryB"
        )
        assert annotations[1]["details"].endswith(
            "\n\nPath (conditional): RuntimeA -> Interpreter -> Secret"
        )
        assert annotations[1]["path"] == "RuntimeA"

    def test_other_findings_are_written_as_before(self) -> None:
        report = agent_reports.agent_report()
        annotations = json.loads(format_bitbucket(report))["annotations"]
        assert annotations[2]["details"] == report.threats[2].description
        assert annotations[3]["severity"] == "LOW"

    def test_the_details_stay_within_the_limit_and_keep_the_path(self) -> None:
        threat = agent_reports.path_threat(agent_reports.escalation_path())
        threat.description = "x" * 5000
        report = ThreatReport()
        report.add(threat)
        details = json.loads(format_bitbucket(report))["annotations"][0]["details"]
        assert len(details) == 2000
        assert details.endswith("\n\nPath (conditional): RuntimeA -> Interpreter -> Secret")

    def test_a_path_too_long_for_the_details_is_cut(self) -> None:
        threat = agent_reports.path_threat(agent_reports.direct_path(target="T" * 3000))
        threat.description = "y" * 5000
        report = ThreatReport()
        report.add(threat)
        details = json.loads(format_bitbucket(report))["annotations"][0]["details"]
        assert len(details) == 2000
        assert details.startswith("y" * 1498 + "\n\nPath (definite): RuntimeA -> TTT")

    def test_a_path_finding_without_a_description(self) -> None:
        threat = agent_reports.path_threat(agent_reports.direct_path())
        threat.description = "  "
        report = ThreatReport()
        report.add(threat)
        details = json.loads(format_bitbucket(report))["annotations"][0]["details"]
        assert details == "Path (definite): RuntimeA -> MemoryB"

    def test_the_result_counts_the_findings_of_the_analysis(self) -> None:
        data = json.loads(format_bitbucket(agent_reports.agent_report()))["report"]
        assert data["result"] == "FAILED"
        assert {entry["title"]: entry["value"] for entry in data["data"]}["High"] == 3


class TestAttackNavigator:
    def test_the_techniques_of_path_findings_are_counted(self) -> None:
        layer = json.loads(format_attack_navigator(agent_reports.agent_report()))
        techniques = {entry["techniqueID"]: entry for entry in layer["techniques"]}
        assert list(techniques) == ["T1530"]
        assert techniques["T1530"]["metadata"] == [
            {"name": "findings", "value": "3"},
            {"name": "max_severity", "value": "high"},
        ]


class TestDiff:
    def test_a_new_attack_path_is_a_new_threat(self, tmp_path: Path) -> None:
        before = agent_reports.agent_report()
        after = agent_reports.agent_report()
        added = agent_reports.path_threat(agent_reports.direct_path("RuntimeB", "MemoryA"))
        after.add(added)
        baseline, current = tmp_path / "before.json", tmp_path / "after.json"
        baseline.write_text(format_json(before), encoding="utf-8")
        current.write_text(format_json(after), encoding="utf-8")

        diff = compute_diff(str(baseline), str(current))

        assert [threat["id"] for threat in diff["added"]] == [added.id]
        assert diff["added"][0]["path"]["target"] == "MemoryA"
        assert diff["removed"] == [] and diff["unchanged_count"] == 4
        text = format_diff(diff, "markdown")
        assert "- **Agent can read another agent's memory** (high) - `RuntimeB`" in text
        json.loads(format_diff(diff, "json"))

    def test_a_path_that_becomes_surer_keeps_its_id(self, tmp_path: Path) -> None:
        """The id of a path finding does not hold its hops, so the diff sees one finding."""
        before = ThreatReport()
        before.add(agent_reports.path_threat(agent_reports.escalation_path()))
        after = ThreatReport()
        after.add(
            agent_reports.path_threat(
                agent_reports.direct_path("RuntimeA", "Secret", "secrets.read")
            )
        )
        baseline, current = tmp_path / "before.json", tmp_path / "after.json"
        baseline.write_text(format_json(before), encoding="utf-8")
        current.write_text(format_json(after), encoding="utf-8")

        diff = compute_diff(str(baseline), str(current))
        assert diff["added"] == [] and diff["removed"] == [] and diff["unchanged_count"] == 1

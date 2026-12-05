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
from dataclasses import replace
from pathlib import Path

import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_markdown_agents import HOSTILE
from threatcode.formatters import format_names, render
from threatcode.formatters.attack_navigator import format_attack_navigator
from threatcode.formatters.bitbucket import format_bitbucket
from threatcode.formatters.diff import compute_diff, format_diff
from threatcode.formatters.json_out import format_json
from threatcode.ir.graph import InfraGraph
from threatcode.models.analysis import AnalysisResult
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ThreatSource

# Every format 1.0.0's ``scan`` writes, the deprecated alias of the navigator left out
FORMATS = [name for name in format_names() if name != "matrix"]


def _format_output(
    report: ThreatReport, output_format: str, graph: InfraGraph | None = None
) -> str:
    """The dispatch ``threatcode scan`` uses (1.0.0's ``formatters.render``)."""
    return render(output_format, AnalysisResult(graph=graph or InfraGraph(), report=report))


REPO_ROOT = Path(__file__).parent.parent.parent

# Prints one digest per format for the reports with every class of finding
_DIGEST_SCRIPT = """
import hashlib
from tests.test_formatters import agent_reports
from threatcode.formatters import format_names, render
from threatcode.models.analysis import AnalysisResult

reports = (agent_reports.shared_role_report(), agent_reports.agent_report(resource_gap=True))
for output_format in [name for name in format_names() if name != "matrix"]:
    digest = hashlib.sha256()
    for report in reports:
        analysis = AnalysisResult(graph=agent_reports.agent_graph(), report=report)
        output = render(output_format, analysis)
        digest.update(output.encode("utf-8"))
    print(digest.hexdigest())
"""


class TestEveryFormat:
    @pytest.mark.parametrize("output_format", FORMATS)
    def test_report_with_every_class_of_finding(self, output_format: str) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        assert {threat.source for threat in report.threats} == {ThreatSource.AGENT_PATH}
        assert any(agent.truncated for agent in report.agent_blast_radius)

        output = _format_output(report, output_format, graph=agent_reports.agent_graph())

        if output_format == "markdown":
            assert output.startswith("# ThreatCode Threat Model Report")
        elif output_format == "diagram":
            ElementTree.fromstring(output)
        elif output_format in ("mermaid", "text"):
            assert output.strip()
        else:
            json.loads(output)
        # Each format names the entry of the paths somewhere
        if output_format != "navigator":
            assert "RuntimeA" in output

    @pytest.mark.parametrize("output_format", FORMATS)
    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_hostile_names(self, output_format: str, name: str) -> None:
        report = agent_reports.hostile_report(HOSTILE[name])
        output = _format_output(report, output_format, graph=agent_reports.agent_graph())
        if output_format == "diagram":
            assert ElementTree.fromstring(output).tag == "{http://www.w3.org/2000/svg}svg"
        elif output_format == "mermaid":
            # A comment line that quotes input text stays one line and opens no directive
            for line in output.splitlines():
                assert not line.lstrip().startswith("%%{"), line
        elif output_format not in ("markdown", "text"):
            assert isinstance(json.loads(output), dict)
        assert output.strip()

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
                encoding="utf-8",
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
        elif output_format not in ("markdown", "mermaid", "text"):
            json.loads(output)
        if output_format != "navigator":
            assert "ToolsGateway" in output

    def test_json_carries_the_open_access_in_place_of_grants(self) -> None:
        data = json.loads(format_json(agent_reports.open_gateway_report()))

        (hop,) = data["threats"][0]["agent_path"]["hops"]
        assert hop["evidence"] == []
        assert hop["open_access"] == agent_reports.OPEN_GATEWAY.to_dict()
        assert data["agent_blast_radius"][0]["reach"][0]["role"] == ""

    def test_a_hop_that_rests_on_grants_has_no_such_key(self) -> None:
        data = json.loads(format_json(agent_reports.agent_report()))

        for threat in data["threats"]:
            for hop in threat.get("agent_path", {}).get("hops", []):
                assert "open_access" not in hop

    def test_markdown_says_that_no_grant_is_needed(self) -> None:
        output = _format_output(agent_reports.open_gateway_report(), "markdown")

        (row,) = [
            line
            for line in output.splitlines()
            if line.startswith("| 1 |") and "`ToolsGateway` | `PartnerTools`" in line
        ]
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
        assert "Agent Path A1" in svg
        # ... while a hop that rests on grants names them
        other = _format_output(
            agent_reports.agent_report(), "diagram", graph=agent_reports.agent_graph()
        )
        assert "Allowed by:" in other and "No grant is needed" not in other

    def test_bitbucket_names_the_hop(self) -> None:
        data = json.loads(_format_output(agent_reports.open_gateway_report(), "bitbucket"))

        details = data["annotations"][0]["details"]
        assert "Agent path (definite, 1 hop): ToolsGateway -> PartnerTools." in details


class TestJson:
    def test_a_path_finding_carries_its_path(self) -> None:
        report = agent_reports.agent_report()
        data = json.loads(format_json(report))

        assert data["agent_blast_radius"] == report.to_dict()["agent_blast_radius"]
        # 1.0.0 writes the threats most severe first: the critical escalation leads
        escalation = next(
            t for t in data["threats"] if t.get("agent_path", {}).get("target") == "Secret"
        )
        assert escalation["source"] == "agent_path"
        assert escalation["agent_path"]["entry"] == "RuntimeA"
        assert escalation["agent_path"]["certainty"] == "conditional"
        assert [
            (hop["source"], hop["destination"], hop["kind"])
            for hop in escalation["agent_path"]["hops"]
        ] == [
            ("RuntimeA", "Interpreter", "assume"),
            ("Interpreter", "Secret", "influence"),
        ]
        assert escalation["agent_path"]["hops"][0]["evidence"][0]["action"] == (
            "bedrock-agentcore:StartCodeInterpreterSession"
        )
        # Only a path finding has one
        assert sorted("agent_path" in threat for threat in data["threats"]) == [
            False,
            False,
            True,
            True,
        ]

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
        assert not {"agent_blast_radius", "not_evaluable"} & set(data)
        assert set(data) == {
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


class TestBitbucket:
    """1.0.0 annotates a finding at the file and line of its resource with its title, what is
    true of it and its fix; a finding of the access analysis adds the hops of its path."""

    @staticmethod
    def _by_id(report: ThreatReport) -> dict[str, dict[str, object]]:
        annotations = json.loads(format_bitbucket(report))["annotations"]
        return {str(annotation["external_id"]): annotation for annotation in annotations}

    def test_a_path_finding_names_its_hops(self) -> None:
        report = agent_reports.agent_report()
        annotations = self._by_id(report)
        assert set(annotations) == {threat.id for threat in report.threats}
        direct, escalation = report.threats[:2]
        assert annotations[direct.id]["details"] == (
            "Resource: RuntimeA. If RuntimeA is prompt-injected it can use memory.read on MemoryB. "
            "Agent path (definite, 1 hop): RuntimeA -> MemoryB. "
            "Mitigation: Scope the grant to the resources of this agent."
        )
        assert "Agent path (conditional, 2 hops): RuntimeA -> Interpreter -> Secret." in str(
            annotations[escalation.id]["details"]
        )

    def test_other_findings_have_no_path(self) -> None:
        report = agent_reports.agent_report()
        annotations = self._by_id(report)
        for threat in report.threats[2:]:
            assert "Agent path" not in str(annotations[threat.id]["details"])
        assert annotations[report.threats[3].id]["severity"] == "LOW"

    def test_the_details_stay_within_the_limit_and_keep_the_path(self) -> None:
        threat = agent_reports.path_threat(agent_reports.escalation_path())
        threat.description = "x" * 5000
        report = ThreatReport()
        report.add(threat)
        details = json.loads(format_bitbucket(report))["annotations"][0]["details"]
        assert len(details) <= 2000
        assert "Agent path (conditional, 2 hops): RuntimeA -> Interpreter -> Secret." in details

    def test_a_path_too_long_for_its_line_is_cut(self) -> None:
        threat = agent_reports.path_threat(agent_reports.direct_path(target="T" * 3000))
        report = ThreatReport()
        report.add(threat)
        details = json.loads(format_bitbucket(report))["annotations"][0]["details"]
        assert len(details) <= 2000
        assert "Agent path (definite, 1 hop): RuntimeA -> TTT" in details
        assert "T" * 600 not in details

    def test_the_result_counts_the_findings_of_the_analysis(self) -> None:
        data = json.loads(format_bitbucket(agent_reports.agent_report()))["report"]
        assert data["result"] == "FAILED"
        assert {entry["title"]: entry["value"] for entry in data["data"]}["High"] == 3


class TestAttackNavigator:
    def test_the_techniques_of_path_findings_are_counted(self) -> None:
        layer = json.loads(format_attack_navigator(agent_reports.agent_report()))
        techniques = {entry["techniqueID"]: entry for entry in layer["techniques"]}
        assert list(techniques) == ["T1530"]
        # 1.0.0's layer counts the findings of a technique in the comment of its cell
        assert techniques["T1530"]["comment"].startswith("3 finding(s): ")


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
        assert diff["added"][0]["agent_path"]["target"] == "MemoryA"
        assert diff["removed"] == [] and diff["unchanged_count"] == 4
        text = format_diff(diff, "markdown")
        assert "- **Agent can read another agent's memory** (high) - `RuntimeB`" in text
        json.loads(format_diff(diff, "json"))

    def test_a_path_that_becomes_surer_keeps_its_id(self, tmp_path: Path) -> None:
        """The id of a path finding does not hold its hops, so the diff sees one finding; 1.0.0's
        diff reports its new severity as a change of that finding, never as a new one."""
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
        assert diff["added"] == [] and diff["removed"] == []
        (change,) = diff["changed"]
        assert change["id"] == after.threats[0].id == before.threats[0].id


class TestMermaidCommentsOfAgents:
    """A comment line that quotes input text stays one comment (A25 6): no ``%%{`` directive,
    which Mermaid reads as configuration, and no line break that starts a statement."""

    INJECTED = "Runtime%%{init: {'theme': 'dark'}}%%\nclick Runtime call alert()\r\u2028X"

    def _comments(self) -> tuple[str, list[str]]:
        report = agent_reports.agent_report()
        path = report.threats[0].agent_path
        assert path is not None
        report.threats[0].agent_path = agent_reports.direct_path(self.INJECTED, path.target)
        report.not_evaluable = [
            replace(agent_reports.ROLE_GAP, address=self.INJECTED, detail=self.INJECTED)
        ]
        text = _format_output(report, "mermaid")
        return text, [line for line in text.splitlines() if "Runtime%%" in line]

    def test_no_directive_and_no_statement_from_a_name(self) -> None:
        text, lines = self._comments()
        assert "%%{" not in text
        assert not any(line.lstrip().startswith("click") for line in text.splitlines())
        assert len(lines) == 2
        for line in lines:
            assert line.startswith("  %% ")
            assert "{" not in line and "}" not in line
            assert "click Runtime call alert()" in line

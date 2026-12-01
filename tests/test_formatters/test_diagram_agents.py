"""The SVG diagram of a report with agents: the agent path panel and what was not evaluated.

Port step 11: 1.0.0's diagram gets an agent path panel under its attack path panel, only when the
report has agent paths, and a section of what the analysis did not evaluate above the legend.
With the panel the legend names the agent path boxes and their numbers (port amendment A22).
The branch also drew one summary edge per entry and target in the lanes, with a mark and a
legend row; the plan gives the port the panel only, so 1.0.0's routing of the lanes stays as it
is on every input, and those tests are not ported.
"""

from __future__ import annotations

import xml.etree.ElementTree as ElementTree
from collections import Counter
from dataclasses import replace

import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_diagram import (
    NS,
    SAMPLE_EDGES,
    SAMPLE_NODES,
    _make_graph_with_nodes,
    _make_report,
    _make_threat,
    _node_boxes,
)
from tests.test_formatters.test_markdown_agents import HOSTILE
from threatcode.formatters.diagram import (
    AGENT_PATH_MAX_HOPS,
    AGENT_PATH_MAX_PATHS,
    CANVAS_PAD,
    LEGEND_COL_W,
    LEGEND_H,
    NOT_EVALUATED_MAX_ROWS,
    format_diagram,
)
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AgentPath, HopKind, Severity


def _root(report: ThreatReport, graph: InfraGraph | None = None) -> ElementTree.Element:
    return ElementTree.fromstring(format_diagram(report, graph or agent_reports.agent_graph()))


def _by_class(root: ElementTree.Element, tag: str, name: str) -> list[ElementTree.Element]:
    """The elements of a tag whose class list holds ``name``."""
    return [el for el in root.iter(f"{NS}{tag}") if name in (el.get("class") or "").split()]


def _strips(root: ElementTree.Element) -> list[ElementTree.Element]:
    return _by_class(root, "g", "agent-path")


def _stops(strip: ElementTree.Element) -> list[str]:
    return [stop.get("data-id", "") for stop in _by_class(strip, "g", "agent-path-stop")]


def _texts(element: ElementTree.Element) -> list[str]:
    """The text of each line, a wrapped one joined from its spans."""
    return ["".join(text.itertext()) for text in element.iter(f"{NS}text")]


def _one_path_report(path: AgentPath, base: Severity = Severity.HIGH) -> ThreatReport:
    report = ThreatReport(scanned_resources=11)
    report.add(agent_reports.path_threat(path, base))
    return report


class TestReportWithoutAgentPaths:
    """Nothing of this appears in a diagram that has no agent path to show."""

    def test_no_agent_element_in_a_diagram_of_rule_findings(self) -> None:
        graph = _make_graph_with_nodes(SAMPLE_NODES, SAMPLE_EDGES)
        threats = [_make_threat(node.id) for node in SAMPLE_NODES]
        svg = format_diagram(_make_report(threats=threats, n_resources=5), graph)
        assert "agent" not in svg.lower() and "not-evaluated" not in svg

    def test_findings_about_roles_alone_draw_no_path(self) -> None:
        """A role-level finding and a role that is not evaluable have no path to draw."""
        report = agent_reports.agent_report()
        report.threats = report.threats[2:]
        svg = format_diagram(report, agent_reports.agent_graph())
        assert "agent-path" not in svg
        assert 'data-id="SharedRole"' in svg


class TestLegend:
    AGENT_ROWS = ("Agent path box (dashed: not in input)", "Agent path number (listed below)")

    @staticmethod
    def _legend(report: ThreatReport) -> ElementTree.Element:
        (legend,) = _by_class(_root(report), "g", "legend")
        return legend

    def test_a_diagram_with_agent_paths_names_their_boxes_and_numbers(self) -> None:
        legend = self._legend(_one_path_report(agent_reports.escalation_path()))
        texts = _texts(legend)
        assert "Attack and Agent Paths" in texts and "Attack Paths" not in texts
        assert [text for text in texts if text in self.AGENT_ROWS] == list(self.AGENT_ROWS)
        assert "A1" in texts
        dashed = [
            rect for rect in legend.iter(f"{NS}rect") if rect.get("stroke-dasharray") == "3,2"
        ]
        assert len(dashed) == 1

    def test_without_agent_paths_the_legend_is_1_0_0s(self) -> None:
        """A report whose agent findings draw no path keeps the legend as it was."""
        report = agent_reports.agent_report()
        report.threats = report.threats[2:]
        texts = _texts(self._legend(report))
        assert "Attack Paths" in texts
        assert not [text for text in texts if "Agent" in text or text == "A1"]

    def test_the_new_rows_stay_inside_the_legend_and_their_column(self) -> None:
        legend = self._legend(_one_path_report(agent_reports.escalation_path()))
        (background, *_) = legend.iter(f"{NS}rect")
        top = float(background.get("y", "0"))
        (title,) = [t for t in legend.iter(f"{NS}text") if t.text == "Attack and Agent Paths"]
        column = float(title.get("x", "0"))
        rows = [t for t in legend.iter(f"{NS}text") if t.text in (*self.AGENT_ROWS, "A1")]
        assert len(rows) == 3
        for text in rows:
            assert top + 20 < float(text.get("y", "0")) < top + LEGEND_H - 16
            # 9 pt text is narrower than 5.2 px a character
            right = float(text.get("x", "0")) + len(text.text or "") * 5.2
            assert right < column + LEGEND_COL_W


class TestAgentPathPanel:
    def test_the_path_is_drawn_from_the_entry_through_every_hop(self) -> None:
        root = _root(_one_path_report(agent_reports.escalation_path(), Severity.CRITICAL))
        (strip,) = _strips(root)
        assert _stops(strip) == ["RuntimeA", "Interpreter", "Secret"]
        assert [t.text for t in _by_class(strip, "text", "agent-path-hop")] == [
            "interpreter.invoke",
            "secrets.read",
        ]
        texts = _texts(strip)
        assert texts[0] == "Agent Path A1 (High, conditional): secrets.read"
        notes = [_texts(stop)[-1] for stop in _by_class(strip, "g", "agent-path-stop")]
        assert notes == ["entry point", "assume, definite", "influence, conditional"]

    def test_the_panel_follows_the_attack_path_panel_and_keeps_it(self) -> None:
        """1.0.0's panel is drawn as before; the agent paths come under it."""
        report = agent_reports.shared_role_report()
        root = _root(report)
        attack = _by_class(root, "g", "attack-paths")
        agents = _by_class(root, "g", "agent-paths")
        assert len(attack) == len(agents) == 1
        assert _texts(attack[0])[0] == "Attack Paths"
        assert not _strips(attack[0])
        assert _texts(agents[0])[0] == f"Agent Paths ({AGENT_PATH_MAX_PATHS} of 10 shown)"
        svg = format_diagram(report, agent_reports.agent_graph())
        assert svg.index('class="attack-paths"') < svg.index('class="agent-paths"')
        assert svg.index('class="agent-paths"') < svg.index('class="threat-table"')

    def test_the_most_severe_path_comes_first(self) -> None:
        report = ThreatReport(scanned_resources=11)
        report.add(agent_reports.path_threat(agent_reports.direct_path(), Severity.MEDIUM))
        report.add(
            agent_reports.path_threat(
                agent_reports.direct_path("RuntimeB", "MemoryA"), Severity.CRITICAL
            )
        )
        report.add(agent_reports.path_threat(agent_reports.escalation_path(), Severity.HIGH))
        strips = _strips(_root(report))
        assert [_stops(strip)[0] for strip in strips] == ["RuntimeB", "RuntimeA", "RuntimeA"]
        assert _texts(strips[0])[0] == "Agent Path A1 (Critical, definite): memory.read"

    def test_among_equals_the_surest_comes_first(self) -> None:
        report = ThreatReport(scanned_resources=11)
        # Critical and conditional is high, like the two definite paths below
        report.add(agent_reports.path_threat(agent_reports.escalation_path(), Severity.CRITICAL))
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeB", "MemoryA")))
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryB")))
        assert {threat.severity for threat in report.threats} == {Severity.HIGH}
        assert [_stops(strip) for strip in _strips(_root(report))] == [
            ["RuntimeA", "MemoryB"],
            ["RuntimeB", "MemoryA"],
            ["RuntimeA", "Interpreter", "Secret"],
        ]

    def test_among_equally_severe_and_sure_paths_the_longest_chain_comes_first(self) -> None:
        """A path that gains a role on the way tells the reader more than a single hop."""
        escalation = agent_reports.escalation_path()
        definite = replace(
            escalation,
            hops=(
                escalation.hops[0],
                replace(
                    escalation.hops[1],
                    certainty=agent_reports.DEFINITE,
                    evidence=(agent_reports.evidence(role="InterpreterRole"),),
                ),
            ),
        )
        report = ThreatReport(scanned_resources=11)
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryB")))
        report.add(agent_reports.path_threat(definite))
        first = [_stops(strip) for strip in _strips(_root(report))]
        report.threats.reverse()
        assert first == [_stops(strip) for strip in _strips(_root(report))]
        assert first[0] == ["RuntimeA", "Interpreter", "Secret"]

    def test_a_stop_outside_the_input_has_a_dashed_outline(self) -> None:
        external = "external:memory:arn:aws:bedrock-agentcore:*:*:memory/*"
        (strip,) = _strips(_root(_one_path_report(agent_reports.direct_path(target=external))))
        outlines = {
            stop.get("data-id"): stop.find(f"{NS}rect")
            for stop in _by_class(strip, "g", "agent-path-stop")
        }
        inside, outside = outlines["RuntimeA"], outlines[external]
        assert inside is not None and outside is not None
        assert inside.get("stroke-dasharray") is None
        assert outside.get("stroke-dasharray") == "3,2"
        # The full id is in the tooltip; the box shows what fits, with the end kept
        stop = _by_class(strip, "g", "agent-path-stop")[1]
        title = stop.find(f"{NS}title")
        assert title is not None and (title.text or "").startswith(external)
        assert _texts(stop)[0].endswith("memory/*")

    def test_a_name_without_spaces_is_cut_where_it_reads_best(self) -> None:
        path = agent_reports.direct_path("CoordinatorAgentRuntime299F3FD0", "ResearchHarness1")
        (strip,) = _strips(_root(_one_path_report(path)))
        entry = _by_class(strip, "g", "agent-path-stop")[0]
        spans = [span.text for span in entry.iter(f"{NS}tspan")]
        assert spans == ["CoordinatorAgent", "Runtime299F3FD0"]

    def test_a_long_path_is_drawn_with_its_middle_summarized(self) -> None:
        hops = AGENT_PATH_MAX_HOPS + 4
        stops = [f"Stop{index:02}" for index in range(hops + 1)]
        path = AgentPath(
            stops[0],
            stops[-1],
            "memory.read",
            tuple(
                agent_reports.hop(
                    stops[index],
                    stops[index + 1],
                    kind=HopKind.ASSUME if index < hops - 1 else HopKind.INFLUENCE,
                    capability="sts.assume" if index < hops - 1 else "memory.read",
                )
                for index in range(hops)
            ),
        )
        (strip,) = _strips(_root(_one_path_report(path)))
        assert _stops(strip) == [*stops[:4], stops[-3], *stops[-2:]]
        labels = [t.text for t in _by_class(strip, "text", "agent-path-hop")]
        assert labels == ["sts.assume"] * 3 + [f"{hops - 5} more hops", "sts.assume", "memory.read"]

    def test_a_path_of_the_longest_length_is_drawn_in_full_inside_the_canvas(self) -> None:
        stops = [f"Stop{index}" for index in range(AGENT_PATH_MAX_HOPS + 1)]
        path = AgentPath(
            stops[0],
            stops[-1],
            "memory.read",
            tuple(
                agent_reports.hop(
                    stops[index],
                    stops[index + 1],
                    kind=HopKind.ASSUME if index < len(stops) - 2 else HopKind.INFLUENCE,
                    capability="sts.assume" if index < len(stops) - 2 else "memory.read",
                )
                for index in range(len(stops) - 1)
            ),
        )
        root = _root(_one_path_report(path))
        (strip,) = _strips(root)
        assert _stops(strip) == stops
        last = _by_class(strip, "g", "agent-path-stop")[-1].find(f"{NS}rect")
        assert last is not None
        right = float(last.get("x", 0)) + float(last.get("width", 0))
        assert right <= float(root.get("width", 0)) - CANVAS_PAD / 2

    def test_the_lanes_do_not_move_for_the_panel(self) -> None:
        """A wide panel widens the canvas; the nodes stay where 1.0.0 puts them."""
        report = _one_path_report(agent_reports.escalation_path())
        without = agent_reports.agent_report()
        without.threats = without.threats[2:]
        graph = agent_reports.agent_graph()
        assert _node_boxes(_root(report, graph)) == _node_boxes(_root(without, graph))

    @pytest.mark.parametrize("kind", list(HopKind), ids=lambda kind: kind.value)
    def test_every_kind_of_hop_is_named_by_its_value(self, kind: HopKind) -> None:
        path = AgentPath(
            "RuntimeA",
            "MemoryB",
            "memory.read",
            (agent_reports.hop("RuntimeA", "MemoryB", kind=kind),),
        )
        (strip,) = _strips(_root(_one_path_report(path)))
        stop = _by_class(strip, "g", "agent-path-stop")[1]
        assert _texts(stop)[-1] == f"{kind.value}, definite"


def _hostile_diagram(text: str) -> str:
    """A diagram whose entry, target, role and every text of the finding hold ``text``."""
    entry, target = f"alpha{text}omega", f"beta{text}omega"
    graph = _make_graph_with_nodes(
        [
            InfraNode(
                id=entry,
                resource_type=entry,
                name=entry,
                category=NodeCategory.COMPUTE,
                trust_zone=TrustZone.PRIVATE,
            ),
            InfraNode(
                id=target,
                resource_type=target,
                name=target,
                category=NodeCategory.DATABASE,
                trust_zone=TrustZone.DATA,
            ),
        ]
    )
    grant = agent_reports.evidence(
        role=entry, policy=entry, action=entry, resource=entry, sid=entry
    )
    hop = agent_reports.hop(entry, target, capability=entry, evidence=(grant,))
    threat = agent_reports.path_threat(
        AgentPath(entry, target, entry, (hop,)),
        title=entry,
        description=entry,
        mitigation=entry,
        rule_id="AGENTCORE_PATH_X",
    )
    report = ThreatReport(scanned_resources=2, timestamp=agent_reports.TIMESTAMP)
    report.add(threat)
    return format_diagram(report, graph)


def _as_xml_shows(text: str) -> str:
    """``text`` as a document can hold it: the control characters XML forbids are U+FFFD."""
    return "".join("�" if ord(char) < 0x20 and char not in "\t\n\r" else char for char in text)


class TestHostileNames:
    """A name from a scanned file is text in the diagram, never markup."""

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_the_diagram_is_well_formed_and_has_the_same_elements(self, name: str) -> None:
        hostile = ElementTree.fromstring(_hostile_diagram(HOSTILE[name]))
        benign = ElementTree.fromstring(_hostile_diagram(""))
        # A long name wraps onto more spans; every other element is the same
        count = Counter(el.tag for el in hostile.iter() if el.tag != f"{NS}tspan")
        assert count == Counter(el.tag for el in benign.iter() if el.tag != f"{NS}tspan")
        shown = _as_xml_shows(HOSTILE[name])
        (strip,) = _strips(hostile)
        assert _stops(strip) == [f"alpha{shown}omega", f"beta{shown}omega"]

    @pytest.mark.parametrize(
        "char",
        ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1b", "\x1f", "￾", "￿"],
        ids=lambda char: f"U+{ord(char):04X}",
    )
    def test_a_character_xml_forbids_does_not_break_the_diagram(self, char: str) -> None:
        """Without a path too: a resource name with a form feed gave no readable SVG."""
        node = replace(SAMPLE_NODES[3], id=f"aws_s3_bucket.da{char}ta", name=f"da{char}ta")
        graph = _make_graph_with_nodes([node])
        threat = _make_threat(node.id, title=f"Title{char}", stride_category="tampering")
        threat.description = f"Body{char}"
        threat.mitigation = f"Fix{char}"

        root = ElementTree.fromstring(format_diagram(_make_report([threat], 1), graph))

        assert list(_node_boxes(root)) == ["aws_s3_bucket.da�ta"]

    @pytest.mark.parametrize("char", ["\t", "\n", "\r", "\x85", " ", "퟿", ""])
    def test_a_character_xml_allows_is_kept(self, char: str) -> None:
        node = replace(SAMPLE_NODES[3], id=f"aws_s3_bucket.da{char}ta", name=f"da{char}ta")
        svg = format_diagram(_make_report(n_resources=1), _make_graph_with_nodes([node]))
        assert f"da{char}ta" in svg

    @pytest.mark.parametrize(
        "text",
        [
            '"><script>alert(1)</script>',
            "' onload='alert(1)",
            "</title><script>x</script>",
            "]]><svg onload=alert(1)>",
            "&lt;&amp;",
            '" data-id="forged',
        ],
    )
    def test_text_cannot_leave_its_attribute_or_element(self, text: str) -> None:
        root = ElementTree.fromstring(_hostile_diagram(text))
        assert not list(root.iter(f"{NS}script")) and not list(root.iter("script"))
        assert all(el.get("onload") is None for el in root.iter())
        (strip,) = _strips(root)
        assert _stops(strip) == [f"alpha{text}omega", f"beta{text}omega"]

    def test_every_report_of_the_hostile_set_renders(self) -> None:
        for text in HOSTILE.values():
            report = agent_reports.hostile_report(text)
            root = ElementTree.fromstring(format_diagram(report, agent_reports.agent_graph()))
            assert root.tag == f"{NS}svg"
            assert len(_strips(root)) == 1


class TestReportWithEveryClassOfFinding:
    def test_it_renders_with_its_findings_in_the_table(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        root = _root(report)
        rows = _by_class(root, "g", "threat-row")
        assert len(rows) == len(report.threats) == 4
        assert {_texts(row)[-1] for row in rows} == {"agent_path"}
        badges = _node_boxes(root, badges=True)
        assert {"RuntimeA", "SharedRole", "InterpreterRole"} <= set(badges)

    def test_a_truncated_blast_radius_changes_nothing_in_the_diagram(self) -> None:
        report = agent_reports.agent_report()
        with_radius = format_diagram(report, agent_reports.agent_graph())
        report.agent_blast_radius = [
            replace(entry, truncated=False, aggregated=()) for entry in report.agent_blast_radius
        ]
        assert format_diagram(report, agent_reports.agent_graph()) == with_radius


class TestTheCapsOfThePanels:
    """What the diagram leaves out it counts (A25 6)."""

    def test_paths_past_the_cap_are_counted_in_a_note(self) -> None:
        report = ThreatReport(scanned_resources=11)
        total = AGENT_PATH_MAX_PATHS + 3
        for index in range(total):
            report.add(
                agent_reports.path_threat(agent_reports.direct_path("RuntimeA", f"Memory{index}"))
            )
        root = _root(report)
        assert len(_strips(root)) == AGENT_PATH_MAX_PATHS
        assert any(text.startswith("3 more agent paths not shown;") for text in _texts(root))

    def test_entries_not_evaluated_past_the_cap_are_one_row(self) -> None:
        report = agent_reports.agent_report()
        report.not_evaluable = [
            replace(agent_reports.ROLE_GAP, address=f"Role{index}") for index in range(60)
        ]
        rows = _by_class(_root(report), "g", "not-evaluated-row")
        assert len(rows) == NOT_EVALUATED_MAX_ROWS + 1 < 60
        assert f"and {60 - NOT_EVALUATED_MAX_ROWS} more" in _texts(rows[-1])

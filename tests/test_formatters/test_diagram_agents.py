"""The SVG diagram of a report with agent paths: structural assertions.

The access analysis keeps what an agent reaches out of the edges of the graph, so the
diagram projects it from the report: the attack path panel draws the path finding of
highest severity hop by hop, and the lanes get one summary edge per entry and target.
The reports and the graph are built by hand (``agent_reports``).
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
    _boxes_overlap,
    _edge_node_crossings,
    _make_graph_with_nodes,
    _make_report,
    _make_threat,
    _node_boxes,
    _path_points,
)
from tests.test_formatters.test_markdown_agents import HOSTILE
from threatcode.formatters.diagram import (
    AGENT_PATH_MAX_HOPS,
    AGENT_REACH_COLOR,
    AGENT_REACH_DASH,
    AGENT_REACH_MAX_EDGES,
    ATTACK_PATH_ROW_H,
    CANVAS_PAD,
    LEGEND_AGENT_ROW_H,
    LEGEND_H,
    THREAT_TABLE_ROW_H,
    format_diagram,
)
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AttackPath, HopKind, Severity


def _root(report: ThreatReport, graph: InfraGraph | None = None) -> ElementTree.Element:
    return ElementTree.fromstring(format_diagram(report, graph or agent_reports.agent_graph()))


def _by_class(root: ElementTree.Element, tag: str, name: str) -> list[ElementTree.Element]:
    """The elements of a tag whose class list holds ``name``."""
    return [el for el in root.iter(f"{NS}{tag}") if name in (el.get("class") or "").split()]


def _reach_edges(root: ElementTree.Element) -> list[ElementTree.Element]:
    return _by_class(root, "path", "agent-reach-edge")


def _pairs(root: ElementTree.Element) -> list[tuple[str, str]]:
    return [
        (edge.get("data-entry", ""), edge.get("data-target", "")) for edge in _reach_edges(root)
    ]


def _stops(root: ElementTree.Element) -> list[str]:
    return [stop.get("data-id", "") for stop in _by_class(root, "g", "agent-path-stop")]


def _texts(element: ElementTree.Element) -> list[str]:
    return [text.text or "" for text in element.iter(f"{NS}text")]


def _legend_bottom(root: ElementTree.Element) -> float:
    legend = _by_class(root, "g", "legend")[0]
    background = legend.find(f"{NS}rect")
    assert background is not None
    return float(background.get("y", 0)) + float(background.get("height", 0))


def _one_path_report(path: AttackPath, base: Severity = Severity.HIGH) -> ThreatReport:
    report = ThreatReport(scanned_resources=11)
    report.add(agent_reports.path_threat(path, base))
    return report


class TestReportWithoutAgentPaths:
    """Nothing of this appears in a diagram that has no agent path to show."""

    def test_no_agent_element_in_a_diagram_of_rule_findings(self) -> None:
        graph = _make_graph_with_nodes(SAMPLE_NODES, SAMPLE_EDGES)
        threats = [_make_threat(node.id) for node in SAMPLE_NODES]
        svg = format_diagram(_make_report(threats=threats, n_resources=5), graph)
        assert "agent" not in svg.lower()
        assert _legend_bottom(ElementTree.fromstring(svg)) - LEGEND_H == pytest.approx(
            float(ElementTree.fromstring(svg).get("height", 0)) - LEGEND_H - CANVAS_PAD
        )

    def test_findings_about_roles_alone_draw_no_path(self) -> None:
        """A role-level finding and a role that is not evaluable have no path to draw."""
        report = agent_reports.agent_report()
        report.threats = report.threats[2:]
        svg = format_diagram(report, agent_reports.agent_graph())
        assert "agent-reach" not in svg and "agent-path" not in svg
        assert 'data-id="SharedRole"' in svg


class TestSummaryEdges:
    """One edge from the entry to the target for each pair that agent paths connect."""

    def test_ten_paths_between_eight_pairs_draw_eight_edges(self) -> None:
        report = agent_reports.shared_role_report()
        paths = [threat.path for threat in report.threats if threat.path is not None]
        assert len(paths) == 10

        pairs = _pairs(_root(report))

        assert len(pairs) == len(set(pairs)) == 8
        assert set(pairs) == {(path.entry, path.target) for path in paths}

    def test_an_edge_counts_the_findings_it_stands_for(self) -> None:
        root = _root(agent_reports.shared_role_report())
        findings = {
            (edge.get("data-entry"), edge.get("data-target")): edge.get("data-findings")
            for edge in _reach_edges(root)
        }
        # A read and a write of the same memory are two findings and one edge
        assert findings[("RuntimeA", "MemoryB")] == "2"
        assert findings[("RuntimeA", "RuntimeB")] == "1"
        assert findings[("RuntimeA", "Secret")] == "1"

    def test_a_path_of_several_hops_is_one_edge_from_entry_to_target(self) -> None:
        root = _root(_one_path_report(agent_reports.escalation_path()))
        assert _pairs(root) == [("RuntimeA", "Secret")]

    def test_the_tooltip_lists_every_finding_of_the_pair(self) -> None:
        root = _root(agent_reports.shared_role_report())
        groups = {
            (edge.get("data-entry"), edge.get("data-target")): group
            for group in _by_class(root, "g", "edge-group")
            for edge in group.findall(f"{NS}path")
            if "agent-reach-edge" in (edge.get("class") or "")
        }
        title = groups[("RuntimeA", "MemoryB")].find(f"{NS}title")
        assert title is not None
        assert (title.text or "").splitlines() == [
            "Agent reach: RuntimeA → MemoryB",
            "  HIGH - memory.read (definite, 1 hop)",
            "  HIGH - memory.write (definite, 1 hop)",
        ]
        escalation = groups[("RuntimeA", "Secret")].find(f"{NS}title")
        assert escalation is not None
        assert (escalation.text or "").splitlines()[1] == (
            "  HIGH - secrets.read (conditional, 2 hops)"
        )

    def test_a_pair_reached_only_under_assumptions_is_dotted(self) -> None:
        root = _root(agent_reports.shared_role_report())
        styles = {
            (edge.get("data-entry"), edge.get("data-target")): (
                edge.get("data-certainty"),
                edge.get("stroke-dasharray"),
            )
            for edge in _reach_edges(root)
        }
        assert styles[("RuntimeA", "Secret")] == ("conditional", AGENT_REACH_DASH["conditional"])
        assert styles[("RuntimeA", "MemoryB")] == ("definite", AGENT_REACH_DASH["definite"])
        assert AGENT_REACH_DASH["conditional"] != AGENT_REACH_DASH["definite"]

    def test_an_edge_has_the_style_and_the_arrow_of_agent_reach(self) -> None:
        root = _root(agent_reports.shared_role_report())
        markers = [m for m in root.iter(f"{NS}marker") if m.get("id") == "arrow-agent-reach"]
        assert len(markers) == 1
        for edge in _reach_edges(root):
            assert edge.get("stroke") == AGENT_REACH_COLOR
            assert edge.get("fill") == "none"
            assert edge.get("marker-end") == "url(#arrow-agent-reach)"
            # It still reacts like an edge of the graph
            assert "edge" in (edge.get("class") or "").split()

    def test_edges_start_and_end_at_their_nodes(self) -> None:
        root = _root(agent_reports.shared_role_report())
        boxes = _node_boxes(root)
        for edge in _reach_edges(root):
            points = _path_points(edge.get("d", ""))
            for point, address in (
                (points[0], edge.get("data-entry", "")),
                (points[-1], edge.get("data-target", "")),
            ):
                x0, y0, x1, y1 = boxes[address]
                assert _boxes_overlap(
                    (point[0], point[1], point[0], point[1]), (x0 - 1, y0 - 1, x1 + 1, y1 + 1)
                ), f"{edge.get('data-entry')} -> {edge.get('data-target')} misses {address}"

    def test_edges_avoid_unrelated_nodes(self) -> None:
        svg = format_diagram(agent_reports.shared_role_report(), agent_reports.agent_graph())
        assert _edge_node_crossings(svg) == []

    def test_edges_are_drawn_below_the_nodes(self) -> None:
        svg = format_diagram(agent_reports.shared_role_report(), agent_reports.agent_graph())
        assert svg.index('class="agent-reach"') < svg.index('class="node"')

    def test_a_target_outside_the_input_gets_no_edge(self) -> None:
        external = "external:memory:arn:aws:bedrock-agentcore:*:*:memory/*"
        root = _root(_one_path_report(agent_reports.direct_path(target=external)))
        assert _reach_edges(root) == []
        assert _by_class(root, "g", "legend-agent-reach") == []

    def test_an_entry_that_is_no_node_gets_no_edge(self) -> None:
        root = _root(_one_path_report(agent_reports.direct_path(entry="Elsewhere")))
        assert _reach_edges(root) == []
        assert _stops(root) == ["Elsewhere", "MemoryB"]

    def test_a_path_back_to_its_entry_gets_no_edge(self) -> None:
        root = _root(_one_path_report(agent_reports.direct_path("RuntimeA", "RuntimeA")))
        assert _reach_edges(root) == []

    def test_a_pair_the_graph_connects_keeps_both_edges(self) -> None:
        """RuntimeA depends on MemoryA; a path between the two is drawn on the same route."""
        report = _one_path_report(agent_reports.direct_path("RuntimeA", "MemoryA"))
        root = _root(report)
        graph_edges = [
            p
            for p in root.iter(f"{NS}path")
            if p.get("class") == "edge" and p.get("data-type") == "dependency"
        ]
        reach = _reach_edges(root)
        assert len(reach) == 1
        assert reach[0].get("d") in {edge.get("d") for edge in graph_edges}

    def test_the_most_severe_pairs_are_drawn_when_there_are_too_many(self) -> None:
        count = AGENT_REACH_MAX_EDGES + 5
        nodes = [
            InfraNode(
                id="Runtime",
                resource_type=agent_reports.RUNTIME_TYPE,
                name="Runtime",
                category=NodeCategory.COMPUTE,
                trust_zone=TrustZone.PRIVATE,
            ),
            *(
                InfraNode(
                    id=f"Memory{index:02}",
                    resource_type="AWS::BedrockAgentCore::Memory",
                    name=f"Memory{index:02}",
                    category=NodeCategory.DATABASE,
                    trust_zone=TrustZone.DATA,
                )
                for index in range(count)
            ),
        ]
        report = ThreatReport(scanned_resources=len(nodes))
        # The five most severe are the last five the report lists
        for index in range(count):
            base = Severity.CRITICAL if index >= count - 5 else Severity.MEDIUM
            report.add(
                agent_reports.path_threat(
                    agent_reports.direct_path("Runtime", f"Memory{index:02}"), base
                )
            )

        pairs = _pairs(_root(report, _make_graph_with_nodes(nodes)))

        assert len(pairs) == AGENT_REACH_MAX_EDGES
        assert pairs[:5] == [("Runtime", f"Memory{index:02}") for index in range(count - 5, count)]
        assert pairs[5:] == [
            ("Runtime", f"Memory{index:02}") for index in range(AGENT_REACH_MAX_EDGES - 5)
        ]

    def test_the_result_does_not_depend_on_the_order_of_the_findings(self) -> None:
        report = agent_reports.shared_role_report()
        forward = format_diagram(report, agent_reports.agent_graph())
        report.threats.reverse()
        backward = ElementTree.fromstring(format_diagram(report, agent_reports.agent_graph()))
        root = ElementTree.fromstring(forward)
        assert _pairs(backward) == _pairs(root)
        assert _stops(backward) == _stops(root)
        assert [e.get("d") for e in _reach_edges(backward)] == [
            e.get("d") for e in _reach_edges(root)
        ]


class TestAgentPathInThePanel:
    """The attack path panel shows the path finding of highest severity, hop by hop."""

    def test_the_path_is_drawn_from_the_entry_through_every_hop(self) -> None:
        root = _root(_one_path_report(agent_reports.escalation_path(), Severity.CRITICAL))
        panel = _by_class(root, "g", "agent-path")
        assert len(panel) == 1
        assert _stops(root) == ["RuntimeA", "Interpreter", "Secret"]
        assert [t.text for t in _by_class(panel[0], "text", "agent-path-hop")] == [
            "interpreter.invoke",
            "secrets.read",
        ]
        texts = _texts(panel[0])
        assert texts[0] == "Agent Path A (High, conditional): secrets.read"
        assert [texts[2], texts[5], texts[8]] == [
            "entry point",
            "assume, definite",
            "influence, conditional",
        ]

    def test_the_panel_is_inside_the_attack_paths_section(self) -> None:
        root = _root(agent_reports.shared_role_report())
        section = _by_class(root, "g", "attack-paths")
        assert len(section) == 1
        assert _texts(section[0])[0] == "Attack Paths"
        assert len(_by_class(section[0], "g", "agent-path")) == 1

    def test_the_most_severe_path_is_the_one_shown(self) -> None:
        report = ThreatReport(scanned_resources=11)
        report.add(agent_reports.path_threat(agent_reports.direct_path(), Severity.MEDIUM))
        report.add(
            agent_reports.path_threat(
                agent_reports.direct_path("RuntimeB", "MemoryA"), Severity.CRITICAL
            )
        )
        report.add(agent_reports.path_threat(agent_reports.escalation_path(), Severity.HIGH))
        root = _root(report)
        assert _stops(root) == ["RuntimeB", "MemoryA"]
        assert _texts(_by_class(root, "g", "agent-path")[0])[0] == (
            "Agent Path A (Critical, definite): memory.read - most severe of 3 agent attack paths"
        )

    def test_among_equals_the_surest_and_shortest_is_shown(self) -> None:
        report = ThreatReport(scanned_resources=11)
        # Critical and conditional is high, like the two definite paths below
        report.add(agent_reports.path_threat(agent_reports.escalation_path(), Severity.CRITICAL))
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeB", "MemoryA")))
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryB")))
        assert {threat.severity for threat in report.threats} == {Severity.HIGH}
        assert _stops(_root(report)) == ["RuntimeA", "MemoryB"]

    def test_among_equally_severe_and_sure_paths_the_longest_chain_is_shown(self) -> None:
        """A path that gains a role on the way tells the reader more than a single hop.

        Each single hop is in the threat table as well; the panel is the one place that
        draws a chain hop by hop.
        """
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
        assert definite.certainty is agent_reports.DEFINITE
        report = ThreatReport(scanned_resources=11)
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryB")))
        report.add(agent_reports.path_threat(definite))
        assert {threat.severity for threat in report.threats} == {Severity.HIGH}
        assert _stops(_root(report)) == ["RuntimeA", "Interpreter", "Secret"]
        report.threats.reverse()
        assert _stops(_root(report)) == ["RuntimeA", "Interpreter", "Secret"]

    def test_the_pair_of_the_panel_is_drawn_past_the_cap_on_edges(self) -> None:
        """The longest chain is shown, while the edges are ranked shortest first.

        With more equally severe pairs than the cap, the panel's pair would fall past
        it and its edge would not be drawn, nor carry the mark; it takes the place of
        the last pair instead.
        """
        count = AGENT_REACH_MAX_EDGES + 5

        def node(address: str, category: NodeCategory, zone: TrustZone) -> InfraNode:
            return InfraNode(
                id=address,
                resource_type=agent_reports.RUNTIME_TYPE,
                name=address,
                category=category,
                trust_zone=zone,
            )

        nodes = [
            node("Runtime", NodeCategory.COMPUTE, TrustZone.PRIVATE),
            node("Interpreter", NodeCategory.COMPUTE, TrustZone.PRIVATE),
            node("Secret", NodeCategory.STORAGE, TrustZone.DATA),
            *(
                node(f"Memory{index:02}", NodeCategory.DATABASE, TrustZone.DATA)
                for index in range(count)
            ),
        ]
        escalation = agent_reports.escalation_path("Runtime")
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
        report = ThreatReport(scanned_resources=len(nodes))
        for index in range(count):
            report.add(
                agent_reports.path_threat(agent_reports.direct_path("Runtime", f"Memory{index:02}"))
            )
        report.add(agent_reports.path_threat(definite))

        root = _root(report, _make_graph_with_nodes(nodes))

        assert _stops(root) == ["Runtime", "Interpreter", "Secret"]
        pairs = _pairs(root)
        assert len(pairs) == AGENT_REACH_MAX_EDGES
        assert pairs[-1] == ("Runtime", "Secret")
        assert pairs[:-1] == [
            ("Runtime", f"Memory{index:02}") for index in range(AGENT_REACH_MAX_EDGES - 1)
        ]
        assert len(_by_class(root, "g", "agent-path-marker")) == 1

    def test_its_summary_edge_carries_the_mark_of_the_panel(self) -> None:
        root = _root(_one_path_report(agent_reports.escalation_path()))
        marks = _by_class(root, "g", "agent-path-marker")
        assert len(marks) == 1
        assert _texts(marks[0]) == ["A"]
        circle = marks[0].find(f"{NS}circle")
        assert circle is not None and circle.get("fill") == AGENT_REACH_COLOR
        # The mark sits on the route of the edge it names
        points = _path_points(_reach_edges(root)[0].get("d", ""))
        cx, cy = float(circle.get("cx", 0)), float(circle.get("cy", 0))
        xs, ys = [x for x, _ in points], [y for _, y in points]
        assert min(xs) - 1 <= cx <= max(xs) + 1 and min(ys) - 1 <= cy <= max(ys) + 1

    def test_the_mark_covers_no_node(self) -> None:
        root = _root(agent_reports.shared_role_report())
        circle = _by_class(root, "g", "agent-path-marker")[0].find(f"{NS}circle")
        assert circle is not None
        cx, cy, r = (float(circle.get(name, 0)) for name in ("cx", "cy", "r"))
        for address, box in _node_boxes(root).items():
            assert not _boxes_overlap((cx - r, cy - r, cx + r, cy + r), box), address

    def test_a_path_without_a_summary_edge_has_no_mark(self) -> None:
        external = "external:memory:arn:aws:bedrock-agentcore:*:*:memory/*"
        root = _root(_one_path_report(agent_reports.direct_path(target=external)))
        assert _by_class(root, "g", "agent-path-marker") == []
        assert _stops(root) == ["RuntimeA", external]

    def test_a_stop_outside_the_input_has_a_dashed_outline(self) -> None:
        external = "external:memory:arn:aws:bedrock-agentcore:*:*:memory/*"
        root = _root(_one_path_report(agent_reports.direct_path(target=external)))
        outlines = {
            stop.get("data-id"): stop.find(f"{NS}rect")
            for stop in _by_class(root, "g", "agent-path-stop")
        }
        inside, outside = outlines["RuntimeA"], outlines[external]
        assert inside is not None and outside is not None
        assert inside.get("stroke-dasharray") is None
        assert outside.get("stroke-dasharray") == "3,2"
        # The full id is in the tooltip; the box shows what fits
        stop = _by_class(root, "g", "agent-path-stop")[1]
        title = stop.find(f"{NS}title")
        assert title is not None and (title.text or "").startswith(external)
        assert _texts(stop)[0] == "external:memory:a..."

    def test_the_panel_also_lists_the_paths_of_the_graph(self) -> None:
        """The agent path is one more row; the rows the panel always had stay."""
        graph = _make_graph_with_nodes(SAMPLE_NODES, SAMPLE_EDGES)
        threats = [_make_threat(node.id) for node in SAMPLE_NODES]
        plain = _make_report(threats=threats, n_resources=5)
        before = ElementTree.fromstring(format_diagram(plain, graph))

        path = agent_reports.direct_path("aws_lambda_function.api", "aws_s3_bucket.data")
        with_agent = _make_report(
            threats=[*threats, agent_reports.path_threat(path)], n_resources=5
        )
        after = ElementTree.fromstring(format_diagram(with_agent, graph))

        numbered = [t for t in _texts(_by_class(before, "g", "attack-paths")[0]) if "Path " in t]
        assert numbered and all(text.startswith("Attack Path ") for text in numbered)
        headers = [t for t in _texts(_by_class(after, "g", "attack-paths")[0]) if "Path " in t]
        assert headers == ["Agent Path A (High, definite): memory.read", *numbered]
        # Terraform addresses are shown by their last part, as in the other rows
        assert _texts(_by_class(after, "g", "agent-path-stop")[0])[0] == "api"
        # One row more in the panel and one in the table of findings, and the legend
        # line for the edge
        grown = float(after.get("height", 0)) - float(before.get("height", 0))
        assert grown == ATTACK_PATH_ROW_H + THREAT_TABLE_ROW_H + LEGEND_AGENT_ROW_H

    def test_a_long_path_is_drawn_with_its_middle_summarized(self) -> None:
        hops = AGENT_PATH_MAX_HOPS + 4
        stops = [f"Stop{index:02}" for index in range(hops + 1)]
        path = AttackPath(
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
        root = _root(_one_path_report(path))
        assert _stops(root) == [*stops[:4], stops[-3], *stops[-2:]]
        labels = [t.text for t in _by_class(root, "text", "agent-path-hop")]
        assert labels == ["sts.assume"] * 3 + [f"{hops - 5} more hops", "sts.assume", "memory.read"]

    def test_a_path_of_the_longest_length_the_analysis_makes_is_drawn_in_full(self) -> None:
        stops = [f"Stop{index}" for index in range(AGENT_PATH_MAX_HOPS + 1)]
        path = AttackPath(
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
        assert _stops(root) == stops
        # The canvas is wide enough for the last box
        last = _by_class(root, "g", "agent-path-stop")[-1].find(f"{NS}rect")
        assert last is not None
        right = float(last.get("x", 0)) + float(last.get("width", 0))
        assert right <= float(root.get("width", 0)) - CANVAS_PAD / 2

    @pytest.mark.parametrize("kind", list(HopKind), ids=lambda kind: kind.value)
    def test_every_kind_of_hop_is_named_by_its_value(self, kind: HopKind) -> None:
        path = AttackPath(
            "RuntimeA",
            "MemoryB",
            "memory.read",
            (agent_reports.hop("RuntimeA", "MemoryB", kind=kind),),
        )
        root = _root(_one_path_report(path))
        assert _texts(_by_class(root, "g", "agent-path-stop")[1])[1] == f"{kind.value}, definite"


class TestLegend:
    def test_the_legend_names_the_edge_when_one_is_drawn(self) -> None:
        root = _root(agent_reports.shared_role_report())
        rows = _by_class(root, "g", "legend-agent-reach")
        assert len(rows) == 1
        assert _texts(rows[0]) == ["Agent Reach (dotted: conditional)"]
        line = rows[0].find(f"{NS}line")
        assert line is not None and line.get("stroke") == AGENT_REACH_COLOR

    def test_the_legend_grows_by_the_row_and_stays_inside_the_canvas(self) -> None:
        root = _root(agent_reports.shared_role_report())
        legend = _by_class(root, "g", "legend")[0]
        background = legend.find(f"{NS}rect")
        assert background is not None
        assert float(background.get("height", 0)) == LEGEND_H + LEGEND_AGENT_ROW_H
        assert _legend_bottom(root) + CANVAS_PAD == float(root.get("height", 0))
        row = _by_class(root, "g", "legend-agent-reach")[0].find(f"{NS}text")
        assert row is not None
        assert float(row.get("y", 0)) < _legend_bottom(root) - 6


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
        AttackPath(entry, target, entry, (hop,)),
        title=entry,
        description=entry,
        mitigation=entry,
        rule_id="AGENTCORE_PATH_X",
    )
    report = ThreatReport(scanned_resources=2, timestamp=agent_reports.TIMESTAMP)
    report.add(threat)
    return format_diagram(report, graph)


def _as_xml_shows(text: str) -> str:
    """``text`` as a document can hold it: XML has no way to write most control characters.

    The control characters below U+0020 other than tab, line feed and carriage return
    are shown as U+FFFD, the replacement character.
    """
    return "".join("\ufffd" if ord(char) < 0x20 and char not in "\t\n\r" else char for char in text)


class TestHostileNames:
    """A name from a scanned file is text in the diagram, never markup."""

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_the_diagram_is_well_formed_and_has_the_same_elements(self, name: str) -> None:
        hostile = ElementTree.fromstring(_hostile_diagram(HOSTILE[name]))
        benign = ElementTree.fromstring(_hostile_diagram(""))
        assert Counter(el.tag for el in hostile.iter()) == Counter(el.tag for el in benign.iter())
        # The ends of the edge are the addresses, line breaks included
        shown = _as_xml_shows(HOSTILE[name])
        assert _pairs(hostile) == [(f"alpha{shown}omega", f"beta{shown}omega")]
        assert sorted(_node_boxes(hostile)) == [f"alpha{shown}omega", f"beta{shown}omega"]

    @pytest.mark.parametrize(
        "char",
        ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1b", "\x1f", "\ufffe", "\uffff"],
        ids=lambda char: f"U+{ord(char):04X}",
    )
    def test_a_character_xml_forbids_does_not_break_the_diagram(self, char: str) -> None:
        """Without a path too: a resource name with a form feed used to give no SVG at all."""
        node = replace(SAMPLE_NODES[3], id=f"aws_s3_bucket.da{char}ta", name=f"da{char}ta")
        graph = _make_graph_with_nodes([node])
        threat = _make_threat(node.id, title=f"Title{char}", stride_category="tampering")
        threat.description = f"Body{char}"
        threat.mitigation = f"Fix{char}"

        root = ElementTree.fromstring(format_diagram(_make_report([threat], 1), graph))

        assert list(_node_boxes(root)) == ["aws_s3_bucket.da\ufffdta"]
        assert "Title\ufffd" in _texts(root)

    @pytest.mark.parametrize("char", ["\t", "\n", "\r", "\x85", "\u2028", "\ud7ff", "\ue000"])
    def test_a_character_xml_allows_is_kept(self, char: str) -> None:
        node = replace(SAMPLE_NODES[3], id=f"aws_s3_bucket.da{char}ta", name=f"da{char}ta")
        root = ElementTree.fromstring(
            format_diagram(_make_report(n_resources=1), _make_graph_with_nodes([node]))
        )
        assert list(_node_boxes(root)) == [node.id]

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
        svg = _hostile_diagram(text)
        root = ElementTree.fromstring(svg)
        assert not list(root.iter(f"{NS}script")) and not list(root.iter("script"))
        assert all(el.get("onload") is None for el in root.iter())
        edge = _reach_edges(root)[0]
        assert edge.get("data-entry") == f"alpha{text}omega"
        assert _stops(root) == [f"alpha{text}omega", f"beta{text}omega"]

    def test_every_report_of_the_hostile_set_renders(self) -> None:
        """The report the other formatters are attacked with: entry and target are one name."""
        for text in HOSTILE.values():
            report = agent_reports.hostile_report(text)
            ElementTree.fromstring(format_diagram(report, agent_reports.agent_graph()))


class TestReportWithEveryClassOfFinding:
    def test_it_renders_with_its_findings_in_the_table(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        root = _root(report)
        rows = _by_class(root, "g", "threat-row")
        assert len(rows) == len(report.threats) == 4
        assert {_texts(row)[-1] for row in rows} == {"path"}
        # The badge of the entry counts its path findings
        badges = _node_boxes(root, badges=True)
        assert {"RuntimeA", "SharedRole", "InterpreterRole"} <= set(badges)

    def test_a_truncated_blast_radius_changes_nothing_in_the_diagram(self) -> None:
        report = agent_reports.agent_report()
        with_radius = format_diagram(report, agent_reports.agent_graph())
        report.agent_blast_radius = [
            replace(entry, truncated=False, aggregated=()) for entry in report.agent_blast_radius
        ]
        assert format_diagram(report, agent_reports.agent_graph()) == with_radius

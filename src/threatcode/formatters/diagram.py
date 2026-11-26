"""SVG threat model diagram renderer - data flow diagrams with trust zone swim lanes."""

from __future__ import annotations

import logging
import math
import re
import textwrap
from html import escape
from typing import TYPE_CHECKING, Any

import networkx as nx

from threatcode.engine.mitre import TECHNIQUE_DB
from threatcode.formatters.coverage import gap_sentence, kind_word, listed
from threatcode.formatters.diagram_routing import (
    Grid,
    GridNode,
    Point,
    Rect,
    Shape,
    place_on_route,
    point_at_half_length,
    polyline_to_path,
    route_edges,
    route_segments,
)
from threatcode.formatters.severity_filter import SeverityFilter, active_filter
from threatcode.ir.edges import EdgeType
from threatcode.ir.nodes import NodeCategory, TrustZone

if TYPE_CHECKING:
    from threatcode.ir.edges import InfraEdge
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.report import ThreatReport
    from threatcode.models.threat import AttackPath, Threat

logger = logging.getLogger(__name__)

# Layout constants
NODE_W = 160
NODE_H = 54
NODE_GAP_X = 36
NODE_GAP_Y = 40
LANE_PAD_X = 80
LANE_PAD_Y = 40
HEADER_H = 44
SUMMARY_BAR_H = 32
LEGEND_H = 140
THREAT_TABLE_ROW_H = 20
THREAT_TABLE_HEADER_H = 28
# The section that lists what was not evaluated: its rows, and the most it lists before a
# last row says how many more there are
NOT_EVALUATED_ROW_H = 20
# The height of the line that says a severity filter left findings out
SEVERITY_FILTER_H = 22
NOT_EVALUATED_MAX_ROWS = 25
MIN_LANE_H = 90
MAX_NODES_PER_ROW = 5
CANVAS_PAD = 20

# Node text baselines (offsets from the node top), shared by every shape so names
# line up across a row; clear of cylinder caps and inside the diamond outline
NODE_TYPE_BASELINE = 21
NODE_NAME_BASELINE = 37
NODE_TYPE_MAX_CHARS = 22
DIAMOND_TYPE_MAX_CHARS = 20

# Routing clearances: keep horizontal runs off node edges and threat badges
CHANNEL_CLEAR_BELOW = 8
CHANNEL_CLEAR_ABOVE = 14
GAP_CLEAR = 6

# Boundary label geometry (font-size 9, semibold, uppercase)
EDGE_LABEL_FONT = 9
EDGE_LABEL_CHAR_W = 5.9
# Glyphs much narrower or wider than an average uppercase letter at that size
EDGE_LABEL_GLYPH_W = {" ": 2.6, "I": 2.6, "\u2192": 9.0}
EDGE_LABEL_PAD_X = 8
EDGE_LABEL_H = 16
OVERLAY_CLEARANCE = 5

ZONE_ORDER = [
    TrustZone.INTERNET,
    TrustZone.DMZ,
    TrustZone.PRIVATE,
    TrustZone.DATA,
    TrustZone.MANAGEMENT,
]

ZONE_COLORS: dict[TrustZone, tuple[str, str]] = {
    TrustZone.INTERNET: ("#fef2f2", "#fca5a5"),
    TrustZone.DMZ: ("#fff7ed", "#fdba74"),
    TrustZone.PRIVATE: ("#eff6ff", "#93c5fd"),
    TrustZone.DATA: ("#f0fdf4", "#86efac"),
    TrustZone.MANAGEMENT: ("#faf5ff", "#c4b5fd"),
}

ZONE_LABELS: dict[TrustZone, str] = {
    TrustZone.INTERNET: "INTERNET",
    TrustZone.DMZ: "DMZ",
    TrustZone.PRIVATE: "PRIVATE",
    TrustZone.DATA: "DATA",
    TrustZone.MANAGEMENT: "MANAGEMENT",
}

EDGE_STYLES: dict[EdgeType, tuple[str, str, str]] = {
    # (color, width, dash)
    EdgeType.DEPENDENCY: ("#94a3b8", "1", ""),
    EdgeType.CONTAINMENT: ("#64748b", "1.5", ""),
    EdgeType.NETWORK_FLOW: ("#3b82f6", "1", "4,3"),
    EdgeType.IAM_BINDING: ("#f97316", "1", "2,2"),
    EdgeType.DATA_FLOW: ("#22c55e", "1.5", ""),
}

EDGE_LABELS: dict[EdgeType, str] = {
    EdgeType.DEPENDENCY: "Dependency",
    EdgeType.CONTAINMENT: "Containment",
    EdgeType.NETWORK_FLOW: "Network Flow",
    EdgeType.IAM_BINDING: "IAM Binding",
    EdgeType.DATA_FLOW: "Data Flow",
}

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#3b82f6",
    "info": "#94a3b8",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Attack path visualization constants
ATTACK_PATH_SECTION_TITLE_H = 28
ATTACK_PATH_ROW_H = 56
ATTACK_PATH_NODE_W = 120
ATTACK_PATH_NODE_H = 28
ATTACK_PATH_ARROW_W = 60
ATTACK_PATH_PAD = 16
ATTACK_PATH_MAX_PATHS = 5
ATTACK_PATH_CIRCLE_R = 9

# Agent paths: what the access analysis found (a finding with Threat.path), shown in two
# places. The attack path panel draws the one of highest severity hop by hop. The lanes
# get one summary edge from the entry to the target for each pair a path connects,
# however many hops and capabilities lie between them: the access analysis keeps its
# reach out of the graph's edges, so the diagram projects it from the report.
AGENT_REACH_COLOR = "#9333ea"
# Dash patterns of a summary edge, by the surest path between the pair (the values of
# ReachCertainty a path can have): at least one is definite, or every one holds only
# under assumptions
AGENT_REACH_DASH = {"definite": "7,4", "conditional": "2,4"}
# The most summary edges drawn; the most severe pairs come first
AGENT_REACH_MAX_EDGES = 12
# The arrow between two boxes of the agent path carries a capability id, which is
# longer than an edge type
AGENT_PATH_ARROW_W = 112
AGENT_PATH_LABEL_MAX_CHARS = 26
# The most hops of the agent path drawn one by one; of a longer path the middle is
# summarized. The analysis stops at five hops, so this only bounds a report built by hand.
AGENT_PATH_MAX_HOPS = 6
# What marks the agent path on its summary edge, as the numbers mark the other paths
AGENT_PATH_MARKER = "A"
LEGEND_AGENT_ROW_H = 16

# Entry/target zones for attack path computation
_ENTRY_ZONES = {TrustZone.INTERNET, TrustZone.DMZ}
_TARGET_ZONES = {TrustZone.DATA, TrustZone.MANAGEMENT}

STRIDE_DISPLAY: dict[str, str] = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information_disclosure": "Info Disclosure",
    "denial_of_service": "Denial of Service",
    "elevation_of_privilege": "Elevation of Privilege",
}

# STRIDE element -> shape mapping
_PROCESS_CATEGORIES = {
    NodeCategory.COMPUTE,
    NodeCategory.SERVERLESS,
    NodeCategory.CONTAINER,
    NodeCategory.MONITORING,
    NodeCategory.UNKNOWN,
}
_DATA_STORE_CATEGORIES = {NodeCategory.STORAGE, NodeCategory.DATABASE}
_DATA_FLOW_CATEGORIES = {
    NodeCategory.NETWORK,
    NodeCategory.CDN,
    NodeCategory.DNS,
    NodeCategory.MESSAGING,
}
_ENTITY_CATEGORIES = {NodeCategory.IAM}

FONT_FAMILY = '"Inter", "Segoe UI", system-ui, sans-serif'


def _truncate(text: str, max_len: int) -> str:
    """Truncate text with ellipsis if it exceeds max_len."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


# Average glyph width as a fraction of font size, slightly above Inter's real
# average so truncated text stays inside its column across fallback fonts.
_AVG_CHAR_WIDTH_EM = 0.6
_COLUMN_GAP_PX = 8


def _column_width(chars: int, font_size: float) -> float:
    """The width of a column in which ``_fit`` leaves text of ``chars`` characters whole."""
    return float(math.ceil(chars * font_size * _AVG_CHAR_WIDTH_EM) + _COLUMN_GAP_PX + 1)


def _fit(text: str, width_px: float, font_size: float) -> str:
    """Truncate text so it fits a column of width_px at the given font size."""
    max_chars = int((width_px - _COLUMN_GAP_PX) / (font_size * _AVG_CHAR_WIDTH_EM))
    return _truncate(text, max(max_chars, 4))


class DiagramRenderer:
    """Renders a threat model data flow diagram as SVG."""

    def __init__(
        self,
        report: ThreatReport,
        graph: InfraGraph,
        severity_filter: SeverityFilter | None = None,
    ) -> None:
        self.report = report
        self.graph = graph
        # Not None only when the filter left at least one finding out
        self._severity_filter = active_filter(severity_filter)
        self._severity_filter_y = 0.0
        # Layout state -- populated by _compute_layout
        self._node_positions: dict[str, tuple[float, float]] = {}
        self._zone_lanes: list[tuple[TrustZone, float, float, list[Any]]] = []
        self._canvas_w = 0.0
        self._canvas_h = 0.0
        # Attack path state -- populated by _compute_attack_paths
        self._attack_paths: list[tuple[int, str, list[str]]] = []  # (num, severity, node_ids)
        self._edge_attack_path_map: dict[tuple[str, str], list[int]] = {}
        self._attack_paths_y = 0.0
        # Agent path state -- populated by _compute_agent_paths
        self._agent_path: Threat | None = None  # the finding the panel shows
        # (entry, target) -> the path findings between them, the most severe first, for
        # each summary edge that is drawn
        self._agent_reach: dict[tuple[str, str], list[Threat]] = {}
        self._agent_paths_total = 0
        self._agent_marker: Rect | None = None
        self._legend_h = LEGEND_H
        self._not_evaluated_y = 0.0
        # Routing state -- populated by _compute_routes
        self._node_cells: dict[str, tuple[int, int]] = {}  # node_id -> (col, global row)
        self._grid: Grid | None = None
        self._routes: dict[tuple[str, str], list[Point]] = {}
        self._edge_labels: dict[tuple[str, str], tuple[Rect, str, str]] = {}
        self._edge_markers: dict[tuple[str, str], tuple[Rect, list[int]]] = {}

    def render(self) -> str:
        self._compute_layout()
        parts: list[str] = []
        parts.append(self._svg_open())
        parts.append(self._svg_defs())
        # Opaque canvas so the diagram stays readable in dark-themed viewers
        parts.append(
            f'<rect x="0" y="0" width="{self._canvas_w:.0f}" '
            f'height="{self._canvas_h:.0f}" fill="#ffffff"/>'
        )
        parts.append(self._svg_header())
        parts.append(self._svg_summary_bar())
        for zone, y, h, nodes in self._zone_lanes:
            parts.append(self._svg_zone_lane(zone, y, h, nodes))
        glowing: set[tuple[str, str]] = set()
        for edge in self.graph.edges:
            svg = self._svg_edge(edge, glowing)
            if svg:
                parts.append(svg)
        if self._agent_reach:
            parts.append(self._svg_agent_reach())
        for node_id, (x, y) in self._node_positions.items():
            node = self.graph.get_node(node_id)
            if node:
                parts.append(self._svg_node(node, x, y))
        # Labels and markers sit above nodes so no box can cover them
        parts.append(self._svg_edge_overlays())
        parts.append(self._svg_attack_paths())
        parts.append(self._svg_threat_table())
        # Only a report that lists something has the section; any other is drawn as before
        not_evaluated = self._svg_not_evaluated()
        if not_evaluated:
            parts.append(not_evaluated)
        if self._severity_filter is not None:
            parts.append(self._svg_severity_filter(self._severity_filter))
        parts.append(self._svg_legend())
        parts.append("</svg>")
        return "\n".join(parts)

    # -- Layout ---------------------------------------------------------------

    def _compute_layout(self) -> None:
        zones_map = self.graph.nodes_by_zone()
        y_cursor: float = HEADER_H + SUMMARY_BAR_H + CANVAS_PAD
        max_lane_w = 0.0
        row_base = 0

        for zone in ZONE_ORDER:
            nodes = zones_map.get(zone, [])
            if not nodes:
                continue
            n = len(nodes)
            cols = min(n, MAX_NODES_PER_ROW)
            rows = (n + MAX_NODES_PER_ROW - 1) // MAX_NODES_PER_ROW
            lane_h = max(MIN_LANE_H, rows * (NODE_H + NODE_GAP_Y) - NODE_GAP_Y + LANE_PAD_Y * 2)
            lane_w = LANE_PAD_X + cols * (NODE_W + NODE_GAP_X) + NODE_GAP_X

            for i, node in enumerate(nodes):
                col = i % MAX_NODES_PER_ROW
                row = i // MAX_NODES_PER_ROW
                nx = LANE_PAD_X + NODE_GAP_X + col * (NODE_W + NODE_GAP_X)
                ny = y_cursor + LANE_PAD_Y + row * (NODE_H + NODE_GAP_Y)
                self._node_positions[node.id] = (nx, ny)
                self._node_cells[node.id] = (col, row_base + row)

            self._zone_lanes.append((zone, y_cursor, lane_h, nodes))
            y_cursor += lane_h
            row_base += rows
            max_lane_w = max(max_lane_w, lane_w)

        # Handle empty graph
        if not self._zone_lanes:
            max_lane_w = 400

        # Compute attack paths before sizing
        self._compute_attack_paths()
        self._build_edge_attack_path_map()
        self._compute_agent_paths()

        # Attack path section height
        attack_path_h = 0.0
        panel_rows = len(self._attack_paths) + (1 if self._agent_path is not None else 0)
        if panel_rows:
            attack_path_h = (
                ATTACK_PATH_SECTION_TITLE_H + panel_rows * ATTACK_PATH_ROW_H + ATTACK_PATH_PAD * 2
            )

        # Compute attack path section width requirement
        attack_path_w = 0.0
        for _, _, path_nodes in self._attack_paths:
            n = len(path_nodes)
            pw = ATTACK_PATH_PAD * 2 + n * ATTACK_PATH_NODE_W + (n - 1) * ATTACK_PATH_ARROW_W
            attack_path_w = max(attack_path_w, pw)
        if self._agent_path is not None and self._agent_path.path is not None:
            n = len(_agent_path_steps(self._agent_path.path)) + 1
            pw = ATTACK_PATH_PAD * 2 + n * ATTACK_PATH_NODE_W + (n - 1) * AGENT_PATH_ARROW_W
            attack_path_w = max(attack_path_w, pw)
        if self._agent_reach:
            self._legend_h = LEGEND_H + LEGEND_AGENT_ROW_H

        # Threat table height
        n_threats = len(self.report.threats)
        threat_table_h = 0.0
        if n_threats > 0:
            threat_table_h = (
                THREAT_TABLE_HEADER_H
                + n_threats * THREAT_TABLE_ROW_H
                + 40  # section title + padding
            )

        # Ensure canvas is wide enough for legend, attack paths, and expanded table
        min_legend_w = 900
        self._canvas_w = max(
            max_lane_w + CANVAS_PAD * 2, 400, min_legend_w, attack_path_w + CANVAS_PAD * 2
        )

        # What was not evaluated: a title, a sentence wrapped
        # to the width of the canvas, then one row per entry
        # An int zero, so that the positions below keep the type they always had
        not_evaluated_h: float = 0
        not_evaluated_rows = self._not_evaluated_rows()
        if not_evaluated_rows:
            sentence_lines = len(self._not_evaluated_sentence())
            not_evaluated_h = (
                28 + sentence_lines * 14 + 6 + len(not_evaluated_rows) * NOT_EVALUATED_ROW_H + 16
            )

        self._attack_paths_y = y_cursor
        y_cursor += attack_path_h
        self._threat_table_y = y_cursor
        y_cursor += threat_table_h
        self._not_evaluated_y = y_cursor
        y_cursor += not_evaluated_h
        self._severity_filter_y = y_cursor
        if self._severity_filter is not None:
            y_cursor += SEVERITY_FILTER_H
        self._legend_y = y_cursor
        self._canvas_h = y_cursor + self._legend_h + CANVAS_PAD

        self._compute_routes()
        self._place_edge_overlays()

    # -- Edge routing ---------------------------------------------------------

    def _compute_routes(self) -> None:
        """Route every node pair through the gaps between grid rows and columns."""
        if not self._zone_lanes:
            return

        lane_end: dict[int, float] = {}
        row_tops: dict[int, float] = {}
        for node_id, (_, row) in self._node_cells.items():
            row_tops[row] = self._node_positions[node_id][1]
        for _, lane_y, lane_h, nodes in self._zone_lanes:
            for node in nodes:
                lane_end[self._node_cells[node.id][1]] = lane_y + lane_h

        n_rows = max(row_tops) + 1
        channels: list[tuple[float, float]] = []
        keep_out: dict[int, tuple[float, float]] = {}
        half_label = EDGE_LABEL_H / 2 + OVERLAY_CLEARANCE + 1
        for row in range(n_rows):
            lo = row_tops[row] + NODE_H + CHANNEL_CLEAR_BELOW
            if row + 1 < n_rows:
                hi = row_tops[row + 1] - CHANNEL_CLEAR_ABOVE
                border = lane_end[row]
                if border < row_tops[row + 1]:
                    # Keep runs (and the labels centered on them) off the lane border
                    keep_out[row] = (border - half_label, border + half_label)
            else:
                hi = lane_end[row] - CHANNEL_CLEAR_BELOW
            channels.append((lo, hi))

        n_cols = max(col for col, _ in self._node_cells.values()) + 1
        gaps: list[tuple[float, float]] = []
        for gap in range(n_cols + 1):
            right = LANE_PAD_X + NODE_GAP_X + gap * (NODE_W + NODE_GAP_X)
            gaps.append((right - NODE_GAP_X + GAP_CLEAR, right - GAP_CLEAR))

        grid_nodes: dict[str, GridNode] = {}
        for node_id, (col, row) in self._node_cells.items():
            node = self.graph.get_node(node_id)
            if node is None:
                continue
            x, y = self._node_positions[node_id]
            grid_nodes[node_id] = GridNode(
                id=node_id,
                col=col,
                row=row,
                rect=Rect(x, y, NODE_W, NODE_H),
                shape=_shape_for(node.category),
            )

        self._grid = Grid(nodes=grid_nodes, channels=channels, gaps=gaps, keep_out=keep_out)
        pairs = [(e.source, e.target) for e in self.graph.edges]
        # A summary edge between a pair the graph already connects shares that route
        pairs.extend(self._agent_reach)
        self._routes = route_edges(self._grid, pairs)

    def _overlay_obstacles(self) -> list[Rect]:
        """Areas edge labels and markers must stay clear of: nodes, badges, lane titles."""
        obstacles: list[Rect] = []
        for node_id, (x, y) in self._node_positions.items():
            obstacles.append(Rect(x, y, NODE_W, NODE_H).expand(OVERLAY_CLEARANCE))
            if self._threats_for_node(node_id):
                obstacles.append(_badge_rect(x, y).expand(OVERLAY_CLEARANCE))
        for zone, lane_y, _, _ in self._zone_lanes:
            label = ZONE_LABELS.get(zone, zone.value.upper())
            obstacles.append(Rect(8, lane_y + 12, len(label) * 7.5 + 8, 18))
        return obstacles

    def _place_edge_overlays(self) -> None:
        """Pick collision-free spots for boundary labels and attack path markers."""
        if not self._routes:
            return
        lanes_top = self._zone_lanes[0][1]
        last_lane = self._zone_lanes[-1]
        lanes_bottom = last_lane[1] + last_lane[2]
        bounds = Rect(4, lanes_top + 2, self._canvas_w - 8, lanes_bottom - lanes_top - 4)
        obstacles = self._overlay_obstacles()

        labels: dict[tuple[str, str], tuple[str, str]] = {}
        markers: dict[tuple[str, str], list[int]] = {}
        for edge in self.graph.edges:
            key = (edge.source, edge.target)
            if key not in self._routes:
                continue
            if edge.crosses_trust_boundary and key not in labels:
                text = self._edge_label_text(edge)
                if text:
                    labels[key] = (text, self._edge_tooltip(edge))
            path_nums = self._edge_attack_path_map.get(key) or self._edge_attack_path_map.get(
                (edge.target, edge.source), []
            )
            if path_nums and key not in markers:
                markers[key] = path_nums

        # Lane borders count as lines to keep labels off, like other routes
        lane_borders: list[tuple[Point, Point]] = [
            ((0.0, lane_y), (self._canvas_w, lane_y)) for _, lane_y, _, _ in self._zone_lanes[1:]
        ]

        def avoid_for(key: tuple[str, str]) -> list[tuple[Point, Point]]:
            return lane_borders + [
                seg
                for other, points in self._routes.items()
                if other != key
                for seg in route_segments(points)
            ]

        # Longest routes first: they have the most room, short ones get what is left
        def route_len(key: tuple[str, str]) -> float:
            return -sum(math.dist(a, b) for a, b in route_segments(self._routes[key]))

        for key in sorted(labels, key=lambda k: (route_len(k), k)):
            text, tooltip = labels[key]
            size = (_label_text_width(text) + EDGE_LABEL_PAD_X * 2, EDGE_LABEL_H)
            points = self._routes[key]
            rect = place_on_route(points, size, obstacles, bounds, avoid_for(key))
            if rect is None:
                # Nothing is free; fall back to the midpoint, still drawn above nodes
                mx, my = point_at_half_length(points)
                rect = Rect(mx - size[0] / 2, my - size[1] / 2, size[0], size[1])
            self._edge_labels[key] = (rect, text, tooltip)
            obstacles.append(rect.expand(OVERLAY_CLEARANCE))

        for key, path_nums in markers.items():
            d = ATTACK_PATH_CIRCLE_R * 2
            size = (len(path_nums) * (d + 2) - 2, d)
            rect = place_on_route(self._routes[key], size, obstacles, bounds, avoid_for(key))
            if rect is None:
                mx, my = point_at_half_length(self._routes[key])
                rect = Rect(mx - size[0] / 2, my - size[1] / 2, size[0], size[1])
            self._edge_markers[key] = (rect, path_nums)
            obstacles.append(rect.expand(OVERLAY_CLEARANCE))

        # The summary edge of the path the panel shows carries its mark
        shown = self._agent_path.path if self._agent_path is not None else None
        marked = (shown.entry, shown.target) if shown is not None else None
        if marked is not None and marked in self._agent_reach and marked in self._routes:
            d = ATTACK_PATH_CIRCLE_R * 2
            route = self._routes[marked]
            rect = place_on_route(route, (d, d), obstacles, bounds, avoid_for(marked))
            if rect is None:
                mx, my = point_at_half_length(route)
                rect = Rect(mx - d / 2, my - d / 2, d, d)
            self._agent_marker = rect
            obstacles.append(rect.expand(OVERLAY_CLEARANCE))

    def _threats_for_node(self, node_id: str) -> list[Threat]:
        return [t for t in self.report.threats if t.resource_address == node_id]

    def _sorted_threats(self) -> list[Threat]:
        """Return all threats sorted by severity (critical first)."""
        rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        return sorted(self.report.threats, key=lambda t: rank.get(t.severity.value, 99))

    # -- Attack path computation -----------------------------------------------

    def _compute_attack_paths(self) -> None:
        """Find exploitable routes from entry points to critical targets."""
        nodes = self.graph.nodes
        if not nodes:
            return

        # Identify entry and target nodes that have threats
        threat_nodes = {t.resource_address for t in self.report.threats}
        entries = [
            nid for nid, n in nodes.items() if n.trust_zone in _ENTRY_ZONES and nid in threat_nodes
        ]
        targets = [
            nid for nid, n in nodes.items() if n.trust_zone in _TARGET_ZONES and nid in threat_nodes
        ]

        if not entries or not targets:
            return

        # Use undirected view for pathfinding (attacks can traverse edges either way)
        undirected = self.graph._graph.to_undirected()

        raw_paths: list[tuple[str, list[str]]] = []
        seen: set[tuple[str, ...]] = set()
        severity_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}

        for entry in entries:
            for target in targets:
                if entry == target:
                    continue
                try:
                    path = nx.shortest_path(undirected, entry, target)
                except nx.NetworkXNoPath:
                    continue

                path_key = tuple(path)
                if path_key in seen:
                    continue
                seen.add(path_key)

                # Only keep paths where >= 2 nodes have threats
                threatened_in_path = [nid for nid in path if nid in threat_nodes]
                if len(threatened_in_path) < 2:
                    continue

                # Determine worst severity across threats on path nodes
                worst_sev = "info"
                for nid in path:
                    for t in self._threats_for_node(nid):
                        if severity_rank.get(t.severity.value, 99) < severity_rank.get(
                            worst_sev, 99
                        ):
                            worst_sev = t.severity.value

                raw_paths.append((worst_sev, list(path)))

        # Sort by worst severity (critical first), limit
        raw_paths.sort(key=lambda p: severity_rank.get(p[0], 99))
        self._attack_paths = [
            (i + 1, sev, path) for i, (sev, path) in enumerate(raw_paths[:ATTACK_PATH_MAX_PATHS])
        ]

    def _build_edge_attack_path_map(self) -> None:
        """Map (source, target) edge pairs to attack path numbers."""
        self._edge_attack_path_map = {}
        for path_num, _, path_nodes in self._attack_paths:
            for i in range(len(path_nodes) - 1):
                a, b = path_nodes[i], path_nodes[i + 1]
                # Check both directions since undirected pathfinding may reverse edges
                for key in [(a, b), (b, a)]:
                    self._edge_attack_path_map.setdefault(key, []).append(path_num)

    def _compute_agent_paths(self) -> None:
        """Pick the agent path of the panel and the summary edges of the lanes.

        The panel shows the path finding of highest severity (``_panel_key``). Among
        equals it shows the surest, and among those the one with the most hops: a path
        that gains a role on the way shows the reader a chain the findings of single
        hops do not, while each of those hops is also in the threat table. The lanes get
        at most one summary edge per entry and target, for the pairs whose two ends are
        nodes of the diagram: an external target has no node to draw to. They are ranked
        by severity, then surest and shortest (``AttackPath.order_key``); past
        ``AGENT_REACH_MAX_EDGES`` the least severe pairs are left out, and the panel says
        how many paths there are.
        """
        ranked = sorted(
            ((threat, threat.path) for threat in self.report.threats if threat.path is not None),
            key=lambda found: (-found[0].severity.rank, found[1].order_key(), found[0].id),
        )
        if not ranked:
            return
        self._agent_path = min(ranked, key=_panel_key)[0]
        self._agent_paths_total = len(ranked)

        pairs: dict[tuple[str, str], list[Threat]] = {}
        for threat, path in ranked:
            if (
                path.entry != path.target
                and path.entry in self._node_positions
                and path.target in self._node_positions
            ):
                pairs.setdefault((path.entry, path.target), []).append(threat)
        # In the order of each pair's most severe finding. The pair of the panel's path is
        # always drawn, so that its summary edge can carry the panel's mark: past the cap
        # it takes the place of the last pair.
        kept = list(pairs)[:AGENT_REACH_MAX_EDGES]
        shown = self._agent_path.path
        panel_pair = (shown.entry, shown.target) if shown is not None else None
        if panel_pair in pairs and panel_pair not in kept:
            kept[-1] = panel_pair
        self._agent_reach = {pair: pairs[pair] for pair in kept}

    def _format_mitre_techniques(self, threat: Threat) -> str:
        """Format MITRE ATT&CK technique IDs with names."""
        if not threat.mitre_techniques:
            return "-"
        parts: list[str] = []
        for tid in threat.mitre_techniques:
            tech = TECHNIQUE_DB.get(tid)
            if tech:
                parts.append(f"{tid}: {tech['name']}")
            else:
                parts.append(tid)
        return ", ".join(parts)

    # -- SVG building blocks --------------------------------------------------

    def _svg_open(self) -> str:
        w = self._canvas_w
        h = self._canvas_h
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" '
            f'viewBox="0 0 {w:.0f} {h:.0f}" '
            f'width="{w:.0f}" height="{h:.0f}" '
            f"font-family={_quote(FONT_FAMILY)}>"
        )

    def _svg_defs(self) -> str:
        # The glow region is in user space: straight edges have a zero-height (or
        # zero-width) bounding box, and a bbox-relative region would clip them away.
        return (
            "<defs>"
            + self._svg_style()
            + '<filter id="shadow" x="-4%" y="-4%" width="108%" height="116%">'
            '<feDropShadow dx="0" dy="1" stdDeviation="2" flood-opacity="0.08"/>'
            "</filter>"
            f'<filter id="glow" filterUnits="userSpaceOnUse" x="0" y="0" '
            f'width="{self._canvas_w:.0f}" height="{self._canvas_h:.0f}">'
            '<feGaussianBlur stdDeviation="2" result="blur"/>'
            '<feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>'
            "</filter>" + self._svg_arrow_markers() + "</defs>"
        )

    def _svg_style(self) -> str:
        return (
            "<style>"
            ".node { cursor: pointer; }"
            ".node:hover rect, .node:hover ellipse, "
            ".node:hover polygon { stroke-width: 2.5; stroke: #475569; }"
            ".edge { cursor: pointer; }"
            ".edge:hover { stroke-width: 3 !important; opacity: 0.9; }"
            ".threat-row:hover rect { opacity: 0.8; }"
            ".tooltip { display: none; }"
            ".node:hover .tooltip, .edge:hover .tooltip { display: block; }"
            ".attack-path-marker { pointer-events: none; }"
            "</style>"
        )

    def _svg_arrow_markers(self) -> str:
        markers: list[str] = []
        for etype, (color, _, _) in EDGE_STYLES.items():
            mid = f"arrow-{etype.value}"
            markers.append(
                f'<marker id="{mid}" viewBox="0 0 10 7" refX="10" refY="3.5" '
                f'markerWidth="8" markerHeight="6" orient="auto-start-reverse">'
                f'<polygon points="0 0, 10 3.5, 0 7" fill="{color}"/>'
                f"</marker>"
            )
        markers.append(
            '<marker id="arrow-boundary" viewBox="0 0 10 7" refX="10" refY="3.5" '
            'markerWidth="8" markerHeight="6" orient="auto-start-reverse">'
            '<polygon points="0 0, 10 3.5, 0 7" fill="#ef4444"/>'
            "</marker>"
        )
        markers.append(
            '<marker id="arrow-attack-path" viewBox="0 0 10 7" refX="10" refY="3.5" '
            'markerWidth="8" markerHeight="6" orient="auto-start-reverse">'
            '<polygon points="0 0, 10 3.5, 0 7" fill="#dc2626"/>'
            "</marker>"
        )
        if self._agent_reach:
            markers.append(
                '<marker id="arrow-agent-reach" viewBox="0 0 10 7" refX="10" refY="3.5" '
                'markerWidth="8" markerHeight="6" orient="auto-start-reverse">'
                f'<polygon points="0 0, 10 3.5, 0 7" fill="{AGENT_REACH_COLOR}"/>'
                "</marker>"
            )
        return "".join(markers)

    def _svg_header(self) -> str:
        w = self._canvas_w
        n_res = self.report.scanned_resources or self.graph.node_count
        n_threats = len(self.report.threats)
        title = "ThreatCode Threat Model"
        meta = f"{n_res} resources \u00b7 {n_threats} threats"
        ts = self.report.timestamp[:19] if self.report.timestamp else ""
        return (
            f'<rect x="0" y="0" width="{w:.0f}" height="{HEADER_H}" fill="#1e293b" rx="0"/>'
            f'<text x="16" y="{HEADER_H // 2 + 5}" fill="#ffffff" '
            f'font-size="14" font-weight="600">{_esc(title)}</text>'
            f'<text x="{w - 16}" y="{HEADER_H // 2 + 5}" fill="#94a3b8" '
            f'font-size="11" text-anchor="end">{_esc(meta)} \u00b7 {_esc(ts)}</text>'
        )

    def _svg_summary_bar(self) -> str:
        w = self._canvas_w
        y = HEADER_H
        parts: list[str] = [
            '<g class="summary-bar">',
            f'<rect x="0" y="{y}" width="{w:.0f}" height="{SUMMARY_BAR_H}" fill="#f1f5f9"/>',
            f'<line x1="0" y1="{y + SUMMARY_BAR_H}" x2="{w:.0f}" '
            f'y2="{y + SUMMARY_BAR_H}" stroke="#e2e8f0" stroke-width="1"/>',
        ]

        # Count threats by severity
        counts: dict[str, int] = {}
        stride_cats: set[str] = set()
        for t in self.report.threats:
            counts[t.severity.value] = counts.get(t.severity.value, 0) + 1
            stride_cats.add(t.stride_category)

        cx = 16.0
        cy = y + SUMMARY_BAR_H / 2 + 4
        for sev in SEVERITY_ORDER:
            count = counts.get(sev, 0)
            if count == 0:
                continue
            color = SEVERITY_COLORS.get(sev, "#94a3b8")
            label = f"{count} {sev.capitalize()}"
            pill_w = len(label) * 6.5 + 16
            # Pill background
            parts.append(
                f'<rect x="{cx:.0f}" y="{cy - 10:.0f}" width="{pill_w:.0f}" '
                f'height="18" rx="9" fill="{color}" opacity="0.15"/>'
            )
            # Pill dot
            parts.append(f'<circle cx="{cx + 10:.0f}" cy="{cy - 1:.0f}" r="3" fill="{color}"/>')
            # Pill text
            parts.append(
                f'<text x="{cx + 17:.0f}" y="{cy + 3:.0f}" fill="{color}" '
                f'font-size="10" font-weight="600">{_esc(label)}</text>'
            )
            cx += pill_w + 8

        if self.report.not_evaluable:
            # Whatever a filter left of the threats, the bar says the scan left something out
            incomplete = self.report.incomplete
            color = "#b91c1c" if incomplete else "#64748b"
            short = "Scan incomplete" if incomplete else "Not evaluated in full"
            label = f"{short}: {listed(self.report)} listed below"
            # The total sits at the right end of the bar; the short label leaves it room
            room = w - 16 - _summary_total_width(self.report) - 16 - cx
            if len(label) * 5.6 + 16 > room:
                label = short
            pill_w = len(label) * 5.6 + 16
            parts.append(
                f'<g class="not-evaluated-flag"><rect x="{cx:.0f}" y="{cy - 10:.0f}" '
                f'width="{pill_w:.0f}" height="18" rx="9" fill="{color}" opacity="0.15"/>'
                f'<text x="{cx + 8:.0f}" y="{cy + 3:.0f}" fill="{color}" font-size="10" '
                f'font-weight="600">{_esc(label)}</text></g>'
            )
            cx += pill_w + 8

        # Total summary
        total = len(self.report.threats)
        n_stride = len(stride_cats)
        if total > 0:
            summary = f"Total: {total} threats across {n_stride} STRIDE categories"
            parts.append(
                f'<text x="{w - 16:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
                f'font-size="9" text-anchor="end">{_esc(summary)}</text>'
            )

        parts.append("</g>")
        return "\n".join(parts)

    def _svg_zone_lane(self, zone: TrustZone, y: float, h: float, nodes: list[Any]) -> str:
        w = self._canvas_w
        fill, border = ZONE_COLORS.get(zone, ("#f8fafc", "#cbd5e1"))
        label = ZONE_LABELS.get(zone, zone.value.upper())
        return (
            f'<g class="zone-{zone.value}">'
            f'<rect x="0" y="{y:.0f}" width="{w:.0f}" height="{h:.0f}" '
            f'fill="{fill}" stroke="{border}" stroke-width="1"/>'
            f'<text x="12" y="{y + 24:.0f}" fill="{border}" '
            f'font-size="10" font-weight="600" letter-spacing="0.5">{_esc(label)}</text>'
            f"</g>"
        )

    def _svg_node(self, node: Any, x: float, y: float) -> str:
        threats = self._threats_for_node(node.id)
        cat = node.category
        if cat in _DATA_STORE_CATEGORIES:
            shape = self._svg_node_datastore(x, y, NODE_W, NODE_H)
        elif cat in _DATA_FLOW_CATEGORIES:
            shape = self._svg_node_dataflow(x, y, NODE_W, NODE_H)
        elif cat in _ENTITY_CATEGORIES:
            shape = self._svg_node_entity(x, y, NODE_W, NODE_H)
        else:
            shape = self._svg_node_process(x, y, NODE_W, NODE_H)

        # Resource type (first part of ID before the dot, or resource_type)
        res_type = node.resource_type if node.resource_type else node.id.split(".")[0]
        max_chars = DIAMOND_TYPE_MAX_CHARS if cat in _DATA_FLOW_CATEGORIES else NODE_TYPE_MAX_CHARS
        res_type_display = _truncate(res_type, max_chars)

        # Short name: last segment after dot
        short_name = node.name if "." not in node.id else node.id.rsplit(".", 1)[-1]

        parts = [
            f'<g class="node" data-id={_quote(node.id)} filter="url(#shadow)">',
            shape,
            # Resource type label (top, 8px gray)
            f'<text x="{x + NODE_W / 2:.0f}" y="{y + NODE_TYPE_BASELINE:.0f}" fill="#94a3b8" '
            f'font-size="8" text-anchor="middle">{_esc(res_type_display)}</text>',
            # Resource short name (center, 11px bold)
            f'<text x="{x + NODE_W / 2:.0f}" y="{y + NODE_NAME_BASELINE:.0f}" '
            f'fill="#1e293b" font-size="11" font-weight="600" text-anchor="middle">'
            f"{_esc(short_name)}</text>",
        ]

        # Tooltip via <title>
        tooltip = self._node_tooltip(node, threats)
        parts.append(f"<title>{_esc(tooltip)}</title>")

        if threats:
            worst = max(threats, key=lambda t: t.severity.rank)
            badge = self._svg_threat_badge(
                x + NODE_W - 10,
                y - 4,
                len(threats),
                worst.severity.value,
            )
            parts.append(badge)

        parts.append("</g>")
        return "\n".join(parts)

    def _node_tooltip(self, node: Any, threats: list[Threat]) -> str:
        """Build native browser tooltip text for a node."""
        zone_label = ZONE_LABELS.get(node.trust_zone, node.trust_zone.value.upper())
        lines = [
            node.id,
            f"Zone: {zone_label} | Category: {node.category.value}",
        ]
        if threats:
            sorted_threats = sorted(threats, key=lambda t: -t.severity.rank)
            lines.append("")
            lines.append(f"{len(threats)} threats:")
            for t in sorted_threats:
                sev = t.severity.value.upper()
                stride = STRIDE_DISPLAY.get(t.stride_category, t.stride_category)
                lines.append(f"  {sev} - {t.title} ({stride})")
        return "\n".join(lines)

    def _svg_node_process(self, x: float, y: float, w: float, h: float) -> str:
        return (
            f'<rect x="{x:.0f}" y="{y:.0f}" width="{w}" height="{h}" '
            f'rx="6" ry="6" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
        )

    def _svg_node_datastore(self, x: float, y: float, w: float, h: float) -> str:
        ry = 6
        return (
            f'<rect x="{x:.0f}" y="{y + ry:.0f}" width="{w}" height="{h - ry * 2}" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
            f'<ellipse cx="{x + w / 2:.0f}" cy="{y + ry:.0f}" rx="{w / 2}" ry="{ry}" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
            f'<ellipse cx="{x + w / 2:.0f}" cy="{y + h - ry:.0f}" rx="{w / 2}" ry="{ry}" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
        )

    def _svg_node_dataflow(self, x: float, y: float, w: float, h: float) -> str:
        cx = x + w / 2
        cy = y + h / 2
        hw = w / 2
        hh = h / 2
        points = f"{cx},{cy - hh} {cx + hw},{cy} {cx},{cy + hh} {cx - hw},{cy}"
        return f'<polygon points="{points}" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'

    def _svg_node_entity(self, x: float, y: float, w: float, h: float) -> str:
        return (
            f'<rect x="{x:.0f}" y="{y:.0f}" width="{w}" height="{h}" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>'
            f'<rect x="{x + 3:.0f}" y="{y + 3:.0f}" width="{w - 6}" height="{h - 6}" '
            f'fill="none" stroke="#cbd5e1" stroke-width="1"/>'
        )

    def _svg_threat_badge(self, x: float, y: float, count: int, severity: str) -> str:
        color = SEVERITY_COLORS.get(severity, "#94a3b8")
        return (
            f'<circle cx="{x:.0f}" cy="{y:.0f}" r="7" fill="{color}"/>'
            f'<text x="{x:.0f}" y="{y + 3.5:.0f}" fill="#ffffff" '
            f'font-size="9" font-weight="600" text-anchor="middle">{count}</text>'
        )

    def _svg_edge(self, edge: InfraEdge, glowing: set[tuple[str, str]]) -> str:
        key = (edge.source, edge.target)
        points = self._routes.get(key)
        if not points:
            return ""

        path_d = polyline_to_path(points)

        is_boundary = edge.crosses_trust_boundary
        if is_boundary:
            color = "#ef4444"
            width = "2"
            dash = ""
            marker = "url(#arrow-boundary)"
            # Parallel edges share a route; glow once so stacked glows do not darken
            filt = "" if key in glowing else ' filter="url(#glow)"'
            glowing.add(key)
        else:
            color, width, dash = EDGE_STYLES.get(edge.edge_type, ("#94a3b8", "1", ""))
            marker = f"url(#arrow-{edge.edge_type.value})"
            filt = ""

        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""

        # Build tooltip
        tooltip = self._edge_tooltip(edge)

        parts: list[str] = [
            '<g class="edge-group">',
            f'<path d="{path_d}" fill="none" stroke="{color}" '
            f'stroke-width="{width}"{dash_attr} stroke-linejoin="round" '
            f'marker-end="{marker}"{filt} '
            f'class="edge" data-type="{edge.edge_type.value}" '
            f'data-boundary="{str(is_boundary).lower()}"/>',
            f"<title>{_esc(tooltip)}</title>",
            "</g>",
        ]
        return "\n".join(parts)

    def _edge_tooltip(self, edge: InfraEdge) -> str:
        """Build tooltip text for an edge."""
        if edge.crosses_trust_boundary:
            src_zone = edge.metadata.get("source_zone", "?")
            tgt_zone = edge.metadata.get("target_zone", "?")
            return (
                f"Trust boundary crossing: {src_zone} \u2192 {tgt_zone}\n"
                f"Data should be encrypted, authenticated, and validated"
            )
        label = EDGE_LABELS.get(edge.edge_type, edge.edge_type.value)
        return f"{label}: {edge.source} \u2192 {edge.target}"

    def _edge_label_text(self, edge: InfraEdge) -> str:
        """Return zone transition label for boundary-crossing edges."""
        src_zone = edge.metadata.get("source_zone", "")
        tgt_zone = edge.metadata.get("target_zone", "")
        if src_zone and tgt_zone:
            return f"{src_zone.upper()} \u2192 {tgt_zone.upper()}"
        return ""

    def _svg_edge_overlays(self) -> str:
        """Render boundary labels and attack path markers in a layer above the nodes."""
        if not self._edge_labels and not self._edge_markers and self._agent_marker is None:
            return ""
        parts: list[str] = ['<g class="edge-overlays">']
        for rect, text, tooltip in self._edge_labels.values():
            parts.append(self._svg_edge_label(rect, text, tooltip))
        for rect, path_nums in self._edge_markers.values():
            cy = rect.cy
            for j, pnum in enumerate(path_nums):
                cx = rect.x + ATTACK_PATH_CIRCLE_R + j * (ATTACK_PATH_CIRCLE_R * 2 + 2)
                parts.append(
                    f'<g class="attack-path-marker">'
                    f'<circle cx="{cx:.1f}" cy="{cy:.1f}" '
                    f'r="{ATTACK_PATH_CIRCLE_R}" fill="#dc2626" '
                    f'stroke="#ffffff" stroke-width="1.5"/>'
                    f'<text x="{cx:.1f}" y="{cy + 3.2:.1f}" fill="#ffffff" '
                    f'font-size="9" font-weight="700" text-anchor="middle">{pnum}</text>'
                    f"</g>"
                )
        if self._agent_marker is not None:
            rect = self._agent_marker
            parts.append(
                f'<g class="attack-path-marker agent-path-marker">'
                f'<circle cx="{rect.cx:.1f}" cy="{rect.cy:.1f}" '
                f'r="{ATTACK_PATH_CIRCLE_R}" fill="{AGENT_REACH_COLOR}" '
                f'stroke="#ffffff" stroke-width="1.5"/>'
                f'<text x="{rect.cx:.1f}" y="{rect.cy + 3.2:.1f}" fill="#ffffff" '
                f'font-size="9" font-weight="700" text-anchor="middle">{AGENT_PATH_MARKER}</text>'
                f"</g>"
            )
        parts.append("</g>")
        return "\n".join(parts)

    def _svg_agent_reach(self) -> str:
        """The summary edges: one from the entry to the target of each pair of agent paths."""
        parts: list[str] = ['<g class="agent-reach">']
        for (entry, target), threats in self._agent_reach.items():
            points = self._routes.get((entry, target))
            if not points:
                continue
            paths = [threat.path for threat in threats if threat.path is not None]
            # Definite when one of the paths is: the pair is reached whatever is assumed
            certainty = max((path.certainty for path in paths), key=lambda found: found.rank).value
            lines = [f"Agent reach: {entry} \u2192 {target}"]
            for threat, path in zip(threats, paths):
                hops = len(path.hops)
                lines.append(
                    f"  {threat.severity.value.upper()} - {path.capability} "
                    f"({path.certainty.value}, {hops} hop{'' if hops == 1 else 's'})"
                )
            parts.append(
                '<g class="edge-group">'
                f'<path d="{polyline_to_path(points)}" fill="none" stroke="{AGENT_REACH_COLOR}" '
                f'stroke-width="2" stroke-dasharray="{AGENT_REACH_DASH[certainty]}" '
                f'stroke-linejoin="round" marker-end="url(#arrow-agent-reach)" '
                f'class="edge agent-reach-edge" data-entry={_quote(entry)} '
                f'data-target={_quote(target)} data-certainty="{certainty}" '
                f'data-findings="{len(threats)}"/>'
                f"<title>{_esc(chr(10).join(lines))}</title>"
                "</g>"
            )
        parts.append("</g>")
        return "\n".join(parts)

    def _svg_edge_label(self, rect: Rect, text: str, tooltip: str) -> str:
        """Render a boundary-crossing label on an opaque pill so it reads over edges."""
        return (
            f'<g class="edge-label-group">'
            f"<title>{_esc(tooltip)}</title>"
            f'<rect class="edge-label-bg" x="{rect.x:.1f}" y="{rect.y:.1f}" '
            f'width="{rect.w:.1f}" height="{rect.h:.1f}" rx="3" fill="#ffffff" '
            f'stroke="#fca5a5" stroke-width="1"/>'
            f'<text x="{rect.cx:.1f}" y="{rect.cy + 3.2:.1f}" fill="#dc2626" '
            f'font-size="{EDGE_LABEL_FONT}" font-weight="600" text-anchor="middle" '
            f'class="edge-label">{_esc(text)}</text>'
            f"</g>"
        )

    def _svg_attack_paths(self) -> str:
        """Render attack path chains between diagram and threat table."""
        if not self._attack_paths and self._agent_path is None:
            return ""

        y = self._attack_paths_y
        parts: list[str] = ['<g class="attack-paths">']

        # Section title
        parts.append(
            f'<text x="16" y="{y + 18:.0f}" fill="#1e293b" '
            f'font-size="12" font-weight="600">Attack Paths</text>'
        )
        y += ATTACK_PATH_SECTION_TITLE_H

        if self._agent_path is not None and self._agent_path.path is not None:
            parts.append(self._svg_agent_path(self._agent_path, self._agent_path.path, y))
            y += ATTACK_PATH_ROW_H

        for path_num, worst_sev, path_nodes in self._attack_paths:
            sev_color = SEVERITY_COLORS.get(worst_sev, "#94a3b8")
            sev_label = worst_sev.capitalize()

            # Path header line
            parts.append(
                f'<text x="{ATTACK_PATH_PAD + 4:.0f}" y="{y + 14:.0f}" fill="{sev_color}" '
                f'font-size="10" font-weight="600">'
                f"Attack Path {path_num} ({_esc(sev_label)})</text>"
            )
            y += 18

            # Draw chain of nodes with arrows
            cx = float(ATTACK_PATH_PAD)
            node_cy = y + ATTACK_PATH_NODE_H / 2

            for i, nid in enumerate(path_nodes):
                short_name = nid.rsplit(".", 1)[-1] if "." in nid else nid
                short_name = _truncate(short_name, 14)

                # Node box
                parts.append(
                    f'<rect x="{cx:.0f}" y="{y:.0f}" '
                    f'width="{ATTACK_PATH_NODE_W}" height="{ATTACK_PATH_NODE_H}" '
                    f'rx="4" fill="#ffffff" stroke="{sev_color}" stroke-width="1.5"/>'
                )
                # Node label
                parts.append(
                    f'<text x="{cx + ATTACK_PATH_NODE_W / 2:.0f}" '
                    f'y="{node_cy + 4:.0f}" fill="#1e293b" '
                    f'font-size="9" font-weight="600" text-anchor="middle">'
                    f"{_esc(short_name)}</text>"
                )

                # Annotation below: worst threat title for this node
                node_threats = self._threats_for_node(nid)
                if node_threats:
                    worst_t = max(node_threats, key=lambda t: t.severity.rank)
                    ann = _truncate(worst_t.title, 18)
                    parts.append(
                        f'<text x="{cx + ATTACK_PATH_NODE_W / 2:.0f}" '
                        f'y="{y + ATTACK_PATH_NODE_H + 12:.0f}" fill="#64748b" '
                        f'font-size="7" text-anchor="middle">{_esc(ann)}</text>'
                    )

                cx += ATTACK_PATH_NODE_W

                # Arrow to next node
                if i < len(path_nodes) - 1:
                    # Find edge type between this pair
                    edge_label = self._find_edge_type_label(nid, path_nodes[i + 1])
                    arrow_y = node_cy
                    parts.append(
                        f'<line x1="{cx:.0f}" y1="{arrow_y:.0f}" '
                        f'x2="{cx + ATTACK_PATH_ARROW_W - 8:.0f}" y2="{arrow_y:.0f}" '
                        f'stroke="{sev_color}" stroke-width="1.5" '
                        f'marker-end="url(#arrow-attack-path)"/>'
                    )
                    if edge_label:
                        parts.append(
                            f'<text x="{cx + ATTACK_PATH_ARROW_W / 2:.0f}" '
                            f'y="{arrow_y - 5:.0f}" fill="#94a3b8" '
                            f'font-size="7" text-anchor="middle">{_esc(edge_label)}</text>'
                        )
                    cx += ATTACK_PATH_ARROW_W

            y += ATTACK_PATH_ROW_H - 18  # remaining row height

        parts.append("</g>")
        return "\n".join(parts)

    def _svg_agent_path(self, threat: Threat, path: AttackPath, y: float) -> str:
        """The row of the panel for the agent path: the entry and one box per hop.

        Above each arrow stands the capability the hop uses, and below each box what the
        hop gives (its kind) and how sure it is. A stop that is no node of the diagram,
        an external target, has a dashed outline.
        """
        sev = threat.severity.value
        sev_color = SEVERITY_COLORS.get(sev, "#94a3b8")
        others = self._agent_paths_total - 1
        header = (
            f"Agent Path {AGENT_PATH_MARKER} ({sev.capitalize()}, {path.certainty.value}): "
            f"{_truncate(path.capability, 40)}"
        )
        if others:
            header += f" - most severe of {self._agent_paths_total} agent attack paths"
        parts: list[str] = [
            '<g class="agent-path">',
            f'<text x="{ATTACK_PATH_PAD + 4:.0f}" y="{y + 14:.0f}" fill="{sev_color}" '
            f'font-size="10" font-weight="600">{_esc(header)}</text>',
        ]
        y += 18
        node_cy = y + ATTACK_PATH_NODE_H / 2
        cx = float(ATTACK_PATH_PAD)

        def box(address: str, note: str, tooltip: str) -> None:
            in_diagram = address in self._node_positions
            short = address.rsplit(".", 1)[-1] if in_diagram and "." in address else address
            dash = "" if in_diagram else ' stroke-dasharray="3,2"'
            parts.append(
                f'<g class="agent-path-stop" data-id={_quote(address)}>'
                f'<rect x="{cx:.0f}" y="{y:.0f}" '
                f'width="{ATTACK_PATH_NODE_W}" height="{ATTACK_PATH_NODE_H}" '
                f'rx="4" fill="#ffffff" stroke="{sev_color}" stroke-width="1.5"{dash}/>'
                f'<text x="{cx + ATTACK_PATH_NODE_W / 2:.0f}" '
                f'y="{node_cy + 4:.0f}" fill="#1e293b" '
                f'font-size="9" font-weight="600" text-anchor="middle">'
                f"{_esc(_fit(short, ATTACK_PATH_NODE_W, 9))}</text>"
                f'<text x="{cx + ATTACK_PATH_NODE_W / 2:.0f}" '
                f'y="{y + ATTACK_PATH_NODE_H + 12:.0f}" fill="#64748b" '
                f'font-size="7" text-anchor="middle">{_esc(note)}</text>'
                f"<title>{_esc(tooltip)}</title>"
                "</g>"
            )

        box(path.entry, "entry point", f"{path.entry}\nEntry: taken to be prompt-injected")
        cx += ATTACK_PATH_NODE_W
        for label, destination, note, tooltip in _agent_path_steps(path):
            parts.append(
                f'<line x1="{cx:.0f}" y1="{node_cy:.0f}" '
                f'x2="{cx + AGENT_PATH_ARROW_W - 8:.0f}" y2="{node_cy:.0f}" '
                f'stroke="{sev_color}" stroke-width="1.5" '
                f'marker-end="url(#arrow-attack-path)"/>'
                f'<text x="{cx + AGENT_PATH_ARROW_W / 2:.0f}" '
                f'y="{node_cy - 5:.0f}" fill="#64748b" '
                f'font-size="7" text-anchor="middle" class="agent-path-hop">'
                f"{_esc(_truncate(label, AGENT_PATH_LABEL_MAX_CHARS))}</text>"
            )
            cx += AGENT_PATH_ARROW_W
            box(destination, note, tooltip)
            cx += ATTACK_PATH_NODE_W

        parts.append("</g>")
        return "\n".join(parts)

    def _find_edge_type_label(self, source: str, target: str) -> str:
        """Find the edge type label between two nodes (either direction)."""
        for edge in self.graph.edges:
            if (edge.source == source and edge.target == target) or (
                edge.source == target and edge.target == source
            ):
                return EDGE_LABELS.get(edge.edge_type, edge.edge_type.value)
        return ""

    def _svg_threat_table(self) -> str:
        """Render a full threat listing table below the diagram."""
        threats = self._sorted_threats()
        if not threats:
            return ""

        y = self._threat_table_y
        w = self._canvas_w
        parts: list[str] = ['<g class="threat-table">']

        # Section title
        parts.append(
            f'<text x="16" y="{y + 18:.0f}" fill="#1e293b" '
            f'font-size="12" font-weight="600">Threat Findings</text>'
        )
        y += 28

        # Column widths: severity, STRIDE and source hold short fixed labels, and the
        # free-text columns share what is left of the table width.
        col_sev_w = 66
        col_stride_w = 132  # fits "Elevation of Privilege"
        col_source_w = 50
        flexible = max(w - 40 - col_sev_w - col_stride_w - col_source_w, 320)
        col_res_w = flexible * 0.22
        col_threat_w = flexible * 0.26
        col_desc_w = flexible * 0.28
        col_attack_w = flexible * 0.24

        # Header row
        parts.append(
            f'<rect x="16" y="{y:.0f}" width="{w - 32:.0f}" '
            f'height="{THREAT_TABLE_HEADER_H}" rx="4" fill="#1e293b"/>'
        )
        hx = 24.0
        hy = y + THREAT_TABLE_HEADER_H / 2 + 4
        headers = [
            ("Severity", col_sev_w),
            ("Resource", col_res_w),
            ("Threat", col_threat_w),
            ("Description", col_desc_w),
            ("ATT&amp;CK Technique", col_attack_w),
            ("STRIDE Category", col_stride_w),
            ("Source", col_source_w),
        ]
        for label, col_w in headers:
            parts.append(
                f'<text x="{hx:.0f}" y="{hy:.0f}" fill="#ffffff" '
                f'font-size="9" font-weight="600">{label}</text>'
            )
            hx += col_w

        y += THREAT_TABLE_HEADER_H

        # Data rows
        for i, threat in enumerate(threats):
            row_fill = "#ffffff" if i % 2 == 0 else "#f8fafc"
            parts.append(
                f'<g class="threat-row">'
                f'<rect x="16" y="{y:.0f}" width="{w - 32:.0f}" '
                f'height="{THREAT_TABLE_ROW_H}" fill="{row_fill}"/>'
            )

            rx = 24.0
            ry = y + THREAT_TABLE_ROW_H / 2 + 3.5

            # Severity dot + label
            sev = threat.severity.value
            sev_color = SEVERITY_COLORS.get(sev, "#94a3b8")
            sev_label = sev.upper()
            parts.append(f'<circle cx="{rx + 4:.0f}" cy="{ry - 2:.0f}" r="3" fill="{sev_color}"/>')
            parts.append(
                f'<text x="{rx + 12:.0f}" y="{ry:.0f}" fill="{sev_color}" '
                f'font-size="9" font-weight="600">{_esc(sev_label)}</text>'
            )
            rx += col_sev_w

            # Resource
            res_display = _fit(threat.resource_address, col_res_w, 9)
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#475569" '
                f'font-size="9">{_esc(res_display)}</text>'
            )
            rx += col_res_w

            # Threat title
            title_display = _fit(threat.title, col_threat_w, 9)
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#1e293b" '
                f'font-size="9">{_esc(title_display)}</text>'
            )
            rx += col_threat_w

            # Description (truncated, full in tooltip)
            desc_display = _fit(threat.description.strip(), col_desc_w, 8)
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#64748b" '
                f'font-size="8" class="threat-desc">{_esc(desc_display)}</text>'
            )
            rx += col_desc_w

            # ATT&CK Technique
            mitre_display = _fit(self._format_mitre_techniques(threat), col_attack_w, 8)
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#7c3aed" '
                f'font-size="8" class="threat-mitre">{_esc(mitre_display)}</text>'
            )
            rx += col_attack_w

            # STRIDE category
            stride = STRIDE_DISPLAY.get(threat.stride_category, threat.stride_category)
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#64748b" '
                f'font-size="9">{_esc(_fit(stride, col_stride_w, 9))}</text>'
            )
            rx += col_stride_w

            # Source
            parts.append(
                f'<text x="{rx:.0f}" y="{ry:.0f}" fill="#94a3b8" '
                f'font-size="9">{_esc(threat.source.value)}</text>'
            )

            # Row tooltip - includes mitigation
            tooltip_lines = [f"{threat.title}: {threat.description}"]
            if threat.mitigation:
                tooltip_lines.append(f"Mitigation: {threat.mitigation}")
            parts.append(f"<title>{_esc(chr(10).join(tooltip_lines))}</title>")
            parts.append("</g>")
            y += THREAT_TABLE_ROW_H

        parts.append("</g>")
        return "\n".join(parts)

    def _not_evaluated_rows(self) -> list[tuple[str, str, str, str]]:
        """The rows of the "Not evaluated" section: address, kind, reason and detail.

        Every entry of ``not_evaluable`` has a row, a role that is not a node of the
        diagram included, up to ``NOT_EVALUATED_MAX_ROWS``; past that a last row says how
        many more there are.
        """
        entries = self.report.not_evaluable
        rows = [
            (entry.address, kind_word(entry), entry.reason.value.replace("_", " "), entry.detail)
            for entry in entries[:NOT_EVALUATED_MAX_ROWS]
        ]
        if len(entries) > NOT_EVALUATED_MAX_ROWS:
            more = len(entries) - NOT_EVALUATED_MAX_ROWS
            rows.append((f"and {more} more", "", "", "see the JSON or Markdown report"))
        return rows

    def _not_evaluated_sentence(self) -> list[str]:
        """The sentence under the title of the section, in at most three lines."""
        return _wrap(gap_sentence(self.report), self._canvas_w - 32, 9, 3)

    def _svg_not_evaluated(self) -> str:
        """List what was not evaluated, whatever severity filter the threats went through."""
        rows = self._not_evaluated_rows()
        if not rows:
            return ""
        y = self._not_evaluated_y
        w = self._canvas_w
        incomplete = self.report.incomplete
        title = "Not evaluated: the scan is incomplete" if incomplete else "Not evaluated in full"
        parts: list[str] = [
            f'<g class="not-evaluated" data-incomplete="{"true" if incomplete else "false"}">',
            f'<text x="16" y="{y + 18:.0f}" fill="{"#b91c1c" if incomplete else "#1e293b"}" '
            f'font-size="12" font-weight="600">{_esc(title)}</text>',
        ]
        sentence = self._not_evaluated_sentence()
        for number, line in enumerate(sentence):
            parts.append(
                f'<text x="16" y="{y + 38 + number * 14:.0f}" fill="#475569" font-size="9">'
                f"{_esc(line)}</text>"
            )
        y += 28 + len(sentence) * 14 + 6
        col_res_w = (w - 40) * 0.34
        # Wide enough for the longest word of the kind column, ``resource kind`` among
        # them, and never narrower than it always was
        col_kind_w = max(60.0, _column_width(max(len(kind) for _, kind, _, _ in rows), 9))
        col_reason_w = (w - 40) * 0.2
        col_detail_w = max(w - 40 - col_res_w - col_kind_w - col_reason_w, 80)
        for i, (address, kind, reason, detail) in enumerate(rows):
            row_fill = "#ffffff" if i % 2 == 0 else "#f8fafc"
            ry = y + NOT_EVALUATED_ROW_H / 2 + 3.5
            parts.append(
                f'<g class="not-evaluated-row"><rect x="16" y="{y:.0f}" width="{w - 32:.0f}" '
                f'height="{NOT_EVALUATED_ROW_H}" fill="{row_fill}"/>'
            )
            rx = 24.0
            for text, col_w, color in (
                (address, col_res_w, "#1e293b"),
                (kind, col_kind_w, "#64748b"),
                (reason, col_reason_w, "#475569"),
                (detail, col_detail_w, "#64748b"),
            ):
                parts.append(
                    f'<text x="{rx:.0f}" y="{ry:.0f}" fill="{color}" font-size="9">'
                    f"{_esc(_fit(text, col_w, 9))}</text>"
                )
                rx += col_w
            tooltip = f"{address} ({kind}): {reason}" + (f", {detail}" if detail else "")
            parts.append(f"<title>{_esc(tooltip)}</title></g>")
            y += NOT_EVALUATED_ROW_H
        parts.append("</g>")
        return "\n".join(parts)

    def _svg_severity_filter(self, severity_filter: SeverityFilter) -> str:
        """One line that says how many findings the severity filter left out."""
        y = self._severity_filter_y
        return (
            f'<g class="severity-filter"><text x="16" y="{y + 15:.0f}" fill="#475569" '
            f'font-size="10">{_esc(severity_filter.sentence())}</text></g>'
        )

    def _svg_legend(self) -> str:
        """Render a 3-column legend with mini SVG shapes, line samples, and severity badges."""
        y = self._legend_y
        w = self._canvas_w
        parts: list[str] = [
            '<g class="legend">',
            f'<rect x="0" y="{y:.0f}" width="{w:.0f}" height="{self._legend_h}" fill="#f8fafc"/>',
            f'<line x1="0" y1="{y:.0f}" x2="{w:.0f}" y2="{y:.0f}" '
            f'stroke="#e2e8f0" stroke-width="1"/>',
        ]

        col1_x = 24.0
        col2_x = col1_x + 220
        col3_x = col2_x + 220

        # -- Column 1: Node Shapes --
        cy = y + 20
        parts.append(
            f'<text x="{col1_x:.0f}" y="{cy:.0f}" fill="#1e293b" '
            f'font-size="10" font-weight="600">Node Shapes</text>'
        )
        cy += 18

        # Process (rounded rect)
        parts.append(
            f'<rect x="{col1_x:.0f}" y="{cy - 7:.0f}" width="18" height="12" '
            f'rx="3" fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{col1_x + 24:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
            f'font-size="9">Process (compute, serverless, container)</text>'
        )
        cy += 20

        # Data Store (cylinder)
        cx_cyl = col1_x + 9
        parts.append(
            f'<rect x="{col1_x:.0f}" y="{cy - 4:.0f}" width="18" height="8" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<ellipse cx="{cx_cyl:.0f}" cy="{cy - 4:.0f}" rx="9" ry="3" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<ellipse cx="{cx_cyl:.0f}" cy="{cy + 4:.0f}" rx="9" ry="3" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{col1_x + 24:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
            f'font-size="9">Data Store (storage, database)</text>'
        )
        cy += 20

        # Data Flow (diamond)
        dx = col1_x + 9
        dy = cy
        parts.append(
            f'<polygon points="{dx},{dy - 6} {dx + 9},{dy} {dx},{dy + 6} {dx - 9},{dy}" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{col1_x + 24:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
            f'font-size="9">Data Flow (network, cdn, messaging)</text>'
        )
        cy += 20

        # External Entity (double rect)
        parts.append(
            f'<rect x="{col1_x:.0f}" y="{cy - 7:.0f}" width="18" height="12" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        parts.append(
            f'<rect x="{col1_x + 2:.0f}" y="{cy - 5:.0f}" width="14" height="8" '
            f'fill="none" stroke="#cbd5e1" stroke-width="0.8"/>'
        )
        parts.append(
            f'<text x="{col1_x + 24:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
            f'font-size="9">External Entity (IAM)</text>'
        )

        # -- Column 2: Edge Types --
        cy = y + 20
        parts.append(
            f'<text x="{col2_x:.0f}" y="{cy:.0f}" fill="#1e293b" '
            f'font-size="10" font-weight="600">Edge Types</text>'
        )
        cy += 18

        edge_legend = [
            (EdgeType.DEPENDENCY, "Dependency"),
            (EdgeType.CONTAINMENT, "Containment"),
            (EdgeType.NETWORK_FLOW, "Network Flow"),
            (EdgeType.IAM_BINDING, "IAM Binding"),
            (EdgeType.DATA_FLOW, "Data Flow"),
        ]
        for etype, label in edge_legend:
            color, width, dash = EDGE_STYLES[etype]
            dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
            parts.append(
                f'<line x1="{col2_x:.0f}" y1="{cy:.0f}" '
                f'x2="{col2_x + 30:.0f}" y2="{cy:.0f}" '
                f'stroke="{color}" stroke-width="{width}"{dash_attr}/>'
            )
            # Arrow head
            parts.append(
                f'<polygon points="{col2_x + 30:.0f},{cy - 3} '
                f'{col2_x + 36:.0f},{cy} {col2_x + 30:.0f},{cy + 3}" fill="{color}"/>'
            )
            parts.append(
                f'<text x="{col2_x + 42:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
                f'font-size="9">{_esc(label)}</text>'
            )
            cy += 16

        # Boundary crossing (red glow)
        parts.append(
            f'<line x1="{col2_x:.0f}" y1="{cy:.0f}" '
            f'x2="{col2_x + 30:.0f}" y2="{cy:.0f}" '
            f'stroke="#ef4444" stroke-width="2" filter="url(#glow)"/>'
        )
        parts.append(
            f'<polygon points="{col2_x + 30:.0f},{cy - 3} '
            f'{col2_x + 36:.0f},{cy} {col2_x + 30:.0f},{cy + 3}" fill="#ef4444"/>'
        )
        parts.append(
            f'<text x="{col2_x + 42:.0f}" y="{cy + 3:.0f}" fill="#ef4444" '
            f'font-size="9" font-weight="600">Trust Boundary Crossing</text>'
        )

        # Agent reach, when the diagram draws any
        if self._agent_reach:
            cy += LEGEND_AGENT_ROW_H
            parts.append(
                f'<g class="legend-agent-reach">'
                f'<line x1="{col2_x:.0f}" y1="{cy:.0f}" '
                f'x2="{col2_x + 30:.0f}" y2="{cy:.0f}" '
                f'stroke="{AGENT_REACH_COLOR}" stroke-width="2" '
                f'stroke-dasharray="{AGENT_REACH_DASH["definite"]}"/>'
                f'<polygon points="{col2_x + 30:.0f},{cy - 3} '
                f'{col2_x + 36:.0f},{cy} {col2_x + 30:.0f},{cy + 3}" fill="{AGENT_REACH_COLOR}"/>'
                f'<text x="{col2_x + 42:.0f}" y="{cy + 3:.0f}" fill="{AGENT_REACH_COLOR}" '
                f'font-size="9" font-weight="600">Agent Reach (dotted: conditional)</text>'
                f"</g>"
            )

        # -- Column 3: Severity Badges --
        cy = y + 20
        parts.append(
            f'<text x="{col3_x:.0f}" y="{cy:.0f}" fill="#1e293b" '
            f'font-size="10" font-weight="600">Severity Badges</text>'
        )
        cy += 18

        for sev in ["critical", "high", "medium", "low"]:
            color = SEVERITY_COLORS[sev]
            parts.append(f'<circle cx="{col3_x + 6:.0f}" cy="{cy:.0f}" r="5" fill="{color}"/>')
            parts.append(
                f'<text x="{col3_x + 16:.0f}" y="{cy + 3:.0f}" fill="#64748b" '
                f'font-size="9">{sev.capitalize()}</text>'
            )
            cy += 16

        # Explanation
        parts.append(
            f'<text x="{col3_x:.0f}" y="{cy + 6:.0f}" fill="#94a3b8" '
            f'font-size="8">Badge number = threat count on resource</text>'
        )

        # Footer
        parts.append(
            f'<text x="{w - 16:.0f}" y="{y + self._legend_h - 8:.0f}" fill="#cbd5e1" '
            f'font-size="9" text-anchor="end">Generated by ThreatCode</text>'
        )

        parts.append("</g>")
        return "\n".join(parts)


def _summary_total_width(report: ThreatReport) -> float:
    """About how wide the total at the right end of the summary bar is drawn."""
    if not report.threats:
        return 0.0
    n_stride = len({threat.stride_category for threat in report.threats})
    text = f"Total: {len(report.threats)} threats across {n_stride} STRIDE categories"
    return len(text) * 9 * _AVG_CHAR_WIDTH_EM


def _wrap(text: str, width_px: float, font_size: float, max_lines: int) -> list[str]:
    """``text`` in lines that fit ``width_px``, at most ``max_lines``, the last cut to fit."""
    per_line = max(int(width_px / (font_size * _AVG_CHAR_WIDTH_EM)), 8)
    lines = textwrap.wrap(text, per_line) or [""]
    if len(lines) > max_lines:
        rest = " ".join(lines[max_lines - 1 :])
        lines = [*lines[: max_lines - 1], _fit(rest, width_px, font_size)]
    return lines


def _panel_key(found: tuple[Threat, AttackPath]) -> tuple[Any, ...]:
    """The order in which the attack-path panel prefers path findings; the least is shown.

    Highest severity first, then the surest, then the most hops, then the rest of
    ``AttackPath.order_key`` and the threat id, so the choice is total.
    """
    threat, path = found
    return (
        -threat.severity.rank,
        -path.certainty.rank,
        -len(path.hops),
        path.order_key(),
        threat.id,
    )


def _agent_path_steps(path: AttackPath) -> list[tuple[str, str, str, str]]:
    """The steps of an agent path as the panel draws them, after the entry.

    One step per hop: the label above its arrow (the capability), the address of its
    destination, the note below the box (what the hop gives, and how sure it is) and
    the tooltip of the box. Of a path with more than ``AGENT_PATH_MAX_HOPS`` hops the
    first three and the last two are kept and the ones between become one step.
    """

    def step(index: int) -> tuple[str, str, str, str]:
        hop = path.hops[index]
        if hop.open_access is not None:
            rests_on = "No grant is needed: the source takes requests from anyone"
        else:
            actions = ", ".join(dict.fromkeys(grant.action for grant in hop.evidence))
            rests_on = f"Allowed by: {actions}"
        tooltip = (
            f"{hop.destination}\n"
            f"Hop {index + 1}: {hop.kind.value} with {hop.capability} ({hop.certainty.value})\n"
            f"{rests_on}"
        )
        return (
            hop.capability,
            hop.destination,
            f"{hop.kind.value}, {hop.certainty.value}",
            tooltip,
        )

    count = len(path.hops)
    if count <= AGENT_PATH_MAX_HOPS:
        return [step(index) for index in range(count)]
    skipped = count - 5
    last_skipped = path.hops[2 + skipped]
    return [
        *(step(index) for index in range(3)),
        (
            f"{skipped} more hops",
            last_skipped.destination,
            "",
            f"{last_skipped.destination}\nReached after {skipped} hops that are not drawn",
        ),
        *(step(index) for index in range(count - 2, count)),
    ]


def _shape_for(category: NodeCategory) -> Shape:
    """Outline used for a node category, for edge port placement."""
    if category in _DATA_STORE_CATEGORIES:
        return "cylinder"
    if category in _DATA_FLOW_CATEGORIES:
        return "diamond"
    return "rect"


def _label_text_width(text: str) -> float:
    """Estimated rendered width of a boundary label's text."""
    return sum(EDGE_LABEL_GLYPH_W.get(ch, EDGE_LABEL_CHAR_W) for ch in text)


def _badge_rect(x: float, y: float) -> Rect:
    """Bounding box of the threat badge drawn by _svg_threat_badge for a node at (x, y)."""
    return Rect(x + NODE_W - 17, y - 11, 14, 14)


# What XML 1.0 allows nowhere in a document, not even as a character reference: the C0
# control characters other than tab, line feed and carriage return, the surrogates, and
# U+FFFE and U+FFFF. A name from a scanned file can hold any of them (a form feed in a
# YAML string), and one of them makes the whole diagram unreadable to an XML parser.
_XML_FORBIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _esc(text: str) -> str:
    """XML-escape text for safe SVG embedding.

    A character XML does not allow becomes U+FFFD, the replacement character.
    """
    return _XML_FORBIDDEN.sub("\ufffd", escape(str(text)))


def _quote(text: str) -> str:
    """Quote an attribute value.

    A tab and a line break are written as character references: a parser turns a
    literal one inside an attribute into a space, and the value would no longer be the
    address it stands for.
    """
    value = _esc(text).replace("\t", "&#9;").replace("\n", "&#10;").replace("\r", "&#13;")
    return f'"{value}"'


def format_diagram(
    report: ThreatReport, graph: InfraGraph, *, severity_filter: SeverityFilter | None = None
) -> str:
    """Format a threat report + graph as an SVG data flow diagram.

    When a severity filter left at least one finding out, a line above the legend says
    how many; a diagram without one is written exactly as before.
    """
    return DiagramRenderer(report, graph, severity_filter).render()

"""Bounds on the work and the size of the formats for inputs with many findings or rows.

Each bound is a count (calls made, rows written, characters), never a time, so the tests are
deterministic on any machine.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any
from xml.etree import ElementTree

import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_diagram import NS, _boundary_heavy_graph, _make_report
from threatcode.formatters import sarif as sarif_module
from threatcode.formatters.diagram import GROUP_TOOLTIP_ROWS, format_diagram
from threatcode.formatters.sarif import format_sarif
from threatcode.models.report import ThreatReport
from threatcode.models.threat import Severity, Threat


class TestEachSarifRuleIsBuiltOnce:
    """A SARIF rule reads every finding it covers, so building it per finding is quadratic.

    300 copies of an agent took over ten minutes before the rule was built once per rule id.
    """

    @staticmethod
    def _count_rule_builds(monkeypatch: pytest.MonkeyPatch) -> list[int]:
        """Replace the rule builder by one that records how many findings each call reads."""
        read: list[int] = []
        build = sarif_module._threat_rule

        def counting(rule_id: str, threats: Sequence[Threat]) -> dict[str, Any]:
            read.append(len(threats))
            return build(rule_id, threats)

        monkeypatch.setattr(sarif_module, "_threat_rule", counting)
        return read

    def test_findings_of_one_rule_build_the_rule_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        read = self._count_rule_builds(monkeypatch)
        threats = [
            agent_reports.path_threat(agent_reports.direct_path(f"Runtime{n}", f"Memory{n}"))
            for n in range(50)
        ]
        run = json.loads(format_sarif(ThreatReport(threats=threats)))["runs"][0]
        assert read == [50]
        assert len(run["results"]) == 50
        assert len(run["tool"]["driver"]["rules"]) == 1

    def test_the_work_is_linear_in_the_findings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Every finding is read once in all, whatever the number of rules."""
        read = self._count_rule_builds(monkeypatch)
        threats = [
            agent_reports.path_threat(
                agent_reports.direct_path(f"Runtime{n}", f"Target{n}{base.value}", capability),
                base=base,
            )
            for n in range(20)
            for capability in ("memory.read", "memory.write", "secrets.read")
            for base in (Severity.HIGH, Severity.MEDIUM)
        ]
        format_sarif(ThreatReport(threats=threats))
        assert sum(read) == len(threats)
        assert len(read) == 6


class TestTheTooltipOfAGroupedNode:
    """A node that stands for many resources lists a bounded number of their threats (A25 4).

    It listed every one: at 300 agents one tooltip held 15,420 lines and the SVG was 1.8 MB.
    """

    @staticmethod
    def _tooltip(resources: int) -> str:
        graph, threats = _boundary_heavy_graph(resources, types=1)
        svg = format_diagram(_make_report(threats, resources), graph, lod_threshold=100)
        root = ElementTree.fromstring(svg)
        group = next(g for g in root.iter(f"{NS}g") if g.get("data-id") == "group.dmz.type_0")
        title = group.find(f"{NS}title")
        assert title is not None
        return title.text or ""

    def test_it_lists_the_most_severe_and_counts_the_rest(self) -> None:
        tooltip = self._tooltip(200)
        lines = tooltip.splitlines()
        total = int(next(line for line in lines if line.endswith(" threats:")).split()[0])
        listed = [line for line in lines if re.match(r"  [A-Z]+ - ", line)]
        assert total > GROUP_TOOLTIP_ROWS
        assert len(listed) == GROUP_TOOLTIP_ROWS
        assert lines[-1] == f"  ... and {total - GROUP_TOOLTIP_ROWS} more"

    def test_its_size_does_not_grow_with_the_threats(self) -> None:
        assert len(self._tooltip(400)) - len(self._tooltip(200)) < 20

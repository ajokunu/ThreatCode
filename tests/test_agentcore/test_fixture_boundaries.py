"""1.0.0's trust boundary findings on every AgentCore fixture plan, pinned.

Port step 9 deleted the branch's tests of the boundary engine on AgentCore plans
(1.0.0 has its own boundary engine), which left 1.0.0's boundary findings on these
inputs unguarded (the review of port step 9, finding 5). This file pins, per fixture
plan, the boundary findings ``HybridEngine`` gives and the edges that cross a trust
boundary, from which the engine makes them, so that a later change shows.

The findings are those 1.0.0 (``add7139``) gives on the same plans: none on any of
them. The crossing edges differ from 1.0.0's where the port's catalog zones an
AgentCore type (port step 7, ``ir/catalog/aws.py``): 1.0.0 knows no AgentCore type, so
an agent and its memory, or a gateway and its target, share its default zone there.

To re-record after an intended change, run::

    THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_agentcore/test_fixture_boundaries.py

and review the diff of ``data/boundary_plans.json``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import ThreatSource
from threatcode.parsers import detect_and_parse

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
PINNED = Path(__file__).resolve().parent / "data" / "boundary_plans.json"
UPDATE = os.environ.get("THREATCODE_UPDATE_GOLDEN") == "1"
PLANS = sorted(path.parent.name for path in FIXTURES.glob("*/plan.json"))


def _boundaries(name: str) -> dict[str, Any]:
    graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / name / "plan.json"))
    report = HybridEngine().analyze(graph)
    return {
        "crossing": sorted(
            [edge.source, edge.target, edge.edge_type.value]
            for edge in graph.get_boundary_crossing_edges()
        ),
        "findings": sorted(
            [threat.id, threat.resource_address, threat.title, threat.severity.value]
            for threat in report.threats
            if threat.source is ThreatSource.BOUNDARY
        ),
    }


def test_every_fixture_plan_is_pinned() -> None:
    if UPDATE:
        found = {name: _boundaries(name) for name in PLANS}
        PINNED.write_text(json.dumps(found, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    pinned = json.loads(PINNED.read_text(encoding="utf-8"))
    assert sorted(pinned) == PLANS
    # What 1.0.0 gives: no boundary finding on any AgentCore fixture plan
    assert all(entry["findings"] == [] for entry in pinned.values())


@pytest.mark.parametrize("name", PLANS)
def test_the_boundaries_of_a_plan_are_the_pinned_ones(name: str) -> None:
    pinned = json.loads(PINNED.read_text(encoding="utf-8"))
    assert _boundaries(name) == pinned[name]

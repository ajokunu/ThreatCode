"""1.0.0's internet attack paths on every AgentCore fixture, pinned.

The AgentCore analysis reports agent paths (``Threat.agent_path``), which start at an
agent taken to be prompt-injected. 1.0.0 reports attack paths of its own
(``ThreatReport.attack_paths``), which start at the internet and follow reachability.
The two are separate: the access phase runs after 1.0.0's attack paths, so no agent path
enables an attack path and no attack path rescales an agent path. This file pins what
1.0.0 finds on the AgentCore fixtures, so that a change of either side is seen here, and
says which of its paths touch an AgentCore node.

To re-record after an intended change, run::

    THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_agentcore/test_fixture_attack_paths.py

and review the diff of ``data/attack_paths.json``.
"""

from __future__ import annotations

import functools
import json
import os
from pathlib import Path
from typing import Any

import pytest

from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
PINNED = Path(__file__).resolve().parent / "data" / "attack_paths.json"
UPDATE = os.environ.get("THREATCODE_UPDATE_GOLDEN") == "1"
FILES = ("template.json", "template.yml", "plan.json", "main.tf")
INPUTS = sorted(
    f"{directory.name}/{name}"
    for directory in FIXTURES.iterdir()
    if directory.is_dir()
    for name in FILES
    if (directory / name).is_file()
)
AGENTCORE_PREFIX = "aws_bedrockagentcore_"


@functools.cache
def _scanned(relpath: str) -> tuple[InfraGraph, list[dict[str, Any]]]:
    graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / relpath))
    report = HybridEngine().analyze(graph, input_file=relpath)
    return graph, [path.to_dict() for path in report.attack_paths]


def _summary(relpath: str) -> list[dict[str, Any]]:
    """Each attack path by its id, ends, hops and severity, and whether it touches an agent."""
    graph, paths = _scanned(relpath)
    found = []
    for path in paths:
        hops = [hop["node_id"] for hop in path["hops"]]
        types = [graph.nodes[node].resource_type for node in hops if node in graph.nodes]
        found.append(
            {
                "id": path["id"],
                "entry": path["entry"],
                "target": path["target"],
                "hops": hops,
                "severity": path["severity"],
                "touches_agentcore": any(t.startswith(AGENTCORE_PREFIX) for t in types),
            }
        )
    return found


def _recorded() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(PINNED.read_text(encoding="utf-8"))
    return loaded


@pytest.fixture(scope="module", autouse=True)
def _record() -> None:
    if UPDATE:
        pinned = {relpath: _summary(relpath) for relpath in INPUTS}
        PINNED.write_text(json.dumps(pinned, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def test_every_input_is_pinned() -> None:
    assert sorted(_recorded()) == INPUTS


@pytest.mark.parametrize("relpath", INPUTS)
def test_the_attack_paths_are_the_pinned_ones(relpath: str) -> None:
    assert _summary(relpath) == _recorded()[relpath]


@pytest.mark.parametrize("relpath", INPUTS)
def test_no_agent_path_enables_an_attack_path(relpath: str) -> None:
    """The access phase runs after 1.0.0's attack paths: none of its threats is tagged."""
    graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / relpath))
    report = HybridEngine().analyze(graph, input_file=relpath)
    agent_ids = {threat.id for threat in report.threats if threat.agent_path is not None}
    for threat in report.threats:
        if threat.id in agent_ids:
            assert threat.path_ids == []
            assert threat.effective_severity is None
    for path in report.attack_paths:
        enabled = {threat for hop in path.hops for threat in hop.enabled_by}
        assert not enabled & agent_ids

"""The agents' line of ``threatcode scan`` counts what it names, through the command.

``3 agents, 10 agent paths (6 definite), 1 role not evaluable`` (``pipeline.AgentSummary``):
the definite count is of the definite paths only, never of the conditional ones, and the
roles not evaluable are the entries of ``not_evaluable`` of the kind ``role``, each once,
never a resource or a kind of resource a snapshot does not hold (plan amendment A23,
item 3). Each input mixes what the line must count with what it must not, and the counts
are checked both as the literal line and against the JSON report of the same scan.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

CASES = {
    # Two of the ten paths are conditional
    "agentcore/conditional_allow/template.json": (
        "2 agents, 10 agent paths (8 definite), 0 roles not evaluable"
    ),
    # Two of the seven paths are conditional; five kinds of resource are not evaluable
    "agentcore_snapshot/resource_policy_deny/snapshot.json": (
        "2 agents, 7 agent paths (5 definite), 0 roles not evaluable"
    ),
    # Three roles and three kinds of resource are not evaluable
    "agentcore_snapshot/iam_denied/snapshot.json": (
        "2 agents, 0 agent paths, 3 roles not evaluable"
    ),
    # A resource and two kinds of resource are not evaluable, and no role
    "agentcore_snapshot/runtime_denied/snapshot.json": (
        "2 agents, 0 agent paths, 0 roles not evaluable"
    ),
}


def _scan(path: Path, tmp_path: Path) -> tuple[str, dict[str, Any]]:
    """The agents' line the scan writes to standard error, and its JSON report."""
    output = tmp_path / "report.json"
    done = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "-f", "json", "-o", str(output), "--fail-on", "none"]
    )
    (line,) = [line for line in done.stderr.splitlines() if " agent path" in line]
    return line, json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_line_counts_definite_paths_and_roles_only(name: str, tmp_path: Path) -> None:
    line, report = _scan(FIXTURES / name, tmp_path)
    assert line == CASES[name]
    paths = [threat["agent_path"] for threat in report["threats"] if threat.get("agent_path")]
    definite = [path for path in paths if path["certainty"] == "definite"]
    roles = {
        entry["address"] for entry in report.get("not_evaluable", []) if entry["kind"] == "role"
    }
    counted = f"{len(paths)} agent paths ({len(definite)} definite)" if paths else "0 agent paths"
    assert f"{len(report['agent_blast_radius'])} agents, {counted}, " in line
    assert line.endswith(f", {len(roles)} roles not evaluable")


def test_the_cases_hold_what_the_line_must_not_count(tmp_path: Path) -> None:
    """Without a conditional path and an entry of another kind, the cases would not show
    that the line leaves them out."""
    conditional = 0
    other_kinds = 0
    for name in CASES:
        _line, report = _scan(FIXTURES / name, tmp_path)
        paths = [threat["agent_path"] for threat in report["threats"] if threat.get("agent_path")]
        conditional += sum(1 for path in paths if path["certainty"] != "definite")
        other_kinds += sum(
            1 for entry in report.get("not_evaluable", []) if entry["kind"] != "role"
        )
    assert conditional >= 4
    assert other_kinds >= 4

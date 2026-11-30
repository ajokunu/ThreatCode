"""An agent or a role in a Terraform block that a default leaves out exists under a condition.

1.0.0 evaluates ``count`` and ``for_each`` with variable defaults and leaves out a block
that comes to nothing by them. A default is no proof of what is deployed, so the parser
records such a block in ``UnitResolution.left_out`` (amendment A12 of
plans/port-1.0.0.md), and the AgentCore analysis reads it as a resource that exists under
a condition: an agent in it is analyzed, and a role in it is a role of the input. A block
whose ``count`` or ``for_each`` the input itself shows to be 0 or empty is absent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from threatcode.agentcore import access_adapters
from threatcode.agentcore.access import entry_points
from threatcode.cli import cli
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import Certainty
from threatcode.models.threat import ReachCertainty
from threatcode.parsers import detect_and_parse

GONE = "aws_bedrockagentcore_agent_runtime.gone"
ROLE = "aws_iam_role.agent"
TRUST = (
    'jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
    'Action = "sts:AssumeRole", Principal = {Service = "bedrock-agentcore.amazonaws.com"}}]})'
)


def _main(directory: Path, *, agent_count: str = "", role_count: str = "") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    text = (
        'variable "on" {\n  default = false\n}\n'
        f'resource "aws_iam_role" "agent" {{\n  {role_count}\n  name = "agent"\n'
        f"  assume_role_policy = {TRUST}\n}}\n"
        f'resource "aws_bedrockagentcore_agent_runtime" "gone" {{\n  {agent_count}\n'
        '  agent_runtime_name = "gone"\n  role_arn = "arn:aws:iam::123456789012:role/agent"\n}\n'
        'resource "aws_bedrockagentcore_memory" "kept" {\n  name = "kept"\n'
        "  event_expiry_duration = 7\n}\n"
    )
    (directory / "main.tf").write_text(text, encoding="utf-8")
    return directory


def _scan(directory: Path) -> dict[str, Any]:
    result = CliRunner().invoke(
        cli, ["scan", str(directory), "--no-llm", "--no-timestamp", "-f", "json"]
    )
    loaded: dict[str, Any] = json.loads(result.stdout)
    return loaded


def _graph(directory: Path) -> InfraGraph:
    return InfraGraph.from_parsed(detect_and_parse(directory))


class TestAnAgentADefaultLeavesOut:
    def test_it_is_an_agent_of_the_scan(self, tmp_path: Path) -> None:
        report = _scan(_main(tmp_path, agent_count="count = var.on ? 1 : 0"))
        assert [radius["agent"] for radius in report["agent_blast_radius"]] == [GONE]

    def test_it_is_an_entry_point_that_exists_under_a_condition(self, tmp_path: Path) -> None:
        graph = _graph(_main(tmp_path, agent_count="count = var.on ? 1 : 0"))
        assert graph.get_node(GONE) is None
        scope = only_scope(graph)
        node = scope.get_node(GONE)
        assert node is not None and node.existence is Certainty.CONDITIONAL
        assert access_adapters.kind_of(node) == "runtime"
        (entry,) = entry_points(scope, scope.roles)
        assert (entry.address, entry.certainty) == (GONE, ReachCertainty.CONDITIONAL)

    def test_one_the_input_shows_to_create_nothing_is_no_agent(self, tmp_path: Path) -> None:
        report = _scan(_main(tmp_path, agent_count="count = 0"))
        assert "agent_blast_radius" not in report

    def test_the_same_agent_in_the_input_is_an_agent_for_certain(self, tmp_path: Path) -> None:
        graph = _graph(_main(tmp_path))
        scope = only_scope(graph)
        (entry,) = entry_points(scope, scope.roles)
        assert (entry.address, entry.certainty) == (GONE, ReachCertainty.DEFINITE)


class TestARoleADefaultLeavesOut:
    def test_it_is_a_role_of_the_input_under_a_condition(self, tmp_path: Path) -> None:
        graph = _graph(_main(tmp_path, role_count="count = var.on ? 1 : 0"))
        assert graph.get_node(ROLE) is None
        scope = only_scope(graph)
        node = scope.get_node(ROLE)
        assert node is not None and node.existence is Certainty.CONDITIONAL
        role = scope.roles.get(ROLE)
        assert role is not None

    def test_the_agent_that_names_it_does_not_name_a_role_the_input_lacks(
        self, tmp_path: Path
    ) -> None:
        report = _scan(_main(tmp_path, role_count="count = var.on ? 1 : 0"))
        reasons = {entry["reason"] for entry in report.get("not_evaluable", [])}
        assert "role_not_in_input" not in reasons
        (radius,) = report["agent_blast_radius"]
        assert radius["roles"] == [ROLE]

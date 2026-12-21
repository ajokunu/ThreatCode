"""The unknown parts of a raw Terraform block are numbered as the branch numbered them.

An unknown part of a resource carries its occurrence: the resource's address and its
number among the unknown parts of that resource, in the order of the input
(``threatcode.ir._build.Unknowns``). The branch resolved the whole body of a block, its
meta-arguments (``count``, ``for_each``, ``depends_on``, ``lifecycle``, ``provider``)
included, so an unknown ``count`` or ``for_each`` took a number before the attributes
after it. The port reads the same numbers, and keeps the meta-arguments out of what the
block resolves to and of what it reads.
"""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.ir.resolved import MapValue
from threatcode.parsers import detect_and_parse

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore" / "for_each_roles"
RUNTIME = "aws_bedrockagentcore_agent_runtime.agent"


def _details(directory: Path) -> set[str]:
    result = CliRunner().invoke(
        cli, ["scan", str(directory), "--no-llm", "--no-timestamp", "-f", "json"]
    )
    report = json.loads(result.stdout)
    return {entry["detail"] for entry in report.get("not_evaluable", [])}


def test_the_role_reference_of_a_for_each_agent_reads_as_on_the_branch() -> None:
    details = _details(FIXTURE / "main.tf")
    assert f"the role is named by role_arn as <unknown:{RUNTIME}#2>" in details


def test_an_unknown_count_takes_the_first_number(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'variable "on" {\n  default = false\n}\n'
        'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = "{}"\n}\n'
        'resource "aws_bedrockagentcore_agent_runtime" "gone" {\n'
        "  count = var.on ? 1 : 0\n"
        '  agent_runtime_name = "gone"\n  role_arn = aws_iam_role.r.arn\n}\n',
        encoding="utf-8",
    )
    details = _details(tmp_path)
    assert (
        "the role is named by role_arn as "
        "<unknown:aws_bedrockagentcore_agent_runtime.gone#1>" in details
    )


def test_the_meta_arguments_are_not_resolved_attributes(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'variable "agents" {\n  default = ["a"]\n}\n'
        'resource "aws_iam_role" "base" {\n  name = "base"\n  assume_role_policy = "{}"\n}\n'
        'resource "aws_bedrockagentcore_memory" "m" {\n'
        "  for_each = toset(var.agents)\n"
        "  depends_on = [aws_iam_role.base]\n"
        '  name = "m"\n  event_expiry_duration = 7\n}\n',
        encoding="utf-8",
    )
    parsed = detect_and_parse(tmp_path)
    (memory,) = [r for r in parsed.resources if r.resource_type == "aws_bedrockagentcore_memory"]
    assert memory.resolution is not None
    resolved = memory.resolution.resolved
    assert isinstance(resolved, MapValue)
    keys = {key for key, _ in resolved.entries}
    assert keys.isdisjoint({"for_each", "depends_on", "count", "lifecycle", "provider"})
    assert not any("aws_iam_role.base" in str(read) for read in memory.resolution.reads)

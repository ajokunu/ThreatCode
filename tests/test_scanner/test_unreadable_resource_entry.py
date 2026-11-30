"""A ``Resources`` entry that cannot be read, through ``threatcode scan``.

1.0.0 skips an entry that is not a mapping, and one whose ``Properties`` are not a
mapping, with a ``cfn.skipped_resource`` warning gap: the other resources are scanned as
usual, and the exit code is 1.0.0's (0 or 1 by the findings, 2 under ``--strict``). That
stays so for every template. A template that states an AgentCore resource is also
resolved for the AgentCore analysis, and there the entry must not vanish: an agent or a
role that names it must read as naming a resource that cannot be read
(``properties_unreadable``), never as naming nothing (``role_not_in_input``). An entry
whose type is text therefore gets a stand-in in the unit's resolution, unknown as a whole
with the reason "malformed_input"; an entry that is not a mapping has no type and is a
gap of the unit (``entries_not_resources``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

import threatcode
from threatcode.cli import cli
from threatcode.ir.resolved import GapReason, UnknownReason

BUCKET: dict[str, Any] = {"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}}
RUNTIME: dict[str, Any] = {
    "Type": "AWS::BedrockAgentCore::Runtime",
    "Properties": {"AgentRuntimeName": "agent", "RoleArn": {"Fn::GetAtt": ["Queue", "Arn"]}},
}

# The unreadable entry, by kind: a definition that is not a mapping, and Properties that
# are not a mapping under a type that is text
ENTRIES: dict[str, Any] = {
    "text": "not a mapping",
    "number": 7,
    "list": ["a", "b"],
    "null": None,
    "properties_text": {"Type": "AWS::IAM::Role", "Properties": "not a mapping"},
    "properties_number": {"Type": "AWS::IAM::Role", "Properties": 7},
    "properties_list": {"Type": "AWS::IAM::Role", "Properties": ["a"]},
}
TYPED = {kind for kind, entry in ENTRIES.items() if isinstance(entry, dict)}


def _write(directory: Path, kind: str, fmt: str, *, agent: bool) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    resources: dict[str, Any] = {"Queue": ENTRIES[kind], "Bucket": BUCKET}
    if agent:
        resources["Runtime"] = RUNTIME
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    path = directory / f"stack.{fmt}"
    # JSON is YAML; the YAML loader reads both
    path.write_text(json.dumps(template, indent=2), encoding="utf-8")
    return path


def _scan(path: Path, *options: str) -> tuple[Result, dict[str, Any]]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json", *options]
    )
    return result, json.loads(result.stdout)


def _rule_ids(report: dict[str, Any], address: str) -> list[str]:
    return sorted(t["rule_id"] for t in report["threats"] if t["resource_address"] == address)


SHAPES = [(kind, fmt) for kind in ENTRIES for fmt in ("json", "yaml")]


class TestThroughScan:
    @pytest.mark.parametrize(("kind", "fmt"), SHAPES)
    @pytest.mark.parametrize("agent", [False, True], ids=["plain", "agentcore"])
    def test_the_entry_is_a_skipped_resource_and_the_exit_code_is_1_0_0s(
        self, tmp_path: Path, kind: str, fmt: str, agent: bool
    ) -> None:
        path = _write(tmp_path, kind, fmt, agent=agent)
        result, report = _scan(path)
        # The public bucket is a high finding: exit 1, whether or not the unit is resolved
        assert result.exit_code == 1, result.output
        codes = [gap["code"] for gap in report["coverage"]["gaps"]]
        assert "cfn.skipped_resource" in codes
        assert report["coverage"]["errors"] == []
        strict, _ = _scan(path, "--strict")
        assert strict.exit_code == 2

    @pytest.mark.parametrize(("kind", "fmt"), SHAPES)
    def test_the_valid_resources_are_scanned_as_without_the_agent(
        self, tmp_path: Path, kind: str, fmt: str
    ) -> None:
        _, plain = _scan(_write(tmp_path / "plain", kind, fmt, agent=False))
        _, resolved = _scan(_write(tmp_path / "agentcore", kind, fmt, agent=True))
        assert _rule_ids(resolved, "Bucket") == _rule_ids(plain, "Bucket")


class TestTheUnitResolution:
    @pytest.mark.parametrize("kind", sorted(TYPED))
    def test_an_entry_with_a_type_gets_a_stand_in(self, tmp_path: Path, kind: str) -> None:
        analysis = threatcode.analyze(_write(tmp_path, kind, "json", agent=True), llm=False)
        graph = analysis.graph
        assert graph.get_node("Queue") is None
        (unit,) = graph.unit_resolutions.values()
        (stand_in,) = unit.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == (
            "Queue",
            "AWS::IAM::Role",
            "aws_iam_role",
        )
        unresolved = stand_in.resolution.unresolved
        assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
        assert [gap.reason for gap in unit.gaps] == [GapReason.PROPERTIES_NOT_READABLE]
        # The runtime that names it reads it as written
        runtime = graph.get_node("Runtime")
        assert runtime is not None and runtime.resolution is not None
        assert {read.address for read in runtime.resolution.reads_at("RoleArn")} == {"Queue"}

    @pytest.mark.parametrize("kind", sorted(set(ENTRIES) - TYPED))
    def test_an_entry_that_is_not_a_mapping_is_a_gap(self, tmp_path: Path, kind: str) -> None:
        analysis = threatcode.analyze(_write(tmp_path, kind, "json", agent=True), llm=False)
        (unit,) = analysis.graph.unit_resolutions.values()
        assert unit.stand_ins == []
        assert [gap.reason for gap in unit.gaps] == [GapReason.ENTRIES_NOT_RESOURCES]
        assert unit.gaps[0].detail == "Queue"

    def test_an_agent_that_1_0_0_skips_still_resolves_its_unit(self, tmp_path: Path) -> None:
        # The gate counts the entries 1.0.0 skips: a runtime whose Properties cannot be
        # read is still an AgentCore resource of the template
        path = tmp_path / "stack.json"
        runtime = {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": ["a"]}
        template = {"Resources": {"Runtime": runtime, "Bucket": BUCKET}}
        path.write_text(json.dumps(template), encoding="utf-8")
        graph = threatcode.analyze(path, llm=False).graph
        (unit,) = graph.unit_resolutions.values()
        assert [stand_in.address for stand_in in unit.stand_ins] == ["Runtime"]

    @pytest.mark.parametrize("kind", sorted(ENTRIES))
    def test_a_template_without_an_agent_is_not_resolved(self, tmp_path: Path, kind: str) -> None:
        graph = threatcode.analyze(_write(tmp_path, kind, "json", agent=False), llm=False).graph
        assert graph.unit_resolutions == {}
        assert all(node.resolution is None for node in graph.nodes.values())

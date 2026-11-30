"""A ``Resources`` entry that cannot be read, through ``threatcode scan``.

1.0.0 skips an entry that is not a mapping, one whose ``Type`` is not text, a Rain module
and one whose ``Properties`` are not a mapping, with a ``cfn.skipped_resource`` warning
gap: the other resources are scanned as usual, and the exit code is 1.0.0's (0 or 1 by
the findings, 2 under ``--strict``). That stays so for every template. A template that
states an AgentCore resource is also resolved for the AgentCore analysis, and there the
entry must not vanish: an agent or a role that names it must read as naming a resource
that cannot be read (``properties_unreadable``), never as naming nothing
(``role_not_in_input``). Every entry 1.0.0 skips therefore gets a stand-in in the unit's
resolution, unknown as a whole with the reason "malformed_input", whatever its type
holds (amendment A9 of plans/port-1.0.0.md). An entry that is not a mapping is also a
gap of the unit (``entries_not_resources``), and one whose properties are not a mapping
one of ``properties_not_readable``.

The same holds for a resource of a Terraform JSON-syntax file whose body is not an
object, which 1.0.0 drops.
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
    # A type that is not text: a number, a list, none at all, blank, and a Rain module
    "type_number": {"Type": 7, "Properties": {}},
    "type_list": {"Type": ["a", "b"], "Properties": {}},
    "type_missing": {"Properties": {}},
    "type_blank": {"Type": "  ", "Properties": {}},
    "rain_module": {"Type": {"Fn::Rain::Module": "modules/queue.yaml"}, "Properties": {}},
}
# The entries whose type is text, and those that are not a mapping
TYPED = {
    kind
    for kind, entry in ENTRIES.items()
    if isinstance(entry, dict) and isinstance(entry.get("Type"), str) and entry["Type"].strip()
}
NOT_MAPPINGS = {kind for kind, entry in ENTRIES.items() if not isinstance(entry, dict)}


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


def _named_as_unreadable(report: dict[str, Any], address: str) -> None:
    """The report lists ``address`` as a resource that cannot be read, never as missing.

    A role of that type is also listed with its opaque policies, as any role whose
    documents cannot be read.
    """
    listed = report.get("not_evaluable", [])
    found = {(entry["address"], entry["kind"], entry["reason"]) for entry in listed}
    assert (address, "resource", "properties_unreadable") in found, listed
    assert not [entry for entry in listed if entry["reason"] == "role_not_in_input"], listed


class TestThroughScan:
    @pytest.mark.parametrize(("kind", "fmt"), SHAPES)
    def test_the_entry_is_a_skipped_resource_and_the_exit_code_is_1_0_0s(
        self, tmp_path: Path, kind: str, fmt: str
    ) -> None:
        path = _write(tmp_path, kind, fmt, agent=False)
        result, report = _scan(path)
        # The public bucket is a high finding: exit 1
        assert result.exit_code == 1, result.output
        codes = [gap["code"] for gap in report["coverage"]["gaps"]]
        assert "cfn.skipped_resource" in codes
        assert report["coverage"]["errors"] == []
        assert "not_evaluable" not in report
        strict, _ = _scan(path, "--strict")
        assert strict.exit_code == 2

    @pytest.mark.parametrize(("kind", "fmt"), SHAPES)
    def test_an_agent_that_names_it_as_its_role_reads_it_as_unreadable(
        self, tmp_path: Path, kind: str, fmt: str
    ) -> None:
        """The entry is in the input and cannot be read: it is no role the input lacks."""
        result, report = _scan(_write(tmp_path, kind, fmt, agent=True))
        codes = [gap["code"] for gap in report["coverage"]["gaps"]]
        assert "cfn.skipped_resource" in codes
        _named_as_unreadable(report, "Queue")
        (radius,) = report["agent_blast_radius"]
        assert radius["agent"] == "Runtime"

    @pytest.mark.parametrize(("kind", "fmt"), SHAPES)
    def test_a_scan_whose_agent_names_it_is_an_input_error(
        self, tmp_path: Path, kind: str, fmt: str
    ) -> None:
        """What the agent can reach was not worked out: the scan is incomplete (exit 2)."""
        result, _ = _scan(_write(tmp_path, kind, fmt, agent=True))
        assert result.exit_code == 2, result.output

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

    @pytest.mark.parametrize("kind", sorted(NOT_MAPPINGS))
    def test_an_entry_that_is_not_a_mapping_is_a_stand_in_and_a_gap(
        self, tmp_path: Path, kind: str
    ) -> None:
        analysis = threatcode.analyze(_write(tmp_path, kind, "json", agent=True), llm=False)
        (unit,) = analysis.graph.unit_resolutions.values()
        (stand_in,) = unit.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == ("Queue", "", "")
        unresolved = stand_in.resolution.unresolved
        assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
        assert [gap.reason for gap in unit.gaps] == [GapReason.ENTRIES_NOT_RESOURCES]
        assert unit.gaps[0].detail == "Queue"

    @pytest.mark.parametrize("kind", sorted(set(ENTRIES) - TYPED - NOT_MAPPINGS))
    def test_an_entry_whose_type_is_not_text_is_a_stand_in(self, tmp_path: Path, kind: str) -> None:
        analysis = threatcode.analyze(_write(tmp_path, kind, "json", agent=True), llm=False)
        graph = analysis.graph
        assert graph.get_node("Queue") is None
        (unit,) = graph.unit_resolutions.values()
        (stand_in,) = unit.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == ("Queue", "", "")
        unresolved = stand_in.resolution.unresolved
        assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
        runtime = graph.get_node("Runtime")
        assert runtime is not None and runtime.resolution is not None
        assert {read.address for read in runtime.resolution.reads_at("RoleArn")} == {"Queue"}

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


# -- A resource body of a Terraform JSON-syntax file that is not an object ---------------

TF_BODIES: dict[str, Any] = {"text": "not an object", "number": 7, "list": ["a"], "null": None}


def _write_tf(directory: Path, body: Any, *, agent: bool) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    resources: dict[str, Any] = {
        "aws_iam_role": {"queue": body},
        "aws_s3_bucket": {"logs": {"bucket": "logs", "acl": "public-read"}},
    }
    if agent:
        resources["aws_bedrockagentcore_agent_runtime"] = {
            "agent": {"agent_runtime_name": "agent", "role_arn": "${aws_iam_role.queue.arn}"}
        }
    path = directory / "main.tf.json"
    path.write_text(json.dumps({"resource": resources}, indent=2), encoding="utf-8")
    return path


class TestATerraformBodyThatIsNotAnObject:
    @pytest.mark.parametrize("kind", sorted(TF_BODIES))
    def test_the_other_resources_are_scanned_as_without_the_agent(
        self, tmp_path: Path, kind: str
    ) -> None:
        plain, plain_report = _scan(_write_tf(tmp_path / "plain", TF_BODIES[kind], agent=False))
        _, report = _scan(_write_tf(tmp_path / "agentcore", TF_BODIES[kind], agent=True))
        assert plain.exit_code == 1, plain.output
        bucket = "aws_s3_bucket.logs"
        assert _rule_ids(report, bucket) == _rule_ids(plain_report, bucket)

    @pytest.mark.parametrize("kind", sorted(TF_BODIES))
    def test_an_agent_that_names_it_as_its_role_reads_it_as_unreadable(
        self, tmp_path: Path, kind: str
    ) -> None:
        _, report = _scan(_write_tf(tmp_path, TF_BODIES[kind], agent=True))
        _named_as_unreadable(report, "aws_iam_role.queue")

    @pytest.mark.parametrize("kind", sorted(TF_BODIES))
    def test_a_scan_whose_agent_names_it_is_an_input_error(self, tmp_path: Path, kind: str) -> None:
        result, _ = _scan(_write_tf(tmp_path, TF_BODIES[kind], agent=True))
        assert result.exit_code == 2, result.output

    @pytest.mark.parametrize("kind", sorted(TF_BODIES))
    def test_the_resource_gets_a_stand_in(self, tmp_path: Path, kind: str) -> None:
        path = _write_tf(tmp_path, TF_BODIES[kind], agent=True)
        graph = threatcode.analyze(path, llm=False).graph
        assert graph.get_node("aws_iam_role.queue") is None
        (unit,) = graph.unit_resolutions.values()
        (stand_in,) = unit.stand_ins
        assert (stand_in.address, stand_in.input_type, stand_in.resource_type) == (
            "aws_iam_role.queue",
            "aws_iam_role",
            "aws_iam_role",
        )
        unresolved = stand_in.resolution.unresolved
        assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
        assert [gap.reason for gap in unit.gaps] == [GapReason.PROPERTIES_NOT_READABLE]

    def test_a_file_without_an_agent_is_not_resolved(self, tmp_path: Path) -> None:
        graph = threatcode.analyze(_write_tf(tmp_path, 7, agent=False), llm=False).graph
        assert graph.unit_resolutions == {}

    def test_a_body_in_a_module_gets_a_stand_in_at_its_module_address(self, tmp_path: Path) -> None:
        module = tmp_path / "modules" / "role"
        module.mkdir(parents=True)
        (module / "main.tf.json").write_text(
            json.dumps({"resource": {"aws_iam_role": {"agent": 7}}}), encoding="utf-8"
        )
        root = {
            "module": {"role": {"source": "./modules/role"}},
            "resource": {
                "aws_bedrockagentcore_agent_runtime": {
                    "agent": {"agent_runtime_name": "agent", "role_arn": "${module.role.arn}"}
                }
            },
        }
        (tmp_path / "main.tf.json").write_text(json.dumps(root), encoding="utf-8")
        graph = threatcode.analyze(tmp_path, llm=False).graph
        (unit,) = graph.unit_resolutions.values()
        assert [stand_in.address for stand_in in unit.stand_ins] == [
            "module.role.aws_iam_role.agent"
        ]

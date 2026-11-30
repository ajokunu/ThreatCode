"""What the resolution layer takes as proof, and where it runs, through the scan API.

1.0.0's parsers translate properties for its rules and take a parameter default, a
default-decided ``Fn::If`` and a variable default as the value, and its reference index
binds a reference without an instance key to every instance. The resolution beside them
(``threatcode.ir.attributes.Resolution``) is read from the raw input and takes none of
them as proof. It runs only on a unit that holds an AgentCore resource, and it reaches no
report: every other unit, and every report, is what 1.0.0 makes of it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import threatcode
import threatcode.parsers.cloudformation as cloudformation
import threatcode.parsers.terraform_hcl as terraform_hcl
import threatcode.parsers.terraform_plan as terraform_plan
from threatcode.formatters import render
from threatcode.ir._build import text_scalar
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import (
    Choice,
    NodeAttribute,
    Scalar,
    Unknown,
    UnknownReason,
)
from threatcode.pipeline import prepare_request, run_scan

FIXTURES = Path(__file__).parent.parent / "fixtures"

TEMPLATE: dict[str, Any] = {
    "Parameters": {
        "Mode": {"Type": "String", "Default": "PUBLIC"},
        "Name": {"Type": "String", "Default": "agent"},
    },
    "Conditions": {"IsPublic": {"Fn::Equals": [{"Ref": "Mode"}, "PUBLIC"]}},
    "Resources": {
        "Runtime": {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": {"Ref": "Name"},
                "NetworkConfiguration": {"NetworkMode": {"Fn::If": ["IsPublic", "PUBLIC", "VPC"]}},
            },
        },
        "Bucket": {
            "Type": "AWS::S3::Bucket",
            "Condition": "IsPublic",
            "Properties": {"BucketName": {"Ref": "Name"}},
        },
    },
}


# Every AgentCore input of the fixtures, as a path below tests/fixtures/agentcore
AGENTCORE_INPUTS = sorted(
    str(path.relative_to(FIXTURES / "agentcore"))
    for name in ("template.json", "template.yml", "plan.json", "main.tf")
    for path in (FIXTURES / "agentcore").glob(f"*/{name}")
)


def _report(path: Path) -> tuple[dict[str, Any], InfraGraph]:
    """The JSON report of a scan, with its exit code, and the graph it was made from.

    Through ``run_scan``, so that an input with a coverage gap or error is reported as
    the command line reports it, where ``scan()`` would raise.
    """
    prepared = prepare_request([path], llm=False, no_timestamp=True)
    result = run_scan(prepared.request)
    rendered: dict[str, Any] = json.loads(render("json", result.analysis))
    rendered["exit_code"] = result.exit_code
    return rendered, result.analysis.graph


def _analyze(path: Path) -> InfraGraph:
    return threatcode.analyze(path, llm=False).graph


def _unknown_reason(value: object) -> UnknownReason:
    assert isinstance(value, Scalar) and len(value.segments) == 1
    (segment,) = value.segments
    assert isinstance(segment, Unknown)
    return segment.reason


class TestDefaultsAreNoProof:
    def test_a_defaulted_parameter_and_a_default_decided_if_stay_open(self, tmp_path: Path) -> None:
        path = tmp_path / "template.json"
        path.write_text(json.dumps(TEMPLATE), encoding="utf-8")
        graph = _analyze(path)
        runtime = graph.get_node("Runtime")
        assert runtime is not None and runtime.resolution is not None
        # 1.0.0's translated properties take the defaults; the rules read them
        assert runtime.properties["agent_runtime_name"] == "agent"
        assert runtime.properties["network_configuration"]["network_mode"] == "PUBLIC"
        # The resolution does not
        name = runtime.resolution.attribute("AgentRuntimeName")
        assert _unknown_reason(name) is UnknownReason.PARAMETER
        mode = runtime.resolution.attribute("NetworkConfiguration.NetworkMode")
        assert isinstance(mode, Choice) and mode.condition == "IsPublic"
        assert len(mode.options) == 2
        # A resource under a condition the defaults decide exists only conditionally
        bucket = graph.get_node("Bucket")
        assert bucket is not None and bucket.resolution is not None
        assert bucket.resolution.existence.value == "conditional"
        assert bucket.resolution.condition == "IsPublic"

    def test_a_variable_default_and_tfvars_are_no_proof(self, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            'variable "name" {\n  default = "agent"\n}\n'
            'variable "mode" {\n  default = "PUBLIC"\n}\n'
            'locals {\n  prefix = "team"\n}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n'
            "  agent_runtime_name = var.name\n"
            '  description = "${local.prefix}-runtime"\n'
            '  role_arn = "${upper("arn")}:aws"\n'
            "  network_configuration {\n    network_mode = var.mode\n  }\n"
            "}\n",
            encoding="utf-8",
        )
        (tmp_path / "terraform.tfvars").write_text('mode = "VPC"\n', encoding="utf-8")
        graph = _analyze(tmp_path)
        (runtime,) = [n for n in graph.nodes.values() if n.resource_type.endswith("runtime")]
        assert runtime.resolution is not None
        assert runtime.properties["agent_runtime_name"] == "agent"
        assert runtime.properties["network_configuration"][0]["network_mode"] == "VPC"
        assert runtime.properties["description"] == "team-runtime"
        name = runtime.resolution.attribute("agent_runtime_name")
        assert _unknown_reason(name) is UnknownReason.HCL_NOT_EVALUATED
        mode = runtime.resolution.attribute(("network_configuration", 0, "network_mode"))
        assert _unknown_reason(mode) is UnknownReason.HCL_NOT_EVALUATED
        # A local is written elsewhere: only what the block states itself is evaluated
        description = runtime.resolution.attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED
        assert runtime.resolution.attribute("role_arn") == text_scalar("ARN:aws")

    @pytest.mark.parametrize(
        ("local", "value"),
        [
            ("heredoc", "<<EOT\nx\nEOT"),
            ("escape", '"a\\"b"'),
            ("ternary", '"p" == "p" ? "x" : "y"'),
            ("plain", '"team"'),
        ],
    )
    def test_a_value_written_outside_the_block_is_not_known(
        self, tmp_path: Path, local: str, value: str
    ) -> None:
        # The checks for a heredoc, an escape and an expression that python-hcl2 4.x shows
        # as text read the block; what a local, a module output or a data source holds is
        # written elsewhere, so it is never taken as known
        (tmp_path / "main.tf").write_text(
            f"locals {{\n  {local} = {value}\n}}\n"
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n'
            f"  description = local.{local}\n"
            "}\n",
            encoding="utf-8",
        )
        (runtime,) = [n for n in _analyze(tmp_path).nodes.values() if n.resolution is not None]
        description = runtime.resolution.attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED

    def test_a_reference_without_an_instance_key_is_not_bound_to_every_instance(self) -> None:
        graph = _analyze(FIXTURES / "agentcore" / "for_each_roles" / "plan.json")
        runtime = 'aws_bedrockagentcore_agent_runtime.agent["billing"]'
        other_role = 'aws_iam_role.agent["support"]'
        node = graph.get_node(runtime)
        assert node is not None and node.resolution is not None
        # 1.0.0's reference index binds the role reference to both instances
        assert other_role in graph.successors(runtime)
        # The resolution pairs the instance by its key, and never takes the other as proof
        assert other_role not in node.resolution.dependencies
        reads = [read for found in node.resolution.reads.values() for read in found]
        roles = {
            read.address
            for read in reads
            if isinstance(read, NodeAttribute) and read.address.startswith("aws_iam_role.agent")
        }
        assert roles == {'aws_iam_role.agent["billing"]'}


class TestTheGate:
    def test_only_the_unit_with_an_agent_is_resolved(self, tmp_path: Path) -> None:
        (tmp_path / "agent.json").write_text(json.dumps(TEMPLATE), encoding="utf-8")
        plain = {"Resources": {"Bucket": {"Type": "AWS::S3::Bucket"}}}
        (tmp_path / "plain.json").write_text(json.dumps(plain), encoding="utf-8")
        graph = _analyze(tmp_path)
        assert list(graph.unit_resolutions) == ["agent.json"]
        for node_id, node in graph.nodes.items():
            unit = graph.node_units.get(node_id)
            assert (node.resolution is not None) is (unit == "agent.json"), node_id

    @pytest.mark.parametrize(
        "fixture",
        [
            "cloudformation/insecure_stack.yml",
            "terraform/multi_service_insecure.plan.json",
            "terraform/simple.tf",
        ],
    )
    def test_an_input_without_an_agent_is_not_resolved(self, fixture: str) -> None:
        graph = _analyze(FIXTURES / fixture)
        assert graph.unit_resolutions == {}
        assert all(node.resolution is None for node in graph.nodes.values())


class TestNothingReachesAReport:
    @pytest.mark.parametrize("fixture", AGENTCORE_INPUTS, ids=str)
    def test_the_report_is_the_same_without_the_resolution(
        self, fixture: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = FIXTURES / "agentcore" / fixture
        resolved, graph = _report(path)
        assert graph.unit_resolutions
        monkeypatch.setattr(cloudformation, "holds_agentcore", lambda _template: False)
        monkeypatch.setattr(terraform_plan, "_holds_agentcore", lambda _data, _planned: False)
        monkeypatch.setattr(terraform_hcl, "_holds_agentcore", lambda _scope: False)
        plain, graph = _report(path)
        assert graph.unit_resolutions == {}
        assert plain == resolved

    def test_the_graph_export_carries_no_resolution(self) -> None:
        path = FIXTURES / "agentcore" / "shared_wildcard_role" / "template.json"
        graph = _analyze(path)
        assert any(node.resolution is not None for node in graph.nodes.values())
        exported = graph.to_export_dict(include_properties=True)
        for node in graph.nodes.values():
            node.resolution = None
        assert graph.to_export_dict(include_properties=True) == exported
        text = json.dumps(exported, default=str)
        for word in ('"resolution"', '"resolved"', '"reads"', "Occurrence("):
            assert word not in text

    def test_scan_with_the_graph_is_the_same_without_the_resolution(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from threatcode.cli import cli

        path = FIXTURES / "agentcore" / "shared_wildcard_role" / "template.json"
        arguments = ["scan", str(path), "--no-llm", "--no-timestamp", "--include-graph"]
        resolved = CliRunner().invoke(cli, arguments)
        monkeypatch.setattr(cloudformation, "holds_agentcore", lambda _template: False)
        plain = CliRunner().invoke(cli, arguments)
        assert resolved.exit_code == plain.exit_code
        assert resolved.stdout == plain.stdout
        assert "graph" in json.loads(resolved.stdout)

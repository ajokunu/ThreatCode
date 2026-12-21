"""What the resolution layer takes as proof, and where it runs, through the scan API.

1.0.0's parsers translate properties for its rules and take a parameter default, a
default-decided ``Fn::If`` and a variable default as the value, and its reference index
binds a reference without an instance key to every instance. The resolution beside them
(``threatcode.ir.attributes.Resolution``) is read from the raw input and takes none of
them as proof. It runs only on a unit that holds an AgentCore resource, so every other unit
is what 1.0.0 makes of it. None of its fields reaches a report format or the graph export,
and on an AgentCore input it changes only what the AgentCore rules find (and the zone of an
AgentCore gateway or target that the derived facts decide): every other finding and the graph
are what the input gives without it.
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

import threatcode
import threatcode.agentcore.access_scope as access_scope
import threatcode.parsers.cloudformation as cloudformation
import threatcode.parsers.terraform_hcl as terraform_hcl
import threatcode.parsers.terraform_plan as terraform_plan
from threatcode.engine.rules.loader import BUILTIN_RULES_DIR, load_rules_from_file
from threatcode.formatters import RenderOptions, render, visible_format_names
from threatcode.ir._build import text_scalar
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import (
    Choice,
    NodeAttribute,
    Scalar,
    Unknown,
    UnknownReason,
)
from threatcode.models.analysis import AnalysisResult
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


# The rules that read the facts the normalizer derives from the resolution: only their
# findings may differ when the resolution is left out
AGENTCORE_RULES = frozenset(
    rule.id for rule in load_rules_from_file(BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml")
)
# The counts of the report, which the findings of the AgentCore rules move
_COUNTS = ("summary", "summary_base", "total_threats")
# Step 9 adds the agents' blast radius and the notices of what could not be evaluated, and
# the agent paths as threats of their own source; they read the resolution by design, and
# this comparison leaves them out (the agent paths with the AgentCore findings)
_AGENT_ANALYSIS = ("agent_blast_radius", "not_evaluable")
# The AgentCore types whose zone a definite derived fact moves to the internet zone
# (``threatcode.ir.catalog.aws.zone_override``); without the facts each keeps its kind's zone
_ZONED_BY_FACTS = frozenset({"aws_bedrockagentcore_gateway", "aws_bedrockagentcore_gateway_target"})
# The edge fields that follow the zones of its two ends
_EDGE_ZONES = ("source_zone", "target_zone", "crosses_boundary")


def _gate_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve no unit, as on an input without an AgentCore resource or execution role."""
    monkeypatch.setattr(cloudformation, "holds_agentcore", lambda _template: False)
    monkeypatch.setattr(terraform_plan, "_holds_agentcore", lambda _data, _planned: False)
    monkeypatch.setattr(terraform_hcl, "_holds_agentcore", lambda _scope: False)
    monkeypatch.setattr(access_scope, "resolved_for_its_roles", lambda _output, _attach: None)


def _scan(path: Path) -> tuple[dict[str, Any], AnalysisResult]:
    """The JSON report of a scan with the graph (``--include-graph``), and its analysis."""
    prepared = prepare_request([path], llm=False, no_timestamp=True)
    analysis = run_scan(prepared.request).analysis
    options = RenderOptions(include_graph=True)
    rendered: dict[str, Any] = json.loads(render("json", analysis, options))
    return rendered, analysis


def _is_agentcore(threat: dict[str, Any]) -> bool:
    """A finding of an AgentCore rule, or of the agent analysis (an agent path, an unscoped
    grant, a role not evaluable): each reads the resolution by design."""
    return threat["rule_id"] in AGENTCORE_RULES or threat["source"] == "agent_path"


def _agentcore(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [threat for threat in report["threats"] if _is_agentcore(threat)]


def _others(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [threat for threat in report["threats"] if not _is_agentcore(threat)]


def _by_severity(threats: list[dict[str, Any]]) -> Counter[str]:
    return Counter(str(threat["severity"]) for threat in threats)


def _assert_same_graph(resolved: dict[str, Any], plain: dict[str, Any]) -> None:
    """Nodes and edges are the same, but for the zone the derived facts give a gateway or
    a target (and the zones of its edges)."""
    plain_nodes = {node["id"]: node for node in plain["nodes"]}
    assert [node["id"] for node in resolved["nodes"]] == list(plain_nodes)
    moved: set[str] = set()
    for node in resolved["nodes"]:
        other = plain_nodes[node["id"]]
        if node["zone"] != other["zone"]:
            assert node["type"] in _ZONED_BY_FACTS, node["id"]
            assert node["zone"] == "internet", node["id"]
            moved.add(node["id"])
        assert {**node, "zone": other["zone"]} == other
    assert len(resolved["edges"]) == len(plain["edges"])
    for edge, other in zip(resolved["edges"], plain["edges"], strict=True):
        if moved & {edge["source"], edge["target"]}:
            edge = {**edge, **{key: other[key] for key in _EDGE_ZONES}}
        assert edge == other


def _assert_only_agentcore_findings_differ(resolved: dict[str, Any], plain: dict[str, Any]) -> None:
    """Every finding of a rule that is not an AgentCore rule, the graph and the rest of
    the report are the same with the resolution and without it."""
    assert _others(resolved) == _others(plain)
    _assert_same_graph(resolved["graph"], plain["graph"])
    # The counts move by the AgentCore findings and nothing else
    for report in (resolved, plain):
        assert report["total_threats"] == len(report["threats"])
    for key in ("summary", "summary_base"):
        expected = Counter(plain[key]) - _by_severity(_agentcore(plain))
        expected += _by_severity(_agentcore(resolved))
        assert resolved[key] == {severity: count for severity, count in expected.items() if count}
    left = {"threats", "graph", *_COUNTS, *_AGENT_ANALYSIS}
    for key in (set(resolved) | set(plain)) - left:
        if key == "coverage":
            assert _without_agent_notices(resolved[key]) == _without_agent_notices(plain[key])
        else:
            assert resolved.get(key) == plain.get(key), key


def _without_agent_notices(coverage: dict[str, Any]) -> dict[str, Any]:
    """The coverage of a report without the entries the agent analysis projects into it
    (the codes ``agentcore.*``, step 10): they are the notices ``_AGENT_ANALYSIS`` leaves
    out, and every other entry stays compared."""
    return {
        key: [entry for entry in value if not str(entry.get("code", "")).startswith("agentcore.")]
        if key in ("errors", "gaps")
        else value
        for key, value in coverage.items()
    }


def _render_all(analysis: AnalysisResult) -> dict[str, str]:
    """Every format of the analysis, and the graph export with the properties."""
    options = RenderOptions(include_graph=True)
    rendered = {name: render(name, analysis, options) for name in visible_format_names()}
    exported = analysis.graph.to_export_dict(include_properties=True)
    rendered["export"] = json.dumps(exported, default=str, sort_keys=True)
    return rendered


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


def _runtime(graph: InfraGraph) -> Any:
    (node,) = [n for n in graph.nodes.values() if n.resource_type.endswith("agent_runtime")]
    assert node.resolution is not None
    return node.resolution


class TestOnlyWhatTheBlockStatesIsProof:
    """Each value is written in the block itself, so that only the check under test
    stands between it and a known value."""

    def test_a_module_output_is_not_known(self, tmp_path: Path) -> None:
        (tmp_path / "mod").mkdir()
        (tmp_path / "mod" / "main.tf").write_text(
            'output "o" {\n  value = "x"\n}\n', encoding="utf-8"
        )
        (tmp_path / "main.tf").write_text(
            'module "m" {\n  source = "./mod"\n}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n'
            "  description = module.m.o\n}\n",
            encoding="utf-8",
        )
        graph = _analyze(tmp_path)
        (runtime,) = [n for n in graph.nodes.values() if n.resource_type.endswith("runtime")]
        # 1.0.0's evaluator follows the output; the resolution does not
        assert runtime.properties["description"] == "x"
        assert runtime.resolution is not None
        description = runtime.resolution.attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED

    def test_a_policy_document_data_source_is_not_known(self, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            'data "aws_iam_policy_document" "d" {\n'
            '  statement {\n    actions = ["s3:GetObject"]\n    resources = ["*"]\n  }\n}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n'
            "  description = data.aws_iam_policy_document.d.json\n}\n",
            encoding="utf-8",
        )
        graph = _analyze(tmp_path)
        (runtime,) = [n for n in graph.nodes.values() if n.resource_type.endswith("runtime")]
        assert "s3:GetObject" in runtime.properties["description"]
        assert runtime.resolution is not None
        description = runtime.resolution.attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED

    def test_an_escape_in_the_block_is_not_known(self, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n  description = "a\\nb"\n}\n',
            encoding="utf-8",
        )
        description = _runtime(_analyze(tmp_path)).attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED

    def test_a_quote_outside_an_interpolation_is_not_known(self, tmp_path: Path) -> None:
        # The shape python-hcl2 4.x gives "p" == var.x ? "x" : "y"; the JSON syntax
        # writes it on every version
        body = {"description": '"p" == var.x ? "x" : "y"', "role_arn": "arn"}
        data = {"resource": {"aws_bedrockagentcore_agent_runtime": {"a": body}}}
        (tmp_path / "main.tf.json").write_text(json.dumps(data), encoding="utf-8")
        runtime = _runtime(_analyze(tmp_path))
        description = runtime.attribute("description")
        assert _unknown_reason(description) is UnknownReason.HCL_NOT_EVALUATED
        assert runtime.attribute("role_arn") == text_scalar("arn")

    def test_an_object_whose_key_is_an_expression_is_not_known(self, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            'resource "aws_bedrockagentcore_agent_runtime" "a" {\n'
            '  tags = { (var.k) = "v" }\n  labels = { team = "v" }\n}\n',
            encoding="utf-8",
        )
        runtime = _runtime(_analyze(tmp_path))
        assert _unknown_reason(runtime.attribute("tags")) is UnknownReason.HCL_NOT_EVALUATED
        assert runtime.attribute("labels.team") == text_scalar("v")

    @pytest.mark.parametrize(
        ("meta", "module_meta", "existence"),
        [
            ("count = var.n", "", "conditional"),
            ("for_each = var.m", "", "conditional"),
            ("", "count = var.n", "conditional"),
            ("count = 2", "", "definite"),
            ("", "", "definite"),
        ],
        ids=["count", "for_each", "module_count", "literal_count", "plain"],
    )
    def test_a_block_whose_instances_the_input_does_not_decide_exists_conditionally(
        self, tmp_path: Path, meta: str, module_meta: str, existence: str
    ) -> None:
        (tmp_path / "mod").mkdir()
        (tmp_path / "mod" / "main.tf").write_text(
            'variable "n" {}\nvariable "m" {}\n'
            f'resource "aws_bedrockagentcore_agent_runtime" "a" {{\n  {meta}\n}}\n',
            encoding="utf-8",
        )
        (tmp_path / "main.tf").write_text(
            'variable "n" {}\nvariable "m" {}\n'
            f'module "w" {{\n  source = "./mod"\n  {module_meta}\n  n = var.n\n  m = var.m\n}}\n',
            encoding="utf-8",
        )
        assert _runtime(_analyze(tmp_path)).existence.value == existence


LEFT_OUT = "aws_bedrockagentcore_agent_runtime.gone"


class TestWhatADefaultLeavesOut:
    """A variable default never decides that an agent is not there."""

    @pytest.mark.parametrize(
        ("variable", "meta"),
        [
            ("default = false", "count = var.on ? 1 : 0"),
            ("default = {}", "for_each = var.on"),
        ],
        ids=["count", "for_each"],
    )
    def test_a_resource_a_default_leaves_out_exists_under_a_condition(
        self, tmp_path: Path, variable: str, meta: str
    ) -> None:
        (tmp_path / "main.tf").write_text(
            f'variable "on" {{\n  {variable}\n}}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "gone" {\n'
            f'  {meta}\n  agent_runtime_name = "x"\n}}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "kept" {\n'
            '  agent_runtime_name = "y"\n}\n',
            encoding="utf-8",
        )
        graph = _analyze(tmp_path)
        # 1.0.0 does not model it
        assert graph.get_node(LEFT_OUT) is None
        (unit,) = graph.unit_resolutions.values()
        (record,) = unit.left_out
        assert (record.address, record.resource_type) == (LEFT_OUT, LEFT_OUT.split(".")[0])
        assert record.resolution.existence.value == "conditional"
        assert record.resolution.attribute("agent_runtime_name") == text_scalar("x")
        assert unit.stand_ins == []

    def test_a_module_a_default_leaves_out_still_holds_an_agent(self, tmp_path: Path) -> None:
        (tmp_path / "mod").mkdir()
        (tmp_path / "mod" / "main.tf").write_text(
            'resource "aws_bedrockagentcore_agent_runtime" "r" {\n  agent_runtime_name = "x"\n}\n',
            encoding="utf-8",
        )
        (tmp_path / "main.tf").write_text(
            'variable "on" {\n  default = false\n}\n'
            'module "m" {\n  count = var.on ? 1 : 0\n  source = "./mod"\n}\n',
            encoding="utf-8",
        )
        # The module's directory, which 1.0.0 does not follow, is a unit of its own too
        unit = _analyze(tmp_path).unit_resolutions["."]
        assert [record.address for record in unit.left_out] == [
            "module.m.aws_bedrockagentcore_agent_runtime.r"
        ]
        assert unit.left_out[0].resolution.existence.value == "conditional"

    @pytest.mark.parametrize("meta", ["count = 0", "for_each = {}"])
    def test_a_resource_the_input_shows_to_create_nothing_is_not_recorded(
        self, tmp_path: Path, meta: str
    ) -> None:
        (tmp_path / "main.tf").write_text(
            'resource "aws_bedrockagentcore_agent_runtime" "gone" {\n'
            f"  {meta}\n}}\n"
            'resource "aws_bedrockagentcore_agent_runtime" "kept" {\n}\n',
            encoding="utf-8",
        )
        (unit,) = _analyze(tmp_path).unit_resolutions.values()
        assert unit.left_out == []

    def test_a_module_only_the_strict_reading_opens_changes_no_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Without an agent: a module that a default leaves out, which the strict
        # reading opens, holds a file that does not parse and a directory that cannot
        # be listed; the scan is what 1.0.0 makes of it
        (tmp_path / "mod" / "deeper").mkdir(parents=True)
        (tmp_path / "mod" / "broken.tf").write_text(
            'resource "aws_s3_bucket" {\n', encoding="utf-8"
        )
        (tmp_path / "mod" / "main.tf").write_text(
            'module "d" {\n  source = "./deeper"\n}\n', encoding="utf-8"
        )
        (tmp_path / "main.tf").write_text(
            'variable "on" {\n  default = false\n}\n'
            'module "m" {\n  count = var.on ? 1 : 0\n  source = "./mod"\n}\n'
            'resource "aws_s3_bucket" "b" {\n}\n',
            encoding="utf-8",
        )
        (tmp_path / "mod" / "deeper").chmod(0)
        try:
            strict, graph = _report(tmp_path)
            assert graph.unit_resolutions == {}
            monkeypatch.setattr(terraform_hcl, "_strict_scope", lambda parsed, _documents: parsed)
            plain, _ = _report(tmp_path)
        finally:
            (tmp_path / "mod" / "deeper").chmod(0o755)
        assert strict == plain

    @staticmethod
    def _unread_module(tmp_path: Path, default: str, broken: str) -> Path:
        """A unit with an agent that calls a module outside it, gated by a default; the
        module holds a file that does not parse, or cannot be listed."""
        (tmp_path / "root").mkdir()
        (tmp_path / "mod").mkdir()
        (tmp_path / "mod" / "main.tf").write_text(
            'resource "aws_s3_bucket" "b" {\n}\n', encoding="utf-8"
        )
        (tmp_path / "mod" / "agent.tf").write_text(
            'resource "aws_bedrockagentcore_agent_runtime" "hidden" {\n  agent_runtime_name =\n',
            encoding="utf-8",
        )
        if broken == "listing":
            (tmp_path / "mod" / "agent.tf").unlink()
        (tmp_path / "root" / "main.tf").write_text(
            f'variable "on" {{\n  default = {default}\n}}\n'
            'module "m" {\n  count = var.on ? 1 : 0\n  source = "../mod"\n}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "kept" {\n'
            '  agent_runtime_name = "y"\n}\n',
            encoding="utf-8",
        )
        return tmp_path / "root"

    @staticmethod
    def _errors(root: Path) -> tuple[list[dict[str, str]], int]:
        report, _ = _report(root)
        return report["coverage"]["errors"], report["exit_code"]

    def test_a_file_that_fails_to_parse_in_a_module_only_the_strict_reading_opens(
        self, tmp_path: Path
    ) -> None:
        # 1.0.0 does not open the module, so an agent in the broken file would be absent
        # without a word; the scan says what it could not read, as when 1.0.0 opens it
        root = self._unread_module(tmp_path, "false", "file")
        errors, exit_code = self._errors(root)
        assert exit_code == 2
        assert [(error["file"], error["code"]) for error in errors] == [
            ("../mod/agent.tf", "parse.failed")
        ]
        assert errors[0]["message"].startswith("Invalid HCL in agent.tf")
        # The oracle: a default that opens the module in 1.0.0 too gives the same error
        (root / "main.tf").write_text(
            (root / "main.tf").read_text(encoding="utf-8").replace("false", "true"),
            encoding="utf-8",
        )
        assert self._errors(root) == (errors, 2)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="no permission bit makes a directory unreadable on Windows"
    )
    def test_a_module_only_the_strict_reading_opens_and_cannot_list(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root can read every directory")
        root = self._unread_module(tmp_path, "false", "listing")
        (tmp_path / "mod").chmod(0)
        try:
            errors, exit_code = self._errors(root)
        finally:
            (tmp_path / "mod").chmod(0o755)
        assert exit_code == 2
        assert [(error["file"], error["code"]) for error in errors] == [("../mod", "parse.failed")]
        assert errors[0]["message"].startswith("Cannot read directory mod")

    def test_of_what_the_strict_reading_says_only_a_file_it_could_not_read_reaches_the_unit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A module only the strict reading opens calls a module that neither reading
        # follows; the strict reading notes the skip, and the scan is still 1.0.0's
        (tmp_path / "mod").mkdir()
        (tmp_path / "mod" / "main.tf").write_text(
            'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', encoding="utf-8"
        )
        (tmp_path / "root").mkdir()
        (tmp_path / "root" / "main.tf").write_text(
            'variable "on" {\n  default = false\n}\n'
            'module "m" {\n  count = var.on ? 1 : 0\n  source = "../mod"\n}\n'
            'resource "aws_bedrockagentcore_agent_runtime" "r" {\n}\n',
            encoding="utf-8",
        )
        resolved, analysis = _scan(tmp_path / "root")
        assert analysis.graph.unit_resolutions
        _gate_off(monkeypatch)
        plain, _ = _scan(tmp_path / "root")
        _assert_only_agentcore_findings_differ(resolved, plain)

    @pytest.mark.parametrize("module", [False, True], ids=["resource", "module"])
    def test_the_records_change_no_finding_but_the_agentcore_rules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: bool
    ) -> None:
        runtime = 'resource "aws_bedrockagentcore_agent_runtime" "gone" {\n'
        if module:
            (tmp_path / "mod").mkdir()
            (tmp_path / "mod" / "main.tf").write_text(runtime + "}\n", encoding="utf-8")
            gated = 'module "m" {\n  count = var.on ? 1 : 0\n  source = "./mod"\n}\n'
        else:
            gated = runtime + "  count = var.on ? 1 : 0\n}\n"
        (tmp_path / "main.tf").write_text(
            'variable "on" {\n  default = false\n}\n' + gated, encoding="utf-8"
        )
        resolved, analysis = _scan(tmp_path)
        assert len(analysis.graph.unit_resolutions["."].left_out) == 1
        _gate_off(monkeypatch)
        plain, analysis = _scan(tmp_path)
        assert analysis.graph.unit_resolutions == {}
        _assert_only_agentcore_findings_differ(resolved, plain)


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
    def test_only_the_agentcore_findings_differ_without_the_resolution(
        self, fixture: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = FIXTURES / "agentcore" / fixture
        resolved, analysis = _scan(path)
        assert analysis.graph.unit_resolutions
        _gate_off(monkeypatch)
        plain, analysis = _scan(path)
        assert analysis.graph.unit_resolutions == {}
        _assert_only_agentcore_findings_differ(resolved, plain)

    def test_the_comparison_sees_what_the_resolution_changes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Not empty on either side: other rules find something, the AgentCore rules find
        # more with the resolution, and a gateway that authenticates nobody and a remote
        # MCP server target move to the internet zone
        assert len(AGENTCORE_RULES) > 20
        root = FIXTURES / "agentcore"
        paths = [root / "shared_wildcard_role" / "template.json"]
        paths.append(root / "anonymous_gateway" / "template.json")
        resolved = [_scan(path)[0] for path in paths]
        _gate_off(monkeypatch)
        plain = [_scan(path)[0] for path in paths]
        assert _others(resolved[0]) == _others(plain[0]) != []
        for on, off in zip(resolved, plain, strict=True):
            assert len(_agentcore(on)) > len(_agentcore(off))
        zones = [
            sorted(
                (node["type"], node["zone"])
                for node in report["graph"]["nodes"]
                if node["type"] in _ZONED_BY_FACTS
            )
            for report in (resolved[1], plain[1])
        ]
        gateway, target = sorted(_ZONED_BY_FACTS)
        assert zones == [
            [(gateway, "internet"), (target, "internet")],
            [(gateway, "dmz"), (target, "private")],
        ]

    @pytest.mark.parametrize("fixture", AGENTCORE_INPUTS, ids=str)
    def test_no_format_and_no_export_reads_the_resolution(self, fixture: str) -> None:
        # The findings are made: a format or the export that read a resolution, a stand-in
        # or a left-out record would render differently once they are gone
        _, analysis = _scan(FIXTURES / "agentcore" / fixture)
        graph = analysis.graph
        assert graph.unit_resolutions
        assert any(node.resolution is not None for node in graph.nodes.values())
        rendered = _render_all(analysis)
        for node in graph.nodes.values():
            node.resolution = None
        graph.unit_resolutions = {}
        assert _render_all(analysis) == rendered
        for word in ('"resolution"', '"resolved"', '"reads"', '"left_out"', "Occurrence("):
            assert word not in rendered["json"]
            assert word not in rendered["export"]

    def test_scan_with_the_graph_differs_only_in_the_agentcore_findings(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from threatcode.cli import cli

        path = FIXTURES / "agentcore" / "anonymous_gateway" / "template.json"
        arguments = ["scan", str(path), "--no-llm", "--no-timestamp", "--include-graph"]
        resolved = CliRunner().invoke(cli, arguments)
        _gate_off(monkeypatch)
        plain = CliRunner().invoke(cli, arguments)
        # A finding of an AgentCore rule at high fails the gate only with the resolution
        assert (resolved.exit_code, plain.exit_code) == (1, 0)
        reports = [json.loads(run.stdout) for run in (resolved, plain)]
        _assert_only_agentcore_findings_differ(*reports)

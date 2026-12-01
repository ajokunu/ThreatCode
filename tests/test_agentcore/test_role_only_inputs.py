"""An input that holds an AgentCore execution role and no AgentCore resource, through scan.

The execution role of an agent often lives in another stack than the agent. Before the
port the role rules (``AGENTCORE_ROLE_*``) judged such a role all the same, because the
role pass ran on every input. On 1.0.0 only an input that holds an AgentCore resource is
resolved, so amendment A14 a of plans/port-1.0.0.md decides: an input that holds an IAM
role whose trust policy names the AgentCore service, as the role pass reads it
(``is_agentcore_execution_role``), is resolved as well, and the role pass and the role
rules run there as before the port. A trust policy that only may name the service (an
unknown principal, a parameter with a default, a variable) leaves the input as 1.0.0
makes it.

The findings pinned here are those the branch before the port (``2a34042``) gives for
the same inputs.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.agentcore.access_scope import holds_execution_role
from threatcode.cli import cli
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore"
SERVICE = "bedrock-agentcore.amazonaws.com"
_ASSUME = "sts:AssumeRole"
_WIDE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["bedrock-agentcore:*"], "Resource": "*"}],
}
_FULL_ACCESS = ["arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"]


def _role(principal: Any, *, condition: Any = None, managed: bool = False) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Principal": principal, "Action": _ASSUME}
    if condition is not None:
        statement["Condition"] = condition
    properties: dict[str, Any] = {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [statement]},
        "Policies": [{"PolicyName": "wide", "PolicyDocument": _WIDE}],
    }
    if managed:
        properties["ManagedPolicyArns"] = _FULL_ACCESS
    return {"Type": "AWS::IAM::Role", "Properties": properties}


# Each role, and whether its trust policy names the service as the role pass reads it
ROLES: dict[str, tuple[dict[str, Any], bool]] = {
    "Plain": (_role({"Service": SERVICE}, managed=True), True),
    "Pinned": (
        _role(
            {"Service": SERVICE},
            condition={"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        ),
        True,
    ),
    # Named under a condition the template leaves open: named all the same
    "Choice": (
        _role({"Service": {"Fn::If": ["On", SERVICE, "lambda.amazonaws.com"]}}),
        True,
    ),
    "Listed": (_role({"Service": ["lambda.amazonaws.com", SERVICE]}), True),
    # A parameter is unknown whatever its default says
    "ByParameter": (_role({"Service": {"Ref": "Service"}}, managed=True), False),
    "Lambda": (_role({"Service": "lambda.amazonaws.com"}, managed=True), False),
    "Anyone": (_role("*"), False),
    "AnyService": (_role({"Service": "*"}), False),
}
# What the branch before the port reports on a template that holds every role of ROLES
BRANCH_FINDINGS = [
    ("AGENTCORE_ROLE_FULL_ACCESS_POLICY", "Plain"),
    ("AGENTCORE_ROLE_SERVICE_WILDCARD", "Choice"),
    ("AGENTCORE_ROLE_SERVICE_WILDCARD", "Listed"),
    ("AGENTCORE_ROLE_SERVICE_WILDCARD", "Pinned"),
    ("AGENTCORE_ROLE_SERVICE_WILDCARD", "Plain"),
    ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "Listed"),
    ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "Plain"),
    ("AGENTCORE_ROLE_USER_ID_TOKEN", "Choice"),
    ("AGENTCORE_ROLE_USER_ID_TOKEN", "Listed"),
    ("AGENTCORE_ROLE_USER_ID_TOKEN", "Pinned"),
    ("AGENTCORE_ROLE_USER_ID_TOKEN", "Plain"),
]


def _template(*names: str) -> dict[str, Any]:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Service": {"Type": "String", "Default": SERVICE}},
        "Conditions": {"On": {"Fn::Equals": [{"Ref": "Service"}, "x"]}},
        "Resources": {name: ROLES[name][0] for name in names},
    }


def _write(directory: Path, name: str, data: Any) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=1), "utf-8")
    return path


def _scan(path: Path) -> dict[str, Any]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json", "--fail-on", "none"]
    )
    assert result.exit_code == 0, result.output
    report: dict[str, Any] = json.loads(result.stdout)
    return report


def _role_findings(report: dict[str, Any]) -> list[tuple[str, str]]:
    return sorted(
        (threat["rule_id"], threat["resource_address"])
        for threat in report["threats"]
        if threat["rule_id"].startswith("AGENTCORE_ROLE_")
    )


class TestATemplate:
    def test_the_role_rules_fire_as_before_the_port(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "roles.template.json", _template(*ROLES))
        assert _role_findings(_scan(path)) == BRANCH_FINDINGS

    @pytest.mark.parametrize("name", sorted(ROLES))
    def test_the_input_is_resolved_exactly_when_the_role_names_the_service(self, name: str) -> None:
        text = json.dumps(_template(name))
        output = CloudFormationParser().parse_text(text, "roles.template.json")
        assert (output.resolution is not None) is ROLES[name][1]
        resolved = all(resource.resolution is not None for resource in output.resources)
        assert resolved is ROLES[name][1]

    def test_a_template_whose_roles_do_not_name_the_service_is_as_1_0_0_makes_it(
        self, tmp_path: Path
    ) -> None:
        names = [name for name, (_, names_it) in ROLES.items() if not names_it]
        text = json.dumps(_template(*names))
        default = CloudFormationParser().parse_text(text, "closed.template.json")
        unresolved = CloudFormationParser(resolve=False).parse_text(text, "closed.template.json")
        assert default.resolution is None
        assert [r.properties for r in default.resources] == [
            r.properties for r in unresolved.resources
        ]
        report = _scan(_write(tmp_path, "closed.template.json", _template(*names)))
        assert _role_findings(report) == []
        assert "not_evaluable" not in report


# A raw Terraform file: a trust policy in literals names the service (amendment A10: a
# jsonencode() of literals is read exactly), one that reads a variable does not, whatever
# the variable's default says
_TERRAFORM = """
variable "service" {
  default = "bedrock-agentcore.amazonaws.com"
}

resource "aws_iam_role" "ROLE" {
  name = "ROLE"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = PRINCIPAL }
      Action    = "sts:AssumeRole"
    }]
  })
  managed_policy_arns = ["arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"]
}
"""


def _terraform(principal: str) -> str:
    return _TERRAFORM.replace("ROLE", "agent").replace("PRINCIPAL", principal)


class TestARawTerraformFile:
    def test_a_trust_policy_in_literals_opens_the_input(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "stack", "main.tf", _terraform(f'"{SERVICE}"'))
        assert _role_findings(_scan(path.parent)) == [
            ("AGENTCORE_ROLE_FULL_ACCESS_POLICY", "aws_iam_role.agent"),
            ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.agent"),
            ("AGENTCORE_ROLE_USER_ID_TOKEN", "aws_iam_role.agent"),
        ]

    def test_a_variable_default_does_not(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "stack", "main.tf", _terraform("var.service"))
        output = TerraformHCLParser().parse_directory(path.parent)
        assert output.resolution is None
        assert all(resource.resolution is None for resource in output.resources)
        assert _role_findings(_scan(path.parent)) == []


# -- The role-only twin of every fixture: each AgentCore resource taken out ---------------


def _agentcore(kind: object) -> bool:
    return isinstance(kind, str) and (
        kind.startswith("AWS::BedrockAgentCore::") or kind.startswith("aws_bedrockagentcore_")
    )


def _without_agentcore_modules(module: Any) -> None:
    if not isinstance(module, dict):
        return
    if isinstance(module.get("resources"), list):
        module["resources"] = [r for r in module["resources"] if not _agentcore(r.get("type"))]
    for child in module.get("child_modules") or []:
        _without_agentcore_modules(child)
    for call in (module.get("module_calls") or {}).values():
        _without_agentcore_modules(call.get("module"))


def _role_only(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text("utf-8"))
    twin = copy.deepcopy(data)
    if path.name == "template.json":
        twin["Resources"] = {
            key: entry
            for key, entry in twin["Resources"].items()
            if not _agentcore(entry.get("Type"))
        }
        twin.pop("Outputs", None)
        return twin
    _without_agentcore_modules(twin.get("planned_values", {}).get("root_module"))
    _without_agentcore_modules(twin.get("configuration", {}).get("root_module"))
    twin["resource_changes"] = [
        change for change in twin.get("resource_changes", []) if not _agentcore(change.get("type"))
    ]
    twin.pop("relevant_attributes", None)
    return twin


TWINS = sorted(
    path.relative_to(FIXTURES).as_posix()
    for pattern in ("*/template.json", "*/plan.json")
    for path in FIXTURES.glob(pattern)
)
# What the branch before the port reports on each twin; every other twin has no finding
TWIN_FINDINGS: dict[str, list[tuple[str, str]]] = {
    "aws_documented_role/template.json": [
        ("AGENTCORE_ROLE_USER_ID_TOKEN", "SupportAgentRole7C2DC47A")
    ],
    "nested_module/plan.json": [
        (
            "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
            'module.agent["billing"].module.role.aws_iam_role.this',
        ),
        (
            "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
            'module.agent["support"].module.role.aws_iam_role.this',
        ),
    ],
    "passrole_privesc/plan.json": [
        ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.pipeline")
    ],
    "passrole_privesc/template.json": [
        ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "LedgerPipelineRole356E1380")
    ],
}


@pytest.mark.parametrize("name", TWINS)
def test_each_role_only_twin_gives_the_branch_findings(tmp_path: Path, name: str) -> None:
    twin = _role_only(FIXTURES / name)
    path = _write(tmp_path, Path(name).name, twin)
    assert _role_findings(_scan(path)) == TWIN_FINDINGS.get(name, [])


@pytest.mark.parametrize("name", TWINS)
def test_the_gate_opens_exactly_when_the_role_pass_finds_an_execution_role(name: str) -> None:
    twin = _role_only(FIXTURES / name)
    if name.endswith("template.json"):
        text = json.dumps(twin)
        default = CloudFormationParser().parse_text(text, name)
        forced = CloudFormationParser(resolve=True).parse_text(text, name)
    else:
        default = TerraformPlanParser().parse(twin, name)
        forced = TerraformPlanParser(resolve=True).parse(twin, name)
    assert (default.resolution is not None) is holds_execution_role(forced)


# -- What the resolution of a role-only input changes: only the AgentCore findings --------

_ADMITTED = [
    "roles.template.json",
    "main.tf",
    "aws_documented_role/template.json",
    "passrole_privesc/template.json",
    "passrole_privesc/plan.json",
    "nested_module/plan.json",
]


def _admitted_input(tmp_path: Path, name: str) -> Path:
    if name == "roles.template.json":
        return _write(tmp_path, name, _template(*ROLES))
    if name == "main.tf":
        return _write(tmp_path / "stack", name, _terraform(f'"{SERVICE}"')).parent
    return _write(tmp_path, Path(name).name, _role_only(FIXTURES / name))


@pytest.mark.parametrize("name", _ADMITTED)
def test_only_the_agentcore_findings_differ_without_the_resolution(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The premise of ``test_resolution_gate.TestNothingReachesAReport`` (amendment A12),
    on an input that holds an execution role and no AgentCore resource."""
    from tests.test_parsers.test_resolution_gate import (
        _assert_only_agentcore_findings_differ,
        _gate_off,
    )
    from tests.test_parsers.test_resolution_gate import _scan as scan_with_graph

    path = _admitted_input(tmp_path, name)
    resolved, analysis = scan_with_graph(path)
    assert analysis.graph.unit_resolutions
    _gate_off(monkeypatch)
    plain, analysis = scan_with_graph(path)
    assert analysis.graph.unit_resolutions == {}
    _assert_only_agentcore_findings_differ(resolved, plain)


def _nested(depth: int) -> object:
    value: object = "x"
    for _ in range(depth):
        value = {"a": [value]}
    return value


@pytest.mark.parametrize(("name", "resolved"), [("Lambda", False), ("Plain", True)])
def test_a_deeply_nested_input_is_tried_without_a_recursion(name: str, resolved: bool) -> None:
    """The trial copies the resources, not the values they hold: an input that 1.0.0 reads
    (here 600 levels of mappings and lists) is no deeper for it."""
    template = _template(name)
    template["Resources"][name]["Properties"]["Description"] = _nested(300)
    output = CloudFormationParser().parse_text(json.dumps(template), "deep.template.json")
    assert (output.resolution is not None) is resolved

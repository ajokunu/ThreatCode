"""The reserved key ``_tc`` and the names that start with ``_tc.``, and dotted names.

1.0.0's matcher reads a condition key ``_tc.inbound_auth`` as the longest literal dotted
key first, so a top-level property of that name would be read as the fact. Every parser
drops such a name from the input, from the properties, from what was resolved and from
what each attribute reads (``normalize.is_reserved``); ``TestPlantedFactsThroughAScan``
in ``test_agentcore_rules.py`` shows it through ``scan`` for the properties.

An attribute name that holds a dot and has nothing to do with a fact changes no fact, in
every form that can write one; where a key could hide a value a fact reads (python-hcl2
shows the expression key ``(var.k)`` of an object as a name), the fact is unknown and a
gap says so.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.agentcore import normalize
from threatcode.agentcore.tc_facts import Dialect
from threatcode.cli import cli
from threatcode.ir.graph import InfraGraph
from threatcode.parsers.base import ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

_ROLE_ARN = "arn:aws:iam::123456789012:role/gateway"
_GATEWAY = "aws_bedrockagentcore_gateway"
_GATEWAY_RULES = {
    "AGENTCORE_GATEWAY_NO_AUTH",
    "AGENTCORE_GATEWAY_NO_CMK",
    "AGENTCORE_GATEWAY_NO_POLICY_ENGINE",
}


def _scan(path: Path) -> tuple[set[tuple[str, str]], list[str]]:
    """The AgentCore rule findings and the coverage gap codes of ``scan`` on one input."""
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json"])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    report = json.loads(result.stdout[result.stdout.index("{") :])
    findings = {
        (threat["rule_id"], threat["resource_address"])
        for threat in report["threats"]
        if threat["source"] == "rule" and str(threat["rule_id"]).startswith("AGENTCORE_")
    }
    # The parsers' gaps only: what the access analysis did not evaluate is projected into
    # coverage under agentcore.<reason> (port step 10) and is not about the key read here
    gaps = report["coverage"]["gaps"]
    return findings, [gap["code"] for gap in gaps if not gap["code"].startswith("agentcore.")]


def _write(tmp_path: Path, label: str, name: str, text: str) -> Path:
    directory = tmp_path / label
    directory.mkdir()
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# The predicate and each place that applies it
# ---------------------------------------------------------------------------


class TestTheReservedNames:
    @pytest.mark.parametrize("key", ["_tc", "_tc.inbound_auth", "_tc.", "_tc.a.b"])
    def test_the_key_and_every_name_under_it_are_reserved(self, key: str) -> None:
        assert normalize.is_reserved(key)

    @pytest.mark.parametrize("key", ["_TC", "_tc_", " _tc", "tc", "_tcx", "a._tc", "x_tc.a", 5])
    def test_nothing_else_is(self, key: object) -> None:
        assert not normalize.is_reserved(key)

    def test_without_facts_drops_every_reserved_name_and_keeps_the_rest(self) -> None:
        given = {"_tc": {"kind": "gateway"}, "_tc.inbound_auth": "none", "a.b": 1, "Name": "x"}
        assert normalize.without_facts(given) == {"a.b": 1, "Name": "x"}
        clean = {"a.b": 1}
        assert normalize.without_facts(clean) is clean

    def test_paths_without_facts_drops_every_path_under_a_reserved_name(self) -> None:
        by_path: dict[tuple[str | int, ...], str] = {
            ("_tc",): "a",
            ("_tc.inbound_auth",): "b",
            ("_tc.x", "y"): "c",
            ("a.b",): "d",
            ("Name",): "e",
            (): "f",
        }
        assert normalize.paths_without_facts(by_path) == {("a.b",): "d", ("Name",): "e", (): "f"}


_TEMPLATE_READS = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: {Version: "2012-10-17", Statement: []}
  Tools:
    Type: AWS::BedrockAgentCore::Gateway
    Properties:
      Name: tools
      ProtocolType: MCP
      RoleArn: !GetAtt Role.Arn
      AuthorizerType: AWS_IAM
      _tc.inbound_auth: !GetAtt Role.Arn
      _tc: !GetAtt Role.Arn
"""


def test_a_template_keeps_no_reserved_name_in_what_it_resolved_or_reads() -> None:
    """``resolved_without_facts`` and ``paths_without_facts`` on a parsed template."""
    output = CloudFormationParser(resolve=True).parse_text(_TEMPLATE_READS, "template.yaml")
    (gateway,) = [r for r in output.resources if r.address == "Tools"]
    assert gateway.resolution is not None
    resolved_keys = [key for key, _ in gateway.resolution.resolved.entries]
    assert "RoleArn" in resolved_keys
    assert not any(normalize.is_reserved(key) for key in resolved_keys), resolved_keys
    assert ("RoleArn",) in gateway.resolution.reads
    assert not any(normalize.is_reserved(path[0]) for path in gateway.resolution.reads if path)
    assert not any(normalize.is_reserved(key) for key in gateway.properties if key != "_tc")
    assert gateway.properties["_tc"]["inbound_auth"] == "aws_iam"


def _plan_reading_a_role(argument: str | None) -> dict[str, Any]:
    """A plan of a gateway and a role; the gateway's configuration assigns ``argument``
    an expression that reads the role."""
    role = {
        "address": "aws_iam_role.r",
        "mode": "managed",
        "type": "aws_iam_role",
        "name": "r",
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    gateway = {
        "address": f"{_GATEWAY}.tools",
        "mode": "managed",
        "type": _GATEWAY,
        "name": "tools",
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    role_values = {"name": "r", "assume_role_policy": "{}"}
    gateway_values = {
        "name": "tools",
        "protocol_type": "MCP",
        "role_arn": _ROLE_ARN,
        "authorizer_type": "NONE",
    }
    expressions: dict[str, Any] = {"name": {"constant_value": "tools"}}
    if argument is not None:
        expressions[argument] = {"references": ["aws_iam_role.r.arn", "aws_iam_role.r"]}

    def change(values: dict[str, Any]) -> dict[str, Any]:
        return {
            "actions": ["create"],
            "before": None,
            "after": values,
            "after_unknown": {},
            "before_sensitive": False,
            "after_sensitive": {},
        }

    return {
        "format_version": "1.2",
        "terraform_version": "1.9.8",
        "planned_values": {
            "root_module": {
                "resources": [
                    {**gateway, "schema_version": 0, "values": gateway_values},
                    {**role, "schema_version": 0, "values": role_values},
                ]
            }
        },
        "resource_changes": [
            {**gateway, "change": change(gateway_values)},
            {**role, "change": change(role_values)},
        ],
        "configuration": {
            "root_module": {
                "resources": [
                    {**gateway, "provider_config_key": "aws", "expressions": expressions},
                    {
                        **role,
                        "provider_config_key": "aws",
                        "expressions": {"name": {"constant_value": "r"}},
                    },
                ]
            }
        },
    }


@pytest.mark.parametrize(
    ("argument", "depends"),
    [("other_argument", True), ("_tc", False), ("_tc.inbound_auth", False)],
    ids=["argument", "reserved-key", "reserved-name"],
)
def test_a_plan_argument_under_a_reserved_name_adds_no_dependency(
    argument: str, depends: bool
) -> None:
    """``_resource_without_planted_arguments``: what such an expression reads is no
    dependency of the resource (the first case shows that the plan does make one)."""
    output = TerraformPlanParser(resolve=True).parse(_plan_reading_a_role(argument))
    (gateway,) = [r for r in output.resources if r.resource_type == _GATEWAY]
    assert gateway.resolution is not None
    assert ("aws_iam_role.r" in gateway.resolution.dependencies) is depends


# ---------------------------------------------------------------------------
# A dotted attribute name, in every form that can write one
# ---------------------------------------------------------------------------


def _gateway_values(extra: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "tools",
        "protocol_type": "MCP",
        "role_arn": _ROLE_ARN,
        "authorizer_type": "NONE",
        **extra,
    }


def _tf_json(extra: dict[str, Any]) -> str:
    return json.dumps({"resource": {_GATEWAY: {"tools": _gateway_values(extra)}}})


def _plan(extra: dict[str, Any]) -> str:
    address = f"{_GATEWAY}.tools"
    resource = {
        "address": address,
        "mode": "managed",
        "type": _GATEWAY,
        "name": "tools",
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    values = _gateway_values(extra)
    return json.dumps(
        {
            "format_version": "1.2",
            "terraform_version": "1.9.8",
            "planned_values": {
                "root_module": {"resources": [{**resource, "schema_version": 0, "values": values}]}
            },
            "resource_changes": [
                {
                    **resource,
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": values,
                        "after_unknown": {},
                        "before_sensitive": False,
                        "after_sensitive": {},
                    },
                }
            ],
            "configuration": {
                "root_module": {
                    "resources": [
                        {
                            **resource,
                            "provider_config_key": "aws",
                            "expressions": {
                                "name": {"constant_value": "tools"},
                                "authorizer_type": {"constant_value": "NONE"},
                            },
                        }
                    ]
                }
            },
        }
    )


def _template(extra: str) -> str:
    return f"""AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Tools:
    Type: AWS::BedrockAgentCore::Gateway
    Properties:
      Name: tools
      ProtocolType: MCP
      RoleArn: {_ROLE_ARN}
      AuthorizerType: NONE
      {extra}
"""


class TestADottedNameChangesNoFact:
    """The open gateway's findings stay, and no gap is added, whatever dotted name sits
    beside the attributes its facts read."""

    @pytest.mark.parametrize(
        ("name", "dotted", "clean"),
        [
            ("template.yaml", _template('"A.B": x'), _template("")),
            ("template.yaml", _template('Tags: {"a.b": x}'), _template("")),
            ("plan.json", _plan({"a.b": "x"}), _plan({})),
            ("plan.json", _plan({"tags": {"a.b": "x"}}), _plan({})),
            ("main.tf.json", _tf_json({"a.b": "x"}), _tf_json({})),
            ("main.tf.json", _tf_json({"_tc.inbound_auth": "aws_iam"}), _tf_json({})),
            # A name that spells the path of an attribute a fact reads is not that path
            (
                "template.yaml",
                _template('"PolicyEngineConfiguration.Mode": ENFORCE'),
                _template(""),
            ),
            ("plan.json", _plan({"policy_engine_configuration.mode": "ENFORCE"}), _plan({})),
            (
                "main.tf.json",
                _tf_json({"policy_engine_configuration.mode": "ENFORCE"}),
                _tf_json({}),
            ),
        ],
        ids=[
            "template-property",
            "template-nested",
            "plan-attribute",
            "plan-nested",
            "tf-json-attribute",
            "tf-json-reserved-name",
            "template-fact-path",
            "plan-fact-path",
            "tf-json-fact-path",
        ],
    )
    def test_an_unrelated_dotted_name(
        self, tmp_path: Path, name: str, dotted: str, clean: str
    ) -> None:
        with_dot = _scan(_write(tmp_path, "dotted", name, dotted))
        without = _scan(_write(tmp_path, "clean", name, clean))
        assert {rule for rule, _ in without[0]} == _GATEWAY_RULES
        assert with_dot == without

    def test_a_tf_json_object_key_is_unknown_only_when_it_is_a_template(
        self, tmp_path: Path
    ) -> None:
        """In Terraform's JSON syntax an object key is a template: ``"a.b"`` is that text,
        and only an interpolation makes it an expression, which is unknown with a gap."""
        literal = _scan(
            _write(tmp_path, "dotted", "main.tf.json", _tf_json({"tags": {"a.b": "x"}}))
        )
        clean = _scan(_write(tmp_path, "clean", "main.tf.json", _tf_json({})))
        assert literal == clean
        assert clean[1] == []
        findings, gaps = _scan(
            _write(tmp_path, "template", "main.tf.json", _tf_json({"tags": {"${var.k}": "x"}}))
        )
        assert findings == clean[0]
        assert gaps == ["hcl.key_not_a_name"]


_RUNTIME = """resource "aws_bedrockagentcore_agent_runtime" "orders" {
  agent_runtime_name = "orders_agent"
  role_arn           = "arn:aws:iam::123456789012:role/agent"

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/orders:1"
    }
  }

  network_configuration {
    network_mode = "VPC"
    network_mode_config {
      security_groups = ["sg-0123456789abcdef0"]
      subnets         = ["subnet-0123456789abcdef0"]
    }
  }

  environment_variables = {
    PAYMENTS_API_KEY = "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d"
    SECOND_ENTRY
  }
}
"""


def test_a_key_that_may_be_an_expression_makes_the_fact_unknown_with_a_gap(
    tmp_path: Path,
) -> None:
    """python-hcl2 shows the key ``(var.name)`` of an object as a name (4.x as
    ``var.name``, 8.x as ``${(var.name)}``), so the environment it sits in is unknown: the
    secret rule cannot fire, and the report says why instead of being silent."""
    plain = _scan(
        _write(tmp_path, "plain", "main.tf", _RUNTIME.replace("SECOND_ENTRY", 'LOG = "info"'))
    )
    assert ("AGENTCORE_RUNTIME_SECRET_IN_ENV", "aws_bedrockagentcore_agent_runtime.orders") in (
        plain[0]
    )
    assert plain[1] == []
    variable = 'variable "name" {}\n' + _RUNTIME.replace("SECOND_ENTRY", '(var.name) = "info"')
    findings, gaps = _scan(_write(tmp_path, "expression", "main.tf", variable))
    assert not any(rule == "AGENTCORE_RUNTIME_SECRET_IN_ENV" for rule, _ in findings)
    assert gaps == ["hcl.key_not_a_name"]


_IMAGE = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/orders:1"


def _runtime_tf_json(environment: dict[str, str]) -> str:
    body = {
        "agent_runtime_name": "orders_agent",
        "role_arn": "arn:aws:iam::123456789012:role/agent",
        "agent_runtime_artifact": [
            {
                "container_configuration": [
                    {
                        "container_uri": _IMAGE,
                    }
                ]
            }
        ],
        "network_configuration": [
            {
                "network_mode": "VPC",
                "network_mode_config": [
                    {
                        "security_groups": ["sg-0123456789abcdef0"],
                        "subnets": ["subnet-0123456789abcdef0"],
                    }
                ],
            }
        ],
        "environment_variables": {
            "PAYMENTS_API_KEY": "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d",
            **environment,
        },
    }
    return json.dumps({"resource": {"aws_bedrockagentcore_agent_runtime": {"orders": body}}})


_SECRET = ("AGENTCORE_RUNTIME_SECRET_IN_ENV", "aws_bedrockagentcore_agent_runtime.orders")


def test_a_tf_json_dotted_key_beside_a_secret_leaves_the_secret_fact(tmp_path: Path) -> None:
    """The map a fact reads holds a literal dotted key: the fact is decided as without it."""
    plain = _scan(_write(tmp_path, "plain", "main.tf.json", _runtime_tf_json({"LOG": "info"})))
    dotted = _scan(_write(tmp_path, "dotted", "main.tf.json", _runtime_tf_json({"A.B": "info"})))
    assert _SECRET in plain[0]
    assert plain == dotted
    assert dotted[1] == []
    findings, gaps = _scan(
        _write(tmp_path, "template", "main.tf.json", _runtime_tf_json({"${var.k}": "info"}))
    )
    assert _SECRET not in findings
    assert gaps == ["hcl.key_not_a_name"]


@pytest.mark.parametrize(
    "key", ["${var.k}", "%{ if var.on }K%{ endif }"], ids=["interpolation", "directive"]
)
def test_a_tf_json_key_that_is_a_template_makes_the_secret_fact_unknown(
    tmp_path: Path, key: str
) -> None:
    """In Terraform's JSON syntax a key is a template: an interpolation ``${`` or a
    directive ``%{`` in it may make it any text, so the map it sits in is unknown."""
    findings, gaps = _scan(
        _write(tmp_path, "template", "main.tf.json", _runtime_tf_json({key: "info"}))
    )
    assert _SECRET not in findings
    assert gaps == ["hcl.key_not_a_name"]


def test_a_raw_terraform_parser_told_not_to_resolve_drops_the_reserved_key() -> None:
    """``resolve=False`` resolves no unit, also one that holds an agent, as on the
    CloudFormation and plan parsers; the reserved key is dropped all the same."""
    document = json.loads(_tf_json({"_tc": {"inbound_auth": "aws_iam"}}))
    (resource,) = TerraformHCLParser(resolve=False).parse(document, "main.tf.json").resources
    assert resource.resolution is None
    assert "_tc" not in resource.properties
    (resolved,) = TerraformHCLParser().parse(document, "main.tf.json").resources
    assert resolved.resolution is not None


def test_a_resource_without_a_resolution_loses_the_reserved_key_in_normalize_unit() -> None:
    """``normalize`` drops the key of every resource it reads; one without a resolution
    is not read, and ``normalize_unit`` drops the key of it itself."""
    resource = ParsedResource(
        resource_type=_GATEWAY,
        address=f"{_GATEWAY}.tools",
        name="tools",
        provider="aws",
        properties={"name": "tools", "_tc": {"inbound_auth": "aws_iam"}, "_tc.kind": "x"},
    )
    assert resource.resolution is None
    assert normalize.normalize_unit(Dialect.TERRAFORM, [resource]) == []
    assert resource.properties == {"name": "tools"}


_TEMPLATE_REFERENCE = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: {Version: "2012-10-17", Statement: []}
  Tools:
    Type: AWS::BedrockAgentCore::Gateway
    Properties:
      Name: tools
      ProtocolType: MCP
      RoleArn: arn:aws:iam::123456789012:role/gateway
      AuthorizerType: NONE
      PLANT
"""


def test_a_reserved_name_holding_a_reference_states_no_fact_and_keeps_1_0_0s_edge(
    tmp_path: Path,
) -> None:
    """Reserved names are dropped from the properties and the resolution, so the input
    states no fact; 1.0.0's reference extraction is unchanged, because an edge is not a
    fact. The references and the edge below are what 1.0.0 (add7139) makes of this
    template."""
    planted = _TEMPLATE_REFERENCE.replace("PLANT", "_tc.inbound_auth: !GetAtt Role.Arn")
    clean = _TEMPLATE_REFERENCE.replace("PLANT", "")
    planted_scan = _scan(_write(tmp_path, "planted", "template.yaml", planted))
    assert planted_scan == _scan(_write(tmp_path, "clean", "template.yaml", clean))
    assert ("AGENTCORE_GATEWAY_NO_AUTH", "Tools") in planted_scan[0]
    output = CloudFormationParser(resolve=True).parse_text(planted, "template.yaml")
    (gateway,) = [r for r in output.resources if r.address == "Tools"]
    assert gateway.references == {"_tc.inbound_auth": ["Role"]}
    assert gateway.properties["_tc"]["inbound_auth"] == "none"
    assert "_tc.inbound_auth" not in gateway.properties
    edges = InfraGraph.from_parsed(output).edges
    assert sorted((e.source, e.target, e.edge_type.value) for e in edges) == [
        ("Tools", "Role", "dependency")
    ]

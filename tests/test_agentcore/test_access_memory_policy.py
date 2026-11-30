"""A resource policy attached to a memory: the memory takes SigV4 callers only.

A memory has no authorizer property, so whoever its resource policy lets in calls it with
AWS credentials: the policy's ``attached_to_inbound_auth`` is ``aws_iam``
(``normalize._attached_to_inbound_auth``, amendment A11 of plans/port-1.0.0.md). An
open policy on a memory is therefore reported, as one on a runtime that takes IAM
callers is.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from tests.test_agentcore.test_normalize_support import stored_facts
from threatcode.cli import cli
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

POLICY = "MemoryPolicy"
RULE = "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL"
OPEN = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AnyoneReads",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "bedrock-agentcore:RetrieveMemoryRecords",
            "Resource": "*",
        }
    ],
}


def _template(attached: dict[str, Any], *extra: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    resources: dict[str, Any] = {
        "Memory": {
            "Type": "AWS::BedrockAgentCore::Memory",
            "Properties": {"Name": "notes", "EventExpiryDuration": 30},
        },
        POLICY: {
            "Type": "AWS::BedrockAgentCore::ResourcePolicy",
            "Properties": {"ResourceArn": attached, "Policy": json.dumps(OPEN)},
        },
    }
    resources.update(dict(extra))
    return {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}


def _write(directory: Path, template: dict[str, Any]) -> Path:
    path = directory / "template.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    return path


def _facts(path: Path) -> dict[str, Any]:
    node = InfraGraph.from_parsed(detect_and_parse(path)).get_node(POLICY)
    assert node is not None
    found = stored_facts(node.properties)
    assert found is not None
    return found


def _fired(path: Path) -> set[str]:
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json"])
    report = json.loads(result.stdout)
    return {t["rule_id"] for t in report["threats"] if t["resource_address"] == POLICY}


def test_a_policy_on_a_memory_is_on_a_resource_that_takes_iam_callers(tmp_path: Path) -> None:
    path = _write(tmp_path, _template({"Fn::GetAtt": ["Memory", "MemoryArn"]}))

    found = _facts(path)

    assert found["attached_to"] == "Memory"
    assert found["attached_to_inbound_auth"] == "aws_iam"
    assert found["allows_any_principal"] is True
    assert RULE in _fired(path)


def test_a_policy_on_a_runtime_with_a_jwt_authorizer_is_not(tmp_path: Path) -> None:
    """The control: the same open policy on a runtime that takes JWT callers only."""
    runtime = {
        "Type": "AWS::BedrockAgentCore::Runtime",
        "Properties": {
            "AgentRuntimeName": "agent",
            "AuthorizerConfiguration": {
                "CustomJWTAuthorizer": {
                    "DiscoveryUrl": "https://example.com/.well-known/openid-configuration"
                }
            },
        },
    }
    path = _write(
        tmp_path, _template({"Fn::GetAtt": ["Agent", "AgentRuntimeArn"]}, ("Agent", runtime))
    )

    found = _facts(path)

    assert found["attached_to"] == "Agent"
    assert found["attached_to_inbound_auth"] == "custom_jwt"
    assert RULE not in _fired(path)

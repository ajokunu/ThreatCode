"""The partition of a deployment is known from evidence, never from the grant being judged.

A role can never reach a resource of another partition, so a statement whose pattern
writes out a partition grants something only if the input is deployed there. Review J
found the partition read from the grant's own ARN: a template whose only literal ARN
was ``arn:aws-cn:bedrock-agentcore:*`` gave 12 definite role findings. The partition
is now bound by what the input writes outside its policy documents
(``threatcode.iam.roles.deployment_partition``); where only a document names it, the
partition the pattern names is an assumption, and every finding that rests on it is
conditional and names it. The ladder below adds evidence one rung at a time.
"""

from __future__ import annotations

import copy
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from threatcode.agentcore.access import analysis_premises
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.roles import PARTITION_REFERENCE, deployment_partition
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ThreatSource
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser

GRANT = "arn:aws-cn:bedrock-agentcore:*"
IMAGE = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/x:latest"
TAKEN = "The partition the input is deployed to is taken to be aws-cn, which the policy writes out."

TEMPLATE: dict[str, Any] = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "Role": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "Policies": [
                    {
                        "PolicyName": "p",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "bedrock-agentcore:*",
                                    "Resource": GRANT,
                                }
                            ],
                        },
                    }
                ],
            },
        },
        "Agent": {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": "agent_a",
                "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
                "AgentRuntimeArtifact": {"ContainerConfiguration": {"ContainerUri": IMAGE}},
                "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
            },
        },
        "Mem": {
            "Type": "AWS::BedrockAgentCore::Memory",
            "Properties": {"Name": "mem_a", "EventExpiryDuration": 30},
        },
    },
}


def _with_topic(partition: str | None) -> dict[str, Any]:
    """The template, with a topic whose key is a literal ARN of ``partition``."""
    data = copy.deepcopy(TEMPLATE)
    if partition is not None:
        data["Resources"]["Topic"] = {
            "Type": "AWS::SNS::Topic",
            "Properties": {"KmsMasterKeyId": f"arn:{partition}:kms:r:123456789012:key/k"},
        }
    return data


def _graph(data: dict[str, Any]) -> InfraGraph:
    return InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))


def _report(data: dict[str, Any]) -> ThreatReport:
    return HybridEngine().analyze(_graph(data), input_file="template.json")


def _access_findings(report: ThreatReport) -> list[Any]:
    return [threat for threat in report.threats if threat.source is ThreatSource.AGENT_PATH]


class TestTheLadder:
    def test_a_partition_only_the_grant_names_is_an_assumption(self) -> None:
        graph = _graph(_with_topic(None))
        assert deployment_partition(only_scope(graph)) is None
        assert PARTITION_REFERENCE not in {
            binding.ref for binding in analysis_premises(only_scope(graph)).bindings
        }

        found = _access_findings(_report(_with_topic(None)))

        assert found
        assert {threat.metadata["certainty"] for threat in found} == {"conditional"}
        for threat in found:
            # On the finding, or on the evidence of each hop of a path
            assert TAKEN in json.dumps(threat.to_dict()), threat.rule_id

    def test_a_literal_arn_of_another_resource_in_that_partition_binds_it(self) -> None:
        found = _access_findings(_report(_with_topic("aws-cn")))

        by_certainty = Counter(threat.metadata["certainty"] for threat in found)
        assert by_certainty["definite"] > 0
        assert not any(TAKEN in json.dumps(threat.to_dict()) for threat in found)

    def test_a_literal_arn_of_another_partition_takes_the_grant_away(self) -> None:
        assert _access_findings(_report(_with_topic("aws"))) == []

    def test_the_reach_on_nodes_is_conditional_and_never_lost(self) -> None:
        report = _report(_with_topic(None))

        (radius,) = report.agent_blast_radius
        assert radius.reach
        assert {entry.certainty.value for entry in radius.reach} == {"conditional"}


@pytest.mark.parametrize(
    ("grant", "expected"),
    [
        pytest.param("arn:aws:bedrock-agentcore:*", "aws", id="aws keeps the default"),
        pytest.param(GRANT, None, id="another partition is open"),
        pytest.param("*", "aws", id="no partition"),
    ],
)
def test_what_a_grant_alone_says_of_the_partition(grant: str, expected: str | None) -> None:
    data = copy.deepcopy(TEMPLATE)
    data["Resources"]["Role"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0][
        "Resource"
    ] = grant

    assert deployment_partition(only_scope(_graph(data))) == expected


# -- A raw Terraform file: a variable default names no partition ----------------------------

_HCL_TOPIC = (
    'variable "topic_key" {\n  default = "arn:aws-cn:kms:r:123456789012:key/k"\n}\n'
    'resource "aws_sns_topic" "t" {\n  name = "t"\n  kms_master_key_id = KEY\n}\n'
    'resource "aws_bedrockagentcore_memory" "m" {\n  name = "m"\n'
    "  event_expiry_duration = 7\n}\n"
)


@pytest.mark.parametrize(
    ("key", "expected"),
    [("var.topic_key", "aws"), ('"arn:aws-cn:kms:r:123456789012:key/k"', "aws-cn")],
    ids=["variable-default", "literal"],
)
def test_a_raw_terraform_file_names_a_partition_only_by_a_literal(
    tmp_path: Path, key: str, expected: str
) -> None:
    """1.0.0 evaluates a variable to its default; the analysis reads what the file states."""
    (tmp_path / "main.tf").write_text(_HCL_TOPIC.replace("KEY", key), encoding="utf-8")

    scope = only_scope(InfraGraph.from_parsed(detect_and_parse(tmp_path)))

    assert deployment_partition(scope) == expected

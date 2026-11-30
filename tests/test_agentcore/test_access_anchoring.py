"""What follows the ARN of a node in a pattern says whether the pattern is about the node.

A pattern that is the ARN of a node followed by a character and more names what lies
under the node only where that character starts the ARN of something under a resource
of the node's kind. That is read from the vendored ARN formats
(``access_adapters.continued_by``), the same derivation ``Questions.confined_to`` reads:
``/`` after a bucket or a runtime, ``:`` after a function, nothing after a role or a
secret. The anchoring used ``/`` and ``:`` for every kind, so ``${TeamRole.Arn}/*``
read as what lies under one role, while the same grant written out as text,
``role/team/*``, is every role on the path ``/team/``, which it is: the two writings of
one grant gave different findings. Now they give the same.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from threatcode.agentcore.access_iam import (
    PatternKind,
    PatternShape,
    StatedArns,
    shape_of,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import PolicyValue
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import ThreatSource
from threatcode.parsers.cloudformation import CloudFormationParser

IMAGE = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/a:latest"
SERVICE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _template(action: str, resource: object) -> dict[str, Any]:
    """An agent whose role is granted ``action`` on ``resource``, beside two roles and a secret.

    ``TeamRole`` is the role ``team``; ``MemberRole`` is the role ``member`` on the path
    ``/team/``, so its ARN is that of ``TeamRole`` followed by ``/member``, and it trusts
    the agent's role.
    """
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "AgentRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": SERVICE_TRUST,
                    "Policies": [
                        {
                            "PolicyName": "p",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": action, "Resource": resource}
                                ],
                            },
                        }
                    ],
                },
            },
            "TeamRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {"RoleName": "team", "AssumeRolePolicyDocument": SERVICE_TRUST},
            },
            "MemberRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": "member",
                    "Path": "/team/",
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": {"Fn::GetAtt": ["AgentRole", "Arn"]}},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                },
            },
            "Sec": {"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": "prod/db"}},
            "Agent": {
                "Type": "AWS::BedrockAgentCore::Runtime",
                "Properties": {
                    "AgentRuntimeName": "agent_a",
                    "RoleArn": {"Fn::GetAtt": ["AgentRole", "Arn"]},
                    "AgentRuntimeArtifact": {"ContainerConfiguration": {"ContainerUri": IMAGE}},
                    "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
                },
            },
        },
    }


def _report(data: dict[str, Any]) -> ThreatReport:
    graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(copy.deepcopy(data)))
    return HybridEngine().analyze(graph, input_file="template.json")


def _findings(report: ThreatReport) -> set[tuple[str, str]]:
    return {
        (threat.rule_id, str(threat.metadata.get("certainty")))
        for threat in report.threats
        if threat.source is ThreatSource.AGENT_PATH
    }


def _joined(*parts: object) -> dict[str, Any]:
    return {"Fn::Join": ["", list(parts)]}


TEAM_ARN = {"Fn::GetAtt": ["TeamRole", "Arn"]}
ON_THE_TEAM_PATH = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/team/*"}


class TestTheArnOfARoleAndMore:
    def test_written_by_reference_and_as_text_it_is_the_same_grant(self) -> None:
        by_reference = _findings(_report(_template("sts:AssumeRole", _joined(TEAM_ARN, "/*"))))
        as_text = _findings(_report(_template("sts:AssumeRole", ON_THE_TEAM_PATH)))

        assert by_reference == as_text
        # Every role on the path, of which the input holds one and may not hold all
        assert ("AGENTCORE_UNSCOPED_STS_ASSUME", "conditional") in by_reference

    def test_it_still_reaches_the_role_on_that_path(self) -> None:
        report = _report(_template("sts:AssumeRole", _joined(TEAM_ARN, "/*")))

        (radius,) = report.agent_blast_radius
        assert {(entry.capability, entry.target) for entry in radius.reach} >= {
            ("sts.assume", "MemberRole")
        }

    def test_it_is_not_the_role_itself(self) -> None:
        report = _report(_template("sts:AssumeRole", _joined(TEAM_ARN, "/*")))

        (radius,) = report.agent_blast_radius
        assert "TeamRole" not in {entry.target for entry in radius.reach}


class TestTheArnOfASecretAndMore:
    def test_it_names_other_secrets_whose_name_goes_on(self) -> None:
        """A secret name may hold a slash: ``prod/db-AbCdEf/x`` is a secret of its own."""
        found = _findings(
            _report(_template("secretsmanager:GetSecretValue", _joined({"Ref": "Sec"}, "/*")))
        )

        assert ("AGENTCORE_UNSCOPED_SECRETS_READ", "conditional") in found

    def test_the_secret_itself_is_one_resource(self) -> None:
        found = _findings(_report(_template("secretsmanager:GetSecretValue", {"Ref": "Sec"})))

        assert not any(rule.startswith("AGENTCORE_UNSCOPED_") for rule, _ in found)


# The ARN of a node as the input states it, and what continues it by the ARN formats
ROLE = "arn:aws:iam::123456789012:role/team"
BUCKET = "arn:aws:s3:::logs"
STATED = StatedArns(
    {ROLE: "Role", BUCKET: "Bucket"}, {"Role": frozenset(), "Bucket": frozenset("/")}
)


@pytest.mark.parametrize(
    ("written", "shape"),
    [
        (ROLE, PatternShape(PatternKind.ANCHORED, "Role", exact=True)),
        # Text that goes on past the ARN of a role is the ARN of other roles, no holder
        (f"{ROLE}/*", PatternShape(PatternKind.GLOB)),
        (f"{ROLE}*", PatternShape(PatternKind.GLOB, "Role")),
        (f"{BUCKET}/*", PatternShape(PatternKind.ANCHORED, "Bucket", exact=False)),
        (f"{BUCKET}:*", PatternShape(PatternKind.GLOB)),
    ],
)
def test_the_shape_of_stated_text_follows_what_continues_the_kind(
    written: str, shape: PatternShape
) -> None:
    assert shape_of(PolicyValue.known(written), STATED) == shape


def test_a_node_the_table_does_not_know_keeps_both_separators() -> None:
    """``StatedArns.continued``: what the analysis was not told about is read as before."""
    stated = StatedArns({ROLE: "Role"})

    assert shape_of(PolicyValue.known(f"{ROLE}/*"), stated) == PatternShape(
        PatternKind.ANCHORED, "Role", exact=False
    )

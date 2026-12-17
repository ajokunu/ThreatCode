"""A single-resource rule is silent on a fact the scan cannot determine, as the docs say.

Review V2, A-1: ``docs/agentcore.md`` says, in "The single-resource rules", that such a
rule is silent, that nothing in the report names it or the fact, and that the unknown
fact does not change the exit code, and it shows a resource policy attached through
``Fn::If`` as the example; "Known limits" names the cases met most. The example block
of the page is the resource scanned here, beside a runtime without an authorizer, so a
change of the page or of the scanner that makes a sentence untrue fails here. When a
rule learns to say "undecided" (issue #5), these tests are the ones to change, with the
page.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse
from threatcode.parsers._yaml import load_yaml_documents
from threatcode.values import is_unknown

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "agentcore.md"
RULE = "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL"
GET_ATT = "!GetAtt Runtime.AgentRuntimeArn"

TEMPLATE = """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  OnValue:
    Type: String
    Default: "yes"
  Target:
    Type: String
Mappings:
  Arns:
    runtime:
      other: "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/other-AbCdEf1234"
Conditions:
  On: !Equals [!Ref OnValue, "yes"]
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: {Service: bedrock-agentcore.amazonaws.com}
            Action: sts:AssumeRole
            Condition:
              StringEquals: {"aws:SourceAccount": "123456789012"}
              ArnLike: {"aws:SourceArn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:*"}
  Runtime:
    Type: AWS::BedrockAgentCore::Runtime
    Properties:
      AgentRuntimeName: rt
      RoleArn: !GetAtt Role.Arn
      AgentRuntimeArtifact:
        ContainerConfiguration:
          ContainerUri: "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:1"
      NetworkConfiguration: NETWORK
"""
OPEN_UNREADABLE = """  Open:
    Type: AWS::BedrockAgentCore::ResourcePolicy
    Properties: [not, a, mapping]
"""
NETWORK = "{NetworkMode: VPC, NetworkModeConfig: {SecurityGroups: [sg-1], Subnets: [subnet-1]}}"
HEAD = TEMPLATE.replace("NETWORK", NETWORK)


def documented_resources() -> dict[str, Any]:
    """The resources of the example in "The single-resource rules" of the page.

    The example is the YAML block of that section whose first key is the resource policy
    ``Open``; it is read with the loader the CloudFormation parser uses, so the way the
    page writes it (block style, flow style, long or short intrinsics) does not matter.
    """
    page = PAGE.read_text(encoding="utf-8")
    section = page.split("\n## The single-resource rules\n", 1)[1].split("\n## ", 1)[0]
    examples = [
        document
        for block in re.findall(r"```yaml\n(.*?)```", section, flags=re.DOTALL)
        for document in load_yaml_documents(block)
        if isinstance(document, dict) and next(iter(document), None) == "Open"
    ]
    (example,) = examples
    return dict(example)


def template(arn: str | None = None) -> str:
    """``HEAD`` with the page's example, its ``ResourceArn`` replaced by ``arn`` if given,
    as the JSON of what the parser reads from the YAML."""
    (document,) = load_yaml_documents(HEAD)
    resources = documented_resources()
    if arn is not None:
        (value,) = load_yaml_documents(f"value: {arn}\n")
        resources["Open"]["Properties"]["ResourceArn"] = value["value"]
    document["Resources"].update(resources)
    return json.dumps(document)


def scan(
    tmp_path: Path, template: str, name: str = "template.yaml", *options: str
) -> tuple[int, dict[str, Any]]:
    path = tmp_path / name
    path.write_text(template, encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json", *options])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    report: dict[str, Any] = json.loads(result.stdout[result.stdout.index("{") :])
    return result.exit_code, report


def said(report: dict[str, Any]) -> tuple[set[tuple[str, str]], list[Any]]:
    threats = {(t["rule_id"], t["resource_address"]) for t in report["threats"]}
    return threats, list(report.get("not_evaluable", []))


def test_the_page_attaches_the_policy_through_fn_if_with_the_runtime_as_one_branch() -> None:
    arn = documented_resources()["Open"]["Properties"]["ResourceArn"]
    (condition, first, second) = arn["Fn::If"]
    assert first == {"Fn::GetAtt": ["Runtime", "AgentRuntimeArn"]}
    assert isinstance(second, str) and ":runtime/" in second


def test_the_documented_policy_is_silent_and_leaves_the_exit_code_alone(tmp_path: Path) -> None:
    without_code, without = scan(tmp_path, HEAD, "without.yaml")
    code, report = scan(tmp_path, template(), "documented.json")

    assert code == without_code == 0
    assert said(report) == said(without) == (set(), [])
    assert "Open" not in json.dumps(report)


def test_the_same_policy_attached_by_get_att_is_reported(tmp_path: Path) -> None:
    code, report = scan(tmp_path, template(GET_ATT), "template.json")
    assert code == 1
    assert (RULE, "Open") in said(report)[0]


def test_the_facts_are_as_the_page_says(tmp_path: Path) -> None:
    path = tmp_path / "documented.json"
    path.write_text(template(), encoding="utf-8")
    graph = InfraGraph.from_parsed(detect_and_parse(path))
    facts = graph.nodes["Open"].properties["_tc"]
    assert facts["allows_any_principal"] is True
    for name in ("attached_to", "attached_to_inbound_auth"):
        assert is_unknown(facts[name]), name
        assert facts[name].reference == f"_tc.{name}"
    rule = next(
        entry
        for entry in yaml.safe_load(
            (ROOT / "src/threatcode/engine/rules/builtin/aws/bedrock_agentcore.yml").read_text(
                encoding="utf-8"
            )
        )["rules"]
        if entry["id"] == RULE
    )
    assert "_tc.attached_to_inbound_auth" in rule["condition"]


# The cases "Known limits" names: a parameter, an import, and Fn::If whose branches do not
# give one definite value, for a reference fact and for an enum fact
@pytest.mark.parametrize(
    "arn",
    [
        "!Ref Target",
        "!ImportValue other-stack-runtime-arn",
        "!If [On, !GetAtt Runtime.AgentRuntimeArn, !FindInMap [Arns, runtime, other]]",
        "!If [On, !GetAtt Runtime.AgentRuntimeArn, !Ref Target]",
    ],
    ids=["parameter", "import", "if-not-read", "if-parameter"],
)
def test_a_reference_the_scan_cannot_determine_is_silent(tmp_path: Path, arn: str) -> None:
    code, report = scan(tmp_path, template(arn), "template.json")
    assert code == 0
    assert said(report) == (set(), [])


@pytest.mark.parametrize(
    ("mode", "fires"),
    [
        ("PUBLIC", True),
        ("!Ref Target", False),
        ("!If [On, PUBLIC, VPC]", False),
    ],
    ids=["literal", "parameter", "if"],
)
def test_an_enum_fact_the_scan_cannot_determine_is_silent(
    tmp_path: Path, mode: str, fires: bool
) -> None:
    template = TEMPLATE.replace("NETWORK", f"{{NetworkMode: {mode}}}")
    # The rule's severity is info, under the default threshold of --fail-on (high)
    code, report = scan(tmp_path, template, "template.yaml", "--fail-on", "info")
    threats, gaps = said(report)
    assert gaps == []
    assert (("AGENTCORE_RUNTIME_PUBLIC_NETWORK", "Runtime") in threats) is fires
    assert code == (1 if fires else 0)


def test_a_fact_unknown_because_input_was_not_analyzed_lists_the_resource(
    tmp_path: Path,
) -> None:
    """The exception the page names: properties that cannot be read are listed for that."""
    code, report = scan(tmp_path, HEAD + OPEN_UNREADABLE)
    threats, gaps = said(report)
    assert RULE not in {rule for rule, _ in threats}
    assert [(gap["address"], gap["reason"]) for gap in gaps] == [("Open", "properties_unreadable")]
    # An input error: the scan is incomplete (pipeline.compute_exit_code)
    assert code == 2
    (error,) = report["coverage"]["errors"]
    assert error["code"] == "agentcore.properties_unreadable"

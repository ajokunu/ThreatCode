"""A hop through a resource whose existence is conditional says why (plan amendment A18).

Three inputs leave a resource's existence open, each for its own reason: a template creates
it under a ``Condition``, a raw Terraform block has a count that the input does not settle
(``count = var.on ? 1 : 0``, a variable default is no proof), and a snapshot's read of a
document attached to a resource did not return. Each agent path through such a resource
holds on the assumption that it exists, and the assumption says which of the three it is
(``existence.why_it_may_not_exist``), never the template's reason for another input.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_existence_unknown import _with
from threatcode.agentcore.collector.snapshot import Denied, dump_snapshot
from threatcode.cli import cli

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore"
TEMPLATE_REASON = "of the template holds"

_TERRAFORM = """variable "on" {
  default = false
}

resource "aws_iam_role" "agent" {
  name               = "agent"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "bedrock-agentcore.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "agent" {
  name   = "agent"
  role   = "agent"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = "*"
    }]
  })
}

resource "aws_bedrockagentcore_agent_runtime" "agent" {
  agent_runtime_name = "agent"
  role_arn           = "arn:aws:iam::123456789012:role/agent"
}

resource "aws_secretsmanager_secret" "ledger" {
  count = var.on ? 1 : 0
  name  = "ledger"
}
"""


def _scan(path: Path) -> dict[str, Any]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json", "--fail-on", "none"]
    )
    report: dict[str, Any] = json.loads(result.stdout)
    # Under --fail-on none the code says only whether the scan met an input error
    assert result.exit_code == (2 if report["coverage"]["errors"] else 0), result.output
    return report


def _hop_texts(report: dict[str, Any]) -> set[str]:
    """The text of every assumption of every hop of every agent path of the report."""
    return {
        assumption["text"]
        for threat in report["threats"]
        if threat.get("agent_path")
        for hop in threat["agent_path"]["hops"]
        for assumption in hop["assumptions"]
    }


def test_a_resource_a_condition_of_the_template_creates(tmp_path: Path) -> None:
    template = json.loads((FIXTURES / "browser_role" / "template.json").read_text("utf-8"))
    template["Conditions"] = {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    template["Resources"]["PortalLoginF62010B2"]["Condition"] = "IsProd"
    path = tmp_path / "template.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    assert (
        "PortalLoginF62010B2 is created only when the condition IsProd of the template holds."
        in _hop_texts(_scan(path))
    )


def test_a_terraform_block_under_a_count_the_input_does_not_settle(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(_TERRAFORM, encoding="utf-8")
    texts = _hop_texts(_scan(tmp_path))
    assert (
        "aws_secretsmanager_secret.ledger is created only when a count or for_each that the "
        "input does not settle creates it." in texts
    )
    assert not [text for text in texts if TEMPLATE_REASON in text]


def test_a_document_of_a_snapshot_whose_read_did_not_return(tmp_path: Path) -> None:
    """The ledger agent's runtime policy, its read denied: the ops agent's path through
    the ledger agent rests on the policy not being there to deny it."""
    snapshot = cases.build("deployed_stack")
    (index,) = (
        i
        for i, call in enumerate(snapshot.calls)
        if call.operation == "GetResourcePolicy"
        and str(call.parameters.get("resourceArn", "")).endswith("runtime/ledger_agent-Xq7Rz2Lm9P")
    )
    denied = _with(
        snapshot,
        index,
        snapshot.calls[index].model_copy(
            update={"result": Denied(outcome="denied", code="AccessDeniedException")}
        ),
    )
    path = tmp_path / "denied.snapshot.json"
    path.write_bytes(dump_snapshot(denied))
    texts = _hop_texts(_scan(path))
    assert (
        "aws_bedrockagentcore_resource_policy.ledger_agent is a resource whose read did not "
        "return, so whether it exists is not known; the resource policy would deny the "
        "request where it is." in texts
    )
    assert not [text for text in texts if TEMPLATE_REASON in text]


# -- An agent whose own existence is conditional (plan amendment A20) -----------------------
# Role assembly says it of the agent's link to its role, and the access analysis of the
# agent as the entry of its paths; both take the sentence from ``existence``. A snapshot
# leaves only an attached document's existence open (``ATTACHED_DOCUMENTS``), never an
# agent's, so the third reason has no agent to say it of.


def _every_text(report: dict[str, Any]) -> str:
    """Every assumption and description of every threat, as one text."""
    return "\n".join(
        [threat["description"] for threat in report["threats"]] + sorted(_hop_texts(report))
    )


def test_an_agent_a_condition_of_the_template_creates(tmp_path: Path) -> None:
    template = json.loads((FIXTURES / "browser_role" / "template.json").read_text("utf-8"))
    template["Conditions"] = {"IsProd": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
    template["Resources"]["AssistantAgentRuntime4242007E"]["Condition"] = "IsProd"
    path = tmp_path / "template.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    assert (
        "AssistantAgentRuntime4242007E is created only when the condition IsProd of the "
        "template holds." in _hop_texts(_scan(path))
    )


def test_an_agent_under_a_count_the_input_does_not_settle(tmp_path: Path) -> None:
    runtime = 'resource "aws_bedrockagentcore_agent_runtime" "agent" {\n'
    assert runtime in _TERRAFORM
    counted = _TERRAFORM.replace(runtime, runtime + "  count = var.on ? 1 : 0\n")
    (tmp_path / "main.tf").write_text(counted, encoding="utf-8")
    report = _scan(tmp_path)
    assert (
        "aws_bedrockagentcore_agent_runtime.agent is created only when a count or for_each "
        "that the input does not settle creates it." in _hop_texts(report)
    )
    # Neither the paths nor the role links of the agent speak of a template
    assert TEMPLATE_REASON not in _every_text(report)

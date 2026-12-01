"""A stand-in is qualified when an input the analysis does not read holds its address.

A stand-in (an entry 1.0.0 dropped) is a node of the analysis that the graph does not
hold. ``access_scope.build_scopes`` qualifies it as ``<input>::<address>`` when another
input of the scan uses its address as well, and that other input may be one the
analysis does not resolve at all: a plan without an AgentCore resource and without a
role that trusts the AgentCore service. Its node is then the graph's only node at the
address, so a notice of the stand-in written unqualified would name that node, and be
filed under that other input (amendment A16, item 3, of plans/port-1.0.0.md).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from threatcode.cli import cli

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore"
ROLE = "aws_iam_role.agent"
# A role at the same address that trusts Lambda: the plan holding it has nothing for the
# AgentCore analysis
_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _scoped() -> dict[str, Any]:
    """The shared-role plan whose role entry in planned_values is no object: 1.0.0 drops
    it, and the role reads as a stand-in from its resource change."""
    data: dict[str, Any] = json.loads(
        (FIXTURES / "shared_wildcard_role" / "plan.json").read_text("utf-8")
    )
    resources = data["planned_values"]["root_module"]["resources"]
    (position,) = [i for i, entry in enumerate(resources) if entry.get("address") == ROLE]
    resources[position] = 7
    return data


def _unscoped() -> dict[str, Any]:
    """A plan that holds only a role at the same address, trusting Lambda."""
    role = {
        "address": ROLE,
        "mode": "managed",
        "type": "aws_iam_role",
        "name": "agent",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "values": {"name": "lambda-role", "assume_role_policy": _LAMBDA_TRUST},
    }
    change = {
        **{key: role[key] for key in ("address", "mode", "type", "name", "provider_name")},
        "change": {
            "actions": ["create"],
            "before": None,
            "after": copy.deepcopy(role["values"]),
            "after_unknown": {"arn": True, "id": True},
        },
    }
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": [role]}},
        "resource_changes": [change],
    }


def _scan(root: Path) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(
        cli, ["scan", str(root), "--no-llm", "--no-timestamp", "-f", "json"]
    )
    report: dict[str, Any] = json.loads(result.stdout)
    return result.exit_code, report


def _write(root: Path) -> None:
    for name, data in (("agents", _scoped()), ("lambda", _unscoped())):
        (root / name).mkdir()
        (root / name / "plan.json").write_text(json.dumps(data), encoding="utf-8")


def test_the_notice_of_the_stand_in_names_its_own_input(tmp_path: Path) -> None:
    _write(tmp_path)

    code, report = _scan(tmp_path)

    # The role the agents run as cannot be read: the scan is incomplete
    assert code == 2
    qualified = f"agents/plan.json::{ROLE}"
    named = {
        (row["kind"], row["address"], row["reason"])
        for row in report["not_evaluable"]
        if row["address"].endswith(ROLE)
    }
    assert ("resource", qualified, "properties_unreadable") in named
    assert ("role", qualified, "properties_unreadable") in named
    # Every notice of the role names the stand-in, none the readable role of the other input
    assert {address for _, address, _ in named} == {qualified}
    # The notices are filed under the input that holds the stand-in only
    filed = {
        error["file"]
        for error in report["coverage"]["errors"]
        if error["code"] == "agentcore.properties_unreadable" and ROLE in error["message"]
    }
    assert filed == {"agents/plan.json"}
    # Each agent's row names the qualified stand-in as its role
    rows = {row["agent"]: row for row in report["agent_blast_radius"]}
    assert sorted(rows) == [
        "aws_bedrockagentcore_agent_runtime.billing",
        "aws_bedrockagentcore_agent_runtime.support",
    ]
    for row in rows.values():
        assert qualified in row["roles"]
        assert ROLE not in row["roles"]
        assert {entry["address"] for entry in row["not_evaluable"]} == {qualified}

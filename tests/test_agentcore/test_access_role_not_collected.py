"""The role of a runtime whose role property a read of the account did not return.

In a snapshot, a runtime whose ``GetAgentRuntime`` was denied, or whose ``roleArn`` was
withheld, runs as a role the graph cannot name, because the value was not collected.
That is input that was not analyzed: the role assembly files it as not collected
(``iam.assembly`` in ``_binding``), ``iam.roles.UnresolvedRole`` allows that reason, and
the access analysis lists it as a gap of the resource (``access_paths._unresolved_gap``),
which merges with the resource's own gap into one entry and ends the scan as
incomplete. Before, it was "a role reference that is unknown", a reason outside the
input that never makes a scan incomplete.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.agentcore.access_paths import _unresolved_gap
from threatcode.cli import cli
from threatcode.iam.roles import UnresolvedRole, assemble_roles
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableKind, NotEvaluableReason
from threatcode.parsers import detect_and_parse

SNAPSHOT = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "agentcore_snapshot"
    / "shared_wildcard_role"
    / "snapshot.json"
)
BILLING = "aws_bedrockagentcore_agent_runtime.billing_agent"


def role_withheld(tmp_path: Path) -> Path:
    """The snapshot with only the billing runtime's ``roleArn`` withheld."""
    data: dict[str, Any] = json.loads(SNAPSHOT.read_text())
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetAgentRuntime"
        and call["parameters"]["agentRuntimeId"].startswith("billing_agent-")
    )
    (page,) = call["result"]["pages"]
    del page["data"]["roleArn"]
    page["withheld"] = sorted({*page["withheld"], "roleArn"})
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data))
    return path


def test_the_assembly_files_a_role_that_was_not_collected_as_not_collected(
    tmp_path: Path,
) -> None:
    graph = InfraGraph.from_parsed(detect_and_parse(role_withheld(tmp_path)))
    (unresolved,) = (item for item in assemble_roles(graph).unresolved if item.resource == BILLING)
    assert unresolved.reason is NotEvaluableReason.NOT_COLLECTED
    assert unresolved.text.startswith("a value that was not collected (")
    # The other runtime's role is collected and bound
    assert not [
        item
        for item in assemble_roles(graph).unresolved
        if item.resource == "aws_bedrockagentcore_agent_runtime.support_agent"
    ]


def test_a_complete_snapshot_has_no_role_it_cannot_name() -> None:
    graph = InfraGraph.from_parsed(detect_and_parse(SNAPSHOT))
    assert assemble_roles(graph).unresolved == ()


@pytest.mark.parametrize(
    "reason",
    [
        NotEvaluableReason.ROLE_NOT_IN_INPUT,
        NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
        NotEvaluableReason.NOT_COLLECTED,
    ],
)
def test_an_unresolved_role_takes_the_three_reasons(reason: NotEvaluableReason) -> None:
    assert UnresolvedRole(BILLING, ("role_arn",), reason).reason is reason


def test_an_unresolved_role_takes_no_other_reason() -> None:
    with pytest.raises(ValueError, match="not collected"):
        UnresolvedRole(BILLING, ("role_arn",), NotEvaluableReason.POLICY_UNREADABLE)


@pytest.mark.parametrize(
    ("reason", "kind"),
    [
        (NotEvaluableReason.NOT_COLLECTED, NotEvaluableKind.RESOURCE),
        (NotEvaluableReason.ROLE_NOT_IN_INPUT, NotEvaluableKind.ROLE),
        (NotEvaluableReason.ROLE_REFERENCE_UNKNOWN, NotEvaluableKind.ROLE),
    ],
)
def test_a_role_that_was_not_collected_is_a_gap_of_the_resource(
    reason: NotEvaluableReason, kind: NotEvaluableKind
) -> None:
    gap = _unresolved_gap(UnresolvedRole(BILLING, ("role_arn",), reason, "a value"))
    assert (gap.address, gap.kind, gap.reason) == (BILLING, kind, reason)
    assert gap.detail == "the role is named by role_arn as a value"


def test_a_role_arn_withheld_alone_ends_the_scan_as_incomplete(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        cli, ["scan", str(role_withheld(tmp_path)), "--no-llm", "--format", "json"]
    )
    assert result.exit_code == 3, result.output
    report = json.loads(result.stdout)
    entries = [item for item in report["not_evaluable"] if item["address"] == BILLING]
    assert [(item["kind"], item["reason"]) for item in entries] == [("resource", "not_collected")]
    assert "the role is named by role_arn" in entries[0]["detail"]

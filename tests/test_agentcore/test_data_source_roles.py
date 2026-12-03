"""A role of a data source opens the role-only gate as it did before the gate was split.

The role pass reads a resource the parser gives no resolution (a data source) from its
stated values (``access_scope.stated_resolution``), so a data role whose trust policy names
the AgentCore service is an execution role, and the gate admits its input
(amendment A14 a of plans/port-1.0.0.md). The first half of the gate (A29 C1) read only the
managed roles of a plan and the resource blocks of a Terraform directory, and lost these
inputs; it now reads every node the pass reads as a role. The reports pinned here are
those of ``4eaa5f54``, the gate before the split.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore import role_gate_cases as cases
from threatcode.cli import cli
from threatcode.parsers import detect_and_parse

# Each input, the exit code and the findings (rule, address) of its scan at 4eaa5f54
REPORTS: dict[str, tuple[int, list[tuple[str, str]]]] = {
    # 1.0.0 makes a managed resource of the entry, which its rules judge; the resolver
    # reads the entry as the data source its address names, which has no resolution
    "form_plan_data_address_managed_mode": (
        0,
        [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "data.aws_iam_role.r")],
    ),
    # A data source is context: no rule judges it, and the scan is as without the gate
    "form_plan_data_role": (0, []),
    "form_plan_data_count": (0, []),
    "form_plan_module_data_role": (0, []),
    "form_plan_data_role_and_policy": (1, [("IAM_SERVICE_WILDCARD", "aws_iam_role_policy.p")]),
    "form_tf_data_role": (0, []),
    "form_tf_json_data_role": (0, []),
    "form_tf_module_data_role": (0, []),
}


def _scan(path: Path) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json", "-q"]
    )
    return result.exit_code, json.loads(result.stdout)


@pytest.mark.parametrize("name", sorted(REPORTS))
def test_a_data_role_that_names_the_service_opens_the_gate(name: str, tmp_path: Path) -> None:
    path = cases.CASES[name](tmp_path)
    assert detect_and_parse(path).resolution is not None


@pytest.mark.parametrize("name", sorted(REPORTS))
def test_an_input_with_a_data_role_scans_as_before(name: str, tmp_path: Path) -> None:
    code, report = _scan(cases.CASES[name](tmp_path))
    found = sorted((threat["rule_id"], threat["resource_address"]) for threat in report["threats"])
    assert (code, found) == REPORTS[name]
    assert not report["coverage"]["errors"]

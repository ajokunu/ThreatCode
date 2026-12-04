"""An agent that runs as a role a plan reads through a data source reaches nothing known.

A plan holds what a data source returns (``data "aws_iam_role"``: the name, the ARN and the
trust policy), and none of the role's policies: those are outside the input. Until
stream FINAL-FIX-B3 the role pass bound the agent to such a role as to one the input
creates, and the blast radius listed the role with an empty reach and nothing not
evaluated: a false "reaches nothing". Decided: the agent gets the row of a role whose
policies are not in the input (``role_not_in_input``, of the class ``outside_the_input``,
a warning), with AGENTCORE_ROLE_NOT_EVALUABLE; the default exit code does not change and
``--strict`` gives 2. The data-source role itself is still not judged by the role rules
(``test_data_source_roles``), and Terraform source keeps ``role_reference_unknown``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from threatcode.cli import cli

SERVICE = "bedrock-agentcore.amazonaws.com"
_RUNTIME = "aws_bedrockagentcore_agent_runtime"
_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": SERVICE}, "Action": "sts:AssumeRole"}
        ],
    }
)
_ARN = "arn:aws:iam::123456789012:role/z"


def _plan(mode: str) -> dict[str, Any]:
    """A role ``z`` that names the service, read through a data source (``mode`` "data")
    or created (``mode`` "managed"), and a public runtime whose ``role_arn`` reads its ARN."""
    role = "data.aws_iam_role.z" if mode == "data" else "aws_iam_role.z"
    role_values = {"name": "z", "assume_role_policy": _TRUST, "arn": _ARN}
    runtime_values = {
        "agent_runtime_name": "a",
        "network_configuration": [{"network_mode": "PUBLIC"}],
        "role_arn": _ARN,
    }
    role_entry = {"address": role, "mode": mode, "type": "aws_iam_role", "name": "z"}
    runtime_entry = {"address": f"{_RUNTIME}.a", "mode": "managed", "type": _RUNTIME, "name": "a"}
    planned = [
        {**role_entry, "values": role_values, "sensitive_values": {}},
        {**runtime_entry, "values": runtime_values, "sensitive_values": {}},
    ]
    create = {"actions": ["create"], "before": None, "after_unknown": {}}
    changes = [{**runtime_entry, "change": {**create, "after": runtime_values}}]
    role_expressions: dict[str, Any] = {"name": {"constant_value": "z"}}
    if mode == "managed":
        changes.insert(0, {**role_entry, "change": {**create, "after": role_values}})
        role_expressions = {"assume_role_policy": {"constant_value": _TRUST}}
    configuration = [
        {**role_entry, "expressions": role_expressions},
        {**runtime_entry, "expressions": {"role_arn": {"references": [f"{role}.arn", role]}}},
    ]
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": configuration}},
    }


def _scan(path: Path, out: Path, *options: str) -> int:
    result = CliRunner().invoke(
        cli, ["-q", "scan", str(path), "--no-llm", "--no-timestamp", *options, "-o", str(out)]
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code


def _report(path: Path, tmp: Path, *options: str) -> tuple[int, dict[str, Any]]:
    out = tmp / "report.json"
    code = _scan(path, out, "-f", "json", *options)
    return code, json.loads(out.read_text(encoding="utf-8"))


def _write(tmp: Path, mode: str) -> Path:
    path = tmp / f"plan_{mode}.json"
    path.write_text(json.dumps(_plan(mode)), encoding="utf-8")
    return path


_DETAIL = (
    "the role is named by role_arn as data.aws_iam_role.z, a role the input reads through a "
    "data source, so none of its policies is in the input"
)


def test_an_agent_on_a_data_source_role_is_not_evaluated_and_reaches_nothing_known(
    tmp_path: Path,
) -> None:
    path = _write(tmp_path, "data")
    code, report = _report(path, tmp_path)
    assert code == 0
    row = {
        "address": f"{_RUNTIME}.a",
        "kind": "role",
        "reason": "role_not_in_input",
        "reason_class": "outside_the_input",
        "detail": _DETAIL,
    }
    assert report["not_evaluable"] == [row]
    (radius,) = report["agent_blast_radius"]
    assert (radius["roles"], radius["reach"], radius["not_evaluable"]) == ([], [], [row])
    found = sorted(
        (threat["rule_id"], threat["resource_address"], threat["severity"])
        for threat in report["threats"]
    )
    assert found == [
        ("AGENTCORE_ROLE_NOT_EVALUABLE", f"{_RUNTIME}.a", "info"),
        ("AGENTCORE_RUNTIME_PUBLIC_NETWORK", f"{_RUNTIME}.a", "info"),
    ]
    message = f"role {_RUNTIME}.a was not evaluated (role_not_in_input): {_DETAIL}"
    assert report["coverage"]["errors"] == []
    assert [(gap["code"], gap["level"], gap["message"]) for gap in report["coverage"]["gaps"]] == [
        ("agentcore.role_not_in_input", "warning", message)
    ]
    assert _scan(path, tmp_path / "strict.json", "-f", "json", "--strict") == 2
    markdown = tmp_path / "report.md"
    assert _scan(path, markdown, "-f", "markdown") == 0
    assert message in markdown.read_text(encoding="utf-8")


def test_the_same_agent_on_a_managed_role_is_analyzed_as_before(tmp_path: Path) -> None:
    """The report is the one ``ce735c32`` gave for this plan."""
    code, report = _report(_write(tmp_path, "managed"), tmp_path)
    assert code == 0
    assert report.get("not_evaluable", []) == []
    assert report["coverage"]["gaps"] == []
    (radius,) = report["agent_blast_radius"]
    assert (radius["roles"], radius["not_evaluable"]) == (["aws_iam_role.z"], [])
    assert {threat["rule_id"] for threat in report["threats"]} == {
        "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
        "AGENTCORE_RUNTIME_PUBLIC_NETWORK",
    }


def test_terraform_source_keeps_its_unknown_role_reference(tmp_path: Path) -> None:
    """A raw .tf file evaluates no reference: the role stays unknown, not outside the input."""
    source = tmp_path / "in"
    source.mkdir()
    (source / "main.tf").write_text(
        'data "aws_iam_role" "z" {\n  name = "z"\n}\n\n'
        f'resource "{_RUNTIME}" "a" {{\n'
        '  agent_runtime_name = "a"\n'
        "  role_arn           = data.aws_iam_role.z.arn\n"
        "  network_configuration {\n"
        '    network_mode = "PUBLIC"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    code, report = _report(source, tmp_path)
    assert code == 0
    assert [(row["reason"], row["reason_class"]) for row in report["not_evaluable"]] == [
        ("role_reference_unknown", "outside_the_input")
    ]

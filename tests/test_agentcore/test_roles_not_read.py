"""A role the role-only gate could not read is never skipped without a word.

On an input without an AgentCore resource the gate reads the trust policies of the IAM
roles (``access_scope.role_gate``). A role that the resolution budget cut short, or whose
trust question met a limit of the IAM evaluator, reads as naming nothing, so the gate
says no and the AgentCore role rules do not run on it. Decided after the review of
``22c74cd0`` (stream FINAL-FIX-B): such a role is named in the warning gap
``agentcore.roles_not_read``, with the cause; the scan's exit code stays as it is, and
``--strict`` gives 2. Nothing is reported where every role was read. An input that is
admitted names such a role as well, unless a row of the analysis names it
(``test_roles_not_read_admitted``, stream FINAL-FIX-B3).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.agentcore import access_scope
from threatcode.agentcore.access_scope import may_hold_execution_role
from threatcode.agentcore.normalize import UNKNOWN
from threatcode.cli import cli
from threatcode.iam import assembly, roles
from threatcode.iam.match import MatchLimitError
from threatcode.iam.supplied import SuppliedPolicies
from threatcode.ir.catalog.types import TrustZone
from threatcode.ir.nodes import InfraNode, categorize_resource
from threatcode.parsers import cloudformation
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser

# The code of the gap, pinned as the docs name it
ROLES_NOT_READ = "agentcore.roles_not_read"
SERVICE = "bedrock-agentcore.amazonaws.com"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": SERVICE}, "Action": "sts:AssumeRole"}
    ],
}
_LIMIT = "the comparisons of this query need more steps than its budget"


def _scan(path: Path, *options: str, out: Path) -> int:
    result = CliRunner().invoke(
        cli, ["-q", "scan", str(path), "--no-llm", "--no-timestamp", *options, "-o", str(out)]
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code


def _report(path: Path, tmp: Path, *options: str) -> tuple[int, dict[str, Any]]:
    out = tmp / "report.json"
    code = _scan(path, "-f", "json", *options, out=out)
    return code, json.loads(out.read_text(encoding="utf-8"))


def _gaps(report: dict[str, Any]) -> list[str]:
    return [gap["message"] for gap in report["coverage"]["gaps"] if gap["code"] == ROLES_NOT_READ]


def _agentcore_rules(report: dict[str, Any]) -> set[str]:
    return {t["rule_id"] for t in report["threats"] if t.get("rule_id", "").startswith("AGENTCORE")}


# -- The reviewer's plan: the budget runs out before the role is read -----------------------


_RUNTIME = "aws_bedrockagentcore_agent_runtime"


def _plan(*, role_first: bool, agent: bool = False) -> dict[str, Any]:
    """1,250 buckets whose ARN is unknown, 1,250 policies whose document reads every bucket
    three times, and a role whose trust policy names the service (1.15 MB), with a runtime
    that runs as it right after it when ``agent`` is set. The fan-out spends the whole
    budget; the order of the entries decides whether the role and the runtime are read."""
    trust = json.dumps(_TRUST)
    planned: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []

    def add(address: str, kind: str, name: str, values: Any, unknown: Any, index: Any) -> None:
        entry = {"address": address, "mode": "managed", "type": kind, "name": name}
        if index is not None:
            entry["index"] = index
        planned.append({**entry, "values": values, "sensitive_values": {}})
        change = {"actions": ["create"], "before": None, "after": values}
        changes.append({**entry, "change": {**change, "after_unknown": unknown}})

    def role() -> None:
        add(
            "aws_iam_role.z",
            "aws_iam_role",
            "z",
            {"name": "z", "assume_role_policy": trust},
            {"arn": True},
            None,
        )
        if agent:
            add(
                f"{_RUNTIME}.a",
                _RUNTIME,
                "a",
                {"agent_runtime_name": "a", "network_configuration": [{"network_mode": "PUBLIC"}]},
                {"role_arn": True},
                None,
            )

    if role_first:
        role()
    for i in range(1250):
        add(f"aws_s3_bucket.b[{i}]", "aws_s3_bucket", "b", {"bucket": f"b{i}"}, {"arn": True}, i)
    for i in range(1250):
        add(f"aws_iam_policy.p[{i}]", "aws_iam_policy", "p", {"name": f"p{i}"}, {"policy": True}, i)
    if not role_first:
        role()
    configuration: list[dict[str, Any]] = [
        {
            "address": "aws_s3_bucket.b",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": "b",
            "count_expression": {"constant_value": 1250},
            "expressions": {"bucket": {"references": ["count.index"]}},
        },
        {
            "address": "aws_iam_policy.p",
            "mode": "managed",
            "type": "aws_iam_policy",
            "name": "p",
            "count_expression": {"constant_value": 1250},
            "expressions": {"policy": {"references": ["aws_s3_bucket.b"] * 3}},
        },
        {
            "address": "aws_iam_role.z",
            "mode": "managed",
            "type": "aws_iam_role",
            "name": "z",
            "expressions": {"assume_role_policy": {"constant_value": trust}},
        },
    ]
    if agent:
        configuration.append(
            {
                "address": f"{_RUNTIME}.a",
                "mode": "managed",
                "type": _RUNTIME,
                "name": "a",
                "expressions": {
                    "role_arn": {"references": ["aws_iam_role.z.arn", "aws_iam_role.z"]}
                },
            }
        )
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": configuration}},
    }


@pytest.fixture(scope="module")
def plans(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Path]]:
    root = tmp_path_factory.mktemp("budget_plans")
    paths = {
        "role_last": _plan(role_first=False),
        "role_first": _plan(role_first=True),
        "agent_last": _plan(role_first=False, agent=True),
        "agent_first": _plan(role_first=True, agent=True),
    }
    written = {}
    for name, data in paths.items():
        written[name] = root / f"{name}.json"
        written[name].write_text(json.dumps(data), encoding="utf-8")
    yield written
    for path in written.values():
        path.unlink()


def test_a_role_the_budget_cut_short_is_named_and_the_exit_code_stays(
    plans: dict[str, Path], tmp_path: Path
) -> None:
    code, report = _report(plans["role_last"], tmp_path)
    assert code == 0
    assert _agentcore_rules(report) == set()
    assert _gaps(report) == [
        "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy was "
        "not read because the resolution budget ran out: aws_iam_role.z"
    ]
    (gap,) = [g for g in report["coverage"]["gaps"] if g["code"] == ROLES_NOT_READ]
    assert (gap["level"], gap["file"]) == ("warning", "role_last.json")
    assert report["coverage"]["errors"] == []
    assert _scan(plans["role_last"], "--strict", "-f", "json", out=tmp_path / "s.json") == 2


def test_a_role_read_before_the_budget_ran_out_is_judged_and_named_nowhere(
    plans: dict[str, Path], tmp_path: Path
) -> None:
    _, report = _report(plans["role_first"], tmp_path)
    assert "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION" in _agentcore_rules(report)
    assert _gaps(report) == []


_CUT_AGENT = (
    f"role {_RUNTIME}.a was not evaluated (resolution_truncated): the role is named by "
    "role_arn, which was not read: the resolution budget ran out before it was resolved"
)


def test_an_agent_the_budget_cut_short_is_an_input_not_analyzed(
    plans: dict[str, Path], tmp_path: Path
) -> None:
    """Which role the runtime runs as was never read, because the budget ran out: the
    input is there and was not analyzed, so the row is a coverage error and the scan
    exits 2 (it exited 0 with a warning row, ``role_reference_unknown``, before). The
    row names the runtime, not the role, which the budget cut short as well: no row
    names the role, so the gap does (stream FINAL-FIX-B3)."""
    code, report = _report(plans["agent_last"], tmp_path)
    assert code == 2
    rows = [row for row in report["not_evaluable"] if row["address"] == f"{_RUNTIME}.a"]
    assert [(row["reason"], row["reason_class"], row["detail"]) for row in rows] == [
        (
            "resolution_truncated",
            "input_not_analyzed",
            "the role is named by role_arn, which was not read: the resolution budget ran "
            "out before it was resolved",
        )
    ]
    assert report["coverage"]["errors"] == [
        {"file": "agent_last.json", "code": "agentcore.resolution_truncated", "message": _CUT_AGENT}
    ]
    assert _gaps(report) == [
        "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy was "
        "not read because the resolution budget ran out: aws_iam_role.z"
    ]
    markdown = tmp_path / "report.md"
    assert _scan(plans["agent_last"], "-f", "markdown", out=markdown) == 2
    text = markdown.read_text(encoding="utf-8")
    errors = [
        line for line in text.splitlines() if "was not evaluated (resolution_truncated)" in line
    ]
    assert "**Input errors (1):**" in text and len(errors) == 1, text[:2000]
    assert "the resolution budget ran out" in errors[0]
    sarif = tmp_path / "report.sarif"
    assert _scan(plans["agent_last"], "-f", "sarif", out=sarif) == 2
    notes = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["invocations"][0][
        "toolExecutionNotifications"
    ]
    assert any(
        note["level"] == "error" and note["message"]["text"].endswith(_CUT_AGENT) for note in notes
    )


def test_an_agent_and_its_role_read_before_the_budget_ran_out_are_analyzed_as_before(
    plans: dict[str, Path], tmp_path: Path
) -> None:
    """As on ``69d87870``: the runtime is bound to its role and judged; the role is listed
    as cut short only because the budget ran out on the unit (a reference to it may be
    among those not followed), which was a coverage error before as well."""
    code, report = _report(plans["agent_first"], tmp_path)
    assert code == 2
    assert _agentcore_rules(report) == {
        "AGENTCORE_ROLE_NOT_EVALUABLE",
        "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
        "AGENTCORE_RUNTIME_PUBLIC_NETWORK",
    }
    assert [(row["address"], row["reason"]) for row in report["not_evaluable"]] == [
        ("aws_iam_role.z", "attachment_unresolved"),
        ("aws_iam_role.z", "resolution_truncated"),
    ]
    assert [error["code"] for error in report["coverage"]["errors"]] == [
        "agentcore.resolution_truncated"
    ]


def test_an_agent_whose_role_is_outside_the_input_keeps_its_reason_and_exit_code(
    tmp_path: Path,
) -> None:
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "main.tf").write_text(
        'variable "role" {}\n'
        f'resource "{_RUNTIME}" "a" {{\n'
        '  agent_runtime_name = "a"\n'
        "  role_arn           = var.role\n"
        "  agent_runtime_artifact {\n"
        "    container_configuration {\n"
        '      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/a:1"\n'
        "    }\n"
        "  }\n"
        "  network_configuration {\n"
        '    network_mode = "PUBLIC"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    code, report = _report(tmp_path / "in", tmp_path)
    assert code == 0
    assert [(row["reason"], row["reason_class"]) for row in report["not_evaluable"]] == [
        ("role_reference_unknown", "outside_the_input")
    ]
    assert report["coverage"]["errors"] == []


def test_a_role_an_agent_cut_short_may_run_as_is_not_ruled_out() -> None:
    """Which role the runtime runs as was not read, so it may run as any role of the input:
    a role read in full whose trust policy names another service is then not known to be
    no execution role (``iam.assembly._unbound``), as for a role reference never resolved."""
    lambda_trust = json.loads(json.dumps(_TRUST).replace(SERVICE, "lambda.amazonaws.com"))
    role_arn = {"Fn::Join": ["", ["arn:aws:iam::123456789012:role/", {"Ref": "L"}]]}
    runtime = {
        "AgentRuntimeName": "a",
        "RoleArn": role_arn,
        "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
        "AgentRuntimeArtifact": {
            "ContainerConfiguration": {"ContainerUri": "1.dkr.ecr.us-east-1.amazonaws.com/a:1"}
        },
    }
    text = json.dumps(
        {
            "Resources": {
                "L": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"AssumeRolePolicyDocument": lambda_trust},
                },
                "A": {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": runtime},
            }
        }
    )

    def assembled(budget: int | None) -> tuple[Any, Any]:
        parsed = CloudFormationParser(resolve=True, budget_limit=budget).parse_text(text, "t.json")
        assert parsed.resolution is not None
        by_key = {
            key: InfraNode(
                id=key,
                resource_type=resource.resource_type,
                name=resource.name,
                category=categorize_resource(resource.resource_type),
                trust_zone=TrustZone.PRIVATE,
                properties=resource.properties,
                mode=resource.mode,
                resolution=resource.resolution,
            )
            for key, resource in access_scope.keyed_resources(parsed.resources)
        }
        scope = access_scope._scope(
            "t.json", parsed.format_type, parsed.resolution, by_key, SuppliedPolicies()
        )
        return scope, assembly.assemble(scope)

    full = CloudFormationParser(resolve=True).parse_text(text, "t.json").resolution
    assert full is not None
    for budget in range(full.steps - 1, -1, -1):
        scope, found = assembled(budget)
        if scope.get_node("A").truncated and not scope.get_node("L").truncated:
            break
    else:
        raise AssertionError("no budget cuts the runtime short and reads the role")
    assert [(entry.resource, entry.reason.value) for entry in found.roles.unresolved] == [
        ("A", "resolution_truncated")
    ]
    assert found.facts["L"]["is_agentcore_execution_role"] == UNKNOWN


# -- Templates and Terraform source --------------------------------------------------------


def _template(count: int, trust: Any = _TRUST) -> dict[str, Any]:
    role = {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}
    return {"Resources": {f"Role{i:02d}": role for i in range(count)}}


def _cut_short(parse: Any) -> ParsedOutput:
    """The output at the largest budget that still cuts the input's role short."""
    full = parse(True, None).resolution
    assert full is not None
    for budget in range(full.steps, -1, -1):
        output: ParsedOutput = parse(None, budget)
        if output.resolution is None and any(d.code == ROLES_NOT_READ for d in output.diagnostics):
            return output
    raise AssertionError("no budget cuts the role short")


def test_a_template_and_terraform_source_name_a_role_cut_short_alike(tmp_path: Path) -> None:
    """With the default budget only a plan's fan-out runs it out before a role (the
    port's notes say why); a smaller budget shows the other two parsers name it alike."""
    text = json.dumps(_template(1))
    cut = _cut_short(
        lambda resolve, budget: CloudFormationParser(
            resolve=resolve, budget_limit=budget
        ).parse_text(text, "t.json")
    )
    assert [d.message.endswith(": Role00") for d in cut.diagnostics] == [True]
    (tmp_path / "main.tf").write_text(
        'resource "aws_iam_role" "z" {\n  assume_role_policy = jsonencode({Version = '
        '"2012-10-17", Statement = [{Effect = "Allow", Action = "sts:AssumeRole", '
        f'Principal = {{Service = "{SERVICE}"}}}}]}})\n}}\n',
        encoding="utf-8",
    )
    cut = _cut_short(
        lambda resolve, budget: TerraformHCLParser(
            resolve=resolve, budget_limit=budget
        ).parse_directory(tmp_path)
    )
    assert [d.message.endswith(": aws_iam_role.z") for d in cut.diagnostics] == [True]


# -- A limit of the evaluator --------------------------------------------------------------


def _limited(*_args: object, **_kwargs: object) -> object:
    raise MatchLimitError(_LIMIT)


@pytest.fixture
def twenty_five(tmp_path: Path) -> Path:
    path = tmp_path / "roles.json"
    path.write_text(json.dumps(_template(25)), encoding="utf-8")
    return path


def test_a_role_whose_trust_question_met_a_limit_is_named_with_twenty_and_a_count(
    twenty_five: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No real input was found whose trust question meets a limit, so the evaluator is
    stubbed as in ``test_role_gate_forms``. The 25 roles share one trust policy, which
    is asked about once; every one of them is counted."""
    monkeypatch.setattr(roles, "trust", _limited)
    code, report = _report(twenty_five, tmp_path)
    assert code == 0
    names = ", ".join(f"Role{i:02d}" for i in range(20))
    assert _gaps(report) == [
        "the AgentCore role rules were not evaluated for 25 IAM roles whose trust policy "
        f"raised a question that met a limit of the IAM evaluator: {names} ({_LIMIT}) "
        "and 5 more"
    ]
    assert _scan(twenty_five, "--strict", "-f", "json", out=tmp_path / "s.json") == 2
    markdown = tmp_path / "report.md"
    _scan(twenty_five, "-f", "markdown", out=markdown)
    assert f"`{ROLES_NOT_READ}`" in markdown.read_text(encoding="utf-8")
    sarif = tmp_path / "report.sarif"
    _scan(twenty_five, "-f", "sarif", out=sarif)
    notes = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["invocations"][0][
        "toolExecutionNotifications"
    ]
    assert any(
        ROLES_NOT_READ in json.dumps(note) and "Role19" in json.dumps(note) for note in notes
    )


def test_the_text_summary_names_the_gap_and_its_roles(
    twenty_five: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(roles, "trust", _limited)
    text = tmp_path / "report.txt"
    assert _scan(twenty_five, "-f", "text", out=text) == 0
    summary = text.read_text(encoding="utf-8")
    assert ROLES_NOT_READ in summary
    assert "Role00" in summary


def test_a_limit_the_role_pass_met_after_the_first_half_said_yes_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "roles.json"
    path.write_text(json.dumps(_template(1)), encoding="utf-8")
    monkeypatch.setattr(assembly, "trust", _limited)
    code, report = _report(path, tmp_path)
    assert code == 0
    assert _gaps(report) == [
        "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy "
        f"raised a question that met a limit of the IAM evaluator: Role00 ({_LIMIT})"
    ]


def test_roles_that_were_all_read_and_name_no_service_give_no_gap(tmp_path: Path) -> None:
    """A role for another service, and one whose principal only may be the service (the
    first half says yes, the role pass no): both read, so nothing is named."""
    lambda_trust = json.loads(json.dumps(_TRUST).replace(SERVICE, "lambda.amazonaws.com"))
    maybe = json.loads(json.dumps(_TRUST).replace(f'"{SERVICE}"', '{"Ref": "Svc"}'))
    data = {
        "Parameters": {"Svc": {"Type": "String"}},
        "Resources": {
            "Lambda": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": lambda_trust},
            },
            "Maybe": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": maybe}},
        },
    }
    path = tmp_path / "t.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path, "--strict")
    assert (code, _gaps(report), report["coverage"]["gaps"]) == (0, [], [])


# -- The types the first half reads a trust policy with ------------------------------------


def test_the_types_of_the_input_let_the_first_half_say_no() -> None:
    """An Action given by the name of another role (``Ref``) has no colon, so it cannot be
    sts:AssumeRole: the type of that node, which the types-only scope gives, makes the
    answer no; without it the Action is any text, and the answer may be yes."""
    trust = json.loads(json.dumps(_TRUST))
    trust["Statement"][0]["Action"] = {"Ref": "Other"}
    other = json.loads(json.dumps(_TRUST).replace(SERVICE, "lambda.amazonaws.com"))
    data = {
        "Resources": {
            "Role": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}},
            "Other": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": other}},
        }
    }
    plain = CloudFormationParser(resolve=False).parse_text(json.dumps(data), "t.json")
    types, found = cloudformation._role_resolutions(plain, data, None)
    assert not may_hold_execution_role("cloudformation", types, found)
    assert may_hold_execution_role("cloudformation", {}, found)

"""A role whose trust policy a limit of the scanner left unread is named on every input.

Stream FINAL-FIX-B named such a role in the warning gap ``agentcore.roles_not_read`` on an
input the role-only gate did not admit (``test_roles_not_read``). Its review found that once
one role is read and names the service, the input is admitted and a later role the
resolution budget cut short was named nowhere. Decided (FINAL-FIX-B3): such a role is named
on an admitted input as on one that is not, by a row of the analysis or by the gap, never
by both; a trust policy larger than a size cap of the policy reader is such a limit too;
and each limit is stated with its own roles, at most 20 names in a gap.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.iam import roles
from threatcode.iam.match import MatchLimitError

ROLES_NOT_READ = "agentcore.roles_not_read"
SERVICE = "bedrock-agentcore.amazonaws.com"
_RUNTIME = "aws_bedrockagentcore_agent_runtime"
_BUDGET = "whose trust policy was not read because the resolution budget ran out"


def _trust(service: Any) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


def _scan(path: Path, out: Path, *options: str) -> int:
    result = CliRunner().invoke(
        cli, ["-q", "scan", str(path), "--no-llm", "--no-timestamp", *options, "-o", str(out)]
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code


def _report(path: Path, tmp: Path, *options: str) -> tuple[int, dict[str, Any]]:
    out = tmp / f"{path.stem}.report.json"
    code = _scan(path, out, "-f", "json", *options)
    return code, json.loads(out.read_text(encoding="utf-8"))


def _gaps(report: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [
        (gap["file"], gap["level"], gap["message"])
        for gap in report["coverage"]["gaps"]
        if gap["code"] == ROLES_NOT_READ
    ]


def _judged(report: dict[str, Any]) -> list[tuple[str, str]]:
    return sorted(
        (threat["rule_id"], threat["resource_address"])
        for threat in report["threats"]
        if threat["rule_id"].startswith("AGENTCORE")
    )


# -- Plans whose fan-out runs the resolution budget out ------------------------------------


def _plan(layout: list[tuple[str, ...]]) -> dict[str, Any]:
    """A plan of ``layout`` in its order: ``("role", name, service)``; ``("fan",)``, 1,250
    buckets whose ARN is unknown and 1,250 policies that each read every bucket three
    times, which spends the whole resolution budget; ``("agent", role)``, a public runtime
    whose ``role_arn`` reads the ARN of that role."""
    planned: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    configuration: list[dict[str, Any]] = []

    def add(address: str, kind: str, name: str, values: Any, unknown: Any, index: Any) -> None:
        entry = {"address": address, "mode": "managed", "type": kind, "name": name}
        if index is not None:
            entry["index"] = index
        planned.append({**entry, "values": values, "sensitive_values": {}})
        change = {"actions": ["create"], "before": None, "after": values}
        changes.append({**entry, "change": {**change, "after_unknown": unknown}})

    def config(address: str, kind: str, expressions: Any, count: int | None = None) -> None:
        name = address.rsplit(".", 1)[1]
        found = {"address": address, "mode": "managed", "type": kind, "name": name}
        if count is not None:
            found["count_expression"] = {"constant_value": count}
        configuration.append({**found, "expressions": expressions})

    for item in layout:
        if item[0] == "fan":
            for i in range(1250):
                add(
                    f"aws_s3_bucket.b[{i}]",
                    "aws_s3_bucket",
                    "b",
                    {"bucket": f"b{i}"},
                    {"arn": True},
                    i,
                )
            for i in range(1250):
                add(
                    f"aws_iam_policy.p[{i}]",
                    "aws_iam_policy",
                    "p",
                    {"name": f"p{i}"},
                    {"policy": True},
                    i,
                )
            config(
                "aws_s3_bucket.b",
                "aws_s3_bucket",
                {"bucket": {"references": ["count.index"]}},
                1250,
            )
            policy = {"policy": {"references": ["aws_s3_bucket.b"] * 3}}
            config("aws_iam_policy.p", "aws_iam_policy", policy, 1250)
        elif item[0] == "role":
            _, name, service = item
            trust = json.dumps(_trust(service))
            values = {"name": name, "assume_role_policy": trust}
            add(f"aws_iam_role.{name}", "aws_iam_role", name, values, {"arn": True}, None)
            expressions = {"assume_role_policy": {"constant_value": trust}}
            config(f"aws_iam_role.{name}", "aws_iam_role", expressions)
        else:
            role = f"aws_iam_role.{item[1]}"
            values = {
                "agent_runtime_name": "a",
                "network_configuration": [{"network_mode": "PUBLIC"}],
            }
            add(f"{_RUNTIME}.a", _RUNTIME, "a", values, {"role_arn": True}, None)
            config(f"{_RUNTIME}.a", _RUNTIME, {"role_arn": {"references": [f"{role}.arn", role]}})
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": configuration}},
    }


def _role(name: str, service: str = SERVICE) -> tuple[str, ...]:
    return ("role", name, service)


_PLANS: dict[str, list[tuple[str, ...]]] = {
    # The reviewer's plan: a role that admits the input, the fan-out, a role cut short
    "ok_fan_z": [_role("ok"), ("fan",), _role("z")],
    # r0 is read; r1, r2 (for another service) and r3 are cut short
    "r0_fan_r123": [
        _role("r0"),
        ("fan",),
        _role("r1"),
        _role("r2", "ec2.amazonaws.com"),
        _role("r3"),
    ],
    # A runtime read before the fan-out, bound to z1; z1, z2 and z3 are cut short
    "agent_fan_z123": [("agent", "z1"), ("fan",), _role("z1"), _role("z2"), _role("z3")],
}


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    """Each plan's path and its default report, scanned once for the module."""
    root = tmp_path_factory.mktemp("admitted_plans")
    found: dict[str, Any] = {}
    for name, layout in _PLANS.items():
        path = root / f"{name}.json"
        path.write_text(json.dumps(_plan(layout)), encoding="utf-8")
        found[name] = (path, *_report(path, root))
    yield found
    for path, _, _ in found.values():
        path.unlink()


def test_a_role_cut_short_after_the_role_that_admits_the_input_is_named(
    reports: dict[str, Any],
) -> None:
    _, code, report = reports["ok_fan_z"]
    assert code == 0
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.ok")]
    assert _gaps(report) == [
        (
            "ok_fan_z.json",
            "warning",
            f"the AgentCore role rules were not evaluated for 1 IAM role {_BUDGET}: aws_iam_role.z",
        )
    ]
    assert report["coverage"]["errors"] == []


def test_each_role_cut_short_is_named_and_the_role_read_is_judged(
    reports: dict[str, Any],
) -> None:
    """r0 is read and judged; r1, r2 and r3 are cut short and named, the role for another
    service among them, since its trust policy was not read either."""
    _, code, report = reports["r0_fan_r123"]
    assert code == 0
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.r0")]
    assert _gaps(report) == [
        (
            "r0_fan_r123.json",
            "warning",
            f"the AgentCore role rules were not evaluated for 3 IAM roles {_BUDGET}: "
            "aws_iam_role.r1, aws_iam_role.r2, aws_iam_role.r3",
        )
    ]


def test_with_an_agent_every_role_cut_short_has_a_row_and_no_gap(
    reports: dict[str, Any],
) -> None:
    """The runtime may gain each role whose trust policy was not read, so the analysis
    gives each a row of its own, the one it runs as and the two others; none is named
    again in the gap."""
    _, code, report = reports["agent_fan_z123"]
    # Exit 2 as before this change: the budget ran out on an input with an agent
    assert code == 2
    errors = {error["code"] for error in report["coverage"]["errors"]}
    assert errors == {"agentcore.resolution_truncated"}
    rows = {
        row["address"]
        for row in report["not_evaluable"]
        if row["kind"] == "role" and row["reason"] == "trust_policy_opaque"
    }
    assert rows == {"aws_iam_role.z1", "aws_iam_role.z2", "aws_iam_role.z3"}
    assert ("AGENTCORE_ROLE_NOT_EVALUABLE", "aws_iam_role.z2") in _judged(report)
    assert _gaps(report) == []


# -- A trust policy larger than the policy reader reads ------------------------------------


def _template(trusts: dict[str, Any]) -> dict[str, Any]:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            name: {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}
            for name, trust in trusts.items()
        },
    }


_CAPPED = _trust([SERVICE, "x" * 3000])
_SIZE = (
    "whose trust policy is larger than the scanner reads: Capped (statement 0 "
    "Principal.Service holds a value of size 3000, the cap is 2048)"
)


def test_a_trust_policy_over_the_value_cap_is_named_and_strict_gives_2(tmp_path: Path) -> None:
    """The role's only gap: the default exit code stays, ``--strict`` gives 2 for it."""
    path = tmp_path / "capped.json"
    path.write_text(json.dumps(_template({"Capped": _CAPPED})), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _judged(report)) == (0, [])
    message = f"the AgentCore role rules were not evaluated for 1 IAM role {_SIZE}"
    assert [(gap["code"], gap["message"]) for gap in report["coverage"]["gaps"]] == [
        (ROLES_NOT_READ, message)
    ]
    assert _scan(path, tmp_path / "strict.json", "-f", "json", "--strict") == 2


def test_a_value_just_under_the_cap_is_read(tmp_path: Path) -> None:
    path = tmp_path / "read.json"
    path.write_text(json.dumps(_template({"R": _trust([SERVICE, "x" * 2000])})), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "R")]


def _choices(count: int) -> dict[str, Any]:
    """A template whose only service principal joins ``count`` pieces, each an ``Fn::If``
    of two texts: 2 ** count combinations, every one stated by the template."""
    pieces = [{"Fn::If": [f"C{i}", "a", "b"]} for i in range(count)]
    data = _template({"R": _trust({"Fn::Join": ["", pieces]})})
    data["Parameters"] = {"P": {"Type": "String"}}
    data["Conditions"] = {f"C{i}": {"Fn::Equals": [{"Ref": "P"}, str(i)]} for i in range(count)}
    return data


def test_a_value_with_more_choices_than_are_followed_is_named(tmp_path: Path) -> None:
    """The value is unknown, so the first half of the gate says yes and the role pass no:
    the role is named by the second half. Four choices (16 combinations) are followed."""
    path = tmp_path / "choices.json"
    path.write_text(json.dumps(_choices(5)), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _judged(report)) == (0, [])
    assert [message for _, _, message in _gaps(report)] == [
        "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy holds "
        "a value with more Fn::If combinations than the scanner follows: R (Fn::Join)"
    ]
    path.write_text(json.dumps(_choices(4)), encoding="utf-8")
    assert _gaps(_report(path, tmp_path)[1]) == []


def test_choices_that_cannot_let_the_service_in_are_not_named(tmp_path: Path) -> None:
    """The same value in a condition of a role for another service, beside a role that
    admits the input: the trust policy was read, and lets the service in whatever the
    value is, so nothing is named."""
    data = _choices(5)
    joined = data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    lambda_trust = _trust("lambda.amazonaws.com")
    lambda_trust["Statement"][0]["Condition"] = {
        "StringEquals": {"aws:SourceAccount": joined["Principal"]["Service"]}
    }
    data["Resources"] = {
        name: {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}
        for name, trust in {"Ok": _trust(SERVICE), "Lambda": lambda_trust}.items()
    }
    path = tmp_path / "condition.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "Ok")]


def test_the_value_cap_is_named_after_the_first_half_said_yes(tmp_path: Path) -> None:
    """A principal that only may be the service makes the first half say yes and the role
    pass no; the role over the cap is then named by the second half."""
    maybe = _trust({"Ref": "Svc"})
    data = _template({"Capped": _CAPPED, "Maybe": maybe})
    data["Parameters"] = {"Svc": {"Type": "String"}}
    path = tmp_path / "maybe.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _judged(report)) == (0, [])
    assert [message for _, _, message in _gaps(report)] == [
        f"the AgentCore role rules were not evaluated for 1 IAM role {_SIZE}"
    ]


def test_two_inputs_in_one_scan_each_name_their_own_roles(
    reports: dict[str, Any], tmp_path: Path
) -> None:
    """A plan whose role cut short follows the role that admits it, and a template whose
    capped role sits beside one that admits it: each input is admitted and files its own
    gap, under its own name, with its own cause."""
    plan, _, _ = reports["ok_fan_z"]
    both = tmp_path / "both"
    both.mkdir()
    (both / "ok_fan_z.json").write_bytes(plan.read_bytes())
    template = _template({"Capped": _CAPPED, "Ok": _trust(SERVICE)})
    (both / "template.json").write_text(json.dumps(template), encoding="utf-8")
    code, report = _report(both, tmp_path)
    assert code == 0
    assert _judged(report) == [
        ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "Ok"),
        ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.ok"),
    ]
    assert sorted(_gaps(report)) == [
        (
            "ok_fan_z.json",
            "warning",
            f"the AgentCore role rules were not evaluated for 1 IAM role {_BUDGET}: aws_iam_role.z",
        ),
        (
            "template.json",
            "warning",
            f"the AgentCore role rules were not evaluated for 1 IAM role {_SIZE}",
        ),
    ]


# -- Each limit with its own roles ---------------------------------------------------------


def _limited_by_service(document: object, *_args: object, **_kwargs: object) -> object:
    """A limit whose message names which of two services the trust policy holds."""
    raise MatchLimitError("limit one" if "one.amazonaws.com" in repr(document) else "limit two")


def test_each_limit_is_stated_with_its_own_roles_within_twenty_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No real input was found whose trust question meets a limit, so the evaluator is
    stubbed as in ``test_roles_not_read``: 15 roles meet one limit and 10 another."""
    monkeypatch.setattr(roles, "trust", _limited_by_service)
    trusts = {f"One{i:02d}": _trust("one.amazonaws.com") for i in range(15)}
    trusts.update({f"Two{i:02d}": _trust("two.amazonaws.com") for i in range(10)})
    path = tmp_path / "limits.json"
    path.write_text(json.dumps(_template(trusts)), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert code == 0
    ones = ", ".join(f"One{i:02d}" for i in range(15))
    twos = ", ".join(f"Two{i:02d}" for i in range(5))
    assert [message for _, _, message in _gaps(report)] == [
        "the AgentCore role rules were not evaluated for 25 IAM roles whose trust policy "
        f"raised a question that met a limit of the IAM evaluator: {ones} (limit one); "
        f"{twos} (limit two) and 5 more"
    ]


def test_exactly_twenty_roles_are_all_named_and_twenty_one_count_one_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(roles, "trust", _limited_by_service)
    for count, tail in ((20, ""), (21, " and 1 more")):
        trusts = {f"One{i:02d}": _trust("one.amazonaws.com") for i in range(count)}
        path = tmp_path / f"limits{count}.json"
        path.write_text(json.dumps(_template(trusts)), encoding="utf-8")
        names = ", ".join(f"One{i:02d}" for i in range(20))
        assert [message for _, _, message in _gaps(_report(path, tmp_path)[1])] == [
            f"the AgentCore role rules were not evaluated for {count} IAM roles whose trust "
            f"policy raised a question that met a limit of the IAM evaluator: {names} "
            f"(limit one){tail}"
        ]


# -- One rule for every limit: named only where the service may be among the principals ---


_LONG_CONDITION = {"StringEquals": {"aws:SourceArn": "x" * 3000}}


def _lambda_trust() -> dict[str, Any]:
    trust = _trust("lambda.amazonaws.com")
    trust["Statement"][0]["Condition"] = _LONG_CONDITION
    return trust


def _one_role_plan(trust: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(trust)
    entry = {"address": "aws_iam_role.r", "mode": "managed", "type": "aws_iam_role", "name": "r"}
    values = {"name": "r", "assume_role_policy": text}
    change = {
        "actions": ["create"],
        "before": None,
        "after": values,
        "after_unknown": {"arn": True},
    }
    expressions = {"assume_role_policy": {"constant_value": text}}
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "root_module": {"resources": [{**entry, "values": values, "sensitive_values": {}}]}
        },
        "resource_changes": [{**entry, "change": change}],
        "configuration": {"root_module": {"resources": [{**entry, "expressions": expressions}]}},
    }


def _three_forms(tmp: Path, name: str, trust: dict[str, Any]) -> list[Path]:
    """The role ``r`` with ``trust`` as a template, a plan and Terraform source."""
    template = tmp / f"{name}_template.json"
    template.write_text(json.dumps(_template({"R": trust})), encoding="utf-8")
    plan = tmp / f"{name}_plan.json"
    plan.write_text(json.dumps(_one_role_plan(trust)), encoding="utf-8")
    source = tmp / f"{name}_tf"
    source.mkdir()
    (source / "main.tf").write_text(
        'resource "aws_iam_role" "r" {\n  name = "r"\n'
        f"  assume_role_policy = jsonencode({json.dumps(trust)})\n}}\n",
        encoding="utf-8",
    )
    return [template, plan, source]


def test_a_long_condition_value_of_a_role_for_another_service_is_not_named(
    tmp_path: Path,
) -> None:
    """The value cap leaves the document unread, but its principals can be read: a Lambda
    role is not named, in any form, and ``--strict`` keeps exit 0."""
    for path in _three_forms(tmp_path, "lambda", _lambda_trust()):
        code, report = _report(path, tmp_path)
        assert (code, _gaps(report), _judged(report)) == (0, [], []), path.name
        assert _scan(path, tmp_path / "strict.json", "-f", "json", "--strict") == 0, path.name


def test_a_long_value_beside_the_service_is_named_in_every_form(tmp_path: Path) -> None:
    for path in _three_forms(tmp_path, "capped", _CAPPED):
        code, report = _report(path, tmp_path)
        assert code == 0
        assert [message.split(":")[0] for _, _, message in _gaps(report)] == [
            "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy "
            "is larger than the scanner reads"
        ], path.name


def test_a_trust_policy_the_input_leaves_open_is_not_named(tmp_path: Path) -> None:
    """A parameter is not a limit of the scanner (amendment A14)."""
    data = _template({"R": {"Ref": "Doc"}})
    data["Parameters"] = {"Doc": {"Type": "String"}}
    path = tmp_path / "open.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, report["coverage"]["gaps"]) == (0, [])


def _whole_choices(count: int) -> dict[str, Any]:
    """A trust policy that is one Fn::Join string over ``count`` Fn::If, each way of which
    names the service: the document is unread as a whole past the cap."""
    head = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"'
        + SERVICE
        + '"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"'
    )
    pieces = [{"Fn::If": [f"C{i}", f"p{i}a", f"p{i}b"]} for i in range(count)]
    data = _template({"R": {"Fn::Join": ["", [head, *pieces, '"}}}]}']]}})
    data["Parameters"] = {f"P{i}": {"Type": "String", "Default": "a"} for i in range(count)}
    data["Conditions"] = {f"C{i}": {"Fn::Equals": [{"Ref": f"P{i}"}, "a"]} for i in range(count)}
    return data


def test_a_trust_document_unread_past_the_choices_is_named_and_under_it_judged(
    tmp_path: Path,
) -> None:
    path = tmp_path / "whole.json"
    path.write_text(json.dumps(_whole_choices(5)), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _judged(report)) == (0, [])
    assert [message for _, _, message in _gaps(report)] == [
        "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy holds "
        "a value with more Fn::If combinations than the scanner follows: R (Fn::Join)"
    ]
    # Under the cap the trust policy is a choice of 16 documents, which is named as such
    path.write_text(json.dumps(_whole_choices(4)), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _judged(report)) == (0, [])
    assert [message for _, _, message in _gaps(report)] == [_CHOICE]


def test_an_execution_role_with_a_limit_in_a_condition_is_judged_and_not_named(
    tmp_path: Path,
) -> None:
    """The first statement lets the service in, so the role is an execution role and
    judged; the choices in the condition of its second statement, for Lambda, are no
    reason to name it."""
    data = _choices(5)
    joined = data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    trust = _trust(SERVICE)
    lambda_trust = _trust("lambda.amazonaws.com")
    lambda_trust["Statement"][0]["Condition"] = {
        "StringEquals": {"aws:SourceAccount": joined["Principal"]["Service"]}
    }
    trust["Statement"].append(lambda_trust["Statement"][0])
    data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"] = trust
    path = tmp_path / "execution.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "R")]


def test_a_long_condition_value_is_not_named_after_the_first_half_said_yes(
    tmp_path: Path,
) -> None:
    """A principal that only may be the service sends the gate to its second half, which
    reads the Lambda role over the value cap the same way: not named."""
    data = _template({"Lambda": _lambda_trust(), "Maybe": _trust({"Ref": "Svc"})})
    data["Parameters"] = {"Svc": {"Type": "String"}}
    path = tmp_path / "maybe_lambda.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report), _judged(report)) == (0, [], [])


# -- A conditional Deny may not apply (FINAL-FIX-B3, third round) ---------------------------


def _deny_trust(denied: str, condition_value: str) -> dict[str, Any]:
    """Allow the service, and Deny ``denied`` under a condition on the source account."""
    trust = _trust(SERVICE)
    trust["Statement"].append(
        {
            "Effect": "Deny",
            "Principal": {"Service": denied},
            "Action": "sts:AssumeRole",
            "Condition": {"StringNotEquals": {"aws:SourceAccount": condition_value}},
        }
    )
    return trust


def test_a_deny_with_a_long_condition_does_not_rule_the_service_out(tmp_path: Path) -> None:
    for path in _three_forms(tmp_path, "deny", _deny_trust(SERVICE, "x" * 3000)):
        code, report = _report(path, tmp_path)
        assert code == 0
        assert [message.split(":")[0] for _, _, message in _gaps(report)] == [
            "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy "
            "is larger than the scanner reads"
        ], path.name


def test_the_controls_of_the_conditional_deny(tmp_path: Path) -> None:
    """A short condition is read, so the role is judged; a Deny of another service with a
    long condition leaves the service let in, so the role is named."""
    short = tmp_path / "short.json"
    short.write_text(
        json.dumps(_template({"R": _deny_trust(SERVICE, "123456789012")})), encoding="utf-8"
    )
    code, report = _report(short, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "R")]
    other = tmp_path / "other.json"
    other.write_text(
        json.dumps(_template({"R": _deny_trust("ec2.amazonaws.com", "x" * 3000)})), encoding="utf-8"
    )
    assert len(_gaps(_report(other, tmp_path)[1])) == 1


def test_a_single_statement_not_in_a_list_is_read(tmp_path: Path) -> None:
    trust = _lambda_trust()
    trust["Statement"] = trust["Statement"][0]
    path = tmp_path / "single.json"
    path.write_text(json.dumps(_template({"R": trust})), encoding="utf-8")
    assert _gaps(_report(path, tmp_path)[1]) == []


def test_a_not_principal_is_kept_when_the_principals_are_read(tmp_path: Path) -> None:
    """Every principal but Lambda: the service may be among them."""
    trust = _lambda_trust()
    statement = trust["Statement"][0]
    statement["NotPrincipal"] = statement.pop("Principal")
    path = tmp_path / "not_principal.json"
    path.write_text(json.dumps(_template({"R": trust})), encoding="utf-8")
    assert len(_gaps(_report(path, tmp_path)[1])) == 1


def test_a_recovered_trust_document_is_read_for_its_principals() -> None:
    """A trust policy known only from its aws_iam_policy_document (recovered, not rendered):
    a Lambda statement over the value cap is read for its principals and not named; the
    same with the service is."""
    from tests.test_agentcore.scope_support import scope_of
    from threatcode.ir import resolved as ir
    from threatcode.ir._build import Unknowns, parse_policy_json
    from threatcode.ir.attributes import Resolution
    from threatcode.ir.policy_documents import RecoveredDocument
    from threatcode.parsers.base import ParsedResource

    def may_name(service: str) -> bool:
        trust = _lambda_trust()
        trust["Statement"][0]["Principal"] = {"Service": service}
        stated = parse_policy_json(json.dumps(trust))
        assert stated is not None
        unknown = Unknowns("R").scalar(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN)
        role = ParsedResource(
            resource_type="aws_iam_role",
            address="R",
            name="R",
            provider="aws",
            properties={},
            resolution=Resolution(
                address="R",
                resolved=ir.MapValue((("assume_role_policy", unknown),)),
                recovered_policies={
                    ("assume_role_policy",): RecoveredDocument(
                        stated, "data.aws_iam_policy_document.t", "why"
                    )
                },
            ),
        )
        graph = scope_of([role], "terraform_plan")
        node = graph.get_node("R")
        assert node is not None
        assert roles.role_policy(node, ("assume_role_policy",), graph).document.over_limit
        return roles.may_name_the_service(node, graph)

    assert may_name("lambda.amazonaws.com") is False
    assert may_name(SERVICE) is True


def test_a_limit_met_while_reading_the_principals_does_not_rule_the_service_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(roles, "trust", _limited_by_service)
    path = tmp_path / "lambda.json"
    path.write_text(json.dumps(_template({"R": _lambda_trust()})), encoding="utf-8")
    assert len(_gaps(_report(path, tmp_path)[1])) == 1


# -- A choice between whole trust documents is named, not judged ---------------------------


def _choice(first: str, second: str, *, agent: bool = False) -> dict[str, Any]:
    """Role R whose trust policy is an Fn::If between a document for ``first`` without a
    source condition and one for ``second`` with one; with ``agent``, a runtime runs as R."""
    conditioned = _trust(second)
    conditioned["Statement"][0]["Condition"] = {
        "StringEquals": {"aws:SourceAccount": "123456789012"}
    }
    data = _template({"R": {"Fn::If": ["C", _trust(first), conditioned]}})
    data["Parameters"] = {"P": {"Type": "String", "Default": "a"}}
    data["Conditions"] = {"C": {"Fn::Equals": [{"Ref": "P"}, "a"]}}
    if agent:
        data["Resources"]["A"] = {
            "Type": "AWS::BedrockAgentCore::Runtime",
            "Properties": {
                "AgentRuntimeName": "a",
                "RoleArn": {"Fn::GetAtt": ["R", "Arn"]},
                "NetworkConfiguration": {"NetworkMode": "PUBLIC"},
                "AgentRuntimeArtifact": {
                    "ContainerConfiguration": {
                        "ContainerUri": "1.dkr.ecr.us-east-1.amazonaws.com/a:1"
                    }
                },
            },
        }
    return data


_CHOICE = (
    "the AgentCore role rules were not evaluated for 1 IAM role whose trust policy is a "
    "choice between documents (Fn::If), which is not judged: R"
)


def test_a_choice_between_trust_documents_is_named_when_one_may_let_the_service_in(
    tmp_path: Path,
) -> None:
    cases = {
        "both": (_choice(SERVICE, SERVICE), [_CHOICE]),
        "one": (_choice("lambda.amazonaws.com", SERVICE), [_CHOICE]),
        "none": (_choice("lambda.amazonaws.com", "ec2.amazonaws.com"), []),
    }
    for name, (data, expected) in cases.items():
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        code, report = _report(path, tmp_path)
        assert (code, _judged(report)) == (0, []), name
        assert [message for _, _, message in _gaps(report)] == expected, name


def test_the_same_document_on_both_branches_is_judged(tmp_path: Path) -> None:
    data = _template({"R": {"Fn::If": ["C", _trust(SERVICE), _trust(SERVICE)]}})
    data["Parameters"] = {"P": {"Type": "String", "Default": "a"}}
    data["Conditions"] = {"C": {"Fn::Equals": [{"Ref": "P"}, "a"]}}
    path = tmp_path / "same.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report), report.get("not_evaluable", [])) == (0, [], [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "R")]


def test_an_agent_on_a_choice_of_trust_documents_gets_a_row_and_no_gap(tmp_path: Path) -> None:
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(_choice(SERVICE, SERVICE, agent=True)), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert code == 0
    assert [
        (row["address"], row["reason"], row["reason_class"]) for row in report["not_evaluable"]
    ] == [("R", "trust_policy_opaque", "outside_the_input")]
    assert report["not_evaluable"][0]["detail"].endswith(
        "the trust policy is a choice between documents (Fn::If), which the AgentCore role "
        "rules do not judge"
    )
    assert ("AGENTCORE_ROLE_NOT_EVALUABLE", "R") in _judged(report)
    assert _gaps(report) == []


def test_branches_that_write_one_document_two_ways_are_judged(tmp_path: Path) -> None:
    """A list of one value and the value itself are the same document to IAM."""
    listed = _trust([SERVICE])
    listed["Statement"][0]["Action"] = ["sts:AssumeRole"]
    data = _template({"R": {"Fn::If": ["C", _trust(SERVICE), listed]}})
    data["Parameters"] = {"P": {"Type": "String", "Default": "a"}}
    data["Conditions"] = {"C": {"Fn::Equals": [{"Ref": "P"}, "a"]}}
    path = tmp_path / "two_ways.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "R")]


def test_a_choice_that_names_no_service_is_not_named_beside_a_role_that_admits_the_input(
    tmp_path: Path,
) -> None:
    data = _choice("lambda.amazonaws.com", "ec2.amazonaws.com")
    data["Resources"]["Ok"] = {
        "Type": "AWS::IAM::Role",
        "Properties": {"AssumeRolePolicyDocument": _trust(SERVICE)},
    }
    path = tmp_path / "beside.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert (code, _gaps(report)) == (0, [])
    assert _judged(report) == [("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "Ok")]


def test_a_single_statement_not_in_a_list_is_read_in_a_plan_and_in_source(
    tmp_path: Path,
) -> None:
    trust = _lambda_trust()
    trust["Statement"] = trust["Statement"][0]
    for path in _three_forms(tmp_path, "single", trust):
        code, report = _report(path, tmp_path)
        assert (code, _gaps(report)) == (0, []), path.name


# -- Fourth round: an empty condition, a hop into a choice, the rest of the choice rule ----


def _carried(deny: dict[str, Any]) -> dict[str, Any]:
    """Allow the service, ``deny``, and a Lambda statement whose condition value is over
    the cap, which leaves the document unread and its principals to be read."""
    trust = _trust(SERVICE)
    trust["Statement"].append(deny)
    trust["Statement"].append(_lambda_trust()["Statement"][0])
    return trust


def test_a_deny_with_an_empty_condition_applies_always(tmp_path: Path) -> None:
    """An empty Condition holds always, so the Deny keeps the service out: not named; nor
    is it with no Condition at all."""
    for name, extra in (("empty", {"Condition": {}}), ("none", {})):
        deny = {
            "Effect": "Deny",
            "Principal": {"Service": SERVICE},
            "Action": "sts:AssumeRole",
            **extra,
        }
        template, plan, _ = _three_forms(tmp_path, f"deny_{name}", _carried(deny))
        for path in (template, plan):
            code, report = _report(path, tmp_path)
            assert (code, _gaps(report)) == (0, []), (name, path.name)


def _hop_template() -> dict[str, Any]:
    """Runtime A runs as Hop, whose policy may assume R; R's trust policy is a choice
    between two documents that both let Hop in."""
    hop_arn = {"Fn::GetAtt": ["Hop", "Arn"]}
    conditioned = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": hop_arn},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
            }
        ],
    }
    plain = json.loads(json.dumps(conditioned))
    del plain["Statement"][0]["Condition"]
    data = _choice(SERVICE, SERVICE, agent=True)
    data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"] = {
        "Fn::If": ["C", plain, conditioned]
    }
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": {"Fn::GetAtt": ["R", "Arn"]},
            }
        ],
    }
    data["Resources"]["Hop"] = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": _trust(SERVICE),
            "Policies": [{"PolicyName": "hop", "PolicyDocument": assume}],
        },
    }
    data["Resources"]["A"]["Properties"]["RoleArn"] = hop_arn
    return data


def test_a_choice_of_trust_documents_gained_by_a_hop_says_only_that_it_was_not_judged(
    tmp_path: Path,
) -> None:
    path = tmp_path / "hop.json"
    path.write_text(json.dumps(_hop_template()), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert code == 0
    (radius,) = report["agent_blast_radius"]
    assert radius["roles"] == ["Hop", "R"]
    assert [(entry["capability"], entry["role"]) for entry in radius["reach"]] == [
        ("sts.assume", "Hop")
    ]
    assert [(row["address"], row["reason"]) for row in report["not_evaluable"]] == [
        ("R", "trust_policy_opaque")
    ]
    (finding,) = [
        threat
        for threat in report["threats"]
        if threat["rule_id"] == "AGENTCORE_ROLE_NOT_EVALUABLE"
    ]
    assert finding["description"] == (
        "The trust policy of the role R is a choice between documents (Fn::If), which the "
        "AgentCore role rules do not judge. What the role allows was worked out, and the "
        "paths of the agents that run as it or gain it are listed."
    )
    assert "says nothing" not in finding["description"]
    assert _gaps(report) == []


def test_a_choice_with_more_ways_than_are_followed_is_named(tmp_path: Path) -> None:
    """One document holds seven choices of its own (128 ways), so the ways are not
    followed: the choice is named although no way was read."""
    choices = {f"aws:k{i}": {"Fn::If": [f"C{i}", f"v{i}a", f"v{i}b"]} for i in range(7)}
    lambda_trust = _trust("lambda.amazonaws.com")
    lambda_trust["Statement"][0]["Condition"] = {"StringEquals": choices}
    data = _choice("lambda.amazonaws.com", "ec2.amazonaws.com")
    data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"] = {
        "Fn::If": ["C", lambda_trust, _trust("ec2.amazonaws.com")]
    }
    data["Parameters"].update({f"P{i}": {"Type": "String", "Default": "a"} for i in range(7)})
    data["Conditions"].update({f"C{i}": {"Fn::Equals": [{"Ref": f"P{i}"}, "a"]} for i in range(7)})
    ok = _trust(SERVICE)
    ok["Statement"].append(_trust("ec2.amazonaws.com")["Statement"][0])
    data["Resources"]["Ok"] = {
        "Type": "AWS::IAM::Role",
        "Properties": {"AssumeRolePolicyDocument": ok},
    }
    path = tmp_path / "many_ways.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    code, report = _report(path, tmp_path)
    assert code == 0
    assert [message for _, _, message in _gaps(report)] == [_CHOICE]


def test_a_choice_is_named_once_whatever_else_it_holds(tmp_path: Path) -> None:
    """One document of the choice also holds a value of five Fn::If (more than are
    followed): the role is named for the choice and for nothing else."""
    joined = {"Fn::Join": ["", [{"Fn::If": [f"C{i}", f"v{i}a", f"v{i}b"]} for i in range(5)]]}
    first = _trust(SERVICE)
    first["Statement"][0]["Condition"] = {"StringEquals": {"aws:SourceAccount": joined}}
    data = _choice(SERVICE, SERVICE)
    data["Resources"]["R"]["Properties"]["AssumeRolePolicyDocument"] = {
        "Fn::If": ["C", first, _trust("lambda.amazonaws.com")]
    }
    data["Parameters"].update({f"P{i}": {"Type": "String", "Default": "a"} for i in range(5)})
    data["Conditions"].update({f"C{i}": {"Fn::Equals": [{"Ref": f"P{i}"}, "a"]} for i in range(5)})
    path = tmp_path / "once.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert [message for _, _, message in _gaps(_report(path, tmp_path)[1])] == [_CHOICE]


def test_a_choice_whose_ways_cannot_all_be_read_may_let_the_service_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Too many ways, a way that cannot be read, a way whose question meets a limit: each
    leaves the service possibly let in."""
    from threatcode.iam.policy import OpaquePolicy, load_policy
    from threatcode.models.threat import PolicyProvenance

    lambda_only = load_policy(_trust("lambda.amazonaws.com"), source="R#t")
    base = roles.RolePolicy("R#t", PolicyProvenance.RENDERED, lambda_only)
    assert (
        roles.a_choice_may_name_the_service(
            dataclasses.replace(base, alternatives=(lambda_only, lambda_only))
        )
        is False
    )
    assert (
        roles.a_choice_may_name_the_service(dataclasses.replace(base, too_many_ways=True)) is True
    )
    assert (
        roles.a_choice_may_name_the_service(
            dataclasses.replace(base, alternatives=(lambda_only, OpaquePolicy("unread", "R#t")))
        )
        is True
    )
    monkeypatch.setattr(roles, "trust", _limited_by_service)
    assert (
        roles.a_choice_may_name_the_service(
            dataclasses.replace(base, alternatives=(lambda_only, lambda_only))
        )
        is True
    )


def test_a_choice_is_not_named_again_for_a_limit_its_union_met(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The role pass asks its question of the documents together and meets a limit (the
    evaluator stubbed as in ``test_roles_not_read``); the choice is named once, as such."""
    from threatcode.iam import assembly

    monkeypatch.setattr(assembly, "trust", _limited_by_service)
    path = tmp_path / "choice_limited.json"
    path.write_text(json.dumps(_choice(SERVICE, SERVICE)), encoding="utf-8")
    assert [message for _, _, message in _gaps(_report(path, tmp_path)[1])] == [_CHOICE]

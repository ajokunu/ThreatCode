"""The role-only gate on the ways an input can write the AgentCore service principal.

Amendment A29 C1 of plans/port-1.0.0.md: the gate first reads the trust policies of the
roles alone (``access_scope.may_hold_execution_role``) and leaves the answer to the role
pass on the resolved input (``resolved_for_its_roles``) only where a role may name the
service. Its answer is the one the gate gave before (pinned here from ``4eaa5f54``): a
principal joined from parts opens it as text does, one that only may name the service
does not. Nothing reads the file's text for a word.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore.access_scope import holds_execution_role, may_hold_execution_role
from threatcode.iam import assembly, roles
from threatcode.iam.match import MatchLimitError
from threatcode.ir.attributes import Resolution
from threatcode.parsers import cloudformation, terraform_plan
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

SERVICE = "bedrock-agentcore.amazonaws.com"
_PARAMETERS = {
    "Parameters": {
        "Svc": {"Type": "String"},
        "SvcD": {"Type": "String", "Default": SERVICE},
    },
    "Conditions": {"On": {"Fn::Equals": [{"Ref": "Svc"}, "x"]}},
}


def _statement(principal: Any, effect: str = "Allow") -> dict[str, Any]:
    return {"Effect": effect, "Principal": principal, "Action": "sts:AssumeRole"}


def _role(*statements: dict[str, Any]) -> dict[str, Any]:
    trust = {"Version": "2012-10-17", "Statement": list(statements)}
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}


def _lambda_role() -> dict[str, Any]:
    return _role(_statement({"Service": "lambda.amazonaws.com"}))


# Each template, and whether the gate opens on it
TEMPLATES: dict[str, tuple[dict[str, Any], bool]] = {
    "joined": (
        {
            "R": _role(
                _statement({"Service": {"Fn::Join": ["", ["bedrock-agentcore", ".amazonaws.com"]]}})
            )
        },
        True,
    ),
    "joined_by_dots": (
        {
            "R": _role(
                _statement(
                    {"Service": {"Fn::Join": [".", ["bedrock-agentcore", "amazonaws", "com"]]}}
                )
            )
        },
        True,
    ),
    "substituted": (
        {
            "R": _role(
                _statement(
                    {"Service": {"Fn::Sub": ["${S}.amazonaws.com", {"S": "bedrock-agentcore"}]}}
                )
            )
        },
        True,
    ),
    "joined_in_a_list": (
        {
            "L": _lambda_role(),
            "R": _role(
                _statement(
                    {
                        "Service": [
                            "lambda.amazonaws.com",
                            {"Fn::Join": ["", ["bedrock-", "agentcore.amazonaws.com"]]},
                        ]
                    }
                )
            ),
        },
        True,
    ),
    # A Deny on another role's ARN: a value the input leaves open next to the service
    "deny_on_an_attribute": (
        {
            "O": _lambda_role(),
            "R": _role(
                _statement({"Service": SERVICE}),
                _statement({"AWS": {"Fn::GetAtt": ["O", "Arn"]}}, effect="Deny"),
            ),
        },
        True,
    ),
    # Under a condition the input leaves open, and in a branch of a choice: named all the same
    "condition_left_open": (
        {
            "R": _role(
                {
                    **_statement({"Service": SERVICE}),
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "Svc"}}},
                }
            )
        },
        True,
    ),
    "in_a_branch": (
        {"R": _role(_statement({"Service": {"Fn::If": ["On", SERVICE, "lambda.amazonaws.com"]}}))},
        True,
    ),
    "parameter": ({"R": _role(_statement({"Service": {"Ref": "Svc"}}))}, False),
    "parameter_with_default": ({"R": _role(_statement({"Service": {"Ref": "SvcD"}}))}, False),
    "substituted_parameter": (
        {"R": _role(_statement({"Service": {"Fn::Sub": "${Svc}.amazonaws.com"}}))},
        False,
    ),
    "lambda": ({"R": _lambda_role(), "S": _lambda_role()}, False),
}


def _template(name: str) -> dict[str, Any]:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        **_PARAMETERS,
        "Resources": TEMPLATES[name][0],
    }


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_a_template_opens_the_gate_as_before(name: str) -> None:
    text = json.dumps(_template(name))
    output = CloudFormationParser().parse_text(text, "template.json")
    assert (output.resolution is not None) is TEMPLATES[name][1]


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_the_first_half_never_says_no_where_the_role_pass_finds_an_execution_role(
    name: str,
) -> None:
    data = _template(name)
    text = json.dumps(data)
    plain = CloudFormationParser(resolve=False).parse_text(text, "template.json")
    types, roles = cloudformation._role_resolutions(plain, data, None)
    may = may_hold_execution_role("cloudformation", types, roles)
    forced = CloudFormationParser(resolve=True).parse_text(text, "template.json")
    assert may or not holds_execution_role(forced)


def test_a_yaml_template_with_short_forms_opens_the_gate() -> None:
    text = """
Resources:
  R:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: !Join ['', ['bedrock-agentcore', '.amazonaws.com']]
            Action: sts:AssumeRole
"""
    assert CloudFormationParser().parse_text(text, "template.yaml").resolution is not None


def _plan(policy: str, *, entry_type: object = "aws_iam_role") -> dict[str, Any]:
    values = {"name": "r", "assume_role_policy": policy}
    entry: dict[str, Any] = {
        "address": "aws_iam_role.r",
        "mode": "managed",
        "name": "r",
        "type": entry_type,
        "values": values,
    }
    change = {"actions": ["create"], "before": None, "after": values, "after_unknown": {}}
    return {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": [entry]}},
        "resource_changes": [
            {
                "address": "aws_iam_role.r",
                "mode": "managed",
                "type": "aws_iam_role",
                "name": "r",
                "change": change,
            }
        ],
        "configuration": {"root_module": {}},
    }


def _trust(principal: Any) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [_statement(principal)]})


def test_a_plan_that_escapes_the_principal_opens_the_gate() -> None:
    """The policy is read as JSON, never searched as text: an escape names the service."""
    policy = _trust({"Service": SERVICE}).replace("bedrock", "\\u0062edrock")
    assert SERVICE not in policy
    data = _plan(policy)
    assert TerraformPlanParser().parse(data, "plan.json").resolution is not None


@pytest.mark.parametrize(
    ("principal", "opens"),
    [
        ({"Service": SERVICE}, True),
        ({"Service": ["lambda.amazonaws.com", SERVICE]}, True),
        ({"Service": "lambda.amazonaws.com"}, False),
        ("*", False),
    ],
)
def test_a_plan_opens_the_gate_as_before(principal: Any, opens: bool) -> None:
    data = _plan(_trust(principal))
    assert (TerraformPlanParser().parse(data, "plan.json").resolution is not None) is opens
    plain = TerraformPlanParser(resolve=False).parse(data, "plan.json")
    planned = terraform_plan.TerraformPlanParser()._collect_planned(data, [])
    types, roles = terraform_plan._role_resolutions(data, planned, plain.resources, [], None)
    forced = TerraformPlanParser(resolve=True).parse(data, "plan.json")
    may = may_hold_execution_role("terraform_plan", types, roles)
    assert may or not holds_execution_role(forced)


_TERRAFORM_ROLE = """
resource "aws_iam_role" "r" {
  COUNT
  name = "r"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = { Service = PRINCIPAL }, Action = "sts:AssumeRole"
    }]
  })
}
"""


@pytest.mark.parametrize(
    ("principal", "count", "opens"),
    [
        ('join(".", ["bedrock-agentcore", "amazonaws", "com"])', "", True),
        (f'["lambda.amazonaws.com", "{SERVICE}"]', "", True),
        # A block a variable default leaves out is read all the same
        (f'"{SERVICE}"', "count = var.on ? 1 : 0", True),
        ("var.service", "", False),
        ('"lambda.amazonaws.com"', "", False),
    ],
)
def test_a_terraform_file_opens_the_gate_as_before(
    tmp_path: Path, principal: str, count: str, opens: bool
) -> None:
    text = _TERRAFORM_ROLE.replace("PRINCIPAL", principal).replace("COUNT", count)
    variables = 'variable "on" {\n  default = false\n}\nvariable "service" {\n  default = "x"\n}\n'
    (tmp_path / "main.tf").write_text(variables + text, "utf-8")
    output = TerraformHCLParser().parse_directory(tmp_path)
    assert (output.resolution is not None) is opens


# -- The answers of the first half, each the role pass's own (``may_trust_the_service``) -------


def _halves(
    data: dict[str, Any], budget: int | None = None
) -> tuple[bool, bool, dict[str, Resolution]]:
    """The first half's answer, the second half's, and the roles the first half read."""
    text = json.dumps(data)
    plain = CloudFormationParser(resolve=False, budget_limit=budget).parse_text(text, "t.json")
    types, roles = cloudformation._role_resolutions(plain, data, budget)
    forced = CloudFormationParser(resolve=True, budget_limit=budget).parse_text(text, "t.json")
    first = may_hold_execution_role("cloudformation", types, roles)
    return first, holds_execution_role(forced), roles


def _one_role(trust: Any) -> dict[str, Any]:
    role = {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}
    return {"AWSTemplateFormatVersion": "2010-09-09", **_PARAMETERS, "Resources": {"R": role}}


_NAMES_THE_SERVICE = _one_role(
    {"Version": "2012-10-17", "Statement": [_statement({"Service": SERVICE})]}
)


def test_a_role_the_budget_cuts_short_is_no_execution_role_to_either_half() -> None:
    """The pass reads the trust policy of a role cut short as opaque, which names nothing."""
    resolved = CloudFormationParser(resolve=True).parse_text(json.dumps(_NAMES_THE_SERVICE), "t")
    assert resolved.resolution is not None
    cut = []
    for budget in range(resolved.resolution.steps + 1):
        first, second, roles = _halves(_NAMES_THE_SERVICE, budget)
        if roles["R"].truncated or roles["R"].unresolved is not None:
            cut.append(budget)
            assert (first, second) == (False, False), budget
    assert cut
    assert _halves(_NAMES_THE_SERVICE)[:2] == (True, True)


def test_an_opaque_trust_policy_is_no_execution_role_to_either_half() -> None:
    assert _halves(_one_role("not json {"))[:2] == (False, False)


def test_a_question_that_meets_a_limit_is_no_execution_role_to_either_half(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both halves ask the evaluator the same question of the same document."""

    def limited(*_args: object, **_kwargs: object) -> object:
        raise MatchLimitError("the comparisons of this query need more steps than its budget")

    assert _halves(_NAMES_THE_SERVICE)[:2] == (True, True)
    # The role pass asks in ``iam.assembly``, the first half in ``iam.roles``
    monkeypatch.setattr(assembly, "trust", limited)
    monkeypatch.setattr(roles, "trust", limited)
    assert _halves(_NAMES_THE_SERVICE)[:2] == (False, False)


def test_a_trust_policy_whose_answer_is_unknown_and_names_the_service_opens_the_gate() -> None:
    """The condition of the statement is unknown as a whole: the answer for the service is
    unknown, and the pass, asking again without the condition, finds it named."""
    statement = {**_statement({"Service": SERVICE}), "Condition": {"Ref": "Svc"}}
    data = _one_role({"Version": "2012-10-17", "Statement": [statement]})
    assert _halves(data)[:2] == (True, True)
    assert CloudFormationParser().parse_text(json.dumps(data), "t.json").resolution is not None


def test_a_trust_policy_that_lets_the_service_in_under_no_condition_closes_the_gate() -> None:
    data = _one_role({"Version": "2012-10-17", "Statement": [_statement({"Service": "x"})]})
    assert _halves(data)[:2] == (False, False)


def test_a_role_cut_short_does_not_answer_for_another_with_the_same_trust_policy() -> None:
    """Each trust policy is asked about once; a role cut short answers no without asking,
    so a role that holds the same trust policy in full is still asked."""
    service_role = _NAMES_THE_SERVICE["Resources"]["R"]
    data = {**_NAMES_THE_SERVICE, "Resources": {"A": service_role, "B": service_role}}
    _, _, roles = _halves(data)
    types = {"A": "aws_iam_role", "B": "aws_iam_role"}
    cut = {"A": replace(roles["A"], truncated=True), "B": roles["B"]}
    assert may_hold_execution_role("cloudformation", types, cut)
    assert not may_hold_execution_role("cloudformation", types, {"A": cut["A"]})

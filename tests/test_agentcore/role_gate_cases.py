"""The inputs of the role-only gate's invariant (``test_role_gate_invariant.py``).

Each writer puts one input under a directory and returns its path: a template (JSON or
YAML), a plan (``plan_*.json``) or a Terraform directory. They are the inputs of the sweeps
that checked the gate's first half against the gate of ``4eaa5f54``: the review of
FINAL-FIX-C1 (``cfn_*``, ``cfny_*``, ``tf_*``, ``plan_*``), the first builder's own
(``own_*``, the AgentCore service principal written in many ways, and the role-only
inputs of ``test_role_only_inputs``), and the forms found after it (``form_*``): a role
of a data source, a role whose block shares its address with another block, a trust
policy whose answer is unknown and that names the service all the same.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tests.test_agentcore import test_role_only_inputs as role_only

SERVICE = "bedrock-agentcore.amazonaws.com"
LAMBDA = "lambda.amazonaws.com"

Writer = Callable[[Path], Path]
CASES: dict[str, Writer] = {}


# -- Templates ---------------------------------------------------------------------------------


def statement(
    principal: Any,
    effect: str = "Allow",
    key: str = "Principal",
    action: Any = "sts:AssumeRole",
    condition: Any = None,
) -> dict[str, Any]:
    found: dict[str, Any] = {"Effect": effect, key: principal, "Action": action}
    if condition is not None:
        found["Condition"] = condition
    return found


def document(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def role(trust: Any, **extra: Any) -> dict[str, Any]:
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}, **extra}


def service_role(service: Any, **extra: Any) -> dict[str, Any]:
    return role(document(statement({"Service": service})), **extra)


LAMBDA_ROLE = service_role(LAMBDA)
_PARAMETERS = {
    "Svc": {"Type": "String"},
    "SvcD": {"Type": "String", "Default": SERVICE},
    "Env": {"Type": "String", "Default": "prod"},
}
_TOP = {
    "Parameters": _PARAMETERS,
    "Conditions": {"IsProd": {"Fn::Equals": [{"Ref": "Env"}, "prod"]}},
    "Mappings": {"M": {"svc": {"name": SERVICE}}},
}


def _json(name: str, data: Any) -> Writer:
    def write(root: Path) -> Path:
        path = root / name
        path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        return path

    return write


def _text(name: str, text: str) -> Writer:
    def write(root: Path) -> Path:
        path = root / name
        path.write_text(text, encoding="utf-8")
        return path

    return write


def _template(name: str, resources: dict[str, Any], **top: Any) -> None:
    data = {"AWSTemplateFormatVersion": "2010-09-09", **_TOP, "Resources": resources, **top}
    CASES[f"cfn_{name}"] = _json(f"cfn_{name}.json", data)


def _sub(text: str) -> dict[str, Any]:
    return {"Fn::Sub": text}


_SUFFIX = {"Ref": "AWS::URLSuffix"}
_SERVICE_BY_SUFFIX = _sub("bedrock-agentcore.${AWS::URLSuffix}")
_TEMPLATE_ROLES: dict[str, dict[str, Any]] = {
    "plain": {"R": service_role(SERVICE)},
    "upper": {"R": service_role("Bedrock-AgentCore.AmazonAWS.com")},
    "list": {"R": service_role([LAMBDA, SERVICE])},
    "svc_and_aws": {
        "R": role(
            document(statement({"Service": SERVICE, "AWS": "arn:aws:iam::123456789012:root"}))
        )
    },
    "join": {"R": service_role({"Fn::Join": ["", ["bedrock-agentcore.", _SUFFIX]]})},
    "join_parts": {
        "R": service_role({"Fn::Join": [".", ["bedrock-agentcore", "amazonaws", "com"]]})
    },
    "sub_suffix": {"R": service_role(_SERVICE_BY_SUFFIX)},
    "sub_param": {"R": service_role(_sub("${Svc}"))},
    "sub_paramd": {"R": service_role(_sub("${SvcD}"))},
    "sub_map": {"R": service_role({"Fn::Sub": ["${x}.amazonaws.com", {"x": "bedrock-agentcore"}]})},
    "ref_param": {"R": service_role({"Ref": "Svc"})},
    "ref_paramd": {"R": service_role({"Ref": "SvcD"})},
    "cond_stmt": {
        "R": role(
            document(
                statement(
                    {"Service": SERVICE},
                    condition={"StringEquals": {"aws:SourceAccount": "123456789012"}},
                )
            )
        )
    },
    "cond_ref": {
        "R": role(
            document(
                statement(
                    {"Service": SERVICE},
                    condition={"StringEquals": {"aws:SourceAccount": {"Ref": "Svc"}}},
                )
            )
        )
    },
    "if_principal": {"R": service_role({"Fn::If": ["IsProd", SERVICE, LAMBDA]})},
    "if_stmt": {
        "R": role(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Fn::If": ["IsProd", statement({"Service": SERVICE}), {"Ref": "AWS::NoValue"}]}
                ],
            }
        )
    },
    "if_doc": {
        "R": role(
            {
                "Fn::If": [
                    "IsProd",
                    document(statement({"Service": SERVICE})),
                    document(statement({"Service": LAMBDA})),
                ]
            }
        )
    },
    "if_role_condition": {"R": service_role(SERVICE, Condition="IsProd")},
    "findinmap": {"R": service_role({"Fn::FindInMap": ["M", "svc", "name"]})},
    "importvalue": {"R": service_role({"Fn::ImportValue": "SvcName"})},
    "select": {"R": service_role({"Fn::Select": [1, ["x", SERVICE]]})},
    "split_select": {"R": service_role({"Fn::Select": [0, {"Fn::Split": [",", SERVICE + ",x"]}]})},
    "as_string": {"R": role(json.dumps(document(statement({"Service": SERVICE}))))},
    "as_string_escaped": {
        "R": role(json.dumps(document(statement({"Service": SERVICE}))).replace("-", "\\u002d"))
    },
    "star": {"R": role(document(statement("*")))},
    "svc_star": {"R": service_role("*")},
    "aws_star": {"R": role(document(statement({"AWS": "*"})))},
    "notprincipal": {"R": role(document(statement({"Service": LAMBDA}, key="NotPrincipal")))},
    "notprincipal_svc": {"R": role(document(statement({"Service": SERVICE}, key="NotPrincipal")))},
    "deny_beside_allow": {
        "R": role(
            document(
                statement({"Service": SERVICE}, effect="Deny"),
                statement({"Service": [SERVICE, LAMBDA]}),
            )
        )
    },
    "deny_with_cond": {
        "R": role(
            document(
                statement(
                    {"Service": SERVICE},
                    effect="Deny",
                    condition={"StringNotEquals": {"aws:SourceAccount": "1"}},
                ),
                statement({"Service": SERVICE}),
            )
        )
    },
    "several": {
        "R": role(
            document(
                statement({"Service": LAMBDA}),
                statement({"Service": "ec2.amazonaws.com"}),
                statement({"Service": SERVICE}),
            )
        )
    },
    "stmt_object": {
        "R": role({"Version": "2012-10-17", "Statement": statement({"Service": SERVICE})})
    },
    "action_star": {"R": role(document(statement({"Service": SERVICE}, action="sts:*")))},
    "action_list": {
        "R": role(
            document(statement({"Service": SERVICE}, action=["sts:AssumeRole", "sts:TagSession"]))
        )
    },
    "notaction": {"R": role(document(statement({"Service": SERVICE}, action="x")))},
    "no_version": {"R": role({"Statement": [statement({"Service": SERVICE})]})},
    "empty_doc": {"R": role({})},
    "malformed_doc": {"R": role("not json {")},
    "doc_list": {"R": role([1, 2])},
    "props_string": {"R": {"Type": "AWS::IAM::Role", "Properties": "x"}},
    "props_list": {"R": {"Type": "AWS::IAM::Role", "Properties": [1]}},
    "no_props": {"R": {"Type": "AWS::IAM::Role"}},
    "getatt_principal": {
        "O": LAMBDA_ROLE,
        "R": role(
            document(
                statement({"AWS": {"Fn::GetAtt": ["O", "Arn"]}}), statement({"Service": SERVICE})
            )
        ),
    },
    "many_roles_last": {**{f"L{i}": LAMBDA_ROLE for i in range(60)}, "Z": service_role(SERVICE)},
    "many_roles_none": {f"L{i}": LAMBDA_ROLE for i in range(60)},
    "lambda_only": {"R": LAMBDA_ROLE},
    "type_space": {"R": {**service_role(SERVICE), "Type": "AWS::IAM::Role "}},
    "type_lower": {"R": {**service_role(SERVICE), "Type": "aws::iam::role"}},
    "type_if": {
        "R": {
            **service_role(SERVICE),
            "Type": {"Fn::If": ["IsProd", "AWS::IAM::Role", "AWS::IAM::Role"]},
        },
        "L": LAMBDA_ROLE,
    },
    "dup_service_key": {"R": role(document(statement({"service": SERVICE})))},
    "principal_list_of_dicts": {"R": role(document(statement([{"Service": SERVICE}])))},
    "svc_trailing_space": {"R": service_role(SERVICE + " ")},
    "cond_ifnovalue": {"R": service_role({"Fn::If": ["IsProd", SERVICE, {"Ref": "AWS::NoValue"}]})},
    "stack_and_role": {
        "N": {
            "Type": "AWS::CloudFormation::Stack",
            "Properties": {"TemplateURL": "https://x/y.json"},
        },
        "R": service_role(SERVICE),
    },
    "nested_stack_only_lambda": {
        "N": {
            "Type": "AWS::CloudFormation::Stack",
            "Properties": {"TemplateURL": "https://x/y.json"},
        },
        "R": LAMBDA_ROLE,
    },
}
for _name, _resources in _TEMPLATE_ROLES.items():
    _template(_name, _resources)

_SAM = "AWS::Serverless-2016-10-31"
_LANGUAGE = "AWS::LanguageExtensions"
_template("macro", {"R": service_role(SERVICE)}, Transform="MyMacro")
_template("macro_list", {"R": service_role(SERVICE)}, Transform=["MyMacro", _SAM])
_template(
    "foreach",
    {"Fn::ForEach::Roles": ["X", ["A", "B"], {"Role${X}": service_role(SERVICE)}]},
    Transform=_LANGUAGE,
)
_template(
    "foreach_lambda_plus",
    {
        "L": LAMBDA_ROLE,
        "Fn::ForEach::Roles": ["X", ["A"], {"Role${X}": service_role(_SERVICE_BY_SUFFIX)}],
    },
    Transform=_LANGUAGE,
)


def _function(**properties: Any) -> dict[str, Any]:
    body = {"Runtime": "python3.12", "Handler": "a.b", "CodeUri": "s3://b/k", **properties}
    return {"Type": "AWS::Serverless::Function", "Properties": body}


_ASSUMING = _function(AssumeRolePolicyDocument=document(statement({"Service": SERVICE})))
_template("sam_fn_assume", {"F": _ASSUMING}, Transform=_SAM)
_template("sam_fn_assume_plus_role", {"F": _ASSUMING, "R": LAMBDA_ROLE}, Transform=_SAM)
_template(
    "sam_role",
    {"F": _function(Role={"Fn::GetAtt": ["R", "Arn"]}), "R": service_role(SERVICE)},
    Transform=_SAM,
)


def _buckets() -> dict[str, Any]:
    tags = [
        {"Key": f"k{j}", "Value": {"Fn::Join": ["-", [{"Ref": "Env"}, str(j)]]}} for j in range(10)
    ]
    return {
        f"B{i}": {
            "Type": "AWS::S3::Bucket",
            "Properties": {"BucketName": _sub(f"b-${{AWS::AccountId}}-{i}"), "Tags": tags},
        }
        for i in range(400)
    }


_template("big_last", {**_buckets(), "Z": service_role(_SERVICE_BY_SUFFIX)})
_template("big_first", {"A": service_role(SERVICE), **_buckets()})

_YAML_HEAD = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Svc: {Type: String}
  SvcD: {Type: String, Default: bedrock-agentcore.amazonaws.com}
  Env: {Type: String, Default: prod}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Mappings:
  M:
    svc: {name: bedrock-agentcore.amazonaws.com}
Resources:
  R:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Action: sts:AssumeRole
            Principal:
              Service: """
_YAML_PRINCIPALS = {
    "sub": "!Sub 'bedrock-agentcore.${AWS::URLSuffix}'",
    "join": "!Join ['', [bedrock-agentcore., !Ref 'AWS::URLSuffix']]",
    "if": "!If [IsProd, bedrock-agentcore.amazonaws.com, lambda.amazonaws.com]",
    "map": "!FindInMap [M, svc, name]",
    "import": "!ImportValue Svc",
    "ref": "!Ref Svc",
    "refd": "!Ref SvcD",
    "plain": SERVICE,
    "quoted_escape": '"bedrock\\x2dagentcore.amazonaws.com"',
    "lambda": LAMBDA,
    "getattsub": "!Sub '${SvcD}'",
    "selectsplit": "!Select [0, !Split [',', 'bedrock-agentcore.amazonaws.com,x']]",
    "anchor": "&a bedrock-agentcore.amazonaws.com",
}
for _name, _principal in _YAML_PRINCIPALS.items():
    CASES[f"cfny_{_name}"] = _text(f"cfny_{_name}.yaml", _YAML_HEAD + _principal + "\n")
_TRUST_TEXT = json.dumps(document(statement({"Service": SERVICE})), separators=(",", ":"))
CASES["cfny_string_doc"] = _text(
    "cfny_string_doc.yaml",
    "Resources:\n  R:\n    Type: AWS::IAM::Role\n    Properties:\n"
    f"      AssumeRolePolicyDocument: |\n        {_TRUST_TEXT}\n",
)


# -- Terraform directories ---------------------------------------------------------------------


def _directory(name: str, files: dict[str, str]) -> None:
    def write(root: Path) -> Path:
        path = root / name
        for file, text in files.items():
            target = path / file
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        return path

    CASES[name] = write


def encoded(principal: str) -> str:
    """A trust policy as ``jsonencode`` of an object, with ``principal`` as the service."""
    return (
        'jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",'
        f'Action="sts:AssumeRole",Principal={{Service={principal}}}}}]}})'
    )


def hcl_role(name: str, trust: str, extra: str = "") -> str:
    return (
        f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n  {extra}\n'
        f"  assume_role_policy = {trust}\n}}\n"
    )


def _policy_document(principals: str, extra: str = "") -> str:
    return (
        'data "aws_iam_policy_document" "t" {\n  statement {\n'
        f'    actions = ["sts:AssumeRole"]\n{principals}{extra}  }}\n}}\n'
    )


def _principals(identifiers: str) -> str:
    return f'    principals {{\n      type = "Service"\n      identifiers = {identifiers}\n    }}\n'


_Q = f'"{SERVICE}"'
_LAMBDA_HCL = hcl_role("lam", encoded(f'"{LAMBDA}"'))
_DOCUMENT_ROLE = hcl_role("r", "data.aws_iam_policy_document.t.json")
_HEREDOC = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
    '"Principal":{"Service":"%s"},"Action":"sts:AssumeRole"}]}'
)
_COUNTED = 'resource "aws_iam_role" "r" {\n  %s\n  assume_role_policy = %s\n}\n'
_TERRAFORM: dict[str, dict[str, str]] = {
    "plain": {"main.tf": hcl_role("r", encoded(_Q))},
    "upper": {"main.tf": hcl_role("r", encoded('"Bedrock-AgentCore.amazonaws.com"'))},
    "list": {"main.tf": hcl_role("r", encoded(f'["{LAMBDA}","{SERVICE}"]'))},
    "var_default": {
        "main.tf": f'variable "svc" {{\n  default = "{SERVICE}"\n}}\n'
        + hcl_role("r", encoded("var.svc"))
    },
    "var_nodefault": {"main.tf": 'variable "svc" {}\n' + hcl_role("r", encoded("var.svc"))},
    "var_tfvars": {
        "main.tf": 'variable "svc" {}\n' + hcl_role("r", encoded("var.svc")),
        "terraform.tfvars": f"svc = {_Q}\n",
    },
    "local": {"main.tf": f"locals {{\n  svc = {_Q}\n}}\n" + hcl_role("r", encoded("local.svc"))},
    "local_doc": {
        "main.tf": f"locals {{\n  doc = {encoded(_Q)}\n}}\n" + hcl_role("r", "local.doc")
    },
    "format": {
        "main.tf": hcl_role("r", encoded('format("%s.amazonaws.com", "bedrock-agentcore")'))
    },
    "interp": {
        "main.tf": 'locals {\n  p = "bedrock-agentcore"\n}\n'
        + hcl_role("r", encoded('"${local.p}.amazonaws.com"'))
    },
    "join": {
        "main.tf": hcl_role("r", encoded('join(".", ["bedrock-agentcore","amazonaws","com"])'))
    },
    "dns_suffix": {
        "main.tf": 'data "aws_partition" "c" {}\n'
        + hcl_role("r", encoded('"bedrock-agentcore.${data.aws_partition.c.dns_suffix}"'))
    },
    "svc_principal_ds": {
        "main.tf": 'data "aws_service_principal" "s" {\n  service_name = "bedrock-agentcore"\n}\n'
        + hcl_role("r", encoded("data.aws_service_principal.s.name"))
    },
    "pdoc": {"main.tf": _policy_document(_principals(f"[{_Q}]")) + _DOCUMENT_ROLE},
    "pdoc_var": {
        "main.tf": f'variable "ids" {{\n  default = [{_Q}]\n}}\n'
        + _policy_document(_principals("var.ids"))
        + _DOCUMENT_ROLE
    },
    "pdoc_cond": {
        "main.tf": _policy_document(
            _principals(f"[{_Q}]"),
            '    condition {\n      test = "StringEquals"\n'
            '      variable = "aws:SourceAccount"\n      values = ["1"]\n    }\n',
        )
        + _DOCUMENT_ROLE
    },
    "pdoc_deny_lambda": {
        "main.tf": _policy_document(_principals(f'["{LAMBDA}"]')) + _DOCUMENT_ROLE
    },
    "pdoc_dynamic": {
        "main.tf": f"locals {{\n  svcs = [{_Q}]\n}}\n"
        + _policy_document(
            '    dynamic "principals" {\n      for_each = local.svcs\n      content {\n'
            '        type = "Service"\n        identifiers = [principals.value]\n      }\n    }\n'
        )
        + _DOCUMENT_ROLE
    },
    "heredoc": {"main.tf": hcl_role("r", "<<EOF\n" + _HEREDOC % SERVICE + "\nEOF")},
    "heredoc_indent": {"main.tf": hcl_role("r", "<<-EOF\n    " + _HEREDOC % SERVICE + "\n    EOF")},
    "heredoc_interp": {
        "main.tf": f'variable "svc" {{\n  default = "{SERVICE}"\n}}\n'
        + hcl_role("r", "<<EOF\n" + _HEREDOC % "${var.svc}" + "\nEOF")
    },
    "file": {
        "main.tf": hcl_role("r", 'file("${path.module}/trust.json")'),
        "trust.json": json.dumps(document(statement({"Service": SERVICE}))),
    },
    "templatefile": {
        "main.tf": hcl_role("r", f'templatefile("${{path.module}}/trust.tpl", {{svc = {_Q}}})'),
        "trust.tpl": _HEREDOC % "${svc}",
    },
    "for_each": {
        "main.tf": _COUNTED % ('for_each = toset(["a","b"])\n  name = each.key', encoded(_Q))
    },
    "for_each_value": {
        "main.tf": _COUNTED
        % (f'for_each = {{a = {_Q}, b = "{LAMBDA}"}}\n  name = each.key', encoded("each.value"))
    },
    "count": {"main.tf": _COUNTED % ('count = 2\n  name = "r${count.index}"', encoded(_Q))},
    "count_zero_var": {
        "main.tf": 'variable "n" {\n  default = 0\n}\n'
        + _COUNTED % ("count = var.n", encoded(_Q))
        + _LAMBDA_HCL
    },
    "count_zero_lit": {"main.tf": _COUNTED % ("count = 0", encoded(_Q)) + _LAMBDA_HCL},
    "count_unknown": {"main.tf": 'variable "n" {}\n' + _COUNTED % ("count = var.n", encoded(_Q))},
    "module": {
        "main.tf": f'module "m" {{\n  source = "./mod"\n  svc = {_Q}\n}}\n',
        "mod/main.tf": 'variable "svc" {}\n' + hcl_role("r", encoded("var.svc")),
    },
    "module_count": {
        "main.tf": 'module "m" {\n  source = "./mod"\n  count = 1\n}\n',
        "mod/main.tf": hcl_role("r", encoded(_Q)),
    },
    "module_plus_lambda": {
        "main.tf": _LAMBDA_HCL + 'module "m" {\n  source = "./mod"\n}\n',
        "mod/main.tf": hcl_role("r", encoded(_Q)),
    },
    "star": {
        "main.tf": hcl_role(
            "r",
            'jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",'
            'Action="sts:AssumeRole",Principal="*"}]})',
        )
    },
    "aws_star": {
        "main.tf": hcl_role(
            "r",
            'jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",'
            'Action="sts:AssumeRole",Principal={AWS="*"}}]})',
        )
    },
    "notprincipal": {
        "main.tf": hcl_role(
            "r",
            'jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",'
            f'Action="sts:AssumeRole",NotPrincipal={{Service="{LAMBDA}"}}}}]}})',
        )
    },
    "deny_allow": {
        "main.tf": hcl_role(
            "r",
            'jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",'
            f'Action="sts:AssumeRole",Principal={{Service={_Q}}}}},{{Effect="Allow",'
            f'Action="sts:AssumeRole",Principal={{Service=[{_Q},"{LAMBDA}"]}}}}]}})',
        )
    },
    "malformed": {"main.tf": hcl_role("r", '"not json"')},
    "empty": {"main.tf": hcl_role("r", '""')},
    "lambda_only": {"main.tf": _LAMBDA_HCL},
    "override": {
        "main.tf": _LAMBDA_HCL,
        "main_override.tf": 'resource "aws_iam_role" "lam" {\n'
        f"  assume_role_policy = {encoded(_Q)}\n}}\n",
    },
    "dup_blocks": {
        "a.tf": _COUNTED % ("count = 0", encoded(f'"{LAMBDA}"')),
        "b.tf": hcl_role("r", encoded(_Q)),
    },
    "many": {
        "main.tf": "".join(hcl_role(f"l{i}", encoded(f'"{LAMBDA}"')) for i in range(80))
        + hcl_role("z", encoded(_Q))
    },
    "big": {
        "main.tf": "".join(
            f'resource "aws_s3_bucket" "b{i}" {{\n  bucket = "b-{i}"\n  tags = {{ '
            + ", ".join(f'k{j} = "v{j}"' for j in range(10))
            + " }\n}\n"
            for i in range(400)
        )
        + hcl_role("z", encoded('"${local.p}.amazonaws.com"'))
        + 'locals {\n  p = "bedrock-agentcore"\n}\n'
    },
    "body_not_object": {
        "main.tf": 'resource "aws_iam_role" "r" "extra" {\n'
        f"  assume_role_policy = {encoded(_Q)}\n}}\n"
    },
}
for _name, _files in _TERRAFORM.items():
    _directory(f"tf_{_name}", _files)

_TRUST_JSON = json.dumps(document(statement({"Service": SERVICE})))
_directory(
    "tf_json_plain",
    {
        "main.tf.json": json.dumps(
            {"resource": {"aws_iam_role": {"r": {"assume_role_policy": _TRUST_JSON}}}}
        )
    },
)
_directory(
    "tf_json_var",
    {
        "main.tf.json": json.dumps(
            {
                "variable": {"svc": {"default": SERVICE}},
                "resource": {
                    "aws_iam_role": {"r": {"assume_role_policy": "${" + encoded("var.svc") + "}"}}
                },
            }
        )
    },
)
_directory(
    "tf_json_list_form",
    {
        "main.tf.json": json.dumps(
            {"resource": [{"aws_iam_role": [{"r": [{"assume_role_policy": _TRUST_JSON}]}]}]}
        )
    },
)


# -- Plans -------------------------------------------------------------------------------------


def trust_text(principal: Any) -> str:
    return json.dumps(document(statement({"Service": principal})))


def plan_entry(name: str, policy: Any, address: str | None = None) -> dict[str, Any]:
    return {
        "address": address if address is not None else f"aws_iam_role.{name}",
        "mode": "managed",
        "type": "aws_iam_role",
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "schema_version": 0,
        "values": {"name": name, "assume_role_policy": policy},
        "sensitive_values": {},
    }


def _change(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": entry.get("address"),
        "mode": "managed",
        "type": entry.get("type"),
        "name": entry.get("name"),
        "change": {
            "actions": ["create"],
            "before": None,
            "after": entry.get("values"),
            "after_unknown": {},
        },
    }


def _plan(
    name: str,
    entries: list[dict[str, Any]],
    configured: list[dict[str, Any]] | None = None,
    changes: list[dict[str, Any]] | None = None,
    child: list[dict[str, Any]] | None = None,
) -> None:
    root: dict[str, Any] = {"resources": entries}
    if child:
        root["child_modules"] = child
    data = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": root},
        "resource_changes": changes if changes is not None else [_change(e) for e in entries],
        "configuration": {"root_module": {"resources": configured or []}},
    }
    CASES[f"plan_{name}"] = _json(f"plan_{name}.json", data)


_LAMBDA_TRUST = trust_text(LAMBDA)
_plan("plain", [plan_entry("r", trust_text(SERVICE))])
_plan("upper", [plan_entry("r", trust_text("BEDROCK-AGENTCORE.amazonaws.com"))])
_plan("escaped", [plan_entry("r", trust_text(SERVICE).replace("-", "\\u002d"))])
_plan("list", [plan_entry("r", trust_text([LAMBDA, SERVICE]))])
_plan("lambda_only", [plan_entry("r", _LAMBDA_TRUST)])
_plan(
    "many",
    [plan_entry(f"l{i}", _LAMBDA_TRUST) for i in range(80)]
    + [plan_entry("z", trust_text(SERVICE))],
)
_plan("star", [plan_entry("r", json.dumps(document(statement("*"))))])
_plan("malformed", [plan_entry("r", "nope")])
_plan("pol_not_text", [plan_entry("r", {"Version": "2012-10-17"})])
_plan("type_not_text", [{**plan_entry("r", trust_text(SERVICE)), "type": 5}])
_plan("addr_not_text", [{**plan_entry("r", trust_text(SERVICE)), "address": 7}])
_plan(
    "type_missing",
    [{k: v for k, v in plan_entry("r", trust_text(SERVICE)).items() if k != "type"}],
)
_DOCUMENT_CONFIGURED = [
    {
        "address": "aws_iam_role.r",
        "mode": "managed",
        "type": "aws_iam_role",
        "name": "r",
        "expressions": {
            "assume_role_policy": {
                "references": [
                    "data.aws_iam_policy_document.t.json",
                    "data.aws_iam_policy_document.t",
                ]
            }
        },
    },
    {
        "address": "data.aws_iam_policy_document.t",
        "mode": "data",
        "type": "aws_iam_policy_document",
        "name": "t",
        "expressions": {
            "statement": [
                {
                    "actions": {"constant_value": ["sts:AssumeRole"]},
                    "principals": [
                        {
                            "type": {"constant_value": "Service"},
                            "identifiers": {"constant_value": [SERVICE]},
                        }
                    ],
                }
            ]
        },
    },
]
_plan(
    "unknown_policy",
    [{**plan_entry("r", None), "values": {"name": "r"}}],
    configured=_DOCUMENT_CONFIGURED,
    changes=[
        {
            "address": "aws_iam_role.r",
            "mode": "managed",
            "type": "aws_iam_role",
            "name": "r",
            "change": {
                "actions": ["create"],
                "before": None,
                "after": {"name": "r"},
                "after_unknown": {"assume_role_policy": True},
            },
        }
    ],
)
_plan(
    "child_module",
    [],
    child=[
        {
            "address": "module.m",
            "resources": [plan_entry("r", trust_text(SERVICE), "module.m.aws_iam_role.r")],
        }
    ],
)
_plan(
    "data_role",
    [{**plan_entry("r", trust_text(SERVICE)), "mode": "data", "address": "data.aws_iam_role.r"}],
)


# -- The first builder's own inputs -------------------------------------------------------------

_WIDE = document({"Effect": "Allow", "Action": ["bedrock-agentcore:*"], "Resource": "*"})


def _own_role(trust: Any, **extra: Any) -> dict[str, Any]:
    properties = {
        "AssumeRolePolicyDocument": trust,
        "Policies": [{"PolicyName": "w", "PolicyDocument": _WIDE}],
        "ManagedPolicyArns": ["arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"],
    }
    return {"Type": "AWS::IAM::Role", "Properties": properties, **extra}


def _own_service(service: Any, **extra: Any) -> dict[str, Any]:
    return _own_role(document(statement({"Service": service})), **extra)


_OWN_TOP = {
    "Parameters": {
        "Svc": {"Type": "String"},
        "SvcD": {"Type": "String", "Default": SERVICE},
        "On": {"Type": "String", "Default": "yes"},
    },
    "Conditions": {"IsOn": {"Fn::Equals": [{"Ref": "On"}, "yes"]}},
    "Mappings": {"M": {"svc": {"name": SERVICE}}},
}


def _own_template(
    name: str, resources: dict[str, Any], parameters: bool = False, **top: Any
) -> None:
    data = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        **(_OWN_TOP if parameters else {}),
        **top,
    }
    CASES[f"own_{name}"] = _json(f"own_{name}.template.json", data)


_own_template(
    "c01_join", {"R": _own_service({"Fn::Join": ["", ["bedrock-agentcore", ".amazonaws.com"]]})}
)
_own_template(
    "c02_join_dots",
    {"R": _own_service({"Fn::Join": [".", ["bedrock-agentcore", "amazonaws", "com"]]})},
)
_own_template("c03_sub_urlsuffix", {"R": _own_service(_SERVICE_BY_SUFFIX)})
_own_template(
    "c04_sub_map",
    {"R": _own_service({"Fn::Sub": ["${S}.amazonaws.com", {"S": "bedrock-agentcore"}]})},
)
_own_template("c05_param_nodefault", {"R": _own_service({"Ref": "Svc"})}, parameters=True)
_own_template("c06_param_default", {"R": _own_service({"Ref": "SvcD"})}, parameters=True)
_own_template(
    "c07_resource_condition", {"R": _own_service(SERVICE, Condition="IsOn")}, parameters=True
)
_own_template(
    "c08_if_whole_doc",
    {
        "R": _own_role(
            {
                "Fn::If": [
                    "IsOn",
                    document(statement({"Service": SERVICE})),
                    document(statement({"Service": LAMBDA})),
                ]
            }
        )
    },
    parameters=True,
)
_own_template(
    "c09_if_whole_both",
    {
        "R": _own_role(
            {
                "Fn::If": [
                    "IsOn",
                    document(statement({"Service": SERVICE})),
                    document(statement({"Service": [SERVICE, "ecs-tasks.amazonaws.com"]})),
                ]
            }
        )
    },
    parameters=True,
)
_own_template(
    "c10_findinmap", {"R": _own_service({"Fn::FindInMap": ["M", "svc", "name"]})}, parameters=True
)
_own_template("c11_importvalue", {"R": _own_service({"Fn::ImportValue": "SharedSvc"})})
_own_template("c12_star", {"R": _own_role(document(statement("*")))})
_own_template("c13_aws_star", {"R": _own_role(document(statement({"AWS": "*"})))})
_own_template(
    "c14_notprincipal",
    {
        "R": _own_role(
            document(
                statement({"Service": LAMBDA}),
                statement({"Service": SERVICE}, effect="Deny", key="NotPrincipal"),
            )
        )
    },
)
_own_template("c15_deny_only", {"R": _own_role(document(statement({"Service": SERVICE}, "Deny")))})
_own_template(
    "c16_list_joined",
    {"R": _own_service([LAMBDA, {"Fn::Join": ["", ["bedrock-", "agentcore.amazonaws.com"]]}])},
)
_own_template("c17_select", {"R": _own_service({"Fn::Select": [1, [LAMBDA, SERVICE]]})})
_own_template(
    "c18_getatt_principal",
    {"B": {"Type": "AWS::S3::Bucket"}, "R": _own_service({"Fn::GetAtt": ["B", "Arn"]})},
)
_own_template(
    "c19_deny_getatt",
    {
        "O": _own_service(LAMBDA),
        "R": _own_role(
            document(
                statement({"Service": SERVICE}),
                statement({"AWS": {"Fn::GetAtt": ["O", "Arn"]}}, effect="Deny"),
            )
        ),
    },
)
_own_template(
    "c20_condition_param",
    {
        "R": _own_role(
            document(
                statement(
                    {"Service": SERVICE},
                    condition={"StringEquals": {"aws:SourceAccount": {"Ref": "Svc"}}},
                )
            )
        )
    },
    parameters=True,
)
_own_template(
    "c21_sam",
    {
        "Fn": {
            "Type": "AWS::Serverless::Function",
            "Properties": {"Runtime": "python3.12", "Handler": "a", "CodeUri": "s3://b/k"},
        },
        "R": _own_service(SERVICE),
    },
    Transform=_SAM,
)
_own_template("c22_macro", {"R": _own_service(SERVICE)}, Transform="MyMacro")
_own_template(
    "c23_json_string_doc", {"R": _own_role(json.dumps(document(statement({"Service": SERVICE}))))}
)
_own_template(
    "c24_lambda_only", {"R": _own_service(LAMBDA), "R2": _own_service("ec2.amazonaws.com")}
)
_own_template(
    "c25_if_in_principal",
    {"R": _own_service({"Fn::If": ["IsOn", SERVICE, {"Ref": "AWS::NoValue"}]})},
    parameters=True,
)
_own_template(
    "c26_condition_bool_unknown",
    {
        "R": _own_role(
            document(
                statement(
                    {"Service": SERVICE},
                    condition={"Bool": {"aws:SecureTransport": {"Ref": "Svc"}}},
                )
            )
        )
    },
    parameters=True,
)
_own_template("c27_sub_param", {"R": _own_service(_sub("${Svc}.amazonaws.com"))}, parameters=True)
_own_template(
    "c28_foreach",
    {"Fn::ForEach::Roles": ["N", ["a", "b"], {"R${N}": _own_service(SERVICE)}]},
    Transform=_LANGUAGE,
)
_own_template(
    "c29_custom_type_iam_role_case",
    {"R": {"Type": "AWS::IAM::Role", "Properties": "notamap"}, "R2": _own_service(LAMBDA)},
)
_own_template(
    "c30_deny_star_and_allow",
    {"R": _own_role(document(statement({"Service": SERVICE}), statement("*", effect="Deny")))},
)
CASES["own_c31_yaml_short"] = _text(
    "own_c31_yaml_short.template.yaml",
    """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  R:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: !Join ['', ['bedrock-agentcore', '.', !Ref AWS::URLSuffix]]
            Action: sts:AssumeRole
  S:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: !Sub 'bedrock-agentcore.amazonaws.com'
            Action: sts:AssumeRole
""",
)


def _own_plan(
    name: str,
    entries: list[dict[str, Any]],
    configuration: dict[str, Any] | None = None,
    prior: dict[str, Any] | None = None,
) -> None:
    planned, changes = [], []
    for entry in entries:
        address, values, kind = entry["address"], entry["values"], entry.get("type")
        mode = entry.get("mode", "managed")
        found = {
            "address": address,
            "mode": mode,
            "name": address.split(".")[-1],
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "values": values,
        }
        if kind is not None:
            found["type"] = kind
        planned.append(found)
        if mode == "managed":
            unknown = entry.get("unknown", {"arn": True, "id": True})
            changes.append(
                {
                    "address": address,
                    "mode": "managed",
                    "type": kind or address.split(".")[0],
                    "name": address.split(".")[-1],
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": values,
                        "after_unknown": unknown,
                    },
                }
            )
    data: dict[str, Any] = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": configuration or {"root_module": {}},
    }
    if prior:
        data["prior_state"] = prior
    CASES[f"own_{name}"] = _json(f"own_{name}.plan.json", data)


def _own_entry(service: Any, **extra: Any) -> dict[str, Any]:
    values = {"name": "r", "assume_role_policy": trust_text(service)}
    return {"address": "aws_iam_role.r", "type": "aws_iam_role", "values": values, **extra}


_UNKNOWN_TRUST = {"arn": True, "id": True, "assume_role_policy": True}
_own_plan("p01_literal", [_own_entry(SERVICE)])
_own_plan("p02_lambda", [_own_entry(LAMBDA)])
_own_plan(
    "p03_unknown_after_apply_data",
    [
        {
            "address": "aws_iam_role.r",
            "type": "aws_iam_role",
            "values": {"name": "r"},
            "unknown": _UNKNOWN_TRUST,
        }
    ],
    configuration={"root_module": {"resources": _DOCUMENT_CONFIGURED}},
)
_DOCUMENT_STATE = {
    "address": "data.aws_iam_policy_document.t",
    "mode": "data",
    "type": "aws_iam_policy_document",
    "name": "t",
    "values": {"json": trust_text(SERVICE)},
}
_own_plan(
    "p04_data_in_prior_state",
    [_own_entry(SERVICE), _DOCUMENT_STATE],
    prior={"format_version": "1.0", "values": {"root_module": {"resources": [_DOCUMENT_STATE]}}},
)
_own_plan(
    "p05_entry_without_type",
    [{k: v for k, v in _own_entry(SERVICE).items() if k != "type"}],
)
_own_plan(
    "p06_unknown_lambda",
    [
        {
            "address": "aws_iam_role.r",
            "type": "aws_iam_role",
            "values": {"name": "r"},
            "unknown": _UNKNOWN_TRUST,
        }
    ],
    configuration={
        "root_module": {
            "resources": [
                {
                    "address": "aws_iam_role.r",
                    "mode": "managed",
                    "type": "aws_iam_role",
                    "name": "r",
                    "expressions": {"assume_role_policy": {"references": ["var.trust"]}},
                }
            ],
            "variables": {"trust": {}},
        }
    },
)
_own_plan("p07_list", [_own_entry([LAMBDA, SERVICE])])
_own_plan(
    "p08_star",
    [
        {
            "address": "aws_iam_role.r",
            "type": "aws_iam_role",
            "values": {"name": "r", "assume_role_policy": json.dumps(document(statement("*")))},
        }
    ],
)
_own_plan(
    "p09_condition",
    [
        {
            "address": "aws_iam_role.r",
            "type": "aws_iam_role",
            "values": {
                "name": "r",
                "assume_role_policy": json.dumps(
                    document(
                        statement(
                            {"Service": SERVICE},
                            condition={"StringEquals": {"aws:SourceAccount": "123456789012"}},
                        )
                    )
                ),
            },
        }
    ],
)
_own_plan("p10_type_not_text", [_own_entry(SERVICE, type=7)])
_own_plan("p11_module", [_own_entry(SERVICE, address="module.m.aws_iam_role.r")])
_own_plan(
    "p12_many_mixed",
    [
        {
            "address": f"aws_iam_role.r{i}",
            "type": "aws_iam_role",
            "values": {
                "name": f"r{i}",
                "assume_role_policy": trust_text(SERVICE if i == 7 else LAMBDA),
            },
        }
        for i in range(10)
    ],
)


def _own_hcl_role(principal: str, before: str = "", inside: str = "") -> str:
    return (
        f"{before}\n"
        f'resource "aws_iam_role" "r" {{\n{inside}  name = "r"\n'
        "  assume_role_policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        f'    Statement = [{{ Effect = "Allow", Principal = {{ Service = {principal} }}, '
        'Action = "sts:AssumeRole" }]\n'
        "  })\n"
        '  managed_policy_arns = ["arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"]\n'
        "}\n"
    )


_DOCUMENT_THEN_ROLE = (
    '\nresource "aws_iam_role" "r" {\n  name               = "r"\n'
    "  assume_role_policy = data.aws_iam_policy_document.t.json\n}\n"
)
_OWN_TERRAFORM: dict[str, dict[str, str]] = {
    "h01_literal": {"main.tf": _own_hcl_role(_Q)},
    "h02_local": {"main.tf": _own_hcl_role("local.svc", f"locals {{\n  svc = {_Q}\n}}")},
    "h03_join": {"main.tf": _own_hcl_role('join(".", ["bedrock-agentcore", "amazonaws", "com"])')},
    "h04_format": {"main.tf": _own_hcl_role('format("%s.amazonaws.com", "bedrock-agentcore")')},
    "h05_var_default": {
        "main.tf": _own_hcl_role("var.svc", f'variable "svc" {{\n  default = {_Q}\n}}')
    },
    "h06_var_nodefault": {"main.tf": _own_hcl_role("var.svc", 'variable "svc" {}')},
    "h07_interp": {
        "main.tf": _own_hcl_role(
            '"${local.a}.amazonaws.com"', 'locals {\n  a = "bedrock-agentcore"\n}'
        )
    },
    "h08_list": {"main.tf": _own_hcl_role(f'["{LAMBDA}", {_Q}]')},
    "h09_replace": {
        "main.tf": _own_hcl_role(f'replace("{LAMBDA}", "lambda", "bedrock-agentcore")')
    },
    "h10_data_doc": {"main.tf": _policy_document(_principals(f"[{_Q}]")) + _DOCUMENT_THEN_ROLE},
    "h11_left_out_count": {
        "main.tf": _own_hcl_role(
            _Q, 'variable "on" {\n  default = false\n}', "  count = var.on ? 1 : 0\n"
        )
    },
    "h12_cyclic_locals": {
        "main.tf": _own_hcl_role("local.a", "locals {\n  a = local.b\n  b = local.a\n}")
    },
    "h13_heredoc": {
        "main.tf": 'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = <<EOF\n'
        + _HEREDOC % SERVICE
        + "\nEOF\n}\n"
    },
    "h14_module": {
        "main.tf": 'module "m" {\n  source = "./mod"\n}\n',
        "mod/main.tf": _own_hcl_role(_Q),
    },
    "h15_lambda": {"main.tf": _own_hcl_role(f'"{LAMBDA}"')},
    "h16_data_doc_join": {
        "main.tf": _policy_document(
            _principals('[join("", ["bedrock-agentcore", ".amazonaws.com"])]')
        )
        + _DOCUMENT_THEN_ROLE
    },
    "h17_escaped_string": {
        "main.tf": 'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = '
        + json.dumps(_HEREDOC % SERVICE)
        + "\n}\n"
    },
    "h18_for_each_empty": {
        "main.tf": _own_hcl_role(
            _Q, 'variable "names" {\n  default = []\n}', "  for_each = toset(var.names)\n"
        )
    },
    "h19_deny_ref": {
        "main.tf": hcl_role("o", encoded(f'"{LAMBDA}"'))
        + 'resource "aws_iam_role" "r" {\n  name = "r"\n'
        '  assume_role_policy = jsonencode({Version = "2012-10-17", Statement = [\n'
        f'    {{Effect = "Allow", Principal = {{Service = {_Q}}}, Action = "sts:AssumeRole"}},\n'
        '    {Effect = "Deny", Principal = {AWS = aws_iam_role.o.arn}, '
        'Action = "sts:AssumeRole"}]})\n}\n'
    },
}
for _name, _files in _OWN_TERRAFORM.items():
    _directory(f"own_{_name}", _files)

for _name in role_only.ROLES:
    CASES[f"own_role_{_name}"] = _json(
        f"own_role_{_name}.template.json", role_only._template(_name)
    )
CASES["own_roles_all"] = _json("own_roles_all.template.json", role_only._template(*role_only.ROLES))
for _name in role_only.TWINS:
    _twin = "own_twin_" + _name.replace("/", "__")
    CASES[_twin] = _json(_twin, role_only._role_only(role_only.FIXTURES / _name))
for _label, _principal in (("literal", _Q), ("var", "var.service")):
    _directory(f"own_tf_{_label}", {"main.tf": role_only._terraform(_principal)})


# -- Forms found after the first builder --------------------------------------------------------


def _form_entry(
    address: str, mode: str = "managed", without: str = "", **extra: Any
) -> dict[str, Any]:
    """A plan entry of a role that names the service, with the field ``without`` left out."""
    entry = {
        "address": address,
        "mode": mode,
        "type": "aws_iam_role",
        "name": "r",
        "values": {"name": "r", "assume_role_policy": trust_text(SERVICE)},
        "sensitive_values": {},
        **extra,
    }
    return {key: value for key, value in entry.items() if key != without}


def _form_plan(name: str, entries: list[dict[str, Any]], child: Any = None) -> None:
    root: dict[str, Any] = {"resources": entries}
    if child:
        root["child_modules"] = child
    data = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {"root_module": root},
        "configuration": {"root_module": {"resources": []}},
    }
    CASES[f"form_plan_{name}"] = _json(f"plan_form_{name}.json", data)


# A role of a data source, by its mode or by its address, read from its stated values
_DATA = "data.aws_iam_role.r"
_form_plan("data_role", [_form_entry(_DATA, "data")])
_form_plan("data_address_managed_mode", [_form_entry(_DATA)])
_form_plan("managed_address_data_mode", [_form_entry("aws_iam_role.r", "data")])
_form_plan("data_count", [_form_entry(f"{_DATA}[0]", "data", index=0)])
_form_plan("data_without_address", [_form_entry(_DATA, "data", without="address")])
_form_plan("data_without_type", [_form_entry(_DATA, "data", without="type")])
_form_plan("data_type_not_text", [_form_entry(_DATA, "data", type=7)])
_form_plan(
    "module_data_role",
    [],
    child=[{"address": "module.m", "resources": [_form_entry("module.m." + _DATA, "data")]}],
)
_form_plan(
    "data_role_and_policy",
    [
        _form_entry(_DATA, "data"),
        {
            "address": "aws_iam_role_policy.p",
            "mode": "managed",
            "type": "aws_iam_role_policy",
            "name": "p",
            "values": {"role": "r", "policy": json.dumps(_WIDE)},
        },
    ],
)
_form_plan("count", [_form_entry("aws_iam_role.r[0]", index=0)])
_form_plan("for_each", [_form_entry('aws_iam_role.r["a"]', index="a")])
_form_plan("without_mode", [_form_entry("aws_iam_role.r", without="mode")])
_form_plan("without_type", [_form_entry("aws_iam_role.r", without="type")])
_form_plan("without_address", [_form_entry("aws_iam_role.r", without="address")])
# Two entries at one address: the second is a node of its own (``#2``)
_form_plan(
    "repeated_address",
    [
        {
            **_form_entry("aws_iam_role.r"),
            "values": {"name": "r", "assume_role_policy": _LAMBDA_TRUST},
        },
        _form_entry("aws_iam_role.r"),
    ],
)
_DATA_BLOCK = (
    f'data "aws_iam_role" "r" {{\n  name = "r"\n  assume_role_policy = {encoded(_Q)}\n}}\n'
)
_directory("form_tf_data_role", {"main.tf": _DATA_BLOCK})
_directory(
    "form_tf_module_data_role",
    {"main.tf": 'module "m" {\n  source = "./m"\n}\n', "m/main.tf": _DATA_BLOCK},
)
_directory(
    "form_tf_json_data_role",
    {
        "main.tf.json": json.dumps(
            {"data": {"aws_iam_role": {"r": {"name": "r", "assume_role_policy": _TRUST_JSON}}}}
        )
    },
)
# A block of another type at the address of a role of a module: the role is resolved
# from the first block at its address, whatever that block's type
_directory(
    "form_tf_address_of_another_block",
    {
        "main.tf": 'resource "module" "x.aws_iam_role.r" {\n'
        f"  assume_role_policy = {encoded(_Q)}\n}}\n"
        'module "x" {\n  source = "./x"\n}\n',
        "x/main.tf": hcl_role("r", encoded(f'"{LAMBDA}"')),
    },
)
_directory(
    "form_tf_count_variable",
    {"main.tf": 'variable "n" {\n  default = 0\n}\n' + _COUNTED % ("count = var.n", encoded(_Q))},
)
_directory(
    "form_tf_module_count_variable",
    {
        "main.tf": 'variable "n" {\n  default = 0\n}\n'
        'module "m" {\n  source = "./m"\n  count = var.n\n}\n',
        "m/main.tf": hcl_role("r", encoded(_Q)),
    },
)
# A trust policy whose answer for the service is unknown and that names it all the same:
# the Allow statement's condition is unknown as a whole
_template(
    "form_condition_unknown_as_a_whole",
    {
        "R": role(
            document(
                {**statement({"Service": SERVICE}), "Condition": {"Ref": "Svc"}},
            )
        )
    },
)
# A role whose ``Type`` the analysis reads as a role, beside one that opens the parser's way
_template(
    "form_lowercase_type",
    {"L": LAMBDA_ROLE, "R": {**service_role(SERVICE), "Type": "aws::iam::role"}},
)

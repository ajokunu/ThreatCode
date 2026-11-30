"""Every budget, from nothing up to what an input needs, on inputs of each dialect.

The budget can run out at any step of resolution. These tests run a handful of inputs
under every limit from zero to the first one that is enough, and hold each result to
the rules:

- an attribute the input holds is never absent, and one that is unknown in the full
  result is never known in a cut one;
- a cut is visible: the output says so, and so does every resource that is not whole;
- a result that is not cut is the full result;
- a policy document that is recovered is marked as assumed under every limit.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.test_parsers.terraform_plans import Json, block, change, plan, planned, refs
from tests.test_parsers.test_reference_properties import (
    assert_nothing_hidden,
    attribute_paths,
    exercise,
    outcomes,
    plan_paths,
    resolved_resources,
    states_of,
)
from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.resolved import (
    Certainty,
    Unfollowed,
    UnknownReason,
    ValueState,
)
from threatcode.parsers.base import BaseParser, ParsedOutput
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = Path(__file__).parent.parent / "fixtures"
Parser = Callable[[int | None], BaseParser]
Paths = Callable[[Any, str], list[Any]]


def enough(parser: Parser, document: Any) -> int:
    """The least limit under which ``document`` resolves without a cut."""
    limit = 1
    while parser(limit).parse(document).resolution.truncated:
        limit *= 2
        # These inputs need a few hundred units; a cut that no budget lifts is a defect
        assert limit <= 1 << 20, "the input is cut under every budget"
    low, high = limit // 2, limit
    while low + 1 < high:
        middle = (low + high) // 2
        if parser(middle).parse(document).resolution.truncated:
            low = middle
        else:
            high = middle
    return high


def stated_in(document: Any, address: str) -> bool:
    """Whether the input states the resource: every one but what SAM generates."""
    resources = document.get("Resources") if isinstance(document, dict) else None
    return not isinstance(resources, dict) or address in resources


def sweep(parser: Parser, document: Any, paths_of: Paths) -> int:
    """Hold the result under every limit to the rules; return how many limits cut it."""
    full = parser(None).parse(document)
    assert not full.resolution.truncated
    resolved = resolved_resources(full)
    paths = {resource.address: paths_of(document, resource.address) for resource in resolved}
    before = {
        resource.address: states_of(resource, paths[resource.address]) for resource in resolved
    }
    needed = enough(parser, document)
    cuts = 0
    for limit in range(needed + 2):
        cut = parser(limit).parse(document)
        assert [r.address for r in cut.resources] == [r.address for r in full.resources]
        # A resource that only 1.0.0's expansion of AWS SAM writes is unknown as a whole,
        # and no budget resolves it
        kept = [r for r in resolved_resources(cut) if stated_in(document, r.address)]
        truncated = [resource for resource in kept if resource.resolution.truncated]
        if cut.resolution.truncated:
            cuts += 1
            assert limit < needed
            assert truncated, limit
            # Once the budget is gone, every later resource is marked
            first = kept.index(truncated[0])
            assert truncated == kept[first:], limit
        else:
            assert limit >= needed
            assert not truncated
            assert outcomes(cut) == outcomes(full), limit
        for resource in kept:
            after = states_of(resource, paths[resource.address])
            assert_nothing_hidden(before[resource.address], after, (limit, resource.address))
            for document_ in resource.resolution.recovered_policies.values():
                assert isinstance(document_, RecoveredDocument)
                assert document_.certainty is Certainty.CONDITIONAL
            for path in resource.resolution.recovered_policies:
                assert resource.resolution.attribute_state(path) is ValueState.UNKNOWN
        exercise(cut)
    assert cuts == needed
    return cuts


# -- Terraform plans ---------------------------------------------------------------------------


def plan_parser(limit: int | None) -> BaseParser:
    return TerraformPlanParser(budget_limit=limit, resolve=True)


def recovered_policy_plan() -> Json:
    """A role policy from a deferred document that merges another deferred document."""
    base = "data.aws_iam_policy_document.base"
    doc = "data.aws_iam_policy_document.doc"
    return plan(
        [
            planned("aws_s3_bucket", "b", bucket="data"),
            planned("aws_iam_role_policy", "p", name="p", role="app"),
            planned(
                "aws_iam_policy_document",
                "base",
                mode="data",
                statement=[{"sid": "Base", "actions": ["s3:ListBucket"], "resources": [None]}],
            ),
            planned(
                "aws_iam_policy_document",
                "doc",
                mode="data",
                source_policy_documents=[None],
                statement=[
                    {
                        "sid": "Own",
                        "actions": ["s3:GetObject", "s3:PutObject"],
                        "resources": [None, "arn:aws:s3:::fixed/&{aws:username}/*"],
                        "principals": [{"type": "AWS", "identifiers": ["*"]}],
                        "condition": [
                            {"test": "StringEquals", "variable": "aws:x", "values": ["y", "z"]}
                        ],
                    }
                ],
            ),
        ],
        [
            block("aws_s3_bucket", "b"),
            block(
                "aws_iam_role_policy",
                "p",
                expressions={"policy": refs(f"{doc}.json", doc), "role": refs("var.role")},
            ),
            block(
                "aws_iam_policy_document",
                "base",
                mode="data",
                expressions={"statement": [{"resources": refs("aws_s3_bucket.b.arn")}]},
            ),
            block(
                "aws_iam_policy_document",
                "doc",
                mode="data",
                expressions={
                    "source_policy_documents": refs(f"{base}.json", base),
                    "statement": [{"resources": refs("aws_s3_bucket.b.arn", "aws_s3_bucket.b")}],
                },
            ),
        ],
        changes=[
            change("aws_s3_bucket.b", {"arn": True}),
            change("aws_iam_role_policy.p", {"policy": True, "id": True}),
            change(base, {"json": True, "statement": [{"resources": [True]}]}),
            change(
                doc,
                {
                    "json": True,
                    "source_policy_documents": [True],
                    "statement": [{"resources": [True, False]}],
                },
            ),
        ],
    )


def module_chain_plan() -> Json:
    """A value passed down through four modules, and a parameter that reads the last one."""
    calls: Json = {}
    children: list[Json] = []
    for index in range(4):
        given = (
            refs("aws_kms_key.root.arn", "aws_kms_key.root")
            if index == 0
            else refs(f"module.m{index - 1}.out", f"module.m{index - 1}")
        )
        calls[f"m{index}"] = {
            "expressions": {"given": given},
            "module": {
                "resources": [
                    block("aws_s3_bucket", "inner", expressions={"bucket": refs("var.given")})
                ],
                "outputs": {"out": {"expression": refs("var.given")}},
            },
        }
        children.append(
            {
                "address": f"module.m{index}",
                "resources": [
                    planned("aws_s3_bucket", "inner", module=f"module.m{index}", acl="x")
                ],
            }
        )
    return plan(
        [planned("aws_kms_key", "root", description="root"), planned("aws_ssm_parameter", "last")],
        [
            block("aws_kms_key", "root"),
            block("aws_ssm_parameter", "last", expressions={"value": refs("module.m3.out")}),
        ],
        child_modules=children,
        module_calls=calls,
        changes=[
            change("aws_kms_key.root", {"arn": True}),
            change("aws_ssm_parameter.last", {"value": True}),
            *(
                change(f"module.m{index}.aws_s3_bucket.inner", {"bucket": True})
                for index in range(4)
            ),
        ],
    )


def real_plan(*parts: str) -> Callable[[], Json]:
    def load() -> Json:
        document: Json = json.loads(FIXTURES.joinpath(*parts).read_text(encoding="utf-8"))
        return document

    load.__name__ = parts[-2] if parts[-1] == "plan.json" else parts[-1]
    return load


PLANS = [
    recovered_policy_plan,
    module_chain_plan,
    real_plan("terraform_refs", "assumed_policies", "plan.json"),
    real_plan("terraform_refs", "filtered_for", "plan.json"),
    real_plan("agentcore", "for_each_roles", "plan.json"),
]


def all_plan_paths(document: Json, instance_address: str) -> list[Any]:
    """``plan_paths`` for a plan with modules: the planned values of every module."""
    flat = copy.copy(document)
    resources = list(document["planned_values"]["root_module"].get("resources", ()))
    pending = list(document["planned_values"]["root_module"].get("child_modules", ()))
    while pending:
        module = pending.pop()
        resources.extend(module.get("resources", ()))
        pending.extend(module.get("child_modules", ()))
    flat["planned_values"] = {"root_module": {"resources": resources}}
    return plan_paths(flat, instance_address)


class TestTerraformPlans:
    @pytest.mark.parametrize("build", PLANS, ids=lambda build: build.__name__)
    def test_every_limit_keeps_the_rules(self, build: Callable[[], Json]) -> None:
        assert sweep(plan_parser, build(), all_plan_paths) > 20

    def test_a_document_is_recovered_whole_or_not_at_all(self) -> None:
        document = recovered_policy_plan()
        full = (
            TerraformPlanParser(resolve=True)
            .parse(document)
            .resources[1]
            .resolution.policy_document("policy")
        )
        assert isinstance(full, RecoveredDocument)
        seen = set()
        for limit in range(enough(plan_parser, document) + 1):
            policy = (
                TerraformPlanParser(budget_limit=limit, resolve=True).parse(document).resources[1]
            )
            found = policy.resolution.policy_document("policy")
            seen.add(type(found).__name__)
            if isinstance(found, RecoveredDocument):
                # Never a part of the document: a statement that is missing would read
                # as a grant that is not there
                assert found == full, limit
        assert seen == {"OpaqueDocument", "RecoveredDocument"}

    def test_a_chain_the_budget_cuts_is_listed_as_not_followed(self) -> None:
        document = module_chain_plan()
        reasons = set()
        for limit in range(enough(plan_parser, document)):
            cut = TerraformPlanParser(budget_limit=limit, resolve=True).parse(document)
            for resource in cut.resources:
                for reads in resource.resolution.reads.values():
                    reasons.update(read.reason for read in reads if isinstance(read, Unfollowed))
        assert reasons == {UnknownReason.BUDGET}


# -- CloudFormation templates ------------------------------------------------------------------


def template_parser(limit: int | None) -> BaseParser:
    return CloudFormationParser(budget_limit=limit, resolve=True)


def template_paths(document: Json, name: str) -> list[Any]:
    # A resource that only 1.0.0's expansion of AWS SAM writes states no properties
    stated = document["Resources"].get(name, {})
    return attribute_paths(stated.get("Properties") or {})


def policies_template() -> Json:
    path = FIXTURES / "cloudformation_refs" / "policies.template.json"
    document: Json = json.loads(path.read_text(encoding="utf-8"))
    return document


def transforms_template() -> Json:
    include = {"Fn::Transform": {"Name": "AWS::Include", "Parameters": {"Location": "s3://b/k"}}}
    return {
        "Transform": ["AWS::LanguageExtensions", "AWS::Serverless-2016-10-31"],
        "Parameters": {"Stage": {"Type": "String"}},
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": {"Ref": "Stage"}}},
            "Included": {
                "Type": "AWS::IAM::Role",
                "Properties": {**include, "RoleName": "a", "Other": {"Ref": "Bucket"}},
            },
            "Generated": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": "b",
                    "Fn::ForEach::Loop": ["N", ["x", "y"], {"P${N}": {"Ref": "Bucket"}}],
                    "Tags": [{"Key": "k", "Value": {"Fn::Sub": "${Bucket.Arn}/${Stage}"}}],
                },
            },
            "Function": {
                "Type": "AWS::Serverless::Function",
                "Properties": {
                    "Handler": "app.handler",
                    "Environment": {"Variables": {"BUCKET": {"Fn::GetAtt": ["Bucket", "Arn"]}}},
                    "Names": {"Fn::Join": ["-", ["a", {"Ref": "Stage"}, "b", {"Ref": "Bucket"}]]},
                },
            },
        },
    }


def macro_template() -> Json:
    document = transforms_template()
    document["Transform"] = ["MyMacro"]
    return document


class TestCloudFormationTemplates:
    @pytest.mark.parametrize(
        "build",
        [policies_template, transforms_template, macro_template],
        ids=lambda build: build.__name__,
    )
    def test_every_limit_keeps_the_rules(self, build: Callable[[], Json]) -> None:
        assert sweep(template_parser, build(), template_paths) > 20

    def test_a_resource_a_macro_rewrites_is_unknown_under_every_limit(self) -> None:
        document = macro_template()
        for limit in range(enough(template_parser, document) + 1):
            for resource in (
                CloudFormationParser(budget_limit=limit, resolve=True).parse(document).resources
            ):
                assert resource.resolution.unresolved is not None, (limit, resource.address)
                assert resource.resolution.unresolved.reason in (
                    UnknownReason.TRANSFORM,
                    UnknownReason.BUDGET,
                )


# -- Raw HCL ---------------------------------------------------------------------------------


def hcl_parser(limit: int | None) -> BaseParser:
    return TerraformHCLParser(budget_limit=limit, resolve=True)


def hcl_paths(document: Json, name: str) -> list[Any]:
    kind, _, label = name.partition(".")
    properties = document["resource"][0][kind][label]
    return attribute_paths({key: value for key, value in properties.items() if key != "dynamic"})


def hcl_document() -> Json:
    group = {
        "name": "web",
        "description": "${var.description}",
        "ingress": [{"from_port": 22, "cidr_blocks": ["10.0.0.0/8", "${var.cidr}"]}],
        "dynamic": [{"egress": {"for_each": "${var.ports}", "content": [{"from_port": 1}]}}],
        "tags": {"team": "platform", "stage": "${var.stage}"},
    }
    return {"resource": [{"aws_security_group": {"a": group, "b": copy.deepcopy(group)}}]}


class TestRawHcl:
    def test_every_limit_keeps_the_rules(self) -> None:
        assert sweep(hcl_parser, hcl_document(), hcl_paths) > 20

    def test_blocks_of_a_dynamic_block_are_unknown_under_every_limit(self) -> None:
        document = hcl_document()
        for limit in range(enough(hcl_parser, document) + 1):
            parsed: ParsedOutput = TerraformHCLParser(budget_limit=limit, resolve=True).parse(
                document
            )
            for resource in parsed.resources:
                assert resource.resolution.attribute_state("egress") is ValueState.UNKNOWN, limit
                assert (
                    resource.resolution.attribute_state("egress.0.from_port") is ValueState.UNKNOWN
                )

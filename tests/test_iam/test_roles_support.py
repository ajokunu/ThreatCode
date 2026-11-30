"""Builders shared by the role tests. This module holds no test of its own.

It is named like a test module because stream ROLES owns ``tests/test_iam/test_roles*.py``.
"""

from __future__ import annotations

from typing import Any

from threatcode.ir._build import Unknowns
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import MapValue, Occurrence, Scalar, Unknown, UnknownReason
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

CLOUDFORMATION = "cloudformation"
TERRAFORM_PLAN = "terraform_plan"


def resource(
    resource_type: str,
    address: str,
    properties: dict[str, Any] | None = None,
    *,
    resolved: MapValue | None = None,
    truncated: bool = False,
) -> ParsedResource:
    """A parsed resource with the given type and address, and nothing else unless given."""
    return ParsedResource(
        resource_type=resource_type,
        address=address,
        name=address.rsplit(".", 1)[-1],
        provider="aws",
        properties=properties if properties is not None else {},
        resolved=resolved,
        truncated=truncated,
    )


def over_budget(address: str = "P", serial: int = 0) -> Scalar:
    """What stands in for a value the resolution budget did not reach, as one occurrence.

    A resolver gives every unknown part of a resource its own number; ``serial`` is that
    number, so two calls with the same arguments are the same unknown part.
    """
    return Scalar((Unknown(UnknownReason.BUDGET, occurrence=Occurrence(address, serial)),))


def unknown_as_a_whole(address: str, reason: UnknownReason, detail: str = "") -> MapValue:
    """The resolved properties of a resource that is unknown as a whole, as a parser makes them."""
    return Unknowns(address).whole(reason, detail)


def graph_of(
    *resources: ParsedResource, format_type: str = CLOUDFORMATION, **metadata: Any
) -> InfraGraph:
    """A graph of resources built by hand, as ``InfraGraph.from_parsed`` builds it."""
    return InfraGraph.from_parsed(
        ParsedOutput(resources=list(resources), format_type=format_type, metadata=dict(metadata))
    )


def with_kinds(parsed: ParsedOutput, kinds: dict[str, str] | None) -> ParsedOutput:
    """Give resources the ``kind`` fact the normalizer writes on AgentCore resources.

    ``kinds`` maps a resource address to its kind. The properties of the parser are
    copied, as the normalizer copies them.
    """
    for parsed_resource in parsed.resources:
        kind = (kinds or {}).get(parsed_resource.address)
        if kind is not None:
            parsed_resource.properties = {**parsed_resource.properties, "_tc": {"kind": kind}}
    return parsed


def template_graph(
    resources: dict[str, Any], kinds: dict[str, str] | None = None, **sections: Any
) -> InfraGraph:
    """The graph of a CloudFormation template with these ``Resources``."""
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, **sections}
    return InfraGraph.from_parsed(with_kinds(CloudFormationParser().parse(template), kinds))


def plan_graph(plan: dict[str, Any], kinds: dict[str, str] | None = None) -> InfraGraph:
    """The graph of a Terraform plan given as the JSON of ``terraform show -json``."""
    return InfraGraph.from_parsed(with_kinds(TerraformPlanParser().parse(plan), kinds))


def trust(service: str = "bedrock-agentcore.amazonaws.com") -> dict[str, Any]:
    """A trust policy document that lets one service assume the role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


def document(*statements: dict[str, Any]) -> dict[str, Any]:
    """A 2012-10-17 policy document with these statements."""
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: object, resource_: object = "*", **more: Any) -> dict[str, Any]:
    """An Allow statement."""
    return {"Effect": "Allow", "Action": action, "Resource": resource_, **more}


def cfn_role(**properties: Any) -> dict[str, Any]:
    """A template role that the AgentCore service can assume, with further properties."""
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {"AssumeRolePolicyDocument": trust(), **properties},
    }

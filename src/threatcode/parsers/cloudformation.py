"""AWS CloudFormation template parser."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from threatcode.agentcore.normalize import Dialect, link_facts, normalize  # stream NORMALIZE
from threatcode.exceptions import ParseError
from threatcode.ir.values import (
    MapValue,
    NodeAttribute,
    UnknownReason,
    budget_for,
    collect_references,
    whole_unknown,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation_refs import (
    FOR_EACH_PREFIX,
    SERVERLESS,
    SERVERLESS_TYPES,
    TRANSFORM_KEY,
    TemplateResolver,
    TemplateTransforms,
    template_transforms,
    transform_name,
)

logger = logging.getLogger(__name__)


class CloudFormationParser(BaseParser):
    """Parse CloudFormation YAML/JSON templates.

    Every resource also carries its properties with the intrinsic functions followed
    (``resolved``) and what each property reads (``references``); see
    ``threatcode.parsers.cloudformation_refs``. ``dependencies`` stay what ``DependsOn``
    declares: a reference does not add a dependency edge.

    What the template cannot show is reported, not guessed:

    - a resource whose properties a transform or macro writes is unknown as a whole
      (``ParsedResource.unresolved``), or open where only unstated properties are
      affected; see ``template_transforms``;
    - a resource whose ``Properties`` are not a mapping is unknown as a whole, with the
      reason "malformed_input", and has no raw properties (``properties`` is empty);
    - ``metadata["resolution_gaps"]`` lists, as sentences, what the template holds
      beyond the resources that were parsed (resources that ``Fn::ForEach`` or a macro
      generates are not in the template, so they are not in the result) and which
      resources could not be read;
    - ``metadata["resolution_truncated"]`` is True when the resolution budget ran out,
      and every resource that was not resolved in full has ``truncated`` set.

    ``budget_limit`` replaces the resolution budget that is sized by the template, in
    units; see ``threatcode.ir.values``.
    """

    def __init__(self, budget_limit: int | None = None) -> None:
        self._budget_limit = budget_limit

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if not isinstance(data, dict):
            raise ParseError("CloudFormation template must be an object")

        resources_block = data.get("Resources", {})
        if not resources_block:
            raise ParseError("CloudFormation template has no Resources block")

        budget = budget_for(data, self._budget_limit)
        resolver = TemplateResolver(data, budget)
        transforms = template_transforms(data)
        gaps = _template_gaps(transforms)
        linked = _linked_to_serverless(resolver, transforms, resources_block)

        resources: list[ParsedResource] = []
        malformed: list[str] = []
        unreadable: list[str] = []
        for logical_id, definition in resources_block.items():
            if isinstance(logical_id, str) and logical_id.startswith(FOR_EACH_PREFIX):
                gaps.append(
                    f"Resources holds {logical_id}: the resources it generates are not in "
                    "the template and were not analyzed"
                )
                continue
            if logical_id == TRANSFORM_KEY:
                # A transform over the Resources section is not a resource; what it means
                # for the resources is in ``transforms``
                continue
            if not isinstance(definition, dict):
                unreadable.append(str(logical_id))
                continue

            cfn_type = definition.get("Type", "")
            stated = definition.get("Properties")
            # Properties of another shape cannot be matched on; what they mean for the
            # resource is in ``resolved``
            properties = stated if isinstance(stated, dict) else {}
            depends_on = definition.get("DependsOn", [])
            if isinstance(depends_on, str):
                depends_on = [depends_on]

            resolved = _resolve_resource(
                resolver, transforms, definition, linked=logical_id in linked
            )
            unresolved = whole_unknown(resolved)
            if unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT:
                malformed.append(str(logical_id))
            # stream NORMALIZE: the derived facts of an AgentCore resource and its type
            # from the explicit table; every other resource passes through unchanged
            normalized = normalize(
                Dialect.CLOUDFORMATION,
                cfn_type if isinstance(cfn_type, str) else "",
                properties,
                resolved,
            )
            resources.append(
                ParsedResource(
                    resource_type=normalized.resource_type or _cfn_to_terraform_type(cfn_type),
                    address=logical_id,
                    name=logical_id,
                    provider="aws",
                    properties=normalized.properties,
                    dependencies=depends_on,
                    source_location=source_path,
                    references=collect_references(resolved),
                    resolved=resolved,
                    truncated=budget.exhausted,
                )
            )

        metadata: dict[str, Any] = {
            "template_version": data.get("AWSTemplateFormatVersion", ""),
            "description": data.get("Description", ""),
        }
        # stream NORMALIZE: the facts that need other resources of the template
        gaps.extend(link_facts(resources))
        if unreadable:
            gaps.append(
                f"Resources holds {len(unreadable)} entries that are not a mapping (the first "
                f"is {unreadable[0]}): they are not resources that can be read and were not "
                "analyzed"
            )
        if malformed:
            logger.warning(
                "%s: the Properties of %d resource(s) are not a mapping (the first is %s); "
                "they are reported as unknown and no rule is evaluated on them",
                source_path or "The CloudFormation template",
                len(malformed),
                malformed[0],
            )
            gaps.append(
                f"the Properties of {len(malformed)} of {len(resources)} resources are not a "
                f"mapping (the first is {malformed[0]}): they cannot be read, so these "
                "resources are reported as unknown, not as resources that set nothing"
            )
        if gaps:
            metadata["resolution_gaps"] = gaps
        if budget.exhausted:
            logger.warning(
                "%s holds more values than are resolved; the values past the limit are "
                "reported as unknown",
                source_path or "The CloudFormation template",
            )
            metadata["resolution_truncated"] = True

        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="cloudformation",
            metadata=metadata,
        )


def _resolve_resource(
    resolver: TemplateResolver,
    transforms: TemplateTransforms,
    definition: Mapping[str, Any],
    linked: bool = False,
) -> MapValue:
    """The resolved properties of one resource, given what transforms can do to it.

    ``linked`` says that a serverless resource refers to this one; see
    ``template_transforms``.
    """
    properties = definition.get("Properties")
    if transforms.rewriting:
        return resolver.unknown_properties(
            properties, UnknownReason.TRANSFORM, transforms.rewriting[0]
        )
    if TRANSFORM_KEY in definition:
        # The macro receives the whole definition, properties included
        name = transform_name(definition[TRANSFORM_KEY])
        return resolver.unknown_properties(definition, UnknownReason.TRANSFORM, name)
    cfn_type = definition.get("Type")
    if (
        transforms.serverless
        and isinstance(cfn_type, str)
        and cfn_type.startswith(SERVERLESS_TYPES)
    ):
        if transforms.serverless_globals:
            return resolver.unknown_properties(
                properties, UnknownReason.TRANSFORM, f"{SERVERLESS} with a Globals section"
            )
        return resolver.open_properties(properties, UnknownReason.TRANSFORM, SERVERLESS)
    if transforms.serverless and linked:
        return resolver.open_properties(
            properties,
            UnknownReason.TRANSFORM,
            f"{SERVERLESS} can write into a resource that a serverless resource refers to",
            deep=True,
        )
    return resolver.resolve_properties(properties)


def _linked_to_serverless(
    resolver: TemplateResolver, transforms: TemplateTransforms, resources: Mapping[Any, Any]
) -> frozenset[str]:
    """The resources that the serverless resources of a template refer to.

    Empty without the serverless transform. If the budget runs out here, every resource
    is then unknown as a whole for that reason, so a set that is cut short hides nothing.
    """
    if not transforms.serverless or transforms.rewriting:
        return frozenset()
    found: set[str] = set()
    for definition in resources.values():
        cfn_type = definition.get("Type") if isinstance(definition, Mapping) else None
        if isinstance(cfn_type, str) and cfn_type.startswith(SERVERLESS_TYPES):
            found.update(
                read.address
                for read in resolver.reads_as_written(definition)
                if isinstance(read, NodeAttribute)
            )
    return frozenset(found)


def _template_gaps(transforms: TemplateTransforms) -> list[str]:
    """What the transforms of a template leave unresolved, as sentences for a report."""
    gaps: list[str] = []
    for name in transforms.rewriting:
        gaps.append(
            f"the template is processed by {name}, which can rewrite any part of it: every "
            "resource is reported as unknown, and resources it adds were not analyzed"
        )
    if transforms.serverless:
        gaps.append(
            f"{SERVERLESS} replaces every {SERVERLESS_TYPES}* resource by resources it "
            "generates: the generated resources (roles, policies, permissions, stages) were "
            "not analyzed, and what it writes into a resource that a serverless resource "
            "refers to (the notification configuration of a bucket, for one) is reported as "
            "unknown"
        )
    return gaps


def _cfn_to_terraform_type(cfn_type: str) -> str:
    """Convert CFN resource type to approximate Terraform type for rule matching.

    AWS::S3::Bucket -> aws_s3_bucket
    AWS::EC2::Instance -> aws_instance
    """
    if not cfn_type.startswith("AWS::"):
        return cfn_type.lower().replace("::", "_")

    parts = cfn_type.split("::")
    if len(parts) < 3:
        return cfn_type.lower().replace("::", "_")

    service = parts[1].lower()
    resource = parts[2]

    # Special mappings
    known: dict[str, str] = {
        "AWS::S3::Bucket": "aws_s3_bucket",
        "AWS::EC2::Instance": "aws_instance",
        "AWS::EC2::SecurityGroup": "aws_security_group",
        "AWS::EC2::VPC": "aws_vpc",
        "AWS::EC2::Subnet": "aws_subnet",
        "AWS::EC2::InternetGateway": "aws_internet_gateway",
        "AWS::RDS::DBInstance": "aws_db_instance",
        "AWS::Lambda::Function": "aws_lambda_function",
        "AWS::IAM::Role": "aws_iam_role",
        "AWS::IAM::Policy": "aws_iam_policy",
        "AWS::IAM::User": "aws_iam_user",
        "AWS::DynamoDB::Table": "aws_dynamodb_table",
        "AWS::SQS::Queue": "aws_sqs_queue",
        "AWS::SNS::Topic": "aws_sns_topic",
        "AWS::ECS::Service": "aws_ecs_service",
        "AWS::ECS::TaskDefinition": "aws_ecs_task_definition",
        "AWS::ElasticLoadBalancingV2::LoadBalancer": "aws_lb",
        "AWS::CloudFront::Distribution": "aws_cloudfront_distribution",
    }

    if cfn_type in known:
        return known[cfn_type]

    # Generic conversion
    resource_snake = _camel_to_snake(resource)
    return f"aws_{service}_{resource_snake}"


def _camel_to_snake(name: str) -> str:
    import re

    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()

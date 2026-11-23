"""AWS CloudFormation template parser."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from threatcode.agentcore.normalize import (  # stream NORMALIZE
    Dialect,
    link_facts,
    normalize,
    resolved_without_facts,
)
from threatcode.exceptions import ParseError
from threatcode.ir._build import (
    Complete,
    Unknowns,
    budget_for,
    collect_references,
    whole_unknown,
)
from threatcode.ir.values import Certainty, Gap, GapReason, MapValue, UnknownReason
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
    - ``ParsedOutput.gaps`` lists, each with a typed reason, what the template holds
      beyond the resources that were parsed (resources that ``Fn::ForEach`` or a macro
      generates are not in the template, so they are not in the result) and which
      resources could not be read; ``metadata["resolution_gaps"]`` holds the same as
      sentences;
    - a resource with a ``Condition`` exists only when the condition holds: its
      ``existence`` is conditional and ``condition`` names the condition;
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
        written = _written_by_serverless(resolver, transforms, data)

        resources: list[ParsedResource] = []
        malformed: list[str] = []
        unreadable: list[str] = []
        for logical_id, definition in resources_block.items():
            if isinstance(logical_id, str) and logical_id.startswith(FOR_EACH_PREFIX):
                gaps.append(
                    Gap(
                        GapReason.FOR_EACH_GENERATED,
                        f"Resources holds {logical_id}: the resources it generates are not in "
                        "the template and were not analyzed",
                        detail=logical_id,
                    )
                )
                continue
            if logical_id == TRANSFORM_KEY:
                # A transform over the Resources section is not a resource; what it means
                # for the resources is in ``transforms``
                continue
            if not isinstance(definition, dict):
                # The template states a resource and it cannot be read: it is unknown as
                # a whole, as one whose Properties are not a mapping is, and not dropped
                unreadable.append(str(logical_id))
                resources.append(
                    ParsedResource(
                        resource_type="",
                        address=str(logical_id),
                        name=str(logical_id),
                        provider="aws",
                        source_location=source_path,
                        resolved=Unknowns(str(logical_id)).whole(
                            UnknownReason.MALFORMED_INPUT, "the entry of Resources is not a mapping"
                        ),
                    )
                )
                continue

            cfn_type = definition.get("Type", "")
            stated = definition.get("Properties")
            # Properties of another shape cannot be matched on; what they mean for the
            # resource is in ``resolved``
            properties = stated if isinstance(stated, dict) else {}
            depends_on = definition.get("DependsOn", [])
            if isinstance(depends_on, str):
                depends_on = [depends_on]

            # stream NORMALIZE: a _tc of the input is no attribute, so nothing resolved
            # from it is kept, and the references are collected without it
            resolved = resolved_without_facts(
                _resolve_resource(
                    resolver,
                    transforms,
                    definition,
                    str(logical_id),
                    linked=written is None or logical_id in written,
                )
            )
            unresolved = whole_unknown(resolved)
            if unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT:
                malformed.append(str(logical_id))
            condition = definition.get("Condition")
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
                    # The stack creates the resource only when its condition holds
                    existence=Certainty.DEFINITE if condition is None else Certainty.CONDITIONAL,
                    condition=condition if isinstance(condition, str) else "",
                )
            )

        metadata: dict[str, Any] = {
            "template_version": data.get("AWSTemplateFormatVersion", ""),
            "description": data.get("Description", ""),
            **budget.as_metadata(),
        }
        # stream NORMALIZE: the facts that need other resources of the template
        gaps.extend(link_facts(resources))
        if unreadable:
            gaps.append(
                Gap(
                    GapReason.ENTRIES_NOT_RESOURCES,
                    f"Resources holds {len(unreadable)} entries that are not a mapping (the "
                    f"first is {unreadable[0]}): they are not resources that can be read and "
                    "were not analyzed",
                    detail=unreadable[0],
                    count=len(unreadable),
                )
            )
        if malformed:
            logger.warning(
                "%s: the Properties of %d resource(s) are not a mapping (the first is %s); "
                "they are reported as unknown and as not evaluable",
                source_path or "The CloudFormation template",
                len(malformed),
                malformed[0],
            )
            gaps.append(
                Gap(
                    GapReason.PROPERTIES_NOT_READABLE,
                    f"the Properties of {len(malformed)} of {len(resources)} resources are not "
                    f"a mapping (the first is {malformed[0]}): they cannot be read, so these "
                    "resources are reported as unknown, not as resources that set nothing",
                    detail=malformed[0],
                    count=len(malformed),
                )
            )
        if gaps:
            metadata["resolution_gaps"] = [gap.sentence for gap in gaps]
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
            gaps=gaps,
        )


def _resolve_resource(
    resolver: TemplateResolver,
    transforms: TemplateTransforms,
    definition: Mapping[str, Any],
    address: str,
    linked: bool = False,
) -> MapValue:
    """The resolved properties of one resource, given what transforms can do to it.

    ``linked`` says that the serverless transform can write into this resource; see
    ``_written_by_serverless``.

    This is where it is decided whether what the properties do not state is "not set".
    That needs proof, and the proof is that every way in which CloudFormation writes
    into a resource was ruled out, one after the other: no transform that rewrites the
    template, no macro over the definition, not a serverless resource (or one that is
    not shown to be ordinary), and not one the serverless transform writes into. Only
    the last line says ``Complete.STATED_IN_FULL``; every other way out is unknown.
    """
    properties = definition.get("Properties")
    if transforms.rewriting:
        return resolver.unknown_properties(
            properties, UnknownReason.TRANSFORM, transforms.rewriting[0], address
        )
    if TRANSFORM_KEY in definition:
        # The macro receives the whole definition, properties included
        name = transform_name(definition[TRANSFORM_KEY])
        return resolver.unknown_properties(definition, UnknownReason.TRANSFORM, name, address)
    cfn_type = definition.get("Type")
    # A type that is not plain text is not shown to be an ordinary one
    if transforms.serverless and (
        not isinstance(cfn_type, str) or cfn_type.startswith(SERVERLESS_TYPES)
    ):
        if transforms.serverless_globals:
            return resolver.unknown_properties(
                properties,
                UnknownReason.TRANSFORM,
                f"{SERVERLESS} with a Globals section",
                address,
            )
        return resolver.resolve_properties(
            properties, address, (UnknownReason.TRANSFORM, SERVERLESS)
        )
    if transforms.serverless and linked:
        detail = f"{SERVERLESS} can write into a resource that a serverless resource refers to"
        return resolver.resolve_properties(
            properties, address, (UnknownReason.TRANSFORM, detail), deep=True
        )
    return resolver.resolve_properties(properties, address, Complete.STATED_IN_FULL)


def _written_by_serverless(
    resolver: TemplateResolver, transforms: TemplateTransforms, template: Mapping[str, Any]
) -> frozenset[str] | None:
    """The ordinary resources that the serverless transform can write into.

    The transform writes into a resource that a serverless resource refers to; see
    ``template_transforms``. The answer is the set of those resources only when the
    template shows all of them: None means that any ordinary resource may be written
    into. Without the serverless transform the set is empty.

    Everything that is not shown to be an ordinary resource counts as a serverless one:
    a resource of a serverless type, an entry that ``Fn::ForEach`` generates resources
    from (their types and what they refer to are built from the loop variable), an
    entry that is not a mapping or has no plain type, and a definition that a macro
    rewrites. The ``Globals`` section is merged into every serverless resource, so what
    it refers to counts as well. As soon as one of these parts does not show everything
    it refers to (``TemplateResolver.named_as_written``), the answer is None.

    If the budget runs out here, every resource is then unknown as a whole for that
    reason, so nothing is hidden.
    """
    if not transforms.serverless or transforms.rewriting:
        return frozenset()
    resources = template.get("Resources")
    parts: list[object] = [template.get("Globals")]
    for logical_id, definition in resources.items() if isinstance(resources, Mapping) else ():
        if not _is_ordinary(logical_id, definition):
            parts.append(definition)
    found: set[str] = set()
    for part in parts:
        named = resolver.named_as_written(part)
        if named is None:
            return None
        found.update(named)
    return frozenset(found)


def _is_ordinary(logical_id: object, definition: object) -> bool:
    """Whether an entry of ``Resources`` is shown to be one resource of an ordinary type."""
    if not isinstance(logical_id, str) or logical_id.startswith(FOR_EACH_PREFIX):
        return False
    if not isinstance(definition, Mapping) or TRANSFORM_KEY in definition:
        return False
    cfn_type = definition.get("Type")
    return isinstance(cfn_type, str) and not cfn_type.startswith(SERVERLESS_TYPES)


def _template_gaps(transforms: TemplateTransforms) -> list[Gap]:
    """What the transforms of a template leave unresolved, each with its reason."""
    gaps: list[Gap] = []
    for name in transforms.rewriting:
        gaps.append(
            Gap(
                GapReason.TEMPLATE_REWRITTEN,
                f"the template is processed by {name}, which can rewrite any part of it: "
                "every resource is reported as unknown, and resources it adds were not "
                "analyzed",
                detail=name,
            )
        )
    if transforms.serverless:
        gaps.append(
            Gap(
                GapReason.SERVERLESS_GENERATED,
                f"{SERVERLESS} replaces every {SERVERLESS_TYPES}* resource by resources it "
                "generates: the generated resources (roles, policies, permissions, stages) "
                "were not analyzed, and what it writes into a resource that a serverless "
                "resource refers to (the notification configuration of a bucket, for one) is "
                "reported as unknown",
                detail=SERVERLESS,
            )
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

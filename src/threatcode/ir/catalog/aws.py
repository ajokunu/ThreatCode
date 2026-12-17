"""AWS resource categories and trust zones.

`CATEGORIES` and `ZONES` are prefix tables: a type matches the longest entry it starts with, and an
exact entry therefore beats a shorter prefix.
A type without a `ZONES` entry gets the default zone of its category (see `threatcode.ir.catalog`),
so the data stores, secret stores and monitoring services below need no zone entry of their own.

Network helpers that sit under a data store prefix (a DB subnet group, a parameter group) are exact
entries: they are NETWORK and PRIVATE whatever the data store they configure is.

Amazon Bedrock AgentCore types are exact entries by the kind of the typed model
(`threatcode.agentcore.model`), never prefixes: one AgentCore type is a prefix of another (a gateway
of a gateway target, a policy of a policy engine), and a type the model does not describe gets no
category and no zone of its own (`category_override`, `zone_override`).
"""

from __future__ import annotations

from typing import Any

from threatcode.agentcore import kinds as agentcore
from threatcode.ir.catalog.types import NodeCategory, TrustZone

# Amazon Bedrock AgentCore resources, by the kind of the typed model
AGENTCORE_CATEGORIES: dict[agentcore.Kind, NodeCategory] = {
    # A microVM that runs an agent, or code or a browser on an agent's behalf
    agentcore.Kind.RUNTIME: NodeCategory.SERVERLESS,
    agentcore.Kind.HARNESS: NodeCategory.SERVERLESS,
    agentcore.Kind.CODE_INTERPRETER: NodeCategory.SERVERLESS,
    agentcore.Kind.BROWSER: NodeCategory.SERVERLESS,
    # What requests pass through on their way to a runtime or a tool
    agentcore.Kind.RUNTIME_ENDPOINT: NodeCategory.NETWORK,
    agentcore.Kind.GATEWAY: NodeCategory.NETWORK,
    agentcore.Kind.GATEWAY_TARGET: NodeCategory.NETWORK,
    # Conversation events and the records extracted from them
    agentcore.Kind.MEMORY: NodeCategory.DATABASE,
    # Who may do what, and the identities and credentials agents act with
    agentcore.Kind.POLICY_ENGINE: NodeCategory.IAM,
    agentcore.Kind.POLICY: NodeCategory.IAM,
    agentcore.Kind.RESOURCE_POLICY: NodeCategory.IAM,
    agentcore.Kind.WORKLOAD_IDENTITY: NodeCategory.IAM,
    agentcore.Kind.OAUTH2_CREDENTIAL_PROVIDER: NodeCategory.IAM,
    agentcore.Kind.API_KEY_CREDENTIAL_PROVIDER: NodeCategory.IAM,
}

# The zone of an AgentCore resource by its kind alone. zone_override moves a gateway that
# authenticates nobody and a target that is a remote MCP server to the internet zone, each on a
# definite value only
AGENTCORE_TRUST_ZONES: dict[agentcore.Kind, TrustZone] = {
    agentcore.Kind.RUNTIME: TrustZone.PRIVATE,
    agentcore.Kind.HARNESS: TrustZone.PRIVATE,
    agentcore.Kind.CODE_INTERPRETER: TrustZone.PRIVATE,
    agentcore.Kind.BROWSER: TrustZone.PRIVATE,
    agentcore.Kind.RUNTIME_ENDPOINT: TrustZone.PRIVATE,
    # The one endpoint through which callers reach the tools behind it
    agentcore.Kind.GATEWAY: TrustZone.DMZ,
    agentcore.Kind.GATEWAY_TARGET: TrustZone.PRIVATE,
    agentcore.Kind.MEMORY: TrustZone.DATA,
    agentcore.Kind.POLICY_ENGINE: TrustZone.MANAGEMENT,
    agentcore.Kind.POLICY: TrustZone.MANAGEMENT,
    agentcore.Kind.RESOURCE_POLICY: TrustZone.MANAGEMENT,
    agentcore.Kind.WORKLOAD_IDENTITY: TrustZone.MANAGEMENT,
    agentcore.Kind.OAUTH2_CREDENTIAL_PROVIDER: TrustZone.MANAGEMENT,
    agentcore.Kind.API_KEY_CREDENTIAL_PROVIDER: TrustZone.MANAGEMENT,
}

CATEGORIES: dict[str, NodeCategory] = {
    # Compute
    "aws_instance": NodeCategory.COMPUTE,
    "aws_spot_instance_request": NodeCategory.COMPUTE,
    "aws_launch_template": NodeCategory.COMPUTE,
    "aws_launch_configuration": NodeCategory.COMPUTE,
    "aws_autoscaling": NodeCategory.COMPUTE,
    "aws_sagemaker": NodeCategory.COMPUTE,
    "aws_glue": NodeCategory.COMPUTE,
    # Containers
    "aws_ecs": NodeCategory.CONTAINER,
    "aws_eks": NodeCategory.CONTAINER,
    "aws_ecr": NodeCategory.CONTAINER,
    # Serverless
    "aws_lambda": NodeCategory.SERVERLESS,
    "aws_sfn": NodeCategory.SERVERLESS,
    # Managed API front doors
    "aws_api_gateway": NodeCategory.API,
    "aws_apigatewayv2": NodeCategory.API,
    "aws_lambda_function_url": NodeCategory.API,
    # Object, block and file storage
    "aws_s3": NodeCategory.STORAGE,
    "aws_ebs": NodeCategory.STORAGE,
    "aws_efs": NodeCategory.STORAGE,
    "aws_fsx": NodeCategory.STORAGE,
    "aws_volume_attachment": NodeCategory.STORAGE,
    "aws_backup_vault": NodeCategory.STORAGE,
    # Databases, caches, search and streams that hold data
    "aws_dynamodb": NodeCategory.DATABASE,
    "aws_rds": NodeCategory.DATABASE,
    "aws_db": NodeCategory.DATABASE,
    "aws_elasticache": NodeCategory.DATABASE,
    "aws_redshift": NodeCategory.DATABASE,
    "aws_docdb": NodeCategory.DATABASE,
    "aws_neptune": NodeCategory.DATABASE,
    "aws_memorydb": NodeCategory.DATABASE,
    "aws_dax": NodeCategory.DATABASE,
    "aws_qldb": NodeCategory.DATABASE,
    "aws_keyspaces": NodeCategory.DATABASE,
    "aws_timestreamwrite": NodeCategory.DATABASE,
    "aws_opensearch": NodeCategory.DATABASE,
    "aws_elasticsearch": NodeCategory.DATABASE,
    "aws_msk": NodeCategory.DATABASE,
    "aws_kinesis": NodeCategory.DATABASE,
    "aws_glue_catalog": NodeCategory.DATABASE,
    # Secret and key material
    "aws_kms": NodeCategory.SECRET,
    "aws_secretsmanager": NodeCategory.SECRET,
    "aws_ssm_parameter": NodeCategory.SECRET,
    "aws_acm_certificate": NodeCategory.SECRET,
    "aws_api_gateway_api_key": NodeCategory.SECRET,
    # Networks
    "aws_vpc": NodeCategory.NETWORK,
    "aws_subnet": NodeCategory.NETWORK,
    "aws_security_group": NodeCategory.NETWORK,
    "aws_default_security_group": NodeCategory.NETWORK,
    "aws_network_acl": NodeCategory.NETWORK,
    "aws_default_network_acl": NodeCategory.NETWORK,
    "aws_network_interface": NodeCategory.NETWORK,
    "aws_lb": NodeCategory.NETWORK,
    "aws_alb": NodeCategory.NETWORK,
    "aws_nlb": NodeCategory.NETWORK,
    "aws_elb": NodeCategory.NETWORK,
    "aws_route": NodeCategory.NETWORK,
    "aws_main_route_table_association": NodeCategory.NETWORK,
    "aws_internet_gateway": NodeCategory.NETWORK,
    "aws_egress_only_internet_gateway": NodeCategory.NETWORK,
    "aws_nat_gateway": NodeCategory.NETWORK,
    "aws_eip": NodeCategory.NETWORK,
    "aws_vpn": NodeCategory.NETWORK,
    "aws_customer_gateway": NodeCategory.NETWORK,
    "aws_ec2_transit_gateway": NodeCategory.NETWORK,
    "aws_dx": NodeCategory.NETWORK,
    "aws_wafv2": NodeCategory.NETWORK,
    "aws_waf": NodeCategory.NETWORK,
    # Network helpers under a data store prefix: exact entries beat the data store prefix
    "aws_db_subnet_group": NodeCategory.NETWORK,
    "aws_db_parameter_group": NodeCategory.NETWORK,
    "aws_db_option_group": NodeCategory.NETWORK,
    "aws_db_security_group": NodeCategory.NETWORK,
    "aws_rds_cluster_parameter_group": NodeCategory.NETWORK,
    "aws_elasticache_subnet_group": NodeCategory.NETWORK,
    "aws_elasticache_parameter_group": NodeCategory.NETWORK,
    "aws_redshift_subnet_group": NodeCategory.NETWORK,
    "aws_redshift_parameter_group": NodeCategory.NETWORK,
    "aws_docdb_subnet_group": NodeCategory.NETWORK,
    "aws_docdb_cluster_parameter_group": NodeCategory.NETWORK,
    "aws_neptune_subnet_group": NodeCategory.NETWORK,
    "aws_neptune_parameter_group": NodeCategory.NETWORK,
    "aws_neptune_cluster_parameter_group": NodeCategory.NETWORK,
    "aws_memorydb_subnet_group": NodeCategory.NETWORK,
    "aws_memorydb_parameter_group": NodeCategory.NETWORK,
    "aws_dax_subnet_group": NodeCategory.NETWORK,
    "aws_dax_parameter_group": NodeCategory.NETWORK,
    # Identity
    "aws_iam": NodeCategory.IAM,
    "aws_cognito": NodeCategory.IAM,
    # Edge, DNS and messaging
    "aws_cloudfront": NodeCategory.CDN,
    "aws_route53": NodeCategory.DNS,
    "aws_sns": NodeCategory.MESSAGING,
    "aws_sqs": NodeCategory.MESSAGING,
    "aws_mq": NodeCategory.MESSAGING,
    "aws_ses": NodeCategory.MESSAGING,
    # Monitoring, auditing and posture services
    "aws_cloudwatch": NodeCategory.MONITORING,
    "aws_cloudtrail": NodeCategory.MONITORING,
    "aws_config": NodeCategory.MONITORING,
    "aws_guardduty": NodeCategory.MONITORING,
    "aws_securityhub": NodeCategory.MONITORING,
    "aws_accessanalyzer": NodeCategory.MONITORING,
    "aws_macie2": NodeCategory.MONITORING,
    "aws_inspector2": NodeCategory.MONITORING,
    "aws_flow_log": NodeCategory.MONITORING,
    # Systems Manager is operations tooling; its parameters are the SECRET entry above
    "aws_ssm": NodeCategory.MONITORING,
    # Amazon Bedrock AgentCore, one exact entry per type of the typed model
    **{row.terraform: AGENTCORE_CATEGORIES[row.kind] for row in agentcore.RESOURCE_TYPES},
}

ZONES: dict[str, TrustZone] = {
    "aws_internet_gateway": TrustZone.INTERNET,
    # Internet facing by design; zone_override moves an internal load balancer or a private API
    "aws_cloudfront": TrustZone.DMZ,
    "aws_lb": TrustZone.DMZ,
    "aws_alb": TrustZone.DMZ,
    "aws_nlb": TrustZone.DMZ,
    "aws_elb": TrustZone.DMZ,
    "aws_nat_gateway": TrustZone.DMZ,
    "aws_wafv2": TrustZone.DMZ,
    "aws_waf": TrustZone.DMZ,
    "aws_cognito": TrustZone.DMZ,
    "aws_api_gateway": TrustZone.DMZ,
    "aws_apigatewayv2": TrustZone.DMZ,
    "aws_api_gateway_api_key": TrustZone.DATA,
    # Workloads
    "aws_lambda": TrustZone.PRIVATE,
    "aws_ecs": TrustZone.PRIVATE,
    "aws_instance": TrustZone.PRIVATE,
    # Data stores keep their entries; the rest are DATA through their category
    "aws_rds": TrustZone.DATA,
    "aws_dynamodb": TrustZone.DATA,
    "aws_s3": TrustZone.DATA,
    "aws_elasticache": TrustZone.DATA,
    "aws_iam": TrustZone.MANAGEMENT,
    "aws_cloudwatch": TrustZone.MANAGEMENT,
    # Helpers of a data store are plain network configuration
    "aws_db_subnet_group": TrustZone.PRIVATE,
    "aws_db_parameter_group": TrustZone.PRIVATE,
    "aws_db_option_group": TrustZone.PRIVATE,
    "aws_db_security_group": TrustZone.PRIVATE,
    "aws_rds_cluster_parameter_group": TrustZone.PRIVATE,
    "aws_elasticache_subnet_group": TrustZone.PRIVATE,
    "aws_elasticache_parameter_group": TrustZone.PRIVATE,
    "aws_redshift_subnet_group": TrustZone.PRIVATE,
    "aws_redshift_parameter_group": TrustZone.PRIVATE,
    "aws_docdb_subnet_group": TrustZone.PRIVATE,
    "aws_docdb_cluster_parameter_group": TrustZone.PRIVATE,
    "aws_neptune_subnet_group": TrustZone.PRIVATE,
    "aws_neptune_parameter_group": TrustZone.PRIVATE,
    "aws_neptune_cluster_parameter_group": TrustZone.PRIVATE,
    "aws_memorydb_subnet_group": TrustZone.PRIVATE,
    "aws_memorydb_parameter_group": TrustZone.PRIVATE,
    "aws_dax_subnet_group": TrustZone.PRIVATE,
    "aws_dax_parameter_group": TrustZone.PRIVATE,
    # Amazon Bedrock AgentCore, one exact entry per type of the typed model
    **{row.terraform: AGENTCORE_TRUST_ZONES[row.kind] for row in agentcore.RESOURCE_TYPES},
}

_LOAD_BALANCER_TYPES = frozenset({"aws_lb", "aws_alb", "aws_nlb", "aws_elb"})


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _contains(value: Any, wanted: str) -> bool:
    """Whether a string or a (nested) list of strings holds `wanted`, ignoring case."""
    if isinstance(value, str):
        return value.strip().upper() == wanted
    if isinstance(value, (list, tuple)):
        return any(_contains(item, wanted) for item in value)
    return False


def _endpoint_types(properties: dict[str, Any]) -> Any:
    """The `types` of an API Gateway `endpoint_configuration` block, in any spelling."""
    config = properties.get("endpoint_configuration")
    items = config if isinstance(config, list) else [config]
    found: list[Any] = []
    for item in items:
        if isinstance(item, dict) and "types" in item:
            found.append(item["types"])
    return found


def zone_override(resource_type: str, properties: dict[str, Any]) -> TrustZone | None:
    """The zone a property decides, else None.

    A load balancer with `internal` true is private, and any other keeps the DMZ of its type.
    An `internal` that is not known keeps the type default as well, because an unresolved value
    never selects a zone.
    An API Gateway REST API whose only endpoint type is PRIVATE is private.
    A Lambda function URL that requires no authorization faces the internet, and one that requires
    IAM does not.
    """
    if resource_type in _LOAD_BALANCER_TYPES and _is_true(properties.get("internal")):
        return TrustZone.PRIVATE
    if resource_type == "aws_api_gateway_rest_api":
        types = _endpoint_types(properties)
        if (
            types
            and _contains(types, "PRIVATE")
            and not _contains(types, "EDGE")
            and not _contains(types, "REGIONAL")
        ):
            return TrustZone.PRIVATE
    if resource_type == "aws_lambda_function_url":
        auth = properties.get("authorization_type")
        if isinstance(auth, str) and auth.strip().upper() == "NONE":
            return TrustZone.DMZ
    return _agentcore_zone(resource_type, properties)


def category_override(resource_type: str) -> NodeCategory | None:
    """An AgentCore type the typed model does not describe has no category of its own.

    Without this it would take the category of a described type it starts with
    (`aws_bedrockagentcore_memory_strategy` that of `aws_bedrockagentcore_memory`).
    """
    if agentcore.kind_of_terraform_type(resource_type) is agentcore.Kind.OTHER:
        return NodeCategory.UNKNOWN
    return None


def _agentcore_zone(resource_type: str, properties: dict[str, Any]) -> TrustZone | None:
    """The zone the derived facts of an AgentCore resource decide, else None.

    A gateway that authenticates nobody for certain takes requests from anyone, and a gateway
    target that is a remote MCP server is an endpoint a third party runs, as a remote MCP server of
    a client configuration is: both are in the internet zone. The facts are those the normalizer
    wrote under `_tc`, read through the typed model, and only a definite value decides: an unknown
    or missing fact keeps the zone of the kind. A type the model does not describe is private, the
    zone of no prefix it starts with.
    """
    kind = agentcore.kind_of_terraform_type(resource_type)
    if kind is agentcore.Kind.OTHER:
        return TrustZone.PRIVATE
    if kind not in (agentcore.Kind.GATEWAY, agentcore.Kind.GATEWAY_TARGET):
        return None
    # The typed model is loaded for a gateway or a target, and not by the catalog itself
    from threatcode.agentcore import model

    resource = model.resource_from_facts(model.facts_of(properties))
    open_gateway = (
        isinstance(resource, model.Gateway)
        and kind is agentcore.Kind.GATEWAY
        and resource.inbound_auth is model.InboundAuth.NONE
    )
    remote_target = (
        isinstance(resource, model.GatewayTarget)
        and kind is agentcore.Kind.GATEWAY_TARGET
        and resource.target_kind is model.TargetKind.MCP_SERVER
    )
    return TrustZone.INTERNET if open_gateway or remote_target else None

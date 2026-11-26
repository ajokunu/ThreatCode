"""Infrastructure graph node types."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from threatcode.agentcore import model as agentcore
from threatcode.ir.attributes import ResolvedAttributes
from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.values import (
    AttributePath,
    Certainty,
    Choice,
    ListValue,
    MapValue,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)

if TYPE_CHECKING:
    from threatcode.parsers.base import Evidence


class NodeCategory(str, Enum):
    COMPUTE = "compute"
    STORAGE = "storage"
    NETWORK = "network"
    DATABASE = "database"
    IAM = "iam"
    SERVERLESS = "serverless"
    CDN = "cdn"
    DNS = "dns"
    MONITORING = "monitoring"
    MESSAGING = "messaging"
    CONTAINER = "container"
    UNKNOWN = "unknown"

    @property
    def stride_element(self) -> str:
        """Map to STRIDE element type."""
        return _CATEGORY_TO_STRIDE.get(self, "process")


class TrustZone(str, Enum):
    INTERNET = "internet"
    DMZ = "dmz"
    PRIVATE = "private"
    DATA = "data"
    MANAGEMENT = "management"


# Map resource type prefixes to categories
CATEGORY_MAP: dict[str, NodeCategory] = {
    # AWS
    "aws_instance": NodeCategory.COMPUTE,
    "aws_launch_template": NodeCategory.COMPUTE,
    "aws_autoscaling_group": NodeCategory.COMPUTE,
    "aws_ecs": NodeCategory.CONTAINER,
    "aws_eks": NodeCategory.CONTAINER,
    "aws_lambda": NodeCategory.SERVERLESS,
    "aws_s3": NodeCategory.STORAGE,
    "aws_ebs": NodeCategory.STORAGE,
    "aws_dynamodb": NodeCategory.DATABASE,
    "aws_rds": NodeCategory.DATABASE,
    "aws_db": NodeCategory.DATABASE,
    "aws_elasticache": NodeCategory.DATABASE,
    "aws_vpc": NodeCategory.NETWORK,
    "aws_subnet": NodeCategory.NETWORK,
    "aws_security_group": NodeCategory.NETWORK,
    "aws_lb": NodeCategory.NETWORK,
    "aws_alb": NodeCategory.NETWORK,
    "aws_nlb": NodeCategory.NETWORK,
    "aws_route": NodeCategory.NETWORK,
    "aws_internet_gateway": NodeCategory.NETWORK,
    "aws_nat_gateway": NodeCategory.NETWORK,
    "aws_eip": NodeCategory.NETWORK,
    "aws_iam": NodeCategory.IAM,
    "aws_cloudfront": NodeCategory.CDN,
    "aws_route53": NodeCategory.DNS,
    "aws_cloudwatch": NodeCategory.MONITORING,
    "aws_sns": NodeCategory.MESSAGING,
    "aws_sqs": NodeCategory.MESSAGING,
    # Azure
    "azurerm_virtual_machine": NodeCategory.COMPUTE,
    "azurerm_linux_virtual_machine": NodeCategory.COMPUTE,
    "azurerm_windows_virtual_machine": NodeCategory.COMPUTE,
    "azurerm_storage": NodeCategory.STORAGE,
    "azurerm_virtual_network": NodeCategory.NETWORK,
    "azurerm_subnet": NodeCategory.NETWORK,
    "azurerm_network_security_group": NodeCategory.NETWORK,
    "azurerm_sql": NodeCategory.DATABASE,
    "azurerm_cosmosdb": NodeCategory.DATABASE,
    "azurerm_function_app": NodeCategory.SERVERLESS,
    "azurerm_kubernetes_cluster": NodeCategory.CONTAINER,
    "azurerm_network_security_rule": NodeCategory.NETWORK,
    "azurerm_sql_server": NodeCategory.DATABASE,
    "azurerm_sql_database": NodeCategory.DATABASE,
    # GCP
    "google_compute_instance": NodeCategory.COMPUTE,
    "google_storage_bucket": NodeCategory.STORAGE,
    "google_sql_database": NodeCategory.DATABASE,
    "google_cloudfunctions": NodeCategory.SERVERLESS,
    "google_compute_network": NodeCategory.NETWORK,
    "google_compute_firewall": NodeCategory.NETWORK,
    "google_container_cluster": NodeCategory.CONTAINER,
    "google_project_iam_member": NodeCategory.IAM,
    "google_service_account_key": NodeCategory.IAM,
    "google_storage_bucket_iam_member": NodeCategory.IAM,
    # Docker
    "dockerfile_image": NodeCategory.CONTAINER,
    "dockerfile_from": NodeCategory.CONTAINER,
    "dockerfile_run": NodeCategory.COMPUTE,
    "dockerfile_expose": NodeCategory.NETWORK,
    "dockerfile_env": NodeCategory.CONTAINER,
    "dockerfile_arg": NodeCategory.CONTAINER,
    "dockerfile_copy": NodeCategory.STORAGE,
    "dockerfile_add": NodeCategory.STORAGE,
    "dockerfile_user": NodeCategory.IAM,
    "dockerfile_healthcheck": NodeCategory.MONITORING,
    "dockerfile_workdir": NodeCategory.CONTAINER,
    "dockerfile_entrypoint": NodeCategory.CONTAINER,
    "dockerfile_cmd": NodeCategory.CONTAINER,
    "dockerfile_volume": NodeCategory.STORAGE,
    # Kubernetes
    "kubernetes_deployment": NodeCategory.CONTAINER,
    "kubernetes_daemon_set": NodeCategory.CONTAINER,
    "kubernetes_stateful_set": NodeCategory.CONTAINER,
    "kubernetes_replica_set": NodeCategory.CONTAINER,
    "kubernetes_pod": NodeCategory.CONTAINER,
    "kubernetes_job": NodeCategory.CONTAINER,
    "kubernetes_cron_job": NodeCategory.CONTAINER,
    "kubernetes_service": NodeCategory.NETWORK,
    "kubernetes_ingress": NodeCategory.NETWORK,
    "kubernetes_config_map": NodeCategory.STORAGE,
    "kubernetes_secret": NodeCategory.STORAGE,
    "kubernetes_network_policy": NodeCategory.NETWORK,
    "kubernetes_service_account": NodeCategory.IAM,
    "kubernetes_role": NodeCategory.IAM,
    "kubernetes_cluster_role": NodeCategory.IAM,
    "kubernetes_role_binding": NodeCategory.IAM,
    "kubernetes_cluster_role_binding": NodeCategory.IAM,
    "kubernetes_namespace": NodeCategory.CONTAINER,
    "kubernetes_pvc": NodeCategory.STORAGE,
    # MCP client configuration
    "mcp_server": NodeCategory.COMPUTE,
    # Dependencies
    "dependency_npm": NodeCategory.UNKNOWN,
    "dependency_pypi": NodeCategory.UNKNOWN,
    "dependency_go": NodeCategory.UNKNOWN,
    "dependency_crates.io": NodeCategory.UNKNOWN,
    "dependency_rubygems": NodeCategory.UNKNOWN,
    "dependency_packagist": NodeCategory.UNKNOWN,
}

_CATEGORY_TO_STRIDE: dict[NodeCategory, str] = {
    NodeCategory.COMPUTE: "process",
    NodeCategory.STORAGE: "data_store",
    NodeCategory.NETWORK: "data_flow",
    NodeCategory.DATABASE: "data_store",
    NodeCategory.IAM: "external_entity",
    NodeCategory.SERVERLESS: "process",
    NodeCategory.CDN: "data_flow",
    NodeCategory.DNS: "data_flow",
    NodeCategory.MONITORING: "process",
    NodeCategory.MESSAGING: "data_flow",
    NodeCategory.CONTAINER: "process",
    NodeCategory.UNKNOWN: "process",
}

# Trust zone inference based on resource type
TRUST_ZONE_MAP: dict[str, TrustZone] = {
    "aws_internet_gateway": TrustZone.INTERNET,
    "aws_cloudfront": TrustZone.DMZ,
    "aws_lb": TrustZone.DMZ,
    "aws_alb": TrustZone.DMZ,
    "aws_nlb": TrustZone.DMZ,
    "aws_lambda": TrustZone.PRIVATE,
    "aws_ecs": TrustZone.PRIVATE,
    "aws_instance": TrustZone.PRIVATE,
    "aws_rds": TrustZone.DATA,
    "aws_dynamodb": TrustZone.DATA,
    "aws_s3": TrustZone.DATA,
    "aws_elasticache": TrustZone.DATA,
    "aws_iam": TrustZone.MANAGEMENT,
    "aws_cloudwatch": TrustZone.MANAGEMENT,
    # Azure
    "azurerm_kubernetes_cluster": TrustZone.PRIVATE,
    "azurerm_network_security_rule": TrustZone.DMZ,
    "azurerm_sql_server": TrustZone.DATA,
    "azurerm_sql_database": TrustZone.DATA,
    # GCP
    "google_container_cluster": TrustZone.PRIVATE,
    "google_project_iam_member": TrustZone.MANAGEMENT,
    "google_service_account_key": TrustZone.MANAGEMENT,
    # Docker
    "dockerfile_expose": TrustZone.DMZ,
    "dockerfile_image": TrustZone.PRIVATE,
    "dockerfile_user": TrustZone.MANAGEMENT,
    # Kubernetes
    "kubernetes_ingress": TrustZone.DMZ,
    "kubernetes_service": TrustZone.DMZ,
    "kubernetes_deployment": TrustZone.PRIVATE,
    "kubernetes_pod": TrustZone.PRIVATE,
    "kubernetes_secret": TrustZone.DATA,
    "kubernetes_config_map": TrustZone.DATA,
    "kubernetes_service_account": TrustZone.MANAGEMENT,
    "kubernetes_role": TrustZone.MANAGEMENT,
    "kubernetes_cluster_role": TrustZone.MANAGEMENT,
    "kubernetes_network_policy": TrustZone.PRIVATE,
    # MCP servers run locally unless the config points at a remote URL
    "mcp_server": TrustZone.PRIVATE,
}

# Amazon Bedrock AgentCore resources, by the kind of the typed model
# (threatcode.agentcore.model) and not by type prefix: one AgentCore type is a prefix of
# another (a gateway of a gateway target, a runtime of a runtime endpoint), and a type
# the model does not describe gets no category and no zone of its own.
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

# The zone of an AgentCore resource by its kind alone. infer_trust_zone moves a gateway
# that authenticates nobody and a target that is a remote MCP server to the internet zone,
# each on a definite value only; trust_zone_alternatives names the internet zone as well
# where that value is not known.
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

# Pre-sorted prefix lists (longest prefix first) — rebuilt on registration
_CATEGORY_PREFIXES: list[tuple[str, NodeCategory]] = sorted(
    CATEGORY_MAP.items(), key=lambda x: -len(x[0])
)
_TRUST_ZONE_PREFIXES: list[tuple[str, TrustZone]] = sorted(
    TRUST_ZONE_MAP.items(), key=lambda x: -len(x[0])
)


def _rebuild_category_prefixes() -> None:
    """Rebuild pre-sorted category prefix list after registration."""
    global _CATEGORY_PREFIXES
    _CATEGORY_PREFIXES = sorted(CATEGORY_MAP.items(), key=lambda x: -len(x[0]))


def _rebuild_trust_zone_prefixes() -> None:
    """Rebuild pre-sorted trust zone prefix list after registration."""
    global _TRUST_ZONE_PREFIXES
    _TRUST_ZONE_PREFIXES = sorted(TRUST_ZONE_MAP.items(), key=lambda x: -len(x[0]))


def register_category(prefix: str, category: NodeCategory) -> None:
    """Register a custom resource type prefix → NodeCategory mapping.

    Use this to extend ThreatCode for non-cloud resource types (K8s, Docker, etc.).
    """
    CATEGORY_MAP[prefix] = category
    _rebuild_category_prefixes()


def register_trust_zone(prefix: str, zone: TrustZone) -> None:
    """Register a custom resource type prefix → TrustZone mapping.

    Use this to extend ThreatCode for non-cloud resource types (K8s, Docker, etc.).
    """
    TRUST_ZONE_MAP[prefix] = zone
    _rebuild_trust_zone_prefixes()


def categorize_resource(resource_type: str) -> NodeCategory:
    """Determine node category from resource type using prefix matching."""
    # Exact match first
    if resource_type in CATEGORY_MAP:
        return CATEGORY_MAP[resource_type]
    # An AgentCore resource: by its kind, never by a prefix it shares with another kind
    kind = agentcore.kind_of_terraform_type(resource_type)
    if kind in AGENTCORE_CATEGORIES:
        return AGENTCORE_CATEGORIES[kind]
    # Prefix match (e.g., aws_s3_bucket matches aws_s3)
    for prefix, category in _CATEGORY_PREFIXES:
        if resource_type.startswith(prefix):
            return category
    return NodeCategory.UNKNOWN


def infer_trust_zone(resource_type: str, properties: dict[str, Any]) -> TrustZone:
    """Infer trust zone from resource type and properties."""
    # Heuristic: public subnet or public IP → DMZ (check before static map)
    if properties.get("map_public_ip_on_launch") or properties.get("associate_public_ip_address"):
        return TrustZone.DMZ

    # Public RDS → DMZ
    if properties.get("publicly_accessible"):
        return TrustZone.DMZ

    # A remote MCP server is a third-party endpoint outside the local machine
    if (
        resource_type == "mcp_server"
        and properties.get("is_remote")
        and not properties.get("is_loopback")
    ):
        return TrustZone.INTERNET

    # An AgentCore resource: by its kind and its derived facts, unless a zone was
    # registered for exactly this type
    kind = agentcore.kind_of_terraform_type(resource_type)
    if kind in AGENTCORE_TRUST_ZONES and resource_type not in TRUST_ZONE_MAP:
        if _is_open_to_the_internet(kind, properties) is True:
            return TrustZone.INTERNET
        return AGENTCORE_TRUST_ZONES[kind]

    for prefix, zone in _TRUST_ZONE_PREFIXES:
        if resource_type.startswith(prefix):
            return zone

    return TrustZone.PRIVATE


def trust_zone_alternatives(resource_type: str, properties: dict[str, Any]) -> frozenset[TrustZone]:
    """The zones other than ``infer_trust_zone``'s that a resource may be in, because a
    fact that decides its zone is not known; empty when its zone is certain.

    The zone of an AgentCore gateway rests on whether it authenticates its callers, and
    that of a gateway target on whether it is a remote MCP server. Only a definite value
    decides either: a gateway whose inbound authorization is not known (not collected,
    computed in a plan, a parameter of a template) is in its zone by kind or in the
    internet zone, and so is a target whose kind is not known. ``infer_trust_zone``
    names the zone by kind for it, and this the internet zone besides, so that no
    crossing is claimed that one of the two would not make
    (``InfraGraph._mark_trust_boundary_crossings``).
    """
    kind = agentcore.kind_of_terraform_type(resource_type)
    if kind not in AGENTCORE_TRUST_ZONES or resource_type in TRUST_ZONE_MAP:
        return frozenset()
    if _is_open_to_the_internet(kind, properties) is None:
        return frozenset({TrustZone.INTERNET}) - {infer_trust_zone(resource_type, properties)}
    return frozenset()


def _is_open_to_the_internet(kind: agentcore.Kind, properties: dict[str, Any]) -> bool | None:
    """Whether the derived facts put an AgentCore resource outside every trust boundary;
    None when the fact that decides it is not known.

    A gateway that authenticates nobody for certain takes requests from anyone, and a
    gateway target that is a remote MCP server is an endpoint a third party runs, as a
    remote MCP server of a client configuration is. The facts are those the normalizer
    wrote under ``_tc``. Only a definite value decides: a fact that is unknown or
    missing moves nothing here, and makes the zone uncertain
    (``trust_zone_alternatives``). A kind whose zone rests on no fact is never open.
    """
    if kind not in (agentcore.Kind.GATEWAY, agentcore.Kind.GATEWAY_TARGET):
        return False
    resource = agentcore.resource_from_facts(agentcore.facts_of(properties))
    if isinstance(resource, agentcore.Gateway) and kind is agentcore.Kind.GATEWAY:
        if resource.inbound_auth is agentcore.InboundAuth.UNKNOWN:
            return None
        return resource.inbound_auth is agentcore.InboundAuth.NONE
    if isinstance(resource, agentcore.GatewayTarget) and kind is agentcore.Kind.GATEWAY_TARGET:
        if resource.target_kind is agentcore.TargetKind.UNKNOWN:
            return None
        return resource.target_kind is agentcore.TargetKind.MCP_SERVER
    return None


def not_collected_in(value: Value | None) -> bool:
    """Whether a part of ``value`` is unknown because it was not collected
    (``UnknownReason.NOT_COLLECTED``), as a whole or anywhere inside it."""
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            if any(
                isinstance(segment, Unknown) and segment.reason is UnknownReason.NOT_COLLECTED
                for segment in current.segments
            ):
                return True
        elif isinstance(current, (ListValue, MapValue)):
            stack.append(current.rest)
            if isinstance(current, ListValue):
                stack.extend(current.items)
            else:
                stack.extend(child for _, child in current.entries)
        elif isinstance(current, Choice):
            stack.extend(current.options)
    return False


ATTACHED_DOCUMENTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "aws_bedrockagentcore_resource_policy": "policy",
        "aws_dynamodb_resource_policy": "policy",
        "aws_ecr_repository_policy": "policy",
    }
)
"""The resource types that are nothing but one document attached to another resource,
with the attribute that holds it. A snapshot of a deployed account holds a node of one
of them whose document was not collected when the read of it did not return: whether
the resource has that document at all is then not known (``InfraNode.existence_known``,
which ``InfraGraph.from_parsed`` sets). Every such type the AgentCore converter writes
is here (tests/test_collector/test_existence_unknown.py)."""


def document_not_collected(node: InfraNode) -> bool:
    """Whether ``node`` is one of ``ATTACHED_DOCUMENTS`` whose document was not collected."""
    document = ATTACHED_DOCUMENTS.get(node.resource_type)
    return document is not None and not_collected_in(node.attribute((document,)))


@dataclass
class InfraNode(ResolvedAttributes):
    id: str
    resource_type: str
    name: str
    category: NodeCategory
    trust_zone: TrustZone
    properties: dict[str, Any] = field(default_factory=dict)
    provider: str = ""
    module: str = ""
    boundary: str = ""  # declared boundary id; see ParsedResource.boundary
    evidence: Evidence = "config"  # see ParsedResource.evidence
    # Attribute path to what the attribute reads; see ParsedResource.references
    references: dict[AttributePath, tuple[Read, ...]] = field(default_factory=dict)
    # The properties with references followed; see ParsedResource.resolved
    resolved: MapValue | None = None
    # Policy documents rebuilt on an assumption; see ParsedResource.recovered_policies
    recovered_policies: dict[AttributePath, RecoveredDocument] = field(default_factory=dict)
    # The resolution budget ran out on this node; see ParsedResource.truncated
    truncated: bool = False
    # Whether the node exists once the input is deployed, and the condition that
    # decides it; see ParsedResource.existence
    existence: Certainty = Certainty.DEFINITE
    condition: str = ""
    # The zones other than trust_zone that the node may be in, because a fact that
    # decides its zone is not known; see trust_zone_alternatives
    zone_alternatives: frozenset[TrustZone] = frozenset()
    # False for a node whose existence is not known: a document attached to another
    # resource (``ATTACHED_DOCUMENTS``) that a snapshot holds because the read of it did
    # not return, so that whether the resource has one is not known. Such a node takes
    # part in the access analysis as any other (a document that may be there may deny a
    # request) and raises nothing of its own: no rule matches it, and no trust boundary
    # is crossed from or into it (``possible_zones``). ``InfraGraph.from_parsed`` sets it;
    # every node of a plan or a template exists as its ``existence`` says.
    existence_known: bool = True
    # Whether ``resolved`` holds a value not collected, kept with the tree it was worked
    # out on; read through ``holds_not_collected``
    _not_collected: tuple[MapValue | None, bool] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    @property
    def stride_element(self) -> str:
        return self.category.stride_element

    @property
    def possible_zones(self) -> frozenset[TrustZone]:
        """Every zone the node may be in: its zone, and the alternatives; every zone for a
        node whose existence is not known (``existence_known``), so that no crossing is
        claimed from or into it."""
        if not self.existence_known:
            return frozenset(TrustZone)
        return frozenset({self.trust_zone}) | self.zone_alternatives

    @property
    def holds_not_collected(self) -> bool:
        """Whether a value of the resolved properties was not collected (``not_collected_in``).

        Worked out once per resolved tree, the first time it is asked, and kept with that
        tree: a tree that is replaced is read again. Every rule asks it of every node it
        applies to (``engine.rules.matcher``), so a scan reads each node's values once.
        """
        resolved = self.resolved
        kept = self._not_collected
        if kept is None or kept[0] is not resolved:
            kept = (resolved, not_collected_in(resolved))
            self._not_collected = kept
        return kept[1]

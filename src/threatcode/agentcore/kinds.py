"""The kinds of Amazon Bedrock AgentCore resource and their types in both dialects.

The part of the typed model (``threatcode.agentcore.model``) that the graph's catalog and
the parsers read on every scan, whatever the input holds: the kinds, the table of the
CloudFormation and the Terraform type of each, and the prefixes of the types. It loads
nothing else of the AgentCore package, so that a scan of an input without AgentCore pays
for no more of it (amendment A29 C1 of plans/port-1.0.0.md). ``model`` holds the same
names.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

CLOUDFORMATION_PREFIX = "AWS::BedrockAgentCore::"
TERRAFORM_PREFIX = "aws_bedrockagentcore_"
"""Every Terraform AgentCore type starts with this, and so does every resource type a
graph node of an AgentCore resource carries, whichever dialect it came from. The rules
match on this prefix and tell the kinds apart by ``_tc.kind``, because rule matching is
by type prefix and ``aws_bedrockagentcore_gateway`` is a prefix of
``aws_bedrockagentcore_gateway_target``."""

TERRAFORM_PROVIDER_VERSION = "6.73.0"
"""The release of hashicorp/aws whose documentation the Terraform names were read from."""

AGENTCORE_SERVICE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"
"""The service principal an AgentCore execution role trusts (fact
``aws.execution-role.trust-policy``)."""


def terraform_documentation(page: str) -> str:
    """The URL of a resource page of the provider documentation at the pinned release.

    ``page`` is the file name without its extension, for example
    ``bedrockagentcore_gateway`` or ``iam_role``.
    """
    return (
        "https://github.com/hashicorp/terraform-provider-aws/blob/"
        f"v{TERRAFORM_PROVIDER_VERSION}/website/docs/r/{page}.html.markdown"
    )


# ---------------------------------------------------------------------------
# Kinds and resource types
# ---------------------------------------------------------------------------


class Kind(str, Enum):
    """What an AgentCore resource is, whichever dialect declares it."""

    RUNTIME = "runtime"
    RUNTIME_ENDPOINT = "runtime_endpoint"
    HARNESS = "harness"
    GATEWAY = "gateway"
    GATEWAY_TARGET = "gateway_target"
    CODE_INTERPRETER = "code_interpreter"
    """A custom code interpreter. The AWS-owned one is not a resource of a template."""
    BROWSER = "browser"
    """A custom browser."""
    MEMORY = "memory"
    POLICY_ENGINE = "policy_engine"
    POLICY = "policy"
    RESOURCE_POLICY = "resource_policy"
    WORKLOAD_IDENTITY = "workload_identity"
    OAUTH2_CREDENTIAL_PROVIDER = "oauth2_credential_provider"
    API_KEY_CREDENTIAL_PROVIDER = "api_key_credential_provider"
    OTHER = "other"
    """An AgentCore resource type the model does not describe, for example a payment
    manager. It carries ``_tc.kind`` and no other fact, and no rule fires on it."""


@dataclass(frozen=True)
class ResourceType:
    """The names of one kind of resource in both dialects."""

    kind: Kind
    cloudformation: str
    terraform: str
    terraform_documentation: str
    """The page of the provider documentation that names the Terraform type."""


def _resource_type(kind: Kind, cloudformation: str, terraform: str) -> ResourceType:
    return ResourceType(
        kind=kind,
        cloudformation=f"{CLOUDFORMATION_PREFIX}{cloudformation}",
        terraform=f"{TERRAFORM_PREFIX}{terraform}",
        terraform_documentation=terraform_documentation(f"bedrockagentcore_{terraform}"),
    )


RESOURCE_TYPES: tuple[ResourceType, ...] = (
    _resource_type(Kind.RUNTIME, "Runtime", "agent_runtime"),
    _resource_type(Kind.RUNTIME_ENDPOINT, "RuntimeEndpoint", "agent_runtime_endpoint"),
    _resource_type(Kind.HARNESS, "Harness", "harness"),
    _resource_type(Kind.GATEWAY, "Gateway", "gateway"),
    _resource_type(Kind.GATEWAY_TARGET, "GatewayTarget", "gateway_target"),
    _resource_type(Kind.CODE_INTERPRETER, "CodeInterpreterCustom", "code_interpreter"),
    _resource_type(Kind.BROWSER, "BrowserCustom", "browser"),
    _resource_type(Kind.MEMORY, "Memory", "memory"),
    _resource_type(Kind.POLICY_ENGINE, "PolicyEngine", "policy_engine"),
    _resource_type(Kind.POLICY, "Policy", "policy"),
    _resource_type(Kind.RESOURCE_POLICY, "ResourcePolicy", "resource_policy"),
    _resource_type(Kind.WORKLOAD_IDENTITY, "WorkloadIdentity", "workload_identity"),
    _resource_type(
        Kind.OAUTH2_CREDENTIAL_PROVIDER, "OAuth2CredentialProvider", "oauth2_credential_provider"
    ),
    _resource_type(
        Kind.API_KEY_CREDENTIAL_PROVIDER,
        "ApiKeyCredentialProvider",
        "api_key_credential_provider",
    ),
)
"""The CloudFormation and the Terraform type of every kind but ``OTHER``.

This table replaces the generic CloudFormation-to-Terraform name conversion for
AgentCore types: the conversion gives ``aws_bedrockagentcore_runtime``,
``..._code_interpreter_custom``, ``..._browser_custom`` and
``..._o_auth2_credential_provider``, none of which is a Terraform type."""

_BY_KIND: Mapping[Kind, ResourceType] = MappingProxyType({row.kind: row for row in RESOURCE_TYPES})
_BY_CLOUDFORMATION: Mapping[str, ResourceType] = MappingProxyType(
    {row.cloudformation: row for row in RESOURCE_TYPES}
)
_BY_TERRAFORM: Mapping[str, ResourceType] = MappingProxyType(
    {row.terraform: row for row in RESOURCE_TYPES}
)


def resource_type(kind: Kind) -> ResourceType:
    """The type names of a kind. Raises ``KeyError`` for ``Kind.OTHER``, which has none."""
    return _BY_KIND[kind]


def kind_of_cloudformation_type(type_name: object) -> Kind | None:
    """The kind of a CloudFormation resource type; None when it is not an AgentCore type.

    An ``AWS::BedrockAgentCore::`` type the table does not list is ``Kind.OTHER``.
    """
    if not isinstance(type_name, str):
        return None
    row = _BY_CLOUDFORMATION.get(type_name)
    if row is not None:
        return row.kind
    return Kind.OTHER if type_name.startswith(CLOUDFORMATION_PREFIX) else None


def kind_of_terraform_type(type_name: object) -> Kind | None:
    """The kind of a Terraform resource type; None when it is not an AgentCore type.

    An ``aws_bedrockagentcore_`` type the table does not list is ``Kind.OTHER``. Give
    this the type as Terraform spells it. The generic conversion of a CloudFormation
    type is not a Terraform type: ``aws_bedrockagentcore_runtime`` is ``OTHER`` here,
    so a CloudFormation resource goes through ``kind_of_cloudformation_type``.
    """
    if not isinstance(type_name, str):
        return None
    row = _BY_TERRAFORM.get(type_name)
    if row is not None:
        return row.kind
    return Kind.OTHER if type_name.startswith(TERRAFORM_PREFIX) else None


def terraform_type(cloudformation_type: object) -> str | None:
    """The Terraform type of a CloudFormation AgentCore type the table lists, else None.

    None tells the caller to keep its generic conversion: for a type that is not an
    AgentCore type, and for an AgentCore type of ``Kind.OTHER``, whose converted name
    still starts with ``aws_bedrockagentcore_``.
    """
    if not isinstance(cloudformation_type, str):
        return None
    row = _BY_CLOUDFORMATION.get(cloudformation_type)
    return row.terraform if row is not None else None


EXECUTION_ROLE_KINDS: tuple[Kind, ...] = (
    Kind.RUNTIME,
    Kind.HARNESS,
    Kind.GATEWAY,
    Kind.CODE_INTERPRETER,
    Kind.BROWSER,
    Kind.MEMORY,
)
"""The kinds that name an IAM role the resource runs as (fact
``cfn.execution-role-properties``); each carries the ``execution_role`` fact."""

MICROVM_KINDS: tuple[Kind, ...] = (
    Kind.RUNTIME,
    Kind.HARNESS,
    Kind.CODE_INTERPRETER,
    Kind.BROWSER,
)
"""The kinds that run in a microVM whose metadata service hands the execution role's
credentials to any code inside it (facts ``aws.mmds.credentials`` and
``research.beyondtrust.microvm-credentials``)."""

AGENT_KINDS: tuple[Kind, ...] = (Kind.RUNTIME, Kind.HARNESS)
"""The kinds that run an agent, which the analysis assumes to be prompt-injected."""

OPTIONAL_ROLE_KINDS: tuple[Kind, ...] = (Kind.CODE_INTERPRETER, Kind.BROWSER)
"""The microVM kinds whose execution role is optional (fact
``research.beyondtrust.role-optional``); each carries the ``has_execution_role`` fact."""

"""The typed model of Amazon Bedrock AgentCore resources.

CloudFormation and Terraform describe the same AgentCore resources in two
shapes. The normalizer reads either shape into the classes of this module, and
the rules and the access analysis work on what the normalizer wrote. This
module is pure data and small helpers: it parses no template and resolves no
reference.

What is here:

- ``Kind``: the kinds of AgentCore resource the model describes, and ``OTHER``
  for an AgentCore resource type it does not describe.
- ``RESOURCE_TYPES``: the CloudFormation and the Terraform type of each kind.
  The two do not follow one naming scheme (``AWS::BedrockAgentCore::Runtime``
  is ``aws_bedrockagentcore_agent_runtime``), so the table is explicit.
- ``TriState`` and the enums of the derived facts. Every one has an unknown
  value, and a rule fires only on a definite one.
- One frozen dataclass per kind, the normalized form of a resource, and
  ``IamRoleFacts`` for the facts an IAM role carries.

How the normalized form is stored: a copy of a resource's properties carries
the derived facts under the reserved key ``_tc``, one entry per fact, so a rule
reads ``_tc.inbound_auth``. ``Resource.to_facts`` writes that mapping and
``resource_from_facts`` reads it back. The stored values are:

- a tri-state fact is ``true`` or ``false``;
- an enum fact is the value of its enum, a lower-case string;
- a reference fact is the address of a resource of the same input;
- a fact the input does not determine, of any type, is a
  ``threatcode.values.Unknown`` whose reference is ``_tc.<fact>``, so that
  1.0.0's rule matcher reads it as its third truth value and no rule fires on it.

This module and ``to_facts`` spell "unknown" as ``UNKNOWN`` (the string
``"unknown"``); ``threatcode.agentcore.normalize.with_facts`` stores that
spelling as the ``Unknown``, and the readers here read both, and any value a
field does not know, as unknown.

What each fact means and how it is derived in each dialect is the table in
``threatcode.agentcore.tc_facts``; the fields of the classes here and the
entries of that table (``tc_facts.FACTS``) are kept equal by the tests.

``_tc`` is reserved: it is always computed and never read from the input. The
readers below take the mapping the normalizer and the role pass wrote; a
``_tc`` that a template or a plan holds is dropped before any fact is written
and never reaches them. One fact under ``_tc`` has no field here, because
another module defines and reads it: the normalizer's ``normalization_problem``
(``tc_facts.OTHER_FACTS``). A reader that meets a key it has no field for
ignores it.
"""

from __future__ import annotations

import typing
from collections.abc import Mapping
from dataclasses import dataclass, fields
from enum import Enum
from types import MappingProxyType
from typing import Any, ClassVar

from threatcode.agentcore import kinds as _kinds
from threatcode.agentcore import reserved as _reserved
from threatcode.values import is_unknown

# The kinds and the table of their types live apart (``kinds``), so that the catalog and the
# parsers read them without loading this module; they are names of this module as well
AGENT_KINDS = _kinds.AGENT_KINDS
CLOUDFORMATION_PREFIX = _kinds.CLOUDFORMATION_PREFIX
EXECUTION_ROLE_KINDS = _kinds.EXECUTION_ROLE_KINDS
MICROVM_KINDS = _kinds.MICROVM_KINDS
OPTIONAL_ROLE_KINDS = _kinds.OPTIONAL_ROLE_KINDS
RESOURCE_TYPES = _kinds.RESOURCE_TYPES
TERRAFORM_PREFIX = _kinds.TERRAFORM_PREFIX
TERRAFORM_PROVIDER_VERSION = _kinds.TERRAFORM_PROVIDER_VERSION
Kind = _kinds.Kind
ResourceType = _kinds.ResourceType
kind_of_cloudformation_type = _kinds.kind_of_cloudformation_type
kind_of_terraform_type = _kinds.kind_of_terraform_type
resource_type = _kinds.resource_type
terraform_documentation = _kinds.terraform_documentation
terraform_type = _kinds.terraform_type

# The key of the derived facts, with the parsers' dropping of it (``reserved``)
RESERVED_KEY = _reserved.RESERVED_KEY

UNKNOWN = "unknown"
"""How "unknown" is spelt under ``_tc``, for a fact of any type."""

KIND_FACT = "kind"
"""The fact every AgentCore resource carries: ``_tc.kind``."""

IAM_ROLE_CLOUDFORMATION_TYPE = "AWS::IAM::Role"
IAM_ROLE_TERRAFORM_TYPE = "aws_iam_role"

AGENTCORE_SERVICE_PRINCIPAL = _kinds.AGENTCORE_SERVICE_PRINCIPAL

FULL_ACCESS_MANAGED_POLICIES: tuple[str, ...] = (
    "AdministratorAccess",
    "BedrockAgentCoreFullAccess",
    "PowerUserAccess",
)
"""The AWS managed policies that allow every ``bedrock-agentcore`` action on every
AgentCore resource: the vendored document of each allows every action of the vendored
service reference that takes a resource type, on every such resource. The tests prove it
with the IAM evaluator, and prove that no other vendored policy does."""


# ---------------------------------------------------------------------------
# Fact values
# ---------------------------------------------------------------------------


class TriState(Enum):
    """True, false, or not known.

    Not a ``str`` and not truthy on purpose. A tri-state fact is the JSON value
    ``true`` or ``false`` or the string ``"unknown"``, which is what ``as_property``
    gives, and which ``normalize.with_facts`` stores under ``_tc`` as 1.0.0's
    ``Unknown``; a member written into the properties as it is would be none of the
    three, and ``if fact:`` would read unknown as true. Both mistakes fail loudly: the
    first when the properties are serialized, the second at once.
    """

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"

    @classmethod
    def of(cls, value: bool | None) -> TriState:
        """``True`` and ``False`` as they are; ``None`` is unknown."""
        if value is None:
            return cls.UNKNOWN
        return cls.TRUE if value else cls.FALSE

    @classmethod
    def from_property(cls, value: object) -> TriState:
        """Read a stored fact: only the booleans are definite, everything else is unknown."""
        if value is True:
            return cls.TRUE
        if value is False:
            return cls.FALSE
        return cls.UNKNOWN

    def as_property(self) -> bool | str:
        """The JSON value stored under ``_tc``."""
        if self is TriState.TRUE:
            return True
        if self is TriState.FALSE:
            return False
        return UNKNOWN

    @property
    def definite(self) -> bool:
        return self is not TriState.UNKNOWN

    def __bool__(self) -> bool:
        raise TypeError(
            "a TriState has three values and no truth value; compare it with TriState.TRUE"
        )


class InboundAuth(str, Enum):
    """Who may call a runtime, a harness or a gateway."""

    AWS_IAM = "aws_iam"
    """SigV4: the caller's IAM policies and the resource policy decide."""
    CUSTOM_JWT = "custom_jwt"
    """A bearer token of a configured issuer; IAM does not decide."""
    NONE = "none"
    """A gateway that authenticates nobody."""
    AUTHENTICATE_ONLY = "authenticate_only"
    """A gateway that checks the SigV4 signature and authorizes nothing: any authenticated
    IAM principal is forwarded, whatever its permissions."""
    UNKNOWN = "unknown"


class NetworkMode(str, Enum):
    PUBLIC = "public"
    SANDBOX = "sandbox"
    """Code interpreters only."""
    VPC = "vpc"
    UNKNOWN = "unknown"


class PolicyEngineMode(str, Enum):
    """What the policy engine of a gateway does with a decision."""

    ENFORCE = "enforce"
    LOG_ONLY = "log_only"
    NONE = "none"
    """The gateway has no policy engine."""
    UNKNOWN = "unknown"


class EnforcementMode(str, Enum):
    """The enforcement mode of one policy."""

    ACTIVE = "active"
    LOG_ONLY = "log_only"
    UNKNOWN = "unknown"


class TargetKind(str, Enum):
    """What a gateway target forwards to: the protocol family and the member chosen in it."""

    MCP_LAMBDA = "mcp_lambda"
    MCP_OPEN_API_SCHEMA = "mcp_open_api_schema"
    MCP_SMITHY_MODEL = "mcp_smithy_model"
    MCP_SERVER = "mcp_server"
    """A remote MCP server, reached at an endpoint URL."""
    MCP_API_GATEWAY = "mcp_api_gateway"
    MCP_CONNECTOR = "mcp_connector"
    HTTP_AGENTCORE_RUNTIME = "http_agentcore_runtime"
    HTTP_PASSTHROUGH = "http_passthrough"
    HTTP_CONNECTOR = "http_connector"
    """CloudFormation only: provider 6.73.0 documents no ``http.connector`` block."""
    INFERENCE_CONNECTOR = "inference_connector"
    INFERENCE_PROVIDER = "inference_provider"
    UNKNOWN = "unknown"


class CredentialProviderType(str, Enum):
    """How a gateway authenticates to a target."""

    GATEWAY_IAM_ROLE = "gateway_iam_role"
    OAUTH = "oauth"
    API_KEY = "api_key"
    CALLER_IAM_CREDENTIALS = "caller_iam_credentials"
    JWT_PASSTHROUGH = "jwt_passthrough"
    NONE = "none"
    """The target has no credential provider configuration."""
    UNKNOWN = "unknown"


FactValue = bool | str
"""What one entry under ``_tc`` holds."""


def _encode(value: object) -> FactValue:
    if isinstance(value, TriState):
        return value.as_property()
    if isinstance(value, Enum):
        return str(value.value)
    if value is None:
        return UNKNOWN
    if isinstance(value, str) and value:
        return value
    raise TypeError(f"not a fact value: {value!r}")


def _decode(expected: object, value: object) -> object:
    """Read one stored value as the type a field declares; what does not fit is unknown."""
    if expected is TriState:
        return TriState.from_property(value)
    if isinstance(expected, type) and issubclass(expected, Enum):
        if isinstance(value, str):
            for member in expected:
                if member.value == value:
                    return member
        return expected(UNKNOWN)
    # a reference: the address of a resource of the same input, or None. A stored Unknown
    # is text as well, and is no address
    if not isinstance(value, str) or not value or value == UNKNOWN or is_unknown(value):
        return None
    return value


# ---------------------------------------------------------------------------
# The normalized form of each kind
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Resource:
    """The normalized form of an AgentCore resource: its kind and its derived facts.

    A subclass has one field per fact the kind carries, named as the fact is. A field
    is a ``TriState``, one of the enums above, or a reference: the address of a
    resource of the same input (``str``), or None when it is not known. A reference
    says which resource a property reads; how certain that reading is stays with the
    references the parser resolved.
    """

    KIND: ClassVar[Kind]

    def to_facts(self) -> dict[str, FactValue]:
        """The mapping stored under ``_tc``: the kind and one entry per field."""
        facts: dict[str, FactValue] = {KIND_FACT: self.KIND.value}
        for item in fields(self):
            facts[item.name] = _encode(getattr(self, item.name))
        return facts


@dataclass(frozen=True)
class Runtime(Resource):
    KIND: ClassVar[Kind] = Kind.RUNTIME

    inbound_auth: InboundAuth
    jwt_issuer_only: TriState
    network_mode: NetworkMode
    has_literal_secret_env: TriState
    execution_role: str | None


@dataclass(frozen=True)
class RuntimeEndpoint(Resource):
    KIND: ClassVar[Kind] = Kind.RUNTIME_ENDPOINT

    runtime: str | None
    """The runtime the endpoint belongs to."""


@dataclass(frozen=True)
class Harness(Resource):
    KIND: ClassVar[Kind] = Kind.HARNESS

    inbound_auth: InboundAuth
    jwt_issuer_only: TriState
    network_mode: NetworkMode
    has_literal_secret_env: TriState
    execution_role: str | None


@dataclass(frozen=True)
class Gateway(Resource):
    KIND: ClassVar[Kind] = Kind.GATEWAY

    inbound_auth: InboundAuth
    jwt_issuer_only: TriState
    policy_engine_mode: PolicyEngineMode
    policy_engine: str | None
    debug_exceptions: TriState
    uses_customer_managed_key: TriState
    execution_role: str | None


@dataclass(frozen=True)
class GatewayTarget(Resource):
    KIND: ClassVar[Kind] = Kind.GATEWAY_TARGET

    target_kind: TargetKind
    credential_provider_type: CredentialProviderType
    gateway: str | None
    """The gateway the target belongs to."""
    lambda_function: str | None
    """The Lambda function behind an ``mcp_lambda`` target."""
    runtime: str | None
    """The runtime behind an ``http_agentcore_runtime`` target."""


@dataclass(frozen=True)
class CodeInterpreter(Resource):
    KIND: ClassVar[Kind] = Kind.CODE_INTERPRETER

    network_mode: NetworkMode
    has_execution_role: TriState
    execution_role: str | None


@dataclass(frozen=True)
class Browser(Resource):
    KIND: ClassVar[Kind] = Kind.BROWSER

    network_mode: NetworkMode
    has_execution_role: TriState
    execution_role: str | None


@dataclass(frozen=True)
class Memory(Resource):
    KIND: ClassVar[Kind] = Kind.MEMORY

    uses_customer_managed_key: TriState
    execution_role: str | None


@dataclass(frozen=True)
class PolicyEngine(Resource):
    KIND: ClassVar[Kind] = Kind.POLICY_ENGINE

    uses_customer_managed_key: TriState


@dataclass(frozen=True)
class Policy(Resource):
    KIND: ClassVar[Kind] = Kind.POLICY

    enforcement_mode: EnforcementMode
    ignores_validation_findings: TriState
    permits_everything: TriState
    policy_engine: str | None
    """The policy engine the policy belongs to."""


@dataclass(frozen=True)
class ResourcePolicy(Resource):
    KIND: ClassVar[Kind] = Kind.RESOURCE_POLICY

    attached_to: str | None
    """The resource the policy is attached to."""
    attached_to_inbound_auth: InboundAuth
    allows_any_principal: TriState


@dataclass(frozen=True)
class WorkloadIdentity(Resource):
    KIND: ClassVar[Kind] = Kind.WORKLOAD_IDENTITY


@dataclass(frozen=True)
class OAuth2CredentialProvider(Resource):
    KIND: ClassVar[Kind] = Kind.OAUTH2_CREDENTIAL_PROVIDER


@dataclass(frozen=True)
class ApiKeyCredentialProvider(Resource):
    KIND: ClassVar[Kind] = Kind.API_KEY_CREDENTIAL_PROVIDER


@dataclass(frozen=True)
class OtherResource(Resource):
    """An AgentCore resource of a type the model does not describe."""

    KIND: ClassVar[Kind] = Kind.OTHER


RESOURCE_CLASSES: Mapping[Kind, type[Resource]] = MappingProxyType(
    {
        cls.KIND: cls
        for cls in (
            Runtime,
            RuntimeEndpoint,
            Harness,
            Gateway,
            GatewayTarget,
            CodeInterpreter,
            Browser,
            Memory,
            PolicyEngine,
            Policy,
            ResourcePolicy,
            WorkloadIdentity,
            OAuth2CredentialProvider,
            ApiKeyCredentialProvider,
            OtherResource,
        )
    }
)
"""The class of the normalized form of each kind."""


@dataclass(frozen=True)
class IamRoleFacts:
    """The derived facts of an IAM role.

    ``is_agentcore_execution_role`` is written on every IAM role. The other five are
    written where it is true, and every rule on them also tests it, so a role that has
    nothing to do with AgentCore gains no finding from the AgentCore rules.
    """

    is_agentcore_execution_role: TriState
    trust_has_source_condition: TriState
    grants_all_agentcore_actions: TriState
    allows_user_id_token: TriState
    attaches_full_access_policy: TriState
    shared_by_agentcore_resources: TriState

    def to_facts(self) -> dict[str, FactValue]:
        """The mapping stored under ``_tc`` on the role. It has no ``kind``."""
        return {item.name: _encode(getattr(self, item.name)) for item in fields(self)}


def field_types(cls: type[Resource] | type[IamRoleFacts]) -> dict[str, object]:
    """The declared type of each fact field of a class, by field name.

    The types of a class are worked out once: every resource that is read back through
    the typed model asks for them, and resolving the annotations of a class costs far
    more than reading one resource.
    """
    found = _FIELD_TYPES.get(cls)
    if found is None:
        hints = typing.get_type_hints(cls)
        found = MappingProxyType({item.name: hints[item.name] for item in fields(cls)})
        _FIELD_TYPES[cls] = found
    return dict(found)


# The field types of each class that was asked about, kept for the life of the process
_FIELD_TYPES: dict[type, Mapping[str, object]] = {}


def facts_of(properties: object) -> Mapping[str, object] | None:
    """The mapping under ``_tc`` of a properties mapping; None when there is none."""
    if not isinstance(properties, Mapping):
        return None
    found = properties.get(RESERVED_KEY)
    return found if isinstance(found, Mapping) else None


def kind_of_facts(facts: Mapping[str, object] | None) -> Kind | None:
    """The kind a ``_tc`` mapping states; None when it states none this model knows."""
    value = facts.get(KIND_FACT) if facts is not None else None
    if isinstance(value, str):
        for kind in Kind:
            if kind.value == value:
                return kind
    return None


def resource_from_facts(facts: Mapping[str, object] | None) -> Resource | None:
    """Read a ``_tc`` mapping back into the class of its kind.

    Returns None when the mapping names no kind. A fact that is missing, or holds a
    value its type does not know, is read as unknown: the mapping may have been
    written by a release that knew fewer facts or more enum values.
    """
    kind = kind_of_facts(facts)
    if kind is None or facts is None:
        return None
    cls = RESOURCE_CLASSES[kind]
    values: dict[str, Any] = {
        name: _decode(expected, facts.get(name)) for name, expected in field_types(cls).items()
    }
    return cls(**values)


def role_facts_from(facts: Mapping[str, object] | None) -> IamRoleFacts | None:
    """Read the ``_tc`` mapping of an IAM role; None when it holds no role fact."""
    if facts is None or "is_agentcore_execution_role" not in facts:
        return None
    values: dict[str, Any] = {
        name: TriState.from_property(facts.get(name)) for name in field_types(IamRoleFacts)
    }
    return IamRoleFacts(**values)

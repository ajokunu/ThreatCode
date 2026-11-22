"""The derived facts: what lives under ``_tc`` and exactly how it is derived.

The normalizer writes the facts of this table onto a copy of a resource's
properties, under the reserved key ``_tc``, and the rules and the access
analysis read them there. The table is the contract between those three: a
fact is in it only when it can be computed from a template or a plan alone,
and each entry says how.

An entry names the fact, its type and the kinds of resource that carry it,
says what it means in one sentence and what "unknown" means for it, lists per
kind the properties each dialect reads, and cites the facts of the registry
that support it.

Types and stored values
    A tri-state fact is stored as ``true``, ``false`` or ``"unknown"``; in this
    table its values are written ``"true"`` and ``"false"``. An enum fact is
    stored as one of ``values`` or ``"unknown"``. A reference fact is stored as
    the address of a resource of the same input, or ``"unknown"``.

Reading a property
    A ``Reading`` names one property and what it decides on its own:

    - ``values`` maps a literal the property holds to the fact value;
    - ``present`` is the fact value when the property holds a value at all: a
      literal, a reference or the result of a function, and for a list or a
      map at least one entry. CloudFormation's ``AWS::NoValue`` and Terraform's
      ``null`` are not values;
    - ``absent`` is the fact value when the input shows that the property is
      not set: it is missing, is ``AWS::NoValue``, is an empty list or map, or
      is null in a plan that does not mark it unknown;
    - ``computed``, in Terraform only, is the fact value when the plan marks
      the value unknown until apply.

    A field that is None decides nothing, and whatever no field decides is
    unknown: a CloudFormation parameter or ``Fn::If`` where a literal is
    needed, a literal ``values`` does not list (AWS adds enum values faster
    than a snapshot is refreshed), properties that could not be read. Where a
    fact needs several properties, ``Derivation.rule`` says how they combine;
    the rule wins over the single readings.

Paths
    A CloudFormation path is dotted, with ``*`` for the items of a list and
    the values of a map, as ``threatcode.agentcore.snapshots`` reads it. Every
    CloudFormation path and every literal in ``values`` is checked against the
    vendored schemas (``schema_rows`` with ``validators.check_schema_rows``).

    A Terraform path names arguments and nested blocks by their names, joined
    by dots, with ``*`` for a repeatable block; in plan JSON a block is a list
    and a single block is its first item. No Terraform provider schema is
    vendored yet, so Terraform paths are NOT machine-checked
    (``Reading.machine_checked`` is False): each derivation cites the page of
    the provider documentation, hashicorp/aws 6.73.0, it was read from.

Who derives a fact
    ``Deriver.PARSER`` facts come from the resource's own properties and the
    references the parser resolved for them. ``Deriver.GRAPH`` facts need other
    resources of the same input: the policies of a role, or the facts of the
    resource a property refers to. Both kinds are written under ``_tc`` before
    the rules run.

Terraform values that are computed
    For "is it set" facts a value that is unknown until apply counts as set:
    Terraform plans an argument as unknown only when the configuration assigns
    it an expression, and it evaluates a condition it can already decide, so
    an argument that a known condition turns off is planned as null. The one
    case this gets wrong is an expression that still yields null at apply
    time. Every other fact is unknown for a computed value.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from threatcode.agentcore.model import (
    AGENTCORE_SERVICE_PRINCIPAL,
    CLOUDFORMATION_PREFIX,
    EXECUTION_ROLE_KINDS,
    FULL_ACCESS_MANAGED_POLICIES,
    IAM_ROLE_CLOUDFORMATION_TYPE,
    IAM_ROLE_TERRAFORM_TYPE,
    KIND_FACT,
    RESERVED_KEY,
    RESOURCE_CLASSES,
    RESOURCE_TYPES,
    TERRAFORM_PREFIX,
    TERRAFORM_PROVIDER_VERSION,
    UNKNOWN,
    IamRoleFacts,
    Kind,
    TriState,
    field_types,
    resource_type,
    terraform_documentation,
)
from threatcode.agentcore.validators import Citation, SchemaRow

TRUE = "true"
FALSE = "false"

LIVE_CHECK_DATE = "2026-11-21"
"""The day the pages under ``DerivedFact.pages`` were read."""

_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")
_DEVGUIDE = "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/"
_CONTROL_API = "https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/"

_IAM_CLOUDFORMATION_TYPES = (
    IAM_ROLE_CLOUDFORMATION_TYPE,
    "AWS::IAM::Policy",
    "AWS::IAM::RolePolicy",
    "AWS::IAM::ManagedPolicy",
)
_IAM_TERRAFORM_TYPES = (
    IAM_ROLE_TERRAFORM_TYPE,
    "aws_iam_role_policy",
    "aws_iam_role_policy_attachment",
    "aws_iam_policy",
    "aws_iam_policy_attachment",
)


class FactType(str, Enum):
    TRI_STATE = "tri-state"
    ENUM = "enum"
    REFERENCE = "reference"
    """Text: the address of a resource of the same input."""


class Carrier(str, Enum):
    """What kind of graph node carries a fact."""

    AGENTCORE = "agentcore"
    """An AgentCore resource; ``DerivedFact.kinds`` says of which kinds."""
    IAM_ROLE = "iam-role"
    """An IAM role: ``AWS::IAM::Role`` or ``aws_iam_role``."""


class Deriver(str, Enum):
    PARSER = "parser"
    """From the resource's own properties and the references resolved for them."""
    GRAPH = "graph"
    """Needs other resources of the same input."""


class Dialect(str, Enum):
    CLOUDFORMATION = "cloudformation"
    TERRAFORM = "terraform"


@dataclass(frozen=True)
class Reading:
    """One property a derivation reads, and what it decides on its own."""

    dialect: Dialect
    type_name: str
    path: str
    values: tuple[tuple[str, str], ...] = ()
    """Literal held by the property, and the fact value it gives."""
    present: str | None = None
    absent: str | None = None
    computed: str | None = None
    """Terraform only; see the module docstring."""

    @property
    def machine_checked(self) -> bool:
        """Whether a test checks the path against a vendored schema: CloudFormation only."""
        return self.dialect is Dialect.CLOUDFORMATION

    @property
    def fact_values(self) -> tuple[str, ...]:
        """Every fact value the reading can give."""
        found = [value for _, value in self.values]
        found.extend(v for v in (self.present, self.absent, self.computed) if v is not None)
        return tuple(dict.fromkeys(found))


@dataclass(frozen=True)
class Derivation:
    """How one kind of resource gets a fact, in both dialects."""

    kind: Kind | None
    """The kind of AgentCore resource; None for an IAM role."""
    readings: tuple[Reading, ...]
    rule: str
    """How the readings give the fact, where a single reading does not say it all."""
    terraform_pages: tuple[str, ...] = ()
    """The provider documentation pages the Terraform readings were read from."""
    terraform_gap: str = ""
    """Why the derivation has no Terraform reading, when it has none."""

    def of(self, dialect: Dialect) -> tuple[Reading, ...]:
        return tuple(reading for reading in self.readings if reading.dialect is dialect)


@dataclass(frozen=True)
class Page:
    """A documentation page read for what a derivation states and no registry fact does."""

    url: str
    says: str
    checked: str = LIVE_CHECK_DATE


@dataclass(frozen=True)
class DerivedFact:
    name: str
    """The key under ``_tc``."""
    type: FactType
    meaning: str
    derivations: tuple[Derivation, ...]
    unknown: str
    """What it means when the fact is unknown."""
    facts: tuple[str, ...]
    """Ids of verified facts of the registry that support the fact."""
    values: tuple[str, ...] = ()
    """For an enum fact: every value it can hold, ``"unknown"`` left out."""
    either: tuple[str, ...] = ()
    """Ids of unresolved facts; the derivation holds whichever answer is right."""
    carrier: Carrier = Carrier.AGENTCORE
    deriver: Deriver = Deriver.PARSER
    pages: tuple[Page, ...] = ()

    @property
    def key(self) -> str:
        """The dotted path a rule conditions on, for example ``_tc.inbound_auth``."""
        return f"{RESERVED_KEY}.{self.name}"

    @property
    def kinds(self) -> tuple[Kind, ...]:
        """The kinds of AgentCore resource that carry the fact; empty for a role fact."""
        return tuple(d.kind for d in self.derivations if d.kind is not None)

    def derivation(self, kind: Kind | None) -> Derivation:
        """The derivation for a kind (None: an IAM role). Raises ``KeyError`` when none."""
        for item in self.derivations:
            if item.kind is kind:
                return item
        raise KeyError(f"{self.name} is not derived for {kind}")

    @property
    def definite_values(self) -> tuple[str, ...]:
        """Every definite value the fact can hold, as this table writes them."""
        if self.type is FactType.TRI_STATE:
            return (TRUE, FALSE)
        return self.values


# ---------------------------------------------------------------------------
# Helpers for writing the table
# ---------------------------------------------------------------------------


def _lower(*literals: str) -> tuple[tuple[str, str], ...]:
    return tuple((literal, literal.lower()) for literal in literals)


def _cfn(
    owner: Kind | str,
    path: str,
    *,
    values: tuple[tuple[str, str], ...] = (),
    present: str | None = None,
    absent: str | None = None,
) -> Reading:
    type_name = resource_type(owner).cloudformation if isinstance(owner, Kind) else owner
    return Reading(Dialect.CLOUDFORMATION, type_name, path, values, present, absent)


def _tf(
    owner: Kind | str,
    path: str,
    *,
    values: tuple[tuple[str, str], ...] = (),
    present: str | None = None,
    absent: str | None = None,
    computed: str | None = None,
) -> Reading:
    type_name = resource_type(owner).terraform if isinstance(owner, Kind) else owner
    return Reading(Dialect.TERRAFORM, type_name, path, values, present, absent, computed)


def _page(kind: Kind) -> tuple[str, ...]:
    return (resource_type(kind).terraform_documentation,)


def _pair(
    kind: Kind,
    cloudformation: str,
    terraform: str,
    rule: str,
    *,
    values: tuple[str, ...] = (),
    present: str | None = None,
    absent: str | None = None,
    computed: str | None = None,
) -> Derivation:
    """A derivation that reads one property, the same way in both dialects."""
    mapped = _lower(*values)
    return Derivation(
        kind=kind,
        readings=(
            _cfn(kind, cloudformation, values=mapped, present=present, absent=absent),
            _tf(kind, terraform, values=mapped, present=present, absent=absent, computed=computed),
        ),
        rule=rule,
        terraform_pages=_page(kind),
    )


def _is_set(kind: Kind, cloudformation: str, terraform: str) -> Derivation:
    return _pair(
        kind,
        cloudformation,
        terraform,
        "true when the property is set, false when the input shows it is not set; a Terraform "
        "value that is unknown until apply counts as set",
        present=TRUE,
        absent=FALSE,
        computed=TRUE,
    )


def _refers(kind: Kind, cloudformation: str, terraform: str, target: str) -> Derivation:
    return _pair(
        kind,
        cloudformation,
        terraform,
        f"the address of the {target} the property reads, when it reads exactly one resource "
        "of the same input: in CloudFormation a Ref, an Fn::GetAtt or an Fn::Sub of that "
        "resource, in Terraform the one resource the expression refers to; otherwise unknown",
    )


_REFERENCE_UNKNOWN = (
    "The property is not set, is a literal, comes from a parameter, an import or another "
    "stack, or reads none or several resources of the same input. The resource it names, if "
    "any, is outside what the scan can see."
)
_REFERENCE_NOTE = (
    "A reference fact says which resource the property reads. How certain the reading is "
    "(a Terraform value computed at plan time is never proven equal to what it reads) stays "
    "with the references the parser resolved, and no rule conditions on a reference fact."
)

_JWT = "AuthorizerConfiguration.CustomJWTAuthorizer"
_JWT_TF = "authorizer_configuration.custom_jwt_authorizer"
_JWT_RULE = (
    "true when inbound_auth is custom_jwt and every property read here is absent; false when "
    "inbound_auth is definite and not custom_jwt, or at least one property read here holds "
    "an entry; unknown otherwise"
)


def _jwt(kind: Kind, cloudformation: tuple[str, ...]) -> Derivation:
    terraform = (
        "allowed_audience",
        "allowed_clients",
        "allowed_scopes",
        "custom_claim",
        "allowed_workload_configuration",
    )
    return Derivation(
        kind=kind,
        readings=(
            *(_cfn(kind, f"{_JWT}.{name}", present=FALSE) for name in cloudformation),
            *(_tf(kind, f"{_JWT_TF}.{name}", present=FALSE) for name in terraform),
        ),
        rule=_JWT_RULE,
        terraform_pages=_page(kind),
    )


def _inbound_auth_by_authorizer(kind: Kind) -> Derivation:
    return Derivation(
        kind=kind,
        readings=(
            _cfn(kind, _JWT, present="custom_jwt"),
            _cfn(kind, "AuthorizerConfiguration", absent="aws_iam"),
            _tf(kind, _JWT_TF, present="custom_jwt"),
            _tf(kind, "authorizer_configuration", absent="aws_iam"),
        ),
        rule=(
            "custom_jwt when the JWT authorizer is present; aws_iam when no authorizer "
            "configuration is set, because SigV4 is the inbound auth of a resource that "
            "configures none; unknown when an authorizer configuration is present without a "
            "JWT authorizer"
        ),
        terraform_pages=_page(kind),
    )


_TARGET_KINDS: tuple[tuple[str, str, str], ...] = (
    # fact value, CloudFormation path under TargetConfiguration, Terraform path
    ("mcp_lambda", "Mcp.Lambda", "mcp.lambda"),
    ("mcp_open_api_schema", "Mcp.OpenApiSchema", "mcp.open_api_schema"),
    ("mcp_smithy_model", "Mcp.SmithyModel", "mcp.smithy_model"),
    ("mcp_server", "Mcp.McpServer", "mcp.mcp_server"),
    ("mcp_api_gateway", "Mcp.ApiGateway", "mcp.api_gateway"),
    ("mcp_connector", "Mcp.Connector", "mcp.connector"),
    ("http_agentcore_runtime", "Http.AgentcoreRuntime", "http.agentcore_runtime"),
    ("http_passthrough", "Http.Passthrough", "http.passthrough"),
    ("http_connector", "Http.Connector", ""),
    ("inference_connector", "Inference.Connector", "inference.connector"),
    ("inference_provider", "Inference.Provider", "inference.provider"),
)
_CREDENTIAL_TYPES = (
    "GATEWAY_IAM_ROLE",
    "OAUTH",
    "API_KEY",
    "CALLER_IAM_CREDENTIALS",
    "JWT_PASSTHROUGH",
)

_ROLE_PAGES = tuple(
    terraform_documentation(page)
    for page in (
        "iam_role",
        "iam_role_policy",
        "iam_role_policy_attachment",
        "iam_policy",
        "iam_policy_attachment",
    )
)
_TRUST_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "AssumeRolePolicyDocument"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "assume_role_policy"),
)
_IDENTITY_POLICY_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "Policies.*.PolicyDocument"),
    _cfn("AWS::IAM::Policy", "PolicyDocument"),
    _cfn("AWS::IAM::Policy", "Roles.*"),
    _cfn("AWS::IAM::RolePolicy", "PolicyDocument"),
    _cfn("AWS::IAM::RolePolicy", "RoleName"),
    _cfn("AWS::IAM::ManagedPolicy", "PolicyDocument"),
    _cfn("AWS::IAM::ManagedPolicy", "Roles.*"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "inline_policy.*.policy"),
    _tf("aws_iam_role_policy", "policy"),
    _tf("aws_iam_role_policy", "role"),
    _tf("aws_iam_policy", "policy"),
)
_ATTACHMENT_READINGS = (
    _cfn(IAM_ROLE_CLOUDFORMATION_TYPE, "ManagedPolicyArns.*"),
    _tf(IAM_ROLE_TERRAFORM_TYPE, "managed_policy_arns"),
    _tf("aws_iam_role_policy_attachment", "policy_arn"),
    _tf("aws_iam_role_policy_attachment", "role"),
    _tf("aws_iam_policy_attachment", "policy_arn"),
    _tf("aws_iam_policy_attachment", "roles"),
)
_ROLE_BINDING_RULE = (
    "An AgentCore resource names the role when its execution_role fact is the role's address."
)
_ALL_ROLES_RESOLVED = (
    "every AgentCore resource of the input that sets a role property has an execution_role "
    "fact that is not unknown"
)


def _role(readings: tuple[Reading, ...], rule: str) -> tuple[Derivation, ...]:
    return (Derivation(kind=None, readings=readings, rule=rule, terraform_pages=_ROLE_PAGES),)


def _kind_derivations() -> tuple[Derivation, ...]:
    listed = tuple(
        Derivation(
            kind=row.kind,
            readings=(),
            rule=(
                f"the resource type is {row.cloudformation} in CloudFormation or "
                f"{row.terraform} in Terraform"
            ),
            terraform_pages=(row.terraform_documentation,),
        )
        for row in RESOURCE_TYPES
    )
    other = Derivation(
        kind=Kind.OTHER,
        readings=(),
        rule=(
            f"any other resource type that starts with {CLOUDFORMATION_PREFIX} or with "
            f"{TERRAFORM_PREFIX}"
        ),
    )
    return (*listed, other)


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------

FACTS: tuple[DerivedFact, ...] = (
    DerivedFact(
        name=KIND_FACT,
        type=FactType.ENUM,
        values=tuple(kind.value for kind in Kind),
        meaning="What kind of AgentCore resource this is, whichever dialect declares it.",
        derivations=_kind_derivations(),
        unknown="Never unknown: the kind follows from the resource type alone.",
        facts=(
            "cfn.agentcore.security-types",
            "cfn.agentcore.type-count",
            "tf.agentcore.resources",
        ),
    ),
    DerivedFact(
        name="inbound_auth",
        type=FactType.ENUM,
        values=("aws_iam", "custom_jwt", "none", "authenticate_only"),
        meaning="How the resource authenticates the callers that invoke it.",
        derivations=(
            _pair(
                Kind.GATEWAY,
                "AuthorizerType",
                "authorizer_type",
                "the authorizer type, in lower case",
                values=("CUSTOM_JWT", "AWS_IAM", "NONE", "AUTHENTICATE_ONLY"),
            ),
            _inbound_auth_by_authorizer(Kind.RUNTIME),
            _inbound_auth_by_authorizer(Kind.HARNESS),
        ),
        unknown=(
            "The authorizer is given by a parameter, a condition or a value computed at plan "
            "time, or it is of a type the vendored schema does not list."
        ),
        facts=(
            "cfn.gateway.authorizer-type",
            "cfn.runtime.inbound-auth-shape",
            "tf.gateway.arguments",
            "tf.runtime.arguments",
            "aws.gateway.none-unauthenticated",
            "aws.gateway.authenticate-only",
            "research.beyondtrust.jwt-runtime-not-reachable",
        ),
        pages=(
            Page(
                f"{_DEVGUIDE}runtime-oauth.html",
                "IAM SigV4 is the default inbound auth of a runtime and needs no configuration; "
                "a runtime supports SigV4 or JWT, never both.",
            ),
        ),
    ),
    DerivedFact(
        name="jwt_issuer_only",
        type=FactType.TRI_STATE,
        meaning=(
            "The JWT authorizer names no audience, client, scope, custom claim or workload it "
            "accepts, so every token the issuer signs passes."
        ),
        derivations=(
            _jwt(
                Kind.GATEWAY, ("AllowedAudience", "AllowedClients", "AllowedScopes", "CustomClaims")
            ),
            _jwt(
                Kind.RUNTIME,
                (
                    "AllowedAudience",
                    "AllowedClients",
                    "AllowedScopes",
                    "CustomClaims",
                    "AllowedWorkloadConfiguration",
                ),
            ),
            _jwt(
                Kind.HARNESS, ("AllowedAudience", "AllowedClients", "AllowedScopes", "CustomClaims")
            ),
        ),
        unknown=(
            "inbound_auth is unknown, or a restriction is given by a parameter, a condition or "
            "a value computed at plan time, so it may or may not hold an entry."
        ),
        facts=("cfn.jwt-authorizer.properties", "cfn.runtime.inbound-auth-shape"),
        pages=(
            Page(
                f"{_DEVGUIDE}runtime-oauth.html",
                "allowedClients is matched against the client_id claim and allowedAudience "
                "against the aud claim; the discovery URL fixes the issuer.",
            ),
            Page(
                f"{_CONTROL_API}API_CustomJWTAuthorizerConfiguration.html",
                "Only discoveryUrl is required; allowedAudience, allowedClients, allowedScopes "
                "and customClaims are optional.",
            ),
        ),
    ),
    DerivedFact(
        name="network_mode",
        type=FactType.ENUM,
        values=("public", "sandbox", "vpc"),
        meaning="The network the resource's microVM is attached to.",
        derivations=(
            _pair(
                Kind.RUNTIME,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
            _pair(
                Kind.HARNESS,
                "Environment.AgentCoreRuntimeEnvironment.NetworkConfiguration.NetworkMode",
                "environment.agentcore_runtime_environment.network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
            _pair(
                Kind.CODE_INTERPRETER,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "SANDBOX", "VPC"),
            ),
            _pair(
                Kind.BROWSER,
                "NetworkConfiguration.NetworkMode",
                "network_configuration.network_mode",
                "the network mode, in lower case",
                values=("PUBLIC", "VPC"),
            ),
        ),
        unknown=(
            "The mode is not set, is given by a parameter or a condition, or is one the "
            "vendored schema does not list. A CloudFormation runtime or harness may leave the "
            "network configuration out, and no source read says which mode it then gets."
        ),
        facts=(
            "cfn.runtime.network-mode",
            "cfn.harness.shape",
            "cfn.code-interpreter.network-mode",
            "cfn.browser.schema",
            "tf.runtime.arguments",
            "tf.interpreter-and-browser.arguments",
        ),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateAgentRuntime.html",
                "networkConfiguration is not required and the page states no default.",
            ),
        ),
    ),
    DerivedFact(
        name="has_literal_secret_env",
        type=FactType.TRI_STATE,
        meaning="An environment variable of the resource holds a literal credential.",
        derivations=tuple(
            _pair(
                kind,
                "EnvironmentVariables",
                "environment_variables",
                "true when threatcode.parsers.mcp_config._literal_secret_keys, the detector "
                "behind MCP_SECRET_IN_CONFIG, reports at least one entry of the map whose "
                "value is a literal in the input; false when the map is absent, or every "
                "entry is a literal the detector passes or is not a literal. A reference, a "
                "CloudFormation dynamic reference ({{resolve:...}}) and a Terraform value "
                "computed at plan time are not literals",
                absent=FALSE,
            )
            for kind in (Kind.RUNTIME, Kind.HARNESS)
        ),
        unknown="The map as a whole is given by a parameter, a condition or a computed value.",
        facts=("cfn.environment-variables", "tf.runtime.arguments"),
    ),
    DerivedFact(
        name="execution_role",
        type=FactType.REFERENCE,
        meaning="The IAM role of the same input that the resource runs as.",
        derivations=(
            _refers(Kind.RUNTIME, "RoleArn", "role_arn", "IAM role"),
            _refers(Kind.HARNESS, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.GATEWAY, "RoleArn", "role_arn", "IAM role"),
            _refers(Kind.CODE_INTERPRETER, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.BROWSER, "ExecutionRoleArn", "execution_role_arn", "IAM role"),
            _refers(Kind.MEMORY, "MemoryExecutionRoleArn", "memory_execution_role_arn", "IAM role"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=(
            "cfn.execution-role-properties",
            "tf.runtime.arguments",
            "tf.gateway.arguments",
            "tf.interpreter-and-browser.arguments",
        ),
    ),
    DerivedFact(
        name="has_execution_role",
        type=FactType.TRI_STATE,
        meaning="An execution role is attached to the code interpreter or the browser.",
        derivations=(
            _is_set(Kind.CODE_INTERPRETER, "ExecutionRoleArn", "execution_role_arn"),
            _is_set(Kind.BROWSER, "ExecutionRoleArn", "execution_role_arn"),
        ),
        unknown=(
            "Whether a role is set depends on a CloudFormation condition, or the properties "
            "could not be read."
        ),
        facts=(
            "cfn.execution-role-properties",
            "research.beyondtrust.role-optional",
            "tf.interpreter-and-browser.arguments",
        ),
    ),
    DerivedFact(
        name="policy_engine_mode",
        type=FactType.ENUM,
        values=("enforce", "log_only", "none"),
        meaning="What the gateway's policy engine does with its decisions, or that it has none.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY,
                readings=(
                    _cfn(
                        Kind.GATEWAY,
                        "PolicyEngineConfiguration.Mode",
                        values=_lower("ENFORCE", "LOG_ONLY"),
                    ),
                    _cfn(Kind.GATEWAY, "PolicyEngineConfiguration", absent="none"),
                    _tf(
                        Kind.GATEWAY,
                        "policy_engine_configuration.mode",
                        values=_lower("ENFORCE", "LOG_ONLY"),
                    ),
                    _tf(Kind.GATEWAY, "policy_engine_configuration", absent="none"),
                ),
                rule=(
                    "the mode, in lower case, when a policy engine configuration is set; none "
                    "when the gateway sets no policy engine configuration"
                ),
                terraform_pages=_page(Kind.GATEWAY),
            ),
        ),
        unknown=(
            "The configuration or its mode is given by a parameter, a condition or a computed "
            "value, or the mode is one the vendored schema does not list."
        ),
        facts=("cfn.gateway.policy-engine-mode", "tf.gateway.arguments", "aws.policy.log-only"),
    ),
    DerivedFact(
        name="policy_engine",
        type=FactType.REFERENCE,
        meaning="The policy engine of the same input that the gateway uses or the policy is in.",
        derivations=(
            _refers(
                Kind.GATEWAY,
                "PolicyEngineConfiguration.Arn",
                "policy_engine_configuration.arn",
                "policy engine",
            ),
            _refers(Kind.POLICY, "PolicyEngineId", "policy_engine_id", "policy engine"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.gateway.policy-engine-mode", "cfn.policy.definition", "tf.gateway.arguments"),
    ),
    DerivedFact(
        name="debug_exceptions",
        type=FactType.TRI_STATE,
        meaning="The gateway returns granular exception messages to its callers.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY,
                readings=(
                    _cfn(Kind.GATEWAY, "ExceptionLevel", values=(("DEBUG", TRUE),), absent=FALSE),
                    _tf(Kind.GATEWAY, "exception_level", values=(("DEBUG", TRUE),), absent=FALSE),
                ),
                rule="true when the exception level is DEBUG; false when it is not set",
                terraform_pages=_page(Kind.GATEWAY),
            ),
        ),
        unknown=(
            "The level is given by a parameter or a condition, or is a value the vendored "
            "schema does not list."
        ),
        facts=("cfn.gateway.exception-level", "tf.gateway.arguments"),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateGateway.html",
                "With exceptionLevel DEBUG granular exception messages are returned; when it "
                "is omitted the end user gets a generic error message.",
            ),
        ),
    ),
    DerivedFact(
        name="uses_customer_managed_key",
        type=FactType.TRI_STATE,
        meaning=(
            "The resource names a KMS key of the account for encryption at rest instead of "
            "leaving it to a key the service manages."
        ),
        derivations=(
            _is_set(Kind.GATEWAY, "KmsKeyArn", "kms_key_arn"),
            _is_set(Kind.MEMORY, "EncryptionKeyArn", "encryption_key_arn"),
            _is_set(Kind.POLICY_ENGINE, "EncryptionKeyArn", "encryption_key_arn"),
        ),
        unknown=(
            "Whether a key is set depends on a CloudFormation condition, or the properties "
            "could not be read. A key ARN does not show whether the key is customer managed "
            "or AWS managed; true says that a key was named."
        ),
        facts=(
            "cfn.encryption-key-properties",
            "tf.gateway.arguments",
            "tf.memory-and-engine.encryption",
        ),
        pages=(
            Page(
                f"{_DEVGUIDE}gateway-encryption.html",
                "Without a customer managed key a gateway encrypts data at rest with a "
                "service-managed key.",
            ),
            Page(
                f"{_DEVGUIDE}storage-encryption.html",
                "A memory is encrypted with a service managed key when no customer managed "
                "key is given.",
            ),
        ),
    ),
    DerivedFact(
        name="target_kind",
        type=FactType.ENUM,
        values=tuple(value for value, _, _ in _TARGET_KINDS),
        meaning="What the gateway target forwards requests to.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY_TARGET,
                readings=(
                    *(
                        _cfn(Kind.GATEWAY_TARGET, f"TargetConfiguration.{path}", present=value)
                        for value, path, _ in _TARGET_KINDS
                    ),
                    *(
                        _tf(Kind.GATEWAY_TARGET, f"target_configuration.{path}", present=value)
                        for value, _, path in _TARGET_KINDS
                        if path
                    ),
                ),
                rule=(
                    "the value of the one member that is present under the target "
                    "configuration; unknown when none or more than one is present"
                ),
                terraform_pages=_page(Kind.GATEWAY_TARGET),
            ),
        ),
        unknown=(
            "The target configuration is given by a parameter or a condition, or holds a "
            "member the vendored schema does not list."
        ),
        facts=(
            "cfn.gateway-target.mcp-kinds",
            "cfn.gateway-target.http-and-inference-kinds",
            "tf.gateway-target.target-kinds",
        ),
    ),
    DerivedFact(
        name="credential_provider_type",
        type=FactType.ENUM,
        values=(*(literal.lower() for literal in _CREDENTIAL_TYPES), "none"),
        meaning="How the gateway authenticates to the target, or that nothing is configured.",
        derivations=(
            Derivation(
                kind=Kind.GATEWAY_TARGET,
                readings=(
                    _cfn(
                        Kind.GATEWAY_TARGET,
                        "CredentialProviderConfigurations.*.CredentialProviderType",
                        values=_lower(*_CREDENTIAL_TYPES),
                    ),
                    _cfn(Kind.GATEWAY_TARGET, "CredentialProviderConfigurations", absent="none"),
                    *(
                        _tf(
                            Kind.GATEWAY_TARGET,
                            f"credential_provider_configuration.{literal.lower()}",
                            present=literal.lower(),
                        )
                        for literal in _CREDENTIAL_TYPES
                    ),
                    _tf(Kind.GATEWAY_TARGET, "credential_provider_configuration", absent="none"),
                ),
                rule=(
                    "CloudFormation: the type of the one entry of the list, in lower case. "
                    "Terraform: the name of the one block present in the configuration. none "
                    "when no configuration is set; unknown when several entries or blocks of "
                    "different types are present"
                ),
                terraform_pages=_page(Kind.GATEWAY_TARGET),
            ),
        ),
        unknown=(
            "The configuration is given by a parameter or a condition, or names a type the "
            "vendored schema does not list."
        ),
        facts=(
            "cfn.gateway-target.credential-provider-type",
            "tf.gateway-target.credential-blocks",
        ),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreateGatewayTarget.html",
                "credentialProviderConfigurations holds a fixed number of 1 item.",
            ),
        ),
    ),
    DerivedFact(
        name="gateway",
        type=FactType.REFERENCE,
        meaning="The gateway of the same input that the target belongs to.",
        derivations=(
            _refers(Kind.GATEWAY_TARGET, "GatewayIdentifier", "gateway_identifier", "gateway"),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.ref.gateway", "cfn.ref.gateway-target", "tf.gateway-target.target-kinds"),
    ),
    DerivedFact(
        name="lambda_function",
        type=FactType.REFERENCE,
        meaning="The Lambda function of the same input that an mcp_lambda target invokes.",
        derivations=(
            _refers(
                Kind.GATEWAY_TARGET,
                "TargetConfiguration.Mcp.Lambda.LambdaArn",
                "target_configuration.mcp.lambda.lambda_arn",
                "Lambda function",
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.gateway-target.mcp-kinds", "tf.gateway-target.target-kinds"),
    ),
    DerivedFact(
        name="runtime",
        type=FactType.REFERENCE,
        meaning=(
            "The runtime of the same input that the endpoint belongs to or that an "
            "http_agentcore_runtime target forwards to."
        ),
        derivations=(
            _refers(Kind.RUNTIME_ENDPOINT, "AgentRuntimeId", "agent_runtime_id", "runtime"),
            _refers(
                Kind.GATEWAY_TARGET,
                "TargetConfiguration.Http.AgentcoreRuntime.Arn",
                "target_configuration.http.agentcore_runtime.arn",
                "runtime",
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=(
            "cfn.gateway-target.http-and-inference-kinds",
            "cfn.getatt.agentcore",
            "tf.gateway-target.target-kinds",
        ),
        either=("cfn.ref.runtime-value",),
    ),
    DerivedFact(
        name="enforcement_mode",
        type=FactType.ENUM,
        values=("active", "log_only"),
        meaning="Whether the policy is enforced or only evaluated and logged.",
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(
                        Kind.POLICY,
                        "EnforcementMode",
                        values=_lower("ACTIVE", "LOG_ONLY"),
                        absent="active",
                    ),
                ),
                rule=(
                    "CloudFormation: the mode, in lower case; active when it is not set, which "
                    "is the default of the schema. Terraform: always unknown"
                ),
                terraform_pages=_page(Kind.POLICY),
                terraform_gap=(
                    f"aws_bedrockagentcore_policy has no enforcement_mode argument in provider "
                    f"{TERRAFORM_PROVIDER_VERSION} (fact tf.policy.no-enforcement-mode), so the "
                    "mode of a Terraform policy is unknown, not active."
                ),
            ),
        ),
        unknown=(
            "The policy is declared in Terraform, or the mode is given by a parameter or a "
            "condition, or is one the vendored schema does not list."
        ),
        facts=("cfn.policy.enforcement-mode", "tf.policy.no-enforcement-mode"),
    ),
    DerivedFact(
        name="ignores_validation_findings",
        type=FactType.TRI_STATE,
        meaning="The policy is created even when the Cedar analyzer reports findings for it.",
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(
                        Kind.POLICY,
                        "ValidationMode",
                        values=(("IGNORE_ALL_FINDINGS", TRUE), ("FAIL_ON_ANY_FINDINGS", FALSE)),
                        absent=FALSE,
                    ),
                    _tf(
                        Kind.POLICY,
                        "validation_mode",
                        values=(("IGNORE_ALL_FINDINGS", TRUE), ("FAIL_ON_ANY_FINDINGS", FALSE)),
                        absent=FALSE,
                    ),
                ),
                rule=(
                    "true for IGNORE_ALL_FINDINGS; false for FAIL_ON_ANY_FINDINGS and when the "
                    "mode is not set, because FAIL_ON_ANY_FINDINGS is the default"
                ),
                terraform_pages=_page(Kind.POLICY),
            ),
        ),
        unknown=(
            "The mode is given by a parameter or a condition, or is one the vendored schema "
            "does not list."
        ),
        facts=("cfn.policy.validation-mode",),
        pages=(
            Page(
                f"{_CONTROL_API}API_CreatePolicy.html",
                "validationMode defaults to FAIL_ON_ANY_FINDINGS; IGNORE_ALL_FINDINGS creates "
                "the policy even when the analyzer detects validation issues.",
            ),
        ),
    ),
    DerivedFact(
        name="permits_everything",
        type=FactType.TRI_STATE,
        meaning=(
            "The policy holds a permit that constrains neither the principal nor the action "
            "and has no condition."
        ),
        derivations=(
            Derivation(
                kind=Kind.POLICY,
                readings=(
                    _cfn(Kind.POLICY, "Definition.Cedar.Statement"),
                    _cfn(Kind.POLICY, "Definition.Policy.Statement"),
                    _tf(Kind.POLICY, "definition.cedar.statement"),
                ),
                rule=(
                    "Read the statement text of whichever definition is set. Drop // comments "
                    "outside string literals, split the text into policies at each ; outside "
                    "strings, parentheses and braces, and drop @annotations in front of a "
                    "policy. A policy is recognized when it is permit or forbid, followed by a "
                    "parenthesized scope of three comma-separated parts that start with "
                    "principal, action and resource, followed by any number of when { } and "
                    "unless { } clauses and nothing else. true when a recognized policy is a "
                    "permit whose first part is exactly principal, whose second part is exactly "
                    "action, and that has no clause; the resource part may be constrained. "
                    "false when every policy of the text is recognized and none is such a "
                    "permit. unknown otherwise: a Definition.Policy statement is Dogwood, a "
                    "superset of Cedar, so it is read the same way and is unknown as soon as "
                    "it holds anything this grammar does not recognize"
                ),
                terraform_pages=_page(Kind.POLICY),
            ),
        ),
        unknown=(
            "The statement is given by a parameter or a computed value, is not set, or holds "
            "text the recognizer does not know, and no recognized policy of it permits "
            "everything."
        ),
        facts=("cfn.policy.definition", "aws.policy.default-deny"),
        pages=(
            Page(
                f"{_CONTROL_API}API_PolicyDefinition.html",
                "A definition is a union of cedar and policy; policy holds a Dogwood statement.",
            ),
            Page(
                f"{_DEVGUIDE}policy-core-concepts.html",
                "Every valid Cedar policy is a valid Dogwood policy; analysis flags policies "
                "that always allow because no condition restricts access.",
            ),
        ),
    ),
    DerivedFact(
        name="attached_to",
        type=FactType.REFERENCE,
        meaning="The resource of the same input that the resource policy is attached to.",
        derivations=(
            _refers(
                Kind.RESOURCE_POLICY, "ResourceArn", "resource_arn", "runtime, gateway or memory"
            ),
        ),
        unknown=f"{_REFERENCE_UNKNOWN} {_REFERENCE_NOTE}",
        facts=("cfn.resource-policy.shape", "aws.resource-policy.supported-resources"),
        either=("cfn.ref.runtime-value",),
    ),
    DerivedFact(
        name="attached_to_inbound_auth",
        type=FactType.ENUM,
        values=("aws_iam", "custom_jwt", "none", "authenticate_only"),
        meaning="The inbound auth of the resource the resource policy is attached to.",
        derivations=(
            Derivation(
                kind=Kind.RESOURCE_POLICY,
                readings=(),
                rule=(
                    "the inbound_auth fact of the resource that attached_to names when that is "
                    "a runtime or a gateway; the inbound_auth fact of the runtime that the "
                    "runtime fact of a runtime endpoint names; aws_iam when it is a memory, "
                    "because a memory has no authorizer property and so no inbound auth but "
                    "SigV4; unknown when attached_to is unknown or names any other resource"
                ),
                terraform_pages=_page(Kind.RESOURCE_POLICY),
            ),
        ),
        unknown=(
            "The policy is attached to a resource outside the input, or to one whose inbound "
            "auth is itself unknown."
        ),
        facts=(
            "aws.resource-policy.supported-resources",
            "aws.resource-policy.oauth-wildcard-principal",
            "cfn.resource-policy.shape",
        ),
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="allows_any_principal",
        type=FactType.TRI_STATE,
        meaning="The resource policy allows every principal, with no condition at all.",
        derivations=(
            _pair(
                Kind.RESOURCE_POLICY,
                "Policy",
                "policy",
                "Parse the document as an IAM policy. true when an Allow statement has the "
                'principal "*" or an AWS principal "*" and no Condition element; false when '
                "the document parses and no Allow statement has a wildcard principal; unknown "
                "when the only Allow statements with a wildcard principal carry a Condition, "
                "because whether a condition narrows the caller is not judged here",
            ),
        ),
        unknown=(
            "The document is given by a parameter or a computed value, does not parse, or "
            "allows a wildcard principal only under a condition."
        ),
        facts=("cfn.resource-policy.shape", "aws.resource-policy.oauth-wildcard-principal"),
    ),
    # ----- IAM roles -----
    DerivedFact(
        name="is_agentcore_execution_role",
        type=FactType.TRI_STATE,
        meaning=(
            "An AgentCore resource runs as this role, or the role trusts the AgentCore service."
        ),
        derivations=_role(
            _TRUST_READINGS,
            f"true when an AgentCore resource names the role, or the trust policy has an Allow "
            f"statement whose service principal is {AGENTCORE_SERVICE_PRINCIPAL}. false when "
            f"the trust policy is readable and has no such statement, no AgentCore resource "
            f"names the role, and {_ALL_ROLES_RESOLVED}. {_ROLE_BINDING_RULE}",
        ),
        unknown=(
            "The trust policy cannot be read, or an AgentCore resource of the input sets a "
            "role that could not be resolved and may be this one."
        ),
        facts=(
            "cfn.execution-role-properties",
            "aws.execution-role.trust-policy",
            "research.beyondtrust.agentcore-service-principal",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="trust_has_source_condition",
        type=FactType.TRI_STATE,
        meaning=(
            "Every statement that lets the AgentCore service assume the role pins the source "
            "account or the source ARN."
        ),
        derivations=_role(
            _TRUST_READINGS,
            f"Take the Allow statements of the trust policy whose service principal is "
            f"{AGENTCORE_SERVICE_PRINCIPAL}. true when each has a Condition on aws:SourceAccount "
            "or aws:SourceArn; false when at least one has neither; unknown when there is no "
            "such statement",
        ),
        unknown="The trust policy cannot be read, or it does not name the AgentCore service.",
        facts=("aws.execution-role.trust-policy",),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="grants_all_agentcore_actions",
        type=FactType.TRI_STATE,
        meaning=(
            "A policy written in the input gives the role every bedrock-agentcore action on "
            "every resource in one statement."
        ),
        derivations=_role(
            _IDENTITY_POLICY_READINGS,
            "Take the identity policies of the role that the input itself holds: its inline "
            "policies, and the policy resources attached to it. true when one has an Allow "
            "statement with no Condition whose Action (not NotAction) holds * or "
            "bedrock-agentcore:* and whose Resource (not NotResource) holds * or a pattern "
            "that covers arn:aws:bedrock-agentcore:*:*:*. false when every one of these "
            "policies is readable and none has such a statement. AWS managed policies are "
            "not read here; attaches_full_access_policy is about them",
        ),
        unknown="A policy of the role cannot be read, and no readable one has such a statement.",
        facts=(
            "iam.agentcore.service-prefix",
            "research.unit42.wildcard-role",
            "research.mitigant.four-statements",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="allows_user_id_token",
        type=FactType.TRI_STATE,
        meaning=(
            "The role is allowed bedrock-agentcore:GetWorkloadAccessTokenForUserId, which "
            "issues a workload token for a user id the caller supplies."
        ),
        derivations=_role(
            (*_IDENTITY_POLICY_READINGS, *_ATTACHMENT_READINGS),
            "Ask the IAM evaluator what the role's identity policies, AWS managed ones "
            "included, grant for the action. true when a grant is definite on some resource; "
            "false when nothing may allow it; unknown when it is allowed only conditionally "
            "or a policy cannot be read",
        ),
        unknown=(
            "The action is allowed only under a condition, under a permissions boundary or "
            "beside a Deny that may apply, or a policy of the role cannot be read."
        ),
        facts=(
            "aws.execution-role.user-id-token",
            "iam.agentcore.workload-tokens",
            "aws.execution-role.documented",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="attaches_full_access_policy",
        type=FactType.TRI_STATE,
        meaning=(
            "The role attaches an AWS managed policy that allows every bedrock-agentcore "
            "action on every AgentCore resource."
        ),
        derivations=_role(
            _ATTACHMENT_READINGS,
            "true when a managed policy ARN attached to the role is that of "
            f"{', '.join(FULL_ACCESS_MANAGED_POLICIES[:-1])} or {FULL_ACCESS_MANAGED_POLICIES[-1]} "
            "(model.FULL_ACCESS_MANAGED_POLICIES) under the account aws; false when every "
            "attached ARN is known text and none is; unknown otherwise",
        ),
        unknown="A managed policy ARN of the role is given by a parameter or a computed value.",
        facts=("aws.managed.full-access",),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
    DerivedFact(
        name="shared_by_agentcore_resources",
        type=FactType.TRI_STATE,
        meaning="Two or more AgentCore resources run as this one role.",
        derivations=_role(
            (),
            f"true when two or more AgentCore resources name the role. false when at most one "
            f"does and {_ALL_ROLES_RESOLVED}. {_ROLE_BINDING_RULE} Every instance of a count "
            "or for_each resource is a resource of its own",
        ),
        unknown=(
            "At most one AgentCore resource is known to name the role, and another sets a "
            "role that could not be resolved and may be this one."
        ),
        facts=(
            "cfn.execution-role-properties",
            "research.beyondtrust.agentcore-service-principal",
        ),
        carrier=Carrier.IAM_ROLE,
        deriver=Deriver.GRAPH,
    ),
)
"""Every fact that may appear under ``_tc``."""

_BY_NAME: Mapping[str, DerivedFact] = MappingProxyType({item.name: item for item in FACTS})

FACT_NAMES: frozenset[str] = frozenset(_BY_NAME)


def fact(name: str) -> DerivedFact:
    """The entry of a fact; ``name`` is the key under ``_tc``, with or without ``_tc.``.

    Raises ``KeyError`` when the table has no such fact.
    """
    prefix = f"{RESERVED_KEY}."
    return _BY_NAME[name[len(prefix) :] if name.startswith(prefix) else name]


def facts_of_kind(kind: Kind) -> tuple[DerivedFact, ...]:
    """The facts an AgentCore resource of this kind carries, ``kind`` itself included."""
    return tuple(item for item in FACTS if kind in item.kinds)


def role_facts() -> tuple[DerivedFact, ...]:
    """The facts an IAM role carries."""
    return tuple(item for item in FACTS if item.carrier is Carrier.IAM_ROLE)


def schema_rows() -> tuple[SchemaRow, ...]:
    """Everything the table says about CloudFormation, for ``validators.check_schema_rows``.

    One row per property path a derivation reads, and one per literal it maps.
    """
    rows: list[SchemaRow] = []
    for item in FACTS:
        for derivation in item.derivations:
            for reading in derivation.of(Dialect.CLOUDFORMATION):
                where = f"{item.key} ({reading.type_name})"
                rows.append(SchemaRow(reading.type_name, reading.path, None, where))
                rows.extend(
                    SchemaRow(reading.type_name, reading.path, literal, where)
                    for literal, _ in reading.values
                )
    return tuple(dict.fromkeys(rows))


def citations() -> tuple[Citation, ...]:
    """The registry facts each derived fact cites, for ``validators.check_citations``."""
    return tuple(Citation(item.key, item.facts, item.either) for item in FACTS)


def terraform_readings() -> tuple[tuple[DerivedFact, Derivation, Reading], ...]:
    """Every Terraform reading of the table: what a provider schema would have to confirm."""
    return tuple(
        (item, derivation, reading)
        for item in FACTS
        for derivation in item.derivations
        for reading in derivation.of(Dialect.TERRAFORM)
    )


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _expected_type(declared: object) -> tuple[FactType, tuple[str, ...]]:
    """The fact type, and for an enum its values, that a model field's type stands for."""
    if declared is TriState:
        return FactType.TRI_STATE, ()
    if isinstance(declared, type) and issubclass(declared, Enum):
        return FactType.ENUM, tuple(str(m.value) for m in declared if m.value != UNKNOWN)
    return FactType.REFERENCE, ()


def _reading_problems(item: DerivedFact, derivation: Derivation) -> list[str]:
    problems: list[str] = []
    where = f"{item.key} ({derivation.kind.value if derivation.kind else 'iam role'})"
    if derivation.kind is None:
        allowed = {
            Dialect.CLOUDFORMATION: _IAM_CLOUDFORMATION_TYPES,
            Dialect.TERRAFORM: _IAM_TERRAFORM_TYPES,
        }
    elif derivation.kind is Kind.OTHER:
        allowed = {Dialect.CLOUDFORMATION: (), Dialect.TERRAFORM: ()}
    else:
        names = resource_type(derivation.kind)
        allowed = {
            Dialect.CLOUDFORMATION: (names.cloudformation,),
            Dialect.TERRAFORM: (names.terraform,),
        }
    for reading in derivation.readings:
        label = f"{where}: {reading.type_name} {reading.path}"
        if reading.type_name not in allowed[reading.dialect]:
            problems.append(
                f"{label}: the type is not the {reading.dialect.value} type of the kind"
            )
        if reading.dialect is Dialect.CLOUDFORMATION and reading.computed is not None:
            problems.append(f"{label}: only a Terraform reading has a computed value")
        if item.type is FactType.REFERENCE and reading.fact_values:
            problems.append(f"{label}: a reference fact maps no values")
        stray = [value for value in reading.fact_values if value not in item.definite_values]
        if item.type is not FactType.REFERENCE and stray:
            problems.append(f"{label}: gives {', '.join(stray)}, which the fact cannot hold")
    if not derivation.rule.strip():
        problems.append(f"{where}: the derivation has no rule")
    terraform = derivation.of(Dialect.TERRAFORM)
    if terraform and derivation.terraform_gap:
        problems.append(f"{where}: has Terraform readings and a Terraform gap")
    if terraform and not derivation.terraform_pages:
        problems.append(f"{where}: Terraform readings cite no provider documentation page")
    tag = f"/v{TERRAFORM_PROVIDER_VERSION}/"
    for page in derivation.terraform_pages:
        if not page.startswith("https://github.com/hashicorp/terraform-provider-aws/") or (
            tag not in page
        ):
            problems.append(f"{where}: {page} is not a provider page at {tag.strip('/')}")
    if item.deriver is Deriver.PARSER and item.name != KIND_FACT:
        if not derivation.of(Dialect.CLOUDFORMATION):
            problems.append(f"{where}: a parser fact reads no CloudFormation property")
        if not terraform and not derivation.terraform_gap:
            problems.append(f"{where}: reads no Terraform argument and states no gap")
    return problems


def _model_problems() -> list[str]:
    """Where the table and the classes of ``threatcode.agentcore.model`` disagree."""
    problems: list[str] = []
    classes: list[tuple[str, Kind | None, dict[str, object]]] = [
        (cls.__name__, kind, field_types(cls)) for kind, cls in RESOURCE_CLASSES.items()
    ]
    classes.append((IamRoleFacts.__name__, None, field_types(IamRoleFacts)))
    for class_name, kind, declared in classes:
        if kind is None:
            carried = {item.name: item for item in role_facts()}
        else:
            carried = {item.name: item for item in facts_of_kind(kind) if item.name != KIND_FACT}
        for name in sorted(set(declared) - set(carried)):
            problems.append(f"model.{class_name}.{name} is not a fact of the table for it")
        for name in sorted(set(carried) - set(declared)):
            problems.append(f"{carried[name].key} has no field in model.{class_name}")
        for name in sorted(set(declared) & set(carried)):
            fact_type, values = _expected_type(declared[name])
            entry = carried[name]
            if entry.type is not fact_type:
                problems.append(
                    f"{entry.key} is {entry.type.value} in the table and {fact_type.value} in "
                    f"model.{class_name}"
                )
            elif fact_type is FactType.ENUM and set(entry.values) != set(values):
                differing = ", ".join(sorted(set(entry.values) ^ set(values)))
                problems.append(
                    f"{entry.key} and its enum in model.{class_name} differ on {differing}"
                )
    for kind in Kind:
        if kind not in RESOURCE_CLASSES:
            problems.append(f"model has no class for the kind {kind.value}")
    return problems


def check_fact_table() -> list[str]:
    """Problems with the table itself; an empty list means it is consistent.

    This checks what needs no snapshot: names, types and values, that every reading
    belongs to the type of its kind, that Terraform readings cite a provider page at the
    pinned release, and that the table and the classes of the model name the same facts
    with the same types. ``schema_rows`` and ``citations`` are checked by the validators.
    """
    problems: list[str] = []
    names = [item.name for item in FACTS]
    for name in sorted({name for name in names if names.count(name) > 1}):
        problems.append(f"the fact {name} is in the table twice")
    for item in FACTS:
        if not _NAME_RE.fullmatch(item.name):
            problems.append(f"{item.name!r} is not a fact name (lower case, digits, underscores)")
        if not item.meaning.strip() or not item.unknown.strip():
            problems.append(f"{item.key}: needs a meaning and what unknown means")
        if not item.facts:
            problems.append(f"{item.key}: cites no fact of the registry")
        if (item.type is FactType.ENUM) != bool(item.values):
            problems.append(f"{item.key}: an enum fact, and only an enum fact, lists values")
        if UNKNOWN in item.values:
            problems.append(f"{item.key}: unknown is not listed among the values")
        if len(set(item.values)) != len(item.values):
            problems.append(f"{item.key}: a value is listed twice")
        kinds = [d.kind for d in item.derivations]
        if len(set(kinds)) != len(kinds) or not kinds:
            problems.append(f"{item.key}: needs one derivation per kind")
        if (item.carrier is Carrier.IAM_ROLE) != (kinds == [None]):
            problems.append(f"{item.key}: a role fact has exactly one derivation, for the role")
        for page in item.pages:
            if not page.url.startswith("https://docs.aws.amazon.com/") or not page.says.strip():
                problems.append(f"{item.key}: {page.url} is not an AWS documentation page")
        for derivation in item.derivations:
            problems.extend(_reading_problems(item, derivation))
    for kind in EXECUTION_ROLE_KINDS:
        if kind not in fact("execution_role").kinds:
            problems.append(f"execution_role is not derived for {kind.value}")
    problems.extend(_model_problems())
    return problems

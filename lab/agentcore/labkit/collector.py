"""Record what ``threatcode agentcore snapshot`` asks of the deployed lab, scrubbed.

The collector of ThreatCode (``src/threatcode/agentcore/collector``) reads a
deployed account. Its tests replay answers through botocore's Stubber from
``tests/fixtures/agentcore_collector/account.json``, which were written by hand.
This module records real ones: it makes, through the AWS CLI, the calls the
collector makes, in the order it makes them, about the resources of this run,
and writes them as one list in the format of that file (``RECORDING_FILE``):
for each call the service and the operation as the AWS CLI spells them, the
arguments, and the answer, or the error code AWS answered with.

What is recorded:

- exactly the calls of the collector. ``CALLS`` holds one entry for each
  operation of the collector's allowlist (``allowlist.ALLOWLIST``), with the
  parameters it may carry, their patterns, the values it always sends (the
  ``Filter`` of ``GetAccountAuthorizationDetails``, the ``MaxBuckets`` of
  ``ListBuckets``) and its paging; ``FOLLOW_UPS`` holds every read it derives
  from an earlier answer (``allowlist.FOLLOW_UPS``). The methods of
  ``Recorder`` make the calls in the order of ``collector.aws``. The kit runs
  without ThreatCode installed, so it cannot import them; ``tests/test_lab``
  fails when the two differ in any operation, parameter, pattern or follow-up,
  and replays a recording through the collector with Stubber;
- only resources of this run: a list answer is cut down to the entries whose
  names start with the run's prefix and hold nothing but letters, digits,
  ``_`` and ``-`` after it, and only those are followed. Their parts (the
  endpoints of a runtime, the targets of a gateway, the policies of a policy
  engine) and the customer managed policies a role of the run names (its
  permissions boundary) are kept with them. An answer that still names a
  resource of another run stops the recording before anything is written;
- no secret value: the collector reads none, and so neither does this;
- no file name made of a name AWS answered: the files are always ``account.json``
  and ``index.json``, and beside them, never inside the recording, two of the lab's
  own: the record of the run's stack (``STACK_FILE``) when the run used CloudFormation,
  and the run's Terraform state, scrubbed (``STATE_FILE``), when it used Terraform.
  Neither holds a secret value: the stack and the Terraform configuration create the two
  secrets without one, and the deploy then stores the marker text, which is not a secret,
  with ``secretsmanager put-secret-value``, outside both. ListSecrets lists the version
  that stores it, by an id the scrubber replaces (``MAPS``).

``sts get-caller-identity`` is asked once. The recording holds its answer with
the account only; the caller's ARN is replaced by a stand-in of the same form,
since the collector reads the account and the partition and writes nothing of it.
"""

from __future__ import annotations

import datetime
import functools
import json
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Literal

from labkit import guard, naming, scrub
from labkit import record as run_record
from labkit.runner import DENIED_CODES, Aws, CommandFailedError

Say = Callable[[str], None]

RECORDING_FORMAT: Final = 1
RECORDING_FILE: Final = "account.json"
INDEX_FILE: Final = "index.json"
STACK_FILE: Final = "cloudformation.describe-stacks.json"
"""The lab's own record of its stack, beside the recording: what ``Ref`` returns for a
runtime and a code interpreter, in the outputs. No call of the collector."""
STATE_FILE: Final = "terraform.tfstate.json"
"""The Terraform state of the run, scrubbed, beside the recording, when the run used
Terraform: an input of ThreatCode's own tests. No call of the collector."""
FILES: Final = (RECORDING_FILE, INDEX_FILE, STACK_FILE, STATE_FILE)

# ---------------------------------------------------------------------------
# The calls of the collector (``allowlist.ALLOWLIST``), as the AWS CLI makes them
# ---------------------------------------------------------------------------

_PARTITION = r"aws(?:-[a-z]+)*"
_REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]"
_ACCOUNT = r"[0-9]{12}"
AGENTCORE_ID: Final = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
VERSION: Final = r"[0-9]{1,5}"
AGENTCORE_POLICY_ARN: Final = (
    rf"arn:{_PARTITION}:bedrock-agentcore:{_REGION}:{_ACCOUNT}:"
    rf"(?:runtime/{AGENTCORE_ID}(?:/runtime-endpoint/{AGENTCORE_ID})?|gateway/{AGENTCORE_ID})"
)
AWS_MANAGED_POLICY_ARN: Final = rf"arn:{_PARTITION}:iam::aws:policy/[A-Za-z0-9_+=,.@/-]{{1,1024}}"
POLICY_VERSION: Final = r"v[0-9]{1,5}"
SECRET_ARN: Final = (
    rf"arn:{_PARTITION}:secretsmanager:{_REGION}:{_ACCOUNT}:secret:[A-Za-z0-9/_+=.@-]{{1,512}}"
)
ECR_REPOSITORY: Final = r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
S3_BUCKET: Final = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
DYNAMODB_TABLE_ARN: Final = (
    rf"arn:{_PARTITION}:dynamodb:{_REGION}:{_ACCOUNT}:table/[A-Za-z0-9_.-]{{3,255}}"
)
LAMBDA_FUNCTION_ARN: Final = (
    rf"arn:{_PARTITION}:lambda:{_REGION}:{_ACCOUNT}:function:[A-Za-z0-9_-]{{1,64}}"
    r"(?::(?:\$LATEST|[A-Za-z0-9_-]{1,128}))?"
)
MAX_PARAMETER_LENGTH: Final = 2048
MAX_PAGES: Final = 1000

Owner = Literal["", "run", "aws"]


@dataclass(frozen=True)
class Parameter:
    """A parameter whose value comes from an earlier answer (``allowlist.Matching``)."""

    flag: str
    pattern: str
    required: bool = True
    arn: Owner = ""
    """For an ARN (``allowlist.Arn``): whose it must be, the run's or AWS's."""


@dataclass(frozen=True)
class Paging:
    """The paginator of a paged operation: the token in, the token out, the lists."""

    token: str
    """The request parameter that carries the token (``allowlist.PageToken``)."""
    flag: str
    output: str
    lists: tuple[str, ...]
    size: tuple[str, str, int] | None = None
    """The page size sent on every request (``allowlist.PageSize(always=True)``): the
    parameter, its flag and the size."""


@dataclass(frozen=True)
class Call:
    """One operation of the collector's allowlist, as this module makes it."""

    service: str
    """The botocore service name, as the allowlist keys it."""
    operation: str
    cli_service: str
    cli_operation: str
    parameters: Mapping[str, Parameter] = field(default_factory=dict)
    fixed: Mapping[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)
    """Parameters with a fixed value (``allowlist.Fixed``): the flag and the CLI words."""
    paging: Paging | None = None
    absent: frozenset[str] = frozenset()
    """The error codes that mean the thing asked for does not exist."""

    @property
    def key(self) -> tuple[str, str]:
        return (self.service, self.operation)


_AC: Final = "bedrock-agentcore-control"
_ID: Final = AGENTCORE_ID
_NOT_FOUND: Final = frozenset({"ResourceNotFoundException"})


def _ac_list(
    operation: str,
    cli_operation: str,
    lists: str,
    *,
    parameters: Mapping[str, Parameter] | None = None,
    fixed: Mapping[str, tuple[str, tuple[str, ...]]] | None = None,
    absent: frozenset[str] = frozenset(),
) -> Call:
    return Call(
        _AC,
        operation,
        _AC,
        cli_operation,
        parameters=dict(parameters or {}),
        fixed=dict(fixed or {}),
        paging=Paging("nextToken", "--next-token", "nextToken", (lists,)),
        absent=absent,
    )


def _ac_get(operation: str, cli_operation: str, **parameters: Parameter) -> Call:
    return Call(_AC, operation, _AC, cli_operation, parameters=parameters, absent=_NOT_FOUND)


_CALLS: Final[tuple[Call, ...]] = (
    Call("sts", "GetCallerIdentity", "sts", "get-caller-identity"),
    Call(
        "iam",
        "GetAccountAuthorizationDetails",
        "iam",
        "get-account-authorization-details",
        fixed={"Filter": ("--filter", ("Role", "LocalManagedPolicy"))},
        paging=Paging(
            "Marker",
            "--marker",
            "Marker",
            ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"),
        ),
    ),
    Call(
        "iam",
        "GetPolicy",
        "iam",
        "get-policy",
        parameters={"PolicyArn": Parameter("--policy-arn", AWS_MANAGED_POLICY_ARN, arn="aws")},
        absent=frozenset({"NoSuchEntity"}),
    ),
    Call(
        "iam",
        "GetPolicyVersion",
        "iam",
        "get-policy-version",
        parameters={
            "PolicyArn": Parameter("--policy-arn", AWS_MANAGED_POLICY_ARN, arn="aws"),
            "VersionId": Parameter("--version-id", POLICY_VERSION),
        },
        absent=frozenset({"NoSuchEntity"}),
    ),
    _ac_list("ListAgentRuntimes", "list-agent-runtimes", "agentRuntimes"),
    _ac_get(
        "GetAgentRuntime",
        "get-agent-runtime",
        agentRuntimeId=Parameter("--agent-runtime-id", _ID),
        agentRuntimeVersion=Parameter("--agent-runtime-version", VERSION),
    ),
    _ac_list(
        "ListAgentRuntimeEndpoints",
        "list-agent-runtime-endpoints",
        "runtimeEndpoints",
        parameters={"agentRuntimeId": Parameter("--agent-runtime-id", _ID)},
    ),
    _ac_get(
        "GetResourcePolicy",
        "get-resource-policy",
        resourceArn=Parameter("--resource-arn", AGENTCORE_POLICY_ARN, arn="run"),
    ),
    _ac_list("ListHarnesses", "list-harnesses", "harnesses"),
    _ac_get(
        "GetHarness",
        "get-harness",
        harnessId=Parameter("--harness-id", _ID),
        harnessVersion=Parameter("--harness-version", VERSION, required=False),
    ),
    _ac_list("ListGateways", "list-gateways", "items"),
    _ac_get("GetGateway", "get-gateway", gatewayIdentifier=Parameter("--gateway-identifier", _ID)),
    _ac_list(
        "ListGatewayTargets",
        "list-gateway-targets",
        "items",
        parameters={"gatewayIdentifier": Parameter("--gateway-identifier", _ID)},
        absent=_NOT_FOUND,
    ),
    _ac_get(
        "GetGatewayTarget",
        "get-gateway-target",
        gatewayIdentifier=Parameter("--gateway-identifier", _ID),
        targetId=Parameter("--target-id", _ID),
    ),
    _ac_list(
        "ListCodeInterpreters",
        "list-code-interpreters",
        "codeInterpreterSummaries",
        fixed={"type": ("--type", ("CUSTOM",))},
    ),
    _ac_get(
        "GetCodeInterpreter",
        "get-code-interpreter",
        codeInterpreterId=Parameter("--code-interpreter-id", _ID),
    ),
    _ac_list(
        "ListBrowsers",
        "list-browsers",
        "browserSummaries",
        fixed={"type": ("--type", ("CUSTOM",))},
    ),
    _ac_get("GetBrowser", "get-browser", browserId=Parameter("--browser-id", _ID)),
    _ac_list("ListMemories", "list-memories", "memories"),
    _ac_get("GetMemory", "get-memory", memoryId=Parameter("--memory-id", _ID)),
    _ac_list("ListPolicyEngines", "list-policy-engines", "policyEngines"),
    _ac_get(
        "GetPolicyEngine",
        "get-policy-engine",
        policyEngineId=Parameter("--policy-engine-id", _ID),
    ),
    _ac_list(
        "ListPolicies",
        "list-policies",
        "policies",
        parameters={"policyEngineId": Parameter("--policy-engine-id", _ID)},
        absent=_NOT_FOUND,
    ),
    _ac_list("ListWorkloadIdentities", "list-workload-identities", "workloadIdentities"),
    _ac_list(
        "ListOauth2CredentialProviders",
        "list-oauth2-credential-providers",
        "credentialProviders",
    ),
    _ac_list(
        "ListApiKeyCredentialProviders",
        "list-api-key-credential-providers",
        "credentialProviders",
    ),
    Call(
        "secretsmanager",
        "ListSecrets",
        "secretsmanager",
        "list-secrets",
        paging=Paging("NextToken", "--next-token", "NextToken", ("SecretList",)),
    ),
    Call(
        "secretsmanager",
        "GetResourcePolicy",
        "secretsmanager",
        "get-resource-policy",
        parameters={"SecretId": Parameter("--secret-id", SECRET_ARN, arn="run")},
        absent=_NOT_FOUND,
    ),
    Call(
        "ecr",
        "DescribeRepositories",
        "ecr",
        "describe-repositories",
        paging=Paging("nextToken", "--next-token", "nextToken", ("repositories",)),
    ),
    Call(
        "ecr",
        "GetRepositoryPolicy",
        "ecr",
        "get-repository-policy",
        parameters={"repositoryName": Parameter("--repository-name", ECR_REPOSITORY)},
        absent=frozenset({"RepositoryNotFoundException", "RepositoryPolicyNotFoundException"}),
    ),
    Call(
        "s3",
        "ListBuckets",
        "s3api",
        "list-buckets",
        paging=Paging(
            "ContinuationToken",
            "--continuation-token",
            "ContinuationToken",
            ("Buckets",),
            size=("MaxBuckets", "--max-buckets", 1000),
        ),
    ),
    Call(
        "s3",
        "GetBucketPolicy",
        "s3api",
        "get-bucket-policy",
        parameters={"Bucket": Parameter("--bucket", S3_BUCKET)},
        absent=frozenset({"NoSuchBucket", "NoSuchBucketPolicy"}),
    ),
    Call(
        "dynamodb",
        "ListTables",
        "dynamodb",
        "list-tables",
        paging=Paging(
            "ExclusiveStartTableName",
            "--exclusive-start-table-name",
            "LastEvaluatedTableName",
            ("TableNames",),
        ),
    ),
    Call(
        "dynamodb",
        "GetResourcePolicy",
        "dynamodb",
        "get-resource-policy",
        parameters={"ResourceArn": Parameter("--resource-arn", DYNAMODB_TABLE_ARN, arn="run")},
        absent=frozenset({"PolicyNotFoundException", "ResourceNotFoundException"}),
    ),
    Call(
        "lambda",
        "GetFunctionConfiguration",
        "lambda",
        "get-function-configuration",
        parameters={"FunctionName": Parameter("--function-name", LAMBDA_FUNCTION_ARN, arn="run")},
        absent=_NOT_FOUND,
    ),
)

CALLS: Final[Mapping[tuple[str, str], Call]] = MappingProxyType({call.key: call for call in _CALLS})
"""Every call of the collector, by (botocore service, operation)."""

FollowUp = tuple[str, str, str]
"""A later read: its service, its operation, and the parameter the value goes into."""

_FOLLOW_UPS: Final[dict[tuple[str, str], dict[str, tuple[FollowUp, ...]]]] = {
    ("iam", "GetAccountAuthorizationDetails"): {
        "RoleDetailList[].AttachedManagedPolicies[].PolicyArn": (
            ("iam", "GetPolicy", "PolicyArn"),
        ),
        "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn": (
            ("iam", "GetPolicy", "PolicyArn"),
        ),
    },
    ("iam", "GetPolicy"): {
        "Policy.DefaultVersionId": (("iam", "GetPolicyVersion", "VersionId"),),
    },
    (_AC, "ListAgentRuntimes"): {
        "agentRuntimes[].agentRuntimeId": ((_AC, "ListAgentRuntimeEndpoints", "agentRuntimeId"),),
        "agentRuntimes[].agentRuntimeArn": ((_AC, "GetResourcePolicy", "resourceArn"),),
    },
    (_AC, "ListAgentRuntimeEndpoints"): {
        "runtimeEndpoints[].liveVersion": ((_AC, "GetAgentRuntime", "agentRuntimeVersion"),),
        "runtimeEndpoints[].targetVersion": ((_AC, "GetAgentRuntime", "agentRuntimeVersion"),),
        "runtimeEndpoints[].agentRuntimeEndpointArn": ((_AC, "GetResourcePolicy", "resourceArn"),),
    },
    (_AC, "ListHarnesses"): {
        "harnesses[].harnessId": ((_AC, "GetHarness", "harnessId"),),
    },
    (_AC, "ListGateways"): {
        "items[].gatewayId": (
            (_AC, "GetGateway", "gatewayIdentifier"),
            (_AC, "ListGatewayTargets", "gatewayIdentifier"),
        ),
    },
    (_AC, "GetGateway"): {
        "gatewayArn": ((_AC, "GetResourcePolicy", "resourceArn"),),
    },
    (_AC, "ListGatewayTargets"): {
        "items[].targetId": ((_AC, "GetGatewayTarget", "targetId"),),
    },
    (_AC, "GetGatewayTarget"): {
        "targetConfiguration.mcp.lambda.lambdaArn": (
            ("lambda", "GetFunctionConfiguration", "FunctionName"),
        ),
    },
    (_AC, "ListCodeInterpreters"): {
        "codeInterpreterSummaries[].codeInterpreterId": (
            (_AC, "GetCodeInterpreter", "codeInterpreterId"),
        ),
    },
    (_AC, "ListBrowsers"): {
        "browserSummaries[].browserId": ((_AC, "GetBrowser", "browserId"),),
    },
    (_AC, "ListMemories"): {
        "memories[].id": ((_AC, "GetMemory", "memoryId"),),
    },
    (_AC, "ListPolicyEngines"): {
        "policyEngines[].policyEngineId": (
            (_AC, "GetPolicyEngine", "policyEngineId"),
            (_AC, "ListPolicies", "policyEngineId"),
        ),
    },
    ("secretsmanager", "ListSecrets"): {
        "SecretList[].ARN": (("secretsmanager", "GetResourcePolicy", "SecretId"),),
    },
    ("ecr", "DescribeRepositories"): {
        "repositories[].repositoryName": (("ecr", "GetRepositoryPolicy", "repositoryName"),),
    },
    ("s3", "ListBuckets"): {
        "Buckets[].Name": (("s3", "GetBucketPolicy", "Bucket"),),
    },
    ("dynamodb", "ListTables"): {
        "TableNames[]": (("dynamodb", "GetResourcePolicy", "ResourceArn"),),
    },
}
FOLLOW_UPS: Final[Mapping[tuple[str, str], Mapping[str, tuple[FollowUp, ...]]]] = MappingProxyType(
    {key: MappingProxyType(paths) for key, paths in _FOLLOW_UPS.items()}
)
"""Every read the collector derives from an earlier answer, by the path of the value."""

OWNED_BY: Final[Mapping[tuple[str, str], Mapping[str, tuple[str, ...]]]] = MappingProxyType(
    {
        (_AC, "ListAgentRuntimes"): {"agentRuntimes": ("agentRuntimeName", "agentRuntimeId")},
        (_AC, "ListHarnesses"): {"harnesses": ("harnessName", "harnessId")},
        (_AC, "ListGateways"): {"items": ("name", "gatewayId")},
        (_AC, "ListCodeInterpreters"): {"codeInterpreterSummaries": ("name", "codeInterpreterId")},
        (_AC, "ListBrowsers"): {"browserSummaries": ("name", "browserId")},
        (_AC, "ListMemories"): {"memories": ("id",)},
        (_AC, "ListPolicyEngines"): {"policyEngines": ("policyEngineId",)},
        (_AC, "ListWorkloadIdentities"): {"workloadIdentities": ("name",)},
        (_AC, "ListOauth2CredentialProviders"): {"credentialProviders": ("name",)},
        (_AC, "ListApiKeyCredentialProviders"): {"credentialProviders": ("name",)},
        ("secretsmanager", "ListSecrets"): {"SecretList": ("Name",)},
        ("ecr", "DescribeRepositories"): {"repositories": ("repositoryName",)},
        ("s3", "ListBuckets"): {"Buckets": ("Name",)},
        ("dynamodb", "ListTables"): {"TableNames": ()},
    }
)
"""The account-wide listings, and the members of an entry that name it: an entry is the
run's when every one of them that it holds is a name of the run (``Recorder.own``). An
empty tuple: the entry is itself the name. A listing that is not here lists the parts of
a resource of the run (the endpoints of its runtime, the targets of its gateway, the
policies of its policy engine) and is kept whole."""


@dataclass(frozen=True)
class MapMember:
    """A member of an answer that botocore's model makes a map: its keys are data, such as
    the version ids of a secret or the names of environment variables, not member names."""

    kept: bool
    """Whether the collector keeps the keys (an ``allowlist.LeafKind.ENVIRONMENT`` map).
    Then a key the scrubber changed is one the collector would keep otherwise, and the
    recording no longer stands for the answer. The keys of every other map may be
    scrubbed: the collector drops the map, and botocore takes any key of the right length."""
    key_min: int = 0
    """The shortest key the model allows, which Stubber checks when the answer is replayed."""


_TAGS = MapMember(kept=False, key_min=1)
_JWT = "authorizerConfiguration.customJWTAuthorizer"
_JWT_MAPS: Final = {
    f"{_JWT}.advertisedScopeMapping": _TAGS,
    f"{_JWT}.privateEndpoint.managedVpcResource.tags": _TAGS,
    f"{_JWT}.privateEndpointOverrides[].privateEndpoint.managedVpcResource.tags": _TAGS,
}
_SCHEMAS: Final = (
    "targetConfiguration.mcp.lambda.toolSchema.inlinePayload[].inputSchema",
    "targetConfiguration.mcp.lambda.toolSchema.inlinePayload[].outputSchema",
)
# The policy information providers of a policy engine, a map by provider name. Their
# parameter types hold parameter types again, as their fields (a map) and their items.
_PROVIDERS = "policyInformationProviderConfiguration"
_PARAMETER_TYPES: Final = (
    "providerCapabilities{}.argumentTypes[]",
    "providerCapabilities{}.outputType",
    "providerCapabilities{}.availableMethods{}.inputType",
    "providerCapabilities{}.availableMethods{}.argumentTypes[]",
    "providerCapabilities{}.availableMethods{}.outputType",
)


def _provider_maps(prefix: str) -> dict[str, MapMember]:
    """The maps of the policy information providers of a policy engine at ``prefix``: their
    names, settings, capabilities and methods, and the fields of each parameter type."""
    providers = f"{prefix}{_PROVIDERS}"
    return {
        providers: _TAGS,
        f"{providers}{{}}.settings": _TAGS,
        f"{providers}{{}}.providerCapabilities": _TAGS,
        f"{providers}{{}}.providerCapabilities{{}}.availableMethods": _TAGS,
        **{f"{providers}{{}}.{kind}.fields": MapMember(kept=False) for kind in _PARAMETER_TYPES},
    }


def _provider_recursions(prefix: str) -> dict[str, str]:
    each = f"{prefix}{_PROVIDERS}{{}}"
    return {
        f"{each}.{kind}.{member}": f"{each}.{kind}"
        for kind in _PARAMETER_TYPES
        for member in ("items", "fields{}")
    }


MAPS: Final[Mapping[tuple[str, str], Mapping[str, MapMember]]] = MappingProxyType(
    {
        (_AC, "GetAgentRuntime"): {
            "environmentVariables": MapMember(kept=True, key_min=1),
            **_JWT_MAPS,
        },
        (_AC, "GetGateway"): dict(_JWT_MAPS),
        (_AC, "GetGatewayTarget"): {
            **{f"{schema}.properties": MapMember(kept=False) for schema in _SCHEMAS},
            "targetConfiguration.http.passthrough.staticQueryParameters": _TAGS,
            "targetConfiguration.http.connector.parameters": _TAGS,
            "credentialProviderConfigurations[].credentialProvider.oauthCredentialProvider"
            ".customParameters": _TAGS,
            "privateEndpoint.managedVpcResource.tags": _TAGS,
        },
        (_AC, "GetHarness"): {
            "harness.tools[].config.remoteMcp.headers": _TAGS,
            "harness.tools[].config.agentCoreGateway.outboundAuth.oauth.customParameters": _TAGS,
            "harness.environmentVariables": MapMember(kept=True, key_min=1),
            **{f"harness.{path}": rule for path, rule in _JWT_MAPS.items()},
            "harness.memory.agentCoreMemoryConfiguration.retrievalConfig": MapMember(kept=False),
        },
        ("lambda", "GetFunctionConfiguration"): {
            "Environment.Variables": MapMember(kept=True),
        },
        ("secretsmanager", "ListSecrets"): {
            "SecretList[].SecretVersionsToStages": MapMember(kept=False, key_min=32),
        },
        (_AC, "GetPolicyEngine"): _provider_maps(""),
        (_AC, "ListPolicyEngines"): _provider_maps("policyEngines[]."),
    }
)
"""Every member of an answer of ``CALLS`` that botocore's model makes a map, by its path:
``[]`` after a list, ``{}`` after a map for its values. ``tests/test_lab`` holds it to the
models, operation by operation, and ``kept`` to the collector's environment maps. A map
that a newer model adds is here as soon as that model is known; an older botocore lacks
its member, which the test allows."""

RECURSIONS: Final[Mapping[tuple[str, str], Mapping[str, str]]] = MappingProxyType(
    {
        (_AC, "GetGatewayTarget"): {
            **{f"{schema}.properties{{}}": schema for schema in _SCHEMAS},
            **{f"{schema}.items": schema for schema in _SCHEMAS},
        },
        (_AC, "GetPolicyEngine"): _provider_recursions(""),
        (_AC, "ListPolicyEngines"): _provider_recursions("policyEngines[]."),
    }
)
"""Where a shape of an answer holds itself again, and the path where it stands first: a
schema of a gateway target's tool holds schemas, as its properties and its items, and a
parameter type of a policy information provider holds parameter types. A path
below a recursion is read as the same path below its first place."""

# Where the collector makes an exception, and what it reads from here
_AWS_MANAGED: Final = re.compile(r"arn:aws(?:-[a-z]+)*:iam::aws:policy/.+")
REPOSITORY_DIR: Final = Path(__file__).resolve().parents[3]
VENDORED_DATA: Final = REPOSITORY_DIR / "src" / "threatcode" / "agentcore" / "data" / "snapshots"
"""Where ThreatCode keeps what it ships from AWS, among it the AWS managed policies whose
documents the collector does not ask AWS for (``collector.aws._collect_iam``). The kit lives
in the same repository; it reads these files as data and imports nothing of ThreatCode."""

_NAME_REST: Final = re.compile(r"[A-Za-z0-9_-]{1,128}")
_LAB_MENTION: Final = re.compile(
    rf"(?<![A-Za-z0-9])(?:{naming.NAME_PREFIX}_|{naming.STACK_PREFIX}-)"
    rf"(?P<run>{naming.RUN_ID_PATTERN})(?![a-z0-9])"
)
SHARED_NAMES: Final = frozenset(
    {naming.BOUNDARY_POLICY_NAME, "tc_aclab_operator", "tc_aclab_operator_agentcore"}
)
"""Names of the lab that belong to no run: the boundary and the two operator policies."""
_PARTITIONS: Final = (
    ("cn-", "aws-cn"),
    ("us-gov-", "aws-us-gov"),
    ("us-isob-", "aws-iso-b"),
    ("us-isof-", "aws-iso-f"),
    ("eu-isoe-", "aws-iso-e"),
    ("us-iso-", "aws-iso"),
)
_REGION_NAME: Final = re.compile(rf"{_REGION}{{1,2}}")
_POLICY_DOCUMENTS: Final = frozenset({"AssumeRolePolicyDocument", "PolicyDocument", "Document"})


@functools.lru_cache(maxsize=1)
def _vendored_documents() -> dict[str, str]:
    """The path after ``policy/`` of every AWS managed policy whose document ThreatCode
    ships, by the policy's name, as its manifest and the indexed documents list them."""
    found: dict[str, str] = {}
    try:
        manifest = json.loads((VENDORED_DATA / "manifest.json").read_text(encoding="utf-8"))
        index_entry = [e for e in manifest["files"] if e.get("kind") == "managed-policy-index"]
        index = json.loads((VENDORED_DATA / index_entry[0]["path"]).read_text(encoding="utf-8"))
        indexed = {*index["allow_only"], *index["has_deny"]}
        for entry in manifest["files"]:
            if entry.get("kind") != "managed-policy":
                continue
            document = json.loads((VENDORED_DATA / entry["path"]).read_text(encoding="utf-8"))
            name = document.get("name")
            if name in indexed and isinstance(document.get("arn"), str):
                found[name] = document["arn"].split(":policy/", 1)[-1]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return {}
    return found


def vendored(arn: str) -> bool:
    """Whether ThreatCode ships the document of this AWS managed policy, so that the
    collector does not read it (``snapshots.managed_policy``: the name must be vendored and
    the ARN's path the one the vendored document names). Unknown when the files cannot be
    read: then every policy counts as not vendored, and a recording that holds a read the
    collector does not make fails its replay."""
    rest = arn.split(":policy/", 1)[-1]
    return _vendored_documents().get(rest.rsplit("/", 1)[-1]) == rest


def partition_of_region(region: str) -> str:
    for start, partition in _PARTITIONS:
        if region.startswith(start):
            return partition
    return "aws"


def _encoded_policy(value: Any) -> Any:
    """A policy document as IAM sends it: JSON text, URL-encoded, so that botocore's
    decoding gives back exactly the document the AWS CLI printed.

    The AWS CLI prints the policy documents of IAM as JSON objects, because botocore
    decodes them after every IAM call: ``json.loads(urllib.parse.unquote(text))``
    (``botocore.handlers.decode_quoted_jsondoc``). ``unquote`` turns ``%XX`` into a
    character and leaves everything else as it is, ``+`` and a space included, so with
    every ``%`` written ``%25`` the text unquotes to itself: ``100%41off`` stays
    ``100%41off`` and does not become ``100Aoff``. ``json.dumps`` writes a character that
    is not ASCII as a ``\\u`` escape, which ``unquote`` leaves and ``json.loads`` reads
    back. The text keeps the shape of JSON, so the scrubber reads it as a document."""
    if isinstance(value, (dict, list)):
        return json.dumps(value).replace("%", "%25")
    return value


IAM_IDS_LEFT_OUT: Final = frozenset({"RoleId", "PolicyId", "InstanceProfileId"})
"""The unique ids IAM gives a role, a policy and an instance profile. The scrubber writes a
placeholder for them, shorter than botocore's model allows, so a recording that held them
would not replay; the collector keeps none of them, so they are left out."""


def _iam_as_sent(value: Any) -> Any:
    """An answer of IAM as the collector reads it: its policy documents as IAM sends them,
    and without ``IAM_IDS_LEFT_OUT``."""
    if isinstance(value, dict):
        return {
            key: _encoded_policy(item) if key in _POLICY_DOCUMENTS else _iam_as_sent(item)
            for key, item in value.items()
            if key not in IAM_IDS_LEFT_OUT
        }
    if isinstance(value, list):
        return [_iam_as_sent(item) for item in value]
    return value


def values_at(answer: Any, path: str) -> Iterator[str]:
    """Every text at a path of the collector's spelling (``a[].b``, ``c.d``, ``e[]``)."""
    levels: list[Any] = [answer]
    for segment in path.split("."):
        name, listed = (segment[:-2], True) if segment.endswith("[]") else (segment, False)
        found: list[Any] = []
        for level in levels:
            value = level.get(name) if isinstance(level, dict) else None
            if listed:
                found.extend(value if isinstance(value, list) else [])
            elif value is not None:
                found.append(value)
        levels = found
    yield from (level for level in levels if isinstance(level, str))


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)
    elif isinstance(value, str):
        yield value


@dataclass
class Recorder:
    """Makes the collector's calls about this run and collects the entries to write."""

    aws_in: Callable[[str], Aws]
    """The AWS CLI with the run's profile, in a Region."""
    names: naming.Names
    region: str
    partition: str
    account: str
    say: Say
    stamp: str = ""
    entries: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    resources: int = 0
    """How many resources of this run the listings showed."""
    foreign: list[str] = field(default_factory=list)
    """The operations whose answer named a resource of another run."""
    _made: dict[tuple[str, str, str], Any] = field(default_factory=dict)

    # -- what is the run's -------------------------------------------------

    def _prefix(self, service: str) -> str:
        # A bucket name allows no underscore: a bucket of the run would be spelled as the stack
        return f"{self.names.stack}-" if service == "s3" else self.names.prefix

    def own(self, service: str, name: object) -> bool:
        """Whether a name is one of this run: its prefix, then nothing but letters, digits,
        ``_`` and ``-``, which is every name the lab makes."""
        prefix = self._prefix(service)
        return (
            isinstance(name, str)
            and name.startswith(prefix)
            and _NAME_REST.fullmatch(name[len(prefix) :]) is not None
        )

    def _owned_entry(self, service: str, item: Any, keys: tuple[str, ...]) -> bool | None:
        """True for an entry of the run, False for another's, None for one that has the
        run's prefix and a name the lab never makes."""
        if not keys:
            values = [item]
        elif isinstance(item, dict):
            values = [item[key] for key in keys if key in item]
        else:
            return False
        if not values:
            return False
        prefix = self._prefix(service)
        if all(self.own(service, value) for value in values):
            return True
        if any(isinstance(value, str) and value.startswith(prefix) for value in values):
            return None
        return False

    def _cut(self, call: Call, answer: dict[str, Any]) -> dict[str, Any]:
        """A list answer with nothing but its lists, and of an account-wide listing, only
        the entries of the run. Paging tokens and every other member are dropped."""
        if call.paging is None:
            raise ValueError(f"{call.key} is not a paged call")
        if call.key == ("iam", "GetAccountAuthorizationDetails"):
            return self._cut_iam(answer)
        kept: dict[str, Any] = {}
        owned = OWNED_BY.get(call.key)
        for name in call.paging.lists:
            if name not in answer:
                continue
            entries = answer[name] if isinstance(answer[name], list) else []
            if owned is None:
                kept[name] = entries  # the parts of a resource of the run
                continue
            keep: list[Any] = []
            for entry in entries:
                verdict = self._owned_entry(call.service, entry, owned[name])
                if verdict is None:
                    self.problem(
                        f"{call.cli_service} {call.cli_operation}: an entry with the prefix "
                        "of the run and a name the lab never makes was left out"
                    )
                elif verdict:
                    keep.append(entry)
            self.resources += len(keep)
            kept[name] = keep
        return kept

    def _cut_iam(self, answer: dict[str, Any]) -> dict[str, Any]:
        """The roles of the run, and the customer managed policies they name."""
        kept: dict[str, Any] = {}
        roles = [
            role
            for role in answer.get("RoleDetailList") or []
            if isinstance(role, dict) and self.own("iam", role.get("RoleName"))
        ]
        named = set(values_at({"RoleDetailList": roles}, "RoleDetailList[].Arn"))
        named |= set(
            values_at(
                {"RoleDetailList": roles}, "RoleDetailList[].AttachedManagedPolicies[].PolicyArn"
            )
        )
        named |= set(
            values_at(
                {"RoleDetailList": roles},
                "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn",
            )
        )
        for name in ("UserDetailList", "GroupDetailList"):
            if name in answer:
                kept[name] = []  # no user and no group is a run's
        if "RoleDetailList" in answer:
            kept["RoleDetailList"] = roles
            self.resources += len(roles)
        if "Policies" in answer:
            kept["Policies"] = [
                policy
                for policy in answer.get("Policies") or []
                if isinstance(policy, dict)
                and (policy.get("Arn") in named or self.own("iam", policy.get("PolicyName")))
            ]
        return kept

    def _names_another_run(self, answer: Any) -> bool:
        for text in _texts(answer):
            for found in _LAB_MENTION.finditer(text):
                if found.group("run") == self.names.run_id:
                    continue
                if any(text.startswith(shared, found.start()) for shared in SHARED_NAMES):
                    continue
                return True
        return False

    # -- one call ----------------------------------------------------------

    def problem(self, text: str) -> None:
        if text not in self.problems:
            self.problems.append(text)
            self.say(f"  PROBLEM: {text}")

    def _fits(self, call: Call, values: Mapping[str, str]) -> bool:
        """Whether the collector makes the call with these values (``check_parameters``
        and ``Scope.refusal``); it records one it does not make as not made."""
        for name, value in values.items():
            rule = call.parameters[name]
            if len(value) > MAX_PARAMETER_LENGTH or not re.fullmatch(rule.pattern, value):
                return False
            if rule.arn:
                parts = value.split(":", 5)
                if parts[1] != self.partition:
                    return False
                if rule.arn == "aws":
                    if parts[4] != "aws" or parts[3]:
                        return False
                elif parts[4] != self.account or parts[3] != self.region:
                    return False
        return True

    def ask(self, operation: tuple[str, str], *, region: str = "", **values: str) -> Any:
        """Make one call as the collector makes it, record it, and return the answer as
        recorded (None for an error, or for a call the collector does not make)."""
        call = CALLS[operation]
        if set(values) - set(call.parameters) or any(
            rule.required and name not in values for name, rule in call.parameters.items()
        ):
            raise AssertionError(f"{call.operation}: not the parameters of the collector")
        if not self._fits(call, values):
            return None
        key = (call.service, call.operation, json.dumps(values, sort_keys=True))
        if key in self._made:
            return self._made[key]  # asked for twice: the collector makes it once
        arguments: list[str] = []
        for flag, words in call.fixed.values():
            arguments += [flag, *words]
        for name, rule in call.parameters.items():
            if name in values:
                arguments += [rule.flag, values[name]]
        if call.paging is not None and call.paging.size is not None:
            arguments += [call.paging.size[1], str(call.paging.size[2])]
        entry: dict[str, Any] = {
            "format": RECORDING_FORMAT,
            "recorded_utc": self.stamp,
            "service": call.cli_service,
            "operation": call.cli_operation,
            "arguments": arguments,
        }
        if region and region != self.region:
            entry["region"] = region
        answer = self._answer(call, arguments, region or self.region, entry)
        self._made[key] = answer
        if answer is not None or "error_code" in entry:
            self.entries.append(entry)
        return answer

    def _answer(self, call: Call, arguments: list[str], region: str, entry: dict[str, Any]) -> Any:
        where = f"{call.cli_service} {call.cli_operation}"
        aws = self.aws_in(region)
        try:
            answer = aws.run(call.cli_service, call.cli_operation, *arguments)
            paging = call.paging
            pages = 1
            # The AWS CLI follows the pages itself unless a limit is given, as for ListBuckets;
            # a token that is still there is followed here
            while paging is not None and isinstance(answer, dict) and answer.get(paging.output):
                if pages >= MAX_PAGES:
                    self.problem(f"{where}: more than {MAX_PAGES} pages")
                    return None
                token = answer.pop(paging.output)
                following = aws.run(
                    call.cli_service, call.cli_operation, *arguments, paging.flag, str(token)
                )
                pages += 1
                for name in paging.lists:
                    more = following.get(name) if isinstance(following, dict) else None
                    if isinstance(more, list):
                        answer.setdefault(name, []).extend(more)
                if isinstance(following, dict) and following.get(paging.output):
                    answer[paging.output] = following[paging.output]
        except CommandFailedError as exc:
            code = exc.shown_code
            if exc.code is None or code != exc.code:
                self.problem(f"{where}: failed without an error code of AWS ({code})")
                return None
            entry["error_code"] = code
            if code in call.absent:
                return None
            if call.absent and code not in DENIED_CODES:
                # Such as the code AgentCore answers for a runtime or an endpoint without a
                # resource policy, which no lab run has seen yet (RUNBOOK, step 4)
                self.problem(
                    f"{where}: {code}, which is not a code the collector reads as the thing "
                    f"not existing ({', '.join(sorted(call.absent))}), so the collector lists "
                    "this read as a gap"
                )
            else:
                self.problem(f"{where}: {code}")
            return None
        if not isinstance(answer, dict):
            self.problem(f"{where}: the answer is not an object")
            return None
        if call.paging is not None:
            answer = self._cut(call, answer)
        if call.service == "iam":
            answer = _iam_as_sent(answer)
        if self._names_another_run(answer):
            self.foreign.append(where)
        entry["response"] = answer
        return answer

    def follow(self, made: tuple[str, str], answer: Any, path: str) -> list[str]:
        """The values at ``path`` of an answer that a later read takes, distinct and in order
        (``collector.aws._Run.follow``)."""
        if path not in FOLLOW_UPS.get(made, {}):
            raise AssertionError(f"{made[1]} {path}: not a source of a later read")
        return list(dict.fromkeys(values_at(answer, path))) if answer is not None else []

    # -- the collection, in the order of ``collector.aws.collect`` ------------

    def identity(self, caller: guard.Caller) -> None:
        """The collector's first call. Its answer stands in for the caller's, in its form."""
        call = CALLS[("sts", "GetCallerIdentity")]
        self.entries.append(
            {
                "format": RECORDING_FORMAT,
                "recorded_utc": self.stamp,
                "service": call.cli_service,
                "operation": call.cli_operation,
                "arguments": [],
                "response": {
                    "UserId": "lab-recorder",
                    "Account": caller.account,
                    "Arn": f"arn:{caller.partition}:sts::{caller.account}:assumed-role/"
                    "lab-recorder/recording",
                },
            }
        )

    def iam(self) -> None:
        gaad = ("iam", "GetAccountAuthorizationDetails")
        details = self.ask(gaad)
        attached = self.follow(
            gaad, details, "RoleDetailList[].AttachedManagedPolicies[].PolicyArn"
        )
        boundaries = self.follow(
            gaad, details, "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn"
        )
        for arn in dict.fromkeys([*attached, *boundaries]):
            if _AWS_MANAGED.fullmatch(arn) is None or vendored(arn):
                continue
            policy = self.ask(("iam", "GetPolicy"), PolicyArn=arn)
            for version in self.follow(("iam", "GetPolicy"), policy, "Policy.DefaultVersionId"):
                self.ask(("iam", "GetPolicyVersion"), PolicyArn=arn, VersionId=version)

    def runtimes(self) -> None:
        listed = (_AC, "ListAgentRuntimes")
        endpoints_of = (_AC, "ListAgentRuntimeEndpoints")
        runtimes = self.ask(listed)
        policies = {
            arn.rsplit("/", 1)[-1]: arn
            for arn in self.follow(listed, runtimes, "agentRuntimes[].agentRuntimeArn")
        }
        for runtime_id in self.follow(listed, runtimes, "agentRuntimes[].agentRuntimeId"):
            endpoints = self.ask(endpoints_of, agentRuntimeId=runtime_id)
            served = self.follow(
                endpoints_of, endpoints, "runtimeEndpoints[].liveVersion"
            ) + self.follow(endpoints_of, endpoints, "runtimeEndpoints[].targetVersion")
            for version in sorted(set(served), key=lambda text: (len(text), text)):
                self.ask(
                    (_AC, "GetAgentRuntime"), agentRuntimeId=runtime_id, agentRuntimeVersion=version
                )
            runtime_arn = policies.pop(runtime_id, None)
            if runtime_arn is not None:
                self.ask((_AC, "GetResourcePolicy"), resourceArn=runtime_arn)
            for endpoint_arn in self.follow(
                endpoints_of, endpoints, "runtimeEndpoints[].agentRuntimeEndpointArn"
            ):
                self.ask((_AC, "GetResourcePolicy"), resourceArn=endpoint_arn)
        for runtime_arn in policies.values():
            self.ask((_AC, "GetResourcePolicy"), resourceArn=runtime_arn)

    def gateways(self) -> list[str]:
        functions: list[str] = []
        listed = (_AC, "ListGateways")
        gateways = self.ask(listed)
        for gateway_id in self.follow(listed, gateways, "items[].gatewayId"):
            gateway = self.ask((_AC, "GetGateway"), gatewayIdentifier=gateway_id)
            for gateway_arn in self.follow((_AC, "GetGateway"), gateway, "gatewayArn"):
                self.ask((_AC, "GetResourcePolicy"), resourceArn=gateway_arn)
            targets_of = (_AC, "ListGatewayTargets")
            targets = self.ask(targets_of, gatewayIdentifier=gateway_id)
            for target_id in self.follow(targets_of, targets, "items[].targetId"):
                target = self.ask(
                    (_AC, "GetGatewayTarget"), gatewayIdentifier=gateway_id, targetId=target_id
                )
                functions += self.follow(
                    (_AC, "GetGatewayTarget"), target, "targetConfiguration.mcp.lambda.lambdaArn"
                )
        return list(dict.fromkeys(functions))

    def agentcore(self) -> list[str]:
        """Every AgentCore read; returns the Lambda functions the gateway targets name."""
        self.runtimes()
        harnesses = self.ask((_AC, "ListHarnesses"))
        for harness_id in self.follow((_AC, "ListHarnesses"), harnesses, "harnesses[].harnessId"):
            self.ask((_AC, "GetHarness"), harnessId=harness_id)
        functions = self.gateways()
        listed = (_AC, "ListCodeInterpreters")
        interpreters = self.ask(listed)
        for interpreter_id in self.follow(
            listed, interpreters, "codeInterpreterSummaries[].codeInterpreterId"
        ):
            self.ask((_AC, "GetCodeInterpreter"), codeInterpreterId=interpreter_id)
        browsers = self.ask((_AC, "ListBrowsers"))
        for browser_id in self.follow(
            (_AC, "ListBrowsers"), browsers, "browserSummaries[].browserId"
        ):
            self.ask((_AC, "GetBrowser"), browserId=browser_id)
        memories = self.ask((_AC, "ListMemories"))
        for memory_id in self.follow((_AC, "ListMemories"), memories, "memories[].id"):
            self.ask((_AC, "GetMemory"), memoryId=memory_id)
        engines = self.ask((_AC, "ListPolicyEngines"))
        for engine_id in self.follow(
            (_AC, "ListPolicyEngines"), engines, "policyEngines[].policyEngineId"
        ):
            self.ask((_AC, "GetPolicyEngine"), policyEngineId=engine_id)
            self.ask((_AC, "ListPolicies"), policyEngineId=engine_id)
        self.ask((_AC, "ListWorkloadIdentities"))
        self.ask((_AC, "ListOauth2CredentialProviders"))
        self.ask((_AC, "ListApiKeyCredentialProviders"))
        return functions

    def targets(self, functions: list[str]) -> None:
        secrets = self.ask(("secretsmanager", "ListSecrets"))
        for arn in self.follow(("secretsmanager", "ListSecrets"), secrets, "SecretList[].ARN"):
            self.ask(("secretsmanager", "GetResourcePolicy"), SecretId=arn)
        repositories = self.ask(("ecr", "DescribeRepositories"))
        for name in self.follow(
            ("ecr", "DescribeRepositories"), repositories, "repositories[].repositoryName"
        ):
            self.ask(("ecr", "GetRepositoryPolicy"), repositoryName=name)
        buckets = self.ask(("s3", "ListBuckets"))
        named = set(self.follow(("s3", "ListBuckets"), buckets, "Buckets[].Name"))
        for bucket in (buckets or {}).get("Buckets") or []:
            bucket_name = bucket.get("Name") if isinstance(bucket, dict) else None
            region = bucket.get("BucketRegion") if isinstance(bucket, dict) else None
            if not isinstance(bucket_name, str) or bucket_name not in named:
                continue
            # Each policy is read in the bucket's own Region, which ListBuckets gives
            if not isinstance(region, str) or _REGION_NAME.fullmatch(region) is None:
                continue
            if partition_of_region(region) != self.partition:
                continue
            self.ask(("s3", "GetBucketPolicy"), region=region, Bucket=bucket_name)
        tables = self.ask(("dynamodb", "ListTables"))
        for name in self.follow(("dynamodb", "ListTables"), tables, "TableNames[]"):
            arn = f"arn:{self.partition}:dynamodb:{self.region}:{self.account}:table/{name}"
            self.ask(("dynamodb", "GetResourcePolicy"), ResourceArn=arn)
        for function_arn in functions:
            if not self.own("lambda", function_arn.split(":function:", 1)[-1].split(":")[0]):
                # The collector reads it; a recording of the run's own resources cannot
                self.problem(
                    "lambda get-function-configuration: a gateway target of the run names a "
                    "function that is not the run's; it was not read"
                )
                continue
            self.ask(("lambda", "GetFunctionConfiguration"), FunctionName=function_arn)

    def collect(self, caller: guard.Caller) -> None:
        self.identity(caller)
        self.iam()
        functions = self.agentcore()
        self.targets(functions)

    # -- the lab's own records, beside the recording -------------------------

    def lab_records(self, run_dir: Path) -> dict[str, Any]:
        """The record of the run's stack and the run's Terraform state, by file name, as
        far as the run has them. They are not calls of the collector, so they never go
        into the recording."""
        records: dict[str, Any] = {}
        try:
            stack = self.aws_in(self.region).run_or_none(
                "cloudformation", "describe-stacks", "--stack-name", self.names.stack
            )
        except CommandFailedError as exc:
            self.problem(f"cloudformation describe-stacks: {exc.shown_code}")
            stack = None
        if stack is not None:
            # The outputs show what Ref returns for a runtime and a code interpreter
            records[STACK_FILE] = {
                "format": RECORDING_FORMAT,
                "recorded_utc": self.stamp,
                "service": "cloudformation",
                "operation": "describe-stacks",
                "arguments": ["--stack-name", self.names.stack],
                "response": stack,
            }
        state = run_dir / "terraform" / "terraform.tfstate"
        if state.is_symlink():
            self.problem("the Terraform state of the run is a symbolic link; it was not read")
        elif state.is_file():
            try:
                records[STATE_FILE] = json.loads(state.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError):
                self.problem("the Terraform state of the run could not be read as JSON")
        for name, content in records.items():
            if self._names_another_run(content):
                self.foreign.append(name)
        return records


def unreplayable(
    entries: list[dict[str, Any]], scrubbed: list[dict[str, Any]], account: str
) -> list[str]:
    """The calls whose arguments the scrubber changed, beyond the account id, and those
    whose answer it changed in a way a replay can tell (``answer_changes``).

    The collector derives each argument from an earlier answer, and the scrubber changes
    the answer and the argument alike: a value it withholds there is one the collector
    does not call with when the recording is replayed, so that call would be left over."""
    keys = {(call.cli_service, call.cli_operation): call.key for call in CALLS.values()}
    found: list[str] = []
    # The scrubbed list is the rendering of the same entries, one for one
    for raw, kept in zip(entries, scrubbed, strict=True):
        where = f"{raw['service']} {raw['operation']}"
        expected = [
            argument.replace(account, scrub.DOCUMENTATION_ACCOUNTS[0])
            for argument in raw["arguments"]
        ]
        if kept.get("arguments") != expected:
            found.append(
                f"{where}: the scrubber changed a value the call carries, so the recording "
                "cannot replay it"
            )
        key = keys[(raw["service"], raw["operation"])]
        found += [
            f"{where}: {change}"
            for change in answer_changes(key, raw.get("response"), kept.get("response"))
        ]
    return found


def model_path(key: tuple[str, str], path: str) -> str:
    """``path`` as the model spells it, with every recursion (``RECURSIONS``) folded."""
    folded = True
    while folded:
        folded = False
        for point, first in RECURSIONS.get(key, {}).items():
            if path == point or path.startswith((f"{point}.", f"{point}[", f"{point}{{")):
                path, folded = first + path[len(point) :], True
    return path


def _member(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name


def _skeleton(key: tuple[str, str], value: Any, path: str = "") -> Any:
    """The member names of an answer, without its values and without the keys of a map
    whose keys may be scrubbed (``MapMember.kept`` false), whose values it lists sorted."""
    if isinstance(value, dict):
        rule = MAPS.get(key, {}).get(model_path(key, path))
        if rule is not None and not rule.kept:
            inner = [_skeleton(key, item, f"{path}{{}}") for item in value.values()]
            return ["map", sorted(json.dumps(item, sort_keys=True) for item in inner)]
        below = f"{path}{{}}" if rule is not None else None
        return {
            name: _skeleton(key, item, below if below is not None else _member(path, name))
            for name, item in value.items()
        }
    if isinstance(value, list):
        return [_skeleton(key, item, f"{path}[]") for item in value]
    return None


def answer_changes(key: tuple[str, str], raw: Any, kept: Any, path: str = "") -> list[str]:
    """What the scrubber changed of an answer that a replay can tell, by the path.

    It withholds a member name it does not know, as it withholds any other text. A
    member name is one of botocore's model, and an answer without it is no longer one
    the model allows. A key of a map (``MAPS``) is data: the scrubber may change it, as
    it changes a version id of a secret into a stand-in, unless the collector keeps the
    keys of that map, or the key becomes shorter than the model allows."""
    rule = MAPS.get(key, {}).get(model_path(key, path)) if isinstance(raw, dict) else None
    if isinstance(raw, dict) and isinstance(kept, dict) and rule is not None:
        if rule.kept and set(raw) != set(kept):
            return [
                f"the scrubber withheld a key of {path}, which the collector keeps, so "
                "the recording cannot stand for the answer"
            ]
        if not rule.kept and any(len(name) < rule.key_min for name in kept):
            return [
                f"the scrubber made a key of {path} shorter than botocore's model allows, "
                "so the recording cannot replay it"
            ]
        if not rule.kept:
            if _skeleton(key, raw, path) == _skeleton(key, kept, path):
                return []
            return [
                f"the scrubber withheld or replaced a member in a value of {path}, so the "
                "recording cannot replay it"
            ]
        return [
            change
            for name in raw
            for change in answer_changes(key, raw[name], kept[name], f"{path}{{}}")
        ]
    if isinstance(raw, dict):
        if not isinstance(kept, dict):
            return [
                f"the scrubber replaced {path or 'the answer'} with a text, so the recording "
                "cannot replay it"
            ]
        if set(raw) != set(kept):
            return [
                f"the scrubber withheld the name of a member of {path or 'the answer'}, so "
                "the recording cannot replay it"
            ]
        return [
            change
            for name in raw
            for change in answer_changes(key, raw[name], kept[name], _member(path, name))
        ]
    if isinstance(raw, list):
        if not isinstance(kept, list) or len(raw) != len(kept):
            return [f"the scrubber changed the list {path}, so the recording cannot replay it"]
        return [
            change
            for raw_item, kept_item in zip(raw, kept, strict=True)
            for change in answer_changes(key, raw_item, kept_item, f"{path}[]")
        ]
    return []


def _refuse_an_earlier_recording(settings: guard.Settings) -> None:
    folder = settings.run_dir / "collector"
    for name in FILES:
        if (folder / name).exists() or (folder / name).is_symlink():
            raise guard.Refusal(
                f"{guard.shown_path(folder / name)} exists: a recording of this run was made "
                "before, and it is not written over. Move the directory collector of the run "
                "away first, or use a new run id. Nothing was asked."
            )


def record(settings: guard.Settings, *, say: Say = guard.say) -> int:
    """Record the lab of this run. Read-only; writes scrubbed files into the run directory.

    It never writes over a recording: a run's recording may be the only one of a stack that
    is torn down since, so one that exists is refused before anything is asked."""
    _refuse_an_earlier_recording(settings)
    aws = Aws(settings.profile, settings.region, allow_changes=False)
    caller = guard.identify(aws.run("sts", "get-caller-identity"))
    guard.refuse_root(caller)
    # What is recorded is the account and Region the run was deployed to, and nothing else
    run_record.require(settings, caller)
    scrubber = scrub.Scrubber(
        account=caller.account,
        caller_texts=caller.identifying_texts(),
        mode=scrub.FIXTURE,
        known=settings.known_texts(),
    )
    clients = {settings.region: aws}

    def aws_in(region: str) -> Aws:
        if region not in clients:
            clients[region] = Aws(settings.profile, region, allow_changes=False)
        return clients[region]

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # The CLI prints what its own models hold; a replay names a member botocore lacks by it
    cli_version = aws.cli_version() or "unknown"
    say(f"Recording the calls of threatcode agentcore snapshot about run {settings.run_id}.")
    recorder = Recorder(
        aws_in=aws_in,
        names=settings.names,
        region=settings.region,
        partition=caller.partition,
        account=caller.account,
        say=say,
        stamp=stamp,
    )
    recorder.collect(caller)
    records = recorder.lab_records(settings.run_dir)
    if recorder.foreign:
        say(
            "STOPPED: an answer of "
            + ", ".join(sorted(set(recorder.foreign)))
            + " names a resource of another run of the lab. Nothing was written."
        )
        return guard.EXIT_FAILED
    if not recorder.resources:
        say("No resource of this run was found; nothing was recorded.")
        return guard.EXIT_FAILED

    target = guard.private_dir(settings, "collector")
    try:
        # Scrubbed and checked as a whole before either file is written
        recording = scrubber.render(recorder.entries)
        for problem in unreplayable(recorder.entries, json.loads(recording), caller.account):
            recorder.problem(problem)
        beside = {name: scrubber.render(content) for name, content in records.items()}
        index = scrubber.render(
            {
                "format": RECORDING_FORMAT,
                "recorded_utc": stamp,
                "region": settings.region,
                "run_id": settings.run_id,
                "aws_cli_version": cli_version,
                "account": "the account id is replaced by 123456789012 in every file",
                "files": [RECORDING_FILE, *sorted(beside)],
                "calls": len(recorder.entries),
                "problems": recorder.problems,
            }
        )
    except (scrub.ScrubError, ValueError) as exc:
        say(f"STOPPED: {exc}. Nothing was written.")
        return guard.EXIT_FAILED
    _refuse_an_earlier_recording(settings)
    scrub.write_private(target / RECORDING_FILE, recording)
    for name, text in sorted(beside.items()):
        scrub.write_private(target / name, text)
    scrub.write_private(target / INDEX_FILE, index)
    say(
        f"Wrote {len(recorder.entries)} recorded calls to "
        f"{guard.shown_path(target / RECORDING_FILE)}"
    )
    return guard.EXIT_FAILED if recorder.problems else guard.EXIT_OK

"""Turning a snapshot into a no-op Terraform plan over the deployed account.

``convert`` reads the kept answers of a ``Snapshot`` and writes, in memory, the plan
that ``terraform show -json`` would print for a configuration that manages exactly
what was collected and changes nothing: every instance is ``no-op`` with ``before``
equal to ``after``, every value AWS answered is known text, and the plan holds no
``configuration`` but the references that link one collected resource to another.
``threatcode.parsers.agentcore_snapshot`` hands that plan to the Terraform plan
parser, so the existing analysis reads the deployed account as it reads any plan.

The shapes are the ones ``tests/test_collector/test_plan_binding.py`` proves bind
without ``configuration``: inline policies on the role, customer managed policies in
``managed_policy_arns`` with an ``aws_iam_policy`` that holds the default version's
document, an AWS managed policy by its ARN alone when it is vendored and with its
document otherwise, and a role named by its ARN text. The links that a plan binds
only through ``configuration`` (a resource policy to its resource, a gateway target to
its gateway, its Lambda function and its runtime, an endpoint to its runtime, a policy
and a gateway to their policy engine) get a ``configuration`` that holds only the
references, with the text equal to the attribute named. Each such reference is true
by construction: the collector asked AWS for the policy, the target, the endpoint or
the policies by the id or ARN of the resource they belong to, or AWS answered that ARN.

Unknown stays unknown, and nothing is dropped silently:

- every attribute of ``ATTRIBUTES`` that the converter does not fill is marked unknown
  (``after_unknown``), never left out, so that a value the snapshot does not hold is
  never read as "not set";
- a value that redaction withheld is unknown at its place;
- a kept field that holds only whether it is set (``LeafKind.PRESENCE``) is a block or
  a list of one element that is there, with unknown contents;
- a call whose outcome is not ``ok`` or ``absent``, and a call the converter needs that
  the snapshot does not hold, becomes a gap (``Gap.resource_not_collected``, or for
  IAM ``Gap.role_policies_not_collected``), and the resource it was to describe is
  still written with what the list call answered;
- every value written as unknown because a read did not return it, or because
  redaction withheld it, is listed with what it is and why (``NotCollectedValue``), so
  that the parser gives it the reason ``UnknownReason.NOT_COLLECTED``.

When the read of IAM is not complete, every role that a collected resource names by
ARN becomes a stub ``aws_iam_role`` whose policies are unknown, and the roles that were
read carry the gap too.

No message of an exception raised here holds a value of the snapshot.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, TypeVar

from threatcode.agentcore import snapshots as vendored
from threatcode.agentcore.access import MAX_ASSUME_DEPTH
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    FOLLOW_UPS,
    NAMING,
    OPTIONAL_SOURCES,
    READ_REQUIRED,
    AllowlistError,
    Fixed,
    ListOf,
    Node,
    OperationSpec,
    Scope,
    Struct,
)
from threatcode.agentcore.collector.snapshot import (
    VALUE_NOT_KNOWN,
    VERSION_UNKNOWN,
    Absent,
    Call,
    Denied,
    Failed,
    NotMade,
    Ok,
    Page,
    Snapshot,
    Throttled,
    Truncated,
    parameter_key,
    values_at,
)
from threatcode.exceptions import ThreatCodeError
from threatcode.iam import identity
from threatcode.ir.graph import MAX_NODES
from threatcode.ir.resolved import Gap

__all__ = [
    "ATTRIBUTES",
    "UNKNOWN",
    "ConvertError",
    "Converted",
    "Unknown",
    "convert",
    "environment_map",
]

PROVIDER: Final = "registry.terraform.io/hashicorp/aws"
TERRAFORM_VERSION: Final = "1.14.0"


class ConvertError(ThreatCodeError):
    """A snapshot that holds no consistent account; the message holds no value of it."""


class Unknown:
    """A value the snapshot does not hold: unknown to the analysis, never absent."""

    _instance: Unknown | None = None

    def __new__(cls) -> Unknown:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Final = Unknown()

OUTSIDE_THE_SCHEMA: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        # The rotation of a secret is a resource of its own in the current provider
        # (aws_secretsmanager_secret_rotation); SM_NO_ROTATION reads it on the secret,
        # where the provider's older schema had it, through derived.rotation_enabled.
        # SM_LONG_ROTATION reads aws_secretsmanager_secret_rotation, which the converter
        # never writes
        "aws_secretsmanager_secret": frozenset({"rotation_rules"}),
    }
)
"""The attributes of a type that a builtin rule reads and the provider's schema does not
have, by Terraform type. Each is in ``ATTRIBUTES`` all the same, and so marked unknown:
an attribute a rule reads is collected or marked as not collected, whether or not a
schema lists it (tests/test_collector/test_rule_attributes.py), so that a scan names it
among the settings a snapshot does not hold (``NOT_READ``). No rule would read it as not
set without it: every attribute the converter does not write reads as not collected
(``parsers.agentcore_snapshot.open_every_map``)."""

# The attributes of each type that the converter writes, from the provider's schema as
# Terraform prints it (the plans of tests/fixtures; the drift tests hold the two
# together), and those of ``OUTSIDE_THE_SCHEMA``. Each one the converter does not fill
# is marked unknown.
_TAGGED: Final = ("tags", "tags_all")
ATTRIBUTES: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        name: frozenset(attributes) | OUTSIDE_THE_SCHEMA.get(name, frozenset())
        for name, attributes in {
            "aws_iam_role": (
                "arn",
                "assume_role_policy",
                "create_date",
                "description",
                "id",
                "inline_policy",
                "managed_policy_arns",
                "max_session_duration",
                "name",
                "path",
                "permissions_boundary",
                "unique_id",
                *_TAGGED,
            ),
            "aws_iam_policy": (
                "arn",
                "attachment_count",
                "description",
                "id",
                "name",
                "path",
                "policy",
                "policy_id",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_agent_runtime": (
                "agent_runtime_arn",
                "agent_runtime_artifact",
                "agent_runtime_id",
                "agent_runtime_name",
                "agent_runtime_version",
                "authorizer_configuration",
                "description",
                "environment_variables",
                "filesystem_configuration",
                "lifecycle_configuration",
                "network_configuration",
                "platform_version",
                "protocol_configuration",
                "region",
                "request_header_configuration",
                "role_arn",
                "workload_identity_details",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_agent_runtime_endpoint": (
                "agent_runtime_arn",
                "agent_runtime_endpoint_arn",
                "agent_runtime_id",
                "agent_runtime_version",
                "description",
                "name",
                "region",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_harness": (
                "allowed_tools",
                "arn",
                "authorizer_configuration",
                "environment",
                "environment_artifact",
                "environment_variables",
                "execution_role_arn",
                "harness_id",
                "harness_name",
                "max_iterations",
                "max_tokens",
                "memory",
                "model",
                "region",
                "skill",
                "system_prompt",
                "timeout_seconds",
                "tool",
                "truncation",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_gateway": (
                "authorizer_configuration",
                "authorizer_type",
                "description",
                "exception_level",
                "gateway_arn",
                "gateway_id",
                "gateway_url",
                "interceptor_configuration",
                "kms_key_arn",
                "name",
                "policy_engine_configuration",
                "protocol_configuration",
                "protocol_type",
                "region",
                "role_arn",
                "workload_identity_details",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_gateway_target": (
                "credential_provider_configuration",
                "description",
                "gateway_identifier",
                "metadata_configuration",
                "name",
                "private_endpoint",
                "region",
                "target_configuration",
                "target_id",
            ),
            "aws_bedrockagentcore_code_interpreter": (
                "certificate",
                "code_interpreter_arn",
                "code_interpreter_id",
                "description",
                "execution_role_arn",
                "name",
                "network_configuration",
                "region",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_browser": (
                "browser_arn",
                "browser_id",
                "browser_signing",
                "certificate",
                "description",
                "enterprise_policy",
                "execution_role_arn",
                "name",
                "network_configuration",
                "recording",
                "region",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_memory": (
                "arn",
                "description",
                "encryption_key_arn",
                "event_expiry_duration",
                "id",
                "indexed_key",
                "memory_execution_role_arn",
                "name",
                "region",
                "stream_delivery_resources",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_policy_engine": (
                "description",
                "encryption_key_arn",
                "name",
                "policy_engine_arn",
                "policy_engine_id",
                "region",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_policy": (
                "definition",
                "description",
                "name",
                "policy_arn",
                "policy_engine_id",
                "policy_id",
                "region",
                "validation_mode",
            ),
            "aws_bedrockagentcore_resource_policy": ("policy", "region", "resource_arn"),
            "aws_bedrockagentcore_workload_identity": (
                "allowed_resource_oauth2_return_urls",
                "name",
                "region",
                "workload_identity_arn",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_oauth2_credential_provider": (
                "credential_provider_arn",
                "name",
                "region",
            ),
            "aws_bedrockagentcore_api_key_credential_provider": (
                "credential_provider_arn",
                "name",
                "region",
            ),
            "aws_secretsmanager_secret": (
                "arn",
                "description",
                "id",
                "kms_key_id",
                "name",
                "policy",
                "region",
                "replica",
                *_TAGGED,
            ),
            "aws_ecr_repository": (
                "arn",
                "encryption_configuration",
                "id",
                "image_scanning_configuration",
                "image_tag_mutability",
                "name",
                "region",
                "registry_id",
                "repository_url",
                *_TAGGED,
            ),
            "aws_ecr_repository_policy": ("id", "policy", "region", "registry_id", "repository"),
            # The settings that rules read and the collector never reads (encryption,
            # versioning, logging, the ACL, recovery, capacity) are unknown, never "not set"
            "aws_s3_bucket": (
                "acl",
                "arn",
                "bucket",
                "bucket_region",
                "id",
                "logging",
                "policy",
                "region",
                "server_side_encryption_configuration",
                "versioning",
                *_TAGGED,
            ),
            "aws_dynamodb_table": (
                "arn",
                "billing_mode",
                "id",
                "name",
                "point_in_time_recovery",
                "region",
                "server_side_encryption",
                *_TAGGED,
            ),
            "aws_dynamodb_resource_policy": ("id", "policy", "region", "resource_arn"),
            "aws_lambda_function": (
                "arn",
                "dead_letter_config",
                "environment",
                "function_name",
                "id",
                "image_uri",
                "kms_key_arn",
                "package_type",
                "qualified_arn",
                "region",
                "role",
                "vpc_config",
                *_TAGGED,
            ),
        }.items()
    }
)
"""The attributes the converter states or marks unknown, by Terraform type."""

NOT_READ: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        name: frozenset(attributes)
        for name, attributes in {
            "aws_iam_role": (
                "create_date",
                "description",
                "max_session_duration",
                "path",
                "unique_id",
                *_TAGGED,
            ),
            "aws_iam_policy": (
                "attachment_count",
                "description",
                "path",
                "policy_id",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_agent_runtime": (
                "description",
                "filesystem_configuration",
                "lifecycle_configuration",
                "platform_version",
                "request_header_configuration",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_agent_runtime_endpoint": ("description", *_TAGGED),
            "aws_bedrockagentcore_harness": (
                "allowed_tools",
                "max_iterations",
                "max_tokens",
                "memory",
                "model",
                "skill",
                "system_prompt",
                "timeout_seconds",
                "tool",
                "truncation",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_gateway": (
                "description",
                "gateway_url",
                "interceptor_configuration",
                "protocol_configuration",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_gateway_target": (
                "description",
                "metadata_configuration",
                "name",
                "private_endpoint",
            ),
            "aws_bedrockagentcore_code_interpreter": ("certificate", "description", *_TAGGED),
            "aws_bedrockagentcore_browser": (
                "browser_signing",
                "certificate",
                "description",
                "enterprise_policy",
                "recording",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_memory": (
                "description",
                "event_expiry_duration",
                "indexed_key",
                "stream_delivery_resources",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_policy_engine": ("description", "name", *_TAGGED),
            "aws_bedrockagentcore_policy": ("description", "name", "validation_mode"),
            "aws_bedrockagentcore_resource_policy": (),
            "aws_bedrockagentcore_workload_identity": (
                "allowed_resource_oauth2_return_urls",
                *_TAGGED,
            ),
            "aws_bedrockagentcore_oauth2_credential_provider": (),
            "aws_bedrockagentcore_api_key_credential_provider": (),
            "aws_secretsmanager_secret": ("description", "replica", "rotation_rules", *_TAGGED),
            "aws_ecr_repository": (
                "encryption_configuration",
                "image_scanning_configuration",
                "image_tag_mutability",
                "repository_url",
                *_TAGGED,
            ),
            "aws_ecr_repository_policy": (),
            "aws_s3_bucket": (
                "acl",
                "logging",
                "server_side_encryption_configuration",
                "versioning",
                *_TAGGED,
            ),
            "aws_dynamodb_table": (
                "billing_mode",
                "point_in_time_recovery",
                "server_side_encryption",
                *_TAGGED,
            ),
            "aws_dynamodb_resource_policy": (),
            "aws_lambda_function": (
                "dead_letter_config",
                "image_uri",
                "kms_key_arn",
                "package_type",
                "qualified_arn",
                "vpc_config",
                *_TAGGED,
            ),
        }.items()
    }
)
"""The attributes of each type that the converter never fills, because no call of the
allowlist returns them or the keep-list drops them: each is unknown in every snapshot by
design, never stated as not collected, as the rest of what the collector does not keep.
``_Converter.plan`` refuses a plan that fills one, and the tests hold the table to what
the converter writes. A rule that reads one decides nothing on it
(``engine/rules/matcher.py``), as on any attribute the converter does not write at all
(``parsers.agentcore_snapshot.open_every_map``), so the matcher does not need the table;
it is what a scan of a snapshot names once per kind, the settings a builtin rule reads
that the snapshot does not hold (``SETTINGS_WORDS``,
``unread_settings.settings_not_collected``)."""

WITHHELD_BY_DESIGN: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "aws_bedrockagentcore_agent_runtime": frozenset({"environment_variables"}),
        "aws_bedrockagentcore_harness": frozenset({"environment_variables"}),
        "aws_lambda_function": frozenset({"environment"}),
    }
)
"""The attributes of each type that hold an environment map, which the keep-lists keep as
``LeafKind.ENVIRONMENT`` (``environment_map``): of each, a snapshot holds the name of every
variable and only the values that equal the name, the id or the ARN of a resource of a
kind an agent can own that the same run collected (``allowlist.RESOURCE_NAMES``). Every
other value is withheld by design: unknown at its place, never stated as not collected,
so a complete collection stays complete. A rule that reads such a value is evaluated on
the values the snapshot holds only, and a scan of a snapshot says so once per kind
(``unread_settings.settings_not_collected``). The tests derive the table from the
keep-lists through the converter (tests/test_collector/test_rule_attributes.py)."""

SETTINGS_WORDS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "aws_s3_bucket": "S3 buckets",
        "aws_dynamodb_table": "DynamoDB tables",
        "aws_lambda_function": "Lambda functions",
        "aws_secretsmanager_secret": "Secrets Manager secrets",
        "aws_bedrockagentcore_agent_runtime": "AgentCore runtimes",
        "aws_bedrockagentcore_harness": "AgentCore harnesses",
        # 1.0.0's rules on this kind read settings the collector does not read. The IAM
        # kinds have none: 1.0.0's enrichment runs on a snapshot (amendment A15) and
        # decides every fact of a role and a policy from what IAM answered
        "aws_ecr_repository": "ECR repositories",
    }
)
"""The words a report uses for a kind whose settings a builtin rule reads and a snapshot
does not hold in full: the collector does not read them (``NOT_READ``), or it withholds
their values by design (``WITHHELD_BY_DESIGN``). One for each such kind, which the tests
derive from the rules (tests/test_collector/test_rule_attributes.py)."""


# -- Values with unknown parts ---------------------------------------------------------------


def _split(value: object) -> tuple[object, object]:
    """A value with ``UNKNOWN`` parts as Terraform prints it: the known part and the marks.

    In an object an unknown attribute is left out of the known part and marked ``true``;
    in a list an unknown element is ``null`` and marked ``true``. A container's marks
    hold only what is unknown in it, and ``False`` stands for "nothing unknown here".
    """
    if value is UNKNOWN:
        return None, True
    if isinstance(value, Mapping):
        known: dict[str, object] = {}
        marks: dict[str, object] = {}
        for name, item in value.items():
            part, mark = _split(item)
            if item is not UNKNOWN:
                known[name] = part
            if mark is not False and mark != {} and mark != []:
                marks[name] = mark
        return known, marks
    if isinstance(value, (list, tuple)):
        parts = [_split(item) for item in value]
        return [part for part, _ in parts], [
            mark if mark is not False else ({} if isinstance(part, dict) else False)
            for part, mark in parts
        ]
    return value, False


# -- What a container holds ------------------------------------------------------------------
#
# Every map and list the converter writes holds exactly what the collector read, and
# what it did not read is not collected (review V5a, F1; review V5b, 1). The snapshot
# parser reads that from the plan alone (``parsers.agentcore_snapshot.open_every_map``),
# by one rule that the converter keeps by construction:
#
# - every map, at any depth, is open: a key it does not hold was not collected, and a key
#   it holds as null is known not set, because AWS answered none. A block is written from
#   the members of an answer that the keep-list holds, and the provider's schema has more
#   (a JWT authorizer's private endpoint, the scopes of an OAuth provider, the network
#   mode configuration of a harness), so no block the converter writes is the whole of
#   one. The exception is a map whose keys are every key AWS answered (``Whole``, the
#   environment variables): there a key it does not hold is not set;
# - every list is closed: its length is what AWS answered (a list of the answer, a block
#   of one for a structure the answer holds, or none). The exception is a list of the
#   answer that the keep-list keeps only as "set" (``AtLeast``): of it the snapshot holds
#   that it has members and nothing of how many, so an index past those written is not
#   known.
#
# ``WHOLE_MAPS`` and ``AT_LEAST_LISTS`` say where the two exceptions stand, by type and
# path, ``*`` for an index; ``_Converter.plan`` refuses a plan in which a ``Whole`` or an
# ``AtLeast`` stands anywhere else, a plain map stands where a ``Whole`` belongs, or a
# list that holds members stands where an ``AtLeast`` belongs and is not one. So the rule
# the parser reads holds of every plan the converter writes, also of a block added later,
# which is open without a word of this section changed.


class Whole(dict[str, object]):
    """A map that holds every key AWS answered: a key it does not hold is not set."""


class AtLeast(list[object]):
    """A list of which the snapshot holds only that it has members: AWS's list was kept
    as whether it is set (``LeafKind.PRESENCE``), so its length is not known."""


_Pattern = tuple[str, ...]
_JWT: Final = ("authorizer_configuration", "*", "custom_jwt_authorizer", "*")
_ENTRIES_WITH_JWT: Final = (
    "aws_bedrockagentcore_agent_runtime",
    "aws_bedrockagentcore_harness",
    "aws_bedrockagentcore_gateway",
)

WHOLE_MAPS: Final[Mapping[str, frozenset[_Pattern]]] = MappingProxyType(
    {
        "aws_bedrockagentcore_agent_runtime": frozenset({("environment_variables",)}),
        "aws_bedrockagentcore_harness": frozenset({("environment_variables",)}),
        "aws_lambda_function": frozenset({("environment", "*", "variables")}),
    }
)
"""Where a map stands that holds every key AWS answered (``Whole``), by type: the maps of
environment variables (``environment_map``), of which the snapshot keeps every name."""

JWT_LISTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "allowedAudience": "allowed_audience",
        "allowedClients": "allowed_clients",
        "allowedScopes": "allowed_scopes",
        "customClaims": "custom_claim",
    }
)
"""The lists of a custom JWT authorizer, by member of the answer, that the keep-lists keep
only as "set", with the attribute each is written to (``AtLeast``). The tests hold that
these are the kept lists of botocore's model that are kept so (test_open_snapshot)."""

AT_LEAST_LISTS: Final[Mapping[str, frozenset[_Pattern]]] = MappingProxyType(
    {
        kind: frozenset((*_JWT, attribute) for attribute in JWT_LISTS.values())
        for kind in _ENTRIES_WITH_JWT
    }
)
"""Where a list stands of which the snapshot holds only that it has members (``AtLeast``),
by type."""


def extent_at(kind: str, path: Sequence[str | int]) -> str:
    """What the container the converter writes at ``path`` of a resource of ``kind``
    holds: ``"whole"`` for a map of every key AWS answered, ``"at_least"`` for a list of
    which only its having members was kept, else ``"read"`` (a map: what was read; a
    list: its members, as many as AWS answered)."""
    pattern = tuple("*" if isinstance(part, int) else part for part in path)
    if pattern in WHOLE_MAPS.get(kind, frozenset()):
        return "whole"
    if pattern in AT_LEAST_LISTS.get(kind, frozenset()):
        return "at_least"
    return "read"


def _check_extents(instance: _Instance) -> None:
    """Refuse a plan that the snapshot parser would read in another way than it holds
    (``WHOLE_MAPS``, ``AT_LEAST_LISTS``)."""
    stack: list[tuple[object, tuple[str | int, ...]]] = [
        (value, (name,)) for name, value in instance.values.items()
    ]
    while stack:
        value, path = stack.pop()
        if isinstance(value, Mapping):
            whole = extent_at(instance.type, path) == "whole"
            if whole != isinstance(value, Whole):
                raise AssertionError(f"{instance.type}: a map at {path} is written as it is not")
            stack.extend((item, (*path, key)) for key, item in value.items())
        elif isinstance(value, list):
            at_least = extent_at(instance.type, path) == "at_least"
            if isinstance(value, AtLeast) and (not at_least or not value):
                raise AssertionError(f"{instance.type}: a list at {path} is written as it is not")
            if at_least and value and not isinstance(value, AtLeast):
                raise AssertionError(f"{instance.type}: a list at {path} is written as it is not")
            stack.extend((item, (*path, index)) for index, item in enumerate(value))


def _present() -> AtLeast:
    """A list that holds at least one value, of which the snapshot holds none."""
    return AtLeast([UNKNOWN])


# The attributes of the nested blocks that the snapshot keeps only as "set", as the plans
# of tests/fixtures name them. A block that is set holds each of them as unknown. A block
# of a kind no fixture shows is written set with nothing in it: no analysis reads into it.
BLOCK_ATTRIBUTES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "mcp_server": ("endpoint", "listing_mode", "mcp_tool_schema", "resource_priority"),
        "open_api_schema": ("inline_payload", "s3"),
        "api_key": (
            "credential_location",
            "credential_parameter_name",
            "credential_prefix",
            "provider_arn",
        ),
    }
)


def _block(name: str) -> list[object]:
    """A nested block that is set, with every attribute of it unknown."""
    return [dict.fromkeys(BLOCK_ATTRIBUTES.get(name, ()), UNKNOWN)]


def _presence(view: _View, name: str, block: str) -> object:
    """The block ``block`` as a kept ``LeafKind.PRESENCE`` field ``name`` says it is."""
    present = view.present(name)
    if present is UNKNOWN:
        return UNKNOWN
    return _block(block) if present else []


# -- Reading a kept page ---------------------------------------------------------------------

_Item = TypeVar("_Item")


@dataclass(frozen=True)
class _View:
    """One structure of a kept answer, with the withheld paths of its page and the part
    of the keep-list that holds it.

    Every value is read through ``_read``, the one place that tells the three things a
    kept answer can say of a member apart: the value AWS answered; ``None``, when AWS
    answered none (the member is on the keep-list and the answer does not hold it); and
    ``UNKNOWN``, when redaction withheld it, or when the answer does not hold a member
    that botocore's model requires there (``required``, ``allowlist.READ_REQUIRED``): an
    answer the model does not allow says nothing of it, so it is not collected, never
    absent (review V5b, 4; the gap is ``_Converter.not_known``'s). A member the keep-list
    does not hold is never read: the answer holds no value of it either way, so reading
    it as "none" would be a stand-in for a value nobody read, and the read raises
    instead. The accessors return ``UNKNOWN`` for a withheld structure or list as for a
    withheld scalar, so that no caller can write a withheld block as an empty one.
    """

    data: Mapping[str, object]
    where: str
    withheld: frozenset[str]
    kept: Struct
    required: frozenset[str] = frozenset()
    """The members of the operation that its model requires and the converter reads, by
    keep path (indexes as ``[]``)."""

    @classmethod
    def of(
        cls, page: Page, kept: Struct, prefix: str = "", required: frozenset[str] = frozenset()
    ) -> _View | None:
        """The view of a kept page, or of the structure ``prefix`` of it; None when the
        page holds no such structure (absent or withheld: the instance is then unread)."""
        view = _View(page.data, "", frozenset(page.withheld), kept, required)
        if not prefix:
            return view
        found = view.child(prefix)
        return found if isinstance(found, _View) else None

    def _path(self, name: str) -> str:
        return f"{self.where}{name}"

    def is_withheld(self, name: str) -> bool:
        return self._path(name) in self.withheld

    def _read(self, name: str) -> object:
        """The kept value at ``name``: ``UNKNOWN`` when withheld, None when AWS answered
        none. Raises for a member the keep-list does not hold."""
        if name not in self.kept.members:
            raise AssertionError(f"{self._path(name)} is not on the keep-list: it is never read")
        if self.is_withheld(name):
            return UNKNOWN
        found = self.data.get(name)
        if found is None and _ITEM.sub("[]", self._path(name)) in self.required:
            return UNKNOWN
        return found

    def _member(self, name: str) -> Node:
        self._read(name)
        return self.kept.members[name]

    def value(self, name: str) -> object:
        """The kept value: ``UNKNOWN`` when withheld, None when the answer does not hold it."""
        return self._read(name)

    def text(self, name: str) -> str | Unknown | None:
        found = self._read(name)
        if found is None or found is UNKNOWN:
            return found
        if not isinstance(found, str):
            raise ConvertError(f"{self._path(name)} is not text")
        return found

    def present(self, name: str) -> bool | Unknown:
        found = self._read(name)
        if found is UNKNOWN:
            return UNKNOWN
        return found is not None

    def child(self, name: str) -> _View | Unknown | None:
        """The structure at ``name``; ``UNKNOWN`` when withheld, None when AWS answered
        none."""
        found = self._read(name)
        if found is None or found is UNKNOWN:
            return found
        node = self.kept.members[name]
        if not isinstance(found, Mapping) or not isinstance(node, Struct):
            raise ConvertError(f"{self._path(name)} is not a structure")
        return _View(found, f"{self._path(name)}.", self.withheld, node, self.required)

    def items(self, name: str) -> list[_View | None] | Unknown:
        """The structures of the list at ``name``, None for an item that was withheld;
        ``UNKNOWN`` when the list itself was withheld, empty when AWS answered none."""
        found = self._read(name)
        if found is UNKNOWN:
            return UNKNOWN
        if found is None:
            return []
        node = self.kept.members[name]
        if not isinstance(found, list) or not isinstance(node, ListOf):
            raise ConvertError(f"{self._path(name)} is not a list")
        item_node = node.item
        if not isinstance(item_node, Struct):
            raise ConvertError(f"{self._path(name)} is not a list of structures")
        views: list[_View | None] = []
        for index, item in enumerate(found):
            at = f"{self._path(name)}[{index}]"
            if item is None:
                views.append(None)
            elif isinstance(item, Mapping):
                views.append(_View(item, f"{at}.", self.withheld, item_node, self.required))
            else:
                raise ConvertError(f"{at} is not a structure")
        return views

    def texts(self, name: str) -> list[str | Unknown] | Unknown:
        """The text items of the list at ``name``, ``UNKNOWN`` for one that was withheld;
        ``UNKNOWN`` when the list itself was withheld, empty when AWS answered none."""
        found = self._read(name)
        if found is UNKNOWN:
            return UNKNOWN
        if found is None:
            return []
        if not isinstance(found, list):
            raise ConvertError(f"{self._path(name)} is not a list")
        texts: list[str | Unknown] = []
        for index, item in enumerate(found):
            if item is None:
                texts.append(UNKNOWN)
            elif isinstance(item, str):
                texts.append(item)
            else:
                raise ConvertError(f"{self._path(name)}[{index}] is not text")
        return texts


def _from(found: _View | Unknown | None, write: Callable[[_View], object], none: object) -> object:
    """What the plan holds for a structure of an answer, written as a block of one:
    ``[write(it)]`` when the answer holds it, ``UNKNOWN`` when redaction withheld it, and
    ``none`` when AWS answered none (the structure is on the keep-list and the answer of
    a read that returned does not hold it). ``none`` is the only literal a caller gives,
    and it stands for what AWS said."""
    if isinstance(found, Unknown):
        return UNKNOWN
    if found is None:
        return none
    return [write(found)]


def _harness_environment(environment: _View | Unknown | None) -> object:
    """The ``environment`` block of a harness: the network mode of its AgentCore runtime
    environment. An environment of another kind, or none, is no block."""
    if isinstance(environment, Unknown):
        return UNKNOWN
    if environment is None:
        return []
    return _from(
        environment.child("agentCoreRuntimeEnvironment"),
        lambda runtime: {
            "agentcore_runtime_environment": [
                {
                    "network_configuration": _from(
                        runtime.child("networkConfiguration"),
                        lambda network: {"network_mode": network.text("networkMode")},
                        [],
                    )
                }
            ]
        },
        [],
    )


def _stated(found: list[_Item] | Unknown) -> list[_Item]:
    """The items of a list of an answer, none when the list was withheld: only for a list
    whose withholding the caller states itself (``is_withheld``)."""
    return [] if isinstance(found, Unknown) else found


def _known(found: _View | Unknown | None) -> _View | None:
    """A structure the answer holds; None when it holds none. Only for a structure whose
    withholding the caller has stated already (``refused``) or that names no value."""
    return found if isinstance(found, _View) else None


def _document(value: object) -> str | Unknown | None:
    """A kept policy document as the text a plan holds."""
    if value is None or value is UNKNOWN:
        return value
    if not isinstance(value, Mapping):
        raise ConvertError("a policy document is not a structure")
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def environment_map(spec: OperationSpec, view: _View, name: str) -> Whole | Unknown | None:
    """The environment variables of an answer, as the plan states them.

    The collector keeps, of an environment map, the name of every variable and only
    the values that equal the name, the id or the ARN of a resource collected in the
    same run (amendment A4 of the plan). In the kept page a kept variable is its name
    with its text value, and one whose value was withheld is only the withheld path
    ``<map>.<NAME>``. The first is known text and the second is unknown at that key; no
    variable's name is dropped. An operation whose keep-list does not hold the map
    keeps none of it, so the map is unknown as a whole, never absent.
    """
    if name not in spec_member_names(spec, view.where):
        return UNKNOWN
    found = view.value(name)
    if found is UNKNOWN:
        return UNKNOWN
    if found is not None and not isinstance(found, Mapping):
        raise ConvertError(f"{view.where}{name} is not a map")
    prefix = f"{view.where}{name}."
    withheld = sorted(path[len(prefix) :] for path in view.withheld if path.startswith(prefix))
    if found is None and not withheld:
        return None
    # Every name AWS answered is kept, so a name the map does not hold is not set
    variables = Whole()
    for key, value in (found or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ConvertError(f"{view.where}{name} holds a value that is not text")
        variables[key] = value
    for key in withheld:
        if not key or key in variables:
            raise ConvertError(f"{view.where}{name}: a withheld variable also holds a value")
        variables[key] = UNKNOWN
    return variables


def _function_environment(spec: OperationSpec, view: _View) -> list[object] | Unknown:
    """The ``environment`` block of a Lambda function: its variables as the collector
    keeps them (``environment_map``), an empty list when the function has none."""
    block = view.child("Environment")
    if isinstance(block, Unknown):
        return UNKNOWN
    if block is None:
        return []
    variables = environment_map(spec, block, "Variables")
    if variables is None:
        return []
    return [{"variables": variables}]


def spec_member_names(spec: OperationSpec, where: str) -> frozenset[str]:
    """The members the keep-list of ``spec`` holds at the structure ``where``."""
    node: Node = spec.tree
    for segment in [part for part in where.split(".") if part]:
        name = segment.split("[", 1)[0]
        if not isinstance(node, Struct) or name not in node.members:
            return frozenset()
        node = node.members[name]
        if "[" in segment and isinstance(node, ListOf):
            node = node.item
    return frozenset(node.members) if isinstance(node, Struct) else frozenset()


# -- The plan being written ------------------------------------------------------------------


@dataclass
class _Instance:
    type: str
    key: str
    values: dict[str, object]
    address: str = ""
    reads: dict[str, object] = field(default_factory=dict)
    """The references of ``configuration``, by attribute, as the plan writes them."""
    owner: _Instance | None = None
    """For the policy of a repository or a table: the resource it belongs to, with which
    it is kept or left out (``_Converter.within_budget``)."""


@dataclass(frozen=True)
class _Link:
    """A reference to write: an attribute of one instance reads one of another."""

    source: _Instance
    path: tuple[str | int, ...]
    target_type: str
    target_attribute: str
    text: str
    target: _Instance | None = None
    """The node read, when it is known; else the one node of the type that holds the text."""


WITHHELD: Final = (
    "AWS answered a value that did not fit the form the collector keeps, so it was withheld"
)
"""Why a value the analysis needs is not in the snapshot when redaction withheld it."""
LEFT_OUT: Final = "AWS answered without it, though the service's model requires it"
"""Why a value the analysis needs is not in the snapshot when an answer leaves out a member
that botocore's model requires (``allowlist.READ_REQUIRED``)."""
NOT_ANSWERED: Final = "AWS answered the item without it"
"""Why an item of a listing names nothing when it holds no identifier at all."""


@dataclass(frozen=True)
class NotCollectedValue:
    """A value the converter writes as unknown because it was not collected: a read that
    was denied, throttled, failed, cut short or not made, or a value redaction withheld
    (``because`` is then ``WITHHELD``). It is unknown at ``path`` of the instance at
    ``address``, every unknown part of the instance for an empty ``path``, and it goes
    with a not-collected gap that says ``what`` it is (``_Converter.unread``,
    ``_Converter.refused``).

    ``threatcode.parsers.agentcore_snapshot`` gives each unknown part there the reason
    ``UnknownReason.NOT_COLLECTED`` with what and why, so that no report explains it
    with the wording of a plan ("known only after apply") and no analysis reads it as a
    value a plan leaves to the provider."""

    address: str
    path: tuple[str | int, ...]
    what: str
    because: str


@dataclass(frozen=True)
class Converted:
    """The plan of a snapshot, what it could not show, and the values not collected."""

    plan: dict[str, object]
    gaps: tuple[Gap, ...]
    not_collected: tuple[NotCollectedValue, ...] = ()


_NAME = re.compile(r"[^A-Za-z0-9_]")


def _local_name(text: str) -> str:
    name = _NAME.sub("_", text) or "_"
    return name if name[0].isalpha() or name[0] == "_" else f"_{name}"


def _numbered(base: str, number: int) -> str:
    """The ``number``-th name of an instance whose key gives ``base``: ``withheld-<n>`` for
    a key not known, else the base itself first and then ``<base>__<n>``."""
    if base == "withheld-":
        return f"withheld-{number}"
    return base if number == 1 else f"{base}__{number}"


_AC: Final = "bedrock-agentcore-control"
_ROOT_LISTS: Final[tuple[tuple[str, str, str], ...]] = (
    ("iam", "GetAccountAuthorizationDetails", "the roles and policies of the account"),
    (_AC, "ListAgentRuntimes", "the runtimes of the Region"),
    (_AC, "ListHarnesses", "the harnesses of the Region"),
    (_AC, "ListGateways", "the gateways of the Region"),
    (_AC, "ListCodeInterpreters", "the code interpreters of the Region"),
    (_AC, "ListBrowsers", "the browsers of the Region"),
    (_AC, "ListMemories", "the memories of the Region"),
    (_AC, "ListPolicyEngines", "the policy engines of the Region"),
    (_AC, "ListWorkloadIdentities", "the workload identities of the Region"),
    (_AC, "ListOauth2CredentialProviders", "the OAuth2 credential providers of the Region"),
    (_AC, "ListApiKeyCredentialProviders", "the API key credential providers of the Region"),
    ("secretsmanager", "ListSecrets", "the secrets of the Region"),
    ("ecr", "DescribeRepositories", "the repositories of the Region"),
    ("s3", "ListBuckets", "the buckets of the account"),
    ("dynamodb", "ListTables", "the tables of the Region"),
)
"""The calls without a subject that every snapshot must hold, with what each lists."""

ROOT_CALLS: Final = tuple((service, operation) for service, operation, _ in _ROOT_LISTS)


@dataclass(frozen=True)
class _Answer:
    """What the snapshot holds for one call: its pages, or why it holds none."""

    pages: tuple[Page, ...]
    complete: bool
    because: str
    """Empty when the call is ``ok``; else which read did not return its answer and how."""
    kept: Struct
    """The keep-list of the operation, which every read of its pages goes through."""
    absent: bool = False
    required: frozenset[str] = frozenset()
    """The members its model requires that the converter reads (``_View.required``)."""

    @property
    def ok(self) -> bool:
        return self.complete and not self.absent


def _because(call: Call | None, spec: OperationSpec) -> str:
    action = spec.iam_actions[0]
    if call is None:
        return f"the snapshot holds no answer of {action}"
    result = call.result
    if isinstance(result, Denied):
        return f"{action} was denied ({result.code})"
    if isinstance(result, Throttled):
        return f"{action} was throttled ({result.code})"
    if isinstance(result, Failed):
        return f"{action} failed ({result.code})"
    if isinstance(result, Truncated):
        return f"{action} was cut short at its cap on the {result.cap} read"
    if isinstance(result, NotMade):
        return f"{action} was not called: {_NOT_MADE[result.reason]}"
    return ""


_MOST_NAMED: Final = 3
"""How many places a gap for a read not made names before it says how many more."""
_IDENTIFIERS: Final = ("name", "Name", "id", "Id", "arn", "Arn")
"""The members that name an item, in order of preference, matched by the end of the key."""
_MOST_TEXT: Final = 200
"""How many characters of an identifier a gap names."""
_REFUSED: Final = "parameter_refused"
_NO_VERSION_NAMED: Final = "no endpoint of the runtime names a version"
"""Why the configuration of a runtime was not collected when no endpoint names a version
of it: the collector records the read as not made (``version_unknown``), and the scan
says it in these words."""
_VERSION_WITHHELD: Final = "the version an endpoint of the runtime serves was withheld"
_OUTSIDE: Final = (
    "an ARN it would carry names another {what} than the run's, and the collector reads "
    "one account and one Region per run"
)
_NOT_MADE: Final[Mapping[str, str]] = MappingProxyType(
    {
        "region_unknown": "the Region it must be sent to is not one botocore knows",
        "region_of_another_partition": "the Region it must be sent to is of another partition",
        "parameter_refused": "a value it would carry is not one the allowlist lets it send",
        "another_partition": _OUTSIDE.format(what="partition"),
        "another_account": _OUTSIDE.format(what="account"),
        "another_region": _OUTSIDE.format(what="Region"),
        "follow_up_refused": (
            "AWS answered with a redirect, or botocore would have followed the answer "
            "with a request, that the collector's guard does not send"
        ),
        VERSION_UNKNOWN: _NO_VERSION_NAMED,
        "value_withheld": (
            "the value of an earlier answer it would carry was withheld, as AWS answered a "
            "value that did not fit the form the collector keeps"
        ),
        "value_missing": "an earlier answer does not hold the value it would carry",
    }
)


_Read = tuple[str, str, str]
"""A read not made for a value not known: its service, its operation and the reason."""


class _PlacesNotKnown:
    """For each read not made because a value is not known: the places of the answers it
    was to be derived from at which the value is not known, so that the gap says which
    endpoint, gateway or other resource it is about (review V3, C-2).

    The read carries the parameters that were known; the collector derived it from the
    answers of ``allowlist.FOLLOW_UPS`` whose parameters agree with them. Each such
    answer holds the values not known with the read's reason, each named by the best
    identifier its item holds (``_identify``). The answers are walked once, and their
    places indexed by the read they lead to and by the values of the parameters a read
    not made holds, so that each read is one lookup: the time grows with the snapshot,
    not with the snapshot times the reads not made (review V4b, J-1). Empty for a read
    the snapshot holds no such answer of (a hand-written file).
    """

    def __init__(self, calls: Sequence[Call]) -> None:
        self._calls = calls
        self._found: dict[_Read, list[tuple[Call, str]]] | None = None
        self._by_values: dict[
            tuple[_Read, tuple[str, ...]], dict[tuple[object, ...], list[str]]
        ] = {}

    def _walk(self) -> dict[_Read, list[tuple[Call, str]]]:
        """Each place not known of every answer a read not made of the snapshot is
        derived from, by that read, in the order of the answers, paths, pages and items."""
        wanted = {
            (call.service, call.operation, call.result.reason)
            for call in self._calls
            if isinstance(call.result, NotMade) and call.result.reason in VALUE_NOT_KNOWN
        }
        found: dict[_Read, list[tuple[Call, str]]] = {}
        for source in self._calls:
            result = source.result
            if not isinstance(result, (Ok, Truncated)):
                continue
            key = source.spec.key
            pages = [(page.data, frozenset(page.withheld)) for page in result.pages]
            for path, reads in FOLLOW_UPS.get(key, {}).items():
                targets = list(dict.fromkeys((read.service, read.operation) for read in reads))
                optional = path in OPTIONAL_SOURCES.get(key, frozenset())
                for data, withheld in pages:
                    for value in values_at(data, withheld, path, optional):
                        if isinstance(value, str):
                            continue
                        led = [(*target, value.reason) for target in targets]
                        if not any(read in wanted for read in led):
                            continue
                        place = _identify(source, data, value.where)
                        for read in led:
                            if read in wanted:
                                found.setdefault(read, []).append((source, place))
        return found

    def of(self, call: Call, reason: str) -> str:
        """`` for <the places>`` of a read not made, or empty when none is known."""
        if self._found is None:
            self._found = self._walk()
        read = (call.service, call.operation, reason)
        names = tuple(sorted(call.parameters))
        by_values = self._by_values.get((read, names))
        if by_values is None:
            # The answers whose parameters hold each name the read holds, by their values
            by_values = {}
            for source, place in self._found.get(read, []):
                if all(name in source.parameters for name in names):
                    values = tuple(source.parameters[name] for name in names)
                    by_values.setdefault(values, []).append(place)
            self._by_values[(read, names)] = by_values
        found = by_values.get(tuple(call.parameters[name] for name in names), [])
        shown_here = list(dict.fromkeys(found))
        if not shown_here:
            return ""
        more = len(shown_here) - _MOST_NAMED
        text = "; ".join(shown_here[:_MOST_NAMED]) + (f"; and {more} more" if more > 0 else "")
        return f" for {text}"


class _Converter:
    def __init__(self, snapshot: Snapshot) -> None:
        self.source = snapshot.source
        self.snapshot = snapshot
        self.calls: dict[tuple[str, str, tuple[tuple[str, str], ...]], Call] = {}
        for call in snapshot.calls:
            result = call.result
            if isinstance(result, NotMade) and (
                not call.parameters or result.reason in VALUE_NOT_KNOWN
            ):
                # Not made for a value it could not carry, or did not know: no answer is
                # looked up by it, and the read that named the value finds none either.
                # The gap of one not known is stated by ``not_known``
                continue
            # One record per call: ``Snapshot`` refuses two (``snapshot.record_key``)
            self.calls[(call.service, call.operation, parameter_key(call.parameters))] = call
        self.instances: list[_Instance] = []
        self.names: dict[str, set[str]] = {}
        self.numbers: dict[tuple[str, str], int] = {}
        """Per kind and base of a name, the number the last search for a free one ended at."""
        self.links: list[_Link] = []
        self.gaps: list[Gap] = []
        self.role_arns: dict[str, None] = {}
        """Every role ARN a collected resource names, in the order first named."""
        self.unknown: list[NotCollectedValue] = []
        """Every value written as unknown because it was not collected."""

    # -- calls --------------------------------------------------------------------------

    def answer(self, service: str, operation: str, **parameters: object) -> _Answer:
        spec = ALLOWLIST[(service, operation)]
        # A parameter the spec fixes is always sent with that value
        fixed = {
            name: rule.value for name, rule in spec.parameters.items() if isinstance(rule, Fixed)
        }
        try:
            spec.check_parameters({**fixed, **parameters})
        except AllowlistError:
            return _Answer(
                (),
                False,
                f"{spec.iam_actions[0]} was not called: {_NOT_MADE[_REFUSED]}",
                spec.tree,
            )
        call = self.calls.get((service, operation, parameter_key({**fixed, **parameters})))
        result = call.result if call is not None else None
        required = READ_REQUIRED.get(spec.key, frozenset())
        if isinstance(result, Ok):
            return _Answer(result.pages, True, "", spec.tree, required=required)
        if isinstance(result, Absent):
            return _Answer((), True, "", spec.tree, absent=True)
        pages = result.pages if isinstance(result, Truncated) else ()
        return _Answer(pages, False, _because(call, spec), spec.tree, required=required)

    def views(self, answer: _Answer, prefix: str = "") -> Iterator[_View]:
        for page in answer.pages:
            view = _View.of(page, answer.kept, prefix, answer.required)
            if view is not None:
                yield view

    def listed(self, answer: _Answer, name: str) -> Iterator[_View | None]:
        """The items of the list ``name`` of every page; a page that withheld the list
        gives none, and its caller states the gap (``is_withheld``)."""
        for view in self.views(answer):
            found = view.items(name)
            if not isinstance(found, Unknown):
                yield from found

    # -- instances ----------------------------------------------------------------------

    def add(self, kind: str, key: str | Unknown, values: dict[str, object]) -> _Instance:
        """An instance of ``kind`` named after ``key``.

        A key that is known text becomes a name of letters, digits and ``_`` only
        (``_local_name``). A key that is not known (its name was withheld) becomes
        ``withheld-<n>``, numbered per kind: the ``-`` keeps it apart from every name of
        a known key, and the number from every other one not known (review V1, W-6).
        """
        if kind not in ATTRIBUTES:
            raise AssertionError(f"no attribute list for {kind}")
        unexpected = set(values) - ATTRIBUTES[kind]
        if unexpected:
            raise AssertionError(f"{kind} written with attributes it does not have")
        completed: dict[str, object] = dict.fromkeys(sorted(ATTRIBUTES[kind]), UNKNOWN)
        completed.update(values)
        if "region" in ATTRIBUTES[kind] and "region" not in values:
            completed["region"] = self.source.region
        used = self.names.setdefault(kind, set())
        # Each search for a free name starts at the number the last one of its kind and
        # base ended at: every name below it is taken already, and a name once taken stays
        # taken, so the name is the same and the search is not repeated for each instance
        # of a crowded base (review V4b, J-1)
        base = "withheld-" if isinstance(key, Unknown) else _local_name(key)
        number = self.numbers.get((kind, base), 1)
        name = _numbered(base, number)
        while name in used:
            number += 1
            name = _numbered(base, number)
        self.numbers[(kind, base)] = number
        used.add(name)
        instance = _Instance(
            kind, name if isinstance(key, Unknown) else key, completed, f"{kind}.{name}"
        )
        self.instances.append(instance)
        return instance

    def link(
        self,
        source: _Instance,
        path: Sequence[str | int],
        target_type: str,
        target_attribute: str,
        target: _Instance | None = None,
    ) -> None:
        """Write a reference at ``path`` when the value there is text a node holds."""
        value = _at(source.values, path)
        if isinstance(value, str):
            self.links.append(
                _Link(source, tuple(path), target_type, target_attribute, value, target)
            )

    def not_collected(self, subject: str, what: str, because: str) -> None:
        """A gap about something no value of an instance stands for (a list, a kind)."""
        self.gaps.append(Gap.resource_not_collected(subject, what, because))

    def unread(
        self,
        instance: _Instance,
        what: str,
        because: str,
        path: Sequence[str | int] = (),
        *,
        subject: _Instance | None = None,
    ) -> None:
        """A read the instance's values come from did not return its answer: a
        not-collected gap about ``subject`` (the instance itself by default), and the
        values the instance holds as unknown at ``path`` (all of them for an empty
        path) marked as not collected."""
        self.not_collected((subject or instance).address, what, because)
        self.unknown.append(NotCollectedValue(instance.address, tuple(path), what, because))

    def refused(
        self, instance: _Instance, path: Sequence[str | int], what: str, *, role: bool = False
    ) -> None:
        """A value the analysis needs was withheld: a not-collected gap of the first class
        (of the role's policies for an IAM role), and the value marked as not collected."""
        if role:
            self.gaps.append(Gap.role_policies_not_collected(instance.address, what, WITHHELD))
        else:
            self.not_collected(instance.address, what, WITHHELD)
        self.unknown.append(NotCollectedValue(instance.address, tuple(path), what, WITHHELD))

    def role_named(
        self, instance: _Instance, got: _View, name: str, attribute: str, what: str
    ) -> None:
        """The execution role an entry or a target names, by its ARN."""
        instance.values[attribute] = got.text(name)
        self.name_role(instance.values[attribute])
        if got.is_withheld(name):
            self.refused(instance, (attribute,), what)

    def name_role(self, arn: object) -> None:
        if isinstance(arn, str):
            self.role_arns.setdefault(arn, None)

    @property
    def partition(self) -> str:
        return self.source.partition

    @property
    def scope(self) -> Scope:
        return Scope(self.source.partition, self.source.region, self.source.account)

    @property
    def account(self) -> str:
        return self.source.account

    @property
    def region(self) -> str:
        return self.source.region

    # -- the plan -----------------------------------------------------------------------

    def run(self) -> Converted:
        roots = {key: self.answer(*key) for key in ROOT_CALLS}
        for (service, operation), label in zip(
            ROOT_CALLS, (row[2] for row in _ROOT_LISTS), strict=True
        ):
            answer = roots[(service, operation)]
            if not answer.complete and operation != "GetAccountAuthorizationDetails":
                self.not_collected(
                    f"{label} ({self.region})", f"the list of {label}", answer.because
                )
        self.memories(roots[(_AC, "ListMemories")])
        self.code_interpreters(roots[(_AC, "ListCodeInterpreters")])
        self.browsers(roots[(_AC, "ListBrowsers")])
        self.policy_engines(roots[(_AC, "ListPolicyEngines")])
        self.runtimes(roots[(_AC, "ListAgentRuntimes")])
        self.harnesses(roots[(_AC, "ListHarnesses")])
        self.gateways(roots[(_AC, "ListGateways")])
        self.identities(roots)
        self.secrets(roots[("secretsmanager", "ListSecrets")])
        self.repositories(roots[("ecr", "DescribeRepositories")])
        self.buckets(roots[("s3", "ListBuckets")])
        self.tables(roots[("dynamodb", "ListTables")])
        self.lambda_functions()
        self.iam(roots[("iam", "GetAccountAuthorizationDetails")])
        self.not_known()
        self.within_budget(NODE_BUDGET)
        return Converted(self.plan(), tuple(self.gaps), tuple(self.unknown))

    def not_known(self) -> None:
        """A gap for every value the collection did not get that no part above states.

        Two kinds, each total over the snapshot, so that the scan is incomplete whenever
        the collection is (review V1, W-2):

        - every needed value an answer withholds (``Call.needed_withheld``) that neither is
          nor holds one of ``allowlist.NAMING``, whose gaps the parts above state where
          they write the value: one gap per call and path, about the answer;
        - every read not made because a value it would carry is not known
          (``value_withheld``, ``value_missing``), which the collector derived from an
          earlier answer (``allowlist.FOLLOW_UPS``): one gap per read;
        - every member an answer leaves out that botocore's model requires and the
          converter reads (``Call.missing_required``): one gap per call and path, about
          the answer (review V5b, 4).

        The value itself is unknown at its place in the plan already: a withheld value
        and a required one left out are written as unknown (``_View``), and a read not
        made is one whose answer is not there.
        """
        places = _PlacesNotKnown(self.snapshot.calls)
        for call in self.snapshot.calls:
            action = call.spec.iam_actions[0]
            label = _call_label(call)
            naming = NAMING.get(call.spec.key, frozenset())
            for path in call.needed_withheld:
                if any(
                    named == path or named.startswith((f"{path}.", f"{path}[")) for named in naming
                ):
                    # The value is, or holds, one whose gap the part that writes it states
                    continue
                self.not_collected(label, f"its value at {path}", WITHHELD)
            for path in call.missing_required:
                self.not_collected(label, f"its value at {path}", LEFT_OUT)
            result = call.result
            if isinstance(result, NotMade) and result.reason in VALUE_NOT_KNOWN:
                self.not_collected(
                    label,
                    f"what the read would have returned{places.of(call, result.reason)}",
                    f"{action} was not called: {_NOT_MADE[result.reason]}",
                )

    def within_budget(self, budget: int) -> None:
        """Leave out what one scan cannot take, with one gap per kind for it (review U-6).

        The graph of a scan holds at most ``ir.graph.MAX_NODES`` nodes, and each instance
        is one. When the snapshot holds more than ``budget`` instances, the converter keeps
        first what an agent's configuration leads to (review V1, W-4; review V3, C-1): the
        agents (the kinds the analysis takes as entry points: runtimes, harnesses and
        gateways), the Lambda functions their gateway targets name, every role of these
        with the policies the roles attach, and the gateway targets, endpoints, policy
        engines and policies that belong to an agent. Then the second tier
        (``_second_tier``): every resource a policy document of those names by one of the
        identifiers the analysis compares it by, its ARN, id or name, with the role of each
        and the policies the role attaches, and so on from what the documents of these
        name, as far as the analysis gains roles along a path (review V4b, J-3). Then the
        rest, AgentCore or not, in a stable order (type, then address), each resource with
        its policy. Resources are kept in that order until one does not fit, and that one
        and every one after it are left out, so that what is kept is the head of the
        order. Each kind it leaves out is a not-collected gap with the counts, whose
        sentence says which tiers were kept whole, so the scan ends as incomplete.
        """
        units: list[list[_Instance]] = []
        by_owner: dict[int, list[_Instance]] = {}
        for instance in self.instances:
            if instance.owner is not None:
                by_owner.setdefault(id(instance.owner), []).append(instance)
        for instance in self.instances:
            if instance.owner is None:
                units.append([instance, *by_owner.get(id(instance), [])])
        if sum(len(unit) for unit in units) <= budget:
            return
        agents = [i for i in self.instances if i.type in _AGENT_TYPES]
        belonging = self._belonging(agents)
        functions = {
            arn
            for instance in belonging
            if instance.type == "aws_bedrockagentcore_gateway_target"
            and isinstance(arn := _at(instance.values, _TARGET_FUNCTION), str)
        }

        def configures(instance: _Instance) -> bool:
            """An agent, what belongs to one, or a function a gateway target of an agent names."""
            return id(instance) in belonging_ids or (
                instance.type == "aws_lambda_function" and instance.values.get("arn") in functions
            )

        belonging_ids = {id(instance) for instance in belonging}
        roles = {arn for i in self.instances if configures(i) for arn in _named_roles(i)}
        attached = {
            arn
            for i in self.instances
            if i.type == "aws_iam_role" and i.values.get("arn") in roles
            for arn in _texts(i.values.get("managed_policy_arns"))
        }

        def first(unit: list[_Instance]) -> bool:
            head = unit[0]
            arn = head.values.get("arn")
            return (
                configures(head)
                or (head.type == "aws_iam_role" and arn in roles)
                or (head.type == "aws_iam_policy" and arn in attached)
            )

        steps = _second_tier(units, [unit for unit in units if first(unit)])

        def rank(unit: list[_Instance]) -> tuple[int, int, str, str]:
            head = unit[0]
            step = steps.get(id(head))
            tier = 0 if first(unit) else 2 if step is None else 1
            return (tier, step or 0, head.type, head.address)

        kept: list[_Instance] = []
        left: dict[str, int] = {}
        stopped: int | None = None
        """The tier of the first unit that did not fit: it and every unit after it are out."""
        for unit in sorted(units, key=rank):
            if stopped is None and len(kept) + len(unit) <= budget:
                kept.extend(unit)
                continue
            if stopped is None:
                stopped = rank(unit)[0]
            for instance in unit:
                left[instance.type] = left.get(instance.type, 0) + 1
        totals: dict[str, int] = {}
        for instance in self.instances:
            totals[instance.type] = totals.get(instance.type, 0) + 1
        addresses = {instance.address for instance in kept}
        order = {id(instance): index for index, instance in enumerate(self.instances)}
        self.instances = sorted(kept, key=lambda instance: order[id(instance)])
        self.links = [link for link in self.links if link.source.address in addresses]
        # A gap about an instance left out goes with it: the gap of its kind says more
        self.gaps = [
            gap for gap in self.gaps if _about(gap) in addresses or not _is_address(_about(gap))
        ]
        self.unknown = [value for value in self.unknown if value.address in addresses]
        because = (
            f"the snapshot holds more resources than one scan takes ({budget}){_KEPT[stopped or 0]}"
        )
        for kind, count in sorted(left.items()):
            self.not_collected(
                f"the {kind} resources of the snapshot ({self.region})",
                f"a part of its {totals[kind]} {kind} resources ({count} left out)",
                because,
            )

    def _belonging(self, agents: Sequence[_Instance]) -> list[_Instance]:
        """The agents, and what belongs to them: the gateway targets, endpoints, policy
        engines, policies and resource policies reached from an agent along the references
        the converter wrote (``self.links``), through no other kind of resource."""
        by_text: dict[tuple[str, str, str], list[_Instance]] = {}
        for instance in self.instances:
            for attribute, value in instance.values.items():
                if isinstance(value, str):
                    by_text.setdefault((instance.type, attribute, value), []).append(instance)
        neighbours: dict[int, list[_Instance]] = {}
        for link in self.links:
            targets = by_text.get((link.target_type, link.target_attribute, link.text), [])
            if link.target is not None:
                targets = [link.target]
            for target in targets:
                neighbours.setdefault(id(link.source), []).append(target)
                neighbours.setdefault(id(target), []).append(link.source)
        found = {id(agent): agent for agent in agents}
        queue = list(agents)
        while queue:
            for other in neighbours.get(id(queue.pop()), []):
                if other.type in _DEPENDENTS and id(other) not in found:
                    found[id(other)] = other
                    queue.append(other)
        return list(found.values())

    def plan(self) -> dict[str, object]:
        by_text: dict[tuple[str, str, str], list[_Instance]] = {}
        for instance in self.instances:
            for attribute, value in instance.values.items():
                if isinstance(value, str):
                    by_text.setdefault((instance.type, attribute, value), []).append(instance)
        written = {id(instance) for instance in self.instances}
        for link in self.links:
            targets = by_text.get((link.target_type, link.target_attribute, link.text), [])
            if link.target is not None:
                # The node read, when the plan holds it with the text: a lookup, not a
                # search through every node that holds the text (review V4b, J-1)
                held = (
                    id(link.target) in written
                    and link.target.type == link.target_type
                    and link.target.values.get(link.target_attribute) == link.text
                )
                targets = [link.target] if held else []
            if len(targets) != 1:
                continue
            target = targets[0]
            expression = {
                "references": [f"{target.address}.{link.target_attribute}", target.address]
            }
            _set_read(link.source.reads, link.path, expression)
        resources: list[dict[str, object]] = []
        changes: list[dict[str, object]] = []
        configured: list[dict[str, object]] = []
        for instance in self.instances:
            kind, name = instance.address.split(".", 1)
            if any(instance.values[attribute] is not UNKNOWN for attribute in NOT_READ[kind]):
                raise AssertionError(f"{kind} written with an attribute the collector never reads")
            _check_extents(instance)
            head = {
                "address": instance.address,
                "mode": "managed",
                "type": kind,
                "name": name,
                "provider_name": PROVIDER,
            }
            known, marks = _split(instance.values)
            resources.append({**head, "schema_version": 0, "values": known, "sensitive_values": {}})
            changes.append(
                {
                    **head,
                    "change": {
                        "actions": ["no-op"],
                        "before": known,
                        "after": known,
                        "after_unknown": marks,
                        "before_sensitive": {},
                        "after_sensitive": {},
                    },
                }
            )
            if instance.reads:
                configured.append(
                    {
                        "address": instance.address,
                        "mode": "managed",
                        "type": kind,
                        "name": name,
                        "provider_config_key": "aws",
                        "expressions": instance.reads,
                        "schema_version": 0,
                    }
                )
        state = [dict(resource) for resource in resources]
        plan: dict[str, object] = {
            "format_version": "1.2",
            "terraform_version": TERRAFORM_VERSION,
            "planned_values": {"root_module": {"resources": resources}},
            "resource_changes": changes,
            "prior_state": {
                "format_version": "1.0",
                "terraform_version": TERRAFORM_VERSION,
                "values": {"root_module": {"resources": state}},
            },
            "applyable": False,
            "complete": True,
            "errored": False,
        }
        if configured:
            plan["configuration"] = {"root_module": {"resources": configured}}
        return plan

    # -- AgentCore ----------------------------------------------------------------------

    def _arn(self, service: str, resource: str) -> str:
        return f"arn:{self.partition}:{service}:{self.region}:{self.account}:{resource}"

    def _identity(
        self,
        listed: _Answer,
        name: str,
        label: str,
        *identifiers: str,
    ) -> list[_View]:
        """The listed items of a list answer, sorted by the first of ``identifiers``.

        An item that was withheld, or whose identifiers are not all kept as text, names
        nothing that can be written: it is a gap about the list, never left out quietly.
        The last of ``identifiers`` is the one the reads of an item are keyed by, as the
        collector reads each value once (``aws._Run.follow``): an item that repeats it is
        the same resource listed again, and only the first is written. Each is read once,
        so that a listing that names one runtime, gateway or engine many times does not
        write what belongs to it as many times (review V4b, J-1).
        """
        items: list[tuple[str, str, _View]] = []
        if any(view.is_withheld(name) for view in self.views(listed)):
            self.not_collected(f"{label} ({self.region})", f"the list of {label}", WITHHELD)
        unnamed: dict[str, int] = {}
        for item in self.listed(listed, name):
            found = [item.text(part) for part in identifiers] if item is not None else []
            if item is None or not all(isinstance(text, str) for text in found):
                withheld = item is None or any(item.is_withheld(part) for part in identifiers)
                because = WITHHELD if withheld else NOT_ANSWERED
                unnamed[because] = unnamed.get(because, 0) + 1
                continue
            items.append((str(found[0]), str(found[-1]), item))
        for because, count in unnamed.items():
            self.not_collected(
                f"{label} ({self.region})",
                f"the identifiers of {count} of {label}",
                because,
            )
        first: dict[str, _View] = {}
        for _, key, view in sorted(items, key=lambda entry: entry[0]):
            first.setdefault(key, view)
        return list(first.values())

    def memories(self, listed: _Answer) -> None:
        for item in self._identity(listed, "memories", "the memories of the Region", "id"):
            memory_id = str(item.text("id"))
            answer = self.answer(_AC, "GetMemory", memoryId=memory_id)
            if answer.absent:
                continue
            got = next(self.views(answer, "memory"), None)
            values: dict[str, object] = {
                "id": memory_id,
                "arn": item.text("arn") or self._arn("bedrock-agentcore", f"memory/{memory_id}"),
            }
            instance = self.add("aws_bedrockagentcore_memory", memory_id, values)
            if got is None or not answer.ok:
                self.unread(instance, "the configuration of the memory", _reason(answer))
                continue
            values = instance.values
            values["name"] = got.text("name")
            values["encryption_key_arn"] = got.text("encryptionKeyArn")
            self.role_named(
                instance,
                got,
                "memoryExecutionRoleArn",
                "memory_execution_role_arn",
                "the role the memory runs as",
            )

    def _sandbox(
        self,
        listed: _Answer,
        list_name: str,
        operation: str,
        parameter: str,
        kind: str,
        prefix: str,
        label: str,
        what: str,
    ) -> None:
        """Code interpreters and browsers: the same shape under other names."""
        id_name, arn_name = f"{prefix}Id", f"{prefix}Arn"
        tf_id, tf_arn = f"{_snake(prefix)}_id", f"{_snake(prefix)}_arn"
        for item in self._identity(listed, list_name, label, "name", id_name):
            identifier = str(item.text(id_name))
            answer = self.answer(_AC, operation, **{parameter: identifier})
            if answer.absent:
                continue
            instance = self.add(
                kind,
                str(item.text("name")),
                {"name": item.text("name"), tf_id: identifier, tf_arn: item.text(arn_name)},
            )
            got = next(self.views(answer), None)
            if got is None or not answer.ok:
                self.unread(instance, f"the configuration of the {what}", _reason(answer))
                continue
            self.role_named(
                instance,
                got,
                "executionRoleArn",
                "execution_role_arn",
                f"the role the {what} runs as",
            )
            instance.values["network_configuration"] = _from(
                got.child("networkConfiguration"),
                lambda network: {
                    "network_mode": network.text("networkMode"),
                    "vpc_config": UNKNOWN,
                },
                UNKNOWN,
            )

    def code_interpreters(self, listed: _Answer) -> None:
        self._sandbox(
            listed,
            "codeInterpreterSummaries",
            "GetCodeInterpreter",
            "codeInterpreterId",
            "aws_bedrockagentcore_code_interpreter",
            "codeInterpreter",
            "the code interpreters of the Region",
            "code interpreter",
        )

    def browsers(self, listed: _Answer) -> None:
        self._sandbox(
            listed,
            "browserSummaries",
            "GetBrowser",
            "browserId",
            "aws_bedrockagentcore_browser",
            "browser",
            "the browsers of the Region",
            "browser",
        )

    def policy_engines(self, listed: _Answer) -> None:
        for item in self._identity(
            listed, "policyEngines", "the policy engines of the Region", "policyEngineId"
        ):
            engine_id = str(item.text("policyEngineId"))
            answer = self.answer(_AC, "GetPolicyEngine", policyEngineId=engine_id)
            if answer.absent:
                continue
            engine = self.add(
                "aws_bedrockagentcore_policy_engine",
                engine_id,
                {
                    "policy_engine_id": engine_id,
                    "policy_engine_arn": item.text("policyEngineArn"),
                    "encryption_key_arn": item.text("encryptionKeyArn"),
                },
            )
            got = next(self.views(answer), None)
            if got is not None and answer.ok:
                engine.values["encryption_key_arn"] = got.text("encryptionKeyArn")
            else:
                self.unread(engine, "the configuration of the policy engine", _reason(answer))
            policies = self.answer(_AC, "ListPolicies", policyEngineId=engine_id)
            if not policies.complete:
                self.not_collected(
                    engine.address, "the list of the policies of the engine", policies.because
                )
            if any(view.is_withheld("policies") for view in self.views(policies)):
                self.not_collected(
                    engine.address, "the list of the policies of the engine", WITHHELD
                )
            for policy in self.listed(policies, "policies"):
                if policy is None or not isinstance(policy.text("policyId"), str):
                    self.not_collected(
                        engine.address,
                        "a policy of the engine",
                        WITHHELD,
                    )
                    continue
                self.policy(engine_id, policy)

    def policy(self, engine_id: str, policy: _View) -> None:
        policy_id = policy.text("policyId")
        if not isinstance(policy_id, str):
            raise ConvertError("a kept policy has no id")
        # A withheld part of the definition leaves the statement unknown, and the check
        # below states it
        definition = _known(policy.child("definition"))
        statement: object = UNKNOWN
        cedar = _known(definition.child("cedar")) if definition is not None else None
        other = definition.child("policy") if definition is not None else None
        if cedar is not None and other is None:
            found = cedar.text("statement")
            statement = found if found is not None else UNKNOWN
        instance = self.add(
            "aws_bedrockagentcore_policy",
            policy_id,
            {
                "policy_id": policy_id,
                "policy_arn": policy.text("policyArn"),
                "policy_engine_id": engine_id,
                "definition": [{"cedar": [{"statement": statement}]}],
            },
        )
        self.link(
            instance,
            ("policy_engine_id",),
            "aws_bedrockagentcore_policy_engine",
            "policy_engine_id",
        )
        if (
            policy.is_withheld("definition")
            or (
                definition is not None
                and (definition.is_withheld("cedar") or definition.is_withheld("policy"))
            )
            or any(
                part is not None and part.is_withheld("statement")
                for part in (cedar, _known(other))
            )
        ):
            self.refused(
                instance,
                ("definition", 0, "cedar", 0, "statement"),
                "the Cedar statement of the policy",
            )

    def runtimes(self, listed: _Answer) -> None:
        for item in self._identity(
            listed,
            "agentRuntimes",
            "the runtimes of the Region",
            "agentRuntimeName",
            "agentRuntimeId",
        ):
            name = str(item.text("agentRuntimeName"))
            runtime_id = str(item.text("agentRuntimeId"))
            # A withheld ARN is unknown, though one like it could be built from the id
            found = item.text("agentRuntimeArn")
            arn: str | Unknown = (
                self._arn("bedrock-agentcore", f"runtime/{runtime_id}") if found is None else found
            )
            endpoints = self.answer(_AC, "ListAgentRuntimeEndpoints", agentRuntimeId=runtime_id)
            versions, endpoint_views, withheld_endpoints = self._served_versions(endpoints)
            made, created = self._runtime_versions(
                name, runtime_id, arn, versions, endpoints, withheld_endpoints
            )
            subject = created[0] if created else None
            if withheld_endpoints:
                self.not_collected(
                    subject.address if subject else f"the runtime {name}",
                    f"what {withheld_endpoints} endpoint of the runtime is and serves"
                    if withheld_endpoints == 1
                    else f"what {withheld_endpoints} endpoints of the runtime are and serve",
                    WITHHELD,
                )
            if not endpoints.complete:
                self.not_collected(
                    subject.address if subject else f"the runtime {name}",
                    "the list of the endpoints of the runtime",
                    endpoints.because,
                )
            if isinstance(arn, str):
                self.resource_policy(
                    arn, "aws_bedrockagentcore_agent_runtime", "agent_runtime_arn", name
                )
            for endpoint in sorted(endpoint_views, key=lambda view: str(view.text("name"))):
                self.endpoint(name, runtime_id, arn, endpoint, made)

    def _served_versions(self, endpoints: _Answer) -> tuple[list[str], list[_View], int]:
        """The versions the endpoints of a runtime serve, shortest first; the endpoints;
        and how many of them the answer withheld, in whole or in their versions."""
        served: dict[str, None] = {}
        endpoint_views: list[_View] = []
        withheld_endpoints = 0
        if any(view.is_withheld("runtimeEndpoints") for view in self.views(endpoints)):
            withheld_endpoints += 1
        for endpoint in self.listed(endpoints, "runtimeEndpoints"):
            if endpoint is None:
                withheld_endpoints += 1
                continue
            if endpoint.is_withheld("liveVersion") or endpoint.is_withheld("targetVersion"):
                withheld_endpoints += 1
            endpoint_views.append(endpoint)
            for field_name in ("liveVersion", "targetVersion"):
                version = endpoint.text(field_name)
                if isinstance(version, str):
                    served.setdefault(version, None)
        return (
            sorted(served, key=lambda text: (len(text), text)),
            endpoint_views,
            withheld_endpoints,
        )

    def _runtime_versions(
        self,
        name: str,
        runtime_id: str,
        arn: str | Unknown,
        versions: list[str],
        endpoints: _Answer,
        withheld_endpoints: int,
    ) -> tuple[dict[str, _Instance], list[_Instance]]:
        """A runtime instance per version its endpoints serve (one when they name none),
        each with its configuration where its read returned; by version, and in order."""
        several = len(versions) > 1
        made: dict[str, _Instance] = {}
        created: list[_Instance] = []
        choices: list[str | None] = list(versions) or [None]
        for version in choices:
            key = f"{name}__v{version}" if several else name
            values: dict[str, object] = {
                "agent_runtime_name": name,
                "agent_runtime_id": runtime_id,
                "agent_runtime_arn": arn,
                "agent_runtime_version": version if version is not None else UNKNOWN,
            }
            answer = (
                self.answer(
                    _AC,
                    "GetAgentRuntime",
                    agentRuntimeId=runtime_id,
                    agentRuntimeVersion=version,
                )
                if version is not None
                else None
            )
            if answer is not None and answer.absent:
                continue
            instance = self.add("aws_bedrockagentcore_agent_runtime", key, values)
            created.append(instance)
            if version is not None:
                made[version] = instance
            got = next(self.views(answer), None) if answer is not None else None
            if answer is None or got is None or not answer.ok:
                because = (
                    answer.because
                    if answer is not None
                    else (
                        endpoints.because
                        or (_VERSION_WITHHELD if withheld_endpoints else _NO_VERSION_NAMED)
                    )
                )
                self.unread(instance, "the configuration of the runtime", because)
                continue
            self.runtime_configuration(instance, got, ALLOWLIST[(_AC, "GetAgentRuntime")])
        return made, created

    def runtime_configuration(self, instance: _Instance, got: _View, spec: OperationSpec) -> None:
        values = instance.values
        self.role_named(instance, got, "roleArn", "role_arn", "the role the runtime runs as")
        values["network_configuration"] = _from(
            got.child("networkConfiguration"),
            lambda network: {
                "network_mode": network.text("networkMode"),
                "network_mode_config": UNKNOWN,
            },
            [],
        )
        values["authorizer_configuration"] = _authorizer(got)
        values["protocol_configuration"] = _from(
            got.child("protocolConfiguration"),
            lambda protocol: {"server_protocol": protocol.text("serverProtocol")},
            [],
        )
        # An artifact AWS answered none of is none (botocore's model makes it optional):
        # only one redaction withheld is unknown (review V4b, J-4)
        values["agent_runtime_artifact"] = _from(
            got.child("agentRuntimeArtifact"),
            lambda artifact: {
                "container_configuration": _from(
                    artifact.child("containerConfiguration"),
                    lambda container: {"container_uri": container.text("containerUri")},
                    [],
                ),
                "code_configuration": _presence(
                    artifact, "codeConfiguration", "code_configuration"
                ),
            },
            [],
        )
        values["workload_identity_details"] = _from(
            got.child("workloadIdentityDetails"),
            lambda identity: {"workload_identity_arn": identity.text("workloadIdentityArn")},
            [],
        )
        values["environment_variables"] = environment_map(spec, got, "environmentVariables")

    def endpoint(
        self,
        runtime_name: str,
        runtime_id: str,
        runtime_arn: str | Unknown,
        endpoint: _View,
        made: Mapping[str, _Instance],
    ) -> None:
        name = endpoint.text("name")
        arn = endpoint.text("agentRuntimeEndpointArn")
        live = endpoint.text("liveVersion")
        part = name if isinstance(name, str) else endpoint.text("id")
        key: str | Unknown = f"{runtime_name}__{part}" if isinstance(part, str) else UNKNOWN
        instance = self.add(
            "aws_bedrockagentcore_agent_runtime_endpoint",
            key,
            {
                "name": name if name is not None else UNKNOWN,
                "agent_runtime_id": runtime_id,
                "agent_runtime_arn": endpoint.text("agentRuntimeArn") or runtime_arn,
                "agent_runtime_endpoint_arn": arn,
                # None when AWS answered no live version (an optional member): absent,
                # as every optional member AWS answered none of (review V4b, J-4)
                "agent_runtime_version": live,
            },
        )
        # The endpoint reads the runtime version it serves: when several versions are
        # served, each is a node of its own with the same id
        target = made.get(live) if isinstance(live, str) else None
        if target is not None or len(made) <= 1:
            self.link(
                instance,
                ("agent_runtime_id",),
                "aws_bedrockagentcore_agent_runtime",
                "agent_runtime_id",
                target,
            )
        if isinstance(arn, str):
            self.resource_policy(
                arn,
                "aws_bedrockagentcore_agent_runtime_endpoint",
                "agent_runtime_endpoint_arn",
                key,
            )

    def resource_policy(
        self, arn: str, target_type: str, target_attribute: str, key: str | Unknown
    ) -> None:
        """The resource policy of a runtime, an endpoint or a gateway, read by its ARN.

        Called only for an ARN that is known text: of a resource whose ARN was withheld
        no policy is written, not even one that is unknown, because whether it has one
        is not known and a node of it would be one a rule or a trust boundary raises a
        finding from. The read keyed by that ARN was not made, and its gap says so
        (``not_known``)."""
        answer = self.answer(_AC, "GetResourcePolicy", resourceArn=arn)
        if answer.absent:
            return
        got = next(self.views(answer), None)
        policy: object = UNKNOWN
        if answer.ok and got is not None:
            policy = _document(got.value("policy"))
            if policy is None:
                return
        instance = self.add(
            "aws_bedrockagentcore_resource_policy", key, {"resource_arn": arn, "policy": policy}
        )
        self.link(instance, ("resource_arn",), target_type, target_attribute)
        if answer.ok and got is not None and got.is_withheld("policy"):
            self.refused(instance, ("policy",), "the resource policy")
        elif policy is UNKNOWN:
            self.unread(instance, "the resource policy", _reason(answer), ("policy",))

    def harnesses(self, listed: _Answer) -> None:
        spec = ALLOWLIST[(_AC, "GetHarness")]
        for item in self._identity(
            listed, "harnesses", "the harnesses of the Region", "harnessName", "harnessId"
        ):
            harness_id = str(item.text("harnessId"))
            answer = self.answer(_AC, "GetHarness", harnessId=harness_id)
            if answer.absent:
                continue
            instance = self.add(
                "aws_bedrockagentcore_harness",
                str(item.text("harnessName")),
                {
                    "harness_name": item.text("harnessName"),
                    "harness_id": harness_id,
                    "arn": item.text("arn"),
                },
            )
            got = next(self.views(answer, "harness"), None)
            if got is None or not answer.ok:
                self.unread(instance, "the configuration of the harness", _reason(answer))
                continue
            values = instance.values
            self.role_named(
                instance,
                got,
                "executionRoleArn",
                "execution_role_arn",
                "the role the harness runs as",
            )
            values["authorizer_configuration"] = _authorizer(got)
            values["environment"] = _harness_environment(got.child("environment"))
            values["environment_artifact"] = _from(
                got.child("environmentArtifact"),
                lambda artifact: {
                    "container_configuration": _from(
                        artifact.child("containerConfiguration"),
                        lambda container: {"container_uri": container.text("containerUri")},
                        [],
                    )
                },
                [],
            )
            values["environment_variables"] = environment_map(spec, got, "environmentVariables")

    def gateways(self, listed: _Answer) -> None:
        for item in self._identity(
            listed, "items", "the gateways of the Region", "name", "gatewayId"
        ):
            gateway_id = str(item.text("gatewayId"))
            answer = self.answer(_AC, "GetGateway", gatewayIdentifier=gateway_id)
            if answer.absent:
                continue
            arn = self._arn("bedrock-agentcore", f"gateway/{gateway_id}")
            name = str(item.text("name"))
            gateway = self.add(
                "aws_bedrockagentcore_gateway",
                name,
                {
                    "name": name,
                    "gateway_id": gateway_id,
                    "gateway_arn": arn,
                    "authorizer_type": item.text("authorizerType"),
                    "protocol_type": item.text("protocolType"),
                },
            )
            got = next(self.views(answer), None)
            if got is None or not answer.ok:
                self.unread(gateway, "the configuration of the gateway", _reason(answer))
            else:
                self.gateway_configuration(gateway, got)
            gateway_arn = gateway.values["gateway_arn"]
            if isinstance(gateway_arn, str):
                self.resource_policy(
                    gateway_arn, "aws_bedrockagentcore_gateway", "gateway_arn", name
                )
            targets = self.answer(_AC, "ListGatewayTargets", gatewayIdentifier=gateway_id)
            if not targets.complete:
                self.not_collected(
                    gateway.address, "the list of the targets of the gateway", targets.because
                )
            for target in sorted(
                (view for view in self.listed(targets, "items") if view is not None),
                key=lambda view: str(view.text("targetId")),
            ):
                self.gateway_target(name, gateway_id, target)
            if any(
                view is None or not isinstance(view.text("targetId"), str)
                for view in self.listed(targets, "items")
            ) or any(view.is_withheld("items") for view in self.views(targets)):
                self.not_collected(gateway.address, "a target of the gateway", WITHHELD)

    def gateway_configuration(self, gateway: _Instance, got: _View) -> None:
        values = gateway.values
        # The ARN the listing's id gives stands only where the answer holds none; a
        # withheld one is unknown, though one like it could be built
        arn = got.text("gatewayArn")
        if arn is not None:
            values["gateway_arn"] = arn
        self.role_named(gateway, got, "roleArn", "role_arn", "the role the gateway runs as")
        for name, tf in (
            ("authorizerType", "authorizer_type"),
            ("protocolType", "protocol_type"),
            ("kmsKeyArn", "kms_key_arn"),
            ("exceptionLevel", "exception_level"),
        ):
            values[tf] = got.text(name)
        values["authorizer_configuration"] = _authorizer(got)
        values["policy_engine_configuration"] = _from(
            got.child("policyEngineConfiguration"),
            lambda engine: {"arn": engine.text("arn"), "mode": engine.text("mode")},
            [],
        )
        # A reference only where the engine's ARN is known text (``link``)
        self.link(
            gateway,
            ("policy_engine_configuration", 0, "arn"),
            "aws_bedrockagentcore_policy_engine",
            "policy_engine_arn",
        )
        values["workload_identity_details"] = _from(
            got.child("workloadIdentityDetails"),
            lambda identity: {"workload_identity_arn": identity.text("workloadIdentityArn")},
            [],
        )

    def gateway_target(self, gateway_name: str, gateway_id: str, item: _View) -> None:
        target_id = item.text("targetId")
        if not isinstance(target_id, str):
            return
        answer = self.answer(
            _AC, "GetGatewayTarget", gatewayIdentifier=gateway_id, targetId=target_id
        )
        if answer.absent:
            return
        instance = self.add(
            "aws_bedrockagentcore_gateway_target",
            f"{gateway_name}__{target_id}",
            {"target_id": target_id, "gateway_identifier": gateway_id},
        )
        self.link(instance, ("gateway_identifier",), "aws_bedrockagentcore_gateway", "gateway_id")
        got = next(self.views(answer), None)
        if got is None or not answer.ok:
            self.unread(instance, "the configuration of the target", _reason(answer))
            return
        # A target always has a configuration: one the answer does not hold is not known
        instance.values["target_configuration"] = _from(
            got.child("targetConfiguration"), _target_configuration, UNKNOWN
        )
        providers = got.items("credentialProviderConfigurations")
        instance.values["credential_provider_configuration"] = (
            UNKNOWN
            if isinstance(providers, Unknown)
            else [_credential_provider(view) for view in providers]
        )
        # References only where the ARN is known text (``link``)
        self.link(
            instance,
            ("target_configuration", 0, "mcp", 0, "lambda", 0, "lambda_arn"),
            "aws_lambda_function",
            "arn",
        )
        self.link(
            instance,
            ("target_configuration", 0, "http", 0, "agentcore_runtime", 0, "arn"),
            "aws_bedrockagentcore_agent_runtime",
            "agent_runtime_arn",
        )

    def identities(self, roots: Mapping[tuple[str, str], _Answer]) -> None:
        for operation, list_name, kind, arn_name, tf_arn in (
            (
                "ListWorkloadIdentities",
                "workloadIdentities",
                "aws_bedrockagentcore_workload_identity",
                "workloadIdentityArn",
                "workload_identity_arn",
            ),
            (
                "ListOauth2CredentialProviders",
                "credentialProviders",
                "aws_bedrockagentcore_oauth2_credential_provider",
                "credentialProviderArn",
                "credential_provider_arn",
            ),
            (
                "ListApiKeyCredentialProviders",
                "credentialProviders",
                "aws_bedrockagentcore_api_key_credential_provider",
                "credentialProviderArn",
                "credential_provider_arn",
            ),
        ):
            listed = roots[(_AC, operation)]
            label = next(row[2] for row in _ROOT_LISTS if row[1] == operation)
            for item in self._identity(listed, list_name, label, "name"):
                self.add(
                    kind,
                    str(item.text("name")),
                    {"name": item.text("name"), tf_arn: item.text(arn_name)},
                )

    # -- Targets in other services ------------------------------------------------------

    def secrets(self, listed: _Answer) -> None:
        for item in self._identity(
            listed, "SecretList", "the secrets of the Region", "Name", "ARN"
        ):
            arn = str(item.text("ARN"))
            answer = self.answer("secretsmanager", "GetResourcePolicy", SecretId=arn)
            if answer.absent:
                continue
            got = next(self.views(answer), None)
            policy = _document(got.value("ResourcePolicy")) if answer.ok and got else UNKNOWN
            instance = self.add(
                "aws_secretsmanager_secret",
                str(item.text("Name")),
                {
                    "name": item.text("Name"),
                    "arn": arn,
                    "id": arn,
                    "kms_key_id": item.text("KmsKeyId"),
                    "policy": policy,
                },
            )
            if answer.ok and got is not None and got.is_withheld("ResourcePolicy"):
                self.refused(instance, ("policy",), "the resource policy of the secret")
            elif policy is UNKNOWN:
                self.unread(
                    instance, "the resource policy of the secret", _reason(answer), ("policy",)
                )

    def repositories(self, listed: _Answer) -> None:
        for item in self._identity(
            listed, "repositories", "the repositories of the Region", "repositoryName"
        ):
            name = str(item.text("repositoryName"))
            repository = self.add(
                "aws_ecr_repository",
                name,
                {
                    "name": name,
                    "id": name,
                    "arn": item.text("repositoryArn"),
                    "registry_id": self.account,
                },
            )
            answer = self.answer("ecr", "GetRepositoryPolicy", repositoryName=name)
            if answer.absent:
                continue
            got = next(self.views(answer), None)
            policy = _document(got.value("policyText")) if answer.ok and got else UNKNOWN
            if policy is None:
                continue
            holder = self.add(
                "aws_ecr_repository_policy",
                name,
                {"repository": name, "id": name, "registry_id": self.account, "policy": policy},
            )
            holder.owner = repository
            if answer.ok and got is not None and got.is_withheld("policyText"):
                self.refused(holder, ("policy",), "the policy of the repository")
            elif policy is UNKNOWN:
                self.unread(
                    holder,
                    "the policy of the repository",
                    _reason(answer),
                    ("policy",),
                    subject=repository,
                )

    def buckets(self, listed: _Answer) -> None:
        for item in self._identity(listed, "Buckets", "the buckets of the account", "Name"):
            name = str(item.text("Name"))
            answer = self.answer("s3", "GetBucketPolicy", Bucket=name)
            got = next(self.views(answer), None)
            policy: object = None
            if answer.ok and got is not None:
                policy = _document(got.value("Policy"))
            elif not answer.complete:
                policy = UNKNOWN
            instance = self.add(
                "aws_s3_bucket",
                name,
                {
                    "bucket": name,
                    "id": name,
                    "arn": f"arn:{self.partition}:s3:::{name}",
                    "bucket_region": item.text("BucketRegion"),
                    "policy": policy,
                },
            )
            if answer.ok and got is not None and got.is_withheld("Policy"):
                self.refused(instance, ("policy",), "the policy of the bucket")
            elif policy is UNKNOWN:
                self.unread(instance, "the policy of the bucket", _reason(answer), ("policy",))

    def tables(self, listed: _Answer) -> None:
        names: list[str] = []
        unnamed = 0
        for view in self.views(listed):
            if view.is_withheld("TableNames"):
                self.not_collected(
                    f"the tables of the Region ({self.region})",
                    "the list of the tables of the Region",
                    WITHHELD,
                )
            for name in _stated(view.texts("TableNames")):
                if isinstance(name, str):
                    names.append(name)
                else:
                    unnamed += 1
        if unnamed:
            self.not_collected(
                f"the tables of the Region ({self.region})",
                f"the names of {unnamed} of the tables of the Region",
                WITHHELD,
            )
        # A name listed twice is one table, read once (``_identity``)
        for name in sorted(set(names)):
            arn = self._arn("dynamodb", f"table/{name}")
            table = self.add("aws_dynamodb_table", name, {"name": name, "id": name, "arn": arn})
            answer = self.answer("dynamodb", "GetResourcePolicy", ResourceArn=arn)
            if answer.absent:
                continue
            got = next(self.views(answer), None)
            policy = _document(got.value("Policy")) if answer.ok and got else UNKNOWN
            if policy is None:
                continue
            holder = self.add(
                "aws_dynamodb_resource_policy",
                name,
                {"resource_arn": arn, "id": arn, "policy": policy},
            )
            holder.owner = table
            if answer.ok and got is not None and got.is_withheld("Policy"):
                self.refused(holder, ("policy",), "the resource policy of the table")
            elif policy is UNKNOWN:
                self.unread(
                    holder,
                    "the resource policy of the table",
                    _reason(answer),
                    ("policy",),
                    subject=table,
                )

    def lambda_functions(self) -> None:
        """The Lambda functions that a gateway target names, each read on its own."""
        named: dict[str, None] = {}
        spec = ALLOWLIST[("lambda", "GetFunctionConfiguration")]
        for instance in self.instances:
            if instance.type != "aws_bedrockagentcore_gateway_target":
                continue
            found = _at(instance.values, _TARGET_FUNCTION)
            if not isinstance(found, str):
                continue
            try:
                spec.check_parameters({"FunctionName": found})
            except AllowlistError:
                # Not a function ARN the collector may send: nothing it reads
                self.not_collected(
                    instance.address,
                    "the Lambda function the target calls",
                    "its ARN is not one of a function the collector reads",
                )
                continue
            refused = self.scope.refusal(spec, {"FunctionName": found})
            if refused is not None:
                # A function of another account, Region or partition: never read, so
                # it stays a target outside the input, and the gap says why
                self.not_collected(
                    instance.address,
                    "the Lambda function the target calls",
                    f"{spec.iam_actions[0]} was not called: {_NOT_MADE[refused]}",
                )
                continue
            named.setdefault(found, None)
        for arn in sorted(named):
            answer = self.answer("lambda", "GetFunctionConfiguration", FunctionName=arn)
            if answer.absent:
                continue
            got = next(self.views(answer), None)
            name = arn.split(":")[6]
            values: dict[str, object] = {"arn": arn, "function_name": name, "id": name}
            if got is not None and answer.ok:
                values["arn"] = got.text("FunctionArn") or arn
                values["function_name"] = got.text("FunctionName") or name
                values["id"] = values["function_name"]
                values["role"] = got.text("Role")
                self.name_role(values["role"])
                values["environment"] = _function_environment(spec, got)
            function_name = values["function_name"]
            instance = self.add(
                "aws_lambda_function",
                function_name if isinstance(function_name, str) else UNKNOWN,
                values,
            )
            if got is not None and answer.ok and got.is_withheld("Role"):
                self.refused(instance, ("role",), "the role the function runs as")
            if got is None or not answer.ok:
                self.unread(instance, "the configuration of the function", _reason(answer))

    # -- IAM ----------------------------------------------------------------------------

    def iam(self, answer: _Answer) -> None:
        """Roles and policies; stubs for what an incomplete read leaves out."""
        customer, refused_policies, withheld_policies = self._iam_customer_policies(answer)
        read, attached_aws, withheld_roles = self._iam_roles(answer, customer, refused_policies)
        complete = answer.complete and not withheld_policies and not withheld_roles
        self._iam_stubs(answer, read, complete)
        for arn, roles in sorted(attached_aws.items()):
            self.aws_managed(arn, roles)

    def _iam_customer_policies(
        self, answer: _Answer
    ) -> tuple[dict[str, _Instance], set[str], bool]:
        """The customer managed policies of the read of IAM, by ARN, in the order of their
        ARNs; those whose document redaction refused; and whether an entry was withheld."""
        withheld = False
        customer: dict[str, _Instance] = {}
        policies: list[tuple[str, _View]] = []
        for view in self.views(answer):
            if view.is_withheld("Policies") or view.is_withheld("RoleDetailList"):
                withheld = True
            for policy in _stated(view.items("Policies")):
                arn = policy.text("Arn") if policy is not None else None
                if policy is None or not isinstance(arn, str):
                    withheld = True
                    continue
                policies.append((arn, policy))
        refused_policies: set[str] = set()
        for arn, policy in sorted(policies, key=lambda entry: entry[0]):
            customer[arn], refused = self.customer_policy(policy, arn)
            if refused:
                refused_policies.add(arn)
        return customer, refused_policies, withheld

    def _iam_roles(
        self, answer: _Answer, customer: dict[str, _Instance], refused_policies: set[str]
    ) -> tuple[dict[str, _Instance], dict[str, list[_Instance]], bool]:
        """The roles of the read of IAM, by ARN, in the order of their names; the roles each
        AWS managed policy is attached to; and whether an entry was withheld."""
        withheld = False
        read: dict[str, _Instance] = {}
        attached_aws: dict[str, list[_Instance]] = {}
        details: list[tuple[str, str, _View]] = []
        for view in self.views(answer):
            for item in _stated(view.items("RoleDetailList")):
                arn = item.text("Arn") if item is not None else None
                name = item.text("RoleName") if item is not None else None
                if item is None or not isinstance(arn, str) or not isinstance(name, str):
                    withheld = True
                    continue
                details.append((name, arn, item))
        # In the order of their names, so that the addresses do not depend on the pages
        for name, arn, item in sorted(details, key=lambda entry: (entry[0], entry[1])):
            role = self.role(item, arn, name)
            read[arn] = role
            for managed in _texts(role.values.get("managed_policy_arns")):
                if ":iam::aws:policy/" in managed and managed not in customer:
                    attached_aws.setdefault(managed, []).append(role)
                if managed in refused_policies:
                    self.gaps.append(
                        Gap.role_policies_not_collected(
                            role.address,
                            f"the document of the customer managed policy {managed}",
                            WITHHELD,
                        )
                    )
        return read, attached_aws, withheld

    def _iam_stubs(self, answer: _Answer, read: dict[str, _Instance], complete: bool) -> None:
        """A stub for each role a collected resource names that the read did not return,
        unless the read was complete; and the gaps of an incomplete read."""
        stubs: set[str] = set()
        for arn in self.role_arns:
            if arn in read:
                continue
            if complete:
                continue  # a role outside the account, or deleted: the analysis says so
            name = arn.rsplit("/", 1)[-1]
            read[arn] = stub = self.add(
                "aws_iam_role",
                name,
                {"name": name, "id": name, "arn": arn},
            )
            stubs.add(stub.address)
            if answer.complete:
                # Every call answered: the role is unknown because an entry of the answer
                # was withheld, and its policies are unknown for that reason
                self.unknown.extend(
                    NotCollectedValue(
                        stub.address, (attribute,), f"{what} (the role's entry)", WITHHELD
                    )
                    for attribute, what in _STUB_POLICIES
                )
        if not complete:
            because = answer.because or f"a role or a policy of the answer: {WITHHELD}"
            self.gaps.append(
                Gap.role_policies_not_collected("", "what IAM holds about the roles", because)
            )
            for role in read.values():
                self.gaps.append(
                    Gap.role_policies_not_collected(
                        role.address, "what IAM holds about the role", because
                    )
                )
                if role.address in stubs and not answer.complete:
                    # A stub holds only what a collected resource names: every other
                    # value of it is unknown because the read of IAM did not return it
                    self.unknown.append(
                        NotCollectedValue(
                            role.address, (), "what IAM holds about the role", because
                        )
                    )

    def role(self, item: _View, arn: str, name: str) -> _Instance:
        """A role of the read of IAM. Every value of it that redaction withheld is a gap of
        the role's policies (``refused``): the trust policy, an inline policy or the whole
        list of them, an attached policy's ARN or the whole list, the boundary."""
        refused: list[tuple[tuple[str | int, ...], str]] = []
        inline: object
        listed = item.items("RolePolicyList")
        if isinstance(listed, Unknown):
            inline = UNKNOWN
            refused.append((("inline_policy",), "the inline policies of the role"))
        else:
            policies: list[object] = []
            for index, policy in enumerate(listed):
                if policy is None:
                    policies.append(UNKNOWN)
                    refused.append((("inline_policy", index), "an inline policy of the role"))
                    continue
                if policy.is_withheld("PolicyDocument"):
                    refused.append(
                        (("inline_policy", index, "policy"), "an inline policy of the role")
                    )
                policies.append(
                    {
                        "name": policy.text("PolicyName")
                        if policy.text("PolicyName") is not None
                        else UNKNOWN,
                        "policy": _document(policy.value("PolicyDocument")) or UNKNOWN,
                    }
                )
            inline = policies
        managed: object
        listed = item.items("AttachedManagedPolicies")
        if isinstance(listed, Unknown):
            managed = UNKNOWN
            refused.append((("managed_policy_arns",), "the managed policies the role attaches"))
        else:
            attached: list[object] = []
            for index, policy in enumerate(listed):
                if policy is None or policy.is_withheld("PolicyArn"):
                    refused.append(
                        (("managed_policy_arns", index), "a managed policy the role attaches")
                    )
                attached.append(
                    UNKNOWN if policy is None else (policy.text("PolicyArn") or UNKNOWN)
                )
            managed = attached
        boundary = item.child("PermissionsBoundary")
        # None: AWS answered that the role has no boundary
        boundary_arn: object = None
        if isinstance(boundary, Unknown) or (
            boundary is not None and boundary.is_withheld("PermissionsBoundaryArn")
        ):
            boundary_arn = UNKNOWN
            refused.append((("permissions_boundary",), "the permissions boundary of the role"))
        elif boundary is not None:
            boundary_arn = boundary.text("PermissionsBoundaryArn") or UNKNOWN
        if item.is_withheld("AssumeRolePolicyDocument"):
            refused.append((("assume_role_policy",), "the trust policy of the role"))
        role = self.add(
            "aws_iam_role",
            name,
            {
                "name": name,
                "id": name,
                "arn": arn,
                "assume_role_policy": _document(item.value("AssumeRolePolicyDocument")) or UNKNOWN,
                "inline_policy": inline,
                "managed_policy_arns": managed,
                "permissions_boundary": boundary_arn,
            },
        )
        for path, what in refused:
            self.refused(role, path, what, role=True)
        return role

    def customer_policy(self, policy: _View, arn: str) -> tuple[_Instance, bool]:
        """A customer managed policy with the document of its default version, and whether
        redaction withheld a value that holds or picks out that document (``NEEDED``)."""
        default = policy.text("DefaultVersionId")
        document: object = UNKNOWN
        withheld = policy.is_withheld("DefaultVersionId") or policy.is_withheld("PolicyVersionList")
        for version in _stated(policy.items("PolicyVersionList")):
            if version is None:
                withheld = True
                continue
            withheld = withheld or any(
                version.is_withheld(name) for name in ("VersionId", "IsDefaultVersion", "Document")
            )
            if version.value("IsDefaultVersion") is True or (
                isinstance(default, str) and version.text("VersionId") == default
            ):
                document = _document(version.value("Document")) or UNKNOWN
        instance = self.add(
            "aws_iam_policy",
            _known_or(policy.text("PolicyName"), arn.rsplit("/", 1)[-1]),
            {"arn": arn, "id": arn, "name": policy.text("PolicyName"), "policy": document},
        )
        if withheld and document is UNKNOWN:
            self.unknown.append(
                NotCollectedValue(
                    instance.address, ("policy",), "the document of the policy", WITHHELD
                )
            )
        return instance, withheld

    def aws_managed(self, arn: str, roles: Sequence[_Instance]) -> None:
        """An AWS managed policy: by its ARN when vendored, else with the collected document."""
        if vendored.managed_policy(arn).status is vendored.ManagedPolicyStatus.VENDORED:
            return
        head = self.answer("iam", "GetPolicy", PolicyArn=arn)
        got = next(self.views(head, "Policy"), None)
        default = got.text("DefaultVersionId") if got is not None and head.ok else None
        because = head.because
        document: object = UNKNOWN
        if isinstance(default, str):
            version = self.answer("iam", "GetPolicyVersion", PolicyArn=arn, VersionId=default)
            kept = next(self.views(version, "PolicyVersion"), None)
            if version.ok and kept is not None:
                document = _document(kept.value("Document")) or UNKNOWN
            because = version.because or WITHHELD
        elif head.ok:
            because = WITHHELD
        if head.absent:
            return
        if document is not UNKNOWN:
            self.add(
                "aws_iam_policy",
                arn.rsplit("/", 1)[-1],
                {"arn": arn, "id": arn, "name": arn.rsplit("/", 1)[-1], "policy": document},
            )
            return
        for role in roles:
            # The role, and the policy by its ARN, as the gap of a customer managed policy
            # names them (review V4b, J-5)
            self.gaps.append(
                Gap.role_policies_not_collected(
                    role.address,
                    f"the document of the AWS managed policy {arn} the role attaches",
                    because,
                )
            )


_STUB_POLICIES: Final = (
    ("assume_role_policy", "the trust policy of the role"),
    ("inline_policy", "the inline policies of the role"),
    ("managed_policy_arns", "the managed policies the role attaches"),
    ("permissions_boundary", "the permissions boundary of the role"),
)
"""The policies of a role that a collected resource names and the read of IAM did not
return, which a stub leaves unknown."""


_TARGET_FUNCTION: Final = ("target_configuration", 0, "mcp", 0, "lambda", 0, "lambda_arn")
"""Where a gateway target's values hold the ARN of the Lambda function it calls."""

NODE_BUDGET: Final = MAX_NODES * 9 // 10
"""The most instances a converted plan holds, below the graph's limit (``MAX_NODES``)."""


_AGENT_TYPES: Final = frozenset(
    {
        "aws_bedrockagentcore_agent_runtime",
        "aws_bedrockagentcore_harness",
        "aws_bedrockagentcore_gateway",
    }
)
"""The kinds the analysis takes as entry points (``access.entry_points``)."""

_DEPENDENTS: Final = frozenset(
    {
        "aws_bedrockagentcore_agent_runtime_endpoint",
        "aws_bedrockagentcore_gateway_target",
        "aws_bedrockagentcore_policy_engine",
        "aws_bedrockagentcore_policy",
        "aws_bedrockagentcore_resource_policy",
    }
)
"""The kinds that belong to an agent when a reference ties them to one."""


def _about(gap: Gap) -> str:
    """The subject of a not-collected gap: a node address, a label, or empty."""
    return gap.not_collected.subject if gap.not_collected is not None else ""


def _is_address(subject: str) -> bool:
    kind, _, name = subject.partition(".")
    return bool(name) and kind in ATTRIBUTES


def _named_roles(instance: _Instance) -> list[str]:
    return [
        value
        for name in ("role_arn", "execution_role_arn", "memory_execution_role_arn", "role")
        if isinstance(value := instance.values.get(name), str)
    ]


_DOCUMENTS: Final = ("policy", "assume_role_policy")


class PolicyTexts:
    """Every text of every policy document the converted instances hold, sorted once.

    The budget asks of each resource whether a collected policy names it by text: as
    its ARN, or as a path under it (``<arn>/...``). The texts are kept as they are,
    distinct and sorted, and each question is two binary searches (``names``): every
    text that starts with ``<arn>/`` sorts at or after it, and the first of them is
    where a search for it lands. So the memory is the texts themselves and the time
    grows with their total length times a logarithm, whatever their form: no prefix,
    suffix or part of a text is ever stored (review V1, W-1), and no text is too long
    to be looked at, so none is passed over.
    """

    def __init__(self, texts: Iterable[str]) -> None:
        self._sorted: tuple[str, ...] = tuple(sorted(set(texts)))

    def __len__(self) -> int:
        return len(self._sorted)

    def names(self, arn: str) -> bool:
        """Whether a text is ``arn`` or a path under it."""
        texts = self._sorted
        index = bisect.bisect_left(texts, arn)
        if index < len(texts) and texts[index] == arn:
            return True
        under = f"{arn}/"
        index = bisect.bisect_left(texts, under, index)
        return index < len(texts) and texts[index].startswith(under)


def _policy_texts(instances: Sequence[_Instance]) -> PolicyTexts:
    """The texts of every policy document the converted instances hold."""
    found: list[str] = []
    for instance in instances:
        documents = [instance.values.get(name) for name in _DOCUMENTS]
        inline = instance.values.get("inline_policy")
        if isinstance(inline, list):
            documents += [item.get("policy") for item in inline if isinstance(item, Mapping)]
        for document in documents:
            if isinstance(document, str):
                try:
                    decoded = json.loads(document)
                except ValueError:  # pragma: no cover - the converter writes JSON
                    continue
                found += _value_texts(decoded)
    return PolicyTexts(found)


def _value_texts(value: object) -> list[str]:
    """Every text value of a decoded document (not its keys), without recursion."""
    texts: list[str] = []
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            texts.append(current)
        elif isinstance(current, Mapping):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return texts


def _identifiers(instance: _Instance) -> list[str]:
    """The texts the analysis compares a resource by: its ARN, id and name, as the
    attributes of its kind that the identity table lists for a plan hold them
    (``iam.identity.plan_identity``, which the IAM evaluator and the analysis of an
    agent's own resources read too)."""
    row = identity.plan_identity(instance.type)
    if row is None:
        return []
    return [
        value for name, _ in row.attributes if isinstance(value := instance.values.get(name), str)
    ]


def _named_by(instance: _Instance, texts: PolicyTexts) -> bool:
    """Whether a policy text is one of the instance's identifiers, or a path under one."""
    return any(texts.names(identifier) for identifier in _identifiers(instance))


_KEPT: Final[Mapping[int, str]] = MappingProxyType(
    {
        0: (
            ", more than the agents, what belongs to them, the functions their gateway "
            "targets name and the roles of these alone; these were left out of them, and "
            "everything after them, in a stable order"
        ),
        1: (
            "; these were left out, after the agents, what belongs to them, the functions "
            "their gateway targets name and the roles of these, of what a collected policy "
            "of a role kept names by its ARN, id or name, with the role of each, and of "
            "everything after it, in a stable order"
        ),
        2: (
            "; these were left out, after the agents, what belongs to them, the functions "
            "their gateway targets name, the roles of these, and what a collected policy of "
            "a role kept names by its ARN, id or name, with the role of each, in a stable "
            "order"
        ),
    }
)
"""What the budget kept whole before it left resources out, by the tier of the first one
left out (``_Converter.within_budget``): the first tier, the second, or neither."""


def _second_tier(
    units: Sequence[list[_Instance]], first: Sequence[list[_Instance]]
) -> dict[int, int]:
    """The second tier of the budget: for the head of each unit in it, the step at which it
    joins (review V4b, J-3).

    Step 1 holds every resource that a policy document of the first tier names by one of
    its identifiers (``_named_by``), with the role of each and the policies that role
    attaches: a role gained through a code interpreter, a browser or a function is
    reached through that resource, and what its policies name is reached through it. Step
    n + 1 holds the same of what the documents of step n name. Roles join as far as the
    analysis follows the hops that gain one (``access.MAX_ASSUME_DEPTH``), and what the
    documents of the last of them name joins one step later. Each step reads the
    documents of the units that joined at the step before it and looks once at each unit
    not yet in a tier, so the work is a few times the size of the snapshot.
    """
    roles: dict[str, list[list[_Instance]]] = {}
    policies: dict[str, list[list[_Instance]]] = {}
    for unit in units:
        head, arn = unit[0], unit[0].values.get("arn")
        if isinstance(arn, str) and head.type in ("aws_iam_role", "aws_iam_policy"):
            (roles if head.type == "aws_iam_role" else policies).setdefault(arn, []).append(unit)
    placed = {id(unit[0]) for unit in first}
    steps: dict[int, int] = {}
    joined: list[list[_Instance]] = list(first)
    rest = [unit for unit in units if id(unit[0]) not in placed]
    for step in range(1, MAX_ASSUME_DEPTH + 2):
        texts = _policy_texts([instance for unit in joined for instance in unit])
        named = [unit for unit in rest if _named_by(unit[0], texts)] if len(texts) else []
        gained: list[list[_Instance]] = []
        if step <= MAX_ASSUME_DEPTH:
            arns = {arn for unit in named for instance in unit for arn in _named_roles(instance)}
            gained = [role for arn in sorted(arns) for role in roles.get(arn, [])]
            attached = {
                arn
                for unit in (*named, *gained)
                if unit[0].type == "aws_iam_role"
                for arn in _texts(unit[0].values.get("managed_policy_arns"))
            }
            gained += [policy for arn in sorted(attached) for policy in policies.get(arn, [])]
        joined = []
        for unit in (*named, *gained):
            if id(unit[0]) not in placed:
                placed.add(id(unit[0]))
                steps[id(unit[0])] = step
                joined.append(unit)
        if not joined:
            break
        rest = [unit for unit in rest if id(unit[0]) not in placed]
    return steps


def _known_or(value: str | Unknown | None, otherwise: str) -> str | Unknown:
    """``value`` when the answer holds it (text, or unknown when withheld), else
    ``otherwise``."""
    return otherwise if value is None else value


_ITEM: Final = re.compile(r"\[[0-9]+\]")


def _item_at(data: object, path: str) -> object:
    """The value of a kept page at a concrete path (``a[1].b``), or ``None``."""
    current = data
    for part in re.findall(r"[^.\[\]]+|\[[0-9]+\]", path):
        if part.startswith("["):
            current = current[int(part[1:-1])] if isinstance(current, list) else None
        else:
            current = current.get(part) if isinstance(current, Mapping) else None
    return current


def _identify(source: Call, data: Mapping[str, object], where: str) -> str:
    """The place ``where`` of the answer ``source`` gave, by the best identifier it holds.

    The item of a list that holds the place is named by its text members that name it (a
    name, an id, an ARN), and when it holds none, the item that holds it is named by those,
    and so on outwards; a place in no list is named by the parameters of the answer.
    """
    items = [where[: found.end()] for found in _ITEM.finditer(where)]
    place = f"the item {items[-1]}" if items else f"the value {where}"
    for holder in reversed(items):
        item = _item_at(data, holder)
        named = _named_by_text(item) if isinstance(item, Mapping) else []
        if named:
            of = "" if holder == items[-1] else f" of {holder}"
            place += f"{of} ({', '.join(named)})"
            break
    action = source.spec.iam_actions[0]
    given = ", ".join(
        f"{name} {', '.join(value) if isinstance(value, tuple) else value}"
        for name, value in sorted(source.parameters.items())
    )
    return f"{place} of the answer of {action}" + (f" ({given})" if given else "")


def _named_by_text(item: Mapping[str, object]) -> list[str]:
    """At most two text members of an item that name it, a name before an id."""
    named: list[str] = []
    for suffix in _IDENTIFIERS:
        for key, value in item.items():
            text = f"{key} {value[:_MOST_TEXT]}" if isinstance(value, str) else ""
            if text and key.endswith(suffix) and text not in named and len(named) < 2:
                named.append(text)
    return named


def _call_label(call: Call) -> str:
    """A call by its action and its parameters, for a gap about its answer."""
    action = call.spec.iam_actions[0]
    if not call.parameters:
        return f"the answer of {action}"
    given = ", ".join(
        f"{name} {', '.join(value) if isinstance(value, tuple) else value}"
        for name, value in sorted(call.parameters.items())
    )
    return f"the answer of {action} ({given})"


def _reason(answer: _Answer) -> str:
    """Why an answer gave no configuration: the outcome of its call, or an empty answer."""
    return answer.because or "the kept answer holds no configuration"


def _snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _texts(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _at(value: object, path: Sequence[str | int]) -> object:
    for part in path:
        if isinstance(part, int):
            value = value[part] if isinstance(value, list) and part < len(value) else None
        else:
            value = value.get(part) if isinstance(value, Mapping) else None
    return value


def _set_read(reads: dict[str, object], path: Sequence[str | int], expression: object) -> None:
    """Put an expression at ``path`` of a resource's expressions, as Terraform nests them.

    A nested block is a list of objects in ``configuration`` as in the values; every
    index on the way is 0, since the converter links only the first block.
    """
    current: object = reads
    for index, part in enumerate(path):
        last = index == len(path) - 1
        if isinstance(part, int):
            if not isinstance(current, list):
                raise TypeError(f"the path {path!r} indexes a value that is not a list")
            while len(current) <= part:
                current.append({})
            if last:
                current[part] = expression
            else:
                current = current[part]
            continue
        if not isinstance(current, dict):
            raise TypeError(f"the path {path!r} names a key of a value that is not a mapping")
        if last:
            current[part] = expression
        else:
            following = path[index + 1]
            current = current.setdefault(part, [] if isinstance(following, int) else {})


def _authorizer(got: _View) -> object:
    """The inbound JWT authorizer: which checks are set, never their values."""
    return _from(
        got.child("authorizerConfiguration"),
        lambda configuration: {
            "custom_jwt_authorizer": _from(
                configuration.child("customJWTAuthorizer"), _jwt_authorizer, []
            )
        },
        [],
    )


def _jwt_authorizer(jwt: _View) -> dict[str, object]:
    """Which checks a custom JWT authorizer sets: each list of it that is set holds at
    least one value (``AtLeast``), a claim block of its own for each custom claim, and
    the workload configuration is a block of one."""
    block: dict[str, object] = {"discovery_url": UNKNOWN}
    for name, tf in JWT_LISTS.items():
        present = jwt.present(name)
        if present is UNKNOWN:
            block[tf] = UNKNOWN
        elif not present:
            block[tf] = []
        elif tf == "custom_claim":
            block[tf] = AtLeast(_block(tf))
        else:
            block[tf] = _present()
    block["allowed_workload_configuration"] = _presence(
        jwt, "allowedWorkloadConfiguration", "allowed_workload_configuration"
    )
    return block


_MCP_KINDS: Final = (
    ("openApiSchema", "open_api_schema"),
    ("smithyModel", "smithy_model"),
    ("mcpServer", "mcp_server"),
    ("apiGateway", "api_gateway"),
    ("connector", "connector"),
)


def _target_configuration(configuration: _View) -> dict[str, object]:
    """The kind of a target and the function or runtime it calls; nothing else. A target
    configuration holds one protocol family, so the families the answer does not hold
    are no block."""
    return {
        "mcp": _from(configuration.child("mcp"), _mcp_target, []),
        "http": _from(configuration.child("http"), _http_target, []),
        "inference": _from(
            configuration.child("inference"),
            lambda inference: {
                name: _presence(inference, name, name) for name in ("connector", "provider")
            },
            [],
        ),
    }


def _mcp_target(mcp: _View) -> dict[str, object]:
    block: dict[str, object] = {tf: _presence(mcp, name, tf) for name, tf in _MCP_KINDS}
    block["lambda"] = _from(
        mcp.child("lambda"),
        lambda function: {"lambda_arn": function.text("lambdaArn"), "tool_schema": UNKNOWN},
        [],
    )
    return block


def _http_target(http: _View) -> dict[str, object]:
    return {
        "agentcore_runtime": _from(
            http.child("agentcoreRuntime"),
            lambda runtime: {"arn": runtime.text("arn"), "qualifier": runtime.text("qualifier")},
            [],
        ),
        "passthrough": _presence(http, "passthrough", "passthrough"),
    }


_CREDENTIAL_BLOCKS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "GATEWAY_IAM_ROLE": "gateway_iam_role",
        "OAUTH": "oauth",
        "API_KEY": "api_key",
        "CALLER_IAM_CREDENTIALS": "caller_iam_credentials",
        "JWT_PASSTHROUGH": "jwt_passthrough",
    }
)


def _credential_provider(view: _View | None) -> object:
    """One credential provider of a target as the block of its type, its contents unknown."""
    if view is None:
        return UNKNOWN
    kind = view.text("credentialProviderType")
    block = _CREDENTIAL_BLOCKS.get(kind) if isinstance(kind, str) else None
    if block is None:
        return UNKNOWN
    result: dict[str, object] = {name: [] for name in _CREDENTIAL_BLOCKS.values()}
    if block == "gateway_iam_role":
        # None: AWS answered no service name; ``UNKNOWN``: a part of it was withheld
        provider = view.child("credentialProvider")
        role = provider.child("iamCredentialProvider") if isinstance(provider, _View) else provider
        service = role.text("service") if isinstance(role, _View) else role
        result[block] = [{"service": service, "region": UNKNOWN}]
    else:
        result[block] = _block(block)
    return result


def convert(snapshot: Snapshot) -> Converted:
    """The no-op Terraform plan of a snapshot, and the gaps of what it could not show."""
    return _Converter(snapshot).run()

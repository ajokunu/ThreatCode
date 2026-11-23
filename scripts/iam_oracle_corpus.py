"""The cases of the IAM oracle corpus, as plain data.

``build_corpus`` returns every case that ``tests/fixtures/iam_oracle/cases.json``
holds: hand-written tables first, then cases drawn from a seeded generator.
``scripts/record_iam_oracle.py generate`` validates them, adds a content hash
to each and writes the file.

This module only builds values. It reads no file, starts no process, looks at
no clock and at no environment, and imports nothing outside the standard
library, so that what it returns is the same on every run and on every
supported Python version. ``record`` and ``check`` never import it: they work
from ``cases.json`` alone.

A case is one simulator request: its policies as the exact text that is sent,
a list of actions and a list of resource ARNs. Only the documentation account
ids and made-up names appear in a case.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, TypedDict, TypeVar

# The account ids AWS reserves for documentation.
ACCOUNT: Final = "123456789012"
OTHER_ACCOUNT: Final = "111122223333"
THIRD_ACCOUNT: Final = "444455556666"

# What a case can be about. A case lists its features in this order.
FEATURES: Final = (
    "allow",
    "deny",
    "structure",
    "action",
    "action-wildcard",
    "action-case",
    "not-action",
    "arn",
    "arn-wildcard",
    "short-arn",
    "not-resource",
    "boundary",
    "resource-policy",
    "not-principal",
    "user-caller",
    "condition",
    "context",
    "policy-variable",
    "version-2008",
    "spelling",
    "malformed",
    "agentcore",
    "caveat",
    "generated",
)


class ContextSpec(TypedDict):
    """One ``ContextEntries`` member, as ``cases.json`` holds it."""

    name: str
    values: list[str]
    type: str


class CaveatSpec(TypedDict):
    """Why AWS's answer for a case is not the last word, as ``cases.json`` holds it."""

    scope: str
    reason: str
    source: str


class CaseSpec(TypedDict):
    """One case, as ``cases.json`` holds it, without its content hash."""

    id: str
    features: list[str]
    note: str
    identity: list[str]
    boundary: str | None
    resource_policy: str | None
    caller_arn: str | None
    resource_owner: str | None
    context: list[ContextSpec]
    actions: list[str]
    resources: list[str]
    caveat: CaveatSpec | None


@dataclass(frozen=True)
class ContextEntry:
    """A condition key and the values the simulator is to supply for it."""

    name: str
    values: tuple[str, ...]
    type: str


@dataclass(frozen=True)
class Caveat:
    """Why AWS's answer is not the last word, and where that is written.

    ``scope`` is ``exactness`` when the answer is right as far as it goes, so
    that soundness and completeness are still compared, and ``all`` when
    nothing is compared.
    """

    scope: str
    reason: str
    source: str


def _compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


# --------------------------------------------------------------------------
# Building blocks


REGION: Final = "us-east-1"
OTHER_REGION: Final = "eu-west-1"
ROLE_CALLER: Final = f"arn:aws:iam::{ACCOUNT}:role/oracle-caller"
USER_CALLER: Final = f"arn:aws:iam::{ACCOUNT}:user/oracle-caller"
BYSTANDER_ROLE: Final = f"arn:aws:iam::{ACCOUNT}:role/oracle-bystander"
BYSTANDER_USER: Final = f"arn:aws:iam::{ACCOUNT}:user/oracle-bystander"
OWNER: Final = f"arn:aws:iam::{ACCOUNT}:root"
FOREIGN_OWNER: Final = f"arn:aws:iam::{OTHER_ACCOUNT}:root"
VERSION_2012: Final = "2012-10-17"
VERSION_2008: Final = "2008-10-17"

SIMULATOR_REFERENCE: Final = (
    "https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-custom-policy.html"
)
KMS_KEY_POLICIES: Final = "https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html"
CROSS_ACCOUNT_LOGIC: Final = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/"
    "reference_policies_evaluation-logic-cross-account.html"
)

_ELEMENTS: Final = {
    "sid": "Sid",
    "principal": "Principal",
    "not_principal": "NotPrincipal",
    "action": "Action",
    "not_action": "NotAction",
    "resource": "Resource",
    "not_resource": "NotResource",
    "condition": "Condition",
}
_ELEMENT_ORDER: Final = (
    "Sid",
    "Effect",
    "Principal",
    "NotPrincipal",
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
    "Condition",
)


def _statement(effect: str, **elements: object) -> dict[str, object]:
    """A statement with its elements in one fixed order, whatever order they are given in."""
    named: dict[str, object] = {"Effect": effect}
    for key, value in elements.items():
        named[_ELEMENTS[key]] = value
    return {name: named[name] for name in _ELEMENT_ORDER if name in named}


def _allow(action: object, resource: object = "*", **more: object) -> dict[str, object]:
    return _statement("Allow", action=action, resource=resource, **more)


def _deny(action: object, resource: object = "*", **more: object) -> dict[str, object]:
    return _statement("Deny", action=action, resource=resource, **more)


def _policy(*statements: dict[str, object], version: str | None = VERSION_2012) -> str:
    """The text of a policy document; ``version=None`` leaves the element out."""
    document: dict[str, object] = {}
    if version is not None:
        document["Version"] = version
    document["Statement"] = list(statements)
    return _compact(document)


def _ctx(name: str, kind: str, *values: str) -> ContextEntry:
    return ContextEntry(name=name, values=values, type=kind)


def _s3(path: str) -> str:
    return f"arn:aws:s3:::{path}"


def _arn(service: str, resource: str, region: str = REGION, account: str = ACCOUNT) -> str:
    return f"arn:aws:{service}:{region}:{account}:{resource}"


@dataclass(frozen=True)
class _Kind:
    """A resource type: the actions asked about, the ARNs asked about, and for
    the generator a pool of resource patterns that hit and miss those ARNs."""

    name: str
    service: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    patterns: tuple[str, ...] = ()
    caveat: Caveat | None = None


_TRUST_CAVEAT: Final = Caveat(
    "exactness",
    "sts:AssumeRole also needs the trust policy of the target role to allow the caller. The "
    "simulator is given no trust policy and does not simulate resource-based policies of IAM "
    "roles, so it reports what the identity policies say on their own.",
    SIMULATOR_REFERENCE,
)
_KMS_CAVEAT: Final = Caveat(
    "exactness",
    "Unless the key policy explicitly allows it, IAM policies cannot allow access to a KMS key. "
    "The simulator is given no key policy, so it reports what the identity policies say on "
    "their own.",
    KMS_KEY_POLICIES,
)
_KEY_POLICY_CAVEAT: Final = Caveat(
    "all",
    "Unless the key policy explicitly allows it, IAM policies cannot allow access to a KMS key. "
    "Whether the simulator applies that rule to a ResourcePolicy is not documented, so its "
    "answer is recorded and not compared.",
    KMS_KEY_POLICIES,
)
_TRUST_POLICY_CAVEAT: Final = Caveat(
    "all",
    "Simulation of resource-based policies is not supported for IAM roles, so a trust policy "
    "passed as ResourcePolicy is not evaluated as one.",
    SIMULATOR_REFERENCE,
)
_CROSS_ACCOUNT_CAVEAT: Final = Caveat(
    "all",
    "The caller and the resource are in different accounts, where both sides have to allow the "
    "request. The evaluator declines cross-account evaluation (DECLINED in "
    "threatcode.iam.evaluate), so there is nothing to compare.",
    CROSS_ACCOUNT_LOGIC,
)

_DATA: Final = _s3("oracle-data/*")
_LOGS: Final = _s3("oracle-logs/*")

S3_OBJECT: Final = _Kind(
    "s3-object",
    "s3",
    ("s3:GetObject", "s3:PutObject", "s3:DeleteObject"),
    (
        _s3("oracle-data/reports/q1.csv"),
        _s3("oracle-data/reports/2026/q2.csv"),
        _s3("oracle-data/tmp/x"),
        _s3("oracle-logs/reports/q1.csv"),
        _s3("oracle-data-archive/reports/q1.csv"),
        _s3("oracle-data/a:b/c"),
    ),
    (
        "arn:aws:s3:::*",
        _DATA,
        _LOGS,
        _s3("oracle-data/reports/*"),
        _s3("oracle-*/reports/q?.csv"),
        _s3("oracle-data*"),
        "arn:aws:s3:*",
    ),
)
S3_BUCKET: Final = _Kind(
    "s3-bucket",
    "s3",
    ("s3:ListBucket", "s3:GetBucketLocation"),
    (_s3("oracle-data"), _s3("oracle-logs"), _s3("oracle-data-archive")),
)
_TABLE: Final = _arn("dynamodb", "table/orders")
DYNAMODB: Final = _Kind(
    "dynamodb",
    "dynamodb",
    ("dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"),
    (
        _TABLE,
        _arn("dynamodb", "table/orders-archive"),
        _arn("dynamodb", "table/customers"),
        _arn("dynamodb", "table/orders", region=OTHER_REGION),
        _arn("dynamodb", "table/orders", account=OTHER_ACCOUNT),
        _arn("dynamodb", "table/orders", region="us-west-2"),
    ),
    (
        _arn("dynamodb", "table/*"),
        _arn("dynamodb", "table/orders*"),
        "arn:aws:dynamodb:*:123456789012:table/orders",
        "arn:aws:dynamodb:us-east-1:*:table/*",
        "arn:aws:dynamodb:us-*:123456789012:table/order?",
        "arn:aws:dynamodb:*:*:table/customers",
        "arn:aws:dynamodb:*",
    ),
)
_FUNCTION: Final = _arn("lambda", "function")
LAMBDA: Final = _Kind(
    "lambda",
    "lambda",
    ("lambda:InvokeFunction", "lambda:GetFunction", "lambda:UpdateFunctionCode"),
    (
        f"{_FUNCTION}:billing",
        f"{_FUNCTION}:billing-export",
        f"{_FUNCTION}:billing:prod",
        _arn("lambda", "function:billing", region=OTHER_REGION),
        _arn("lambda", "function:billing", account=OTHER_ACCOUNT),
        f"{_FUNCTION}:audit",
    ),
    (
        f"{_FUNCTION}:*",
        f"{_FUNCTION}:billing*",
        f"{_FUNCTION}:billing:*",
        f"{_FUNCTION}:audit",
        "arn:aws:lambda:*:123456789012:function:billing",
        "arn:aws:lambda:us-east-1:*:function:b*g",
        "arn:aws:lambda:*",
    ),
)
_QUEUES: Final = f"arn:aws:sqs:{REGION}:{ACCOUNT}"
SQS: Final = _Kind(
    "sqs",
    "sqs",
    ("sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage"),
    (
        f"{_QUEUES}:jobs",
        f"{_QUEUES}:jobs-dead",
        _arn("sqs", "jobs", region=OTHER_REGION),
        _arn("sqs", "jobs", account=OTHER_ACCOUNT),
        f"{_QUEUES}:jobs.fifo",
    ),
    (
        f"{_QUEUES}:*",
        f"{_QUEUES}:jobs*",
        f"{_QUEUES}:job?",
        "arn:aws:sqs:*:123456789012:jobs",
        "arn:aws:sqs:us-east-1:*:jobs-dead",
        "arn:aws:sqs:*",
    ),
)
_SECRET: Final = _arn("secretsmanager", "secret")
SECRETS: Final = _Kind(
    "secrets",
    "secretsmanager",
    (
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret",
        "secretsmanager:PutSecretValue",
    ),
    (
        f"{_SECRET}:prod/db-AbCdEf",
        f"{_SECRET}:prod/api-GhIjKl",
        f"{_SECRET}:dev/db-MnOpQr",
        _arn("secretsmanager", "secret:prod/db-AbCdEf", region=OTHER_REGION),
        f"{_SECRET}:prod/db-replica-StUvWx",
    ),
    (
        f"{_SECRET}:*",
        f"{_SECRET}:prod/*",
        f"{_SECRET}:prod/db-??????",
        f"{_SECRET}:*/db-*",
        "arn:aws:secretsmanager:*:123456789012:secret:prod/db-*",
        "arn:aws:secretsmanager:*",
    ),
)
_REPOSITORY: Final = _arn("ecr", "repository")
ECR: Final = _Kind(
    "ecr",
    "ecr",
    ("ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:PutImage"),
    (
        f"{_REPOSITORY}/agent-a",
        f"{_REPOSITORY}/agent-b",
        f"{_REPOSITORY}/team/agent-a",
        _arn("ecr", "repository/agent-a", account=OTHER_ACCOUNT),
    ),
    (
        f"{_REPOSITORY}/*",
        f"{_REPOSITORY}/agent-?",
        f"{_REPOSITORY}/team/*",
        "arn:aws:ecr:*:*:repository/agent-a",
        "arn:aws:ecr:*",
    ),
)
_ROLES: Final = f"arn:aws:iam::{ACCOUNT}"
_ROLE_ARNS: Final = (
    f"{_ROLES}:role/agent-a",
    f"{_ROLES}:role/agent-b",
    f"{_ROLES}:role/service/agent-a",
    f"arn:aws:iam::{OTHER_ACCOUNT}:role/agent-a",
    f"{_ROLES}:role/agent-a-admin",
)
IAM_ROLE: Final = _Kind(
    "iam-role",
    "iam",
    ("iam:PassRole", "iam:GetRole", "iam:UpdateAssumeRolePolicy"),
    _ROLE_ARNS,
    (
        f"{_ROLES}:role/*",
        f"{_ROLES}:role/agent-?",
        f"{_ROLES}:role/service/*",
        "arn:aws:iam::*:role/agent-a",
        "arn:aws:iam:*",
    ),
)
STS_ROLE: Final = _Kind(
    "sts-role", "sts", ("sts:AssumeRole",), _ROLE_ARNS, IAM_ROLE.patterns, caveat=_TRUST_CAVEAT
)
_KEY: Final = _arn("kms", "key/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
KMS_KEY: Final = _Kind(
    "kms",
    "kms",
    ("kms:Decrypt", "kms:GenerateDataKey"),
    (
        _KEY,
        _arn("kms", "key/5f6e7d8c-9b0a-4c1d-8e2f-3a4b5c6d7e8f"),
        _arn("kms", "key/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", region=OTHER_REGION),
    ),
    (_arn("kms", "key/*"), "arn:aws:kms:*:123456789012:key/0a1b*", "arn:aws:kms:*"),
    caveat=_KMS_CAVEAT,
)
_AGENTCORE: Final = "bedrock-agentcore"
_AGENTS: Final = f"arn:aws:{_AGENTCORE}:{REGION}:{ACCOUNT}"
_RUNTIME_A: Final = f"{_AGENTS}:runtime/agent_a-AbCdEf1234"
_MEMORY_A: Final = f"{_AGENTS}:memory/agent_a_mem-AbCdEf1234"
AC_RUNTIME: Final = _Kind(
    "ac-runtime",
    _AGENTCORE,
    (
        f"{_AGENTCORE}:InvokeAgentRuntime",
        f"{_AGENTCORE}:InvokeAgentRuntimeCommand",
        # Like the two above, an action for a runtime and for one of its endpoints
        f"{_AGENTCORE}:GetAgentRuntimeEndpoint",
    ),
    (
        _RUNTIME_A,
        f"{_AGENTS}:runtime/agent_b-GhIjKl5678",
        f"{_RUNTIME_A}/runtime-endpoint/DEFAULT",
        _arn(_AGENTCORE, "runtime/agent_a-AbCdEf1234", region=OTHER_REGION),
        _arn(_AGENTCORE, "runtime/agent_a-AbCdEf1234", account=OTHER_ACCOUNT),
    ),
    (
        f"{_AGENTS}:runtime/*",
        f"{_AGENTS}:runtime/agent_a-*",
        f"{_AGENTS}:runtime/agent_?-*",
        "arn:aws:bedrock-agentcore:*:123456789012:runtime/agent_b-GhIjKl5678",
        "arn:aws:bedrock-agentcore:*",
    ),
)
AC_MEMORY: Final = _Kind(
    "ac-memory",
    _AGENTCORE,
    (
        f"{_AGENTCORE}:GetMemory",
        f"{_AGENTCORE}:RetrieveMemoryRecords",
        f"{_AGENTCORE}:ListEvents",
        f"{_AGENTCORE}:CreateEvent",
    ),
    (
        _MEMORY_A,
        f"{_AGENTS}:memory/agent_b_mem-GhIjKl5678",
        _arn(_AGENTCORE, "memory/agent_a_mem-AbCdEf1234", account=OTHER_ACCOUNT),
    ),
    (
        f"{_AGENTS}:memory/*",
        f"{_AGENTS}:memory/agent_a_mem-*",
        "arn:aws:bedrock-agentcore:us-east-1:*:memory/agent_?_mem-*",
        "arn:aws:bedrock-agentcore:*",
    ),
)
AC_INTERPRETER: Final = _Kind(
    "ac-interpreter",
    _AGENTCORE,
    (f"{_AGENTCORE}:InvokeCodeInterpreter", f"{_AGENTCORE}:StartCodeInterpreterSession"),
    (
        f"arn:aws:{_AGENTCORE}:{REGION}:aws:code-interpreter/aws.codeinterpreter.v1",
        f"{_AGENTS}:code-interpreter-custom/tools-AbCdEf1234",
        f"{_AGENTS}:code-interpreter-custom/other-GhIjKl5678",
    ),
)
_DIRECTORY: Final = f"{_AGENTS}:workload-identity-directory/default"
AC_IDENTITY: Final = _Kind(
    "ac-identity",
    _AGENTCORE,
    (f"{_AGENTCORE}:GetWorkloadAccessToken", f"{_AGENTCORE}:GetWorkloadAccessTokenForUserId"),
    (
        _DIRECTORY,
        f"{_DIRECTORY}/workload-identity/agent_a",
        f"{_DIRECTORY}/workload-identity/agent_b",
    ),
)

_FULL_KINDS: Final = (S3_OBJECT, DYNAMODB, LAMBDA, IAM_ROLE)
_BRIEF_KINDS: Final = (
    S3_BUCKET,
    SQS,
    SECRETS,
    ECR,
    STS_ROLE,
    KMS_KEY,
    AC_RUNTIME,
    AC_MEMORY,
    AC_INTERPRETER,
    AC_IDENTITY,
)
# An identity policy that grants nothing any case asks about. The simulator
# needs at least one identity policy even when a case is about another policy.
_IDLE: Final = _policy(_allow("ec2:DescribeRegions"))


class _Corpus:
    """Collects cases in the order they are added.

    Nothing is checked here. ``record_iam_oracle.py generate`` holds every case
    to the rules of the file format and of the simulator's request shape, and
    refuses a duplicate id.
    """

    def __init__(self) -> None:
        self.cases: list[CaseSpec] = []

    def add(
        self,
        case_id: str,
        features: Sequence[str],
        identity: Sequence[str],
        actions: Sequence[str],
        resources: Sequence[str],
        *,
        note: str = "",
        boundary: str | None = None,
        resource_policy: str | None = None,
        caller_arn: str | None = None,
        resource_owner: str | None = None,
        context: Sequence[ContextEntry] = (),
        caveat: Caveat | None = None,
    ) -> None:
        tags = set(features)
        for present, tag in (
            (caveat is not None, "caveat"),
            (boundary is not None, "boundary"),
            (resource_policy is not None, "resource-policy"),
            (bool(context), "context"),
            (caller_arn is not None and ":user/" in caller_arn, "user-caller"),
        ):
            if present:
                tags.add(tag)
        unknown = sorted(tags.difference(FEATURES))
        if unknown:
            raise ValueError(f"{case_id}: not in FEATURES: {', '.join(unknown)}")
        self.cases.append(
            {
                "id": case_id,
                "features": [feature for feature in FEATURES if feature in tags],
                "note": note,
                "identity": list(identity),
                "boundary": boundary,
                "resource_policy": resource_policy,
                "caller_arn": caller_arn,
                "resource_owner": resource_owner,
                "context": [
                    {"name": entry.name, "values": list(entry.values), "type": entry.type}
                    for entry in context
                ],
                "actions": list(actions),
                "resources": list(resources),
                "caveat": (
                    None
                    if caveat is None
                    else {"scope": caveat.scope, "reason": caveat.reason, "source": caveat.source}
                ),
            }
        )

    def probe(
        self,
        case_id: str,
        features: Sequence[str],
        identity: Sequence[str],
        kind: _Kind,
        *,
        note: str = "",
        boundary: str | None = None,
        context: Sequence[ContextEntry] = (),
    ) -> None:
        """Add a case that asks about every action of a kind on every one of its ARNs."""
        self.add(
            case_id,
            features,
            identity,
            kind.actions,
            kind.resources,
            note=note,
            boundary=boundary,
            context=context,
            caveat=kind.caveat,
        )


# --------------------------------------------------------------------------
# Hand-written cases


def _basic_cases(corpus: _Corpus) -> None:
    """Allow, Deny and how they combine, for every kind of resource."""
    for kind in _FULL_KINDS + _BRIEF_KINDS:
        first, last = kind.actions[0], kind.actions[-1]
        one, two = kind.resources[0], kind.resources[1]
        service = f"{kind.service}:*"
        scenarios: list[tuple[str, tuple[str, ...], list[str], str]] = [
            ("allow-one", ("allow",), [_policy(_allow(first, one))], "one action, one ARN"),
            (
                "allow-then-deny",
                ("allow", "deny"),
                [_policy(_allow(service), _deny(first, one))],
                "a Deny carves one request out of a service-wide Allow",
            ),
            (
                "deny-wider",
                ("allow", "deny"),
                [_policy(_allow(first, one), _deny(service))],
                "a service-wide Deny covers the only Allow",
            ),
        ]
        if kind in _FULL_KINDS:
            scenarios += [
                ("allow-service", ("allow",), [_policy(_allow(service))], "service:* on *"),
                ("allow-everything", ("allow",), [_policy(_allow("*"))], "* on *"),
                ("deny-only", ("deny",), [_policy(_deny(first))], "a Deny with no Allow"),
                (
                    "deny-other-policy",
                    ("allow", "deny"),
                    [_policy(_allow(service)), _policy(_deny(last))],
                    "the Deny sits in a second policy",
                ),
                (
                    "two-statements",
                    ("allow",),
                    [_policy(_allow(first, one), _allow(last, two))],
                    "two Allows with different scopes",
                ),
                (
                    "lists",
                    ("allow",),
                    [_policy(_allow([first, last], [one, two]))],
                    "Action and Resource as lists",
                ),
                (
                    "deny-list",
                    ("allow", "deny"),
                    [_policy(_allow("*"), _deny([first], [one, two]))],
                    "a Deny over a list of ARNs",
                ),
            ]
        for slug, features, identity, note in scenarios:
            corpus.probe(f"basic-{kind.name}-{slug}", features, identity, kind, note=note)


def _structure_cases(corpus: _Corpus) -> None:
    """Several statements and policies, optional elements, and the resource ``*``."""
    get, put, delete = S3_OBJECT.actions
    reports = _s3("oracle-data/reports/*")
    table: list[tuple[str, tuple[str, ...], list[str], str]] = [
        (
            "statement-object",
            ("structure",),
            [_compact({"Version": VERSION_2012, "Statement": _allow(get, _DATA)})],
            "Statement is one object, not a list",
        ),
        (
            "with-sids",
            ("structure",),
            [_policy(_allow(get, _DATA, sid="ReadData"), _deny(put, _LOGS, sid="NoLogWrites"))],
            "statements carry a Sid",
        ),
        (
            "with-id",
            ("structure",),
            [
                _compact(
                    {"Version": VERSION_2012, "Id": "oracle", "Statement": [_allow(get, _DATA)]}
                )
            ],
            "the document carries an Id",
        ),
        (
            "three-policies",
            ("structure", "deny"),
            [_policy(_allow(get, _DATA)), _policy(_allow(put, _LOGS)), _policy(_deny(delete))],
            "two Allows and a Deny in three policies",
        ),
        (
            "deny-first-policy",
            ("structure", "deny"),
            [_policy(_deny(get, _DATA)), _policy(_allow("s3:*"))],
            "the Deny comes before the Allow",
        ),
        (
            "duplicate-statements",
            ("structure",),
            [_policy(_allow(get, _DATA), _allow(get, _DATA))],
            "the same Allow twice",
        ),
        (
            "allow-and-deny-identical",
            ("structure", "deny"),
            [_policy(_allow(get, _DATA), _deny(get, _DATA))],
            "an Allow and a Deny with the same scope",
        ),
        (
            "many-statements",
            ("structure", "deny"),
            [
                _policy(
                    _allow(get, reports),
                    _allow(put, _s3("oracle-data/tmp/*")),
                    _allow(delete, _s3("oracle-data/tmp/*")),
                    _allow(get, _LOGS),
                    _deny(delete, _s3("oracle-data/tmp/x")),
                    _allow(put, _s3("oracle-data-archive/*")),
                )
            ],
            "six statements with different scopes",
        ),
        (
            "overlapping-allows",
            ("structure",),
            [_policy(_allow(get, _DATA)), _policy(_allow("s3:*", reports))],
            "two policies whose Allows overlap",
        ),
        (
            "no-version",
            ("structure", "version-2008"),
            [_policy(_allow(get, _DATA), version=None)],
            "no Version element",
        ),
        (
            "version-2008",
            ("structure", "version-2008"),
            [_policy(_allow(get, _DATA), version=VERSION_2008)],
            "Version 2008-10-17",
        ),
    ]
    for slug, features, identity, note in table:
        corpus.probe(f"structure-{slug}", features, identity, S3_OBJECT, note=note)

    everything: list[tuple[str, str, list[str], str]] = [
        (
            "ecr-token",
            "ecr:GetAuthorizationToken",
            [_policy(_allow("ecr:GetAuthorizationToken"))],
            "an action without a resource type",
        ),
        (
            "s3-list-all",
            "s3:ListAllMyBuckets",
            [_policy(_allow("s3:ListAllMyBuckets"))],
            "an action without a resource type",
        ),
        (
            "sts-identity",
            "sts:GetCallerIdentity",
            [_policy(_allow("sts:GetCallerIdentity"))],
            "an action without a resource type",
        ),
        ("wide-policy", get, [_policy(_allow(get))], "Resource * asked about as *"),
        ("scoped-policy", get, [_policy(_allow(get, _DATA))], "a scoped Allow asked about as *"),
        (
            "scoped-deny",
            get,
            [_policy(_allow("s3:*"), _deny(get, _DATA))],
            "a scoped Deny asked about as *",
        ),
    ]
    for slug, action, identity, note in everything:
        corpus.add(f"structure-star-{slug}", ("structure",), identity, (action,), ("*",), note=note)


_S3_ACTION_PROBES: Final = (
    "s3:GetObject",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:GetObjectVersion",
    "s3:GetObjectAcl",
)
# (pattern, True when the point of the row is letter case)
_S3_ACTION_PATTERNS: Final = (
    ("s3:*", False),
    ("s3:Get*", False),
    ("s3:*Object", False),
    ("s3:?etObject", False),
    ("s3:GetObjec?", False),
    ("s3:GetObject*", False),
    ("s3:GetObject?*", False),
    ("s3:Get*t", False),
    ("s3:G*O*t", False),
    ("s3:???Object", False),
    ("s3:????Object", False),
    ("s3:*Object*", False),
    ("s3:**", False),
    ("s3:*?", False),
    ("*", False),
    ("*:*", False),
    ("*:GetObject", False),
    ("*GetObject", False),
    ("*Object", False),
    ("s*:GetObject", False),
    ("s?:GetObject", False),
    ("?3:GetObject", False),
    ("s3*", False),
    ("s3:GetObject", True),
    ("S3:GetObject", True),
    ("s3:getobject", True),
    ("s3:GETOBJECT", True),
    ("S3:GETOBJECT", True),
    ("s3:GeT*", True),
    ("S3:*", True),
)
_S3_DENY_PATTERNS: Final = ("s3:Get*", "S3:GETOBJECT", "s3:?etObject", "*:GetObject", "s3:*Object")
_NOT_ACTIONS: Final[tuple[object, ...]] = (
    "s3:GetObject",
    "s3:Get*",
    "s3:*",
    ["s3:GetObject", "s3:PutObject"],
    "iam:*",
    "S3:GETOBJECT",
    "s3:?etObject",
    "*",
)
_OTHER_ACTION_PATTERNS: Final = (
    (
        IAM_ROLE,
        (
            ("iam:Pass*", False),
            ("iam:*Role", False),
            ("iam:?assRole", False),
            ("iam:Get*", False),
            ("iam:*Policy", False),
            ("*:PassRole", False),
            ("IAM:PASSROLE", True),
            ("iam:passrole", True),
        ),
    ),
    (
        LAMBDA,
        (
            ("lambda:Invoke*", False),
            ("lambda:*Function*", False),
            ("lambda:*Function", False),
            ("lambda:Get*", False),
            ("lambda:Update*Code", False),
            ("Lambda:invokefunction", True),
        ),
    ),
    (
        AC_RUNTIME,
        (
            ("bedrock-agentcore:Invoke*", False),
            ("bedrock-agentcore:InvokeAgentRuntime*", False),
            ("bedrock-agentcore:InvokeAgentRuntim?", False),
            ("bedrock-agentcore:*AgentRuntime", False),
            ("Bedrock-AgentCore:InvokeAgentRuntime", True),
        ),
    ),
)


def _action_cases(corpus: _Corpus) -> None:
    """Action and NotAction: wildcards in every place, and letter case."""
    resources = (S3_OBJECT.resources[0], S3_OBJECT.resources[3])
    for number, (pattern, about_case) in enumerate(_S3_ACTION_PATTERNS, 1):
        features = ["action", "action-case" if about_case else "action-wildcard"]
        corpus.add(
            f"action-s3-allow-{number:02d}",
            features,
            [_policy(_allow(pattern))],
            _S3_ACTION_PROBES,
            resources,
            note=f"Allow {pattern}",
        )
    for number, pattern in enumerate(_S3_DENY_PATTERNS, 1):
        corpus.add(
            f"action-s3-deny-{number:02d}",
            ("action", "action-wildcard", "deny"),
            [_policy(_allow("s3:*"), _deny(pattern))],
            _S3_ACTION_PROBES,
            resources,
            note=f"Allow s3:*, Deny {pattern}",
        )
    for number, excluded in enumerate(_NOT_ACTIONS, 1):
        corpus.add(
            f"action-s3-not-action-allow-{number:02d}",
            ("action", "not-action"),
            [_policy(_statement("Allow", not_action=excluded, resource="*"))],
            _S3_ACTION_PROBES,
            resources,
            note=f"Allow NotAction {_compact(excluded)}",
        )
    for number, excluded in enumerate(_NOT_ACTIONS[:5], 1):
        corpus.add(
            f"action-s3-not-action-deny-{number:02d}",
            ("action", "not-action", "deny"),
            [_policy(_allow("*"), _statement("Deny", not_action=excluded, resource="*"))],
            _S3_ACTION_PROBES,
            resources,
            note=f"Allow *, Deny NotAction {_compact(excluded)}",
        )
    scoped = _statement("Allow", not_action="s3:DeleteObject", resource=_DATA)
    corpus.probe(
        "action-s3-not-action-scoped",
        ("action", "not-action"),
        [_policy(scoped)],
        S3_OBJECT,
        note="Allow NotAction on a scoped Resource",
    )
    corpus.probe(
        "action-s3-not-action-scoped-deny",
        ("action", "not-action", "deny"),
        [_policy(_allow("s3:*"), _statement("Deny", not_action="s3:GetObject", resource=_LOGS))],
        S3_OBJECT,
        note="Deny NotAction on a scoped Resource",
    )
    for kind, patterns in _OTHER_ACTION_PATTERNS:
        for number, (pattern, about_case) in enumerate(patterns, 1):
            corpus.probe(
                f"action-{kind.name}-{number:02d}",
                ("action", "action-case" if about_case else "action-wildcard"),
                [_policy(_allow(pattern))],
                kind,
                note=f"Allow {pattern}",
            )


_S3_ARN_PATTERNS: Final = (
    "*",
    "arn:aws:s3:::*",
    "arn:aws:s3:::oracle-data/*",
    "arn:aws:s3:::oracle-data/reports/*",
    "arn:aws:s3:::oracle-data/reports/q1.csv",
    "arn:aws:s3:::oracle-data*",
    "arn:aws:s3:::oracle-*/reports/q1.csv",
    "arn:aws:s3:::*/reports/*",
    "arn:aws:s3:::oracle-data/*/q?.csv",
    "arn:aws:s3:::oracle-data/reports/q?.csv",
    "arn:aws:s3:::oracle-data/reports/q1.cs?",
    "arn:aws:s3:::oracle-data/reports/??.csv",
    "arn:aws:s3:::oracle-data/*.csv",
    "arn:aws:s3:::*.csv",
    "arn:aws:s3:::oracle-data/a?b/c",
    "arn:aws:s3:::oracle-data/a*c",
    "arn:aws:s3:::oracle-????/*",
    "arn:aws:s3:::oracle-data/",
    "arn:aws:s3:::oracle-data",
    "arn:aws:s3:::*/*",
    "arn:aws:s3:::?*",
    # Short ARNs: a wildcard that ends a segment stands for the segments after it
    "arn:aws:s3:*",
    "arn:aws:s3*",
    "arn:aws:*",
    "arn:aws*",
    "arn:*",
    "arn*",
    "a*",
    "arn:aws:s3::*",
    # Wildcards in the region and account segments, which are empty for S3
    "arn:aws:s3:*:*:*",
    "arn:aws:s3:*:*:oracle-data/*",
    "arn:aws:s3:*::oracle-data/*",
    "arn:aws:s3::*:oracle-data/*",
    "arn:aws:s3:?::oracle-data/*",
    "arn:aws:s3:us-east-1:123456789012:oracle-data/*",
    # Wildcards in the service and partition segments
    "arn:aws:*:::oracle-data/*",
    "arn:aws:s?:::oracle-data/*",
    "arn:aws:??:::oracle-data/*",
    "arn:aws:s3?::oracle-data/*",
    "arn:*:s3:::oracle-data/*",
    "arn:aw?:s3:::oracle-data/*",
    "arn:aws*:s3:::oracle-data/*",
    "arn:a*s:s3:::oracle-data/*",
    "?rn:aws:s3:::oracle-data/*",
    # Patterns that do not start with the ARN prefix
    "*:oracle-data/reports/q1.csv",
    "*oracle-data/reports/q1.csv",
    "*/reports/q1.csv",
    "*q1.csv",
    # Letter case
    "arn:aws:s3:::Oracle-Data/*",
    "ARN:AWS:S3:::oracle-data/*",
    "arn:aws:S3:::oracle-data/*",
)
_DYNAMODB_ARN_PATTERNS: Final = (
    "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
    "arn:aws:dynamodb:us-east-1:123456789012:table/*",
    "arn:aws:dynamodb:us-east-1:123456789012:table/orders*",
    "arn:aws:dynamodb:us-east-1:123456789012:table/order?",
    "arn:aws:dynamodb:us-east-1:123456789012:*",
    "arn:aws:dynamodb:us-east-1:123456789012:t*",
    "arn:aws:dynamodb:us-east-1:123456789012:*/orders",
    "arn:aws:dynamodb:us-east-1:123456789012:table?orders",
    "arn:aws:dynamodb:us-east-1:123456789012:table/Orders",
    # Whole segments as wildcards
    "arn:aws:dynamodb:*:123456789012:table/orders",
    "arn:aws:dynamodb:us-east-1:*:table/orders",
    "arn:aws:dynamodb:*:*:table/orders",
    "arn:aws:dynamodb:*:*:table/*",
    "arn:aws:dynamodb:*:*:*",
    # Wildcards inside the region segment
    "arn:aws:dynamodb:us-*:123456789012:table/orders",
    "arn:aws:dynamodb:us-*-1:123456789012:table/orders",
    "arn:aws:dynamodb:*east-1:123456789012:table/orders",
    "arn:aws:dynamodb:*-1:123456789012:table/orders",
    "arn:aws:dynamodb:us-east-?:123456789012:table/orders",
    "arn:aws:dynamodb:us-????-1:123456789012:table/orders",
    "arn:aws:dynamodb:??-east-1:123456789012:table/orders",
    "arn:aws:dynamodb:?????????:123456789012:table/orders",
    # Wildcards inside the account segment
    "arn:aws:dynamodb:us-east-1:12345678901?:table/orders",
    "arn:aws:dynamodb:us-east-1:?23456789012:table/orders",
    "arn:aws:dynamodb:us-east-1:1234*:table/orders",
    "arn:aws:dynamodb:us-east-1:*9012:table/orders",
    "arn:aws:dynamodb:us-east-1:1*2:table/orders",
    "arn:aws:dynamodb:us-east-1:????????????:table/orders",
    # A * that ends a segment and has to reach past a colon to match
    "arn:aws:dynamodb:us-*:table/orders",
    "arn:aws:dynamodb:*:table/orders",
    "arn:aws:dynamodb:us-east-1*:table/orders",
    "arn:aws:*:table/orders",
    "arn:*:table/orders",
    "arn:aws:dynamodb:us-east-1:*",
    "arn:aws:dynamodb:*",
    # A wildcard in the middle of a segment, where a colon would have to be matched
    "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
    "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
    "arn:aws:dynamodb:us-*123456789012:table/orders",
    "arn:aws:dynamodb*us-east-1:123456789012:table/orders",
    "arn:aws:dynamodb:us-east-1:123456789012?table/orders",
    "arn:aws:dynamodb:us-east-1:123456789012*table/orders",
    "arn:aws:dynamodb:us-east-1:1234*table/orders",
    "arn:aws:dynamodb:*table/orders",
    "arn:aws:dynamodb:*/orders",
    # Empty segments
    "arn:aws:dynamodb::123456789012:table/orders",
    "arn:aws:dynamodb:us-east-1::table/orders",
    "arn:aws:dynamodb:::table/orders",
)
_LAMBDA_ARN_PATTERNS: Final = (
    # The resource part of a function ARN holds colons of its own
    f"{_FUNCTION}:billing",
    f"{_FUNCTION}:*",
    f"{_FUNCTION}:billing*",
    f"{_FUNCTION}:billing:*",
    f"{_FUNCTION}:billing?prod",
    f"{_FUNCTION}:billing:????",
    f"{_FUNCTION}:billing?*",
    f"{_FUNCTION}?billing",
    f"{_FUNCTION}*billing",
    f"{_FUNCTION}*",
    f"{_FUNCTION}:*:prod",
    f"{_FUNCTION}:b*g",
    f"{_FUNCTION}:b*g:*",
    f"{_FUNCTION}:Billing",
    "arn:aws:lambda:us-east-1:123456789012:*:billing",
    "arn:aws:lambda:us-east-1:123456789012:*billing",
    "arn:aws:lambda:us-east-1:123456789012:*",
    "arn:aws:lambda:*:*:function:billing",
    "arn:aws:lambda:*:function:billing",
    "arn:aws:lambda:us-east-1:*:billing",
    "arn:aws:lambda:us-east-1:*billing",
    "arn:aws:lambda:us-east-1:*:function:*",
    "arn:aws:lambda:*:function:*",
)
_SQS_ARN_PATTERNS: Final = (
    f"{_QUEUES}:jobs",
    f"{_QUEUES}:jobs*",
    f"{_QUEUES}:*",
    f"{_QUEUES}:job?",
    f"{_QUEUES}:jobs?*",
    f"{_QUEUES}:*jobs",
    "arn:aws:sqs:*:123456789012:jobs",
    "arn:aws:sqs:us-east-1:*:jobs",
    "arn:aws:sqs:*:*:*",
    "arn:aws:sqs:*:jobs",
    "arn:aws:sqs:*jobs",
)
_SECRET_ARN_PATTERNS: Final = (
    f"{_SECRET}:prod/db-AbCdEf",
    f"{_SECRET}:prod/*",
    f"{_SECRET}:prod/db-*",
    f"{_SECRET}:prod/db-??????",
    f"{_SECRET}:prod/db*",
    f"{_SECRET}:*/db-*",
    f"{_SECRET}:*",
    f"{_SECRET}*",
    "arn:aws:secretsmanager:us-east-1:123456789012:*",
    "arn:aws:secretsmanager:*:123456789012:secret:prod/db-*",
)
_ROLE_ARN_PATTERNS: Final = (
    # IAM ARNs have an empty region segment
    f"{_ROLES}:role/agent-a",
    f"{_ROLES}:role/*",
    f"{_ROLES}:role/agent-?",
    f"{_ROLES}:role/agent-a*",
    f"{_ROLES}:role/*/agent-a",
    f"{_ROLES}:role/*agent-a",
    f"{_ROLES}:*",
    f"{_ROLES}:r*",
    "arn:aws:iam::*:role/agent-a",
    "arn:aws:iam::*:role/*",
    "arn:aws:iam:*:123456789012:role/agent-a",
    "arn:aws:iam:?:123456789012:role/agent-a",
    "arn:aws:iam:*:role/agent-a",
    "arn:aws:iam::*",
    "arn:aws:iam:*",
)
_ECR_ARN_PATTERNS: Final = (
    f"{_REPOSITORY}/*",
    f"{_REPOSITORY}/agent-a",
    f"{_REPOSITORY}/agent-?",
    f"{_REPOSITORY}/*/agent-a",
    "arn:aws:ecr:*:*:repository/*",
    "arn:aws:ecr:us-east-1:123456789012:*",
)
_KMS_ARN_PATTERNS: Final = (
    _KEY,
    _arn("kms", "key/*"),
    "arn:aws:kms:*:123456789012:key/*",
    "*",
)
_ARN_TABLES: Final = (
    (S3_OBJECT, _S3_ARN_PATTERNS),
    (DYNAMODB, _DYNAMODB_ARN_PATTERNS),
    (LAMBDA, _LAMBDA_ARN_PATTERNS),
    (SQS, _SQS_ARN_PATTERNS),
    (SECRETS, _SECRET_ARN_PATTERNS),
    (IAM_ROLE, _ROLE_ARN_PATTERNS),
    (ECR, _ECR_ARN_PATTERNS),
    (KMS_KEY, _KMS_ARN_PATTERNS),
)


def _arn_cases(corpus: _Corpus) -> None:
    """Resource patterns: a wildcard in every position of an ARN."""
    for kind, patterns in _ARN_TABLES:
        actions = kind.actions[:2]
        for number, pattern in enumerate(patterns, 1):
            features = ["arn"]
            if "*" in pattern or "?" in pattern:
                features.append("arn-wildcard")
            if pattern != "*" and pattern.count(":") < 5:
                features.append("short-arn")
            corpus.add(
                f"arn-{kind.name}-{number:02d}",
                features,
                [_policy(_allow(list(actions), pattern))],
                actions,
                kind.resources,
                note=f"Allow on {pattern}",
                caveat=kind.caveat,
            )


def _not_resource_cases(corpus: _Corpus) -> None:
    """NotResource with Allow and with Deny."""
    get, put, delete = S3_OBJECT.actions
    first = S3_OBJECT.resources[0]
    excluded: tuple[object, ...] = (
        _LOGS,
        _s3("oracle-data/reports/*"),
        "*",
        "arn:aws:s3:::*",
        [_LOGS, _s3("oracle-data-archive/*")],
        first,
        "arn:aws:s3:*",
        _s3("oracle-data/a?b/c"),
    )
    for number, scope in enumerate(excluded, 1):
        corpus.probe(
            f"not-resource-s3-allow-{number:02d}",
            ("not-resource",),
            [_policy(_statement("Allow", action=[get, put], not_resource=scope))],
            S3_OBJECT,
            note=f"Allow NotResource {_compact(scope)}",
        )
    for number, scope in enumerate(excluded[:5], 1):
        corpus.probe(
            f"not-resource-s3-deny-{number:02d}",
            ("not-resource", "deny"),
            [_policy(_allow("s3:*"), _statement("Deny", action=[get, delete], not_resource=scope))],
            S3_OBJECT,
            note=f"Allow s3:*, Deny NotResource {_compact(scope)}",
        )
    corpus.probe(
        "not-resource-s3-with-not-action",
        ("not-resource", "not-action"),
        [_policy(_statement("Allow", not_action=delete, not_resource=_LOGS))],
        S3_OBJECT,
        note="Allow NotAction NotResource",
    )
    corpus.probe(
        "not-resource-s3-scoped-allow-and-deny",
        ("not-resource", "deny"),
        [_policy(_allow(get, _DATA), _statement("Deny", action=get, not_resource=_DATA))],
        S3_OBJECT,
        note="an Allow on a scope and a Deny on everything outside it",
    )
    tables: tuple[object, ...] = (
        "arn:aws:dynamodb:us-east-1:*:table/orders",
        "arn:aws:dynamodb:*:123456789012:table/*",
        "arn:aws:dynamodb:us-*:table/orders",
        "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
    )
    for number, scope in enumerate(tables, 1):
        corpus.probe(
            f"not-resource-dynamodb-allow-{number:02d}",
            ("not-resource", "arn-wildcard"),
            [_policy(_statement("Allow", action="dynamodb:*", not_resource=scope))],
            DYNAMODB,
            note=f"Allow NotResource {_compact(scope)}",
        )
        corpus.probe(
            f"not-resource-dynamodb-deny-{number:02d}",
            ("not-resource", "arn-wildcard", "deny"),
            [
                _policy(
                    _allow("dynamodb:*"),
                    _statement("Deny", action="dynamodb:*", not_resource=scope),
                )
            ],
            DYNAMODB,
            note=f"Allow dynamodb:*, Deny NotResource {_compact(scope)}",
        )


_MFA: Final[dict[str, object]] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
_MFA_PRESENT: Final = (_ctx("aws:MultiFactorAuthPresent", "boolean", "true"),)


def _boundary_cases(corpus: _Corpus) -> None:
    """A permissions boundary under the identity policies."""
    for kind in (S3_OBJECT, DYNAMODB, IAM_ROLE):
        first, second = kind.actions[0], kind.actions[1]
        one, two = kind.resources[0], kind.resources[1]
        service = f"{kind.service}:*"
        not_second = _statement("Allow", not_action=second, resource="*")
        not_two = _statement("Allow", action=service, not_resource=two)
        scenarios: tuple[tuple[str, list[str], str, str], ...] = (
            ("narrow-action", [_policy(_allow(service))], _policy(_allow(first)), "one action"),
            ("narrow-resource", [_policy(_allow(service))], _policy(_allow(service, one)), "ARN"),
            ("wide", [_policy(_allow(first, one))], _policy(_allow("*")), "allows everything"),
            (
                "deny",
                [_policy(_allow(service))],
                _policy(_allow("*"), _deny(first)),
                "holds an explicit Deny",
            ),
            ("other-service", [_policy(_allow(service))], _policy(_allow("ec2:*")), "no overlap"),
            (
                "identity-deny",
                [_policy(_allow(service), _deny(second))],
                _policy(_allow("*")),
                "allows everything while the identity policy denies",
            ),
            ("not-action", [_policy(_allow(service))], _policy(not_second), "Allow NotAction"),
            ("not-resource", [_policy(_allow(service))], _policy(not_two), "Allow NotResource"),
            ("alone", [_IDLE], _policy(_allow(service)), "allows what no identity policy does"),
            ("both-exact", [_policy(_allow(first, one))], _policy(_allow(first, one)), "the same"),
        )
        for slug, identity, boundary, note in scenarios:
            corpus.probe(
                f"boundary-{kind.name}-{slug}",
                ("boundary",),
                identity,
                kind,
                boundary=boundary,
                note=f"boundary: {note}",
            )
    get = S3_OBJECT.actions[0]
    conditional = _policy(_allow("s3:*", condition=_MFA))
    for slug, context in (("none", ()), ("met", _MFA_PRESENT)):
        corpus.probe(
            f"boundary-s3-object-condition-{slug}",
            ("boundary", "condition"),
            [_policy(_allow(get, _DATA))],
            S3_OBJECT,
            boundary=conditional,
            context=context,
            note="boundary: its only Allow carries a condition",
        )


_CANONICAL_USER: Final = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"
# The simulator takes an IAM user or an IAM role as CallerArn. The evaluator
# models a role, so the main scenarios are asked as a role and again as a user.
# A case that is asked once is asked as a user, the caller the simulator has
# always taken.
_CALLERS: Final = (("role", ROLE_CALLER), ("user", USER_CALLER))
_LAMBDA_SERVICE: Final[dict[str, object]] = {"Service": "lambda.amazonaws.com"}


def _principals(caller: str) -> tuple[tuple[str, object], ...]:
    """Every kind of Principal element, with ``caller`` where the caller is named."""
    return (
        ("star", "*"),
        ("aws-star", {"AWS": "*"}),
        ("caller", {"AWS": caller}),
        ("account-root", {"AWS": OWNER}),
        ("account-id", {"AWS": ACCOUNT}),
        ("foreign-root", {"AWS": FOREIGN_OWNER}),
        ("foreign-account-id", {"AWS": THIRD_ACCOUNT}),
        ("other-role", {"AWS": BYSTANDER_ROLE}),
        ("other-user", {"AWS": BYSTANDER_USER}),
        ("service", _LAMBDA_SERVICE),
        ("list-with-caller", {"AWS": [caller, FOREIGN_OWNER]}),
        ("list-without-caller", {"AWS": [BYSTANDER_ROLE, FOREIGN_OWNER]}),
        ("federated", {"Federated": "cognito-identity.amazonaws.com"}),
        ("canonical-user", {"CanonicalUser": _CANONICAL_USER}),
        ("role-and-service", {"AWS": BYSTANDER_ROLE, **_LAMBDA_SERVICE}),
    )


_DENIED_PRINCIPALS: Final = ("star", "caller", "account-root", "foreign-root", "other-role")


def _resource_policy_cases(corpus: _Corpus) -> None:
    """A resource policy beside the identity policies, asked as a role and as a user."""
    get, put, delete = S3_OBJECT.actions
    objects = S3_OBJECT.resources[:3]
    full = _policy(_allow("s3:*"))

    def bucket(
        slug: str,
        statement: dict[str, object],
        note: str,
        *,
        caller: str = USER_CALLER,
        identity: str = _IDLE,
        features: Sequence[str] = (),
        boundary: str | None = None,
        context: Sequence[ContextEntry] = (),
        document: str | None = None,
    ) -> None:
        corpus.add(
            f"resource-policy-s3-{slug}",
            features,
            [identity],
            S3_OBJECT.actions,
            objects,
            note=note,
            boundary=boundary,
            resource_policy=_policy(statement) if document is None else document,
            caller_arn=caller,
            resource_owner=OWNER,
            context=context,
        )

    def grant(effect: str, **who: object) -> dict[str, object]:
        return _statement(effect, action=[get, put], resource=_DATA, **who)

    elsewhere = _policy(_allow("dynamodb:*"))
    for asked, caller in _CALLERS:
        named: dict[str, object] = {"AWS": caller}
        principals = _principals(caller)
        excluded: tuple[tuple[str, object], ...] = (
            ("caller", named),
            ("caller-and-account", {"AWS": [caller, OWNER]}),
            ("other-role", {"AWS": BYSTANDER_ROLE}),
            ("account-root", {"AWS": OWNER}),
            ("service", _LAMBDA_SERVICE),
        )
        for slug, principal in principals:
            bucket(
                f"{asked}-allow-{slug}",
                grant("Allow", principal=principal),
                f"Allow to {slug}, asked as a {asked}",
                caller=caller,
            )
        for slug, principal in principals:
            if slug in _DENIED_PRINCIPALS:
                bucket(
                    f"{asked}-deny-{slug}",
                    grant("Deny", principal=principal),
                    f"Deny to {slug} under an identity Allow, asked as a {asked}",
                    caller=caller,
                    identity=full,
                    features=("deny",),
                )
        for slug, principal in excluded:
            bucket(
                f"{asked}-deny-not-principal-{slug}",
                grant("Deny", not_principal=principal),
                f"Deny to everyone but {slug}, under an identity Allow, asked as a {asked}",
                caller=caller,
                identity=full,
                features=("not-principal", "deny"),
            )
        for slug, principal in (excluded[0], excluded[2], ("foreign-root", {"AWS": FOREIGN_OWNER})):
            bucket(
                f"{asked}-allow-not-principal-{slug}",
                grant("Allow", not_principal=principal),
                f"Allow to everyone but {slug}, asked as a {asked}",
                caller=caller,
                features=("not-principal",),
            )
        for slug, principal in (("caller", named), ("account-root", {"AWS": OWNER}), ("star", "*")):
            bucket(
                f"{asked}-boundary-shut-{slug}",
                grant("Allow", principal=principal),
                f"a boundary that allows no S3 action, Allow to {slug}, asked as a {asked}",
                caller=caller,
                boundary=elsewhere,
            )
        bucket(
            f"{asked}-boundary-open-caller",
            grant("Allow", principal=named),
            f"a boundary that allows S3, Allow to the caller, asked as a {asked}",
            caller=caller,
            boundary=full,
        )
        bucket(
            f"{asked}-identity-deny",
            grant("Allow", principal=named),
            f"the identity policy denies what the resource policy allows, asked as a {asked}",
            caller=caller,
            identity=_policy(_allow("s3:*"), _deny(put)),
            features=("deny",),
        )

    bucket(
        "role-allow-caller-other-case",
        grant("Allow", principal={"AWS": f"arn:aws:iam::{ACCOUNT}:role/Oracle-Caller"}),
        "Allow to the caller's ARN in another letter case, asked as a role",
        caller=ROLE_CALLER,
    )
    named = {"AWS": USER_CALLER}
    bucket(
        "both-allow",
        _statement("Allow", principal=named, action=put, resource=_DATA),
        "each policy allows a different action",
        identity=_policy(_allow(get, _DATA)),
    )
    bucket(
        "narrow-resource",
        _statement("Allow", principal=named, action=[get, put], resource=_s3("oracle-data/tmp/*")),
        "the resource policy covers part of the bucket",
    )
    bucket(
        "not-action",
        _statement("Allow", principal=named, not_action=delete, resource=_DATA),
        "Allow NotAction in the resource policy",
        features=("not-action",),
    )
    bucket(
        "not-resource",
        _statement(
            "Allow",
            principal=named,
            action=[get, put],
            not_resource=_s3("oracle-data/tmp/*"),
        ),
        "Allow NotResource in the resource policy",
        features=("not-resource",),
    )
    bucket(
        "with-id-no-version",
        grant("Allow", principal=named),
        "the resource policy has an Id and no Version",
        features=("version-2008",),
        document=_compact({"Id": "oracle", "Statement": [grant("Allow", principal=named)]}),
    )
    for slug, context in (("none", ()), ("met", _MFA_PRESENT)):
        bucket(
            f"condition-{slug}",
            grant("Allow", principal=named, condition=_MFA),
            "the resource policy Allow carries a condition",
            features=("condition",),
            context=context,
        )

    queue = SQS.resources[:2]
    queues = f"{_QUEUES}:jobs*"
    send, receive = SQS.actions[0], SQS.actions[1]
    for slug, principal in _principals(USER_CALLER):
        if slug in ("star", "caller", "account-root", "other-role", "service"):
            corpus.add(
                f"resource-policy-sqs-allow-{slug}",
                (),
                [_IDLE],
                SQS.actions,
                queue,
                note=f"queue policy: Allow to {slug}",
                resource_policy=_policy(
                    _statement(
                        "Allow", principal=principal, action=[send, receive], resource=queues
                    )
                ),
                caller_arn=USER_CALLER,
                resource_owner=OWNER,
            )
    for slug, features, statement in (
        (
            "deny-caller",
            ("deny",),
            _statement("Deny", principal=named, action=send, resource=queues),
        ),
        (
            "deny-not-principal-caller",
            ("not-principal", "deny"),
            _statement("Deny", not_principal=named, action=send, resource=queues),
        ),
    ):
        corpus.add(
            f"resource-policy-sqs-{slug}",
            features,
            [_policy(_allow("sqs:*"))],
            SQS.actions,
            queue,
            note="queue policy: a Deny under an identity Allow",
            resource_policy=_policy(statement),
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
        )
    for slug, principal in (("star", "*"), ("caller", named), ("account-root", {"AWS": OWNER})):
        corpus.add(
            f"resource-policy-s3-bucket-allow-{slug}",
            (),
            [_IDLE],
            S3_BUCKET.actions,
            S3_BUCKET.resources[:1],
            note=f"bucket policy on the bucket itself: Allow to {slug}",
            resource_policy=_policy(
                _statement(
                    "Allow",
                    principal=principal,
                    action="s3:ListBucket",
                    resource=S3_BUCKET.resources[0],
                )
            ),
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
        )
    for kind in (LAMBDA, SECRETS):
        corpus.add(
            f"resource-policy-{kind.name}-allow-caller",
            (),
            [_IDLE],
            kind.actions,
            kind.resources[:1],
            note="a resource policy on a type the simulator may not support",
            resource_policy=_policy(
                _statement(
                    "Allow", principal=named, action=kind.actions[0], resource=kind.resources[0]
                )
            ),
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
        )


@dataclass(frozen=True)
class _Condition:
    """A Condition block with context that satisfies it and context that does not.

    ``met`` is empty when the block is satisfied by a request without the key,
    and ``unmet`` is None when only a missing key fails it.
    """

    slug: str
    block: dict[str, object]
    met: tuple[ContextEntry, ...]
    unmet: tuple[ContextEntry, ...] | None


_REGION_KEY: Final = "aws:RequestedRegion"
_TEAM_KEY: Final = "aws:PrincipalTag/team"
_AGENT_KEY: Final = "aws:UserAgent"
_AGE_KEY: Final = "aws:MultiFactorAuthAge"
_TIME_KEY: Final = "aws:CurrentTime"
_IP_KEY: Final = "aws:SourceIp"
_SOURCE_KEY: Final = "aws:SourceArn"
_TAGS_KEY: Final = "aws:TagKeys"
_TOPIC: Final = _arn("sns", "alerts")
_NEW_YEAR: Final = "2026-01-01T00:00:00Z"
_BEFORE: Final = "2025-06-01T00:00:00Z"
_AFTER: Final = "2026-06-01T00:00:00Z"


def _one(name: str, kind: str, *values: str) -> tuple[ContextEntry, ...]:
    return (_ctx(name, kind, *values),)


_CONDITIONS: Final = (
    _Condition(
        "string-equals",
        {"StringEquals": {_REGION_KEY: REGION}},
        _one(_REGION_KEY, "string", REGION),
        _one(_REGION_KEY, "string", OTHER_REGION),
    ),
    _Condition(
        "string-not-equals",
        {"StringNotEquals": {_REGION_KEY: OTHER_REGION}},
        _one(_REGION_KEY, "string", REGION),
        _one(_REGION_KEY, "string", OTHER_REGION),
    ),
    _Condition(
        "string-equals-ignore-case",
        {"StringEqualsIgnoreCase": {_TEAM_KEY: "Platform"}},
        _one(_TEAM_KEY, "string", "platform"),
        _one(_TEAM_KEY, "string", "data"),
    ),
    _Condition(
        "string-not-equals-ignore-case",
        {"StringNotEqualsIgnoreCase": {_TEAM_KEY: "Platform"}},
        _one(_TEAM_KEY, "string", "data"),
        _one(_TEAM_KEY, "string", "PLATFORM"),
    ),
    _Condition(
        "string-like",
        {"StringLike": {_AGENT_KEY: "oracle-*"}},
        _one(_AGENT_KEY, "string", "oracle-cli"),
        _one(_AGENT_KEY, "string", "browser"),
    ),
    _Condition(
        "string-not-like",
        {"StringNotLike": {_AGENT_KEY: "oracle-*"}},
        _one(_AGENT_KEY, "string", "browser"),
        _one(_AGENT_KEY, "string", "oracle-cli"),
    ),
    _Condition(
        "numeric-equals",
        {"NumericEquals": {_AGE_KEY: "300"}},
        _one(_AGE_KEY, "numeric", "300"),
        _one(_AGE_KEY, "numeric", "301"),
    ),
    _Condition(
        "numeric-not-equals",
        {"NumericNotEquals": {_AGE_KEY: "300"}},
        _one(_AGE_KEY, "numeric", "301"),
        _one(_AGE_KEY, "numeric", "300"),
    ),
    _Condition(
        "numeric-less-than",
        {"NumericLessThan": {_AGE_KEY: "3600"}},
        _one(_AGE_KEY, "numeric", "300"),
        _one(_AGE_KEY, "numeric", "3600"),
    ),
    _Condition(
        "numeric-less-than-equals",
        {"NumericLessThanEquals": {_AGE_KEY: "3600"}},
        _one(_AGE_KEY, "numeric", "3600"),
        _one(_AGE_KEY, "numeric", "3601"),
    ),
    _Condition(
        "numeric-greater-than",
        {"NumericGreaterThan": {_AGE_KEY: "3600"}},
        _one(_AGE_KEY, "numeric", "7200"),
        _one(_AGE_KEY, "numeric", "3600"),
    ),
    _Condition(
        "numeric-greater-than-equals",
        {"NumericGreaterThanEquals": {_AGE_KEY: "3600"}},
        _one(_AGE_KEY, "numeric", "3600"),
        _one(_AGE_KEY, "numeric", "3599"),
    ),
    _Condition(
        "date-greater-than",
        {"DateGreaterThan": {_TIME_KEY: _NEW_YEAR}},
        _one(_TIME_KEY, "date", _AFTER),
        _one(_TIME_KEY, "date", _BEFORE),
    ),
    _Condition(
        "date-less-than",
        {"DateLessThan": {_TIME_KEY: _NEW_YEAR}},
        _one(_TIME_KEY, "date", _BEFORE),
        _one(_TIME_KEY, "date", _AFTER),
    ),
    _Condition(
        "bool-secure-transport",
        {"Bool": {"aws:SecureTransport": "true"}},
        _one("aws:SecureTransport", "boolean", "true"),
        _one("aws:SecureTransport", "boolean", "false"),
    ),
    _Condition(
        "bool-mfa",
        _MFA,
        _MFA_PRESENT,
        _one("aws:MultiFactorAuthPresent", "boolean", "false"),
    ),
    _Condition(
        "ip-address",
        {"IpAddress": {_IP_KEY: "203.0.113.0/24"}},
        _one(_IP_KEY, "ip", "203.0.113.9"),
        _one(_IP_KEY, "ip", "198.51.100.7"),
    ),
    _Condition(
        "not-ip-address",
        {"NotIpAddress": {_IP_KEY: "203.0.113.0/24"}},
        _one(_IP_KEY, "ip", "198.51.100.7"),
        _one(_IP_KEY, "ip", "203.0.113.9"),
    ),
    _Condition(
        "arn-equals",
        {"ArnEquals": {_SOURCE_KEY: _TOPIC}},
        _one(_SOURCE_KEY, "string", _TOPIC),
        _one(_SOURCE_KEY, "string", _arn("sns", "other")),
    ),
    _Condition(
        "arn-like",
        {"ArnLike": {_SOURCE_KEY: "arn:aws:sns:*:123456789012:*"}},
        _one(_SOURCE_KEY, "string", _TOPIC),
        _one(_SOURCE_KEY, "string", _arn("sns", "alerts", account=OTHER_ACCOUNT)),
    ),
    _Condition(
        "arn-not-equals",
        {"ArnNotEquals": {_SOURCE_KEY: _TOPIC}},
        _one(_SOURCE_KEY, "string", _arn("sns", "other")),
        _one(_SOURCE_KEY, "string", _TOPIC),
    ),
    _Condition(
        "arn-not-like",
        {"ArnNotLike": {_SOURCE_KEY: "arn:aws:sns:*:123456789012:*"}},
        _one(_SOURCE_KEY, "string", _arn("sns", "alerts", account=OTHER_ACCOUNT)),
        _one(_SOURCE_KEY, "string", _TOPIC),
    ),
    _Condition(
        "null-false",
        {"Null": {_TEAM_KEY: "false"}},
        _one(_TEAM_KEY, "string", "platform"),
        None,
    ),
    _Condition(
        "null-true",
        {"Null": {_TEAM_KEY: "true"}},
        (),
        _one(_TEAM_KEY, "string", "platform"),
    ),
    _Condition(
        "for-all-values-string-equals",
        {"ForAllValues:StringEquals": {_TAGS_KEY: ["team", "env"]}},
        _one(_TAGS_KEY, "stringList", "team"),
        _one(_TAGS_KEY, "stringList", "team", "owner"),
    ),
    _Condition(
        "for-any-value-string-equals",
        {"ForAnyValue:StringEquals": {_TAGS_KEY: ["team", "env"]}},
        _one(_TAGS_KEY, "stringList", "team", "owner"),
        _one(_TAGS_KEY, "stringList", "owner"),
    ),
    _Condition(
        "for-all-values-string-like",
        {"ForAllValues:StringLike": {_TAGS_KEY: ["team*"]}},
        _one(_TAGS_KEY, "stringList", "team-a", "team-b"),
        _one(_TAGS_KEY, "stringList", "team-a", "env"),
    ),
    _Condition(
        "for-any-value-string-like",
        {"ForAnyValue:StringLike": {_TAGS_KEY: ["team*"]}},
        _one(_TAGS_KEY, "stringList", "env", "team-a"),
        _one(_TAGS_KEY, "stringList", "env"),
    ),
    _Condition(
        "for-all-values-string-not-equals",
        {"ForAllValues:StringNotEquals": {_TAGS_KEY: ["secret"]}},
        _one(_TAGS_KEY, "stringList", "team"),
        _one(_TAGS_KEY, "stringList", "team", "secret"),
    ),
    _Condition(
        "string-equals-if-exists",
        {"StringEqualsIfExists": {_REGION_KEY: REGION}},
        _one(_REGION_KEY, "string", REGION),
        _one(_REGION_KEY, "string", OTHER_REGION),
    ),
    _Condition(
        "string-not-equals-if-exists",
        {"StringNotEqualsIfExists": {_REGION_KEY: OTHER_REGION}},
        _one(_REGION_KEY, "string", REGION),
        _one(_REGION_KEY, "string", OTHER_REGION),
    ),
    _Condition(
        "string-like-if-exists",
        {"StringLikeIfExists": {_AGENT_KEY: "oracle-*"}},
        _one(_AGENT_KEY, "string", "oracle-cli"),
        _one(_AGENT_KEY, "string", "browser"),
    ),
    _Condition(
        "numeric-less-than-if-exists",
        {"NumericLessThanIfExists": {_AGE_KEY: "3600"}},
        _one(_AGE_KEY, "numeric", "300"),
        _one(_AGE_KEY, "numeric", "7200"),
    ),
    _Condition(
        "bool-if-exists",
        {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}},
        _MFA_PRESENT,
        _one("aws:MultiFactorAuthPresent", "boolean", "false"),
    ),
    _Condition(
        "date-less-than-if-exists",
        {"DateLessThanIfExists": {_TIME_KEY: _NEW_YEAR}},
        _one(_TIME_KEY, "date", _BEFORE),
        _one(_TIME_KEY, "date", _AFTER),
    ),
    _Condition(
        "ip-address-if-exists",
        {"IpAddressIfExists": {_IP_KEY: "203.0.113.0/24"}},
        _one(_IP_KEY, "ip", "203.0.113.9"),
        _one(_IP_KEY, "ip", "198.51.100.7"),
    ),
    _Condition(
        "arn-like-if-exists",
        {"ArnLikeIfExists": {_SOURCE_KEY: "arn:aws:sns:*:123456789012:*"}},
        _one(_SOURCE_KEY, "string", _TOPIC),
        _one(_SOURCE_KEY, "string", _arn("sns", "alerts", account=OTHER_ACCOUNT)),
    ),
    _Condition(
        "for-all-values-string-equals-if-exists",
        {"ForAllValues:StringEqualsIfExists": {_TAGS_KEY: ["team", "env"]}},
        _one(_TAGS_KEY, "stringList", "team"),
        _one(_TAGS_KEY, "stringList", "team", "owner"),
    ),
    _Condition(
        "for-any-value-string-equals-if-exists",
        {"ForAnyValue:StringEqualsIfExists": {_TAGS_KEY: ["team", "env"]}},
        _one(_TAGS_KEY, "stringList", "team", "owner"),
        _one(_TAGS_KEY, "stringList", "owner"),
    ),
    _Condition(
        "two-keys",
        {"StringEquals": {_REGION_KEY: REGION, _TEAM_KEY: "platform"}},
        (_ctx(_REGION_KEY, "string", REGION), _ctx(_TEAM_KEY, "string", "platform")),
        (_ctx(_REGION_KEY, "string", REGION), _ctx(_TEAM_KEY, "string", "data")),
    ),
    _Condition(
        "two-operators",
        {"StringEquals": {_REGION_KEY: REGION}, "Bool": {"aws:SecureTransport": "true"}},
        (_ctx(_REGION_KEY, "string", REGION), _ctx("aws:SecureTransport", "boolean", "true")),
        (_ctx(_REGION_KEY, "string", REGION), _ctx("aws:SecureTransport", "boolean", "false")),
    ),
    _Condition(
        "two-values",
        {"StringEquals": {_REGION_KEY: [REGION, OTHER_REGION]}},
        _one(_REGION_KEY, "string", OTHER_REGION),
        _one(_REGION_KEY, "string", "ap-south-1"),
    ),
)
# One ARN inside the scope of the statement and one outside it
_CONDITION_RESOURCES: Final = (S3_OBJECT.resources[0], S3_OBJECT.resources[3])
_DENIED_WITH_CONTEXT: Final = frozenset(
    {
        "string-equals",
        "string-not-equals",
        "string-like",
        "numeric-less-than",
        "date-greater-than",
        "bool-mfa",
        "ip-address",
        "arn-like",
        "null-false",
        "for-all-values-string-equals",
        "for-any-value-string-equals",
        "string-equals-if-exists",
        "two-keys",
    }
)


def _condition_cases(corpus: _Corpus) -> None:
    """Every condition operator family, asked with and without context that satisfies it."""
    get = S3_OBJECT.actions[0]
    for condition in _CONDITIONS:
        allow = [_policy(_allow(get, _DATA, condition=condition.block))]
        deny = [_policy(_allow(get, _DATA), _deny(get, _DATA, condition=condition.block))]
        contexts: list[tuple[str, tuple[ContextEntry, ...]]] = [("none", ())]
        if condition.met:
            contexts.append(("met", condition.met))
        if condition.unmet is not None:
            contexts.append(("unmet", condition.unmet))
        for slug, context in contexts:
            corpus.add(
                f"condition-{condition.slug}-allow-{slug}",
                ("condition",),
                allow,
                (get,),
                _CONDITION_RESOURCES,
                note=f"Allow under {_compact(condition.block)}, context {slug}",
                context=context,
            )
        # A Deny is asked without the key for every operator, because what a missing
        # key does differs by operator, and with satisfying context for one of each family
        denied = contexts[:2] if condition.slug in _DENIED_WITH_CONTEXT else contexts[:1]
        for slug, context in denied:
            corpus.add(
                f"condition-{condition.slug}-deny-{slug}",
                ("condition", "deny"),
                deny,
                (get,),
                _CONDITION_RESOURCES,
                note=f"Deny under {_compact(condition.block)}, context {slug}",
                context=context,
            )


_USER_NAME: Final = _one("aws:username", "string", "oracle-caller")
_TEAM_TAG: Final = _one(_TEAM_KEY, "string", "platform")
_VERSIONS: Final = (("2012", VERSION_2012), ("2008", VERSION_2008), ("none", None))


def _variable_cases(corpus: _Corpus) -> None:
    """Policy variables, and the same text under the 2008 rules, where it is literal."""
    get = ("s3:GetObject",)

    def add(
        slug: str,
        statements: Sequence[dict[str, object]],
        version: str | None,
        resources: Sequence[str],
        note: str,
        context: Sequence[ContextEntry] = (),
        features: Sequence[str] = (),
    ) -> None:
        tags = ["policy-variable", *features]
        if version != VERSION_2012:
            tags.append("version-2008")
        corpus.add(
            f"variable-{slug}",
            tags,
            [_policy(*statements, version=version)],
            get,
            resources,
            note=note,
            context=context,
        )

    home = _s3("oracle-data/home/${aws:username}/*")
    homes = (
        _s3("oracle-data/home/oracle-caller/notes.txt"),
        _s3("oracle-data/home/someone-else/notes.txt"),
        _s3("oracle-data/home//notes.txt"),
    )
    home_as_text = (_s3("oracle-data/home/${aws:username}/notes.txt"),)
    for label, version in _VERSIONS:
        for supplied, context in (("none", ()), ("met", _USER_NAME)):
            note = f"${{aws:username}} in a Resource, Version {label}, context {supplied}"
            add(
                f"username-{label}-{supplied}",
                [_allow(get[0], home)],
                version,
                homes,
                note,
                context,
            )
            add(
                f"username-{label}-{supplied}-as-text",
                [_allow(get[0], home)],
                version,
                home_as_text,
                note + ", asked about with the variable as text",
                context,
            )
    for supplied, context in (("none", ()), ("met", _USER_NAME)):
        add(
            f"username-deny-{supplied}",
            [_allow("s3:*"), _deny(get[0], home)],
            VERSION_2012,
            homes,
            f"${{aws:username}} in the Resource of a Deny, context {supplied}",
            context,
            ("deny",),
        )

    team = _s3("oracle-data/teams/${aws:PrincipalTag/team}/*")
    teams = (_s3("oracle-data/teams/platform/plan.txt"), _s3("oracle-data/teams/data/plan.txt"))
    for label, version in _VERSIONS[:2]:
        for supplied, context in (("none", ()), ("met", _TEAM_TAG)):
            add(
                f"principal-tag-{label}-{supplied}",
                [_allow(get[0], team)],
                version,
                teams,
                f"a principal tag in a Resource, Version {label}, context {supplied}",
                context,
            )
    fallback = _s3("oracle-data/teams/${aws:PrincipalTag/team, 'shared'}/*")
    shared = (*teams, _s3("oracle-data/teams/shared/plan.txt"))
    for supplied, context in (("none", ()), ("met", _TEAM_TAG)):
        add(
            f"default-value-{supplied}",
            [_allow(get[0], fallback)],
            VERSION_2012,
            shared,
            f"a variable with a default value, context {supplied}",
            context,
        )

    specials: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...]], ...] = (
        (
            "dollar",
            _s3("oracle-data/price/${$}5"),
            (_s3("oracle-data/price/$5"), _s3("oracle-data/price/5")),
            (_s3("oracle-data/price/${$}5"),),
        ),
        (
            "star",
            _s3("oracle-data/star/${*}"),
            (_s3("oracle-data/star/x"), _s3("oracle-data/star/xyz")),
            (_s3("oracle-data/star/*"),),
        ),
        (
            "question",
            _s3("oracle-data/mark/${?}"),
            (_s3("oracle-data/mark/x"), _s3("oracle-data/mark/xy")),
            (_s3("oracle-data/mark/?"),),
        ),
    )
    for name, pattern, ordinary, special in specials:
        for label, version in _VERSIONS[:2]:
            note = f"the special variable in {pattern}, Version {label}"
            add(f"{name}-{label}", [_allow(get[0], pattern)], version, ordinary, note)
            add(
                f"{name}-{label}-special",
                [_allow(get[0], pattern)],
                version,
                special,
                note + ", asked about with the special character",
            )

    owner = {"StringEquals": {"aws:PrincipalTag/owner": "${aws:username}"}}
    guarded = [_allow(get[0], _DATA, condition=owner)]
    tag = "aws:PrincipalTag/owner"
    in_condition: tuple[tuple[str, str | None, tuple[ContextEntry, ...]], ...] = (
        ("2012-none", VERSION_2012, ()),
        ("2012-met", VERSION_2012, (_ctx(tag, "string", "oracle-caller"), *_USER_NAME)),
        ("2012-unmet", VERSION_2012, (_ctx(tag, "string", "someone-else"), *_USER_NAME)),
        ("2008-as-2012", VERSION_2008, (_ctx(tag, "string", "oracle-caller"), *_USER_NAME)),
        ("2008-as-text", VERSION_2008, (_ctx(tag, "string", "${aws:username}"),)),
    )
    for slug, version, context in in_condition:
        add(
            f"in-condition-{slug}",
            guarded,
            version,
            _CONDITION_RESOURCES,
            "a variable in a condition value",
            context,
            ("condition",),
        )

    add(
        "unknown-name",
        [_allow(get[0], _s3("oracle-data/home/${oracle:nothing}/*"))],
        VERSION_2012,
        homes,
        "a variable AWS does not define",
    )
    add(
        "unterminated",
        [_allow(get[0], _s3("oracle-data/home/${aws:username/*"))],
        VERSION_2012,
        homes,
        "a variable without its closing brace",
    )


_SPELLING_BASE: Final = _policy(_allow("s3:GetObject", _DATA))
_REGION_GUARD: Final = {"StringEquals": {_REGION_KEY: REGION}}
_IN_REGION: Final = _one(_REGION_KEY, "string", REGION)
_OUT_OF_REGION: Final = _one(_REGION_KEY, "string", OTHER_REGION)


def _respelled(text: str, *pairs: tuple[str, str]) -> str:
    """``text`` with each quoted name replaced; fails if a name is not there."""
    for old, new in pairs:
        if f'"{old}"' not in text:
            raise ValueError(f"cannot respell {old}: it is not in the policy")
        text = text.replace(f'"{old}"', f'"{new}"')
    return text


def _spelling_cases(corpus: _Corpus) -> None:
    """Element names, effects, operators and keys in another letter case."""
    get = ("s3:GetObject",)
    guarded = _policy(_allow(get[0], _DATA, condition=_REGION_GUARD))
    with_deny = _policy(_allow(get[0], _DATA), _deny(get[0], _s3("oracle-data/reports/*")))
    table: list[tuple[str, str, tuple[ContextEntry, ...], str]] = [
        (
            "all-lower-case",
            _respelled(
                _SPELLING_BASE,
                ("Version", "version"),
                ("Statement", "statement"),
                ("Effect", "effect"),
                ("Action", "action"),
                ("Resource", "resource"),
            ),
            (),
            "every element name in lower case",
        ),
        ("version", _respelled(_SPELLING_BASE, ("Version", "version")), (), "version"),
        ("statement", _respelled(_SPELLING_BASE, ("Statement", "statement")), (), "statement"),
        ("effect", _respelled(_SPELLING_BASE, ("Effect", "effect")), (), "effect"),
        ("action", _respelled(_SPELLING_BASE, ("Action", "action")), (), "action"),
        ("resource", _respelled(_SPELLING_BASE, ("Resource", "resource")), (), "resource"),
        ("effect-upper", _respelled(_SPELLING_BASE, ("Effect", "EFFECT")), (), "EFFECT"),
        ("allow-lower", _respelled(_SPELLING_BASE, ("Allow", "allow")), (), "Effect allow"),
        ("allow-upper", _respelled(_SPELLING_BASE, ("Allow", "ALLOW")), (), "Effect ALLOW"),
        ("deny-lower", _respelled(with_deny, ("Deny", "deny")), (), "Effect deny beside an Allow"),
        (
            "sid",
            _respelled(_policy(_allow(get[0], _DATA, sid="Read")), ("Sid", "sid")),
            (),
            "sid",
        ),
        (
            "not-action",
            _respelled(
                _policy(_statement("Allow", not_action="s3:PutObject", resource=_DATA)),
                ("NotAction", "notaction"),
            ),
            (),
            "notaction",
        ),
        (
            "not-resource",
            _respelled(
                _policy(_statement("Allow", action=get[0], not_resource=_LOGS)),
                ("NotResource", "notresource"),
            ),
            (),
            "notresource",
        ),
        (
            "condition-unmet",
            _respelled(guarded, ("Condition", "condition")),
            _OUT_OF_REGION,
            "condition, with context that fails it",
        ),
        (
            "operator-lower-met",
            _respelled(guarded, ("StringEquals", "stringequals")),
            _IN_REGION,
            "stringequals, with context that satisfies it",
        ),
        (
            "operator-lower-unmet",
            _respelled(guarded, ("StringEquals", "stringequals")),
            _OUT_OF_REGION,
            "stringequals, with context that fails it",
        ),
        (
            "operator-upper-unmet",
            _respelled(guarded, ("StringEquals", "STRINGEQUALS")),
            _OUT_OF_REGION,
            "STRINGEQUALS, with context that fails it",
        ),
        (
            "qualifier-lower-unmet",
            _respelled(
                _policy(
                    _allow(
                        get[0],
                        _DATA,
                        condition={"ForAnyValue:StringEquals": {_TAGS_KEY: ["team"]}},
                    )
                ),
                ("ForAnyValue:StringEquals", "foranyvalue:stringequals"),
            ),
            _one(_TAGS_KEY, "stringList", "owner"),
            "foranyvalue:stringequals, with context that fails it",
        ),
        (
            "key-upper-met",
            _respelled(guarded, (_REGION_KEY, "AWS:REQUESTEDREGION")),
            _IN_REGION,
            "a condition key in upper case, with context that satisfies it",
        ),
        (
            "key-upper-unmet",
            _respelled(guarded, (_REGION_KEY, "AWS:REQUESTEDREGION")),
            _OUT_OF_REGION,
            "a condition key in upper case, with context that fails it",
        ),
        (
            "context-name-lower-met",
            guarded,
            _one("aws:requestedregion", "string", REGION),
            "the context entry names the key in lower case",
        ),
        (
            "bool-value-upper",
            _policy(_allow(get[0], _DATA, condition={"Bool": {"aws:SecureTransport": "TRUE"}})),
            _one("aws:SecureTransport", "boolean", "true"),
            "a Boolean condition value in upper case",
        ),
        (
            "string-value-case",
            _policy(_allow(get[0], _DATA, condition={"StringEquals": {_REGION_KEY: "US-EAST-1"}})),
            _IN_REGION,
            "StringEquals against a value in another letter case",
        ),
    ]
    for slug, text, context, note in table:
        corpus.add(
            f"spelling-{slug}",
            ("spelling",),
            [text],
            get,
            _CONDITION_RESOURCES,
            note=f"spelled: {note}",
            context=context,
        )
    star = _statement("Allow", principal="*", action=get[0], resource=_DATA)
    for slug, text, note in (
        ("principal", _respelled(_policy(star), ("Principal", "principal")), "principal"),
        (
            "principal-type",
            _respelled(
                _policy(_statement("Allow", principal={"AWS": "*"}, action=get[0], resource=_DATA)),
                ("AWS", "aws"),
            ),
            "the principal type aws",
        ),
    ):
        corpus.add(
            f"spelling-{slug}",
            ("spelling", "resource-policy"),
            [_IDLE],
            get,
            S3_OBJECT.resources[:1],
            note=f"spelled: {note}, in a resource policy",
            resource_policy=text,
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
        )


_GRANT: Final = _allow("s3:GetObject", _DATA)


def _document(**elements: object) -> str:
    return _compact(elements)


def _malformed_cases(corpus: _Corpus) -> None:
    """Policies that are not valid, each as the only policy of its case.

    Where the broken policy still reads as a grant, it grants ``s3:GetObject``
    on the data bucket. AWS is expected to refuse most of them, which is
    recorded as the answer; a reader that accepts one and derives a grant from
    it shows up against that.
    """
    get = ("s3:GetObject",)
    grant: dict[str, object] = dict(_GRANT)

    def without(name: str) -> dict[str, object]:
        return {key: value for key, value in grant.items() if key != name}

    def one(statement: object, **more: object) -> str:
        return _document(Version=VERSION_2012, Statement=[statement], **more)

    table: tuple[tuple[str, str, str], ...] = (
        ("not-json", "this is not a policy", "not JSON at all"),
        (
            "trailing-comma",
            _policy(_GRANT).replace("}]}", "},]}"),
            "a comma after the last statement",
        ),
        (
            "duplicate-effect",
            _policy(_GRANT).replace('"Effect":"Allow"', '"Effect":"Deny","Effect":"Allow"'),
            "Effect twice in one statement",
        ),
        (
            "duplicate-statement",
            '{"Version":"2012-10-17","Statement":[],"Statement":[' + _compact(_GRANT) + "]}",
            "Statement twice in one document",
        ),
        ("empty-object", "{}", "an empty object"),
        ("empty-statement-list", _document(Version=VERSION_2012, Statement=[]), "no statements"),
        ("null-statement", _document(Version=VERSION_2012, Statement=None), "Statement is null"),
        ("statement-string", _document(Version=VERSION_2012, Statement="Allow"), "a string"),
        ("bare-statement-list", _compact([_GRANT]), "a list of statements, no document"),
        ("bare-statement", _compact(_GRANT), "one statement, no document"),
        ("missing-effect", one(without("Effect")), "no Effect"),
        ("effect-maybe", one({**grant, "Effect": "Maybe"}), "Effect is neither Allow nor Deny"),
        ("effect-null", one({**grant, "Effect": None}), "Effect is null"),
        ("missing-action", one(without("Action")), "no Action"),
        ("missing-resource", one(without("Resource")), "no Resource in an identity policy"),
        (
            "action-and-not-action",
            one({**grant, "NotAction": "s3:PutObject"}),
            "Action and NotAction together",
        ),
        (
            "resource-and-not-resource",
            one({**grant, "NotResource": _LOGS}),
            "Resource and NotResource together",
        ),
        (
            "principal-in-identity-policy",
            one(_statement("Allow", principal="*", action=get[0], resource=_DATA)),
            "a Principal in an identity policy",
        ),
        ("unknown-statement-element", one({**grant, "Foo": "bar"}), "an element IAM does not have"),
        ("unknown-document-element", one(grant, Foo="bar"), "an element IAM does not have"),
        (
            "version-unknown",
            _document(Version="2020-01-01", Statement=[grant]),
            "a Version that does not exist",
        ),
        ("version-number", _document(Version=20121017, Statement=[grant]), "Version as a number"),
        ("action-number", one({**grant, "Action": 7}), "Action as a number"),
        ("action-empty-list", one({**grant, "Action": []}), "Action as an empty list"),
        ("action-no-service", one({**grant, "Action": "GetObject"}), "an action without a service"),
        ("resource-object", one({**grant, "Resource": {"arn": _DATA}}), "Resource as an object"),
        ("resource-empty-list", one({**grant, "Resource": []}), "Resource as an empty list"),
        ("resource-not-an-arn", one({**grant, "Resource": "oracle-data"}), "not an ARN and not *"),
        ("condition-list", one({**grant, "Condition": ["x"]}), "Condition as a list"),
        (
            "condition-unknown-operator",
            one({**grant, "Condition": {"StringMatches": {_REGION_KEY: REGION}}}),
            "a condition operator that does not exist",
        ),
        ("sid-with-space", one({"Sid": "read data", **grant}), "a Sid with a space"),
        (
            "sid-twice",
            _document(
                Version=VERSION_2012,
                Statement=[
                    {"Sid": "Read", **grant},
                    {"Sid": "Read", **_allow("s3:PutObject", _DATA)},
                ],
            ),
            "the same Sid on two statements",
        ),
    )
    for slug, text, note in table:
        corpus.add(
            f"malformed-{slug}",
            ("malformed",),
            [text],
            get,
            _CONDITION_RESOURCES,
            note=f"not valid: {note}",
        )


def _agentcore_cases(corpus: _Corpus) -> None:
    """The four statements behind the published cross-agent paths, alone and together."""
    service = _AGENTCORE
    pull = _allow(["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], f"{_REPOSITORY}/*")
    memory_any = _allow(f"{service}:*", f"{_AGENTS}:memory/*")
    memory_named = _allow(list(AC_MEMORY.actions), f"{_AGENTS}:memory/*")
    interpret = _allow(f"{service}:InvokeCodeInterpreter")
    invoke = _allow(f"{service}:InvokeAgentRuntime", f"{_AGENTS}:runtime/*")
    shared = _policy(pull, memory_any, interpret, invoke)
    tokens = [
        f"{service}:GetWorkloadAccessToken",
        f"{service}:GetWorkloadAccessTokenForJWT",
        f"{service}:GetWorkloadAccessTokenForUserId",
    ]
    table: tuple[tuple[str, list[str], _Kind, str], ...] = (
        ("image-pull", [_policy(pull)], ECR, "ecr:BatchGetImage on repository/*"),
        ("memory-any", [_policy(memory_any)], AC_MEMORY, "bedrock-agentcore:* on memory/*"),
        (
            "memory-any-on-runtime",
            [_policy(memory_any)],
            AC_RUNTIME,
            "bedrock-agentcore:* on memory/*, asked about runtimes",
        ),
        ("memory-named", [_policy(memory_named)], AC_MEMORY, "four memory actions on memory/*"),
        ("interpreter", [_policy(interpret)], AC_INTERPRETER, "InvokeCodeInterpreter on *"),
        ("invoke", [_policy(invoke)], AC_RUNTIME, "InvokeAgentRuntime on runtime/*"),
        ("shared-role-on-ecr", [shared], ECR, "all four statements"),
        ("shared-role-on-memory", [shared], AC_MEMORY, "all four statements"),
        ("shared-role-on-interpreter", [shared], AC_INTERPRETER, "all four statements"),
        ("shared-role-on-runtime", [shared], AC_RUNTIME, "all four statements"),
        ("shared-role-on-identity", [shared], AC_IDENTITY, "all four statements"),
        (
            "scoped-runtime",
            [_policy(_allow(f"{service}:InvokeAgentRuntime", _RUNTIME_A))],
            AC_RUNTIME,
            "InvokeAgentRuntime on one runtime",
        ),
        (
            "scoped-memory",
            [_policy(_allow(list(AC_MEMORY.actions), _MEMORY_A))],
            AC_MEMORY,
            "four memory actions on one memory",
        ),
        (
            "invoke-prefix",
            [_policy(_allow(f"{service}:InvokeAgentRuntime*", f"{_AGENTS}:runtime/*"))],
            AC_RUNTIME,
            "InvokeAgentRuntime* also grants InvokeAgentRuntimeCommand",
        ),
        ("everything-on-runtime", [_policy(_allow(f"{service}:*"))], AC_RUNTIME, "service:* on *"),
        (
            "everything-on-identity",
            [_policy(_allow(f"{service}:*"))],
            AC_IDENTITY,
            "service:* on *",
        ),
        (
            "deny-user-token",
            [_policy(_allow(f"{service}:*"), _deny(f"{service}:GetWorkloadAccessTokenForUserId"))],
            AC_IDENTITY,
            "the Deny AWS recommends for GetWorkloadAccessTokenForUserId",
        ),
        (
            "documented-identity",
            [_policy(_allow(tokens, [_DIRECTORY, f"{_DIRECTORY}/workload-identity/agent_a*"]))],
            AC_IDENTITY,
            "the workload identity statement of the documented execution role",
        ),
        (
            "shared-role-deny-other-agent",
            [
                shared,
                _policy(_deny(f"{service}:InvokeAgentRuntime", f"{_AGENTS}:runtime/agent_b*")),
            ],
            AC_RUNTIME,
            "all four statements and a Deny on the other agent",
        ),
    )
    for slug, identity, kind, note in table:
        features = ["agentcore"] + (["deny"] if "deny" in slug else [])
        corpus.probe(f"agentcore-{slug}", features, identity, kind, note=note)


def _beyond_the_simulator_cases(corpus: _Corpus) -> None:
    """Requests whose answer is recorded and left out of every comparison."""
    decrypt = _policy(_allow("kms:Decrypt", _KEY))
    keys = KMS_KEY.resources[:1]
    key_policies: tuple[tuple[str, str, object], ...] = (
        ("identity-and-delegating-key-policy", decrypt, {"AWS": OWNER}),
        ("identity-and-key-policy-for-caller", decrypt, {"AWS": USER_CALLER}),
        ("identity-and-key-policy-for-another", decrypt, {"AWS": BYSTANDER_ROLE}),
        ("delegating-key-policy-alone", _IDLE, {"AWS": OWNER}),
        ("key-policy-for-caller-alone", _IDLE, {"AWS": USER_CALLER}),
    )
    for slug, identity, principal in key_policies:
        corpus.add(
            f"beyond-kms-{slug}",
            ("resource-policy",),
            [identity],
            KMS_KEY.actions,
            keys,
            note="a KMS key policy passed as the resource policy",
            resource_policy=_policy(_allow("kms:*", principal=principal)),
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
            caveat=_KEY_POLICY_CAVEAT,
        )
    assume = _policy(_allow("sts:AssumeRole", _ROLE_ARNS[0]))
    trusted: tuple[tuple[str, object], ...] = (
        ("trusting-caller", {"AWS": USER_CALLER}),
        ("trusting-account", {"AWS": OWNER}),
        ("trusting-a-service", {"Service": "lambda.amazonaws.com"}),
    )
    for slug, principal in trusted:
        corpus.add(
            f"beyond-trust-{slug}",
            ("resource-policy",),
            [assume],
            STS_ROLE.actions,
            _ROLE_ARNS[:1],
            note="a role trust policy passed as the resource policy",
            resource_policy=_policy(
                _statement("Allow", principal=principal, action="sts:AssumeRole")
            ),
            caller_arn=USER_CALLER,
            resource_owner=OWNER,
            caveat=_TRUST_POLICY_CAVEAT,
        )
    partner = _s3("oracle-partner/*")
    shared = (_s3("oracle-partner/shared/a.csv"), _s3("oracle-partner/private/b.csv"))
    read = _policy(_allow("s3:GetObject", partner))

    def bucket_policy(principal: object) -> str:
        return _policy(
            _statement("Allow", principal=principal, action="s3:GetObject", resource=partner)
        )

    cross_account: tuple[tuple[str, str, str], ...] = (
        ("both-sides-allow", read, bucket_policy({"AWS": USER_CALLER})),
        ("identity-side-only", read, bucket_policy({"AWS": FOREIGN_OWNER})),
        ("resource-side-only", _IDLE, bucket_policy({"AWS": USER_CALLER})),
        ("resource-side-names-account", read, bucket_policy({"AWS": OWNER})),
    )
    for slug, identity, resource_policy in cross_account:
        corpus.add(
            f"beyond-cross-account-{slug}",
            ("resource-policy",),
            [identity],
            ("s3:GetObject",),
            shared,
            note="the bucket belongs to another account",
            resource_policy=resource_policy,
            caller_arn=USER_CALLER,
            resource_owner=FOREIGN_OWNER,
            caveat=_CROSS_ACCOUNT_CAVEAT,
        )


# --------------------------------------------------------------------------
# Generated cases


_T = TypeVar("_T")
_MASK64: Final = (1 << 64) - 1
_GENERATOR_SEED: Final = 0x1A5C0DE
_GENERATED_CASES: Final = 110
_GENERATED_KINDS: Final = (
    S3_OBJECT,
    S3_OBJECT,
    DYNAMODB,
    DYNAMODB,
    LAMBDA,
    LAMBDA,
    SQS,
    SECRETS,
    ECR,
    IAM_ROLE,
    AC_RUNTIME,
    AC_MEMORY,
    KMS_KEY,
    STS_ROLE,
)


class _Rng:
    """SplitMix64. Written out here so that the cases do not depend on how a
    Python version implements ``random``, nor on the hash seed."""

    def __init__(self, seed: int) -> None:
        self._state = seed & _MASK64

    def below(self, bound: int) -> int:
        """A number from 0 up to, not including, ``bound``."""
        self._state = (self._state + 0x9E3779B97F4A7C15) & _MASK64
        mixed = self._state
        mixed = ((mixed ^ (mixed >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        mixed = ((mixed ^ (mixed >> 27)) * 0x94D049BB133111EB) & _MASK64
        return (mixed ^ (mixed >> 31)) % bound

    def chance(self, percent: int) -> bool:
        return self.below(100) < percent

    def pick(self, items: Sequence[_T]) -> _T:
        return items[self.below(len(items))]

    def some(self, items: Sequence[_T], most: int) -> list[_T]:
        """One to ``most`` different items, in the order drawn."""
        drawn: list[_T] = []
        for _ in range(1 + self.below(most)):
            item = self.pick(items)
            if item not in drawn:
                drawn.append(item)
        return drawn


def _action_pool(kind: _Kind) -> tuple[str, ...]:
    first = kind.actions[0]
    service, name = first.split(":")
    return (
        f"{service}:*",
        *kind.actions,
        f"{service}:{name[:3]}*",
        f"{service}:?{name[1:]}",
        first.upper(),
        "*",
    )


def _generated_statement(rng: _Rng, kind: _Kind, effect: str) -> tuple[dict[str, object], set[str]]:
    """A random statement over the kind's pools, and the features it brings."""
    features: set[str] = set()
    elements: dict[str, object] = {}
    actions = rng.some(_action_pool(kind), 2)
    if rng.chance(15):
        elements["not_action"] = actions
        features.add("not-action")
    else:
        elements["action"] = actions
    resources = rng.some(("*", *kind.resources[:3], *kind.patterns), 2)
    if rng.chance(15):
        elements["not_resource"] = resources
        features.add("not-resource")
    else:
        elements["resource"] = resources
    if effect == "Deny":
        features.add("deny")
    return _statement(effect, **elements), features


def _generated_cases(corpus: _Corpus) -> None:
    """Cases drawn from a seeded generator: random statements over each kind's pools."""
    rng = _Rng(_GENERATOR_SEED)
    for number in range(_GENERATED_CASES):
        kind = rng.pick(_GENERATED_KINDS)
        features = {"generated"}
        identity: list[str] = []
        for policy_number in range(1 + rng.below(2)):
            statements: list[dict[str, object]] = []
            for statement_number in range(1 + rng.below(3)):
                # The first statement is an Allow, so that most cases grant something
                opening = policy_number == 0 and statement_number == 0
                effect = "Allow" if opening or not rng.chance(35) else "Deny"
                statement, brought = _generated_statement(rng, kind, effect)
                statements.append(statement)
                features |= brought
            identity.append(_policy(*statements))
        boundary: str | None = None
        if rng.chance(15):
            limits = [_generated_statement(rng, kind, "Allow")[0] for _ in range(1 + rng.below(2))]
            boundary = _policy(*limits)
        corpus.probe(
            f"generated-{number:03d}",
            [feature for feature in FEATURES if feature in features],
            identity,
            kind,
            boundary=boundary,
            note=f"seeded generator, {kind.name}",
        )


# --------------------------------------------------------------------------
# A permissions boundary that is evaluated
#
# The evaluator answers ``definite`` under a permissions boundary that allows
# the request for certain, and no longer caps every answer under a boundary
# ("The permissions boundary" in ``threatcode.iam.evaluate``). The cases from
# here on are there so that AWS can contradict that rule, in either direction:
# each puts a boundary under the identity policies, or beside a resource
# policy, in one of the shapes the rule names. They are added after every
# older case, so that a recording made before them stays valid.

BOUNDARIES_GUIDE: Final = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html"
)
RESOURCE_ELEMENT: Final = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html"
)
NOT_RESOURCE_ELEMENT: Final = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html"
)

_NOT_PRINCIPAL_UNDER_A_BOUNDARY: Final = Caveat(
    "exactness",
    "The IAM User Guide says that a Deny with NotPrincipal in a resource policy always denies "
    "a principal that has a permissions boundary, whatever the element lists. Without a "
    "boundary the simulator already differs from the guide on this element, and whether it "
    "knows this rule is not documented, so the evaluator keeps such a request possible and "
    "never certain, and only soundness and completeness are compared.",
    BOUNDARIES_GUIDE,
)
_OPEN_NOT_RESOURCE: Final = Caveat(
    "exactness",
    "Whether a NotResource wildcard in the resource part of an ARN matches a colon that "
    "another colon follows is not settled: the simulator matches the patterns of this "
    "element segment by segment, and the IAM User Guide defines the element as every "
    "resource except those specified. The evaluator answers with neither reading "
    "(threatcode.iam.match, the first open point), so only soundness and completeness are "
    "compared. The answer recorded here is what settles the point.",
    NOT_RESOURCE_ELEMENT,
)
_OPEN_DENY: Final = Caveat(
    "exactness",
    "Whether the Resource pattern of a Deny matches a colon with a wildcard that is not a * "
    "at its very end is not settled: the IAM User Guide says only that a * that ends a "
    "segment can expand beyond the colon, and no recorded Deny needs another wildcard to. "
    "The evaluator answers with neither reading (threatcode.iam.match, the second open "
    "point), so only soundness and completeness are compared. The answer recorded here is "
    "what settles the point.",
    RESOURCE_ELEMENT,
)

# Kinds asked about in every scenario, and kinds asked about in two of them
_BOUNDED_FULL: Final = (S3_OBJECT, DYNAMODB, LAMBDA, AC_RUNTIME)
_BOUNDED_BRIEF: Final = (SQS, SECRETS, ECR, IAM_ROLE, AC_MEMORY, KMS_KEY, STS_ROLE)


def _bounded_allow_cases(corpus: _Corpus) -> None:
    """The boundary and the identity policies both allow, or only one of them does."""
    for kind in _BOUNDED_FULL + _BOUNDED_BRIEF:
        first, last = kind.actions[0], kind.actions[-1]
        one, two = kind.resources[0], kind.resources[1]
        service = f"{kind.service}:*"
        whole = _policy(_allow(service))
        scenarios: list[tuple[str, list[str], str, str]] = [
            ("both-wide", [whole], whole, "both allow the whole service"),
            (
                "crossed",
                [_policy(_allow(first))],
                _policy(_allow(service, one)),
                "one action on any ARN under any action on one ARN",
            ),
        ]
        if kind in _BOUNDED_FULL:
            scenarios += [
                (
                    "two-statements",
                    [whole],
                    _policy(_allow(first, one), _allow(last, two)),
                    "the boundary allows one request with each of two statements",
                ),
                (
                    "lists",
                    [_policy(_allow(service, [one, two]))],
                    _policy(_allow([first, last], [two, kind.resources[2]])),
                    "Action and Resource of both as lists that share one ARN",
                ),
                (
                    "disjoint",
                    [_policy(_allow(first, one))],
                    _policy(_allow(first, two), _allow(last, one)),
                    "what the boundary allows is nothing the identity policy allows",
                ),
                (
                    "two-identity-policies",
                    [_policy(_allow(first, one)), _policy(_allow(last))],
                    _policy(_allow(service, [one, two])),
                    "two identity policies under a boundary on two ARNs",
                ),
            ]
        for slug, identity, boundary, note in scenarios:
            corpus.probe(
                f"bounded-{kind.name}-{slug}",
                ("allow",),
                identity,
                kind,
                boundary=boundary,
                note=f"boundary evaluated: {note}",
            )


def _bounded_deny_cases(corpus: _Corpus) -> None:
    """An explicit Deny in the boundary, in the identity policies, or in both."""
    for kind in _BOUNDED_FULL:
        first, last = kind.actions[0], kind.actions[-1]
        one, two = kind.resources[0], kind.resources[1]
        service = f"{kind.service}:*"
        whole = _policy(_allow(service))
        # A pattern that ends in its only wildcard: how a Deny reads it is recorded
        pattern = kind.patterns[1]
        scenarios: tuple[tuple[str, list[str], str, str], ...] = (
            (
                "boundary-denies-one",
                [whole],
                _policy(_allow("*"), _deny(first, one)),
                "the boundary denies one request",
            ),
            (
                "boundary-denies-pattern",
                [whole],
                _policy(_allow("*"), _deny(service, pattern)),
                f"the boundary denies the service on {pattern}",
            ),
            (
                "boundary-denies-not-action",
                [whole],
                _policy(_allow("*"), _statement("Deny", not_action=first, resource="*")),
                "the boundary denies every action but one",
            ),
            (
                "boundary-denies-not-resource",
                [whole],
                _policy(_allow("*"), _statement("Deny", action=service, not_resource=one)),
                "the boundary denies every ARN but one",
            ),
            (
                "identity-denies",
                [_policy(_allow(service), _deny(first, two))],
                whole,
                "the identity policy denies one request under a boundary that allows it",
            ),
            (
                "both-deny",
                [_policy(_allow(service), _deny(first, one))],
                _policy(_allow(service), _deny(last, two)),
                "each side denies another request",
            ),
        )
        for slug, identity, boundary, note in scenarios:
            corpus.probe(
                f"bounded-{kind.name}-{slug}",
                ("allow", "deny"),
                identity,
                kind,
                boundary=boundary,
                note=f"boundary evaluated: {note}",
            )
    corpus.probe(
        "bounded-s3-object-boundary-denies-everything",
        ("allow", "deny"),
        [_policy(_allow("s3:*"))],
        S3_OBJECT,
        boundary=_policy(_allow("*"), _deny("*")),
        note="boundary evaluated: the boundary allows and denies everything",
    )
    # The second open point of the matcher, asked inside a boundary: Deny twins of
    # arn-dynamodb-29, -36 and -37, each of which the Allow form matches
    crossing = (
        "arn:aws:dynamodb:us-*:table/orders",
        "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
        "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
    )
    for number, pattern in enumerate(crossing, 1):
        corpus.add(
            f"bounded-dynamodb-boundary-denies-across-a-colon-{number:02d}",
            ("allow", "deny", "arn-wildcard"),
            [_policy(_allow("dynamodb:*"))],
            DYNAMODB.actions,
            DYNAMODB.resources,
            note=f"boundary evaluated: the boundary denies on {pattern}",
            boundary=_policy(_allow("*"), _deny("dynamodb:*", pattern)),
            caveat=_OPEN_DENY,
        )


# Conditions asked about inside a boundary: one of each operator family, and the
# forms that hold for a request without the key
_BOUNDED_CONDITIONS: Final = (
    "string-equals",
    "string-like",
    "numeric-less-than",
    "date-greater-than",
    "bool-mfa",
    "ip-address",
    "arn-like",
    "null-true",
    "for-all-values-string-equals",
    "string-equals-if-exists",
)
_BOUNDED_DENY_CONDITIONS: Final = (
    "string-equals",
    "bool-mfa",
    "for-all-values-string-equals",
    "string-equals-if-exists",
)


def _bounded_condition_cases(corpus: _Corpus) -> None:
    """A condition in the boundary, asked with and without context that satisfies it."""
    get = S3_OBJECT.actions[0]
    plain = [_policy(_allow(get, _DATA))]
    by_slug = {condition.slug: condition for condition in _CONDITIONS}
    for slug in _BOUNDED_CONDITIONS:
        condition = by_slug[slug]
        contexts: list[tuple[str, tuple[ContextEntry, ...]]] = [("none", ())]
        if condition.met:
            contexts.append(("met", condition.met))
        if condition.unmet is not None:
            contexts.append(("unmet", condition.unmet))
        allowing = _policy(_allow("s3:*", condition=condition.block))
        for supplied, context in contexts:
            corpus.add(
                f"bounded-condition-{slug}-allow-{supplied}",
                ("condition",),
                plain,
                (get,),
                _CONDITION_RESOURCES,
                note=(
                    f"boundary evaluated: its Allow is under {_compact(condition.block)}, "
                    f"context {supplied}"
                ),
                boundary=allowing,
                context=context,
            )
        if slug in _BOUNDED_DENY_CONDITIONS:
            denying = _policy(_allow("*"), _deny(get, _DATA, condition=condition.block))
            for supplied, context in contexts[:2]:
                corpus.add(
                    f"bounded-condition-{slug}-deny-{supplied}",
                    ("condition", "deny"),
                    plain,
                    (get,),
                    _CONDITION_RESOURCES,
                    note=(
                        f"boundary evaluated: its Deny is under {_compact(condition.block)}, "
                        f"context {supplied}"
                    ),
                    boundary=denying,
                    context=context,
                )
    # A condition on each side, on different keys
    guarded = [_policy(_allow(get, _DATA, condition=_MFA))]
    in_region = _policy(_allow("s3:*", condition=_REGION_GUARD))
    both: tuple[tuple[str, tuple[ContextEntry, ...]], ...] = (
        ("none", ()),
        ("identity-met", _MFA_PRESENT),
        ("boundary-met", _IN_REGION),
        ("both-met", (*_MFA_PRESENT, *_IN_REGION)),
    )
    for supplied, context in both:
        corpus.add(
            f"bounded-condition-on-both-sides-{supplied}",
            ("condition",),
            guarded,
            (get,),
            _CONDITION_RESOURCES,
            note=f"boundary evaluated: a condition on each side, context {supplied}",
            boundary=in_region,
            context=context,
        )
    for supplied, context in (("none", ()), ("met", _MFA_PRESENT)):
        corpus.add(
            f"bounded-condition-identity-only-{supplied}",
            ("condition",),
            guarded,
            (get,),
            _CONDITION_RESOURCES,
            note=(
                "boundary evaluated: the identity Allow carries the condition, the boundary "
                f"none, context {supplied}"
            ),
            boundary=_policy(_allow("s3:*")),
            context=context,
        )
    # One Allow of the boundary applies whatever the context, beside one that may not
    for supplied, context in (("none", ()), ("unmet", _OUT_OF_REGION)):
        corpus.add(
            f"bounded-condition-beside-a-plain-allow-{supplied}",
            ("condition",),
            plain,
            (get,),
            _CONDITION_RESOURCES,
            note=(
                "boundary evaluated: an Allow under a condition beside one without, "
                f"context {supplied}"
            ),
            boundary=_policy(_allow("s3:*", condition=_REGION_GUARD), _allow(get, _DATA)),
            context=context,
        )


def _bounded_exclusion_cases(corpus: _Corpus) -> None:
    """NotAction and NotResource in the boundary."""
    get, put, delete = S3_OBJECT.actions
    whole = [_policy(_allow("s3:*"))]
    resources = (S3_OBJECT.resources[0], S3_OBJECT.resources[3])
    for number, excluded in enumerate(_NOT_ACTIONS, 1):
        corpus.add(
            f"bounded-not-action-s3-{number:02d}",
            ("not-action",),
            whole,
            _S3_ACTION_PROBES,
            resources,
            note=f"boundary evaluated: it allows NotAction {_compact(excluded)}",
            boundary=_policy(_statement("Allow", not_action=excluded, resource="*")),
        )
    corpus.probe(
        "bounded-not-action-s3-scoped",
        ("not-action",),
        whole,
        S3_OBJECT,
        boundary=_policy(_statement("Allow", not_action=delete, resource=_DATA)),
        note="boundary evaluated: it allows NotAction on a scoped Resource",
    )
    corpus.probe(
        "bounded-not-action-s3-on-both-sides",
        ("not-action",),
        [_policy(_statement("Allow", not_action=delete, resource="*"))],
        S3_OBJECT,
        boundary=_policy(_statement("Allow", not_action=put, resource=_DATA)),
        note="boundary evaluated: NotAction on each side, with different actions",
    )
    first = S3_OBJECT.resources[0]
    scopes: tuple[object, ...] = (
        _LOGS,
        _s3("oracle-data/reports/*"),
        "*",
        "arn:aws:s3:::*",
        [_LOGS, _s3("oracle-data-archive/*")],
        first,
        "arn:aws:s3:*",
        _s3("oracle-data/a?b/c"),
    )
    for number, scope in enumerate(scopes, 1):
        corpus.probe(
            f"bounded-not-resource-s3-{number:02d}",
            ("not-resource",),
            whole,
            S3_OBJECT,
            boundary=_policy(_statement("Allow", action=[get, put], not_resource=scope)),
            note=f"boundary evaluated: it allows NotResource {_compact(scope)}",
        )
    corpus.probe(
        "bounded-not-resource-s3-with-not-action",
        ("not-resource", "not-action"),
        whole,
        S3_OBJECT,
        boundary=_policy(_statement("Allow", not_action=delete, not_resource=_LOGS)),
        note="boundary evaluated: it allows NotAction NotResource",
    )
    corpus.probe(
        "bounded-not-resource-s3-on-both-sides",
        ("not-resource",),
        [_policy(_statement("Allow", action="s3:*", not_resource=_s3("oracle-data/tmp/*")))],
        S3_OBJECT,
        boundary=_policy(_statement("Allow", action=[get, put], not_resource=_LOGS)),
        note="boundary evaluated: NotResource on each side, with different scopes",
    )
    # The patterns of not-resource-dynamodb-allow-01 to -04, now in the boundary. In
    # the last two a wildcard has to match a colon that another colon follows
    tables: tuple[str, ...] = (
        "arn:aws:dynamodb:us-east-1:*:table/orders",
        "arn:aws:dynamodb:*:123456789012:table/*",
        "arn:aws:dynamodb:us-*:table/orders",
        "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
    )
    for number, scope in enumerate(tables, 1):
        corpus.probe(
            f"bounded-not-resource-dynamodb-{number:02d}",
            ("not-resource", "arn-wildcard"),
            [_policy(_allow("dynamodb:*"))],
            DYNAMODB,
            boundary=_policy(_statement("Allow", action="dynamodb:*", not_resource=scope)),
            note=f"boundary evaluated: it allows NotResource {_compact(scope)}",
        )
    # The first open point of the matcher, asked inside a boundary: a wildcard in
    # the resource part that a colon follows, probed with one name and with two
    qualified = f"{_FUNCTION}:*:prod"
    functions = (
        f"{_FUNCTION}:billing:prod",
        f"{_FUNCTION}:billing:v1:prod",
        f"{_FUNCTION}:billing",
    )
    for slug, boundary in (
        ("allow", _policy(_statement("Allow", action="lambda:*", not_resource=qualified))),
        (
            "deny",
            _policy(_allow("*"), _statement("Deny", action="lambda:*", not_resource=qualified)),
        ),
    ):
        corpus.add(
            f"bounded-not-resource-lambda-qualifier-{slug}",
            ("not-resource", "arn-wildcard") + (("deny",) if slug == "deny" else ()),
            [_policy(_allow("lambda:*"))],
            LAMBDA.actions[:2],
            functions,
            note=f"boundary evaluated: its {slug} has NotResource {qualified}",
            boundary=boundary,
            caveat=_OPEN_NOT_RESOURCE,
        )


# Resource patterns of a boundary whose wildcards have to match a colon to
# match the ARNs asked about, or that are shorter than an ARN
_BOUNDED_CROSSING: Final = (
    (
        DYNAMODB,
        (
            "arn:aws:dynamodb:us-*:table/orders",
            "arn:aws:dynamodb:*:table/orders",
            "arn:aws:dynamodb:us-east-1*:table/orders",
            "arn:aws:*:table/orders",
            "arn:*:table/orders",
            "arn:aws:dynamodb:*",
            "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
            "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
            "arn:aws:dynamodb:*table/orders",
            "arn:aws:dynamodb:*/orders",
        ),
    ),
    (
        LAMBDA,
        (
            f"{_FUNCTION}?billing",
            f"{_FUNCTION}*billing",
            f"{_FUNCTION}:*:prod",
            f"{_FUNCTION}:billing?prod",
            "arn:aws:lambda:*:function:billing",
            "arn:aws:lambda:us-east-1:*billing",
        ),
    ),
    (
        S3_OBJECT,
        (
            "arn:aws:s3:*",
            "arn:aws:s3*",
            "arn:*",
            "*:oracle-data/reports/q1.csv",
            "arn:aws:s3:*:*:oracle-data/*",
            _s3("oracle-data/a?b/c"),
        ),
    ),
    (SQS, ("arn:aws:sqs:*:jobs", "arn:aws:sqs:*jobs")),
    (IAM_ROLE, ("arn:aws:iam:*:role/agent-a", "arn:aws:iam:*")),
)


def _bounded_wildcard_cases(corpus: _Corpus) -> None:
    """Resource patterns in the boundary whose wildcards cross colons."""
    for kind, patterns in _BOUNDED_CROSSING:
        service = f"{kind.service}:*"
        for number, pattern in enumerate(patterns, 1):
            features = ["arn", "arn-wildcard"]
            if pattern.count(":") < 5:
                features.append("short-arn")
            corpus.probe(
                f"bounded-arn-{kind.name}-{number:02d}",
                features,
                [_policy(_allow(service))],
                kind,
                boundary=_policy(_allow(service, pattern)),
                note=f"boundary evaluated: it allows the service on {pattern}",
            )
    # A pattern that crosses colons on each side: what both match is one table
    corpus.probe(
        "bounded-arn-dynamodb-on-both-sides",
        ("arn", "arn-wildcard", "short-arn"),
        [_policy(_allow("dynamodb:*", "arn:aws:dynamodb:us-*:table/orders"))],
        DYNAMODB,
        boundary=_policy(_allow("dynamodb:*", "arn:aws:dynamodb:*:123456789012:table/o*")),
        note="boundary evaluated: a pattern that crosses colons on each side",
    )


def _bounded_variable_cases(corpus: _Corpus) -> None:
    """Policy variables in the boundary, and the same text under the 2008 rules."""
    get = ("s3:GetObject",)
    whole = [_policy(_allow("s3:*"))]
    home = _s3("oracle-data/home/${aws:username}/*")
    homes = (
        _s3("oracle-data/home/oracle-caller/notes.txt"),
        _s3("oracle-data/home/someone-else/notes.txt"),
    )
    as_text = (_s3("oracle-data/home/${aws:username}/notes.txt"),)
    for label, version in _VERSIONS[:2]:
        bounded = _policy(_allow(get[0], home), version=version)
        features = ["policy-variable"] + ([] if version == VERSION_2012 else ["version-2008"])
        for supplied, context in (("none", ()), ("met", _USER_NAME)):
            corpus.add(
                f"bounded-variable-username-{label}-{supplied}",
                features,
                whole,
                get,
                homes,
                note=(
                    "boundary evaluated: ${aws:username} in its Resource, "
                    f"Version {label}, context {supplied}"
                ),
                boundary=bounded,
                context=context,
            )
        corpus.add(
            f"bounded-variable-username-{label}-as-text",
            features,
            whole,
            get,
            as_text,
            note=(
                "boundary evaluated: ${aws:username} in its Resource, "
                f"Version {label}, asked about with the variable as text"
            ),
            boundary=bounded,
        )
    for supplied, context in (("none", ()), ("met", _USER_NAME)):
        corpus.add(
            f"bounded-variable-in-the-identity-policy-{supplied}",
            ("policy-variable",),
            [_policy(_allow(get[0], home))],
            get,
            homes,
            note=(
                "boundary evaluated: the variable is in the identity policy, the boundary "
                f"is plain, context {supplied}"
            ),
            boundary=_policy(_allow("s3:*", _DATA)),
            context=context,
        )
    tag = "aws:PrincipalTag/owner"
    owner = {"StringEquals": {tag: "${aws:username}"}}
    in_condition: tuple[tuple[str, tuple[ContextEntry, ...]], ...] = (
        ("none", ()),
        ("met", (_ctx(tag, "string", "oracle-caller"), *_USER_NAME)),
        ("unmet", (_ctx(tag, "string", "someone-else"), *_USER_NAME)),
    )
    for supplied, context in in_condition:
        corpus.add(
            f"bounded-variable-in-a-condition-{supplied}",
            ("policy-variable", "condition"),
            [_policy(_allow(get[0], _DATA))],
            get,
            _CONDITION_RESOURCES,
            note=f"boundary evaluated: a variable in a condition value, context {supplied}",
            boundary=_policy(_allow("s3:*", condition=owner)),
            context=context,
        )


def _bounded_resource_policy_cases(corpus: _Corpus) -> None:
    """A resource policy beside a boundary: who is named, and what the boundary allows."""
    get, put, delete = S3_OBJECT.actions
    objects = S3_OBJECT.resources[:3]
    full = _policy(_allow("s3:*"))
    same = _policy(_allow([get, put], _DATA))
    half = _policy(_allow(get))
    elsewhere = _policy(_allow("s3:*", _LOGS))
    denying = _policy(_allow("*"), _deny(put))
    under_mfa = _policy(_allow("s3:*", condition=_MFA))

    def grant(effect: str, **who: object) -> dict[str, object]:
        return _statement(effect, action=[get, put], resource=_DATA, **who)

    def bucket(
        slug: str,
        statement: dict[str, object],
        boundary: str,
        note: str,
        *,
        caller: str,
        identity: str = _IDLE,
        features: Sequence[str] = (),
        context: Sequence[ContextEntry] = (),
        caveat: Caveat | None = None,
    ) -> None:
        corpus.add(
            f"bounded-resource-policy-s3-{slug}",
            features,
            [identity],
            S3_OBJECT.actions,
            objects,
            note=f"boundary evaluated: {note}",
            boundary=boundary,
            resource_policy=_policy(statement),
            caller_arn=caller,
            resource_owner=OWNER,
            context=context,
            caveat=caveat,
        )

    for asked, caller in _CALLERS:
        named: dict[str, object] = {"AWS": caller}
        account: dict[str, object] = {"AWS": OWNER}
        as_a = f"asked as a {asked}"
        role_only = asked == "role"
        table: list[tuple[str, dict[str, object], str, str]] = [
            ("open-account-root", grant("Allow", principal=account), full, "S3 for the account"),
            ("open-star", grant("Allow", principal="*"), full, "S3 for everyone"),
            ("same-caller", grant("Allow", principal=named), same, "the same for the caller"),
            ("half-caller", grant("Allow", principal=named), half, "one action of the caller's"),
            (
                "elsewhere-caller",
                grant("Allow", principal=named),
                elsewhere,
                "S3 on another bucket than the caller's",
            ),
            (
                "denying-caller",
                grant("Allow", principal=named),
                denying,
                "everything, with a Deny on one action of the caller's",
            ),
        ]
        if role_only:
            table += [
                (
                    "open-account-id",
                    grant("Allow", principal={"AWS": ACCOUNT}),
                    full,
                    "S3 for the account, named by its id",
                ),
                (
                    "open-list-with-caller",
                    grant("Allow", principal={"AWS": [caller, FOREIGN_OWNER]}),
                    full,
                    "S3 for a list that holds the caller",
                ),
                (
                    "open-other-role",
                    grant("Allow", principal={"AWS": BYSTANDER_ROLE}),
                    full,
                    "S3 for another role",
                ),
                (
                    "same-account-root",
                    grant("Allow", principal=account),
                    same,
                    "the same for the account",
                ),
                (
                    "half-account-root",
                    grant("Allow", principal=account),
                    half,
                    "one action of the account's",
                ),
                (
                    "denying-account-root",
                    grant("Allow", principal=account),
                    denying,
                    "everything, with a Deny on one action of the account's",
                ),
                (
                    "denying-star",
                    grant("Allow", principal="*"),
                    denying,
                    "everything, with a Deny on one action of everyone's",
                ),
            ]
        for slug, statement, boundary, note in table:
            bucket(
                f"{asked}-{slug}",
                statement,
                boundary,
                f"it allows {note}, {as_a}",
                caller=caller,
                features=("deny",) if slug.startswith("denying") else (),
            )
        bucket(
            f"{asked}-identity-under-half-and-account",
            _statement("Allow", principal=account, action=put, resource=_DATA),
            half,
            f"the identity policy allows S3, the boundary one action, the account another, {as_a}",
            caller=caller,
            identity=full,
        )
        bucket(
            f"{asked}-open-deny-caller",
            grant("Deny", principal=named),
            full,
            f"the resource policy denies what identity policy and boundary allow, {as_a}",
            caller=caller,
            identity=full,
            features=("deny",),
        )
        if not role_only:
            continue
        for slug, principal in (("caller", named), ("other-role", {"AWS": BYSTANDER_ROLE})):
            bucket(
                f"{asked}-open-deny-not-principal-{slug}",
                grant("Deny", not_principal=principal),
                full,
                f"a Deny to everyone but {slug} beside a boundary, {as_a}",
                caller=caller,
                identity=full,
                features=("not-principal", "deny"),
                caveat=_NOT_PRINCIPAL_UNDER_A_BOUNDARY,
            )
        for supplied, context in (("none", ()), ("met", _MFA_PRESENT)):
            bucket(
                f"{asked}-open-condition-in-the-resource-policy-{supplied}",
                grant("Allow", principal=named, condition=_MFA),
                full,
                f"S3, the resource policy Allow carries a condition, context {supplied}, {as_a}",
                caller=caller,
                features=("condition",),
                context=context,
            )
            bucket(
                f"{asked}-condition-in-the-boundary-{supplied}",
                grant("Allow", principal=named),
                under_mfa,
                f"S3 under a condition, context {supplied}, {as_a}",
                caller=caller,
                features=("condition",),
                context=context,
            )

    queue = SQS.resources[:2]
    queues = f"{_QUEUES}:jobs*"
    send, receive = SQS.actions[0], SQS.actions[1]
    queue_policies: tuple[tuple[str, object, str, str], ...] = (
        ("open-caller", {"AWS": ROLE_CALLER}, _policy(_allow("sqs:*")), "SQS"),
        ("open-account-root", {"AWS": OWNER}, _policy(_allow("sqs:*")), "SQS"),
        ("elsewhere-caller", {"AWS": ROLE_CALLER}, _policy(_allow("s3:*")), "another service"),
        (
            "denying-caller",
            {"AWS": ROLE_CALLER},
            _policy(_allow("*"), _deny(send)),
            "everything, with a Deny on one action",
        ),
    )
    for slug, trusted, boundary, note in queue_policies:
        corpus.add(
            f"bounded-resource-policy-sqs-{slug}",
            ("deny",) if slug.startswith("denying") else (),
            [_IDLE],
            SQS.actions,
            queue,
            note=f"boundary evaluated: a queue policy beside a boundary that allows {note}",
            boundary=boundary,
            resource_policy=_policy(
                _statement("Allow", principal=trusted, action=[send, receive], resource=queues)
            ),
            caller_arn=ROLE_CALLER,
            resource_owner=OWNER,
        )
    for slug, trusted, boundary in (
        ("open-caller", {"AWS": ROLE_CALLER}, _policy(_allow("s3:ListBucket"))),
        ("elsewhere-account-root", {"AWS": OWNER}, _policy(_allow("s3:GetBucketLocation"))),
    ):
        corpus.add(
            f"bounded-resource-policy-s3-bucket-{slug}",
            (),
            [_IDLE],
            S3_BUCKET.actions,
            S3_BUCKET.resources[:1],
            note="boundary evaluated: a bucket policy on the bucket itself beside a boundary",
            boundary=boundary,
            resource_policy=_policy(
                _statement(
                    "Allow",
                    principal=trusted,
                    action="s3:ListBucket",
                    resource=S3_BUCKET.resources[0],
                )
            ),
            caller_arn=ROLE_CALLER,
            resource_owner=OWNER,
        )


_BOUNDED_SEED: Final = 0xB0DA57
_BOUNDED_GENERATED: Final = 30
_BOUNDED_GENERATED_KINDS: Final = (
    S3_OBJECT,
    S3_OBJECT,
    DYNAMODB,
    DYNAMODB,
    LAMBDA,
    SQS,
    SECRETS,
    ECR,
    IAM_ROLE,
    AC_RUNTIME,
    AC_MEMORY,
)


def _generated_bounded_cases(corpus: _Corpus) -> None:
    """Cases drawn from a second seeded generator, each with a boundary.

    The identity policies are drawn as in ``_generated_cases``. The boundary
    holds one to three statements, the first an Allow and each later one a
    Deny one time in three.
    """
    rng = _Rng(_BOUNDED_SEED)
    for number in range(_BOUNDED_GENERATED):
        kind = rng.pick(_BOUNDED_GENERATED_KINDS)
        features = {"generated"}
        identity: list[str] = []
        for policy_number in range(1 + rng.below(2)):
            statements: list[dict[str, object]] = []
            for statement_number in range(1 + rng.below(2)):
                opening = policy_number == 0 and statement_number == 0
                effect = "Allow" if opening or not rng.chance(25) else "Deny"
                statement, brought = _generated_statement(rng, kind, effect)
                statements.append(statement)
                features |= brought
            identity.append(_policy(*statements))
        limits: list[dict[str, object]] = []
        for statement_number in range(1 + rng.below(3)):
            effect = "Allow" if statement_number == 0 or not rng.chance(33) else "Deny"
            statement, brought = _generated_statement(rng, kind, effect)
            limits.append(statement)
            features |= brought
        corpus.probe(
            f"generated-bounded-{number:03d}",
            [feature for feature in FEATURES if feature in features],
            identity,
            kind,
            boundary=_policy(*limits),
            note=f"second seeded generator, a boundary under {kind.name}",
        )


def _nowhere_cases(corpus: _Corpus) -> None:
    """Statements that may allow an action nowhere, and an empty Condition block.

    Added after the boundary recording. An Allow whose NotResource covers every ARN
    of the action is no grant (``threatcode.iam.grants``): a whole service by prefix,
    every ARN, and the same beside a plain Allow, which alone grants. One whose
    patterns cover every bucket asked about but one grants on that one. An empty
    Condition block, in an identity policy and in a boundary, is a document nothing
    recorded says AWS takes. The malformed ones put a number or a boolean where IAM
    takes a string, as ``threatcode.iam.documents`` refuses them in a template.
    """
    get, put, _ = S3_OBJECT.actions
    tokens = list(AC_IDENTITY.actions)
    whole_service = f"arn:aws:{_AGENTCORE}:*"
    corpus.probe(
        "nowhere-not-resource-whole-service",
        ("not-resource", "agentcore"),
        [_policy(_statement("Allow", action=tokens, not_resource=whole_service))],
        AC_IDENTITY,
        note=f"Allow the token actions NotResource {whole_service}",
    )
    corpus.probe(
        "nowhere-not-resource-every-arn",
        ("not-resource",),
        [_policy(_statement("Allow", action=[get, put], not_resource="arn:*"))],
        S3_OBJECT,
        note="Allow NotResource arn:*",
    )
    corpus.probe(
        "nowhere-not-resource-every-bucket-but-one",
        ("not-resource", "arn-wildcard"),
        [
            _policy(
                _statement(
                    "Allow",
                    action=[get, put],
                    not_resource=[_s3("oracle-data-*"), _s3("oracle-l*")],
                )
            )
        ],
        S3_OBJECT,
        note="Allow NotResource that leaves out every bucket asked about but oracle-data",
    )
    corpus.probe(
        "nowhere-not-resource-s3-beside-a-plain-allow",
        ("not-resource", "allow"),
        [
            _policy(
                _statement("Allow", action=[get, put], not_resource="arn:aws:s3:::*"),
                _allow(get, _DATA),
            )
        ],
        S3_OBJECT,
        note="Allow NotResource arn:aws:s3:::*, and Allow s3:GetObject on oracle-data/*",
    )
    corpus.probe(
        "nowhere-not-resource-agentcore-beside-a-plain-allow",
        ("not-resource", "allow", "agentcore"),
        [
            _policy(
                _statement("Allow", action=tokens, not_resource=whole_service),
                _allow(tokens[1], f"{_DIRECTORY}/workload-identity/agent_a"),
            )
        ],
        AC_IDENTITY,
        note=f"Allow NotResource {whole_service}, and Allow one token action on agent_a",
    )
    empty = _statement("Allow", action=get, resource=_DATA, condition={})
    corpus.probe(
        "nowhere-empty-condition-identity",
        ("condition",),
        [_policy(empty)],
        S3_OBJECT,
        note="Allow s3:GetObject on oracle-data/* with Condition {}",
    )
    corpus.probe(
        "nowhere-empty-condition-boundary",
        ("condition",),
        [_policy(_allow([get, put], _DATA))],
        S3_OBJECT,
        boundary=_policy(_statement("Allow", action=get, resource="*", condition={})),
        note="Allow s3:GetObject and PutObject on oracle-data/*, under a boundary that "
        "allows s3:GetObject with Condition {}",
    )
    grant = _allow(get, _DATA)
    table: tuple[tuple[str, dict[str, object], str], ...] = (
        ("resource-number", {**grant, "Resource": 7}, "Resource as a number"),
        (
            "not-resource-boolean",
            {"Effect": "Allow", "Action": get, "NotResource": True},
            ("NotResource as a boolean"),
        ),
        ("sid-number", {"Sid": 12, **grant}, "Sid as a number"),
        ("sid-boolean", {"Sid": True, **grant}, "Sid as a boolean"),
        (
            "condition-operator-number",
            {**grant, "Condition": {"StringEquals": 5}},
            "the keys of a condition operator as a number",
        ),
    )
    for slug, statement, note in table:
        corpus.add(
            f"nowhere-malformed-{slug}",
            ("malformed",),
            [_document(Version=VERSION_2012, Statement=[statement])],
            (get,),
            S3_OBJECT.resources[:2],
            note=f"not valid: {note}",
        )


def _secure_transport_cases(corpus: _Corpus) -> None:
    """The Deny that CDK's ``enforceSSL`` writes on a bucket, and its near relatives.

    Each is asked with ``aws:SecureTransport`` given as true, as false and not given.
    The note of each case says what AWS is expected to answer, so that the recording
    can contradict it: a ``Bool`` Deny applies only when the key is given and matches,
    a ``BoolIfExists`` one also when the key is not given.
    """
    get = S3_OBJECT.actions[0]
    bucket = _s3("oracle-data")
    identity = _policy(_allow(get, _DATA))

    def deny(operator: str, value: object) -> dict[str, object]:
        return _statement(
            "Deny",
            principal="*",
            action="s3:*",
            resource=[bucket, _DATA],
            condition={operator: {"aws:SecureTransport": value}},
        )

    contexts: tuple[tuple[str, tuple[ContextEntry, ...]], ...] = (
        ("true", _one("aws:SecureTransport", "boolean", "true")),
        ("false", _one("aws:SecureTransport", "boolean", "false")),
        ("none", ()),
    )
    # slug, the Deny, where it stands, and for each context whether AWS denies
    shapes: tuple[tuple[str, dict[str, object], bool, dict[str, bool]], ...] = (
        ("bucket-bool", deny("Bool", "false"), True, {"true": False, "false": True, "none": False}),
        (
            "bucket-bool-json-false",
            deny("Bool", False),
            True,
            {"true": False, "false": True, "none": False},
        ),
        (
            "bucket-bool-if-exists",
            deny("BoolIfExists", "false"),
            True,
            {"true": False, "false": True, "none": True},
        ),
        (
            "bucket-bool-inverted",
            deny("Bool", "true"),
            True,
            {"true": True, "false": False, "none": False},
        ),
        (
            "identity-bool",
            deny("Bool", "false"),
            False,
            {"true": False, "false": True, "none": False},
        ),
    )
    for slug, statement, on_the_bucket, denies in shapes:
        for supplied, context in contexts:
            expected = "denied" if denies[supplied] else "allowed"
            if on_the_bucket:
                corpus.add(
                    f"secure-transport-{slug}-{supplied}",
                    ("deny", "resource-policy", "condition"),
                    [identity],
                    (get,),
                    S3_OBJECT.resources[:2],
                    note=(
                        f"bucket policy Deny under {_compact(statement['Condition'])}, identity "
                        f"Allow s3:GetObject, aws:SecureTransport {supplied}: AWS expected "
                        f"{expected}"
                    ),
                    resource_policy=_policy(statement),
                    caller_arn=ROLE_CALLER,
                    resource_owner=OWNER,
                    context=context,
                )
                continue
            in_identity = {key: value for key, value in statement.items() if key != "Principal"}
            corpus.add(
                f"secure-transport-{slug}-{supplied}",
                ("deny", "condition"),
                [_policy(_allow(get, _DATA), in_identity)],
                (get,),
                S3_OBJECT.resources[:2],
                note=(
                    f"identity Deny under {_compact(statement['Condition'])} beside Allow "
                    f"s3:GetObject, aws:SecureTransport {supplied}: AWS expected {expected}"
                ),
                context=context,
            )


def build_corpus() -> list[CaseSpec]:
    """Every case, in the order ``cases.json`` lists them."""
    corpus = _Corpus()
    _basic_cases(corpus)
    _structure_cases(corpus)
    _action_cases(corpus)
    _arn_cases(corpus)
    _not_resource_cases(corpus)
    _boundary_cases(corpus)
    _resource_policy_cases(corpus)
    _condition_cases(corpus)
    _variable_cases(corpus)
    _spelling_cases(corpus)
    _malformed_cases(corpus)
    _agentcore_cases(corpus)
    _beyond_the_simulator_cases(corpus)
    _generated_cases(corpus)
    # Added after the first recording; nothing above may come after these
    _bounded_allow_cases(corpus)
    _bounded_deny_cases(corpus)
    _bounded_condition_cases(corpus)
    _bounded_exclusion_cases(corpus)
    _bounded_wildcard_cases(corpus)
    _bounded_variable_cases(corpus)
    _bounded_resource_policy_cases(corpus)
    _generated_bounded_cases(corpus)
    # Added after the boundary recording; nothing above may come after these
    _nowhere_cases(corpus)
    _secure_transport_cases(corpus)
    return corpus.cases

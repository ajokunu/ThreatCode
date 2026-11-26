"""The snapshot fixtures of ``tests/fixtures/agentcore_snapshot``, built from raw answers.

Each case is the deployed form of a fixture of ``tests/fixtures/agentcore``: the
answers AWS would give to the collector's calls for that stack, written by hand in
the shapes botocore returns, and kept through the collector's own path
(``redact_answer`` with a ``Fingerprint``, which redacts by the keep-list, then
``resolve_environment`` over the names the run collected, and the strict ``Snapshot``
model). So a fixture file is exactly what the collector would write for that stack.
The raw answers hold canary values in fields the keep-lists drop; no file may hold
one.

``python -m tests.test_collector.snapshot_cases`` writes the files again; the tests
hold each file equal to what this module builds.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from threatcode.agentcore.collector.allowlist import OperationSpec, spec_for
from threatcode.agentcore.collector.redact import (
    Fingerprint,
    RedactedAnswer,
    collected_names,
    known_digests,
    redact_answer,
    resolve_environment,
)
from threatcode.agentcore.collector.snapshot import (
    VERSION_UNKNOWN,
    Absent,
    Call,
    Denied,
    Failed,
    NotMade,
    Ok,
    Page,
    Snapshot,
    Source,
    Throttled,
    Truncated,
    dump_snapshot,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore_snapshot"
ACCOUNT = "123456789012"
REGION = "us-east-1"
AGENTCORE = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:"
ROLES = f"arn:aws:iam::{ACCOUNT}:role/"
ECR_HOST = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"
AC = "bedrock-agentcore-control"
CANARY = "CANARY-7f3c1e-secret-value"
"""Planted in fields the keep-lists drop; it must never reach a snapshot file."""
CREATED = "2026-10-01T00:00:00Z"
"""The time stamps the model requires of an answer; every keep-list drops them."""

Json = dict[str, Any]


def document(*statements: Json) -> Json:
    return {"Version": "2012-10-17", "Statement": list(statements)}


TRUST = document(
    {
        "Sid": "AssumeRolePolicy",
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ACCOUNT},
            "ArnLike": {"aws:SourceArn": f"{AGENTCORE}*"},
        },
    }
)
LAMBDA_TRUST = document(
    {
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
)


@dataclass(frozen=True)
class RawAnswer:
    """What AWS answered to one call of a case, before anything was kept.

    ``parameters`` are the call's parameters as the API takes them; ``pages`` the raw
    answers of an answered call; ``error`` the error code of one that failed. The end to
    end test (``test_end_to_end.py``) hands these to botocore's Stubber.
    """

    service: str
    operation: str
    parameters: Mapping[str, Any]
    pages: tuple[Json, ...] = ()
    error: str = ""
    truncated: bool = False
    region: str = REGION
    """The Region whose endpoint the call goes to: a bucket's own for its policy."""
    not_made: bool = False
    """A call the collector decides not to make: Stubber holds no answer for it."""


def caller_identity(account: str) -> Json:
    """The answer of sts GetCallerIdentity for the collector's own profile."""
    return {
        "UserId": "AIDAEXAMPLECOLLECTOR0",
        "Account": account,
        "Arn": f"arn:aws:iam::{account}:user/collector",
    }


@dataclass
class Recorder:
    """The calls of one collection, in order, each kept as the collector keeps it.

    The first call is sts GetCallerIdentity, whose answer the collector reads and never
    writes: the snapshot keeps its outcome with an empty page.
    """

    region: str = REGION
    account: str = ACCOUNT
    calls: list[Call] = field(default_factory=list)
    _fingerprint: Fingerprint = field(default_factory=Fingerprint)
    _pending: dict[int, tuple[Call, tuple[RedactedAnswer, ...]]] = field(default_factory=dict)
    """The redacted pages of each answered call, with environment values still pending,
    by the identity of the call; ``snapshot`` resolves them as the collector does."""
    _raw: dict[int, tuple[Call, RawAnswer]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.ok("sts", "GetCallerIdentity", caller_identity(self.account))

    def _redact(self, spec: OperationSpec, pages: Sequence[Json]) -> tuple[RedactedAnswer, ...]:
        return tuple(redact_answer(spec, page, fingerprint=self._fingerprint) for page in pages)

    def _record(self, call: Call, raw: RawAnswer) -> None:
        self.calls.append(call)
        self._raw[id(call)] = (call, raw)

    def _answered(self, call: Call, redacted: tuple[RedactedAnswer, ...], raw: RawAnswer) -> None:
        self._record(call, raw)
        self._pending[id(call)] = (call, redacted)

    def ok(
        self,
        service: str,
        operation: str,
        *pages: Json,
        in_region: str = REGION,
        **parameters: Any,
    ) -> None:
        answers = pages or ({},)
        redacted = self._redact(spec_for(service, operation), answers)
        kept = tuple(Page.from_redacted(page) for page in redacted)
        call = Call(
            service=service,
            operation=operation,
            parameters=_parameters(parameters),
            result=Ok(outcome="ok", pages=kept),
        )
        raw = RawAnswer(service, operation, parameters, answers, region=in_region)
        self._answered(call, redacted, raw)

    def truncated(self, service: str, operation: str, *pages: Json, **parameters: Any) -> None:
        redacted = self._redact(spec_for(service, operation), pages)
        kept = tuple(Page.from_redacted(page) for page in redacted)
        call = Call(
            service=service,
            operation=operation,
            parameters=_parameters(parameters),
            result=Truncated(outcome="truncated", pages=kept, cap="pages"),
        )
        raw = RawAnswer(service, operation, parameters, pages, truncated=True)
        self._answered(call, redacted, raw)

    def fail_instead(self, operation: str, outcome: str, code: str) -> None:
        """Replace every call of ``operation`` by one that failed with ``code``."""
        result = {"denied": Denied, "throttled": Throttled, "failed": Failed}[outcome]
        for index, call in enumerate(self.calls):
            if call.operation != operation:
                continue
            raw = self._raw.pop(id(call))[1]
            self._pending.pop(id(call), None)
            failed = Call(
                service=call.service,
                operation=operation,
                parameters=dict(call.parameters),
                result=result(outcome=outcome, code=code),  # type: ignore[arg-type]
            )
            self.calls[index] = failed
            self._raw[id(failed)] = (
                failed,
                RawAnswer(call.service, operation, raw.parameters, error=code),
            )

    def raw_answers(self) -> list[RawAnswer]:
        """The raw answer of every call, in order; a call a case replaced has none."""
        found: list[RawAnswer] = []
        for call in self.calls:
            entry = self._raw.get(id(call))
            if entry is None or entry[0] is not call:
                raise ValueError(f"{call.operation}: changed after it was recorded")
            found.append(entry[1])
        return found

    def not_made(self, reason: str, service: str, operation: str, **parameters: Any) -> None:
        call = Call(
            service=service,
            operation=operation,
            parameters=_parameters(parameters),
            result=NotMade(outcome="not_made", reason=reason),  # type: ignore[arg-type]
        )
        self._record(call, RawAnswer(service, operation, parameters, not_made=True))

    def failed(
        self,
        outcome: str,
        code: str,
        service: str,
        operation: str,
        in_region: str = REGION,
        **parameters: Any,
    ) -> None:
        result = {
            "absent": Absent,
            "denied": Denied,
            "throttled": Throttled,
            "failed": Failed,
        }[outcome](outcome=outcome, code=code)
        call = Call(
            service=service,
            operation=operation,
            parameters=_parameters(parameters),
            result=result,  # type: ignore[arg-type]
        )
        self._record(call, RawAnswer(service, operation, parameters, error=code, region=in_region))

    def absent(
        self, code: str, service: str, operation: str, in_region: str = REGION, **parameters: Any
    ) -> None:
        self.failed("absent", code, service, operation, in_region, **parameters)

    def _resolved(self) -> tuple[Call, ...]:
        """The calls, each environment value kept only when it names a collected resource.

        A call a case replaced after recording it (``model_copy``) is taken as it is.
        """
        answered = [
            (call, self._pending[id(call)][1])
            for call in self.calls
            if id(call) in self._pending and self._pending[id(call)][0] is call
        ]
        names = collected_names(
            ((call.spec, page.data) for call, pages in answered for page in pages),
            partition="aws",
            region=self.region,
            account=self.account,
        )
        known = known_digests(names, self._fingerprint)
        resolved = {
            id(call): tuple(Page.from_redacted(resolve_environment(page, known)) for page in pages)
            for call, pages in answered
        }
        calls: list[Call] = []
        for call in self.calls:
            pages = resolved.get(id(call))
            result = call.result
            if pages is not None and isinstance(result, Ok):
                result = Ok(outcome="ok", pages=pages)
            elif pages is not None and isinstance(result, Truncated):
                result = Truncated(outcome="truncated", pages=pages, cap=result.cap)
            calls.append(
                Call(
                    service=call.service,
                    operation=call.operation,
                    parameters=call.parameters,
                    result=result,
                )
            )
        return tuple(calls)

    def snapshot(self) -> Snapshot:
        return Snapshot(
            format="threatcode.agentcore.snapshot",
            version=1,
            source=Source(
                region=self.region,
                partition="aws",
                account=self.account,
                account_ids="kept",
                threatcode_version="0.0.0",
                botocore_version="1.44.11",
                collected_utc="2026-11-24T12:00:00Z",
            ),
            calls=self._resolved(),
        )


def _parameters(parameters: Mapping[str, Any]) -> dict[str, Any]:
    return {
        name: tuple(value) if isinstance(value, list) else value
        for name, value in parameters.items()
    }


# -- The pieces of a stack, as the API answers them ---------------------------------------------


@dataclass(frozen=True)
class Role:
    name: str
    inline: Sequence[tuple[str, Json]] = ()
    managed: Sequence[str] = ()
    trust: Json = field(default_factory=lambda: TRUST)

    @property
    def arn(self) -> str:
        return ROLES + self.name

    def detail(self) -> Json:
        return {
            "Path": "/",
            "RoleName": self.name,
            "RoleId": f"AROA{self.name.upper().replace('-', '')[:16]:0<17}",
            "Arn": self.arn,
            "CreateDate": "2026-10-01T00:00:00Z",
            "AssumeRolePolicyDocument": self.trust,
            "InstanceProfileList": [],
            "RolePolicyList": [
                {"PolicyName": name, "PolicyDocument": text} for name, text in self.inline
            ],
            "AttachedManagedPolicies": [
                {"PolicyName": arn.rsplit("/", 1)[-1], "PolicyArn": arn} for arn in self.managed
            ],
            "Tags": [{"Key": "owner", "Value": CANARY}],
            "RoleLastUsed": {},
        }


@dataclass(frozen=True)
class Runtime:
    name: str
    suffix: str
    role: str
    image: str
    environment: Mapping[str, str] = field(default_factory=dict)
    version: str = "1"
    authorizer: Json | None = None
    served: bool = True
    """Whether an endpoint serves the runtime; one that none serves has no endpoint."""

    @property
    def id(self) -> str:
        return f"{self.name}-{self.suffix}"

    @property
    def arn(self) -> str:
        return f"{AGENTCORE}runtime/{self.id}"

    def summary(self) -> Json:
        return {
            "agentRuntimeArn": self.arn,
            "agentRuntimeId": self.id,
            "agentRuntimeVersion": self.version,
            "agentRuntimeName": self.name,
            "description": CANARY,
            "lastUpdatedAt": "2026-10-01T00:00:00Z",
            "status": "READY",
        }

    def answer(self) -> Json:
        answer: Json = {
            "agentRuntimeArn": self.arn,
            "agentRuntimeName": self.name,
            "agentRuntimeId": self.id,
            "agentRuntimeVersion": self.version,
            "roleArn": ROLES + self.role,
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "status": "READY",
            "createdAt": CREATED,
            "lastUpdatedAt": CREATED,
            "lifecycleConfiguration": {"idleRuntimeSessionTimeout": 900, "maxLifetime": 28800},
            "description": CANARY,
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": self.image}},
            "environmentVariables": {**self.environment, "API_TOKEN": CANARY},
            "workloadIdentityDetails": {
                "workloadIdentityArn": (
                    f"{AGENTCORE}workload-identity-directory/default/workload-identity/{self.name}"
                )
            },
        }
        if self.authorizer is not None:
            answer["authorizerConfiguration"] = self.authorizer
        return answer

    def endpoints(self) -> Json:
        if not self.served:
            return {"runtimeEndpoints": []}
        return {
            "runtimeEndpoints": [
                {
                    "name": "DEFAULT",
                    "liveVersion": self.version,
                    "agentRuntimeEndpointArn": f"{self.arn}/runtime-endpoint/DEFAULT",
                    "agentRuntimeArn": self.arn,
                    "status": "READY",
                    "createdAt": CREATED,
                    "lastUpdatedAt": CREATED,
                    "id": "DEFAULT",
                    "description": CANARY,
                }
            ]
        }


def record_runtimes(
    recorder: Recorder,
    runtimes: Sequence[Runtime],
    *,
    policies: Mapping[str, Json] | None = None,
    get: Callable[[Recorder, Runtime], None] | None = None,
) -> None:
    """ListAgentRuntimes and, for each runtime, its endpoints, version and policies."""
    recorder.ok(AC, "ListAgentRuntimes", {"agentRuntimes": [item.summary() for item in runtimes]})
    for runtime in runtimes:
        recorder.ok(AC, "ListAgentRuntimeEndpoints", runtime.endpoints(), agentRuntimeId=runtime.id)
        if not runtime.served:
            # No endpoint names a version, so the collector cannot know which one an
            # invoke reaches: the read of the runtime is not made, and says why
            recorder.not_made(VERSION_UNKNOWN, AC, "GetAgentRuntime", agentRuntimeId=runtime.id)
        elif get is not None:
            get(recorder, runtime)
        else:
            recorder.ok(
                AC,
                "GetAgentRuntime",
                runtime.answer(),
                agentRuntimeId=runtime.id,
                agentRuntimeVersion=runtime.version,
            )
        arns = [runtime.arn]
        if runtime.served:
            arns.append(f"{runtime.arn}/runtime-endpoint/DEFAULT")
        for arn in arns:
            policy = (policies or {}).get(arn)
            if policy is None:
                recorder.absent(
                    "ResourceNotFoundException", AC, "GetResourcePolicy", resourceArn=arn
                )
            else:
                recorder.ok(
                    AC, "GetResourcePolicy", {"policy": json.dumps(policy)}, resourceArn=arn
                )


def record_iam(recorder: Recorder, roles: Sequence[Role], policies: Sequence[Json] = ()) -> None:
    recorder.ok(
        "iam",
        "GetAccountAuthorizationDetails",
        {
            "RoleDetailList": [role.detail() for role in roles],
            "Policies": list(policies),
            "UserDetailList": [{"UserName": CANARY}],
            "IsTruncated": False,
        },
        Filter=("Role", "LocalManagedPolicy"),
    )


def secret_arn(name: str, suffix: str) -> str:
    return f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{name}-{suffix}"


def record_secrets(
    recorder: Recorder,
    secrets: Sequence[tuple[str, str]],
    policies: Mapping[str, Json] | None = None,
) -> None:
    recorder.ok(
        "secretsmanager",
        "ListSecrets",
        {
            "SecretList": [
                {"ARN": secret_arn(name, suffix), "Name": name, "Description": CANARY}
                for name, suffix in secrets
            ]
        },
    )
    for name, suffix in secrets:
        arn = secret_arn(name, suffix)
        answer: Json = {"ARN": arn, "Name": name}
        policy = (policies or {}).get(name)
        if policy is not None:
            answer["ResourcePolicy"] = json.dumps(policy)
        recorder.ok("secretsmanager", "GetResourcePolicy", answer, SecretId=arn)


def record_repositories(recorder: Recorder, names: Sequence[str]) -> None:
    recorder.ok(
        "ecr",
        "DescribeRepositories",
        {
            "repositories": [
                {
                    "repositoryArn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}",
                    "registryId": ACCOUNT,
                    "repositoryName": name,
                    "repositoryUri": f"{ECR_HOST}/{name}",
                }
                for name in names
            ]
        },
    )
    for name in names:
        recorder.absent(
            "RepositoryPolicyNotFoundException", "ecr", "GetRepositoryPolicy", repositoryName=name
        )


def record_memories(recorder: Recorder, memories: Sequence[tuple[str, str]]) -> None:
    recorder.ok(
        AC,
        "ListMemories",
        {
            "memories": [
                {
                    "arn": f"{AGENTCORE}memory/{name}-{suffix}",
                    "id": f"{name}-{suffix}",
                    "status": "ACTIVE",
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                }
                for name, suffix in memories
            ]
        },
    )
    for name, suffix in memories:
        memory_id = f"{name}-{suffix}"
        recorder.ok(
            AC,
            "GetMemory",
            {
                "memory": {
                    "arn": f"{AGENTCORE}memory/{memory_id}",
                    "id": memory_id,
                    "name": name,
                    "description": CANARY,
                    "eventExpiryDuration": 30,
                    "status": "ACTIVE",
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                    "strategies": [
                        {
                            "strategyId": "summary-AbCdEf1234",
                            "name": CANARY,
                            "description": CANARY,
                            "type": "SUMMARIZATION",
                            "namespaces": [CANARY],
                            "namespaceTemplates": [CANARY],
                        }
                    ],
                }
            },
            memoryId=memory_id,
        )


EMPTY_LISTS: Mapping[tuple[str, str], tuple[Json, dict[str, Any]]] = {
    (AC, "ListAgentRuntimes"): ({"agentRuntimes": []}, {}),
    (AC, "ListHarnesses"): ({"harnesses": []}, {}),
    (AC, "ListGateways"): ({"items": []}, {}),
    (AC, "ListCodeInterpreters"): ({"codeInterpreterSummaries": []}, {"type": "CUSTOM"}),
    (AC, "ListBrowsers"): ({"browserSummaries": []}, {"type": "CUSTOM"}),
    (AC, "ListMemories"): ({"memories": []}, {}),
    (AC, "ListPolicyEngines"): ({"policyEngines": []}, {}),
    (AC, "ListWorkloadIdentities"): ({"workloadIdentities": []}, {}),
    (AC, "ListOauth2CredentialProviders"): ({"credentialProviders": []}, {}),
    (AC, "ListApiKeyCredentialProviders"): ({"credentialProviders": []}, {}),
    ("secretsmanager", "ListSecrets"): ({"SecretList": []}, {}),
    ("ecr", "DescribeRepositories"): ({"repositories": []}, {}),
    ("s3", "ListBuckets"): ({"Buckets": []}, {}),
    ("dynamodb", "ListTables"): ({"TableNames": []}, {}),
}


def complete(recorder: Recorder) -> Recorder:
    """The recorder with an empty answer for every list call it does not hold."""
    held = {(call.service, call.operation) for call in recorder.calls}
    for (service, operation), (answer, parameters) in EMPTY_LISTS.items():
        if (service, operation) not in held:
            recorder.ok(service, operation, answer, **parameters)
    return recorder


# -- shared_wildcard_role ------------------------------------------------------------------------

SHARED_ROLE = "agents-shared-runtime"
INTERPRETER_ROLE = "reports-interpreter"
WAREHOUSE = ("analytics/warehouse-credentials", "Ab12Cd")


def _fixture_statements(fixture: str, address: str) -> list[Json]:
    plan = json.loads(
        (FIXTURES.parent / "agentcore" / fixture / "plan.json").read_text(encoding="utf-8")
    )
    (change,) = (item["change"] for item in plan["resource_changes"] if item["address"] == address)
    statements: list[Json] = json.loads(change["after"]["policy"])["Statement"]
    return statements


def shared_wildcard_role(billing_memory: str = "billing_memory-AbCdEf1234") -> Recorder:
    """The case; ``billing_memory`` is what the billing agent's ``MEMORY_ID`` holds of its
    memory: by default its id, as on a deployed account."""
    recorder = Recorder()
    shared = document(*_fixture_statements("shared_wildcard_role", "aws_iam_role_policy.agent"))
    interpreter = document(
        {
            "Sid": "ReadWarehouseCredentials",
            "Effect": "Allow",
            "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn(*WAREHOUSE),
        }
    )
    record_iam(
        recorder,
        [
            Role(SHARED_ROLE, inline=[("agents-shared-access", shared)]),
            Role(INTERPRETER_ROLE, inline=[("read-warehouse-credentials", interpreter)]),
        ],
    )
    memories = [("billing_memory", "AbCdEf1234"), ("support_memory", "GhIjKl5678")]
    record_memories(recorder, memories)
    record_runtimes(
        recorder,
        [
            Runtime(
                "billing_agent",
                "Qw12Er34Ty",
                SHARED_ROLE,
                f"{ECR_HOST}/agents/billing:latest",
                {"MEMORY_ID": billing_memory},
            ),
            Runtime(
                "support_agent",
                "Ui56Op78As",
                SHARED_ROLE,
                f"{ECR_HOST}/agents/support:latest",
                {"MEMORY_ID": "support_memory-GhIjKl5678"},
            ),
        ],
    )
    interpreter_id = "reports_interpreter-Mn0pQr7St8"
    recorder.ok(
        AC,
        "ListCodeInterpreters",
        {
            "codeInterpreterSummaries": [
                {
                    "codeInterpreterId": interpreter_id,
                    "codeInterpreterArn": f"{AGENTCORE}code-interpreter-custom/{interpreter_id}",
                    "name": "reports_interpreter",
                    "description": CANARY,
                    "status": "READY",
                    "createdAt": CREATED,
                }
            ]
        },
        type="CUSTOM",
    )
    recorder.ok(
        AC,
        "GetCodeInterpreter",
        {
            "codeInterpreterId": interpreter_id,
            "codeInterpreterArn": f"{AGENTCORE}code-interpreter-custom/{interpreter_id}",
            "name": "reports_interpreter",
            "description": CANARY,
            "executionRoleArn": ROLES + INTERPRETER_ROLE,
            "networkConfiguration": {"networkMode": "SANDBOX"},
            "status": "READY",
            "createdAt": CREATED,
            "lastUpdatedAt": CREATED,
        },
        codeInterpreterId=interpreter_id,
    )
    record_repositories(recorder, ["agents/billing", "agents/support"])
    record_secrets(recorder, [WAREHOUSE])
    return complete(recorder)


# -- deployed_stack ------------------------------------------------------------------------------

LEDGER = Runtime(
    "ledger_agent",
    "Xq7Rz2Lm9P",
    "ledger-agent-runtime",
    f"{ECR_HOST}/agents/ledger:latest",
    {"LEDGER_SECRET_ARN": secret_arn("finance/ledger-credentials", "Q2v8Lm")},
)
OPS = Runtime("ops_agent", "Lp3Kj8Hg2F", "ops-agent-runtime", f"{ECR_HOST}/agents/ops:latest")
LEDGER_POLICY = document(
    {
        "Sid": "AnyoneInvokes",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "bedrock-agentcore:InvokeAgentRuntime",
        "Resource": f"{AGENTCORE}runtime/*",
    }
)


CUSTOMER_POLICY = f"arn:aws:iam::{ACCOUNT}:policy/agents/read-ledger-credentials"


def customer_policy(arn: str, text: Json) -> Json:
    """A customer managed policy as GetAccountAuthorizationDetails lists it, with its
    default version and an older one."""
    return {
        "PolicyName": arn.rsplit("/", 1)[-1],
        "PolicyId": "ANPAEXAMPLECUSTOMER01",
        "Arn": arn,
        "Path": "/agents/",
        "DefaultVersionId": "v2",
        "AttachmentCount": 1,
        "PermissionsBoundaryUsageCount": 0,
        "IsAttachable": True,
        "Description": CANARY,
        "CreateDate": "2026-10-01T00:00:00Z",
        "UpdateDate": "2026-10-02T00:00:00Z",
        "PolicyVersionList": [
            {
                "Document": text,
                "VersionId": "v2",
                "IsDefaultVersion": True,
                "CreateDate": "2026-10-02T00:00:00Z",
            },
            {
                "Document": document({"Effect": "Deny", "Action": "*", "Resource": "*"}),
                "VersionId": "v1",
                "IsDefaultVersion": False,
                "CreateDate": "2026-10-01T00:00:00Z",
            },
        ],
    }


def _deployed_stack(
    get: Callable[[Recorder, Runtime], None] | None = None,
    ops: Runtime = OPS,
    *,
    customer: bool = False,
) -> Recorder:
    """The two runtimes of tests/fixtures/agentcore/deployed_stack; with ``customer``, the
    ledger role reads its secret through an attached customer managed policy in place of
    its inline policy."""
    recorder = Recorder()
    ledger_secret = ("finance/ledger-credentials", "Q2v8Lm")
    read_secret = document(
        {
            "Sid": "ReadLedgerCredentials",
            "Effect": "Allow",
            "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn(*ledger_secret),
        }
    )
    record_iam(
        recorder,
        [
            Role(
                "ledger-agent-runtime",
                inline=[] if customer else [("read-ledger-credentials", read_secret)],
                managed=[CUSTOMER_POLICY] if customer else [],
            ),
            Role(
                "ops-agent-runtime",
                inline=[
                    (
                        "ops-diagnostics",
                        document(
                            {
                                "Sid": "RunCommandsInLedgerAgent",
                                "Effect": "Allow",
                                "Action": "bedrock-agentcore:InvokeAgentRuntimeCommand",
                                "Resource": [LEDGER.arn, f"{LEDGER.arn}/runtime-endpoint/*"],
                            }
                        ),
                    )
                ],
            ),
        ],
        [customer_policy(CUSTOMER_POLICY, read_secret)] if customer else [],
    )
    record_runtimes(recorder, [LEDGER, ops], policies={LEDGER.arn: LEDGER_POLICY}, get=get)
    record_secrets(recorder, [ledger_secret])
    return complete(recorder)


def deployed_stack() -> Recorder:
    return _deployed_stack()


def customer_managed_policy() -> Recorder:
    """deployed_stack, with the ledger role's grant in a customer managed policy (review
    V4b, J-6: no fixture held one)."""
    return _deployed_stack(customer=True)


def runtime_denied() -> Recorder:
    """deployed_stack, with the read of the ledger agent's configuration denied."""

    def get(recorder: Recorder, runtime: Runtime) -> None:
        parameters = {"agentRuntimeId": runtime.id, "agentRuntimeVersion": runtime.version}
        if runtime is LEDGER:
            recorder.failed("denied", "AccessDeniedException", AC, "GetAgentRuntime", **parameters)
        else:
            recorder.ok(AC, "GetAgentRuntime", runtime.answer(), **parameters)

    return _deployed_stack(get)


def runtime_without_endpoint() -> Recorder:
    """deployed_stack, with no endpoint of the ops agent: the collector cannot know which
    version of it an invoke reaches, so it does not read its configuration."""
    return _deployed_stack(ops=replace(OPS, served=False))


# -- anonymous_gateway and lambda_target_modify ---------------------------------------------------

GATEWAY_ID = "tools-gateway-0a1b2c3d4e"
GATEWAY_ARN = f"{AGENTCORE}gateway/{GATEWAY_ID}"
PARTNER_API = "arn:aws:execute-api:us-east-1:111122223333:a1b2c3d4e5/prod/POST/mcp"
FUNCTION_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:order-lookup"


def _grant(sid: str, action: str, resource: object) -> Json:
    return document({"Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource})


def record_gateway(
    recorder: Recorder,
    authorizer: str,
    targets: Sequence[tuple[str, Json, Json]],
    *,
    throttled_targets: bool = False,
) -> None:
    """One gateway named tools-gateway, its policy (none) and its targets."""
    recorder.ok(
        AC,
        "ListGateways",
        {
            "items": [
                {
                    "gatewayId": GATEWAY_ID,
                    "name": "tools-gateway",
                    "status": "READY",
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                    "description": CANARY,
                    "authorizerType": authorizer,
                    "protocolType": "MCP",
                }
            ]
        },
    )
    recorder.ok(
        AC,
        "GetGateway",
        {
            "gatewayArn": GATEWAY_ARN,
            "gatewayId": GATEWAY_ID,
            "gatewayUrl": f"https://{GATEWAY_ID}.gateway.example.com/mcp?token={CANARY}",
            "name": "tools-gateway",
            "status": "READY",
            "createdAt": CREATED,
            "updatedAt": CREATED,
            "description": CANARY,
            "roleArn": ROLES + "tools-gateway",
            "protocolType": "MCP",
            "authorizerType": authorizer,
        },
        gatewayIdentifier=GATEWAY_ID,
    )
    recorder.absent("ResourceNotFoundException", AC, "GetResourcePolicy", resourceArn=GATEWAY_ARN)
    if throttled_targets:
        recorder.failed(
            "throttled",
            "ThrottlingException",
            AC,
            "ListGatewayTargets",
            gatewayIdentifier=GATEWAY_ID,
        )
        return
    recorder.ok(
        AC,
        "ListGatewayTargets",
        {
            "items": [
                {
                    "targetId": target_id,
                    "name": CANARY,
                    "status": "READY",
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                }
                for target_id, _, _ in targets
            ]
        },
        gatewayIdentifier=GATEWAY_ID,
    )
    for target_id, configuration, credentials in targets:
        recorder.ok(
            AC,
            "GetGatewayTarget",
            {
                "gatewayArn": GATEWAY_ARN,
                "targetId": target_id,
                "name": CANARY,
                "status": "READY",
                "createdAt": CREATED,
                "updatedAt": CREATED,
                "targetConfiguration": configuration,
                "credentialProviderConfigurations": [credentials],
                "authorizationData": {"oauth2": {"authorizationUrl": CANARY}},
            },
            gatewayIdentifier=GATEWAY_ID,
            targetId=target_id,
        )


def anonymous_gateway() -> Recorder:
    recorder = Recorder()
    record_iam(
        recorder,
        [
            Role(
                "tools-gateway",
                inline=[
                    (
                        "call-partner-tools",
                        _grant("InvokePartnerApi", "execute-api:Invoke", PARTNER_API),
                    )
                ],
            )
        ],
    )
    record_gateway(
        recorder,
        "NONE",
        [
            (
                "PRTNR12345",
                {"mcp": {"mcpServer": {"endpoint": "https://mcp.partner-tools.example.com/mcp"}}},
                {
                    "credentialProviderType": "GATEWAY_IAM_ROLE",
                    "credentialProvider": {
                        "iamCredentialProvider": {"service": "execute-api", "region": REGION}
                    },
                },
            )
        ],
    )
    return complete(recorder)


DEPLOY = Runtime(
    "deploy_agent", "Dp4Lo5Ki6J", "deploy-agent-runtime", f"{ECR_HOST}/agents/deploy:latest"
)
ORDERS = ("shop/orders-database", "Zx9Cv8")


def _lambda_target_modify(*, throttled_targets: bool = False) -> Recorder:
    recorder = Recorder()
    record_iam(
        recorder,
        [
            Role(
                "order-lookup",
                trust=LAMBDA_TRUST,
                inline=[
                    (
                        "read-orders-database-login",
                        _grant(
                            "ReadOrdersDatabaseLogin",
                            "secretsmanager:GetSecretValue",
                            secret_arn(*ORDERS),
                        ),
                    )
                ],
            ),
            Role(
                "tools-gateway",
                inline=[
                    (
                        "invoke-order-lookup",
                        _grant("InvokeOrderLookup", "lambda:InvokeFunction", FUNCTION_ARN),
                    )
                ],
            ),
            Role(
                "deploy-agent-runtime",
                inline=[
                    (
                        "update-order-lookup",
                        _grant("UpdateOrderLookupCode", "lambda:UpdateFunctionCode", FUNCTION_ARN),
                    )
                ],
            ),
        ],
    )
    record_secrets(recorder, [ORDERS])
    record_gateway(
        recorder,
        "AWS_IAM",
        [
            (
                "ORDLK12345",
                {
                    "mcp": {
                        "lambda": {
                            "lambdaArn": FUNCTION_ARN,
                            "toolSchema": {
                                "inlinePayload": [
                                    {
                                        "name": CANARY,
                                        "description": CANARY,
                                        "inputSchema": {"type": "object"},
                                    }
                                ]
                            },
                        }
                    }
                },
                {"credentialProviderType": "GATEWAY_IAM_ROLE"},
            )
        ],
        throttled_targets=throttled_targets,
    )
    if not throttled_targets:
        recorder.ok(
            "lambda",
            "GetFunctionConfiguration",
            {
                "FunctionName": "order-lookup",
                "FunctionArn": FUNCTION_ARN,
                "Role": ROLES + "order-lookup",
                "Runtime": "python3.13",
                "Environment": {"Variables": {"DATABASE_PASSWORD": CANARY}},
            },
            FunctionName=FUNCTION_ARN,
        )
    record_runtimes(recorder, [DEPLOY])
    return complete(recorder)


def lambda_target_modify() -> Recorder:
    return _lambda_target_modify()


def targets_throttled() -> Recorder:
    """lambda_target_modify, with the list of the gateway's targets throttled."""
    return _lambda_target_modify(throttled_targets=True)


# -- resource_policy_deny ------------------------------------------------------------------------

DATA_ACCESS = document(
    {
        "Sid": "ReadAnySecret",
        "Effect": "Allow",
        "Action": "secretsmanager:GetSecretValue",
        "Resource": "*",
    },
    {
        "Sid": "ReadAnyData",
        "Effect": "Allow",
        "Action": ["s3:GetObject", "dynamodb:GetItem"],
        "Resource": "*",
    },
    {
        "Sid": "PullAnyImage",
        "Effect": "Allow",
        "Action": [
            "ecr:BatchGetImage",
            "ecr:GetDownloadUrlForLayer",
            "ecr:GetAuthorizationToken",
        ],
        "Resource": "*",
    },
)


def resource_policy_deny() -> Recorder:
    recorder = Recorder()
    record_iam(
        recorder,
        [
            Role("analyst-agent", inline=[("analyst-data-access", DATA_ACCESS)]),
            Role("reporter-agent", inline=[("reporter-data-access", DATA_ACCESS)]),
        ],
    )
    record_runtimes(
        recorder,
        [
            Runtime(
                "analyst_agent", "An4Ly5T6Xy", "analyst-agent", f"{ECR_HOST}/agents/analyst:latest"
            ),
            Runtime(
                "reporter_agent",
                "Rp7Or8Te9Q",
                "reporter-agent",
                f"{ECR_HOST}/agents/reporter:latest",
            ),
        ],
    )
    sealed, payroll = (
        ("finance/sealed-credentials", "Se4lEd"),
        ("finance/payroll-credentials", "Pa9Rl1"),
    )
    record_secrets(
        recorder,
        [sealed, payroll],
        {
            sealed[0]: document(
                {
                    "Sid": "DenyEveryone",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "secretsmanager:*",
                    "Resource": "*",
                }
            ),
            payroll[0]: document(
                {
                    "Sid": "DenyTheAnalystAgent",
                    "Effect": "Deny",
                    "Principal": {"AWS": ROLES + "analyst-agent"},
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": "*",
                }
            ),
        },
    )
    archive, reports = "agentcore-fixture-archive", "agentcore-fixture-reports"
    recorder.ok(
        "s3",
        "ListBuckets",
        {
            "Buckets": [
                {"Name": name, "BucketRegion": REGION, "CreationDate": "2026-10-01T00:00:00Z"}
                for name in (archive, reports)
            ],
            "Owner": {"DisplayName": CANARY, "ID": CANARY},
        },
    )
    archive_policy = document(
        {
            "Sid": "DenyOutsideTheEndpoint",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{archive}", f"arn:aws:s3:::{archive}/*"],
            "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0a1b2c3d4e5f60718"}},
        }
    )
    recorder.ok("s3", "GetBucketPolicy", {"Policy": json.dumps(archive_policy)}, Bucket=archive)
    recorder.absent("NoSuchBucketPolicy", "s3", "GetBucketPolicy", Bucket=reports)
    images = "shared/base-images"
    recorder.ok(
        "ecr",
        "DescribeRepositories",
        {
            "repositories": [
                {
                    "repositoryArn": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{images}",
                    "registryId": ACCOUNT,
                    "repositoryName": images,
                    "repositoryUri": f"{ECR_HOST}/{images}",
                }
            ]
        },
    )
    recorder.ok(
        "ecr",
        "GetRepositoryPolicy",
        {
            "registryId": ACCOUNT,
            "repositoryName": images,
            "policyText": json.dumps(
                document(
                    {
                        "Sid": "PullForTheAccount",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                        "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
                    }
                )
            ),
        },
        repositoryName=images,
    )
    table_arn = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/orders"
    recorder.ok("dynamodb", "ListTables", {"TableNames": ["orders"]})
    recorder.ok(
        "dynamodb",
        "GetResourcePolicy",
        {
            "Policy": json.dumps(
                document(
                    {
                        "Sid": "DenyEveryone",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "dynamodb:*",
                        "Resource": table_arn,
                    }
                )
            ),
            "RevisionId": CANARY,
        },
        ResourceArn=table_arn,
    )
    return complete(recorder)


# -- harness_engine_browser ----------------------------------------------------------------------
# No fixture of tests/fixtures/agentcore: the reads no mirror case makes (a harness, a custom
# browser, a policy engine and its policies, an AWS managed policy that is not vendored), so
# that the end to end test runs every operation of the allowlist.

UNVENDORED_POLICY = "arn:aws:iam::aws:policy/ExampleAgentCoreSharedAccess"
HARNESS_ROLE = "research-harness"
BROWSER_ROLE = "research-browser"
HARNESS_ID = "research_harness-Hr4Ns5Ss6T"
BROWSER_ID = "research_browser-Br0Ws3rAb1"
ENGINE_ID = "research_engine-a1b2c3d4e5"


def harness_engine_browser() -> Recorder:
    recorder = Recorder()
    record_iam(
        recorder,
        [Role(HARNESS_ROLE, managed=[UNVENDORED_POLICY]), Role(BROWSER_ROLE)],
    )
    recorder.ok(
        "iam",
        "GetPolicy",
        {"Policy": {"Arn": UNVENDORED_POLICY, "DefaultVersionId": "v3", "Description": CANARY}},
        PolicyArn=UNVENDORED_POLICY,
    )
    recorder.ok(
        "iam",
        "GetPolicyVersion",
        {
            "PolicyVersion": {
                "VersionId": "v3",
                "IsDefaultVersion": True,
                "Document": document(
                    {"Effect": "Allow", "Action": "secretsmanager:ListSecrets", "Resource": "*"}
                ),
            }
        },
        PolicyArn=UNVENDORED_POLICY,
        VersionId="v3",
    )
    harness_arn = f"{AGENTCORE}harness/{HARNESS_ID}"
    recorder.ok(
        AC,
        "ListHarnesses",
        {
            "harnesses": [
                {
                    "harnessId": HARNESS_ID,
                    "harnessName": "research_harness",
                    "arn": harness_arn,
                    "status": "READY",
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                }
            ]
        },
    )
    recorder.ok(
        AC,
        "GetHarness",
        {
            "harness": {
                "harnessId": HARNESS_ID,
                "harnessName": "research_harness",
                "arn": harness_arn,
                "status": "READY",
                "executionRoleArn": ROLES + HARNESS_ROLE,
                "createdAt": CREATED,
                "updatedAt": CREATED,
                "model": {"bedrockModelConfig": {"modelId": "anthropic.claude-sonnet-4-5"}},
                "systemPrompt": [{"text": CANARY}],
                "tools": [],
                "skills": [],
                "allowedTools": [],
                "truncation": {"strategy": "none"},
                "environment": {
                    "agentCoreRuntimeEnvironment": {
                        "agentRuntimeArn": f"{AGENTCORE}runtime/research_harness_rt-Hr4Ns5Ss6T",
                        "agentRuntimeName": "research_harness_rt",
                        "agentRuntimeId": "research_harness_rt-Hr4Ns5Ss6T",
                        "lifecycleConfiguration": {"idleRuntimeSessionTimeout": 900},
                        "networkConfiguration": {"networkMode": "PUBLIC"},
                    }
                },
                "environmentArtifact": {
                    "containerConfiguration": {"containerUri": f"{ECR_HOST}/agents/research:1"}
                },
                "environmentVariables": {
                    "BROWSER_ID": BROWSER_ID,
                    "TOKEN": CANARY,
                },
            }
        },
        harnessId=HARNESS_ID,
    )
    browser_arn = f"{AGENTCORE}browser-custom/{BROWSER_ID}"
    recorder.ok(
        AC,
        "ListBrowsers",
        {
            "browserSummaries": [
                {
                    "browserId": BROWSER_ID,
                    "browserArn": browser_arn,
                    "name": "research_browser",
                    "description": CANARY,
                    "status": "READY",
                    "createdAt": CREATED,
                }
            ]
        },
        type="CUSTOM",
    )
    recorder.ok(
        AC,
        "GetBrowser",
        {
            "browserId": BROWSER_ID,
            "browserArn": browser_arn,
            "name": "research_browser",
            "description": CANARY,
            "executionRoleArn": ROLES + BROWSER_ROLE,
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "status": "READY",
            "createdAt": CREATED,
            "lastUpdatedAt": CREATED,
        },
        browserId=BROWSER_ID,
    )
    engine_arn = f"{AGENTCORE}policy-engine/{ENGINE_ID}"
    engine = {
        "policyEngineId": ENGINE_ID,
        "name": "research_engine",
        "description": CANARY,
        "createdAt": CREATED,
        "updatedAt": CREATED,
        "policyEngineArn": engine_arn,
        "status": "ACTIVE",
        "statusReasons": [CANARY],
    }
    recorder.ok(AC, "ListPolicyEngines", {"policyEngines": [engine]})
    recorder.ok(AC, "GetPolicyEngine", engine, policyEngineId=ENGINE_ID)
    policy_id = "allow_everything-0a1b2c3d4e"
    recorder.ok(
        AC,
        "ListPolicies",
        {
            "policies": [
                {
                    "policyId": policy_id,
                    "name": "allow_everything",
                    "policyEngineId": ENGINE_ID,
                    "description": CANARY,
                    "createdAt": CREATED,
                    "updatedAt": CREATED,
                    "policyArn": f"{engine_arn}/policy/{policy_id}",
                    "status": "ACTIVE",
                    "definition": {"cedar": {"statement": "permit(principal, action, resource);"}},
                    "statusReasons": [CANARY],
                }
            ]
        },
        policyEngineId=ENGINE_ID,
    )
    return complete(recorder)


# -- buckets_not_read ----------------------------------------------------------------------------
# No fixture of tests/fixtures/agentcore: the buckets whose policy the collector reads
# from another Region's endpoint, or decides not to read (plan amendment J-5).

OTHER_REGION = "eu-west-1"
BUCKETS: Mapping[str, str | None] = {
    "agentcore-fixture-here": REGION,
    "agentcore-fixture-elsewhere": OTHER_REGION,
    "agentcore-fixture-unknown-region": "mars-north-1",
    "agentcore-fixture-no-region": None,
    "agentcore-fixture-china": "cn-north-1",
    "Legacy_Agent_Reports": REGION,
    "Legacy_Agent_Archive": OTHER_REGION,
}


def buckets_not_read() -> Recorder:
    recorder = Recorder()
    record_iam(recorder, [])
    recorder.ok(
        "s3",
        "ListBuckets",
        {
            "Buckets": [
                {"Name": name, "CreationDate": CREATED}
                | ({"BucketRegion": region} if region is not None else {})
                for name, region in BUCKETS.items()
            ],
            "Owner": {"DisplayName": CANARY, "ID": CANARY},
        },
    )
    policy = document(
        {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": "arn:aws:s3:::agentcore-fixture-elsewhere/*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
    )
    recorder.absent("NoSuchBucketPolicy", "s3", "GetBucketPolicy", Bucket="agentcore-fixture-here")
    recorder.ok(
        "s3",
        "GetBucketPolicy",
        {"Policy": json.dumps(policy)},
        in_region=OTHER_REGION,
        Bucket="agentcore-fixture-elsewhere",
    )
    recorder.not_made(
        "region_unknown", "s3", "GetBucketPolicy", Bucket="agentcore-fixture-unknown-region"
    )
    recorder.not_made(
        "region_unknown", "s3", "GetBucketPolicy", Bucket="agentcore-fixture-no-region"
    )
    recorder.not_made(
        "region_of_another_partition", "s3", "GetBucketPolicy", Bucket="agentcore-fixture-china"
    )
    # Two names the call may not carry, and one record of the call not made: it holds no
    # parameters, so the two are one record (``snapshot.record_key``)
    recorder.not_made("parameter_refused", "s3", "GetBucketPolicy")
    return complete(recorder)


# -- What the collector did not read -------------------------------------------------------------


def iam_denied() -> Recorder:
    """shared_wildcard_role, with the read of IAM denied."""
    recorder = shared_wildcard_role()
    recorder.fail_instead("GetAccountAuthorizationDetails", "denied", "AccessDenied")
    return recorder


def runtimes_truncated() -> Recorder:
    """shared_wildcard_role, with the list of runtimes cut short after its first page."""
    recorder = shared_wildcard_role()
    first = next(call for call in recorder.calls if call.operation == "ListAgentRuntimes")
    assert isinstance(first.result, Ok)
    page = first.result.pages[0]
    billing = {"agentRuntimes": [page.data["agentRuntimes"][0]]}  # type: ignore[index]
    recorder.calls = [
        call
        if call is not first
        else Call(
            service=AC,
            operation="ListAgentRuntimes",
            parameters={},
            result=Truncated(outcome="truncated", pages=(Page(data=billing),), cap="pages"),
        )
        for call in recorder.calls
    ]
    return recorder


CASES: Mapping[str, Callable[[], Recorder]] = {
    "shared_wildcard_role": shared_wildcard_role,
    "deployed_stack": deployed_stack,
    "anonymous_gateway": anonymous_gateway,
    "lambda_target_modify": lambda_target_modify,
    "resource_policy_deny": resource_policy_deny,
    "harness_engine_browser": harness_engine_browser,
    "buckets_not_read": buckets_not_read,
    "customer_managed_policy": customer_managed_policy,
    "iam_denied": iam_denied,
    "runtime_denied": runtime_denied,
    "targets_throttled": targets_throttled,
    "runtimes_truncated": runtimes_truncated,
    "runtime_without_endpoint": runtime_without_endpoint,
}


def build(case: str) -> Snapshot:
    return CASES[case]().snapshot()


def path_of(case: str) -> Path:
    return FIXTURES / case / "snapshot.json"


def write_all() -> None:
    for case in CASES:
        path = path_of(case)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(dump_snapshot(build(case)))


def page_data(snapshot: Snapshot) -> list[Page]:
    return [
        page
        for call in snapshot.calls
        if isinstance(call.result, (Ok, Truncated))
        for page in call.result.pages
    ]


if __name__ == "__main__":  # pragma: no cover - a maintenance command
    write_all()
    sys.stdout.write(f"wrote {len(CASES)} snapshot fixtures under {FIXTURES}\n")

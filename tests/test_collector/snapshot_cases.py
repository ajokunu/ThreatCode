"""The snapshot fixtures of ``tests/fixtures/agentcore_snapshot``, built from raw answers.

Each case is the deployed form of a fixture of ``tests/fixtures/agentcore``: the
answers AWS would give to the collector's calls for that stack, written by hand in
the shapes botocore returns, and kept through the collector's own path
(``page_from_answer``, which redacts by the keep-list, and the strict ``Snapshot``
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from threatcode.agentcore.collector.allowlist import spec_for
from threatcode.agentcore.collector.snapshot import (
    Absent,
    Call,
    Denied,
    Failed,
    Ok,
    Page,
    Snapshot,
    Source,
    Throttled,
    Truncated,
    dump_snapshot,
    page_from_answer,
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


@dataclass
class Recorder:
    """The calls of one collection, in order, each kept as the collector keeps it."""

    region: str = REGION
    account: str = ACCOUNT
    calls: list[Call] = field(default_factory=list)

    def ok(self, service: str, operation: str, *pages: Json, **parameters: Any) -> None:
        spec = spec_for(service, operation)
        kept = tuple(page_from_answer(spec, page) for page in pages or ({},))
        self.calls.append(
            Call(
                service=service,
                operation=operation,
                parameters=_parameters(parameters),
                result=Ok(outcome="ok", pages=kept),
            )
        )

    def truncated(self, service: str, operation: str, *pages: Json, **parameters: Any) -> None:
        spec = spec_for(service, operation)
        kept = tuple(page_from_answer(spec, page) for page in pages)
        self.calls.append(
            Call(
                service=service,
                operation=operation,
                parameters=_parameters(parameters),
                result=Truncated(outcome="truncated", pages=kept, cap="pages"),
            )
        )

    def failed(
        self, outcome: str, code: str, service: str, operation: str, **parameters: Any
    ) -> None:
        result = {
            "absent": Absent,
            "denied": Denied,
            "throttled": Throttled,
            "failed": Failed,
        }[outcome](outcome=outcome, code=code)
        self.calls.append(
            Call(
                service=service,
                operation=operation,
                parameters=_parameters(parameters),
                result=result,  # type: ignore[arg-type]
            )
        )

    def absent(self, code: str, service: str, operation: str, **parameters: Any) -> None:
        self.failed("absent", code, service, operation, **parameters)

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
            calls=tuple(self.calls),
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
        return {
            "runtimeEndpoints": [
                {
                    "name": "DEFAULT",
                    "liveVersion": self.version,
                    "agentRuntimeEndpointArn": f"{self.arn}/runtime-endpoint/DEFAULT",
                    "agentRuntimeArn": self.arn,
                    "status": "READY",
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
        if get is not None:
            get(recorder, runtime)
        else:
            recorder.ok(
                AC,
                "GetAgentRuntime",
                runtime.answer(),
                agentRuntimeId=runtime.id,
                agentRuntimeVersion=runtime.version,
            )
        for arn in (runtime.arn, f"{runtime.arn}/runtime-endpoint/DEFAULT"):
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
                    "strategies": [{"name": CANARY, "description": CANARY}],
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


def shared_wildcard_role() -> Recorder:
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
                {"MEMORY_ID": "billing_memory-AbCdEf1234"},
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


def _deployed_stack(get: Callable[[Recorder, Runtime], None] | None = None) -> Recorder:
    recorder = Recorder()
    ledger_secret = ("finance/ledger-credentials", "Q2v8Lm")
    record_iam(
        recorder,
        [
            Role(
                "ledger-agent-runtime",
                inline=[
                    (
                        "read-ledger-credentials",
                        document(
                            {
                                "Sid": "ReadLedgerCredentials",
                                "Effect": "Allow",
                                "Action": "secretsmanager:GetSecretValue",
                                "Resource": secret_arn(*ledger_secret),
                            }
                        ),
                    )
                ],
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
    )
    record_runtimes(recorder, [LEDGER, OPS], policies={LEDGER.arn: LEDGER_POLICY}, get=get)
    record_secrets(recorder, [ledger_secret])
    return complete(recorder)


def deployed_stack() -> Recorder:
    return _deployed_stack()


def runtime_denied() -> Recorder:
    """deployed_stack, with the read of the ledger agent's configuration denied."""

    def get(recorder: Recorder, runtime: Runtime) -> None:
        parameters = {"agentRuntimeId": runtime.id, "agentRuntimeVersion": runtime.version}
        if runtime is LEDGER:
            recorder.failed("denied", "AccessDeniedException", AC, "GetAgentRuntime", **parameters)
        else:
            recorder.ok(AC, "GetAgentRuntime", runtime.answer(), **parameters)

    return _deployed_stack(get)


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
                {"targetId": target_id, "name": CANARY, "status": "READY"}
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
                            "toolSchema": {"inlinePayload": [{"name": CANARY}]},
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


# -- What the collector did not read -------------------------------------------------------------


def iam_denied() -> Recorder:
    """shared_wildcard_role, with the read of IAM denied."""
    recorder = shared_wildcard_role()
    recorder.calls = [
        call
        if call.operation != "GetAccountAuthorizationDetails"
        else Call(
            service="iam",
            operation="GetAccountAuthorizationDetails",
            parameters=dict(call.parameters),
            result=Denied(outcome="denied", code="AccessDenied"),
        )
        for call in recorder.calls
    ]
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
    "iam_denied": iam_denied,
    "runtime_denied": runtime_denied,
    "targets_throttled": targets_throttled,
    "runtimes_truncated": runtimes_truncated,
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

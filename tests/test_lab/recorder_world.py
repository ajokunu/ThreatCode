"""A deployed lab as the AWS CLI shows it to the recorder, for ``test_recorder_collector``.

``FakeAws`` stands in for ``labkit.runner.Aws``: it answers each call of the recorder
from ``answers``, a table of what the AWS CLI prints for the deployment below, and
records every call it is asked. Nothing here starts a process or opens a connection.

The deployment holds, for run ``r1a``, one resource of every kind the collector reads,
so that a recording of it holds every operation of the collector's allowlist; beside
them, resources of another run (``zz9``), of nobody's run, and one whose name has the
run's prefix and a path in it. Values that must never be written are planted as
canaries: secret values, the caller's names, the account id and the names of others.

The answers have the members and types of botocore's model, as the AWS CLI prints them:
timestamps as text, and the policy documents of IAM as JSON objects.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Final

from labkit.runner import CommandFailedError

from tests.test_lab import fake_tools

ACCOUNT = fake_tools.ACCOUNT
REGION = fake_tools.REGION
ELSEWHERE = "eu-west-1"
RUN = "r1a"
P = f"tc_aclab_{RUN}_"
OTHER = "tc_aclab_zz9_"
WHEN = "2026-11-20T10:00:00+00:00"
CANARIES = (
    "Zq7CanarySecret9x",
    "Kp4CanaryToken2w",
    "Vb8CanaryDescription3m",
    "Mh5CanaryOwner6t",
    "Rt2CanaryMessage4y",
)
"""Texts planted where a secret value, a person or a message of AWS can stand."""
FOREIGN = (OTHER, "OrganizationAccountAccessRole", "prod-database", "ProdOnlyPolicy")
"""Names of resources that are not the run's, planted beside the run's."""
PATH_NAME = f"{P}x/../../escape"
"""A name with the run's prefix and a path in it."""
VENDORED_ARN = "arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"
NOT_VENDORED_ARN = "arn:aws:iam::aws:policy/ThreatCodeFixtureNotVendored"
BOUNDARY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/tc_aclab_permissions_boundary"


def arn(service: str, rest: str, region: str = REGION) -> str:
    return f"arn:aws:{service}:{region}:{ACCOUNT}:{rest}"


RUNTIME_A = f"{P}agent_a-RtA0000000"
RUNTIME_B = f"{P}agent_b-RtB0000000"
MEMORY = f"{P}memory_a-MemA000000"
INTERPRETER = f"{P}interpreter-Intp000000"
BROWSER = f"{P}browser-Brws000000"
HARNESS = f"{P}harness-Hrns000000"
GATEWAY = f"{P}gateway-Gtwy000000"
TARGET = f"{P}target-Trgt000000"
ENGINE = f"{P}engine-Engn000000"
FUNCTION = arn("lambda", f"function:{P}tool")
SECRET_A = arn("secretsmanager", f"secret:{P}interpreter_secret-AbCdEf")
SECRET_B = arn("secretsmanager", f"secret:{P}passrole_secret-GhIjKl")
VERSION_A = "a1b2c3d4-5678-4abc-9def-1111aaaa2222"
VERSION_B = "0f1e2d3c-4b5a-4968-8776-abcdef012345"
"""The version ids of the two secrets, as Secrets Manager makes them."""
BUCKET_HERE = f"tc-aclab-{RUN}-data"
BUCKET_THERE = f"tc-aclab-{RUN}-logs"
TABLE = f"{P}orders"


CLI_VERSION: Final = "2.34.63"
STACK_CALL: Final = ("cloudformation", "describe-stacks", "--stack-name", f"tc-aclab-{RUN}")
NO_STACK: Final = {
    "error": "ValidationError",
    "message": f"Stack with id tc-aclab-{RUN} does not exist",
}
"""What CloudFormation answers for the stack of a run that used Terraform."""


def _policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _role(name: str, *, attached: tuple[str, ...] = (), boundary: bool = True) -> dict[str, Any]:
    role: dict[str, Any] = {
        "Path": "/",
        "RoleName": name,
        "RoleId": "AROA" + "FAKEROLEID" + "0001",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "CreateDate": WHEN,
        "AssumeRolePolicyDocument": _policy(
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}},
            }
        ),
        "RolePolicyList": [
            {
                "PolicyName": "runtime_baseline",
                "PolicyDocument": _policy(
                    {
                        "Effect": "Allow",
                        "Action": "bedrock-agentcore:GetMemory",
                        "Resource": arn("bedrock-agentcore", "memory/*"),
                    }
                ),
            }
        ],
        "AttachedManagedPolicies": [
            {"PolicyName": policy.rsplit("/", 1)[-1], "PolicyArn": policy} for policy in attached
        ],
        "Tags": [{"Key": "RunId", "Value": RUN}, {"Key": "Note", "Value": CANARIES[2]}],
    }
    if boundary:
        role["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": BOUNDARY_ARN,
        }
    return role


def _managed(name: str, document: dict[str, Any]) -> dict[str, Any]:
    return {
        "PolicyName": name,
        "PolicyId": "ANPA" + "FAKEPOLICY" + "0001",
        "Arn": f"arn:aws:iam::{ACCOUNT}:policy/{name}",
        "Path": "/",
        "DefaultVersionId": "v1",
        "AttachmentCount": 1,
        "IsAttachable": True,
        "CreateDate": WHEN,
        "UpdateDate": WHEN,
        "PolicyVersionList": [
            {"Document": document, "VersionId": "v1", "IsDefaultVersion": True, "CreateDate": WHEN}
        ],
    }


def _error(code: str) -> dict[str, Any]:
    return {"error": code}


def deployment(*, path_name: bool = False) -> dict[tuple[str, ...], Any]:
    """What the AWS CLI prints for each call, by service, operation and arguments.

    A value ``{"error": code}`` is an error of AWS. A key that ends in a page token is the
    answer to a request for a later page. ``path_name`` lists a runtime ``PATH_NAME`` too.
    The run has one resource of every kind the collector reads, and its role has an AWS
    managed policy attached that ThreatCode does not ship: every operation is asked.
    """
    ac = "bedrock-agentcore-control"
    boundary = fake_tools.shipped_boundary()
    endpoint_a = f"{arn('bedrock-agentcore', f'runtime/{RUNTIME_A}')}/runtime-endpoint/DEFAULT"
    endpoint_b = f"{arn('bedrock-agentcore', f'runtime/{RUNTIME_B}')}/runtime-endpoint/DEFAULT"

    def runtime(runtime_id: str, version: str) -> dict[str, Any]:
        name = runtime_id.rsplit("-", 1)[0]
        return {
            "agentRuntimeArn": arn("bedrock-agentcore", f"runtime/{runtime_id}"),
            "agentRuntimeName": name,
            "agentRuntimeId": runtime_id,
            "agentRuntimeVersion": version,
            "createdAt": WHEN,
            "lastUpdatedAt": WHEN,
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role",
            "status": "READY",
            "lifecycleConfiguration": {"idleRuntimeSessionTimeout": 900},
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "agentRuntimeArtifact": {
                "containerConfiguration": {
                    "containerUri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{name}:v1"
                }
            },
            "environmentVariables": {
                "LAB_MEMORY_ID": MEMORY,
                "LAB_PASSWORD": CANARIES[0],
                "LAB_NOTE": CANARIES[1],
            },
        }

    def endpoints(runtime_id: str, endpoint: str, live: str, target: str | None) -> Any:
        item: dict[str, Any] = {
            "name": "DEFAULT",
            "liveVersion": live,
            "agentRuntimeEndpointArn": endpoint,
            "agentRuntimeArn": arn("bedrock-agentcore", f"runtime/{runtime_id}"),
            "status": "READY",
            "id": "DEFAULT",
            "createdAt": WHEN,
            "lastUpdatedAt": WHEN,
        }
        if target:
            item["targetVersion"] = target
        return {"runtimeEndpoints": [item]}

    listed_runtimes = [
        {
            "agentRuntimeArn": arn("bedrock-agentcore", f"runtime/{runtime_id}"),
            "agentRuntimeId": runtime_id,
            "agentRuntimeVersion": "1",
            "agentRuntimeName": runtime_id.rsplit("-", 1)[0],
            "description": "the agent of the lab",
            "lastUpdatedAt": WHEN,
            "status": "READY",
        }
        for runtime_id in (
            RUNTIME_A,
            f"{OTHER}agent_a-RtZ0000000",
            RUNTIME_B,
            *([PATH_NAME] if path_name else []),
        )
    ]
    # The deploy stores the marker text in both secrets: ListSecrets lists that version by
    # its id, a UUID (awscli/examples/secretsmanager/list-secrets.rst)
    secrets = [
        {
            "ARN": SECRET_A,
            "Name": f"{P}interpreter_secret",
            "Description": CANARIES[2],
            "SecretVersionsToStages": {VERSION_A: ["AWSCURRENT"]},
        },
        {"ARN": arn("secretsmanager", "secret:prod-database-AbCdEf"), "Name": "prod-database"},
        {
            "ARN": SECRET_B,
            "Name": f"{P}passrole_secret",
            "SecretVersionsToStages": {VERSION_B: ["AWSCURRENT", "AWSPENDING"]},
        },
    ]
    answers: dict[tuple[str, ...], Any] = {
        ("sts", "get-caller-identity"): fake_tools.empty_world()["identity"],
        # The lab's own record of its stack: no call of the collector
        STACK_CALL: {
            "Stacks": [
                {
                    "StackName": f"tc-aclab-{RUN}",
                    "StackId": arn("cloudformation", f"stack/tc-aclab-{RUN}/1"),
                    "StackStatus": "CREATE_COMPLETE",
                    "Outputs": [
                        {"OutputKey": "AgentARuntimeRef", "OutputValue": RUNTIME_A},
                        {"OutputKey": "InterpreterRef", "OutputValue": INTERPRETER},
                    ],
                }
            ]
        },
        ("iam", "get-account-authorization-details", "--filter", "Role", "LocalManagedPolicy"): {
            "RoleDetailList": [
                _role(f"{P}shared_role", attached=(NOT_VENDORED_ARN, VENDORED_ARN)),
                _role(f"{OTHER}shared_role"),
            ],
            "Policies": [
                _managed("tc_aclab_permissions_boundary", boundary),
                _managed("ProdOnlyPolicy", _policy({"Effect": "Allow", "Action": "*"})),
            ],
            "UserDetailList": [],
            "GroupDetailList": [],
            "IsTruncated": True,
            "Marker": "page-2-marker",
        },
        (
            "iam",
            "get-account-authorization-details",
            "--filter",
            "Role",
            "LocalManagedPolicy",
            "--marker",
            "page-2-marker",
        ): {
            "RoleDetailList": [
                _role("OrganizationAccountAccessRole", boundary=False),
                _role(fake_tools.CALLER_ROLE, boundary=False),
            ],
            "Policies": [_managed("tc_aclab_operator", _policy({"Effect": "Allow"}))],
            "UserDetailList": [],
            "GroupDetailList": [],
            "IsTruncated": False,
        },
        ("iam", "get-policy", "--policy-arn", NOT_VENDORED_ARN): {
            "Policy": {
                "PolicyName": "ThreatCodeFixtureNotVendored",
                "Arn": NOT_VENDORED_ARN,
                "DefaultVersionId": "v3",
                "Description": CANARIES[2],
            }
        },
        (
            "iam",
            "get-policy-version",
            "--policy-arn",
            NOT_VENDORED_ARN,
            "--version-id",
            "v3",
        ): {
            "PolicyVersion": {
                "VersionId": "v3",
                "IsDefaultVersion": True,
                "Document": _policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}),
            }
        },
        (ac, "list-agent-runtimes"): {"agentRuntimes": listed_runtimes, "nextToken": None},
        (ac, "list-agent-runtime-endpoints", "--agent-runtime-id", RUNTIME_A): endpoints(
            RUNTIME_A, endpoint_a, "1", "2"
        ),
        (ac, "list-agent-runtime-endpoints", "--agent-runtime-id", RUNTIME_B): endpoints(
            RUNTIME_B, endpoint_b, "1", None
        ),
        **{
            (
                ac,
                "get-agent-runtime",
                "--agent-runtime-id",
                runtime_id,
                "--agent-runtime-version",
                version,
            ): runtime(runtime_id, version)
            for runtime_id, version in ((RUNTIME_A, "1"), (RUNTIME_A, "2"), (RUNTIME_B, "1"))
        },
        (
            ac,
            "get-resource-policy",
            "--resource-arn",
            arn("bedrock-agentcore", f"runtime/{RUNTIME_A}"),
        ): _error("ResourceNotFoundException"),
        (ac, "get-resource-policy", "--resource-arn", endpoint_a): {
            "policy": json.dumps(
                _policy(
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role"},
                        "Action": "bedrock-agentcore:InvokeAgentRuntime",
                        "Resource": endpoint_a,
                    }
                )
            )
        },
        (
            ac,
            "get-resource-policy",
            "--resource-arn",
            arn("bedrock-agentcore", f"runtime/{RUNTIME_B}"),
        ): _error("ResourceNotFoundException"),
        (ac, "get-resource-policy", "--resource-arn", endpoint_b): _error(
            "ResourceNotFoundException"
        ),
        (ac, "list-harnesses"): {
            "harnesses": [
                {
                    "harnessId": HARNESS,
                    "harnessName": f"{P}harness",
                    "arn": arn("bedrock-agentcore", f"harness/{HARNESS}"),
                    "status": "READY",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                }
            ]
        },
        (ac, "get-harness", "--harness-id", HARNESS): _error("ResourceNotFoundException"),
        (ac, "list-gateways"): {
            "items": [
                {
                    "gatewayId": GATEWAY,
                    "name": f"{P}gateway",
                    "status": "READY",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                    "authorizerType": "AWS_IAM",
                    "protocolType": "MCP",
                },
                {
                    "gatewayId": "prod-gateway-abcdef1234",
                    "name": "prod-gateway",
                    "status": "READY",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                    "authorizerType": "AWS_IAM",
                    "protocolType": "MCP",
                },
            ]
        },
        (ac, "get-gateway", "--gateway-identifier", GATEWAY): {
            "gatewayArn": arn("bedrock-agentcore", f"gateway/{GATEWAY}"),
            "gatewayId": GATEWAY,
            "createdAt": WHEN,
            "updatedAt": WHEN,
            "status": "READY",
            "name": f"{P}gateway",
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role",
            "protocolType": "MCP",
            "authorizerType": "AWS_IAM",
        },
        (
            ac,
            "get-resource-policy",
            "--resource-arn",
            arn("bedrock-agentcore", f"gateway/{GATEWAY}"),
        ): _error("ResourceNotFoundException"),
        (ac, "list-gateway-targets", "--gateway-identifier", GATEWAY): {
            "items": [
                {
                    "targetId": TARGET,
                    "name": "tool",
                    "status": "READY",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                }
            ]
        },
        (
            ac,
            "get-gateway-target",
            "--gateway-identifier",
            GATEWAY,
            "--target-id",
            TARGET,
        ): {
            "gatewayArn": arn("bedrock-agentcore", f"gateway/{GATEWAY}"),
            "targetId": TARGET,
            "createdAt": WHEN,
            "updatedAt": WHEN,
            "status": "READY",
            "name": "tool",
            "targetConfiguration": {
                "mcp": {
                    "lambda": {
                        "lambdaArn": FUNCTION,
                        "toolSchema": {
                            "inlinePayload": [
                                {
                                    "name": "t",
                                    "description": "tool",
                                    "inputSchema": {"type": "object"},
                                }
                            ]
                        },
                    }
                }
            },
            "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        },
        (ac, "list-code-interpreters", "--type", "CUSTOM"): {
            "codeInterpreterSummaries": [
                {
                    "codeInterpreterId": INTERPRETER,
                    "codeInterpreterArn": arn(
                        "bedrock-agentcore", f"code-interpreter-custom/{INTERPRETER}"
                    ),
                    "name": f"{P}interpreter",
                    "status": "READY",
                    "createdAt": WHEN,
                },
                {
                    "codeInterpreterId": f"{OTHER}interpreter-Intz000000",
                    "codeInterpreterArn": arn(
                        "bedrock-agentcore",
                        f"code-interpreter-custom/{OTHER}interpreter-Intz000000",
                    ),
                    "name": f"{OTHER}interpreter",
                    "status": "READY",
                    "createdAt": WHEN,
                },
            ]
        },
        (ac, "get-code-interpreter", "--code-interpreter-id", INTERPRETER): {
            "codeInterpreterId": INTERPRETER,
            "codeInterpreterArn": arn(
                "bedrock-agentcore", f"code-interpreter-custom/{INTERPRETER}"
            ),
            "name": f"{P}interpreter",
            "executionRoleArn": f"arn:aws:iam::{ACCOUNT}:role/{P}interpreter_role",
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "status": "READY",
            "createdAt": WHEN,
            "lastUpdatedAt": WHEN,
        },
        (ac, "list-browsers", "--type", "CUSTOM"): {
            "browserSummaries": [
                {
                    "browserId": BROWSER,
                    "browserArn": arn("bedrock-agentcore", f"browser-custom/{BROWSER}"),
                    "name": f"{P}browser",
                    "status": "READY",
                    "createdAt": WHEN,
                }
            ]
        },
        (ac, "get-browser", "--browser-id", BROWSER): {
            "browserId": BROWSER,
            "browserArn": arn("bedrock-agentcore", f"browser-custom/{BROWSER}"),
            "name": f"{P}browser",
            "executionRoleArn": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role",
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "status": "READY",
            "createdAt": WHEN,
            "lastUpdatedAt": WHEN,
        },
        (ac, "list-memories"): {
            "memories": [
                {
                    "arn": arn("bedrock-agentcore", f"memory/{MEMORY}"),
                    "id": MEMORY,
                    "status": "ACTIVE",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                },
                {
                    "arn": arn("bedrock-agentcore", f"memory/{OTHER}memory_a-MemZ000000"),
                    "id": f"{OTHER}memory_a-MemZ000000",
                    "status": "ACTIVE",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                },
            ]
        },
        (ac, "get-memory", "--memory-id", MEMORY): {
            "memory": {
                "arn": arn("bedrock-agentcore", f"memory/{MEMORY}"),
                "id": MEMORY,
                "name": f"{P}memory_a",
                "eventExpiryDuration": 30,
                "status": "ACTIVE",
                "createdAt": WHEN,
                "updatedAt": WHEN,
                "memoryExecutionRoleArn": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role",
                "strategies": [],
            }
        },
        (ac, "list-policy-engines"): {
            "policyEngines": [
                {
                    "policyEngineId": ENGINE,
                    "name": f"{P}engine",
                    "createdAt": WHEN,
                    "updatedAt": WHEN,
                    "policyEngineArn": arn("bedrock-agentcore", f"policy-engine/{ENGINE}"),
                    "status": "ACTIVE",
                    "statusReasons": [],
                }
            ]
        },
        (ac, "get-policy-engine", "--policy-engine-id", ENGINE): {
            "policyEngineId": ENGINE,
            "name": f"{P}engine",
            "createdAt": WHEN,
            "updatedAt": WHEN,
            "policyEngineArn": arn("bedrock-agentcore", f"policy-engine/{ENGINE}"),
            "status": "ACTIVE",
            "statusReasons": [],
        },
        (ac, "list-policies", "--policy-engine-id", ENGINE): {"policies": []},
        (ac, "list-workload-identities"): {
            "workloadIdentities": [
                {
                    "name": f"{P}agent_a-RtA0000000",
                    "workloadIdentityArn": arn(
                        "bedrock-agentcore",
                        f"workload-identity-directory/default/workload-identity/{P}agent_a",
                    ),
                },
                {
                    "name": f"{OTHER}agent_a-RtZ0000000",
                    "workloadIdentityArn": arn(
                        "bedrock-agentcore",
                        f"workload-identity-directory/default/workload-identity/{OTHER}agent_a",
                    ),
                },
            ]
        },
        (ac, "list-oauth2-credential-providers"): {
            "credentialProviders": [
                {
                    "name": f"{P}oauth",
                    "credentialProviderVendor": "GithubOauth2",
                    "credentialProviderArn": arn(
                        "bedrock-agentcore",
                        f"token-vault/default/oauth2credentialprovider/{P}oauth",
                    ),
                    "createdTime": WHEN,
                    "lastUpdatedTime": WHEN,
                }
            ]
        },
        (ac, "list-api-key-credential-providers"): {
            "credentialProviders": [
                {
                    "name": f"{P}key",
                    "credentialProviderArn": arn(
                        "bedrock-agentcore", f"token-vault/default/apikeycredentialprovider/{P}key"
                    ),
                    "createdTime": WHEN,
                    "lastUpdatedTime": WHEN,
                }
            ]
        },
        ("secretsmanager", "list-secrets"): {"SecretList": secrets[:2], "NextToken": "two"},
        ("secretsmanager", "list-secrets", "--next-token", "two"): {"SecretList": secrets[2:]},
        **{
            ("secretsmanager", "get-resource-policy", "--secret-id", secret): {
                "ARN": secret,
                "Name": secret.split(":secret:", 1)[1].rsplit("-", 1)[0],
            }
            for secret in (SECRET_A, SECRET_B)
        },
        ("ecr", "describe-repositories"): {
            "repositories": [
                {
                    "repositoryArn": arn("ecr", f"repository/{P}agent_a"),
                    "registryId": ACCOUNT,
                    "repositoryName": f"{P}agent_a",
                    "repositoryUri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{P}agent_a",
                    "createdAt": WHEN,
                },
                {
                    "repositoryArn": arn("ecr", f"repository/{OTHER}agent_a"),
                    "registryId": ACCOUNT,
                    "repositoryName": f"{OTHER}agent_a",
                    "repositoryUri": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{OTHER}agent_a",
                    "createdAt": WHEN,
                },
            ]
        },
        ("ecr", "get-repository-policy", "--repository-name", f"{P}agent_a"): _error(
            "RepositoryPolicyNotFoundException"
        ),
        ("s3api", "list-buckets", "--max-buckets", "1000"): {
            "Buckets": [
                {"Name": BUCKET_HERE, "BucketRegion": REGION, "CreationDate": WHEN},
                {"Name": "prod-database-backups", "BucketRegion": REGION, "CreationDate": WHEN},
                {"Name": BUCKET_THERE, "BucketRegion": ELSEWHERE, "CreationDate": WHEN},
            ],
            "Owner": {"DisplayName": CANARIES[3], "ID": "ab" * 32},
        },
        ("s3api", "get-bucket-policy", "--bucket", BUCKET_HERE): {
            "Policy": json.dumps(
                _policy(
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role"},
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{BUCKET_HERE}/*",
                    }
                )
            )
        },
        ("s3api", "get-bucket-policy", "--bucket", BUCKET_THERE, "@", ELSEWHERE): _error(
            "NoSuchBucketPolicy"
        ),
        ("dynamodb", "list-tables"): {
            "TableNames": [TABLE, "prod-database"],
            "LastEvaluatedTableName": "prod-database",
        },
        ("dynamodb", "list-tables", "--exclusive-start-table-name", "prod-database"): {
            "TableNames": []
        },
        ("dynamodb", "get-resource-policy", "--resource-arn", arn("dynamodb", f"table/{TABLE}")): (
            _error("PolicyNotFoundException")
        ),
        ("lambda", "get-function-configuration", "--function-name", FUNCTION): {
            "FunctionName": f"{P}tool",
            "FunctionArn": FUNCTION,
            "Role": f"arn:aws:iam::{ACCOUNT}:role/{P}shared_role",
            "Description": "tool",
            "Environment": {
                "Variables": {"LAB_TABLE": TABLE, "LAB_TOKEN": CANARIES[1]},
            },
        },
    }
    return answers


LAB_KINDS_ONLY: Final = (
    "list-harnesses",
    "list-gateways",
    "list-browsers",
    "list-policy-engines",
    "list-oauth2-credential-providers",
    "list-api-key-credential-providers",
    "list-buckets",
    "list-tables",
)
"""The listings of kinds the lab does not make: in ``lab_deployment`` they list others only."""


def lab_deployment() -> dict[tuple[str, ...], Any]:
    """The deployment with what the lab makes and nothing more: runtimes, a memory, a code
    interpreter, secrets, repositories and roles with inline policies and the boundary, named
    as the templates name them. Every value the collector reads is one the scrubber keeps,
    as it is expected to be for a real run of the lab."""
    answers = deployment()
    for key in list(answers):
        if key[:2] == ("iam", "get-account-authorization-details") and len(key) == 5:
            # The lab identity may attach no managed policy (iam/README.md)
            answers[key]["RoleDetailList"][0]["AttachedManagedPolicies"] = []
        if key[1] in LAB_KINDS_ONLY:
            answer = answers[key]
            for name, value in list(answer.items()):
                if isinstance(value, list):
                    answer[name] = [
                        item
                        for item in value
                        if P not in json.dumps(item) and f"tc-aclab-{RUN}-" not in json.dumps(item)
                    ]
    return answers


@dataclass
class FakeAws:
    """``labkit.runner.Aws`` for one Region, answering from a deployment."""

    region: str
    answers: dict[tuple[str, ...], Any]
    calls: list[tuple[str, ...]] = field(default_factory=list)
    """Every call asked, as service, operation and arguments, with ``@`` and the Region
    for a Region that is not the run's."""
    otherwise: str | None = None
    """The error code of a call the answers do not hold; None: the test fails at once."""

    def run(self, service: str, operation: str, *arguments: str) -> Any:
        key = (service, operation, *arguments)
        if self.region != REGION:
            key = (*key, "@", self.region)
        self.calls.append(key)
        if key not in self.answers and self.otherwise is not None:
            raise CommandFailedError("aws", f"{service} {operation}", 254, self.otherwise)
        if key not in self.answers:
            raise AssertionError(f"the recorder asked for what the deployment does not hold: {key}")
        answer = copy.deepcopy(self.answers[key])
        if isinstance(answer, dict) and set(answer) <= {"error", "message"} and "error" in answer:
            raise CommandFailedError(
                "aws",
                f"{service} {operation}",
                254,
                answer["error"],
                answer.get("message")
                or f"{fake_tools.denial('example:' + operation, 'x')} {CANARIES[4]}",
            )
        if isinstance(answer, dict):
            answer = {key: value for key, value in answer.items() if value is not None}
        return answer

    def cli_version(self) -> str | None:
        """As ``Aws.cli_version``: the version of the AWS CLI V7b read (2.34.63)."""
        return CLI_VERSION

    def run_or_none(self, service: str, operation: str, *arguments: str) -> Any:
        """As ``Aws.run_or_none``: a resource that does not exist answers None."""
        try:
            return self.run(service, operation, *arguments)
        except CommandFailedError as exc:
            if exc.not_found:
                return None
            raise

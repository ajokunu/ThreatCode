"""Redaction: the kept answer is built from the keep-list, and no canary gets through."""

from __future__ import annotations

import datetime
import json
from typing import Any
from urllib.parse import quote

import pytest

from tests.test_collector.botocore_support import require_botocore, service_model
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    Keep,
    LeafKind,
    OperationSpec,
    spec_for,
)
from threatcode.agentcore.collector.redact import (
    MAX_DOCUMENT_DEPTH,
    REPLACED,
    Fingerprint,
    IdReplacer,
    RedactionError,
    check_kept,
    known_digests,
    redact_answer,
    replace_strings,
    resolve_environment,
    resource_names,
    strings,
)

AC = "bedrock-agentcore-control"
ACCOUNT = "123456789012"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:runtime/agent_one-AbCdEf1234"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/agent-role"
IMAGE = f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/agents/one:v1"


def ac_arn(resource: str) -> str:
    return f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:{resource}"


OAUTH = ac_arn("token-vault/default/oauth2credentialprovider/x")


def canary(name: str) -> str:
    return f"CANARY-{name}-9d41"


def future(name: str) -> dict[str, Any]:
    """A member that a newer botocore might add, holding a secret."""
    return {"futureSecret": canary(f"future-{name}"), "futureBlock": {"token": canary(name)}}


def dumped(spec: OperationSpec, answer: dict[str, Any]) -> str:
    redacted = redact_answer(spec, answer)
    return json.dumps({"data": redacted.data, "withheld": redacted.withheld})


def assert_no_canary(text: str) -> None:
    assert "CANARY" not in text, text


JWT = {
    "customJWTAuthorizer": {
        "discoveryUrl": "https://idp.example.com/.well-known/openid-configuration?key="
        + canary("discovery"),
        "allowedAudience": [canary("audience")],
        "allowedClients": [canary("client")],
        "allowedScopes": [canary("scope")],
        "advertisedScopeMapping": {canary("scope-key"): canary("scope-value")},
        "customClaims": [
            {
                "inboundTokenClaimName": canary("claim"),
                "inboundTokenClaimValueType": "STRING",
                "authorizingClaimMatchValue": {
                    "claimMatchValue": {"matchValueString": canary("person@example.com")},
                    "claimMatchOperator": "EQUALS",
                },
            }
        ],
        "privateEndpoint": {
            "managedVpcResource": {"vpcIdentifier": "vpc-1", "tags": {"owner": canary("tag")}}
        },
        "certificateConfigurations": [{"s3": {"uri": "s3://b/" + canary("cert")}}],
        **future("jwt"),
    }
}


class TestCanaries:
    def test_get_agent_runtime(self) -> None:
        spec = spec_for(AC, "GetAgentRuntime")
        answer = {
            "agentRuntimeArn": RUNTIME_ARN,
            "agentRuntimeName": "agent_one",
            "agentRuntimeId": "agent_one-AbCdEf1234",
            "agentRuntimeVersion": "3",
            "roleArn": ROLE_ARN,
            "description": canary("description"),
            "failureReason": canary("failure"),
            "environmentVariables": {"OPENAI_API_KEY": canary("env"), canary("env-key"): "x"},
            "networkConfiguration": {
                "networkMode": "VPC",
                "networkModeConfig": {"subnets": [canary("subnet")], **future("vpc")},
            },
            "agentRuntimeArtifact": {
                "containerConfiguration": {"containerUri": IMAGE},
                "codeConfiguration": {"code": {"s3": {"prefix": canary("code")}}},
            },
            "protocolConfiguration": {"serverProtocol": "MCP", "path": canary("path")},
            "authorizerConfiguration": JWT,
            "requestHeaderConfiguration": {"requestHeaderAllowlist": [canary("header")]},
            "hooksConfiguration": {
                "build": {"warmup": {"action": {"httpPost": {"path": canary("hook")}}}}
            },
            "createdAt": datetime.datetime(2026, 1, 1),
            **future("top"),
        }
        text = dumped(spec, answer)
        assert_no_canary(text)
        kept = redact_answer(spec, answer).data
        assert kept == {
            "agentRuntimeArn": RUNTIME_ARN,
            "agentRuntimeName": "agent_one",
            "agentRuntimeId": "agent_one-AbCdEf1234",
            "agentRuntimeVersion": "3",
            "roleArn": ROLE_ARN,
            "networkConfiguration": {"networkMode": "VPC"},
            "agentRuntimeArtifact": {
                "containerConfiguration": {"containerUri": IMAGE},
                "codeConfiguration": True,
            },
            "protocolConfiguration": {"serverProtocol": "MCP"},
            "authorizerConfiguration": {
                "customJWTAuthorizer": {
                    "allowedAudience": True,
                    "allowedClients": True,
                    "allowedScopes": True,
                    "customClaims": True,
                }
            },
        }

    def test_get_harness(self) -> None:
        spec = spec_for(AC, "GetHarness")
        harness = {
            "harnessId": "h1-AbCdEf1234",
            "arn": f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:harness/h1-AbCdEf1234",
            "executionRoleArn": ROLE_ARN,
            "model": {
                "openAiModelConfig": {
                    "modelId": "gpt-5",
                    "apiKeyArn": ac_arn("token-vault/default/apikeycredentialprovider/openai"),
                    "apiBase": "https://proxy.example.com/?key=" + canary("api-base"),
                    "additionalParams": {"api_key": canary("additional")},
                }
            },
            "systemPrompt": [{"text": canary("system-prompt")}],
            "tools": [
                {
                    "type": "REMOTE_MCP",
                    "name": canary("tool-name"),
                    "config": {
                        "remoteMcp": {
                            "url": "https://mcp.example.com/" + canary("mcp-url"),
                            "headers": {"Authorization": canary("bearer")},
                            "outboundAuth": {"none": {}},
                        }
                    },
                },
                {
                    "type": "AGENTCORE_GATEWAY",
                    "config": {
                        "agentCoreGateway": {
                            "gatewayArn": ac_arn("gateway/gw-1"),
                            "outboundAuth": {
                                "oauth": {
                                    "providerArn": OAUTH,
                                    "grantType": "CLIENT_CREDENTIALS",
                                    "customParameters": {"client_secret": canary("oauth")},
                                    "defaultReturnUrl": "https://x/?s=" + canary("return"),
                                    "scopes": [canary("scope")],
                                }
                            },
                        }
                    },
                },
                {
                    "type": "INLINE_FUNCTION",
                    "config": {
                        "inlineFunction": {
                            "description": canary("fn-description"),
                            "inputSchema": {"secret": canary("schema")},
                        }
                    },
                },
            ],
            "skills": [
                {
                    "git": {
                        "url": "https://" + canary("git") + "@github.com/x",
                        "auth": {"username": canary("user")},
                    }
                }
            ],
            "truncation": {
                "config": {"summarization": {"summarizationSystemPrompt": canary("summary")}}
            },
            "environment": {
                "agentCoreRuntimeEnvironment": {
                    "agentRuntimeArn": RUNTIME_ARN,
                    "networkConfiguration": {"networkMode": "PUBLIC"},
                    "agentRuntimeName": canary("runtime-name-free"),
                }
            },
            "environmentArtifact": {"containerConfiguration": {"containerUri": IMAGE}},
            "environmentVariables": {"DB_PASSWORD": canary("env")},
            "authorizerConfiguration": JWT,
            "memory": {
                "agentCoreMemoryConfiguration": {
                    "arn": f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:memory/m-1",
                    "actorId": canary("actor"),
                }
            },
            "hooks": [{"beforeInvocation": {"name": canary("hook")}}],
            "failureReason": canary("failure"),
            **future("harness"),
        }
        answer = {"harness": harness, **future("top")}
        assert_no_canary(dumped(spec, answer))
        kept = redact_answer(spec, answer).data["harness"]
        assert kept["tools"] == [
            {"type": "REMOTE_MCP", "config": {"remoteMcp": {"outboundAuth": {"none": True}}}},
            {
                "type": "AGENTCORE_GATEWAY",
                "config": {
                    "agentCoreGateway": {
                        "gatewayArn": ac_arn("gateway/gw-1"),
                        "outboundAuth": {
                            "oauth": {
                                "providerArn": harness["tools"][1]["config"]["agentCoreGateway"][
                                    "outboundAuth"
                                ]["oauth"]["providerArn"],
                                "grantType": "CLIENT_CREDENTIALS",
                            }
                        },
                    }
                },
            },
            {"type": "INLINE_FUNCTION", "config": {"inlineFunction": True}},
        ]
        assert kept["model"] == {
            "openAiModelConfig": {
                "modelId": "gpt-5",
                "apiKeyArn": harness["model"]["openAiModelConfig"]["apiKeyArn"],
            }
        }
        # The names are kept as withheld paths; no value without a run's resource names
        assert kept["environmentVariables"] == {}
        assert "harness.environmentVariables.DB_PASSWORD" in redact_answer(spec, answer).withheld

    def test_get_function_configuration(self) -> None:
        spec = spec_for("lambda", "GetFunctionConfiguration")
        arn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:tool"
        answer = {
            "FunctionName": "tool",
            "FunctionArn": arn,
            "Role": ROLE_ARN,
            "Description": canary("description"),
            "Environment": {
                "Variables": {"TOKEN": canary("env")},
                "Error": {"Message": canary("env-error")},
            },
            "ImageConfigResponse": {"ImageConfig": {"Command": ["--token", canary("command")]}},
            "Handler": canary("handler"),
            "Layers": [{"Arn": canary("layer")}],
            **future("lambda"),
        }
        assert_no_canary(dumped(spec, answer))
        redacted = redact_answer(spec, answer)
        assert redacted.data == {
            "FunctionName": "tool",
            "FunctionArn": arn,
            "Role": ROLE_ARN,
            "Environment": {"Variables": {}},
        }
        assert redacted.withheld == ("Environment.Variables.TOKEN",)

    def test_get_gateway_target(self) -> None:
        spec = spec_for(AC, "GetGatewayTarget")
        answer = {
            "gatewayArn": ac_arn("gateway/gw-1"),
            "targetId": "T1",
            "name": canary("name"),
            "description": canary("description"),
            "targetConfiguration": {
                "mcp": {
                    "openApiSchema": {"inlinePayload": canary("openapi")},
                    "mcpServer": {
                        "endpoint": "https://mcp.example.com/path?token=" + canary("query")
                    },
                }
            },
            "credentialProviderConfigurations": [
                {
                    "credentialProviderType": "API_KEY",
                    "credentialProvider": {
                        "apiKeyCredentialProvider": {
                            "providerArn": ac_arn("token-vault/default/apikeycredentialprovider/k"),
                            "credentialParameterName": canary("parameter"),
                            "credentialPrefix": canary("prefix"),
                            "credentialLocation": "HEADER",
                        }
                    },
                },
                {
                    "credentialProviderType": "OAUTH",
                    "credentialProvider": {
                        "oauthCredentialProvider": {
                            "providerArn": ac_arn("token-vault/default/oauth2credentialprovider/o"),
                            "customParameters": {"client_secret": canary("custom")},
                        }
                    },
                },
            ],
            "authorizationData": {
                "oauth2": {
                    "authorizationUrl": "https://idp/authorize?code=" + canary("auth-url"),
                    "userId": canary("user-id"),
                }
            },
            "statusReasons": [canary("reason")],
            **future("target"),
        }
        assert_no_canary(dumped(spec, answer))
        kept = redact_answer(spec, answer).data
        assert kept["targetConfiguration"] == {"mcp": {"openApiSchema": True, "mcpServer": True}}
        assert [c["credentialProviderType"] for c in kept["credentialProviderConfigurations"]] == [
            "API_KEY",
            "OAUTH",
        ]

    def test_list_gateway_targets_drops_authorization_data_too(self) -> None:
        spec = spec_for(AC, "ListGatewayTargets")
        answer = {
            "items": [
                {
                    "targetId": "T1",
                    "name": canary("name"),
                    "targetType": "LAMBDA",
                    "authorizationData": {"oauth2": {"userId": canary("user")}},
                }
            ],
            "nextToken": canary("token"),
        }
        assert_no_canary(dumped(spec, answer))
        assert redact_answer(spec, answer).data == {
            "items": [{"targetId": "T1", "targetType": "LAMBDA"}]
        }

    def test_get_account_authorization_details(self) -> None:
        spec = spec_for("iam", "GetAccountAuthorizationDetails")
        trust = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole"}],
        }
        answer = {
            "UserDetailList": [
                {"UserName": canary("user"), "Arn": f"arn:aws:iam::{ACCOUNT}:user/u"}
            ],
            "GroupDetailList": [{"GroupName": canary("group")}],
            "RoleDetailList": [
                {
                    "RoleName": "agent-role",
                    "Arn": ROLE_ARN,
                    "Path": "/" + canary("path") + "/",
                    "RoleId": canary("role-id"),
                    "AssumeRolePolicyDocument": quote(json.dumps(trust)),
                    "InstanceProfileList": [{"Roles": [{"Description": canary("profile")}]}],
                    "Tags": [{"Key": "owner", "Value": canary("tag")}],
                    "RoleLastUsed": {"Region": canary("last-used")},
                    "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": trust}],
                }
            ],
            "Policies": [
                {
                    "PolicyName": "mine",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:policy/mine",
                    "Description": canary("policy-description"),
                    "DefaultVersionId": "v2",
                    "PolicyVersionList": [
                        {"VersionId": "v2", "IsDefaultVersion": True, "Document": json.dumps(trust)}
                    ],
                }
            ],
            "IsTruncated": False,
            "Marker": canary("marker"),
        }
        assert_no_canary(dumped(spec, answer))
        kept = redact_answer(spec, answer).data
        assert set(kept) == {"RoleDetailList", "Policies"}
        (role,) = kept["RoleDetailList"]
        assert role["AssumeRolePolicyDocument"] == trust
        assert role["RolePolicyList"] == [{"PolicyName": "inline", "PolicyDocument": trust}]
        assert kept["Policies"][0]["PolicyVersionList"][0]["Document"] == trust

    def test_list_buckets_drops_the_owner(self) -> None:
        spec = spec_for("s3", "ListBuckets")
        answer = {
            "Buckets": [{"Name": "b1", "BucketRegion": "us-east-1", "CreationDate": "x"}],
            "Owner": {"DisplayName": canary("person"), "ID": canary("canonical")},
        }
        assert_no_canary(dumped(spec, answer))


class TestKinds:
    def test_a_value_that_does_not_fit_its_kind_is_withheld_not_absent(self) -> None:
        spec = spec_for(AC, "GetCodeInterpreter")
        answer = {
            "codeInterpreterId": "ci-1",
            "codeInterpreterArn": canary("not an arn"),
            "executionRoleArn": 7,
            "name": "has space " + canary("name"),
            "status": canary("status") + "?",
            "networkConfiguration": [canary("not a structure")],
        }
        redacted = redact_answer(spec, answer)
        assert redacted.data == {"codeInterpreterId": "ci-1"}
        assert set(redacted.withheld) == {
            "codeInterpreterArn",
            "executionRoleArn",
            "name",
            "status",
            "networkConfiguration",
        }
        assert_no_canary(json.dumps(redacted.data) + repr(redacted.withheld))

    def test_withheld_items_of_a_list_are_named_by_index(self) -> None:
        spec = spec_for("dynamodb", "ListTables")
        redacted = redact_answer(spec, {"TableNames": ["orders", canary("a b"), "users"]})
        assert redacted.data == {"TableNames": ["orders", None, "users"]}
        assert redacted.withheld == ("TableNames[1]",)
        check_kept(spec, redacted.data, redacted.withheld)

    def test_a_withheld_structure_in_a_list_keeps_its_place(self) -> None:
        spec = spec_for(AC, "ListGatewayTargets")
        answer = {"items": [{"targetId": "T1"}, canary("not a structure"), {"targetId": "T3"}]}
        redacted = redact_answer(spec, answer)
        assert redacted.data == {"items": [{"targetId": "T1"}, None, {"targetId": "T3"}]}
        assert redacted.withheld == ("items[1]",)
        check_kept(spec, redacted.data, redacted.withheld)

    def test_a_name_in_arn_is_kept_only_when_the_arn_ends_with_it(self) -> None:
        spec = spec_for(AC, "ListAgentRuntimeEndpoints")
        endpoint = f"{RUNTIME_ARN}/runtime-endpoint/prod"
        answer = {
            "runtimeEndpoints": [
                {"name": "prod", "agentRuntimeEndpointArn": endpoint, "id": "e1"},
                {"name": canary("other"), "agentRuntimeEndpointArn": endpoint, "id": "e2"},
                {"name": "prod", "id": "e3"},
                {"name": "rod", "agentRuntimeEndpointArn": endpoint, "id": "e4"},
            ]
        }
        redacted = redact_answer(spec, answer)
        names = [item.get("name") for item in redacted.data["runtimeEndpoints"]]
        assert names == ["prod", None, None, None]
        assert redacted.withheld == (
            "runtimeEndpoints[1].name",
            "runtimeEndpoints[2].name",
            "runtimeEndpoints[3].name",
        )
        assert_no_canary(json.dumps(redacted.data))

    def test_presence_is_true_or_left_out(self) -> None:
        spec = spec_for(AC, "GetHarness")
        answer = {
            "harness": {
                "memory": {"disabled": {}},
                "authorizerConfiguration": {
                    "customJWTAuthorizer": {"allowedAudience": [], "allowedClients": ["c"]}
                },
            }
        }
        kept = redact_answer(spec, answer).data["harness"]
        assert kept["memory"] == {"disabled": True}
        assert kept["authorizerConfiguration"] == {"customJWTAuthorizer": {"allowedClients": True}}

    def test_a_block_that_is_present_survives_with_nothing_kept_inside(self) -> None:
        spec = spec_for(AC, "GetGateway")
        answer = {
            "authorizerConfiguration": {
                "customJWTAuthorizer": {"discoveryUrl": "https://idp.example.com/" + canary("d")}
            }
        }
        assert redact_answer(spec, answer).data == {
            "authorizerConfiguration": {"customJWTAuthorizer": {}}
        }
        assert redact_answer(spec, {"authorizerConfiguration": None}).data == {}

    def test_policy_documents_in_every_form_read_the_same(self) -> None:
        spec = spec_for("s3", "GetBucketPolicy")
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::b/*",
                    "Condition": {
                        "StringLike": {"aws:Referer": [canary("referer-1"), canary("referer-2")]},
                        "StringEquals": {
                            "AWS:UserAgent": canary("agent"),
                            "aws:SourceVpce": "vpce-1",
                        },
                    },
                }
            ],
        }
        forms = [json.dumps(document), quote(json.dumps(document)), document]
        kept = [redact_answer(spec, {"Policy": form}).data["Policy"] for form in forms]
        assert kept[0] == kept[1] == kept[2]
        condition = kept[0]["Statement"][0]["Condition"]
        assert condition["StringLike"]["aws:Referer"] == [REPLACED, REPLACED]
        assert condition["StringEquals"] == {"AWS:UserAgent": REPLACED, "aws:SourceVpce": "vpce-1"}
        assert_no_canary(json.dumps(kept))
        # The input is not changed in place
        assert "CANARY" in json.dumps(document)

    def test_a_policy_document_that_is_not_one_is_withheld(self) -> None:
        spec = spec_for("s3", "GetBucketPolicy")
        nested: Any = "x"
        for _ in range(MAX_DOCUMENT_DEPTH + 2):
            nested = [nested]
        for wrong in (
            "{" + canary("not json"),
            '{"a": 1, "a": 2}',
            "[1, 2]",
            {"Statement": nested},
            {"Statement": {1, 2}},
            {"Statement": float("nan")},
        ):
            redacted = redact_answer(spec, {"Policy": wrong})
            assert redacted.data == {}
            assert redacted.withheld == ("Policy",)

    def test_redaction_builds_a_new_answer(self) -> None:
        spec = spec_for(AC, "GetGateway")
        answer = {"name": "gw", "description": canary("d")}
        kept = redact_answer(spec, answer).data
        assert kept == {"name": "gw"}
        assert answer["description"] == canary("d")
        with pytest.raises(RedactionError):
            redact_answer(spec, [canary("not a structure")])  # type: ignore[arg-type]


class TestCheckKept:
    def test_a_kept_answer_passes(self) -> None:
        spec = spec_for(AC, "GetAgentRuntime")
        redacted = redact_answer(spec, {"roleArn": ROLE_ARN, "status": canary("bad status") + " "})
        check_kept(spec, redacted.data, redacted.withheld)
        assert redacted.data["roleArn"] == ROLE_ARN

    @pytest.mark.parametrize(
        ("data", "withheld"),
        [
            ({"description": canary("d")}, ()),
            ({"roleArn": canary("not an arn")}, ()),
            ({"networkConfiguration": {"networkMode": "PUBLIC", "subnets": [canary("s")]}}, ()),
            ({"networkConfiguration": canary("x")}, ()),
            ({"agentRuntimeArtifact": {"codeConfiguration": {"code": canary("c")}}}, ()),
            ({"agentRuntimeVersion": 3}, ()),
            ({}, (canary("path"),)),
            ({}, ("description",)),
            ({"roleArn": ROLE_ARN}, ("roleArn",)),
            ({}, ("roleArn[0]",)),
        ],
    )
    def test_anything_else_is_refused_without_its_value(
        self, data: dict[str, Any], withheld: tuple[str, ...]
    ) -> None:
        spec = spec_for(AC, "GetAgentRuntime")
        with pytest.raises(RedactionError) as caught:
            check_kept(spec, data, withheld)
        assert_no_canary(str(caught.value))

    def test_a_policy_document_must_be_in_its_kept_form(self) -> None:
        spec = spec_for("s3", "GetBucketPolicy")
        with pytest.raises(RedactionError):
            check_kept(spec, {"Policy": '{"Version": "2012-10-17"}'}, ())
        secret = {"Statement": [{"Condition": {"StringLike": {"aws:Referer": canary("r")}}}]}
        with pytest.raises(RedactionError) as caught:
            check_kept(spec, {"Policy": secret}, ())
        assert_no_canary(str(caught.value))
        check_kept(spec, redact_answer(spec, {"Policy": secret}).data, ())

    def test_withheld_list_items_are_named_by_index(self) -> None:
        spec = spec_for("dynamodb", "ListTables")
        check_kept(spec, {"TableNames": ["a", None]}, ("TableNames[1]",))
        # An index past the end of its list names no place redaction writes (W-6)
        with pytest.raises(RedactionError, match="past the end of its list"):
            check_kept(spec, {"TableNames": ["a"]}, ("TableNames[1]",))
        with pytest.raises(RedactionError, match="null but not withheld"):
            check_kept(spec, {"TableNames": ["a", None]}, ())
        with pytest.raises(RedactionError):
            check_kept(spec, {"TableNames": ["a", None]}, ("TableNames[0]",))
        with pytest.raises(RedactionError):
            check_kept(spec, {"TableNames": ["a"]}, ("TableNames[0]",))
        with pytest.raises(RedactionError):
            check_kept(spec, {}, ("TableNames[x]",))


class TestIdReplacer:
    def test_ids_are_replaced_one_to_one(self) -> None:
        replacer = IdReplacer()
        texts = [
            f"arn:aws:iam::{ACCOUNT}:role/r",
            "arn:aws:iam::210987654321:root",
            f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/x",
            "o-abcdefghij12 and ou-ab12-cdefghij and o-zzzzzzzzzz",
            "1234567890123 is thirteen digits, 12345678901 is eleven",
        ]
        for text in texts:
            replacer.collect(text)
        replacer.check()
        out = [replacer.replace(text) for text in texts]
        assert out == [
            "arn:aws:iam::000000000000:role/r",
            "arn:aws:iam::000000000001:root",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/x",
            "o-0000000000 and ou-0000-00000000 and o-0000000001",
            "1234567890123 is thirteen digits, 12345678901 is eleven",
        ]

    def test_an_id_equal_to_a_replacement_is_refused(self) -> None:
        replacer = IdReplacer()
        replacer.collect(f"{ACCOUNT} 000000000001")
        with pytest.raises(RedactionError) as caught:
            replacer.check()
        assert ACCOUNT not in str(caught.value)

    def test_keys_and_values_are_both_replaced(self) -> None:
        value = {ACCOUNT: [ACCOUNT, {"k": f"x{ACCOUNT}y"}], "n": 123456789012}
        replacer = IdReplacer()
        for text in strings(value):
            replacer.collect(text)
        assert replace_strings(value, replacer.replace) == {
            "000000000000": ["000000000000", {"k": "x000000000000y"}],
            "n": "000000000000",
        }
        # A number that is not twelve digits, and a boolean, are left alone
        assert replace_strings({"k": [12345678901, True, 1234567890123]}, replacer.replace) == {
            "k": [12345678901, True, 1234567890123]
        }


# ---------------------------------------------------------------------------
# Canaries generated from botocore's model, for every operation
# ---------------------------------------------------------------------------

SPECS = sorted(ALLOWLIST.values(), key=lambda spec: spec.key)
IDS = [f"{spec.service}.{spec.operation}" for spec in SPECS]


class Generator:
    """A full answer from an output shape, with a unique token in every string.

    ``tokens`` maps each token to whether it must survive redaction: only tokens
    written at a kept leaf of a text kind do; for a policy document, the Sid does and
    the Referer value does not.
    """

    def __init__(self, spec: OperationSpec) -> None:
        self.kinds = {entry.path: entry for entry in spec.keep}
        self.tokens: dict[str, bool] = {}

    def token(self, kept: bool) -> str:
        token = f"tok{len(self.tokens):05d}q"
        self.tokens[token] = kept
        return token

    def answer(self, shape: Any) -> dict[str, Any]:
        built = self.value(shape, "", 0, under_presence=False)
        assert isinstance(built, dict)
        return built

    def value(self, shape: Any, path: str, depth: int, under_presence: bool) -> Any:
        entry = None if under_presence else self.kinds.get(path)
        if entry is not None and entry.kind is LeafKind.PRESENCE:
            under_presence = True
        kind = shape.type_name
        if kind == "structure":
            if shape.metadata.get("document"):
                return {self.token(False): self.token(False)}
            if depth > 7:
                return {}
            return {
                name: self.value(
                    member, f"{path}.{name}" if path else name, depth + 1, under_presence
                )
                for name, member in shape.members.items()
            }
        if kind == "list":
            return [self.value(shape.member, f"{path}[]", depth + 1, under_presence)]
        if kind == "map":
            return {
                self.token(False): self.value(shape.value, f"{path}{{}}", depth + 1, under_presence)
            }
        if kind == "string":
            return self.text(shape, entry)
        if kind in ("integer", "long"):
            return 7
        if kind == "boolean":
            return True
        if kind in ("float", "double"):
            return 0.5
        if kind == "timestamp":
            return datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        if kind == "blob":
            return self.token(False).encode()
        raise AssertionError(f"unexpected shape type {kind}")

    def text(self, shape: Any, entry: Keep | None) -> str:
        kind = entry.kind if entry is not None else None
        if kind is LeafKind.ENUM:
            return str(shape.enum[0])
        if kind is LeafKind.ARN:
            return f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:runtime/{self.token(True)}"
        if kind in (LeafKind.ID, LeafKind.NAME_IN_ARN):
            return self.token(True)
        if kind is LeafKind.CEDAR:
            return (
                f'permit(principal, action, resource) when {{ context.x == "{self.token(True)}" }};'
            )
        if kind is LeafKind.ECR_IMAGE:
            return f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/{self.token(True)}:v1"
        if kind is LeafKind.POLICY_DOCUMENT:
            statement = {
                "Sid": self.token(True),
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {"StringLike": {"aws:Referer": self.token(False)}},
            }
            return json.dumps({"Version": "2012-10-17", "Statement": [statement]})
        return self.token(False)


def fix_names_in_arns(spec: OperationSpec, answer: dict[str, Any], generator: Generator) -> None:
    """Make each NAME_IN_ARN's sibling ARN end with the name, as AWS does."""
    for entry in spec.keep:
        if entry.kind is not LeafKind.NAME_IN_ARN:
            continue
        *outer, last = entry.path.split(".")
        holders: list[Any] = [answer]
        for segment in outer:
            name = segment.removesuffix("[]")
            holders = [h[name] for h in holders]
            if segment.endswith("[]"):
                holders = [item for h in holders for item in h]
        for holder in holders:
            for token in [t for t in generator.tokens if t in holder[entry.arn_sibling]]:
                del generator.tokens[token]
            holder[entry.arn_sibling] = f"{RUNTIME_ARN}/runtime-endpoint/{holder[last]}"


def kept_paths(value: Any, prefix: str = "") -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict) and prefix.split(".")[-1] not in ("Document",):
        for name, item in value.items():
            path = f"{prefix}.{name}" if prefix else name
            if isinstance(item, list):
                path += "[]"
                found.add(path)
                for element in item:
                    found |= kept_paths(element, path)
            else:
                found.add(path)
                found |= kept_paths(item, path)
    return found


@pytest.fixture(scope="module")
def botocore_present() -> None:
    require_botocore()


@pytest.mark.usefixtures("botocore_present")
@pytest.mark.parametrize("spec", SPECS, ids=IDS)
def test_generated_canaries_survive_exactly_on_the_keep_list(spec: OperationSpec) -> None:
    output = service_model(spec.service).operation_model(spec.operation).output_shape
    generator = Generator(spec)
    answer = generator.answer(output) if output is not None else {}
    fix_names_in_arns(spec, answer, generator)
    redacted = redact_answer(spec, answer)
    # Only environment values are withheld: one per map, named by the map and the variable
    maps = [entry.path for entry in spec.keep if entry.kind is LeafKind.ENVIRONMENT]
    assert [path.rpartition(".")[0] for path in redacted.withheld] == maps
    check_kept(spec, redacted.data, redacted.withheld)

    replacer = IdReplacer()
    for text in strings(redacted.data):
        replacer.collect(text)
    replaced = replace_strings(redacted.data, replacer.replace)
    for data in (redacted.data, replaced):
        text = json.dumps(data, default=str)
        for token, kept in generator.tokens.items():
            assert (token in text) == kept, (token, kept)
    assert ACCOUNT not in json.dumps(replaced)

    # Every keep entry was exercised: its leaf is in the kept answer
    present = kept_paths(redacted.data)
    for entry in spec.keep:
        assert entry.path in present, entry.path


@pytest.mark.usefixtures("botocore_present")
def test_botocore_s_decoded_iam_documents_are_kept_alike() -> None:
    handlers = require_botocore().handlers

    for operation in ("GetAccountAuthorizationDetails", "GetPolicyVersion"):
        spec = spec_for("iam", operation)
        model = service_model("iam").operation_model(operation)
        answer = Generator(spec).answer(model.output_shape)
        as_text = redact_answer(spec, answer).data
        handlers.json_decode_policies(answer, model)
        assert redact_answer(spec, answer).data == as_text


# ---------------------------------------------------------------------------
# Environment maps (amendment A4)
# ---------------------------------------------------------------------------

MEMORY_ID = "agent_memory-AbCdEf1234"
MEMORY_ARN = ac_arn(f"memory/{MEMORY_ID}")


def runtime_with(environment: object) -> dict[str, Any]:
    return {
        "agentRuntimeArn": RUNTIME_ARN,
        "agentRuntimeName": "agent_one",
        "agentRuntimeId": "agent_one-AbCdEf1234",
        "agentRuntimeVersion": "3",
        "roleArn": ROLE_ARN,
        "environmentVariables": environment,
    }


def memory_names() -> list[str]:
    spec = spec_for(AC, "GetMemory")
    page = redact_answer(spec, {"memory": {"arn": MEMORY_ARN, "id": MEMORY_ID}})
    return list(resource_names(spec, page.data))


class TestEnvironment:
    def resolved(self, environment: object, names: list[str]) -> Any:
        fingerprint = Fingerprint()
        spec = spec_for(AC, "GetAgentRuntime")
        redacted = redact_answer(spec, runtime_with(environment), fingerprint=fingerprint)
        own = list(resource_names(spec, redacted.data))
        done = resolve_environment(redacted, known_digests([*names, *own], fingerprint))
        check_kept(spec, done.data, done.withheld)
        return redacted, done

    def test_a_value_that_names_a_resource_of_the_run_is_kept(self) -> None:
        environment = {
            "MEMORY_ID": MEMORY_ID,
            "MEMORY_ARN": MEMORY_ARN,
            "SELF": "agent_one",
            "API_KEY": canary("env"),
        }
        before, done = self.resolved(environment, memory_names())
        # Before resolution every value is withheld and none is in the data
        assert before.data["environmentVariables"] == {}
        assert set(before.withheld) == {f"environmentVariables.{name}" for name in environment}
        # The runtime's own name is no name of a resource an agent can own (review U-4)
        assert done.data["environmentVariables"] == {
            "MEMORY_ID": MEMORY_ID,
            "MEMORY_ARN": MEMORY_ARN,
        }
        assert set(done.withheld) == {
            "environmentVariables.API_KEY",
            "environmentVariables.SELF",
        }
        assert done.pending == ()
        for result in (before, done):
            assert_no_canary(json.dumps({"d": result.data, "w": result.withheld}))
            assert_no_canary(repr(result))

    def test_a_value_equal_to_a_role_name_is_withheld_one_equal_to_a_memory_id_kept(
        self,
    ) -> None:
        """Review U-4: only names of what an agent can own make a value kept."""
        iam = spec_for("iam", "GetAccountAuthorizationDetails")
        details = redact_answer(
            iam,
            {
                "RoleDetailList": [{"RoleName": "agent-role", "Arn": ROLE_ARN}],
                "Policies": [{"PolicyName": "agent-policy", "Arn": f"{ROLE_ARN}-policy"}],
            },
        )
        names = [*resource_names(iam, details.data), *memory_names()]
        assert "agent-role" not in names and ROLE_ARN not in names
        environment = {
            "DB_PASSWORD": "agent-role",
            "POLICY": "agent-policy",
            "ROLE_ARN": ROLE_ARN,
            "MEMORY_ID": MEMORY_ID,
        }
        _, done = self.resolved(environment, names)
        assert done.data["environmentVariables"] == {"MEMORY_ID": MEMORY_ID}
        assert set(done.withheld) == {
            "environmentVariables.DB_PASSWORD",
            "environmentVariables.POLICY",
            "environmentVariables.ROLE_ARN",
        }

    def test_versions_regions_named_roles_and_partial_matches_are_withheld(self) -> None:
        environment = {
            "VERSION": "3",
            "REGION": "us-east-1",
            "ROLE": ROLE_ARN,
            "PREFIX": MEMORY_ID[:-1],
            "LONGER": f"{MEMORY_ID}x",
            "CASE": MEMORY_ID.upper(),
            "EMPTY": "",
            "NUMBER": 7,
        }
        _, done = self.resolved(environment, memory_names())
        assert done.data["environmentVariables"] == {}
        assert len(done.withheld) == len(environment)

    def test_without_a_fingerprint_every_value_is_withheld(self) -> None:
        spec = spec_for(AC, "GetAgentRuntime")
        redacted = redact_answer(spec, runtime_with({"MEMORY_ID": MEMORY_ID}))
        assert redacted.pending == ()
        assert redacted.withheld == ("environmentVariables.MEMORY_ID",)

    @pytest.mark.parametrize(
        "environment",
        [
            {"OK": "x", "has-dash": "y"},
            {"OK": "x", "a.b": "y"},
            {"OK": "x", "a[0]": "y"},
            {"1ST": "x"},
            {f"A{'B' * 200}": "x"},
            {f"V{index}": "x" for index in range(300)},
            ["not", "a", "map"],
            "text",
        ],
    )
    def test_a_map_with_a_name_that_is_not_plain_is_withheld_whole(
        self, environment: object
    ) -> None:
        before, done = self.resolved(environment, [MEMORY_ID])
        assert "environmentVariables" not in done.data
        assert done.withheld == ("environmentVariables",)
        assert before.pending == ()

    def test_only_digests_are_pending(self) -> None:
        fingerprint = Fingerprint()
        spec = spec_for(AC, "GetAgentRuntime")
        redacted = redact_answer(
            spec, runtime_with({"API_KEY": canary("env")}), fingerprint=fingerprint
        )
        (pending,) = redacted.pending
        assert pending.path == "environmentVariables.API_KEY"
        assert pending.digest == fingerprint(canary("env"))
        assert canary("env").encode() not in pending.digest
        assert_no_canary(repr(redacted.pending) + repr(fingerprint))
        # Another run's key gives another digest: a digest is no lookup table
        assert Fingerprint()(canary("env")) != pending.digest

    def test_lambda_and_harness_maps_resolve_alike(self) -> None:
        fingerprint = Fingerprint()
        known = known_digests(memory_names(), fingerprint)
        lambda_spec = spec_for("lambda", "GetFunctionConfiguration")
        answer = {"FunctionName": "tool", "Environment": {"Variables": {"M": MEMORY_ID, "K": "s"}}}
        done = resolve_environment(
            redact_answer(lambda_spec, answer, fingerprint=fingerprint), known
        )
        assert done.data["Environment"] == {"Variables": {"M": MEMORY_ID}}
        assert done.withheld == ("Environment.Variables.K",)
        harness_spec = spec_for(AC, "GetHarness")
        answer = {"harness": {"environmentVariables": {"M": MEMORY_ARN, "K": canary("h")}}}
        done = resolve_environment(
            redact_answer(harness_spec, answer, fingerprint=fingerprint), known
        )
        assert done.data["harness"]["environmentVariables"] == {"M": MEMORY_ARN}
        assert done.withheld == ("harness.environmentVariables.K",)
        assert_no_canary(json.dumps(done.data) + repr(done))

    def test_a_kept_map_is_checked_for_its_form(self) -> None:
        spec = spec_for(AC, "GetAgentRuntime")
        good = {"environmentVariables": {"MEMORY_ID": MEMORY_ID}}
        check_kept(spec, good, ())
        check_kept(spec, {"environmentVariables": {}}, ("environmentVariables.K",))
        check_kept(spec, {}, ("environmentVariables",))
        bad: list[tuple[dict[str, Any], tuple[str, ...]]] = [
            ({"environmentVariables": {"has-dash": MEMORY_ID}}, ()),
            ({"environmentVariables": {"K": "two words"}}, ()),
            ({"environmentVariables": {"K": 7}}, ()),
            ({"environmentVariables": {"K": ""}}, ()),
            ({"environmentVariables": ["K"]}, ()),
            ({"environmentVariables": {"K": MEMORY_ID}}, ("environmentVariables.K",)),
            ({"environmentVariables": {"K": MEMORY_ID}}, ("environmentVariables",)),
            ({"environmentVariables": {}}, ("environmentVariables.K.L",)),
            ({"environmentVariables": {}}, ("environmentVariables.has-dash",)),
            ({"environmentVariables": {}}, ("environmentVariables[0]",)),
        ]
        for data, withheld in bad:
            with pytest.raises(RedactionError) as raised:
                check_kept(spec, data, withheld)
            assert MEMORY_ID not in str(raised.value)
            assert "two words" not in str(raised.value)

    def test_account_ids_in_kept_values_and_names_are_replaced_alike(self) -> None:
        _, done = self.resolved({"MEMORY_ARN": MEMORY_ARN, f"K_{ACCOUNT}": "s"}, memory_names())
        replacer = IdReplacer()
        for text in strings({"d": done.data, "w": list(done.withheld)}):
            replacer.collect(text)
        replaced = replace_strings({"d": done.data, "w": list(done.withheld)}, replacer.replace)
        assert ACCOUNT not in json.dumps(replaced)
        assert replaced["w"] == ["environmentVariables.K_000000000000"]

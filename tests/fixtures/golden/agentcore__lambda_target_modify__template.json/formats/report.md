# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 1 medium, 4 low, 1 info
- **Input:** `tests/fixtures/agentcore/lambda_target_modify/template.json`
- **Scanned resources:** 8
- **Total threats:** 7

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [MEDIUM] | 1 |
| [LOW] | 4 |
| [INFO] | 1 |

## Top risks (7)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `DeployAgentRuntime97913C60` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `OrdersDatabaseB5D7E4E2` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | Lambda function runs outside a VPC | `OrderLookupEAB8344F` |  |
| 4 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `OrdersDatabaseB5D7E4E2` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [LOW] | AgentCore gateway not encrypted with a customer managed key | `ToolsGateway8B0F5FDE` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [LOW] | AgentCore gateway without a policy engine | `ToolsGateway8B0F5FDE` | [T1548](https://attack.mitre.org/techniques/T1548/) |
| 7 | [INFO] | AgentCore runtime in PUBLIC network mode | `DeployAgentRuntime97913C60` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `DeployAgentRuntime97913C60`

**Severity:** High | **Resource:** `DeployAgentRuntime97913C60` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:287`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

DeployAgentRuntime97913C60 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on OrdersDatabaseB5D7E4E2, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. DeployAgentRuntime97913C60 -> OrderLookupEAB8344F: lambda.modify (assume, definite), allowed by lambda:UpdateFunctionCode on \<node:OrderLookupEAB8344F#arn> (statement 0 of DeployAgentRole10C9930B#Policies.0.PolicyDocument). 2. OrderLookupEAB8344F -> OrdersDatabaseB5D7E4E2: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:OrdersDatabaseB5D7E4E2#arn> (statement 0 of OrderLookupServiceRoleC8B7C448#Policies.0.PolicyDocument).

**Agent path** `d7fb336ba94b` (definite, 2 hops): `DeployAgentRuntime97913C60` -> `OrderLookupEAB8344F` -> `OrdersDatabaseB5D7E4E2`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `DeployAgentRuntime97913C60` | `OrderLookupEAB8344F` | assume | `lambda.modify` | definite | `lambda:UpdateFunctionCode` on `<node:OrderLookupEAB8344F#arn>`, statement 0 `UpdateOrderLookupCode` of `DeployAgentRole10C9930B#Policies.0.PolicyDocument` |
| 2 | `OrderLookupEAB8344F` | `OrdersDatabaseB5D7E4E2` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:OrdersDatabaseB5D7E4E2#arn>`, statement 0 `ReadOrdersDatabaseLogin` of `OrderLookupServiceRoleC8B7C448#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `OrdersDatabaseB5D7E4E2`

**Severity:** Medium | **Resource:** `OrdersDatabaseB5D7E4E2` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Lambda function runs outside a VPC - `OrderLookupEAB8344F`

**Severity:** Low | **Resource:** `OrderLookupEAB8344F` | **Source:** rule | **Rule:** `LAMBDA_NO_VPC` | **Location:** `template.json:52`

The function has no vpc_config, so its network traffic is not subject to the security groups, network ACLs, flow logs and endpoint policies of a VPC. A function that handles sensitive data can then send it to any host on the internet. Many functions do not need a VPC, and attaching one has a cost, so this is a heuristic.

> **Mitigation:** Attach the function to private subnets with a security group that allows only the egress it needs, and use VPC endpoints for AWS services.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `OrdersDatabaseB5D7E4E2`

**Severity:** Low | **Resource:** `OrdersDatabaseB5D7E4E2` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [LOW] AgentCore gateway not encrypted with a customer managed key - `ToolsGateway8B0F5FDE`

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_CMK` | **Location:** `template.json:145`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

### [INFO] AgentCore runtime in PUBLIC network mode - `DeployAgentRuntime97913C60`

**Severity:** Info | **Resource:** `DeployAgentRuntime97913C60` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:287`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [LOW] AgentCore gateway without a policy engine - `ToolsGateway8B0F5FDE`

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_POLICY_ENGINE` | **Location:** `template.json:145`

**MITRE ATT&CK:** [T1548](https://attack.mitre.org/techniques/T1548/)

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization (NONE or AUTHENTICATE_ONLY) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `DeployAgentRuntime97913C60` (runtime)

**Roles:** `DeployAgentRole10C9930B`, `OrderLookupServiceRoleC8B7C448`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `lambda.modify` | `OrderLookupEAB8344F` | definite | `DeployAgentRole10C9930B` | 1 | - |
| `secrets.read` | `OrdersDatabaseB5D7E4E2` | definite | `OrderLookupServiceRoleC8B7C448` | 2 | `d7fb336ba94b` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


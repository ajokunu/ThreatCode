# ThreatCode Threat Model Report

**Scanned resources:** 8
**Total threats:** 9
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 2 |
| :yellow_circle: Medium | 2 |
| :blue_circle: Low | 4 |
| :white_circle: Info | 1 |

## Denial Of Service

### :blue_circle: Lambda function without dead letter queue

**Severity:** Low | **Resource:** `OrderLookupEAB8344F` | **Source:** rule
**MITRE ATT&CK:** T1499

The Lambda function does not have a dead letter queue configured. Failed invocations may be silently lost, affecting reliability and making it difficult to diagnose processing failures.

> **Mitigation:** Configure a dead letter queue \(SQS or SNS\) to capture failed invocations for retry or investigation.

## Elevation Of Privilege

### :yellow_circle: Lambda function not attached to VPC

**Severity:** Medium | **Resource:** `OrderLookupEAB8344F` | **Source:** rule
**MITRE ATT&CK:** T1190

The Lambda function runs outside a VPC, meaning it has direct internet access and cannot leverage VPC security controls like security groups and NACLs.

> **Mitigation:** Attach the Lambda function to a VPC with appropriate security groups. Use VPC endpoints for AWS service access.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `OrdersDatabaseB5D7E4E2` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: AgentCore gateway without a policy engine

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule
**MITRE ATT&CK:** T1548

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization \(NONE or AUTHENTICATE_ONLY\) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `OrdersDatabaseB5D7E4E2` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** High | **Resource:** `DeployAgentRuntime97913C60` | **Source:** path
**MITRE ATT&CK:** T1555.006

DeployAgentRuntime97913C60 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on OrdersDatabaseB5D7E4E2, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. DeployAgentRuntime97913C60 -\> OrderLookupEAB8344F: lambda.modify \(assume, definite\), allowed by lambda:UpdateFunctionCode on \<node:OrderLookupEAB8344F#arn\> \(statement 0 of DeployAgentRole10C9930B#Policies.0.PolicyDocument\). 2. OrderLookupEAB8344F -\> OrdersDatabaseB5D7E4E2: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on \<node:OrdersDatabaseB5D7E4E2#arn\> \(statement 0 of OrderLookupServiceRoleC8B7C448#Policies.0.PolicyDocument\).

**Attack path** `d7fb336ba94b` (definite, 2 hops): `DeployAgentRuntime97913C60` -> `OrderLookupEAB8344F` -> `OrdersDatabaseB5D7E4E2`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `DeployAgentRuntime97913C60` | `OrderLookupEAB8344F` | assume | `lambda.modify` | definite | `lambda:UpdateFunctionCode` on `<node:OrderLookupEAB8344F#arn>`, statement 0 `UpdateOrderLookupCode` of `DeployAgentRole10C9930B#Policies.0.PolicyDocument` |
| 2 | `OrderLookupEAB8344F` | `OrdersDatabaseB5D7E4E2` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:OrdersDatabaseB5D7E4E2#arn>`, statement 0 `ReadOrdersDatabaseLogin` of `OrderLookupServiceRoleC8B7C448#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `OrdersDatabaseB5D7E4E2` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :blue_circle: AgentCore gateway not encrypted with a customer managed key

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule
**MITRE ATT&CK:** T1530

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `DeployAgentRuntime97913C60` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `DeployAgentRuntime97913C60` (runtime)

**Roles:** `DeployAgentRole10C9930B`, `OrderLookupServiceRoleC8B7C448`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `lambda.modify` | `OrderLookupEAB8344F` | definite | `DeployAgentRole10C9930B` | 1 | - |
| `secrets.read` | `OrdersDatabaseB5D7E4E2` | definite | `OrderLookupServiceRoleC8B7C448` | 2 | `d7fb336ba94b` |

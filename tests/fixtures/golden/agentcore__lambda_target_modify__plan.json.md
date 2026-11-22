# ThreatCode Threat Model Report

**Scanned resources:** 11
**Total threats:** 15
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 10 |
| :blue_circle: Low | 3 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :blue_circle: AgentCore gateway without a policy engine

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule
**MITRE ATT&CK:** T1548

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization \(NONE or AUTHENTICATE_ONLY\) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.orders` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.orders` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.orders` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.deploy is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.orders, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.deploy -\> aws_lambda_function.order_lookup: lambda.modify \(assume, conditional\), allowed by lambda:UpdateFunctionCode on \<node:aws_lambda_function.order_lookup#arn\> \(statement 0 of aws_iam_role_policy.deploy#policy\). 2. aws_lambda_function.order_lookup -\> aws_secretsmanager_secret.orders: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.orders#arn\> \(statement 0 of aws_iam_role_policy.order_lookup#policy\). It holds if: The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the ARN of that resource, which a plan cannot show. assumed to be the document of data.aws_iam_policy_document.deploy, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_lambda_function.order_lookup; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the name of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.order_lookup; it is taken to be exactly the ARN of that resource, which a plan cannot show. assumed to be the document of data.aws_iam_policy_document.order_lookup, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_secretsmanager_secret.orders; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.order_lookup; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `b34892767bc9` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.deploy` -> `aws_lambda_function.order_lookup` -> `aws_secretsmanager_secret.orders`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.deploy` | `aws_lambda_function.order_lookup` | assume | `lambda.modify` | conditional | `lambda:UpdateFunctionCode` on `<node:aws_lambda_function.order_lookup#arn>`, statement 0 `UpdateOrderLookupCode` of `aws_iam_role_policy.deploy#policy` |
| 2 | `aws_lambda_function.order_lookup` | `aws_secretsmanager_secret.orders` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.orders#arn>`, statement 0 `ReadOrdersDatabaseLogin` of `aws_iam_role_policy.order_lookup#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.deploy#arn`)
- assumed to be the document of data.aws_iam_policy_document.deploy, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.deploy`)
- The value is known only after apply and reads aws_lambda_function.order_lookup; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_lambda_function.order_lookup#arn`)
- The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.deploy#name`)
- The value is known only after apply and reads aws_iam_role.order_lookup; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.order_lookup#arn`)
- assumed to be the document of data.aws_iam_policy_document.order_lookup, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.order_lookup`)
- The value is known only after apply and reads aws_secretsmanager_secret.orders; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.orders#arn`)
- The value is known only after apply and reads aws_iam_role.order_lookup; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.order_lookup#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: AgentCore gateway not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule
**MITRE ATT&CK:** T1530

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.deploy \(private zone\) to aws_iam_role_policy.deploy \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.deploy \(private zone\) to aws_iam_role.deploy \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: dmz -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway.tools \(dmz zone\) to aws_iam_role.gateway \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> dmz

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway_target.order_lookup` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway_target.order_lookup \(private zone\) to aws_bedrockagentcore_gateway.tools \(dmz zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.deploy` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.deploy \(management zone\) to aws_lambda_function.order_lookup \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.gateway` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.gateway \(management zone\) to aws_lambda_function.order_lookup \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.order_lookup` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.order_lookup \(management zone\) to aws_secretsmanager_secret.orders \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_lambda_function.order_lookup` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_lambda_function.order_lookup \(private zone\) to aws_iam_role.order_lookup \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.deploy` (runtime)

**Roles:** `aws_iam_role.deploy`, `aws_iam_role.order_lookup`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `lambda.modify` | `aws_lambda_function.order_lookup` | conditional | `aws_iam_role.deploy` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.orders` | conditional | `aws_iam_role.order_lookup` | 2 | `b34892767bc9` |

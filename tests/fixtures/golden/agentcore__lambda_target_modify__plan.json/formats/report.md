# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 4 low, 1 info
- **Input:** `tests/fixtures/agentcore/lambda_target_modify/plan.json`
- **Scanned resources:** 11
- **Total threats:** 7

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 4 |
| [INFO] | 1 |

## Top risks (7)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.deploy` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.orders` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | AgentCore gateway not encrypted with a customer managed key | `aws_bedrockagentcore_gateway.tools` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 4 | [LOW] | AgentCore gateway without a policy engine | `aws_bedrockagentcore_gateway.tools` | [T1548](https://attack.mitre.org/techniques/T1548/) |
| 5 | [LOW] | Lambda function runs outside a VPC | `aws_lambda_function.order_lookup` |  |
| 6 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.orders` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.deploy` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.deploy`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.deploy is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.orders, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.deploy -> aws_lambda_function.order_lookup: lambda.modify (assume, conditional), allowed by lambda:UpdateFunctionCode on \<node:aws_lambda_function.order_lookup#arn> (statement 0 of aws_iam_role_policy.deploy#policy). 2. aws_lambda_function.order_lookup -> aws_secretsmanager_secret.orders: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.orders#arn> (statement 0 of aws_iam_role_policy.order_lookup#policy). It holds if: The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the ARN of that resource, which a plan cannot show. assumed to be the document of data.aws_iam_policy_document.deploy, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_lambda_function.order_lookup; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.deploy; it is taken to be exactly the name of that resource, which a plan cannot show. The value is known only...

**Agent path** `b34892767bc9` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.deploy` -> `aws_lambda_function.order_lookup` -> `aws_secretsmanager_secret.orders`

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

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.orders`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.orders` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:436`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore gateway not encrypted with a customer managed key - `aws_bedrockagentcore_gateway.tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_CMK` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

### [LOW] Lambda function runs outside a VPC - `aws_lambda_function.order_lookup`

**Severity:** Low | **Resource:** `aws_lambda_function.order_lookup` | **Source:** rule | **Rule:** `LAMBDA_NO_VPC` | **Location:** `plan.json:369`

The function has no vpc_config, so its network traffic is not subject to the security groups, network ACLs, flow logs and endpoint policies of a VPC. A function that handles sensitive data can then send it to any host on the internet. Many functions do not need a VPC, and attaching one has a cost, so this is a heuristic.

> **Mitigation:** Attach the function to private subnets with a security group that allows only the egress it needs, and use VPC endpoints for AWS services.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.orders`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.orders` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:436`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.deploy`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.deploy` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [LOW] AgentCore gateway without a policy engine - `aws_bedrockagentcore_gateway.tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_POLICY_ENGINE` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1548](https://attack.mitre.org/techniques/T1548/)

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization (NONE or AUTHENTICATE_ONLY) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.deploy` (runtime)

**Roles:** `aws_iam_role.deploy`, `aws_iam_role.order_lookup`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `lambda.modify` | `aws_lambda_function.order_lookup` | conditional | `aws_iam_role.deploy` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.orders` | conditional | `aws_iam_role.order_lookup` | 2 | `b34892767bc9` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


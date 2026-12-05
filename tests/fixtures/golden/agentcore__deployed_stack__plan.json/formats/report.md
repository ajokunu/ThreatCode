# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 high, 1 medium, 1 low, 2 info
- **Input:** `tests/fixtures/agentcore/deployed_stack/plan.json`
- **Scanned resources:** 8
- **Total threats:** 6

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 2 |
| [MEDIUM] | 1 |
| [LOW] | 1 |
| [INFO] | 2 |

## Top risks (6)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.ops` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [HIGH] | AgentCore resource policy allows every principal | `aws_bedrockagentcore_resource_policy.ledger_open` | [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 3 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.ledger` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.ledger` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.ledger` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 6 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.ops` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.ops`

**Severity:** High | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:89`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.ops is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.ledger, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.ops -> aws_bedrockagentcore_agent_runtime.ledger: runtime.exec (assume, definite), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P (statement 0 of aws_iam_role_policy.ops#policy); bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/\* (statement 0 of aws_iam_role_policy.ops#policy). 2. aws_bedrockagentcore_agent_runtime.ledger -> aws_secretsmanager_secret.ledger: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on arn:aws:secretsmanager:us-east-1:123456789012:secret:finance/ledger-credentials-Q2v8Lm (statement 0 of aws_iam_role_policy.ledger#policy).

**Agent path** `fbd73af6d102` (definite, 2 hops): `aws_bedrockagentcore_agent_runtime.ops` -> `aws_bedrockagentcore_agent_runtime.ledger` -> `aws_secretsmanager_secret.ledger`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.ops` | `aws_bedrockagentcore_agent_runtime.ledger` | assume | `runtime.exec` | definite | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy`; `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/*`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy` |
| 2 | `aws_bedrockagentcore_agent_runtime.ledger` | `aws_secretsmanager_secret.ledger` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `arn:aws:secretsmanager:us-east-1:123456789012:secret:finance/ledger-credentials-Q2v8Lm`, statement 0 `ReadLedgerCredentials` of `aws_iam_role_policy.ledger#policy` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.ledger`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:284`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.ledger`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:284`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.ledger`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.ops`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:89`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] AgentCore resource policy allows every principal - `aws_bedrockagentcore_resource_policy.ledger_open`

**Severity:** High | **Resource:** `aws_bedrockagentcore_resource_policy.ledger_open` | **Source:** rule | **Rule:** `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` | **Location:** `plan.json:149`

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The resource policy has an Allow statement for the principal "\*" with no condition, and the resource it is attached to authenticates callers with SigV4. The resource side then accepts any IAM principal, of any account, whose own policies allow the action. On a resource with OAuth inbound auth a wildcard principal is required and callers are authenticated by their token first; this rule does not fire there.

> **Mitigation:** Name the accounts or roles that may call the resource, or keep the wildcard and add a condition that narrows the caller, such as aws:PrincipalOrgID or aws:PrincipalArn.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.ledger` (runtime)

**Roles:** `aws_iam_role.ledger`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | definite | `aws_iam_role.ledger` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.ops` (runtime)

**Roles:** `aws_iam_role.ops`, `aws_iam_role.ledger`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `aws_bedrockagentcore_agent_runtime.ledger` | definite | `aws_iam_role.ops` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | definite | `aws_iam_role.ledger` | 2 | `fbd73af6d102` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


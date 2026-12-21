# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 high, 1 medium, 1 low, 2 info
- **Input:** `tests/fixtures/agentcore/deployed_stack/template.json`
- **Scanned resources:** 7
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
| 1 | [HIGH] | AgentCore resource policy allows every principal | `LedgerAgentRuntimePolicy1C6F3A92` | [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 2 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `OpsAgentRuntime344B97ED` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [MEDIUM] | Secrets Manager secret without rotation | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [INFO] | AgentCore runtime in PUBLIC network mode | `LedgerAgentRuntime7D389B8C` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 6 | [INFO] | AgentCore runtime in PUBLIC network mode | `OpsAgentRuntime344B97ED` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `OpsAgentRuntime344B97ED`

**Severity:** High | **Resource:** `OpsAgentRuntime344B97ED` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:220`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

OpsAgentRuntime344B97ED is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on LedgerCredentials25B26841, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. OpsAgentRuntime344B97ED -> LedgerAgentRuntime7D389B8C: runtime.exec (assume, definite), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:LedgerAgentRuntime7D389B8C#arn> (statement 0 of OpsAgentRoleDefaultPolicy5478E692#PolicyDocument); bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:LedgerAgentRuntime7D389B8C#arn>/runtime-endpoint/\* (statement 0 of OpsAgentRoleDefaultPolicy5478E692#PolicyDocument). 2. LedgerAgentRuntime7D389B8C -> LedgerCredentials25B26841: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:LedgerCredentials25B26841#arn> (statement 0 of LedgerAgentRole2038EEEA#Policies.0.PolicyDocument).

**Agent path** `ec802bc58d59` (definite, 2 hops): `OpsAgentRuntime344B97ED` -> `LedgerAgentRuntime7D389B8C` -> `LedgerCredentials25B26841`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `OpsAgentRuntime344B97ED` | `LedgerAgentRuntime7D389B8C` | assume | `runtime.exec` | definite | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:LedgerAgentRuntime7D389B8C#arn>`, statement 0 `RunCommandsInLedgerAgent` of `OpsAgentRoleDefaultPolicy5478E692#PolicyDocument`; `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:LedgerAgentRuntime7D389B8C#arn>/runtime-endpoint/*`, statement 0 `RunCommandsInLedgerAgent` of `OpsAgentRoleDefaultPolicy5478E692#PolicyDocument` |
| 2 | `LedgerAgentRuntime7D389B8C` | `LedgerCredentials25B26841` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:LedgerCredentials25B26841#arn>`, statement 0 `ReadLedgerCredentials` of `LedgerAgentRole2038EEEA#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `LedgerCredentials25B26841`

**Severity:** Medium | **Resource:** `LedgerCredentials25B26841` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `LedgerCredentials25B26841`

**Severity:** Low | **Resource:** `LedgerCredentials25B26841` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `LedgerAgentRuntime7D389B8C`

**Severity:** Info | **Resource:** `LedgerAgentRuntime7D389B8C` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:82`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `OpsAgentRuntime344B97ED`

**Severity:** Info | **Resource:** `OpsAgentRuntime344B97ED` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:220`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] AgentCore resource policy allows every principal - `LedgerAgentRuntimePolicy1C6F3A92`

**Severity:** High | **Resource:** `LedgerAgentRuntimePolicy1C6F3A92` | **Source:** rule | **Rule:** `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL` | **Location:** `template.json:260`

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The resource policy has an Allow statement for the principal "\*" with no condition, and the resource it is attached to authenticates callers with SigV4. The resource side then accepts any IAM principal, of any account, whose own policies allow the action. On a resource with OAuth inbound auth a wildcard principal is required and callers are authenticated by their token first; this rule does not fire there.

> **Mitigation:** Name the accounts or roles that may call the resource, or keep the wildcard and add a condition that narrows the caller, such as aws:PrincipalOrgID or aws:PrincipalArn.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `LedgerAgentRuntime7D389B8C` (runtime)

**Roles:** `LedgerAgentRole2038EEEA`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `LedgerCredentials25B26841` | definite | `LedgerAgentRole2038EEEA` | 1 | own resource |

### `OpsAgentRuntime344B97ED` (runtime)

**Roles:** `OpsAgentRole123AD4A9`, `LedgerAgentRole2038EEEA`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `LedgerAgentRuntime7D389B8C` | definite | `OpsAgentRole123AD4A9` | 1 | - |
| `secrets.read` | `LedgerCredentials25B26841` | definite | `LedgerAgentRole2038EEEA` | 2 | `ec802bc58d59` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


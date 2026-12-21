# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 medium, 1 low, 2 info
- **Input:** `tests/fixtures/agentcore/jwt_runtime/template.json`
- **Scanned resources:** 6
- **Total threats:** 4

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 1 |
| [LOW] | 1 |
| [INFO] | 2 |

## Top risks (4)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Secrets Manager secret without rotation | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [INFO] | AgentCore runtime in PUBLIC network mode | `LedgerAgentRuntime7D389B8C` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `OpsAgentRuntime344B97ED` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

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

**Severity:** Info | **Resource:** `OpsAgentRuntime344B97ED` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:231`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `LedgerAgentRuntime7D389B8C` (runtime)

**Roles:** `LedgerAgentRole2038EEEA`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `LedgerCredentials25B26841` | definite | `LedgerAgentRole2038EEEA` | 1 | own resource |

### `OpsAgentRuntime344B97ED` (runtime)

**Roles:** `OpsAgentRole123AD4A9`

Nothing this agent can reach is listed.

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


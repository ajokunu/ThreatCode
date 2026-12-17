# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/harness/template.yml`
- **Scanned resources:** 6
- **Total threats:** 4

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 1 |
| [INFO] | 1 |

## Top risks (4)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `CoordinatorRuntime` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `ResearchSecret` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `ResearchSecret` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `CoordinatorRuntime` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `CoordinatorRuntime`

**Severity:** Medium | **Resource:** `CoordinatorRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.yml:93`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

CoordinatorRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on ResearchSecret, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. CoordinatorRuntime -> ResearchHarness: runtime.exec (assume, conditional), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:ResearchHarness#arn> (statement 0 of CoordinatorRolePolicy#PolicyDocument). 2. ResearchHarness -> ResearchSecret: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:ResearchSecret#arn> (statement 1 of ResearchHarnessRole#Policies.0.PolicyDocument). It holds if: A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted.

**Agent path** `c0511c7b6445` (conditional, 2 hops): `CoordinatorRuntime` -> `ResearchHarness` -> `ResearchSecret`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `CoordinatorRuntime` | `ResearchHarness` | assume | `runtime.exec` | conditional | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:ResearchHarness#arn>`, statement 0 `RunCommandsInResearchHarness` of `CoordinatorRolePolicy#PolicyDocument` |
| 2 | `ResearchHarness` | `ResearchSecret` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:ResearchSecret#arn>`, statement 1 `ReadSearchApiKey` of `ResearchHarnessRole#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted. (`command-on-harness-arn`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `ResearchSecret`

**Severity:** Medium | **Resource:** `ResearchSecret` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.yml:11`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `ResearchSecret`

**Severity:** Low | **Resource:** `ResearchSecret` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.yml:11`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `CoordinatorRuntime`

**Severity:** Info | **Resource:** `CoordinatorRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:93`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `CoordinatorRuntime` (runtime)

**Roles:** `CoordinatorRole`, `ResearchHarnessRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `ResearchHarness` | conditional | `CoordinatorRole` | 1 | - |
| `secrets.read` | `ResearchSecret` | conditional | `ResearchHarnessRole` | 2 | `c0511c7b6445` |

### `ResearchHarness` (harness)

**Roles:** `ResearchHarnessRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `ResearchSecret` | definite | `ResearchHarnessRole` | 1 | - |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


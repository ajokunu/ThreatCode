# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/harness/template.json`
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
| 1 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `CoordinatorAgentRuntime299F3FD0` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `ResearchApiKey1F5AD557` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `ResearchApiKey1F5AD557` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `CoordinatorAgentRuntime299F3FD0` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `CoordinatorAgentRuntime299F3FD0`

**Severity:** Medium | **Resource:** `CoordinatorAgentRuntime299F3FD0` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:228`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

CoordinatorAgentRuntime299F3FD0 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on ResearchApiKey1F5AD557, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. CoordinatorAgentRuntime299F3FD0 -> ResearchHarness13395DD3: runtime.exec (assume, conditional), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:ResearchHarness13395DD3#arn> (statement 0 of CoordinatorAgentRoleDefaultPolicy66964DA8#PolicyDocument). 2. ResearchHarness13395DD3 -> ResearchApiKey1F5AD557: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:ResearchApiKey1F5AD557#arn> (statement 1 of ResearchHarnessRoleC1A4002D#Policies.0.PolicyDocument). It holds if: A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted.

**Agent path** `d5eb7aceb2c9` (conditional, 2 hops): `CoordinatorAgentRuntime299F3FD0` -> `ResearchHarness13395DD3` -> `ResearchApiKey1F5AD557`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `CoordinatorAgentRuntime299F3FD0` | `ResearchHarness13395DD3` | assume | `runtime.exec` | conditional | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:ResearchHarness13395DD3#arn>`, statement 0 `RunCommandsInResearchHarness` of `CoordinatorAgentRoleDefaultPolicy66964DA8#PolicyDocument` |
| 2 | `ResearchHarness13395DD3` | `ResearchApiKey1F5AD557` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:ResearchApiKey1F5AD557#arn>`, statement 1 `ReadSearchApiKey` of `ResearchHarnessRoleC1A4002D#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted. (`command-on-harness-arn`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `ResearchApiKey1F5AD557`

**Severity:** Medium | **Resource:** `ResearchApiKey1F5AD557` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `ResearchApiKey1F5AD557`

**Severity:** Low | **Resource:** `ResearchApiKey1F5AD557` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `CoordinatorAgentRuntime299F3FD0`

**Severity:** Info | **Resource:** `CoordinatorAgentRuntime299F3FD0` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:228`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `CoordinatorAgentRuntime299F3FD0` (runtime)

**Roles:** `CoordinatorAgentRole972DAA17`, `ResearchHarnessRoleC1A4002D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `ResearchHarness13395DD3` | conditional | `CoordinatorAgentRole972DAA17` | 1 | - |
| `secrets.read` | `ResearchApiKey1F5AD557` | conditional | `ResearchHarnessRoleC1A4002D` | 2 | `d5eb7aceb2c9` |

### `ResearchHarness13395DD3` (harness)

**Roles:** `ResearchHarnessRoleC1A4002D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `ResearchApiKey1F5AD557` | definite | `ResearchHarnessRoleC1A4002D` | 1 | - |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


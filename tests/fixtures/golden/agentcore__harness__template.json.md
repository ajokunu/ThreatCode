# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 3 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `ResearchApiKey1F5AD557` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `ResearchApiKey1F5AD557` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `ResearchApiKey1F5AD557` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** Medium | **Resource:** `CoordinatorAgentRuntime299F3FD0` | **Source:** path
**MITRE ATT&CK:** T1555.006

CoordinatorAgentRuntime299F3FD0 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on ResearchApiKey1F5AD557, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. CoordinatorAgentRuntime299F3FD0 -\> ResearchHarness13395DD3: runtime.exec \(assume, conditional\), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:ResearchHarness13395DD3#arn\> \(statement 0 of CoordinatorAgentRoleDefaultPolicy66964DA8#PolicyDocument\). 2. ResearchHarness13395DD3 -\> ResearchApiKey1F5AD557: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on \<node:ResearchApiKey1F5AD557#arn\> \(statement 1 of ResearchHarnessRoleC1A4002D#Policies.0.PolicyDocument\). It holds if: A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted.

**Attack path** `d5eb7aceb2c9` (conditional, 2 hops): `CoordinatorAgentRuntime299F3FD0` -> `ResearchHarness13395DD3` -> `ResearchApiKey1F5AD557`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `CoordinatorAgentRuntime299F3FD0` | `ResearchHarness13395DD3` | assume | `runtime.exec` | conditional | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:ResearchHarness13395DD3#arn>`, statement 0 `RunCommandsInResearchHarness` of `CoordinatorAgentRoleDefaultPolicy66964DA8#PolicyDocument` |
| 2 | `ResearchHarness13395DD3` | `ResearchApiKey1F5AD557` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:ResearchApiKey1F5AD557#arn>`, statement 1 `ReadSearchApiKey` of `ResearchHarnessRoleC1A4002D#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted. (`command-on-harness-arn`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `CoordinatorAgentRuntime299F3FD0` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `CoordinatorAgentRuntime299F3FD0` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from CoordinatorAgentRuntime299F3FD0 \(private zone\) to CoordinatorAgentRoleDefaultPolicy66964DA8 \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `CoordinatorAgentRuntime299F3FD0` (runtime)

**Roles:** `CoordinatorAgentRole972DAA17`, `ResearchHarnessRoleC1A4002D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `ResearchHarness13395DD3` | conditional | `CoordinatorAgentRole972DAA17` | 1 | own resource |
| `secrets.read` | `ResearchApiKey1F5AD557` | conditional | `ResearchHarnessRoleC1A4002D` | 2 | `d5eb7aceb2c9` |

### `ResearchHarness13395DD3` (harness)

**Roles:** `ResearchHarnessRoleC1A4002D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `ResearchApiKey1F5AD557` | definite | `ResearchHarnessRoleC1A4002D` | 1 | - |

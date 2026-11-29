# ThreatCode Threat Model Report

**Scanned resources:** 7
**Total threats:** 11
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 8 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.research` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.research` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.research` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that may not be its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.coordinator` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.coordinator is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.research, which may not be its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.coordinator -\> aws_bedrockagentcore_harness.research: runtime.exec \(assume, conditional\), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on \<node:aws_bedrockagentcore_harness.research#arn\> \(statement 0 of aws_iam_role_policy.coordinator#policy\). 2. aws_bedrockagentcore_harness.research -\> aws_secretsmanager_secret.research: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.research#arn\> \(statement 1 of aws_iam_role_policy.research_harness#policy\). It holds if: The value is known only after apply and reads aws_iam_role.coordinator; it is taken to be exactly the ARN of that resource, which a plan cannot show. A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted. assumed to be the document of data.aws_iam_policy_document.coordinator, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_bedrockagentcore_harness.research; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.coordinator; it is taken to be exactly the name of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.research_harness; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable RESEARCH_HARNESS_ARN of aws_bedrockagentcore_agent_runtime.coordinator holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.research states a name that value could be, so whether aws_secretsmanager_secret.research is the agent's own cannot be told, and it is taken not to be. assumed to be the document of data.aws_iam_policy_document.research_harness, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_secretsmanager_secret.research; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.research_harness; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `d51dd30be1be` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.coordinator` -> `aws_bedrockagentcore_harness.research` -> `aws_secretsmanager_secret.research`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.coordinator` | `aws_bedrockagentcore_harness.research` | assume | `runtime.exec` | conditional | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `<node:aws_bedrockagentcore_harness.research#arn>`, statement 0 `RunCommandsInResearchHarness` of `aws_iam_role_policy.coordinator#policy` |
| 2 | `aws_bedrockagentcore_harness.research` | `aws_secretsmanager_secret.research` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.research#arn>`, statement 1 `ReadSearchApiKey` of `aws_iam_role_policy.research_harness#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.coordinator; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.coordinator#arn`)
- A command is authorized against the ARN of the harness. The service reference lists the command actions for a runtime and its endpoint only; one write-up reports that the harness ARN is accepted. (`command-on-harness-arn`)
- assumed to be the document of data.aws_iam_policy_document.coordinator, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.coordinator`)
- The value is known only after apply and reads aws_bedrockagentcore_harness.research; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_bedrockagentcore_harness.research#arn`)
- The value is known only after apply and reads aws_iam_role.coordinator; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.coordinator#name`)
- The value is known only after apply and reads aws_iam_role.research_harness; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.research_harness#arn`)
- The environment variable RESEARCH_HARNESS_ARN of aws_bedrockagentcore_agent_runtime.coordinator holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.research states a name that value could be, so whether aws_secretsmanager_secret.research is the agent's own cannot be told, and it is taken not to be. (`aws_secretsmanager_secret.research`)
- assumed to be the document of data.aws_iam_policy_document.research_harness, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.research_harness`)
- The value is known only after apply and reads aws_secretsmanager_secret.research; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.research#arn`)
- The value is known only after apply and reads aws_iam_role.research_harness; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.research_harness#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.coordinator` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.coordinator` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.coordinator \(private zone\) to aws_iam_role_policy.coordinator \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.coordinator` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.coordinator \(private zone\) to aws_iam_role.coordinator \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_harness.research` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_harness.research \(private zone\) to aws_iam_role_policy.research_harness \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_harness.research` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_harness.research \(private zone\) to aws_iam_role.research_harness \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.coordinator` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.coordinator \(management zone\) to aws_bedrockagentcore_harness.research \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.research_harness` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.research_harness \(management zone\) to aws_secretsmanager_secret.research \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.coordinator` (runtime)

**Roles:** `aws_iam_role.coordinator`, `aws_iam_role.research_harness`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `aws_bedrockagentcore_harness.research` | conditional | `aws_iam_role.coordinator` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.research` | conditional | `aws_iam_role.research_harness` | 2 | `d51dd30be1be`; The environment variable RESEARCH_HARNESS_ARN of aws_bedrockagentcore_agent_runtime.coordinator holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.research states a name that value could be, so whether aws_secretsmanager_secret.research is the agent's own cannot be told, and it is taken not to be. |

### `aws_bedrockagentcore_harness.research` (harness)

**Roles:** `aws_iam_role.research_harness`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `aws_secretsmanager_secret.research` | conditional | `aws_iam_role.research_harness` | 1 | - |

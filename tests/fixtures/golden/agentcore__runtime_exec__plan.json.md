# ThreatCode Threat Model Report

**Scanned resources:** 7
**Total threats:** 11
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 7 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 2 |

## Elevation Of Privilege

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ledger \(private zone\) to aws_iam_role_policy.ledger \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ledger \(private zone\) to aws_iam_role.ledger \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ops \(private zone\) to aws_iam_role_policy.ops \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ops \(private zone\) to aws_iam_role.ops \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.ledger \(management zone\) to aws_secretsmanager_secret.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.ops \(management zone\) to aws_bedrockagentcore_agent_runtime.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.ledger` (runtime)

**Roles:** `aws_iam_role.ledger`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | conditional | `aws_iam_role.ledger` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.ops` (runtime)

**Roles:** `aws_iam_role.ops`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `aws_bedrockagentcore_agent_runtime.ledger` | unknown | `aws_iam_role.ops` | 1 | unknown reach |

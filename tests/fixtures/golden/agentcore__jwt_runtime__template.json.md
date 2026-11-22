# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 2 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 2 |

## Elevation Of Privilege

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `LedgerCredentials25B26841` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `LedgerCredentials25B26841` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `LedgerCredentials25B26841` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `LedgerAgentRuntime7D389B8C` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `OpsAgentRuntime344B97ED` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `OpsAgentRuntime344B97ED` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from OpsAgentRuntime344B97ED \(private zone\) to OpsAgentRoleDefaultPolicy5478E692 \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `LedgerAgentRuntime7D389B8C` (runtime)

**Roles:** `LedgerAgentRole2038EEEA`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `LedgerCredentials25B26841` | definite | `LedgerAgentRole2038EEEA` | 1 | own resource |

### `OpsAgentRuntime344B97ED` (runtime)

**Roles:** `OpsAgentRole123AD4A9`

Nothing this agent can reach is listed.

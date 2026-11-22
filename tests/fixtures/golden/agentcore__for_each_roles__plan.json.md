# ThreatCode Threat Model Report

**Scanned resources:** 8
**Total threats:** 10
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 6 |
| :blue_circle: Low | 2 |
| :white_circle: Info | 2 |

## Information Disclosure

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.agent["billing"]` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.agent["support"]` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["billing"]` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["support"]` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["billing"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.agent\["billing"\] \(private zone\) to aws_bedrockagentcore_memory.agent\["billing"\] \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["billing"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.agent\["billing"\] \(private zone\) to aws_iam_role.agent\["billing"\] \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["support"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.agent\["support"\] \(private zone\) to aws_bedrockagentcore_memory.agent\["support"\] \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["support"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.agent\["support"\] \(private zone\) to aws_iam_role.agent\["support"\] \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> data

**Severity:** Medium | **Resource:** `aws_iam_role_policy.agent["billing"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.agent\["billing"\] \(management zone\) to aws_bedrockagentcore_memory.agent\["billing"\] \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> data

**Severity:** Medium | **Resource:** `aws_iam_role_policy.agent["support"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.agent\["support"\] \(management zone\) to aws_bedrockagentcore_memory.agent\["support"\] \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.agent["billing"]` (runtime)

**Roles:** `aws_iam_role.agent["billing"]`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `aws_bedrockagentcore_memory.agent["billing"]` | conditional | `aws_iam_role.agent["billing"]` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.agent["billing"]` | conditional | `aws_iam_role.agent["billing"]` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.agent["support"]` (runtime)

**Roles:** `aws_iam_role.agent["support"]`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `aws_bedrockagentcore_memory.agent["support"]` | conditional | `aws_iam_role.agent["support"]` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.agent["support"]` | conditional | `aws_iam_role.agent["support"]` | 1 | own resource |

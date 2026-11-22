# ThreatCode Threat Model Report

**Scanned resources:** 4
**Total threats:** 7
**Timestamp:** 2026-01-01T00:00:00+00:00
**Not evaluated:** 1 role not evaluated in full: the answer lies outside the input, so what is reported for them is a lower bound. See "Not evaluated" below.

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 4 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 2 |

## Information Disclosure

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.notes` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.notes` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: Role of an agent could not be evaluated in full

**Severity:** Info | **Resource:** `aws_iam_role.notes` | **Source:** path

What the role aws_iam_role.notes allows could not be worked out in full: policy opaque \(aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text\). What is reported about the agents that act with it is a lower bound, and the absence of a path through it says nothing.

| Not evaluated | Reason | Detail |
| --- | --- | --- |
| `aws_iam_role.notes` | policy opaque | aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text |

> **Mitigation:** Give the scanner the policies it could not read: write them into the same input, attach AWS managed policies whose documents are known, or scan the plan after the values it lacks are known.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.notes` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.notes \(private zone\) to aws_iam_role_policy.notes \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.notes` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.notes \(private zone\) to aws_bedrockagentcore_memory.notes \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.notes` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.notes \(private zone\) to aws_iam_role.notes \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> data

**Severity:** Medium | **Resource:** `aws_iam_role_policy.notes` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.notes \(management zone\) to aws_bedrockagentcore_memory.notes \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.notes` (runtime)

**Roles:** `aws_iam_role.notes`

Nothing this agent can reach is listed.

**Not evaluated in full.** What is listed for this agent is a lower bound.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.notes` | role | policy opaque | aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text |

## Not evaluated

These resources and roles were not evaluated, in whole or in part. The absence of a finding on them says nothing about what they allow.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.notes` | role | policy opaque | aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text |

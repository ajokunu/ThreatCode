# ThreatCode Threat Model Report

**Scanned resources:** 5
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 3 |
| :blue_circle: Low | 2 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Role of an agent holds a grant on a wildcard \(memory.read\)

**Severity:** Medium | **Resource:** `aws_iam_role.concierge` | **Source:** path
**MITRE ATT&CK:** T1213

The role aws_iam_role.concierge holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 2 of aws_iam_role_policy.concierge#policy\). Read the conversations and the extracted records another agent keeps. aws_bedrockagentcore_agent_runtime.concierge runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.concierge; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.concierge`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 2 `ReadConversations` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Low | **Resource:** `aws_iam_role.concierge` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.concierge holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.concierge#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.concierge#policy\); ecr:GetAuthorizationToken on * \(statement 1 of aws_iam_role_policy.concierge#policy\). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.concierge runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.concierge; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.concierge`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 0 `PullImages` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 0 `PullImages` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 1 `EcrToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.concierge` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.concierge` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.concierge` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.concierge \(private zone\) to aws_iam_role_policy.concierge \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.concierge` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.concierge \(private zone\) to aws_iam_role.concierge \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.concierge` (runtime)

**Roles:** `aws_iam_role.concierge`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.concierge` | conditional | `aws_iam_role.concierge` | 1 | own resource, named by the container URI |
| `memory.read` | `aws_bedrockagentcore_memory.concierge` | conditional | `aws_iam_role.concierge` | 1 | own resource, named by environment variable `MEMORY_NAME` |

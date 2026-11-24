# ThreatCode Threat Model Report

**Scanned resources:** 4
**Total threats:** 5
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 2 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :orange_circle: Role of an agent holds a grant on a wildcard \(memory.read\)

**Severity:** High | **Resource:** `ConciergeAgentRole0A6B4C2D` | **Source:** path
**MITRE ATT&CK:** T1213

The role ConciergeAgentRole0A6B4C2D holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition\>:bedrock-agentcore:\<pseudo:AWS::Region\>:\<pseudo:AWS::AccountId\>:memory/* \(statement 2 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument\). Read the conversations and the extracted records another agent keeps. ConciergeAgentRuntime7E1F3A95 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ConciergeAgentRuntime7E1F3A95`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 2 `ReadConversations` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Medium | **Resource:** `ConciergeAgentRole0A6B4C2D` | **Source:** path
**MITRE ATT&CK:** T1530

The role ConciergeAgentRole0A6B4C2D holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:\<pseudo:AWS::Partition\>:ecr:\<pseudo:AWS::Region\>:\<pseudo:AWS::AccountId\>:repository/* \(statement 0 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument\); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition\>:ecr:\<pseudo:AWS::Region\>:\<pseudo:AWS::AccountId\>:repository/* \(statement 0 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument\); ecr:GetAuthorizationToken on * \(statement 1 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument\). Pull another agent's container image, with its code and whatever is baked in. ConciergeAgentRuntime7E1F3A95 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ConciergeAgentRuntime7E1F3A95`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 0 `PullImages` |
| `ecr:GetDownloadUrlForLayer` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 0 `PullImages` |
| `ecr:GetAuthorizationToken` | `*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 1 `EcrToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `ConciergeAgentMemory5D2E8B41` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `ConciergeAgentRuntime7E1F3A95` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `ConciergeAgentRuntime7E1F3A95` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from ConciergeAgentRuntime7E1F3A95 \(private zone\) to ConciergeAgentRole0A6B4C2D \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `ConciergeAgentRuntime7E1F3A95` (runtime)

**Roles:** `ConciergeAgentRole0A6B4C2D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `ConciergeAgentRepository1F3C9A7B` | definite | `ConciergeAgentRole0A6B4C2D` | 1 | own resource, named by the container URI |
| `memory.read` | `ConciergeAgentMemory5D2E8B41` | definite | `ConciergeAgentRole0A6B4C2D` | 1 | own resource, named by environment variable `MEMORY_NAME` |

# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 2 medium, 2 low, 1 info
- **Input:** `tests/fixtures/agentcore/own_by_name/template.json`
- **Scanned resources:** 4
- **Total threats:** 6

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [MEDIUM] | 2 |
| [LOW] | 2 |
| [INFO] | 1 |

## Top risks (6)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (memory.read) | `ConciergeAgentRole0A6B4C2D` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 2 | [MEDIUM] | ECR repository allows image tags to be overwritten | `ConciergeAgentRepository1F3C9A7B` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 3 | [MEDIUM] | Role of an agent holds a grant on a wildcard (image.pull) | `ConciergeAgentRole0A6B4C2D` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 4 | [LOW] | AgentCore memory not encrypted with a customer managed key | `ConciergeAgentMemory5D2E8B41` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 5 | [LOW] | ECR repository does not scan images on push | `ConciergeAgentRepository1F3C9A7B` |  |
| 6 | [INFO] | AgentCore runtime in PUBLIC network mode | `ConciergeAgentRuntime7E1F3A95` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (memory.read) - `ConciergeAgentRole0A6B4C2D`

**Severity:** High | **Resource:** `ConciergeAgentRole0A6B4C2D` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_READ` | **Location:** `template.json:23`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

The role ConciergeAgentRole0A6B4C2D holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 2 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument). Read the conversations and the extracted records another agent keeps. ConciergeAgentRuntime7E1F3A95 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ConciergeAgentRuntime7E1F3A95`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 2 `ReadConversations` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `ConciergeAgentRole0A6B4C2D`

**Severity:** Medium | **Resource:** `ConciergeAgentRole0A6B4C2D` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.json:23`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role ConciergeAgentRole0A6B4C2D holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. ConciergeAgentRuntime7E1F3A95 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ConciergeAgentRuntime7E1F3A95`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 0 `PullImages` |
| `ecr:GetDownloadUrlForLayer` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 0 `PullImages` |
| `ecr:GetAuthorizationToken` | `*` | `ConciergeAgentRole0A6B4C2D` | `ConciergeAgentRole0A6B4C2D#Policies.0.PolicyDocument` | 1 `EcrToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `ConciergeAgentRepository1F3C9A7B`

**Severity:** Medium | **Resource:** `ConciergeAgentRepository1F3C9A7B` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `ConciergeAgentRepository1F3C9A7B`

**Severity:** Low | **Resource:** `ConciergeAgentRepository1F3C9A7B` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:4`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Information Disclosure

### [LOW] AgentCore memory not encrypted with a customer managed key - `ConciergeAgentMemory5D2E8B41`

**Severity:** Low | **Resource:** `ConciergeAgentMemory5D2E8B41` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:13`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [INFO] AgentCore runtime in PUBLIC network mode - `ConciergeAgentRuntime7E1F3A95`

**Severity:** Info | **Resource:** `ConciergeAgentRuntime7E1F3A95` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:145`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `ConciergeAgentRuntime7E1F3A95` (runtime)

**Roles:** `ConciergeAgentRole0A6B4C2D`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `ConciergeAgentRepository1F3C9A7B` | definite | `ConciergeAgentRole0A6B4C2D` | 1 | own resource, named by the container URI |
| `memory.read` | `ConciergeAgentMemory5D2E8B41` | definite | `ConciergeAgentRole0A6B4C2D` | 1 | own resource, named by environment variable `MEMORY_NAME` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


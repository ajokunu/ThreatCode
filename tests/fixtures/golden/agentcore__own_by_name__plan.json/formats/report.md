# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 3 low, 1 info
- **Input:** `tests/fixtures/agentcore/own_by_name/plan.json`
- **Scanned resources:** 5
- **Total threats:** 6

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 3 |
| [INFO] | 1 |

## Top risks (6)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.concierge` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 2 | [MEDIUM] | Role of an agent holds a grant on a wildcard (memory.read) | `aws_iam_role.concierge` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 3 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.concierge` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 4 | [LOW] | ECR repository does not scan images on push | `aws_ecr_repository.concierge` |  |
| 5 | [LOW] | Role of an agent holds a grant on a wildcard (image.pull) | `aws_iam_role.concierge` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.concierge` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.concierge`

**Severity:** Medium | **Resource:** `aws_ecr_repository.concierge` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:95`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.concierge`

**Severity:** Low | **Resource:** `aws_ecr_repository.concierge` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:95`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Elevation of Privilege

### [MEDIUM] Role of an agent holds a grant on a wildcard (memory.read) - `aws_iam_role.concierge`

**Severity:** Medium | **Resource:** `aws_iam_role.concierge` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_READ` | **Location:** `plan.json:126`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

The role aws_iam_role.concierge holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 2 of aws_iam_role_policy.concierge#policy). Read the conversations and the extracted records another agent keeps. aws_bedrockagentcore_agent_runtime.concierge runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.concierge; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.concierge`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 2 `ReadConversations` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (image.pull) - `aws_iam_role.concierge`

**Severity:** Low | **Resource:** `aws_iam_role.concierge` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `plan.json:126`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.concierge holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.concierge#policy); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.concierge#policy); ecr:GetAuthorizationToken on \* (statement 1 of aws_iam_role_policy.concierge#policy). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.concierge runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.concierge; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.concierge`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 0 `PullImages` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 0 `PullImages` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.concierge` | `aws_iam_role_policy.concierge#policy` | 1 `EcrToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.concierge`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.concierge` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:69`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.concierge`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.concierge` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.concierge` (runtime)

**Roles:** `aws_iam_role.concierge`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.concierge` | conditional | `aws_iam_role.concierge` | 1 | own resource, named by the container URI |
| `memory.read` | `aws_bedrockagentcore_memory.concierge` | conditional | `aws_iam_role.concierge` | 1 | own resource, named by environment variable `MEMORY_NAME` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


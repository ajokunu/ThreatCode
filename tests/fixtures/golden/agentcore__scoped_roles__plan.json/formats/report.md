# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 4 medium, 5 low, 2 info
- **Input:** `tests/fixtures/agentcore/scoped_roles/plan.json`
- **Scanned resources:** 14
- **Total threats:** 11

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 4 |
| [LOW] | 5 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Execution role attached to an AgentCore code interpreter | `aws_bedrockagentcore_code_interpreter.reports` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| 2 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.billing` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 3 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.support` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 4 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.warehouse` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.billing` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.support` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 7 | [LOW] | ECR repository does not scan images on push | `aws_ecr_repository.billing` |  |
| 8 | [LOW] | ECR repository does not scan images on push | `aws_ecr_repository.support` |  |
| 9 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.warehouse` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 10 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.billing` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.billing`

**Severity:** Medium | **Resource:** `aws_ecr_repository.billing` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:207`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.support`

**Severity:** Medium | **Resource:** `aws_ecr_repository.support` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:238`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.billing`

**Severity:** Low | **Resource:** `aws_ecr_repository.billing` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:207`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.support`

**Severity:** Low | **Resource:** `aws_ecr_repository.support` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:238`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Information Disclosure

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.warehouse`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:407`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.billing`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.billing` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:155`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.support`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.support` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:181`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.warehouse`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:407`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `aws_bedrockagentcore_code_interpreter.reports`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_code_interpreter.reports` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `plan.json:123`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.billing` (runtime)

**Roles:** `aws_iam_role.billing`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.billing` | conditional | `aws_iam_role.billing` | 1 | own resource |
| `memory.read` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.billing` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.billing` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.support` (runtime)

**Roles:** `aws_iam_role.support`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.support` | 1 | own resource |
| `memory.read` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.support` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.support` | 1 | own resource |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


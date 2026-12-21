# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 4 medium, 5 low, 2 info
- **Input:** `tests/fixtures/agentcore/scoped_roles/template.json`
- **Scanned resources:** 11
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
| 1 | [MEDIUM] | ECR repository allows image tags to be overwritten | `BillingAgentRepositoryFD0FC6CB` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 2 | [MEDIUM] | Execution role attached to an AgentCore code interpreter | `ReportsInterpreterBB854230` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| 3 | [MEDIUM] | ECR repository allows image tags to be overwritten | `SupportAgentRepository8AE66C91` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 4 | [MEDIUM] | Secrets Manager secret without rotation | `WarehouseCredentials2C08DF26` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [LOW] | AgentCore memory not encrypted with a customer managed key | `BillingAgentMemory6452B1E3` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [LOW] | ECR repository does not scan images on push | `BillingAgentRepositoryFD0FC6CB` |  |
| 7 | [LOW] | AgentCore memory not encrypted with a customer managed key | `SupportAgentMemory5357D50E` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 8 | [LOW] | ECR repository does not scan images on push | `SupportAgentRepository8AE66C91` |  |
| 9 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `WarehouseCredentials2C08DF26` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 10 | [INFO] | AgentCore runtime in PUBLIC network mode | `BillingAgentRuntimeB8EACD0B` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `BillingAgentRepositoryFD0FC6CB`

**Severity:** Medium | **Resource:** `BillingAgentRepositoryFD0FC6CB` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `SupportAgentRepository8AE66C91`

**Severity:** Medium | **Resource:** `SupportAgentRepository8AE66C91` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:13`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `BillingAgentRepositoryFD0FC6CB`

**Severity:** Low | **Resource:** `BillingAgentRepositoryFD0FC6CB` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:4`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] ECR repository does not scan images on push - `SupportAgentRepository8AE66C91`

**Severity:** Low | **Resource:** `SupportAgentRepository8AE66C91` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:13`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Information Disclosure

### [MEDIUM] Secrets Manager secret without rotation - `WarehouseCredentials2C08DF26`

**Severity:** Medium | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:310`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore memory not encrypted with a customer managed key - `BillingAgentMemory6452B1E3`

**Severity:** Low | **Resource:** `BillingAgentMemory6452B1E3` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:22`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] AgentCore memory not encrypted with a customer managed key - `SupportAgentMemory5357D50E`

**Severity:** Low | **Resource:** `SupportAgentMemory5357D50E` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:32`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `WarehouseCredentials2C08DF26`

**Severity:** Low | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:310`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `BillingAgentRuntimeB8EACD0B`

**Severity:** Info | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:407`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `SupportAgentRuntime36676EF7`

**Severity:** Info | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:451`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `ReportsInterpreterBB854230`

**Severity:** Medium | **Resource:** `ReportsInterpreterBB854230` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `template.json:388`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `BillingAgentRuntimeB8EACD0B` (runtime)

**Roles:** `BillingAgentRole79152EAB`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `BillingAgentRepositoryFD0FC6CB` | definite | `BillingAgentRole79152EAB` | 1 | own resource |
| `memory.read` | `BillingAgentMemory6452B1E3` | definite | `BillingAgentRole79152EAB` | 1 | own resource |
| `memory.write` | `BillingAgentMemory6452B1E3` | definite | `BillingAgentRole79152EAB` | 1 | own resource |

### `SupportAgentRuntime36676EF7` (runtime)

**Roles:** `SupportAgentRole7C2DC47A`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `SupportAgentRepository8AE66C91` | definite | `SupportAgentRole7C2DC47A` | 1 | own resource |
| `memory.read` | `SupportAgentMemory5357D50E` | definite | `SupportAgentRole7C2DC47A` | 1 | own resource |
| `memory.write` | `SupportAgentMemory5357D50E` | definite | `SupportAgentRole7C2DC47A` | 1 | own resource |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


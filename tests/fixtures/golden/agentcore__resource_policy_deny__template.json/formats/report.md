# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 3 high, 14 medium, 10 low, 2 info
- **Input:** `tests/fixtures/agentcore/resource_policy_deny/template.json`
- **Scanned resources:** 13
- **Total threats:** 29

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 3 |
| [MEDIUM] | 14 |
| [LOW] | 10 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (secrets.read) | `AnalystAgentRole4C2E9A17` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [HIGH] | Role of an agent holds a grant on a wildcard (secrets.read) | `ReporterAgentRole8B1D3F60` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `ReporterAgentRuntime6E3B0D48` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [MEDIUM] | Role of an agent holds a grant on a wildcard (data.read) | `AnalystAgentRole4C2E9A17` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 5 | [MEDIUM] | Role of an agent holds a grant on a wildcard (image.pull) | `AnalystAgentRole4C2E9A17` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [MEDIUM] | Agent reaches a resource that is not its own (data.read) | `AnalystAgentRuntime2A7C5E91` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 7 | [MEDIUM] | Agent reaches a resource that is not its own (image.pull) | `AnalystAgentRuntime2A7C5E91` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 8 | [MEDIUM] | S3 bucket without versioning | `ArchiveBucket5C9D1E27` | [T1485](https://attack.mitre.org/techniques/T1485/) |
| 9 | [MEDIUM] | DynamoDB table without point-in-time recovery | `OrdersTable8C3B5F20` | [T1485](https://attack.mitre.org/techniques/T1485/) |
| 10 | [MEDIUM] | Secrets Manager secret without rotation | `PayrollCredentials7B2F4D19` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `ReporterAgentRuntime6E3B0D48`

**Severity:** High | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:448`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on PayrollCredentials7B2F4D19, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. ReporterAgentRuntime6E3B0D48 -> PayrollCredentials7B2F4D19: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \* (statement 0 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument).

**Agent path** `7d2c08f2904b` (definite, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `PayrollCredentials7B2F4D19`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `PayrollCredentials7B2F4D19` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (data.read) - `AnalystAgentRuntime2A7C5E91`

**Severity:** Medium | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.json:411`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucketE2B8C4D6, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystAgentRuntime2A7C5E91 -> ReportsBucketE2B8C4D6: data.read (access, definite), allowed by s3:GetObject on \* (statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument).

**Agent path** `501a9056d10e` (definite, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `ReportsBucketE2B8C4D6`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `ReportsBucketE2B8C4D6` | access | `data.read` | definite | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `AnalystAgentRuntime2A7C5E91`

**Severity:** Medium | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.json:411`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SharedImagesRepository4D7E1A93, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. AnalystAgentRuntime2A7C5E91 -> SharedImagesRepository4D7E1A93: image.pull (access, definite), allowed by ecr:BatchGetImage on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument).

**Agent path** `19b6fd3634f8` (definite, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `SharedImagesRepository4D7E1A93`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `SharedImagesRepository4D7E1A93` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `PayrollCredentials7B2F4D19`

**Severity:** Medium | **Resource:** `PayrollCredentials7B2F4D19` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:37`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [MEDIUM] Agent reaches a resource that is not its own (data.read) - `ReporterAgentRuntime6E3B0D48`

**Severity:** Medium | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.json:448`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucketE2B8C4D6, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterAgentRuntime6E3B0D48 -> ReportsBucketE2B8C4D6: data.read (access, definite), allowed by s3:GetObject on \* (statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument).

**Agent path** `e8deb88f8b9d` (definite, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `ReportsBucketE2B8C4D6`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `ReportsBucketE2B8C4D6` | access | `data.read` | definite | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `ReporterAgentRuntime6E3B0D48`

**Severity:** Medium | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.json:448`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SharedImagesRepository4D7E1A93, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. ReporterAgentRuntime6E3B0D48 -> SharedImagesRepository4D7E1A93: image.pull (access, definite), allowed by ecr:BatchGetImage on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument).

**Agent path** `bb5a61d9c65e` (definite, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `SharedImagesRepository4D7E1A93`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `SharedImagesRepository4D7E1A93` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `SealedCredentials9D4A2B71`

**Severity:** Medium | **Resource:** `SealedCredentials9D4A2B71` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Agent reaches a resource that is not its own (data.read) - `AnalystAgentRuntime2A7C5E91`

**Severity:** Low | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.json:411`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket5C9D1E27, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystAgentRuntime2A7C5E91 -> ArchiveBucket5C9D1E27: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument). It holds if: This Deny statement of the resource policy may apply to the request.

**Agent path** `272a2f5b9eef` (conditional, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `ArchiveBucket5C9D1E27`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `ArchiveBucket5C9D1E27` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy0A4F7B62#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] S3 bucket not encrypted with a customer-managed KMS key - `ArchiveBucket5C9D1E27`

**Severity:** Low | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule | **Rule:** `S3_NO_ENCRYPTION` | **Location:** `template.json:77`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The bucket does not use a customer-managed KMS key (SSE-KMS) for its default encryption. S3 already encrypts every new object with S3-managed keys (SSE-S3), so the data is encrypted at rest; what is missing is a key you control. With SSE-S3 anyone who can read an object can read its plaintext, whereas a customer-managed key adds a second permission check in the key policy and an audit trail of every decrypt in CloudTrail.

> **Mitigation:** Add an aws_s3_bucket_server_side_encryption_configuration resource whose apply_server_side_encryption_by_default sets sse_algorithm to aws:kms with a customer-managed kms_master_key_id, and turn on bucket_key_enabled to limit KMS cost.

### [LOW] DynamoDB table not encrypted with a customer-managed KMS key - `OrdersTable8C3B5F20`

**Severity:** Low | **Resource:** `OrdersTable8C3B5F20` | **Source:** rule | **Rule:** `DYNAMODB_NO_ENCRYPTION` | **Location:** `template.json:184`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The table does not name a customer-managed KMS key in server_side_encryption. DynamoDB encrypts all data at rest with an AWS owned key by default, so the data is encrypted; what is missing is a key you control. With a customer-managed key, access to the data needs a permission on the key as well as on the table, and every decrypt is recorded in CloudTrail.

> **Mitigation:** Set server_side_encryption with enabled true and a customer-managed kms_key_arn.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `PayrollCredentials7B2F4D19`

**Severity:** Low | **Resource:** `PayrollCredentials7B2F4D19` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:37`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [LOW] Agent reaches a resource that is not its own (data.read) - `ReporterAgentRuntime6E3B0D48`

**Severity:** Low | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.json:448`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket5C9D1E27, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterAgentRuntime6E3B0D48 -> ArchiveBucket5C9D1E27: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument). It holds if: This Deny statement of the resource policy may apply to the request.

**Agent path** `9b79db9b17db` (conditional, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `ArchiveBucket5C9D1E27`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `ArchiveBucket5C9D1E27` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy0A4F7B62#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] S3 bucket not encrypted with a customer-managed KMS key - `ReportsBucketE2B8C4D6`

**Severity:** Low | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule | **Rule:** `S3_NO_ENCRYPTION` | **Location:** `template.json:135`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The bucket does not use a customer-managed KMS key (SSE-KMS) for its default encryption. S3 already encrypts every new object with S3-managed keys (SSE-S3), so the data is encrypted at rest; what is missing is a key you control. With SSE-S3 anyone who can read an object can read its plaintext, whereas a customer-managed key adds a second permission check in the key policy and an audit trail of every decrypt in CloudTrail.

> **Mitigation:** Add an aws_s3_bucket_server_side_encryption_configuration resource whose apply_server_side_encryption_by_default sets sse_algorithm to aws:kms with a customer-managed kms_master_key_id, and turn on bucket_key_enabled to limit KMS cost.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `SealedCredentials9D4A2B71`

**Severity:** Low | **Resource:** `SealedCredentials9D4A2B71` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `AnalystAgentRuntime2A7C5E91`

**Severity:** Info | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:411`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `ReporterAgentRuntime6E3B0D48`

**Severity:** Info | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:448`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (secrets.read) - `AnalystAgentRole4C2E9A17`

**Severity:** High | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `template.json:239`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role AnalystAgentRole4C2E9A17 holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument). Read the value of a secret in Secrets Manager. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (secrets.read) - `ReporterAgentRole8B1D3F60`

**Severity:** High | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `template.json:325`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role ReporterAgentRole8B1D3F60 holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument). Read the value of a secret in Secrets Manager. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (data.read) - `AnalystAgentRole4C2E9A17`

**Severity:** Medium | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `template.json:239`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AnalystAgentRole4C2E9A17 holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument). Read objects of an S3 bucket or items of a DynamoDB table. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `AnalystAgentRole4C2E9A17`

**Severity:** Medium | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.json:239`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AnalystAgentRole4C2E9A17 holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (data.read) - `ReporterAgentRole8B1D3F60`

**Severity:** Medium | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `template.json:325`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role ReporterAgentRole8B1D3F60 holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument). Read objects of an S3 bucket or items of a DynamoDB table. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `ReporterAgentRole8B1D3F60`

**Severity:** Medium | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.json:325`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role ReporterAgentRole8B1D3F60 holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `SharedImagesRepository4D7E1A93`

**Severity:** Medium | **Resource:** `SharedImagesRepository4D7E1A93` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:144`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `SharedImagesRepository4D7E1A93`

**Severity:** Low | **Resource:** `SharedImagesRepository4D7E1A93` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:144`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Denial of Service

### [MEDIUM] S3 bucket without versioning - `ArchiveBucket5C9D1E27`

**Severity:** Medium | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule | **Rule:** `S3_NO_VERSIONING` | **Location:** `template.json:77`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Versioning is not enabled on the bucket, or it is suspended. Without versions, an overwritten or deleted object cannot be recovered, so an attacker or a faulty job that deletes data destroys it for good.

> **Mitigation:** Add an aws_s3_bucket_versioning resource with versioning_configuration status Enabled, and consider MFA delete and a lifecycle rule for old versions.

### [MEDIUM] DynamoDB table without point-in-time recovery - `OrdersTable8C3B5F20`

**Severity:** Medium | **Resource:** `OrdersTable8C3B5F20` | **Source:** rule | **Rule:** `DYNAMODB_NO_PITR` | **Location:** `template.json:184`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Point-in-time recovery is not enabled for the table. Without it, items that are overwritten or deleted, by an attacker, a faulty deployment or a bad query, cannot be restored to an earlier state.

> **Mitigation:** Add a point_in_time_recovery block with enabled set to true.

### [MEDIUM] S3 bucket without versioning - `ReportsBucketE2B8C4D6`

**Severity:** Medium | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule | **Rule:** `S3_NO_VERSIONING` | **Location:** `template.json:135`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Versioning is not enabled on the bucket, or it is suspended. Without versions, an overwritten or deleted object cannot be recovered, so an attacker or a faulty job that deletes data destroys it for good.

> **Mitigation:** Add an aws_s3_bucket_versioning resource with versioning_configuration status Enabled, and consider MFA delete and a lifecycle rule for old versions.

## Repudiation

### [LOW] S3 bucket without access logging - `ArchiveBucket5C9D1E27`

**Severity:** Low | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule | **Rule:** `S3_NO_LOGGING` | **Location:** `template.json:77`

Server access logging is not configured for the bucket. Requests to the bucket leave no record in the bucket owner's logs, so unauthorized access cannot be reconstructed afterwards and actions cannot be attributed.

> **Mitigation:** Add an aws_s3_bucket_logging resource that writes to a separate logging bucket, and enable CloudTrail data events for buckets that hold sensitive data.

### [LOW] S3 bucket without access logging - `ReportsBucketE2B8C4D6`

**Severity:** Low | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule | **Rule:** `S3_NO_LOGGING` | **Location:** `template.json:135`

Server access logging is not configured for the bucket. Requests to the bucket leave no record in the bucket owner's logs, so unauthorized access cannot be reconstructed afterwards and actions cannot be attributed.

> **Mitigation:** Add an aws_s3_bucket_logging resource that writes to a separate logging bucket, and enable CloudTrail data events for buckets that hold sensitive data.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `AnalystAgentRuntime2A7C5E91` (runtime)

**Roles:** `AnalystAgentRole4C2E9A17`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket5C9D1E27` | conditional | `AnalystAgentRole4C2E9A17` | 1 | `272a2f5b9eef` |
| `data.read` | `ReportsBucketE2B8C4D6` | definite | `AnalystAgentRole4C2E9A17` | 1 | `501a9056d10e` |
| `image.pull` | `SharedImagesRepository4D7E1A93` | definite | `AnalystAgentRole4C2E9A17` | 1 | `19b6fd3634f8` |

### `ReporterAgentRuntime6E3B0D48` (runtime)

**Roles:** `ReporterAgentRole8B1D3F60`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket5C9D1E27` | conditional | `ReporterAgentRole8B1D3F60` | 1 | `9b79db9b17db` |
| `data.read` | `ReportsBucketE2B8C4D6` | definite | `ReporterAgentRole8B1D3F60` | 1 | `e8deb88f8b9d` |
| `image.pull` | `SharedImagesRepository4D7E1A93` | definite | `ReporterAgentRole8B1D3F60` | 1 | `bb5a61d9c65e` |
| `secrets.read` | `PayrollCredentials7B2F4D19` | definite | `ReporterAgentRole8B1D3F60` | 1 | `7d2c08f2904b` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


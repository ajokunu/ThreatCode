# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 3 high, 14 medium, 10 low, 2 info
- **Input:** `tests/fixtures/agentcore/resource_policy_deny/template.yml`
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
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (secrets.read) | `AnalystRole` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [HIGH] | Role of an agent holds a grant on a wildcard (secrets.read) | `ReporterRole` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `ReporterRuntime` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [MEDIUM] | Role of an agent holds a grant on a wildcard (data.read) | `AnalystRole` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 5 | [MEDIUM] | Role of an agent holds a grant on a wildcard (image.pull) | `AnalystRole` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [MEDIUM] | Agent reaches a resource that is not its own (data.read) | `AnalystRuntime` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 7 | [MEDIUM] | Agent reaches a resource that is not its own (image.pull) | `AnalystRuntime` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 8 | [MEDIUM] | S3 bucket without versioning | `ArchiveBucket` | [T1485](https://attack.mitre.org/techniques/T1485/) |
| 9 | [MEDIUM] | ECR repository allows image tags to be overwritten | `ImagesRepository` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 10 | [MEDIUM] | DynamoDB table without point-in-time recovery | `OrdersTable` | [T1485](https://attack.mitre.org/techniques/T1485/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `ReporterRuntime`

**Severity:** High | **Resource:** `ReporterRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.yml:204`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

ReporterRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on PayrollSecret, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. ReporterRuntime -> PayrollSecret: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \* (statement 0 of ReporterRole#Policies.0.PolicyDocument).

**Agent path** `27184b785100` (definite, 1 hop): `ReporterRuntime` -> `PayrollSecret`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterRuntime` | `PayrollSecret` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `ReporterRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (data.read) - `AnalystRuntime`

**Severity:** Medium | **Resource:** `AnalystRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.yml:193`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucket, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystRuntime -> ReportsBucket: data.read (access, definite), allowed by s3:GetObject on \* (statement 1 of AnalystRole#Policies.0.PolicyDocument).

**Agent path** `bda2108ec15f` (definite, 1 hop): `AnalystRuntime` -> `ReportsBucket`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystRuntime` | `ReportsBucket` | access | `data.read` | definite | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `AnalystRuntime`

**Severity:** Medium | **Resource:** `AnalystRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.yml:193`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on ImagesRepository, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. AnalystRuntime -> ImagesRepository: image.pull (access, definite), allowed by ecr:BatchGetImage on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument).

**Agent path** `a199be64fc62` (definite, 1 hop): `AnalystRuntime` -> `ImagesRepository`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystRuntime` | `ImagesRepository` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `AnalystRole#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `AnalystRole#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `AnalystRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `PayrollSecret`

**Severity:** Medium | **Resource:** `PayrollSecret` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.yml:29`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [MEDIUM] Agent reaches a resource that is not its own (data.read) - `ReporterRuntime`

**Severity:** Medium | **Resource:** `ReporterRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.yml:204`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucket, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterRuntime -> ReportsBucket: data.read (access, definite), allowed by s3:GetObject on \* (statement 1 of ReporterRole#Policies.0.PolicyDocument).

**Agent path** `e8faa5d7bfa1` (definite, 1 hop): `ReporterRuntime` -> `ReportsBucket`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterRuntime` | `ReportsBucket` | access | `data.read` | definite | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `ReporterRuntime`

**Severity:** Medium | **Resource:** `ReporterRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.yml:204`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on ImagesRepository, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. ReporterRuntime -> ImagesRepository: image.pull (access, definite), allowed by ecr:BatchGetImage on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument).

**Agent path** `9c3177c7029f` (definite, 1 hop): `ReporterRuntime` -> `ImagesRepository`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterRuntime` | `ImagesRepository` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `ReporterRole#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `ReporterRole#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `ReporterRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `SealedSecret`

**Severity:** Medium | **Resource:** `SealedSecret` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.yml:10`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Agent reaches a resource that is not its own (data.read) - `AnalystRuntime`

**Severity:** Low | **Resource:** `AnalystRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.yml:193`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

AnalystRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystRuntime -> ArchiveBucket: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of AnalystRole#Policies.0.PolicyDocument). It holds if: This Deny statement of the resource policy may apply to the request.

**Agent path** `a42c5034fd6d` (conditional, 1 hop): `AnalystRuntime` -> `ArchiveBucket`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystRuntime` | `ArchiveBucket` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystRole#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] S3 bucket not encrypted with a customer-managed KMS key - `ArchiveBucket`

**Severity:** Low | **Resource:** `ArchiveBucket` | **Source:** rule | **Rule:** `S3_NO_ENCRYPTION` | **Location:** `template.yml:49`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The bucket does not use a customer-managed KMS key (SSE-KMS) for its default encryption. S3 already encrypts every new object with S3-managed keys (SSE-S3), so the data is encrypted at rest; what is missing is a key you control. With SSE-S3 anyone who can read an object can read its plaintext, whereas a customer-managed key adds a second permission check in the key policy and an audit trail of every decrypt in CloudTrail.

> **Mitigation:** Add an aws_s3_bucket_server_side_encryption_configuration resource whose apply_server_side_encryption_by_default sets sse_algorithm to aws:kms with a customer-managed kms_master_key_id, and turn on bucket_key_enabled to limit KMS cost.

### [LOW] DynamoDB table not encrypted with a customer-managed KMS key - `OrdersTable`

**Severity:** Low | **Resource:** `OrdersTable` | **Source:** rule | **Rule:** `DYNAMODB_NO_ENCRYPTION` | **Location:** `template.yml:92`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The table does not name a customer-managed KMS key in server_side_encryption. DynamoDB encrypts all data at rest with an AWS owned key by default, so the data is encrypted; what is missing is a key you control. With a customer-managed key, access to the data needs a permission on the key as well as on the table, and every decrypt is recorded in CloudTrail.

> **Mitigation:** Set server_side_encryption with enabled true and a customer-managed kms_key_arn.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `PayrollSecret`

**Severity:** Low | **Resource:** `PayrollSecret` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.yml:29`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [LOW] Agent reaches a resource that is not its own (data.read) - `ReporterRuntime`

**Severity:** Low | **Resource:** `ReporterRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `template.yml:204`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

ReporterRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterRuntime -> ArchiveBucket: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of ReporterRole#Policies.0.PolicyDocument). It holds if: This Deny statement of the resource policy may apply to the request.

**Agent path** `081557e5f0f7` (conditional, 1 hop): `ReporterRuntime` -> `ArchiveBucket`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterRuntime` | `ArchiveBucket` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterRole#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] S3 bucket not encrypted with a customer-managed KMS key - `ReportsBucket`

**Severity:** Low | **Resource:** `ReportsBucket` | **Source:** rule | **Rule:** `S3_NO_ENCRYPTION` | **Location:** `template.yml:72`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The bucket does not use a customer-managed KMS key (SSE-KMS) for its default encryption. S3 already encrypts every new object with S3-managed keys (SSE-S3), so the data is encrypted at rest; what is missing is a key you control. With SSE-S3 anyone who can read an object can read its plaintext, whereas a customer-managed key adds a second permission check in the key policy and an audit trail of every decrypt in CloudTrail.

> **Mitigation:** Add an aws_s3_bucket_server_side_encryption_configuration resource whose apply_server_side_encryption_by_default sets sse_algorithm to aws:kms with a customer-managed kms_master_key_id, and turn on bucket_key_enabled to limit KMS cost.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `SealedSecret`

**Severity:** Low | **Resource:** `SealedSecret` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.yml:10`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `AnalystRuntime`

**Severity:** Info | **Resource:** `AnalystRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:193`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `ReporterRuntime`

**Severity:** Info | **Resource:** `ReporterRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:204`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (secrets.read) - `AnalystRole`

**Severity:** High | **Resource:** `AnalystRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `template.yml:113`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role AnalystRole holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of AnalystRole#Policies.0.PolicyDocument). Read the value of a secret in Secrets Manager. AnalystRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `AnalystRole` | `AnalystRole#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (secrets.read) - `ReporterRole`

**Severity:** High | **Resource:** `ReporterRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role ReporterRole holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of ReporterRole#Policies.0.PolicyDocument). Read the value of a secret in Secrets Manager. ReporterRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `ReporterRole` | `ReporterRole#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (data.read) - `AnalystRole`

**Severity:** Medium | **Resource:** `AnalystRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `template.yml:113`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AnalystRole holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of AnalystRole#Policies.0.PolicyDocument). Read objects of an S3 bucket or items of a DynamoDB table. AnalystRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `AnalystRole` | `AnalystRole#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `AnalystRole`

**Severity:** Medium | **Resource:** `AnalystRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.yml:113`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AnalystRole holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of AnalystRole#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. AnalystRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `AnalystRole` | `AnalystRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `AnalystRole` | `AnalystRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `AnalystRole` | `AnalystRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (data.read) - `ReporterRole`

**Severity:** Medium | **Resource:** `ReporterRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role ReporterRole holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of ReporterRole#Policies.0.PolicyDocument). Read objects of an S3 bucket or items of a DynamoDB table. ReporterRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `ReporterRole` | `ReporterRole#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `ReporterRole`

**Severity:** Medium | **Resource:** `ReporterRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role ReporterRole holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 2 of ReporterRole#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. ReporterRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `ReporterRole` | `ReporterRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `ReporterRole` | `ReporterRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `ReporterRole` | `ReporterRole#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `ImagesRepository`

**Severity:** Medium | **Resource:** `ImagesRepository` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.yml:77`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `ImagesRepository`

**Severity:** Low | **Resource:** `ImagesRepository` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.yml:77`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Denial of Service

### [MEDIUM] S3 bucket without versioning - `ArchiveBucket`

**Severity:** Medium | **Resource:** `ArchiveBucket` | **Source:** rule | **Rule:** `S3_NO_VERSIONING` | **Location:** `template.yml:49`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Versioning is not enabled on the bucket, or it is suspended. Without versions, an overwritten or deleted object cannot be recovered, so an attacker or a faulty job that deletes data destroys it for good.

> **Mitigation:** Add an aws_s3_bucket_versioning resource with versioning_configuration status Enabled, and consider MFA delete and a lifecycle rule for old versions.

### [MEDIUM] DynamoDB table without point-in-time recovery - `OrdersTable`

**Severity:** Medium | **Resource:** `OrdersTable` | **Source:** rule | **Rule:** `DYNAMODB_NO_PITR` | **Location:** `template.yml:92`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Point-in-time recovery is not enabled for the table. Without it, items that are overwritten or deleted, by an attacker, a faulty deployment or a bad query, cannot be restored to an earlier state.

> **Mitigation:** Add a point_in_time_recovery block with enabled set to true.

### [MEDIUM] S3 bucket without versioning - `ReportsBucket`

**Severity:** Medium | **Resource:** `ReportsBucket` | **Source:** rule | **Rule:** `S3_NO_VERSIONING` | **Location:** `template.yml:72`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Versioning is not enabled on the bucket, or it is suspended. Without versions, an overwritten or deleted object cannot be recovered, so an attacker or a faulty job that deletes data destroys it for good.

> **Mitigation:** Add an aws_s3_bucket_versioning resource with versioning_configuration status Enabled, and consider MFA delete and a lifecycle rule for old versions.

## Repudiation

### [LOW] S3 bucket without access logging - `ArchiveBucket`

**Severity:** Low | **Resource:** `ArchiveBucket` | **Source:** rule | **Rule:** `S3_NO_LOGGING` | **Location:** `template.yml:49`

Server access logging is not configured for the bucket. Requests to the bucket leave no record in the bucket owner's logs, so unauthorized access cannot be reconstructed afterwards and actions cannot be attributed.

> **Mitigation:** Add an aws_s3_bucket_logging resource that writes to a separate logging bucket, and enable CloudTrail data events for buckets that hold sensitive data.

### [LOW] S3 bucket without access logging - `ReportsBucket`

**Severity:** Low | **Resource:** `ReportsBucket` | **Source:** rule | **Rule:** `S3_NO_LOGGING` | **Location:** `template.yml:72`

Server access logging is not configured for the bucket. Requests to the bucket leave no record in the bucket owner's logs, so unauthorized access cannot be reconstructed afterwards and actions cannot be attributed.

> **Mitigation:** Add an aws_s3_bucket_logging resource that writes to a separate logging bucket, and enable CloudTrail data events for buckets that hold sensitive data.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `AnalystRuntime` (runtime)

**Roles:** `AnalystRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket` | conditional | `AnalystRole` | 1 | `a42c5034fd6d` |
| `data.read` | `ReportsBucket` | definite | `AnalystRole` | 1 | `bda2108ec15f` |
| `image.pull` | `ImagesRepository` | definite | `AnalystRole` | 1 | `a199be64fc62` |

### `ReporterRuntime` (runtime)

**Roles:** `ReporterRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket` | conditional | `ReporterRole` | 1 | `081557e5f0f7` |
| `data.read` | `ReportsBucket` | definite | `ReporterRole` | 1 | `e8faa5d7bfa1` |
| `image.pull` | `ImagesRepository` | definite | `ReporterRole` | 1 | `9c3177c7029f` |
| `secrets.read` | `PayrollSecret` | definite | `ReporterRole` | 1 | `27184b785100` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


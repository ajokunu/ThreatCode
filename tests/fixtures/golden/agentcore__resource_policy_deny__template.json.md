# ThreatCode Threat Model Report

**Scanned resources:** 13
**Total threats:** 33
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 8 |
| :yellow_circle: Medium | 14 |
| :blue_circle: Low | 9 |
| :white_circle: Info | 2 |

## Denial Of Service

### :yellow_circle: DynamoDB without point-in-time recovery

**Severity:** Medium | **Resource:** `OrdersTable8C3B5F20` | **Source:** rule
**MITRE ATT&CK:** T1485

Point-in-time recovery is not enabled for the DynamoDB table.

> **Mitigation:** Enable point-in-time recovery.

### :blue_circle: DynamoDB without auto scaling

**Severity:** Low | **Resource:** `OrdersTable8C3B5F20` | **Source:** rule
**MITRE ATT&CK:** T1499

The DynamoDB table does not have auto scaling configured.

> **Mitigation:** Configure auto scaling or use PAY_PER_REQUEST billing.

## Elevation Of Privilege

### :orange_circle: Role of an agent holds a grant on a wildcard \(secrets.read\)

**Severity:** High | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** path
**MITRE ATT&CK:** T1555.006

The role AnalystAgentRole4C2E9A17 holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on * \(statement 0 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\). Read the value of a secret in Secrets Manager. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :orange_circle: Role of an agent holds a grant on a wildcard \(secrets.read\)

**Severity:** High | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** path
**MITRE ATT&CK:** T1555.006

The role ReporterAgentRole8B1D3F60 holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on * \(statement 0 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\). Read the value of a secret in Secrets Manager. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Medium | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** path
**MITRE ATT&CK:** T1530

The role AnalystAgentRole4C2E9A17 holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\); ecr:GetDownloadUrlForLayer on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\); ecr:GetAuthorizationToken on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\). Pull another agent's container image, with its code and whatever is baked in. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Medium | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** path
**MITRE ATT&CK:** T1530

The role ReporterAgentRole8B1D3F60 holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\); ecr:GetDownloadUrlForLayer on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\); ecr:GetAuthorizationToken on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\). Pull another agent's container image, with its code and whatever is baked in. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `SealedCredentials9D4A2B71` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `PayrollCredentials7B2F4D19` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: Role of an agent holds a grant on a wildcard \(data.read\)

**Severity:** Low | **Resource:** `AnalystAgentRole4C2E9A17` | **Source:** path
**MITRE ATT&CK:** T1530

The role AnalystAgentRole4C2E9A17 holds data.read through a grant that is not confined to named resources: s3:GetObject on * \(statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\). Read objects of an S3 bucket or items of a DynamoDB table. AnalystAgentRuntime2A7C5E91 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it.

**Agents that act with this role:** `AnalystAgentRuntime2A7C5E91`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `AnalystAgentRole4C2E9A17` | `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(data.read\)

**Severity:** Low | **Resource:** `ReporterAgentRole8B1D3F60` | **Source:** path
**MITRE ATT&CK:** T1530

The role ReporterAgentRole8B1D3F60 holds data.read through a grant that is not confined to named resources: s3:GetObject on * \(statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\). Read objects of an S3 bucket or items of a DynamoDB table. ReporterAgentRuntime6E3B0D48 runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it.

**Agents that act with this role:** `ReporterAgentRuntime6E3B0D48`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `ReporterAgentRole8B1D3F60` | `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `SealedCredentials9D4A2B71` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `PayrollCredentials7B2F4D19` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `ArchiveBucketPolicy0A4F7B62` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** High | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** path
**MITRE ATT&CK:** T1555.006

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on PayrollCredentials7B2F4D19, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. ReporterAgentRuntime6E3B0D48 -\> PayrollCredentials7B2F4D19: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on * \(statement 0 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\).

**Attack path** `7d2c08f2904b` (definite, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `PayrollCredentials7B2F4D19`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `PayrollCredentials7B2F4D19` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `SealedCredentials9D4A2B71` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `PayrollCredentials7B2F4D19` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: DynamoDB table without encryption

**Severity:** Medium | **Resource:** `OrdersTable8C3B5F20` | **Source:** rule
**MITRE ATT&CK:** T1530

The DynamoDB table does not use KMS encryption.

> **Mitigation:** Enable server-side encryption with KMS.

### :yellow_circle: Agent reaches a resource that is not its own \(image.pull\)

**Severity:** Medium | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** path
**MITRE ATT&CK:** T1530

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SharedImagesRepository4D7E1A93, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. AnalystAgentRuntime2A7C5E91 -\> SharedImagesRepository4D7E1A93: image.pull \(access, definite\), allowed by ecr:BatchGetImage on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\); ecr:GetDownloadUrlForLayer on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\); ecr:GetAuthorizationToken on * \(statement 2 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\).

**Attack path** `19b6fd3634f8` (definite, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `SharedImagesRepository4D7E1A93`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `SharedImagesRepository4D7E1A93` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that is not its own \(image.pull\)

**Severity:** Medium | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** path
**MITRE ATT&CK:** T1530

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SharedImagesRepository4D7E1A93, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. ReporterAgentRuntime6E3B0D48 -\> SharedImagesRepository4D7E1A93: image.pull \(access, definite\), allowed by ecr:BatchGetImage on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\); ecr:GetDownloadUrlForLayer on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\); ecr:GetAuthorizationToken on * \(statement 2 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\).

**Attack path** `bb5a61d9c65e` (definite, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `SharedImagesRepository4D7E1A93`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `SharedImagesRepository4D7E1A93` | access | `image.pull` | definite | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** path
**MITRE ATT&CK:** T1530

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket5C9D1E27, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystAgentRuntime2A7C5E91 -\> ArchiveBucket5C9D1E27: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\). It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. This Deny statement of the resource policy may apply to the request.

**Attack path** `272a2f5b9eef` (conditional, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `ArchiveBucket5C9D1E27`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `ArchiveBucket5C9D1E27` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy0A4F7B62#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** path
**MITRE ATT&CK:** T1530

AnalystAgentRuntime2A7C5E91 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucketE2B8C4D6, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. AnalystAgentRuntime2A7C5E91 -\> ReportsBucketE2B8C4D6: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument\). It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it.

**Attack path** `501a9056d10e` (conditional, 1 hop): `AnalystAgentRuntime2A7C5E91` -> `ReportsBucketE2B8C4D6`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime2A7C5E91` | `ReportsBucketE2B8C4D6` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `AnalystAgentRole4C2E9A17#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** path
**MITRE ATT&CK:** T1530

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ArchiveBucket5C9D1E27, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterAgentRuntime6E3B0D48 -\> ArchiveBucket5C9D1E27: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\). It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. This Deny statement of the resource policy may apply to the request.

**Attack path** `9b79db9b17db` (conditional, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `ArchiveBucket5C9D1E27`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `ArchiveBucket5C9D1E27` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- This Deny statement of the resource policy may apply to the request. (`ArchiveBucketPolicy0A4F7B62#PolicyDocument.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** path
**MITRE ATT&CK:** T1530

ReporterAgentRuntime6E3B0D48 is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on ReportsBucketE2B8C4D6, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. ReporterAgentRuntime6E3B0D48 -\> ReportsBucketE2B8C4D6: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument\). It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it.

**Attack path** `e8deb88f8b9d` (conditional, 1 hop): `ReporterAgentRuntime6E3B0D48` -> `ReportsBucketE2B8C4D6`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ReporterAgentRuntime6E3B0D48` | `ReportsBucketE2B8C4D6` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `ReporterAgentRole8B1D3F60#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `AnalystAgentRuntime2A7C5E91` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `ReporterAgentRuntime6E3B0D48` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `ArchiveBucketPolicy0A4F7B62` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `ArchiveBucket5C9D1E27` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `ArchiveBucketPolicy0A4F7B62` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `ReportsBucketE2B8C4D6` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `AnalystAgentRuntime2A7C5E91` (runtime)

**Roles:** `AnalystAgentRole4C2E9A17`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket5C9D1E27` | conditional | `AnalystAgentRole4C2E9A17` | 1 | `272a2f5b9eef` |
| `data.read` | `ReportsBucketE2B8C4D6` | conditional | `AnalystAgentRole4C2E9A17` | 1 | `501a9056d10e` |
| `image.pull` | `SharedImagesRepository4D7E1A93` | definite | `AnalystAgentRole4C2E9A17` | 1 | `19b6fd3634f8` |

### `ReporterAgentRuntime6E3B0D48` (runtime)

**Roles:** `ReporterAgentRole8B1D3F60`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `ArchiveBucket5C9D1E27` | conditional | `ReporterAgentRole8B1D3F60` | 1 | `9b79db9b17db` |
| `data.read` | `ReportsBucketE2B8C4D6` | conditional | `ReporterAgentRole8B1D3F60` | 1 | `e8deb88f8b9d` |
| `image.pull` | `SharedImagesRepository4D7E1A93` | definite | `ReporterAgentRole8B1D3F60` | 1 | `bb5a61d9c65e` |
| `secrets.read` | `PayrollCredentials7B2F4D19` | definite | `ReporterAgentRole8B1D3F60` | 1 | `7d2c08f2904b` |

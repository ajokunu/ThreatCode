# ThreatCode Threat Model Report

**Scanned resources:** 17
**Total threats:** 43
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 7 |
| :yellow_circle: Medium | 20 |
| :blue_circle: Low | 14 |
| :white_circle: Info | 2 |

## Denial Of Service

### :yellow_circle: DynamoDB without point-in-time recovery

**Severity:** Medium | **Resource:** `aws_dynamodb_table.orders` | **Source:** rule
**MITRE ATT&CK:** T1485

Point-in-time recovery is not enabled for the DynamoDB table.

> **Mitigation:** Enable point-in-time recovery.

## Elevation Of Privilege

### :yellow_circle: Role of an agent holds a grant on a wildcard \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_iam_role.analyst` | **Source:** path
**MITRE ATT&CK:** T1555.006

The role aws_iam_role.analyst holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on * \(statement 0 of aws_iam_role_policy.analyst#policy\). Read the value of a secret in Secrets Manager. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_iam_role.reporter` | **Source:** path
**MITRE ATT&CK:** T1555.006

The role aws_iam_role.reporter holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on * \(statement 0 of aws_iam_role_policy.reporter#policy\). Read the value of a secret in Secrets Manager. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.payroll` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.sealed` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: Role of an agent holds a grant on a wildcard \(data.read\)

**Severity:** Low | **Resource:** `aws_iam_role.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.analyst holds data.read through a grant that is not confined to named resources: s3:GetObject on * \(statement 1 of aws_iam_role_policy.analyst#policy\). Read objects of an S3 bucket or items of a DynamoDB table. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Low | **Resource:** `aws_iam_role.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.analyst holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on * \(statement 2 of aws_iam_role_policy.analyst#policy\); ecr:GetDownloadUrlForLayer on * \(statement 2 of aws_iam_role_policy.analyst#policy\); ecr:GetAuthorizationToken on * \(statement 2 of aws_iam_role_policy.analyst#policy\). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(data.read\)

**Severity:** Low | **Resource:** `aws_iam_role.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.reporter holds data.read through a grant that is not confined to named resources: s3:GetObject on * \(statement 1 of aws_iam_role_policy.reporter#policy\). Read objects of an S3 bucket or items of a DynamoDB table. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Low | **Resource:** `aws_iam_role.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.reporter holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on * \(statement 2 of aws_iam_role_policy.reporter#policy\); ecr:GetDownloadUrlForLayer on * \(statement 2 of aws_iam_role_policy.reporter#policy\); ecr:GetAuthorizationToken on * \(statement 2 of aws_iam_role_policy.reporter#policy\). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.archive` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket_policy.archive` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.payroll` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.sealed` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret_policy.payroll` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret_policy.sealed` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: DynamoDB table without encryption

**Severity:** Medium | **Resource:** `aws_dynamodb_table.orders` | **Source:** rule
**MITRE ATT&CK:** T1530

The DynamoDB table does not use KMS encryption.

> **Mitigation:** Enable server-side encryption with KMS.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.payroll` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.sealed` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret_policy.payroll` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret_policy.sealed` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.payroll, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -\> aws_secretsmanager_secret.payroll: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on * \(statement 0 of aws_iam_role_policy.analyst#policy\). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `645f9642bb03` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_secretsmanager_secret.payroll`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_secretsmanager_secret.payroll` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- This Deny statement of the resource policy may apply to the request. (`aws_secretsmanager_secret_policy.payroll#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.payroll, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -\> aws_secretsmanager_secret.payroll: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on * \(statement 0 of aws_iam_role_policy.reporter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `78f576637dc4` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_secretsmanager_secret.payroll`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_secretsmanager_secret.payroll` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_dynamodb_table.orders, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -\> aws_dynamodb_table.orders: data.read \(access, conditional\), allowed by dynamodb:GetItem on * \(statement 1 of aws_iam_role_policy.analyst#policy\). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without dynamodb:ReadDataForReplication. The service reference lists dynamodb:ReadDataForReplication for the operation GetItem and Scan as well, and no source read says which requests need it. The resource policy could not be read; it may deny the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `2254632c9167` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_dynamodb_table.orders`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_dynamodb_table.orders` | access | `data.read` | conditional | `dynamodb:GetItem` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The call is accepted without dynamodb:ReadDataForReplication. The service reference lists dynamodb:ReadDataForReplication for the operation GetItem and Scan as well, and no source read says which requests need it. (`call-without-dynamodb-readdataforreplication`)
- The resource policy could not be read; it may deny the request. (`aws_dynamodb_resource_policy.orders#policy`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(image.pull\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.images, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -\> aws_ecr_repository.images: image.pull \(access, conditional\), allowed by ecr:BatchGetImage on * \(statement 2 of aws_iam_role_policy.analyst#policy\); ecr:GetDownloadUrlForLayer on * \(statement 2 of aws_iam_role_policy.analyst#policy\); ecr:GetAuthorizationToken on * \(statement 2 of aws_iam_role_policy.analyst#policy\). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `20d80a88cf75` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_ecr_repository.images`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_ecr_repository.images` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.archive, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -\> aws_s3_bucket.archive: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of aws_iam_role_policy.analyst#policy\). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `c379a18f6393` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_s3_bucket.archive`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_s3_bucket.archive` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- This Deny statement of the resource policy may apply to the request. (`aws_s3_bucket_policy.archive#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.reports, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -\> aws_s3_bucket.reports: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of aws_iam_role_policy.analyst#policy\). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `0b2f9f66b38f` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_s3_bucket.reports`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_s3_bucket.reports` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_dynamodb_table.orders, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -\> aws_dynamodb_table.orders: data.read \(access, conditional\), allowed by dynamodb:GetItem on * \(statement 1 of aws_iam_role_policy.reporter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without dynamodb:ReadDataForReplication. The service reference lists dynamodb:ReadDataForReplication for the operation GetItem and Scan as well, and no source read says which requests need it. The resource policy could not be read; it may deny the request. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `46cd5f9f3879` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_dynamodb_table.orders`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_dynamodb_table.orders` | access | `data.read` | conditional | `dynamodb:GetItem` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The call is accepted without dynamodb:ReadDataForReplication. The service reference lists dynamodb:ReadDataForReplication for the operation GetItem and Scan as well, and no source read says which requests need it. (`call-without-dynamodb-readdataforreplication`)
- The resource policy could not be read; it may deny the request. (`aws_dynamodb_resource_policy.orders#policy`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(image.pull\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.images, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -\> aws_ecr_repository.images: image.pull \(access, conditional\), allowed by ecr:BatchGetImage on * \(statement 2 of aws_iam_role_policy.reporter#policy\); ecr:GetDownloadUrlForLayer on * \(statement 2 of aws_iam_role_policy.reporter#policy\); ecr:GetAuthorizationToken on * \(statement 2 of aws_iam_role_policy.reporter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `b0c48a4c1f96` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_ecr_repository.images`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_ecr_repository.images` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.archive, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -\> aws_s3_bucket.archive: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of aws_iam_role_policy.reporter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `32b14f1c419d` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_s3_bucket.archive`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_s3_bucket.archive` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- This Deny statement of the resource policy may apply to the request. (`aws_s3_bucket_policy.archive#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.reports, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -\> aws_s3_bucket.reports: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 1 of aws_iam_role_policy.reporter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `5586419ea2d5` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_s3_bucket.reports`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_s3_bucket.reports` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The call is accepted without s3-object-lambda:GetObject. The service reference lists s3-object-lambda:GetObject for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-object-lambda-getobject`)
- The call is accepted without s3:GetObjectLegalHold. The service reference lists s3:GetObjectLegalHold for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectlegalhold`)
- The call is accepted without s3:GetObjectRetention. The service reference lists s3:GetObjectRetention for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectretention`)
- The call is accepted without s3:GetObjectTagging. The service reference lists s3:GetObjectTagging for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjecttagging`)
- The call is accepted without s3:GetObjectVersion. The service reference lists s3:GetObjectVersion for the operation GetObject as well, and no source read says which requests need it. (`call-without-s3-getobjectversion`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.archive` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket_policy.archive` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.archive` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket_policy.archive` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.analyst \(private zone\) to aws_iam_role_policy.analyst \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.analyst \(private zone\) to aws_iam_role.analyst \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.reporter \(private zone\) to aws_iam_role_policy.reporter \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.reporter \(private zone\) to aws_iam_role.reporter \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.analyst` (runtime)

**Roles:** `aws_iam_role.analyst`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `aws_dynamodb_table.orders` | conditional | `aws_iam_role.analyst` | 1 | `2254632c9167` |
| `data.read` | `aws_s3_bucket.archive` | conditional | `aws_iam_role.analyst` | 1 | `c379a18f6393` |
| `data.read` | `aws_s3_bucket.reports` | conditional | `aws_iam_role.analyst` | 1 | `0b2f9f66b38f` |
| `image.pull` | `aws_ecr_repository.images` | conditional | `aws_iam_role.analyst` | 1 | `20d80a88cf75` |
| `secrets.read` | `aws_secretsmanager_secret.payroll` | conditional | `aws_iam_role.analyst` | 1 | `645f9642bb03` |

### `aws_bedrockagentcore_agent_runtime.reporter` (runtime)

**Roles:** `aws_iam_role.reporter`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `aws_dynamodb_table.orders` | conditional | `aws_iam_role.reporter` | 1 | `46cd5f9f3879` |
| `data.read` | `aws_s3_bucket.archive` | conditional | `aws_iam_role.reporter` | 1 | `32b14f1c419d` |
| `data.read` | `aws_s3_bucket.reports` | conditional | `aws_iam_role.reporter` | 1 | `5586419ea2d5` |
| `image.pull` | `aws_ecr_repository.images` | conditional | `aws_iam_role.reporter` | 1 | `b0c48a4c1f96` |
| `secrets.read` | `aws_secretsmanager_secret.payroll` | conditional | `aws_iam_role.reporter` | 1 | `78f576637dc4` |

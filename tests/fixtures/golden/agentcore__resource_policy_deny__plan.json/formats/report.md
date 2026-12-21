# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 7 medium, 15 low, 2 info
- **Input:** `tests/fixtures/agentcore/resource_policy_deny/plan.json`
- **Scanned resources:** 17
- **Total threats:** 24

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 7 |
| [LOW] | 15 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.analyst` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.reporter` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.images` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 4 | [MEDIUM] | Role of an agent holds a grant on a wildcard (secrets.read) | `aws_iam_role.analyst` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [MEDIUM] | Role of an agent holds a grant on a wildcard (secrets.read) | `aws_iam_role.reporter` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 6 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.payroll` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.sealed` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 8 | [LOW] | Agent reaches a resource that is not its own (data.read) | `aws_bedrockagentcore_agent_runtime.analyst` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 9 | [LOW] | Agent reaches a resource that is not its own (data.read) | `aws_bedrockagentcore_agent_runtime.analyst` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 10 | [LOW] | Agent reaches a resource that is not its own (data.read) | `aws_bedrockagentcore_agent_runtime.analyst` | [T1530](https://attack.mitre.org/techniques/T1530/) |

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.images`

**Severity:** Medium | **Resource:** `aws_ecr_repository.images` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:195`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.images`

**Severity:** Low | **Resource:** `aws_ecr_repository.images` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:195`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.payroll, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -> aws_secretsmanager_secret.payroll: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \* (statement 0 of aws_iam_role_policy.analyst#policy). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `645f9642bb03` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_secretsmanager_secret.payroll`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_secretsmanager_secret.payroll` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- This Deny statement of the resource policy may apply to the request. (`aws_secretsmanager_secret_policy.payroll#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.payroll, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -> aws_secretsmanager_secret.payroll: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \* (statement 0 of aws_iam_role_policy.reporter#policy). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `78f576637dc4` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_secretsmanager_secret.payroll`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_secretsmanager_secret.payroll` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `*`, statement 0 `ReadAnySecret` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.payroll`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.payroll` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:425`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.sealed`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.sealed` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:452`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.reports, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -> aws_s3_bucket.reports: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of aws_iam_role_policy.analyst#policy). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `0b2f9f66b38f` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_s3_bucket.reports`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_s3_bucket.reports` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_dynamodb_table.orders, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -> aws_dynamodb_table.orders: data.read (access, conditional), allowed by dynamodb:GetItem on \* (statement 1 of aws_iam_role_policy.analyst#policy). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The resource policy could not be read; it may deny the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `2254632c9167` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_dynamodb_table.orders`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_dynamodb_table.orders` | access | `data.read` | conditional | `dynamodb:GetItem` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The resource policy could not be read; it may deny the request. (`aws_dynamodb_resource_policy.orders#policy`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.archive, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -> aws_s3_bucket.archive: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of aws_iam_role_policy.analyst#policy). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `c379a18f6393` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_s3_bucket.archive`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_s3_bucket.archive` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- This Deny statement of the resource policy may apply to the request. (`aws_s3_bucket_policy.archive#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (image.pull) - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.analyst is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.images, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.analyst -> aws_ecr_repository.images: image.pull (access, conditional), allowed by ecr:BatchGetImage on \* (statement 2 of aws_iam_role_policy.analyst#policy); ecr:GetDownloadUrlForLayer on \* (statement 2 of aws_iam_role_policy.analyst#policy); ecr:GetAuthorizationToken on \* (statement 2 of aws_iam_role_policy.analyst#policy). It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `20d80a88cf75` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.analyst` -> `aws_ecr_repository.images`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.analyst` | `aws_ecr_repository.images` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.analyst#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#arn`)
- The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.analyst#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.archive, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -> aws_s3_bucket.archive: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of aws_iam_role_policy.reporter#policy). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. This Deny statement of the resource policy may apply to the request. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `32b14f1c419d` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_s3_bucket.archive`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_s3_bucket.archive` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- This Deny statement of the resource policy may apply to the request. (`aws_s3_bucket_policy.archive#policy.Statement.0`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_dynamodb_table.orders, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -> aws_dynamodb_table.orders: data.read (access, conditional), allowed by dynamodb:GetItem on \* (statement 1 of aws_iam_role_policy.reporter#policy). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The resource policy could not be read; it may deny the request. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `46cd5f9f3879` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_dynamodb_table.orders`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_dynamodb_table.orders` | access | `data.read` | conditional | `dynamodb:GetItem` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The resource policy could not be read; it may deny the request. (`aws_dynamodb_resource_policy.orders#policy`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (data.read) - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_DATA_READ` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.reports, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -> aws_s3_bucket.reports: data.read (access, conditional), allowed by s3:GetObject on \* (statement 1 of aws_iam_role_policy.reporter#policy). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `5586419ea2d5` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_s3_bucket.reports`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_s3_bucket.reports` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 1 `ReadAnyData` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (image.pull) - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.reporter is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.images, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.reporter -> aws_ecr_repository.images: image.pull (access, conditional), allowed by ecr:BatchGetImage on \* (statement 2 of aws_iam_role_policy.reporter#policy); ecr:GetDownloadUrlForLayer on \* (statement 2 of aws_iam_role_policy.reporter#policy); ecr:GetAuthorizationToken on \* (statement 2 of aws_iam_role_policy.reporter#policy). It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agent path** `b0c48a4c1f96` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.reporter` -> `aws_ecr_repository.images`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.reporter` | `aws_ecr_repository.images` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy`; `ecr:GetDownloadUrlForLayer` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy`; `ecr:GetAuthorizationToken` on `*`, statement 2 `PullAnyImage` of `aws_iam_role_policy.reporter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#arn`)
- The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reporter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.payroll`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.payroll` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:425`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.sealed`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.sealed` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:452`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.reporter`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.reporter` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Role of an agent holds a grant on a wildcard (secrets.read) - `aws_iam_role.analyst`

**Severity:** Medium | **Resource:** `aws_iam_role.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `plan.json:246`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role aws_iam_role.analyst holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of aws_iam_role_policy.analyst#policy). Read the value of a secret in Secrets Manager. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (secrets.read) - `aws_iam_role.reporter`

**Severity:** Medium | **Resource:** `aws_iam_role.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_SECRETS_READ` | **Location:** `plan.json:274`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The role aws_iam_role.reporter holds secrets.read through a grant that is not confined to named resources: secretsmanager:GetSecretValue on \* (statement 0 of aws_iam_role_policy.reporter#policy). Read the value of a secret in Secrets Manager. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `secretsmanager:GetSecretValue` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 0 `ReadAnySecret` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (data.read) - `aws_iam_role.analyst`

**Severity:** Low | **Resource:** `aws_iam_role.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `plan.json:246`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.analyst holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of aws_iam_role_policy.analyst#policy). Read objects of an S3 bucket or items of a DynamoDB table. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (image.pull) - `aws_iam_role.analyst`

**Severity:** Low | **Resource:** `aws_iam_role.analyst` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `plan.json:246`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.analyst holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of aws_iam_role_policy.analyst#policy); ecr:GetDownloadUrlForLayer on \* (statement 2 of aws_iam_role_policy.analyst#policy); ecr:GetAuthorizationToken on \* (statement 2 of aws_iam_role_policy.analyst#policy). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.analyst runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.analyst; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.analyst`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.analyst` | `aws_iam_role_policy.analyst#policy` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (data.read) - `aws_iam_role.reporter`

**Severity:** Low | **Resource:** `aws_iam_role.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_DATA_READ` | **Location:** `plan.json:274`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.reporter holds data.read through a grant that is not confined to named resources: s3:GetObject on \* (statement 1 of aws_iam_role_policy.reporter#policy). Read objects of an S3 bucket or items of a DynamoDB table. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 1 `ReadAnyData` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (image.pull) - `aws_iam_role.reporter`

**Severity:** Low | **Resource:** `aws_iam_role.reporter` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `plan.json:274`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.reporter holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on \* (statement 2 of aws_iam_role_policy.reporter#policy); ecr:GetDownloadUrlForLayer on \* (statement 2 of aws_iam_role_policy.reporter#policy); ecr:GetAuthorizationToken on \* (statement 2 of aws_iam_role_policy.reporter#policy). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.reporter runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.reporter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.reporter`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |
| `ecr:GetDownloadUrlForLayer` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.reporter` | `aws_iam_role_policy.reporter#policy` | 2 `PullAnyImage` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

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

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


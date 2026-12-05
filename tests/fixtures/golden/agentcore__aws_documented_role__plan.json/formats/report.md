# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 3 medium, 4 low, 1 info
- **Input:** `tests/fixtures/agentcore/aws_documented_role/plan.json`
- **Scanned resources:** 5
- **Total threats:** 8

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 3 |
| [LOW] | 4 |
| [INFO] | 1 |

## Top risks (8)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.payments` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 2 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.support` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 3 | [MEDIUM] | Role of an agent holds a grant on a wildcard (identity.mint_user_token) | `aws_iam_role.support` | [T1606](https://attack.mitre.org/techniques/T1606/) |
| 4 | [LOW] | Agent reaches a resource that may not be its own (image.pull) | `aws_bedrockagentcore_agent_runtime.support` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 5 | [LOW] | ECR repository does not scan images on push | `aws_ecr_repository.payments` |  |
| 6 | [LOW] | ECR repository does not scan images on push | `aws_ecr_repository.support` |  |
| 7 | [LOW] | Role of an agent holds a grant on a wildcard (image.pull) | `aws_iam_role.support` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 8 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.support` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.payments`

**Severity:** Medium | **Resource:** `aws_ecr_repository.payments` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:64`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.support`

**Severity:** Medium | **Resource:** `aws_ecr_repository.support` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:95`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.payments`

**Severity:** Low | **Resource:** `aws_ecr_repository.payments` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:64`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] ECR repository does not scan images on push - `aws_ecr_repository.support`

**Severity:** Low | **Resource:** `aws_ecr_repository.support` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `plan.json:95`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Elevation of Privilege

### [MEDIUM] Role of an agent holds a grant on a wildcard (identity.mint_user_token) - `aws_iam_role.support`

**Severity:** Medium | **Resource:** `aws_iam_role.support` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IDENTITY_MINT_USER_TOKEN` | **Location:** `plan.json:126`

**MITRE ATT&CK:** [T1606](https://attack.mitre.org/techniques/T1606/)

The role aws_iam_role.support holds identity.mint_user_token through a grant that is not confined to named resources: bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-\* (statement 8 of aws_iam_role_policy.support#policy); bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default (statement 8 of aws_iam_role_policy.support#policy). Issue a workload access token for a user id the caller supplies, and so act as any user of the workload. aws_bedrockagentcore_agent_runtime.support runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 8 `GetAgentAccessToken` |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 8 `GetAgentAccessToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [LOW] Role of an agent holds a grant on a wildcard (image.pull) - `aws_iam_role.support`

**Severity:** Low | **Resource:** `aws_iam_role.support` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `plan.json:126`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role aws_iam_role.support holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.support#policy); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.support#policy); ecr:GetAuthorizationToken on \* (statement 5 of aws_iam_role_policy.support#policy). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.support runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 5 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### [LOW] Agent reaches a resource that may not be its own (image.pull) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.payments, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_ecr_repository.payments: image.pull (access, conditional), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.support#policy); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.support#policy); ecr:GetAuthorizationToken on \* (statement 5 of aws_iam_role_policy.support#policy). It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the ARN of that resource, which a plan cannot show. The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writ...

**Agent path** `c5e8cc51dcdf` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_ecr_repository.payments`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_ecr_repository.payments` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.support#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.support#policy`; `ecr:GetAuthorizationToken` on `*`, statement 5 `ECRTokenAccess` of `aws_iam_role_policy.support#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.support#arn`)
- The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.payments`)
- The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.support#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.support` (runtime)

**Roles:** `aws_iam_role.support`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.payments` | conditional | `aws_iam_role.support` | 1 | `c5e8cc51dcdf`; The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.support` | 1 | own resource |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


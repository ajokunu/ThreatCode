# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 4 medium, 3 low, 1 info
- **Input:** `tests/fixtures/agentcore/aws_documented_role/template.yml`
- **Scanned resources:** 4
- **Total threats:** 9

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [MEDIUM] | 4 |
| [LOW] | 3 |
| [INFO] | 1 |

## Top risks (9)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (identity.mint_user_token) | `SupportRole` | [T1606](https://attack.mitre.org/techniques/T1606/) |
| 2 | [MEDIUM] | ECR repository allows image tags to be overwritten | `PaymentsRepository` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 3 | [MEDIUM] | ECR repository allows image tags to be overwritten | `SupportRepository` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 4 | [MEDIUM] | AgentCore execution role may mint workload tokens for any user id | `SupportRole` | [T1606](https://attack.mitre.org/techniques/T1606/) |
| 5 | [MEDIUM] | Role of an agent holds a grant on a wildcard (image.pull) | `SupportRole` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 6 | [LOW] | ECR repository does not scan images on push | `PaymentsRepository` |  |
| 7 | [LOW] | ECR repository does not scan images on push | `SupportRepository` |  |
| 8 | [LOW] | Agent reaches a resource that is not its own (image.pull) | `SupportRuntime` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 9 | [INFO] | AgentCore runtime in PUBLIC network mode | `SupportRuntime` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (identity.mint_user_token) - `SupportRole`

**Severity:** High | **Resource:** `SupportRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IDENTITY_MINT_USER_TOKEN` | **Location:** `template.yml:20`

**MITRE ATT&CK:** [T1606](https://attack.mitre.org/techniques/T1606/)

The role SupportRole holds identity.mint_user_token through a grant that is not confined to named resources: bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-\* (statement 8 of SupportRole#Policies.0.PolicyDocument); bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default (statement 8 of SupportRole#Policies.0.PolicyDocument). Issue a workload access token for a user id the caller supplies, and so act as any user of the workload. SupportRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-*` | `SupportRole` | `SupportRole#Policies.0.PolicyDocument` | 8 `GetAgentAccessToken` |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default` | `SupportRole` | `SupportRole#Policies.0.PolicyDocument` | 8 `GetAgentAccessToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `SupportRole`

**Severity:** Medium | **Resource:** `SupportRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.yml:20`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role SupportRole holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of SupportRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of SupportRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 5 of SupportRole#Policies.0.PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. SupportRuntime runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `SupportRole` | `SupportRole#Policies.0.PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `SupportRole` | `SupportRole#Policies.0.PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `SupportRole` | `SupportRole#Policies.0.PolicyDocument` | 5 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Spoofing

### [MEDIUM] AgentCore execution role may mint workload tokens for any user id - `SupportRole`

**Severity:** Medium | **Resource:** `SupportRole` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_USER_ID_TOKEN` | **Location:** `template.yml:20`

**MITRE ATT&CK:** [T1606](https://attack.mitre.org/techniques/T1606/)

The role is allowed bedrock-agentcore:GetWorkloadAccessTokenForUserId. The action issues a workload access token for a user id that the caller supplies, with no identity provider verifying it, so an agent that runs as the role can act as any user of the workload. AWS's documented execution role grants the action and AWS says to deny it in production where JWTs are available.

> **Mitigation:** Remove the action, or add an explicit Deny for it, and obtain user tokens with GetWorkloadAccessTokenForJWT. Where it is needed, limit it with the bedrock-agentcore:userid condition key.

## Tampering

### [MEDIUM] ECR repository allows image tags to be overwritten - `PaymentsRepository`

**Severity:** Medium | **Resource:** `PaymentsRepository` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.yml:15`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `SupportRepository`

**Severity:** Medium | **Resource:** `SupportRepository` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.yml:10`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `PaymentsRepository`

**Severity:** Low | **Resource:** `PaymentsRepository` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.yml:15`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] ECR repository does not scan images on push - `SupportRepository`

**Severity:** Low | **Resource:** `SupportRepository` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.yml:10`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

## Information Disclosure

### [LOW] Agent reaches a resource that is not its own (image.pull) - `SupportRuntime`

**Severity:** Low | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.yml:107`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on PaymentsRepository, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. SupportRuntime -> PaymentsRepository: image.pull (access, conditional), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of SupportRole#Policies.0.PolicyDocument); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of SupportRole#Policies.0.PolicyDocument); ecr:GetAuthorizationToken on \* (statement 5 of SupportRole#Policies.0.PolicyDocument). It holds if: The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `4c089ea60179` (conditional, 1 hop): `SupportRuntime` -> `PaymentsRepository`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `PaymentsRepository` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `SupportRole#Policies.0.PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `SupportRole#Policies.0.PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 5 `ECRTokenAccess` of `SupportRole#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [INFO] AgentCore runtime in PUBLIC network mode - `SupportRuntime`

**Severity:** Info | **Resource:** `SupportRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:107`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `SupportRuntime` (runtime)

**Roles:** `SupportRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `PaymentsRepository` | conditional | `SupportRole` | 1 | `4c089ea60179` |
| `image.pull` | `SupportRepository` | conditional | `SupportRole` | 1 | own resource |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


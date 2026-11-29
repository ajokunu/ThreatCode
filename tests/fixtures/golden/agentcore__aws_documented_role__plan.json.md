# ThreatCode Threat Model Report

**Scanned resources:** 5
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 3 |
| :blue_circle: Low | 2 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Role of an agent holds a grant on a wildcard \(identity.mint_user_token\)

**Severity:** Medium | **Resource:** `aws_iam_role.support` | **Source:** path
**MITRE ATT&CK:** T1606

The role aws_iam_role.support holds identity.mint_user_token through a grant that is not confined to named resources: bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-* \(statement 8 of aws_iam_role_policy.support#policy\); bedrock-agentcore:GetWorkloadAccessTokenForUserId on arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default \(statement 8 of aws_iam_role_policy.support#policy\). Issue a workload access token for a user id the caller supplies, and so act as any user of the workload. aws_bedrockagentcore_agent_runtime.support runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 8 `GetAgentAccessToken` |
| `bedrock-agentcore:GetWorkloadAccessTokenForUserId` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 8 `GetAgentAccessToken` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Low | **Resource:** `aws_iam_role.support` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.support holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.support#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.support#policy\); ecr:GetAuthorizationToken on * \(statement 5 of aws_iam_role_policy.support#policy\). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.support runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.support` | `aws_iam_role_policy.support#policy` | 5 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :blue_circle: Agent reaches a resource that may not be its own \(image.pull\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.payments, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_ecr_repository.payments: image.pull \(access, conditional\), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.support#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.support#policy\); ecr:GetAuthorizationToken on * \(statement 5 of aws_iam_role_policy.support#policy\). It holds if: The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the ARN of that resource, which a plan cannot show. The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `c5e8cc51dcdf` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_ecr_repository.payments`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_ecr_repository.payments` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.support#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.support#policy`; `ecr:GetAuthorizationToken` on `*`, statement 5 `ECRTokenAccess` of `aws_iam_role_policy.support#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.support#arn`)
- The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.payments`)
- The value is known only after apply and reads aws_iam_role.support; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.support#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.support \(private zone\) to aws_iam_role_policy.support \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.support \(private zone\) to aws_iam_role.support \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.support` (runtime)

**Roles:** `aws_iam_role.support`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.payments` | conditional | `aws_iam_role.support` | 1 | `c5e8cc51dcdf`; The container URI of aws_bedrockagentcore_agent_runtime.support names its repository by a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.payments states a name that value could be, so whether aws_ecr_repository.payments is the agent's own cannot be told, and it is taken not to be. |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.support` | 1 | own resource |

# ThreatCode Threat Model Report

**Scanned resources:** 4
**Total threats:** 8
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 4 |
| :blue_circle: Low | 2 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :blue_circle: Role of an agent holds a grant on a wildcard \(data.read\)

**Severity:** Low | **Resource:** `aws_iam_role.courier` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.courier holds data.read through a grant that is not confined to named resources: s3:GetObject on * \(statement 0 of aws_iam_role_policy.courier#policy\). Read objects of an S3 bucket or items of a DynamoDB table. aws_bedrockagentcore_agent_runtime.courier runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.courier; it is taken to be exactly the name of that resource, which a plan cannot show. The statement has a Condition on aws:CalledViaLast; conditions are not evaluated.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.courier`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `s3:GetObject` | `*` | `aws_iam_role.courier` | `aws_iam_role_policy.courier#policy` | 0 `ReadThroughAgentCore` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :blue_circle: Agent reaches a resource that is not its own \(data.read\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.courier` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.courier is an agent and is taken to be prompt-injected. Whoever controls it can use data.read on aws_s3_bucket.reports, which is not its own. Read objects of an S3 bucket or items of a DynamoDB table. Hops: 1. aws_bedrockagentcore_agent_runtime.courier -\> aws_s3_bucket.reports: data.read \(access, conditional\), allowed by s3:GetObject on * \(statement 0 of aws_iam_role_policy.courier#policy\). It holds if: The value is known only after apply and reads aws_iam_role.courier; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.courier; it is taken to be exactly the name of that resource, which a plan cannot show. The statement has a Condition on aws:CalledViaLast; conditions are not evaluated.

**Attack path** `eca0d61c8bca` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.courier` -> `aws_s3_bucket.reports`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.courier` | `aws_s3_bucket.reports` | access | `data.read` | conditional | `s3:GetObject` on `*`, statement 0 `ReadThroughAgentCore` of `aws_iam_role_policy.courier#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.courier; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.courier#arn`)
- The value is known only after apply and reads aws_iam_role.courier; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.courier#name`)
- The statement has a Condition on aws:CalledViaLast; conditions are not evaluated. (`aws_iam_role_policy.courier#policy.Statement.0`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.courier` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `aws_s3_bucket.reports` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.courier` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.courier \(private zone\) to aws_iam_role_policy.courier \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.courier` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.courier \(private zone\) to aws_iam_role.courier \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.courier` (runtime)

**Roles:** `aws_iam_role.courier`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `data.read` | `aws_s3_bucket.reports` | conditional | `aws_iam_role.courier` | 1 | `eca0d61c8bca` |

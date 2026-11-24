# ThreatCode Threat Model Report

**Scanned resources:** 3
**Total threats:** 5
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 3 |
| :white_circle: Info | 1 |

## Information Disclosure

### :orange_circle: S3 bucket without server-side encryption

**Severity:** High | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule
**MITRE ATT&CK:** T1530

The S3 bucket does not have server-side encryption configured. Data at rest may be accessible if storage media is compromised.

> **Mitigation:** Enable server-side encryption using AES-256 \(SSE-S3\) or AWS KMS \(SSE-KMS\) via aws_s3_bucket_server_side_encryption_configuration.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `CourierAgentRuntime9A5F0B37` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Repudiation

### :yellow_circle: S3 bucket without access logging

**Severity:** Medium | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule
**MITRE ATT&CK:** T1562.008

The S3 bucket does not have access logging configured. Without logging, unauthorized access attempts cannot be detected and actions cannot be attributed to specific actors.

> **Mitigation:** Enable server access logging via aws_s3_bucket_logging resource, directing logs to a separate dedicated logging bucket.

## Tampering

### :yellow_circle: S3 bucket without versioning

**Severity:** Medium | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule
**MITRE ATT&CK:** T1485

The S3 bucket does not have versioning enabled. Without versioning, deleted or overwritten objects cannot be recovered, and tampering is harder to detect.

> **Mitigation:** Enable bucket versioning via aws_s3_bucket_versioning resource to protect against accidental deletion and enable audit trails.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `CourierAgentRuntime9A5F0B37` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from CourierAgentRuntime9A5F0B37 \(private zone\) to CourierAgentRole4D2C8E61 \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `CourierAgentRuntime9A5F0B37` (runtime)

**Roles:** `CourierAgentRole4D2C8E61`

Nothing this agent can reach is listed.

**Not counted.** These statements allow a call only when the named service makes it. A call the agent makes directly gets nothing from them; a service the agent can drive may use them on the agent's behalf, and the scanner lists them and does not follow that route. Each names actions that count for the capabilities shown:

- Role `CourierAgentRole4D2C8E61`, statement 0 `ReadThroughAgentCore` of `CourierAgentRole4D2C8E61#Policies.0.PolicyDocument`: only through `bedrock-agentcore.amazonaws.com`; it names actions that count for `data.read`.

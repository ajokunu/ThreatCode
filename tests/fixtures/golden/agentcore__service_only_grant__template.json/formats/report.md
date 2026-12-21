# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 medium, 2 low, 1 info
- **Input:** `tests/fixtures/agentcore/service_only_grant/template.json`
- **Scanned resources:** 3
- **Total threats:** 4

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 1 |
| [LOW] | 2 |
| [INFO] | 1 |

## Top risks (4)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | S3 bucket without versioning | `ReportsBucketB7E3A915` | [T1485](https://attack.mitre.org/techniques/T1485/) |
| 2 | [LOW] | S3 bucket not encrypted with a customer-managed KMS key | `ReportsBucketB7E3A915` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 3 | [LOW] | S3 bucket without access logging | `ReportsBucketB7E3A915` |  |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `CourierAgentRuntime9A5F0B37` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Denial of Service

### [MEDIUM] S3 bucket without versioning - `ReportsBucketB7E3A915`

**Severity:** Medium | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule | **Rule:** `S3_NO_VERSIONING` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1485](https://attack.mitre.org/techniques/T1485/)

Versioning is not enabled on the bucket, or it is suspended. Without versions, an overwritten or deleted object cannot be recovered, so an attacker or a faulty job that deletes data destroys it for good.

> **Mitigation:** Add an aws_s3_bucket_versioning resource with versioning_configuration status Enabled, and consider MFA delete and a lifecycle rule for old versions.

## Repudiation

### [LOW] S3 bucket without access logging - `ReportsBucketB7E3A915`

**Severity:** Low | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule | **Rule:** `S3_NO_LOGGING` | **Location:** `template.json:4`

Server access logging is not configured for the bucket. Requests to the bucket leave no record in the bucket owner's logs, so unauthorized access cannot be reconstructed afterwards and actions cannot be attributed.

> **Mitigation:** Add an aws_s3_bucket_logging resource that writes to a separate logging bucket, and enable CloudTrail data events for buckets that hold sensitive data.

## Information Disclosure

### [LOW] S3 bucket not encrypted with a customer-managed KMS key - `ReportsBucketB7E3A915`

**Severity:** Low | **Resource:** `ReportsBucketB7E3A915` | **Source:** rule | **Rule:** `S3_NO_ENCRYPTION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The bucket does not use a customer-managed KMS key (SSE-KMS) for its default encryption. S3 already encrypts every new object with S3-managed keys (SSE-S3), so the data is encrypted at rest; what is missing is a key you control. With SSE-S3 anyone who can read an object can read its plaintext, whereas a customer-managed key adds a second permission check in the key policy and an audit trail of every decrypt in CloudTrail.

> **Mitigation:** Add an aws_s3_bucket_server_side_encryption_configuration resource whose apply_server_side_encryption_by_default sets sse_algorithm to aws:kms with a customer-managed kms_master_key_id, and turn on bucket_key_enabled to limit KMS cost.

### [INFO] AgentCore runtime in PUBLIC network mode - `CourierAgentRuntime9A5F0B37`

**Severity:** Info | **Resource:** `CourierAgentRuntime9A5F0B37` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:84`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `CourierAgentRuntime9A5F0B37` (runtime)

**Roles:** `CourierAgentRole4D2C8E61`

Nothing this agent can reach is listed.

**Not counted.** These statements allow a call only when the named service makes it. A call the agent makes directly gets nothing from them; a service the agent can drive may use them on the agent's behalf, and the scanner lists them and does not follow that route. Each names actions that count for the capabilities shown:

- Role `CourierAgentRole4D2C8E61`, statement 0 `ReadThroughAgentCore` of `CourierAgentRole4D2C8E61#Policies.0.PolicyDocument`: only through `bedrock-agentcore.amazonaws.com`; it names actions that count for `data.read`.

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


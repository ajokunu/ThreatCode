# ThreatCode Threat Model Report

**Scanned resources:** 12
**Total threats:** 23
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 3 |
| :yellow_circle: Medium | 11 |
| :blue_circle: Low | 7 |
| :white_circle: Info | 2 |

## Denial Of Service

### :blue_circle: KMS key without deletion protection

**Severity:** Low | **Resource:** `aws_kms_key.memory` | **Source:** rule
**MITRE ATT&CK:** T1485

The KMS key does not have deletion window configured to prevent accidental deletion.

> **Mitigation:** Set deletion_window_in_days to at least 7 days.

## Information Disclosure

### :orange_circle: SSM parameter not encrypted

**Severity:** High | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** rule
**MITRE ATT&CK:** T1552.001

The SSM parameter is stored as a String instead of SecureString. Parameter values are visible in plaintext to anyone with read access.

> **Mitigation:** Use SecureString type for sensitive parameter values.

### :orange_circle: SSM parameter not encrypted

**Severity:** High | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** rule
**MITRE ATT&CK:** T1552.001

The SSM parameter is stored as a String instead of SecureString. Parameter values are visible in plaintext to anyone with read access.

> **Mitigation:** Use SecureString type for sensitive parameter values.

### :orange_circle: SSM parameter not encrypted

**Severity:** High | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** rule
**MITRE ATT&CK:** T1552.001

The SSM parameter is stored as a String instead of SecureString. Parameter values are visible in plaintext to anyone with read access.

> **Mitigation:** Use SecureString type for sensitive parameter values.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Repudiation

### :blue_circle: SSM parameter without description

**Severity:** Low | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** rule
**MITRE ATT&CK:** T1078

The SSM parameter lacks a description. Without descriptions, the purpose and owner of parameters is unclear.

> **Mitigation:** Add a description to document the parameter's purpose and owner.

### :blue_circle: SSM parameter without description

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** rule
**MITRE ATT&CK:** T1078

The SSM parameter lacks a description. Without descriptions, the purpose and owner of parameters is unclear.

> **Mitigation:** Add a description to document the parameter's purpose and owner.

### :blue_circle: SSM parameter without description

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** rule
**MITRE ATT&CK:** T1078

The SSM parameter lacks a description. Without descriptions, the purpose and owner of parameters is unclear.

> **Mitigation:** Add a description to document the parameter's purpose and owner.

## Spoofing

### :yellow_circle: AgentCore execution role trust policy without source conditions

**Severity:** Medium | **Resource:** `module.agent["billing"].module.role.aws_iam_role.this` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

### :yellow_circle: AgentCore execution role trust policy without source conditions

**Severity:** Medium | **Resource:** `module.agent["support"].module.role.aws_iam_role.this` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_ssm_parameter.billing_role_arn \(private zone\) to module.agent\["billing"\].module.role.aws_iam_role.this \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_ssm_parameter.runtime_arn\["billing"\] \(private zone\) to module.agent\["billing"\].module.role.aws_iam_role.this \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_ssm_parameter.runtime_arn\["support"\] \(private zone\) to module.agent\["support"\].module.role.aws_iam_role.this \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["billing"\].aws_bedrockagentcore_agent_runtime.this \(private zone\) to module.agent\["billing"\].module.role.aws_iam_role.this \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: data -\> private

**Severity:** Medium | **Resource:** `module.agent["billing"].aws_bedrockagentcore_memory.this` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["billing"\].aws_bedrockagentcore_memory.this \(data zone\) to aws_kms_key.memory \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> data

**Severity:** Medium | **Resource:** `module.agent["billing"].module.role.aws_iam_role_policy.memory` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["billing"\].module.role.aws_iam_role_policy.memory \(management zone\) to module.agent\["billing"\].aws_bedrockagentcore_memory.this \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["support"\].aws_bedrockagentcore_agent_runtime.this \(private zone\) to module.agent\["support"\].module.role.aws_iam_role.this \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: data -\> private

**Severity:** Medium | **Resource:** `module.agent["support"].aws_bedrockagentcore_memory.this` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["support"\].aws_bedrockagentcore_memory.this \(data zone\) to aws_kms_key.memory \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> data

**Severity:** Medium | **Resource:** `module.agent["support"].module.role.aws_iam_role_policy.memory` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from module.agent\["support"\].module.role.aws_iam_role_policy.memory \(management zone\) to module.agent\["support"\].aws_bedrockagentcore_memory.this \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :blue_circle: SSM parameter without allowed pattern

**Severity:** Low | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** rule
**MITRE ATT&CK:** T1565.001

The SSM parameter does not define an allowed pattern constraint. Invalid values could be stored without validation.

> **Mitigation:** Define an allowed_pattern to validate parameter values.

### :blue_circle: SSM parameter without allowed pattern

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** rule
**MITRE ATT&CK:** T1565.001

The SSM parameter does not define an allowed pattern constraint. Invalid values could be stored without validation.

> **Mitigation:** Define an allowed_pattern to validate parameter values.

### :blue_circle: SSM parameter without allowed pattern

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** rule
**MITRE ATT&CK:** T1565.001

The SSM parameter does not define an allowed pattern constraint. Invalid values could be stored without validation.

> **Mitigation:** Define an allowed_pattern to validate parameter values.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` (runtime)

**Roles:** `module.agent["billing"].module.role.aws_iam_role.this`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `module.agent["billing"].aws_bedrockagentcore_memory.this` | conditional | `module.agent["billing"].module.role.aws_iam_role.this` | 1 | - |

### `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` (runtime)

**Roles:** `module.agent["support"].module.role.aws_iam_role.this`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `module.agent["support"].aws_bedrockagentcore_memory.this` | conditional | `module.agent["support"].module.role.aws_iam_role.this` | 1 | - |

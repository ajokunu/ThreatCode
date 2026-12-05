# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/interpreter_role/plan.json`
- **Scanned resources:** 8
- **Total threats:** 4

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 1 |
| [INFO] | 1 |

## Top risks (4)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Execution role attached to an AgentCore code interpreter | `aws_bedrockagentcore_code_interpreter.warehouse` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.warehouse` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.warehouse` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.analyst` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.warehouse`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:224`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.warehouse`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:224`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.analyst`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.analyst` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `aws_bedrockagentcore_code_interpreter.warehouse`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_code_interpreter.warehouse` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `plan.json:100`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.analyst` (runtime)

**Roles:** `aws_iam_role.analyst`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `interpreter.invoke` | `external:code_interpreter:<unknown:data.aws_iam_policy_document.analyst#0>` | unknown | `aws_iam_role.analyst` | 1 | unknown reach |
| `interpreter.invoke` | `external:code_interpreter:<unknown:data.aws_iam_policy_document.analyst#1>` | unknown | `aws_iam_role.analyst` | 1 | unknown reach |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


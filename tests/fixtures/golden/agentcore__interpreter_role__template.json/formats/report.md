# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 2 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/interpreter_role/template.json`
- **Scanned resources:** 6
- **Total threats:** 5

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [MEDIUM] | 2 |
| [LOW] | 1 |
| [INFO] | 1 |

## Top risks (5)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `AnalystAgentRuntime39057D25` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `WarehouseCredentials2C08DF26` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [MEDIUM] | Execution role attached to an AgentCore code interpreter | `WarehouseInterpreter1BCF0702` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| 4 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `WarehouseCredentials2C08DF26` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [INFO] | AgentCore runtime in PUBLIC network mode | `AnalystAgentRuntime39057D25` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `AnalystAgentRuntime39057D25`

**Severity:** High | **Resource:** `AnalystAgentRuntime39057D25` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:196`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

AnalystAgentRuntime39057D25 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseCredentials2C08DF26, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. AnalystAgentRuntime39057D25 -> WarehouseInterpreter1BCF0702: interpreter.invoke (assume, definite), allowed by bedrock-agentcore:StartCodeInterpreterSession on \<node:WarehouseInterpreter1BCF0702#arn> (statement 0 of AnalystAgentRole85A8FD92#Policies.0.PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on \<node:WarehouseInterpreter1BCF0702#arn> (statement 0 of AnalystAgentRole85A8FD92#Policies.0.PolicyDocument). 2. WarehouseInterpreter1BCF0702 -> WarehouseCredentials2C08DF26: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:WarehouseCredentials2C08DF26#arn> (statement 0 of WarehouseInterpreterRole6CB89783#Policies.0.PolicyDocument).

**Agent path** `843f29fce9e2` (definite, 2 hops): `AnalystAgentRuntime39057D25` -> `WarehouseInterpreter1BCF0702` -> `WarehouseCredentials2C08DF26`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime39057D25` | `WarehouseInterpreter1BCF0702` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `<node:WarehouseInterpreter1BCF0702#arn>`, statement 0 `UseInterpreters` of `AnalystAgentRole85A8FD92#Policies.0.PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `<node:WarehouseInterpreter1BCF0702#arn>`, statement 0 `UseInterpreters` of `AnalystAgentRole85A8FD92#Policies.0.PolicyDocument` |
| 2 | `WarehouseInterpreter1BCF0702` | `WarehouseCredentials2C08DF26` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseCredentials2C08DF26#arn>`, statement 0 `ReadWarehouseCredentials` of `WarehouseInterpreterRole6CB89783#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `WarehouseCredentials2C08DF26`

**Severity:** Medium | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `WarehouseCredentials2C08DF26`

**Severity:** Low | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `AnalystAgentRuntime39057D25`

**Severity:** Info | **Resource:** `AnalystAgentRuntime39057D25` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:196`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `WarehouseInterpreter1BCF0702`

**Severity:** Medium | **Resource:** `WarehouseInterpreter1BCF0702` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `template.json:82`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `AnalystAgentRuntime39057D25` (runtime)

**Roles:** `AnalystAgentRole85A8FD92`, `WarehouseInterpreterRole6CB89783`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `interpreter.invoke` | `WarehouseInterpreter1BCF0702` | definite | `AnalystAgentRole85A8FD92` | 1 | own resource |
| `secrets.read` | `WarehouseCredentials2C08DF26` | definite | `WarehouseInterpreterRole6CB89783` | 2 | `843f29fce9e2` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


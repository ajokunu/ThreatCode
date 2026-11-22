# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 2 |
| :yellow_circle: Medium | 2 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Execution role attached to an AgentCore code interpreter

**Severity:** Medium | **Resource:** `WarehouseInterpreter1BCF0702` | **Source:** rule
**MITRE ATT&CK:** T1552.005, T1059

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** High | **Resource:** `AnalystAgentRuntime39057D25` | **Source:** path
**MITRE ATT&CK:** T1555.006

AnalystAgentRuntime39057D25 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseCredentials2C08DF26, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. AnalystAgentRuntime39057D25 -\> WarehouseInterpreter1BCF0702: interpreter.invoke \(assume, definite\), allowed by bedrock-agentcore:StartCodeInterpreterSession on \<node:WarehouseInterpreter1BCF0702#arn\> \(statement 0 of AnalystAgentRole85A8FD92#Policies.0.PolicyDocument\); bedrock-agentcore:InvokeCodeInterpreter on \<node:WarehouseInterpreter1BCF0702#arn\> \(statement 0 of AnalystAgentRole85A8FD92#Policies.0.PolicyDocument\). 2. WarehouseInterpreter1BCF0702 -\> WarehouseCredentials2C08DF26: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on \<node:WarehouseCredentials2C08DF26#arn\> \(statement 0 of WarehouseInterpreterRole6CB89783#Policies.0.PolicyDocument\).

**Attack path** `843f29fce9e2` (definite, 2 hops): `AnalystAgentRuntime39057D25` -> `WarehouseInterpreter1BCF0702` -> `WarehouseCredentials2C08DF26`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AnalystAgentRuntime39057D25` | `WarehouseInterpreter1BCF0702` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `<node:WarehouseInterpreter1BCF0702#arn>`, statement 0 `UseInterpreters` of `AnalystAgentRole85A8FD92#Policies.0.PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `<node:WarehouseInterpreter1BCF0702#arn>`, statement 0 `UseInterpreters` of `AnalystAgentRole85A8FD92#Policies.0.PolicyDocument` |
| 2 | `WarehouseInterpreter1BCF0702` | `WarehouseCredentials2C08DF26` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseCredentials2C08DF26#arn>`, statement 0 `ReadWarehouseCredentials` of `WarehouseInterpreterRole6CB89783#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `AnalystAgentRuntime39057D25` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `AnalystAgentRuntime39057D25` (runtime)

**Roles:** `AnalystAgentRole85A8FD92`, `WarehouseInterpreterRole6CB89783`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `interpreter.invoke` | `WarehouseInterpreter1BCF0702` | definite | `AnalystAgentRole85A8FD92` | 1 | own resource |
| `secrets.read` | `WarehouseCredentials2C08DF26` | definite | `WarehouseInterpreterRole6CB89783` | 2 | `843f29fce9e2` |

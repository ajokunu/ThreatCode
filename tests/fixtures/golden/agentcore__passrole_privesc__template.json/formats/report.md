# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 4 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/passrole_privesc/template.json`
- **Scanned resources:** 4
- **Total threats:** 7

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [MEDIUM] | 4 |
| [LOW] | 1 |
| [INFO] | 1 |

## Top risks (7)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (interpreter.invoke) | `IntakeAgentRoleBEC156DD` | [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| 2 | [MEDIUM] | Role of an agent holds a grant on a wildcard (iam.pass_role_create) | `IntakeAgentRoleBEC156DD` | [T1548.005](https://attack.mitre.org/techniques/T1548/005/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| 3 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `IntakeAgentRuntime1DE91EDD` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [MEDIUM] | Secrets Manager secret without rotation | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 5 | [MEDIUM] | AgentCore execution role trust policy without source conditions | `LedgerPipelineRole356E1380` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 6 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `LedgerCredentials25B26841` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [INFO] | AgentCore runtime in PUBLIC network mode | `IntakeAgentRuntime1DE91EDD` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (interpreter.invoke) - `IntakeAgentRoleBEC156DD`

**Severity:** High | **Resource:** `IntakeAgentRoleBEC156DD` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE` | **Location:** `template.json:52`

**MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

The role IntakeAgentRoleBEC156DD holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. IntakeAgentRuntime1DE91EDD runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `IntakeAgentRuntime1DE91EDD`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (iam.pass_role_create) - `IntakeAgentRoleBEC156DD`

**Severity:** Medium | **Resource:** `IntakeAgentRoleBEC156DD` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IAM_PASS_ROLE_CREATE` | **Location:** `template.json:52`

**MITRE ATT&CK:** [T1548.005](https://attack.mitre.org/techniques/T1548/005/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/)

The role IntakeAgentRoleBEC156DD holds iam.pass_role_create through a grant that is not confined to named resources: iam:PassRole on arn:\<pseudo:AWS::Partition>:iam::\<pseudo:AWS::AccountId>:role/\* (statement 0 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:CreateCodeInterpreter on \* (statement 1 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument). Create a runtime, a harness, a code interpreter or a browser that runs as a role the cited iam:PassRole grant lets the caller pass, and read that role's credentials from inside it. IntakeAgentRuntime1DE91EDD runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source re...

**Agents that act with this role:** `IntakeAgentRuntime1DE91EDD`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `iam:PassRole` | `arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 0 `PassRoles` |
| `bedrock-agentcore:CreateCodeInterpreter` | `*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 1 `CreateInterpreters` |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `IntakeAgentRoleBEC156DD` | `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Spoofing

### [MEDIUM] AgentCore execution role trust policy without source conditions - `LedgerPipelineRole356E1380`

**Severity:** Medium | **Resource:** `LedgerPipelineRole356E1380` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION` | **Location:** `template.json:14`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `IntakeAgentRuntime1DE91EDD`

**Severity:** Medium | **Resource:** `IntakeAgentRuntime1DE91EDD` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:168`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

IntakeAgentRuntime1DE91EDD is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on LedgerCredentials25B26841, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. IntakeAgentRuntime1DE91EDD -> LedgerPipelineRole356E1380: iam.pass_role_create (assume, conditional), allowed by iam:PassRole on arn:\<pseudo:AWS::Partition>:iam::\<pseudo:AWS::AccountId>:role/\* (statement 0 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:CreateCodeInterpreter on \* (statement 1 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 2 of IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument); sts:AssumeRole (statement 0 of LedgerPipelineRole356E1380#AssumeRolePolicyDocument). 2. LedgerPipelineRole356E1380 -> LedgerCredentials25B26841: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:LedgerCredentials25B26841#arn> (statement 0 of LedgerPipelineRole356E1380#Policies.0.PolicyDocument). It holds if: The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedroc...

**Agent path** `3d83f19db110` (conditional, 2 hops): `IntakeAgentRuntime1DE91EDD` -> `LedgerPipelineRole356E1380` -> `LedgerCredentials25B26841`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `IntakeAgentRuntime1DE91EDD` | `LedgerPipelineRole356E1380` | assume | `iam.pass_role_create` | conditional | `iam:PassRole` on `arn:<pseudo:AWS::Partition>:iam::<pseudo:AWS::AccountId>:role/*`, statement 0 `PassRoles` of `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument`; `bedrock-agentcore:CreateCodeInterpreter` on `*`, statement 1 `CreateInterpreters` of `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument`; `bedrock-agentcore:StartCodeInterpreterSession` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 2 `UseInterpreters` of `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 2 `UseInterpreters` of `IntakeAgentRoleBEC156DD#Policies.0.PolicyDocument`; `sts:AssumeRole`, statement 0 of `LedgerPipelineRole356E1380#AssumeRolePolicyDocument` |
| 2 | `LedgerPipelineRole356E1380` | `LedgerCredentials25B26841` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:LedgerCredentials25B26841#arn>`, statement 0 `ReadLedgerCredentials` of `LedgerPipelineRole356E1380#Policies.0.PolicyDocument` |

The path holds when all of this is true:

- The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source read shows that only some requests need it. (`call-without-bedrock-agentcore-tagresource`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `LedgerCredentials25B26841`

**Severity:** Medium | **Resource:** `LedgerCredentials25B26841` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `LedgerCredentials25B26841`

**Severity:** Low | **Resource:** `LedgerCredentials25B26841` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `IntakeAgentRuntime1DE91EDD`

**Severity:** Info | **Resource:** `IntakeAgentRuntime1DE91EDD` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:168`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `IntakeAgentRuntime1DE91EDD` (runtime)

**Roles:** `IntakeAgentRoleBEC156DD`, `LedgerPipelineRole356E1380`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `iam.pass_role_create` | `IntakeAgentRoleBEC156DD` | conditional | `IntakeAgentRoleBEC156DD` | 1 | own resource |
| `iam.pass_role_create` | `LedgerPipelineRole356E1380` | conditional | `IntakeAgentRoleBEC156DD` | 1 | - |
| `secrets.read` | `LedgerCredentials25B26841` | conditional | `LedgerPipelineRole356E1380` | 2 | `3d83f19db110` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 5 medium, 1 low, 1 info
- **Input:** `tests/fixtures/agentcore/passrole_privesc/plan.json`
- **Scanned resources:** 6
- **Total threats:** 7

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 5 |
| [LOW] | 1 |
| [INFO] | 1 |

## Top risks (7)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Agent reaches a resource that is not its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.intake` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 2 | [MEDIUM] | Role of an agent holds a grant on a wildcard (iam.pass_role_create) | `aws_iam_role.intake` | [T1548.005](https://attack.mitre.org/techniques/T1548/005/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| 3 | [MEDIUM] | Role of an agent holds a grant on a wildcard (interpreter.invoke) | `aws_iam_role.intake` | [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| 4 | [MEDIUM] | AgentCore execution role trust policy without source conditions | `aws_iam_role.pipeline` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 5 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.ledger` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 6 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.ledger` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.intake` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Spoofing

### [MEDIUM] AgentCore execution role trust policy without source conditions - `aws_iam_role.pipeline`

**Severity:** Medium | **Resource:** `aws_iam_role.pipeline` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION` | **Location:** `plan.json:94`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

## Information Disclosure

### [MEDIUM] Agent reaches a resource that is not its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.intake`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.intake is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.ledger, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.intake -> aws_iam_role.pipeline: iam.pass_role_create (assume, conditional), allowed by iam:PassRole on arn:aws:iam::123456789012:role/\* (statement 0 of aws_iam_role_policy.intake#policy); bedrock-agentcore:CreateCodeInterpreter on \* (statement 1 of aws_iam_role_policy.intake#policy); bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy); sts:AssumeRole (statement 0 of aws_iam_role.pipeline#assume_role_policy). 2. aws_iam_role.pipeline -> aws_secretsmanager_secret.ledger: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.ledger#arn> (statement 0 of aws_iam_role_policy.pipeline#policy). It holds if: The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagRes...

**Agent path** `a771f58a657b` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.intake` -> `aws_iam_role.pipeline` -> `aws_secretsmanager_secret.ledger`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.intake` | `aws_iam_role.pipeline` | assume | `iam.pass_role_create` | conditional | `iam:PassRole` on `arn:aws:iam::123456789012:role/*`, statement 0 `PassRoles` of `aws_iam_role_policy.intake#policy`; `bedrock-agentcore:CreateCodeInterpreter` on `*`, statement 1 `CreateInterpreters` of `aws_iam_role_policy.intake#policy`; `bedrock-agentcore:StartCodeInterpreterSession` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 2 `UseInterpreters` of `aws_iam_role_policy.intake#policy`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 2 `UseInterpreters` of `aws_iam_role_policy.intake#policy`; `sts:AssumeRole`, statement 0 of `aws_iam_role.pipeline#assume_role_policy` |
| 2 | `aws_iam_role.pipeline` | `aws_secretsmanager_secret.ledger` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.ledger#arn>`, statement 0 `ReadLedgerCredentials` of `aws_iam_role_policy.pipeline#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.intake#arn`)
- The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source read shows that only some requests need it. (`call-without-bedrock-agentcore-tagresource`)
- The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.intake#name`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- assumed to be the document of data.aws_iam_policy_document.pipeline, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.pipeline`)
- The value is known only after apply and reads aws_secretsmanager_secret.ledger; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.ledger#arn`)
- The value is known only after apply and reads aws_iam_role.pipeline; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.pipeline#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.ledger`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:159`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.ledger`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:159`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.intake`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Role of an agent holds a grant on a wildcard (iam.pass_role_create) - `aws_iam_role.intake`

**Severity:** Medium | **Resource:** `aws_iam_role.intake` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IAM_PASS_ROLE_CREATE` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1548.005](https://attack.mitre.org/techniques/T1548/005/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/)

The role aws_iam_role.intake holds iam.pass_role_create through a grant that is not confined to named resources: iam:PassRole on arn:aws:iam::123456789012:role/\* (statement 0 of aws_iam_role_policy.intake#policy); bedrock-agentcore:CreateCodeInterpreter on \* (statement 1 of aws_iam_role_policy.intake#policy); bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy). Create a runtime, a harness, a code interpreter or a browser that runs as a role the cited iam:PassRole grant lets the caller pass, and read that role's credentials from inside it. aws_bedrockagentcore_agent_runtime.intake runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source read shows that only some requests need it. The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which...

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.intake`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `iam:PassRole` | `arn:aws:iam::123456789012:role/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 0 `PassRoles` |
| `bedrock-agentcore:CreateCodeInterpreter` | `*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 1 `CreateInterpreters` |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (interpreter.invoke) - `aws_iam_role.intake`

**Severity:** Medium | **Resource:** `aws_iam_role.intake` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE` | **Location:** `plan.json:66`

**MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

The role aws_iam_role.intake holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 2 of aws_iam_role_policy.intake#policy). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. aws_bedrockagentcore_agent_runtime.intake runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.intake`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.intake` (runtime)

**Roles:** `aws_iam_role.intake`, `aws_iam_role.pipeline`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `iam.pass_role_create` | `aws_iam_role.intake` | conditional | `aws_iam_role.intake` | 1 | own resource |
| `iam.pass_role_create` | `aws_iam_role.pipeline` | conditional | `aws_iam_role.intake` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | conditional | `aws_iam_role.pipeline` | 2 | `a771f58a657b` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


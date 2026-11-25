# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 11
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 8 |
| :blue_circle: Low | 1 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Role of an agent holds a grant on a wildcard \(iam.pass_role_create\)

**Severity:** Medium | **Resource:** `aws_iam_role.intake` | **Source:** path
**MITRE ATT&CK:** T1548.005, T1098.003

The role aws_iam_role.intake holds iam.pass_role_create through a grant that is not confined to named resources: iam:PassRole on arn:aws:iam::123456789012:role/* \(statement 0 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:CreateCodeInterpreter on * \(statement 1 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\). Create a runtime, a harness, a code interpreter or a browser that runs as a role the cited iam:PassRole grant lets the caller pass, and read that role's credentials from inside it. aws_bedrockagentcore_agent_runtime.intake runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source read shows that only some requests need it. The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.intake`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `iam:PassRole` | `arn:aws:iam::123456789012:role/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 0 `PassRoles` |
| `bedrock-agentcore:CreateCodeInterpreter` | `*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 1 `CreateInterpreters` |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(interpreter.invoke\)

**Severity:** Medium | **Resource:** `aws_iam_role.intake` | **Source:** path
**MITRE ATT&CK:** T1059, T1552.005

The role aws_iam_role.intake holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. aws_bedrockagentcore_agent_runtime.intake runs as this role, so an attacker who controls it can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.intake`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.intake` | `aws_iam_role_policy.intake#policy` | 2 `UseInterpreters` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.intake is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.ledger, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.intake -\> aws_iam_role.pipeline: iam.pass_role_create \(assume, conditional\), allowed by iam:PassRole on arn:aws:iam::123456789012:role/* \(statement 0 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:CreateCodeInterpreter on * \(statement 1 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 2 of aws_iam_role_policy.intake#policy\); sts:AssumeRole \(statement 0 of aws_iam_role.pipeline#assume_role_policy\). 2. aws_iam_role.pipeline -\> aws_secretsmanager_secret.ledger: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.ledger#arn\> \(statement 0 of aws_iam_role_policy.pipeline#policy\). It holds if: The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the ARN of that resource, which a plan cannot show. The call is accepted without bedrock-agentcore:TagResource. The service reference lists bedrock-agentcore:TagResource for the operation CreateAgentRuntime and CreateAgentRuntimeEndpoint and CreateBrowser and CreateCodeInterpreter and CreateHarness and CreateWorkloadIdentity as well, and no source read shows that only some requests need it. The value is known only after apply and reads aws_iam_role.intake; it is taken to be exactly the name of that resource, which a plan cannot show. The account the input is deployed to is taken to be 123456789012, which the policy writes out. The region the input is deployed to is taken to be us-east-1, which the policy writes out. assumed to be the document of data.aws_iam_policy_document.pipeline, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_secretsmanager_secret.ledger; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.pipeline; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `a771f58a657b` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.intake` -> `aws_iam_role.pipeline` -> `aws_secretsmanager_secret.ledger`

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

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Spoofing

### :yellow_circle: AgentCore execution role trust policy without source conditions

**Severity:** Medium | **Resource:** `aws_iam_role.pipeline` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.intake \(private zone\) to aws_iam_role_policy.intake \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.intake` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.intake \(private zone\) to aws_iam_role.intake \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.pipeline` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.pipeline \(management zone\) to aws_secretsmanager_secret.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.intake` (runtime)

**Roles:** `aws_iam_role.intake`, `aws_iam_role.pipeline`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `iam.pass_role_create` | `aws_iam_role.intake` | conditional | `aws_iam_role.intake` | 1 | own resource |
| `iam.pass_role_create` | `aws_iam_role.pipeline` | conditional | `aws_iam_role.intake` | 1 | - |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | conditional | `aws_iam_role.pipeline` | 2 | `a771f58a657b` |

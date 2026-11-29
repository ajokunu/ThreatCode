# ThreatCode Threat Model Report

**Scanned resources:** 13
**Total threats:** 33
**Timestamp:** 2026-01-01T00:00:00+00:00
**Not evaluated:** 1 role not evaluated in full: the answer lies outside the input, so what is reported for them is a lower bound. See "Not evaluated" below.

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 20 |
| :blue_circle: Low | 9 |
| :white_circle: Info | 3 |

## Elevation Of Privilege

### :yellow_circle: Execution role attached to an AgentCore code interpreter

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_code_interpreter.reports` | **Source:** rule
**MITRE ATT&CK:** T1552.005, T1059

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

### :yellow_circle: One execution role shared by several AgentCore resources

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** rule
**MITRE ATT&CK:** T1078.004

Two or more AgentCore resources run as this role. The role has to hold what each of them needs, so an attacker who controls one agent, or who can run code in one code interpreter that uses the role, gets the permissions that were granted for all the others.

> **Mitigation:** Give each runtime, harness, gateway, code interpreter and browser its own role, scoped to its own resources, and pin each role to its resource with an aws:SourceArn condition in the trust policy.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(interpreter.invoke\)

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** path
**MITRE ATT&CK:** T1059, T1552.005

The role aws_iam_role.agent holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 4 `BedrockAgentCoreCodeInterpreter` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 4 `BedrockAgentCoreCodeInterpreter` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(memory.read\)

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** path
**MITRE ATT&CK:** T1213

The role aws_iam_role.agent holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). Read the conversations and the extracted records another agent keeps. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :yellow_circle: Role of an agent holds a grant on a wildcard \(memory.write\)

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** path
**MITRE ATT&CK:** T1565.001

The role aws_iam_role.agent holds memory.write through a grant that is not confined to named resources: bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:CreateEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

### :blue_circle: Role of an agent holds a grant on a wildcard \(image.pull\)

**Severity:** Low | **Resource:** `aws_iam_role.agent` | **Source:** path
**MITRE ATT&CK:** T1530

The role aws_iam_role.agent holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetAuthorizationToken on * \(statement 1 of aws_iam_role_policy.agent#policy\). Pull another agent's container image, with its code and whatever is baked in. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:aws:ecr:us-east-1:123456789012:repository/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 1 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### :blue_circle: Role of an agent holds a grant on a wildcard \(runtime.invoke\)

**Severity:** Low | **Resource:** `aws_iam_role.agent` | **Source:** path
**MITRE ATT&CK:** T1078.004

The role aws_iam_role.agent holds runtime.invoke through a grant that is not confined to named resources: bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/* \(statement 2 of aws_iam_role_policy.agent#policy\). Invoke another agent's runtime, which then acts on input the caller chose. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:InvokeAgentRuntime` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 2 `BedrockAgentCoreRuntime` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :yellow_circle: Agent reaches a resource that may not be its own \(memory.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** path
**MITRE ATT&CK:** T1213

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on aws_bedrockagentcore_memory.support, which may not be its own. Read the conversations and the extracted records another agent keeps. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -\> aws_bedrockagentcore_memory.support: memory.read \(access, conditional\), allowed by bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `da0014aedfd9` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_memory.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_memory.support` | access | `memory.read` | conditional | `bedrock-agentcore:GetEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that may not be its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.warehouse, which may not be its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -\> aws_bedrockagentcore_code_interpreter.reports: interpreter.invoke \(assume, conditional\), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\). 2. aws_bedrockagentcore_code_interpreter.reports -\> aws_secretsmanager_secret.warehouse: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.warehouse#arn\> \(statement 0 of aws_iam_role_policy.reports_interpreter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out. The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `ad9604ee6621` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_code_interpreter.reports` -> `aws_secretsmanager_secret.warehouse`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_code_interpreter.reports` | assume | `interpreter.invoke` | conditional | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy` |
| 2 | `aws_bedrockagentcore_code_interpreter.reports` | `aws_secretsmanager_secret.warehouse` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.warehouse#arn>`, statement 0 `ReadWarehouseCredentials` of `aws_iam_role_policy.reports_interpreter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. (`aws_secretsmanager_secret.warehouse`)
- assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.reports_interpreter`)
- The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.warehouse#arn`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that may not be its own \(memory.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1213

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on aws_bedrockagentcore_memory.billing, which may not be its own. Read the conversations and the extracted records another agent keeps. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_bedrockagentcore_memory.billing: memory.read \(access, conditional\), allowed by bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `080d1353b42a` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_memory.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_memory.billing` | access | `memory.read` | conditional | `bedrock-agentcore:GetEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that may not be its own \(secrets.read\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.warehouse, which may not be its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_bedrockagentcore_code_interpreter.reports: interpreter.invoke \(assume, conditional\), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/* \(statement 4 of aws_iam_role_policy.agent#policy\). 2. aws_bedrockagentcore_code_interpreter.reports -\> aws_secretsmanager_secret.warehouse: secrets.read \(access, conditional\), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.warehouse#arn\> \(statement 0 of aws_iam_role_policy.reports_interpreter#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out. The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show.

**Attack path** `d21954dd50d9` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_code_interpreter.reports` -> `aws_secretsmanager_secret.warehouse`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_code_interpreter.reports` | assume | `interpreter.invoke` | conditional | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy` |
| 2 | `aws_bedrockagentcore_code_interpreter.reports` | `aws_secretsmanager_secret.warehouse` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.warehouse#arn>`, statement 0 `ReadWarehouseCredentials` of `aws_iam_role_policy.reports_interpreter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. (`aws_secretsmanager_secret.warehouse`)
- assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.reports_interpreter`)
- The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.warehouse#arn`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.billing` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :blue_circle: AgentCore memory not encrypted with a customer managed key

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.support` | **Source:** rule
**MITRE ATT&CK:** T1530

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### :blue_circle: Agent reaches a resource that may not be its own \(image.pull\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.support, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -\> aws_ecr_repository.support: image.pull \(access, conditional\), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetAuthorizationToken on * \(statement 1 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `74a59516b8df` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_ecr_repository.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_ecr_repository.support` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that may not be its own \(image.pull\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1530

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.billing, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_ecr_repository.billing: image.pull \(access, conditional\), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/* \(statement 0 of aws_iam_role_policy.agent#policy\); ecr:GetAuthorizationToken on * \(statement 1 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `af6de2189922` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_ecr_repository.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_ecr_repository.billing` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: Role of an agent could not be evaluated in full

**Severity:** Info | **Resource:** `aws_iam_role.agent` | **Source:** path

What the role aws_iam_role.agent allows could not be worked out in full: boundary opaque \(the permissions boundary aws_iam_policy.agent_boundary#policy rests on an assumption, so what it leaves out is not certain to be denied\). What is reported about the agents that act with it is a lower bound, and the absence of a path through it says nothing.

| Not evaluated | Reason | Detail |
| --- | --- | --- |
| `aws_iam_role.agent` | boundary opaque | the permissions boundary aws_iam_policy.agent_boundary#policy rests on an assumption, so what it leaves out is not certain to be denied |

> **Mitigation:** Give the scanner the policies it could not read: write them into the same input, attach AWS managed policies whose documents are known, or scan the plan after the values it lacks are known.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.billing \(private zone\) to aws_iam_role_policy.agent \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.billing \(private zone\) to aws_bedrockagentcore_memory.billing \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.billing \(private zone\) to aws_iam_role.agent \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.support \(private zone\) to aws_iam_role_policy.agent \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> data

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.support \(private zone\) to aws_bedrockagentcore_memory.support \(data zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.support \(private zone\) to aws_iam_role.agent \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_code_interpreter.reports` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_code_interpreter.reports \(private zone\) to aws_iam_role.reports_interpreter \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.reports_interpreter` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.reports_interpreter \(management zone\) to aws_secretsmanager_secret.warehouse \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Agent reaches a resource that may not be its own \(memory.write\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** path
**MITRE ATT&CK:** T1565.001

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on aws_bedrockagentcore_memory.support, which may not be its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -\> aws_bedrockagentcore_memory.support: memory.write \(influence, conditional\), allowed by bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `fce6d0e70fa3` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_memory.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_memory.support` | influence | `memory.write` | conditional | `bedrock-agentcore:CreateEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Agent reaches a resource that may not be its own \(memory.write\)

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1565.001

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on aws_bedrockagentcore_memory.billing, which may not be its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_bedrockagentcore_memory.billing: memory.write \(influence, conditional\), allowed by bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/* \(statement 3 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `8f329e4eb3c7` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_memory.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_memory.billing` | influence | `memory.write` | conditional | `bedrock-agentcore:CreateEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(runtime.invoke\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** path
**MITRE ATT&CK:** T1078.004

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on aws_bedrockagentcore_agent_runtime.support, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -\> aws_bedrockagentcore_agent_runtime.support: runtime.invoke \(influence, conditional\), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/* \(statement 2 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `8d6058582433` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_agent_runtime.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_agent_runtime.support` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: Agent reaches a resource that is not its own \(runtime.invoke\)

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** path
**MITRE ATT&CK:** T1078.004

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on aws_bedrockagentcore_agent_runtime.billing, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. aws_bedrockagentcore_agent_runtime.support -\> aws_bedrockagentcore_agent_runtime.billing: runtime.invoke \(influence, conditional\), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/* \(statement 2 of aws_iam_role_policy.agent#policy\). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The permissions boundary of the role has to allow the request as well, and it could not be read. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Attack path** `6730c635b3cc` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_agent_runtime.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_agent_runtime.billing` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The permissions boundary of the role has to allow the request as well, and it could not be read. (`aws_iam_role.agent#permissions_boundary`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.billing` (runtime)

**Roles:** `aws_iam_role.agent`, `aws_iam_role.reports_interpreter`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.agent` | 1 | `74a59516b8df`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. |
| `interpreter.invoke` | `aws_bedrockagentcore_code_interpreter.reports` | conditional | `aws_iam_role.agent` | 1 | -; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_code_interpreter.reports states a name that value could be, so whether aws_bedrockagentcore_code_interpreter.reports is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.read` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | `da0014aedfd9`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. |
| `memory.write` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | `fce6d0e70fa3`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.support` | conditional | `aws_iam_role.agent` | 1 | `8d6058582433` |
| `secrets.read` | `aws_secretsmanager_secret.warehouse` | conditional | `aws_iam_role.reports_interpreter` | 2 | `ad9604ee6621`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. |

**Not evaluated in full.** What is listed for this agent is a lower bound.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.agent` | role | boundary opaque | the permissions boundary aws_iam_policy.agent_boundary#policy rests on an assumption, so what it leaves out is not certain to be denied |

### `aws_bedrockagentcore_agent_runtime.support` (runtime)

**Roles:** `aws_iam_role.agent`, `aws_iam_role.reports_interpreter`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.billing` | conditional | `aws_iam_role.agent` | 1 | `af6de2189922`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `interpreter.invoke` | `aws_bedrockagentcore_code_interpreter.reports` | conditional | `aws_iam_role.agent` | 1 | -; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_code_interpreter.reports states a name that value could be, so whether aws_bedrockagentcore_code_interpreter.reports is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | `080d1353b42a`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | `8f329e4eb3c7`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. |
| `memory.write` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.billing` | conditional | `aws_iam_role.agent` | 1 | `6730c635b3cc` |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `secrets.read` | `aws_secretsmanager_secret.warehouse` | conditional | `aws_iam_role.reports_interpreter` | 2 | `d21954dd50d9`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known \(known only after apply; the plan JSON records what the expression refers to, not its text\), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. |

**Not evaluated in full.** What is listed for this agent is a lower bound.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.agent` | role | boundary opaque | the permissions boundary aws_iam_policy.agent_boundary#policy rests on an assumption, so what it leaves out is not certain to be denied |

## Not evaluated

These resources and roles were not evaluated, in whole or in part. The absence of a finding on them says nothing about what they allow.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.agent` | role | boundary opaque | the permissions boundary aws_iam_policy.agent_boundary#policy rests on an assumption, so what it leaves out is not certain to be denied |

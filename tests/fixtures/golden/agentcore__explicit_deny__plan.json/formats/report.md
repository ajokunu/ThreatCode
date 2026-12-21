# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 14 medium, 11 low, 2 info
- **Input:** `tests/fixtures/agentcore/explicit_deny/plan.json`
- **Scanned resources:** 13
- **Total threats:** 27

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 14 |
| [LOW] | 11 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Agent reaches a resource that may not be its own (memory.read) | `aws_bedrockagentcore_agent_runtime.billing` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 2 | [MEDIUM] | Agent reaches a resource that may not be its own (memory.write) | `aws_bedrockagentcore_agent_runtime.billing` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 3 | [MEDIUM] | Agent reaches a resource that may not be its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.billing` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 4 | [MEDIUM] | Agent reaches a resource that may not be its own (memory.read) | `aws_bedrockagentcore_agent_runtime.support` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 5 | [MEDIUM] | Agent reaches a resource that may not be its own (memory.write) | `aws_bedrockagentcore_agent_runtime.support` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 6 | [MEDIUM] | Agent reaches a resource that may not be its own (secrets.read) | `aws_bedrockagentcore_agent_runtime.support` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [MEDIUM] | Execution role attached to an AgentCore code interpreter | `aws_bedrockagentcore_code_interpreter.reports` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/) |
| 8 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.billing` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 9 | [MEDIUM] | ECR repository allows image tags to be overwritten | `aws_ecr_repository.support` | [T1525](https://attack.mitre.org/techniques/T1525/) |
| 10 | [MEDIUM] | One execution role shared by several AgentCore resources | `aws_iam_role.agent` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Tampering

### [MEDIUM] Agent reaches a resource that may not be its own (memory.write) - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on aws_bedrockagentcore_memory.support, which may not be its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -> aws_bedrockagentcore_memory.support: memory.write (influence, conditional), allowed by bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `fce6d0e70fa3` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_memory.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_memory.support` | influence | `memory.write` | conditional | `bedrock-agentcore:CreateEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that may not be its own (memory.write) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on aws_bedrockagentcore_memory.billing, which may not be its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_bedrockagentcore_memory.billing: memory.write (influence, conditional), allowed by bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `8f329e4eb3c7` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_memory.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_memory.billing` | influence | `memory.write` | conditional | `bedrock-agentcore:CreateEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.billing`

**Severity:** Medium | **Resource:** `aws_ecr_repository.billing` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:207`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `aws_ecr_repository.support`

**Severity:** Medium | **Resource:** `aws_ecr_repository.support` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `plan.json:238`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on aws_bedrockagentcore_agent_runtime.support, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -> aws_bedrockagentcore_agent_runtime.support: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/\* (statement 2 of aws_iam_role_policy.agent#policy); bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/\* (statement 2 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. A Deny statement may apply to the request. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `8d6058582433` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_agent_runtime.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_agent_runtime.support` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `aws_iam_role_policy.agent#policy`; `bedrock-agentcore:InvokeAgentRuntime` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- A Deny statement may apply to the request. (`aws_iam_role_policy.support_invoke_guard#policy.Statement.0`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on aws_bedrockagentcore_agent_runtime.billing, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_bedrockagentcore_agent_runtime.billing: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/\* (statement 2 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `6730c635b3cc` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_agent_runtime.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_agent_runtime.billing` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

## Information Disclosure

### [MEDIUM] Agent reaches a resource that may not be its own (memory.read) - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on aws_bedrockagentcore_memory.support, which may not be its own. Read the conversations and the extracted records another agent keeps. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -> aws_bedrockagentcore_memory.support: memory.read (access, conditional), allowed by bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `da0014aedfd9` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_memory.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_memory.support` | access | `memory.read` | conditional | `bedrock-agentcore:GetEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that may not be its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.warehouse, which may not be its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -> aws_bedrockagentcore_code_interpreter.reports: interpreter.invoke (assume, conditional), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy). 2. aws_bedrockagentcore_code_interpreter.reports -> aws_secretsmanager_secret.warehouse: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.warehouse#arn> (statement 0 of aws_iam_role_policy.reports_interpreter#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the pol...

**Agent path** `ad9604ee6621` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_bedrockagentcore_code_interpreter.reports` -> `aws_secretsmanager_secret.warehouse`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_bedrockagentcore_code_interpreter.reports` | assume | `interpreter.invoke` | conditional | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy` |
| 2 | `aws_bedrockagentcore_code_interpreter.reports` | `aws_secretsmanager_secret.warehouse` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.warehouse#arn>`, statement 0 `ReadWarehouseCredentials` of `aws_iam_role_policy.reports_interpreter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. (`aws_secretsmanager_secret.warehouse`)
- assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.reports_interpreter`)
- The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.warehouse#arn`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that may not be its own (memory.read) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on aws_bedrockagentcore_memory.billing, which may not be its own. Read the conversations and the extracted records another agent keeps. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_bedrockagentcore_memory.billing: memory.read (access, conditional), allowed by bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the policy writes out.

**Agent path** `080d1353b42a` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_memory.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_memory.billing` | access | `memory.read` | conditional | `bedrock-agentcore:GetEvent` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*`, statement 3 `BedrockAgentCoreMemory` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. (`aws_bedrockagentcore_memory.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that may not be its own (secrets.read) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.warehouse, which may not be its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_bedrockagentcore_code_interpreter.reports: interpreter.invoke (assume, conditional), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy). 2. aws_bedrockagentcore_code_interpreter.reports -> aws_secretsmanager_secret.warehouse: secrets.read (access, conditional), allowed by secretsmanager:GetSecretValue on \<node:aws_secretsmanager_secret.warehouse#arn> (statement 0 of aws_iam_role_policy.reports_interpreter#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. The region the input is deployed to is taken to be us-east-1, which the policy writes out. The account the input is deployed to is taken to be 123456789012, which the pol...

**Agent path** `d21954dd50d9` (conditional, 2 hops): `aws_bedrockagentcore_agent_runtime.support` -> `aws_bedrockagentcore_code_interpreter.reports` -> `aws_secretsmanager_secret.warehouse`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_bedrockagentcore_code_interpreter.reports` | assume | `interpreter.invoke` | conditional | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `aws_iam_role_policy.agent#policy` |
| 2 | `aws_bedrockagentcore_code_interpreter.reports` | `aws_secretsmanager_secret.warehouse` | access | `secrets.read` | conditional | `secretsmanager:GetSecretValue` on `<node:aws_secretsmanager_secret.warehouse#arn>`, statement 0 `ReadWarehouseCredentials` of `aws_iam_role_policy.reports_interpreter#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. (`aws_secretsmanager_secret.warehouse`)
- assumed to be the document of data.aws_iam_policy_document.reports_interpreter, unchanged: the plan records that the attribute reads this data source, not the expression, so a function applied to the document or a different instance of the data source cannot be ruled out (`data.aws_iam_policy_document.reports_interpreter`)
- The value is known only after apply and reads aws_secretsmanager_secret.warehouse; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_secretsmanager_secret.warehouse#arn`)
- The value is known only after apply and reads aws_iam_role.reports_interpreter; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.reports_interpreter#name`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.warehouse`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.warehouse` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:380`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] Agent reaches a resource that may not be its own (image.pull) - `aws_bedrockagentcore_agent_runtime.billing`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.billing` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.billing is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.support, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.billing -> aws_ecr_repository.support: image.pull (access, conditional), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.agent#policy); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.agent#policy); ecr:GetAuthorizationToken on \* (statement 1 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of th...

**Agent path** `74a59516b8df` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.billing` -> `aws_ecr_repository.support`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.billing` | `aws_ecr_repository.support` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.support`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] Agent reaches a resource that may not be its own (image.pull) - `aws_bedrockagentcore_agent_runtime.support`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_agent_runtime.support` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `plan.json:65`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

aws_bedrockagentcore_agent_runtime.support is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on aws_ecr_repository.billing, which may not be its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. aws_bedrockagentcore_agent_runtime.support -> aws_ecr_repository.billing: image.pull (access, conditional), allowed by ecr:BatchGetImage on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.agent#policy); ecr:GetDownloadUrlForLayer on arn:aws:ecr:us-east-1:123456789012:repository/\* (statement 0 of aws_iam_role_policy.agent#policy); ecr:GetAuthorizationToken on \* (statement 1 of aws_iam_role_policy.agent#policy). It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of th...

**Agent path** `af6de2189922` (conditional, 1 hop): `aws_bedrockagentcore_agent_runtime.support` -> `aws_ecr_repository.billing`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.support` | `aws_ecr_repository.billing` | access | `image.pull` | conditional | `ecr:BatchGetImage` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetDownloadUrlForLayer` on `arn:aws:ecr:us-east-1:123456789012:repository/*`, statement 0 `ECRImageAccess` of `aws_iam_role_policy.agent#policy`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `aws_iam_role_policy.agent#policy` |

The path holds when all of this is true:

- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the ARN of that resource, which a plan cannot show. (`node:aws_iam_role.agent#arn`)
- The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. (`aws_ecr_repository.billing`)
- The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show. (`node:aws_iam_role.agent#name`)
- The region the input is deployed to is taken to be us-east-1, which the policy writes out. (`pseudo:AWS::Region`)
- The account the input is deployed to is taken to be 123456789012, which the policy writes out. (`pseudo:AWS::AccountId`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `aws_bedrockagentcore_code_interpreter.reports`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_code_interpreter.reports` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `plan.json:123`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

### [MEDIUM] One execution role shared by several AgentCore resources - `aws_iam_role.agent`

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_SHARED` | **Location:** `plan.json:269`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

Two or more AgentCore resources run as this role. The role has to hold what each of them needs, so an attacker who controls one agent, or who can run code in one code interpreter that uses the role, gets the permissions that were granted for all the others.

> **Mitigation:** Give each runtime, harness, gateway, code interpreter and browser its own role, scoped to its own resources, and pin each role to its resource with an aws:SourceArn condition in the trust policy.

### [MEDIUM] Role of an agent holds a grant on a wildcard (interpreter.invoke) - `aws_iam_role.agent`

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE` | **Location:** `plan.json:269`

**MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

The role aws_iam_role.agent holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy); bedrock-agentcore:InvokeCodeInterpreter on arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/\* (statement 4 of aws_iam_role_policy.agent#policy). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 4 `BedrockAgentCoreCodeInterpreter` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 4 `BedrockAgentCoreCodeInterpreter` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (memory.read) - `aws_iam_role.agent`

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_READ` | **Location:** `plan.json:269`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

The role aws_iam_role.agent holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). Read the conversations and the extracted records another agent keeps. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Role of an agent holds a grant on a wildcard (memory.write) - `aws_iam_role.agent`

**Severity:** Medium | **Resource:** `aws_iam_role.agent` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_WRITE` | **Location:** `plan.json:269`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

The role aws_iam_role.agent holds memory.write through a grant that is not confined to named resources: bedrock-agentcore:CreateEvent on arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/\* (statement 3 of aws_iam_role_policy.agent#policy). Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. aws_bedrockagentcore_agent_runtime.billing, aws_bedrockagentcore_agent_runtime.support run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The value is known only after apply and reads aws_iam_role.agent; it is taken to be exactly the name of that resource, which a plan cannot show.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.billing`, `aws_bedrockagentcore_agent_runtime.support`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:CreateEvent` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*` | `aws_iam_role.agent` | `aws_iam_role_policy.agent#policy` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.billing` (runtime)

**Roles:** `aws_iam_role.agent`, `aws_iam_role.reports_interpreter`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.agent` | 1 | `74a59516b8df`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.support states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.support as well, so whether aws_ecr_repository.support is the agent's own cannot be told, and it is taken not to be. |
| `interpreter.invoke` | `aws_bedrockagentcore_code_interpreter.reports` | conditional | `aws_iam_role.agent` | 1 | -; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_code_interpreter.reports states a name that value could be, so whether aws_bedrockagentcore_code_interpreter.reports is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.read` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | `da0014aedfd9`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. |
| `memory.write` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | `fce6d0e70fa3`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.support states a name that value could be, so whether aws_bedrockagentcore_memory.support is the agent's own cannot be told, and it is taken not to be. |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.billing` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.support` | conditional | `aws_iam_role.agent` | 1 | `8d6058582433` |
| `secrets.read` | `aws_secretsmanager_secret.warehouse` | conditional | `aws_iam_role.reports_interpreter` | 2 | `ad9604ee6621`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.billing holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. |

### `aws_bedrockagentcore_agent_runtime.support` (runtime)

**Roles:** `aws_iam_role.agent`, `aws_iam_role.reports_interpreter`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `aws_ecr_repository.billing` | conditional | `aws_iam_role.agent` | 1 | `af6de2189922`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_ecr_repository.billing states a name that value could be, and the value of its container URI, which the input does not state either, could be an identifier of aws_ecr_repository.billing as well, so whether aws_ecr_repository.billing is the agent's own cannot be told, and it is taken not to be. |
| `image.pull` | `aws_ecr_repository.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `interpreter.invoke` | `aws_bedrockagentcore_code_interpreter.reports` | conditional | `aws_iam_role.agent` | 1 | -; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_code_interpreter.reports states a name that value could be, so whether aws_bedrockagentcore_code_interpreter.reports is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | `080d1353b42a`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. |
| `memory.read` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.billing` | conditional | `aws_iam_role.agent` | 1 | `8f329e4eb3c7`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_bedrockagentcore_memory.billing states a name that value could be, so whether aws_bedrockagentcore_memory.billing is the agent's own cannot be told, and it is taken not to be. |
| `memory.write` | `aws_bedrockagentcore_memory.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.billing` | conditional | `aws_iam_role.agent` | 1 | `6730c635b3cc` |
| `runtime.invoke` | `aws_bedrockagentcore_agent_runtime.support` | conditional | `aws_iam_role.agent` | 1 | own resource |
| `secrets.read` | `aws_secretsmanager_secret.warehouse` | conditional | `aws_iam_role.reports_interpreter` | 2 | `d21954dd50d9`; The environment variable MEMORY_ID of aws_bedrockagentcore_agent_runtime.support holds a value which is not known (known only after apply; the plan JSON records what the expression refers to, not its text), and aws_secretsmanager_secret.warehouse states a name that value could be, so whether aws_secretsmanager_secret.warehouse is the agent's own cannot be told, and it is taken not to be. |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.

_9 more threats omitted to keep this report under 60,000 characters; see the full report artifact._

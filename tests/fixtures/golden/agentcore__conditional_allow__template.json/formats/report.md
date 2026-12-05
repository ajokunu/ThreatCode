# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 9 high, 8 medium, 8 low, 2 info
- **Input:** `tests/fixtures/agentcore/conditional_allow/template.json`
- **Scanned resources:** 11
- **Total threats:** 27

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 9 |
| [MEDIUM] | 8 |
| [LOW] | 8 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (interpreter.invoke) | `AgentRoleF4A42D6B` | [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| 2 | [HIGH] | Role of an agent holds a grant on a wildcard (memory.read) | `AgentRoleF4A42D6B` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 3 | [HIGH] | Role of an agent holds a grant on a wildcard (memory.write) | `AgentRoleF4A42D6B` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 4 | [HIGH] | Agent reaches a resource that is not its own (memory.read) | `BillingAgentRuntimeB8EACD0B` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 5 | [HIGH] | Agent reaches a resource that is not its own (memory.write) | `BillingAgentRuntimeB8EACD0B` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 6 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `BillingAgentRuntimeB8EACD0B` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [HIGH] | Agent reaches a resource that is not its own (memory.read) | `SupportAgentRuntime36676EF7` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 8 | [HIGH] | Agent reaches a resource that is not its own (memory.write) | `SupportAgentRuntime36676EF7` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 9 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `SupportAgentRuntime36676EF7` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 10 | [MEDIUM] | One execution role shared by several AgentCore resources | `AgentRoleF4A42D6B` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Tampering

### [HIGH] Agent reaches a resource that is not its own (memory.write) - `BillingAgentRuntimeB8EACD0B`

**Severity:** High | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

BillingAgentRuntimeB8EACD0B is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on SupportAgentMemory5357D50E, which is not its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. BillingAgentRuntimeB8EACD0B -> SupportAgentMemory5357D50E: memory.write (influence, definite), allowed by bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `2d3a4ca49e22` (definite, 1 hop): `BillingAgentRuntimeB8EACD0B` -> `SupportAgentMemory5357D50E`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingAgentRuntimeB8EACD0B` | `SupportAgentMemory5357D50E` | influence | `memory.write` | definite | `bedrock-agentcore:CreateEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (memory.write) - `SupportAgentRuntime36676EF7`

**Severity:** High | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

SupportAgentRuntime36676EF7 is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on BillingAgentMemory6452B1E3, which is not its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. SupportAgentRuntime36676EF7 -> BillingAgentMemory6452B1E3: memory.write (influence, definite), allowed by bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `39f55f36bb89` (definite, 1 hop): `SupportAgentRuntime36676EF7` -> `BillingAgentMemory6452B1E3`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportAgentRuntime36676EF7` | `BillingAgentMemory6452B1E3` | influence | `memory.write` | definite | `bedrock-agentcore:CreateEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] ECR repository allows image tags to be overwritten - `BillingAgentRepositoryFD0FC6CB`

**Severity:** Medium | **Resource:** `BillingAgentRepositoryFD0FC6CB` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `SupportAgentRepository8AE66C91`

**Severity:** Medium | **Resource:** `SupportAgentRepository8AE66C91` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.json:13`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `BillingAgentRepositoryFD0FC6CB`

**Severity:** Low | **Resource:** `BillingAgentRepositoryFD0FC6CB` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:4`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `BillingAgentRuntimeB8EACD0B`

**Severity:** Low | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

BillingAgentRuntimeB8EACD0B is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on SupportAgentRuntime36676EF7, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. BillingAgentRuntimeB8EACD0B -> SupportAgentRuntime36676EF7: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agent path** `58e284f6fef4` (conditional, 1 hop): `BillingAgentRuntimeB8EACD0B` -> `SupportAgentRuntime36676EF7`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingAgentRuntimeB8EACD0B` | `SupportAgentRuntime36676EF7` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

The path holds when all of this is true:

- The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated. (`AgentRoleDefaultPolicy1027F5D2#PolicyDocument.Statement.2`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] ECR repository does not scan images on push - `SupportAgentRepository8AE66C91`

**Severity:** Low | **Resource:** `SupportAgentRepository8AE66C91` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.json:13`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `SupportAgentRuntime36676EF7`

**Severity:** Low | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

SupportAgentRuntime36676EF7 is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on BillingAgentRuntimeB8EACD0B, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. SupportAgentRuntime36676EF7 -> BillingAgentRuntimeB8EACD0B: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agent path** `4e5a2a285275` (conditional, 1 hop): `SupportAgentRuntime36676EF7` -> `BillingAgentRuntimeB8EACD0B`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportAgentRuntime36676EF7` | `BillingAgentRuntimeB8EACD0B` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

The path holds when all of this is true:

- The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated. (`AgentRoleDefaultPolicy1027F5D2#PolicyDocument.Statement.2`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (memory.read) - `BillingAgentRuntimeB8EACD0B`

**Severity:** High | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

BillingAgentRuntimeB8EACD0B is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on SupportAgentMemory5357D50E, which is not its own. Read the conversations and the extracted records another agent keeps. Hops: 1. BillingAgentRuntimeB8EACD0B -> SupportAgentMemory5357D50E: memory.read (access, definite), allowed by bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `7d5a223d2e1c` (definite, 1 hop): `BillingAgentRuntimeB8EACD0B` -> `SupportAgentMemory5357D50E`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingAgentRuntimeB8EACD0B` | `SupportAgentMemory5357D50E` | access | `memory.read` | definite | `bedrock-agentcore:GetEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `BillingAgentRuntimeB8EACD0B`

**Severity:** High | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

BillingAgentRuntimeB8EACD0B is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseCredentials2C08DF26, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. BillingAgentRuntimeB8EACD0B -> ReportsInterpreterBB854230: interpreter.invoke (assume, definite), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). 2. ReportsInterpreterBB854230 -> WarehouseCredentials2C08DF26: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:WarehouseCredentials2C08DF26#arn> (statement 0 of ReportsInterpreterRole1BD71753#Policies.0.PolicyDocument).

**Agent path** `39ca5bed203f` (definite, 2 hops): `BillingAgentRuntimeB8EACD0B` -> `ReportsInterpreterBB854230` -> `WarehouseCredentials2C08DF26`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingAgentRuntimeB8EACD0B` | `ReportsInterpreterBB854230` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |
| 2 | `ReportsInterpreterBB854230` | `WarehouseCredentials2C08DF26` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseCredentials2C08DF26#arn>`, statement 0 `ReadWarehouseCredentials` of `ReportsInterpreterRole1BD71753#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (memory.read) - `SupportAgentRuntime36676EF7`

**Severity:** High | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

SupportAgentRuntime36676EF7 is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on BillingAgentMemory6452B1E3, which is not its own. Read the conversations and the extracted records another agent keeps. Hops: 1. SupportAgentRuntime36676EF7 -> BillingAgentMemory6452B1E3: memory.read (access, definite), allowed by bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `9201ab1bd66d` (definite, 1 hop): `SupportAgentRuntime36676EF7` -> `BillingAgentMemory6452B1E3`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportAgentRuntime36676EF7` | `BillingAgentMemory6452B1E3` | access | `memory.read` | definite | `bedrock-agentcore:GetEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `SupportAgentRuntime36676EF7`

**Severity:** High | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

SupportAgentRuntime36676EF7 is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseCredentials2C08DF26, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. SupportAgentRuntime36676EF7 -> ReportsInterpreterBB854230: interpreter.invoke (assume, definite), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). 2. ReportsInterpreterBB854230 -> WarehouseCredentials2C08DF26: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:WarehouseCredentials2C08DF26#arn> (statement 0 of ReportsInterpreterRole1BD71753#Policies.0.PolicyDocument).

**Agent path** `2233987dc144` (definite, 2 hops): `SupportAgentRuntime36676EF7` -> `ReportsInterpreterBB854230` -> `WarehouseCredentials2C08DF26`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportAgentRuntime36676EF7` | `ReportsInterpreterBB854230` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |
| 2 | `ReportsInterpreterBB854230` | `WarehouseCredentials2C08DF26` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseCredentials2C08DF26#arn>`, statement 0 `ReadWarehouseCredentials` of `ReportsInterpreterRole1BD71753#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `BillingAgentRuntimeB8EACD0B`

**Severity:** Medium | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

BillingAgentRuntimeB8EACD0B is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SupportAgentRepository8AE66C91, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. BillingAgentRuntimeB8EACD0B -> SupportAgentRepository8AE66C91: image.pull (access, definite), allowed by ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `8194e8ed818c` (definite, 1 hop): `BillingAgentRuntimeB8EACD0B` -> `SupportAgentRepository8AE66C91`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingAgentRuntimeB8EACD0B` | `SupportAgentRepository8AE66C91` | access | `image.pull` | definite | `ecr:BatchGetImage` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `SupportAgentRuntime36676EF7`

**Severity:** Medium | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

SupportAgentRuntime36676EF7 is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on BillingAgentRepositoryFD0FC6CB, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. SupportAgentRuntime36676EF7 -> BillingAgentRepositoryFD0FC6CB: image.pull (access, definite), allowed by ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument).

**Agent path** `74e115245d9a` (definite, 1 hop): `SupportAgentRuntime36676EF7` -> `BillingAgentRepositoryFD0FC6CB`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportAgentRuntime36676EF7` | `BillingAgentRepositoryFD0FC6CB` | access | `image.pull` | definite | `ecr:BatchGetImage` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `WarehouseCredentials2C08DF26`

**Severity:** Medium | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.json:298`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore memory not encrypted with a customer managed key - `BillingAgentMemory6452B1E3`

**Severity:** Low | **Resource:** `BillingAgentMemory6452B1E3` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:22`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] AgentCore memory not encrypted with a customer managed key - `SupportAgentMemory5357D50E`

**Severity:** Low | **Resource:** `SupportAgentMemory5357D50E` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:32`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `WarehouseCredentials2C08DF26`

**Severity:** Low | **Resource:** `WarehouseCredentials2C08DF26` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.json:298`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `BillingAgentRuntimeB8EACD0B`

**Severity:** Info | **Resource:** `BillingAgentRuntimeB8EACD0B` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:395`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `SupportAgentRuntime36676EF7`

**Severity:** Info | **Resource:** `SupportAgentRuntime36676EF7` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:442`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (interpreter.invoke) - `AgentRoleF4A42D6B`

**Severity:** High | **Resource:** `AgentRoleF4A42D6B` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

The role AgentRoleF4A42D6B holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. BillingAgentRuntimeB8EACD0B, SupportAgentRuntime36676EF7 run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingAgentRuntimeB8EACD0B`, `SupportAgentRuntime36676EF7`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 4 `BedrockAgentCoreCodeInterpreter` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 4 `BedrockAgentCoreCodeInterpreter` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (memory.read) - `AgentRoleF4A42D6B`

**Severity:** High | **Resource:** `AgentRoleF4A42D6B` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_READ` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

The role AgentRoleF4A42D6B holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). Read the conversations and the extracted records another agent keeps. BillingAgentRuntimeB8EACD0B, SupportAgentRuntime36676EF7 run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingAgentRuntimeB8EACD0B`, `SupportAgentRuntime36676EF7`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (memory.write) - `AgentRoleF4A42D6B`

**Severity:** High | **Resource:** `AgentRoleF4A42D6B` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_WRITE` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

The role AgentRoleF4A42D6B holds memory.write through a grant that is not confined to named resources: bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. BillingAgentRuntimeB8EACD0B, SupportAgentRuntime36676EF7 run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingAgentRuntimeB8EACD0B`, `SupportAgentRuntime36676EF7`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:CreateEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] One execution role shared by several AgentCore resources - `AgentRoleF4A42D6B`

**Severity:** Medium | **Resource:** `AgentRoleF4A42D6B` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_SHARED` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

Two or more AgentCore resources run as this role. The role has to hold what each of them needs, so an attacker who controls one agent, or who can run code in one code interpreter that uses the role, gets the permissions that were granted for all the others.

> **Mitigation:** Give each runtime, harness, gateway, code interpreter and browser its own role, scoped to its own resources, and pin each role to its resource with an aws:SourceArn condition in the trust policy.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `AgentRoleF4A42D6B`

**Severity:** Medium | **Resource:** `AgentRoleF4A42D6B` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AgentRoleF4A42D6B holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. BillingAgentRuntimeB8EACD0B, SupportAgentRuntime36676EF7 run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingAgentRuntimeB8EACD0B`, `SupportAgentRuntime36676EF7`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 1 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `ReportsInterpreterBB854230`

**Severity:** Medium | **Resource:** `ReportsInterpreterBB854230` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `template.json:376`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

### [LOW] Role of an agent holds a grant on a wildcard (runtime.invoke) - `AgentRoleF4A42D6B`

**Severity:** Low | **Resource:** `AgentRoleF4A42D6B` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_RUNTIME_INVOKE` | **Location:** `template.json:42`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The role AgentRoleF4A42D6B holds runtime.invoke through a grant that is not confined to named resources: bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRoleDefaultPolicy1027F5D2#PolicyDocument). Invoke another agent's runtime, which then acts on input the caller chose. BillingAgentRuntimeB8EACD0B, SupportAgentRuntime36676EF7 run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agents that act with this role:** `BillingAgentRuntimeB8EACD0B`, `SupportAgentRuntime36676EF7`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:InvokeAgentRuntime` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*` | `AgentRoleF4A42D6B` | `AgentRoleDefaultPolicy1027F5D2#PolicyDocument` | 2 `BedrockAgentCoreRuntime` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `BillingAgentRuntimeB8EACD0B` (runtime)

**Roles:** `AgentRoleF4A42D6B`, `ReportsInterpreterRole1BD71753`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `BillingAgentRepositoryFD0FC6CB` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `image.pull` | `SupportAgentRepository8AE66C91` | definite | `AgentRoleF4A42D6B` | 1 | `8194e8ed818c` |
| `interpreter.invoke` | `ReportsInterpreterBB854230` | definite | `AgentRoleF4A42D6B` | 1 | - |
| `memory.read` | `BillingAgentMemory6452B1E3` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `memory.read` | `SupportAgentMemory5357D50E` | definite | `AgentRoleF4A42D6B` | 1 | `7d5a223d2e1c` |
| `memory.write` | `BillingAgentMemory6452B1E3` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `memory.write` | `SupportAgentMemory5357D50E` | definite | `AgentRoleF4A42D6B` | 1 | `2d3a4ca49e22` |
| `runtime.invoke` | `BillingAgentRuntimeB8EACD0B` | conditional | `AgentRoleF4A42D6B` | 1 | own resource |
| `runtime.invoke` | `SupportAgentRuntime36676EF7` | conditional | `AgentRoleF4A42D6B` | 1 | `58e284f6fef4` |
| `secrets.read` | `WarehouseCredentials2C08DF26` | definite | `ReportsInterpreterRole1BD71753` | 2 | `39ca5bed203f` |

### `SupportAgentRuntime36676EF7` (runtime)

**Roles:** `AgentRoleF4A42D6B`, `ReportsInterpreterRole1BD71753`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `BillingAgentRepositoryFD0FC6CB` | definite | `AgentRoleF4A42D6B` | 1 | `74e115245d9a` |
| `image.pull` | `SupportAgentRepository8AE66C91` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `interpreter.invoke` | `ReportsInterpreterBB854230` | definite | `AgentRoleF4A42D6B` | 1 | - |
| `memory.read` | `BillingAgentMemory6452B1E3` | definite | `AgentRoleF4A42D6B` | 1 | `9201ab1bd66d` |
| `memory.read` | `SupportAgentMemory5357D50E` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `memory.write` | `BillingAgentMemory6452B1E3` | definite | `AgentRoleF4A42D6B` | 1 | `39f55f36bb89` |
| `memory.write` | `SupportAgentMemory5357D50E` | definite | `AgentRoleF4A42D6B` | 1 | own resource |
| `runtime.invoke` | `BillingAgentRuntimeB8EACD0B` | conditional | `AgentRoleF4A42D6B` | 1 | `4e5a2a285275` |
| `runtime.invoke` | `SupportAgentRuntime36676EF7` | conditional | `AgentRoleF4A42D6B` | 1 | own resource |
| `secrets.read` | `WarehouseCredentials2C08DF26` | definite | `ReportsInterpreterRole1BD71753` | 2 | `2233987dc144` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


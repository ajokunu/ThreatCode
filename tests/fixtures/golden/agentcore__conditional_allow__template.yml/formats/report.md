# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 9 high, 8 medium, 8 low, 2 info
- **Input:** `tests/fixtures/agentcore/conditional_allow/template.yml`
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
| 1 | [HIGH] | Role of an agent holds a grant on a wildcard (interpreter.invoke) | `AgentRole` | [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| 2 | [HIGH] | Role of an agent holds a grant on a wildcard (memory.read) | `AgentRole` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 3 | [HIGH] | Role of an agent holds a grant on a wildcard (memory.write) | `AgentRole` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 4 | [HIGH] | Agent reaches a resource that is not its own (memory.read) | `BillingRuntime` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 5 | [HIGH] | Agent reaches a resource that is not its own (memory.write) | `BillingRuntime` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 6 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `BillingRuntime` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 7 | [HIGH] | Agent reaches a resource that is not its own (memory.read) | `SupportRuntime` | [T1213](https://attack.mitre.org/techniques/T1213/) |
| 8 | [HIGH] | Agent reaches a resource that is not its own (memory.write) | `SupportRuntime` | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| 9 | [HIGH] | Agent reaches a resource that is not its own (secrets.read) | `SupportRuntime` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 10 | [MEDIUM] | One execution role shared by several AgentCore resources | `AgentRole` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Tampering

### [HIGH] Agent reaches a resource that is not its own (memory.write) - `BillingRuntime`

**Severity:** High | **Resource:** `BillingRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

BillingRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on SupportMemory, which is not its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. BillingRuntime -> SupportMemory: memory.write (influence, definite), allowed by bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument).

**Agent path** `3ea44d6f1f47` (definite, 1 hop): `BillingRuntime` -> `SupportMemory`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingRuntime` | `SupportMemory` | influence | `memory.write` | definite | `bedrock-agentcore:CreateEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (memory.write) - `SupportRuntime`

**Severity:** High | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_WRITE` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use memory.write on BillingMemory, which is not its own. Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. Hops: 1. SupportRuntime -> BillingMemory: memory.write (influence, definite), allowed by bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument).

**Agent path** `c519ca1b49d9` (definite, 1 hop): `SupportRuntime` -> `BillingMemory`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `BillingMemory` | influence | `memory.write` | definite | `bedrock-agentcore:CreateEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] ECR repository allows image tags to be overwritten - `BillingRepository`

**Severity:** Medium | **Resource:** `BillingRepository` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.yml:9`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [MEDIUM] ECR repository allows image tags to be overwritten - `SupportRepository`

**Severity:** Medium | **Resource:** `SupportRepository` | **Source:** rule | **Rule:** `ECR_MUTABLE_TAGS` | **Location:** `template.yml:14`

**MITRE ATT&CK:** [T1525](https://attack.mitre.org/techniques/T1525/)

image_tag_mutability is MUTABLE, which is also the default. Anyone with push access can point a tag that is already deployed (such as latest or a version number) at a different image, and the next deployment runs it.

> **Mitigation:** Set image_tag_mutability to IMMUTABLE and deploy images by tag that is never reused or by digest.

### [LOW] ECR repository does not scan images on push - `BillingRepository`

**Severity:** Low | **Resource:** `BillingRepository` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.yml:9`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `BillingRuntime`

**Severity:** Low | **Resource:** `BillingRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

BillingRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on SupportRuntime, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. BillingRuntime -> SupportRuntime: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRolePolicy#PolicyDocument). It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agent path** `120b89a973a1` (conditional, 1 hop): `BillingRuntime` -> `SupportRuntime`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingRuntime` | `SupportRuntime` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `AgentRolePolicy#PolicyDocument` |

The path holds when all of this is true:

- The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated. (`AgentRolePolicy#PolicyDocument.Statement.2`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] ECR repository does not scan images on push - `SupportRepository`

**Severity:** Low | **Resource:** `SupportRepository` | **Source:** rule | **Rule:** `ECR_NO_SCAN_ON_PUSH` | **Location:** `template.yml:14`

image_scanning_configuration.scan_on_push is not true (it is false by default), so images are not checked for known vulnerabilities when they are pushed. A registry-level scanning configuration in the account scans the repository anyway, which the repository does not show.

> **Mitigation:** Set image_scanning_configuration { scan_on_push = true }, or enable enhanced scanning for the registry.

### [LOW] Agent reaches a resource that is not its own (runtime.invoke) - `SupportRuntime`

**Severity:** Low | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_RUNTIME_INVOKE` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.invoke on BillingRuntime, which is not its own. Invoke another agent's runtime, which then acts on input the caller chose. Hops: 1. SupportRuntime -> BillingRuntime: runtime.invoke (influence, conditional), allowed by bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRolePolicy#PolicyDocument). It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agent path** `7ab267e9b272` (conditional, 1 hop): `SupportRuntime` -> `BillingRuntime`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `BillingRuntime` | influence | `runtime.invoke` | conditional | `bedrock-agentcore:InvokeAgentRuntime` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*`, statement 2 `BedrockAgentCoreRuntime` of `AgentRolePolicy#PolicyDocument` |

The path holds when all of this is true:

- The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated. (`AgentRolePolicy#PolicyDocument.Statement.2`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

## Information Disclosure

### [HIGH] Agent reaches a resource that is not its own (memory.read) - `BillingRuntime`

**Severity:** High | **Resource:** `BillingRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

BillingRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on SupportMemory, which is not its own. Read the conversations and the extracted records another agent keeps. Hops: 1. BillingRuntime -> SupportMemory: memory.read (access, definite), allowed by bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument).

**Agent path** `3c32b4ccf992` (definite, 1 hop): `BillingRuntime` -> `SupportMemory`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingRuntime` | `SupportMemory` | access | `memory.read` | definite | `bedrock-agentcore:GetEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `BillingRuntime`

**Severity:** High | **Resource:** `BillingRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

BillingRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseSecret, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. BillingRuntime -> ReportsInterpreter: interpreter.invoke (assume, definite), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument). 2. ReportsInterpreter -> WarehouseSecret: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:WarehouseSecret#arn> (statement 0 of ReportsInterpreterRole#Policies.0.PolicyDocument).

**Agent path** `714e223d7130` (definite, 2 hops): `BillingRuntime` -> `ReportsInterpreter` -> `WarehouseSecret`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingRuntime` | `ReportsInterpreter` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRolePolicy#PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRolePolicy#PolicyDocument` |
| 2 | `ReportsInterpreter` | `WarehouseSecret` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseSecret#arn>`, statement 0 `ReadWarehouseCredentials` of `ReportsInterpreterRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (memory.read) - `SupportRuntime`

**Severity:** High | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_MEMORY_READ` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use memory.read on BillingMemory, which is not its own. Read the conversations and the extracted records another agent keeps. Hops: 1. SupportRuntime -> BillingMemory: memory.read (access, definite), allowed by bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument).

**Agent path** `524a195e7f14` (definite, 1 hop): `SupportRuntime` -> `BillingMemory`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `BillingMemory` | access | `memory.read` | definite | `bedrock-agentcore:GetEvent` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*`, statement 3 `BedrockAgentCoreMemory` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [HIGH] Agent reaches a resource that is not its own (secrets.read) - `SupportRuntime`

**Severity:** High | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_SECRETS_READ` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on WarehouseSecret, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. SupportRuntime -> ReportsInterpreter: interpreter.invoke (assume, definite), allowed by bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument). 2. ReportsInterpreter -> WarehouseSecret: secrets.read (access, definite), allowed by secretsmanager:GetSecretValue on \<node:WarehouseSecret#arn> (statement 0 of ReportsInterpreterRole#Policies.0.PolicyDocument).

**Agent path** `7cea88df29c0` (definite, 2 hops): `SupportRuntime` -> `ReportsInterpreter` -> `WarehouseSecret`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `ReportsInterpreter` | assume | `interpreter.invoke` | definite | `bedrock-agentcore:StartCodeInterpreterSession` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRolePolicy#PolicyDocument`; `bedrock-agentcore:InvokeCodeInterpreter` on `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*`, statement 4 `BedrockAgentCoreCodeInterpreter` of `AgentRolePolicy#PolicyDocument` |
| 2 | `ReportsInterpreter` | `WarehouseSecret` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:WarehouseSecret#arn>`, statement 0 `ReadWarehouseCredentials` of `ReportsInterpreterRole#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `BillingRuntime`

**Severity:** Medium | **Resource:** `BillingRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

BillingRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on SupportRepository, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. BillingRuntime -> SupportRepository: image.pull (access, definite), allowed by ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRolePolicy#PolicyDocument).

**Agent path** `e2cd0fdc9620` (definite, 1 hop): `BillingRuntime` -> `SupportRepository`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `BillingRuntime` | `SupportRepository` | access | `image.pull` | definite | `ecr:BatchGetImage` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRolePolicy#PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRolePolicy#PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Agent reaches a resource that is not its own (image.pull) - `SupportRuntime`

**Severity:** Medium | **Resource:** `SupportRuntime` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_IMAGE_PULL` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

SupportRuntime is an agent and is taken to be prompt-injected. Whoever controls it can use image.pull on BillingRepository, which is not its own. Pull another agent's container image, with its code and whatever is baked in. Hops: 1. SupportRuntime -> BillingRepository: image.pull (access, definite), allowed by ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRolePolicy#PolicyDocument).

**Agent path** `819854762f2e` (definite, 1 hop): `SupportRuntime` -> `BillingRepository`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `SupportRuntime` | `BillingRepository` | access | `image.pull` | definite | `ecr:BatchGetImage` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRolePolicy#PolicyDocument`; `ecr:GetDownloadUrlForLayer` on `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*`, statement 0 `ECRImageAccess` of `AgentRolePolicy#PolicyDocument`; `ecr:GetAuthorizationToken` on `*`, statement 1 `ECRTokenAccess` of `AgentRolePolicy#PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [MEDIUM] Secrets Manager secret without rotation - `WarehouseSecret`

**Severity:** Medium | **Resource:** `WarehouseSecret` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `template.yml:112`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore memory not encrypted with a customer managed key - `BillingMemory`

**Severity:** Low | **Resource:** `BillingMemory` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.yml:19`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] AgentCore memory not encrypted with a customer managed key - `SupportMemory`

**Severity:** Low | **Resource:** `SupportMemory` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.yml:25`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `WarehouseSecret`

**Severity:** Low | **Resource:** `WarehouseSecret` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `template.yml:112`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `BillingRuntime`

**Severity:** Info | **Resource:** `BillingRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:153`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `SupportRuntime`

**Severity:** Info | **Resource:** `SupportRuntime` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.yml:167`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [HIGH] Role of an agent holds a grant on a wildcard (interpreter.invoke) - `AgentRole`

**Severity:** High | **Resource:** `AgentRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_INTERPRETER_INVOKE` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1059](https://attack.mitre.org/techniques/T1059/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

The role AgentRole holds interpreter.invoke through a grant that is not confined to named resources: bedrock-agentcore:StartCodeInterpreterSession on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument); bedrock-agentcore:InvokeCodeInterpreter on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:code-interpreter-custom/\* (statement 4 of AgentRolePolicy#PolicyDocument). Start a session on a custom code interpreter and run code in it, which reads the interpreter's execution role's credentials. BillingRuntime, SupportRuntime run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingRuntime`, `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:StartCodeInterpreterSession` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 4 `BedrockAgentCoreCodeInterpreter` |
| `bedrock-agentcore:InvokeCodeInterpreter` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:code-interpreter-custom/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 4 `BedrockAgentCoreCodeInterpreter` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (memory.read) - `AgentRole`

**Severity:** High | **Resource:** `AgentRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_READ` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1213](https://attack.mitre.org/techniques/T1213/)

The role AgentRole holds memory.read through a grant that is not confined to named resources: bedrock-agentcore:GetEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument). Read the conversations and the extracted records another agent keeps. BillingRuntime, SupportRuntime run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingRuntime`, `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:GetEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [HIGH] Role of an agent holds a grant on a wildcard (memory.write) - `AgentRole`

**Severity:** High | **Resource:** `AgentRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_MEMORY_WRITE` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1565.001](https://attack.mitre.org/techniques/T1565/001/)

The role AgentRole holds memory.write through a grant that is not confined to named resources: bedrock-agentcore:CreateEvent on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:memory/\* (statement 3 of AgentRolePolicy#PolicyDocument). Write, replace or delete what another agent remembers, so that the agent acts on content the caller planted. BillingRuntime, SupportRuntime run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingRuntime`, `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:CreateEvent` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:memory/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 3 `BedrockAgentCoreMemory` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] One execution role shared by several AgentCore resources - `AgentRole`

**Severity:** Medium | **Resource:** `AgentRole` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_SHARED` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

Two or more AgentCore resources run as this role. The role has to hold what each of them needs, so an attacker who controls one agent, or who can run code in one code interpreter that uses the role, gets the permissions that were granted for all the others.

> **Mitigation:** Give each runtime, harness, gateway, code interpreter and browser its own role, scoped to its own resources, and pin each role to its resource with an aws:SourceArn condition in the trust policy.

### [MEDIUM] Role of an agent holds a grant on a wildcard (image.pull) - `AgentRole`

**Severity:** Medium | **Resource:** `AgentRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_IMAGE_PULL` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The role AgentRole holds image.pull through a grant that is not confined to named resources: ecr:BatchGetImage on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetDownloadUrlForLayer on arn:\<pseudo:AWS::Partition>:ecr:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:repository/\* (statement 0 of AgentRolePolicy#PolicyDocument); ecr:GetAuthorizationToken on \* (statement 1 of AgentRolePolicy#PolicyDocument). Pull another agent's container image, with its code and whatever is baked in. BillingRuntime, SupportRuntime run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `BillingRuntime`, `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `ecr:BatchGetImage` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetDownloadUrlForLayer` | `arn:<pseudo:AWS::Partition>:ecr:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:repository/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 0 `ECRImageAccess` |
| `ecr:GetAuthorizationToken` | `*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 1 `ECRTokenAccess` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

### [MEDIUM] Execution role attached to an AgentCore code interpreter - `ReportsInterpreter`

**Severity:** Medium | **Resource:** `ReportsInterpreter` | **Source:** rule | **Rule:** `AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE` | **Location:** `template.yml:144`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/), [T1059](https://attack.mitre.org/techniques/T1059/)

An execution role is attached to the code interpreter. Code that runs in a session reads the role's credentials from the microVM metadata service, in every network mode. So the role belongs to anyone allowed bedrock-agentcore:StartCodeInterpreterSession and InvokeCodeInterpreter on this interpreter, and to anyone whose input ends up as code in a session that an agent starts. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the code interpreter without an execution role. If the code must call AWS, give the role only that, grant the two session actions on this interpreter to the agents that use it and to no one else, and log CloudTrail data events for AWS::BedrockAgentCore::CodeInterpreterCustom.

### [LOW] Role of an agent holds a grant on a wildcard (runtime.invoke) - `AgentRole`

**Severity:** Low | **Resource:** `AgentRole` | **Source:** agent_path | **Rule:** `AGENTCORE_UNSCOPED_RUNTIME_INVOKE` | **Location:** `template.yml:31`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The role AgentRole holds runtime.invoke through a grant that is not confined to named resources: bedrock-agentcore:InvokeAgentRuntime on arn:\<pseudo:AWS::Partition>:bedrock-agentcore:\<pseudo:AWS::Region>:\<pseudo:AWS::AccountId>:runtime/\* (statement 2 of AgentRolePolicy#PolicyDocument). Invoke another agent's runtime, which then acts on input the caller chose. BillingRuntime, SupportRuntime run as this role, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it. It holds if: The statement has a Condition on aws:ResourceTag/environment; conditions are not evaluated.

**Agents that act with this role:** `BillingRuntime`, `SupportRuntime`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:InvokeAgentRuntime` | `arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:<pseudo:AWS::AccountId>:runtime/*` | `AgentRole` | `AgentRolePolicy#PolicyDocument` | 2 `BedrockAgentCoreRuntime` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `BillingRuntime` (runtime)

**Roles:** `AgentRole`, `ReportsInterpreterRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `BillingRepository` | definite | `AgentRole` | 1 | own resource |
| `image.pull` | `SupportRepository` | definite | `AgentRole` | 1 | `e2cd0fdc9620` |
| `interpreter.invoke` | `ReportsInterpreter` | definite | `AgentRole` | 1 | - |
| `memory.read` | `BillingMemory` | definite | `AgentRole` | 1 | own resource |
| `memory.read` | `SupportMemory` | definite | `AgentRole` | 1 | `3c32b4ccf992` |
| `memory.write` | `BillingMemory` | definite | `AgentRole` | 1 | own resource |
| `memory.write` | `SupportMemory` | definite | `AgentRole` | 1 | `3ea44d6f1f47` |
| `runtime.invoke` | `BillingRuntime` | conditional | `AgentRole` | 1 | own resource |
| `runtime.invoke` | `SupportRuntime` | conditional | `AgentRole` | 1 | `120b89a973a1` |
| `secrets.read` | `WarehouseSecret` | definite | `ReportsInterpreterRole` | 2 | `714e223d7130` |

### `SupportRuntime` (runtime)

**Roles:** `AgentRole`, `ReportsInterpreterRole`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `image.pull` | `BillingRepository` | definite | `AgentRole` | 1 | `819854762f2e` |
| `image.pull` | `SupportRepository` | definite | `AgentRole` | 1 | own resource |
| `interpreter.invoke` | `ReportsInterpreter` | definite | `AgentRole` | 1 | - |
| `memory.read` | `BillingMemory` | definite | `AgentRole` | 1 | `524a195e7f14` |
| `memory.read` | `SupportMemory` | definite | `AgentRole` | 1 | own resource |
| `memory.write` | `BillingMemory` | definite | `AgentRole` | 1 | `c519ca1b49d9` |
| `memory.write` | `SupportMemory` | definite | `AgentRole` | 1 | own resource |
| `runtime.invoke` | `BillingRuntime` | conditional | `AgentRole` | 1 | `7ab267e9b272` |
| `runtime.invoke` | `SupportRuntime` | conditional | `AgentRole` | 1 | own resource |
| `secrets.read` | `WarehouseSecret` | definite | `ReportsInterpreterRole` | 2 | `7cea88df29c0` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


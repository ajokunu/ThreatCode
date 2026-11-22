# ThreatCode Threat Model Report

**Scanned resources:** 8
**Total threats:** 15
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 5 |
| :yellow_circle: Medium | 8 |
| :white_circle: Info | 2 |

## Elevation Of Privilege

### :orange_circle: AgentCore resource policy allows every principal

**Severity:** High | **Resource:** `aws_bedrockagentcore_resource_policy.ledger_open` | **Source:** rule
**MITRE ATT&CK:** T1190, T1078.004

The resource policy has an Allow statement for the principal "*" with no condition, and the resource it is attached to authenticates callers with SigV4. The resource side then accepts any IAM principal, of any account, whose own policies allow the action. On a resource with OAuth inbound auth a wildcard principal is required and callers are authenticated by their token first; this rule does not fire there.

> **Mitigation:** Name the accounts or roles that may call the resource, or keep the wildcard and add a condition that narrows the caller, such as aws:PrincipalOrgID or aws:PrincipalArn.

### :orange_circle: Agent reaches a resource that is not its own \(runtime.exec\)

**Severity:** High | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** path
**MITRE ATT&CK:** T1651, T1552.005

aws_bedrockagentcore_agent_runtime.ops is an agent and is taken to be prompt-injected. Whoever controls it can use runtime.exec on aws_bedrockagentcore_agent_runtime.ledger, which is not its own. Run a shell command inside another agent's runtime, beside the agent and past its model and guardrails, and read its execution role's credentials there. Hops: 1. aws_bedrockagentcore_agent_runtime.ops -\> aws_bedrockagentcore_agent_runtime.ledger: runtime.exec \(assume, definite\), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P \(statement 0 of aws_iam_role_policy.ops#policy\); bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/* \(statement 0 of aws_iam_role_policy.ops#policy\).

**Attack path** `49e6cfe153ce` (definite, 1 hop): `aws_bedrockagentcore_agent_runtime.ops` -> `aws_bedrockagentcore_agent_runtime.ledger`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.ops` | `aws_bedrockagentcore_agent_runtime.ledger` | assume | `runtime.exec` | definite | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy`; `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/*`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :orange_circle: Role of an agent holds a grant on a wildcard \(runtime.exec\)

**Severity:** High | **Resource:** `aws_iam_role.ops` | **Source:** path
**MITRE ATT&CK:** T1651, T1552.005

The role aws_iam_role.ops holds runtime.exec through a grant that is not confined to named resources: bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/* \(statement 0 of aws_iam_role_policy.ops#policy\). Run a shell command inside another agent's runtime, beside the agent and past its model and guardrails, and read its execution role's credentials there. It is the role of aws_bedrockagentcore_agent_runtime.ops, so an attacker who controls one of them can use the grant on every resource the pattern covers, in this input and outside it.

**Agents that act with this role:** `aws_bedrockagentcore_agent_runtime.ops`

| Action | Resource | Role | Policy | Statement |
| --- | --- | --- | --- | --- |
| `bedrock-agentcore:InvokeAgentRuntimeCommand` | `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/*` | `aws_iam_role.ops` | `aws_iam_role_policy.ops#policy` | 0 `RunCommandsInLedgerAgent` |

> **Mitigation:** Replace the wildcard by the ARNs of the resources the role needs, each named by reference to the resource.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** High | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** path
**MITRE ATT&CK:** T1555.006

aws_bedrockagentcore_agent_runtime.ops is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on aws_secretsmanager_secret.ledger, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. aws_bedrockagentcore_agent_runtime.ops -\> aws_bedrockagentcore_agent_runtime.ledger: runtime.exec \(assume, definite\), allowed by bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P \(statement 0 of aws_iam_role_policy.ops#policy\); bedrock-agentcore:InvokeAgentRuntimeCommand on arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/* \(statement 0 of aws_iam_role_policy.ops#policy\). 2. aws_bedrockagentcore_agent_runtime.ledger -\> aws_secretsmanager_secret.ledger: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on arn:aws:secretsmanager:us-east-1:123456789012:secret:finance/ledger-credentials-Q2v8Lm \(statement 0 of aws_iam_role.ledger#inline_policy.0.policy\).

**Attack path** `fbd73af6d102` (definite, 2 hops): `aws_bedrockagentcore_agent_runtime.ops` -> `aws_bedrockagentcore_agent_runtime.ledger` -> `aws_secretsmanager_secret.ledger`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_agent_runtime.ops` | `aws_bedrockagentcore_agent_runtime.ledger` | assume | `runtime.exec` | definite | `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy`; `bedrock-agentcore:InvokeAgentRuntimeCommand` on `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ledger_agent-Xq7Rz2Lm9P/runtime-endpoint/*`, statement 0 `RunCommandsInLedgerAgent` of `aws_iam_role_policy.ops#policy` |
| 2 | `aws_bedrockagentcore_agent_runtime.ledger` | `aws_secretsmanager_secret.ledger` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `arn:aws:secretsmanager:us-east-1:123456789012:secret:finance/ledger-credentials-Q2v8Lm`, statement 0 `ReadLedgerCredentials` of `aws_iam_role.ledger#inline_policy.0.policy` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.ledger` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ledger \(private zone\) to aws_iam_role_policy.ledger \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ledger \(private zone\) to aws_iam_role.ledger \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ops \(private zone\) to aws_iam_role_policy.ops \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.ops \(private zone\) to aws_iam_role.ops \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_resource_policy.ledger_open` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_resource_policy.ledger_open \(management zone\) to aws_bedrockagentcore_agent_runtime.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.ledger` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.ledger \(management zone\) to aws_secretsmanager_secret.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.ops` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.ops \(management zone\) to aws_bedrockagentcore_agent_runtime.ledger \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.ledger` (runtime)

**Roles:** `aws_iam_role.ledger`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | definite | `aws_iam_role.ledger` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.ops` (runtime)

**Roles:** `aws_iam_role.ops`, `aws_iam_role.ledger`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `runtime.exec` | `aws_bedrockagentcore_agent_runtime.ledger` | definite | `aws_iam_role.ops` | 1 | `49e6cfe153ce` |
| `runtime.exec` | `aws_bedrockagentcore_agent_runtime.ops` | unknown | `aws_iam_role.ops` | 1 | own resource |
| `secrets.read` | `aws_secretsmanager_secret.ledger` | definite | `aws_iam_role.ledger` | 2 | `fbd73af6d102` |

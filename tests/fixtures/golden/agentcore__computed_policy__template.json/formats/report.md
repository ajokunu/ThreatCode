# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 low, 2 info
- **Input:** `tests/fixtures/agentcore/computed_policy/template.json`
- **Scanned resources:** 4
- **Total threats:** 3

## Summary

| Severity | Count |
|----------|-------|
| [LOW] | 1 |
| [INFO] | 2 |

## Top risks (3)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [LOW] | AgentCore memory not encrypted with a customer managed key | `NotesAgentMemory2B904639` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 2 | [INFO] | Role of an agent could not be evaluated in full | `NotesAgentRole04338D8D` |  |
| 3 | [INFO] | AgentCore runtime in PUBLIC network mode | `NotesAgentRuntimeFE4CBE50` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [LOW] AgentCore memory not encrypted with a customer managed key - `NotesAgentMemory2B904639`

**Severity:** Low | **Resource:** `NotesAgentMemory2B904639` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `template.json:4`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [INFO] Role of an agent could not be evaluated in full - `NotesAgentRole04338D8D`

**Severity:** Info | **Resource:** `NotesAgentRole04338D8D` | **Source:** agent_path | **Rule:** `AGENTCORE_ROLE_NOT_EVALUABLE` | **Location:** `template.json:14`

What the role NotesAgentRole04338D8D allows could not be worked out in full: policy opaque (NotesAgentRoleSuppliedPolicy6C90A5F1#PolicyDocument: a template parameter, set when the stack is deployed (AgentPolicyDocument)). What is reported about the agents that act with it is a lower bound, and the absence of a path through it says nothing.

| Not evaluated | Reason | Detail |
| --- | --- | --- |
| `NotesAgentRole04338D8D` | policy opaque | NotesAgentRoleSuppliedPolicy6C90A5F1#PolicyDocument: a template parameter, set when the stack is deployed (AgentPolicyDocument) |

> **Mitigation:** Give the scanner the policies it could not read: write them into the same input, attach AWS managed policies whose documents are known, or scan the plan after the values it lacks are known.

### [INFO] AgentCore runtime in PUBLIC network mode - `NotesAgentRuntimeFE4CBE50`

**Severity:** Info | **Resource:** `NotesAgentRuntimeFE4CBE50` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `template.json:81`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `NotesAgentRuntimeFE4CBE50` (runtime)

**Roles:** `NotesAgentRole04338D8D`

Nothing this agent can reach is listed.

**Not evaluated in full.** What is listed for this agent is a lower bound.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `NotesAgentRole04338D8D` | role | policy opaque | NotesAgentRoleSuppliedPolicy6C90A5F1#PolicyDocument: a template parameter, set when the stack is deployed (AgentPolicyDocument) |

## Coverage

- 1 file discovered, 1 unit parsed
- **Coverage gaps (1):** part of the input was not analysed
  - `agentcore.policy_opaque` `template.json`: role NotesAgentRole04338D8D was not evaluated (policy_opaque): NotesAgentRoleSuppliedPolicy6C90A5F1#PolicyDocument: a template parameter, set when the stack is deployed (AgentPolicyDocument)


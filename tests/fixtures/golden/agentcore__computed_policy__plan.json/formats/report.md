# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 low, 2 info
- **Input:** `tests/fixtures/agentcore/computed_policy/plan.json`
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
| 1 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.notes` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 2 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.notes` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 3 | [INFO] | Role of an agent could not be evaluated in full | `aws_iam_role.notes` |  |

## Information Disclosure

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.notes`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.notes` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:67`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.notes`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.notes` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] Role of an agent could not be evaluated in full - `aws_iam_role.notes`

**Severity:** Info | **Resource:** `aws_iam_role.notes` | **Source:** agent_path | **Rule:** `AGENTCORE_ROLE_NOT_EVALUABLE` | **Location:** `plan.json:93`

What the role aws_iam_role.notes allows could not be worked out in full: policy opaque (aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text). What is reported about the agents that act with it is a lower bound, and the absence of a path through it says nothing.

| Not evaluated | Reason | Detail |
| --- | --- | --- |
| `aws_iam_role.notes` | policy opaque | aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text |

> **Mitigation:** Give the scanner the policies it could not read: write them into the same input, attach AWS managed policies whose documents are known, or scan the plan after the values it lacks are known.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.notes` (runtime)

**Roles:** `aws_iam_role.notes`

Nothing this agent can reach is listed.

**Not evaluated in full.** What is listed for this agent is a lower bound.

| Resource or role | Kind | Reason | Detail |
| --- | --- | --- | --- |
| `aws_iam_role.notes` | role | policy opaque | aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text |

## Coverage

- 1 file discovered, 1 unit parsed
- **Coverage gaps (1):** part of the input was not analysed
  - `agentcore.policy_opaque` `plan.json`: role aws_iam_role.notes was not evaluated (policy_opaque): aws_iam_role_policy.notes#policy: known only after apply; the plan JSON records what the expression refers to, not its text


# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 low, 2 info
- **Input:** `tests/fixtures/agentcore/for_each_roles/plan.json`
- **Scanned resources:** 8
- **Total threats:** 4

## Summary

| Severity | Count |
|----------|-------|
| [LOW] | 2 |
| [INFO] | 2 |

## Top risks (4)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.agent["billing"]` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 2 | [LOW] | AgentCore memory not encrypted with a customer managed key | `aws_bedrockagentcore_memory.agent["support"]` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 3 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.agent["billing"]` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 4 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.agent["support"]` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.agent["billing"]`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.agent["billing"]` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:137`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [LOW] AgentCore memory not encrypted with a customer managed key - `aws_bedrockagentcore_memory.agent["support"]`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_memory.agent["support"]` | **Source:** rule | **Rule:** `AGENTCORE_MEMORY_NO_CMK` | **Location:** `plan.json:164`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The memory names no KMS key, so the conversations and the records extracted from them are encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot use a key policy as a second barrier in front of what agents remember about their users, nor audit or revoke the key's use.

> **Mitigation:** Set the memory's encryption key ARN to a customer managed key. The key cannot be changed after the memory is created.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.agent["billing"]`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["billing"]` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:15`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.agent["support"]`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.agent["support"]` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:76`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.agent["billing"]` (runtime)

**Roles:** `aws_iam_role.agent["billing"]`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `aws_bedrockagentcore_memory.agent["billing"]` | conditional | `aws_iam_role.agent["billing"]` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.agent["billing"]` | conditional | `aws_iam_role.agent["billing"]` | 1 | own resource |

### `aws_bedrockagentcore_agent_runtime.agent["support"]` (runtime)

**Roles:** `aws_iam_role.agent["support"]`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `aws_bedrockagentcore_memory.agent["support"]` | conditional | `aws_iam_role.agent["support"]` | 1 | own resource |
| `memory.write` | `aws_bedrockagentcore_memory.agent["support"]` | conditional | `aws_iam_role.agent["support"]` | 1 | own resource |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


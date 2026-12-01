# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 info
- **Input:** `tests/fixtures/agentcore/service_only_grant/plan.json`
- **Scanned resources:** 4
- **Total threats:** 1

## Summary

| Severity | Count |
|----------|-------|
| [INFO] | 1 |

## Top risks (1)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.courier` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.courier`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.courier` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.courier` (runtime)

**Roles:** `aws_iam_role.courier`

Nothing this agent can reach is listed.

**Not counted.** These statements allow a call only when the named service makes it. A call the agent makes directly gets nothing from them; a service the agent can drive may use them on the agent's behalf, and the scanner lists them and does not follow that route. Each names actions that count for the capabilities shown:

- Role `aws_iam_role.courier`, statement 0 `ReadThroughAgentCore` of `aws_iam_role_policy.courier#policy`: only through `bedrock-agentcore.amazonaws.com`; it names actions that count for `data.read`.

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


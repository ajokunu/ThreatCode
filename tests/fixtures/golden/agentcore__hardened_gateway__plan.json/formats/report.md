# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 low
- **Input:** `tests/fixtures/agentcore/hardened_gateway/plan.json`
- **Scanned resources:** 7
- **Total threats:** 2

## Summary

| Severity | Count |
|----------|-------|
| [LOW] | 2 |

## Top risks (2)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [LOW] | AgentCore gateway target is a remote MCP server | `aws_bedrockagentcore_gateway_target.partner_tools` | [T1199](https://attack.mitre.org/techniques/T1199/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/) |
| 2 | [LOW] | AgentCore gateway target uses the gateway's execution role | `aws_bedrockagentcore_gateway_target.partner_tools` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Tampering

### [LOW] AgentCore gateway target is a remote MCP server - `aws_bedrockagentcore_gateway_target.partner_tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule | **Rule:** `AGENTCORE_TARGET_REMOTE_MCP_SERVER` | **Location:** `plan.json:80`

**MITRE ATT&CK:** [T1199](https://attack.mitre.org/techniques/T1199/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/)

The target is an MCP server reached at an endpoint URL. The gateway fetches the tools from that server with tools/list, when the target is created, updated or synchronized, or at invocation in DYNAMIC listing mode, and every tool result comes from it. So whoever operates or compromises the server decides what the agent reads as tool descriptions and tool output. A static tool schema on the target pins the descriptions; the results still come from the server.

> **Mitigation:** Add only MCP servers whose operator you trust, pin the endpoint to a server you control where you can, give the target a static tool schema so that the server cannot change its tool descriptions, authenticate to it with OAuth instead of leaving outbound authorization off, and restrict with a policy engine which of its tools may be called.

## Elevation of Privilege

### [LOW] AgentCore gateway target uses the gateway's execution role - `aws_bedrockagentcore_gateway_target.partner_tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule | **Rule:** `AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS` | **Location:** `plan.json:80`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The target is called with the gateway's execution role (GATEWAY_IAM_ROLE), although a target of its type can be called with the caller's own identity. That one role is shared by every target configured this way, and its permissions are the upper bound of what any caller the gateway lets in can do through it, whoever the caller is. The rule fires on an AgentCore runtime, an MCP server and an OpenAPI target. It does not fire on a Lambda function, which takes no other credential, nor on a target type for which AWS lists no mode that carries the caller.

> **Mitigation:** Forward the caller's identity where the target can authorize it: caller IAM credentials (CALLER_IAM_CREDENTIALS) or token passthrough (JWT_PASSTHROUGH) for an AgentCore runtime, OAuth with the authorization code or token exchange grant for an MCP server or an OpenAPI target. Otherwise scope the gateway role to exactly what its targets need and use a separate gateway for targets that need more.

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


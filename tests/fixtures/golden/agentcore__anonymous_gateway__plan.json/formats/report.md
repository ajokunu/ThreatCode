# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 1 high, 5 low
- **Input:** `tests/fixtures/agentcore/anonymous_gateway/plan.json`
- **Scanned resources:** 4
- **Total threats:** 6

## Summary

| Severity | Count |
|----------|-------|
| [HIGH] | 1 |
| [LOW] | 5 |

## Top risks (6)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [HIGH] | AgentCore gateway with no inbound authentication | `aws_bedrockagentcore_gateway.tools` | [T1190](https://attack.mitre.org/techniques/T1190/) |
| 2 | [LOW] | Agent reaches a resource that is not its own (gateway.invoke) | `aws_bedrockagentcore_gateway.tools` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 3 | [LOW] | AgentCore gateway not encrypted with a customer managed key | `aws_bedrockagentcore_gateway.tools` | [T1530](https://attack.mitre.org/techniques/T1530/) |
| 4 | [LOW] | AgentCore gateway without a policy engine | `aws_bedrockagentcore_gateway.tools` | [T1548](https://attack.mitre.org/techniques/T1548/) |
| 5 | [LOW] | AgentCore gateway target is a remote MCP server | `aws_bedrockagentcore_gateway_target.partner_tools` | [T1199](https://attack.mitre.org/techniques/T1199/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/) |
| 6 | [LOW] | AgentCore gateway target uses the gateway's execution role | `aws_bedrockagentcore_gateway_target.partner_tools` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

## Spoofing

### [HIGH] AgentCore gateway with no inbound authentication - `aws_bedrockagentcore_gateway.tools`

**Severity:** High | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_AUTH` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/)

The gateway's authorizer type is NONE. It performs no inbound authentication or authorization: requests can be unauthenticated and any caller is forwarded to the targets. Unless a policy engine, an interceptor Lambda function or the target itself enforces authorization, anyone who can reach the gateway URL can use its tools with the credentials the gateway holds for them.

> **Mitigation:** Use CUSTOM_JWT or AWS_IAM inbound authorization. Where NONE is intended, for example in front of a runtime that validates the token itself, make sure every target enforces authorization, and deny creating NONE gateways elsewhere with the bedrock-agentcore:GatewayAuthorizerType condition key.

## Tampering

### [LOW] Agent reaches a resource that is not its own (gateway.invoke) - `aws_bedrockagentcore_gateway.tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** agent_path | **Rule:** `AGENTCORE_PATH_GATEWAY_INVOKE` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

aws_bedrockagentcore_gateway.tools accepts requests from anyone. Whoever controls it can use gateway.invoke on aws_bedrockagentcore_gateway_target.partner_tools. Call the tools of a gateway, with the credentials the gateway holds for them. Hops: 1. aws_bedrockagentcore_gateway.tools -> aws_bedrockagentcore_gateway_target.partner_tools: gateway.invoke (influence, conditional), no grant is needed: aws_bedrockagentcore_gateway.tools has no inbound auth: it forwards the request of anyone to its targets, and no credentials are needed. It holds if: The value is known only after apply and reads aws_bedrockagentcore_gateway.tools; it is taken to be exactly the id of that resource, which a plan cannot show.

**Agent path** `83d181e016ec` (conditional, 1 hop): `aws_bedrockagentcore_gateway.tools` -> `aws_bedrockagentcore_gateway_target.partner_tools`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `aws_bedrockagentcore_gateway.tools` | `aws_bedrockagentcore_gateway_target.partner_tools` | influence | `gateway.invoke` | conditional | No grant is needed: aws_bedrockagentcore_gateway.tools has no inbound auth: it forwards the request of anyone to its targets, and no credentials are needed. |

The path holds when all of this is true:

- The value is known only after apply and reads aws_bedrockagentcore_gateway.tools; it is taken to be exactly the id of that resource, which a plan cannot show. (`node:aws_bedrockagentcore_gateway.tools#id`)

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### [LOW] AgentCore gateway target is a remote MCP server - `aws_bedrockagentcore_gateway_target.partner_tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule | **Rule:** `AGENTCORE_TARGET_REMOTE_MCP_SERVER` | **Location:** `plan.json:39`

**MITRE ATT&CK:** [T1199](https://attack.mitre.org/techniques/T1199/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/)

The target is an MCP server reached at an endpoint URL. The gateway fetches the tools from that server with tools/list, when the target is created, updated or synchronized, or at invocation in DYNAMIC listing mode, and every tool result comes from it. So whoever operates or compromises the server decides what the agent reads as tool descriptions and tool output. A static tool schema on the target pins the descriptions; the results still come from the server.

> **Mitigation:** Add only MCP servers whose operator you trust, pin the endpoint to a server you control where you can, give the target a static tool schema so that the server cannot change its tool descriptions, authenticate to it with OAuth instead of leaving outbound authorization off, and restrict with a policy engine which of its tools may be called.

## Information Disclosure

### [LOW] AgentCore gateway not encrypted with a customer managed key - `aws_bedrockagentcore_gateway.tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_CMK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1530](https://attack.mitre.org/techniques/T1530/)

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

## Elevation of Privilege

### [LOW] AgentCore gateway without a policy engine - `aws_bedrockagentcore_gateway.tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** rule | **Rule:** `AGENTCORE_GATEWAY_NO_POLICY_ENGINE` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1548](https://attack.mitre.org/techniques/T1548/)

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization (NONE or AUTHENTICATE_ONLY) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

### [LOW] AgentCore gateway target uses the gateway's execution role - `aws_bedrockagentcore_gateway_target.partner_tools`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule | **Rule:** `AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS` | **Location:** `plan.json:39`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The target is called with the gateway's execution role (GATEWAY_IAM_ROLE), although a target of its type can be called with the caller's own identity. That one role is shared by every target configured this way, and its permissions are the upper bound of what any caller the gateway lets in can do through it, whoever the caller is. The rule fires on an AgentCore runtime, an MCP server and an OpenAPI target. It does not fire on a Lambda function, which takes no other credential, nor on a target type for which AWS lists no mode that carries the caller.

> **Mitigation:** Forward the caller's identity where the target can authorize it: caller IAM credentials (CALLER_IAM_CREDENTIALS) or token passthrough (JWT_PASSTHROUGH) for an AgentCore runtime, OAuth with the authorization code or token exchange grant for an MCP server or an OpenAPI target. Otherwise scope the gateway role to exactly what its targets need and use a separate gateway for targets that need more.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_gateway.tools` (gateway)

**Roles:** `aws_iam_role.gateway`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `gateway.invoke` | `aws_bedrockagentcore_gateway_target.partner_tools` | conditional | - | 1 | `83d181e016ec` |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


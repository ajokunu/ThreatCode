# ThreatCode Threat Model Report

**Scanned resources:** 3
**Total threats:** 6
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 1 |
| :blue_circle: Low | 4 |

## Elevation Of Privilege

### :blue_circle: AgentCore gateway without a policy engine

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule
**MITRE ATT&CK:** T1548

No policy engine is attached to the gateway. A policy engine is where the gateway itself decides per tool call who may call which tool with which input. Without one, every caller the gateway lets in can call every tool of every target unless an interceptor Lambda function or the target decides otherwise; this rule does not look at interceptors. On a gateway that offloads authorization \(NONE or AUTHENTICATE_ONLY\) a policy engine is one of the three places AWS names for enforcing it.

> **Mitigation:** Attach a policy engine in ENFORCE mode with policies that permit only the tool calls each caller needs. An enforcing engine denies by default. Where an interceptor Lambda function already authorizes every call, this finding can be accepted.

### :blue_circle: AgentCore gateway target uses the gateway's execution role

**Severity:** Low | **Resource:** `ToolsGatewayPartnerToolsA2B7624E` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The target is called with the gateway's execution role \(GATEWAY_IAM_ROLE\), although a target of its type can be called with the caller's own identity. That one role is shared by every target configured this way, and its permissions are the upper bound of what any caller the gateway lets in can do through it, whoever the caller is. The rule fires on an AgentCore runtime, an MCP server and an OpenAPI target. It does not fire on a Lambda function, which takes no other credential, nor on a target type for which AWS lists no mode that carries the caller.

> **Mitigation:** Forward the caller's identity where the target can authorize it: caller IAM credentials \(CALLER_IAM_CREDENTIALS\) or token passthrough \(JWT_PASSTHROUGH\) for an AgentCore runtime, OAuth with the authorization code or token exchange grant for an MCP server or an OpenAPI target. Otherwise scope the gateway role to exactly what its targets need and use a separate gateway for targets that need more.

## Information Disclosure

### :blue_circle: AgentCore gateway not encrypted with a customer managed key

**Severity:** Low | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule
**MITRE ATT&CK:** T1530

The gateway names no KMS key, so its data at rest is encrypted with a key the service manages. The data is encrypted either way; without a customer managed key the account cannot control who may use the key, rotate it on its own schedule, disable it, or audit its use.

> **Mitigation:** Set the gateway's KMS key ARN to a customer managed key whose key policy allows the gateway service role.

## Spoofing

### :orange_circle: AgentCore gateway with no inbound authentication

**Severity:** High | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** rule
**MITRE ATT&CK:** T1190

The gateway's authorizer type is NONE. It performs no inbound authentication or authorization: requests can be unauthenticated and any caller is forwarded to the targets. Unless a policy engine, an interceptor Lambda function or the target itself enforces authorization, anyone who can reach the gateway URL can use its tools with the credentials the gateway holds for them.

> **Mitigation:** Use CUSTOM_JWT or AWS_IAM inbound authorization. Where NONE is intended, for example in front of a runtime that validates the token itself, make sure every target enforces authorization, and deny creating NONE gateways elsewhere with the bedrock-agentcore:GatewayAuthorizerType condition key.

## Tampering

### :yellow_circle: Agent reaches a resource that is not its own \(gateway.invoke\)

**Severity:** Medium | **Resource:** `ToolsGateway8B0F5FDE` | **Source:** path
**MITRE ATT&CK:** T1078.004

ToolsGateway8B0F5FDE accepts requests from anyone. Whoever controls it can use gateway.invoke on ToolsGatewayPartnerToolsA2B7624E. Call the tools of a gateway, with the credentials the gateway holds for them. Hops: 1. ToolsGateway8B0F5FDE -\> ToolsGatewayPartnerToolsA2B7624E: gateway.invoke \(influence, definite\), no grant is needed: ToolsGateway8B0F5FDE has no inbound auth: it forwards the request of anyone to its targets, and no credentials are needed.

**Attack path** `6784b3ab7daa` (definite, 1 hop): `ToolsGateway8B0F5FDE` -> `ToolsGatewayPartnerToolsA2B7624E`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `ToolsGateway8B0F5FDE` | `ToolsGatewayPartnerToolsA2B7624E` | influence | `gateway.invoke` | definite | No grant is needed: ToolsGateway8B0F5FDE has no inbound auth: it forwards the request of anyone to its targets, and no credentials are needed. |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :blue_circle: AgentCore gateway target is a remote MCP server

**Severity:** Low | **Resource:** `ToolsGatewayPartnerToolsA2B7624E` | **Source:** rule
**MITRE ATT&CK:** T1199, T1195.002

The target is an MCP server reached at an endpoint URL. The gateway fetches the tools from that server with tools/list, when the target is created, updated or synchronized, or at invocation in DYNAMIC listing mode, and every tool result comes from it. So whoever operates or compromises the server decides what the agent reads as tool descriptions and tool output. A static tool schema on the target pins the descriptions; the results still come from the server.

> **Mitigation:** Add only MCP servers whose operator you trust, pin the endpoint to a server you control where you can, give the target a static tool schema so that the server cannot change its tool descriptions, authenticate to it with OAuth instead of leaving outbound authorization off, and restrict with a policy engine which of its tools may be called.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `ToolsGateway8B0F5FDE` (gateway)

**Roles:** `ToolsGatewayRole270CAD48`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `gateway.invoke` | `ToolsGatewayPartnerToolsA2B7624E` | definite | - | 1 | `6784b3ab7daa` |

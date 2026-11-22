# ThreatCode Threat Model Report

**Scanned resources:** 7
**Total threats:** 9
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :yellow_circle: Medium | 6 |
| :blue_circle: Low | 3 |

## Denial Of Service

### :blue_circle: KMS key without deletion protection

**Severity:** Low | **Resource:** `aws_kms_key.gateway` | **Source:** rule
**MITRE ATT&CK:** T1485

The KMS key does not have deletion window configured to prevent accidental deletion.

> **Mitigation:** Set deletion_window_in_days to at least 7 days.

## Elevation Of Privilege

### :blue_circle: AgentCore gateway target uses the gateway's execution role

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule
**MITRE ATT&CK:** T1078.004

The target is called with the gateway's execution role \(GATEWAY_IAM_ROLE\), although a target of its type can be called with the caller's own identity. That one role is shared by every target configured this way, and its permissions are the upper bound of what any caller the gateway lets in can do through it, whoever the caller is. The rule fires on an AgentCore runtime, an MCP server and an OpenAPI target. It does not fire on a Lambda function, which takes no other credential, nor on a target type for which AWS lists no mode that carries the caller.

> **Mitigation:** Forward the caller's identity where the target can authorize it: caller IAM credentials \(CALLER_IAM_CREDENTIALS\) or token passthrough \(JWT_PASSTHROUGH\) for an AgentCore runtime, OAuth with the authorization code or token exchange grant for an MCP server or an OpenAPI target. Otherwise scope the gateway role to exactly what its targets need and use a separate gateway for targets that need more.

## Tampering

### :yellow_circle: Trust boundary crossing: dmz -\> private

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway.tools \(dmz zone\) to aws_kms_key.gateway \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: dmz -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway.tools \(dmz zone\) to aws_bedrockagentcore_policy_engine.tools \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: dmz -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway.tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway.tools \(dmz zone\) to aws_iam_role.gateway \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: internet -\> dmz

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_gateway_target.partner_tools \(internet zone\) to aws_bedrockagentcore_gateway.tools \(dmz zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> dmz

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_policy.allow_order_lookup` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_policy.allow_order_lookup \(management zone\) to aws_bedrockagentcore_gateway.tools \(dmz zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_policy_engine.tools` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_policy_engine.tools \(management zone\) to aws_kms_key.gateway \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :blue_circle: AgentCore gateway target is a remote MCP server

**Severity:** Low | **Resource:** `aws_bedrockagentcore_gateway_target.partner_tools` | **Source:** rule
**MITRE ATT&CK:** T1199, T1195.002

The target is an MCP server reached at an endpoint URL. The gateway fetches the tools from that server with tools/list, when the target is created, updated or synchronized, or at invocation in DYNAMIC listing mode, and every tool result comes from it. So whoever operates or compromises the server decides what the agent reads as tool descriptions and tool output. A static tool schema on the target pins the descriptions; the results still come from the server.

> **Mitigation:** Add only MCP servers whose operator you trust, pin the endpoint to a server you control where you can, give the target a static tool schema so that the server cannot change its tool descriptions, authenticate to it with OAuth instead of leaving outbound authorization off, and restrict with a policy engine which of its tools may be called.

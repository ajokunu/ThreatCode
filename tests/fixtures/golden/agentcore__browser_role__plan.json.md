# ThreatCode Threat Model Report

**Scanned resources:** 8
**Total threats:** 13
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 1 |
| :yellow_circle: Medium | 8 |
| :blue_circle: Low | 3 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Execution role attached to an AgentCore browser

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_browser.portal` | **Source:** rule
**MITRE ATT&CK:** T1552.005

An execution role is attached to the custom browser. Its credentials are served by the metadata service of the browser's microVM, in every network mode. Anyone allowed bedrock-agentcore:StartBrowserSession and ConnectBrowserAutomationStream can drive a session and obtain them. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the browser without an execution role where you can. Otherwise give the role only what the browser needs, restrict the session actions to the agents that use it, and log CloudTrail data events for AWS::BedrockAgentCore::BrowserCustom.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.portal_login` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `aws_secretsmanager_secret.portal_login` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.portal_login` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :blue_circle: AgentCore browser in PUBLIC network mode

**Severity:** Low | **Resource:** `aws_bedrockagentcore_browser.portal` | **Source:** rule
**MITRE ATT&CK:** T1567

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### :blue_circle: AgentCore browser in PUBLIC network mode

**Severity:** Low | **Resource:** `aws_bedrockagentcore_browser.research` | **Source:** rule
**MITRE ATT&CK:** T1567

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.assistant` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Tampering

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.assistant` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.assistant \(private zone\) to aws_iam_role_policy.assistant \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_agent_runtime.assistant` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_agent_runtime.assistant \(private zone\) to aws_iam_role.assistant \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: private -\> management

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_browser.portal` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_bedrockagentcore_browser.portal \(private zone\) to aws_iam_role.portal_browser \(management zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.assistant` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.assistant \(management zone\) to aws_bedrockagentcore_browser.portal \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.assistant` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.assistant \(management zone\) to aws_bedrockagentcore_browser.research \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

### :yellow_circle: Trust boundary crossing: management -\> private

**Severity:** Medium | **Resource:** `aws_iam_role_policy.portal_browser` | **Source:** boundary
**MITRE ATT&CK:** T1040, T1557

Data flows from aws_iam_role_policy.portal_browser \(management zone\) to aws_secretsmanager_secret.portal_login \(private zone\), crossing a trust boundary. This flow should be authenticated, encrypted, and validated.

> **Mitigation:** Ensure all data crossing trust boundaries is encrypted in transit \(TLS/mTLS\), authenticated, and validated at the receiving end.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.assistant` (runtime)

**Roles:** `aws_iam_role.assistant`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `browser.drive` | `external:browser:<unknown:data.aws_iam_policy_document.assistant#0>` | unknown | `aws_iam_role.assistant` | 1 | unknown reach |
| `browser.drive` | `external:browser:<unknown:data.aws_iam_policy_document.assistant#1>` | unknown | `aws_iam_role.assistant` | 1 | unknown reach |

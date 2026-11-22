# ThreatCode Threat Model Report

**Scanned resources:** 6
**Total threats:** 8
**Timestamp:** 2026-01-01T00:00:00+00:00

## Summary

| Severity | Count |
|----------|-------|
| :orange_circle: High | 2 |
| :yellow_circle: Medium | 2 |
| :blue_circle: Low | 3 |
| :white_circle: Info | 1 |

## Elevation Of Privilege

### :yellow_circle: Execution role attached to an AgentCore browser

**Severity:** Medium | **Resource:** `PortalBrowser1330F04B` | **Source:** rule
**MITRE ATT&CK:** T1552.005

An execution role is attached to the custom browser. Its credentials are served by the metadata service of the browser's microVM, in every network mode. Anyone allowed bedrock-agentcore:StartBrowserSession and ConnectBrowserAutomationStream can drive a session and obtain them. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the browser without an execution role where you can. Otherwise give the role only what the browser needs, restrict the session actions to the agents that use it, and log CloudTrail data events for AWS::BedrockAgentCore::BrowserCustom.

### :blue_circle: Secrets Manager secret without resource policy

**Severity:** Low | **Resource:** `PortalLoginF62010B2` | **Source:** rule
**MITRE ATT&CK:** T1078

The secret does not have a resource-based policy attached. Without a policy, access is governed only by IAM identity policies.

> **Mitigation:** Attach a resource-based policy to restrict secret access.

## Information Disclosure

### :orange_circle: Secrets Manager secret without rotation

**Severity:** High | **Resource:** `PortalLoginF62010B2` | **Source:** rule
**MITRE ATT&CK:** T1528

The secret does not have automatic rotation configured. Stale secrets increase the window of compromise.

> **Mitigation:** Enable automatic rotation with an appropriate Lambda function.

### :orange_circle: Agent reaches a resource that is not its own \(secrets.read\)

**Severity:** High | **Resource:** `AssistantAgentRuntime4242007E` | **Source:** path
**MITRE ATT&CK:** T1555.006

AssistantAgentRuntime4242007E is an agent and is taken to be prompt-injected. Whoever controls it can use secrets.read on PortalLoginF62010B2, which is not its own. Read the value of a secret in Secrets Manager. Hops: 1. AssistantAgentRuntime4242007E -\> PortalBrowser1330F04B: browser.drive \(assume, definite\), allowed by bedrock-agentcore:StartBrowserSession on \<node:PortalBrowser1330F04B#arn\> \(statement 0 of AssistantAgentRole4DFCDA71#Policies.0.PolicyDocument\); bedrock-agentcore:ConnectBrowserAutomationStream on * \(statement 1 of AssistantAgentRole4DFCDA71#Policies.0.PolicyDocument\). 2. PortalBrowser1330F04B -\> PortalLoginF62010B2: secrets.read \(access, definite\), allowed by secretsmanager:GetSecretValue on \<node:PortalLoginF62010B2#arn\> \(statement 0 of PortalBrowserRole127AED48#Policies.0.PolicyDocument\).

**Attack path** `b9e5c002d951` (definite, 2 hops): `AssistantAgentRuntime4242007E` -> `PortalBrowser1330F04B` -> `PortalLoginF62010B2`

| Hop | From | To | Kind | Capability | Certainty | Allowed by |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AssistantAgentRuntime4242007E` | `PortalBrowser1330F04B` | assume | `browser.drive` | definite | `bedrock-agentcore:StartBrowserSession` on `<node:PortalBrowser1330F04B#arn>`, statement 0 `StartBrowserSessions` of `AssistantAgentRole4DFCDA71#Policies.0.PolicyDocument`; `bedrock-agentcore:ConnectBrowserAutomationStream` on `*`, statement 1 `ConnectBrowserStreams` of `AssistantAgentRole4DFCDA71#Policies.0.PolicyDocument` |
| 2 | `PortalBrowser1330F04B` | `PortalLoginF62010B2` | access | `secrets.read` | definite | `secretsmanager:GetSecretValue` on `<node:PortalLoginF62010B2#arn>`, statement 0 `ReadPortalLogin` of `PortalBrowserRole127AED48#Policies.0.PolicyDocument` |

> **Mitigation:** Grant the role of the agent only the resources the agent needs, named by reference to each resource and not by a wildcard, give each agent a role of its own, and remove the statements cited above where the agent does not need them.

### :yellow_circle: Secrets Manager secret without custom KMS key

**Severity:** Medium | **Resource:** `PortalLoginF62010B2` | **Source:** rule
**MITRE ATT&CK:** T1530

The secret uses the default AWS-managed encryption key instead of a customer-managed KMS key for encryption.

> **Mitigation:** Specify a customer-managed KMS key for secret encryption.

### :blue_circle: AgentCore browser in PUBLIC network mode

**Severity:** Low | **Resource:** `PortalBrowser1330F04B` | **Source:** rule
**MITRE ATT&CK:** T1567

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### :blue_circle: AgentCore browser in PUBLIC network mode

**Severity:** Low | **Resource:** `ResearchBrowser3B5A360B` | **Source:** rule
**MITRE ATT&CK:** T1567

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### :white_circle: AgentCore runtime in PUBLIC network mode

**Severity:** Info | **Resource:** `AssistantAgentRuntime4242007E` | **Source:** rule
**MITRE ATT&CK:** T1567

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is reported above as an attack path; every other row is inventory.

### `AssistantAgentRuntime4242007E` (runtime)

**Roles:** `AssistantAgentRole4DFCDA71`, `PortalBrowserRole127AED48`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `browser.drive` | `PortalBrowser1330F04B` | definite | `AssistantAgentRole4DFCDA71` | 1 | own resource |
| `secrets.read` | `PortalLoginF62010B2` | definite | `PortalBrowserRole127AED48` | 2 | `b9e5c002d951` |

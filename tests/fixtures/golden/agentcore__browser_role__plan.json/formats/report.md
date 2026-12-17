# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 3 low, 1 info
- **Input:** `tests/fixtures/agentcore/browser_role/plan.json`
- **Scanned resources:** 8
- **Total threats:** 6

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 3 |
| [INFO] | 1 |

## Top risks (6)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | Execution role attached to an AgentCore browser | `aws_bedrockagentcore_browser.portal` | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| 2 | [MEDIUM] | Secrets Manager secret without rotation | `aws_secretsmanager_secret.portal_login` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 3 | [LOW] | AgentCore browser in PUBLIC network mode | `aws_bedrockagentcore_browser.portal` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 4 | [LOW] | AgentCore browser in PUBLIC network mode | `aws_bedrockagentcore_browser.research` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 5 | [LOW] | Secrets Manager secret not encrypted with a customer-managed KMS key | `aws_secretsmanager_secret.portal_login` | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| 6 | [INFO] | AgentCore runtime in PUBLIC network mode | `aws_bedrockagentcore_agent_runtime.assistant` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Information Disclosure

### [MEDIUM] Secrets Manager secret without rotation - `aws_secretsmanager_secret.portal_login`

**Severity:** Medium | **Resource:** `aws_secretsmanager_secret.portal_login` | **Source:** rule | **Rule:** `SM_NO_ROTATION` | **Location:** `plan.json:236`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret has no automatic rotation configured. A secret that never changes stays valid for as long as it exists, so a credential that leaked months ago still works. Rotation limits how long a leaked value is useful.

> **Mitigation:** Add an aws_secretsmanager_secret_rotation resource with a rotation Lambda function and a rotation_rules schedule of 90 days or less.

### [LOW] AgentCore browser in PUBLIC network mode - `aws_bedrockagentcore_browser.portal`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_browser.portal` | **Source:** rule | **Rule:** `AGENTCORE_BROWSER_PUBLIC_NETWORK` | **Location:** `plan.json:67`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### [LOW] AgentCore browser in PUBLIC network mode - `aws_bedrockagentcore_browser.research`

**Severity:** Low | **Resource:** `aws_bedrockagentcore_browser.research` | **Source:** rule | **Rule:** `AGENTCORE_BROWSER_PUBLIC_NETWORK` | **Location:** `plan.json:105`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

The custom browser runs in PUBLIC network mode, which lets it access public internet resources. In VPC mode it would have no internet access by default and could reach only what the VPC lets it reach. A browser reads pages an attacker can write, and the execution role's credentials, if a role is attached, are readable in the microVM in every network mode.

> **Mitigation:** Where the browser only needs internal sites, or a fixed set of sites, run it in VPC mode behind egress controls. Attach no execution role unless a feature you use needs one.

### [LOW] Secrets Manager secret not encrypted with a customer-managed KMS key - `aws_secretsmanager_secret.portal_login`

**Severity:** Low | **Resource:** `aws_secretsmanager_secret.portal_login` | **Source:** rule | **Rule:** `SM_NO_KMS_KEY` | **Location:** `plan.json:236`

**MITRE ATT&CK:** [T1555.006](https://attack.mitre.org/techniques/T1555/006/)

The secret uses the default AWS managed key (aws/secretsmanager) instead of a customer-managed KMS key. The secret is encrypted, but the AWS managed key cannot be restricted by a key policy you write and cannot be shared across accounts. A customer-managed key adds a second permission check and an audit trail on every read.

> **Mitigation:** Set kms_key_id to a customer-managed KMS key.

### [INFO] AgentCore runtime in PUBLIC network mode - `aws_bedrockagentcore_agent_runtime.assistant`

**Severity:** Info | **Resource:** `aws_bedrockagentcore_agent_runtime.assistant` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:7`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Elevation of Privilege

### [MEDIUM] Execution role attached to an AgentCore browser - `aws_bedrockagentcore_browser.portal`

**Severity:** Medium | **Resource:** `aws_bedrockagentcore_browser.portal` | **Source:** rule | **Rule:** `AGENTCORE_BROWSER_EXECUTION_ROLE` | **Location:** `plan.json:67`

**MITRE ATT&CK:** [T1552.005](https://attack.mitre.org/techniques/T1552/005/)

An execution role is attached to the custom browser. Its credentials are served by the metadata service of the browser's microVM, in every network mode. Anyone allowed bedrock-agentcore:StartBrowserSession and ConnectBrowserAutomationStream can drive a session and obtain them. The role is optional: without one there are no credentials to expose. A role whose reference is computed at plan time counts as attached: a Terraform plan leaves the argument unknown only when the configuration assigns it.

> **Mitigation:** Run the browser without an execution role where you can. Otherwise give the role only what the browser needs, restrict the session actions to the agents that use it, and log CloudTrail data events for AWS::BedrockAgentCore::BrowserCustom.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `aws_bedrockagentcore_agent_runtime.assistant` (runtime)

**Roles:** `aws_iam_role.assistant`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `browser.drive` | `external:browser:<unknown:data.aws_iam_policy_document.assistant#0>` | unknown | `aws_iam_role.assistant` | 1 | unknown reach |
| `browser.drive` | `external:browser:<unknown:data.aws_iam_policy_document.assistant#1>` | unknown | `aws_iam_role.assistant` | 1 | unknown reach |

## Coverage

- 1 file discovered, 1 unit parsed
- No input errors or coverage gaps were recorded.


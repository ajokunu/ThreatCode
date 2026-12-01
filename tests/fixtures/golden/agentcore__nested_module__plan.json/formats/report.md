# ThreatCode Threat Model Report
<!-- threatcode-report -->

- **Verdict:** 2 medium, 6 low, 2 info
- **Input:** `tests/fixtures/agentcore/nested_module/plan.json`
- **Scanned resources:** 12
- **Total threats:** 10

## Summary

| Severity | Count |
|----------|-------|
| [MEDIUM] | 2 |
| [LOW] | 6 |
| [INFO] | 2 |

## Top risks (10)

| # | Severity | Finding | Resource | ATT&CK |
|---|----------|---------|----------|--------|
| 1 | [MEDIUM] | AgentCore execution role trust policy without source conditions | `module.agent["billing"].module.role.aws_iam_role.this` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 2 | [MEDIUM] | AgentCore execution role trust policy without source conditions | `module.agent["support"].module.role.aws_iam_role.this` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| 3 | [LOW] | SSM parameter without allowed pattern | `aws_ssm_parameter.billing_role_arn` |  |
| 4 | [LOW] | SSM parameter without description | `aws_ssm_parameter.billing_role_arn` |  |
| 5 | [LOW] | SSM parameter without allowed pattern | `aws_ssm_parameter.runtime_arn["billing"]` |  |
| 6 | [LOW] | SSM parameter without description | `aws_ssm_parameter.runtime_arn["billing"]` |  |
| 7 | [LOW] | SSM parameter without allowed pattern | `aws_ssm_parameter.runtime_arn["support"]` |  |
| 8 | [LOW] | SSM parameter without description | `aws_ssm_parameter.runtime_arn["support"]` |  |
| 9 | [INFO] | AgentCore runtime in PUBLIC network mode | `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` | [T1567](https://attack.mitre.org/techniques/T1567/) |
| 10 | [INFO] | AgentCore runtime in PUBLIC network mode | `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` | [T1567](https://attack.mitre.org/techniques/T1567/) |

## Spoofing

### [MEDIUM] AgentCore execution role trust policy without source conditions - `module.agent["billing"].module.role.aws_iam_role.this`

**Severity:** Medium | **Resource:** `module.agent["billing"].module.role.aws_iam_role.this` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION` | **Location:** `plan.json:223`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

### [MEDIUM] AgentCore execution role trust policy without source conditions - `module.agent["support"].module.role.aws_iam_role.this`

**Severity:** Medium | **Resource:** `module.agent["support"].module.role.aws_iam_role.this` | **Source:** rule | **Rule:** `AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION` | **Location:** `plan.json:415`

**MITRE ATT&CK:** [T1078.004](https://attack.mitre.org/techniques/T1078/004/)

The trust policy lets the AgentCore service assume the role in a statement that has neither a condition on aws:SourceAccount nor one on aws:SourceArn. The trust policy AWS documents carries both, and they are what keeps the service from assuming the role for a resource of another account. A condition on either key counts as a pin here, whatever its value: the value AWS documents for aws:SourceArn ends in a wildcard and covers every AgentCore resource of the account and Region, so a role that passes this rule is tied to the account, not to one resource.

> **Mitigation:** Add a StringEquals condition on aws:SourceAccount for this account and an ArnLike condition on aws:SourceArn, as AWS documents. To tie the role to one resource, name that resource's ARN in aws:SourceArn in place of the documented wildcard.

## Tampering

### [LOW] SSM parameter without allowed pattern - `aws_ssm_parameter.billing_role_arn`

**Severity:** Low | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** rule | **Rule:** `SSM_NO_ALLOWED_PATTERN` | **Location:** `plan.json:38`

The parameter does not define an allowed_pattern. Any value that fits the type can be stored, including a malformed one that a consumer then misreads.

> **Mitigation:** Define an allowed_pattern that matches the values the consumers expect.

### [LOW] SSM parameter without allowed pattern - `aws_ssm_parameter.runtime_arn["billing"]`

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** rule | **Rule:** `SSM_NO_ALLOWED_PATTERN` | **Location:** `plan.json:68`

The parameter does not define an allowed_pattern. Any value that fits the type can be stored, including a malformed one that a consumer then misreads.

> **Mitigation:** Define an allowed_pattern that matches the values the consumers expect.

### [LOW] SSM parameter without allowed pattern - `aws_ssm_parameter.runtime_arn["support"]`

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** rule | **Rule:** `SSM_NO_ALLOWED_PATTERN` | **Location:** `plan.json:99`

The parameter does not define an allowed_pattern. Any value that fits the type can be stored, including a malformed one that a consumer then misreads.

> **Mitigation:** Define an allowed_pattern that matches the values the consumers expect.

## Repudiation

### [LOW] SSM parameter without description - `aws_ssm_parameter.billing_role_arn`

**Severity:** Low | **Resource:** `aws_ssm_parameter.billing_role_arn` | **Source:** rule | **Rule:** `SSM_NO_DESCRIPTION` | **Location:** `plan.json:38`

The parameter has no description, so its purpose and owner are not recorded. When a value changes unexpectedly, nobody can tell which system depends on it or who should have changed it.

> **Mitigation:** Add a description that names the owner and the system that reads the parameter.

### [LOW] SSM parameter without description - `aws_ssm_parameter.runtime_arn["billing"]`

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["billing"]` | **Source:** rule | **Rule:** `SSM_NO_DESCRIPTION` | **Location:** `plan.json:68`

The parameter has no description, so its purpose and owner are not recorded. When a value changes unexpectedly, nobody can tell which system depends on it or who should have changed it.

> **Mitigation:** Add a description that names the owner and the system that reads the parameter.

### [LOW] SSM parameter without description - `aws_ssm_parameter.runtime_arn["support"]`

**Severity:** Low | **Resource:** `aws_ssm_parameter.runtime_arn["support"]` | **Source:** rule | **Rule:** `SSM_NO_DESCRIPTION` | **Location:** `plan.json:99`

The parameter has no description, so its purpose and owner are not recorded. When a value changes unexpectedly, nobody can tell which system depends on it or who should have changed it.

> **Mitigation:** Add a description that names the owner and the system that reads the parameter.

## Information Disclosure

### [INFO] AgentCore runtime in PUBLIC network mode - `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this`

**Severity:** Info | **Resource:** `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:134`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

### [INFO] AgentCore runtime in PUBLIC network mode - `module.agent["support"].aws_bedrockagentcore_agent_runtime.this`

**Severity:** Info | **Resource:** `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` | **Source:** rule | **Rule:** `AGENTCORE_RUNTIME_PUBLIC_NETWORK` | **Location:** `plan.json:326`

**MITRE ATT&CK:** [T1567](https://attack.mitre.org/techniques/T1567/)

A hardening recommendation. The runtime or harness runs in PUBLIC network mode. In VPC mode it would have no internet access by default and could reach only what the VPC's subnets, security groups and endpoints let it reach; AWS documents no such limit for PUBLIC mode, so this rule takes it that none of the account's network controls applies. Code in the microVM can read the execution role's credentials in every network mode, so network egress is what limits where a prompt-injected agent sends them or the data it reads.

> **Mitigation:** Run the agent in VPC mode in private subnets, with security groups and VPC endpoints that allow only the destinations it needs, and enable VPC Flow Logs. The condition keys bedrock-agentcore:subnets and bedrock-agentcore:securityGroups can require this for every runtime.

## Agent blast radius

What each agent can reach if it is prompt-injected, or called by anyone when it is a gateway without inbound auth. A row with a finding is an agent path, reported above unless the row says it is left out of this report or not shown in this Markdown; every other row is inventory.

### `module.agent["billing"].aws_bedrockagentcore_agent_runtime.this` (runtime)

**Roles:** `module.agent["billing"].module.role.aws_iam_role.this`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `module.agent["billing"].aws_bedrockagentcore_memory.this` | conditional | `module.agent["billing"].module.role.aws_iam_role.this` | 1 | - |

### `module.agent["support"].aws_bedrockagentcore_agent_runtime.this` (runtime)

**Roles:** `module.agent["support"].module.role.aws_iam_role.this`

| Capability | Target | Certainty | Role | Hops | Finding |
| --- | --- | --- | --- | --- | --- |
| `memory.read` | `module.agent["support"].aws_bedrockagentcore_memory.this` | conditional | `module.agent["support"].module.role.aws_iam_role.this` | 1 | - |

## Coverage

- 1 file discovered, 1 unit parsed
- **Coverage gaps (2):** part of the input was not analysed
  - `enrich.unresolved_companion` `plan.json`: aws_iam_role_policy 'module.agent\["billing"\].module.role.aws_iam_role_policy.memory' points at its target through 'aws_iam_role.this.id', which this scan cannot resolve, so it might configure any of the 2 aws_iam_role resources of this input; findings that rest on attached_policy_arns, attached_p...
  - `enrich.unresolved_companion` `plan.json`: aws_iam_role_policy 'module.agent\["support"\].module.role.aws_iam_role_policy.memory' points at its target through 'aws_iam_role.this.id', which this scan cannot resolve, so it might configure any of the 2 aws_iam_role resources of this input; findings that rest on attached_policy_arns, attached_p...


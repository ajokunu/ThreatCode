# AgentCore fixtures

Each directory here that holds an `intent.json` is one small stack, written three times, with what a correct analysis of it must report.
The rule, normalizer and path-analysis tests all read these files.
`tests/test_agentcore/test_fixture_templates.py` keeps the files of a fixture in line with each other and with the vendored AWS data.
Directories without an `intent.json` (`for_each_roles`, `nested_module`) belong to the reference-resolution tests and are not described here.

## Files

- `template.json` is CloudFormation in the shape `cdk synth` writes: logical ids with a hash suffix, `Fn::GetAtt` and `Fn::Join`, a `Metadata` path on every resource, and the bootstrap parameter and rule.
- `template.yml` is the same stack written by hand, with short-form tags (`!Ref`, `!GetAtt`, `!Sub`) and other logical ids.
- `main.tf` is the Terraform twin for `hashicorp/aws` 6.73.0, and the source that the guarded plan script makes `plan.json` from.
- `intent.json` says what a correct analysis must report.

The two templates are one stack: the test compares them resource by resource under the address map of the intent.
In a few places the YAML twin writes `!Ref` where the JSON twin reads the identifier with `Fn::GetAtt`, for a gateway, a memory, a policy engine and a harness.
For those types the value of `Ref` is a verified fact, so both forms are the same value and must give the same result.
No template uses `Ref` on a runtime, a code interpreter or a browser, because what it returns there is not settled.
Every account id is one of the three documentation ids, every name is made up, and every file is plain ASCII.
Nothing here is ever deployed, and no file was produced by running Terraform or the AWS CLI.

## How to read an intent

- `addresses` gives every resource a name and maps that name to its logical id in each template and to its Terraform address.
- `terraform_only` lists Terraform resources that have no resource of their own in CloudFormation, mostly inline role policies.
- `entries` lists the entry points: every runtime, every harness and every gateway without inbound auth.
- `conditions` lists the single-resource conditions that hold, each with a plain description and the derived fact that should be true.
- `role_findings` lists unscoped grants, one per role and capability, and is a lower bound until the capability catalog exists.
- `paths` lists the expected paths, each with its entry, target, capability, hops and certainty.
- `not_evaluable` lists roles that could not be evaluated and must be reported as such.
- `must_not_report` lists what a wrong analysis would report here, and why it is wrong.

A hop has one of three kinds.
An `assume` hop gains another role's credentials, and only such a hop can be followed by another.
An `influence` hop acts on another agent or on what it reads, without gaining its role.
An `access` hop is the last step of a path that uses a grant on data: reading a memory, pulling an image, reading a secret.
The design names only the first two kinds, because those are the ones that involve another principal.

Certainty is given per dialect, as `definite`, `conditional` or `absent`, each with its reason.
`absent` means the path must not be reported in that dialect.
In CloudFormation the policies are written with the pseudo parameters for partition, Region and account, so a wildcard ARN provably covers the nodes of the stack.
In Terraform every AgentCore ARN and every role binding is unknown at plan time, so every Terraform path is conditional at best.
The names under `derived_fact` that start with `_tc.` are the ones the design gives; the others are plain statements, and the normalizer may name them as it sees fit.
An intent covers the AgentCore conditions and paths only, and says nothing about findings of rules that are older than AgentCore support.

## Conditions

The names under `conditions` follow the list of single-resource rules in section 6 of the design.

- `gateway.no_inbound_auth`, `gateway.no_policy_engine`, `gateway.policy_engine_log_only`, `gateway.debug_exception_level`, `gateway.jwt_without_audience_or_client`, `gateway.no_customer_managed_key`
- `target.remote_mcp_server`, `target.gateway_role_credentials`, `target.static_api_key`
- `runtime.public_network`, `runtime.secret_in_environment`, `runtime.resource_policy_open`
- `code_interpreter.public_network`, `code_interpreter.execution_role_attached`, `browser.public_network`, `browser.execution_role_attached`
- `memory.no_customer_managed_key`
- `policy.log_only_enforcement`, `policy.validation_findings_ignored`, `policy.permit_all`
- `role.agentcore_wildcard`, `role.user_id_token_allowed`, `role.trust_without_source_conditions`, `role.full_access_managed_policy`, `role.shared_by_agents`

For every fixture the list of conditions is complete: a condition of this vocabulary that is not listed does not hold there.
No fixture here makes these conditions hold: `gateway.policy_engine_log_only`, `gateway.debug_exception_level`, `gateway.jwt_without_audience_or_client`, `target.static_api_key`, `runtime.secret_in_environment`, `runtime.resource_policy_open`, `code_interpreter.public_network`, `policy.log_only_enforcement`, `policy.validation_findings_ignored`, `policy.permit_all`, `role.agentcore_wildcard`, `role.full_access_managed_policy`.
The rules for them need fixtures of their own.

## `shared_wildcard_role`

Two agents, each with its own memory and image repository, share one execution role.
The role holds four statements of the starter toolkit's first role template word for word, and its ECR token statement.
A code interpreter with its own role, which reads one secret, stands beside them.
It must produce ten paths: each agent invokes the other, reads and writes the other's memory, pulls the other's image, and reads the secret through the interpreter.
It must produce the shared-role condition and one role-level finding per unscoped capability.
It must not produce a path from an agent to its own memory, repository or runtime, nor anything through the AWS-owned code interpreter.
All ten paths are definite in CloudFormation and conditional in Terraform.
Mirrors fact `research.toolkit.original-statements`, fact `research.unit42.wildcard-role` and fact `research.mitigant.four-statements`.

## `scoped_roles`

The stack of `shared_wildcard_role` after the fix: one role per agent, each scoped by reference to the agent's own repository and memory.
Of the code interpreters the roles name only the AWS-owned one, which has no execution role.
It must produce no path and no role-level finding.
It must not produce any of the ten paths of `shared_wildcard_role`, nor a shared-role condition.
What each agent reaches is its own and belongs in the blast-radius block.
Mirrors fact `research.toolkit.scoped-down`.

## `aws_documented_role`

One agent with the execution role and the trust policy that the AWS documentation gives today, word for word.
A second image repository, which the agent does not use, stands beside it.
It must produce one path, the agent pulling the other repository's image, and the condition that the role allows the workload token action for a caller-supplied user id.
The path is conditional in both dialects, because the documented policy writes out an account id and a Region.
It must not produce a trust-policy condition, because the documented trust policy pins the source account and ARN.
Mirrors fact `aws.execution-role.documented`, fact `aws.execution-role.trust-policy` and fact `aws.execution-role.user-id-token`.

## `anonymous_gateway`

A gateway with no inbound auth, no policy engine and no customer managed key, in front of a partner's remote MCP server that is called with the gateway's own role.
It must produce the three gateway conditions, the two target conditions and one path: anyone who can reach the gateway can call the partner's tools as the gateway.
It must not produce a path from the gateway to anything but its target, nor conditions about an authorizer or an engine that is not there.
Mirrors fact `aws.gateway.none-unauthenticated`, fact `aws.gateway.role-shared-by-targets` and fact `aws.policy.offloaded-gateways-engine`.

## `hardened_gateway`

The gateway of `anonymous_gateway` with a JWT authorizer that restricts audience and clients, a policy engine in ENFORCE with one narrow permit, and a customer managed key.
The target and its credentials are unchanged, so the pair isolates the three gateway controls.
It must produce no path and none of the gateway or policy conditions.
The two target conditions still hold and are listed; whether a rule stays silent on them behind a hardened gateway is for the rules to decide.
Mirrors fact `cfn.jwt-authorizer.properties`, fact `aws.policy.default-deny` and fact `cfn.encryption-key-properties`.

## `explicit_deny`

The stack of `shared_wildcard_role` with an explicit Deny on invoking the support agent, named by reference with its endpoints.
In CloudFormation it must produce nine definite paths, and must not produce the billing agent invoking the support agent.
In Terraform the Deny's resource is unknown at plan time, so it cannot be proven: all ten paths are conditional, the denied one included.
It must not report the denied path as definite in either dialect.
Mirrors fact `research.toolkit.original-statements` and fact `aws.runtime.endpoint-authorization`.

## `conditional_allow`

The stack of `shared_wildcard_role` with a Condition on a resource tag on the statement that lets the agents invoke runtimes.
It must produce ten paths, of which the two invoke paths are conditional in CloudFormation and the other eight definite.
It must not report an invoke path as definite, and must not drop it.
The role is shared and its statements are symmetric, so one Condition touches both directions of one capability.
Mirrors fact `research.toolkit.original-statements` and fact `iam.agentcore.runtime-invoke`.

## `permissions_boundary`

The stack of `shared_wildcard_role` with a permissions boundary on the shared role that allows images, memory, models and logs only.
In CloudFormation it must produce six conditional paths (memory and images), and must not produce the two invoke paths or the two interpreter paths.
In Terraform the boundary's ARN is unknown at plan time, so the cap cannot be proven: all ten paths are conditional.
It must not report any path as definite.
Mirrors fact `research.toolkit.original-statements`.

## `computed_policy`

One agent whose role policy cannot be read: a template parameter in CloudFormation, a `jsonencode` of a computed value in Terraform.
It must produce one not-evaluable finding on the role, and no path.
It must not stay silent about the role, and must not take any reach from the unreadable policy.
It mirrors no published source; it is a control for the rule that an unreadable policy is reported and never guessed at.

## `passrole_privesc`

An agent whose role may pass any role of the account, create a code interpreter and run code in custom interpreters.
Beside it stands a more privileged role that reads a secret and trusts the AgentCore service without source conditions.
It must produce one path: the agent creates an interpreter with that role and reads the secret.
It must not produce a path that gains the agent's own role, nor one through an existing interpreter, because there is none.
Mirrors fact `research.beyondtrust.new-resource-permissions` and fact `research.beyondtrust.agentcore-service-principal`.

## `runtime_exec`

An agent whose role may run shell commands in another agent's runtime, named by reference with its endpoints.
That runtime declares no JWT authorizer, so it takes calls signed with IAM credentials.
It must produce one path: the agent runs a command there, takes that agent's role and reads its secret.
It must not produce a path from the second agent to its own secret, nor a secret-in-environment condition for an environment variable that holds the secret's ARN.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.runtime-command-root` and fact `aws.runtime.command-exec`.

## `jwt_runtime`

The stack of `runtime_exec` with a JWT authorizer on the runtime that the command grant names.
It must produce no path.
It must not produce the path of `runtime_exec`, because a runtime configured for JWT inbound auth rejects the call.
Mirrors fact `research.beyondtrust.jwt-runtime-not-reachable`.

## `interpreter_role`

An agent with the two session actions on two code interpreters, one with an execution role that reads a secret and one without a role.
It must produce one path, through the interpreter with the role, and the condition that this interpreter has an execution role.
It must not produce anything through the interpreter without a role, because a session there has no credentials to expose.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.role-optional` and fact `research.beyondtrust.microvm-credentials`.

## `browser_role`

An agent that may start sessions on two custom browsers and connect to their automation streams, one browser with an execution role that reads a secret and one without a role.
It must produce one path, through the browser with the role, and the condition that this browser has an execution role.
It must not produce anything through the browser without a role, nor an unscoped-grant finding for the stream action, which can only be granted on every resource.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.role-optional` and fact `iam.agentcore.browser-sessions`.

## `lambda_target_modify`

A gateway with IAM inbound auth whose one target is a Lambda function, and an agent whose role may replace that function's code.
It must produce one path: the agent replaces the code, runs as the function's role and reads the function's secret.
It must not produce a path that starts at the gateway, which is not anonymous, nor a second path for the poisoned tool.
Mirrors fact `research.xm.vector-permissions`.

## `harness`

A harness with its own role, which calls models and reads one secret, and an agent whose role may run commands in the harness, named by reference.
It must produce one path: the agent runs a command in the harness, takes its role and reads the secret.
It must not produce a path from the harness to its own secret, nor a finding for calling models.
That the command action works against a harness ARN rests on one write-up, which the intent notes.
Mirrors fact `research.beyondtrust.existing-resource-permissions` and fact `cfn.harness.shape`.

# AgentCore fixtures

Each directory here that holds an `intent.json` is one small stack, written three times, with what a correct analysis of it must report.
The rule, normalizer and path-analysis tests all read these files.
`tests/test_agentcore/test_fixture_templates.py` keeps the files of a fixture in line with each other and with the vendored AWS data.
`tests/test_agentcore/test_normalize_fixtures.py` holds the single-resource conditions of every form to the intent.
`tests/test_agentcore/test_fixture_paths.py` scans every form end to end and holds the paths, the role findings and what was not evaluated to the intent and to the recorded `expected.json`.
`tests/test_agentcore/test_fixture_engine.py` changes the fixtures in ways that mean nothing (other names, another order, one more resource) and holds the report to what it was.
Directories without an `intent.json` (`for_each_roles`, `nested_module`) belong to the reference-resolution tests and are not described here; the engine tests scan them too, and each of their agents reaches its own memory only.
`deployed_gateway` has no `intent.json` either: it holds one more form of `anonymous_gateway`, and its section is at the end.

## Files

- `template.json` is CloudFormation in the shape `cdk synth` writes: logical ids with a hash suffix, `Fn::GetAtt` and `Fn::Join`, a `Metadata` path on every resource, and the bootstrap parameter and rule.
- `template.yml` is the same stack written by hand, with short-form tags (`!Ref`, `!GetAtt`, `!Sub`) and other logical ids.
- `main.tf` is the Terraform twin for `hashicorp/aws` 6.73.0, and the source that the guarded plan script makes `plan.json` from.
- `plan.json` is what `terraform show -json` prints for the plan of `main.tf`, made by `scripts/regen_terraform_fixtures.sh` and reformatted only by indentation.
- `plan.provenance.json` says which Terraform and provider versions made the plan, with which commands, and which two fields differ between runs.
- `deployed_stack` alone also holds `plan.create.json`, the plan the script made, and `deployed.json`, the values of the deployed stack; its `plan.json` is derived from the two (see its section).
- `deployed_gateway` holds no templates, no `main.tf` and no intent, only `deployed.json`, `plan.deployed.json` derived from a plan of `anonymous_gateway`, its provenance and `expected.json` (see its section).
- `intent.json` says what a correct analysis must report, and is written by hand.
- `expected.json` is recorded from a scan and holds the path findings of each form: rule id, entry, target, hops and certainty.

The two templates are one stack: the test compares them resource by resource under the address map of the intent.
In a few places the YAML twin writes `!Ref` where the JSON twin reads the identifier with `Fn::GetAtt`, for a gateway, a memory, a policy engine and a harness.
For those types the value of `Ref` is a verified fact, so both forms are the same value and must give the same result.
No template uses `Ref` on a runtime, a code interpreter or a browser, because what it returns there is not settled.
Every account id is one of the three documentation ids, every name is made up, and every file is plain ASCII.
Nothing here is ever deployed, and no file was produced with the AWS CLI or with AWS credentials.
A plan is made offline with mock credentials and is never applied, so every attribute the provider computes is unknown in it; the exceptions are the derived plans of `deployed_stack` and `deployed_gateway`.
The script checks with `--check` that a committed plan is what Terraform makes of its source now.
The scan of a raw `main.tf` follows no reference, so it reports no path and says that the role of each agent is not known; the plan is the Terraform input these fixtures are about.

## The recordings

`expected.json` is compared exactly, so a path too many fails as a path too few does.
After an intended change it is recorded again with `THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_agentcore/test_fixture_paths.py`, and the diff is reviewed.
A recording the intent does not allow fails the tests that compare the scan with the intent, so a wrong analysis cannot be recorded into a passing suite.
The whole report of each `template.json` and each `plan.json` is recorded as well, in JSON, Markdown, SARIF and SVG, under `tests/fixtures/golden/` with the prefix `agentcore__`.
Those are recorded again with `THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_ir/test_golden.py tests/test_ir/test_golden_formats.py`.
The YAML template has no recording of the whole report, because it is the same stack under other logical ids.

## How to read an intent

- `addresses` gives every resource a name and maps that name to its logical id in each template and to its Terraform address.
- `terraform_only` lists Terraform resources that have no resource of their own in CloudFormation, mostly inline role policies.
- `entries` lists the entry points: every runtime, every harness and every gateway without inbound auth.
- `conditions` lists the single-resource conditions that hold, each with a plain description and the derived fact that should be true.
- A condition may carry `unknown_in`, the dialects in which its fact cannot be determined, each with the reason; the rule does not fire there.
- `role_findings` lists unscoped grants, one per role and capability; the list is exact, and an entry may carry `only_in` for the dialects it holds in.
- `paths` lists the expected paths, each with its entry, target, capability, hops and certainty.
- `not_evaluable` lists roles that could not be evaluated and must be reported as such; an entry may carry `only_in` as well.
- `must_not_report` lists what a wrong analysis would report here, and why it is wrong.

Every capability in an intent is an id of the capability catalog (`threatcode.agentcore.capabilities`), and every hop has the kind the catalog gives its capability.
The four ways to create a resource and pass it a role are one capability, `iam.pass_role_create`.

A hop has one of three kinds.
An `assume` hop gains another role's credentials, and only such a hop can be followed by another.
An `influence` hop acts on another agent or on what it reads, without gaining its role.
An `access` hop is the last step of a path that uses a grant on data: reading a memory, pulling an image, reading a secret.
All three are members of `HopKind`; the design first named only the first two, and the third was added so that a read of data is not called influence.
One hop cites no grant: a gateway without inbound auth forwards the calls of anyone to its targets, and that hop rests on the fact that the gateway is open.

Certainty is given per dialect, as `definite`, `conditional` or `absent`, each with its reason.
`absent` means the path must not be reported in that dialect.
In CloudFormation the policies are written with the pseudo parameters for partition, Region and account, so a wildcard ARN provably covers the nodes of the stack.
In a plan that creates the stack every AgentCore ARN and every role binding is unknown at plan time, so every Terraform path of such a plan is conditional at best.
A Deny and a permissions boundary cannot be proven from a plan for the same reason, so a path they would close in CloudFormation stays conditional in Terraform.
Where a plan gives one expression for a list of several values that are known only after apply, which element names which resource cannot be told: the reach is listed as unknown and the path is `absent` in Terraform.
In CloudFormation a path is conditional when a statement has a Condition, when a permissions boundary may allow it but does not allow it for certain, when the policy writes out an account or a Region, or when it rests on a point the catalog says no source settles.
The names under `derived_fact` that start with `_tc.` are the ones the design gives; the others are plain statements, and the normalizer may name them as it sees fit.
An intent covers the AgentCore conditions and paths only, and says nothing about findings of rules that are older than AgentCore support.

## Conditions

The names under `conditions` follow the list of single-resource rules in section 6 of the design.

- `gateway.no_inbound_auth`, `gateway.authenticate_only`, `gateway.no_policy_engine`, `gateway.policy_engine_log_only`, `gateway.debug_exception_level`, `gateway.jwt_without_audience_or_client`, `gateway.no_customer_managed_key`
- `target.remote_mcp_server`, `target.gateway_role_credentials`, `target.static_api_key`
- `runtime.public_network`, `runtime.secret_in_environment`, `runtime.resource_policy_open`
- `code_interpreter.public_network`, `code_interpreter.execution_role_attached`, `browser.public_network`, `browser.execution_role_attached`
- `memory.no_customer_managed_key`
- `policy.log_only_enforcement`, `policy.validation_findings_ignored`, `policy.permit_all`
- `role.agentcore_wildcard`, `role.user_id_token_allowed`, `role.trust_without_source_conditions`, `role.full_access_managed_policy`, `role.shared_by_agents`

For every fixture the list of conditions is complete: a condition of this vocabulary that is not listed does not hold there.
No fixture here makes these conditions hold: `gateway.authenticate_only`, `gateway.policy_engine_log_only`, `gateway.debug_exception_level`, `gateway.jwt_without_audience_or_client`, `target.static_api_key`, `runtime.secret_in_environment`, `code_interpreter.public_network`, `policy.log_only_enforcement`, `policy.validation_findings_ignored`, `policy.permit_all`, `role.agentcore_wildcard`, `role.full_access_managed_policy`.
The rules for them fire on the stack of `tests/fixtures/agentcore_normalize/remaining_conditions` and on templates written in `tests/test_agentcore/test_normalize.py`.

## Paths per fixture

The number of path findings in CloudFormation, both templates alike, and from the Terraform plan.

| Fixture | CloudFormation | Terraform plan |
| --- | --- | --- |
| `anonymous_gateway` | 1 | 1 |
| `aws_documented_role` | 1 | 1 |
| `browser_role` | 1 | 0 |
| `computed_policy` | 0 | 0 |
| `conditional_allow` | 10 | 10 |
| `deployed_stack` | 1 | 1 |
| `explicit_deny` | 9 | 10 |
| `hardened_gateway` | 0 | 0 |
| `harness` | 1 | 1 |
| `interpreter_role` | 1 | 0 |
| `jwt_runtime` | 0 | 0 |
| `lambda_target_modify` | 1 | 1 |
| `own_by_name` | 0 | 0 |
| `passrole_privesc` | 1 | 1 |
| `permissions_boundary` | 6 | 10 |
| `resource_policy_deny` | 7 | 10 |
| `runtime_exec` | 1 | 0 |
| `scoped_roles` | 0 | 0 |
| `service_only_grant` | 0 | 0 |
| `shared_wildcard_role` | 10 | 10 |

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
It must produce one role-level finding, for the token action on a wildcard of workload identities.
In Terraform the token condition is unknown, because the plan cannot show which role the inline policy is attached to.
It must not produce a trust-policy condition, because the documented trust policy pins the source account and ARN.
Mirrors fact `aws.execution-role.documented`, fact `aws.execution-role.trust-policy` and fact `aws.execution-role.user-id-token`.

## `anonymous_gateway`

A gateway with no inbound auth, no policy engine and no customer managed key, in front of a partner's remote MCP server that is called with the gateway's own role.
It must produce the three gateway conditions, the two target conditions and one path: anyone who can reach the gateway can call the partner's tools as the gateway.
The path is one hop that cites no grant: it rests on the gateway being open.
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
In CloudFormation the boundary is read, and it allows the memory and image actions on every resource with no condition: it must produce six definite paths (memory and images), each naming the statement of the boundary that lets it through, and must not produce the two invoke paths or the two interpreter paths.
In Terraform the boundary's ARN is unknown at plan time, so the boundary cannot be read and caps every answer: all ten paths are conditional.
There the role is also reported as not evaluated in full, and the two capabilities the boundary would take away raise their role-level findings.
It must not report any path as definite in Terraform.
Mirrors fact `research.toolkit.original-statements`.

## `own_by_name`

One agent whose configuration names its own resources by text and not by reference: its container URI names the repository its image is in, and an environment variable holds the name of its memory.
Its role pulls from every repository of the account and reads every memory of the account.
It must produce no path: the repository part of the URI and the value of the variable are each exactly the stated name of one resource of the stack, so both are the agent's own and are listed in the blast-radius block.
It must produce the two role-level findings for the wildcards, and the conditions that the runtime is public and the memory has no customer managed key.
It must not report either resource as one that is not the agent's own.
`tests/test_agentcore/test_access_own_by_name.py` holds the reverse cases, each of which keeps its path: another repository, a prefix of the name, the name in a tag or a description only, a value from a parameter, two resources of one name, and another runtime named in the environment.
It mirrors no published source; it is a control for the rule that an agent's own configuration names its own resources by text as well as by reference.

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
In Terraform the path is absent: the grant names the runtime and its endpoints in one value that is known only after apply, so the reach is listed as unknown.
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
In Terraform the path is absent: the grant lists both interpreters in one expression, and which element is which cannot be told from the plan.
It must not produce anything through the interpreter without a role, because a session there has no credentials to expose.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.role-optional` and fact `research.beyondtrust.microvm-credentials`.

## `browser_role`

An agent that may start sessions on two custom browsers and connect to their automation streams, one browser with an execution role that reads a secret and one without a role.
It must produce one path, through the browser with the role, and the condition that this browser has an execution role.
In Terraform the path is absent, for the reason given under `interpreter_role`.
It must not produce anything through the browser without a role, nor an unscoped-grant finding for the stream action, which can only be granted on every resource.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.role-optional` and fact `iam.agentcore.browser-sessions`.

## `lambda_target_modify`

A gateway with IAM inbound auth whose one target is a Lambda function, and an agent whose role may replace that function's code.
It must produce one path: the agent replaces the code, runs as the function's role and reads the function's secret.
It must not produce a path that starts at the gateway, which is not anonymous, nor a second path for the poisoned tool.
It must not produce the condition that the target uses the gateway's role: a Lambda target can use no other credential, so the rule is silent on it.
Mirrors fact `research.xm.vector-permissions`.

## `harness`

A harness with its own role, which calls models and reads one secret, and an agent whose role may run commands in the harness, named by reference.
It must produce one path: the agent runs a command in the harness, takes its role and reads the secret.
The path is conditional in both dialects: that the command action works against a harness ARN rests on one write-up, which the catalog keeps as an open point.
It must not produce a path from the harness to its own secret, nor a finding for calling models, nor the path as definite.
Mirrors fact `research.beyondtrust.existing-resource-permissions` and fact `cfn.harness.shape`.

## `resource_policy_deny`

Two agents whose roles may read any secret, any object, any table and any image, beside resources whose resource policies take some of that away.
A secret denies everyone, a second secret denies the analyst agent's role by reference, a bucket denies every request from outside one VPC endpoint, a table denies everyone, a repository's policy only allows, and one bucket has no policy.
In CloudFormation it must produce seven paths: the reporter agent reads the second secret, both agents read the bucket without a policy and pull the images, all definite, and both read the bucket that denies requests from outside the endpoint, conditional on that Deny, whose statement the hop names.
It must not produce a path to the sealed secret or the table, nor the analyst agent reading the second secret.
The two roles state their names, which is what shows that a Deny naming one of them is not about the other.
In Terraform the plan creates the stack, so all ten paths are conditional: there the Deny names the analyst role by its ARN as text in an account the plan does not show, and the table's policy is a `jsonencode` over the table's ARN, which is known only after apply.
The fixture holds nothing that cannot be read; `tests/test_agentcore/test_access_resource_policies.py` makes the repository's policy unreadable in each form and holds the scan to exit code 3.
It mirrors no published source; it is a control for the rule that a Deny of a resource policy is read for every kind of target that can carry one.

## `service_only_grant`

One agent with its own role, whose only grant for reading data is `s3:GetObject` on every resource under `StringEquals` on `aws:CalledViaLast` with the value `bedrock-agentcore.amazonaws.com`.
A bucket that is not the agent's own stands beside it.
AWS sets that key only when a service makes the call, so a call the agent makes directly gets nothing from the statement.
A call the service makes on the agent's behalf uses the role's credentials too and does meet it, so an agent that can drive that service may reach what the statement allows through what the service does for it.
It must produce the condition that the runtime is public.
It must not produce a path, a role-level finding for the grant on `*`, or an assumption that names the condition.
The agent's blast-radius block lists the statement under `set_aside`, with the capability `data.read` it would have given; `tests/test_agentcore/test_access_service_only_output.py` holds that in every form.
In the Terraform plan the policy is attached to the role by a reference the plan computes, so the statement holds only if the policy is attached; that doubt is about its attachment and not about what it says, so the statement is set aside there as well, and its entry under `set_aside` says that the policy is taken to be attached.
Mirrors fact `aws.iam.called-via-absent-on-direct-calls`.

## `deployed_stack`

The stack of `runtime_exec`, already deployed, in the change that adds the operations agent and opens the ledger agent's resource policy to every principal.
It is the one fixture with an intent whose plan is a plan over deployed infrastructure, the usual plan in CI, where a deployed resource's attributes are known when the plan is made.
A property there names another resource by its text, the ARN the plan states for that resource, and by the read the configuration records.
The guarded script plans without a state, so it made `plan.create.json`, which creates everything.
`plan.json` is derived from that plan and from `deployed.json`, the values AWS would hold for the deployed resources, written by hand: the deployed resources are no-op or updated in place, the data sources whose inputs are known are read while planning, and the operations agent and its role policy are created.
`tests/test_agentcore/test_normalize_deployed.py` holds `plan.json` to that derivation, and `plan.provenance.json` says so.
It must produce the path of `runtime_exec`, definite in all three forms: in the plan every value the path rests on is known.
It must produce the condition that the resource policy allows every principal on a runtime that takes calls signed with IAM credentials.
It must not produce an unscoped-grant finding for the command grant, nor a path that ends at the ledger runtime for that grant: the grant names one runtime and its endpoints.
Mirrors fact `research.beyondtrust.existing-resource-permissions`, fact `research.beyondtrust.runtime-command-root`, fact `aws.runtime.command-exec` and fact `aws.resource-policy.supported-resources`.

## `deployed_gateway`

The stack of `anonymous_gateway` as a plan over deployed infrastructure: the gateway without inbound auth and its role exist already, and the change adds the target.
It is no fixture of its own: its stack, templates, Terraform source and intent are those of `anonymous_gateway`, and its own `README.md` says how it was made.
`plan.deployed.json` is derived from `../anonymous_gateway/plan.json`, which Terraform made, and from `deployed.json`, the values AWS would hold for the deployed resources, written by hand: the deployed resources are no-op with those values in the state, and the target the change creates knows the id of the deployed gateway.
In that plan the target's `gateway_identifier` is the text of the gateway's id and no reference, which a scan must read as the gateway itself.
It must produce the path of `anonymous_gateway`, definite: anyone who can reach the gateway can call the partner's tools as the gateway.
`expected.json` holds that one path, and `tests/test_agentcore/test_access_deployed.py` holds the plan to its derivation and the scan to the intent of `anonymous_gateway`.
The plan is named `plan.deployed.json` and not `plan.json`, so the sweeps that take the `plan.json` of every directory here, such as the golden recordings, do not read it: it is one more form of a fixture they already cover, not a fixture of its own.
`tests/test_agentcore/test_fixture_engine.py`, which scans the whole directory, reads it and counts its one path.
Mirrors the facts of `anonymous_gateway`.

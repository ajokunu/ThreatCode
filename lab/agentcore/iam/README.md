# The identity that deploys and tears down the lab, and the boundary of the lab roles

This directory holds the operator policy, in two files, and the permissions boundary.
`lab-operator-policy.json` and `lab-operator-agentcore-policy.json` are the identity-based policy for the one identity that runs every script of this lab, split into two managed policies because one managed policy may hold no more than 6,144 characters.
`lab-permissions-boundary.json` is the permissions boundary that every role of the lab carries.
Nothing in this directory is applied by a script: an administrator of the dedicated account creates the three policies and the identity, once.

## What the administrator does, once

Create the boundary first, under exactly this name, then the two operator policies, then attach both operator policies to the role or user that will run the lab.

```bash
aws iam create-policy --policy-name tc_aclab_permissions_boundary --policy-document file://lab-permissions-boundary.json
aws iam create-policy --policy-name tc_aclab_operator --policy-document file://lab-operator-policy.json
aws iam create-policy --policy-name tc_aclab_operator_agentcore --policy-document file://lab-operator-agentcore-policy.json
aws iam attach-role-policy --role-name <lab identity role> --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator
aws iam attach-role-policy --role-name <lab identity role> --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator_agentcore
```

For a user instead of a role, use `attach-user-policy --user-name` in the last two lines.

## What the administrator does on an account that already holds the first policy

An account set up from an earlier version of this kit holds `tc_aclab_operator` with all of the operator's statements, and an older boundary.
Create and attach the second policy first, then replace the first one with its new, shorter version, then set the new boundary.
In that order the lab identity never lacks a statement that it had before.

```bash
aws iam create-policy --policy-name tc_aclab_operator_agentcore --policy-document file://lab-operator-agentcore-policy.json
aws iam attach-role-policy --role-name <lab identity role> --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator_agentcore
aws iam list-policy-versions --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator
aws iam create-policy-version --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator --policy-document file://lab-operator-policy.json --set-as-default
aws iam list-policy-versions --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_permissions_boundary
aws iam create-policy-version --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_permissions_boundary --policy-document file://lab-permissions-boundary.json --set-as-default
```

For a lab identity that is a user, the second line is `aws iam attach-user-policy --user-name <lab identity user> --policy-arn arn:aws:iam::<account id>:policy/tc_aclab_operator_agentcore`.
If the account holds `tc_aclab_operator_agentcore` already, replace it in place of the first two lines, with `list-policy-versions` and `create-policy-version ... --set-as-default` on its ARN as for the other two.
A managed policy keeps at most five versions.
Run `list-policy-versions` before each `create-policy-version`, as above.
If it shows five, delete the oldest one that is not the default first, with `aws iam delete-policy-version --policy-arn <the same ARN> --version-id <its id>`.
Wait a minute before the next deploy: a changed policy took about a minute to reach the service on 2026-11-24, and a retry sooner was still refused.
The lab identity can read the boundary and cannot create, change or delete it.
A deploy reads it and refuses to start unless it is word for word the file in this directory.
If you change the file, an administrator has to set the policy in the account to the new text before the next deploy, with `create-policy-version ... --set-as-default` as shown above.

## Why root or an administrator is not needed to run the lab

Every call the scripts make is in `labkit/runner.py`, in two lists: operations that only read, and operations that change something.
`tests/test_lab` checks that each of those operations is covered by an action in the operator policy.
CloudFormation and Terraform create the lab's resources with the caller's own permissions, so the policy also holds the actions those two tools use on the caller's behalf.
There is nothing in the lab that touches billing, the organization, account settings, other users or any resource without the lab's name prefix, which are the things an administrator or the root user would add.

The scripts refuse the root user outright: they ask `sts get-caller-identity` first and stop if the caller is the account root.
They also refuse the profile named `default` and never read `AWS_PROFILE` or credentials from the environment.
Root cannot be limited by any policy, leaves no named owner in CloudTrail, and a mistake made as root is not contained by anything, so a lab that deliberately creates over-permissioned roles must not run as root.

## What the operator policy allows, and what it does not

It has 27 statements in two customer managed policies, each within the size limit of a managed policy.
`tc_aclab_operator_agentcore` (`lab-operator-agentcore-policy.json`) holds every statement on AgentCore and on the log groups AgentCore makes; `tc_aclab_operator` (`lab-operator-policy.json`) holds all the rest.
A statement is in exactly one of them, and `tests/test_lab` checks both the line between them and the size of each.

- CloudFormation: create, update and delete the one stack `tc-aclab-<run id>` through change sets, which is how `aws cloudformation deploy` works, and read it and its events.
- IAM roles: create, change and delete roles named `tc_aclab_*`, with inline policies only, and only while the role carries the permissions boundary `tc_aclab_permissions_boundary`.
  The condition is on every action that makes a role or changes what a role may do or whom it trusts: `CreateRole`, `UpdateRole`, `UpdateAssumeRolePolicy`, `PutRolePolicy`, `DeleteRolePolicy`, `DetachRolePolicy` and `DeleteRole`.
  Reading a lab role is not held to the boundary.
  Tagging a lab role is not held to it either, although it changes something: the boundary keys one statement on the role's tag `RunId`, so the tag decides which run's code interpreters the role may create and tag.
  Only the lab operator can tag a lab role, and it could give itself the same by creating a role with that tag, so the tag actions are not held to the boundary.
- IAM, the rest: pass roles named `tc_aclab_*` to `bedrock-agentcore.amazonaws.com` and to nothing else, read the boundary policy, and create the one service-linked role AgentCore needs.
- ECR: repositories named `tc_aclab_*`, including pushing the proof agent image.
- Secrets Manager: secrets named `tc_aclab_*`, without `GetSecretValue`: the identity stores the marker text and never reads a secret back.
- AgentCore: create runtimes, memories and code interpreters only when the request carries the tag `Project=threatcode-agentcore-lab`, and manage only resources whose ids start with `tc_aclab_`.
- AgentCore tags at create time: `TagResource` on exactly `runtime/${*}`, `memory/${*}` and `code-interpreter-custom/${*}`, only when the request carries the tag `Project=threatcode-agentcore-lab` (statement `TagLabAgentCoreResourcesAsTheyAreCreated`).
  A create that carries tags also needs `TagResource`, and AWS evaluates it on the kind's ARN with a literal `*` for the id, which a pattern such as `code-interpreter-custom/tc_aclab_*` does not match (see the last section).
  IAM reads `${*}` in a policy of `"Version": "2012-10-17"` as that literal asterisk and not as a wildcard, so the statement names the one ARN AWS checks at create time and no resource that exists, as no AgentCore id is `*`.
  A pattern such as `runtime/*` would also match every resource of the kind that exists: the lab identity could tag a code interpreter that is not the lab's and then delete it through `TaggedInterpreters`.
  The grants of `TagResource` on the lab's names stay as they were, so after the create the lab identity can tag only what is named `tc_aclab_*`.
  The statement does not limit the tag keys, because CloudFormation adds its own `aws:cloudformation:*` tags to the create, as the CloudTrail record of run `r1a` showed.
- AgentCore default endpoint at create time: `CreateAgentRuntimeEndpoint` on exactly `runtime/${*}`, with no condition (statement `CreateTheDefaultEndpointOfARuntimeAsItIsCreated`).
  Every new runtime gets a default endpoint, and AWS checks the action that creates an endpoint while the runtime is created, on the runtime kind's ARN with a literal `*` for the id, which `runtime/tc_aclab_*` in `LabRuntimesAndTheirEndpoints` does not match (run `r2a`, see the last section).
  The statement names no runtime that exists, as no AgentCore id is `*`, so it allows only that check, and `CreateAgentRuntime` itself stays held to the request tag by `CreateTaggedLabAgentCoreResources`.
  It has no condition because it is not known whether AgentCore presents the request tags to this check, and a condition that is not met would refuse the create again.
  `LabRuntimesAndTheirEndpoints` keeps the action on the lab's runtimes, and no lab role creates a runtime, so the boundary has nothing for it.
- AgentCore workload identity at create time: `TagResource` on exactly `workload-identity-directory/default` and `workload-identity-directory/default/workload-identity/tc_aclab_*`, with no condition (statement `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`).
  Each runtime that `r2d` and `r2e` created has a workload identity, named after the runtime with a hyphen and the characters the service adds.
  While a runtime was being created, AgentCore checked `TagResource` on the identity's ARN (run `r2b`) and on the ARN of its directory (run `r2c`, see the last section).
  The identity's ARN has its real name, so it has no literal `*` in it, and `WorkloadIdentitiesOfLabRuntimes` allows create, get and delete on these two ARNs, in this order, and not `TagResource`.
  The statement is a statement of its own because `WorkloadIdentitiesOfLabRuntimes` has no tag action, and it names the same two ARNs, the directory having been named by the refusal of `r2c`.
  It has no condition because it is not known whether AgentCore presents the request tags to this check, and a condition that is not met would refuse the create again; the lab's name prefix holds it, as it holds every other statement on a named lab resource.
  Besides the create, the lab identity may tag a workload identity with the lab's name prefix, and the account's default workload identity directory, at any time.
  The directory is the one resource of this statement that the lab's name prefix does not hold, because AWS names it `default`.
  No statement of the three policies reads the tags of a workload identity or of the directory (no condition on a resource tag is on such a resource), so that changes no grant, and `UntagResource` is not allowed on either.
  No lab role creates a runtime, so the boundary has nothing for it.
- AgentCore code interpreters of any name: read their tags, list and stop their sessions and delete them, only when they carry the tag `Project=threatcode-agentcore-lab` (statement `TaggedInterpreters`).
  A lab role may create a code interpreter under any name, so the teardown finds one by its tags and must be able to delete it; by its name alone, without the tag, a lab code interpreter can only be read and tagged.
- AgentCore data plane: `InvokeAgentRuntime` on the lab runtimes, which is how a proof prompts an agent, and stopping sessions.
- CloudWatch Logs: delete the log groups AgentCore creates for the lab runtimes.
- Listing calls that cannot be scoped to a name, for the inventory and for the check that the account holds nothing else.
- The reads of `threatcode agentcore snapshot` that a run of the lab leads to, which `bin/record-collector.sh` makes as well, so that the lab can record them and run the collector itself (step 4 of `RUNBOOK.md`).
  The listings that cannot be scoped to a name are on `*`: `iam:GetAccountAuthorizationDetails`, `s3:ListAllMyBuckets` and `dynamodb:ListTables` in `CollectorAccountListings`, and the listings of harnesses, gateways, browsers, policy engines and the two kinds of credential providers in `AgentCoreLists`.
  `bedrock-agentcore:GetResourcePolicy` is in `LabRuntimesAndTheirEndpoints`, on the lab's runtimes and their endpoints.
  `GetAccountAuthorizationDetails` answers with every role and customer managed policy of the account and their documents, which is why the collector needs it; it returns no secret value.
  The collector's reads of a harness, a gateway and its targets, a browser, a policy engine, a bucket's or a table's policy, a Lambda function and an AWS managed policy are left out: the lab identity can create none of them and attach no managed policy, so no run leads to them, and the reads of a harness and of a function would return an environment map, which can hold secret values.
  On an account that holds such resources the collector reports those reads as denied, which names a resource that is not the lab's.

It does not allow attaching managed policies, creating or changing any managed policy, putting a boundary on a role or taking one off, creating users or access keys, changing any role outside the name prefix or without the boundary, reading any secret, invoking any model, or any call on a memory, code interpreter or runtime that is not the lab's.

## The permissions boundary

Without a boundary the lab identity could create a role named `tc_aclab_*` with any inline policy and any trust policy, and so reach whatever it wrote into that role: it would be an administrator of the account in all but name.
With the condition in the operator policy every role it creates or changes carries the boundary, and a role can never do more than its boundary allows, whatever its own policy says and whoever assumes it.

The boundary allows what the proofs and a runtime need, and no more:

- write logs to the log groups of lab runtimes, send traces and metrics, and get the registry token;
- pull images from repositories named `tc_aclab_*`;
- the memory actions of the toolkit's statement on memories named `tc_aclab_*`, without `DeleteEvent` and `DeleteMemoryRecord`;
- invoke, and run commands in, runtimes named `tc_aclab_*`;
- start, use and stop sessions on code interpreters named `tc_aclab_*`, without `DeleteCodeInterpreter`;
- tag a custom code interpreter named `tc_aclab_*`, and one as it is created, but only with `Project=threatcode-agentcore-lab` and `RunId` with the run id the role itself is tagged with, and with no other tag key (statement `TagLabCodeInterpretersForTheRun`).
  The pass-role proof creates a code interpreter with the tags of its run, and by the first run's denial that create also needs `TagResource` on `code-interpreter-custom/*` with a literal `*`, which the statement names as `code-interpreter-custom/${*}` and which a pattern with the lab's prefix does not match.
  A code interpreter that exists and is not named `tc_aclab_*` cannot be tagged by a lab role.
  A lab role cannot remove a tag, as the boundary has no `UntagResource`, and it can add no key but `Project` and `RunId`.
  It can still overwrite the `RunId` of a lab code interpreter of another run with its own run id, so that the teardown of its own run deletes that interpreter; what it tags still carries the lab's `Project` tag and the run id of a lab role, and the inventory finds it;
- create a code interpreter only when the request carries the tags `Project=threatcode-agentcore-lab` and `RunId` with the run id the role itself is tagged with (`${aws:PrincipalTag/RunId}`).
  `CreateCodeInterpreter` takes no resource, so the name of a new code interpreter cannot be held to `tc_aclab_*`; the tags can, and the inventory and the teardown of the run find a code interpreter by them whatever its name.
  The service authorization reference lists `aws:RequestTag/${TagKey}` and `aws:TagKeys` for the action and no resource type: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrockagentcore.html;
- pass a role named `tc_aclab_*` to AgentCore;
- read the value of a secret named `tc_aclab_*`.

So the shared role of the vulnerable stack, whose statements name every memory, runtime, code interpreter and repository of the account, in effect reaches only those of the lab, and cannot delete anything.
The proofs only ever touch lab resources, so they show the same thing with the boundary as without it.
`tests/test_lab` checks that every call a proof makes is inside the boundary, and that the only actions of the lab roles outside it are the three deletes and the three workload access token actions.

The boundary has a cost that is not about permissions: the scanner treats what a role allows under a boundary it cannot read as not certain.
`RUNBOOK.md` says what was measured, under "The permissions boundary and the scanner".

## The service-linked role

With the first runtime of an account AgentCore creates the service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity`, with the permissions of whoever creates that runtime.
The operator policy therefore allows `iam:CreateServiceLinkedRole` for that one role and that one service, `runtime-identity.bedrock-agentcore.amazonaws.com`, as the AgentCore guide spells it out.
The role is account-wide, costs nothing, and belongs to no run.
The teardown leaves it in place, the inventory mentions it in a note, and it can only be deleted in IAM when the account has no runtime left.

## What to know before you grant the operator policy

The policies use `*` for the account and the Region in their ARNs.
Replace them with the id of the dedicated account and the one Region you use to narrow them further.
Each of the two operator policies holds a little over half of the 6,144 characters a managed policy may hold, so either can be narrowed that way and still fit.

The lab identity can still do, in that account, whatever the boundary allows a lab role to do, by writing a role for itself: use the lab's own resources, and read the lab's marker secrets.
That is all the lab is, which is the point of the boundary.
It is also the reason for a dedicated account that holds nothing else: a mistake in the boundary should have nothing to reach.
A deploy checks that the account holds no AgentCore runtime, memory, custom code interpreter or ECR repository in the Region that is not the lab's, and stops if it does.
The flag `--i-accept-that-this-account-holds-other-resources` overrides that check; the statements in this directory were written for an account in which the check passed.

## What could not be confirmed without a deployment

The action list was written from the AWS service reference and the provider documentation, not from a recorded run.
The first thing a run confirmed, on 2026-11-24: AWS evaluates `ListWorkloadIdentities` on `workload-identity-directory/default/workload-identity/*`, as the access denied error of `bin/inventory.sh`, run with the lab identity, named it.
The grant on the directory and on `workload-identity/tc_aclab_*` did not cover that, so the action is now in the statement `AgentCoreLists` on `*`, like the other AgentCore listings; the other workload identity actions keep the lab's names.
The test of the operator policy records that pattern and its source, and holds every other listing of the inventory to `*`.
If a deploy stops with an access denied error that names an action, stop, run `bin/panic-teardown.sh`, and add exactly that action for exactly the lab's resources.
The statement `CreateTaggedLabAgentCoreResources` requires the request tag on create calls; if AgentCore does not present the tag at create time, that condition is the first thing to relax.
The first deploy, on 2026-11-24, showed that AgentCore does present it to `CreateCodeInterpreter`: that create passed with the condition in place.
It also showed that a create that carries tags is then refused on `bedrock-agentcore:TagResource`, evaluated on `code-interpreter-custom/*` with a literal `*`, so the operator policy now has `TagLabAgentCoreResourcesAsTheyAreCreated` and the boundary's `TagLabCodeInterpretersForTheRun` names that one ARN, written `code-interpreter-custom/${*}`.
Run `r2a`, on 2026-12-08, confirmed that for a code interpreter: CloudFormation created it with the lab's tags under the operator policy as it stood, and it is `READY`.
Both operator policies had been compared with the kit's files before that deploy: the default version of each was equal to its file.
It also showed that a create can be refused on another action than `TagResource`: both runtimes were refused on `bedrock-agentcore:CreateAgentRuntimeEndpoint`, evaluated on `runtime/*` with a literal `*` for the id, because the template has no endpoint resource, every new runtime gets its default endpoint, and AWS checks the endpoint-creating action while the runtime is created.
`LabRuntimesAndTheirEndpoints` allows that action on `runtime/tc_aclab_*` only, and no run before `r2a` had reached a runtime.
The statement `CreateTheDefaultEndpointOfARuntimeAsItIsCreated` now names that one ARN, written `runtime/${*}`, with no condition.
Run `r2b`, on 2026-12-09, was deployed with that statement installed (the vulnerable stack, CloudFormation).
Neither runtime was refused on `CreateAgentRuntimeEndpoint` again, and the create went further.
Both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on the ARN of the runtime's workload identity with its real name: in `r2b` the refusal named the ARN of a workload identity for each runtime it tried to create, named after the runtime with a hyphen and ten characters that the service adds, and the check of its tagging came while the runtime was being created.
The runs that created their runtimes had one workload identity per runtime: the inventory of `r2d` and the collector's recording of `r2e` list one for each of the two runtimes.
That ARN has no literal `*`, unlike the checks on `code-interpreter-custom/*` and `runtime/*`, and `WorkloadIdentitiesOfLabRuntimes` allowed create, get and delete on it and not `TagResource`.
CloudFormation rolled the update back, the stack stood without runtimes, and a listing of workload identities minutes later returned none, so the refused create left no workload identity behind.
The service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity` was absent from the account at about 00:10 UTC on 2026-12-09, hours before the deploy began at 13:27 UTC, and existed after the run; the run does not say which call made it.
The statement `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated` now names that action on that one pattern, with no condition.
Run `r2c`, on 2026-12-11, was deployed with that statement installed (the vulnerable stack, CloudFormation).
Neither runtime was refused on the workload identity's ARN again.
Both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on `workload-identity-directory/default`, the ARN of the directory, with the answer that no identity-based policy allows the action (the handler's error code was access denied, the same for both runtimes).
So the tagging of a new runtime's workload identity is checked on the identity's ARN and also on its directory's; run `r2b` named the identity when neither ARN was allowed, and run `r2c` named the directory once the identity was allowed, and that is all the two runs say about the order of the checks.
The service reference vendored with the repository lists `workload-identity` and `workload-identity-directory` among the resource types of `TagResource`.
CloudFormation rolled the update back again, the stack stood without runtimes, and a listing of workload identities as the operator, minutes later, returned none.
The statement `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated` now names that action on the directory and on the identity pattern, with no condition.
Run `r2d`, on 2026-12-16, was deployed with the AgentCore operator policy as the kit's file stood at commit `bfa7b577`, installed as that policy's fifth version and read back identical to the file (the vulnerable stack, CloudFormation, without memory).
No create-time check refused either runtime, and both reached `READY`: the three statements for those checks, `TagLabAgentCoreResourcesAsTheyAreCreated`, `CreateTheDefaultEndpointOfARuntimeAsItIsCreated` and `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`, were enough for both runtimes.
A second deploy with another image tag updated both runtimes in place, with no refusal.
Run `r2e`, on 2026-12-16, deployed the vulnerable stack and then the fixed stack over it with the same policy, with no refusal by AWS at a create, an update or a delete, and its five proofs that need no memory ended as expected on both stacks.
The runs do not say which checks AWS made for a create, an update or a delete, or in what order, beyond the refusals of the earlier runs, and no refusal named `PassCapacityProvider`, `UpdateWorkloadIdentity` or `UntagResource`.
Under the boundary, the agent's role created a code interpreter with the tags `Project` and `RunId` in the pass-role proof, which needs `CreateCodeInterpretersTaggedForTheRun` and, for the tags, `TagLabCodeInterpretersForTheRun`; the create was allowed in `r2d` and `r2e`, so AgentCore presented the request tags to both statements, and `${aws:PrincipalTag/RunId}` held the run id of the role.
The proof then read the tags of that code interpreter, stopped its session and deleted it as the lab operator, and every delete went through: AgentCore evaluated `aws:ResourceTag/Project` for `TaggedInterpreters`.
The recording and the snapshot of the collector ran as the lab operator, and the snapshot ended incomplete with four gaps, each a denied `iam:GetPolicy` of an AWS managed policy of a service-linked role of the account that is no part of the lab; the policies of this directory do not allow that read, and the lab does not need it.
The policy that `threatcode agentcore policy` prints allows `iam:GetPolicy` and `iam:GetPolicyVersion` on every resource, among the other reads of the snapshot, so an identity that holds it may read those documents; no run has tried a snapshot with it.
Still open after `r2e`: whether AgentCore presents the request tags to the checks of the workload identity and of its directory, whose statement has no condition; whether the runtime's own `TagResource` check on `runtime/${*}` was evaluated, as no refusal named it and the creates passed; the ARN with `${*}` for a memory, as nothing about a memory is known; everything about the Terraform half; and the repository's evaluator reads `${*}` as unknown, so it cannot confirm a match.
If a create is refused on any action, `TagResource` or another, read the resource the refusal names and name exactly that action on exactly that resource, with `${*}` for each literal `*`, in the statement of the policy the refusal points to; do not go back to a pattern such as `runtime/*`, which also matches every resource of the kind that exists.
AWS presents the request tags to the `TagResource` check of a create for a code interpreter: the create of `r2a` passed under `TagLabAgentCoreResourcesAsTheyAreCreated`, which requires them, and the pass-role proof of `r2d` and `r2e` passed under the boundary's statement for the lab roles.
For a memory, and for the workload identity of a runtime and its directory, it is not known; for a runtime the create passed under a statement that requires them, but the runs do not show that the check on `runtime/${*}` was made.
If a create is still refused on `TagResource` with the ARN it names in place, relax first the condition of `TagLabAgentCoreResourcesAsTheyAreCreated`, and keep its three ARNs.
For the boundary, relax only the `StringEquals` of `TagLabCodeInterpretersForTheRun` and keep its `aws:TagKeys`; the create itself stays held to the tags of the run by `CreateCodeInterpretersTaggedForTheRun`, which is evaluated with the request tags as the operator's create was.
The same holds for the boundary's statement `CreateCodeInterpretersTaggedForTheRun`, which also compares the request tag `RunId` with the tag of the role; if the pass-role proof ends with a denial that names the boundary, look there first, and do not relax it to a create without tags, because that is the hole it closes.
The statement `TaggedInterpreters` relies on AgentCore evaluating `aws:ResourceTag/Project` for code interpreters, as the service authorization reference says it does; `r2d` and `r2e` showed that it does for the tags read and the delete of the code interpreters their pass-role proofs created, and if the teardown cannot delete the lab's own code interpreter, look there first.
The condition on the role actions relies on CloudFormation and Terraform sending the boundary with `CreateRole`, which both do when the role names one; CloudFormation created and deleted the lab roles under it in `r2d` and `r2e`, and swapped the shared role for one role per agent in `r2e`, with no refusal, and whether Terraform needs a role action that cannot be held to a boundary was not tried.
The boundary was wide enough for a runtime to start and for every call of the five proofs that need no memory: both runtimes of `r2d` and `r2e` were `READY` and answered, no denial in a proof named the boundary, and each denial on the fixed stack said that no identity-based policy allows the action; whether a runtime can write its logs under the boundary was not read, and nothing about a memory was tried.
A proof reports a denial that names the boundary as an error of the lab, not as a result.
Run `r2e` was the first complete run of the five proofs that need no memory, so compare both policies with what CloudTrail recorded for the identity and for the lab roles, and remove what was never used.

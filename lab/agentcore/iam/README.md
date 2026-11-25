# The identity that deploys and tears down the lab, and the boundary of the lab roles

This directory holds two policies.
`lab-operator-policy.json` is the identity-based policy for the one identity that runs every script of this lab.
`lab-permissions-boundary.json` is the permissions boundary that every role of the lab carries.
Nothing in this directory is applied by a script: an administrator of the dedicated account creates both policies and the identity, once.

## What the administrator does, once

Create the boundary first, under exactly this name, then the operator policy, then attach the operator policy to the role or user that will run the lab.

```bash
aws iam create-policy --policy-name tc_aclab_permissions_boundary --policy-document file://lab-permissions-boundary.json
aws iam create-policy --policy-name tc_aclab_operator --policy-document file://lab-operator-policy.json
```

The lab identity can read the boundary and cannot create, change or delete it.
A deploy reads it and refuses to start unless it is word for word the file in this directory.
If you change the file, an administrator has to set the policy in the account to the new text before the next deploy.

## Why root or an administrator is not needed to run the lab

Every call the scripts make is in `labkit/runner.py`, in two lists: operations that only read, and operations that change something.
`tests/test_lab` checks that each of those operations is covered by an action in the operator policy.
CloudFormation and Terraform create the lab's resources with the caller's own permissions, so the policy also holds the actions those two tools use on the caller's behalf.
There is nothing in the lab that touches billing, the organization, account settings, other users or any resource without the lab's name prefix, which are the things an administrator or the root user would add.

The scripts refuse the root user outright: they ask `sts get-caller-identity` first and stop if the caller is the account root.
They also refuse the profile named `default` and never read `AWS_PROFILE` or credentials from the environment.
Root cannot be limited by any policy, leaves no named owner in CloudTrail, and a mistake made as root is not contained by anything, so a lab that deliberately creates over-permissioned roles must not run as root.

## What the operator policy allows, and what it does not

It is a single customer managed policy of 23 statements and fits the size limit of a managed policy, with little room to spare.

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
- AgentCore code interpreters of any name: read their tags, list and stop their sessions and delete them, only when they carry the tag `Project=threatcode-agentcore-lab` (statement `TaggedInterpreters`).
  A lab role may create a code interpreter under any name, so the teardown finds one by its tags and must be able to delete it; by its name alone, without the tag, a lab code interpreter can only be read and tagged.
- AgentCore data plane: `InvokeAgentRuntime` on the lab runtimes, which is how a proof prompts an agent, and stopping sessions.
- CloudWatch Logs: delete the log groups AgentCore creates for the lab runtimes.
- Listing calls that cannot be scoped to a name, for the inventory and for the check that the account holds nothing else.

It does not allow attaching managed policies, creating or changing any managed policy, putting a boundary on a role or taking one off, creating users or access keys, changing any role outside the name prefix or without the boundary, reading any secret, invoking any model, or any call on a memory, code interpreter or runtime that is not the lab's.

## The permissions boundary

Without a boundary the lab identity could create a role named `tc_aclab_*` with any inline policy and any trust policy, and so reach whatever it wrote into that role: it would be an administrator of the account in all but name.
With the condition in the operator policy every role it creates or changes carries the boundary, and a role can never do more than its boundary allows, whatever its own policy says and whoever assumes it.

The boundary allows what the proofs and a runtime need, and no more:

- write logs to the log groups of lab runtimes, send traces and metrics, and get the registry token;
- pull images from repositories named `tc_aclab_*`;
- the memory actions of the toolkit's statement on memories named `tc_aclab_*`, without `DeleteEvent` and `DeleteMemoryRecord`;
- invoke, and run commands in, runtimes named `tc_aclab_*`;
- start, use and stop sessions on code interpreters named `tc_aclab_*`, without `DeleteCodeInterpreter`, and tag one only with the tags of the role's own run, so that no lab role can hide a code interpreter from the teardown of its run;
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

The policy uses `*` for the account and the Region in its ARNs.
Replace them with the id of the dedicated account and the one Region you use to narrow the boundary further.
The operator policy is within a few characters of the 6,144 a managed policy may hold, so narrowing its ARNs the same way makes `create-policy` fail on the size limit; to narrow it, split its statements into two managed policies and attach both to the lab identity.

The lab identity can still do, in that account, whatever the boundary allows a lab role to do, by writing a role for itself: use the lab's own resources, and read the lab's marker secrets.
That is all the lab is, which is the point of the boundary.
It is also the reason for a dedicated account that holds nothing else: a mistake in the boundary should have nothing to reach.

## What could not be confirmed without a deployment

The action list was written from the AWS service reference and the provider documentation, not from a recorded run.
The first thing a run confirmed, on 2026-11-24: AWS evaluates `ListWorkloadIdentities` on `workload-identity-directory/default/workload-identity/*`, as the access denied error of `bin/inventory.sh`, run with the lab identity, named it.
The grant on the directory and on `workload-identity/tc_aclab_*` did not cover that, so the action is now in the statement `AgentCoreLists` on `*`, like the other AgentCore listings; the other workload identity actions keep the lab's names.
The test of the operator policy records that pattern and its source, and holds every other listing of the inventory to `*`.
If a deploy stops with an access denied error that names an action, stop, run `bin/panic-teardown.sh`, and add exactly that action for exactly the lab's resources.
The statement `CreateTaggedLabAgentCoreResources` requires the request tag on create calls; if AgentCore does not present the tag at create time, that condition is the first thing to relax.
The same holds for the boundary's statement `CreateCodeInterpretersTaggedForTheRun`, which also compares the request tag `RunId` with the tag of the role; if the pass-role proof ends with a denial that names the boundary, look there first, and do not relax it to a create without tags, because that is the hole it closes.
The statement `TaggedInterpreters` relies on AgentCore evaluating `aws:ResourceTag/Project` for code interpreters, as the service authorization reference says it does; if the teardown cannot delete the lab's own code interpreter, look there first.
The condition on the role actions relies on CloudFormation and Terraform sending the boundary with `CreateRole`, which both do when the role names one; whether either of them needs a role action that cannot be held to a boundary was not tried.
Whether the boundary is wide enough for a runtime to start was not tried either: a proof reports a denial that names the boundary as an error of the lab, not as a result.
After the first complete run, compare both policies with what CloudTrail recorded for the identity and for the lab roles, and remove what was never used.

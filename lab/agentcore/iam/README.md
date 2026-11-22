# The identity that deploys and tears down the lab

`lab-operator-policy.json` is the identity-based policy for the one identity that runs every script of this lab.
It is a single customer managed policy of 19 statements and fits the size limit of a managed policy.
Nothing in this directory is applied by a script: you create the identity yourself, once, with an administrator of the sandbox account.

## Why root or an administrator is not needed

Every call the scripts make is in `labkit/runner.py`, in two lists: operations that only read, and operations that change something.
`tests/test_lab` checks that each of those operations is covered by an action in the policy.
CloudFormation and Terraform create the lab's resources with the caller's own permissions, so the policy also holds the actions those two tools use on the caller's behalf.
There is nothing in the lab that touches billing, the organization, account settings, other users or any resource without the lab's name prefix, which are the things an administrator or the root user would add.

The scripts refuse the root user outright: they ask `sts get-caller-identity` first and stop if the caller is the account root.
They also refuse the profile named `default` and never read `AWS_PROFILE` or credentials from the environment.
Root cannot be limited by any policy, leaves no named owner in CloudTrail, and a mistake made as root is not contained by anything, so a lab that deliberately creates over-permissioned roles must not run as root.

## What the policy allows, and what it does not

- CloudFormation: create, update and delete the one stack `tc-aclab-<run id>` through change sets, which is how `aws cloudformation deploy` works, and read it and its events.
- IAM: create and delete roles named `tc_aclab_*` with inline policies only, and pass those roles to `bedrock-agentcore.amazonaws.com` and to nothing else.
- ECR: repositories named `tc_aclab_*`, including pushing the proof agent image.
- Secrets Manager: secrets named `tc_aclab_*`, without `GetSecretValue`: the identity stores the marker text and never reads a secret back.
- AgentCore: create runtimes, memories and code interpreters only when the request carries the tag `Project=threatcode-agentcore-lab`, and manage only resources whose ids start with `tc_aclab_`.
- AgentCore data plane: `InvokeAgentRuntime` on the lab runtimes, which is how a proof prompts an agent, and stopping sessions.
- CloudWatch Logs: delete the log groups AgentCore creates for the lab runtimes.
- Listing calls that cannot be scoped to a name, for the inventory.

It does not allow attaching managed policies, creating users or access keys, changing any role outside the name prefix, reading any secret, invoking any model, or any call on a memory, code interpreter or runtime that is not the lab's.

## What to know before you grant it

This identity can create a role named `tc_aclab_*` with any inline policy and hand it to AgentCore.
Within the account that is a path to whatever such a role is allowed, so treat the identity as privileged in that account.
That is the reason for a sandbox account that holds nothing else, and it is the same class of risk the lab demonstrates.
If your organization uses permissions boundaries, add a condition on `iam:PermissionsBoundary` to the `LabRoles` statement; the lab templates then need the same boundary on their roles, and the scanner will report their paths as conditional, not definite.

The policy uses `*` for the account and the Region in its ARNs.
Replace them with your sandbox account id and the one Region you use to narrow it further.

## What could not be confirmed without a deployment

The action list was written from the AWS service reference and the provider documentation, not from a recorded run.
If a deploy stops with an access denied error that names an action, stop, run `bin/panic-teardown.sh`, and add exactly that action for exactly the lab's resources.
The statement `CreateTaggedLabAgentCoreResources` requires the request tag on create calls; if AgentCore does not present the tag at create time, that condition is the first thing to relax.
After the first complete run, compare the policy with what CloudTrail recorded for the identity and remove what was never used.

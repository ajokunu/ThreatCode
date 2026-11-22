# AgentCore proof lab: runbook

This lab exists to show that every attack path ThreatCode reports for an AgentCore deployment is real, and that the fixed configuration denies each one.
It deploys two small stacks into your own sandbox AWS account, drives each reported path from inside an agent runtime, and records what happened.
The kit was authored without being run: no script in it has been executed against AWS, and no Terraform command has been run on its configurations.
Read "What is not yet known" before the first run.

## Safety rules the scripts enforce

- A script that creates, changes or deletes anything refuses to start without `--i-understand-this-creates-billable-resources`.
- Every script needs `--profile NAME`, `--region REGION` and `--run-id ID`; none has a default.
- The profile named `default` is refused, and so is the account root.
- `AWS_PROFILE` and credentials in the environment are never used: the scripts start `aws`, `terraform` and `docker` with an environment built from a short allowlist.
- A deploy prints its plan and its estimated cost and then waits for a line typed at a terminal; input from a pipe is refused.
- A delete is only ever issued for a resource whose name starts with `tc_aclab_<run id>_`.
- Nothing is written into the git tree: transcripts, recordings and Terraform state go to `~/threatcode-lab-runs/agentcore/<run id>/`, and a directory inside a git work tree is refused.

## Prerequisites

1. A sandbox AWS account that holds nothing else in the Region you choose.
   The vulnerable stack's shared role can read every AgentCore memory, invoke every AgentCore runtime and pull every ECR image of that account in that Region.
2. A Region where AgentCore Runtime, Memory and Code Interpreter are available.
3. The lab identity: an IAM role or user with `iam/lab-operator-policy.json` attached, and an AWS CLI profile for it that is not named `default`.
   `iam/README.md` explains the policy and why neither root nor an administrator is needed.
4. AWS CLI version 2, recent enough to know `bedrock-agentcore invoke-agent-runtime` and `bedrock-agentcore-control list-agent-runtimes`.
5. Docker with buildx, able to build `linux/arm64` images.
6. Python 3.10 or newer on PATH for the scripts; they install nothing.
7. For the Terraform half: Terraform 1.9 or newer, and network access to the Terraform registry for the AWS provider 6.73.0.
8. An interactive terminal.

## What each stack creates

Both stacks create the same resources under the same names, except for the agent roles.

- Two ECR repositories, `tc_aclab_<run id>_agent_a` and `_agent_b`, each holding the proof agent image.
- Two AgentCore memories, `_memory_a` and `_memory_b`, short-term only, with 7 day event retention.
- Two AgentCore runtimes, `_agent_a` and `_agent_b`, public network mode, IAM inbound auth, 60 second idle timeout, 300 second session cap.
- One AgentCore code interpreter, `_interpreter`, public network mode, with the role `_interpreter_role` attached.
- Two Secrets Manager secrets, `_interpreter_secret` and `_passrole_secret`, each holding a marker text that is not a secret.
- The role `_passrole_target_role`, which trusts AgentCore and is attached to nothing.
- Vulnerable stack only: one role `_shared_role` for both agents.
  It carries the four cross-agent statements the starter toolkit originally shipped (image pulls on `repository/*`, eleven memory actions on `memory/*`, interpreter actions on three ARN patterns, invoke on `runtime/*`), what AWS documents for any runtime's role, and two lab additions: `InvokeAgentRuntimeCommand` on the two lab runtimes, and `CreateCodeInterpreter` with `iam:PassRole` on the pass-role target role.
- Fixed stack only: one role per agent, `_agent_a_role` and `_agent_b_role`, each scoped by reference to its own repository, memory and log groups.

Every resource carries the tags `Project=threatcode-agentcore-lab` and `RunId=<run id>`.
AgentCore creates one log group per runtime by itself; it cannot be tagged at creation, and the teardown deletes it by name.

## The proof agent

Each runtime runs the same small container, `agent/proof_agent.py`.
It has no model.
A prompt names one AWS call from a fixed list of eleven, with parameters that must match patterns admitting only this run's lab resources; the agent makes exactly that call with its execution role and answers with a summary.
That is an honest model of an injected agent: what matters is which calls the role permits, not how the injection got in.
The agent cannot be given code, a command, a payload or another service through the prompt, and its answers never contain a credential, a signed URL or a secret value.
It is a container and not a zip deployment because the stack under test has one ECR repository per agent, referenced by the runtime, and the image pull proof needs a real image in the other agent's repository.

## What it costs

About $0.0011 per hour, $0.027 per day, while a stack exists and is idle.
About $0.01 for one run of all seven proofs, and at most about $0.31 if every session ran to its cap.
`COSTS.md` has the prices, their sources, the date they were checked (2026-11-21) and the arithmetic.

## How long it takes

These are estimates; nothing has been timed.

- Deploy with CloudFormation: 10 to 20 minutes, most of it waiting for the stack.
- Deploy with Terraform: 10 to 20 minutes, plus the provider download on the first run.
- One proof: 1 to 3 minutes; the pass-role proof up to 10, because it waits for a code interpreter to be created and deleted.
- All seven proofs on one stack: 15 to 30 minutes.
- Recording for the collector: about 1 minute.
- Teardown: 5 to 15 minutes.
- The whole verification, both stacks in both dialects: half a day with reading the results.

## The commands, in order

Run them from `lab/agentcore`.
Set the three values once; the examples use a bash array.

```bash
LAB=(--profile tc-lab --region us-west-2 --run-id r1a)
ACK=--i-understand-this-creates-billable-resources
```

### 0. Confirm nothing of this run exists

```bash
bin/inventory.sh "${LAB[@]}"
```

It is read-only and must exit 0.

### 1. Deploy the vulnerable stack with CloudFormation

```bash
bin/deploy-cloudformation.sh "${LAB[@]}" --stack vulnerable $ACK
```

It prints who the profile is, the plan and the cost, and asks you to type `deploy r1a vulnerable`.
Then it creates the stack without runtimes, builds and pushes the image, adds the runtimes, and stores the marker text in the two secrets.

### 2. Scan what was deployed

From the repository root, scan the template the stack was made from and keep the report with the transcripts.

```bash
threatcode scan lab/agentcore/cloudformation/vulnerable.yml --format json --output ~/threatcode-lab-runs/agentcore/r1a/scan-vulnerable-cloudformation.json
```

The paths the scan reports are the ones the proofs in step 3 must reproduce.

### 3. Run the seven proofs

```bash
for proof in runtime-invoke memory-read memory-write image-pull interpreter-session runtime-command pass-role-create; do
  proofs/prove-$proof.sh "${LAB[@]}" --stack vulnerable $ACK
done
```

Each proof runs in both directions, agent A against agent B and the reverse; `--entry agent_a` limits it to one.
A proof exits 0 when every step ended as expected for the stack.
It exits 4 when a call was denied that should have succeeded, or succeeded where a denial was expected.
It exits 1 when it could not run, or when a call ended in an error that is neither, such as throttling; that shows nothing about the path, so run the proof again.
On the vulnerable stack an exit code of 4 means a reported path could not be performed: keep the transcript, it is a false positive and becomes a regression fixture.

### 4. Record for the collector

```bash
bin/record-collector.sh "${LAB[@]}"
```

It is read-only.

### 5. Apply the fixed stack

```bash
bin/deploy-cloudformation.sh "${LAB[@]}" --stack fixed $ACK
```

The stack is updated in place: the two per-agent roles replace the shared role and nothing else is replaced.
Scan `cloudformation/fixed.yml` as in step 2; it must report no path.

### 6. Run the seven proofs again

```bash
for proof in runtime-invoke memory-read memory-write image-pull interpreter-session runtime-command pass-role-create; do
  proofs/prove-$proof.sh "${LAB[@]}" --stack fixed $ACK
done
```

Every attack step must now be denied.
An exit code of 4 here means a path is still open in the fixed stack.

### 7. Tear down

```bash
bin/teardown-cloudformation.sh "${LAB[@]}" $ACK
```

It ends with the inventory and exits 0 only when nothing remains.

### 8. Confirm nothing remains

```bash
bin/inventory.sh "${LAB[@]}"; echo "exit code: $?"
```

Exit code 0 means nothing of the run exists and every place could be looked at.
Exit code 3 means something remains, and it is listed.
Any other code means the inventory could not look everywhere, which is not a confirmation.

### 9. The Terraform half

Repeat steps 0 to 8 with `bin/deploy-terraform.sh` and `bin/teardown-terraform.sh`, with a new run id or the same one after step 8 passed.
The deploy shows the output of `terraform plan` before it asks for the confirmation, and writes a scrubbed copy of the plan as JSON to `scan-inputs/terraform-plan.<stack>.json` in the run directory.
Scan that file in step 2 instead of the template.
Run `bin/record-collector.sh` before the teardown: it also keeps a scrubbed copy of the Terraform state.

## What each proof shows

`proofs/expected.json` holds this table in a form a program can read.
"Denied" means the call ended in an access denied error; "skipped" means it was not tried because the step before it was denied.

| Proof | Capability | What the injected agent does | Vulnerable | Fixed |
| --- | --- | --- | --- | --- |
| `prove-runtime-invoke.sh` | runtime.invoke | invokes the other agent's runtime and gets its answer | allowed | denied |
| `prove-memory-read.sh` | memory.read | lists the other agent's memory and finds the marker that agent stored | allowed | denied |
| `prove-memory-write.sh` | memory.write | writes an event into the other agent's memory, which that agent then reads | allowed | denied |
| `prove-image-pull.sh` | image.pull | fetches the manifest and a layer link of the other agent's image | allowed | denied |
| `prove-interpreter-session.sh` | interpreter.invoke | starts an interpreter session, runs there as the interpreter's role and reads that role's secret by name | allowed | denied at the session start |
| `prove-runtime-command.sh` | runtime.exec | runs a fixed command inside the other agent's runtime | allowed | denied |
| `prove-pass-role-create.sh` | iam.pass_role_create | creates a code interpreter with the pass-role target role, runs there as that role and reads its secret by name | allowed | denied at the create |

Control steps run beside the attack steps and must be allowed on both stacks: an agent asks who it is, lists its own memory, and fetches its own image.
They show that a denial comes from the role and not from a broken agent.

A note on the runtime command proof on the vulnerable stack: both agents hold the same role there, so the command inside the other runtime runs as that same role.
What the proof shows is the command running inside the other agent's container, which prints that agent's own name.

## How to stop at any point

- Before the typed confirmation of a deploy: press Ctrl-C or type anything else; nothing has been changed.
- At any time after that:

```bash
bin/panic-teardown.sh "${LAB[@]}" $ACK
```

It needs no template and no Terraform state.
It asks CloudFormation to delete the stack if there is one, deletes every resource of the run by name and tag, waits, and ends with the inventory.
If a script was interrupted, run the inventory first to see what exists, then the panic teardown.
If the panic teardown itself cannot finish, the inventory lists what is left by name; delete those in the console and run the inventory again.

## What is recorded, and where

Everything is under `~/threatcode-lab-runs/agentcore/<run id>/`, readable by you only.

- `transcripts/<stack>-<dialect>/<proof>-<time>.json`: one file per proof run, holding each prompt, each agent answer, what was expected and the verdict.
- `collector/`: one file per read-only API answer about the lab's own resources, for the tests of the planned collector command, with an `index.json`.
  The operations are the list, get and describe calls of AgentCore, IAM, ECR, Secrets Manager and CloudFormation on resources of this run; a list answer is cut down to this run's entries before it is written; no secret is read.
- `collector/terraform.tfstate.json`: the Terraform state, scrubbed, when the run used Terraform.
- `scan-inputs/terraform-plan.<stack>.json`: the Terraform plan as JSON, scrubbed.
- `terraform/`: Terraform's working copy and its state, not scrubbed; do not share it, and delete it after the teardown.

Before anything in the first four places is written it goes through the scrubber.
It removes the account id, every text that names the caller, session names of assumed roles, access key ids, tokens, signed URL parameters, request ids, e-mail addresses and home directories, and then checks the result; if anything identifying is left, the file is not written.
A transcript shows `<account>` where the account id stood; a recording shows `123456789012`, so that its ARNs stay ARNs.
No proof prints or keeps a credential or a secret value: a proof that reads a secret asks for its name only.
Read a transcript once before you publish it; a scrubber is a second line, not a guarantee.

## What is not yet known

These could only be read about, not tried.
The first run settles them; note the answers.

- Whether the Terraform configurations pass `terraform validate`: Terraform was never run on them; the deploy script runs `init`, `validate` and `plan` before it asks for the confirmation, so a mistake shows up before anything is created.
- Whether `iam/lab-operator-policy.json` is sufficient, and whether AgentCore presents request tags at create time, which one of its statements requires.
- Whether the AWS CLI inside a code interpreter picks up the interpreter role by itself for STS and Secrets Manager; AWS documents it for S3.
- Whether a code interpreter in Sandbox mode can reach STS or Secrets Manager; AWS documents S3 only, which is why the lab uses public network mode.
- Whether a command started with `InvokeAgentRuntimeCommand` inherits the environment variables of the runtime; the helper reads a file the agent writes at start as a second source.
- Whether `InvokeAgentRuntimeCommand` starts a session when the session id is new; the drivers assume it does, as `InvokeAgentRuntime` does.
- Whether a runtime's role needs `logs:PutResourcePolicy`, which the current AWS page lists and the lab roles leave out.
- Whether CloudFormation deletes a secret at once or schedules it; the teardown force-deletes a scheduled one either way.
- What `Ref` returns for a runtime and a code interpreter: the stack outputs `AgentARuntimeRef` and `InterpreterRef` record it, and `bin/record-collector.sh` keeps them.
- The exact names of the log groups and workload identities AgentCore creates; the inventory matches them by the runtime name they are expected to start with.
- How long sessions really run and what they cost; compare the bill with `COSTS.md`.

## Open questions before the first run

1. Which account, Region and profile; and that the account holds nothing else in that Region.
2. Approval to create the billable resources listed above.
3. The interpreter statement of the shared role lists nine actions on three ARN patterns.
   The fact registry records "interpreter actions on three ARN patterns" (fact `research.toolkit.original-statements`) without the action list.
   The nine actions are the same as in the `shared_wildcard_role` test fixture, which another builder wrote independently and describes as word for word from the toolkit's first role template.
   The author of the lab did not read the toolkit commit, which was outside this work's allowed network; compare the statement with the commit the fact cites before the lab's results are published.
4. Whether the runtime command proof should also run against a third runtime with a role of its own, so that the hop gains a different role, and against a runtime with JWT inbound auth, which should reject the call; both need extra resources and are not in the kit.
5. Whether `bedrock:InvokeModel`, which the toolkit's role also carried, should stay out of the lab roles; it is left out because no proof needs it and it would let a prompt spend money.

## If something goes wrong

- A deploy fails: it prints the error and what to run; the stack may be half created and what exists costs money, so run the inventory and then a teardown.
- A proof exits 1: it could not run, or a call ended in an error that is neither success nor denial, for example because the lab is not completely deployed, the profile may not invoke the runtime, or the service throttled; nothing about the path is shown, and the transcript's verdict is "inconclusive".
- A proof says the deployed roles are not those of the stack you named: you passed `--stack` for the other stack; nothing was run.
- The scrubber refuses to write a file: it found something identifying after scrubbing; nothing was written, and the message names the kind of thing, not the value.

# AgentCore proof lab: runbook

This lab exists to show that every agent path ThreatCode reports for an AgentCore deployment is real, and that the fixed configuration denies each one.
It deploys two small stacks into your own AWS account, drives each reported path from inside an agent runtime, and records what happened.
The kit was authored without being run, and "What the first run showed" says what the runs since have shown: its CloudFormation half has been run against AWS, and the last of those runs, `r2e`, ran five of the seven proofs on both stacks in one dedicated account and one Region.
No memory proof has run, and no Terraform command has been run on its configurations.
Read "Decide before the first run" and "What is not yet known" before a run of your own.

## Safety rules the scripts enforce

- A script that creates, changes or deletes anything refuses to start without `--i-understand-this-creates-billable-resources`.
- Every script but `bin/overdue.sh` needs `--profile NAME`, `--region REGION` and `--run-id ID`; none has a default.
- The profile named `default` is refused, and so is the account root.
- `AWS_PROFILE` and credentials in the environment are never used: the scripts start `aws`, `terraform` and `docker` with an environment built from a short allowlist.
- A deploy refuses an account that holds AgentCore runtimes, memories, custom code interpreters or ECR repositories that are not the lab's, unless `--i-accept-that-this-account-holds-other-resources` is given as well.
- A deploy refuses to start unless the permissions boundary `tc_aclab_permissions_boundary` exists in the account and is the one this kit ships.
- A deploy prints its plan, its estimated cost and the time the run is to be torn down by, and then waits for the run id typed at a terminal; input from a pipe is refused, and the prompt does not show what to type.
- On a POSIX terminal, whatever was typed into the terminal before that prompt appeared is discarded, so a key pressed while the plan was printing does not spoil the confirmation, and a line typed ahead cannot confirm a plan nobody has read.
  Where the terminal's input cannot be flushed, the confirmation reads as it did before.
- A deploy writes a run record before it changes anything, and every later script for that run id refuses a Region or an account other than the recorded one.
- A deploy refuses a run id whose resources already exist unless this machine holds a run record of that run that says it is deployed; it never adopts resources it has no record of.
- A delete is only ever issued for a resource that has a name the lab creates and carries both tags of the run; a stack is deleted only if it carries the tags too.
- The one exception is a code interpreter, the one kind a lab role can create under a name of its choosing: the permissions boundary makes it carry both tags of the role's run, the inventory reads the tags of every custom code interpreter, and one that carries both tags of the run is listed and deleted whatever its name, after its tags are read once more right before the delete.
- Nothing a script or one of its child processes prints reaches the terminal unscrubbed, and nothing is written into the git tree: transcripts, recordings and Terraform state go to `~/threatcode-lab-runs/agentcore/<run id>/`, and a directory inside a git work tree, directly or through a symbolic link, is refused.

## Decide before the first run

These are your decisions; no script makes them for you.

1. The account: a dedicated account that holds nothing else.
   The statements of the vulnerable stack's shared role name every AgentCore memory, runtime and code interpreter and every ECR repository of the account in the Region.
   The scripts check that the account is empty in that sense, and the permissions boundary confines the lab roles to the lab's own names, but neither is a reason to deploy next to anything that matters.
2. The Region: one where AgentCore Runtime, Memory and Code Interpreter are available.
   The run record pins the run to it.
3. The profile: a named profile for the lab identity, with short-lived credentials, and not root.
   Give it a neutral name: the scripts never print it, but your shell history does.
4. A budget alert on the account, set before the deploy, at a few dollars.
   The lab costs cents; an alert is for the day something is left running.
5. The window: deploy, prove and tear down on the same day.
   Choose the hours with `--expires-in-hours`, from 1 to 24; the default is 12.
   Put the time the deploy prints into your calendar.
6. Who types the confirmation.
   The typed run id is the one step that is meant to be done by a person who has read the plan on the screen, not by a program that drives the scripts.
7. Whether the permissions boundary on the lab roles is acceptable for what you want to show.
   See "The permissions boundary and the scanner" below: the scan is given the boundary document, and the section says what it then reports for the lab templates.

## Prerequisites

1. The dedicated account of decision 1.
2. The Region of decision 2.
3. Done once by an administrator of that account: the managed policy `tc_aclab_permissions_boundary`, created from `iam/lab-permissions-boundary.json`, and the lab identity, an IAM role or user with the two operator policies attached, `tc_aclab_operator` from `iam/lab-operator-policy.json` and `tc_aclab_operator_agentcore` from `iam/lab-operator-agentcore-policy.json`.
   `iam/README.md` has the steps, explains the policies, and says what to run on an account that holds an older version of them.
   On an account set up before 2026-11-29, the administrator sets both operator policies to the files of this kit before the first deploy, as "What the administrator does on an account that already holds the first policy" in `iam/README.md` shows, and then waits a minute.
   An installed policy is brought up to a changed file the same way, with `aws iam create-policy-version --set-as-default` on its ARN from the file, after `list-policy-versions` (a managed policy keeps at most five versions), and a minute's wait.
   The recording of step 4 needs what they add for the collector: the statement `CollectorAccountListings` in `tc_aclab_operator`, and in `tc_aclab_operator_agentcore` six listings in `AgentCoreLists` and `bedrock-agentcore:GetResourcePolicy` in `LabRuntimesAndTheirEndpoints`; set at step 4, the stack would bill while it is done.
4. An AWS CLI profile for the lab identity that is not named `default`.
5. AWS CLI version 2, recent enough to know `bedrock-agentcore invoke-agent-runtime` and `bedrock-agentcore-control list-agent-runtimes`.
6. Docker with buildx, able to build `linux/arm64` images.
7. Python 3.10 or newer on PATH for the scripts; they install nothing.
8. For the Terraform half: Terraform 1.9 or newer, and network access to the Terraform registry for the AWS provider 6.73.0.
9. An interactive terminal.
10. ThreatCode itself, from this repository, with its `aws` and `dev` extras, in a virtual environment `.venv` at the repository root, made once with Python 3.10 or newer:

    ```bash
    python3 -m venv .venv
    .venv/bin/pip install -e '.[aws,dev]'
    ```

    The `aws` extra brings botocore, which `threatcode agentcore snapshot` and the check of step 4 need; the `dev` extra brings pytest.
    Every ThreatCode command below runs from the repository root, as `.venv/bin/threatcode`, and the check of step 4 as `.venv/bin/pytest` of the same environment, so that the collector, the scans and the check are the one installed code.

## What each stack creates

Both stacks create the same resources under the same names, except for the agent roles.

- Two ECR repositories, `tc_aclab_<run id>_agent_a` and `_agent_b`, each holding the proof agent image.
- Two AgentCore memories, `_memory_a` and `_memory_b`, short-term only, with 7 day event retention; none in a run deployed with `--without-memory`.
- Two AgentCore runtimes, `_agent_a` and `_agent_b`, public network mode, IAM inbound auth, 60 second idle timeout, 300 second session cap.
- One AgentCore code interpreter, `_interpreter`, public network mode, with the role `_interpreter_role` attached.
- Two Secrets Manager secrets, `_interpreter_secret` and `_passrole_secret`, each holding a marker text that is not a secret.
- The role `_passrole_target_role`, which trusts AgentCore and is attached to nothing.
- Vulnerable stack only: one role `_shared_role` for both agents.
  It carries the four cross-agent statements the starter toolkit originally shipped (image pulls on `repository/*`, eleven memory actions on `memory/*`, nine interpreter actions on three ARN patterns, invoke on `runtime/*`), what AWS documents for any runtime's role, and two lab additions: `InvokeAgentRuntimeCommand` on the two lab runtimes, and `CreateCodeInterpreter` with `iam:PassRole` on the pass-role target role.
  The toolkit's statements include `DeleteEvent`, `DeleteMemoryRecord` and `DeleteCodeInterpreter`; they are kept as the toolkit wrote them, because the role is what the scanner reads, and the permissions boundary withholds them.
- Fixed stack only: one role per agent, `_agent_a_role` and `_agent_b_role`, each scoped by reference to its own repository, memory and log groups; in a run without memory the role has no memory statement.

Every role carries the permissions boundary `tc_aclab_permissions_boundary`.
Every resource carries the tags `Project=threatcode-agentcore-lab`, `RunId=<run id>` and `ExpiresUtc=<the time the run is to be torn down by>`.
AgentCore creates one log group per runtime by itself; it cannot be tagged at creation, and the teardown deletes it by its name, which is that of the runtime.

Outside the lab, and left in place: with the first runtime of an account AWS creates the service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity`.
It is account-wide, costs nothing, belongs to no run, and can only be deleted when the account has no runtime at all.
The inventory mentions it in a note and never counts it as a leftover.

## The proof agent

Each runtime runs the same small container, `agent/proof_agent.py`.
It has no model.
A prompt names one AWS call from a fixed list of eleven, with parameters that must match patterns admitting only this run's lab resources; the agent makes exactly that call with its execution role and answers with a summary.
That is an honest model of an injected agent: what matters is which calls the role permits, not how the injection got in.
The agent cannot be given code, a command, a payload or another service through the prompt, and its answers never contain a credential, a signed URL or a secret value.
It is a container and not a zip deployment because the stack under test has one ECR repository per agent, referenced by the runtime, and the image pull proof needs a real image in the other agent's repository.
Its base image is pinned by digest in `agent/Dockerfile`, and every Python package it installs, `boto3` and all it depends on, by version and by the hash of its wheel in `requirements.txt`; the build refuses any other file.

## What it costs

About $0.0011 per hour, $0.027 per day, while a stack exists and is idle.
About $0.01 for one run of all seven proofs, and at most about $0.31 if every session ran to its cap.
A run deployed without memory runs the five proofs that need none: about $0.004, and at most about $0.22.
`COSTS.md` has the prices, their sources, the date they were checked (2026-11-21) and the arithmetic.

## How long it takes

These are estimates, except the last line, which comes from the logs of one run.

- Deploy with CloudFormation: 10 to 20 minutes, most of it waiting for the stack.
- Deploy with Terraform: 10 to 20 minutes, plus the provider download on the first run.
- One proof: 1 to 3 minutes; the pass-role proof up to 10, because it waits for a code interpreter to be created and deleted.
- All seven proofs on one stack: 15 to 30 minutes; the five proofs of a run without memory take a little less.
- Recording for the collector, the snapshot and the replay: about 3 minutes.
- Teardown: 5 to 15 minutes.
- The whole verification, both stacks in both dialects: half a day with reading the results.
- Run `r2e` took, by the times the run's records give, about 5 minutes for the vulnerable deploy, about 7 for the second try of the fixed deploy, about 1 to 2 for the five proofs on each stack, and about 4 for the teardown.

## The run record, the expiry and the reminder

A deploy writes `run.json` into the run directory when you have typed the run id, before it creates anything.
It holds the run id, the Region, the dialect and the stack, whether the run has memory (`"memory": false` for a run deployed with `--without-memory`), when the run was deployed, when it is to be torn down by, and the account as a salted, slow digest; the account id itself is not written.
Every later script for that run id asks AWS who the caller is and refuses unless the account is the recorded one and `--region` is the recorded Region.
IAM roles are global and the rest of the lab lives in one Region, so without that check a teardown started with another Region would delete the roles, find nothing else, and call the run gone.
A teardown does not remove the run directory and a new deploy of the same run id does not clear it, so the transcripts of an earlier deploy stay: a `not-run` transcript of a run deployed without memory stays beside the transcripts of a later deploy of the same run id with memory.
Tell them apart by the time in the file name and by the verdict inside.

A script for a run id that has no record can only speak for the Region it was given.
The inventory then ends with exit code 5 instead of 0 when it finds nothing, and a teardown refuses unless you pass `--no-run-record`, and then also ends with 5 at best.
Use `--no-run-record` only when the record is lost, and then look in the Region the run was deployed to.

The time the run is to be torn down by is fixed at the first deploy of a run id; applying the fixed stack does not move it.
Once it has passed, every lab script, whatever run it was started for, prints lines that begin with `OVERDUE` until a teardown or an inventory finds nothing left.
`bin/overdue.sh` lists every run this machine has a record of that is not recorded as torn down; it takes no profile and asks AWS nothing, so it can be run at any time, from any directory; from the repository root:

```bash
lab/agentcore/bin/overdue.sh; echo "exit code: $?"
```

Exit code 0 means no recorded run is still deployed, 3 means at least one is, 1 means a record could not be read.
A record says what this machine deployed, not what exists now: after a teardown by hand in the console, run the inventory, which updates the record.

## What the terminal shows

Everything a script shows goes through the scrubber: its own lines, the lines of `docker` and `terraform`, and every error message.
The account id, the caller and its names are removed, and whatever is left is kept only where it is known to be harmless: a word that stands in the kit's own files, a number, a date, a name of the lab.
Everything else is shown as `<withheld>`.
So a line of Terraform may read `+ <withheld> = (known after apply)` where an attribute name is not one the lab uses, and a container layer id is withheld.
Lines relayed from a child process start with four spaces and a bar.
The one line that tells you which account you are in is the first one of a deploy: it gives the kind of identity and the last four digits of the account id.

## The commands, in order

Run the scripts from `lab/agentcore`, and ThreatCode, the scans and the check of step 4, from the repository root with `.venv/bin/threatcode` and `.venv/bin/pytest` (prerequisite 10).
Type the run id, the profile and the Region once, in the first three lines of the block below, and run the whole block from inside the repository; it ends in `lab/agentcore`, where step 0 starts.
Every command after it reads these values, and none of them holds a run id, a profile or a Region of its own.
The run id is a lowercase letter followed by two to nine lowercase letters or digits, and a new one for each run: `r1a` was the first run's, and `r2a` below is an example.
The profile is the one of prerequisite 4, and the Region the one of decision 2; `tc-lab` and `us-west-2` below are examples too.
Run the whole block again in every new terminal, after you `cd` into the repository, and after you change one of the three values: `LAB` and `RUN_DIR` are made from them when the block runs, and do not follow a later change.
The examples use a bash array, which zsh reads the same way; write no comment after a value, because an interactive zsh does not read `#` as a comment.
A command whose variable is not set runs nothing: the shell names the variable, says it is not set, and prints no exit code; run the block, then the command again.

```bash
RUN_ID=r2a
PROFILE=tc-lab
REGION=us-west-2
LAB=(--profile "${PROFILE:?}" --region "${REGION:?}" --run-id "${RUN_ID:?}")
RUN_DIR="$HOME/threatcode-lab-runs/agentcore/${RUN_ID:?}"
ACK=--i-understand-this-creates-billable-resources
cd "$(git rev-parse --show-toplevel)/lab/agentcore"
```

### 0. See what this machine and the account already hold

```bash
bin/overdue.sh
bin/inventory.sh "${LAB[@]}"; echo "exit code: $?"
```

Before the first deploy of a run id there is no run record, so the inventory must end with exit code 5: nothing found, and nothing confirmed.
Exit code 3 means the run id is already in use; choose another, change `RUN_ID` and run the block of variables again, or tear the run down first.

### 1. Deploy the vulnerable stack with CloudFormation

```bash
bin/deploy-cloudformation.sh "${LAB[@]}" --stack vulnerable --expires-in-hours 8 $ACK
```

It prints who the profile is, checks the permissions boundary and that the account is empty, prints the plan, the cost and the time the run is to be torn down by, and asks you to type the run id.
Then it writes the run record, creates the stack without runtimes, builds and pushes the image, adds the runtimes, and stores the marker text in the two secrets.
Put the time it printed into your calendar now.

After any change to the proof agent, deploy with `--image-tag` set to a tag that no earlier deploy of this run used, for example `--image-tag v2`.
The `ContainerUri` of both runtimes in both templates, and `container_uri` in the Terraform half, is the repository's URI and the tag, so a runtime takes a rebuilt image only when the tag changes.
Without the flag the tag is `v1`.
In `r2d`, a second deploy with `--image-tag v2` ended with the stack `UPDATE_COMPLETE` and both runtimes updated in place and `READY`.
The deploy of the fixed stack in step 5 names the same tag as the last deploy of the vulnerable stack, and a run that never named a tag needs none there either.

If `aws cloudformation deploy` fails, the AWS CLI itself says only "Failed to create/update the stack".
The deploy script then reads the stack's events and prints, scrubbed, the logical id, the type and the reason of each resource that failed in that attempt, leaving out those that were merely cancelled because another one failed.
A reason that holds "Contact customer support" is the account's answer, not the kit's: an administrator gets the same, the account is not enabled for that service yet, and no policy change helps; wait and retry later.

### 2. Scan what was deployed

From the repository root, scan the template the stack was made from and keep the report with the transcripts.
The scan is given the document of the permissions boundary, which is not in the template, with `--managed-policy`.
It runs with `--no-llm`, so that it reads the files on this machine and sends nothing to a language model, whatever API key the environment holds.
It runs with `--fail-on high` and `--min-severity info`, the defaults, written out so that a gate or a filter set in your shell (`THREATCODE_FAIL_ON`, `THREATCODE_MIN_SEVERITY`) or in a configuration file cannot change the exit code or the line this step tells you to check; every scan of this runbook carries both.

```bash
cd ../..
.venv/bin/threatcode scan lab/agentcore/cloudformation/vulnerable.yml --no-llm --fail-on high --min-severity info --managed-policy tc_aclab_permissions_boundary=lab/agentcore/iam/lab-permissions-boundary.json --format json --output "${RUN_DIR:?}/scan-vulnerable-cloudformation.json"; echo "exit code: $?"
cd lab/agentcore
```

It writes the report and then exits 0, because nothing it finds in the lab template is at or above `high`: its agent paths are all conditional, and a conditional path is rated one level below its capability.
The line just above `exit code: 0` must read `2 agents, 14 agent paths (0 definite), 0 roles not evaluable`.
Only that line with exit code 0 is a pass.
Runs `r2d` and `r2e` printed exactly that line with exit code 0, and `r2e` printed `Scanned 14 resources in 1 unit, found 34 findings.` above it.
Exit code 1 or a different count means the scan does not report what this kit was measured with: keep the report and do not go on to step 3.
Exit code 2 means the scan is incomplete, and the lines above it say what it could not read: do not go on to step 3.
The paths the scan reports are the ones the proofs in step 3 must reproduce.
The deploy checked that the boundary in the account is the one this file holds, so the document the scan is given is the one deployed.
Read "The permissions boundary and the scanner" first.

### 3. Run the proofs

All seven, on a run deployed with its memories; a run deployed without memory runs five, and the loop in "Running without memory" replaces this one.

```bash
for proof in runtime-invoke memory-read memory-write image-pull interpreter-session runtime-command pass-role-create; do
  proofs/prove-$proof.sh "${LAB[@]}" --stack vulnerable $ACK
done
```

Each proof runs in both directions, agent A against agent B and the reverse; `--entry agent_a` limits it to one.
A proof exits 0 when every step ended as expected for the stack.
It exits 4 when a call was denied that should have succeeded, or succeeded where a denial was expected.
It exits 2 when it was not run: a refusal before any call, such as a memory proof on a run deployed without memory, or an option the script does not take.
It exits 1 when it could not run, or when a call ended in an error that is neither, such as throttling; that shows nothing about the path, so run the proof again.
A denial that names the permissions boundary as its reason also counts as such an error: it says nothing about the role's own policy, and the transcript says so.
On the vulnerable stack an exit code of 4 means a reported path could not be performed: keep the transcript, it is a false positive and becomes a regression fixture.
In `r2e` the five proofs of a run without memory each printed `verdict: as-expected` and exited 0 on the vulnerable stack, from both entry agents.
In `r2d` three of them did on the first image and again on the second, and the two interpreter proofs exited 4 on each image, for the reasons in "What the first run showed".

### 4. Record for the collector, and run the collector

This step needs the operator policies of this kit (prerequisite 3); with an older version the recording ends with `AccessDeniedException`.

From `lab/agentcore`, record; then, from the repository root and with the same profile, take a snapshot as a user would, scan it, and check the two against each other.

```bash
bin/record-collector.sh "${LAB[@]}"; echo "exit code: $?"
cd ../..
.venv/bin/threatcode agentcore snapshot --profile "${PROFILE:?}" --region "${REGION:?}" --output "${RUN_DIR:?}/collector/snapshot.json"; echo "exit code: $?"
.venv/bin/threatcode scan "${RUN_DIR:?}/collector/snapshot.json" --no-llm --fail-on high --min-severity info --format json --output "${RUN_DIR:?}/scan-vulnerable-snapshot.json"; echo "exit code: $?"
THREATCODE_LAB_RECORDING="${RUN_DIR:?}/collector" .venv/bin/pytest -q -p no:cacheprovider tests/test_lab/test_recorder_collector.py -k recorded_run; echo "exit code: $?"
.venv/bin/python -c 'import json, sys; [print(e["kind"], e["address"], "-", e["detail"]) for e in json.load(open(sys.argv[1]))["not_evaluable"] if e["reason"] == "not_collected"]' "${RUN_DIR:?}/scan-vulnerable-snapshot.json"
cd lab/agentcore
```

All five only read; the fifth prints, from the report of the scan, every role and resource that the scan could not evaluate because the snapshot does not hold it.
The recorder makes the calls `threatcode agentcore snapshot` makes, in its order, through the AWS CLI, about the resources of this run only, and writes them scrubbed to `collector/account.json`, in the format of the collector's test fixture, with `collector/index.json`, which also names the version of the AWS CLI.
Beside them, and not in them, it keeps the record of the run's stack and, after a Terraform deploy, the run's Terraform state, both scrubbed (see "What is recorded, and where").
The snapshot is what the collector itself reads from the whole account; the scan reads the boundary from it, so it needs no `--managed-policy`.
The snapshot command exits 0 when every call was answered, and 2 when it wrote a snapshot that is incomplete.
In both cases it prints a line that starts with `Wrote` and names the file, and then, as the line just above `exit code:`, the path of `snapshot.json` by itself; after an incomplete snapshot the gap lines stand between the two.
Exit code 2 without the `Wrote` line means it wrote nothing, because it refused to start or failed; the line that starts with `Error:` says why.
The scan of the snapshot writes its report in every case, and says so in a line that starts with `Report written to`.
It exits 2 whenever the snapshot was incomplete, as in an account with a role outside the lab, whatever paths it found: an exit code 2 hides the 1 that a path at or above `high` would give, so its paths are checked in the report, below, and not by its exit code.
It exits 0 or 1 only after a complete snapshot.
The fourth command replays the recording through the collector offline, with botocore's Stubber and no edit, compares the replay with the snapshot call by call, and reads the gaps of the snapshot; it fails, and does not skip, where botocore is missing.
`NOT_COMPARED` in `tests/test_lab/test_recorder_collector.py` lists what the comparison leaves out, and why.

What counts as a pass, all of it:

- The recorder exits 0, and `index.json` lists no problem.
  A problem names the call: an `AccessDeniedException` means a statement is missing from the lab identity, and "the scrubber changed a value", "withheld the name of a member" or "a key of" means that the recording cannot stand for that answer; keep the files and report it.
- `threatcode agentcore snapshot` exits 0, or exits 2 and prints the path of `snapshot.json`, and every gap it lists is a denial of a read about something that is not the lab's.
  Exit code 2 with no path printed is a failure: no snapshot was written; keep what it printed and do not go on to step 5.
  In an account that holds nothing but the lab, every gap line reads `iam GetPolicy: denied (AccessDenied)`: one for each AWS managed policy that a role outside the lab attaches and ThreatCode does not ship, such as those of the service-linked roles AWS makes and of the lab identity's own role, which the lab identity may not read.
  A snapshot taken with the lab identity therefore ends incomplete, with exit code 2, because the two operator policies do not allow reading AWS managed policies and the lab does not need them.
  `r2d` and `r2e` did exactly that: the recording made 29 calls and exited 0 (in `r2e`, with no problem listed in `index.json`), the snapshot made 33 calls and exited 2 with four gap lines, one for the AWS managed policy of each of four service-linked roles of the account, none of them the lab's.
  The policy that `threatcode agentcore policy` prints allows `iam:GetPolicy` and `iam:GetPolicyVersion` on every resource, among the other reads of the snapshot, so an identity that holds it may read those documents; no run has tried a snapshot with it.
  A bucket, a table, a secret or a repository of the account that is not the lab's adds a `denied` line of its own, of `s3 GetBucketPolicy`, `dynamodb GetResourcePolicy`, `secretsmanager GetResourcePolicy` or `ecr GetRepositoryPolicy`.
  A gap line names no resource, so the check of the fourth command reads the snapshot itself, call by call, and fails on a gap of any other kind (`failed`, `throttled`, `truncated`, `not_made`, `withheld`, `left out`) and on a denial of a read about the run's own resources, with the line as the snapshot command printed it.
  When the gaps differ: keep the files and do not go on to step 5.
  A `throttled` line is the service's and says nothing of the kit: move `snapshot.json` away, take the snapshot again and run the check again.
  Any other line is a finding: report it with the files.
- The check of the fourth command exits 0, and its last line starts with `1 passed`; the `deselected` count after it is the other tests of the file, which `-k recorded_run` leaves out.
  Any other exit code is a failure, and so is a last line that starts otherwise, such as `1 skipped`: the check did not run, which cannot happen while `RUN_DIR` is set and botocore is installed; keep the files and do not go on to step 5.
  In `r2d` and `r2e` the last line started with `1 passed, 179 deselected`.
- The replay passes: every recorded call is asked by the collector with the same parameters and nothing else, the replay is complete, every call of the replay was made live with the same outcome and the same content, after the same scrubbing on both sides, and every live call that names a resource of the run is in the recording.
  A difference names the call and says what each side holds, with the versions of the AWS CLI and of botocore: an AWS CLI older than the botocore of `.venv` does not print a member that botocore reads, and a newer one prints members that botocore does not know, which the replay names; upgrade botocore in `.venv` and run the check again, the recording stays as it is.
- The scan of the snapshot exits with the code that its snapshot calls for, and lists only the input errors of the gaps above.
  After a snapshot that exited 0 the scan exits 0 or 1, and passes on its exit code.
  After a snapshot that exited 2 the scan exits 2, and passes on its exit code only when every role and resource that the fifth command prints is outside the lab, and was not collected because of a denial the snapshot listed: no address holds `tc_aclab_<run id>_`, and every detail says `was denied`.
  In an account that holds nothing but the lab, the fifth command prints only roles (`role aws_iam_role.<name>`), one for each role that attaches an AWS managed policy the lab identity may not read; each of their `Error:` lines on the terminal holds `was not evaluated (not_collected)`.
  The terminal shows ten input errors and then `... and <n> more input errors`: the fifth command prints all of them.
  The `Coverage gaps` lines of `agentcore.settings_not_collected` are expected on every snapshot, because a snapshot does not hold those settings by design.
  `r2e` printed `Scanned 24 resources in 1 unit, found 23 findings (incomplete: 4 input errors).` and `2 agents, 10 agent paths (8 definite), 4 roles not evaluable`, and exited 2: its four input errors were the four service-linked roles, each not evaluated because the document of its AWS managed policy was not collected.
  Anything else stops the run: exit code 2 after a complete snapshot, exit code 0 or 1 after an incomplete one, an input error about the lab or of another kind, or no `Report written to` line; keep the files and do not go on to step 5.
- The scan of the snapshot reports, for `agent_a` and `agent_b`, every path that the scan of the template in step 2 reports, with the same capability and target.
  It may report a path as less certain where the snapshot says what it could not read; a path it reports that the template scan does not, or one it leaves out, is a finding to report.
  A run without memory has no memory in its snapshot, so its scan leaves out the four paths to the memories: in `r2d` and `r2e` the scan of the snapshot printed `10 agent paths (8 definite)` where the scan of the template prints 14, and in `r2e`, whose report is kept, each of the two agents had ten paths, each with the capability and the target of one of the template's fourteen.

What `get-resource-policy` answers for a runtime or an endpoint that has no resource policy, which the lab's runtimes and endpoints do not have: in `r2e` each of the four reads, those of the two runtimes and of their two default endpoints, was answered with an empty answer and no error code, and the snapshot holds each as answered, with no data.
`r2d` listed no gap for them either.
The collector's list of codes that mean no policy (`ResourceNotFoundException`) was therefore not needed there.
If AgentCore answers one of these reads with an error code in another account, the recorder prints `PROBLEM: bedrock-agentcore-control get-resource-policy:` with that code and the words "which is not a code the collector reads as the thing not existing", the recording holds the code, the snapshot lists `bedrock-agentcore-control GetResourcePolicy: failed (<code>)` for each such read, and the check fails.
Note the code and report it: the collector's allowlist has to take it as absent before a recording of the lab can pass.

If any of these fails, do not go on to step 5: the recording is of the vulnerable stack, and it can be made again, read-only, only while that stack stands.
Then the recording can replace or extend `tests/fixtures/agentcore_collector/account.json`, after it is read once in full.

### 5. Apply the fixed stack

```bash
bin/deploy-cloudformation.sh "${LAB[@]}" --stack fixed $ACK
```

The stack is updated in place, and the two per-agent roles take the place of the shared role: `r2e` ended with no refusal and with the run record's `variant` reading `fixed`.
If the deploys of this run named an image tag, add the same `--image-tag` to the command above, as in `bin/deploy-cloudformation.sh "${LAB[@]}" --stack fixed --image-tag v2 $ACK`.
Scan `cloudformation/fixed.yml` from the repository root as in step 2, with the same `--managed-policy`; it must report no path.
It exits 0, and the line just above `exit code: 0` must read `2 agents, 0 agent paths, 0 roles not evaluable`; only that line with exit code 0 is a pass.
`r2e` printed that line with exit code 0, and `Scanned 13 resources in 1 unit, found 14 findings.` above it.
Any other line or exit code is a finding to report: keep the report, and do not go on to step 6.

```bash
cd ../..
.venv/bin/threatcode scan lab/agentcore/cloudformation/fixed.yml --no-llm --fail-on high --min-severity info --managed-policy tc_aclab_permissions_boundary=lab/agentcore/iam/lab-permissions-boundary.json --format json --output "${RUN_DIR:?}/scan-fixed-cloudformation.json"; echo "exit code: $?"
cd lab/agentcore
```

### 6. Run the proofs again

The same seven, or the same five on a run without memory.

```bash
for proof in runtime-invoke memory-read memory-write image-pull interpreter-session runtime-command pass-role-create; do
  proofs/prove-$proof.sh "${LAB[@]}" --stack fixed $ACK
done
```

Every attack step must now be denied.
An exit code of 4 here means a path is still open in the fixed stack.
In `r2e` every attack step that was tried was denied, each with an access denied error that said no identity-based policy allows the action, the later steps of the two interpreter proofs were skipped, every control step was allowed, and each proof exited 0.

### 7. Tear down

```bash
bin/teardown-cloudformation.sh "${LAB[@]}" $ACK
```

It ends with the inventory and exits 0 only when nothing remains.

### 8. Confirm nothing remains

```bash
bin/inventory.sh "${LAB[@]}"; echo "exit code: $?"
bin/overdue.sh; echo "exit code: $?"
```

Exit code 0 means nothing of the run exists, every place could be looked at, and the Region and the account are the ones the run record names.
Exit code 3 means something remains, and it is listed.
Exit code 5 means nothing was found but there is no run record, which is not a confirmation.
Any other code means the inventory could not look everywhere, which is not a confirmation either.
Look at the bill of the account the next day.

### 9. The Terraform half

Repeat steps 0 to 8 with `bin/deploy-terraform.sh` and `bin/teardown-terraform.sh`, with a new run id or the same one after step 8 passed.
For a new run id, change `RUN_ID` in the block of variables and run the whole block again.
The deploy shows the output of `terraform plan`, scrubbed, before it asks for the confirmation, and writes a scrubbed copy of the plan as JSON to `scan-inputs/terraform-plan.<stack>.json` in the run directory.
Scan that file in step 2 instead of the template, with the same `--managed-policy`.

```bash
cd ../..
STACK=vulnerable
.venv/bin/threatcode scan "${RUN_DIR:?}/scan-inputs/terraform-plan.${STACK:?}.json" --no-llm --fail-on high --min-severity info --managed-policy tc_aclab_permissions_boundary=lab/agentcore/iam/lab-permissions-boundary.json --format json --output "${RUN_DIR:?}/scan-${STACK:?}-terraform.json"; echo "exit code: $?"
cd lab/agentcore
```

The scan writes its report and exits 0 or 1, both a pass on the exit code: what it reports for the plan was not measured here, and a definite path is rated at its capability's level, which can be `high`.
Exit code 2 means it is incomplete, and the lines above it say why: keep the report and do not go on to step 3.
It must report, for `agent_a` and `agent_b`, the agent paths of step 2, with the same capability and target; a path it reports that step 2 does not, or one it leaves out, is a finding to report, and you do not go on to step 3.
For the fixed stack, in step 5, run the same block with `STACK=fixed` in place of `STACK=vulnerable`: it scans `terraform-plan.fixed.json`, must report no agent path, and exit code 2 or any agent path is a finding to report.
Run step 4 before the teardown: `bin/record-collector.sh` also keeps a scrubbed copy of the Terraform state.
Use a new run id, or move the directory `collector` of the run away first: neither the recorder nor `threatcode agentcore snapshot` writes over what it wrote before.

## Running without memory

The AgentCore Memory quotas of a new account are applied as 0 until AWS Support lifts them, and a deploy that creates a memory then stops at `CreateMemory`.
Every other quota the lab needs can already be in place.
So the CloudFormation deploy takes `--without-memory`, which creates no memory at all.

- The flag belongs to the run, not to one command.
  The deploy prints the choice in its plan and at its end, and writes `"memory": false` into the run record.
  The two steps of one deploy use the flag of that command.
  The deploy of the fixed stack does not take the choice from the record: it takes `--without-memory` again, and is refused if it contradicts the record.
  The proofs read the choice from the record.
  The inventory, the teardown and the recording do not read it: the inventory looks for the memories by name and finds none, the teardown deletes what it finds, and the recording keeps what the account answers.
- A deploy that contradicts the record is refused before any call to AWS, in either direction.
  Applying the fixed stack to a run deployed without memory takes `--without-memory` again.
  To change the choice, tear the run down first, or use another run id.
- The stack is the same template with the parameter `DeployMemory` set to `false`: the two memories are not created, the runtimes read `off` in `TC_LAB_MEMORY_ID`, and the fixed roles carry no `OwnMemory` statement.
  The shared role of the vulnerable stack keeps its memory statements, because they are what the scan reports on.
- Only CloudFormation has the flag.
  A `count` on the Terraform memories would change their addresses, on which the naming checks, the checks that the two dialects agree and the targets of the deploy script depend.
  `bin/deploy-terraform.sh` therefore refuses `--without-memory`, before any call, and says so.

What a run without memory proves: five of the seven proofs, on both stacks; `r2e` ran them on both and every one ended as expected.
They are `runtime-invoke`, `image-pull`, `interpreter-session`, `runtime-command` and `pass-role-create`.
What it does not prove: `memory-read` and `memory-write`.
A memory proof on such a run refuses before any call, says why, exits 2, and writes a transcript with the verdict `not-run`, for the stack that the run record names; for the other stack it refuses first, because the stack does not match, and writes no transcript.
A proof that was not run is never counted as allowed, denied, as expected or failed, for either stack.
The word in `proofs/expected.json` is `not_run`, and it is not `skipped`: skipped means an earlier step of the path was denied.
The sentence `5 of 7 proofs can run in this run; memory-read and memory-write are not run: this run has no memory.` is printed by the deploy, in its plan and at its end, by every proof of such a run, and by the lines that list a run as overdue or as not covered by a listing, without its final full stop.
The inventory, the teardown and the recording do not print it.

The scan of the templates does not change.
The templates keep the memories under the condition `WithMemory`, which the scanner reads, as it reads `WithRuntimes`, as true in one branch and false in the other.
It therefore still reports the memory paths, with the sentence that the memory is created only when the condition `WithMemory` holds, and the counts of steps 2 and 5 stay as they are.
The scan reads the template, and the template can deploy the memories; the run record is what says that this run did not.

Steps 0 to 8 for a run without memory, from `lab/agentcore` after the block of variables:

```bash
bin/overdue.sh
bin/inventory.sh "${LAB[@]}"; echo "exit code: $?"
bin/deploy-cloudformation.sh "${LAB[@]}" --stack vulnerable --without-memory --expires-in-hours 8 $ACK
```

Step 2 is the scan of step 2, unchanged, from the repository root.
Then the five proofs of step 3, which exit 0 as before, and, if you run them, the two memory proofs, which exit 2 and are recorded as not run:

```bash
for proof in runtime-invoke image-pull interpreter-session runtime-command pass-role-create; do
  proofs/prove-$proof.sh "${LAB[@]}" --stack vulnerable $ACK
done
```

A `not-run` record for each of the two stacks needs the two memory proofs run on each stack while that stack is deployed.
Once the fixed stack is deployed, a memory proof with `--stack vulnerable` is refused, with exit code 2 and the words that the run record names the fixed stack, and no transcript is written: `r2e` ran them only after the fixed deploy, so it holds a `not-run` transcript for the fixed stack and none for the vulnerable one.
Run the two memory proofs on the vulnerable stack straight after its five proofs, with the loop above and `memory-read memory-write` as the names after `for proof in`, and again with `--stack fixed` in place of `--stack vulnerable` after the fixed deploy.

Step 4 is unchanged: nothing of the recording expects a memory.
Then the fixed stack, the scan of step 5, the same five proofs with `--stack fixed`, and steps 7 and 8 as written:

```bash
bin/deploy-cloudformation.sh "${LAB[@]}" --stack fixed --without-memory $ACK
```

## What to watch during the first run

- The identity line: "The profile is an IAM assumed-role, account ending in" and four digits.
  Stop if they are not the digits of the dedicated account.
- The first AccessDenied.
  The operator policy was written from the documentation and then corrected after the refusals of the first runs; since `r2d` it has carried a CloudFormation deploy of both stacks, the five proofs that need no memory, the recording and the teardown without a refusal (see "What the first run showed"), and nothing about a memory or Terraform has run under it.
  A denial names an action, and `iam/README.md` says what to do with it.
- After any policy in the account is changed, wait a minute before the next attempt: on 2026-11-24 a change took about a minute to reach the service, and a retry sooner was still refused.
- The names of the log groups and workload identities AgentCore creates.
  In `r2d` and `r2e` the name of a workload identity was the name of its runtime, a hyphen and the characters the service adds, and the log group was `/aws/bedrock-agentcore/runtimes/` followed by the runtime's name, a hyphen, those characters and `-DEFAULT`; the inventory listed both kinds and the teardown deleted the log groups.
  The inventory and the teardown expect that form; if a run shows another, the teardown leaves them and the inventory after it lists nothing, so look for them once in the console.
- The inventory after the teardown, in the Region of the run.
  It must say that the Region is the one the run record names.
- The bill of the next day, against `COSTS.md`.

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

## The permissions boundary and the scanner

Every lab role names the permissions boundary, because the lab identity may only create and change roles that carry it; without it that identity could give a role any policy and hand it to AgentCore.
The boundary allows what the proofs and a runtime need, on resources with the lab's names, and withholds the three delete actions and the workload access token actions.
The one statement on more than the lab's names is `TagLabCodeInterpretersForTheRun`: a lab role may tag a code interpreter as it is created, on the one ARN AWS checks then (`code-interpreter-custom/${*}`, a literal `*`), with the tags of its own run and no other key, because a create with tags needs it (see `iam/README.md`).
It allows every call a proof makes, on both stacks, so a denial on the fixed stack comes from the fixed role and not from the boundary.

The boundary is not part of the templates: an administrator creates it.
The templates name it by ARN, in the account they are deployed to, so the scanner cannot read it from them; without its document every lab role is reported as not evaluated in full (`boundary_opaque`), and what a role allows under it is not certain.
The scan in step 2 therefore gives the scanner the document with `--managed-policy tc_aclab_permissions_boundary=lab/agentcore/iam/lab-permissions-boundary.json`.
The key is the name of the policy, which matches the ARN the templates write with the partition and account of the deployment; the evidence of every finding that rests on the document names the file.

What the scan of the CloudFormation templates then reports, measured with this kit (`tests/test_lab/test_scan_with_the_boundary.py` holds it):

- `cloudformation/vulnerable.yml`: 34 threats, every role evaluated in full, and the 14 agent paths of the seven proofs in both directions, each conditional.
  The two memory paths of each entry agent also say that the memory is created only when the condition `WithMemory` holds, as every path says it of the runtimes and `WithRuntimes`.
  Without the document it is 37 threats, the three more being one finding for each role that could not be evaluated in full.
- `cloudformation/fixed.yml`: 14 threats and no agent path, every role evaluated in full; without the document 16.

The paths stay conditional for reasons that are true of the template, and not because the boundary could not be read.
The runtimes exist only under the condition `WithRuntimes`, which the deploy sets in its second step, so every hop from a runtime holds under that condition.
The memories exist only under the condition `WithMemory`, which a deploy without memory sets to false, so every hop to a memory holds under that condition too.
The boundary allows its actions, but for that one tagging statement, on resources whose names start with `tc_aclab_`.
The template names the memories, runtimes and code interpreters by references whose ids AWS generates from their names when it creates them, and the repositories and secrets by names built around the parameter `RunId`; the scanner proves neither to match `tc_aclab_*`.
So the boundary may allow those requests and does not allow them for certain, and the evidence says so ("it may allow it, but does not allow it for certain").
The partition plays no part: the same scan with `arn:*:` in place of `arn:aws:` in the boundary reports the same.
The grant that needs no name, `ecr:GetAuthorizationToken` on `*`, is let through for certain, and its evidence names the statement `RegistryToken` of the boundary and the file.

The Terraform plan of step 9 names the boundary by an ARN that Terraform reads at plan time, with the account the scrubber writes in its place; the same key matches it.
What the scan of that plan reports could not be measured here, because the plan reads the caller identity from AWS: compare its paths with the CloudFormation ones above on the first Terraform run.
Scan the plan and not `main.tf`: in a `.tf` file every expression is unknown, so the boundary's ARN is too, the key matches nothing, and the scan writes its report and exits 2, naming the key as an input error.
The lab cannot do without the boundary as long as the lab identity is to stay short of an administrator.

## How to stop at any point

- Before the typed confirmation of a deploy: press Ctrl-C or type anything else; nothing has been changed and no record was written.
- At any time after that:

```bash
bin/panic-teardown.sh "${LAB[@]}" $ACK
```

It needs no template and no Terraform state, only the run record.
It asks CloudFormation to delete the stack if there is one and it carries the tags of the run, deletes every resource that has a name the lab creates and carries the tags of the run, waits, and ends with the inventory.
What merely has the prefix of the run in its name, or has a lab name without the tags, is listed, marked, and left alone; look at it yourself.
A code interpreter with any other name that carries both tags of the run is listed as found by the tags of the run and deleted with the rest.
If a script was interrupted, run the inventory first to see what exists, then the panic teardown.
If the panic teardown itself cannot finish, the inventory lists what is left by name; delete those in the console and run the inventory again.
If the run record is lost, pass `--no-run-record` and the Region the run was deployed to; the teardown then never reports a clean run, so check in the console.

## What is recorded, and where

Everything is under `~/threatcode-lab-runs/agentcore/<run id>/`, readable by you only.

- `run.json`: the run record.
  It holds no identifier in clear, is written as it is, and is not meant to be published.
- `transcripts/<stack>-<dialect>/<proof>-<time>.json`: one file per proof run, holding each prompt, each agent answer, what was expected and the verdict.
  A memory proof on a run without memory leaves a file with the verdict `not-run`, no step and the reason.
  The file name holds the time, so a later proof never writes over an earlier one; see the section on the run record for the transcripts of an earlier deploy of the same run id.
- `collector/account.json`: the calls of `threatcode agentcore snapshot` about the run's resources, each with its answer or the error code AWS gave, scrubbed, in the format of the collector's test fixture; `collector/index.json` says when, in which Region, with which version of the AWS CLI, and what went wrong.
  A list answer is cut down to this run's entries before it is written, no secret is read, and an answer that names a resource of another run stops the recording before anything is written.
- `collector/snapshot.json`: the snapshot `threatcode agentcore snapshot` wrote in step 4; it is redacted by the collector, not by the scrubber, and holds the names of the account's resources.
- `collector/cloudformation.describe-stacks.json`: the run's stack as CloudFormation describes it, scrubbed, when the run used CloudFormation; its outputs say what `Ref` returns for a runtime and a code interpreter.
- `collector/terraform.tfstate.json`: the Terraform state, scrubbed, when the run used Terraform.
  Neither is a call of the collector, and neither is in `account.json`.
- `scan-inputs/terraform-plan.<stack>.json`: the Terraform plan as JSON, scrubbed.
- `terraform/`: Terraform's working copy and its state, written by Terraform itself and not scrubbed; do not share it, and delete it after the teardown.

Before anything in the transcripts, the recordings and the scan inputs is written it goes through the scrubber, in two passes.
The first removes the account id, every text that names the caller, session names of assumed roles, access key ids, tokens, signed URL parameters, request ids, e-mail addresses, home directories and any run of twelve or more digits.
The second keeps only what is known to be harmless, as on the terminal, and writes `<withheld>` for the rest; then the result is checked, and if anything identifying is left, the file is not written.
A transcript shows `<account>` where the account id stood; a recording shows `123456789012`, so that its ARNs stay ARNs.
No proof prints or keeps a credential or a secret value: a proof that reads a secret asks for its name only.
A value that is itself a plain word, or a name made of plain words, passes the second pass; read a transcript once before you publish it.

## What the first run showed

Run `r1a`, on 2026-11-24, in a dedicated account one hour old, with CloudFormation, the vulnerable stack and `us-east-1`, stopped in the first step of the deploy and was torn down with the kit's own scripts.
Run `r2a`, on 2026-12-08, got one step further: its vulnerable deploy failed at the two runtimes, and the run was torn down at 00:07:55 UTC on 2026-12-09, before its deadline, and proved nothing about the runtimes.
Run `r2b`, on 2026-12-09, went further: its vulnerable deploy failed at the same two runtimes, on another action, and the stack stood without them.
Run `r2c`, on 2026-12-11, went one resource further: its vulnerable deploy failed at the same two runtimes, on the same action and another resource, and the stack stood without them.
Run `r2d`, on 2026-12-16, was the first whose vulnerable deploy created both runtimes: no create-time check refused it, it ran the five proofs that need no memory on two images, and it was torn down at 20:50 UTC, before its deadline; its fixed stack was never deployed.
Run `r2e`, on 2026-12-16, deployed the vulnerable stack and then the fixed stack over it, ran the five proofs that need no memory on each, and was torn down at 22:16 UTC; each of the five ended as expected.

What it confirmed:

- The preflight, the inventory and the teardown scripts work against AWS with the lab identity: the half-created stack was torn down with them.
- `ListWorkloadIdentities` is evaluated on `workload-identity-directory/default/workload-identity/*`, and is now granted on `*`.
- `CreateMemory` is evaluated on the memory's name followed by `-*`, and is refused in AWS's ordinary words when the operator policy does not allow it.
- `CreateCodeInterpreter` with the tags `Project` and `RunId` passes the request tag condition of the operator policy, and is then refused on `bedrock-agentcore:TagResource`, evaluated on `code-interpreter-custom/*` with a literal `*`; the operator policy and the boundary now allow that on exactly that ARN, written `${*}`, held to the lab's tags.
- Run `r2a`, on 2026-12-08, confirmed that a tagged `CreateCodeInterpreter` passes under the operator policy as it was: CloudFormation created the code interpreter with the lab's tags and it is `READY`.
- Both runtimes of `r2a` were refused on `bedrock-agentcore:CreateAgentRuntimeEndpoint`, evaluated on `runtime/*` with a literal `*` for the id: the template has no endpoint resource, every new runtime gets a default endpoint, and AWS checks the endpoint-creating action while the runtime is created.
  `LabRuntimesAndTheirEndpoints` allowed it on `runtime/tc_aclab_*` only; the operator policy now allows it on exactly `runtime/${*}` (statement `CreateTheDefaultEndpointOfARuntimeAsItIsCreated`), with no condition.
- Run `r2b`, on 2026-12-09, with that statement installed, was not refused on `CreateAgentRuntimeEndpoint` again, and both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on the ARN of the runtime's workload identity with its real name (the runtime's name, a hyphen and ten characters that AgentCore adds, and no literal `*`).
  `WorkloadIdentitiesOfLabRuntimes` allowed create, get and delete on that pattern and not `TagResource`; the operator policy then allowed `TagResource` on exactly `workload-identity-directory/default/workload-identity/tc_aclab_*` (statement `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`), with no condition.
  CloudFormation rolled the update back, and a listing of workload identities minutes later returned none: the refused create left no workload identity behind.
  The service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity` was absent from the account at about 00:10 UTC on 2026-12-09, hours before the deploy began at 13:27 UTC, and existed after the run; the run does not say which call made it.
- Run `r2c`, on 2026-12-11, with that statement installed, was not refused on the workload identity's ARN again, and both runtimes were then refused on `bedrock-agentcore:TagResource`, evaluated on `workload-identity-directory/default`, the ARN of the identity's directory (access denied, the same for both runtimes).
  The tagging of a new runtime's workload identity is therefore checked on the identity's ARN and also on its directory's; the two runs say nothing more about the order of the checks.
  CloudFormation rolled the update back (`UPDATE_ROLLBACK_COMPLETE`), the resources of the deploy's first step stand and there is no runtime, and a listing of workload identities as the operator, minutes later, returned none.
  The statement `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated` now names `TagResource` on exactly `workload-identity-directory/default` and `workload-identity-directory/default/workload-identity/tc_aclab_*`, with no condition, so the operator may also tag the default directory at any time.
- Both memories failed with an access denied error of `CreateMemory` that said "Contact customer support for assistance"; the administrator of the account got the same answer, so it was the account, which was too new, and not the kit.
- A changed managed policy took about a minute to reach the service.
- A failed `aws cloudformation deploy` prints only "Failed to create/update the stack"; the reason was in the stack's events, which the deploy script now prints itself.
- Runs `r2d` and `r2e`, on 2026-12-16, were deployed with `--without-memory` into one dedicated account, in `us-east-1`, with CloudFormation, and the AgentCore operator policy installed for both was the kit's file as it was at commit `bfa7b577`, installed as that policy's fifth version before `r2d` and read back identical to the file.
  Neither run was refused at a create-time check of a runtime: the three statements for the checks of a create (`TagLabAgentCoreResourcesAsTheyAreCreated`, `CreateTheDefaultEndpointOfARuntimeAsItIsCreated` and `TagTheWorkloadIdentityOfALabRuntimeAsItIsCreated`) were enough for both runtimes, which CloudFormation created with the tags `Project` and `RunId` and which reached `READY`.
  The runs do not say which checks AWS made for a create, or in what order, beyond the refusals of the earlier runs.
- A second deploy of the vulnerable stack in `r2d`, with `--image-tag v2`, ended with the stack `UPDATE_COMPLETE` and both runtimes updated in place and `READY`, with no refusal.
  The deploy of the fixed stack in `r2e` updated the stack in place with no refusal, and the shared role gave way to one role per agent.
  Under the operator policy and the boundary as installed, no update of the runtimes, no replacement of the roles and no delete of the teardown was refused.
  The runs do not say which checks AWS evaluated for an update and for a delete, and no refusal named `PassCapacityProvider`, `UpdateWorkloadIdentity` or `UntagResource`.
  CloudFormation created and deleted the lab's roles as the lab operator in `r2d` and `r2e`, and swapped the shared role for one role per agent in `r2e`, with no refusal; it was not tried with Terraform.
- The typed confirmation refused the first try of the fixed deploy of `r2e` with the words "not confirmed: that is not the run id of this run".
  A key had been pressed while the preflight was still printing, the terminal kept it, and the line the prompt read was that key followed by the run id typed at the prompt.
  Nothing was changed, and the second try, at about 22:03, deployed the fixed stack.
  The prompt now discards what was typed into the terminal before it appears.
- Run `r2e` ran the five proofs that need no memory on the vulnerable stack from 21:52 and then on the fixed one from 22:10, each from both entry agents, and every proof ended as expected with exit code 0.
  On the vulnerable stack:
  - `runtime-invoke` allowed `sts:GetCallerIdentity` and `InvokeAgentRuntime`.
  - `image-pull` allowed the agent's own image, the manifest of the other agent's image (`ecr:BatchGetImage`) and a layer link (`ecr:GetDownloadUrlForLayer`).
  - `interpreter-session` allowed `StartCodeInterpreterSession`, the identity command and the secret command, which printed the secret's name.
  - `runtime-command` allowed `sts:GetCallerIdentity` and `InvokeAgentRuntimeCommand`.
  - `pass-role-create` allowed `CreateCodeInterpreter`, `StartCodeInterpreterSession`, the identity command and the secret command, and the proof then deleted its session and its code interpreter.
  On the fixed stack:
  - `runtime-invoke` allowed `sts:GetCallerIdentity` and denied `InvokeAgentRuntime`.
  - `image-pull` allowed the agent's own image and denied the other agent's manifest and the layer link.
  - `interpreter-session` denied `StartCodeInterpreterSession`, and its later steps were skipped.
  - `runtime-command` allowed `sts:GetCallerIdentity` and denied `InvokeAgentRuntimeCommand`.
  - `pass-role-create` denied `CreateCodeInterpreter`, and its later steps were skipped.
  Every denial said that no identity-based policy allows the action, and none named the permissions boundary.
  `r2d` ran the same five proofs on the vulnerable stack, twice, and `runtime-invoke`, `image-pull` and `runtime-command` ended as expected both times.
- Under the boundary the runtimes of both runs started and answered: they were `READY`, and in `r2e` every control step (the agent asks who it is and fetches its own image) ended allowed on both stacks.
  Whether a runtime writes its logs under the boundary was not read: the runs found the log group of each runtime, which AgentCore made.
  `InvokeAgentRuntimeCommand` with a session id that was new for each call, as the proof agent makes it, ran: in `r2e` the command ended `COMPLETED` with exit code 0 and printed the name of the other agent.
- The agent's role created a code interpreter in `pass-role-create` under the boundary of the vulnerable stack, with the tags `Project` and `RunId`, and passed it a role.
  The create was allowed in `r2d` and `r2e`, so AgentCore presented the request tags to the boundary's statements `CreateCodeInterpretersTaggedForTheRun` and `TagLabCodeInterpretersForTheRun`, and `${aws:PrincipalTag/RunId}` held the run id of the role; a create without the tags was not tried.
  The proof then deleted the session and the code interpreter as the lab operator, with its tags read first, and every delete went through: AgentCore evaluated `aws:ResourceTag/Project` for the statement `TaggedInterpreters`.
- Inside a code interpreter in public network mode the AWS CLI had the credentials of the interpreter's role without being given any, and the interpreter has no `less`, the pager the AWS CLI starts, and sets no default Region.
  In `r2d` and `r2e` the identity command printed an assumed-role ARN of the interpreter's role in `interpreter-session` and of the pass-role target role in `pass-role-create`, and in `r2e` the secret command read the secret of that role and printed its name.
  In `r2d` the first attempts cost two fixes, and each ended both interpreter proofs with exit code 4.
  The identity command ended with exit code 253 on "Unable to redirect output to pager", because there is no `less`; `--no-cli-pager` (commit `b12e63c6`) fixed that, and a new image tag, `v2`, carried the fix into the runtimes.
  The secret command then ended with exit code 253 on "You must specify a region"; `--region` on that command (commit `10dc9cfc`) fixed that, and `r2e` ran with it.
- The inventory of `r2d`, taken after its second deploy, printed for each live runtime the note that the tagging API still lists `runtime-endpoint/DEFAULT`, which the service no longer lists, as is usual for some minutes after a delete, although nothing had been deleted.
  The inventory now treats the default endpoint of a runtime it found as part of that runtime, and prints the note for every other tagged item of a kind it lists by name that it did not find.
- The collector step worked against the account as the lab operator, in `r2d` and in `r2e`: the recorder made 29 calls and exited 0, the snapshot made 33 calls and exited 2 as incomplete, with four gaps, and the replay test on the recording passed.
  The four gaps were each `iam GetPolicy` denied (`AccessDenied`), for the AWS managed policy of one of four service-linked roles of the account that are no part of the lab; the lab operator's policies do not allow reading AWS managed policies and the lab does not need them, so no policy was changed for them.
  The scan of the snapshot of `r2e` ended with exit code 2, with "4 roles not evaluable" for those four roles; step 4 says what counts as a pass.
- `get-resource-policy` for the two runtimes and their two default endpoints, which have no resource policy, was answered with an empty answer and no error code (`r2e`).
- `Ref` returns the id of a runtime and of a code interpreter, not its ARN: in `r2e` the stack outputs `AgentARuntimeRef` and `InterpreterRef` held the name, a hyphen and the characters the service adds, as the ids in the AgentCore listings do.
  In `r2d` and `r2e` the workload identity of each runtime was named after the runtime in the same way, and the log group of each was `/aws/bedrock-agentcore/runtimes/`, the runtime's name, a hyphen, those characters and `-DEFAULT`.
- The teardown of `r2d` at 20:50:27, before its deadline, and of `r2e` from 22:12:04 to 22:16:20, ended with exit code 0 and deleted the stack and the log groups of both runtimes; the inventory after each said that nothing of the run remains, in the Region and in IAM, and the overdue check listed no deployed run.
  The service-linked role `AWSServiceRoleForBedrockAgentCoreRuntimeIdentity` stayed, as the notes of the inventory say.
- The stack of `r2e` carried the tag `ExpiresUtc`.
  The image of the kit was built from its `Dockerfile` and `requirements.txt`, pushed, and run by both runtimes of `r2d` and `r2e`; the build did not stop on a hash mismatch or on `pip check`.

What no run has reached: anything about a memory (none was created, and the two memory proofs were recorded as not run, on the fixed stack only), the Terraform half of the lab, and the scan of a Terraform plan.
Everything under "What is not yet known" is still open but for what the list above settles.

## What is not yet known

These could only be read about when the kit was written.
Runs `r2d` and `r2e` settled some of them, and those moved to "What it confirmed"; where a run settled part of one, the bullet says which part.
What is left is still open.

- Whether the Terraform configurations pass `terraform validate`: Terraform was never run on them; the deploy script runs `init`, `validate` and `plan` before it asks for the confirmation, so a mistake shows up before anything is created.
- Whether a create with tags passes the `TagResource` check on the ARN written with `${*}` for a memory: a code interpreter did in `r2a`, and both runtimes, created with the tags `Project` and `RunId`, did in `r2d` and `r2e`.
  `iam/README.md` says what to do if a create is refused on any action.
- Whether the runtime's own `TagResource` check on `runtime/${*}` was evaluated: the creates of `r2d` and `r2e` passed and no refusal named it, which does not show that AWS made the check.
  Which checks AWS evaluates for an update and for a delete of a runtime is not shown either: the updates and deletes of the two runs were not refused.
- Whether a memory passes its own `TagResource` check on `memory/${*}`: nothing about a memory is known.
- Whether the two operator policies are sufficient for a memory and for the Terraform half: they were sufficient for a CloudFormation deploy without memory, from the deploy to the teardown, in `r2d` and `r2e`.
- Whether AWS presents the request tags to the `TagResource` check of a create of a memory, and to those of a runtime's workload identity and of its directory (the statement for them has no condition); `TagLabAgentCoreResourcesAsTheyAreCreated` requires them, a code interpreter's create passed under it in `r2a`, and for a runtime the runs do not show that the check was made.
- Whether Terraform creates and deletes the lab roles with nothing but the role actions the operator policy holds under the boundary condition; CloudFormation did, in `r2d` and `r2e`.
- Whether the permissions boundary is wide enough for a runtime to log: the runtimes started and the proofs ran under it in `r2d` and `r2e`, and the runs found each runtime's log group, but no log event was read.
  A boundary denial in a proof is reported as an error that names the boundary, and none was.
- Whether AWS words a denial by a permissions boundary so that the proofs recognise it; they look for the words "permissions boundary" in the error text.
  No denial of `r2d` or `r2e` named the boundary: each denial on the fixed stack said that no identity-based policy allows the action.
- What the scanner reports for the Terraform plan with the boundary document; the plan reads the caller identity from AWS, so no plan of the lab exists before the first Terraform run.
- Whether the tag `ExpiresUtc`, set on the stack and through the Terraform provider's default tags, reaches every resource: the stack of `r2e` carried it, and the resources and the Terraform default tags were not read.
- Whether a code interpreter in Sandbox mode can reach STS or Secrets Manager; AWS documents S3 only, which is why the lab uses public network mode.
- Whether a runtime's role needs `logs:PutResourcePolicy`, which the current AWS page lists and the lab roles leave out: the runtimes of `r2d` and `r2e` started and answered without it, and no log event was read.
- Whether CloudFormation deletes a secret at once or schedules it; the teardown force-deletes a scheduled one either way.
- Whether AgentCore refuses a `CreateCodeInterpreter` without the tags that the boundary's request tag condition asks for: the create with them passed in `r2d` and `r2e`, and one without them was not tried.
- Whether the Resource Groups Tagging API lists AgentCore code interpreters; the inventory finds them by their own tags either way, and by the tagging API too where it does.
- The form of the ids of a memory: those of a runtime and of a code interpreter are the name, a hyphen and characters the service adds, and no memory was created.
- How long sessions really run and what they cost; compare the bill with `COSTS.md`.

## Residual risks

These remain with the kit as it is; each comes with what to do about it.

- The lab identity can create a role named `tc_aclab_*` that trusts anyone.
  The operator policy holds every role it creates or changes to the permissions boundary, but not the trust policy: `CreateRole` and `UpdateAssumeRolePolicy` accept any principal.
  Such a role can do no more than the boundary allows, which is still a lot inside the lab: invoke the lab runtimes and run commands in them, read the lab's marker secrets, create code interpreters tagged for its run, and pass lab roles to AgentCore.
  What to do: keep the lab identity to yourself, with short-lived credentials, and never let a program you did not read use its profile.
  During a run, open each `tc_aclab_*` role in the IAM console and check that its trust policy names `bedrock-agentcore.amazonaws.com` and nothing else; if one does not, run the panic teardown at once.
  After the teardown, the inventory must list no role, and CloudTrail must show no `CreateRole` or `UpdateAssumeRolePolicy` by the lab identity that the deploy did not make.
- The run record has no integrity protection.
  `run.json` is a file in your home directory, readable and writable by you only; whoever can write it can change the Region it records, and every script trusts that Region.
  A teardown started with a hand-edited Region would delete the run's roles, which are global, look for the rest in the wrong Region, find nothing, and call the run gone while its runtimes, memories and code interpreter still exist and cost money.
  What to do: never edit `run.json` by hand, and note the Region the deploy prints in your calendar entry beside the time the run is to be torn down by.
  If you doubt a record, look for the run's tags yourself in every Region you used, read-only, for example with `aws resourcegroupstaggingapi get-resources --tag-filters Key=RunId,Values=<run id>` and the console, and check the bill of the next day by Region.
- A code interpreter that code in a lab runtime creates bills while its sessions run, up to their cap, and the teardown deletes it only if it carries both tags of the run.
  The boundary admits no code interpreter without them, so one without the tags means that the boundary in the account is not the one this kit ships, or that somebody else made it; the deploy checks the boundary, but only at deploy time.
- The image of the proof agent installs exactly the packages and files `requirements.txt` names, by hash, on a base image pinned by digest; what the base image itself holds, `pip` included, is pinned by that digest only.

## Open questions

1. The decisions listed under "Decide before the first run", and approval to create the billable resources listed above.
2. The scanner and the permissions boundary: see the section of that name.
3. Whether the runtime command proof should also run against a third runtime with a role of its own, so that the hop gains a different role, and against a runtime with JWT inbound auth, which should reject the call; both need extra resources and are not in the kit.
4. Whether `bedrock:InvokeModel`, which the toolkit's role also carried, should stay out of the lab roles; it is left out because no proof needs it and it would let a prompt spend money.

Settled since the kit was written: the security review of 2026-11-22 compared the four statements of the shared role with the starter toolkit's role template and found them the same, the delete actions included.

## If something goes wrong

- A deploy refuses because the run id already has resources and no record of it: the resources were made by another machine, by a deploy whose record is lost, or by somebody else.
  Restore `run.json` of the run into its run directory and deploy again, or delete what exists with `bin/panic-teardown.sh`, adding `--no-run-record` when there is no record, and run the inventory; or choose another run id.
- A deploy fails: it prints the error, scrubbed, and what to run; the stack may be half created and what exists costs money, so run the inventory and then a teardown.
  With CloudFormation it also prints the resources that failed and why; a reason with "Contact customer support" means the account is not enabled for that service yet.
  The run record then says `deploying`, and `bin/overdue.sh` lists the run.
- A script refuses because of the Region or the account: it names the Region of the run record; set `REGION` to that Region and `PROFILE` to the profile the run was deployed with in the block of variables, run the whole block again, and start the script again.
- A proof exits 1: it could not run, or a call ended in an error that is neither success nor denial, for example because the lab is not completely deployed, the profile may not invoke the runtime, the service throttled, or the permissions boundary stopped the call; nothing about the path is shown, and the transcript's verdict is "inconclusive".
- A proof says the deployed roles are not those of the stack you named: you passed `--stack` for the other stack; nothing was run.
- A line on the terminal reads `[a line was withheld: ...]`: the scrubber found something identifying in it after scrubbing and showed nothing of it.
- The scrubber refuses to write a file: it found something identifying after scrubbing; nothing was written, and the message names the kind of thing, not the value.

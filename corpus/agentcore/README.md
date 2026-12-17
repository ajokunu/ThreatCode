# The AgentCore sample corpus

This directory collects public AWS samples that hold Amazon Bedrock AgentCore infrastructure as code, and gets them ready to be scanned.
It exists so that ThreatCode's AgentCore rules and agent paths can be measured on code that other people wrote: how many findings, and how many of a labelled sample are correct.

Everything here is links, commit ids, paths and scripts.
No file of any sample is stored in this repository.

## What is here

| File | What it is |
| --- | --- |
| `manifest.json` | The corpus: every repository with its URL, pinned commit, licence and date checked, every unit of IaC in it, and the state each unit ended in. |
| `manifest.schema.json` | The JSON Schema of the manifest. |
| `results.json` | The counts of the scans of the corpus and of the labels of their findings. |
| `results.schema.json` | The JSON Schema of the results. |
| `population.json` | Every repository the search found, and whether it is in the corpus, excluded or not drawn. |
| `corpus_discover.py` | Repeats the search and the content test, and prints the units of a repository. |
| `corpus_units.py` | The rules that say which units a repository holds. |
| `corpus_fetch.py` | Clones each repository at its pin into the cache. |
| `corpus_synthesize.py` | Turns CDK apps and Terraform root modules into scanner input, inside a container. |
| `container/` | The image the synthesis runs in: `Dockerfile`, the entry script that closes the network, the driver, and a stand-in for `docker`. |
| `corpus_run.py` | Scans every scanner input and writes one result file per unit and a summary. |
| `corpus_label.py` | Draws the findings to label and computes the precision estimate. |
| `LABELLING.md` | The rubric for labelling. |
| `corpus_common.py` | What the scripts share: the manifest checks and the cache layout. |

The scripts need Python 3.10 or later and use the standard library only.
`corpus_fetch.py` and `corpus_discover.py` start `git`, `corpus_synthesize.py` starts `docker`, and `corpus_run.py` starts `threatcode`.

## The corpus in numbers

Checked on 2026-11-22.

| | Count |
| --- | --- |
| Candidate repositories from the search | 726 |
| Repositories that passed the content test | 377 |
| Repositories selected | 67 |
| Selected repositories left out after their files were read | 8 |
| Repositories in the corpus | 59 |
| Units of IaC | 134 |

| Kind of unit | Units | As is | Synthesized | Skipped | Failed |
| --- | --- | --- | --- | --- | --- |
| CloudFormation template | 26 | 26 | - | - | 0 |
| SAM template | 1 | 1 | - | - | 0 |
| CDK app | 84 | - | 56 | 4 | 24 |
| Terraform root module | 23 | - | 8 | 12 | 3 |

`python corpus/agentcore/corpus_synthesize.py status` prints the same table from the cache.

## The results

`results.json` holds the counts of the scans of this corpus and of the labels of their findings, and nothing else.
It also holds the two later scans, whose findings and labels are those of the second scan.
`docs/agentcore.md`, in the section "What a run on public samples showed", says how they were made, by whom, and what they do not show.
In short: every finding of the four rule families of the AgentCore work was labelled by AI models following `LABELLING.md`, first with the scanner at commit `02b0075c` and again, after the causes of the false labels were fixed, at commit `1a2bd82`.
The second scan is not a second measurement of precision, and a human review of the attack-path labels has not been done.
The labels, the per-finding trail and the names of the samples' resources are not in the repository.
`tests/test_corpus/test_results.py` keeps the page and the file equal.

## How the repositories were found

The search has four stages, and `manifest.json` records the query, the organizations, the patterns and the seed under `search`.

1. Candidates.
   The GitHub repository search was asked, without authentication, for `agentcore in:name,description,topics,readme org:<organization> fork:false archived:false`, once per organization, all result pages.
   The 22 organizations are the AWS-owned ones: `aws`, `awslabs`, `aws-samples`, `aws-solutions-library-samples`, `aws-solutions`, `aws-ia`, `awsdocs`, `aws-cloudformation`, `aws-observability`, `cdklabs`, `aws-powertools`, `strands-agents`, `aws-quickstart`, `aws-amplify`, `amazon-science`, `aws-actions`, `amzn`, `aws-controllers-k8s`, `aws-neuron`, `aws-games`, `aws-deepracer` and `aws-greengrass`.
   Nine of them returned candidates.
2. Content test.
   For every candidate the tree at the head of the default branch was listed, and the files that can hold IaC were read through git and matched against three patterns.
   A CloudFormation or SAM template is a `.yaml`, `.yml`, `.json`, `.template`, `.cfn` or `.cform` file with a `Resources` key that names an `AWS::BedrockAgentCore::` type.
   Terraform is a `.tf` file that names an `aws_bedrockagentcore_` or `awscc_bedrockagentcore_` resource.
   CDK is a source file, in a repository with a `cdk.json`, that names an AgentCore construct library.
   A repository qualifies when one file matches.
3. Selection.
   Every qualifying repository outside `aws-samples` is selected: 42 repositories.
   `aws-samples` alone has 335 qualifying repositories, more than the disk and time budget allows, so 25 of them are drawn: the qualifying ones are ordered by the SHA-256 of `20261122:<owner>/<name>` and the first 25 are taken.
   The draw depends on nothing but the seed and the names, and raising the number keeps the repositories already drawn.
4. Units.
   In every selected repository the units were identified by the rules below, by reading files and running nothing.

`corpus_discover.py search`, `test` and `draw` repeat stages 1 to 3, and `compare` says what changed since.
`corpus_discover.py units OWNER/NAME --commit <pin>` repeats stage 4 for one repository: it prints the manifest entry that the rules give.
For the 67 selected repositories that output is what `manifest.json` holds, except for the checkout of eight units, which was changed by hand; the `note` of each says why.
GitHub moves on: a later run finds new repositories and new head commits, which is why the manifest pins commits and `population.json` records what was found on the date above.

### What a unit is

- A CloudFormation template or a SAM template: a file with a `Resources` section in which a resource has an `AWS::BedrockAgentCore::` type.
  It is a SAM template when it declares the `AWS::Serverless-2016-10-31` transform.
- A CDK app: a directory with a `cdk.json`, where a source file in that directory names an AgentCore construct library.
  Files of a nested CDK app belong to the nested app.
- A Terraform root module: a directory with `.tf` files that no other directory of the repository uses as a local module, where the module itself or a local module it calls declares an AgentCore resource, or where it calls a registry module with `agentcore` in its source.

### What was excluded and why

- Candidates in which no file matched a pattern: 349 repositories, listed under `not_qualifying` in `population.json`.
  They mention AgentCore and deploy it with the starter toolkit, the AgentCore CLI at run time, SDK calls or custom resources, or not at all.
- Qualifying `aws-samples` repositories past the draw: 310 repositories, marked `not-drawn` in `population.json`.
- Selected repositories with no unit: 8 repositories, listed under `excluded` in `manifest.json`, each with its reason.
  The reasons are: the match is in AWS API model files, in test infrastructure, in a code generator, in application code that writes templates at run time, or in a library construct outside every CDK app directory.
- Inside a repository: files under `test`, `tests`, `e2e`, `integ`, `fixtures`, `__snapshots__` and similar directories, test files by name, and anything under `node_modules`, `cdk.out`, `.terraform`, `dist` and `site-packages`.
  A sample is what a reader is meant to deploy; a snapshot or a test fixture is not.
- Templates inside a CDK app directory: they are output or input of that app, and the app is the unit.
- Forks and archived repositories, by the query.
- Repositories outside the AWS-owned organizations, whatever they hold.

Two limits of the content test are known.
A CDK app that gets its AgentCore resources only from a library, in the same repository or from a package, is not found, because its own directory never names AgentCore.
A Terraform root that gets them only from a remote module without `agentcore` in the source is not found either.

## How to reproduce every step

All commands run from the root of the checkout.
The cache is `../.corpus-cache` beside the checkout unless `--cache` or `THREATCODE_CORPUS_CACHE` says otherwise, and it may never be inside the checkout.

```sh
# 1. Clone every repository at its pinned commit (about 0.7 GB).
python corpus/agentcore/corpus_fetch.py

# 2. Build the tool image, and check from the inside that it is as closed as it should be.
python corpus/agentcore/corpus_synthesize.py build
python corpus/agentcore/corpus_synthesize.py selftest

# 3. Bring every unit to its state. A run can be interrupted and started again.
python corpus/agentcore/corpus_synthesize.py run
python corpus/agentcore/corpus_synthesize.py status

# 4. Write the states into manifest.json.
python corpus/agentcore/corpus_synthesize.py record

# 5. Scan every scanner input; writes scan/summary.md in the cache.
python corpus/agentcore/corpus_run.py

# 6. Draw the findings to label, label them by LABELLING.md, and compute the estimate.
python corpus/agentcore/corpus_label.py sample --output ../.corpus-cache/labels.jsonl
python corpus/agentcore/corpus_label.py check ../.corpus-cache/labels.jsonl
python corpus/agentcore/corpus_label.py estimate ../.corpus-cache/labels.jsonl
```

Step 6 labels findings in four strata, which follow the rule families and are decided by the rule id alone.
`path` is the agent paths (`AGENTCORE_PATH_*`), which the scans made before the port onto ThreatCode 1.0.0 called attack paths, `unscoped` the wildcard grants on agent roles (`AGENTCORE_UNSCOPED_*`), `role` the other findings about agent roles (`AGENTCORE_ROLE_*` except `AGENTCORE_ROLE_NOT_EVALUABLE`, and the two `IAM_*` role rules) and `resource` the findings about AgentCore resources (the other `AGENTCORE_*` rules).
Up to `--size` findings, 50 by default, are drawn per stratum with the seed in `LABELLING.md`, and a stratum with at most that many findings is drawn whole, which the output marks "all N".
The note that a role could not be evaluated, the findings with an empty rule id (an older trust-boundary feature) and every rule that does not belong to this work lie outside every stratum, and so outside every precision figure.
`sample` and `estimate` print how many findings that is, by kind.
Each stratum has its own figure, and `LABELLING.md` says what each may be quoted for.

Useful variations:

- `corpus_fetch.py --only awslabs/agentcore-samples` fetches one repository.
- `corpus_synthesize.py run --only OWNER/NAME` or `--only OWNER/NAME:UNIT_ID` runs one repository or one unit, `--retry-failed` runs the failed units again, and `--force` runs everything again.
- `corpus_synthesize.py commands OWNER/NAME:UNIT_ID` prints the two container command lines of a unit.
- `corpus_run.py --scanner "python -m threatcode"` uses another scanner command.

To find the repositories again, from nothing:

```sh
python corpus/agentcore/corpus_discover.py search
python corpus/agentcore/corpus_discover.py test
python corpus/agentcore/corpus_discover.py draw
python corpus/agentcore/corpus_discover.py compare
python corpus/agentcore/corpus_discover.py units awslabs/agentcore-samples --partial
```

`--partial` is for a repository too large to check out whole (more than 40 MB by GitHub's count): the entry then lists only the paths its units need.

The tests need no network and no container: `pytest tests/test_corpus`.

## What leaves the machine

Nothing of yours.
No script reads, mounts, sends or asks for a credential, and none runs the `aws` CLI.

- `corpus_discover.py search` sends unauthenticated HTTPS requests to `api.github.com`.
- `corpus_discover.py test` and `corpus_fetch.py` run `git fetch` against `https://github.com` and nothing else.
- Inside the container, during the dependency phase only, package managers download over TCP 443 from whatever public IPv4 address a sample names.
  That is usually the npm registry, PyPI, the Terraform registry and releases, and GitHub for module sources, but a sample decides: a requirements file can name `-e .`, a local path, a `git+https` URL or another index, an `.npmrc` can name another registry, and a Terraform module source can be any HTTPS URL.
  Nothing of the host travels with those requests.
  Beyond its own loopback interface, which reaches nothing outside the container, the dependency phase reaches DNS on port 53 of the resolvers named in the container's `/etc/resolv.conf`, which can be a private address (Docker's resolver, or the host's), TCP 443 on public IPv4 addresses, and nothing else: no other private address, no other port and no IPv6 address.
- `corpus_run.py` and `corpus_label.py` use no network.

How `git` is kept from doing more:

- `corpus_fetch.py` refuses a URL that is not, character for character, a URL of the manifest, and refuses every host other than `github.com`.
- It fetches exactly the pinned commit, shallow and without blobs, checks out only the paths the units need, and verifies that the commit it holds is the pinned one.
- git runs with an empty home directory, no global or system configuration, no credential helper, `GIT_TERMINAL_PROMPT=0`, the https transport only, no redirects, no hooks, no submodules and no filter programs.
- A symbolic link in a repository is written as a plain file, and the git data of a clone is kept apart from its files, so a container never sees it.

## How downloaded code is run

`cdk synth` and `terraform plan` execute code and providers that this project did not write.
They run in a container and nowhere else; when Docker is not usable the script stops and says so.

Each unit gets two container runs, one after the other, that share one work volume.

- The work volume is a tmpfs of 3 GB with at most a million files, owned by the unprivileged account.
  The largest unit measured needed 1.7 GB.
  A tmpfs volume loses its content when no container has it mounted, so an idle holder container keeps it mounted from before the first run to after the last: it runs `sleep` from the image, nothing of the sample, with no network, no capability, 32 MB of memory and the volume read-only.
  The holder and the volume are removed when the unit ends, whatever happens, and a run removes any that a killed run left.
- The dependency run installs what the unit needs.
  Its entry script starts as root with `NET_ADMIN` and sets the firewall: it accepts everything on the container's own loopback interface and the replies of connections already made, then DNS to the configured IPv4 resolvers and TCP 443 to public IPv4 addresses, and refuses everything else, which takes in every private, loopback, link-local and multicast range on any other interface and all IPv6 beyond the loopback interface.
  Then it drops to an unprivileged account with an empty capability set before any tool starts.
  When any of its firewall commands fails, it stops before anything else runs.
  IPv6 is also turned off in that container with `net.ipv6.conf.all.disable_ipv6=1`.
- npm and pnpm run with `--ignore-scripts`, and pnpm also with `--ignore-pnpmfile`, so that no lifecycle script and no `.pnpmfile.cjs` hook runs.
  Other code of a sample can still run in this phase, inside the closed-down container: pip builds a source distribution, a local path or `-e .` by running that package's build code, and `uv export` reads the project it is pointed at.
- The synthesis run executes the sample with `--network none`, as the unprivileged account, with no capability.

Both runs have `--cap-drop ALL`, `no-new-privileges`, a read-only root file system, 4 GB of memory, 4 CPUs, 2048 processes, a 2 GB `/tmp` and a time limit (15 minutes for dependencies, 10 for synthesis).
Pages of the work volume and of `/tmp` count against the 4 GB of the run that writes them.
The only host directory mounted is the clone of the one repository, read-only.
No environment variable of the host, no AWS configuration and no Docker socket is passed in.
The docker client runs with `--config` set to an empty directory, so that it injects no proxy setting of its own configuration into a container, and with `--host` set to the endpoint of the current Docker context, read once with the user's own configuration; only `docker build` keeps the user's configuration, where the build plugin is found.

What a container leaves for the host is bounded and read as untrusted data.

- Its console output is read as a stream, at most 4 MB of it; a run that writes more is stopped and its unit fails with that reason.
  The daemon keeps no log of it (`--log-driver none`).
- The driver writes everything the host reads to `/work/out`, inside the work volume.
  After each run the host copies that directory out of the holder with `docker cp` as a tar stream, reads at most 300 MB and 20,000 entries of it, and writes only directories and regular files at safe relative paths, each new and through no link; links, devices and anything else are left out.
  A file larger than 100 MB, a path of more than 64 parts below the output directory or longer than 1,000 characters, a name part longer than 255 bytes, and a name that is not printable text or holds a tab or newline are left out too.
  A unit whose output passes a limit fails with the reason.
- The outcome a container wrote is checked against a strict shape before it is used: known keys only, a state the phase can end in (the dependency phase can only skip or fail), lists of bounded texts, and the reason or error its state needs.
  A malformed outcome makes its unit `failed` with the reason, and no unit can stop a run; only an error of the container runtime itself stops a run, and then no outcome is recorded for that unit.
- Text from a container, and from the scan of a downloaded repository, is made printable where it is read: lone surrogates (which invalid UTF-8 and JSON escapes can give), control characters other than tab and newline, bidirectional overrides, line separators and the byte order mark become U+FFFD, and a carriage return becomes a newline, before anything of it is cached, written or printed.
  Every reason, error, note and tool version then goes into the manifest as one short line, and an outcome that the manifest would refuse is never cached: a failed outcome that says so is cached in its place.

`corpus_synthesize.py selftest` checks the isolation from inside both runs: no root, no capability, no credential or proxy variable, the read-only sample and root, the size of the work volume, public HTTPS reachable or not, no private, host or metadata address, no plain HTTP, no IPv6, and that the host copies a regular file and not a link.
Without the entry script the same check fails, because the host answers.
A pass is recorded in the cache for the image tag and its image id, and `run` refuses an image for which no pass is recorded: a rebuilt image needs the self-test again.

The command lines for one CDK app, with the cache path shortened to `$CACHE` and the endpoint of the Docker context to `ENDPOINT`: the work volume, its holder, the two runs and the copy.

```sh
docker --config $CACHE/docker-client-config --host ENDPOINT volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=size=3g,nr_inodes=1000000,uid=10001,gid=10001,mode=0755,nosuid,nodev tc-corpus-a346223769ca60ee
docker --config $CACHE/docker-client-config --host ENDPOINT run --detach --rm --init --name tc-corpus-hold-a346223769ca60ee --pull never --log-driver none --network none --cap-drop ALL --security-opt no-new-privileges --read-only --user 10001:10001 --memory 32m --memory-swap 32m --cpus 0.1 --pids-limit 8 --mount type=volume,source=tc-corpus-a346223769ca60ee,target=/hold,readonly IMAGE sleep infinity
docker --config $CACHE/docker-client-config --host ENDPOINT run --rm --init --name tc-corpus-deps-a346223769ca60ee --pull never --log-driver none --cap-drop ALL --security-opt no-new-privileges --memory 4g --memory-swap 4g --cpus 4 --pids-limit 2048 --read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g --mount type=bind,source=$CACHE/repos/aws-samples/sample-agentic-delegation,target=/sample,readonly --mount type=volume,source=tc-corpus-a346223769ca60ee,target=/work --workdir /work --network bridge --user 0:0 --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 --tmpfs /run:rw,nosuid,nodev,noexec,size=1m IMAGE /opt/threatcode-corpus/entry.sh python3 /opt/threatcode-corpus/unit_driver.py deps --kind cdk --unit infra
docker --config $CACHE/docker-client-config --host ENDPOINT run --rm --init --name tc-corpus-synth-a346223769ca60ee --pull never --log-driver none --cap-drop ALL --security-opt no-new-privileges --memory 4g --memory-swap 4g --cpus 4 --pids-limit 2048 --read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g --mount type=bind,source=$CACHE/repos/aws-samples/sample-agentic-delegation,target=/sample,readonly --mount type=volume,source=tc-corpus-a346223769ca60ee,target=/work --workdir /work --network none --user 10001:10001 IMAGE python3 /opt/threatcode-corpus/unit_driver.py synth --kind cdk --unit infra
docker --config $CACHE/docker-client-config --host ENDPOINT cp tc-corpus-hold-a346223769ca60ee:/hold/out -
```

A Terraform root module gets the same lines with `--kind terraform`.
`IMAGE` is `threatcode-corpus-synth:<hash of the files in container/>`.
The holder means that two containers exist at once for a unit, one of which only sleeps; units still run one at a time.

### What the driver does to make synthesis possible

A sample is synthesized as it is written, with these additions, each of which is recorded in the `notes` of the unit's outcome when it applies to that unit only.

For every CDK app:

- The only CDK command is `cdk synth --no-lookups`; an app that needs a context lookup is recorded as skipped.
- `CDK_DEFAULT_REGION` is `us-east-1`, and there is no account, which is what the CDK CLI gives an app when it finds no credentials.
- When synthesis fails, it is tried again with asset bundling off and a stand-in `docker` that only pretends to build and copy; an asset is not what is scanned.
- When it still fails, both are tried again with `CDK_DEFAULT_ACCOUNT` set to the documentation account `123456789012`, for apps that refuse to start without an account.
- When the app is started from compiled JavaScript that the repository does not hold, the sample's own `npm run build` runs first, in the phase without a network.
- A tool that the app command starts through `npx` and the sample does not list is installed in the dependency phase.
- A project made by the AgentCore CLI packages its agent code while it is synthesized, so the dependency phase installs the npm packages of TypeScript agents and downloads the wheels of Python agents ahead.
  Such a project also gets a placeholder `agentcore/aws-targets.json`, which the CLI would write from the caller's account.
- Apps in Java, C# and Go are skipped: the image has Node.js and Python.

For every Terraform root module:

- An override file sets, on every `aws` provider configuration, `skip_credentials_validation`, `skip_requesting_account_id`, `skip_metadata_api_check` and `skip_region_validation`, mock keys and `max_retries = 1`, and replaces any backend with a local one in the work volume.
- The same override points the STS endpoint of every `aws` provider configuration at `http://127.0.0.1:47135`, a stand-in that the driver serves on the container's own loopback during the plan.
  It answers `GetCallerIdentity`, which `data.aws_caller_identity` calls, with the documentation account `123456789012`, and refuses every other call.
  The synthesis phase has no other network, so no real endpoint is contacted, and no credential exists to send; the `awscc` provider is not pointed at it.
  A unit's `notes` say when the stand-in answered.
- The only Terraform commands are `init`, `plan -refresh=false` and `show -json`; nothing is applied.
- Values for required variables come from the sample's own example file when it has one, and typed placeholders otherwise.
- A plan whose every error needs something only a live account has is recorded as skipped with the reason `needs live account`, followed by what that is: an AWS data source other than the caller's identity, an AWS API call while planning, the `awscc` provider, which validates credentials when it starts, or `allowed_account_ids`.
  A plan with any other error is recorded as failed.

### The states

Every unit ends in exactly one state, recorded in `manifest.json`.

- `as_is`: a template, scanned unchanged.
- `synthesized`: `cdk synth` or `terraform plan` produced scanner input.
- `skipped`: with the reason, which is one of: needs context lookups, needs live account, or a CDK language the image does not have.
- `failed`: with the error text, shortened, and without the lines of source code that tools print around an error.

`tools.image` in an outcome names the image that produced it, and `status` says how many outcomes an image other than the current one made.

Which Terraform units can be evaluated is partly a choice of this runner, not only a property of the samples.
Most Terraform samples read `data.aws_caller_identity`.
Without the stand-in for STS, 21 of the 23 Terraform units needed a live account, the other 2 failed on errors of their own, and no Terraform unit produced a plan.
With it, 8 of the 23 Terraform units produce a plan, and 91 of the 134 units are scanner input.
The others still need something only a live account has, and each says what: the `awscc` provider, which validates credentials when it starts, an AWS data source other than the caller's identity, an AWS API call while planning, or `allowed_account_ids`; or they fail for a reason of their own.

## The cache

```text
.corpus-cache/
  repos/<owner>/<name>/        the files of a repository at its pin
  git/<owner>/<name>.git/      the git data of that clone
  out/<owner>/<name>/<unit>/   outcome.json, docker.log, and synth/: what was copied out of the container
  selftest-passed.json         the image tags and ids the self-test passed for
  docker-client-config/        the empty configuration the docker client runs with
  scan/<owner>/<name>/         one result file per unit
  scan/summary.json, .md       the summary
  discovery/                   what corpus_discover.py wrote
  fetch.json                   sizes and verified commits
```

The cache holds third-party code and stays outside git.
After a full run it is about 0.7 GB; `corpus_fetch.py` stops when it passes 3 GB.

To delete everything the corpus put on the machine:

```sh
rm -rf ../.corpus-cache
docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '^threatcode-corpus-synth:' | xargs docker image rm
docker ps --all --format '{{.Names}}' | grep '^tc-corpus-' | xargs docker rm --force
docker volume ls --format '{{.Name}}' | grep '^tc-corpus-' | xargs docker volume rm
```

The last two lines find something only when a run was killed; a run removes its holder and its volume itself, and the next run removes what a killed one left.

## The licence position

- This repository stores, for every sample: the URL, the commit id, paths, the licence name, the names of the AgentCore resource types or libraries that the content test matched, and the state its units ended in.
- It stores no file and no excerpt of any sample.
  An error text in `manifest.json` is what a tool said, shortened, with source excerpts removed.
- The code itself is cloned from GitHub into the cache, at the pinned commit, by whoever runs `corpus_fetch.py`, under the licence of each repository.
- The licence recorded in `manifest.json` was read from the licence file at the root of each repository at its pin: MIT-0, Apache-2.0 or MIT for 57 of the 59 repositories.
- Two repositories have no licence file at their root; they are marked `NOASSERTION` with a note.
  They are cloned and scanned locally like the others, and nothing of them is redistributed.
- Scan results and label files name resources of the samples and stay in the cache; only counts go into documentation.

## Limits

- The corpus is the AWS-owned organizations on GitHub on one date, with a seeded draw from `aws-samples`; it is not every AgentCore sample that exists.
- A unit that could not be synthesized contributes nothing to a scan, so results describe the samples that can be evaluated without an AWS account.
- A SAM template is scanned as written; the SAM transform is not expanded.
- A synthesized CDK template is environment-agnostic unless the app pins a region or needed an account; the unit's `notes` say when the documentation account was supplied.
- A Terraform plan made with placeholder variables is marked as such in the unit's outcome, and a finding that rests on a placeholder is labelled `cannot_tell`.
- A Terraform plan in which the stand-in for STS answered names the documentation account `123456789012` wherever the sample uses the caller's account, and a finding that rests on that account is labelled `cannot_tell`.

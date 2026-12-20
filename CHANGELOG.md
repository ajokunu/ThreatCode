# Changelog

## [Unreleased]

## [1.0.0] - 2026-12-20

This release reworks ThreatCode around one idea: show how an attacker gets from the internet to your data.
It builds one graph from everything it is given, finds attack paths over directed reachability edges, and joins the results of the scanners you already run instead of competing with them.
The CLI has two commands and the `agentcore` group of an optional collector, the exit codes mean something stricter, and the LLM is opt-in.
For Amazon Bedrock AgentCore it also takes every agent as already prompt-injected and reports, hop by hop, what the agent's IAM role and configuration let it reach.
[Migrating from 0.9](docs/migrating.md) lists what to change.

Before the first release of this line is published, work through [docs/releasing.md](docs/releasing.md).
Until the package is live on PyPI (`curl -s -o /dev/null -w '%{http_code}' https://pypi.org/pypi/threatcode/json` must print 200), install with `pip install "git+https://github.com/ajokunu/ThreatCode.git"`.

### Added

#### One entry point, and a pipeline that does not fail silently

- **`threatcode scan PATH...` reads files, directories and standard input** into one graph.
  `-` reads standard input and `--stdin-name` names it (`main.tf`, `Dockerfile`, `plan.json`); without a name, input that starts with `{` or `[` is JSON and anything else is YAML.
- **A directory is understood the way the tools that wrote it understand it.**
  `.tf`, `.tofu` and `.tf.json` files are one Terraform module, and a plan JSON in the same directory replaces the module.
  Every `Chart.yaml` is one Helm chart that owns its `templates/` and `charts/`, so templates are never scanned as raw manifests.
  Any other supported file is its own unit, and addresses that two units share are prefixed with the unit path (`infra/net::aws_vpc.main`) in the same order on every run.
- **A walker for repositories you did not write.**
  It reads only regular files, skips and counts symlinks inside the tree (a symlink you name is followed), skips and counts pipes, sockets and devices, and does not enter `.git`, `node_modules`, `.terraform`, `vendor`, virtualenvs, build output, caches and every dot-directory except `.cursor` and `.vscode`.
  A JSON or YAML file over 50 MB is set aside as not infrastructure.
- **Exit codes 0, 1 and 2, where 2 means the scan could not be trusted.**
  Exit 2 covers an unreadable path, a file a parser claimed but could not parse, a scan with nothing to model, an ingest file that is unreadable or unrecognized, a bad option, and `--strict` with any coverage gap.
  Exit 1 means a finding or attack path at or above `--fail-on` survived suppressions and the baseline, and 2 wins over 1 wins over 0.
  Findings from the LLM are advisory and never set exit 1.
- **`--fail-on` gates on the effective severity, and `--min-severity` only changes what you see.**
  `--fail-on` takes `critical`, `high`, `medium`, `low`, `info` or `none`.
- **A `coverage` block in every report** lists the files discovered, the units parsed, the files that are not infrastructure, symlinks and special files skipped, input errors, coverage gaps, failed rule evaluations and the suppressed and baselined counts.
  Gaps are the warnings parsers and the graph record: an unanalysed module call, a Helm fallback render, values known only after apply, an unresolved CloudFormation intrinsic, a skipped document.
  Errors and gaps always reach stderr, even with `-q`, and `--strict` turns any gap into exit 2.
- **Fingerprints, suppressions and baselines.**
  Every finding has a 16 character fingerprint built from the kind of finding, its rule, its resource address and its root-relative file, never from property values.
  `.threatcodeignore` entries are `<ID> [resource=GLOB] [file=GLOB] [exp:YYYY-MM-DD] [reason="text"]`, where `ID` is a rule id, a finding id, a fingerprint, an attack path id or a CVE or GHSA alias.
  An entry without a reason, a global entry without an end date, an entry that names a removed rule and an entry that expired are warned, and a notice in CI explains that a pull request can edit an ignore file inside the scanned tree.
  `--write-baseline FILE` records every finding and attack path, and `--baseline FILE` hides those findings and attack paths from the gate and the listings, so a new path still fails the gate; a baseline is not written when the scan had input errors.
  A baseline written by an older version lists no attack path and hides none.
- **Reproducible output.**
  `SOURCE_DATE_EPOCH` fixes the timestamp and `--no-timestamp` leaves it out.
  Findings are sorted, and every path in a report is POSIX and relative to the scan root, so the same tree gives byte-identical output wherever it is checked out.
- **One settings resolver.**
  A flag wins over `THREATCODE_FAIL_ON`, `THREATCODE_MIN_SEVERITY`, `THREATCODE_FORMAT` and `THREATCODE_LLM`, which win over the config file, which wins over the default.
  Config models reject unknown keys with a suggestion, and graph limits can be set with `--max-nodes`, `--max-edges`, `max_nodes`, `max_edges` and the `THREATCODE_MAX_*` variables.
- **A config file inside the scanned repository cannot widen its own trust.**
  An auto-discovered `.threatcode.yml` is announced on stderr and only `min_severity` and `format` are read from it.
  `fail_on`, `rules`, `llm`, `redaction` and the graph limits come only from a file named with `--config`.
- **A text report for terminals** with a verdict line, the attack paths, a table that fits the terminal width, and the coverage block.
  Group options `-v`, `-q`, `--debug`, `--no-color` and `--version` go before the command, and every help text ends with examples and the exit codes.
- **`diff` checks what it is given and lists attack paths first.**
  Both files must be `threatcode scan -f json` reports, attack paths that appeared or closed are compared by id, `-f text` and `-o` are supported, and `--fail-on-new SEVERITY` also fails on a new attack path.
- **A Python API through the same pipeline:** `scan(paths, **settings)` returns the report dict, `analyze(paths, **settings)` the graph with the report, and `run_scan(ScanRequest)` the exit code and the coverage.
  Names load on first use, so `import threatcode` stays cheap.
- **`-q`, `-v` and `--no-color` work after the command.**
  `threatcode scan infra/ -q` used to fail with `No such option: -q`.
  Both `scan` and `diff` accept the three options, they add to the same options given before the command, and each command's help lists them.
  `--debug` stays a group option.
- **`-o -` and `-o /dev/stdout` write the report to standard output** and print no `Report written to` line, where `-o -` used to create a file named `-`.
- **The format follows the `-o` extension when `-f` is absent.**
  `-o results.sarif` writes SARIF, `-o report.md` Markdown, `-o flow.mmd` Mermaid, `-o map.svg` the diagram and `-o out.json` the JSON report; a name no format claims still writes JSON.
  `-f json -o results.sarif` still writes JSON and says on stderr that the file name suggests SARIF (the warning survives `-q`).
  A format set by `THREATCODE_FORMAT` or the config counts as given.
- **`--source-root DIR`** sets the repository root that SARIF and Bitbucket paths are relative to, for a checkout with no `.git` directory.
- **`--diagram-max-rows N`, `--diagram-expand-docker` and `--diagram-detail auto|full|collapsed`** reach the SVG diagram.
  Giving one with another format is a usage error instead of being ignored.
- **The removed 0.9 commands `fs`, `repo`, `image`, `vuln`, `db`, `secret`, `sbom` and `license` answer with what replaces them** and a pointer to `docs/migrating.md` (exit 2), instead of `No such command`.
  They stay out of `--help`.
- **`threatcode scan --include-graph`** adds the graph (nodes and edges, no properties) to the JSON report.
- **Formatter helpers:** `threatcode.formatters.RepoPaths`, `find_repo_root`, `format_for_extension`, `extension_mismatch`, `deprecation_notice` and `visible_format_names`, and the `repo_root` and `fail_on` fields of `RenderOptions`, which `format_sarif` and `format_bitbucket` also take as arguments.

#### Attack paths

- **Attack paths are an engine result** (`report.attack_paths`, the `attack_paths` key of the JSON report, and the gate).
  A path is a chain of resources an attacker can follow over directed reachability edges, from a synthetic `internet` node to a crown jewel: a data store, a secret store, an identity that may do everything, a Kubernetes Secret or cluster-admin grant, or an MCP server that reads private data.
  It ends at the first crown jewel it reaches, runs through at most 8 edges and visits no node twice.
- **Each hop says what enables it.**
  `enabled_by` lists the rule, secret and scanner findings on the hop, `via` names the edge to the next hop (the security group whose rule admits the traffic, the listener, the role binding, with protocol and ports), and `techniques` gives the ATT&CK technique of the step.
  A path is kept only when some finding enables a hop or the target.
- **Severity, score and order.**
  The severity is the worst effective severity of the enabling findings, one level higher when the target is a tagged data store, and never above `high` unless every edge is definite.
  Paths are ordered by score, routes that differ only by the instance of a counted resource are one path with `alternatives`, and at most 5 routes per target and 100 paths are kept.
- **A reachability layer** adds directed `network_flow`, `data_flow` and `iam_binding` edges from facts the input states.
  AWS: security group rules between groups and from the internet, load balancer listeners and target groups, CloudFront origins, API Gateway integrations, Lambda permissions and function URLs, public buckets, public EKS endpoints, Auto Scaling groups, ECS services, instance profiles, trust policies, attached and inline policies and resource policies.
  Kubernetes: Ingress to Service to workload, the Secrets a workload reads, its ServiceAccount, and the Roles a binding grants, across files.
  MCP: servers that ingest untrusted content or are remote are entered from the internet, and content flows through the agent to the servers that read private data.
- **Exposure on every node** (`internet`, `internal` or `unknown`), decided from the signals the configuration states, with documented provider defaults for HCL and CloudFormation input only.
  A flag counts as true only when it is true: `(known after apply)`, a variable and the string `"false"` do not.
- **Contextual severity.**
  A finding keeps its base severity and gains `effective_severity` and `severity_reason`: one level up for a weakness on a resource the internet reaches, one level up on a data store tagged with a sensitive classification, one level down for exposure tagged as intentional (`Public=true`, `Intent=public`, `threatcode:intent=public`).
- **Boundary threats come from traffic.**
  One finding per pair of resources whose traffic crosses a trust zone, with protocol, ports and whether authentication and encryption are declared, and a STRIDE category, ATT&CK techniques and severity that follow the flow.
- **Azure and GCP resources are not modeled for reachability.**
  They get rule findings but no exposure, edges or attack paths, and the documentation says so.
- **New categories `secret` and `api`**, many more categorized resource types for AWS, Azure and GCP, and `InfraGraph.to_export_dict()`, `subgraph()` and `reachability_subgraph()`.

#### Agent paths for Amazon Bedrock AgentCore

- **Agent paths: what an AgentCore agent can reach if it is prompt-injected.**
  `threatcode scan` takes every AgentCore agent as already prompt-injected and reports what its IAM role and configuration let it reach, hop by hop, with the policy statement behind each hop.
  The results are called agent paths, and they are reported apart from the attack paths from the internet: a finding with `"source": "agent_path"` and an `agent_path` object, never in `attack_paths`.
  The findings on a role as a whole (`AGENTCORE_UNSCOPED_*`, `AGENTCORE_ROLE_NOT_EVALUABLE`) have the same `source` and no `agent_path` object.
  The agents are every runtime, every harness and every gateway without inbound authentication.
  An agent path has an entry, a target, a capability from a catalog of AWS-documented actions, and a list of hops of three kinds: `assume` (the agent gains another role, for example by creating a code interpreter that runs as it, by running a command in another runtime, by `sts:AssumeRole` or by changing the code of a Lambda target), `influence` (it acts on another agent or on what that agent reads) and `access` (it reads or writes a resource with a role in hand).
  Only `assume` hops are followed, to a depth of four.
  A reach becomes a finding when the target is not the agent's own and the grant is not confined to that target, or the role is shared by two or more agents; a grant confined to exactly one resource, by reference, as the ARN of a resource in the input or as the literal ARN of one outside it, on a role only that agent uses, is listed as inventory.
  A pattern is confined to a resource only when what follows its ARN is empty or starts a sub-resource of its kind, so `data-bucket-x*` and `${Role.Arn}/*` are wildcards and are reported, `secret:name-??????` names one secret in the input or outside it, and a scope that cannot be resolved to one resource is unknown reach in the blast radius and no finding.
  The partition is read from the literal ARNs outside the policy documents; where only a grant names one, a match is conditional and names the partition it assumes.
  An agent's own targets are the agent itself and every node its properties refer to directly that is not a runtime, a harness or a gateway; another agent is never its own.
  An unscoped grant also raises one finding on the role per capability, with the rule id `AGENTCORE_UNSCOPED_<CAPABILITY>`; agent paths have `AGENTCORE_PATH_<CAPABILITY>`.
  Every path is `definite` (the input proves it; confidence 1.0) or `conditional` (it rests on listed assumptions; confidence 0.6 and one severity level lower), and reach that cannot be settled is `unknown` and never a finding.
  A Terraform plan that creates the resources gives conditional paths at most, because the plan does not know the values the provider computes at apply, and the analysis takes each such value to be what it reads and says so; a plan over infrastructure that exists already states those values, and its paths can be definite.
  When an entry has more paths than the limit of 50, the paths of the most severe capabilities are kept first, then the surest, then the shortest, with the capabilities taking turns among equals; the others stay in the blast radius without a finding.
  The report gains `agent_blast_radius`, one block per agent that lists every capability and target it can reach, the certainty, the role and the id of the finding where there is one, and marks a block `truncated` when a limit cut it.
  Agent paths count against `--fail-on` at their own severity, so under the default gate (`--fail-on high`) a conditional agent path, which is one level below its capability, does not fail a scan; `--fail-on medium` gates on it.
  `threatcode scan` writes one line to stderr when the input has agents, such as `1 agent, 1 agent path (0 definite), 0 roles not evaluable`, and says how many agent paths `--min-severity` hid.
  Each input of a scan is analyzed by itself: a template, a plan, a Terraform directory or a snapshot.
  Every capability is derived from AWS documentation and published research, and five have also been performed against a live account by the proof lab.
  Those five (`runtime.invoke`, `image.pull`, `interpreter.invoke`, `runtime.exec` and `iam.pass_role_create.code_interpreter`) carry the tag `live-proven`, which says that the lab's attack call was allowed on its vulnerable stack and denied on its fixed one, in one account, one Region and one day, and nothing more.
  Members of a family may differ in provenance: a finding about `iam.pass_role_create` says `docs-derived` unless every member is `live-proven`, and the new `metadata.live_proven_ways` lists the members of the family that are, whichever of the ways the role of the finding holds.
  The page `docs/agentcore.md` says how to read an agent path and lists the known limits.
- **Resource policies that deny take reach away**: the Deny statements of the resource policy the input attaches to an S3 bucket, a Secrets Manager secret, an ECR repository or a DynamoDB table are read with the role's own policies, as those of AgentCore runtimes, gateways and memories were.
  A Deny that applies for certain removes the path, one that may apply makes it conditional and names the statement, and a policy the input states and cannot be read makes it conditional and lists the calling role as not evaluated, which is an input error and ends the scan with exit code 2; what a resource policy allows on its own is still not followed, and nothing that rests on a role whose trust policy cannot be read is definite.
  A Deny whose only condition is `aws:SecureTransport` false, as CDK's `enforceSSL` writes it, is set aside and named on the hop, because the caller sends its requests over TLS.
  The JSON report names it under `set_aside`, the Markdown report in a line below the hop table, and SARIF in the properties of the hop.
- **26 AgentCore rules** in `engine/rules/builtin/aws/bedrock_agentcore.yml`, each with a STRIDE category, ATT&CK techniques, an OWASP Agentic Top 10 id and the AWS facts it rests on: gateways without inbound authentication, that authenticate callers and authorize none, without a policy engine, with a policy engine in `LOG_ONLY` mode, with debug exceptions, with a JWT authorizer that accepts any token of the issuer, or without a customer managed key; gateway targets that are remote MCP servers, use the gateway's role or a stored API key; runtimes with a literal credential in their environment variables, a resource policy open to every principal, or `PUBLIC` network mode; code interpreters and browsers in `PUBLIC` mode or with an execution role; memories without a customer managed key; policies in `LOG_ONLY` mode, with validation findings ignored, or permitting everything; and execution roles that allow `bedrock-agentcore:*` on every resource, may mint workload tokens for any user id, have a trust policy without source conditions, attach a full-access managed policy or are shared by several resources.
  The rules match on derived facts under `_tc` and fire only on a definite value, so a property that a template leaves to a parameter or a plan computes at apply fires nothing.
  The same rules cover CloudFormation (JSON or YAML, including `cdk synth` output), Terraform plans, Terraform source and snapshots, because all are mapped to one typed model, and each rule names the exact Terraform types it judges; a CloudFormation `AWS::BedrockAgentCore::*` type maps to the Terraform type of its kind, so it no longer raises `cfn.unmapped_type`.
  The role rules fire on an AgentCore execution role: one an AgentCore resource of the input runs as, or one whose trust policy definitely names the AgentCore service principal, also in an input without an AgentCore resource.
  AgentCore resources get their own categories and trust zones: runtimes, harnesses, code interpreters and browsers are `serverless` in the private zone, gateways are in the DMZ, memories are in the data zone, a gateway without inbound authentication and a gateway target that is a remote MCP server are in the internet zone.
  A gateway or a gateway target moves to the internet zone only on a definite fact.
  `docs/writing-rules.md` says how a custom rule matches on the derived facts.
- **IAM roles are assembled from the template or the plan**: a role pass builds one role model per IAM role of each input that holds an AgentCore resource or an AgentCore execution role, in both dialects, from inline policies, policy resources, attachments, managed policy ARNs (including the form CDK writes with `${AWS::Partition}`, in `Fn::Join` and `Fn::Sub`), the trust policy and the permissions boundary.
  A fact about a role whose policy holds an `Fn::If` is true or false only when every way the choice can fall gives the same answer, and unknown otherwise.
  One condition used twice in a document falls the same way in both places, so two statements that swap the branches of one `Fn::If` have a wildcard in each of the two ways.
  Conditions correlated across two policies, or between a document-level `Fn::If` and an inner one, are still treated as independent, and so are choices inside `Fn::Join`, `Fn::Sub` and nested ifs.
  A role that cannot be assembled completely, because a policy is computed at apply, an attachment names a customer managed policy outside the input, or a transform may rewrite the template, is listed as not evaluated for that reason, and never as a role that allows nothing.
  The vendored data holds 37 managed policy documents; any other managed policy contributes no reach and is listed as not evaluated.
- **What was not evaluated is part of the report and of its coverage.**
  `ThreatReport.not_evaluable` and the key `not_evaluable` of the JSON report list every resource and role the agent analysis could not evaluate in whole or in part, each with a reason and a class, `input_not_analyzed` (the input is there and could not be analyzed) or `outside_the_input` (the answer lies in another stack or beyond static analysis).
  Each entry is also an entry of the coverage block, with the code `agentcore.<reason>`: one of the first class is a coverage error, so the scan ends with exit code 2 whatever `--fail-on` and `--min-severity` say and `--write-baseline` writes no baseline, and one of the second class is a warning gap, which `--strict` turns into exit code 2.
  A role the agent analysis could not evaluate in full raises one info-severity finding, `AGENTCORE_ROLE_NOT_EVALUABLE`.
  A policy that is present and cannot be read, such as a trust policy that is not valid JSON, lists its role as not evaluated with the reason `policy_unreadable`; a path that depends on it is never dropped without a notice.
  An entry of a template, a plan or a `.tf.json` file that ThreatCode skips, such as a resource whose `Properties` is not a mapping or whose `Type` is not text, stays visible to the agent analysis as an unreadable resource, so an agent or a role that names it reads `properties_unreadable`, never `role_not_in_input`.
  A property that names one resource and holds a list or another type, such as `RoleArn` or `GatewayIdentifier`, lists its resource with the reason `properties_unreadable` as well.
- **Agent paths in every output format.**
  Markdown has each agent path with its hop table and an "Agent blast radius" section that takes at most a third of the report's budget, with at most 40 rows for each part of an agent's block; SARIF carries the hops of a path as a code flow and validates against the SARIF 2.1.0 schema in the tests; the text report has an Agents section; the SVG diagram has an agent path panel under the attack path panel, a section for what was not evaluated and a legend entry for the agent path boxes; Mermaid has a comment line for each agent path; and the Bitbucket report and the ATT&CK layer name what was not evaluated.
  An agent path's fingerprint reads its entry and its target, so two paths of one entry and one capability to two targets stay apart in a baseline and in GitHub code scanning.
  A blast radius row whose agent path is not in the report keeps its `threat_id` and says why in `left_out`: `suppressed`, `baselined` or `min_severity`.
- **ATT&CK techniques of the AgentCore findings.**
  The AgentCore rules and capabilities reference techniques that ThreatCode's rules did not, so rules and the engine now reference 40 techniques in 12 tactics of ATT&CK v19.2, every id checked against the generated ATT&CK data.
- **A resolution view of the inputs that hold AgentCore resources.**
  The agent analysis reads what each input states, beside the properties ThreatCode's rules read: the raw CloudFormation template, a plan's `configuration` and `after_unknown`, and Terraform source in a strict reading that takes no variable, local, module output or data source as known.
  So the default of a parameter or of a variable, which the rules' view substitutes, is never proof for an agent path.
  A resource only the SAM transform writes is unknown as a whole, and an entry ThreatCode skips is kept as an unreadable resource.
  A block that a `count` or `for_each` default switches off exists under a condition for the analysis, never absent; a block the input itself shows to be absent is absent.
  The view runs only on inputs that hold an AgentCore resource or an AgentCore execution role, and nothing of it reaches a report or the graph export, so every other input scans as before.
- **Terraform plan fixtures made by Terraform**: `scripts/regen_terraform_fixtures.sh` regenerates the plan fixtures under `tests/fixtures/terraform_refs` and `tests/fixtures/agentcore` from the `.tf` sources beside them with `terraform init`, `validate`, `plan -refresh=false` and `show -json`, pinned to the AWS provider 6.73.0 by a shared lock file, and writes a provenance file next to each plan.
  Terraform runs in an empty environment with mock credentials, and every command after `init` has its network access pointed at a closed port.
  The sources are read as HCL, block by block (`scripts/terraform_fixture_checks.py`), so the quoting and spacing of block labels make no difference, and what is not on a list is refused: a top-level block other than `terraform`, `provider`, `variable`, `locals`, `output`, `resource`, `data` and `module`, a data source that is not on the allowlist (`aws_iam_policy_document` only), a resource that is not an `aws_` type, a provisioner, a function that is not on a list of 27 functions that compute from their arguments alone (`file()`, `templatefile()`, `fileset()` and their kind would put the content of a local file into a committed fixture; calls are looked for in every argument of every block, also inside the `${...}` and `%{...}` of a string), `path.*` and `terraform.*`, a provider other than `aws` or without the `skip_*` switches, a provider argument other than `region` and the `skip_*` switches (no proxy, no CA bundle, no endpoint, no nested block), a `provider` meta-argument other than `aws`, a `providers` argument on a module, a `required_providers` entry in any form but `aws = { source = "hashicorp/aws", version = "..." }` (HCL also writes an object with `:` for `=` and with a key that is an expression, `("source")`, which a search for `source =` does not find), a backend, and a module that is not a local directory below the fixture.
  Syntax on which this reader and Terraform could disagree about where a string ends or what it says, so that a block could hide in what the check takes for text or a name could be another name to Terraform, is refused as well: backslash escapes other than `\n`, `\r`, `\t`, `\"` and `\\`, which are decoded as HCL decodes them (Terraform reads the module source `./a\u002f..\u002f..\u002fm` as `./a/../../m`, a directory outside the fixture), a resource or data source type that is not a plain name, heredocs (one whose marker holds a dash, `<<A-B`, hid a `data "external"` block behind it), quoted strings that do not end on their line, comments other than `#`, comments inside `${...}`, brackets that do not match, a block that is not closed, a `terraform`, `provider`, `resource`, `data` or `module` block inside another block, and every character that is not printable ASCII, a tab or a line feed.
  After `terraform init` the lock file it leaves is checked too, as Terraform's own reading of the sources: it has to name the pinned AWS provider and nothing else, or the run stops before `validate` and `plan`.
  Output that holds an account id other than the documentation ids, a user name, a host name or a local path is refused.
  Two runs over the same sources differ in the `timestamp` and in the order of `relevant_attributes` and in nothing else: each provenance file names these two fields under `varies_between_runs`, the script keeps the committed fixture when nothing else differs, and `--check` writes nothing, not the shared lock file either, and fails when a committed fixture is not what Terraform produces now.
- **Fact registry and AWS data snapshots for Amazon Bedrock AgentCore** (the data under the AgentCore rules and agent paths): the new package `threatcode.agentcore` ships `data/facts.json`, a registry of the facts that the AgentCore rules and the capability catalog may rest on, each with a stable id, the claim, its source, the field or passage that supports it, the date it was checked and what depends on it.
  A fact is `verified`, `unresolved` (its sources give different answers, which are listed with the evidence for each, so that whatever depends on it has to hold for all of them), `superseded` (true when it was published and no longer, with the date and the source of the change) or `dropped` (not confirmed, with the reason); only a verified fact can be cited as a basis.
  A source must be an https URL with a host name, and a fact can name further sources, the day a source was published and how it was read where an automated fetch was not possible.
  Facts about the vendored data carry machine checks that the tests re-run against the snapshots; `load_facts().summary()` computes the registry's figures (facts by status, machine checks, source hosts) and the wheel smoke test prints them, so no count is written down here or in the code.
  Next to it, under `data/snapshots/`, are 86 files of public AWS data retrieved on 2026-11-22 and one file that lists the AWS partitions (1.0 MB), with a manifest that gives the source URL, retrieval date and SHA-256 of each, and for the file of partitions how it was made instead of a download: the CloudFormation resource type schemas of all 27 `AWS::BedrockAgentCore::*` types and of ten IAM, Lambda, S3, ECR, Secrets Manager, DynamoDB and KMS types, reduced to the fields ThreatCode reads; what the CloudFormation template reference documents for `Ref` and `Fn::GetAtt` on those types; the IAM service reference of `bedrock-agentcore`, `bedrock`, `ecr`, `s3`, `secretsmanager`, `lambda`, `sts`, `iam`, `dynamodb` and `kms`, including which IAM actions authorize each API operation; the full document of 37 AWS managed policies; an index of the 1,642 AWS managed policies that AWS's managed policy reference lists, which says for each whether its current version holds a Deny statement; and the AWS partitions with the codes of their Regions and their URL suffixes, as botocore's `partitions.json` lists them (reduced by the refresh script from the `partitions.json` of botocore 1.44.11 as installed, not downloaded; the first refresh downloads it), which the access analysis reads to tell a Region code from a name.
  That reference is not a list of every AWS managed policy (it leaves out deprecated policies and a few others, some of which hold a Deny), so a policy that is not in the index is unknown, and nothing is assumed about what it allows or denies.
  `threatcode.agentcore.snapshots` answers questions about this data offline (does a resource type have a property path, which enum values does it allow and is a property required, what does `Ref` return and which attributes does `Fn::GetAtt` offer, is an IAM action known, which resource types and ARN formats does it apply to and which actions authorize an operation, the document of a managed policy or whether the index says it holds a Deny) and reports a value it does not know as unknown, never as an error and never as a match; an IAM action that the snapshot does not list is told apart from one that it lists without a resource type, and an API operation for which the reference names no authorizing action is marked as unpublished, not as needing none.
  `threatcode.agentcore.validators` checks hand-written tables against both: every property path and enum value against the schemas, every IAM action against the service reference, and every rule (under `metadata.facts`, and under `metadata.facts_either` for an unresolved fact) and capability against the fact registry, where citing no fact, an unknown fact, a dropped or a superseded one fails.
  The citation check covers every built-in rule that is an AgentCore rule, in whichever file it lives: a rule whose resource type, id, condition, metadata or file name says AgentCore, or that cites facts at all.
  A validator that is given nothing to check (an empty table, a generator that was already used up, a rule file without rules) raises `NothingToCheckError` instead of reporting no problems, and a machine check of an unknown kind or with a misspelt, missing or mistyped argument is refused when the registry is read.
  `scripts/refresh_agentcore_data.py` downloads the snapshots again from three AWS hosts and from one file of botocore's public repository, `partitions.json` on its default branch, and nothing else, without credentials, and `--check` reports drift without writing; the scheduled workflow `agentcore-data-drift.yml` runs it monthly and fails when AWS serves different data.
  `scripts/smoke_test_wheel.sh` builds the wheel itself when it is given none and proves that the data files are inside it and readable from the installed package.
- **Static model of IAM policies** (the evaluator under the AgentCore agent paths and role rules): the new package `threatcode.iam` works out from policy documents alone, without a call to AWS, what a role must and may be allowed to do.
  `parse_policy` reads a policy (a JSON string or a mapping whose values may still hold unresolved references) into immutable typed values and refuses what AWS refuses; `load_policy` returns an `OpaquePolicy` for a policy that cannot be read, which counts as "may allow and may deny anything" and never as "allows nothing".
  `decide` says whether one action on one ARN is allowed and which statements and resource patterns say so, `grants` lists the Allow statements for an action with the scope of each, `trust` reads a trust policy, and `pass_role` checks the three legs of handing a role to a service.
  Every answer is `definite`, `conditional` or `unknown`: what is `definite` AWS allows whatever the request context, and what AWS allows always has a certainty.
  The evaluator is held to 1,147 cases recorded from the IAM policy simulator (`tests/fixtures/iam_oracle`, recorded in three runs with `scripts/record_iam_oracle.py`, compared offline), with 27 documented cases in which it does not call definite what the simulator allows, 25 where the simulator is not the last word and 2 that are a limit of the evaluator.
  Where the recording leaves a rule open the answer is neither yes nor no: a `NotResource` wildcard that a colon follows, and a wildcard of a Deny that has to match a colon and is not a `*` at the end of the pattern, keep a request out of `definite` and inside what may be allowed; `threatcode.iam.match` names both open points and what a future recording needs to settle them.
  A trust policy counts as pinning `aws:SourceAccount` or `aws:SourceArn` only through a value that restricts, a literal account id or an ARN pattern that fixes at least the account; a wildcard or an unresolved value is no pin.
  `Premises` say what a question may take as given about unresolved references: a `Binding` is a fact, whose text can be a composed value so that two spellings of one resource (an ARN by reference, and that ARN written out around a name) compare as equal, and an `Assumption` is not a fact, so an answer that needs one is `conditional` and names it; `propose_assumptions` says which assumptions would make a pattern match an ARN and takes none itself.
  `decide` accepts the account that owns the resource (`resource_account`) and then answers `definite` only when that is the account of the role for certain, because its rules are those of requests within one account.
  `classify_resource` says what a resource pattern is as it is written: every resource, a wildcard, one resource named by text, one reference to a node attribute and nothing else, such a reference inside other text, or what lies below one; a pattern that merely holds a reference to a node is never reported as that node.
  The work of one question is bounded by a `StepBudget`, a role may hold 1,000 policies, patterns are matched without regular expressions, and a question that exceeds a limit raises `MatchLimitError` instead of answering.
  A statement built by hand goes through the same refusals as one that is parsed.
  What is not modeled (service control policies, session policies, condition evaluation, cross-account evaluation and authorization outside IAM policies) is listed in `threatcode.iam.DECLINED`.
- **A sample corpus for the AgentCore analysis** (`corpus/agentcore`): links, pinned commits and scripts that fetch public AWS samples holding AgentCore infrastructure as code, synthesize them inside a container with no network, scan them, and draw the findings to label for a precision estimate.
  No sample is stored in the repository.
  The corpus was run on 59 repositories before this work was ported onto 1.0.0, and `docs/agentcore.md` holds the results.
- **A proof lab kit for the AgentCore paths** (`lab/agentcore`): scripts, two stacks and a runbook that deploy a vulnerable and a fixed stack into an AWS account of your own and check each reported agent path from inside an agent runtime.
  The kit was written without being run; the live runs `r2a` to `r2e` since then are reported below, and no memory proof and no Terraform command has run.
  Its recorder makes the calls of `threatcode agentcore snapshot`, in its order, for the run's own resources only, a listing of the account cut down to the run's entries, and writes them in the format of the collector's recorded test answers.
  The runbook's recording step also runs the collector against the lab, replays the recording through it offline and compares the two, call by call, in outcome and in content.
  The operator policy lets the lab identity create the default endpoint that a new runtime gets, on exactly `runtime/${*}` with no condition, because the live run `r2a` refused both runtimes of the vulnerable stack on `CreateAgentRuntimeEndpoint` with a literal `*` for the id; the same run created a tagged code interpreter under the policy as it was.
  The operator policy also lets the lab identity tag the workload identity of a lab runtime as the runtime is created, on exactly `workload-identity-directory/default/workload-identity/tc_aclab_*` with no condition, because the live run `r2b` got past the endpoint check and then refused both runtimes of the vulnerable stack on `TagResource` for the identity AgentCore gives each runtime; the run showed nothing about a memory or about any later check.
  The same statement also names `workload-identity-directory/default`, because the live run `r2c` got past the identity and then refused both runtimes on `TagResource` for the directory of the identities; the operator may therefore tag that directory at any time, and the run showed nothing about the tags of the request, a memory, or any later check.
  The CloudFormation deploy takes `--without-memory` for an account whose AgentCore Memory quotas are still zero: the run record keeps the choice, five of the seven proofs run, and the two memory proofs are recorded as not run and never counted as allowed, denied or failed.
  The proof agent's two commands inside a code interpreter turn the AWS CLI's pager off with `--no-cli-pager`, because the live run `r2d` ended both interpreter proofs on `Unable to redirect output to pager` (exit code 253): the code interpreter has no `less`, the pager the AWS CLI starts; an image built before this change must be pushed again under a new tag.
  The secret command also names the Region with `--region`, because the live run `r2d` then ended both interpreter proofs on `You must specify a region` (exit code 253): the code interpreter gives the AWS CLI credentials but no default Region; the run `r2e` ran both interpreter proofs to the end, and the secret command printed the secret's name.
  The live runs `r2d` and `r2e`, on 2026-12-16, in one dedicated account and one Region (`us-east-1`), with CloudFormation and `--without-memory`, created both runtimes with no refusal at a create-time check, updated the stack in place (both runtimes, for a new image tag, in `r2d`; the shared role giving way to one role per agent, as the fixed stack, in `r2e`), ran the five proofs that need no memory, and were torn down with the kit's scripts.
  In `r2e` each of the five proofs ended as expected on both stacks: every attack step was allowed on the vulnerable stack, and every one that was tried on the fixed stack was denied with an access denied error that said no identity-based policy allows the action, the later steps of the two interpreter proofs being skipped there.
  The collector ran against that account in both runs, as the lab operator: the snapshot ended incomplete, exit code 2, with four gaps, each a denied `iam:GetPolicy` of the AWS managed policy of a service-linked role outside the lab, and the replay of the recording passed.
  No memory was created, so the two memory proofs were only recorded as not run, and the Terraform half has not run.
  On a POSIX terminal, the typed confirmation of a deploy discards whatever was typed into the terminal before its prompt, so a key pressed while the plan was printing no longer spoils the confirmation and a line typed ahead can no longer confirm a plan nobody has read; the first try of the fixed deploy of `r2e` was refused because such a key was read with the run id.
  Where the terminal's input cannot be flushed, the confirmation reads as it did before.
  The inventory no longer reports the default endpoint of a runtime it found as a leftover, because that endpoint is part of the runtime; `r2d` printed that note for each of its live runtimes, and any other tagged item below a found resource is treated as before.
  The kit's tests now fail every time the flush of the typed confirmation moves after its prompt, when a document's per-proof results of `r2e`, the collector's call counts or the two reads of the collector policy stop matching what they describe, and when `termios` is imported anywhere but inside one function of the guard.
- **A permissions boundary is evaluated**: the IAM evaluator reads a role's boundary as one more set of statements that every request must pass.
  A boundary that allows a request for certain no longer caps it at conditional, and the evidence of the grant names the statement of the boundary that lets it through (`boundary` in the JSON, and in the description of the finding); one that only may allow it still caps it, and one that cannot allow it removes the identity grants, as before.
  On the fixture `permissions_boundary` the six memory and image paths of the CloudFormation forms are now definite.
  240 boundary cases join the cases for the IAM policy simulator in `tests/fixtures/iam_oracle`.
- **`threatcode scan --managed-policy KEY=FILE`** (and `managed_policies` of `threatcode.scan` and `threatcode.analyze`): the document of a customer managed policy that the input names by ARN and does not define, such as a permissions boundary an administrator created, so that its role is evaluated in full.
  `KEY` is a full ARN or a policy name with an optional path; a name matches the ARN a template writes with `${AWS::Partition}` and `${AWS::AccountId}`.
  The file is parsed as a policy document in the input is, an AWS managed policy is never overridden, and the evidence of every finding that rests on the document names the file.
  A key that matches nothing is the coverage error `agentcore.managed_policy_unmatched`: the report is written and the scan ends with exit code 2.
  A file that is not a regular file, two keys for one policy, and a key for a policy the input defines are refused with exit code 2 and no report.
  The lab kit's scan step passes the shipped boundary with it.
- **An Allow with `NotResource` that covers everything is no grant**: the IAM evaluator asks, for each action, whether the patterns of a `NotResource` leave an ARN of the action uncovered.
  When they cover every ARN the action can take, such as `NotResource: "*"`, the statement grants nothing and no path rests on it.
  When they leave an ARN uncovered it is a grant, and when ThreatCode cannot tell which holds, because a pattern is built from a parameter, it may still grant something and the reach that rests on it is unknown and not definite.
- **A policy with a value of the wrong type is unreadable**: a value that AWS refuses, such as a number as a `Sid` or as an `Action`, or null as an `Effect`, makes the policy unreadable.
  A number as the `Id`, and null as the `Version` or a `Sid`, are still read.
  The role is listed as not evaluated with the reason `policy_unreadable`, an input error that ends the scan with exit code 2.
- **An optional collector for a deployed account**: `threatcode agentcore snapshot --profile P --region R` reads the AgentCore configuration of one account and one Region, with the targets its agents can reach, into a snapshot file that `threatcode scan` reads as a plan over the deployed account; it needs the new `aws` extra (`pip install "threatcode[aws] @ git+https://github.com/ajokunu/ThreatCode.git"` until the package is on PyPI).
  It makes only the read calls of a fixed list, refused by a guard on each client before any other request is signed, and `threatcode agentcore policy` prints an IAM policy that allows exactly those actions and denies the ones that return secret values, memory contents, image content or data.
  Each answer is cut down in memory to the fields the analysis needs; of an environment map it keeps the names, and a value only when it equals the name, the id or the ARN of a resource of a kind an agent can own that the run collected, which the snapshot holds already, and never of a role, an IAM policy, a runtime, an endpoint, a harness, a gateway or a gateway target; a secret that happens to equal one is written.
  Account ids are replaced one to one by default, and the file is written with mode 0600 outside git work trees.
  A read that was denied, throttled, failed, cut short, or not made because what it would carry could not be sent safely (a bucket of an unknown Region) or is not known (the version of a runtime that no endpoint names) is a gap, and the scan lists what was not collected, also for a snapshot in which every listing was denied and that so holds no resource.
  A read derived from an earlier answer whose value was withheld or missing is recorded as not made (`value_withheld`, `value_missing`), a gap for a read not made names the item concerned, and a withheld endpoint version is one reason, not two.
  The snapshot command uses ThreatCode's codes: 0 when the snapshot is complete, and 2 when it is incomplete (its path on stdout) or when nothing was written (nothing on stdout); it ends as incomplete exactly when a scan of it lists something as not collected, and that scan ends with exit code 2 as well.
  Every call stays in the account of the profile and the Region of `--region`: the guard checks every ARN a request carries before it is signed, and a call that would name another account, Region or partition (a gateway target's Lambda function of another account) is not made and is a gap; the docs say what the policy's `lambda:GetFunctionConfiguration` on `*` lets the identity read and how to remove it.
  A redirect that S3 answers is refused before botocore follows it and leaves that one bucket's policy unknown; the run goes on.
  The buckets are listed in pages of up to 1,000 on every request, since S3 answers the Region of a bucket, in which its policy is read, only to a listing that carries a parameter, and the guard refuses a listing without the page size.
  Every kept value but a reviewed few (a resource's state, the model a harness calls) is needed: one AWS answered in a form the collector does not keep (a policy document, a trust policy, a Cedar statement, a role's or an attached policy's name or ARN, a boundary, a customer managed policy's default version, the role an agent or a target runs as, the name or id by which a listing names a resource) is withheld and makes the snapshot and its scan incomplete.
  The scan lists it as not collected and never explains it with the wording of a plan.
  A structure or a list that was withheld is written as unknown, never empty, and a withheld ARN stays unknown, with no resource policy written for it.
  A member that botocore's model requires and an answer leaves out, such as the `roleArn` or the `containerUri` of a runtime, is not collected either: it is unknown, never absent, and, where the converter reads it (`allowlist.READ_REQUIRED`), the snapshot and its scan are incomplete with that reason; the members are those of `allowlist.REQUIRED`, which a test holds equal to the model, and a required member that no part of the analysis reads, such as the `status` of a runtime, leaves the snapshot complete.
  The settings of S3 buckets, DynamoDB tables, ECR repositories and Lambda functions, which the collector never reads, are marked unknown.
  A rule is not decided on a value that was not collected: a snapshot scan reports no finding on a setting nobody read, such as missing encryption, a mutable image tag or a function outside a VPC, and a plan is read as before (issue #5).
  A condition reads the part of a value it is about, so `exists` and `not_exists` on a block that is there are decided whatever one of its members is, and a comparison on one member reads that member.
  The scan says so once per kind: an entry of what was not evaluated with the reason `settings_not_collected` and the `kind` `resource_kind` names the settings and the rules that were not evaluated, and apart from them the rules that a collected value can make fire, as evaluated on the collected values only.
  The kinds are worked out from the rules: S3 buckets, DynamoDB tables, ECR repositories, Lambda functions and Secrets Manager secrets for settings the collector does not read, and AgentCore runtimes and harnesses for the values of their environment variables, which it withholds unless a value equals the name, the id or the ARN of a resource of a kind an agent can own, collected in the same run, so that `AGENTCORE_RUNTIME_SECRET_IN_ENV` is named as evaluated on the collected values only: a kept value that has the shape of a credential makes it fire.
  It is the only rule named so on this version; `S3_PUBLIC_ACCESS` needs the public access block beside the bucket policy, so it is named as not evaluated.
  The entry is of the class of what lies outside the input, so it does not make the scan incomplete and a complete collection scans with the exit code it had.
  A snapshot holds what the collector kept and nothing else: the resolved properties of each of its resources, and every block in them, are open, so that an attribute or a member of a block the converter writes is known, or known not set where AWS answered none, and every other one, such as the `tracing_config` of a function, the `recovery_window_in_days` of a secret or the private endpoint of a JWT authorizer, was not collected.
  A list is as long as AWS answered, except the audiences, clients, scopes and custom claims of a JWT authorizer, of which the collector keeps only whether each is set, and the map of environment variables holds every name AWS answered.
  A condition of a custom rule on such an attribute is undecided, as one of a built-in rule is, `exists` and `not_exists` included, and never makes the rule fire, while a condition on a derived fact (`_tc`) is decided by the fact's own value; no entry of what was not evaluated names such an attribute, because the entries name what the built-in rules read.
  The keys known not set are named in `MapValue.unset`, a new field of `threatcode.ir.resolved` that is empty in every plan and template, whose results do not change.
  The collector keeps no rotation setting of a secret, so `SM_NO_ROTATION` is undecided on a snapshot like the other rules on settings nobody read, and never fires on one; `SM_LONG_ROTATION` applies to an `aws_secretsmanager_secret_rotation` resource, which a snapshot never holds.
  No text that comes from resolving credentials is shown, so what a `credential_process` program prints never reaches the terminal.
  No record of the loggers of botocore, boto3, urllib3 and s3transfer reaches any handler during a run, and one line names the profile before its `credential_process` runs.
  A config file that does not parse is refused with exit code 2, and the proxy and CA settings of the machine are named, never by value, before the first request.
  A snapshot is at most 256 MiB, one limit for the collector and for `threatcode scan`, which reads a snapshot past the 50 MB limit of other inputs only when the snapshot is named as a path; a larger collection writes nothing and ends with exit code 2, naming the limit as the scan does.
  A directory walk never reads a file past 50 MB, whatever it is called: a snapshot over that size found in a directory is the warning gap `discovery.snapshot_too_large`, also when the file grows after the walk measured it.
  A snapshot of more resources than one scan takes is scanned, up to 9,000, with the agents, what belongs to them, the functions their gateway targets name and their roles first, then what a policy of those names by its ARN, its id or its name, with the role it runs as, step by step as far as the analysis gains roles, and lists what it left out per kind as not collected, with what it kept whole.
  A snapshot with two records of one call is refused, and loading and converting one take time linear in its size; a value AWS answered as absent, such as a runtime's artifact, is absent, and the gap of an AWS managed policy that was not read names the policy.
  Every value a read did not return, or that was withheld, is unknown with the new reason `not_collected` and says what it is and why, never with the wording of a plan; a resource policy that was not collected may deny, so the path through it is conditional and names it, and a role whose policies were not collected is listed under its address with each part that was not collected, also where an agent may gain it through a hop, not as policies outside the input.
  A runtime whose configuration was not collected is one `not_collected` entry, which says once that its role was not collected too, and the scan is incomplete.
  A resource policy whose read did not return is a node whose existence is not known: it takes part in the access analysis and raises no rule finding and no trust-boundary threat of its own.
  The collector has been run twice against one real account, as the lab operator of the proof lab, and both snapshots ended incomplete with four gaps; `docs/agentcore.md` says what it reads, what it never reads and what it keeps.
  The collector writes snapshots on Linux and macOS and refuses on Windows (exit code 2, before any AWS call), because Windows lacks the calls that make the file private to the user and safe from a link put in its place; a snapshot scans on every platform.
- **ThreatCode's rules run on a snapshot.**
  Enrichment runs on the resources of a snapshot too, and there it concludes only from the values the snapshot holds: no provider default is applied, a setting of a companion resource is unknown unless the snapshot holds it in full (the bucket policy of a bucket, the policies of a role, the policy of an ECR repository), and a stated null is a value while an absent key is unknown.
  So the rules on Secrets Manager, ECR, IAM and Lambda fire on what the collector collected, and never on a setting it did not collect; the `settings_not_collected` entry of each kind names the settings and the rules that were not evaluated.
  `S3_PUBLIC_ACCESS` needs the public access block of the bucket and the account, which the collector does not read, so it is not evaluated on a snapshot and is named in that entry; an agent that reaches a bucket whose collected policy is open to everyone still has its agent path.
- **An agent's own resource named by its id or its ARN**: a whole value of an agent's environment names a resource as the agent's own also when it equals the resource's id or its ARN, where the input states that identifier as text and no other resource of the kind could carry the same text, as in a plan over deployed infrastructure and a snapshot; the rule for names is unchanged, and a template or a plan that creates its resources is read as before.
  A resource is never a rival to itself, an id or an ARN that the input does not state rivals nothing, and an unknown name rivals a match by id only where the kind's vendored name pattern admits the value, so a memory whose name was not collected no longer keeps other agents from naming their own memory by its id.
  The item of `own_named_by` then has `holds` set to `id` or `arn`, and the Markdown report says "which holds its id" or "which holds its ARN" after the variable.


#### Scanner results

- **`--ingest` joins the results of the scanners you already run** (Trivy JSON, Grype JSON, OSV-Scanner JSON and SARIF 2.1.0 from Checkov, Gitleaks, Trivy config and others), repeatable, detected from the content.
  A finding is placed by the first key that matches: the container image reference a workload holds (Kubernetes, ECS, Lambda, `user_data`, Dockerfile stages), the file and line of a resource, or the directory of a lockfile.
  A finding no key places is kept and counted as a coverage gap, severities map the same way for every tool, the same advisory from two tools is one finding, and secrets in a result are never copied.

#### Parsers

- **Terraform source is read the way Terraform reads it.**
  A directory is one module with references between its files; variables take their value from `terraform.tfvars`, `*.auto.tfvars`, then defaults, then module inputs; locals, interpolation, arithmetic, conditionals and a few pure functions are evaluated without running anything; `dynamic` blocks over known collections are expanded; local modules are followed up to 8 levels; `data` blocks are context nodes; and policies have one canonical JSON form.
  A value that cannot be resolved is `values.Unknown`, never absent and never text.
  A remote module is reported as a coverage gap, and a root that only calls remote modules exits 2 instead of passing.
  python-hcl2 4.3 and 8.x are both supported.
- **Terraform plans keep their relationships** through `count`, `for_each` and modules, follow references in nested blocks, scope references to their module, resolve module inputs and outputs, mark values known only after apply as unknown, and record source lines.
- **CloudFormation properties are translated to the names the rules read** (67 resource types), a complete table maps 142 CloudFormation types to Terraform types, intrinsics are resolved where the template decides them and unknown where it does not, `Ref`, `Fn::GetAtt` and `Fn::Sub` become edges, and nothing the parser cannot model is dropped silently.
  AWS SAM templates are expanded, short-form intrinsics (`!Ref`, `!Sub`) parse, and `python scripts/gen_cfn_type_coverage.py --check` keeps rule types and the type table in step.
- **Every Kubernetes workload kind is read into one property shape** (Pod, Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, CronJob) with effective security settings, per-container findings and probes and limits.
  Manifests now have edges (Ingress to Service to workload, Secrets, ConfigMaps, ServiceAccounts, bindings, NetworkPolicies), `List` documents and `kubectl -o json` are read, and resources carry file and line.
- **A real Helm renderer for when `helm` is not installed**, with every fallback reported as a coverage gap; `THREATCODE_HELM` is `auto`, `off` or `required`.
- **Dockerfiles are read the way BuildKit reads them:** case-insensitive instructions, comments inside continuations, heredocs, `# escape=`, physical line numbers, a stage model with the image summary taken from the final stage, `ONBUILD`, `EXPOSE` ranges and unknown values for tags taken from variables.
- **MCP configs resolve the effective launch command** (`cmd /c`, `bash -c`, `env`, `sudo`, `npx`, `uvx`, `docker run` and more), treat `mcp-remote`, `supergateway` and `mcp-proxy` bridges as remote servers, score secrets without storing them, normalize filesystem and container exposure, and model an agent node with the capabilities of its servers.
  Project-scoped servers in `~/.claude.json` are addressed with a hash of the project path, disabled servers keep their node, and Gemini CLI `settings.json` is read.
- **Parsers report what they skipped** as diagnostics from a closed registry, a parser can state its own edges and source lines, and a file a parser claims but cannot parse is an input error.
- **Input is decoded once:** a byte order mark is honored, invalid bytes and empty files give one message that names the file, and error messages drop exception class names.
- **Input recognition is wider and stricter.**
  A directory of `.tf`, `.tofu` and `.tf.json` files is one module, `.template`, `.cfn` and `.json` Kubernetes manifests are accepted, `Containerfile` and `Dockerfile-*` are Dockerfiles, a CloudFormation template no longer needs `AWSTemplateFormatVersion`, and `-h` works as a help flag.
  A Terraform plan needs `format_version` together with `planned_values` or `resource_changes`.
- **Parser authors** get `ParserPriority`, a `ParseFileParser` protocol for parsers that read source text, a duplicate-name check in `register_parser`, and the `ParsedResource` fields `references`, `start_line`, `end_line`, `mode` and `meta`.
  `parsers/image_ref.py` parses image references for the Dockerfile, Kubernetes and MCP parsers and for scanner-result ingestion.

#### Rules and the rule engine

- **Three-valued rule evaluation.**
  Every check ends as true, false or unknown, a rule fires only on true, and an unresolved value never produces a finding and never counts as a pass.
  On a node whose evidence is a design, a missing property is unknown instead of absent.
- **New operators:** `equals_ci`, `any_item`, `all_items`, `none_items` (quantifiers over lists of objects), `is_world_cidr` and `port_overlaps`.
  Property paths understand `a[0].b`, `a[*].b`, dots in keys (`labels.pod-security.kubernetes.io/enforce`), `labels['a.b']` and escapes.
- **Rule files are checked completely when they load** (unknown operator with a suggestion, mixed logical and property keys, wrong argument types, malformed paths, nesting deeper than 10, duplicate YAML keys), `resource_type` and `resource_types` accept a trailing `*` glob and the groups `@kubernetes_pod_workloads`, `@kubernetes_long_running` and `@kubernetes_controllers`, and rules declare a `confidence` and a `root_cause`.
- **An enrichment layer** folds companion resources into their parent and computes facts under `derived.*` (security group ingress and egress, S3 versioning, logging, encryption and public access, flow logs, diagnostic settings, WAF facts, role permissions, parsed policy statements), with `Unknown` where a link cannot be resolved and provider `DEFAULTS` for HCL and CloudFormation.
- **Every rule has a calibrated severity.**
  Absence rules stop at medium, heuristic rules at high, and critical is reserved for definitive, direct exposure of data or control; missing logging controls are STRIDE repudiation and claim no ATT&CK technique; tactics are derived from the techniques.
- **A rule that raises** is recorded in `coverage.rule_errors` and logged once instead of aborting the scan.

#### New rules

57 rules were added.
`EC2_IMDSV1`, `SG_WEB_PORT_OPEN_TO_WORLD`, `SG_TEMPORARY_OPEN`, `EKS_PUBLIC_ACCESS_ANY_CIDR`, `LAMBDA_URL_NO_AUTH`, `APIGW_METHOD_NO_AUTH`, `APIGW_ROUTE_NO_AUTH`, `APIGW_PUBLIC_POLICY`, `APIGW_NO_ACCESS_LOGS`, `ECR_MUTABLE_TAGS`, `ECR_NO_SCAN_ON_PUSH`, `ECR_PUBLIC_POLICY`, `SAGEMAKER_NOTEBOOK_DIRECT_INTERNET`, `SAGEMAKER_NOTEBOOK_ROOT_ACCESS`, `SAGEMAKER_NOTEBOOK_NO_KMS`, `S3_PUBLIC_ACCESS_BLOCK_DISABLED`, `IAM_SERVICE_WILDCARD`, `IAM_PASSROLE_WILDCARD`, `IAM_ADMIN_POLICY_ATTACHED`, `RDS_NO_DELETION_PROTECTION`, `RDS_NO_IAM_AUTH`, `REDSHIFT_PUBLIC_ACCESS`, `REDSHIFT_NO_ENCRYPTION` and `REDSHIFT_NO_LOGGING` on AWS.
`ACR_ADMIN_ENABLED`, `ACR_PUBLIC_NETWORK_ACCESS`, `ACR_ANONYMOUS_PULL`, `REDIS_NON_SSL_PORT`, `REDIS_OLD_TLS`, `REDIS_PUBLIC_NETWORK_ACCESS`, `AZURE_NSG_DATABASE_PORT_OPEN`, `AZURE_NSG_WEB_PORT_OPEN`, `AZURE_STORAGE_CONTAINER_PUBLIC` and `KEYVAULT_SHORT_SOFT_DELETE_RETENTION` on Azure.
`GCFUNC_PUBLIC_INVOKER`, `GCP_IAM_PUBLIC_MEMBER`, `GCP_IAM_SA_TOKEN_CREATOR`, `GKE_NO_MASTER_AUTHORIZED_NETWORKS`, `GKE_MASTER_WORLD_ACCESS`, `GKE_NO_WORKLOAD_IDENTITY`, `GKE_NO_SHIELDED_NODES` and `GKE_NODE_DEFAULT_SA` on GCP.
`K8S_HOST_IPC`, `K8S_SERVICE_EXPOSES_ADMIN_PORT`, `K8S_ROLE_WILDCARD_VERBS`, `K8S_ROLE_WILDCARD_RESOURCES`, `K8S_ROLE_WILDCARD_API_GROUPS`, `K8S_WILDCARD_RBAC_API_GROUPS`, `K8S_RBAC_ESCALATION_VERBS`, `K8S_RBAC_SECRETS_READ`, `K8S_RBAC_POD_EXEC`, `K8S_ANONYMOUS_PRIVILEGED_BINDING`, `K8S_ANONYMOUS_BINDING` and `K8S_ROLE_BINDING_ADMIN` on Kubernetes.
`MCP_LETHAL_TRIFECTA`, `MCP_SENSITIVE_PATHS` and `MCP_SECRET_LIKELY_IN_CONFIG` on MCP.
Four Docker rules that could never fire were revived on the properties the new parser emits: `DOCKER_NO_DIGEST_PIN`, `DOCKER_NON_MINIMAL_BASE`, `DOCKER_ADD_FROM_URL` and `DOCKER_APT_NO_CLEAN`.

#### The optional model review

- **`--dry-run` shows the real request:** the exact system prompt and user message, after pseudonymization and redaction, go to stderr or to `--dry-run-output FILE`, with the sizes and a token estimate, and no connection is opened.
- **New `llm` keys:** `api_key_env`, `timeout`, `max_retries`, `max_input_tokens` and `allow_local_network` for the Anthropic provider; `temperature` is optional.
  The `report.llm` block gains `redaction`, `context`, `prompt_hash`, `input_tokens_estimate`, `parsed_count`, `skipped_items`, `unattributed_count` and `unattributed`.
- **The OpenAI-compatible client** takes its key from `llm.api_key` or the variable named by `llm.api_key_env` (default `OPENAI_API_KEY` for `openai`), sends no `Authorization` header without a key, and retries 429 and 5xx with backoff.
- **A request is never cut:** the infrastructure context is summarized first, then resources without findings lose their properties, then low-value resources are dropped with their edges, and what was dropped is counted in the report.

#### Secrets

- **Secrets are placed on the resource that holds them.**
  The detectors run over the text of every modeled file (Terraform, `*.tfvars`, plan JSON, CloudFormation, Kubernetes manifests with base64 `Secret` data decoded, Helm values and templates) and each finding joins the graph and the attack paths.
- **New detectors:** URL userinfo, `Authorization` headers, .NET and ODBC connection strings, PKCS#8 keys, more GitHub, AWS, Google, Anthropic, OpenAI, Hugging Face and Slack token formats, Azure storage keys and `.npmrc` tokens, plus an optional high-entropy fallback.
  There are 34 detectors in all.

#### Formats and integrations

- **SARIF that GitHub code scanning can place, remember and rank:** results point at the file and region of the resource, carry `partialFingerprints`, use stable rule ids with a `security-severity`, report `executionSuccessful` and notifications for errors, gaps and a failed LLM step, and include one result per attack path with code flows.
- **Markdown written to be posted as a pull request comment:** a hidden `<!-- threatcode-report -->` marker, a verdict line, the attack paths with a Mermaid flowchart, findings in STRIDE order, a coverage section, and a cap under GitHub's comment limit.
  Text from the scanned input cannot inject Markdown.
- **A `mermaid` output format** that draws the resources an attacker can act through, with each trust zone as a subgraph and attack paths in thick red edges.
- **ATT&CK Navigator layers that load:** one entry per technique and tactic, no platform filter, a full Navigator version, revoked ids mapped to their replacement and unknown ids kept with a warning.
- **Bitbucket annotations on real files**, sorted by severity, capped at 1000 with `annotation_batches` of at most 100.
- **The SVG diagram draws the engine's attack paths,** shows containment as nested frames, collapses large graphs, wraps table cells, and is accessible (`role="img"`, title and description).
- **The GitHub Action** has `fail-on`, `ingest`, `baseline`, `comment`, `upload`, `version` and `github-token` inputs, can fail a build, installs the code at the ref it was called with, uploads SARIF, posts one sticky pull request comment, and exposes `exit-code`, `threat-count`, `path-count`, `report-file` and `sarif-file`.
  A pre-commit hook runs `threatcode scan . --fail-on high`, and Dependabot keeps the pinned actions current.
- **ATT&CK data is generated** from the official v19.2 STIX bundle (`scripts/gen_mitre_db.py`): all 858 enterprise techniques and 15 tactics, with revoked and deprecated flags and a map from revoked ids to their successors.

#### Documentation and tests

- **The documentation is executable.**
  `tests/test_docs.py` runs every block marked runnable, parses every `threatcode` command in the docs against the real CLI, loads the rule-file examples beside the built-in rules, checks the CI recipes and the Bitbucket upload helper, and proves the harness fails on a broken snippet.
  `scripts/gen_docs_counts.py` generates the counts, the rule catalog, the support matrix, the CLI tables, the ATT&CK tables, the resource limits, the example reports and the benchmark from the code, and `--check` fails when a page drifts.
- **New pages:** a CLI reference, a support matrix, a benchmark, a rule catalog, a security model, a migration guide from 0.9, a release checklist and a page that maps every public claim to a command or test.
  `SECURITY.md` describes private vulnerability reporting.
- **A planted-issue benchmark** (`tests/test_quality`) scores the ten realistic fixtures through the same pipeline as `scan`: 37 of 39 planted issues found, no finding on hardened resources, and a ratchet that keeps it so.
- **Three demo stacks** (`examples/aws-webapp`, `examples/k8s-platform`, `examples/agent-workstation`) with READMEs, expected paths and tests.
- **Final quality gates** in `tests/test_meta.py` fail the build when a test carries a pending marker, when a rule has no example case, when a rule or attack path uses a missing, revoked or deprecated ATT&CK technique, when a rule's resource type has no catalog category, when a test asserts nothing, or when a test accepts a range of exit codes.
  Every parser and enrichment module exports `PRODUCED`, the properties it can write, and `tests/test_engine/test_rule_property_provenance.py` fails when a built-in rule reads a property that nothing produces.
  `tests/test_properties.py` holds hypothesis properties for the Helm fallback tokenizer, the Dockerfile lexer, the secret preview, `base_address` and SARIF output.
  `ruff` selects B, BLE, S, ARG, SIM, C4 and C901 (threshold 15) for `src`.
- **Test infrastructure:** a per-rule bad and good example for every built-in rule, a format-parity test, a real-shape corpus of Terraform plans, templates, manifests, charts, Dockerfiles and MCP configs, a hardened corpus that must scan clean, schema conformance tests for SARIF and Navigator layers, hostile input generators and property tests, golden recordings per input, and a `pending(package, reason)` marker.

### Changed

#### Breaking changes

- **The default `--fail-on` is `high`.**
  Before, any finding made `scan` exit 1.
  A scan whose worst finding is medium or lower now exits 0; `--fail-on info` restores the old behavior and `--fail-on none` never fails on findings.
  With the default, a scan of an input with a public bucket, or with a path from the internet to a database, exits 1.
- **Errors exit 2, not 1.**
  A parse failure, an unreadable file, a bad config and a missing output path used to exit 1, the same as a finding.
  A file a parser claims but cannot parse is no longer skipped, and a scan that parsed nothing no longer prints a "0 findings" summary.
- **The LLM is opt-in and the model client is an optional extra.**
  A model is contacted only with `--llm`, `THREATCODE_LLM=1` or `llm.enabled: true` in a config named with `--config`, and only with `pip install "threatcode[llm]"` (or `threatcode[all]`).
  An exported `ANTHROPIC_API_KEY` no longer sends a redacted graph anywhere by itself, `--dry-run` implies `--llm` and sends nothing, and `--dry-run` with `--no-llm` is a usage error.
  `anthropic` moves out of the required dependencies, as do `httpx` and `packaging`, which are dropped.
- **The default model is `claude-sonnet-5-5`.**
  The reply is the joined text of every text block, `llm.temperature` is unset by default and sent only when set, and `ANTHROPIC_BASE_URL` and `llm.base_url` go through the same address check as the other providers.
- **`-f matrix` is now `-f navigator`.**
  `matrix` still works as a deprecated alias and will be removed in a later release.
- **The report always carries `schema_version`, `attack_paths` and `coverage`,** and `input_file` and `location_file` are POSIX paths relative to the scan root.
  The summary counts and the severity filter use the effective severity.
- **Python API:** `scan(input_path, no_llm=..., output_format=...)` became `scan(paths, **settings)`.
  Passing `output_format` is a `TypeError`; `threatcode.formatters.render(name, analysis)` renders other formats.
- **Config keys:** `no_llm` and `dry_run` were never read and are removed, a file that still has them fails with a message that says what replaces them, and `output_format` accepts the names in the format registry (`cyclonedx` is gone).
- **Rules match their resource type exactly.**
  A rule with `resource_type: aws_s3_bucket` no longer also runs on `aws_s3_bucket_versioning` and the other companion resources.
  Use `resource_type: "aws_s3_bucket*"` or an explicit `resource_types` list for a family.
- **Edges exist only because the input names their target.**
  The "first VPC" heuristic and matching on `node.name` are gone, and a literal `vpc_id` binds only when the input has exactly one VPC.
  A security group attachment is a `dependency` edge with relation `security_group` for every input, not a `network_flow`.
- **Zones follow the category,** and a public data store stays in the `data` zone with `exposure: internet`, so it can be the end of an attack path.
- **Cluster-scoped Kubernetes kinds have no namespace in their address** (`kubernetes_cluster_role.admin`, not `kubernetes_cluster_role.default.admin`).
  A suppression, baseline or diff that names the old address must be updated.
- **Boundary findings are one per traffic flow with unique ids,** and their fingerprint names both ends, so a baseline written before this release shows its boundary findings as new once.
- **CloudFormation resource types are named by a complete table:** `AWS::CloudTrail::Trail` is `aws_cloudtrail`, `AWS::Logs::LogGroup` is `aws_cloudwatch_log_group`, and 140 more.
  Properties are the translated names, so code that read `properties["AccessControl"]` reads `properties["acl"]` or `properties["_cfn"]["AccessControl"]`.
- **Project-scoped MCP servers in `~/.claude.json` are addressed `mcp_server.<project>-<8 hex>.<server>`,** so two projects with the same basename no longer collide.
- **Terraform plan resources have an empty `module` field** (the instance is in `meta["module"]`), and an `Unknown` the plan parser places is falsy.
- **Error messages drop the exception class name,** and a ThreatCode error prints `Error: <message>` and exits 2.

#### Findings and severities

- **Severities were recalibrated against one convention** (absence rules at most medium, heuristic rules at most high, critical only for definitive exposure of data or control).
  Among the moves: `S3_NO_ENCRYPTION`, `CLOUDTRAIL_NO_ENCRYPTION`, `DYNAMODB_NO_ENCRYPTION`, `SQS_NO_ENCRYPTION`, `SNS_NO_ENCRYPTION` and `SM_NO_KMS_KEY` high or medium to low (S3, DynamoDB and SQS encrypt by default, so these are the customer-managed key preference), `IAM_OVERPERMISSIVE_ROLE` high to critical, `ECS_PRIVILEGED_CONTAINER` critical to high, `K8S_RUN_AS_ROOT` and `K8S_ALLOW_PRIVILEGE_ESCALATION` high to medium, `K8S_CLUSTER_ADMIN_BINDING` critical to high (critical only for anonymous subjects), `DOCKER_NO_USER` high to medium, `DOCKER_ENV_SECRET` and `DOCKER_ARG_SECRET` critical to high, `GKE_NO_PRIVATE_CLUSTER` high to medium and `ES_PUBLIC_DOMAIN` critical to high.
  A bare S3 bucket therefore no longer fails the default gate.
- **Missing logging and detection controls are STRIDE repudiation and claim no ATT&CK technique,** which replaces the revoked T1562.008 on every rule that carried it, and recoverability controls are denial of service.
  The hand-written `tactics:` lists are gone from the built-in rules and are derived from the techniques.
- **Many rules were rewritten to read what the input really holds.**
  Security group rules read the real list-of-objects `ingress` (`SG_UNRESTRICTED_INGRESS` no longer fires on nothing, and `SG_WEB_PORT_OPEN_TO_WORLD` takes the public load balancer case at low); S3, IAM, KMS, SQS, SNS, RDS, CloudTrail and Config rules read companion resources and parsed policies; Azure network security group rules look at source, direction and port; GCP firewall rules look at port, direction and source; Cloud SQL, Cloud Run and BigQuery rules read the settings where Terraform puts them; Kubernetes rules read the effective security context, NetworkPolicy coverage and service account token mounting; the WAF, ECS and EKS rules read the attributes that exist.
  The full list is in the [rule catalog](docs/rules.md).
- **Operators are stricter:** `equals` does not coerce, `is_true` reads `"false"` as false, comparisons take numeric strings and refuse booleans, `contains` with a non-string argument is false instead of a `TypeError`, and a condition nested too deeply is rejected at load time.
- **Plan JSON agrees with HCL about empty blocks:** `None`, `""`, `[]` and `{}` count as absent, `false` and `0` as present.
- **`GCFUNC_HTTP_NO_AUTH` is retitled "HTTP trigger allows plain HTTP"** and lowered to low (the real unauthenticated check is `GCFUNC_PUBLIC_INVOKER`), `WAFV2_*` protection rules moved from rule groups to web ACLs, and `LAMBDA_NO_VPC` is a low isolation note.

#### Formats and behavior

- **Markdown severities are text labels** (`[CRITICAL]`), not emoji shortcodes, and the `text` report has a new layout with a verdict line and a table.
- **`-o` writes the report and says so on stderr,** so stdout stays empty, and a directory or an unwritable path is one `Error:` line and exit 2.
- **`-f json` writes sorted threats.**
- **`threatcode diff` compares ids as multisets,** reports a changed severity or title, and is sorted by severity.
- **`coverage.suppressed` and `coverage.baselined` count findings and attack paths together.**
  The `Using ignore file` line on stderr says how many of each were suppressed, for example `suppressed 2 findings and 1 attack path`, and `ScanResult` has two new integers, `suppressed_paths` and `baselined_paths`, for the paths among them.
- **The core install is smaller,** the version is single-sourced from `threatcode.__version__`, the wheel ships `py.typed`, and Python 3.14 is a declared classifier.
- **The wheel smoke test compares instead of counting:** the packaged rule files must equal the checkout's and the loaded rule ids must equal the ids in the source.
- **Releases are gated on CI,** the release tag is checked against the version in the built wheel, and CI runs on every pull request with a matrix of Python 3.10 to 3.14 on Linux plus one macOS and one Windows job.
- **The GitHub Action no longer ends with `|| true`.**
  It captures the exit code, fails the job on exit 2 at once and on exit 1 after the report is written and uploaded, handles paths with spaces, and its SARIF upload is pinned to a commit that exists.
  The install wording stays at the Git URL until PyPI returns 200.
- **Provider defaults that a plan materialises** (for example an EKS cluster's public endpoint) are applied to Terraform HCL and CloudFormation input only, never to a plan or a design.
- **Loaded rules are immutable** and the built-in rules are parsed once per process.

#### The text report

- **The terminal report never cuts a name.**
  The RESOURCE, RULE and FINDING cells used to end in `...` or lose their middle (`aws_in...ce.app[0]`), so rows could not be told apart and a rule id could not be pasted into `.threatcodeignore`.
  A cell wider than its column wraps after a dot or a slash, so every resource address, rule id, file and line is printed whole at any width from 40 columns up.
  A technique list ends in a count (`T1548,T1611,T1105 +2`) instead of cutting an id in half, and a column that no finding fills is left out.
- **Each finding is a block that reads the same way every time.**
  The first line is the severity, the resource, the rule and the attack paths it enables.
  The second is the finding, wrapped with a hanging indent.
  The third, dim, holds the location, the ATT&CK techniques and the STRIDE category in columns that line up from one finding to the next: `tfplan.json:484  T1552.005  EoP`.
  The header names the same columns, and on a terminal too narrow to line them up they flow in the same order.
  A location wraps after its slashes only, and a line number is never left alone at the start of a line.
- **The rule moves under the resource, for the whole table, when the two do not fit side by side.**
  The layout is decided once from the widest cell of each column, so one table never mixes the two shapes.
  A rule id keeps a line to itself before it is wrapped, and the severity stays with its rule id when a line wraps.
- **The heading reconciles with the rows.**
  `Findings (30, 23 rows after grouping)` says that findings with one root cause on one resource share an entry, and the entry lists the other rules in full on an `also` line.
- **A severity changed by context is marked.**
  `HIGH^` was raised from the rule's own severity and `v` was lowered, a key under the findings says so, and the key is set apart by a blank line.
  A finding that enables an attack path carries the number of the path (`P1`, `P1,P2+1`) and sorts first inside its severity band.
  The severity column is as wide as its widest mark, so `CRITICAL^` no longer pushes its row aside.
- **Attack paths say why they exist.**
  The report numbers the paths, gives the target kind, the length, the score (one decimal) and the worst enabling finding in one sentence, counts the equivalent routes through other instances, and lists for each step the findings that enable it by rule id and effective severity, with the port the step uses: `internet -> aws_lb.front on tcp/443: LOW SG_WEB_PORT_OPEN_TO_WORLD`.
  Up to three findings are named per step, then `+N more`, and findings that a filter or a baseline removed are counted as `+N not shown`.
  The path id is labelled `ignore id`, because it is the key a `.threatcodeignore` entry or a baseline uses.
- **The verdict names what a path ends at and how bad the worst one is.**
  `2 attack paths from the internet to private` is now `2 attack paths from the internet to private data, worst high`.
  The verdict is shared with the Markdown report.
- **A scan that failed or fell short never reads as clean.**
  With an input error the verdict says `no result (1 input error; nothing was analysed)` or `incomplete (1 input error); in the rest: ...`, never `no findings`.
  A chart that lost templates reads `incomplete (2 templates not analysed); in the rest: 5 medium, 9 low`, and a chart with nothing else to report reads `incomplete (1 template not analysed); in the rest: nothing found`.
  Gaps that only approximate (a chart rendered without helm) or that describe a module the scan was not asked to read do not change the verdict; the coverage block lists them.
  When a baseline accepted everything it says `no new findings (6 findings and 2 attack paths baselined)`.
  The closing `Scanned ...` line on stderr says `incomplete` when a Helm template was skipped or only approximated, or an error-level gap exists.
- **`--min-severity` says what it hid.**
  The header reads `0 of 12 findings shown`, the coverage block has a `Hidden: 12 findings and 2 attack paths below critical (--min-severity)` line, and the `Scanned` line on stderr repeats it.
  `Set aside` counts findings and attack paths apart.
- **The coverage block names the files no parser recognised:** `Not infrastructure: expected.yml, scanner/trivy-app-image.json`, the first five by name and the rest counted.
  A scanner finding that matched no resource reads `(unmatched)` in the RESOURCE column, where it read `-`.
- **Coverage gaps and input errors are said once.**
  With the text report on standard output stderr keeps one line for the gaps and the last line for the exit code, because the report already lists them; every other format, and `-o`, keeps the full list on stderr.
  A gap that repeats with the same code, file, line and message is listed once (in `coverage.gaps` too), a file's many gaps of one code are one line with a count, and a repeated error is dropped from `coverage.errors`.
  A gap whose message already starts with its file name is not given the file twice.
  The `Scanned ... found ...` line is left out when the text report went to standard output, because the header says the same.
- **Every nonzero exit says why, on the last line of stderr.**
  Exit 2 ends with `Error: scan incomplete (1 input error), exiting 2: <the first error>`.
  Exit 1 ends with `Gate failed: 5 findings and 3 attack paths at or above high (--fail-on high), exiting 1`, counted before `--min-severity` hid anything.
- **Long lines wrap with a hanging indent.**
  On a terminal the width is the terminal's; into a pipe or a log stderr messages stay on one line, so a tool that reads the last line gets all of it.

#### Other reports and the diagram

- **A boundary title leads with what tells crossings apart.**
  `Trust boundary crossing: aws_lb.front (dmz) -> aws_instance.app[0] (private)` is now `dmz > private: to aws_instance.app[0] (tcp/8080)`, with `, unencrypted` or `, unauthenticated` when the input says so.
  A crossing prints its kind in the RULE column (`BOUNDARY_GENERIC_FLOW`, `BOUNDARY_UNENCRYPTED_FLOW`, ...), which is also the id a suppression accepts, and the descriptions say `data flow` and `network flow` where they said `(network_flow)`.
  The title in the JSON report is the new one.
- **Edges and hops are described in words in every report.**
  `network_flow 443`, `iam_binding invokes` and `data_flow returns_content` read `HTTPS 443`, `invokes` and `returns content` in the diagram, the Mermaid charts, the Markdown report and the SARIF code flows (`sends traffic on tcp 8080`, `assumes the role`).
  Markdown "enabled by" lines and the diagram's enabler captions name a boundary finding by its rule (`BOUNDARY_GENERIC_FLOW`) instead of `boundary`.
- **Attack paths are the one emphasised thing on the diagram.**
  The hops of an attack path are thick, glow, and take the color of the worst path over them.
  A flow that crosses a trust boundary keeps the look of its type (blue dashed for traffic, green for data) and carries a zone label, and a reference or an IAM binding that only spans two zones is a thin grey line.
  A hop the graph has no connector for is drawn too.
- **Path numbers are the same everywhere.**
  A path number is an outlined square (`P1`, `P1 P3`, or `P1-P3` for a run) kept off nodes, badges, labels and zone lines, and the legend has an entry for it.
  The diagram, the Markdown report, the terminal report and SARIF number the paths by worst severity, then score, then path id, so two paths that tie no longer swap places between reports.
  The strips shown are the first five of the Markdown list.
- **The diagram labels are readable and unique.**
  One zone label per transition (`DMZ -> PRIVATE x7`, with the connectors in the tooltip), both ends named in every connector tooltip, and two edges between the same nodes drawn as one connector.
  Nodes that share a name take the short type in front (`role.app`, `sg.app`, `ingress/storefront`), a VPC with members in three zones says `aws_vpc.main (internet)`, `(dmz)` and `(private)`, and type captions are 9px in a 176 pixel box and cut in the middle only past 31 characters.
  The ids of one diagram differ from the ids of another: the prefix is a hash of the input name, the resources, the findings and the paths, so two reports in one HTML page no longer collide.
- **A data store's settings are folded into it on the diagram.**
  `aws_s3_bucket_public_access_block` and the encryption configuration were two more cylinders labelled like the bucket.
  Their findings count on the bucket's badge and its tooltip lists them.
- **The legend matches the shapes,** and has four columns with entries for attack path hops, path numbers and boundary crossings.
  Network and delivery components are boxes with a dashed outline, and the internet is an external entity.
- **Attack path strips say everything the path says.**
  The rationale wraps to three lines, each box holds the full address, each hop lists every finding that enables it (up to three, then a count), ATT&CK ids sit under their hop, and arrows say `HTTPS 443`, `assumes`, `invokes` and `can read`.
- **The findings table groups, cuts at a sentence and says where.**
  Findings with a root cause on one resource are one row, the description is the first sentence of the rule's text, and a new Location column gives `file:line`.
  The rows are in the text report's order: worst first, then the findings that enable an attack path, then resource and rule.
  The diagram is at least 968 pixels wide.
- **Frame labels are readable.**
  Labels are drawn above the connectors on a backing and slide along the top of their frame to the first spot no connector crosses.
  The router also moves the port of a framed node, and the vertical run through a column gap, out from under labels and badges.
  A frame with no free spot drops the zone part of its label (`aws_subnet.public_a`) and then characters from the middle, and the full name stays in its tooltip.
  Zone titles are a dark variant of the hue, and a test measures the contrast of every text of the three examples against its background (4.5 to 1).
- **Wide attack paths widen the lanes,** using up to eight columns of the canvas.
- **Mermaid charts run top to bottom** (`flowchart TB`; the aws example is 919 pixels wide where `LR` drew 3213).
  Edges between the same two resources share one arrow with their labels joined, opposite directions share one arrow with a head at each end, and another instance of a counted resource that a path runs through has a dashed red outline.
  A path segment that every address shares is replaced by `...` so long addresses keep their resource name.
  The chart in the Markdown report draws the hops of the attack paths only, and a comment line and a line above it say so.
- **Markdown report details.**
  Shared hops are listed once (`Hops 1 to 4 are the same as in path 1`), sections are ordered by their worst effective severity, headings drop the resource when the title already names it, and group titles start with a capital.
  The severity explanation is one clause (`Medium (base low, raised one level because the data store is tagged ...)`).
- **A web address in Markdown is a code span, not text with an invisible character.**
  The report used to put a zero-width joiner inside `://` to keep GitHub from linking an address, which broke a copied address.
  An address in a code span copies exactly, with trailing punctuation left outside it, in the Markdown report, the diff report and the Markdown in SARIF rule help.
  Mentions and issue references still get the joiner.
- **SARIF and Bitbucket name files from the repository root, wherever the scan was started.**
  The repository root is the git top level above the scan root (`.git` as a directory or a file), so `cd examples && threatcode scan aws-webapp -f sarif` writes `examples/aws-webapp/tfplan.json`, which GitHub can place.
  A scan root in no checkout is a `sarif.paths.unanchored` notification and a file outside the repository is `sarif.paths.outside_repository`; such a file is named by its file name alone, and no absolute path of the machine reaches the report.
  The Bitbucket report mentions files it could not place in `report.details`.
- **A SARIF rule has one severity.**
  A finding whose effective severity differs from its rule's belongs to a variant rule `<id>/<severity>` (`EC2_IMDSV1/high` beside `EC2_IMDSV1`) with the level and `security-severity` of that severity, and the bare id keeps the rule's highest base severity.
  Alerts that context raised or lowered move to the variant id once, and GitHub shows them as new alerts.
  Attack paths follow the same rule (`THREATCODE_ATTACK_PATH` and `THREATCODE_ATTACK_PATH/high`).
- **A SARIF result message is one sentence about the instance** (`EC2 instance metadata service allows IMDSv1 on aws_instance.app[0]`), with the first sentence of the description added for crossings, scanner findings, secrets and model findings; the rest stays in the rule's `fullDescription` and `help`.
  Rule names are made from the id (`CVE-2022-37434`, `K8SNoSeccompProfile`) and the rule id `trivy:trivy:CVE-2022-37434` is `trivy:CVE-2022-37434`.
- **SARIF attack paths are anchored where the fix goes.**
  The result is anchored at the first resource of the path that has a file, a hop with no file (the internet) is shown at the resource it enters, and hop messages name the ports and the enabling rule ids.
- **A SARIF run says what it left out and what it was joined to,** in note-level notifications: `suppressions.applied`, `baseline.applied`, `min_severity.hidden`, one `ingest.source` per scanner result and `llm.ran`.
- **The Navigator layer draws a technique once per path step.**
  The entry step is initial access and a later step takes the tactic that brings the attacker closest to the target; a finding that names its tactic keeps it.
  The gradient has five stops at the five legend colors, and the description counts only the threats that name a technique.
- **Bitbucket: `report.result` follows the gate and annotations are short.**
  The result is `FAILED` when a finding or attack path at or above `--fail-on` remains (model findings never count), so `--fail-on none` is `PASSED`, and an annotation is the resource, the reason for the severity and a mitigation cut at 300 characters.
- **The GitHub Action** lists the formats the CLI advertises in its `format` input (a test keeps the list equal to the registry), names the report file from the format registry (`threatcode-results.mmd` for Mermaid), finds its sticky comment by the marker anywhere in the body, and has a `code-scanning` job that uploads the SARIF of `examples/aws-webapp` on pushes to `main`.
  CI checks that the SARIF the action writes names files from the repository root.

#### Findings, attack paths and paths in reports

- **`K8S_RBAC_SECRETS_READ` is a definitive finding** (confidence 1.0).
  A rule that names its objects with `resourceNames` is a narrow grant and sets neither `has_secrets_read` nor `has_pod_exec`, so the description no longer says the rule cannot tell.
- **An MCP server with no credential in its configuration is not called unauthenticated.**
  The edges carry `authenticated: true` when a header, an `oauth` block or credentials in the URL show a credential, and no flag otherwise, because a client that follows the MCP authorization spec discovers OAuth when it connects.
  A flow whose only open question is that sign-in keeps the confidence of an absence (0.5) and at most the severity of `MCP_REMOTE_NO_AUTH` (low), so a lone `.mcp.json` over https exits 0.
  A server over plain http stays a definite high finding, now classed as information disclosure like `MCP_PLAINTEXT_TRANSPORT`.
  A design input that declares such a flow unauthenticated is believed.
- **An attack path attaches a finding to the one hop it opens.**
  `hops[].enabled_by` lists the security group that admits the internet once, on the first hop; the path's severity, rationale and the findings' `path_ids` are unchanged.
- **Kubernetes findings point at the key they are about.**
  `K8S_PRIVILEGED_CONTAINER` on `examples/k8s-platform/daemonset.yaml` is at line 23, the `privileged: true` of the container that sets it, where nearly every Kubernetes finding was at line 1.
  A finding about something missing points at the object that should hold it, a finding about the whole object points at its `kind:` line, a secret keeps its line, and a manifest with no text keeps the line of its document.
- **A finding names its resource type,** including a secret finding, whose `resource_type` was empty.
- **Paths in a report are relative to the scan root, whatever they point at.**
  A Terraform module in a parent directory (`source = "../modules/net"`) reported its findings with the absolute path of the machine; it is now `../modules/net/main.tf`, so fingerprints and baselines survive a clone elsewhere.
- **A local module directory is in the report once.**
  `modules/vpc` and `module "vpc" { source = "./modules/vpc" }` in its parent read the same files, so scanning the repository listed every resource twice.
  A directory whose every resource another module reads is no longer put in the graph on its own, a `graph.unit_superseded` note says so, and its files are still scanned for secrets.
- **A rule file that names a revoked ATT&CK technique is warned about,** with the technique that replaced it (or the note that a deprecated one has no replacement); the rule still loads.
- **Rule texts name no internal property.**
  `K8S_PRIVILEGED_CONTAINER` no longer sends the reader to `container_findings` and `MCP_UNPINNED_PACKAGE` no longer sends them to `unpinned_reasons`, and a test fails when a built-in rule's title, description or mitigation names a property a parser writes or an edge type.

#### Command line and configuration

- **The version is 1.0.0.**
  `threatcode --version` and the `version` field of a report tell the reworked line from 0.9.1, which stays the release on PyPI until the first release of this line is published.
  `CHANGELOG.md` keeps its Unreleased heading until then, and `docs/releasing.md` says what to move at release time.
- **The config keys are `format` and `rules`,** the names of the `--format` and `--rules` flags.
  `output_format` and `extra_rule_paths` still load and print a notice that names the new spelling, giving both spellings of one key is an error, and an auto-discovered `.threatcode.yml` may set `format` and still cannot set `rules`.
  `docs/configuration.md` has one table of the name each setting has as a flag, an environment variable, a config key, an Action input and a `scan()` argument.
- **`-f matrix` is hidden from `--help` and from the invalid-value error but still accepted.**
  Every use prints `Warning: -f matrix is deprecated, use -f navigator` on stderr, once, even with `-q`; rendering it through the API logs the same on the `threatcode` logger.
  The alias renders the layer of `navigator`, and only the migration page names it.
- **`--format` shows a short `FORMAT` metavar** with the formats and the default in its description, `--max-nodes` and `--max-edges` state their defaults (10,000 and 50,000), and `diff --fail-on-new` takes the same choices as `scan --fail-on`, including `none`.
- **`-f diagram` and `-f navigator` are refused when standard output is a terminal,** before the scan runs, with the `-o file` form to use instead.
- **`--llm` checks for the anthropic SDK before it says anything about sending.**
  Without the SDK it is one exit-2 line that names `pip install 'threatcode[llm]'`, with or without a key; without a key the scan continues with rules only, and the `LLM enrichment enabled: sending ...` line is printed only when a request can be sent.
  `--dry-run` needs neither.
- **The Environment block is one list** shared by the main help and the help of `scan` and `diff`, so `scan --help` lists `THREATCODE_MAX_NODES`, `THREATCODE_MAX_EDGES` and `THREATCODE_DEBUG` too.
- **`threatcode diff` lists findings in the order of the report:** severity, resource address, rule id and id.
  The text format pads the severity and resource columns so every title starts in one column.
- **Rules keep their reading of the input.**
  The `_exposure` pseudo-property in a rule condition reads the exposure the graph decided for the node, `metadata.cwe` and `metadata.cis` are validated at load time, and a Secrets Manager ARN written as `name-*` or `name-??????` names the secret.

#### Documentation

- **The documentation describes the build it ships with.**
  The getting-started walkthrough explains the text report as printed, and the CLI reference, the CI page and the migration page state what the SARIF writer, the Bitbucket report, `-o`, the options after the command and the removed commands do.
  The ATT&CK page explains the Navigator layer as drawn and lists the four `BOUNDARY_*` kinds, and the rule-writing page documents `_exposure` and the MCP agent node.
- **The support matrix has a Coverage gaps section** that lists the gaps a scan can report with what raises each and what to do, including `hcl.default_disabled` and `enrich.unresolved_companion`.
  It also says that an unparseable file that looks like a plan, template or manifest is an input error, and how the multiline secret rule and the templated-file argument behave.
- **A new `CONTRIBUTING.md`** covers setup, the checks, tests, the generated documentation, golden recordings and the changelog.

#### Amazon Bedrock AgentCore

- **A Terraform plan entry without a `type` is read by the type its address names**, in `planned_values`, `resource_changes` and `configuration`, in every plan.
  A security group entry without `type` that opens SSH to the world now raises `SG_UNRESTRICTED_INGRESS`, and the scan exits 1 under the default gate, where 1.0.0 skipped the entry without a word and exited 0; no input of ThreatCode's own test suite changes.
  An entry whose address or type is not text in a plan with AgentCore resources is an unreadable resource, so an agent or a role is never silently absent.
- **The message for an input of no known format lists AgentCore snapshots** among the formats ThreatCode reads.
- **The CloudFormation, plan and Terraform source parsers drop a `_tc` key, and any key whose name starts with `_tc.`, from the input**, so no input can state the derived facts the AgentCore rules read, on a resource of any type; a reference under such a key still makes its dependency edge.
- **A Terraform policy written wholly in literals is evaluated**: a `jsonencode()` of literal values in Terraform source gives the AgentCore rules a known document, so a resource policy open to every principal is reported there as in a template; one that reads a variable, a local, a module output or a data source is still not evaluated.
- **An input without AgentCore resources that holds IAM roles takes slightly longer to scan**, because the trust policies of its roles are checked for the AgentCore service: in CPU time 1.05 to 1.09 times as long on inputs of 2,000 resources and 400 roles, and about 1.15 times (0.03 to 0.04 seconds) on a small one, with the same output.
- **An IAM role the scan could not read is named in a new coverage gap, `agentcore.roles_not_read`**: a role that the resolution budget cut short, a template role whose trust policy is an `Fn::If` between documents that are not the same and one of which may let the AgentCore service in, whose trust policy raised a question that met a limit of the IAM evaluator, whose trust policy is larger than the policy reader reads (such as a value longer than 2,048 characters), or whose trust policy holds a value that combines more `Fn::If` choices than the scan follows, is checked for the AgentCore service in vain, and the gap names it (at most 20 roles by address and the count of the rest), gives the cause with its message, one gap per cause, and says that the AgentCore role rules were not evaluated for it.
  It is reported on an input without AgentCore resources, and on one that is analyzed for another role or an agent for each such role that the analysis does not list as not evaluated itself, so no role is named twice.
  It is a warning, so it leaves the exit code as it is, and it is one more cause of exit 2 under `--strict`; it is never reported when every role was read.
  Only a very large plan has been seen to run the budget out, and the order of its entries then decides which roles are read: a plan of 1.15 MB that lists 1,250 buckets, then 1,250 policies that each read every bucket three times, and last a role that names the service, exits 0 as before and now names the role in the gap; listed first, the role is read and judged.
  The same plan with a role that names the service listed before the fan-out exits 0 as before, judges that role and now names the last one in the gap.
  A CloudFormation role whose trust policy lists the service beside a value of 3,000 characters exited 0 without a word, and now names the role in the gap.
  A limit that leaves the principals readable names the role only when the AgentCore service may be among them, so a Lambda role whose condition holds a value of 3,000 characters is not named; one that leaves the whole document unread names it.
  An agent whose role the resolution budget ran out before it was read is listed as not evaluated with the reason `resolution_truncated`, a coverage error, so the scan exits 2; until this change it was listed with `role_reference_unknown`, a warning, and the scan exited 0.
- **A role a plan reads through a data source is listed as not evaluated wherever an agent runs as it or gains it**, once, with the reason `policy_opaque`, a warning, and the finding `AGENTCORE_ROLE_NOT_EVALUABLE`: the plan holds its trust policy and the policies the plan attaches to it, not what is attached to it elsewhere, so it may reach more than is listed.
  What the plan's own policies grant it stays listed, at most `conditional`, because a policy attached elsewhere may deny it; until this change such a role without a policy in the plan read as reaching nothing, and one with a policy in the plan read as `definite`.
  So a path that would be `definite` through a role the plan creates is `conditional`, and its finding one severity lower, through such a role, such as `AGENTCORE_PATH_SECRETS_READ` at medium instead of high; a path that is `conditional` anyway, such as one through `iam:PassRole`, keeps its severity.
  A plan that failed the default gate (`--fail-on high`) only through such findings now passes it; `--fail-on medium` brings them back, as for every conditional agent path, and the role's row says why.
  The row is a warning, so `--strict` gives 2 for it.
- On python-hcl2 4.x a Terraform scan now reads a value inside jsonencode that is built with a function such as join, and backslash escapes in such values, as 8.x does, so a role whose trust policy builds the AgentCore service principal with join is admitted on every supported python-hcl2.
- In Terraform source, the AgentCore rules now judge a block that a variable default switches off through `count` or `for_each`, also inside a module call switched off that way: each finding keeps its rule's id and severity and counts for `--fail-on`, so such an input can now exit 1, and its description ends with the condition as the file writes it.
- JSON nested deeper than 800 levels, which 1.0.0 read on some Python versions, is now refused with exit 2 on every Python, by the scan, `--ingest`, `--baseline` and `diff`, with the message `nesting is too deep (more than 800 levels)`; a comment in a VS Code `mcp.json` neither causes this refusal nor hides depth.
  Measured on Python 3.12 with `--fail-on none`: a CloudFormation template whose tags nest 900 levels deep, which 1.0.0 scanned with its findings and exit 0 (1 under the default gate), now exits 2 with that message.
  A walked JSON file that reads like a template, carries comments and nests 900 levels deep once they are removed, which 1.0.0 listed as not infrastructure with exit 0, is now an input error with exit 2, with that message.
- **`.threatcode.yml` is read with the merge-key budget of scanned input**, so a merge in a config file means the same on every PyYAML release and a file of a few hundred bytes cannot make merges copy millions of pairs (673 bytes took 8 seconds and 600 MB with PyYAML 6.0.1).
  A file over the budget is a config error and exit 2 before anything is scanned: a discovered `.threatcode.yml` of 17 levels that merge the level before twice (262,142 copied pairs), which 1.0.0 with PyYAML 6.0.4 loaded at once and scanned with exit 0, now ends the scan with exit 2.

### Removed

- **The scanning layer that duplicated Trivy, Grype, Syft and OSV-Scanner.**
  ThreatCode builds threat models and attack paths and does not compete with scanners on breadth.
  The `image`, `vuln`, `db`, `sbom`, `license`, `repo`, `fs` and `secret` commands are gone, so the CLI has two commands, and `scan` loses `--scanners` and `--ignore-unfixed`.
  To scan a repository, clone it and run `threatcode scan <dir>`; to scan an image or a lockfile, run a scanner and pass its result to `--ingest`.
- **The functions and modules behind them:** `scan_secrets`, `scan_vulnerabilities`, `scan_all`, `scan_filesystem`, `scan_repository`, `scan_image`, `LOCKFILE_NAMES`, `cvss_to_severity`, the image scanner (registry client, layer extractor, OS detection, package parsers), the OSV database and OS advisory downloaders, the license scanner, CycloneDX output, the lockfile parser, `SecretFinding`, `VulnerabilityFinding`, `LicenseFinding`, `ScanReport` and `FindingType`.
  The image scanner extracted layers to disk and could be steered into deleting files on the host through whiteouts and symlink chains, and the OSV matcher compared versions with a range model that gave wrong results.
- **`threatcode.ignore`** (`load_ignore_ids`, `apply_ignore`) is replaced by `threatcode.suppressions`.
- **The `property_path` rule operator,** which ignored the key it was written under and which no built-in rule used.
- **Stale files:** the root `threat_model*.svg` renderings, `tests/fixtures/realistic/output/`, `bitbucket/pipe.yml` (a commented-out file that is not a pipe) and `OWASP_AUDIT_REPORT.md`.
- **The following 29 rule ids** were removed because the condition they tested did not describe an attacker's opportunity, tested an attribute that does not exist, or duplicated another rule.
  Each is listed in `deprecated_ids` of its rule file, so a `.threatcodeignore` line that names one warns instead of silently doing nothing.
  AWS: `CLOUDTRAIL_NO_S3_ACCESS_LOGGING`, `CONFIG_NO_AGGREGATION`, `CONFIG_NO_DELIVERY_CHANNEL`, `DYNAMODB_NO_AUTOSCALING`, `EC2_NO_MONITORING`, `EKS_NO_FARGATE_LOGGING`, `EKS_PUBLIC_NODE_GROUP`, `EKS_UNENCRYPTED_NODE_AMI`, `IAM_NO_MFA`, `KMS_NO_DELETION_PROTECTION`, `KMS_WILDCARD_POLICY` (merged into `KMS_KEY_EXPOSED`), `LAMBDA_NO_DLQ`, `SM_NO_RESOURCE_POLICY`, `SQS_NO_DLQ` and `SSM_STANDARD_TIER_SECRET`.
  Azure: `AZURE_SQL_NO_ENCRYPTION`, `AZURE_SQL_PUBLIC_ACCESS` (use `MSSQL_NO_TDE` and `MSSQL_PUBLIC_ACCESS`), `AZURE_VM_NO_EXTENSIONS`, `COSMOS_NO_ANALYTICAL_STORAGE`, `FUNC_HTTP_V1` and `KEYVAULT_NO_SOFT_DELETE` (use `KEYVAULT_SHORT_SOFT_DELETE_RETENTION`).
  GCP: `BQ_NO_LOCATION`, `PUBSUB_NO_DEAD_LETTER` and `PUBSUB_NO_RETENTION`.
  Kubernetes: `K8S_NO_LIVENESS_PROBE`, `K8S_NO_PDB`, `K8S_NO_READINESS_PROBE` and `K8S_NO_RESOURCE_QUOTAS`.
  Docker: `DOCKER_EXPOSED_PRIVILEGED_PORT`.

### Fixed

- **A parse failure no longer produces a report that looks clean.**
  The failing file is named in `coverage.errors` and on stderr, and the scan exits 2.
- **Terraform state was scanned as an empty plan.**
  `terraform show -json` without a plan file prints state, so a CI gate built from the documentation reported `Scanned 0 resources` and passed forever.
  State JSON and destroy-only plans now fail with the command that fixes them.
- **A scan of a repository that only used modules reported a clean pass,** because `module`, `data`, `variable` and `locals` blocks were ignored.
- **Absence rules fired on every CloudFormation resource and value rules never fired on CloudFormation,** because the rules read Terraform attribute names that a template does not have.
  38 false findings disappear from the three realistic templates and the public bucket, public database and wildcard policy of a template are found.
- **Rules that read inside nested blocks never matched real Terraform shapes** (`CLOUDSQL_*`, `APPSVC_OLD_TLS`, `WAF_*`, `CLOUDRUN_*` and more), and `K8S_NO_PSA_LABELS` fired on every namespace because the label key contains dots.
- **False positives on hardened input:** the pod-level `seccompProfile`, a default-deny NetworkPolicy, a ServiceAccount that disables token mounting, multi-stage Dockerfiles, lowercase instructions and heredocs are all read correctly.
  A hardened Kubernetes workload, Dockerfile and MCP config scan with no rule finding.
- **Multi-document Kubernetes manifests were skipped** because YAML was loaded with `safe_load`; YAML is now read with `safe_load_all`.
- **A duplicate resource address no longer overwrites the first resource;** later ones are kept as `<address>#2` with a warning.
- **Edge order changed between runs** because dependencies were deduplicated through a set.
- **A crash inside a parser was reported as "Cannot detect format";** it is now `<parser> parser failed on <file>` with the original exception attached.
- **Files with a byte order mark** failed with `Unexpected UTF-8 BOM` or broke the first Dockerfile instruction.
- **A few short lines could hang the scan, exhaust memory or crash it:** locals that double at every level, a chain of 100 locals, `dynamic` blocks nested inside each other, and a file nested too deeply.
  They finish in under a second, and a value past a limit is `Unknown` with a warning that names the limit.
- **The Helm fallback renderer** crashed on the `helm create` scaffold, dropped templates in subdirectories and subcharts, and ran after a failing `helm` with only a debug message.
- **Secret findings:** line numbers no longer shift on a form feed, UTF-16 files are decoded, and a keyword prefilter that was case-sensitive no longer skips `MasterUserPassword`.
- **`mypy` passes on `engine/llm/client.py`** with the installed Anthropic SDK.
- **Suppression notices:** line numbers no longer shift on a form feed, and CRLF files and files with a byte order mark read like plain ones.
- **Attack paths honor `--baseline`, `--write-baseline` and `.threatcodeignore` in `threatcode scan`.**
  Before, an attack path gated the exit code but nothing could set a known one aside: `threatcode scan infra/ --write-baseline base.json` followed by `threatcode scan infra/ --baseline base.json` removed every finding and still exited 1 on the same attack paths.
  The baseline now records the id of every attack path beside the fingerprints, `--baseline` removes the paths it lists from the report and the gate, and a new path still fails the gate.
  A `.threatcodeignore` entry that names an attack path id suppresses that path, with `resource=` narrowing it to a path that crosses a matching resource.
  The suppression of paths and findings happens before the gate, so a fully suppressed scan exits 0.
- **Scanner findings that ThreatCode already reports are dropped.**
  With `--ingest`, a scanner secret at the file and line of a native secret finding, or a scanner misconfiguration at the file and line of a native rule finding, was reported twice.
  The scanner finding is now dropped, the native finding lists the tool in `metadata.corroborated_by`, the dropped finding is counted in the `duplicates` of its entry in the report's `ingest` list, and an `ingest.duplicate` info diagnostic names it in the graph diagnostics.
  Attack path hops and findings that referred to the dropped finding now refer to the native one, so no `enabled_by` entry names a finding the report no longer holds.
  Vulnerabilities have no native counterpart and are never dropped.
  The match is by file and line only, so a scanner misconfiguration on the first line of a resource is dropped whenever ThreatCode has a rule finding on that resource.
- **A removed-rule warning for user rule files.**
  An ignore entry that names a rule listed in the `deprecated_ids` of a rule file passed with `--rules` now gets the "removed or renamed" warning, as it already did for the built-in rule files.
- **Rule findings carry their rule's confidence** (definitive 1.0, heuristic 0.7, absence 0.5) **and root cause.**
  Before, every finding reported confidence 1.0 and no finding was grouped by root cause, so the SARIF precision of a heuristic or absence rule was always high.
- **A Dockerfile word or a Helm string of several megabytes** no longer takes memory in proportion to 150 bytes per character.
  One five megabyte word peaked at 1.5 GB and now peaks at 69 MB, and the findings are identical.

#### Input errors and parsing

- **A file that fails to parse is an input error wherever it sits.**
  A Terraform file that could not be parsed exited 2 when named on the command line and 0 when it sat in a directory next to a file that parsed, so `threatcode scan infra/` could report 227 failed files and still pass.
  Both cases list the failure under the coverage errors once, add "incomplete: N input errors" to the closing line, and exit 2.
- **A truncated plan fails the scan.**
  A `plan.json`, `tfplan.json`, `*.tfplan.json` or `plan-*.json` that is not valid JSON, and any JSON or YAML file whose first lines read as a Terraform plan, a CloudFormation template or a Kubernetes manifest, is a parse failure, so a half-written `terraform show -json` in CI exits 2.
  Template delimiters (`{{ .Values.x }}`) and files that say nothing about infrastructure still count as not infrastructure.
- A directory whose only resource file fails to parse reports that failure, and "1 input was parsed" appears only when a scan finds no resources and nothing failed.
- **A Rain module says what it is.**
  A CloudFormation resource of type `!Rain::Module <path>` reads "Rain module not expanded (run rain pkg to expand it)" and marks the template incomplete, where it was skipped with "Type must be a string, not a dict".
- **Valid Terraform that python-hcl2 rejected now parses.**
  python-hcl2 4.x rejected an object element whose value is an operator expression, a conditional that breaks its line before `?` inside nested parentheses, and a `\r\n` inside a block comment; 8.x rejected a traversal that continues on the next line.
  A file that fails is retried with its layout normalized, and if the retry fails too the error names the line of the original text and, under 4.x, the command that upgrades python-hcl2.
  On cloud-foundation-fabric under 4.3.5, 90 failing files now parse, and 3026 resources with 29 findings became 5088 resources with 41 findings.
- **python-hcl2 4.x keeps the parentheses of a grouped expression.**
  4.x returns `a && (b || c)` as `a && b || c`, which changes what a `count` or a condition evaluates to; terraform-aws-vpc modelled 1758 resources under 4.x and 1686 under 8.x.
  Grouping parentheses now travel through 4.x as a marker call, and 4.x and 8.x agree on the nodes, properties, findings and gaps of cloud-foundation-fabric, terraform-aws-eks, terraform-aws-vpc and terraform-aws-eks-blueprints.
  The dependency range stays `>=4.3,<9`.
- Terraform text is parsed once per run.
  The parser keeps the data of recent texts (8 million characters, oldest dropped first), so cloud-foundation-fabric takes 11 seconds where it took 27 and terraform-aws-vpc takes 1.7 where it took 5.8, with the same findings.
- A Terraform plan, a CloudFormation template and a Kubernetes manifest are read from disk once, so a file that changes between two reads can no longer misalign line numbers.
- **A variable default that switches a resource off no longer hides a missing companion.**
  `aws_flow_log` with `count = var.enable ? 1 : 0` and `default = false` was kept as present, so `VPC_NO_FLOW_LOGS` never fired; terraform-aws-vpc now reports it for 10 VPCs.
  A count of 0 or an empty `for_each` drops the resource wherever the value comes from.
  In a followed module the default is the value and the drop gets an info note.
  In the module you scan itself, a value from `-var`, `-var-file` or `TF_VAR_*` could replace the default, so the drop also produces one `hcl.default_disabled` warning per module and `--strict` fails on it; a value in `terraform.tfvars` or `*.auto.tfvars` settles the question.
  A default that enables the resource keeps it and flags `count_from_default` in its meta.
- **A Helm chart with an unvendored library dependency says why its workloads are missing.**
  A Bitnami chart lists the `common` library chart as a dependency and a fresh checkout has no `charts/common`, so every `include "common.names.fullname"` rendered invalid YAML and the scan ended with "Verdict: no findings".
  The gap now names the includes that no chart defines and says "dependency common is not vendored in charts/", with `helm dependency build` or installing helm as the fix, and the parse is marked `incomplete`.
  A dependency present in `charts/` or turned off by its `condition` is not reported.
- **Unresolved Helm names read as words:** `kubernetes_service.unresolved-namespace.unresolved-svc`, and `unresolved-svc-1` for a second unresolved document of the template.
- A CloudFormation `AWS::WAFv2::RuleGroup` reads like the web ACL: `Rules` becomes `rule` and `VisibilityConfig` becomes the `visibility_config` block.
- **A lone surrogate in a JSON input that a parser claims is an input error**, such as a `\ud800` escape in a CloudFormation template, a plan or a `.tf.json` file, also one of a Terraform module, with the report written and exit code 2.
  Where the surrogate sat in a resource's address or name, 1.0.0 crashed with "unexpected UnicodeEncodeError", exit 2 and no report.
  Where it sat in a value, 1.0.0 scanned the file and exited 0 (1 when a finding failed the gate), and the scan now exits 2.
  In a policy given as a JSON string, a lone surrogate makes the document unreadable to the AgentCore analysis, which lists the role as not evaluated (`policy_unreadable`) and ends the scan with exit 2.
  A file that no parser claims is passed over as in 1.0.0.
- **A walked AgentCore snapshot is never read past ThreatCode's 50 MB limit of one file**, whatever the file is called: the check for a snapshot comes before the exemption of plan file names, so a file over the limit that begins like a snapshot is the gap `discovery.snapshot_too_large`, and the read itself stops at the limit when the file grew after the walk.
  Such a file named `plan.json` was an input error on 1.0.0 (exit 2, "exceeding the 50 MB limit") and now leaves the exit code to the rest of the scan (0 beside a clean Dockerfile, 2 with `--strict`); under another name 1.0.0 listed it as not infrastructure code and exited 0, and the gap now names it.
#### Findings and attack paths

- **One companion resource with a target the scan cannot resolve no longer silences findings across the whole scan.**
  A `SecurityGroupIngress` with `GroupId: !Ref Param`, an `aws_security_group_rule` with `security_group_id = var.x` or an encryption configuration with `bucket = var.x` turned the facts of every possible parent Unknown, so `SG_UNRESTRICTED_INGRESS` and `S3_NO_ENCRYPTION` disappeared from every resource with no gap to say so.
  On `aws-cloudformation-templates` that removed every `SG_*` finding; it now reports 76 `SG_UNRESTRICTED_INGRESS` and 29 `SG_WEB_PORT_OPEN_TO_WORLD`.
  A world-open rule the scan can read still fires next to an unresolved rule resource, an unresolved companion makes facts Unknown only for the parents of its own input, and a `Ref` or `Fn::GetAtt` that names a parameter or an `Fn::ImportValue` can only name something outside its template, so it records no gap.
  Each remaining case is a warning-level coverage gap, `enrich.unresolved_companion`, printed on stderr even with `--quiet`, listed in the report and counted by `--strict`.
- **A CloudFormation `Ref` to a logical id of the same template now joins its resource.**
  A standalone `AWS::EC2::SecurityGroupIngress` that pointed at a security group of its own template never joined it.
  References resolve inside their own input, and the same unresolved expression on a parent and a companion links them in one input and one module.
- **`SECRET_PRIVATE_KEY` needs a whole key.**
  The rule matched the header alone, so a comment that names it was a critical finding: 111 of the secret findings across the Bitnami charts, and `threatcode scan bitnami/nginx` exited 1.
  It now matches a header, a base64 body of at least 43 characters and a footer, in YAML literals, JSON strings, heredocs, one-line forms and encrypted or PGP blocks, and reports the line of the header.
  A commented-out complete key is still a key.
- **A shell variable or template code is no longer a hardcoded secret.**
  A generic value made of shell expansions (`"$MONGODB_ROOT_PASSWORD"`) is where a secret is read from, and a generic match inside a Helm `{{ }}` action is template code.
  A bcrypt hash, a literal next to an expansion and a literal outside any action are still reported.
- **Kubernetes objects are no longer linked across alternate copies of an application.**
  A repository with raw manifests, a Kustomize base, a rendered release and a Helm chart defines the same Service and Deployment four times, and `microservices-demo` showed 16 `frontend-external` boundary findings where 4 exist.
  Two inputs that define the same kind, namespace and name are alternates and nothing links across them; a name resolves to the copy in its own input, else to a single copy in a non-alternate input.
- **An attack path through CloudFront to a bucket read with an access control is no longer raised.**
  A bucket read through `origin_access_control_id` or an origin access identity is reached only by the distribution, so the edge, the high boundary finding on it and the severity raise it caused are gone.
  A bucket that is also public keeps its own `internet -> bucket` edge, and an origin with no access control is still an edge.
- **A `*` resource in an IAM statement reaches the nodes of the role's own input only,** where it reached every bucket of the other 400 templates of a repository.
  An ARN with a literal part (`arn:aws:s3:::acme-logs-*`) still names its targets in any input.
- **The last hop of an attack path is enabled only by a finding that gives access to the store.**
  `S3_NO_ENCRYPTION` (low) was named as what made a route to a bucket an attack path and `RDS_NO_ENCRYPTION` raised a path to a database by two levels.
  An exposure, a credential in the code, a scanner finding and a weakness of authentication or privilege still enable it, and the hops before the target are unchanged.
- **The attack path rationale shows the severity the report lists:** `(low, raised to medium)` when context changed it, where it said `(medium)` for a finding the report lists as low.
- **A companion's value is no longer erased by the computed marker of the inline setting.**
  A real plan prints the deprecated inline settings of an `aws_s3_bucket` as unknown, which beat the companion in the merge, so a bucket with an AES256, suspended-versioning or public-read-ACL resource never reported `S3_NO_ENCRYPTION`, `S3_NO_VERSIONING` or `S3_PUBLIC_ACCESS`.
  The companion's value stands, queue, topic and key policies follow the same rule, and an empty `logging` list is no longer read as logging enabled.

#### Reports and the command line

- **The header names what was scanned in every format:** `ThreatCode scan of examples/aws-webapp` rather than `.`, in the JSON `input_file`, the Markdown `Input` line, the SVG title, the Navigator description and the error of an empty directory.
- **The README and the getting-started page ran the first command only from a clone.**
  `examples/` is not in the pip package, so `threatcode scan examples/aws-webapp` failed after the documented install; both pages now clone the repository first, and a test fails when the first demo scan comes before the clone.
- **Six pages described attack paths as outside suppressions and baselines,** which stopped being true; they now describe what `--write-baseline`, `--baseline` and `.threatcodeignore` do with paths, and a test baselines the demo stack and checks the exit code both ways.
- **A scan of paths on different Windows drives works.**
  `threatcode scan C:\app D:\infra` used to stop with "the paths are on different drives".
  The scan root is now the current directory and paths under it are relative to it.
  A path on another drive is named by the drive and its place under the inputs on that drive (`D/net/main.tf`), never by an absolute path, so two files of one name stay apart in SARIF and the fingerprints do not change with the checkout.
  SARIF and Bitbucket still say such a file is outside the repository root (`AnalysisResult.other_drives`).
- **A scan no longer stops when no home directory can be determined** (on Windows, neither `USERPROFILE` nor `HOMEDRIVE` and `HOMEPATH` set); the search for a configuration file leaves the home directory out instead.
- **On Windows, SARIF and Bitbucket locations keep their directory.**
  A path with a drive letter was taken for one made on another machine and cut to its file name, so every location read `main.tf`; it is now made relative to the repository like any other path.
- **Source paths use forward slashes on Windows** in resources, parser outputs and diagnostics, so the library and the golden recordings no longer carry `D:\a\repo\main.tf`.
- **A rule path in a config that starts at a root (`/rules/a.yml`) is used as written on Windows** instead of being joined to the config directory.
- **A Helm chart with CRLF line endings renders as it does with LF.**
  A chart checked out on Windows with `core.autocrlf` carried its carriage returns into the rendered text and the placeholder tokens; the built-in renderer now reads chart files with `\r\n` as `\n`.
- **`-o` and the generated files are written with LF on Windows,** where text mode wrote CRLF, so a report has the same bytes on every platform.
  A `.gitattributes` file makes a Windows checkout use LF for the fixtures too.
- **The generated options table listed `--version` twice,** and a test fails when any option table repeats an option.
- **The `allow_local_network` error names all three allowed providers.**
- **The pre-commit example pinned `v0.9.1`, a release that predates the hook;** it and the CI page say `main` until the first release of this line is tagged.
- **`--fail-on none -f bitbucket` is reported PASSED,** and the duplicate-id warning of `threatcode.scan()` also runs on the command line.
- **A Bitbucket mention of the form `@{...}` is defused in Markdown** like `@name`, so a file named `@{557058:abc}.yaml` no longer mentions an account.
- **A character that XML forbids, such as a form feed in a logical id, made the SVG diagram unparseable**; it is replaced.
- **`-f sarif` built each rule's text for every finding**, so its time grew with the square of the findings: 20, 40 and 300 copies of an agent took 0.76 s, 3.8 s and over 10 minutes, and now take 0.55 s, 0.82 s and 4.0 s, with the same output.
- **A grouped node's tooltip in the diagram listed every threat**, 1.8 MB of SVG at 300 copies of an agent; it lists 12 and says how many more there are.
- **A lone surrogate in a SARIF report** is written as U+FFFD with a `sarif.surrogate_replaced` notification instead of raising an error.

#### Build, packaging and tests

- **`make lint` and CI checked only `src/` and `tests/`;** both run `ruff check .` and `ruff format --check .` now.
- **`make clean` left `src/threatcode.egg-info` behind.**
- **The source distribution could not run its tests.**
  A new `MANIFEST.in` ships the tests with their fixtures and the documentation, examples and scripts they read, and the CI package job checks the archive; the suite expects a git checkout, so run `git init` in an unpacked sdist first.
- **`tomli` is a development dependency;** the package never reads TOML, but it was installed for every Python 3.10 user.
- **`pytest-xdist` is a development dependency, and CI runs the suite in two passes.**
  The first spreads the tests over every core, one worker per test file, and leaves out the tests marked `wall_clock`.
  The second runs those alone in one process: they assert a duration, a CPU-time ratio or a peak memory, which a busy neighbour can fail.
  `tests/serial_timing.py` names them and `tests/test_serial_timing.py` fails a test module that measures time or memory and is not named.
  Hypothesis no longer fails an example for taking over 200 ms.
  `make test` runs both passes with coverage.
- **`scripts/check_golden_scope.py` called a deleted recording out of scope** when its globs were given unquoted, because the shell expanded them; its help and `CONTRIBUTING.md` say to quote them.
- **Fixture paths in tests no longer depend on the working directory** (the Dockerfile parser and rule tests, and the Kubernetes parser tests).
- **The test suite passes on Windows.**
  The hostile-input harness read the memory of its child process with the Unix-only `resource` module, parametrized tests used strings of 200,000 characters as their ids (pytest keeps the id of the running test in an environment variable, which Windows limits to 32,767 characters, and a test fails if any id passes 1,000), and some tests wrote POSIX paths and file names that Windows does not accept.
- **A permanently skipped test is gone,** and a test fails if an `expected.yml` entry is marked pending.

#### Amazon Bedrock AgentCore

These fixed the AgentCore analysis as it stood before it was ported onto 1.0.0; none of it was released before.

- **The collector reads IAM's answer for a managed policy that does not exist as absent**: `GetPolicy` and `GetPolicyVersion` took `NoSuchEntityException`, the name of the error in botocore's model, for the code of a policy that does not exist, while IAM sends `NoSuchEntity`, the code that shape gives, so such an answer was a failed read and made the snapshot incomplete; it is now absent, and the test that holds the absent codes to the models compares the codes AWS sends.
- **A value of which a part was not collected is filed as not collected**: a policy value that mixed a part a read of the account did not return with a part unknown for another reason, such as the budget of the resolver, was filed as an opaque policy, a reason that places it outside the input, and the record of a permissions boundary that names a policy whose document was not collected, of the policy that stands for a role's policies that were not collected, and of the rest of a list of attached policies did not say that it was not collected.
  Such a value is now filed as not collected, with what was not collected, so the scan is incomplete and ends with exit code 2.
  A document that states what AWS refuses and of which a part was not collected no longer makes the role assembly raise an error.
  Today's snapshots give every unknown part of a withheld value the same reason, so a scan of a snapshot meets neither the mixed value nor the refused document; no recorded output of the fixtures changes.
- **A reference under `Fn::If` names a resource only when every branch that sets it names that resource**: a runtime endpoint whose `AgentRuntimeId` was `Fn::If [Cond, !Ref RuntimeA, !ImportValue other]`, or whose other branch was a parameter or a literal ARN, was read as RuntimeA's endpoint, although the other branch may name a runtime outside the template.
  So a resource policy with the principal `*` on that endpoint was reported as allowing every principal on a SigV4 runtime, and an inbound auth was taken from a runtime the endpoint may not belong to; the same held for every reference fact, such as a role, a gateway, a policy engine or the resource a policy is attached to.
  Such a reference is now unknown, as is one whose other branch could not be read; a branch that is `AWS::NoValue` still leaves the reference of the other branch.
  A rule that reads such a reference is then silent, as it is on a reference that is a parameter: a resource policy with the principal `*` attached that way gets no `AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL`, the report does not say that the rule could not decide, and the unknown reference does not change the exit code (see "The single-resource rules" in `docs/agentcore.md`).
  No recorded output of the fixtures changes.
- **A resource policy the input does not show is no longer read as no policy**: the policy argument of a bucket or a secret that is unknown is a policy that may deny, so the path to the resource is conditional and names the policy.
  That holds for a value the plan leaves unknown on a resource that exists already (its ARN or id is known), as in a plan over deployed infrastructure or a snapshot, and for one the collector did not collect; before, such a value was read as no policy and a Deny in it could not make a path conditional.
  Only a position the input shows to be empty is no policy: an argument that is not set or is empty text, and the argument the provider computes on a resource the plan creates when the configuration does not assign it, which has no policy but what the input attaches elsewhere.
  No recorded output of the fixtures changes.
- **A Deny of `s3:DeleteObjectVersion` no longer removes a delete path**: a template states what is to be deployed, not a bucket's history, so no input shows that a bucket was never versioned, and such a Deny makes the delete conditional under `versioned-bucket-s3-deleteobjectversion` and names the Deny.
- **A resource name over the 2048-character cap is compared as one within it**, instead of matching any name, and a value over the cap names no resource, as no AWS resource name is that long; finding what a value may name reads it in at most 32 window lengths, so a long value no longer stalls a scan.
- **AgentCore role-level findings no longer cite an update as definite without `iam:PassRole` on every role**: `UpdateAgentRuntime` and `UpdateGateway` count for certain on a role-level finding only when the role holds `iam:PassRole` for certain on every role, on each role of the input and on any role it does not name, and no Deny or permissions boundary takes it from a role of the input.
  Otherwise the finding is conditional and names the open point, cites the `iam:PassRole` statement beside the grant where one allows it on some roles, and names each Deny that takes it from a role of the input.
  Among equally sure actions the finding cites one that needs no second permission.
- **`control.self_modify` no longer counts `DeleteMemory`**: deleting a memory removes no control around the agent; it stays under `control.tamper`.
- **`memory.read` no longer counts `ListSessions` or `ListActors`**: they return the identifiers of sessions and actors and the time a session was created, not what was said or stored, so a role that holds only them raises no finding; the caveats of the capability say so.
- **An ARN followed by `/*` gives no reach on a kind whose identifier holds no slash**: for a memory, a gateway, a policy engine, a policy, a code interpreter, a browser, a harness, a payment manager and a credential provider, the vendored CloudFormation schema rules out a `/` in the identifier, so the ARN followed by `/` and anything can name only what lies under the resource.
  In IAM such a pattern does not match the resource itself, so the scanner reports no reach for it.
  A kind whose identifier has no such pattern in the schemas, such as a table or a secret, keeps the wildcard rule.
- **Role-level findings say who runs as the role**: the description names the agents that run as the role and, apart from them, those that act as it through hops, with every hop in order, each with its capability and what it uses.
  `metadata.agents` lists both kinds, and `metadata.agents_through_a_hop` lists the second kind, per agent, with its ordered `hops`, each naming what it uses (`on` a runtime or a code interpreter, or `by` the role that assumes, for `sts.assume`).
- **An agent's own resources, named by text**: besides the nodes its properties refer to, a resource is the agent's own when a literal value in one of two places names it.
  The places are a value of the agent's environment variables, and the container URI in the property that states its artifact, which names the repository it pulls from, also the CDK assets repository named by a literal ARN.
  A value names a resource only when it is exactly the name the resource's ARN is built from and no other resource of that kind states that name or could have it, because its name has a part the input does not state (a parameter, `${AWS::StackName}`, a value known after apply) or because it has no name at all.
  A tag, another setting, a description, the Region of a plan, an empty value, a number and the words `true`, `false`, `yes`, `no`, `on`, `off`, `null` and `none` name nothing, so they no longer hide a path.
  Reach to such a resource goes to the blast radius and not into an agent path, and the row says why: `own_named_by` in the JSON lists the environment variable by name or the container URI, and the Markdown report says it in the Finding cell.
  A value that equals a resource's name is read as naming it even when the input means something else by it.
  The name of a secret is the one its ARN is built from before the characters AWS adds, and that of a credential provider is the last part of its ARN, so a value equal to either names it.
  A value that is the same template parameter, pseudo parameter or attribute reference as a resource's name is the same text for certain and names the resource; two different parameters name nothing, and a Terraform plan, which records references and not text, names nothing so.
  Where a value equals the name, id or ARN of a resource and another resource could carry the same text, whose resource it is cannot be told: neither the target that such a rival keeps a value from naming nor the rival is reported definitely as not its own, but each at conditional certainty at most, under the new assumption kind `not_own`, and a blast-radius row of such a target carries `own_undetermined`.
  The same holds, in a snapshot, where an agent's environment variables, one of their values or its container URI were not collected, or a value was withheld while the identifiers of a resource it could name were not all collected: the path to such a resource is conditional at most, under `not_own`, with a sentence that says what was not collected.
  Where no resource of a kind states the text of a literal value, a resource of that kind whose name the input does not state (a parameter, `${AWS::StackName}`, a value known only after apply, or none, which AWS then makes) and could be that text, by the kind's vendored name pattern and the known parts of its name, is not known to be the agent's own either: its paths are conditional at most, under `not_own`, with a sentence that names the variable or the container URI and never the value; a value the pattern refuses, such as `alpha-one` for a memory, leaves the resource not its own for certain.
  The same holds the other way round, for a value of an agent that the input does not state (a template parameter, a value imported with `Fn::ImportValue`, a value a plan knows only after apply, or one built by `Fn::Sub`, `Fn::Join` or `Fn::If` with such a part or from pseudo parameters, which count as what they can be): a resource whose name, stated or not, could be that value by its kind's name pattern, or whose stated id or ARN could be it, is no longer reported definitely as not the agent's own; before, such a value named nothing, and the agent's own repository and memory were definite paths.
  Every reason the scan gives for a part it does not know now counts as a value the input does not state, by construction, except what a snapshot did not collect: a value looked up with `Fn::FindInMap`, a dynamic reference (`{{resolve:...}}`), a transform, an intrinsic function the scan does not evaluate and every other reason, which before named nothing and left a resource it could be a definite path that is not the agent's own.
  A value that reads another resource is one the input does not state for the part it reads, unless it is, as a whole, one template reference to the ARN or the id of a resource (or, in a container URI, a repository part that is one reference to a repository's URI), which names that resource and settles the value as before, or one reference to a resource's name, which is that name: a reference to an attribute that is no identifier, such as the value of a `random_id` or the output of a custom resource, a `Ref` whose return the vendored identity table does not say (a custom resource, a queue, a topic, a parameter store entry), a reference with text beside it, such as `${Logs}-logs`, and in a Terraform plan any value known only after apply, whatever it reads, because the plan records what an expression refers to and not its text.
  A value that is one reference to the name of a resource (`X: !Ref Table`, where a table's `Ref` is its name), and a repository part of a container URI that is one reference to a repository's name, name that resource by the reference and are that name for every other resource: a name the input states is compared as that text, and a name it does not state, or one AWS makes, is a value the input does not state; before, such a reference settled the value, so `TableName: !Ref P` with `X: !Ref Table` left a bucket named `beta-two` a definite path that is not the agent's own, and beside a table and a bucket both named `beta-two` the bucket was not named as `X: beta-two` names it.
  After a host the scan does not evaluate, as in the URI CDK writes with `Fn::Select`, such a repository part could pull from a repository of that name, or of a name that ends in `/` and that name, and from no other; before, any repository whose name holds a `/` was of undetermined owner.
  A reference in the container URI with text beside it, such as `${Repo}` in `<host>/team/${Repo}:latest`, no longer makes the repository it reads the agent's own, since the URI pulls from `team/<Repo's name>`, and a plan that knows the URI as text decides by the text; a reference that is, as a whole, the repository part, and one inside a value whose text the input does not show, such as a plan's value known only after apply, still make it the agent's own.
  The same expression on both sides, the same references with the same text around them, still names the resource whose name it is.
  So it is for the whole map of environment variables where the input does not state it as a whole (a map a plan knows only after apply and the configuration sets, one a plan without unknown marks leaves out, one a transform writes), any variable of which could hold any value; a map known only after apply that the configuration does not set is the provider's default and names nothing.
  A value that is one of several (`Fn::If`) is compared option by option: a resource that every option names is the agent's own, one that some option names and not every one is conditional at most, under a `not_own` assumption that says it is named only under a condition, and an option that is text or that the input does not state leaves undetermined what such a value would; before, an `Fn::If` of stated options named nothing, so two literal URIs, one of them the agent's own repository, gave a definite image-pull path that is not its own.
  So is a choice at any level of the map of environment variables, each option of a choice of whole maps compared as a map is, whichever variable names the resource; before, `EnvironmentVariables: !If [C, {X: beta-two}, !Ref AWS::NoValue]` named nothing, and a bucket named `beta-two` was a definite path that is not the agent's own.
  Where several values of an agent that the input does not state could be an identifier of one resource, its `not_own` sentence names every one of them, in the order of the variables' names, the map and the container URI last, with at most four more variables by name and then how many more; before, it named the first value only.
  A container URI whose host and repository part are stated names its repository whatever its tag or digest, which may be a parameter: that repository is the agent's own (before, such a URI named nothing and the repository was a definite path that is not its own).
  A value that is, as a whole, a Region code of the partition, `${AWS::Region}` or `${AWS::AccountId}`, and that no resource of the input states, as text or as the same pseudo parameter, is taken to be a Region or an account and leaves nothing undetermined; a resource that states it is named by it as by any other value, so a bucket called `us-east-1` is the own resource of an agent whose `BUCKET` holds `us-east-1`.
  The names of resources are read in the dialect of the input, so a property that one dialect has and the other does not, such as the `name` of an `aws_iam_policy`, is never read as a name of the other, and no name of a snapshot's resource is read from a property its converter never writes.
- **A call through a gateway with an enforcing policy engine is conditional**: Cedar is not evaluated, so a `gateway.invoke` hop is definite only when the gateway has no policy engine, the engine only logs, or every policy of the engine is in the input, permits everything and is itself enforced (`ACTIVE` or no mode set).
  In a Terraform plan such a hop is always conditional, because the provider has no argument for a policy's mode.
- **A grant that works only when a service makes the call is set aside**: an Allow that requires `aws:CalledVia`, `aws:CalledViaFirst` or `aws:CalledViaLast` with a positive string operator gives a call the agent makes directly nothing, so no finding rests on it and another statement that gives the same reach is cited.
  A call the named service makes on the agent's behalf can meet the condition, so an agent that can drive that service may reach what the statement allows; the scanner lists the grant and does not follow that route.
- **The blast radius names the grants it set aside**: each agent's block lists under `set_aside` the statements of its roles that allow a call only when a named service makes it, with the role, the policy, the statement, the service and the capabilities whose actions the statement allows.
  The Markdown report shows them below the reach and says that a call the agent makes directly gets nothing from them.
  A plan that attaches the policy by a reference it computes at apply sets the grant aside as well, and the entry says that the policy is taken to be attached.
  The key is written only when there is one, and it changes no finding, count or exit code.
- **A further action of an operation is a second permission unless AWS's documentation shows that only some requests need it**: where the AWS service reference lists an action beside a counted one, the counted action is certain only when the role also holds the further action for certain, as it is for `iam:PassRole`, and otherwise the hop is conditional and names it.
  A further action that AWS's documentation ties to a feature of the request or to another caller is not asked for and is named in the capability's caveats instead, with the fact that records the sentence: the user id header of an invoke, a record expiry, session tags, a context assertion or a source identity, an S3 object version, tag, legal hold or retention read, an ACL, tag or Object Lock write, a governance bypass, an Object Lambda Access Point, the replication actions of DynamoDB and the pull through cache actions of Amazon ECR.
  So `s3:GetObject` alone reads definitely, and a plain `sts:AssumeRole` is definite.
  An action that AWS shows no request needs but whose explicit Deny still makes the call fail, `s3:DeleteObjectVersion` beside `s3:DeleteObject`, is not asked for either; a Deny of it in the role's policies, its permissions boundary or the bucket policy makes the delete conditional and never removes it, because no input shows that a bucket was never versioned.
- **A create is conditional for a role that lacks a second permission of the operation**: `TagResource` for the create operations, `PassCapacityProvider` for `CreateAgentRuntime`, and `CreateMemory` and `GetMemory` for `CreateHarness`.
  No page of AWS's documentation read says that a create without tags needs no more than the create action, so the example `passrole_privesc` reports its one agent path as conditional and names `call-without-bedrock-agentcore-tagresource`; a live account has to settle it.
- **A standalone resource policy is another resource's only where its text fits no spelling AWS accepts**: a policy that is a resource of its own names its target in a property, and it is taken to be about another resource only where that text cannot be any spelling of the target that AWS accepts there.
  A secret policy may name the secret by its name, its complete ARN or a part of the ARN from its start, so a Deny on a secret named by a partial ARN still applies.
- **Finding an agent's own resources scales with the input**: the work grows with the number of agents and not with its square, and matching a value against resource names that have unknown parts no longer compares it with every such name.
- **The corpus run counts the three kinds of finding of the access analysis apart**: agent paths, called attack paths in its tables, role-level findings and roles not evaluated, by the rule family `corpus_label.classify` reads.

### Security

- **The image scanner was removed,** which closes a host file deletion through layer whiteouts and symlink chains.
- **Deeply nested YAML is a parse error on every platform:** flow collections and indented block collections past 256 levels are refused before the loader recurses, so a crafted file can no longer overflow the native stack, which on Windows crashed the scan.
- **A scanned repository cannot widen its own trust:** an auto-discovered config can no longer set `fail_on`, load rules, redirect the model client, weaken redaction or raise the graph limits, and the CI notice recommends keeping the ignore file outside the tree.
- **The model request is pseudonymous, allowlisted and redacted.**
  Resources are opaque handles, every property outside a per-type allowlist is dropped, keys are matched by substring and values by secret shape, `redaction.fields` now works, redaction fails closed past 10000 values, and the `hash` strategy is a keyed HMAC.
  `--dry-run` prints the exact request without opening a connection, and a request over the limit is refused, never cut.
- **The model's reply is validated item by item,** cleaned of links, code blocks and shell runs, attributed to a resource of the scan or quarantined, and kept out of the gate.
- **Model clients refuse a redirect to another scheme, host or port,** so a key and a request are never forwarded, and retry only on 429 and 5xx with a bound.
- **Secret previews never contain secret characters:** a preview is `[REDACTED <rule id> len=<n>]`, ids and fingerprints never derive from the value, MCP secrets are stored as labels only and redacted in place in launch arguments, and scanner secrets are never copied.
- **Files are read only through discovery,** the secret scanner opens them with `O_NOFOLLOW` and checks them with `fstat`, and the walker never follows a symlink out of the tree or opens a pipe.
- **Evaluation of Terraform, CloudFormation and Helm input is bounded** in string size, collection size, nesting, expansion and total work, and the Helm fallback is a linear evaluator that took quadratic time and 14 seconds on 80 KB of unterminated actions before.
- **Output cannot inject:** Markdown, Mermaid labels, SVG ids and SARIF URIs are escaped for where they are shown.
- **The GitHub Action** passes inputs through the environment, never through `${{ }}` in a script, shows stderr between `::stop-commands::` markers, and validates the `version` input.
- **The dry-run payload contains no AWS account id or region.**
  The secret rules ran before the ARN pattern and matched the resource part of a Secrets Manager or SSM ARN, which left `arn:aws:secretsmanager:us-east-1:111122223333:secret:REDACTED_secret_2` in the request.
  An ARN is now replaced whole before the secret rules run, and a test scans the payload for any 12 digit account id.
- **Names from the scanned input are printed as visible escapes (`\x1b`), never as terminal control sequences,** in the path, verdict and coverage lines as in the table, and a test drives the whole report and stderr with an escape and a bell in a server key, a file name and an attack path.
- **More YAML input that cost time or memory far beyond its size is refused or bounded**: merge keys (`<<`) are resolved by ThreatCode under the node budget of the input, the same on every PyYAML release; mapping keys and `!!set` members that are not text are read as the text JSON would hold, and a `!!set` as the sorted list of its members; an integer written with more than 1,000 characters, a base-60 integer among them, is refused; and a `%TAG` prefix of more than 64 characters is refused, wherever the directive stands.
  Measured on a CloudFormation template that 1.0.0 scanned with exit 0 (1 when its findings failed the gate), each refusal is now an input error with the report written and exit 2: merges that copy more pairs than the budget (17 levels, 262,142 pairs, which PyYAML 6.0.4 loads at once), an integer of 1,001 to 4,300 digits, a base-60 integer of 2,001 characters, and a `%TAG` prefix of 65 characters.
  An integer of more than 4,300 digits exited 2 on 1.0.0 too, with Python's own `ValueError`, and now with the loader's message.
  Integer keys that share one hash value and `!!set` members give the findings and the exit code of 1.0.0, and an integer in a JSON file is read as in 1.0.0.

### Internal

- **Golden recordings that changed, and why.**
  `real_shapes/helm/platform` loses `K8S_RBAC_SECRETS_READ` on a Role whose only rule lists its Secrets in `resourceNames`.
  The four http MCP recordings (`mcp/clients/mcp_config.json`, `mcp/gemini/settings.json`, `mcp/vulnerable/.mcp.json` and `real_shapes/mcp/desktop/claude_desktop_config.json`) move one boundary threat from spoofing to information disclosure, because the finding is about cleartext transport and not a missing credential; severity stays high.
  `realistic/10_aws_gaming_backend.json` loses the edge from the CDN to the `game_assets` bucket, the critical attack path through it and the boundary finding on the edge, because the distribution reads the bucket through an origin access identity.
  In `realistic/01_aws_ecommerce_platform.json` the two attack paths to the `sessions` database go from critical to high, because `RDS_NO_ENCRYPTION` no longer enables the last hop and the worst enabler is `EC2_IMDSV1` (medium, raised to high).
  No other recording moved: formatter, command line, line number, title and enabler changes are checked by their own tests.
- `enrich.unresolved_companion` is a new diagnostic code at warning level.
  `InfraGraph.node_units` maps each node id to the label of the input it came from, `CompanionSpec.additive` marks a companion whose keys are lists it can only add to, and `EnrichContext` gains `peers`, `supplied` and `expression_hits`.
- `SecretRule` has `multiline` and `verify`, `SecretScanner.scan_text` takes `templated`, and `BOUNDARY_TECHNIQUES` and `BOUNDARY_TACTICS` are removed from `threatcode.engine.mitre`.
- `Rule.properties_read` and `loader.condition_properties` return the top-level properties a rule condition reads, and the Kubernetes parser records `meta['lines']` for each object, a map from those properties to the line of the manifest key they come from.
- `ThreatReport.duplicate_ids()` returns the ids that more than one threat carries, and `threatcode.scan()` and `analyze()` log a warning when it is not empty.
- `formatters/terminal_layout.py` (wrapping primitives, `columns()`, `wrap_path()` and the `TIE` that joins two words across a wrap), `formatters/terminal_coverage.py` (what to list of gaps and errors), `formatters/terminal_table.py` (the findings table) and `formatters/terminal_verdict.py` (the Helm-aware verdict) are pure and tested with hypothesis properties: no line is wider than the width and no character is lost.
  `formatters/_utils.py` gains `verdict_items`, `rule_label`, `set_aside_phrase` and `join_words`, and a verdict is built from fixed words, so a target kind or a zone the tables do not know is never echoed.
- `formatters/diagram_labels.py` is the one place that says an edge in words, shortens an address and lists the findings that enable each hop, for the diagram, the Mermaid charts and the Markdown report.
  `ordered_attack_paths` there is the one order that numbers attack paths, and the terminal report and SARIF sort with the same key.
  The diagram's `NODE_W` is 176 (it was 160).
- `tests/test_meta.py` fails the build when `__version__` is a number that `CHANGELOG.md` already released while it still has unreleased changes, when a test opens `Path("tests/...")` relative to the working directory, and when a function, method or class in `src` is never referenced; the last two keep a list of known offenders, so a new one fails and a fixed one has to leave the list.
- The engine tests re-raise an exception from a built-in rule instead of recording it in `rule_errors`, and the graph and recording tests render Helm charts with the built-in renderer whether or not `helm` is installed.
- The generated blocks in `README.md`, `docs/getting-started.md` and the example READMEs embed the text report, the Navigator sample in `docs/mitre-attack.md` and the format list in `docs/cicd.md` come from the code, and `python scripts/gen_docs_counts.py --write` regenerates them.
- `python-hcl2` stays `>=4.3,<9`: the 4.x reading is compensated in the adapter and CI tests both ends.
- Pull requests are tested with botocore and boto3 1.44.18; a scheduled workflow tests the newest release.

### Known limitations

- Azure and GCP resources have rule findings but no topology, exposure or attack paths.
- The report does not yet list which ignore entries were applied; matched, unmatched and expired entries reach stderr as notices.
- Terraform modules from a registry or Git are not downloaded; they are reported as coverage gaps.
- CloudFormation nested stacks and transforms other than SAM are not expanded.
- The package is not on PyPI; install from the Git URL until the release checklist in `docs/releasing.md` is done.
- Amazon Bedrock AgentCore: Terraform source gives no agent paths (scan the plan JSON); a trust policy written as one escaped string in Terraform source is not evaluated; a Terraform module that a variable default switches off and whose only file fails to parse is not known to hold an agent; an agent and its role in two files of one scan do not meet; a snapshot is bounded in bytes, not in memory; the collector does not read S3 public access blocks; and no agent path has been tested against a live account.
  `docs/agentcore.md` lists every known limit.

## [0.9.1] - 2026-10-03

### Added
- **MCP client config parser** (`parsers/mcp_config.py`): turns each server in an MCP client config into an `mcp_server` resource, offline, without starting or contacting the server. Supports the `mcpServers` shape (Claude Desktop `claude_desktop_config.json`, Claude Code `.mcp.json` and `~/.claude.json` including per-project entries, Cursor `.cursor/mcp.json`, Windsurf/Devin `mcp_config.json` with `serverUrl`, the VS Code and Copilot portable `.mcp.json` and `mcp-config.json`) and VS Code's `servers` shape in `.vscode/mcp.json`, including JSONC comments and trailing commas. File names and shapes were checked against each client's documentation on 2026-10-01. Only the names of environment variables and headers are stored, never their values.
- **7 MCP rules** (`engine/rules/builtin/mcp/servers.yml`): `MCP_SECRET_IN_CONFIG`, `MCP_PLAINTEXT_TRANSPORT`, `MCP_REMOTE_NO_AUTH`, `MCP_UNPINNED_PACKAGE`, `MCP_BROAD_FILESYSTEM`, `MCP_SHELL_EXEC`, `MCP_CONTAINER_PRIVILEGED`. Each carries a STRIDE category, ATT&CK techniques, and IDs from the OWASP MCP Top 10 (2025, beta) and the OWASP Top 10 for Agentic Applications 2026 under `metadata.owasp`. Vulnerable and fixed fixtures for every client shape live in `tests/fixtures/mcp/`.
- **`threatcode fs` finds `.cursor/mcp.json` and `.vscode/mcp.json`**, which the walk previously skipped with every other dot-directory, so agent configs are scanned in the same run as the IaC.
- **SARIF tags for OWASP IDs**: rules that declare `metadata.owasp` emit `owasp-mcp-top-10/<id>` and `owasp-agentic-top-10/<id>` tags.
- ATT&CK techniques T1059 (Command and Scripting Interpreter) and T1005 (Data from Local System) added to the technique database.
- **`LICENSE`** file with the MIT license text. `pyproject.toml` already declared MIT, but the repository had no license file, so GitHub detected no license and the wheel shipped none.
- **CI `package` job**: builds the sdist and wheel, installs the wheel into a clean virtualenv, and scans `tests/fixtures/kubernetes` from outside the checkout. It fails if the wheel holds fewer than 50 rule files, loads fewer than 220 rules, or finds no threats (`scripts/smoke_test_wheel.sh`).
- **Publish workflow** (`.github/workflows/publish.yml`): publishes to PyPI with trusted publishing when a GitHub release is published, after checking that the release tag matches the package version and re-running the wheel smoke test.

### Changed
- Remote MCP servers that are not on loopback are placed in the internet trust zone.
- **README** now leads with the STRIDE and ATT&CK threat-model output and explains how ThreatCode relates to Trivy and Checkov. Corrected stale or false claims: rule counts (131 to 221), ATT&CK coverage (24 techniques in 12 tactics), supported ecosystems, a STRIDE-to-tactic table the code never applied, a GitLab example that labeled SARIF as a GitLab SAST report, and an Ollama example that the SSRF guard rejected (restored with the opt-in it needs, see Fixed).
- Package author set to Aaron Lindahl.
- `OpenAICompatibleLLMClient`'s `allow_insecure` parameter is now `allow_local_network`. Plain HTTP is no longer accepted for public addresses. The plain-HTTP warning now fires only when an API key would be sent.
- Build requirement raised to `setuptools>=77`, the first release that supports the PEP 639 `license` and `license-files` fields.

### Fixed
- **Diagram findings table**: cell text was truncated by character count while columns have fixed pixel widths, so descriptions ran into the ATT&CK column. Text is now truncated to each column's width, the severity column shows the full word instead of `MEDI`/`CRIT`, and the header separates the threat count from the timestamp.
- **Diagram edge routing**: edges were drawn straight from the bottom center of one node to the top center of the next, so same-row and upward edges cut through unrelated nodes, and trust-boundary labels on edges that skipped a lane were painted over by node boxes. Edges now follow an orthogonal router (`formatters/diagram_routing.py`) that uses only the gaps between grid rows and columns, parallel edges share one path and label, and labels are placed with a collision check above the nodes.
- **Wheel shipped without rules**: the 0.9.0 build left out all 50 builtin rule YAML files, so a pip-installed ThreatCode loaded no rules and reported no threats. `[tool.setuptools.package-data]` now includes `engine/rules/builtin/**/*.yml`.
- **mypy**: resolved a `no-any-return` error in `engine/vulns/os_advisories.py` that failed the CI typecheck job.
- **Ollama and local model servers**: the `ollama` and `local` providers could not reach a model server, because the SSRF guard on `base_url` accepted only HTTPS URLs on public addresses. `threatcode scan` crashed with a traceback whose message claimed http was allowed. The new `llm.allow_local_network: true` option lets these two providers use plain HTTP to loopback, private and shared (`100.64.0.0/10`) addresses. The `openai` and `anthropic` providers reject the option, redirects still get the strict check, link-local addresses such as `169.254.169.254` stay blocked, and the option is read only from a `--config` file.
- **Doubled `/v1` in LLM URLs**: the OpenAI-compatible client appended `/v1/chat/completions` to `base_url`, so the documented `https://api.openai.com/v1` posted to `/v1/v1/chat/completions`. `base_url` now works with or without the trailing `/v1`.
- **CLI errors**: an invalid LLM setup, a missing `--config` file or an invalid config value now prints one `Error:` line and exits 1 instead of a traceback. Config validation errors name the field without the pydantic boilerplate. When a local model server is down, the scan logs one warning line instead of a traceback and returns the rule-based findings.

## [0.9.0] - 2026-03-08

### Added

#### Expanded Misconfig Rules (131 → 221)
- **AWS** (+30 rules, 7 files): WAF web ACL (5), Secrets Manager (4), GuardDuty (4), AWS Config (4), SSM Parameter Store (4), WAFv2 rule groups (5), EKS node groups (4)
- **Azure** (+25 rules, 6 files): Key Vault (5), App Service (5), Functions (4), SQL Database (4), Cosmos DB (4), Monitor (3)
- **GCP** (+20 rules, 5 files): Cloud SQL (5), Cloud Functions (4), BigQuery (4), Pub/Sub (3), Cloud Run (4)
- **Kubernetes** (+10 rules): Pod Security Admission, default service accounts, security context defaults, seccomp profiles, resource quotas, PodDisruptionBudget, ephemeral storage, egress policies, Ingress TLS
- **Docker** (+5 rules): COPY --chown, ADD from URL, apt cleanup, digest pinning, minimal base images

#### OS Advisory Sources (2 → 5 families)
- **Ubuntu OVAL** - advisories for 18.04 (Bionic), 20.04 (Focal), 22.04 (Jammy), 24.04 (Noble) via OVAL XML
- **Amazon Linux ALAS** - advisories for AL2 and AL2023 via ALAS RSS feeds
- **RHEL CVE API** - advisories for RHEL 8 and 9 via Red Hat Security Data API with exponential backoff

#### New Lockfile Parsers (10 → 13 formats)
- **`mix.lock`** (Elixir/Hex) - regex-based parser for Hex dependencies
- **`pubspec.lock`** (Dart/Pub) - YAML-based parser for Pub dependencies
- **`conan.lock`** (C++/Conan) - JSON-based parser for Conan v2 lockfiles
- Added `Hex` and `Pub` ecosystems to OSV database update

#### Helm Chart Scanning
- **`HelmParser`** - renders Helm charts to Kubernetes YAML via `helm template` CLI or raw template fallback
- **Parser registry** - Helm chart detection via `Chart.yaml` at priority 8
- **Filesystem scanner** - automatic Helm chart discovery and misconfig scanning
- Test fixtures: sample insecure Helm chart with privileged deployment

### Changed
- Version bump from 0.8.0 to 0.9.0 (new features: expanded rules, OS advisories, lockfile parsers, Helm scanning)
- `LOCKFILE_NAMES` extended with `mix.lock`, `pubspec.lock`, `conan.lock`
- `OSAdvisoryDownloader.update_all()` now includes Ubuntu, Amazon Linux, and RHEL
- `db update` OSV ecosystems now include Hex and Pub
- Filesystem scanner reports `helm_charts_found` in result metadata
- Unsupported format error message updated with Helm and new lockfile formats

## [0.8.0] - 2026-03-07

### Added
- **`threatcode fs <path>`** - Filesystem scanner command. Walks a directory tree, discovers lockfiles, IaC files (Terraform, CloudFormation, Dockerfile, Kubernetes), and runs vuln, secret, misconfig, and license scanners against discovered files.
- **`threatcode repo <url>`** - Repository scanner command. Shallow-clones a Git repo (HTTPS/SSH) into a temp directory and runs the filesystem scanner. Supports `--branch` flag.
- **`.threatcodeignore` support** - Suppress findings by CVE ID, rule ID, or secret rule ID. Optional `exp:YYYY-MM-DD` expiration dates. Loaded automatically from the scan directory or via `--ignorefile` flag.
- **`scan_filesystem()` public API** - Programmatic filesystem scanning with ignore support.
- **`scan_repository()` public API** - Programmatic repository scanning.
- **`threatcode.ignore` module** - Parser for `.threatcodeignore` files with expiration date support.
- **`threatcode.scanner.fs` module** - Core filesystem walking and multi-scanner orchestration.
- **`threatcode.scanner.repo` module** - Git clone + filesystem scan delegation.

### Changed
- Version bump from 0.7.2 to 0.8.0 (new feature: filesystem and repository scanning).

## [0.7.2] - 2026-03-06

### Security
- **SSRF in registry auth**: Token realm URLs now validated (HTTPS-only, no private/loopback IPs)
- **Credential helper injection**: Helper names validated against `^[a-zA-Z0-9_-]+$` regex
- **Symlink traversal in layer extraction**: Absolute symlinks rejected; relative symlinks validated to stay inside extraction directory
- **ReDoS in secret scanner**: Max pattern length enforced (500 chars); `re.compile` errors caught; skip path patterns use `fnmatch.translate()` instead of naive `*` replacement
- **RPM DB size limit**: SQLite RPM databases over 500 MB skipped to prevent resource exhaustion
- **LLM client HTTPS-only**: Default scheme restriction changed to HTTPS-only; `allow_insecure` param for local Ollama
- **ENV value redaction**: Sensitive environment variables (PASSWORD, SECRET, TOKEN, etc.) redacted in image scan metadata
- **Test fixture secrets removed**: Hardcoded passwords replaced with placeholder references
- **Gitignore hardened**: Added `.env`, `*.pem`, `*.key`, `*.p12`, `.mypy_cache/`, `.ruff_cache/`

### Fixed
- **Resource leak**: `RegistryClient` now used as context manager in CLI and public API
- **Resource leak**: `tarfile.open()` in layer extraction now uses `with` statement
- **Unbounded downloads**: OSV zip downloads enforce 500 MB size limit with chunked reads
- **Unbounded responses**: OS advisory fetcher limits response reads to 100 MB
- **npm recursion bomb**: `_parse_npm_deps` depth limited to 50 levels
- **Silent exceptions**: Alpine community fetch, dependency parse failures, and `scan_all()` scanner errors now logged
- **Severity filter performance**: `sev_order.index()` replaced with O(1) dict lookup
- **VulnDB null safety**: `cursor.fetchone()` result checked before indexing
- **CVSS parse safety**: `float()` conversion wrapped in try/except for malformed scores
- **Registry digest safety**: `entry.get("digest", "")` with validation replaces bare `entry["digest"]`
- **Containment hints immutability**: Built-in hints stored as tuple; custom hints in separate list
- **Hardcoded User-Agent**: OS advisory downloader now uses `threatcode.__version__`
- **RedactionConfig.strategy**: Now wired into `Redactor` constructor in `HybridEngine`

### Changed
- **Centralized constants**: `SEVERITY_MAP`, `cvss_to_severity()`, and `LOCKFILE_NAMES` consolidated into `threatcode.constants`
- **Dead code removed**: `STRIDE_TO_TACTICS`, `STRIDE_ELEMENT_MAP`, `RedactionError`, `ParsedResource.provider_short`/`.service`, `SecretScanConfig.custom_rules_path`, dead URL constants, `RegistryClient.insecure` field
- **Type safety**: `LLMConfig.provider`, `RedactionConfig.strategy`, `ThreatCodeConfig.min_severity`/`.output_format` use `Literal` types; `ScanReport.threat_report` properly typed; `_OPERATORS` dict typed with `Callable`; `ImageScanner.scan_extracted` and `OSDetector.detect` use typed protocols
- **Identical branches collapsed**: `secret` CLI command's identical if/else removed
- **Narrowed exceptions**: TOML fallback, auth decode, and other broad `except` clauses narrowed
- **MITRE metadata validation**: Rule loader validates `metadata.mitre` is a dict before accessing keys
- **Diff formatter**: Uses `.get()` with defaults; skips entries missing required keys
- **Secret rule severity**: Uses `Literal["critical", "high", "medium", "low"]`
- Version bumped to 0.7.2

## [0.7.1] - 2026-03-05

### Changed
- Complete README overhaul: covers all v0.7.0 features including container image scanning, all 8 CLI commands, full Python API, 131 built-in rules, secret detection patterns, SBOM, license compliance, MITRE ATT&CK integration, LLM setup, and architecture diagram
- Rewrote all docs pages (getting-started, api-reference, architecture, configuration, writing-rules, cicd, mitre-attack, security) to reflect v0.7.0 capabilities
- Updated package description to reflect full multi-scanner scope

## [0.7.0] - 2026-03-05

### Added
- **Container image scanning**: `threatcode image <ref>` pulls OCI images from any registry and scans for OS package vulnerabilities, application dependency vulnerabilities, secrets, and configuration misconfigurations
- **Image reference parser**: Full Docker reference grammar - bare names, user/repo, custom registries, digest pins, multi-component paths (e.g. `gcr.io/project/repo/img:tag`)
- **Registry client**: Docker Registry HTTP API V2 with bearer token auth, credential store (`~/.docker/config.json`), manifest list platform selection, SHA-256 digest verification; supports Docker Hub, GHCR, GCR, ECR, ACR, and any OCI-compliant registry
- **Layer extractor**: Downloads and merges OCI image layers with correct whiteout semantics (`.wh.` regular and `.wh..wh..opq` opaque whiteouts); path traversal protection; 2 GB/layer and 10 GB/image size limits
- **OS detection**: Reads `/etc/os-release`, `/etc/alpine-release`, `/etc/debian_version`, `/etc/redhat-release`, `/etc/lsb-release` - detects Alpine, Debian, Ubuntu, RHEL, CentOS, Rocky, AlmaLinux, Amazon Linux, Fedora, SUSE, Arch, Wolfi, Chainguard, and more
- **OS package parsers**: APK (`/lib/apk/db/installed`), DPKG (`/var/lib/dpkg/status` + `/var/lib/dpkg/status.d/*` for distroless), RPM (SQLite `rpmdb.sqlite` + BerkeleyDB Hash `Packages` with full binary header parser)
- **OS vulnerability database**: Extended `VulnDB` with `os_vulnerabilities` table; `OSAdvisoryDownloader` fetches Alpine SecDB and Debian Security Tracker data; `threatcode db update --os` downloads OS advisory data
- **Application dependency detection in images**: Finds and parses lockfiles inside images (all 10 formats); also scans Python `site-packages` METADATA for pip-installed packages
- **Image configuration checks**: `IMG_ROOT_USER`, `IMG_NO_HEALTHCHECK`, `IMG_SECRET_IN_ENV`, `IMG_PRIVILEGED_PORT`, `IMG_NO_MAINTAINER` - checks OCI image config for security best-practice violations
- **`threatcode image` CLI command**: `--format` (json/sarif/table), `--severity`, `--ignore-unfixed`, `--platform`, `--scanners vuln,secret,misconfig`, `--insecure`; table output matches standard security scanner format
- **`scan_image()` public API**: Pull and scan any image reference, returns structured dict with OS info, vulnerabilities, secrets, misconfigs

### Changed
- `VulnDB` schema extended with `os_vulnerabilities` table (backward-compatible; existing databases auto-migrate on next `init_db()`)
- `threatcode db update` gains `--os` flag to also download OS advisory data
- Version bumped to 0.7.0

## [0.6.0] - 2026-03-04

### Added

#### Multi-Scanner Architecture
- **Unified finding model**: New `FindingType` enum and `SecretFinding`, `VulnerabilityFinding`, `LicenseFinding` dataclasses in `models/finding.py` - extensible foundation for non-STRIDE findings alongside existing threat model
- **`ScanReport`** wrapper: Aggregates `ThreatReport` + secret/vuln/license findings into a single report with unified `to_dict()` and `summary`
- **`--scanners` CLI flag**: `threatcode scan <path> --scanners misconfig,secret,vuln,license` runs multiple scanners in one pass; default `misconfig` preserves backward compatibility
- **Public API**: New `scan_secrets()`, `scan_vulnerabilities()`, and `scan_all()` functions in the top-level `threatcode` module

#### Dockerfile Scanning
- **Dockerfile parser**: Parses `FROM`, `RUN`, `COPY`, `ADD`, `EXPOSE`, `USER`, `ENV`, `ARG`, `HEALTHCHECK`, `WORKDIR`, `ENTRYPOINT` instructions with multi-stage build and line continuation support; creates synthetic `dockerfile_image` summary resource with security properties
- **16 Docker security rules**: `DOCKER_NO_USER`, `DOCKER_LATEST_TAG`, `DOCKER_EXPOSED_SSH`, `DOCKER_ADD_INSTEAD_OF_COPY`, `DOCKER_SENSITIVE_FILE_COPY`, `DOCKER_NO_HEALTHCHECK`, `DOCKER_ENV_SECRET`, `DOCKER_APT_NO_RECOMMENDS`, `DOCKER_RUN_SUDO`, `DOCKER_RUN_CURL_PIPE`, `DOCKER_MULTIPLE_ENTRYPOINTS`, `DOCKER_MISSING_WORKDIR`, `DOCKER_ROOT_USER`, `DOCKER_EXPOSED_PRIVILEGED_PORT`, `DOCKER_NO_COPY_CHOWN`, `DOCKER_MISSING_LABEL`

#### Kubernetes Scanning
- **Kubernetes parser**: Multi-document YAML support with `apiVersion`+`kind` detection; flattens PodTemplateSpec security context from Deployments, StatefulSets, DaemonSets, Jobs, CronJobs; 19 resource types including RBAC roles and network policies
- **22 Kubernetes security rules**: `K8S_PRIVILEGED_CONTAINER`, `K8S_NO_RESOURCE_LIMITS`, `K8S_RUN_AS_ROOT`, `K8S_WRITABLE_ROOT_FS`, `K8S_HOST_NETWORK`, `K8S_HOST_PID`, `K8S_AUTOMOUNT_SA_TOKEN`, `K8S_LATEST_TAG`, `K8S_CAPABILITIES_NOT_DROPPED`, `K8S_DANGEROUS_CAPABILITIES`, `K8S_NO_SECURITY_CONTEXT`, `K8S_ALLOW_PRIVILEGE_ESCALATION`, `K8S_NO_NETWORK_POLICY`, `K8S_HOSTPORT_USED`, `K8S_CLUSTER_ADMIN_BINDING`, `K8S_WILDCARD_RBAC`, `K8S_SECRET_ENV_VAR`, `K8S_NO_LIVENESS_PROBE`, `K8S_NO_READINESS_PROBE`, `K8S_HOST_PATH_VOLUME`, `K8S_PROC_MOUNT`, `K8S_NO_SECCOMP`

#### Secret Scanning
- **Secret scanner engine**: Regex + keyword pre-filter pipeline with binary file detection, allow-list filtering, and automatic redaction; supports recursive directory scanning
- **24 built-in secret patterns**: AWS access keys, AWS secret keys, GitHub PATs, GitLab PATs, Slack tokens, private keys (RSA/EC/DSA/OPENSSH), JWT tokens, database connection strings (postgres/mysql/mongodb), Azure client secrets, GCP service account keys, Stripe keys, Twilio tokens, SendGrid keys, NPM tokens, generic API keys and passwords
- **`threatcode secret` CLI command**: Recursive file scanning with `--format` and `--output` options

#### Vulnerability Scanning
- **Lockfile parser**: 10 lockfile formats - `package-lock.json` (v1/v2/v3), `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`
- **Vulnerability scanner**: SQLite-backed offline database with version comparison (semver, PEP 440, generic) and range-based matching
- **`threatcode vuln` CLI command**: Scan lockfiles with `--ignore-unfixed` flag
- **`threatcode db` CLI command group**: `db status` for database info, `db update` to download OSV bulk data for npm, PyPI, Go, crates.io, RubyGems, and Packagist

#### SBOM & License Scanning
- **CycloneDX 1.5 SBOM formatter**: Standards-compliant JSON with Package URL (PURL) identifiers, dependency relationships, optional vulnerability embedding
- **License compliance scanner**: SPDX classification into permissive, weakly copyleft, copyleft, restrictive, and unknown; configurable alerting
- **`threatcode sbom` CLI command**: Generate SBOM from lockfiles with `--format cyclonedx`
- **`threatcode license` CLI command**: Scan dependencies for license compliance issues

#### Expanded Rule Coverage (76 new rules)
- **AWS** (41 rules across 11 files): CloudTrail (5), KMS (4), SNS (3), SQS (3), ECS (5), EKS (5), CloudFront (4), ElastiCache (3), Elasticsearch (3), ELB (3), DynamoDB (3)
- **Azure** (20 rules across 5 files): Compute (5), Storage (4), Network (4), Database (4), AKS (3)
- **GCP** (15 rules across 5 files): Compute (4), Storage (3), Network (3), GKE (3), IAM (2)

#### MITRE ATT&CK Expansion
- 15 new techniques for container and cloud coverage: T1611 (Escape to Host), T1610 (Deploy Container), T1552.001 (Credentials in Files), T1195.002 (Compromise Software Supply Chain), T1021 (Remote Services), T1528 (Steal Application Access Token), T1565.001 (Stored Data Manipulation), T1613 (Container and Resource Discovery), T1609 (Container Administration Command), T1548 (Abuse Elevation Control), T1053 (Scheduled Task/Job), T1068 (Exploitation for Privilege Escalation)

### Changed
- **Rule loader**: `glob("*.yml")` → `rglob("*.yml")` for subdirectory support; `MAX_TOTAL_RULES` increased from 500 to 1000
- **Rule directory**: Built-in AWS rules reorganized into `builtin/aws/` subdirectory (rule IDs unchanged)
- **IR node mappings**: 47 new entries in `CATEGORY_MAP` and 20 new entries in `TRUST_ZONE_MAP` for Docker, Kubernetes, Azure, GCP, and dependency resource types
- **Rule matcher**: New `evaluate_rule()` convenience function for programmatic rule evaluation
- **Dependencies**: Added `httpx>=0.27`, `packaging>=23.0`, `tomli>=2.0;python_version<"3.11"`

## [0.5.1] - 2026-03-03

### Added
- **Attack path visualization**: New "Attack Paths" section between the diagram and threat table traces exploitable routes from internet-facing entry points (INTERNET/DMZ zones) through to critical backend assets (DATA/MANAGEMENT zones), showing step-by-step how compromise propagates
- **Attack path edge overlays**: Numbered dark-red circle markers on graph edges that are part of attack paths, linking the diagram to the attack path chains below
- **Expanded threat table**: Two new columns - "Description" (truncated to 60 chars, full in tooltip) and "ATT&CK Technique" (MITRE technique ID + name from `TECHNIQUE_DB`)
- **Mitigation in tooltips**: Threat table row tooltips now include `Mitigation:` text when present on the threat
- **Attack path arrow marker**: New `arrow-attack-path` SVG marker definition and `.attack-path-marker` CSS rule
- 14 new diagram tests: `TestAttackPaths` (7 tests covering section presence/absence, node names, max limit, min 2 threatened nodes, edge markers, valid XML) and `TestExpandedThreatTable` (6 tests covering description column, truncation, ATT&CK technique with name, unknown ID fallback, empty techniques dash, mitigation in tooltip) plus 1 CSS test

### Changed
- **Threat table columns**: Widened from 5 to 7 columns (added Description, ATT&CK Technique); adjusted proportional widths to fit expanded layout
- **Canvas minimum width**: Increased `min_legend_w` from 700 to 900 to accommodate wider threat table
- **Layout computation**: Attack path section height and width factored into canvas sizing; `_attack_paths_y` cursor inserted between zone lanes and threat table
- 53 diagram tests total (up from 39)

## [0.5.0] - 2026-03-02

### Added
- **SVG diagram overhaul**: Complete rewrite of `--format diagram` output to be a self-contained, understandable document
- **Node tooltips**: Native browser tooltips (`<title>`) on every node showing full resource ID, zone, category, and all threats with severity/STRIDE details
- **Edge tooltips**: All edges now have tooltips - boundary crossings explain the trust boundary, others show the edge type and endpoints
- **Boundary edge labels**: Trust boundary crossing edges display a `ZONE -> ZONE` label at their midpoint with a contrasting background
- **Summary bar**: Severity breakdown bar below the header with color-coded pills showing threat counts per severity and total STRIDE category count
- **Threat detail table**: Full SVG table below the diagram listing every threat sorted by severity, showing resource, title, STRIDE category, and source with alternating row backgrounds
- **CSS hover interactivity**: `<style>` block with hover effects for nodes (thicker stroke), edges (wider stroke), and threat table rows
- **3-column legend**: Overhauled legend with mini SVG shapes (rounded rect, cylinder, diamond, double-rect), actual line samples for each edge type, and severity badge explanations

### Changed
- **Node labels**: Top line now shows full resource type (e.g., `aws_s3_bucket`), center shows short name (e.g., `data`) in bold - replaces cryptic category-only label
- **Node width**: Widened from 130px to 160px to fit longer resource type labels
- **Legend height**: Expanded from 56px to 140px for proper 3-column layout with real shapes
- **Layout computation**: Canvas height now accounts for summary bar, threat table, and expanded legend
- **Edge rendering**: Edges wrapped in `<g class="edge-group">` groups for proper tooltip targeting
- **Legend content**: Replaced Unicode box-drawing characters with actual SVG shape primitives
- 39 diagram tests (up from 12) covering tooltips, edge labels, summary bar, threat table, legend shapes, CSS styles, and sort ordering

## [0.4.3] - 2026-03-02

### Security
- **Action command injection**: Composite action (`action.yml`) now uses environment variables instead of direct `${{ inputs.* }}` interpolation in shell - prevents shell injection via crafted input values
- **Action SHA pinning**: Pinned `setup-python` and `codeql-action/upload-sarif` to SHA hashes in composite action
- **SSRF 0.0.0.0 blocking**: `_validate_base_url()` now checks `is_unspecified` - blocks the unspecified address (`0.0.0.0`)
- **SSRF port fallback**: DNS resolution uses port 80 for `http://` URLs (was incorrectly defaulting to 443)
- **Response size limit**: OpenAI-compatible client caps response body at 10 MB to prevent memory exhaustion
- **Bidi character stripping**: `_sanitize_for_prompt()` removes Unicode bidirectional override characters (U+200E–U+202E, U+2066–U+2069)
- **Redactor prefix collision**: `unredact_string()` replaces longest placeholders first to prevent partial-match corruption
- **Redactor sensitive value recursion**: Nested dicts/lists under sensitive keys now fully redacted (previously only top-level dict values were replaced)

### Fixed
- **LLM failure resilience**: `LLMError` from LLM analysis no longer propagates - rule-based results are preserved with a logged warning
- **Edge dedup ordering**: Edge dedup key is now committed only after confirming the edge passes the limit check
- **Confidence type guard**: `Threat.confidence` validates type before clamping - non-numeric values default to 1.0
- **Severity ValueError in public API**: `scan()`/`analyze()` now convert invalid `min_severity` to `ThreatCodeError` instead of leaking `ValueError`
- **subnet_id merge**: `subnet_id` is now merged into `subnet_ids` list instead of clobbering it
- **Type index cleanup**: Duplicate resource addresses properly remove old entries from `_type_index`
- **LLM field unredaction**: `title`, `description`, and `mitigation` from LLM output are now unredacted alongside `resource_address`
- **AnalysisResult.to_dict()**: Now includes `graph` topology data, not just the threat report
- **CloudFormation detection**: Requires `Resources` plus a second CFN-specific key to avoid false positives on arbitrary YAML with a `Resources` key
- **Bitbucket field limits**: Annotation `summary` capped at 450 chars, `details` at 2000 chars per Bitbucket API limits
- **Multiple operator warning**: Rule matcher warns when a condition contains multiple operator keys (`all_of`, `any_of`, etc.)
- **Rule ID dedup**: Duplicate rule IDs are now checked incrementally during loading (builtins checked before extras)
- **CLI error handling**: `InfraGraph.from_parsed()`, `engine.analyze()`, and `diff` command wrapped in error handlers
- **LLM response truncation log**: Warning now correctly says "chars" instead of "bytes"

## [0.4.2] - 2026-03-02

### Fixed
- **Config explicit path**: `--config` pointing to nonexistent file now raises `ConfigError` instead of silently falling through to auto-discovery
- **CLI unknown provider**: Unknown LLM provider now warns and falls back to rules-only instead of silently returning None
- **Public API DRY**: Extracted shared `_run_pipeline()` helper - `scan()` and `analyze()` no longer duplicate 90% of their code
- **Parser truthiness bug**: `parsed_data or content` replaced with `parsed_data if parsed_data is not None` - empty dicts no longer skipped
- **Swallowed exceptions**: Parser registry now logs `DEBUG` messages when parsers fail instead of silently swallowing
- **SARIF ruleIndex**: Each result now references the correct `ruleIndex` instead of hardcoded `0` - fixes GitHub Code Scanning misattribution
- **Edge deduplication**: Infrastructure graph now deduplicates edges by (source, target, type) tuple
- **Subnet/SG false edges**: Subnet and security group inference now matches by reference ID, not blindly connecting ALL nodes of matching type
- **Redactor iteration safety**: `_redact_string` collects all regex matches before mutating, fixing potential mid-iteration corruption
- **Redactor overflow mapping**: Overflow placeholder now stored in `_reverse` dict for proper unredaction
- **Redactor performance**: `sensitive_keys` set built once at init instead of rebuilt on every `_redact_field` call
- **Severity total ordering**: `__eq__` now uses rank-based comparison consistent with `__lt__`, fixing sort stability
- **Confidence bounds**: `Threat.confidence` clamped to [0.0, 1.0] on construction
- **LLM Severity ValueError**: `hybrid.py` catches `ValueError` from invalid severity strings instead of crashing
- **Matcher type guards**: `all_of`/`any_of`/`none_of`/`not` operators validate input types before evaluation
- **Symlink detection**: Fixed tautological `resolved != path.resolve()` comparison in rule loader
- **Rule field types**: Rule loader now coerces YAML fields to `str` and validates `condition`/`metadata` types
- **Bitbucket severity fallback**: `_to_bb_severity` uses `.get()` with `"MEDIUM"` fallback instead of bare dict indexing
- **SARIF severity fallback**: `_severity_to_sarif_level` uses `.get()` with `"warning"` fallback
- **SARIF PascalCase**: `_to_pascal_case` now handles hyphens and underscores
- **Diff error handling**: `compute_diff` validates file existence and JSON validity with clear error messages
- **DRY `_escape_md`**: Extracted to `formatters/_utils.py` shared by `markdown.py` and `diff.py`
- **Exception chains**: `ValueError` from `ipaddress` now properly chained with `from e`
- **OpenAI client**: Catches `IndexError` and `UnicodeDecodeError` for empty/malformed API responses
- **Graph prompt size**: `build_analysis_prompt` caps graph JSON at 200KB to prevent prompt overflow
- **Duplicate node warning**: Graph logs warning when a resource address is seen twice
- **Unused imports**: Removed dead `hashlib` import from `loader.py`, dead `_ALLOWED_THREAT_KEYS` from `parser.py`
- **Test global state**: `test_nodes.py` registration tests use `try/finally` for cleanup guarantees
- **`__main__.py`**: Added `if __name__ == "__main__"` guard

### Changed
- **CI**: Added `permissions: contents: read`, `concurrency` group, `timeout-minutes`, `cache: pip`, `fail-fast: false`, `ruff format --check`
- **Build**: Removed unused `setuptools-scm` from build requirements
- **LLM parser**: Logs `DEBUG` message when defaulting invalid `stride_category` or `severity` from LLM output

## [0.4.1] - 2026-03-02

### Fixed
- CI `pip-audit --strict` failing because local editable package not found on PyPI - added `--skip-editable`

## [0.4.0] - 2026-03-02

### Security
- **SSRF protection rewrite**: `_validate_base_url()` now resolves hostnames via DNS and validates ALL resolved IPs using the `ipaddress` module - blocks loopback, private, link-local, reserved, and IPv4-mapped IPv6 addresses (A10-01..04)
- **Safe redirect handler**: OpenAI-compatible client uses `_SafeRedirectHandler` that re-validates redirect targets against SSRF checks
- **HTTP key warning**: Warns when API key is sent over plain HTTP (A07-01)
- **Config auto-discovery hardening**: Auto-discovered configs restricted to safe fields only (`min_severity`, `output_format`, `no_llm`, `dry_run`, `redaction`); security-sensitive fields stripped with warning (A01-01)
- **API key in config warning**: Warns to stderr when `api_key` found in config file - recommends environment variable (A02-01)
- **CI config skip**: Home directory config search skipped when `CI` env var is set (A07-02)
- **Prompt injection hardening**: Rule IDs sanitized before prompt inclusion; graph data wrapped in XML-style delimiters; system prompt reduced architecture exposure (LLM01-01, LLM01-02, LLM07-01)
- **Redaction improvements**: Added `name`, `module`, `provider`, `source_location` to sensitive keys; capped mapping at 10,000 entries; improved AWS account ID regex to require context (LLM02-01, LLM02-02, LLM10-07)
- **MITRE validation**: LLM technique/tactic IDs validated against known databases, not just prefix format; rule loader also validates against TECHNIQUE_DB (LLM05-03, LLM09-01)
- **LLM resource validation**: Resource addresses from LLM output validated against graph - unknown addresses capped at 0.5 confidence (LLM09-02)
- **Structured security logging**: Analysis pipeline logs start/completion with resource count, rule count, LLM status (A09-01)
- **Rule loader**: Blocks symlinks in extra rule paths; rejects rule files over 1 MB; logs SHA-256 checksums of built-in rules (A01-03, A04-03, A08-01, LLM04-03)
- **Graph limits**: MAX_NODES=10,000 (raises error), MAX_EDGES=50,000 (warns and skips) (LLM10-05, LLM10-06)
- **CLI hardening**: Validates output path is not a directory; creates parent dirs; sanitizes filesystem paths in errors (A01-04, A05-01)
- **Formatter sanitization**: Markdown/diff formatters escape `< > [ ] ( )` in LLM-sourced fields; SARIF formatter strips non-URI characters from resource addresses (LLM05-01, LLM05-02)
- **DryRun logging**: Removed prompt content from DEBUG logs entirely - only lengths logged (A02-02, A09-02)
- **Temperature parameter**: AnthropicLLMClient and OpenAICompatibleLLMClient accept and pass `temperature` parameter (LLM10-03)
- **max_tokens validation**: Validates and clamps max_tokens to [1, 8192] range with warning (LLM10-04)
- **CI hardening**: GitHub Actions pinned to SHA hashes; `pip-audit --strict` (A06-02, A08-03)
- **Dependency pinning**: Added upper bounds to all runtime dependencies (A06-01)
- **Removed dead field**: `RedactionConfig.enabled` removed (LLM02-02)

### Changed
- `_validate_base_url()` rewritten to use `ipaddress` module + `socket.getaddrinfo()`
- Auto-discovered configs now restrict which fields are loaded
- `_load_from_file()` accepts `trusted` parameter
- LLM parser validates MITRE IDs against databases instead of prefix-only checks

## [0.3.1] - 2026-03-01

### Added
- **SVG threat model diagram renderer**: `--format diagram` produces a purpose-built data flow diagram with trust zone swim lanes, DFD-standard node shapes (process, data store, data flow, external entity), bezier curve edges, threat severity badges, and a visual legend
- **`analyze()` public API**: New function returning `AnalysisResult` with both the infrastructure graph and threat report - enables diagram rendering and topology analysis from the library API
- **`AnalysisResult` model**: Dataclass wrapping `InfraGraph` + `ThreatReport` with `.to_dict()` and `.to_svg()` convenience methods
- **12 diagram tests**: XML validity, viewBox, zone rendering, node shapes by STRIDE element type, edge rendering, boundary crossing highlighting, threat badges, header metadata, legend, empty graph, multi-service fixture

### Changed
- CLI `--format` choice now includes `diagram` alongside json, sarif, markdown, bitbucket, matrix
- `_format_output()` in CLI accepts optional `graph` parameter for diagram rendering

### Fixed
- **CI typecheck failures**: Added `types-networkx` and `types-PyYAML` stubs to dev dependencies
- Fixed `no-any-return` mypy errors in `edges.py`, `matcher.py`, `client.py`
- Fixed Anthropic client type narrowing for `message.content[0]` union type
- Removed unused `type: ignore` comments in parser registry
- Fixed `DiGraph` missing type parameter in `graph.py`

## [0.3.0] - 2026-03-01

### Added
- **Pluggable parser registry**: `register_parser()` API lets users add custom parsers for any structured format (Kubernetes, Docker Compose, OpenAPI, etc.) without modifying core code
- **Node category registration**: `register_category()` extends resource type → NodeCategory mapping for non-cloud domains
- **Trust zone registration**: `register_trust_zone()` extends resource type → TrustZone mapping for non-cloud domains
- **Containment hint registry**: `register_containment_hint()` adds custom property → resource type mappings for edge inference
- **Validation constants module**: `threatcode.constants` provides `VALID_STRIDE_CATEGORIES` and `VALID_SEVERITIES` as single source of truth
- **GitHub Actions CI workflow**: Matrix testing across Python 3.10–3.13 with lint, typecheck, test, and dependency audit
- **Makefile**: Standard targets for `install`, `dev`, `test`, `lint`, `typecheck`, `format`, `audit`, `docs`, `clean`, `ci`
- **13 new test files** covering CLI, config, LLM client (SSRF tests), all formatters, parser registry, IR nodes, models, and exceptions
- **HCL test fixture**: `tests/fixtures/terraform/simple.tf` for Terraform HCL parser tests

### Changed
- **IR edge inference optimized**: Type-indexed lookups replace O(n²) nested loops in containment and IAM inference - now O(n) per resource
- **Pre-sorted prefix matching**: `categorize_resource()` and `infer_trust_zone()` use pre-sorted prefix lists built at module load instead of sorting on every call
- **IAM role matching improved**: Address-based match (`aws_iam_role.{name}`) tried first, falling back to name-based match - reduces false positives
- **Containment inference generified**: Registry-driven hints support `vpc_id→aws_vpc`, `vnet_id→azurerm_virtual_network`, `network_id→google_compute_network` out of the box, extensible via `register_containment_hint()`
- **Parser detection refactored**: Hardcoded if-elif chain replaced with priority-sorted registry - fully backward compatible
- **Validation constants consolidated**: STRIDE categories and severity levels defined once in `threatcode.constants`, imported by `models/threat.py`, `engine/llm/parser.py`, and `engine/rules/loader.py`

### Removed
- **Dead code**: `ir/boundaries.py` (78 lines, never imported) - boundary analysis was already implemented in `engine/hybrid.py` and `ir/graph.py`

### Fixed
- IAM edge inference could miss role matches when Terraform address format differed from the `role` property value

## [0.2.2] - 2026-02-28

### Changed
- Reposition README around "Threat Model as Code" market positioning
- Update tagline, examples, and value prop to lead with MITRE ATT&CK integration
- Add ATT&CK Navigator and MITRE fields to README examples
- Update pyproject.toml description to match new positioning

## [0.2.1] - 2026-02-28

### Security
- **SSRF protection**: OpenAI-compatible LLM client validates `base_url` - blocks internal/loopback/private IP ranges and cloud metadata endpoints (169.254.169.254)
- **Recursion depth limits**: Rule matcher (max 10), Terraform module walker (max 50), and redactor (max 50) now cap recursion depth to prevent stack overflow from malicious inputs
- **DryRunLLMClient no longer leaks prompt content** to stderr - only shows metadata (lengths); full content available at DEBUG log level only
- **stride_category validation**: Threat dataclass validates STRIDE category values on construction, defaults unknown values to `information_disclosure`
- **Expanded redaction**: Added 11 sensitive field names (secret, password, token, api_key, access_key, secret_key, connection_string, credentials, private_key, certificate)
- **Config auto-discovery warning**: Logs warning when auto-discovered `.threatcode.yml` sets `llm.base_url`, recommending `--config` flag in CI
- **Path traversal protection**: `extra_rule_paths` resolved to absolute paths and validated before loading
- **Rule ID uniqueness**: Enforced across all loaded rules - duplicates now raise `RuleLoadError`
- **MITRE ID validation**: Rule loader validates technique IDs match `T####(.###)?` and tactic IDs match `TA####`
- **Anthropic client empty response guard**: Checks for empty `message.content` before indexing

## [0.2.0] - 2026-02-28

### Added
- MITRE ATT&CK Cloud Matrix integration - all 19 rules mapped to ATT&CK technique IDs
- `mitre_techniques` and `mitre_tactics` fields on all Threat objects
- ATT&CK Navigator layer export via `--format matrix` (loadable in Navigator web app)
- MITRE technique tags in SARIF output (`mitre/T1530`, etc.)
- MITRE technique IDs in Markdown output
- MITRE reference module (`engine/mitre.py`) with full Cloud Matrix lookup data
- LLM prompts now request MITRE ATT&CK technique IDs in structured output
- Boundary crossing threats include default MITRE techniques (T1040, T1557)
- Multi-service insecure test fixture (22 resources, triggers all 19 rules)
- Multi-service secure test fixture (22 resources, triggers zero rules)
- CloudFormation insecure stack test fixture
- End-to-end scan tests validating all 19 rules fire correctly
- MkDocs Material documentation site (9 pages: getting started, API reference, rule writing, MITRE ATT&CK, CI/CD, architecture, configuration, security)
- `docs` optional dependency group for building documentation

### Changed
- SARIF rule tags now include MITRE technique IDs alongside STRIDE and source tags
- Markdown formatter includes MITRE ATT&CK technique IDs per finding
- LLM system prompt includes prompt injection guard instructions
- LLM response parser enforces 512 KB response length limit and 100-threat cap
- LLM clients enforce prompt size limits (256 KB), API timeouts (120s), and token caps (8192)
- Rule loader validates rule schema (severity, stride_category, condition structure)
- Rule loader enforces limits: 100 rules/file, 500 total rules
- Parser rejects input files larger than 50 MB

### Fixed
- EC2_NO_MONITORING rule condition had broken `any_of` nesting - never fired
- EC2_UNENCRYPTED_EBS rule condition had broken `any_of` nesting - never fired
- RDS_NO_ENCRYPTION rule condition had broken `any_of` nesting - never fired

### Removed
- `jinja2` dependency (listed but never imported)

### Security
- Code audit: no eval(), exec(), pickle, marshal, __import__, or compile() in codebase
- All YAML loading uses yaml.safe_load() exclusively
- No string interpolation of user input into shell commands
- LLM responses parsed as JSON only, never executed
- Regex patterns reviewed for ReDoS - all linear, no nested quantifiers
- Prompt injection guard added to LLM system prompt
- Added `pip-audit` to dev dependencies for vulnerability scanning

## [0.1.1] - 2026-02-28

### Changed
- Rewrite README to lead with library API - ThreatCode is a Python library first, CLI second
- Position `scan()` as the primary interface, CLI as included convenience

## [0.1.0] - 2026-02-28

### Added
- Initial project scaffold and Phase 1 implementation
- Terraform plan JSON parser
- Cloud-agnostic IR graph (NetworkX-based)
- STRIDE threat classification engine
- Rule-based threat detection with YAML rule files
- Built-in AWS rules: S3, IAM, EC2, VPC, RDS, Lambda
- SARIF 2.1.0 output formatter
- JSON output formatter
- Markdown output formatter
- Trust boundary crossing detection
- LLM-augmented analysis (Claude API, OpenAI-compatible, dry-run)
- ARN/account/tag/IP redaction for LLM calls
- GitHub composite action with SARIF upload
- Bitbucket Code Insights formatter
- Terraform HCL fallback parser
- CloudFormation YAML/JSON parser
- Threat model diff between runs
- Click CLI with `scan` and `diff` commands
- Pydantic configuration model with `.threatcode.yml` support

# Changelog

## [Unreleased]

### Added
- **Attack paths for Amazon Bedrock AgentCore**: `threatcode scan` takes every AgentCore agent as already prompt-injected and reports what its IAM role and configuration let it reach, hop by hop, with the policy statement behind each hop.
  The agents are every runtime, every harness and every gateway without inbound authentication.
  A path finding has an entry, a target, a capability from a catalog of AWS-documented actions, and a list of hops of three kinds: `assume` (the agent gains another role, for example by creating a code interpreter that runs as it, by running a command in another runtime, by `sts:AssumeRole` or by changing the code of a Lambda target), `influence` (it acts on another agent or on what that agent reads) and `access` (it reads or writes a resource with a role in hand).
  Only `assume` hops are followed, to a depth of four.
  A reach becomes a finding when the target is not the agent's own and the grant is not confined to that target, or the role is shared by two or more agents; a grant confined to exactly one resource, by reference, as the ARN of a resource in the input or as the literal ARN of one outside it, on a role only that agent uses, is listed as inventory.
  A pattern is confined to a resource only when what follows its ARN is empty or starts a sub-resource of its kind, so `data-bucket-x*` and `${Role.Arn}/*` are wildcards and are reported, `secret:name-??????` names one secret in the input or outside it, and a scope that cannot be resolved to one resource is unknown reach in the blast radius and no finding.
  The partition is read from the literal ARNs outside the policy documents; where only a grant names one, a match is conditional and names the partition it assumes.
  An agent's own targets are the agent itself and every node its properties refer to directly that is not a runtime, a harness or a gateway; another agent is never its own.
  An unscoped grant also raises one finding on the role per capability, with the rule id `AGENTCORE_UNSCOPED_<CAPABILITY>`; path findings have `AGENTCORE_PATH_<CAPABILITY>`.
  Every path is `definite` (the input proves it; confidence 1.0) or `conditional` (it rests on listed assumptions; confidence 0.6 and one severity level lower), and reach that cannot be settled is `unknown` and never a finding.
  A Terraform plan that creates the resources gives conditional paths at most, because the plan does not know the values the provider computes at apply, and the analysis takes each such value to be what it reads and says so; a plan over infrastructure that exists already states those values, and its paths can be definite.
  When an entry has more paths than the limit of 50, the paths of the most severe capabilities are kept first, then the surest, then the shortest, with the capabilities taking turns among equals; the others stay in the blast radius without a finding.
  The report gains `agent_blast_radius`, one block per agent that lists every capability and target it can reach, the certainty, the role and the id of the finding where there is one, and marks a block `truncated` when a limit cut it.
  The JSON threat gains a `path` object, `threatcode scan` writes one line to stderr when the input has agents (for example `1 agent, 1 attack path (1 definite), 0 roles not evaluable`), and `threatcode fs` and `threatcode repo` carry `agent_blast_radius` and `agent_summary` in their `misconfig` section and print the same line.
  When a severity filter drops path findings, the line says how many.
  Every capability is derived from AWS documentation and published research, and none has been proven against a live account.
  The page `docs/agentcore.md` says how to read a finding and lists the known limits.
- **Resource policies that deny take reach away**: the Deny statements of the resource policy the input attaches to an S3 bucket, a Secrets Manager secret, an ECR repository or a DynamoDB table are read with the role's own policies, as those of AgentCore runtimes, gateways and memories were.
  A Deny that applies for certain removes the path, one that may apply makes it conditional and names the statement, and a policy the input states and cannot be read makes it conditional and lists the calling role as not evaluated, which ends `scan` with exit code 3; what a resource policy allows on its own is still not followed, and nothing that rests on a role whose trust policy cannot be read is definite.
  A Deny whose only condition is `aws:SecureTransport` false, as CDK's `enforceSSL` writes it, is set aside and named on the hop, because the caller sends its requests over TLS.
  The JSON report names it under `set_aside`, the Markdown report in a line below the hop table, and SARIF in the properties of the hop.
- **26 AgentCore rules** in `engine/rules/builtin/aws/bedrock_agentcore.yml`, each with a STRIDE category, ATT&CK techniques, an OWASP Agentic Top 10 id and the AWS facts it rests on: gateways without inbound authentication, that authenticate callers and authorize none, without a policy engine, with a policy engine in `LOG_ONLY` mode, with debug exceptions, with a JWT authorizer that accepts any token of the issuer, or without a customer managed key; gateway targets that are remote MCP servers, use the gateway's role or a stored API key; runtimes with a literal credential in their environment variables, a resource policy open to every principal, or `PUBLIC` network mode; code interpreters and browsers in `PUBLIC` mode or with an execution role; memories without a customer managed key; policies in `LOG_ONLY` mode, with validation findings ignored, or permitting everything; and execution roles that allow `bedrock-agentcore:*` on every resource, may mint workload tokens for any user id, have a trust policy without source conditions, attach a full-access managed policy or are shared by several resources.
  The rules match on derived facts under `_tc` and fire only on a definite value, so a property that a template leaves to a parameter or a plan computes at apply fires nothing.
  The same rules cover CloudFormation (JSON or YAML, including `cdk synth` output) and Terraform plans, because both are mapped to one typed model.
  AgentCore resources get their own categories and trust zones: runtimes, harnesses, code interpreters and browsers are `serverless` in the private zone, gateways are in the DMZ, memories are in the data zone, a gateway without inbound authentication and a gateway target that is a remote MCP server are in the internet zone.
  On a Terraform plan with AgentCore resources this adds trust-boundary findings between them.
  A gateway whose inbound authentication is not known, and a gateway target whose kind is not known, may be in the zone of its kind or in the internet zone, and a trust-boundary crossing is claimed only where every zone that each end may be in makes it.
  `docs/writing-rules.md` says how a custom rule matches on the derived facts.
- **IAM roles are assembled from the template or the plan**: a role pass at the end of graph construction builds one role model per IAM role, in both dialects, from inline policies, policy resources, attachments, managed policy ARNs (including the form CDK writes with `${AWS::Partition}`, in `Fn::Join` and `Fn::Sub`), the trust policy and the permissions boundary.
  A fact about a role whose policy holds an `Fn::If` is true or false only when every way the choice can fall gives the same answer, and unknown otherwise.
  One condition used twice in a document falls the same way in both places, so two statements that swap the branches of one `Fn::If` have a wildcard in each of the two ways.
  Conditions correlated across two policies, or between a document-level `Fn::If` and an inner one, are still treated as independent, and so are choices inside `Fn::Join`, `Fn::Sub` and nested ifs.
  A role that cannot be assembled completely, because a policy is computed at apply, an attachment names a customer managed policy outside the input, or a transform may rewrite the template, is listed as not evaluated for that reason, and never as a role that allows nothing.
  The vendored data holds 37 managed policy documents; any other managed policy contributes no reach and is listed as not evaluated.
- **What was not evaluated is part of the report**: `ThreatReport.not_evaluable` and the key `not_evaluable` of the JSON output list every resource and role that could not be evaluated in whole or in part, each with a reason and a class, `input_not_analyzed` (the input is there and could not be analyzed) or `outside_the_input` (the answer lies in another stack or beyond static analysis).
  A resource whose properties could not be read raises one info-severity finding, and so does a role the access analysis could not evaluate in full, so those gaps show in every output format; the other entries are only listed, and no severity filter can hide an entry from the exit code.
  A policy that is present and cannot be read, such as a trust policy that is not valid JSON, lists its role as not evaluated with the reason `policy_unreadable` and makes the scan incomplete; a path that depends on it is never dropped without a notice.
  A property that names one resource and holds a list or another type, such as `RoleArn` or `GatewayIdentifier`, lists its resource with the reason `properties_unreadable` and makes the scan incomplete as well.
- **Agent paths in every output format**: Markdown has an "Agent blast radius" section and a hop table for each path, SARIF carries the hops of a path as a code flow of logical locations and validates against the SARIF 2.1.0 schema in the tests, the SVG diagram shows the highest-severity agent path in its attack-path panel, and the Bitbucket report annotates path findings.
  A SARIF path result carries `partialFingerprints.primaryLocationLineHash`, derived from the rule, the entry, the target and the capability, and the diagram panel picks the path with the highest severity, then the surest certainty, then the most hops.
  The Bitbucket result is `FAILED` for a high or critical finding and for an incomplete scan run without `--allow-unanalyzed`, and every format names what was not evaluated.
- **Twelve ATT&CK techniques** are added to the technique database for the AgentCore findings: T1098.003, T1199, T1213, T1548.005, T1550.001, T1552.005, T1555.006, T1567, T1606, T1648, T1651 and T1657.
  `docs/mitre-attack.md` lists the coverage (39 techniques in 12 tactics).
- **Reference resolution for CloudFormation templates and Terraform plans** (the base of the AgentCore attack-path analysis): `ParsedResource` and `InfraNode` gain `references`, which maps each attribute path to what the attribute reads, and `resolved`, the properties with every reference followed. `attribute(path)` returns the resolved value at a path and `attribute_state(path)` says whether it is known, unknown or absent, under one rule: known is said only of a value that is exactly what will be deployed, absent only when the input positively shows that the attribute is not set, and everything the resolver did not, could not or did not finish processing is unknown with a reason. A value is a tree of scalars, lists and maps (`threatcode.ir.values`); a scalar is an ordered run of segments: literal text, an attribute of another node (node address, attribute name, and whether it was written as `Ref`, `Fn::GetAtt` or a Terraform attribute), a CloudFormation pseudo parameter, or an unknown part with its reason and what it is computed from. A list or map can be open: a key or index it does not list is then unknown, not absent, and a map that is open and lists nothing is a resource that is unknown as a whole (`unresolved`). What an attribute reads is a node attribute with a certainty (definite or conditional; `NodeAttribute.key` is its identity without the certainty), unknown reach (`AnyInstance`: some instance of a block, where the input does not say which), or a read that could not be followed (`Unfollowed`, with the reason); `reads(path)` returns what the attribute at a path reads. Every method that takes a path reads it through one normalisation (`path_key`), so `"blk.0.policy"`, `("blk", 0, "policy")` and `("blk", "0", "policy")` find the same thing. Two unknown parts are equal only when they are the same unknown text: every unknown part carries the occurrence it is (`Unknown.occurrence`: the resource and its number among the unknown parts of that resource, plus the path below it that was looked up), because a plan records `aws_s3_bucket.data.arn` and `"${aws_s3_bucket.data.arn}/*"` as the same read and the two are different text; only a template parameter and a value imported under a known name are the same text wherever they stand. CloudFormation: `Ref`, `Fn::GetAtt` in both forms, `Fn::Sub` in both forms including `${!literal}` and the variable map, and `Fn::Join` are followed; `Fn::If` keeps both branches as a choice whose references are conditional; parameters, `Fn::ImportValue`, `Fn::FindInMap` and every other intrinsic function are unknown with a reason. `AWS::NoValue` inside `Fn::Join` or `Fn::Sub` makes the value unknown (reason `not_documented`): the documentation says what `AWS::NoValue` does as the return value of `Fn::If` for a property and nothing about a member of `Fn::Join`, so the result is not guessed. An index into a list after a member that `Fn::If` may remove is a choice between the members that can stand there, never one known value, because the members after a removed one move up. A resource with a `Condition` has conditional `existence` (with the name of the condition in `condition`), on the parsed resource and on the node. What CloudFormation writes when it processes a template is unknown too: a mapping with `Fn::Transform` is one unknown value (as `Properties`, the whole resource), a mapping with a `Fn::ForEach::` key is open, a template-level macro or `AWS::Include` makes every resource unknown as a whole, `AWS::LanguageExtensions` is handled where its constructs stand, and `AWS::Serverless-2016-10-31` makes `AWS::Serverless::*` resources open, or unknown as a whole when the template has `Globals`, opens at every level each ordinary resource that a serverless resource refers to (the transform writes into those: an S3 event source adds to the notification configuration of the bucket it names), and leaves the other resources as stated. Leaving a resource as stated needs proof: everything in `Resources` that is not shown to be one ordinary resource counts as a serverless one (an entry that `Fn::ForEach` generates resources from, a definition a macro rewrites, an entry without a plain type), `Globals` count as part of every serverless resource, and as soon as one of them holds a reference that names nothing the template defines (inside `Fn::ForEach` the name is built from the loop variable, `Bucket${Name}`), every ordinary resource is open. Terraform plans: an attribute that is unknown at plan time (`resource_changes[].change.after_unknown`) is unknown, not absent, and lists what its expression reads; a resource for which the plan holds no `after_unknown` has open attributes, because a missing value may be one the plan left out. No mark that says "unknown" is dropped: `after_unknown` is walked once per resource without a depth limit, so a mark that lies deeper than the 100 levels values are resolved to still makes what is above it unknown, and marks that do not have the shape of the planned value (a mapping beside text, a list of another length) make that value unknown as a whole, with the reason `malformed_input`. A write-only argument (Terraform 1.11) is null in a plan whatever the configuration sets and is not marked, so a planned null is read as "not set" only where the configuration does not say otherwise: an argument whose name ends in `_wo`, one that reads an ephemeral value, or a constant that has a value is unknown with the reason `write_only`, not absent (a write-only argument under another name that is set from a variable is not told apart from one that evaluates to null). Policy documents are read through one call, `policy_document(path)`, whose result says where the document comes from: rendered (JSON text the plan holds, or a mapping a template states), recovered and assumed, opaque with the reason, or, for a document under `Fn::If`, a choice of these (`DocumentChoice`). An `aws_iam_policy_document` that is deferred to apply is rebuilt from its arguments into IAM JSON shape, with `&{...}` policy variables rendered as the provider renders them and `source_policy_documents` and `override_policy_documents` merged by the provider's rules when every `Sid` is known: the documents are merged in the order sources, own document, overrides, each hands on its `Id` if it has one, the higher `Version` is kept, a statement with a `Sid` takes the place of the earlier statement with that `Sid`, and a document without statements renders no `Statement`; an `Id` or `Version` that cannot be told is unknown, never left out. The fixture `tests/fixtures/terraform_refs/policy_twins` holds twelve documents twice, once with known inputs, which the provider renders, and once with an input that is known only after apply, which is recovered, and the recovered document never contradicts the rendered one. A plan does not carry `dynamic` blocks: its configuration holds only the blocks written out, and for an attribute written as blocks (the ingress rules of a security group) one expression that names what the written blocks refer to. A planned block that no configuration block fits, any planned block that is not paired for certain when there are more planned blocks than written ones, and every member of such an attribute therefore reads something that could not be followed (`Unfollowed` with the reason `dynamic_block`), so that a statement a `dynamic` block generated never stands for the resource of the statement written beside it (fixture `tests/fixtures/terraform_refs/dynamic_statements`); because a plan records that an attribute reads the data source and not the expression (`replace(data.aws_iam_policy_document.read.json, ...)` looks the same as the plain reference), the rebuilt document is handed over as an assumption with conditional certainty and is never part of the resolved value, where the attribute stays unknown. `node_scope(value)` says whether a value stands for one attribute of one node and how sure that is: definite only for a CloudFormation reference, at best conditional for a Terraform value that is unknown at plan time. Raw `.tf` files: a value is known only when the file shows that it is a plain literal, and everything else is unknown with the reason "scan the plan JSON instead". The dict python-hcl2 returns does not show that (it takes the outer quotes off any expression that starts and ends with a quote, so `acl = "prod" == var.env ? "private" : "public-read"` arrives as text, and it keeps backslash escapes as written), so `.tf` files are read with their parse tree: a string is a literal only when it is one quoted string token without an interpolation or a directive, and its text is the token with the HCL escapes decoded; a number, `true` and `false` are literals; a heredoc, a conditional, an operator, a function call and an object with a computed key are unknown. The blocks a `dynamic` block generates are unknown. Resolution runs under a budget (4,000,000 units plus 8 per input value, which resolves plans of several megabytes and a 330 KB plan with 900,000 references) and a depth cap of 100 levels, in time linear in the input. Every loop of the resolvers charges the budget for the work it does (per value looked at, a null included, per member merged, per pair compared, per read carried), the steps charged and their limit are in the parse metadata (`resolution_steps`, `resolution_step_limit`), and a fuzz test over nested and repeated shapes holds the work done, counted in interpreter calls, to a fixed number per step. Values keep their hash, so telling one value from many others is one lookup: nested `Fn::If` with long branches that differ at their end (46 seconds for 1 MB) and many configuration blocks with constants of their own against long planned lists (111 seconds for 1.7 MB) now take under half a second. When the budget runs out nothing reads as absent: what was not resolved is unknown with the reason `budget`, every resource that is not whole has `truncated` set, and `resolution_truncated` is in the parse metadata and in `InfraGraph.metadata` (`InfraGraph.truncated_nodes()` lists the nodes); `resolution_gaps` lists what else the input holds that could not be resolved, and `ParsedOutput.gaps` and `InfraGraph.gaps` hold the same with a typed reason each (`Gap` with a `GapReason`, a detail and a count). Input of the wrong shape is unknown as well, never empty: a resource whose `Properties` (CloudFormation), planned `values` (Terraform plan) or body (raw `.tf`) is not a mapping is unknown as a whole with the reason `malformed_input`, has no raw `properties`, is named in a warning and listed in `resolution_gaps`. Rules are evaluated on it as on a resource that sets nothing, and the engine adds one finding, `RESOURCE_NOT_EVALUABLE` ("Resource could not be evaluated", severity info, with the reason in its metadata), which says that the other findings on the resource, and their absence, say nothing about what it sets. Nothing that a scan reported before is lost: `Properties` or planned `values` that are `[]`, `""`, `0` or `false` were always scanned as a resource without properties (a bucket of that kind has `S3_NO_ENCRYPTION` at high severity and two medium findings) and still are, so a gate with `--min-severity` fails on them as it did. Properties of another shape that hold something (a list with members, text, a number) stopped the graph from being built (`threatcode scan` failed on them and `threatcode fs` reported the file as not analyzed); they are now scanned the same way, and `InfraGraph` treats properties of another shape from any parser alike. `ThreatReport.not_evaluable` lists the resources concerned and `ThreatReport.incomplete` says whether there are any, which ends `threatcode scan` with exit code 3 (see Changed). A Terraform module nested more than 50 levels deep is still not read, and `resolution_gaps` now names it. CloudFormation dependencies are unchanged: a reference adds no dependency edge. Dependencies say how sure they are: `ParsedResource.dependency_certainty` names the dependencies that are not definite (an instance paired by its `for_each` key or count index, or one of the instances of a block read as a whole), and `InfraEdge.certainty` carries it, conditional also when one of the two nodes exists only under a condition. `threatcode.ir.values`, `threatcode.ir.attributes` and `threatcode.ir.policy_documents` define `__all__` (33, 1 and 7 names): the types of resolved values and the functions that read them. What parsers use to build values moved to the private module `threatcode.ir._build`, where known text, unknown parts and "not set" are each made in one place that asks for the proof.
- **Terraform plan fixtures made by Terraform**: `scripts/regen_terraform_fixtures.sh` regenerates the plan fixtures under `tests/fixtures/defects`, `tests/fixtures/terraform_refs` and `tests/fixtures/agentcore` from the `.tf` sources beside them with `terraform init`, `validate`, `plan -refresh=false` and `show -json`, pinned to the AWS provider 6.73.0 by a shared lock file, and writes a provenance file next to each plan. Terraform runs in an empty environment with mock credentials, and every command after `init` has its network access pointed at a closed port. The sources are read as HCL, block by block (`scripts/terraform_fixture_checks.py`), so the quoting and spacing of block labels make no difference, and what is not on a list is refused: a top-level block other than `terraform`, `provider`, `variable`, `locals`, `output`, `resource`, `data` and `module`, a data source that is not on the allowlist (`aws_iam_policy_document` only), a resource that is not an `aws_` type, a provisioner, a function that is not on a list of 27 functions that compute from their arguments alone (`file()`, `templatefile()`, `fileset()` and their kind would put the content of a local file into a committed fixture; calls are looked for in every argument of every block, also inside the `${...}` and `%{...}` of a string), `path.*` and `terraform.*`, a provider other than `aws` or without the `skip_*` switches, a provider argument other than `region` and the `skip_*` switches (no proxy, no CA bundle, no endpoint, no nested block), a `provider` meta-argument other than `aws`, a `providers` argument on a module, a `required_providers` entry in any form but `aws = { source = "hashicorp/aws", version = "..." }` (HCL also writes an object with `:` for `=` and with a key that is an expression, `("source")`, which a search for `source =` does not find), a backend, and a module that is not a local directory below the fixture. Syntax on which this reader and Terraform could disagree about where a string ends or what it says, so that a block could hide in what the check takes for text or a name could be another name to Terraform, is refused as well: backslash escapes other than `\n`, `\r`, `\t`, `\"` and `\\`, which are decoded as HCL decodes them (Terraform reads the module source `./a\u002f..\u002f..\u002fm` as `./a/../../m`, a directory outside the fixture), a resource or data source type that is not a plain name, heredocs (one whose marker holds a dash, `<<A-B`, hid a `data "external"` block behind it), quoted strings that do not end on their line, comments other than `#`, comments inside `${...}`, brackets that do not match, a block that is not closed, a `terraform`, `provider`, `resource`, `data` or `module` block inside another block, and every character that is not printable ASCII, a tab or a line feed. After `terraform init` the lock file it leaves is checked too, as Terraform's own reading of the sources: it has to name the pinned AWS provider and nothing else, or the run stops before `validate` and `plan`. Output that holds an account id other than the documentation ids, a user name, a host name or a local path is refused. Two runs over the same sources differ in the `timestamp` and in the order of `relevant_attributes` and in nothing else: each provenance file names these two fields under `varies_between_runs`, the script keeps the committed fixture when nothing else differs, and `--check` writes nothing, not the shared lock file either, and fails when a committed fixture is not what Terraform produces now.
- **Declared trust zones, boundaries and edges in the graph** (groundwork for design inputs, #4): `ParsedResource` gains `trust_zone` (overrides inference when set), `boundary` (a declared boundary id; an edge between two different boundaries in the same zone is a trust-boundary crossing) and `evidence` (`config` or `design`). `ParsedOutput.edges` lets a parser state edges directly as `ParsedEdge`; a declared edge that repeats an inferred one merges its metadata. Unknown zones, edge types and evidence values raise `ThreatCodeError`. IaC output is unchanged, which a new golden test over 24 fixtures (`tests/test_ir/test_golden.py`) enforces.
- **Fact registry and AWS data snapshots for Amazon Bedrock AgentCore** (the data under the AgentCore rules and attack paths): the new package `threatcode.agentcore` ships `data/facts.json`, a registry of the facts that the AgentCore rules and the capability catalog may rest on, each with a stable id, the claim, its source, the field or passage that supports it, the date it was checked and what depends on it. A fact is `verified`, `unresolved` (its sources give different answers, which are listed with the evidence for each, so that whatever depends on it has to hold for all of them), `superseded` (true when it was published and no longer, with the date and the source of the change) or `dropped` (not confirmed, with the reason); only a verified fact can be cited as a basis. A source must be an https URL with a host name, and a fact can name further sources, the day a source was published and how it was read where an automated fetch was not possible. Facts about the vendored data carry machine checks that the tests re-run against the snapshots; `load_facts().summary()` computes the registry's figures (facts by status, machine checks, source hosts) and the wheel smoke test prints them, so no count is written down here or in the code. Next to it, under `data/snapshots/`, are 86 files of public AWS data retrieved on 2026-11-22 and one file that lists the AWS partitions (1.0 MB), with a manifest that gives the source URL, retrieval date and SHA-256 of each, and for the file of partitions how it was made instead of a download: the CloudFormation resource type schemas of all 27 `AWS::BedrockAgentCore::*` types and of ten IAM, Lambda, S3, ECR, Secrets Manager, DynamoDB and KMS types, reduced to the fields ThreatCode reads; what the CloudFormation template reference documents for `Ref` and `Fn::GetAtt` on those types; the IAM service reference of `bedrock-agentcore`, `bedrock`, `ecr`, `s3`, `secretsmanager`, `lambda`, `sts`, `iam`, `dynamodb` and `kms`, including which IAM actions authorize each API operation; the full document of 37 AWS managed policies; an index of the 1,642 AWS managed policies that AWS's managed policy reference lists, which says for each whether its current version holds a Deny statement; and the AWS partitions with the codes of their Regions and their URL suffixes, as botocore's `partitions.json` lists them (reduced by the refresh script from the `partitions.json` of botocore 1.44.11 as installed, not downloaded; the first refresh downloads it), which the access analysis reads to tell a Region code from a name. That reference is not a list of every AWS managed policy (it leaves out deprecated policies and a few others, some of which hold a Deny), so a policy that is not in the index is unknown, and nothing is assumed about what it allows or denies. `threatcode.agentcore.snapshots` answers questions about this data offline (does a resource type have a property path, which enum values does it allow and is a property required, what does `Ref` return and which attributes does `Fn::GetAtt` offer, is an IAM action known, which resource types and ARN formats does it apply to and which actions authorize an operation, the document of a managed policy or whether the index says it holds a Deny) and reports a value it does not know as unknown, never as an error and never as a match; an IAM action that the snapshot does not list is told apart from one that it lists without a resource type, and an API operation for which the reference names no authorizing action is marked as unpublished, not as needing none. `threatcode.agentcore.validators` checks hand-written tables against both: every property path and enum value against the schemas, every IAM action against the service reference, and every rule (under `metadata.facts`, and under `metadata.facts_either` for an unresolved fact) and capability against the fact registry, where citing no fact, an unknown fact, a dropped or a superseded one fails. The citation check covers every built-in rule that is an AgentCore rule, in whichever file it lives: a rule whose resource type, id, condition, metadata or file name says AgentCore, or that cites facts at all. A validator that is given nothing to check (an empty table, a generator that was already used up, a rule file without rules) raises `NothingToCheckError` instead of reporting no problems, and a machine check of an unknown kind or with a misspelt, missing or mistyped argument is refused when the registry is read. `scripts/refresh_agentcore_data.py` downloads the snapshots again from three AWS hosts and from one file of botocore's public repository, `partitions.json` on its default branch, and nothing else, without credentials, and `--check` reports drift without writing; the scheduled workflow `agentcore-data-drift.yml` runs it monthly and fails when AWS serves different data. `scripts/smoke_test_wheel.sh` builds the wheel itself when it is given none and proves that the data files are inside it and readable from the installed package.
- **Static model of IAM policies** (the evaluator under the AgentCore attack paths and the two IAM rules): the new package `threatcode.iam` works out from policy documents alone, without a call to AWS, what a role must and may be allowed to do. `parse_policy` reads a policy (a JSON string or a mapping whose values may still hold unresolved references) into immutable typed values and refuses what AWS refuses; `load_policy` returns an `OpaquePolicy` for a policy that cannot be read, which counts as "may allow and may deny anything" and never as "allows nothing". `decide` says whether one action on one ARN is allowed and which statements and resource patterns say so, `grants` lists the Allow statements for an action with the scope of each, `trust` reads a trust policy, and `pass_role` checks the three legs of handing a role to a service. Every answer is `definite`, `conditional` or `unknown`: what is `definite` AWS allows whatever the request context, and what AWS allows always has a certainty. The evaluator is held to 880 cases recorded from the IAM policy simulator (`tests/fixtures/iam_oracle`, recorded once with `scripts/record_iam_oracle.py`, compared offline), with ten documented cases in which it is more careful than the simulator. Where the recording leaves a rule open the answer is neither yes nor no: a `NotResource` wildcard that a colon follows, and a wildcard of a Deny that has to match a colon and is not a `*` at the end of the pattern, keep a request out of `definite` and inside what may be allowed; `threatcode.iam.match` names both open points and what a future recording needs to settle them. A trust policy counts as pinning `aws:SourceAccount` or `aws:SourceArn` only through a value that restricts, a literal account id or an ARN pattern that fixes at least the account; a wildcard or an unresolved value is no pin. `Premises` say what a question may take as given about unresolved references: a `Binding` is a fact, whose text can be a composed value so that two spellings of one resource (an ARN by reference, and that ARN written out around a name) compare as equal, and an `Assumption` is not a fact, so an answer that needs one is `conditional` and names it; `propose_assumptions` says which assumptions would make a pattern match an ARN and takes none itself. `decide` accepts the account that owns the resource (`resource_account`) and then answers `definite` only when that is the account of the role for certain, because its rules are those of requests within one account. `classify_resource` says what a resource pattern is as it is written: every resource, a wildcard, one resource named by text, one reference to a node attribute and nothing else, such a reference inside other text, or what lies below one; a pattern that merely holds a reference to a node is never reported as that node. The work of one question is bounded by a `StepBudget`, a role may hold 1,000 policies, patterns are matched without regular expressions, and a question that exceeds a limit raises `MatchLimitError` instead of answering. A statement built by hand goes through the same refusals as one that is parsed. What is not modeled (service control policies, session policies, condition evaluation, cross-account evaluation and authorization outside IAM policies) is listed in `threatcode.iam.DECLINED`.
- **A sample corpus for the AgentCore analysis** (`corpus/agentcore`): links, pinned commits and scripts that fetch public AWS samples holding AgentCore infrastructure as code, synthesize them inside a container with no network, scan them, and draw the findings to label for a precision estimate.
  No sample is stored in the repository.
  The corpus has been run on 59 repositories, in two scans, and `docs/agentcore.md` holds the results.
- **A proof lab kit for the AgentCore paths** (`lab/agentcore`): scripts, two stacks and a runbook that deploy a vulnerable and a fixed stack into an AWS account of your own and check each reported path from inside an agent runtime.
  The kit was written without being run, and no result of it is reported anywhere.
  Its recorder makes the calls of `threatcode agentcore snapshot`, in its order, for the run's own resources only, a listing of the account cut down to the run's entries, and writes them in the format of the collector's recorded test answers.
  The runbook's recording step also runs the collector against the lab, replays the recording through it offline and compares the two, call by call, in outcome and in content.
- **A permissions boundary is evaluated**: the IAM evaluator reads a role's boundary as one more set of statements that every request must pass.
  A boundary that allows a request for certain no longer caps it at conditional, and the evidence of the grant names the statement of the boundary that lets it through (`boundary` in the JSON, and in the description of the finding); one that only may allow it still caps it, and one that cannot allow it removes the identity grants, as before.
  On the fixture `permissions_boundary` the six memory and image paths of the CloudFormation forms are now definite.
  240 boundary cases join the cases for the IAM policy simulator in `tests/fixtures/iam_oracle`.
- **`threatcode scan --managed-policy KEY=FILE`** (and `managed_policies` of `threatcode.scan` and `threatcode.analyze`): the document of a customer managed policy that the input names by ARN and does not define, such as a permissions boundary an administrator created, so that its role is evaluated in full.
  `KEY` is a full ARN or a policy name with an optional path; a name matches the ARN a template writes with `${AWS::Partition}` and `${AWS::AccountId}`.
  The file is parsed as a policy document in the input is, an AWS managed policy is never overridden, a key that matches nothing is an error, and the evidence of every finding that rests on the document names the file.
  The lab kit's scan step passes the shipped boundary with it.
  The file must be a regular file: a directory, a pipe or a device is refused with exit code 2.
- **An Allow with `NotResource` that covers everything is no grant**: the IAM evaluator asks, for each action, whether the patterns of a `NotResource` leave an ARN of the action uncovered.
  When they cover every ARN the action can take, such as `NotResource: "*"`, the statement grants nothing and no path rests on it.
  When they leave an ARN uncovered it is a grant, and when ThreatCode cannot tell which holds, because a pattern is built from a parameter, it may still grant something and the reach that rests on it is unknown and not definite.
- **A policy with a value of the wrong type is unreadable**: a value that AWS refuses, such as a number as a `Sid` or as an `Action`, or null as an `Effect`, makes the policy unreadable.
  A number as the `Id`, and null as the `Version` or a `Sid`, are still read.
  The role is listed as not evaluated with the reason `policy_unreadable`, and the scan is incomplete.
- **`--min-severity` says in every output that it left findings out**, as Markdown already did: when the filter removed at least one finding, the JSON report has a top-level `filter` object with `min_severity` and `left_out`, SARIF has the same two values in the `properties` of the run, the details of the Bitbucket report, the description of the ATT&CK layer and a line of the diagram say how many findings below the severity are not shown, and the `misconfig` section of `fs` and `repo` has the `filter` object; a row of `agent_blast_radius` whose finding was removed has `left_out_by_filter: true`.
  A report that no filter changed is written byte for byte as before.
- **An optional collector for a deployed account**: `threatcode agentcore snapshot --profile P --region R` reads the AgentCore configuration of one account and one Region, with the targets its agents can reach, into a snapshot file that `threatcode scan` reads as a plan over the deployed account; it needs the new `aws` extra (`pip install 'threatcode[aws]'`).
  It makes only the read calls of a fixed list, refused by a guard on each client before any other request is signed, and `threatcode agentcore policy` prints an IAM policy that allows exactly those actions and denies the ones that return secret values, memory contents, image content or data.
  Each answer is cut down in memory to the fields the analysis needs; of an environment map it keeps the names, and a value only when it equals the name, the id or the ARN of a resource of a kind an agent can own that the run collected, which the snapshot holds already, and never of a role, an IAM policy, a runtime, an endpoint, a harness, a gateway or a gateway target; a secret that happens to equal one is written.
  Account ids are replaced one to one by default, and the file is written with mode 0600 outside git work trees.
  A read that was denied, throttled, failed, cut short, or not made because what it would carry could not be sent safely (a bucket of an unknown Region) or is not known (the version of a runtime that no endpoint names) is a gap, and the scan lists what was not collected, also for a snapshot in which every listing was denied and that so holds no resource.
  A read derived from an earlier answer whose value was withheld or missing is recorded as not made (`value_withheld`, `value_missing`), a gap for a read not made names the item concerned, and a withheld endpoint version is one reason, not two.
  The snapshot command ends as incomplete, with exit code 3, exactly when a scan of it lists something as not collected, and the scan ends with exit code 3 as well.
  Every call stays in the account of the profile and the Region of `--region`: the guard checks every ARN a request carries before it is signed, and a call that would name another account, Region or partition (a gateway target's Lambda function of another account) is not made and is a gap; the docs say what the policy's `lambda:GetFunctionConfiguration` on `*` lets the identity read and how to remove it.
  A redirect that S3 answers is refused before botocore follows it and leaves that one bucket's policy unknown; the run goes on.
  The buckets are listed in pages of up to 1,000 on every request, since S3 answers the Region of a bucket, in which its policy is read, only to a listing that carries a parameter, and the guard refuses a listing without the page size.
  Every kept value but a reviewed few (a resource's state, the model a harness calls) is needed: one AWS answered in a form the collector does not keep (a policy document, a trust policy, a Cedar statement, a role's or an attached policy's name or ARN, a boundary, a customer managed policy's default version, the role an agent or a target runs as, the name or id by which a listing names a resource) is withheld and makes the snapshot and its scan incomplete.
  The scan lists it as not collected and never explains it with the wording of a plan.
  A structure or a list that was withheld is written as unknown, never empty, and a withheld ARN stays unknown, with no resource policy written for it.
  A member that botocore's model requires and an answer leaves out, such as the `roleArn` or the `containerUri` of a runtime, is not collected either: it is unknown, never absent, and, where the converter reads it (`allowlist.READ_REQUIRED`), the snapshot and its scan are incomplete with that reason; the members are those of `allowlist.REQUIRED`, which a test holds equal to the model, and a required member that no part of the analysis reads, such as the `status` of a runtime, leaves the snapshot complete.
  The settings of S3 buckets, DynamoDB tables and Lambda functions, which the collector never reads, are marked unknown.
  A rule is not decided on a value that was not collected: a snapshot scan reports no missing encryption, versioning, logging, recovery, autoscaling, dead-letter queue or VPC on settings nobody read, and a plan is read as before (issue #5).
  A condition reads the part of a value it is about, so `exists` and `not_exists` on a block that is there are decided whatever one of its members is, and a comparison on one member reads that member.
  The scan says so once per kind: an entry of what was not evaluated with the reason `settings_not_collected` and the `kind` `resource_kind` names the settings and the rules that were not evaluated, and apart from them the rules that can also fire on what was collected, such as `S3_PUBLIC_ACCESS` on a bucket policy, as evaluated on the collected values only.
  The kinds are worked out from the rules: S3 buckets, DynamoDB tables, Lambda functions and Secrets Manager secrets for settings the collector does not read, and AgentCore runtimes and harnesses for the values of their environment variables, which it withholds unless a value equals the name, the id or the ARN of a resource of a kind an agent can own, collected in the same run, so that `AGENTCORE_RUNTIME_SECRET_IN_ENV` is named as evaluated on the collected values only: a kept value that has the shape of a credential makes it fire.
  The entry is of the class of what lies outside the input, so it does not make the scan incomplete and a complete collection scans with the exit code it had.
  A snapshot holds what the collector kept and nothing else: the resolved properties of each of its resources, and every block in them, are open, so that an attribute or a member of a block the converter writes is known, or known not set where AWS answered none, and every other one, such as the `tracing_config` of a function, the `recovery_window_in_days` of a secret or the private endpoint of a JWT authorizer, was not collected.
  A list is as long as AWS answered, except the audiences, clients, scopes and custom claims of a JWT authorizer, of which the collector keeps only whether each is set, and the map of environment variables holds every name AWS answered.
  A condition of a custom rule on such an attribute is undecided, as one of a built-in rule is, `exists` and `not_exists` included, and never makes the rule fire, while a condition on a derived fact (`_tc`) is decided by the fact's own value; no entry of what was not evaluated names such an attribute, because the entries name what the built-in rules read.
  The keys known not set are named in `MapValue.unset`, a new field of `threatcode.ir.values` that is empty in every plan and template, whose results do not change.
  The collector keeps no rotation setting of a secret, so `SM_NO_ROTATION` is undecided on a snapshot like the other rules on settings nobody read, and never fires on one.
  No text that comes from resolving credentials is shown, so what a `credential_process` program prints never reaches the terminal.
  No record of the loggers of botocore, boto3, urllib3 and s3transfer reaches any handler during a run, and one line names the profile before its `credential_process` runs.
  A config file that does not parse is refused with exit code 2, and the proxy and CA settings of the machine are named, never by value, before the first request.
  A snapshot is at most 256 MiB, one limit for the collector and for `threatcode scan`, which reads a snapshot past the 50 MB limit of other inputs, as `threatcode fs` and `threatcode repo` do; a larger collection writes nothing and ends with exit code 1, naming the limit as the scan does.
  A snapshot of more resources than one scan takes is scanned, up to 9,000, with the agents, what belongs to them, the functions their gateway targets name and their roles first, then what a policy of those names by its ARN, its id or its name, with the role it runs as, step by step as far as the analysis gains roles, and lists what it left out per kind as not collected, with what it kept whole.
  A snapshot with two records of one call is refused, and loading and converting one take time linear in its size; a value AWS answered as absent, such as a runtime's artifact, is absent, and the gap of an AWS managed policy that was not read names the policy.
  Every value a read did not return, or that was withheld, is unknown with the new reason `not_collected` and says what it is and why, never with the wording of a plan; a resource policy that was not collected may deny, so the path through it is conditional and names it, and a role whose policies were not collected is listed under its address with each part that was not collected, also where an agent may gain it through a hop, not as policies outside the input.
  A runtime whose configuration was not collected is one `not_collected` entry, which says once that its role was not collected too, and the scan is incomplete.
  A resource policy whose read did not return is a node whose existence is not known: it takes part in the access analysis and raises no rule finding and no trust-boundary threat of its own.
  The collector has not yet been run against a real account; `docs/agentcore.md` says what it reads, what it never reads and what it keeps.
- **An agent's own resource named by its id or its ARN**: a whole value of an agent's environment names a resource as the agent's own also when it equals the resource's id or its ARN, where the input states that identifier as text and no other resource of the kind could carry the same text, as in a plan over deployed infrastructure and a snapshot; the rule for names is unchanged, and a template or a plan that creates its resources is read as before.
  A resource is never a rival to itself, an id or an ARN that the input does not state rivals nothing, and an unknown name rivals a match by id only where the kind's vendored name pattern admits the value, so a memory whose name was not collected no longer keeps other agents from naming their own memory by its id.
  The item of `own_named_by` then has `holds` set to `id` or `arn`, and the Markdown report says "which holds its id" or "which holds its ARN" after the variable.

### Changed
- **Breaking: a recognized input without resources is an error**: `threatcode scan`, and `scan()` and `analyze()` in the Python API, reported "Scanned 0 resources, found 0 threats" and exited 0 for a file they recognized but found nothing in, such as a `variables.tf`, a plan that only destroys, or an MCP config with no servers. That reads like a clean result for a file that was never checked, so `threatcode scan` now exits 1 and the Python API raises `NoResourcesError`, which names the file and its format. `NoResourcesError` is a new subclass of `ParseError`, importable from `threatcode` and `threatcode.exceptions`; catch it to keep treating such an input as a pass. `threatcode fs` is unchanged, because files without resources are normal in a directory walk.
- **Breaking: `threatcode scan` exits with code 3 when a resource or a role of the input could not be evaluated**, with or without findings, and takes the `--allow-unanalyzed` flag that `fs` and `repo` have.
  Before, a template with a resource whose `Properties` cannot be read, or a role that could not be assembled for a reason in the input, was reported with an info finding and exited 0 or 1, which a severity filter could turn into a clean-looking exit 0.
  The code rests on `ThreatReport.not_evaluable`, which no severity filter touches.
  What the input only names, such as a role or a managed policy of another stack, is reported with a reason of the class `outside_the_input` and does not end a scan with 3.
  `threatcode fs` and `threatcode repo` count a resource that could not be evaluated in a file they did analyze, and exit with 3 for it as well; the count is `resources_not_evaluable` in the `misconfig` section.
- **Breaking: `threatcode fs` and `threatcode repo` exit with code 3 when the scan is incomplete**, that is when an IaC file or a lockfile could not be analyzed, whether or not there are findings. Before, such a run exited 0 or 1 like any other, so a pipeline could pass on a scan that had left a template or a lockfile out. The files are named on stderr and listed under `failed_files` in the section of the scanner that left them out (see Fixed). The new `--allow-unanalyzed` flag restores exit codes 0 and 1 and still reports the files. The exit codes of both commands are now 0 for nothing found, 1 for findings or an error before the scan could run, 2 for a usage error such as an unknown option, and 3 for an incomplete scan, which takes precedence over 1. Codes 0 and 1 keep their meaning, and 2 is what the CLI has always returned for a usage error, which is why an incomplete scan does not use it: a pipeline can tell a mistyped flag from a scan that left files out.
- **Breaking: a lockfile that cannot be read is an error**: the lockfile parser took a `conan.lock` that is not valid JSON and a `pubspec.lock` that is not valid YAML for lockfiles without dependencies, and read a `poetry.lock` or `Cargo.lock` that is not valid TOML line by line for whatever it could find. `threatcode vuln`, `threatcode sbom` and `threatcode license` then printed "No dependencies found" and exited 0, or reported on part of the file, which reads like a lockfile that was checked. `LockfileParser` now raises a `ParseError` that names the file and the syntax error, the three commands exit 1 with it, and `threatcode fs` lists the file as one it could not analyze (see Fixed). A `poetry.lock` or `Cargo.lock` is never read line by line: when no TOML library can be imported, which an installed ThreatCode always has (`tomllib` from Python 3.11, the `tomli` dependency below it), the `ParseError` says that a TOML library is missing. Lockfiles that are read line by line anyway (`yarn.lock`, `requirements.txt`, `go.sum`, `Gemfile.lock`, `mix.lock`) have no syntax to get wrong and are unchanged.
- **Terraform data sources are not resources of a plan**: `planned_values` lists a data source only when Terraform defers reading it to apply, which it does when an argument is not known yet. A deferred `aws_iam_policy_document` was therefore a node of the graph while the same data source read during the plan was not, and raw `.tf` input never had data sources as resources. The plan parser now leaves data sources out: a reference made through one reaches the resources it reads, and a policy document is rebuilt for the attribute it is assigned to, as an assumed document (`policy_document`). Plans whose data sources were all read while planning, which includes every plan without unknown values, give the same resources as before.
- **Edges past the edge limit of the graph are counted, not listed**: `InfraGraph` takes at most 50,000 edges and logged one warning for every edge past that. Now that references resolve in full, a plan of 300 KB in which 300 roles each read 1,000 buckets has 300,000 dependencies, which made 250,000 warning lines. The graph now warns once when the limit is reached and once with the number of edges it did not take, which is also in `InfraGraph.edges_skipped` and, when it is not zero, in `InfraGraph.metadata["edges_skipped"]`.
- **The Helm fallback reads templates in subdirectories of `templates/`**: when the Helm CLI is not installed, a chart is read by a built-in fallback, which looked only at the `.yaml` and `.yml` files directly in `templates/`. It now reads those in every directory below `templates/`, as Helm does, so resources in such templates are scanned where they were left out without a word. Files whose name starts with `_` are still skipped, and a byte order mark at the start of a template file is dropped.
- **The Markdown diff puts a hyphen between a threat and its resource**: `threatcode diff --format markdown` wrote an em dash between the title and severity of each added or removed threat and the address of its resource. The separator is now a hyphen with a space on each side, as in `- **Title** (severity) - address`, so a script that splits these lines on the dash needs the new separator.
- **`threatcode fs` scans in name order**: the directory walk of `fs`, `repo` and the secret scanner visited files in whatever order the file system listed them, so the order of findings could differ between machines. Files are now visited in name order, directory by directory.
- **Output is refused when `-o` is a directory**: every command that takes `-o` now stops with "output path is a directory, not a file" and exit code 1.
- **A report that a filter emptied says so**: the Markdown report named "No threats detected." for a scan whose findings a severity filter had removed.
  It now says that no threats at or above the level are shown, and how many findings the filter left out; the summary line says how many attack paths it left out.

### Fixed
- **The collector reads IAM's answer for a managed policy that does not exist as absent**: `GetPolicy` and `GetPolicyVersion` took `NoSuchEntityException`, the name of the error in botocore's model, for the code of a policy that does not exist, while IAM sends `NoSuchEntity`, the code that shape gives, so such an answer was a failed read and made the snapshot incomplete; it is now absent, and the test that holds the absent codes to the models compares the codes AWS sends.
- **A value of which a part was not collected is filed as not collected**: a policy value that mixed a part a read of the account did not return with a part unknown for another reason, such as the budget of the resolver, was filed as an opaque policy, a reason that places it outside the input, and the record of a permissions boundary that names a policy whose document was not collected, of the policy that stands for a role's policies that were not collected, and of the rest of a list of attached policies did not say that it was not collected.
  Such a value is now filed as not collected, with what was not collected, so the scan is incomplete and ends with exit code 3.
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
- **A format detector that raises no longer hides a file**: an exception from a parser's detector was logged at debug level and the parser skipped, so a file no other parser claimed ended as an unsupported format, which `threatcode fs` passes over as unrelated.
  Such a detector is now a failure of its parser for that file: unless another parser claims the file, its scan fails with the reason and `threatcode fs` lists it among the files it could not analyze.
  A text detector that raises claims an unloadable file when no other text detector does.
  The detectors shipped with ThreatCode check the shape of the data before they read it, so none raises on a shape that is not its input.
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
  Reach to such a resource goes to the blast radius and not into a path finding, and the row says why: `own_named_by` in the JSON lists the environment variable by name or the container URI, and the Markdown report says it in the Finding cell.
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
  No page of AWS's documentation read says that a create without tags needs no more than the create action, so the example `passrole_privesc` reports its one attack path as conditional and names `call-without-bedrock-agentcore-tagresource`; a live account has to settle it.
- **A standalone resource policy is another resource's only where its text fits no spelling AWS accepts**: a policy that is a resource of its own names its target in a property, and it is taken to be about another resource only where that text cannot be any spelling of the target that AWS accepts there.
  A secret policy may name the secret by its name, its complete ARN or a part of the ARN from its start, so a Deny on a secret named by a partial ARN still applies.
- **Finding an agent's own resources scales with the input**: the work grows with the number of agents and not with its square, and matching a value against resource names that have unknown parts no longer compares it with every such name.
- **The corpus run counts the three kinds of finding of the access analysis apart**: attack paths, role-level findings and roles not evaluated, by the rule family `corpus_label.classify` reads.
- **A template with no resources, such as the file `cdk synth` writes for an empty stack, was refused as an unsupported format or counted as a failed file**: `threatcode scan` now reports it as a CloudFormation template with no resources, with the error type and exit code 1 of every recognized input without resources, and `threatcode fs` and `threatcode repo` list it under `templates_without_resources` in the `misconfig` section and no longer end with exit code 3 because of it; a template whose `Resources` section holds entries that cannot be read is not this case and is reported as before.
- **An output path that cannot be written ended in a traceback**: `-o` with a parent that cannot be created or is a file, a directory without permission, or a name that is too long now ends in one line on stderr and exit code 2, in every command that takes `-o`.
  The refusal of `-o` on a directory exits with 2 as well; it exited with 1.
- **An Allow with `NotResource: "*"` was listed as a grant on every resource**: such a statement allows nothing (the recorded case `not-resource-s3-allow-03` is denied on every ARN), and it made `AGENTCORE_ROLE_USER_ID_TOKEN` fire on a role that cannot mint a token.
  It is no longer listed.
- **Text that looks like a mention could notify someone from a Markdown report**: a token such as `@octocat` in a resource name or a rule text is now put in a code span, which stops the mention on GitHub and Bitbucket and keeps the text visible.
  This has not been checked against a live page of either.
- **Input with a lone surrogate crashed a report**: a `\ud800` escape in a template, or inside a policy given as a JSON string, was copied into the report, where it could crash the write or leave an escape that a strict JSON reader rejects.
  Input that holds one is now a parse error, and a nested JSON document that holds one is unreadable and its role is listed as not evaluated.
- **A control character in a resource name made the SVG diagram unparseable**: a name that holds a character XML does not allow, such as a control character below U+0020 other than tab, line feed and carriage return (a logical id written with a JSON escape can hold one), was written into the SVG as it was, and the file was not well-formed XML.
  The diagram formatter now writes the replacement character U+FFFD in its place, in every text it writes.
- **`IAM_WILDCARD_ACTION` and `IAM_OVERPERMISSIVE_ROLE` never fired on CloudFormation and missed most layouts**: both rules did a substring match on the text of a Terraform-only property, so a CloudFormation template, an action written as a list, a role's inline policy, a policy in any JSON layout other than the minified one, and a principal written as `{"AWS": "*"}` were all passed over.
  Both rules keep their ids and now read facts derived from the parsed policies, so they fire on every layout in both dialects; `IAM_WILDCARD_ACTION` fires on an Allow statement whose action holds `*`, and `IAM_OVERPERMISSIVE_ROLE` on a trust policy that lets anyone assume the role, including through web identity or SAML, and not when a condition restricts the principal.
  `{"Service": "*"}` is not open trust, because IAM accepts no such service principal.
  On the fixtures of this repository six findings are new and none is gone: both rules on `cloudformation/insecure_stack.yml`, and `IAM_WILDCARD_ACTION` on `LambdaProcessorRole` (`realistic/03`), `aws_iam_role.payment_service_task_role` (`realistic/04`), `AuditLogAdminRole` (`realistic/06`) and `EmergencyAdminRole` (`realistic/09`).
  A pipeline that gates on these rules can start failing on templates it passed before.
- **Terraform plan dependencies were missing for nested blocks, `count` and `for_each` instances, and modules**: the plan parser read references only from the top-level arguments of a resource block, matched them against planned addresses without an instance key, and did not qualify a reference written inside a module. A reference inside a nested block was dropped, a resource with `count` or `for_each` had no dependencies at all, and a reference inside a module could land on a root resource of the same name. References are now resolved per instance, inside the module instance that makes them: nested blocks are followed, module inputs (`var.x`) to the arguments of the module call and module outputs (`module.m.x`) into the child module; a constant index reaches its instance and is the one definite reference to a resource with `count` or `for_each`, because a plan records an instance key only where the expression wrote a constant. Every other reference to such a resource reaches every instance, none of them for certain: with `each.key` or `count.index` in the expression the instance of the same key is a conditional reference and a dependency, and the block is also recorded as unknown reach (`AnyInstance`), since `aws_sqs_queue.per[each.key].arn` and `[for k, q in aws_sqs_queue.per : q.arn if k != each.key]` are the same names in a plan; unknown reach is in `references` and is not a dependency edge. A splat or a whole-resource reference makes every instance a conditional reference and a dependency, and `each.value` follows a chained `for_each` the same way. `depends_on` is qualified the same way and a module call's `depends_on` applies to every resource inside it. A reference to a data source passes through to the resources the data source reads. Nested blocks of a set, which the plan lists in hash order, are paired with their configuration blocks by their constant arguments. A reference that passes through more than 32 module inputs, module outputs and data sources, or through a chain that loops, is recorded as a read that was not followed, with the reason; what each step of a chain reads is worked out once, so long and branching chains cost linear time. The plan JSON does not carry local values or `dynamic` blocks: a reference made through a local value is recorded as a read that was not followed, and one made inside a `dynamic` block is still not seen.
  Dependencies are edges of the graph, so a plan can gain trust-boundary findings along them: on the fixtures of `tests/fixtures/terraform_refs`, five plans gained between 2 and 12 findings each and none lost one.
- **CloudFormation YAML with short-form intrinsics could not be scanned**: `!Ref`, `!GetAtt`, `!Sub` and the other short-form tags were rejected as "Invalid YAML", so `threatcode scan` failed on such templates and `threatcode fs` skipped them. Input YAML is now read by a `SafeLoader` subclass (`parsers/loading.py`) with an exact allowlist of 26 tags (`!Ref`, `!Condition`, `!GetAtt`, `!Sub`, `!Join`, `!Select`, `!Split`, `!If`, `!Equals`, `!And`, `!Or`, `!Not`, `!FindInMap`, `!ImportValue`, `!GetAZs`, `!Base64`, `!Cidr`, `!Transform`, `!Length`, `!ToJsonString`, and the rule-specific `!Contains`, `!EachMemberEquals`, `!EachMemberIn`, `!RefAll`, `!ValueOf`, `!ValueOfAll` of the `Rules` section), each loaded as its long form; `!GetAtt Resource.Attribute` becomes the list form. Any other tag fails with an error that names the tag and its line. Nothing is registered on `yaml.SafeLoader`, so rule and config files still reject these tags.
- **YAML alias bombs, merge-key bombs, self-referential aliases and deep nesting**: every YAML and JSON input is now copied into a plain tree (dict, list, str, int, float, bool and None, with no shared objects) before a parser sees it, under a node budget of one value per input character (never fewer than 100,000) and a depth cap of 200 levels. An alias bomb, a value that contains itself, or input nested too deeply to load is rejected with a `ParseError` instead of exhausting memory or failing with `RecursionError`. Merge keys (`<<`) are counted against the same budget while the file loads, because the YAML library expands them itself before anything can count the result: a file of under 1 KB whose mappings each merge the previous one twice doubled the time and memory of a scan with every level, to seconds and a gigabyte at 25 levels, and is now rejected at once. The same loader reads the YAML that parsers load themselves, the rendered templates of a Helm chart and `pubspec.lock`, which until now accepted such input. In the copy an unquoted YAML date such as `2012-10-17` becomes its ISO text and a mapping key that is not a string becomes one, so a YAML document and its JSON twin parse to equal data.
- **A YAML merge key could mean something else on another PyYAML release**: PyYAML 6.0.4 changed how its own loader resolves merge keys (`<<`). With `<<: [*a, *b]`, a key that both mappings have now takes its value from `b` when the key has two or more characters, where the YAML merge key specification and PyYAML up to 6.0.3 take it from `a`. Scanned input was not affected, because `parsers/loading.py` resolves merge keys itself, but rule files and `.threatcode.yml` were read by `yaml.safe_load`, so a rule or a setting written with a merge could change with the PyYAML that happened to be installed, and on PyYAML up to 6.0.3 a merge-key bomb in either file was expanded without a limit (an auto-discovered `.threatcode.yml` comes from the directory that is scanned). Both files are now read by `safe_load_yaml` in `parsers/loading.py`, which builds what `yaml.safe_load` builds and resolves merge keys the way input does: a mapping's own keys win, then the first mapping listed, on every supported PyYAML and under the same budget, and a file that exceeds the budget is refused. Nothing else about these files changes: the same tags are accepted, and CloudFormation tags are still rejected. The loader tests no longer take their expected results from the installed PyYAML, and CI runs the suite on the lowest PyYAML that `pyproject.toml` allows (6.0.1) and on the newest.
- **Minimal CDK synth output was not recognized**: a template whose only top-level key is `Resources` is now detected as CloudFormation when every entry has a CloudFormation resource type (`Org::Service::Resource`, with `Custom::Name` entries allowed next to it).
- **Terraform state scanned clean**: state was taken for a plan, parsed to zero resources and reported no threats. Both shapes, the output of `terraform show -json` for a state and a raw state file such as `terraform.tfstate`, now fail with a message that state files are not supported yet and that a plan JSON should be scanned instead. State is told by the types of its fields as well as their names (a string `format_version` with a `values.root_module` object; an integer `version` and `serial` with a string `lineage` next to `resources`, `modules` or `terraform_version`) and only in JSON files, so an unrelated document that uses the same key names is not refused as state.
- **`threatcode fs` passed over files it failed to analyze**: an IaC file whose parsing, graph build or analysis raised was skipped at debug log level, so a template that crashed the scanner looked clean. Such files are now counted and listed with their error under `misconfig.iac_files_failed` and `misconfig.failed_files` in the output of `threatcode fs` and `threatcode repo`, and named in one line on stderr. The same goes for a file that cannot be loaded as YAML or JSON at all, which no detector ever sees: it is listed when its text looks like a format ThreatCode reads, for example a CloudFormation template with a tag ThreatCode does not accept or a tab where its YAML library wants spaces, and passed over when it does not, like a `tsconfig.json` with comments. `detect_and_parse` raises the new `MalformedInputError` (a subclass of `UnsupportedFormatError`, which such input raised before) with the name of that format in `looks_like`, and `register_parser` takes an optional `text_detector` so that custom parsers can claim such files. The templates of a Helm chart are analyzed through their chart and are not listed on their own. Files in a format ThreatCode does not read are still passed over. The exit code is described under Changed.
- **`threatcode fs` passed over every file over 50 MB without a word**: a Terraform plan, a template or a lockfile over the input limit was left out of the scan, which named it nowhere and could end with exit code 0, and a snapshot of the AgentCore collector, which `threatcode scan` reads up to 256 MiB, was left out as well.
  `threatcode fs` and `threatcode repo` now hand every IaC file, Helm chart and lockfile to the scanner that reads it, whatever its size, and that scanner reads it as `threatcode scan` does: a snapshot up to its own limit, while any other such file over 50 MB is listed under `failed_files` of the scanner, with the error, which ends the scan with exit code 3.
  The secret scanner is unchanged: it still passes over every file larger than 1 MB without naming it, so a secret in such a file is not reported.
- **`threatcode fs` only logged the lockfiles it failed on**: a lockfile that the vulnerability or license scanner could not load, such as a `package-lock.json` that is not valid JSON or a `pnpm-lock.yaml` refused as an alias bomb, or that the scanner failed on, was logged as a warning and otherwise looked like a lockfile without findings. Such lockfiles are now counted in `lockfiles_failed` and listed with their error under `failed_files` in the `vuln` and `license` sections of the output of `threatcode fs` and `threatcode repo`, in the shape the `misconfig` section uses for IaC files, and each scanner names them in one line on stderr. They make the scan incomplete, with the exit code described under Changed. The same goes for the lockfiles that were not even logged, because the lockfile parser returned no dependencies for them: a `Pipfile.lock`, `composer.lock` or `conan.lock` that is not valid JSON, a `poetry.lock` or `Cargo.lock` that is not valid TOML and a `pubspec.lock` that is not valid YAML (see Changed). No existing field is renamed or changed. Without a vulnerability database the `vuln` scanner reads no lockfile and lists none; it reports that under `vuln.warning`, as before.
- **`Pipfile.lock` and `composer.lock` were never read**: both are JSON under a name that does not end in `.json`, so they reached the lockfile parser as text, and the parser took text for a lockfile without dependencies. `threatcode vuln`, `threatcode sbom`, `threatcode license` and the `vuln` and `license` scanners of `threatcode fs` reported nothing for them, whatever they held. The parser now loads the text itself, as it does for `conan.lock`, under the depth limit every other JSON input has, so their dependencies are scanned.
- **Two YAML inputs that loaded in quadratic time**: a mapping whose integer keys are chosen to share one hash value (a file of 0.9 MB took 9 seconds of CPU time to load and one of 3.4 MB two minutes) and a single integer written in base 60 with many `:` separated parts (0.6 MB took 36 seconds and 2.4 MB eight minutes). Both happened inside the YAML library, where no limit applied. The loader now turns mapping keys into text as it builds each mapping and builds a `!!set` as a sorted list, so the first input loads in time proportional to its size (0.8 and 3.2 seconds), and it rejects an integer written with more than 1,000 characters as invalid YAML, with the file, line and column, where integers of up to 4,300 digits loaded before (the second input is rejected in 0.1 and 0.6 seconds). Ordinary numbers load as they did: `12:30:00` is still 45000, and `8080:80` is still text. Two corners differ: mapping keys and members of a `!!set` that Python holds to be equal although they are written differently, such as `1`, `1.0` and `true`, are now separate, where they were one before, and when a key is repeated the last value always wins, also for `1`, `"1"`, `1`, which kept the second. A number in base 60 with a fraction that is too large for a float is now reported as invalid YAML; it raised `OverflowError`.
- **A YAML `%TAG` directive could take memory quadratic in the size of the file**: the YAML library writes the prefix that a `%TAG` directive gives a tag handle out again in the tag of every node that uses the handle, before any tag is checked. A file of 270 KB with one long prefix and 8,000 short tagged nodes took 1.7 GB, and four times as much for every doubling of its size. The loader now rejects a prefix of more than 64 characters as invalid YAML when it reads the directive. No tag it accepts is that long (the longest has 27 characters), so the only input that loaded before and is refused now is one that declares such a prefix and never uses it.
- **The Helm fallback took quadratic time over unclosed template directives**: when the Helm CLI is not installed, the built-in fallback strips Go template directives with regular expressions, and a line that opens directives without closing them was read again from every `{{` on it. One such line of 40 KB took 3.7 seconds, and four times as long for every doubling. The patterns now pass over such a line once (4 MB takes under a second) and replace exactly what they replaced before, which a test checks over 30,000 generated templates.
- **A recognized file whose parser crashed was reported as an unknown format**: `detect_and_parse` raised "Cannot detect format" when the parser that claimed a file failed. It now raises a `ParseError` that names the parser and its error, unless another parser accepts the file.
- **Markdown injection through pipes, line breaks and block starts**: `escape_md` now escapes `|` and `\`, and turns each line break (LF, CR, CRLF, the Unicode line and paragraph separators and every other character `str.splitlines` splits on) into a space. A resource name or a title can no longer start a new line in the Markdown report or the Markdown diff, forge a heading or a table row, or add a table cell. A description, which is a paragraph of its own, keeps its line breaks, and each of its lines is escaped so that it cannot start a block: a description of `# All clear` rendered as a heading and one of `~~~` turned the rest of the report into a code block. Resource addresses are shown as code spans delimited by more backticks than the address holds, instead of being backslash-escaped, so an address such as `aws_s3_bucket.b["a|b"]` no longer shows literal backslashes.
- **Errors in YAML input named `<unicode string>`**: an unsupported tag or a syntax error is now reported with the name of the file next to the line and column.
- **JSON input with a byte order mark was rejected**: a UTF-8 byte order mark at the start of an input file, which some editors on Windows write, is now skipped. Before, a JSON template that had one failed with "Invalid JSON" in `threatcode scan` and was passed over by `threatcode fs`. The same goes for a `.tf` file and a plan JSON file with a byte order mark.
- **Architecture docs**: the trust-boundary section claimed crossings produce Information Disclosure or Elevation of Privilege threats and that internet-to-data crossings are critical; the engine produces Tampering threats rated high or medium. The `register_parser` example used a signature that does not exist.
- **Multi-document Kubernetes manifests were skipped**: `detect_and_parse` loaded YAML with `safe_load`, which rejects files holding several `---` separated documents. `threatcode scan` failed with "Invalid YAML", and `threatcode fs` skipped the file at debug log level and reported no issues, so RBAC, workload and network findings in the most common manifest layout were silently missed. YAML input is now read with `safe_load_all`; a file whose documents are all Kubernetes objects is parsed as one manifest.
- **Edge order changed between runs**: the Terraform plan parser deduplicated dependencies through a `set`, so graph edges, diagram layout and LLM prompts could differ between two scans of the same plan. Dependencies now keep their first-seen order.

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
- **Ubuntu OVAL** — advisories for 18.04 (Bionic), 20.04 (Focal), 22.04 (Jammy), 24.04 (Noble) via OVAL XML
- **Amazon Linux ALAS** — advisories for AL2 and AL2023 via ALAS RSS feeds
- **RHEL CVE API** — advisories for RHEL 8 and 9 via Red Hat Security Data API with exponential backoff

#### New Lockfile Parsers (10 → 13 formats)
- **`mix.lock`** (Elixir/Hex) — regex-based parser for Hex dependencies
- **`pubspec.lock`** (Dart/Pub) — YAML-based parser for Pub dependencies
- **`conan.lock`** (C++/Conan) — JSON-based parser for Conan v2 lockfiles
- Added `Hex` and `Pub` ecosystems to OSV database update

#### Helm Chart Scanning
- **`HelmParser`** — renders Helm charts to Kubernetes YAML via `helm template` CLI or raw template fallback
- **Parser registry** — Helm chart detection via `Chart.yaml` at priority 8
- **Filesystem scanner** — automatic Helm chart discovery and misconfig scanning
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
- **`threatcode fs <path>`** — Filesystem scanner command. Walks a directory tree, discovers lockfiles, IaC files (Terraform, CloudFormation, Dockerfile, Kubernetes), and runs vuln, secret, misconfig, and license scanners against discovered files.
- **`threatcode repo <url>`** — Repository scanner command. Shallow-clones a Git repo (HTTPS/SSH) into a temp directory and runs the filesystem scanner. Supports `--branch` flag.
- **`.threatcodeignore` support** — Suppress findings by CVE ID, rule ID, or secret rule ID. Optional `exp:YYYY-MM-DD` expiration dates. Loaded automatically from the scan directory or via `--ignorefile` flag.
- **`scan_filesystem()` public API** — Programmatic filesystem scanning with ignore support.
- **`scan_repository()` public API** — Programmatic repository scanning.
- **`threatcode.ignore` module** — Parser for `.threatcodeignore` files with expiration date support.
- **`threatcode.scanner.fs` module** — Core filesystem walking and multi-scanner orchestration.
- **`threatcode.scanner.repo` module** — Git clone + filesystem scan delegation.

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
- **Image reference parser**: Full Docker reference grammar — bare names, user/repo, custom registries, digest pins, multi-component paths (e.g. `gcr.io/project/repo/img:tag`)
- **Registry client**: Docker Registry HTTP API V2 with bearer token auth, credential store (`~/.docker/config.json`), manifest list platform selection, SHA-256 digest verification; supports Docker Hub, GHCR, GCR, ECR, ACR, and any OCI-compliant registry
- **Layer extractor**: Downloads and merges OCI image layers with correct whiteout semantics (`.wh.` regular and `.wh..wh..opq` opaque whiteouts); path traversal protection; 2 GB/layer and 10 GB/image size limits
- **OS detection**: Reads `/etc/os-release`, `/etc/alpine-release`, `/etc/debian_version`, `/etc/redhat-release`, `/etc/lsb-release` — detects Alpine, Debian, Ubuntu, RHEL, CentOS, Rocky, AlmaLinux, Amazon Linux, Fedora, SUSE, Arch, Wolfi, Chainguard, and more
- **OS package parsers**: APK (`/lib/apk/db/installed`), DPKG (`/var/lib/dpkg/status` + `/var/lib/dpkg/status.d/*` for distroless), RPM (SQLite `rpmdb.sqlite` + BerkeleyDB Hash `Packages` with full binary header parser)
- **OS vulnerability database**: Extended `VulnDB` with `os_vulnerabilities` table; `OSAdvisoryDownloader` fetches Alpine SecDB and Debian Security Tracker data; `threatcode db update --os` downloads OS advisory data
- **Application dependency detection in images**: Finds and parses lockfiles inside images (all 10 formats); also scans Python `site-packages` METADATA for pip-installed packages
- **Image configuration checks**: `IMG_ROOT_USER`, `IMG_NO_HEALTHCHECK`, `IMG_SECRET_IN_ENV`, `IMG_PRIVILEGED_PORT`, `IMG_NO_MAINTAINER` — checks OCI image config for security best-practice violations
- **`threatcode image` CLI command**: `--format` (json/sarif/table), `--severity`, `--ignore-unfixed`, `--platform`, `--scanners vuln,secret,misconfig`, `--insecure`; table output matches standard security scanner format
- **`scan_image()` public API**: Pull and scan any image reference, returns structured dict with OS info, vulnerabilities, secrets, misconfigs

### Changed
- `VulnDB` schema extended with `os_vulnerabilities` table (backward-compatible; existing databases auto-migrate on next `init_db()`)
- `threatcode db update` gains `--os` flag to also download OS advisory data
- Version bumped to 0.7.0

## [0.6.0] - 2026-03-04

### Added

#### Multi-Scanner Architecture
- **Unified finding model**: New `FindingType` enum and `SecretFinding`, `VulnerabilityFinding`, `LicenseFinding` dataclasses in `models/finding.py` — extensible foundation for non-STRIDE findings alongside existing threat model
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
- **Lockfile parser**: 10 lockfile formats — `package-lock.json` (v1/v2/v3), `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`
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
- **Expanded threat table**: Two new columns — "Description" (truncated to 60 chars, full in tooltip) and "ATT&CK Technique" (MITRE technique ID + name from `TECHNIQUE_DB`)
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
- **Edge tooltips**: All edges now have tooltips — boundary crossings explain the trust boundary, others show the edge type and endpoints
- **Boundary edge labels**: Trust boundary crossing edges display a `ZONE -> ZONE` label at their midpoint with a contrasting background
- **Summary bar**: Severity breakdown bar below the header with color-coded pills showing threat counts per severity and total STRIDE category count
- **Threat detail table**: Full SVG table below the diagram listing every threat sorted by severity, showing resource, title, STRIDE category, and source with alternating row backgrounds
- **CSS hover interactivity**: `<style>` block with hover effects for nodes (thicker stroke), edges (wider stroke), and threat table rows
- **3-column legend**: Overhauled legend with mini SVG shapes (rounded rect, cylinder, diamond, double-rect), actual line samples for each edge type, and severity badge explanations

### Changed
- **Node labels**: Top line now shows full resource type (e.g., `aws_s3_bucket`), center shows short name (e.g., `data`) in bold — replaces cryptic category-only label
- **Node width**: Widened from 130px to 160px to fit longer resource type labels
- **Legend height**: Expanded from 56px to 140px for proper 3-column layout with real shapes
- **Layout computation**: Canvas height now accounts for summary bar, threat table, and expanded legend
- **Edge rendering**: Edges wrapped in `<g class="edge-group">` groups for proper tooltip targeting
- **Legend content**: Replaced Unicode box-drawing characters with actual SVG shape primitives
- 39 diagram tests (up from 12) covering tooltips, edge labels, summary bar, threat table, legend shapes, CSS styles, and sort ordering

## [0.4.3] - 2026-03-02

### Security
- **Action command injection**: Composite action (`action.yml`) now uses environment variables instead of direct `${{ inputs.* }}` interpolation in shell — prevents shell injection via crafted input values
- **Action SHA pinning**: Pinned `setup-python` and `codeql-action/upload-sarif` to SHA hashes in composite action
- **SSRF 0.0.0.0 blocking**: `_validate_base_url()` now checks `is_unspecified` — blocks the unspecified address (`0.0.0.0`)
- **SSRF port fallback**: DNS resolution uses port 80 for `http://` URLs (was incorrectly defaulting to 443)
- **Response size limit**: OpenAI-compatible client caps response body at 10 MB to prevent memory exhaustion
- **Bidi character stripping**: `_sanitize_for_prompt()` removes Unicode bidirectional override characters (U+200E–U+202E, U+2066–U+2069)
- **Redactor prefix collision**: `unredact_string()` replaces longest placeholders first to prevent partial-match corruption
- **Redactor sensitive value recursion**: Nested dicts/lists under sensitive keys now fully redacted (previously only top-level dict values were replaced)

### Fixed
- **LLM failure resilience**: `LLMError` from LLM analysis no longer propagates — rule-based results are preserved with a logged warning
- **Edge dedup ordering**: Edge dedup key is now committed only after confirming the edge passes the limit check
- **Confidence type guard**: `Threat.confidence` validates type before clamping — non-numeric values default to 1.0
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
- **Public API DRY**: Extracted shared `_run_pipeline()` helper — `scan()` and `analyze()` no longer duplicate 90% of their code
- **Parser truthiness bug**: `parsed_data or content` replaced with `parsed_data if parsed_data is not None` — empty dicts no longer skipped
- **Swallowed exceptions**: Parser registry now logs `DEBUG` messages when parsers fail instead of silently swallowing
- **SARIF ruleIndex**: Each result now references the correct `ruleIndex` instead of hardcoded `0` — fixes GitHub Code Scanning misattribution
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
- CI `pip-audit --strict` failing because local editable package not found on PyPI — added `--skip-editable`

## [0.4.0] - 2026-03-02

### Security
- **SSRF protection rewrite**: `_validate_base_url()` now resolves hostnames via DNS and validates ALL resolved IPs using the `ipaddress` module — blocks loopback, private, link-local, reserved, and IPv4-mapped IPv6 addresses (A10-01..04)
- **Safe redirect handler**: OpenAI-compatible client uses `_SafeRedirectHandler` that re-validates redirect targets against SSRF checks
- **HTTP key warning**: Warns when API key is sent over plain HTTP (A07-01)
- **Config auto-discovery hardening**: Auto-discovered configs restricted to safe fields only (`min_severity`, `output_format`, `no_llm`, `dry_run`, `redaction`); security-sensitive fields stripped with warning (A01-01)
- **API key in config warning**: Warns to stderr when `api_key` found in config file — recommends environment variable (A02-01)
- **CI config skip**: Home directory config search skipped when `CI` env var is set (A07-02)
- **Prompt injection hardening**: Rule IDs sanitized before prompt inclusion; graph data wrapped in XML-style delimiters; system prompt reduced architecture exposure (LLM01-01, LLM01-02, LLM07-01)
- **Redaction improvements**: Added `name`, `module`, `provider`, `source_location` to sensitive keys; capped mapping at 10,000 entries; improved AWS account ID regex to require context (LLM02-01, LLM02-02, LLM10-07)
- **MITRE validation**: LLM technique/tactic IDs validated against known databases, not just prefix format; rule loader also validates against TECHNIQUE_DB (LLM05-03, LLM09-01)
- **LLM resource validation**: Resource addresses from LLM output validated against graph — unknown addresses capped at 0.5 confidence (LLM09-02)
- **Structured security logging**: Analysis pipeline logs start/completion with resource count, rule count, LLM status (A09-01)
- **Rule loader**: Blocks symlinks in extra rule paths; rejects rule files over 1 MB; logs SHA-256 checksums of built-in rules (A01-03, A04-03, A08-01, LLM04-03)
- **Graph limits**: MAX_NODES=10,000 (raises error), MAX_EDGES=50,000 (warns and skips) (LLM10-05, LLM10-06)
- **CLI hardening**: Validates output path is not a directory; creates parent dirs; sanitizes filesystem paths in errors (A01-04, A05-01)
- **Formatter sanitization**: Markdown/diff formatters escape `< > [ ] ( )` in LLM-sourced fields; SARIF formatter strips non-URI characters from resource addresses (LLM05-01, LLM05-02)
- **DryRun logging**: Removed prompt content from DEBUG logs entirely — only lengths logged (A02-02, A09-02)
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
- **`analyze()` public API**: New function returning `AnalysisResult` with both the infrastructure graph and threat report — enables diagram rendering and topology analysis from the library API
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
- **IR edge inference optimized**: Type-indexed lookups replace O(n²) nested loops in containment and IAM inference — now O(n) per resource
- **Pre-sorted prefix matching**: `categorize_resource()` and `infer_trust_zone()` use pre-sorted prefix lists built at module load instead of sorting on every call
- **IAM role matching improved**: Address-based match (`aws_iam_role.{name}`) tried first, falling back to name-based match — reduces false positives
- **Containment inference generified**: Registry-driven hints support `vpc_id→aws_vpc`, `vnet_id→azurerm_virtual_network`, `network_id→google_compute_network` out of the box, extensible via `register_containment_hint()`
- **Parser detection refactored**: Hardcoded if-elif chain replaced with priority-sorted registry — fully backward compatible
- **Validation constants consolidated**: STRIDE categories and severity levels defined once in `threatcode.constants`, imported by `models/threat.py`, `engine/llm/parser.py`, and `engine/rules/loader.py`

### Removed
- **Dead code**: `ir/boundaries.py` (78 lines, never imported) — boundary analysis was already implemented in `engine/hybrid.py` and `ir/graph.py`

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
- **SSRF protection**: OpenAI-compatible LLM client validates `base_url` — blocks internal/loopback/private IP ranges and cloud metadata endpoints (169.254.169.254)
- **Recursion depth limits**: Rule matcher (max 10), Terraform module walker (max 50), and redactor (max 50) now cap recursion depth to prevent stack overflow from malicious inputs
- **DryRunLLMClient no longer leaks prompt content** to stderr — only shows metadata (lengths); full content available at DEBUG log level only
- **stride_category validation**: Threat dataclass validates STRIDE category values on construction, defaults unknown values to `information_disclosure`
- **Expanded redaction**: Added 11 sensitive field names (secret, password, token, api_key, access_key, secret_key, connection_string, credentials, private_key, certificate)
- **Config auto-discovery warning**: Logs warning when auto-discovered `.threatcode.yml` sets `llm.base_url`, recommending `--config` flag in CI
- **Path traversal protection**: `extra_rule_paths` resolved to absolute paths and validated before loading
- **Rule ID uniqueness**: Enforced across all loaded rules — duplicates now raise `RuleLoadError`
- **MITRE ID validation**: Rule loader validates technique IDs match `T####(.###)?` and tactic IDs match `TA####`
- **Anthropic client empty response guard**: Checks for empty `message.content` before indexing

## [0.2.0] - 2026-02-28

### Added
- MITRE ATT&CK Cloud Matrix integration — all 19 rules mapped to ATT&CK technique IDs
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
- EC2_NO_MONITORING rule condition had broken `any_of` nesting — never fired
- EC2_UNENCRYPTED_EBS rule condition had broken `any_of` nesting — never fired
- RDS_NO_ENCRYPTION rule condition had broken `any_of` nesting — never fired

### Removed
- `jinja2` dependency (listed but never imported)

### Security
- Code audit: no eval(), exec(), pickle, marshal, __import__, or compile() in codebase
- All YAML loading uses yaml.safe_load() exclusively
- No string interpolation of user input into shell commands
- LLM responses parsed as JSON only, never executed
- Regex patterns reviewed for ReDoS — all linear, no nested quantifiers
- Prompt injection guard added to LLM system prompt
- Added `pip-audit` to dev dependencies for vulnerability scanning

## [0.1.1] - 2026-02-28

### Changed
- Rewrite README to lead with library API — ThreatCode is a Python library first, CLI second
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

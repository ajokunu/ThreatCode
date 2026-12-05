# Migrating from 0.9

This release narrows ThreatCode to what it is good at: a threat model and attack paths from infrastructure code.
The scanning layer that duplicated Trivy, Grype, Syft and OSV-Scanner is gone, the CLI has two commands, `scan` and `diff`, beside the `agentcore` group of an optional collector, and the exit codes mean something stricter.
This page lists what changed and what to use instead.
The [changelog](https://github.com/ajokunu/ThreatCode/blob/main/CHANGELOG.md) has the full list.

## Commands

| Before | Now |
|--------|-----|
| `threatcode fs DIR` | `threatcode scan DIR`. It reads every supported file under the directory into one graph. |
| `threatcode repo URL` | Clone the repository, then `threatcode scan DIR`. |
| `threatcode image IMAGE` | Run Trivy or Grype on the image and pass the JSON to `--ingest`. The CVE is placed on the workloads that run the image. |
| `threatcode vuln FILE`, `threatcode db` | Run OSV-Scanner, Grype or Trivy and pass the JSON to `--ingest`. There is no vulnerability database and no `db` command. |
| `threatcode secret DIR` | `threatcode scan DIR` runs the secret detectors over the files it models and attaches each finding to its resource. For a whole-repository secret scan, run Gitleaks and pass its SARIF to `--ingest`. |
| `threatcode sbom`, `threatcode license` | Removed. Use Syft or Trivy. |
| `--scanners`, `--ignore-unfixed` | Removed with the scanners. |
| `-f cyclonedx` | Removed with the SBOM output. |

The removed commands (`fs`, `repo`, `image`, `vuln`, `db`, `secret`, `sbom` and `license`) are no longer listed in `--help`.
Typing one prints a message that points at this page and exits 2, so an old script fails with a pointer instead of "No such command".

Besides `scan` and `diff`, the CLI has one group of commands, `threatcode agentcore`, for an optional collector of Amazon Bedrock AgentCore.
`threatcode agentcore policy` prints the IAM policy that allows exactly the read calls of the collector, and needs no AWS access.
`threatcode agentcore snapshot` makes those calls in one account and Region and writes a snapshot file that `threatcode scan` reads like a template.
The snapshot command needs the `aws` extra: `pip install "threatcode[aws] @ git+https://github.com/ajokunu/ThreatCode.git"`.
It writes snapshots on Linux and macOS and refuses on Windows, because Windows lacks the calls that make the file private to the user and safe from a link put in its place.
[Amazon Bedrock AgentCore](agentcore.md#scanning-a-deployed-account) describes both.

## Renamed

| Before | Now |
|--------|-----|
| `-f matrix` | `-f navigator`. `matrix` still works, is hidden from `--help` and from the list of valid values, and prints `Warning: -f matrix is deprecated, use -f navigator` on stderr (also with `-q`). It will be removed in a later release. |
| `--ignorefile` | `--ignore-file`. |
| `output_format` and `extra_rule_paths` in a config file | `format` and `rules`. The old spellings still load and print a notice. |

Related changes in how output is chosen:

- `-f` may be left out when `-o` names the format: `-o results.sarif` writes SARIF.
  If you give both and they disagree, the format you asked for is written and a warning names the mismatch.
- `-o -` and `-o /dev/stdout` write the report to standard output.
- `-q`, `-v` and `--no-color` work after the command name as well as before it.
- The SVG diagram and the Navigator layer are not written to a terminal; use `-o` or a pipe.
- `--source-root DIR` names the repository root when SARIF and Bitbucket paths must be relative to a checkout that has no `.git` directory.

The scanning layer was removed, not patched, because none of it fed the threat model and the image scanner extracted layers to disk where whiteouts and symlink chains could be steered into deleting files on the host.

## Exit codes and the gate

| Before | Now |
|--------|-----|
| Any finding exits 1. | Exit 1 means a finding or attack path at or above `--fail-on`, and the default is `high`. A scan whose worst finding is medium exits 0. `--fail-on info` restores the old behavior, and `--fail-on none` never fails on findings. |
| A parse error, a missing file or a bad config exits 1. | These exit 2, so a script that tests for exactly 1 to mean "findings" gets that meaning back. |
| A file that did not parse was skipped. | It is an input error and exit 2. Nothing to scan is exit 2 too. |
| Coverage gaps were invisible. | They are printed on stderr, listed in the reports and turned into exit 2 by `--strict`. |
| Terraform state scanned as an empty plan and exited 0. | State JSON and destroy-only plans are rejected with the command that fixes them. |

These inputs are input errors too, with the report written and exit 2:

- A YAML file whose merge keys (`<<`) copy more key-value pairs than 100,000 or the length of the file in characters, whichever is larger, the limit that guards against merge bombs.
- A YAML file with an integer written with more than 1,000 characters, a base-60 integer such as `1:30:00` among them.
- A YAML file with a `%TAG` prefix of more than 64 characters.
- A JSON file that a parser claims, such as a template, a plan or a `.tf.json` file, and that holds a lone surrogate, which only an escape such as `\ud800` can write.
  A JSON file that no parser claims is passed over.
- A JSON file nested deeper than 800 levels, with the message `nesting is too deep (more than 800 levels)`, alike on every Python; 1.0.0 read such a file on some Python versions.
  A comment in a VS Code `mcp.json` neither causes the refusal nor hides the depth.
  A walked file that reads like a template and nests that deep once its comments are removed is refused too, with the same message.
- An Amazon Bedrock AgentCore resource or role that the input holds and that could not be analyzed, such as a role whose trust policy is not valid JSON.
  Its coverage error has the code `agentcore.<reason>`, such as `agentcore.policy_unreadable`, and the scan exits 2 whatever `--fail-on` says.
  [What was not evaluated](agentcore.md#what-was-not-evaluated) lists the reasons of this class and the ones that are only coverage gaps.
- A key of `--managed-policy` that matches no policy the input names, with the coverage error `agentcore.managed_policy_unmatched`.
- An Amazon Bedrock AgentCore agent whose role the resolution budget ran out before it was read, which only a very large Terraform plan has been seen to do, with the coverage error `agentcore.resolution_truncated`.

A `.threatcode.yml` whose merge keys copy more pairs than that limit is a config error, which exits 2 before anything is scanned.

The same 800-level limit refuses a file given to `--ingest` or `--baseline`, and a report given to `diff`, with exit 2 and a message that says `nesting is too deep (more than 800 levels)`.

A snapshot of an AgentCore account that a directory walk finds and that is larger than the 50 MB limit of one file is not read.
It is the coverage gap `discovery.snapshot_too_large`, not an input error, so it leaves the exit code as it is unless `--strict` is given.
Name the file as a path to scan it; a named snapshot is read up to 256 MiB.

An input whose IAM roles the scan could not all read, because the resolution budget ran out, a question met a limit of the IAM evaluator, a trust policy is larger than the policy reader reads (such as a value longer than 2,048 characters), a value of it combines more `Fn::If` choices than the scan follows, or a template's trust policy is an `Fn::If` between whole documents, and the AgentCore service may be among the principals it names or they cannot be read, has the coverage gap `agentcore.roles_not_read`, which names those roles.
It appears on an input without AgentCore resources, and on one the analysis reads for another role or an agent, for each such role that the analysis does not list as not evaluated itself.
It is a warning, not an input error, so it leaves the exit code as it is unless `--strict` is given.

A role a Terraform plan reads through a data source, that an Amazon Bedrock AgentCore agent runs as or gains, has the coverage gap `agentcore.policy_opaque`, because the policies attached to it outside the plan are not in it; what the plan's own policies grant it is listed at most `conditional`.
The gap is a warning too, and gives exit 2 only with `--strict`.
So a path that would be `definite` through a role the plan creates is `conditional`, and its finding one severity lower, through such a role, such as `AGENTCORE_PATH_SECRETS_READ` at medium instead of high; a path that is `conditional` anyway, such as one through `iam:PassRole`, keeps its severity.
A plan that failed the default gate (`--fail-on high`) only through such findings now passes it; `--fail-on medium` brings them back, as for every conditional agent path, and the role's row says why.

## The LLM

The LLM is opt-in.
Before, an exported `ANTHROPIC_API_KEY` sent a redacted graph to a model.
Now nothing is sent unless you pass `--llm`, set `THREATCODE_LLM=1`, or set `llm.enabled: true` in a config you name with `--config`.
The model client is an optional extra: `pip install "threatcode[llm] @ git+https://github.com/ajokunu/ThreatCode.git"`.
The default model is `claude-sonnet-5-5`.
`--no-llm` still works and wins over the config.

## Configuration

- `no_llm` and `dry_run` are no longer config keys.
  The error message says what replaces them.
- An auto-discovered `.threatcode.yml` can set only `min_severity` and `format`.
  `fail_on`, `rules`, `llm`, `redaction` and the graph limits need `--config`.
- The config keys `output_format` and `extra_rule_paths` are now `format` and `rules`, the names of the flags.
  The old spellings still load and print a notice that names the new one.
- A flag wins over an environment variable, which wins over the config file, which wins over the default.
  A config's `min_severity` and `format` now actually take effect when the flag is absent.

## Reports and integrations

- Every report has `schema_version`, `attack_paths` and `coverage`, and paths in it are relative to the scan root.
- A finding keeps its base `severity` and gains `effective_severity` and `severity_reason` when context changes it.
  The summary counts, the gate and SARIF use the effective severity.
- Cluster-scoped Kubernetes kinds are addressed `<type>.<name>` with no namespace segment, for example `kubernetes_cluster_role.admin`.
  A suppression or baseline that names the old address needs updating.
- Boundary findings are one per traffic flow, and their fingerprint names both ends, so a baseline written before this release shows its boundary findings as new once.
  Write the baseline again.
- Rules match their resource type exactly.
  A custom rule that relied on `resource_type: aws_s3_bucket` also matching `aws_s3_bucket_versioning` needs `resource_type: "aws_s3_bucket*"` or an explicit list.
- Removed rule ids are listed in the [rule catalog](rules.md#removed-rules).
  A `.threatcodeignore` line that names one now warns.
- SARIF results point at the file and line of the resource, relative to the top of the git checkout, and carry a stable fingerprint, so existing code scanning alerts may close and reopen once.
- A SARIF finding whose effective severity differs from its rule's severity has the rule id `<id>/<severity>`, such as `EC2_IMDSV1/high`, so GitHub ranks it correctly.
  Alerts that context raised or lowered move to the variant id once, and a scanner finding is `<tool>:<id>` (`trivy:CVE-2022-37434`).
- The Bitbucket report's `result` follows `--fail-on`, so `--fail-on none` is never `FAILED`.
- Attack paths can be suppressed by id in `.threatcodeignore` and recorded in a baseline.
  A baseline written before this release lists no path, so write it again.
- A scan of an input that holds Amazon Bedrock AgentCore resources, or an IAM role whose trust policy definitely allows the AgentCore service principal, can add keys under the same `schema_version` `"2"`.
  The top level gains `agent_blast_radius` and `not_evaluable`, each written only when it has content.
  The findings of the AgentCore analysis have the `source` value `agent_path`, and those of an agent path carry an `agent_path` object.
  The coverage block gains entries whose code starts with `agentcore.`, and a row of the blast radius whose agent path is not in the report has `left_out`.
  A consumer that refuses keys it does not know must accept these; the [API reference](api-reference.md) lists their fields.
- A rule finding on a Terraform block that a variable default switches off carries `metadata.existence` (`"conditional"`) and `metadata.condition` (the sentence), and is a new cause of exit 1 on raw Terraform.

## Python API

| Before | Now |
|--------|-----|
| `scan(input_path, no_llm=True, output_format="sarif")` | `scan(paths, **settings)` returns the report dict. `output_format` is a `TypeError`; render other formats with `threatcode.formatters.render(name, analysis)`. |
| `scan_filesystem`, `scan_repository`, `scan_image`, `scan_secrets`, `scan_vulnerabilities`, `scan_all` | Removed. |
| `LOCKFILE_NAMES`, `cvss_to_severity`, `SecretFinding`, `VulnerabilityFinding`, `ScanReport` | Removed. Secret findings are `Threat` objects. |
| `threatcode.ignore` | `threatcode.suppressions`. |
| A custom rule on `property_path` | The operator is removed; use a path in the property key. |

The new entry points are `scan`, `analyze` and `run_scan`; see the [API reference](api-reference.md).

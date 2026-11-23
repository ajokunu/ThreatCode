# Labelling rubric for the AgentCore corpus

This is the fixed rubric for labelling a sample of scanner findings by hand.
It was written before any AgentCore finding existed, so that the rubric cannot be bent to fit the results.
`corpus_label.py` is the same method as code: it draws the sample, checks the labels and computes the estimate.

## What is labelled

A finding is one entry of the `threats` list of one scan report.
Findings are sorted into three strata, and only these are labelled.

- `path`: every finding whose `source` is `path`, which is what the access analysis reports.
- `agentcore`: every other finding whose `resource_type` is an AgentCore type (it contains `bedrockagentcore`, in either dialect).
- `iam`: every other finding whose `resource_type` starts with `aws_iam_` or `AWS::IAM::`.

A finding that fits none of the three is counted in the scan summary and is not labelled.
The unit of labelling is the finding, not the rule and not the resource: the same rule firing on two resources is two findings.

## The three labels

Each sampled finding gets exactly one label.

### `true`

The claim the finding makes holds for the scanned input, as the input is written at the pinned commit.
A reader with the template or plan open can point at the lines that make it hold.

- For a single-resource finding, the resource has the configuration the finding names, and no other part of the same input changes that (for example a second resource that supplies the missing setting).
- For a path finding, every hop holds: the grant cited as evidence exists in the cited policy, it allows the cited action, and its resource pattern covers the cited target.
- For a path finding, the stated certainty also holds.
  `definite` is true only when nothing in the input could stop the access: no `Condition`, no `Deny`, no permissions boundary and no unresolved value on any hop.
  `conditional` is true when the access holds under the assumptions the finding lists, and those assumptions are the right ones.
- A finding is `true` even when the sample is clearly a demo, and even when the configuration is the documented default.
  The label judges whether the claim is correct, not whether it matters; say "by design" in the reason when that applies.

### `false`

The claim does not hold for the scanned input.

- The property has a different value than the finding says, or the resource is not of the kind the finding assumes.
- The cited grant does not exist, does not allow the action, or does not cover the target.
- A `Deny`, a `Condition`, a permissions boundary or a resource policy in the same input stops the access, and the finding does not say so.
- A path finding states `definite` and the access in fact depends on a condition or an unresolved value.
  A wrong certainty is a wrong claim.
- The finding is about something the scanner made up while reading the input, for example a placeholder it mistook for a wildcard.

### `cannot_tell`

The input does not hold what is needed to decide, and a careful reader would not decide either.

- The deciding value is a parameter, a variable or an import without a default.
- The deciding value is a placeholder that the corpus runner supplied for a required Terraform variable; the unit's outcome in `manifest.json` lists those.
- The deciding value is the documentation account `123456789012`, which the runner supplied: as `CDK_DEFAULT_ACCOUNT`, in a placeholder `aws-targets.json`, or through the stand-in for STS that answers `data.aws_caller_identity` in a Terraform plan.
  The unit's `notes` say when it did; a claim that rests on that account, for example that a principal is or is not in the same account, cannot be decided.
- The policy, role or resource that decides the question is outside the scanned input.
- A CloudFormation transform or macro rewrites the resource, so the template is not what is deployed.

`cannot_tell` is not a way to avoid a hard decision.
When the input holds the answer and it takes work to find, do the work.

## How to decide

1. Open the scanned input named by `input`, in the cache: the template in the clone, or the synthesized template or plan JSON in the unit's output directory.
2. Find the resource by `resource_address`.
3. Read the finding in the unit's scan result file: title, description, and for a path finding the hops and their evidence.
4. Check the claim against the input, not against what the sample's README says the sample does.
5. For IAM questions use the IAM evaluation rules: an explicit `Deny` wins, `NotAction` and `NotResource` invert, `*` in an ARN matches across `/` and `:`.
6. Write one sentence of reason for every label, naming the lines or values that decided it.
7. Label one finding at a time, in file order, without looking at the scanner's severity or confidence first.

A second labeller may label the same file independently.
Where the two disagree, both labels and the agreed final label are kept, and the share of findings they disagreed on is reported with the estimate.

## The sampling method

- The population of a stratum is every finding of that stratum in the scan results of one `corpus_run.py` run over the whole manifest.
- Each finding has a key: `<owner>/<name>@<first 12 characters of the commit>:<unit id>:<input>:<finding id>`.
- In each stratum the findings are put in the order of the SHA-256 of `<seed>:<key>`, as lowercase hexadecimal, ascending.
- The sample of a stratum is the first 50 findings in that order, or all of them when the stratum has 50 or fewer.
- The seed is `20261122`.
- At most three times the size per stratum: 150 at the default size of 50, and `--size` changes both.
- The draw is not capped per repository; the clustering of findings by repository is taken into account by the interval instead (see below).
- The order depends on nothing but the seed and the keys, so the same scan results give the same sample on any machine.
- Raising the size keeps every finding that a smaller size drew, so labels are never thrown away.
- A new scanner version can change finding ids; then the sample is drawn again and labelled again, and the old labels file is kept with the old results.

50 findings are drawn per stratum; how many of them are decided is known only after labelling, because `cannot_tell` findings are not decided.
If all 50 are decided and independent, the Wilson interval is at most about 14 percentage points to either side.
That is enough to tell a precision near 0.9 from one near 0.7, and not enough to tell 0.9 from 0.85.
Fewer decided findings, or findings that are alike within a repository, make the interval wider.

## The label file

`corpus_label.py sample --output labels.jsonl` writes the file; the labeller fills it in.
The file is JSON Lines: one JSON object per line, UTF-8.

The first line is the meta record.

```json
{"record": "meta", "format": "threatcode-corpus-labels", "version": 1, "seed": "20261122", "size_per_stratum": 50, "strata": {"path": {"population": 0, "sampled": 0}, "agentcore": {"population": 0, "sampled": 0}, "iam": {"population": 0, "sampled": 0}}}
```

Every other line is one finding, in stratum order and then in draw order.

| Field | Written by | Meaning |
| --- | --- | --- |
| `record` | script | always `finding` |
| `key` | script | the finding key |
| `stratum` | script | `path`, `agentcore` or `iam` |
| `draw` | script | position in the draw order of the stratum, from 1 |
| `repository`, `commit`, `unit_path`, `input` | script | where the finding is |
| `rule_id`, `source`, `severity`, `certainty` | script | what the scanner said |
| `resource_type`, `resource_address`, `title` | script | what the finding is about |
| `label` | labeller | `true`, `false` or `cannot_tell` |
| `reason` | labeller | one sentence that names what decided the label |
| `labeller` | labeller | who labelled it |
| `labelled` | labeller | the date, as `2026-11-22` |

The labeller changes the last four fields only.
`corpus_label.py check labels.jsonl` lists every finding that is not labelled completely.
`check` and `estimate` also draw the sample again from the scan results in the cache and refuse a file whose findings, order or script-written fields differ from that draw.
The labels file holds resource addresses and finding titles of third-party samples and stays in the cache, outside git; only the counts go into the docs.

## The precision estimate

For one stratum, let `T` be the number of findings labelled `true`, `F` the number labelled `false` and `C` the number labelled `cannot_tell`.

- The precision estimate is `p = T / (T + F)`, and it leaves the `cannot_tell` findings out.
- The conservative estimate is `T / (T + F + C)`: it counts every `cannot_tell` finding as false, so it bounds the precision from below.
  Both are reported, side by side, with `C`.
- `(T + C) / (T + F + C)`, the figure if every `cannot_tell` were true, is in the JSON result as the other end.
- Each figure has three 95% intervals.
  - The Wilson score interval with `n` the findings counted and `z = 1.96`: `centre = (p + z^2 / (2n)) / (1 + z^2 / n)` and `half = z * sqrt(p * (1 - p) / n + z^2 / (4 n^2)) / (1 + z^2 / n)`, from `centre - half` to `centre + half`.
    It assumes that the findings are independent.
  - A cluster bootstrap over repositories: the repositories that the stratum's findings come from are drawn again with replacement, 4000 replicates, with their findings kept together, and the interval runs from the 2.5th to the 97.5th percentile of the figure.
    The random generator is Python's `random.Random`, seeded with the string `<seed>:<stratum>:<figure>`, and each repository of a replicate is drawn with `random()`, the one method whose sequence for a seed the Python documentation promises to keep across versions, so the interval is the same on every machine.
    A replicate that draws only repositories with no finding counted (for the precision, only `cannot_tell` labels) is drawn again, not counted as 0.
    Its figure is undefined, because it has no finding to divide by, and counting it as 0 would pull the lower end down because of labels that say nothing about correctness; the bootstrap is then the distribution of the figure given that a replicate has at least one finding counted, as the estimate itself does.
    It allows the findings of one repository to be alike, which they often are, because samples copy each other.
  - The interval reported, which runs from the lower of the two lower ends to the higher of the two upper ends.
    The bootstrap collapses to a point when every finding agrees, and the Wilson interval ignores clustering; the reported one is never narrower than either.
- The number of repositories behind each stratum is reported, and a stratum whose decided findings come from fewer than 8 repositories gets a warning that its interval says little about samples beyond them.
  The warning counts the repositories of the decided findings, because the precision is computed from those; `cannot_tell` findings from other repositories do not count.
  A stratum with no decided finding has only the conservative figure, and the warning then counts the repositories of all its labelled findings.
- When the sample is the whole stratum, `p` is the exact precision on this corpus, and the interval then describes what to expect on other samples like these.
- Precision is reported per stratum, and the per-stratum lines come first in the printed estimate.
  The figure for all strata together comes after them, and its line says in plain words that it is weighted by population and stands for no single stratum.
  It is not the precision of any stratum, and it is not a figure to quote for a claim about one kind of finding.
  The figure for the `path` stratum is the one to quote for a claim about attack paths.
  Example: with the `iam` stratum at a population of 20000 and all true, and the `path` stratum at a population of 30 with half of its decided findings wrong, the figure for all strata is 0.999.
  The `path` stratum's own figure is 0.500, and that is the one that holds for attack paths.
- A warning that limits what a figure means is printed directly under the line of the figure it limits.
  A stratum whose decided findings come from fewer than 8 repositories gets its warning directly under its own line.
  The line for all strata gets a warning directly under it whenever any stratum has one.
- The figure for all strata together weights each stratum's estimate and each end of its reported interval by the population of the stratum, for both the precision and the conservative estimate.
  That combined interval is wider than a pooled one would be, on purpose.
- A stratum in which no finding was decided has no precision.
- Every estimate is printed with its number of decided findings, `T + F`, beside it, and the combined figure with the decided findings it rests on.
- No figure for all strata together is given unless every stratum with findings has at least 20 decided findings, or all of its findings decided when it has fewer than 20.
  Below that the combined figure would rest on a handful of labels while looking as firm as the others: one decided finding gives the precision 1.000 with a Wilson interval of [0.207, 1.000].
  At 20 decided findings the Wilson interval is at most 0.21 either side, one label moves the stratum's precision by at most 0.05, and at the default size of 50 at least 40% of the stratum's sample has been decided.
  A stratum without any finding is left out of the combined figure.

`corpus_label.py estimate labels.jsonl` prints all of this and refuses a file with a missing label, reason, labeller or date, or a file that is not exactly the draw.

## What the numbers support

They support this claim: of the findings that ThreatCode reports in the three strata on the units of this corpus that could be evaluated, this share is correct, within the reported interval, at the scanner version and the commits that were scanned.
The precision figure assumes that the findings labelled `cannot_tell` are as often correct as the decided ones, that is, that a label is missing at random; the conservative figure, which counts every `cannot_tell` as false, holds without that assumption, and the claim rests on it when the two differ much.

They do not support these claims.

- Recall: the estimate is precision only, the share of reported findings that are correct.
  It says nothing about what the scanner missed.
- Precision on code that could not be evaluated.
  A unit that could not be synthesized or scanned contributes no finding: CDK apps that need context lookups, Terraform roots that need live data beyond the caller's account, and failed units.
- Precision on AgentCore code in general.
  The corpus is the AWS-owned organizations on GitHub at one date, with a seeded draw from `aws-samples`; see `README.md`.
  Samples are written to be read, and production code may differ.
- Precision per rule, or a comparison between rules or with another scanner: the sample is drawn per stratum, not per rule.
- A claim about one stratum from the figure for all strata: it is weighted by population, so a large stratum that is nearly all true hides a small one that is not.
- A figure for all strata when one stratum had fewer than 20 decided findings, or a precision without its conservative figure and its number of decided findings next to it.

Findings in one repository are often copies of each other, so a stratum drawn mostly from one repository says mostly something about that repository.
The cluster bootstrap widens the interval for that, and the number of repositories is reported with every estimate for the same reason; 41 of the 91 units that are scanner input, from 34 repositories, come from one repository, `awslabs/agentcore-samples`.

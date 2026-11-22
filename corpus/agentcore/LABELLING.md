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
- At most 150 findings are labelled in all.
- The order depends on nothing but the seed and the keys, so the same scan results give the same sample on any machine.
- Raising the size keeps every finding that a smaller size drew, so labels are never thrown away.
- A new scanner version can change finding ids; then the sample is drawn again and labelled again, and the old labels file is kept with the old results.

With 50 decided findings, the 95% interval is at most about 14 percentage points to either side.
That is enough to tell a precision near 0.9 from one near 0.7, and not enough to tell 0.9 from 0.85.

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
The labels file holds resource addresses and finding titles of third-party samples and stays in the cache, outside git; only the counts go into the docs.

## The precision estimate

For one stratum, let `T` be the number of findings labelled `true`, `F` the number labelled `false` and `C` the number labelled `cannot_tell`.

- The precision estimate is `p = T / (T + F)`.
- `cannot_tell` findings are left out of the estimate and their count is reported next to it.
- The interval is the 95% Wilson score interval with `n = T + F` and `z = 1.96`:
  `centre = (p + z^2 / (2n)) / (1 + z^2 / n)` and `half = z * sqrt(p * (1 - p) / n + z^2 / (4 n^2)) / (1 + z^2 / n)`, and the interval is `centre - half` to `centre + half`.
- Two more numbers show how much the `cannot_tell` findings could move the estimate: `T / (T + F + C)` if all of them were false, and `(T + C) / (T + F + C)` if all of them were true.
- When the sample is the whole stratum, `p` is the exact precision on this corpus, and the interval then describes what to expect on other samples like these.
- The figure for all strata together weights each stratum's estimate and each end of its interval by the population of the stratum.
  That combined interval is wider than a pooled one would be, on purpose.
- A stratum in which no finding was decided has no estimate, and the report says so.

`corpus_label.py estimate labels.jsonl` prints all of this and refuses a file with a missing label, reason, labeller or date.

## What the estimate does not say

- It is precision only: the share of reported findings that are correct.
  It says nothing about what the scanner missed.
- It is precision on the scanned units.
  A unit that could not be synthesized or scanned contributes no finding, so the estimate describes the samples that could be evaluated without an AWS account.
- Findings in one repository are often copies of each other, so the findings are less independent than the interval assumes.
  The number of repositories and of rules in the sample is reported with the estimate for that reason.
- The corpus is the official AWS organizations on GitHub at one date, with a seeded draw from `aws-samples`; see `README.md`.

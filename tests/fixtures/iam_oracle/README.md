# IAM oracle corpus

This directory holds the answers of the AWS IAM policy simulator that the IAM evaluator in `src/threatcode/iam` is compared with.
The evaluator promises that everything it reports as `definite` is allowed by AWS, and that everything AWS allows is inside its MAY set.
`tests/test_iam/test_oracle.py` checks that promise offline, against the two files here.
Nothing in the test suite talks to AWS.

## The files

- `cases.json` holds the requests.
  A case is one request to the simulator: identity policies, an optional permissions boundary, an optional resource policy with a caller and a resource owner, optional context entries, a list of actions and a list of resource ARNs.
  Every pair of an action and a resource is one probe.
  A case also carries a note, feature tags, an optional caveat and a hash of what is sent.
- `recorded.json` holds what AWS answered for each case: a decision (`allowed`, `explicitDeny` or `implicitDeny`) per action and resource, or the error code when AWS refused the request.
  A request that AWS refuses, for example because a policy is malformed, is recorded as such and is not a failure.
  The recording holds 1,147 cases, made in three runs of the recorder in the order of the cases: 1,091 requests were evaluated and 56 were refused.
  The first 880 cases were recorded on 2026-11-20: 829 requests were evaluated and 51 were refused.
  The 240 cases after them were added and recorded on 2026-11-22, when the evaluator began to evaluate a permissions boundary: all 240 were evaluated; see "The cases for the permissions boundary" below.
  The 27 cases after those were added and recorded on 2026-11-22, when the evaluator stopped counting a statement that grants nothing as a grant and began to treat a document with a statement element of the wrong type as unreadable: 22 requests were evaluated and 5 were refused.
  Twelve of the 27 have ids that begin with `nowhere-`: statements that may allow an action nowhere (a `NotResource` that covers every ARN of the action), an empty `Condition` block, and values of the wrong type.
  The two cases with an empty `Condition` block ask AWS about a reading of the evaluator that the commit which added them did not change.
  AWS refused the five whose policy has a `Sid`, a `Resource`, a `NotResource` or a condition operator of the wrong type, as invalid input.
  Fifteen begin with `secure-transport-`: the Deny that CDK's `enforceSSL` writes, and its near relatives, each asked with `aws:SecureTransport` given as true, as false and not given.
  All fifteen were evaluated.
  The `recorded_on` field of `recorded.json` holds the date of the last run in UTC, 2026-11-23, which was still 2026-11-22 in the local time of the commits that added it.
  A case that is in `cases.json` and not in `recorded.json` is never skipped: `check` names it as not recorded and exits with 1, and the tests that need its answer fail until it is recorded.

## How the cases are generated

```
python scripts/record_iam_oracle.py generate
```

The command writes `cases.json` from `scripts/iam_oracle_corpus.py`.
Most cases are hand-written tables: Allow and Deny, `NotAction`, `NotResource`, wildcards in every position of an action and of an ARN, permissions boundaries, resource policies for every kind of principal, condition operators with and without satisfying context, policy variables under both policy versions, misspelled and malformed policies, and the Amazon Bedrock AgentCore role statements.
The rest come from a seeded generator that is written out in the module, so the output does not depend on the Python version or on the hash seed.
The file is byte-identical on every run, and a test compares the committed file with a fresh generation.
`generate` prints the number of cases for each feature.
New cases are added after every case that is recorded, so that a recording made before them stays valid: `record` asks only about what is missing.
One run of `record` starts at most 1000 processes, and the corpus now holds more cases than that, so a recording from nothing takes two runs of the same command.

## How the answers are recorded

```
python scripts/record_iam_oracle.py record --profile NAME
```

The command sends one `aws iam simulate-custom-policy` request per case through the AWS CLI and rewrites `recorded.json` after every answer.
A run that stops, for example because the session expired, loses nothing: the same command continues where it stopped.
`--limit N` asks about at most N cases, and `--cases PATH` and `--recorded PATH` put the two files anywhere, so that a recording can be made from a clean copy of a reviewed commit.
The only other call is `aws sts get-caller-identity`, once, to prove that the credentials work; its output is discarded unread.
The script cannot run any other AWS CLI operation and starts at most 1000 processes in one run.
It retries throttling, server errors, connection failures and timeouts of the CLI at most four times with backoff.
A policy that AWS says it could not evaluate is asked about once more and then recorded as refused.
Nothing else is retried.
A network that stays down longer than that stops the run with exit code 6, and the same command continues where it stopped.
The `aws` process sees only a short list of this process's environment variables: `PATH`, the home directory, the locale, the temporary directory, the region, `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE`, which say where the named profile is defined, and on Windows `SYSTEMROOT` and `PATHEXT`.
The list is `_PASSED_ENVIRONMENT` in the script, and a test fails when a name is added to it.
No key, token, other profile, proxy, certificate bundle or endpoint setting reaches it, so a run behind a proxy that the CLI has to be told about is not supported.
The `aws` process has no standard input and no terminal, so it cannot ask for anything, such as an MFA code.
The simulator does not create, read or change any resource, and it evaluates the policies in the request, not the policies of the account that asks.

```
python scripts/record_iam_oracle.py check
```

The command verifies offline that `recorded.json` answers every case of `cases.json`, by id and by content hash, that both files pass the scrubber, and that every text AWS sent back has a form that may be stored.

## No account data

The cases use the account ids that AWS reserves for documentation (123456789012, 111122223333 and 444455556666) and made-up names only.
The recorder keeps decisions, the names that were asked about, the ids of the matched policies, missing context keys, and the permissions boundary and organization flags, and drops everything else in a response.
Text from a response is stored only when it has a form that is known to be safe, and is otherwise replaced by a placeholder such as `(withheld: a policy id)` that names the kind of text withheld.
An action or a resource is stored as the case spells it.
A resource template is stored when it is `*`, a resource of the case, or an ARN in which every name is a `${Placeholder}`, with at most one word for the kind of resource before each.
A policy id is stored when it names a policy of the request (`PolicyInputList.1`, `PermissionsBoundaryPolicyInputList.1`, `ResourcePolicy`).
A missing context key is stored when a policy or a context entry of the case names that key.
A decision detail is stored when it is `IAM Policy` or `Resource Policy` with a decision.
An error message is stored when it is, as a whole, one of the four messages of this recording, and where it repeats text, that text is in the request.
An error message of another form is stored as `(withheld: an error message)`.
To learn such a message, run the request by hand, add its form to `_ERROR_MESSAGES` in the script once it is judged safe, remove the row from `recorded.json` and record again.
Behind that allowlist, a scrubber refuses any run of twelve or more digits that is not one of the three documentation account ids, twelve digits in groups of four, any access key id or IAM unique id, any caller identity field, any session ARN and any email address, before `recorded.json` is written.
The same scrubber runs when either file is read.
Error text from the AWS CLI is never printed or stored as it arrives, because it can name the caller.

## The script that made this recording

The first 880 cases of `recorded.json` were recorded on 2026-11-20 with `scripts/record_iam_oracle.py` as it was at commit `9e0f5ed2`, where it was added on 2026-11-19.
The SHA-256 of that version of the script is `6f9734d0f41d5eb635ffd3bc3824a834f0acf6b2588fb173e8e0599558a2bfbf`.
The 267 cases after them were recorded on 2026-11-22 with the script as it was at commit `2a1bbf74`, the last commit that changed it: its SHA-256 is `4eb31eaf1b7fd8bf0da52c2d60ff336ed7a59a407a5c80562c0dd9f2689fa413`.
The script changed twice after the first 880 cases were recorded, and those cases were not recorded again.
The first change, at commit `1b9c4f47` on 2026-11-21, closed the findings of its security review.
What it changed:

- An error message was cut to 300 characters before it was scrubbed; it is now judged whole and never cut.
- Text from a response passed a list of forbidden patterns; it now has to match the allowlist of known forms described above, and `check` holds a recording to that allowlist too.
- The list of forbidden patterns, which still runs behind the allowlist, now knows twelve digits written in groups of four.
- The environment of the `aws` process was this process's environment minus a list of names to drop; it is now built from a list of names.
- The `aws` process had no standard input but kept the terminal; it now has neither.
- A connection failure or timeout of the CLI stopped the run; it is now retried like throttling.
- An action was stored as AWS spelled it in its answer; it is now stored as the case spells it, where AWS answers in another letter case.

The second change, at commit `2a1bbf74` on 2026-11-22, changed only the texts of the messages that stop a run (a refused call, a lost connection and an expired session), which now name the variables the `aws` process was given.
It changes nothing that is stored.

None of these changes how a request is built or which decision is stored for a probe, so the recording is what the script as it is now would store for the same answers.
`check` of the script as it is now accepts the recording, which includes the allowlist: every text in it has a known form, and nothing in it is a placeholder.
Written again by the script as it is now, the file is the same byte for byte.
`tests/test_scripts/test_record_iam_oracle.py` holds the committed recording to all of that in `test_the_committed_recording_passes`.

## How the test reads the recording

1. `recorded.json` is committed and `RECORDING_REQUIRED` is `True` in `tests/test_iam/test_oracle.py`: a missing recording fails the comparison, and nothing skips it.
2. Each recorded case is one test, and a failure names the case, the check and the probe.
3. A soundness, completeness or masking failure is a defect of the evaluator, or an answer of the simulator that is not authoritative.
   Fix the first in `src/threatcode/iam`.
   For the second, give the case a caveat in `scripts/iam_oracle_corpus.py` with the reason and its source, and run `generate`.
   A caveat is not part of the content hash, so the recording stays valid.
4. An exactness failure in which the evaluator deliberately does not call `definite` what the simulator allows goes into the `EXCEPTIONS` table of the test, with a reason that cites the AWS documentation it rests on.
   A row can excuse one thing only: AWS allows a request and the evaluator keeps it possible without calling it `definite`.
   The table has 27 rows, and a row that is not needed fails.
   Eleven of them, whose case ids begin with `bounded-`, were written before their cases were recorded: each predicts that the simulator allows a request the evaluator keeps `conditional` on purpose, and a row that predicts wrongly fails as one that is not needed.
   Twenty-five of the 27 rows are places where the simulator is not the last word, and two are a limit of the evaluator; both are described below.
5. A `definite` answer for a request AWS refused is a failure that no table excuses.
   The cases under a caveat for the whole case are the one place where it is not looked for, because nothing of them is compared.
   Where the refusal is a verdict on a policy, the evaluator has to find that policy unreadable too; the `REFUSALS` table of the test says which of AWS's messages are such a verdict, and a message it does not know fails.

## Where the simulator is not the last word

These cases carry a caveat and are left out of the comparison in part or in whole.

- AWS KMS: unless the key policy allows it, an identity policy cannot allow access to a key, and the simulator is given no key policy ([Key policies in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)).
  Soundness and completeness are still compared, exactness is not.
- `sts:AssumeRole`: the trust policy of the role has to allow the caller too, and simulation of resource-based policies is not supported for IAM roles ([simulate-custom-policy](https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-custom-policy.html)).
  Soundness and completeness are still compared, exactness is not.
- A key policy or a trust policy passed as the resource policy, and requests across accounts, are recorded and not compared ([Cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
- AWS itself notes that the results of the policy simulator can differ from a live environment.

The recording showed five more places, which the test handles without a caveat.

- `NotResource`: the simulator matches the patterns of this element segment by segment, so a wildcard before the resource part does not match a colon while a colon follows it in the pattern.
  The same pattern in a `Resource` element is a glob over the whole ARN, and the User Guide defines `NotResource` as every resource except those specified ([NotResource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html)).
  Where the two readings differ the evaluator answers with neither, which takes two rows of `EXCEPTIONS` for recorded cases and two more for the same patterns inside a permissions boundary.
- `NotPrincipal`: the simulator lets a role or user through a Deny that lists a service only, denies a caller that is itself listed, and reads an Allow as "everyone but".
  The User Guide says the element denies all principals except those listed, and that its use with Allow is not supported ([NotPrincipal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html)).
  The evaluator keeps such a request possible and never certain, which takes six rows of `EXCEPTIONS`.
- A `Federated` or `CanonicalUser` principal in a resource policy: the simulator refuses the request, whatever the policy is attached to.
  Amazon S3 takes `CanonicalUser` in a bucket policy, and `Federated` is documented for role trust policies ([Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)).
  The refusal is a limit of the simulator and no verdict on the policy.
  The evaluator reads a `Federated` entry as naming no role, and a `CanonicalUser` entry as an account it cannot compare, which makes the grant unknown.
- A key policy whose `Resource` is `*`: the simulator refuses the request, although that is how a key policy is written.
  These five cases are under a caveat for the whole case already, so they are not compared.
  For three of them the evaluator says `definite`, because the key policy names the caller, or names its account beside an identity grant, which is what the KMS guide says allows the request.
- A resource policy beside a permissions boundary that does not allow the request: the simulator allows what the resource policy grants to the role ARN, to the account and to everyone, and says with its answer that the boundary does not allow it.
  The User Guide says that a grant to a role ARN is limited by an implicit deny in a permissions boundary, and exempts only a grant made directly to the user or session that makes the request ([Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html), [enforcement code logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
  The evaluator keeps such a grant possible and never certain, which takes six rows of `EXCEPTIONS` for recorded cases and nine of the rows that predict.
  Under a boundary that allows the request the guide and the simulator agree, and the evaluator says `definite`.

The two rows of `EXCEPTIONS` for `variable-star-2012-special` and `variable-question-2012-special` are a limit of the evaluator and not of the simulator.
Under Version 2012-10-17 AWS reads `${*}` and `${?}` as the literal characters ([Policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)), and the simulator is right to allow the one ARN that ends in the character.
A pattern of the evaluator cannot spell a wildcard character that stands for itself, so it leaves the variable unresolved and answers `unknown`.
That loses exactness for such a resource and never soundness or completeness.

One thing the recording cannot settle, because the simulator takes only a user, a group or a role as the caller: whether the principal `*` reaches a service that acts on its own.

Two things the first recording did not ask, which are the two open points of `threatcode.iam.match`:

- whether a Deny whose `Resource` pattern has a wildcard followed by a colon matches across a colon, as an Allow does;
- whether a `NotResource` wildcard in the resource part of an ARN matches a colon that another colon follows.

The cases `bounded-dynamodb-boundary-denies-across-a-colon-01` to `-03` ask the first and `bounded-not-resource-lambda-qualifier-allow` and `-deny` ask the second, each inside a permissions boundary and under a caveat on exactness, because the evaluator answers with neither reading.
Their recorded answers are what the matcher can be settled from.

## The cases for the permissions boundary

The evaluator reads a permissions boundary as one more set of statements that must allow: under a boundary that allows the request for certain its answer is what it is without the boundary, `definite` included.
The rule and its sources are in the module docstring of `src/threatcode/iam/evaluate.py`, under "The permissions boundary".
The 240 cases whose ids begin with `bounded-` or `generated-bounded-` put that rule to AWS, on both sides of the decision:

- the boundary and the identity policies both allow, or only one of them does, for every kind of resource;
- an explicit Deny in the boundary, in the identity policies, or in both;
- a condition in the boundary, asked without the key, with context that satisfies it and with context that does not;
- `NotAction` and `NotResource` in the boundary;
- resource patterns of the boundary whose wildcards have to match a colon;
- policy variables in the boundary, under both versions of the policy language;
- a resource policy that names the role, the account or everyone, asked as a role and as a user, beside a boundary that allows the request and beside one that does not;
- thirty cases from a second seeded generator, each with a boundary.

A case with a boundary is held to exactness like any other, unless the boundary depends on the request context.
For the 171 plain cases among the 240 the test `TestThePermissionsBoundaryRound` writes down what the evaluator predicts before AWS has answered: 1052 probes are `definite`, so AWS has to allow them, and 1460 are outside MAY, so AWS has to deny them.
The 44 probes in between are in the eleven cases with a predicting row of `EXCEPTIONS`.
Of the 65 cases with a boundary in the first recording, 62 are plain: 56 are exact under the rule, and six are the recorded rows about a resource policy.

## The simulator API as it is relied on

Source: AWS CLI Command Reference, `aws iam simulate-custom-policy`, AWS CLI 2.41.1, read on 2026-11-19: <https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-custom-policy.html>.

- A request holds `PolicyInputList`, at most one policy in `PermissionsBoundaryPolicyInputList`, `ActionNames` without wildcards, `ResourceArns`, at most one `ResourcePolicy`, `ResourceOwner` as an account root ARN, `CallerArn` and `ContextEntries`.
- Each action is evaluated against each resource.
- `CallerArn` is required with a resource policy and is the ARN of an IAM user, group or role, not of an assumed-role session, a federated user or a service.
- A context entry is `ContextKeyName`, a list `ContextKeyValues` and a `ContextKeyType` out of `string`, `stringList`, `numeric`, `numericList`, `boolean`, `booleanList`, `ip`, `ipList`, `binary`, `binaryList`, `date` and `dateList`.
- The response holds one `EvaluationResult` per action, whatever the number of resources.
  Its `EvalDecision` is the most restrictive decision across the resources, and its `EvalResourceName` is an ARN template, not a resource that was asked about.
- The decision for one resource is `EvalResourceDecision` in the entry of `ResourceSpecificResults` that carries its ARN as `EvalResourceName`.
- A decision is `allowed`, `explicitDeny` or `implicitDeny`.
- The documented errors are `InvalidInput` and `PolicyEvaluation`.

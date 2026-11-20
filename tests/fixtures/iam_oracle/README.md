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
  The file does not exist until the corpus has been recorded.

## How the cases are generated

```
python scripts/record_iam_oracle.py generate
```

The command writes `cases.json` from `scripts/iam_oracle_corpus.py`.
Most cases are hand-written tables: Allow and Deny, `NotAction`, `NotResource`, wildcards in every position of an action and of an ARN, permissions boundaries, resource policies for every kind of principal, condition operators with and without satisfying context, policy variables under both policy versions, misspelled and malformed policies, and the Amazon Bedrock AgentCore role statements.
The rest come from a seeded generator that is written out in the module, so the output does not depend on the Python version or on the hash seed.
The file is byte-identical on every run, and a test compares the committed file with a fresh generation.
`generate` prints the number of cases for each feature.

## How the answers are recorded

```
python scripts/record_iam_oracle.py record --profile NAME
```

The command sends one `aws iam simulate-custom-policy` request per case through the AWS CLI and rewrites `recorded.json` after every answer.
A run that stops, for example because the session expired, loses nothing: the same command continues where it stopped.
`--limit N` asks about at most N cases, and `--cases PATH` and `--recorded PATH` put the two files anywhere, so that a recording can be made from a clean copy of a reviewed commit.
The only other call is `aws sts get-caller-identity`, once, to prove that the credentials work; its output is discarded unread.
The script cannot run any other AWS CLI operation, starts at most 1000 processes in one run, and retries throttling and server errors at most four times with backoff.
The simulator does not create, read or change any resource, and it evaluates the policies in the request, not the policies of the account that asks.

```
python scripts/record_iam_oracle.py check
```

The command verifies offline that `recorded.json` answers every case of `cases.json`, by id and by content hash, and that both files pass the scrubber.

## No account data

The cases use the account ids that AWS reserves for documentation (123456789012, 111122223333 and 444455556666) and made-up names only.
The recorder keeps decisions, the names that were asked about, the ids of the matched policies, missing context keys, and the permissions boundary and organization flags, and drops everything else in a response.
Before `recorded.json` is written, a scrubber refuses any run of twelve or more digits that is not one of the three documentation account ids, any access key id or IAM unique id, any caller identity field, any session ARN and any email address.
The same scrubber runs when either file is read.
Error text from the AWS CLI is never printed or stored as it arrives, because it can name the caller.

## After the recording

1. Commit `recorded.json` and set `RECORDING_REQUIRED = True` in `tests/test_iam/test_oracle.py`, so that a missing recording fails instead of being skipped.
2. Run the tests; each recorded case is one test, and a failure names the case, the check and the probe.
3. A soundness, completeness or masking failure is a defect of the evaluator, or an answer of the simulator that is not authoritative.
   Fix the first in `src/threatcode/iam`.
   For the second, give the case a caveat in `scripts/iam_oracle_corpus.py` with the reason and its source, and run `generate`.
   A caveat is not part of the content hash, so the recording stays valid.
4. An exactness failure, or a `definite` answer for a request AWS refused, in which the evaluator is deliberately more careful or more lenient than AWS goes into the `EXCEPTIONS` table of the test with its reason.

## Where the simulator is not the last word

These cases carry a caveat and are left out of the comparison in part or in whole.

- AWS KMS: unless the key policy allows it, an identity policy cannot allow access to a key, and the simulator is given no key policy ([Key policies in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)).
  Soundness and completeness are still compared, exactness is not.
- `sts:AssumeRole`: the trust policy of the role has to allow the caller too, and simulation of resource-based policies is not supported for IAM roles ([simulate-custom-policy](https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-custom-policy.html)).
  Soundness and completeness are still compared, exactness is not.
- A key policy or a trust policy passed as the resource policy, and requests across accounts, are recorded and not compared ([Cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
- AWS itself notes that the results of the policy simulator can differ from a live environment.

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

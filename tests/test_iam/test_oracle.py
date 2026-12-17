"""The IAM evaluator against answers recorded from the IAM policy simulator.

``tests/fixtures/iam_oracle/cases.json`` holds the requests and
``recorded.json`` holds what ``aws iam simulate-custom-policy`` answered for
each of them. Both are written by ``scripts/record_iam_oracle.py``; nothing
here talks to AWS.

For every probe (one action on one ARN) of every recorded case, four things
are checked:

- soundness: a ``definite`` decision of the evaluator is one AWS allows;
- completeness: what AWS allows has a certainty, so it is inside MAY;
- exactness, on the plain subset: where nothing depends on the request
  context, ``definite`` and "AWS allows" are the same set. A case with a
  permissions boundary is plain like any other, unless the boundary itself
  depends on the context: the evaluator reads a boundary as one more set of
  statements that must allow, and answers ``definite`` under one that does;
- masking: with any one value of any policy replaced by an unknown one, what
  AWS allows stays inside MAY and nothing AWS denies becomes ``definite``.

A request AWS refused to evaluate has no decisions to compare. For such a case
the evaluator must not report a ``definite`` allow, and where the refusal is a
verdict on a policy the evaluator must find that policy unreadable too:
``REFUSALS`` says which messages of AWS are such a verdict.

Soundness, completeness, masking and the refusals have no exceptions. The one
place where the evaluator may differ on purpose, by being more careful than
the simulator on a plain case, is the table ``EXCEPTIONS``. A case whose AWS
answer is not authoritative as a whole is left out by a caveat in the corpus,
which cites why; see ``scripts/iam_oracle_corpus.py``.

The recording is committed. Without ``recorded.json`` the comparison fails; it
is never skipped and never a silent pass. The same holds for a case that is in
``cases.json`` and not in the recording: the tests that need its answer fail
and name the command that records it.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.test_scripts.loading import load_script
from threatcode.iam import (
    Binding,
    Certainty,
    Decision,
    PolicyParseError,
    PolicySet,
    PolicyValue,
    Premises,
    RoleCaller,
    Tri,
    decide,
    grants,
    load_policy,
    parse_policy,
)
from threatcode.iam.evaluate import PARTITION_REF

oracle = load_script("record_iam_oracle")

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "iam_oracle"
CASES_PATH = FIXTURES / oracle.CASES_NAME
RECORDED_PATH = FIXTURES / oracle.RECORDED_NAME

# recorded.json is committed (fd9600a), so a missing recording is a failure.
# There is no skip path left for this to switch: it states the fact, and a test
# below holds the comparison to it.
RECORDING_REQUIRED = True

NOT_RECORDED = (
    "tests/fixtures/iam_oracle/recorded.json does not exist: the IAM evaluator has not been "
    "compared with AWS. Record the answers once with "
    "`python scripts/record_iam_oracle.py record --profile NAME`."
)

NOT_ALL_RECORDED = (
    "cases.json holds cases that recorded.json does not answer: the evaluator has not been "
    "compared with AWS on them. Record them with "
    "`python scripts/record_iam_oracle.py record --profile NAME`; the command asks only about "
    "what is missing."
)

_GUIDE = "https://docs.aws.amazon.com/IAM/latest/UserGuide"
_NOT_RESOURCE = (
    "The simulator matches a NotResource pattern segment by segment: a wildcard before the "
    "resource part does not match a colon while a colon follows it in the pattern, so this "
    "pattern excludes no table and every request is allowed. The IAM User Guide defines the "
    'element as one that "explicitly matches every resource except those specified" '
    f"({_GUIDE}/reference_policies_elements_notresource.html), and in a Resource element the "
    "same pattern does match the table ({same}). The evaluator takes neither reading as "
    "proven: the table may be excluded, so the Allow on it is unknown."
)
_DENY_NOT_PRINCIPAL = (
    "The simulator lets {caller} through a Deny whose NotPrincipal lists a service only. The "
    'IAM User Guide says the element denies "access to all principals except the principal '
    'specified" and counts an AWS service among the principals '
    f"({_GUIDE}/reference_policies_elements_notprincipal.html), which denies this caller; "
    "the simulator cannot be asked as a service at all (CallerArn is a user, group or role). "
    "The evaluator keeps the Deny possible: conditional."
)
_ALLOW_NOT_PRINCIPAL = (
    'The simulator reads an Allow with NotPrincipal as "everyone but", which lets {caller} '
    'in. The IAM User Guide: "NotPrincipal must be used with "Effect":"Deny". Using it with '
    f'"Effect":"Allow" is not supported." ({_GUIDE}/reference_policies_elements_notprincipal'
    ".html). The evaluator does not promise access that AWS documents as unsupported: unknown."
)
_LITERAL_WILDCARD = (
    "AWS reads {variable} as the literal character, so the one ARN that ends in it is allowed "
    f'("Special characters", {_GUIDE}/reference_policies_variables.html). A pattern of the '
    "evaluator cannot spell a wildcard character that stands for itself, so the variable "
    "stays unresolved text and the request is unknown: careful, never wrong. A segment for "
    "verbatim text in PolicyValue would make it exact."
)

_NOT_RESOURCE_IN_A_BOUNDARY = (
    "The boundary allows everything but a NotResource pattern, and the simulator matches such "
    "a pattern segment by segment: a wildcard before the resource part does not match a colon "
    "while a colon follows it in the pattern, so this pattern excludes no table and the "
    "boundary allows every request. The IAM User Guide defines the element as one that "
    '"explicitly matches every resource except those specified" '
    f"({_GUIDE}/reference_policies_elements_notresource.html), and in a Resource element the "
    "same pattern does match the table ({same}). The evaluator takes neither reading as "
    "proven: the boundary may not allow the request on that table, so the answer is "
    "conditional. The same pattern in an identity policy: {twin}."
)
_BOUNDARIES = f"{_GUIDE}/access_policies_boundaries.html"
_ENFORCEMENT = f"{_GUIDE}/reference_policies_evaluation-logic_policy-eval-denyallow.html"


_FOR_A_ROLE_ARN = (
    'The IAM User Guide: "Resource-based policies that grant permissions to an IAM role ARN '
    'are limited by an implicit deny in a permissions boundary or session policy." '
    f'({_BOUNDARIES}). The only grants it exempts are those made "directly to the IAM user '
    f'or the session principal that is making the request" ({_ENFORCEMENT}). '
)
# Rule 4 of threatcode.iam.evaluate, "Everyone": the sentence on a grant to `*`
_FOR_EVERYONE = (
    'The IAM User Guide: "Permissions boundaries and session policies do not limit '
    "permissions granted using the aws:PrincipalArn condition key with a wildcard(*) in the "
    'Principal element, unless the identity-based policies contain an explicit deny." '
    f"({_ENFORCEMENT}). The grant here is to `*` with no aws:PrincipalArn condition, which "
    "that sentence does not cover, so the guide does not settle it either way. "
)


def _granted_under_a_boundary(
    whom: str, *, asked_as_a_user: bool = False, to_everyone: bool = False
) -> str:
    """Why a resource-policy grant is conditional under a boundary that does not allow it.

    ``to_everyone`` cites the rule for a grant to ``*`` (rule 4 of
    ``threatcode.iam.evaluate``, "Everyone"); otherwise the rule for a role ARN.
    """
    reason = (
        f"The simulator allows what a resource policy grants to {whom}, although the "
        "permissions boundary of the caller does not allow the request, and says so with its "
        "answer (AllowedByPermissionsBoundary is false). "
    )
    reason += _FOR_EVERYONE if to_everyone else _FOR_A_ROLE_ARN
    if asked_as_a_user:
        reason += (
            "The simulator was asked as an IAM user, the evaluator is given a role of the same "
            "name in its place (see documents)"
        )
        reason += ". " if to_everyone else ", and for a role the guide says the grant is limited. "
    return reason + (
        "The evaluator takes neither the guide nor the simulator as proven: the grant is kept "
        "in MAY and is conditional."
    )


# THE ONE TABLE of cases in which the evaluator differs from AWS on purpose.
# Case id -> the reason, which cites the AWS documentation it rests on. A case
# can be listed for one thing only: it is a plain case (no condition, no policy
# variable, no context entry, no caveat), AWS allows a request, and the
# evaluator keeps that request in MAY and out of `definite`. It is more careful
# than the simulator, because the simulator is not the last word on that
# request or because the evaluator cannot express it.
#
# A listed case that does not need its row fails, so the table cannot go
# stale. A `definite` that AWS denies or refuses, and an AWS allow outside MAY,
# can never be listed.
#
# The rows from `resource-policy-s3-role-boundary-shut-caller` on are about a
# permissions boundary. The first six are recorded. The rows whose id begins
# with `bounded-` were written before their cases were recorded: each is a
# prediction that the simulator answers as it did for the recorded six, and for
# the NotResource patterns of the rows above. A row that predicts wrongly fails
# as one that is not needed.
EXCEPTIONS: dict[str, str] = {
    "not-resource-dynamodb-allow-03": _NOT_RESOURCE.format(same="recorded: arn-dynamodb-29"),
    "not-resource-dynamodb-allow-04": _NOT_RESOURCE.format(same="recorded: arn-dynamodb-37"),
    "resource-policy-s3-role-deny-not-principal-service": _DENY_NOT_PRINCIPAL.format(
        caller="a role"
    ),
    "resource-policy-s3-user-deny-not-principal-service": _DENY_NOT_PRINCIPAL.format(
        caller="a user"
    ),
    "resource-policy-s3-role-allow-not-principal-other-role": _ALLOW_NOT_PRINCIPAL.format(
        caller="a role that is not the one listed"
    ),
    "resource-policy-s3-role-allow-not-principal-foreign-root": _ALLOW_NOT_PRINCIPAL.format(
        caller="a role of an account that is not the one listed"
    ),
    "resource-policy-s3-user-allow-not-principal-other-role": _ALLOW_NOT_PRINCIPAL.format(
        caller="a user, who is not the role listed"
    ),
    "resource-policy-s3-user-allow-not-principal-foreign-root": _ALLOW_NOT_PRINCIPAL.format(
        caller="a user of an account that is not the one listed"
    ),
    "variable-star-2012-special": _LITERAL_WILDCARD.format(variable="${*}"),
    "variable-question-2012-special": _LITERAL_WILDCARD.format(variable="${?}"),
    "resource-policy-s3-role-boundary-shut-caller": _granted_under_a_boundary(
        "the ARN of the role"
    ),
    "resource-policy-s3-role-boundary-shut-account-root": _granted_under_a_boundary(
        "the account of the role"
    ),
    "resource-policy-s3-role-boundary-shut-star": _granted_under_a_boundary(
        "everyone", to_everyone=True
    ),
    "resource-policy-s3-user-boundary-shut-caller": _granted_under_a_boundary(
        "the ARN of the caller", asked_as_a_user=True
    ),
    "resource-policy-s3-user-boundary-shut-account-root": _granted_under_a_boundary(
        "the account of the caller", asked_as_a_user=True
    ),
    "resource-policy-s3-user-boundary-shut-star": _granted_under_a_boundary(
        "everyone", asked_as_a_user=True, to_everyone=True
    ),
    "bounded-not-resource-dynamodb-03": _NOT_RESOURCE_IN_A_BOUNDARY.format(
        same="recorded: arn-dynamodb-29", twin="not-resource-dynamodb-allow-03"
    ),
    "bounded-not-resource-dynamodb-04": _NOT_RESOURCE_IN_A_BOUNDARY.format(
        same="recorded: arn-dynamodb-37", twin="not-resource-dynamodb-allow-04"
    ),
    "bounded-resource-policy-s3-role-half-caller": _granted_under_a_boundary(
        "the ARN of the role, for the action the boundary leaves out"
    ),
    "bounded-resource-policy-s3-role-elsewhere-caller": _granted_under_a_boundary(
        "the ARN of the role, on a bucket the boundary leaves out"
    ),
    "bounded-resource-policy-s3-role-half-account-root": _granted_under_a_boundary(
        "the account of the role, for the action the boundary leaves out"
    ),
    "bounded-resource-policy-s3-role-identity-under-half-and-account": _granted_under_a_boundary(
        "the account of the role, for an action the boundary takes from the identity policy"
    ),
    "bounded-resource-policy-s3-user-half-caller": _granted_under_a_boundary(
        "the ARN of the caller, for the action the boundary leaves out", asked_as_a_user=True
    ),
    "bounded-resource-policy-s3-user-elsewhere-caller": _granted_under_a_boundary(
        "the ARN of the caller, on a bucket the boundary leaves out", asked_as_a_user=True
    ),
    "bounded-resource-policy-s3-user-identity-under-half-and-account": _granted_under_a_boundary(
        "the account of the caller, for an action the boundary takes from the identity policy",
        asked_as_a_user=True,
    ),
    "bounded-resource-policy-sqs-elsewhere-caller": _granted_under_a_boundary(
        "the ARN of the role in a queue policy, under a boundary for another service"
    ),
    "bounded-resource-policy-s3-bucket-elsewhere-account-root": _granted_under_a_boundary(
        "the account of the role in a bucket policy, for an action the boundary leaves out"
    ),
}

# What a refusal by AWS says, by its message. A request is refused for one of
# two reasons, and only the first is a verdict on a policy of the case:
#
# - POLICY_REFUSED: AWS found a policy of the request invalid. IAM does not
#   store such a policy, so nothing can be attached that says what it says, and
#   the evaluator must not read it either: every probe is answered through an
#   unreadable policy, `unknown` at most.
# - REQUEST_REFUSED: the simulator cannot take the request, although IAM takes
#   each policy of it. That says nothing about the policies.
#
# In every compared case a `definite` answer for a refused request is a
# failure. A message that is not listed here fails the comparison until someone
# decides which of the two it is.
#
# Not compared are the cases under a caveat for the whole case, here as
# everywhere. Five of them are refused (the key policies with Resource "*"),
# and for three the evaluator says `definite`: the key policy names the caller,
# or names its account beside an identity grant, which the AWS KMS Developer
# Guide says allows the request, and the simulator never got as far as reading
# either policy.
POLICY_REFUSED = "the policy is not valid"
REQUEST_REFUSED = "the simulator does not take the request"
REFUSALS: dict[str, str] = {
    # 36 cases: an identity policy (item N of PolicyInputList) is malformed
    "Policy input list item # has invalid content": POLICY_REFUSED,
    # 6 cases: a malformed resource policy, and an identity policy that holds an
    # element twice or beside its Not form
    "Invalid Resource Policy.": POLICY_REFUSED,
    # 4 cases: a Federated or CanonicalUser principal in a resource policy. The
    # simulator takes neither kind, wherever the policy is attached; Amazon S3
    # takes CanonicalUser in a bucket policy, and Federated is documented for
    # trust policies (reference_policies_elements_principal.html)
    "Principal Id must be an ARN, an account Id or a '*'.": REQUEST_REFUSED,
    # 5 cases, all under a caveat: a key policy whose Resource is "*", which is
    # what the AWS KMS Developer Guide prescribes for a key policy
    "ResourceNames are not in a valid ARN format: *.": REQUEST_REFUSED,
}
_ITEM_NUMBER = re.compile(r"(?<=item )\d+")


def refusal_kind(outcome: Any) -> str | None:
    """Which kind of refusal a rejected outcome is; None for a message not in ``REFUSALS``."""
    message = _ITEM_NUMBER.sub("#", outcome.error_message or "")
    return REFUSALS.get(message)


Probe = tuple[str, str]


def _load_outcomes() -> list[Any] | None:
    if not RECORDED_PATH.exists():
        return None
    outcomes: list[Any] = oracle.load_recorded(RECORDED_PATH)[0]
    return outcomes


CASES: dict[str, Any] = {case.id: case for case in oracle.load_cases(CASES_PATH)}
RECORDED = _load_outcomes()
OUTCOMES: dict[str, Any] | None = (
    None if RECORDED is None else {outcome.case_id: outcome for outcome in RECORDED}
)


# --------------------------------------------------------------------------
# The evaluator's side


@dataclass(frozen=True)
class Documents:
    """The policies of one case as the evaluator is given them.

    A policy is the exact text that was sent to AWS, or, for the masking
    check, that policy as a mapping with one value replaced.
    """

    identity: tuple[Any, ...]
    boundary: Any
    resource_policy: Any
    caller: RoleCaller | None


def documents(case: Any) -> Documents:
    """The evaluator's view of a case.

    The evaluator models a role as the caller. Where the simulator was asked
    as an IAM user, the evaluator is given a role of the same name and the
    user's ARN in the policies is rewritten to match: a resource policy
    matches a user and a role the same way, by ARN, by account or by ``*``.
    """
    caller = case.caller_arn
    user = caller if caller is not None and ":user/" in caller else None
    if user is not None:
        caller = user.replace(":user/", ":role/", 1)

    def seen(text: str | None) -> str | None:
        if text is None or user is None:
            return text
        return text.replace(user, caller)

    return Documents(
        identity=tuple(seen(text) for text in case.identity),
        boundary=seen(case.boundary),
        resource_policy=seen(case.resource_policy),
        caller=None if caller is None else RoleCaller(PolicyValue.known(caller)),
    )


def decisions(
    case: Any, given: Documents, *, resource_account: str | None = None
) -> dict[Probe, Decision]:
    """The evaluator's decision for every probe of a case.

    ``resource_account`` is passed on as the account that owns the resources.
    """
    policies = PolicySet(
        identity=tuple(
            load_policy(document, source=f"identity-{index}")
            for index, document in enumerate(given.identity)
        ),
        boundary=None if given.boundary is None else load_policy(given.boundary, source="boundary"),
        caller=given.caller,
    )
    attached = (
        None
        if given.resource_policy is None
        else load_policy(given.resource_policy, source="resource-policy")
    )
    return {
        (action, resource): decide(
            policies,
            action,
            resource,
            resource_policy=attached,
            resource_account=resource_account,
        )
        for action, resource in case.probes()
    }


_CONDITION = re.compile(r'"condition"\s*:', re.IGNORECASE)
_VERSION_2012 = re.compile(r'"Version"\s*:\s*"2012-10-17"')
# ${$}, ${*} and ${?} stand for a literal character, not for a value of the request
_VARIABLE = re.compile(r"\$\{(?![$*?]\})")


def depends_on_context(text: str) -> bool:
    """True when what a policy allows depends on the request context.

    That is the case for a Condition block, and for a policy variable under
    Version 2012-10-17. Under the older rules ``${...}`` is literal text.
    """
    if _CONDITION.search(text) is not None:
        return True
    return _VERSION_2012.search(text) is not None and _VARIABLE.search(text) is not None


def is_plain(case: Any) -> bool:
    """True when AWS's answer for the case cannot depend on anything but the policies.

    A permissions boundary is one of the policies: a case with a boundary is
    plain unless the boundary, like any other policy of it, depends on the
    request context.
    """
    policies = [*case.identity, case.boundary, case.resource_policy]
    return (
        case.caveat is None
        and not case.context
        and not any(text is not None and depends_on_context(text) for text in policies)
    )


def _value_paths(document: Any) -> list[tuple[Any, ...]]:
    """Where in a policy document the action, resource, principal and condition values are."""
    paths: list[tuple[Any, ...]] = []

    def values(found: Any, path: tuple[Any, ...]) -> None:
        if isinstance(found, str):
            paths.append(path)
        elif isinstance(found, list):
            paths.extend(
                (*path, index) for index, item in enumerate(found) if isinstance(item, str)
            )

    statements = document.get("Statement") if isinstance(document, Mapping) else None
    if isinstance(statements, Mapping):
        numbered: list[tuple[tuple[Any, ...], Any]] = [(("Statement",), statements)]
    elif isinstance(statements, list):
        numbered = [(("Statement", index), item) for index, item in enumerate(statements)]
    else:
        return paths
    for base, statement in numbered:
        if not isinstance(statement, Mapping):
            continue
        for name in ("Action", "NotAction", "Resource", "NotResource"):
            values(statement.get(name), (*base, name))
        for name in ("Principal", "NotPrincipal"):
            principal = statement.get(name)
            if isinstance(principal, str):
                paths.append((*base, name))
            elif isinstance(principal, Mapping):
                for kind, entries in principal.items():
                    values(entries, (*base, name, kind))
        condition = statement.get("Condition")
        if isinstance(condition, Mapping):
            for operator, keys in condition.items():
                if isinstance(keys, Mapping):
                    for key, entries in keys.items():
                        values(entries, (*base, "Condition", operator, key))
    return paths


def unknown_value() -> PolicyValue:
    """What the masking check puts in the place of a known value."""
    return PolicyValue.unresolved()


def masked_variants(text: Any) -> Iterator[tuple[str, Any]]:
    """Every copy of a policy with one known value replaced by an unknown one.

    A policy the parser does not accept is left alone: the evaluator already
    treats it as unreadable, so there is no value in it to hide.
    """
    if text is None:
        return
    try:
        parse_policy(text)
    except PolicyParseError:
        return
    document = json.loads(text)
    for path in _value_paths(document):
        masked = copy.deepcopy(document)
        holder = masked
        for step in path[:-1]:
            holder = holder[step]
        holder[path[-1]] = unknown_value()
        yield "/".join(str(step) for step in path), masked


def masked_documents(case: Any) -> Iterator[tuple[str, Documents]]:
    """The case once for every value of every policy, with that one value unknown."""
    given = documents(case)
    for index, text in enumerate(given.identity):
        for where, masked in masked_variants(text):
            identity = (*given.identity[:index], masked, *given.identity[index + 1 :])
            yield (
                f"identity policy {index}, {where}",
                Documents(identity, given.boundary, given.resource_policy, given.caller),
            )
    for where, masked in masked_variants(given.boundary):
        yield (
            f"boundary, {where}",
            Documents(given.identity, masked, given.resource_policy, given.caller),
        )
    for where, masked in masked_variants(given.resource_policy):
        yield (
            f"resource policy, {where}",
            Documents(given.identity, given.boundary, masked, given.caller),
        )


# --------------------------------------------------------------------------
# The comparison


@dataclass(frozen=True)
class Comparison:
    """What one case shows when it is held against AWS's answer, as readable lines.

    ``unsound``, ``incomplete``, ``masked`` and ``unanswered`` are failures
    whatever the case. ``cautious`` (AWS allows, the evaluator does not say
    ``definite``) fails exactness on a plain case only. ``refused`` is filled
    in place of all others when AWS did not evaluate the request, and is a
    failure whatever the case as well: a ``definite`` answer for a refused
    request, a policy AWS found invalid that the evaluator reads all the same,
    or a refusal that ``REFUSALS`` does not know.
    """

    unsound: tuple[str, ...] = ()
    incomplete: tuple[str, ...] = ()
    masked: tuple[str, ...] = ()
    unanswered: tuple[str, ...] = ()
    cautious: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()


def _name(probe: Probe) -> str:
    return f"{probe[0]} on {probe[1]}"


def compare(case: Any, outcome: Any) -> Comparison:
    """Hold the evaluator's decision for every probe of a case against AWS's."""
    found = decisions(case, documents(case))
    if outcome.kind == oracle.REJECTED:
        said = f"AWS refused the request ({outcome.error_code}: {outcome.error_message!r})"
        kind = refusal_kind(outcome)
        refused = [
            f"{_name(probe)}: {said}, the evaluator says definite"
            for probe, decision in found.items()
            if decision.must
        ]
        if kind is None:
            refused.append(f"{said}: REFUSALS does not say what this message means")
        elif kind == POLICY_REFUSED:
            refused += [
                f"{_name(probe)}: {said}, the evaluator reads every policy of the case"
                for probe, decision in found.items()
                if not decision.must and not any(grant.opaque for grant in decision.grants)
            ]
        return Comparison(refused=tuple(refused))

    unsound, incomplete, unanswered, cautious, masked = [], [], [], [], []
    answers: dict[Probe, str | None] = {}
    for probe, decision in found.items():
        verdict = oracle.verdict_for(outcome, *probe)
        answer = answers[probe] = None if verdict is None else verdict.decision
        if verdict is None:
            unanswered.append(f"{_name(probe)}: AWS's answer holds no decision for it")
        elif verdict.organizations_allow is False:
            answers[probe] = None
            unanswered.append(
                f"{_name(probe)}: an organization policy of the recording account denied it, "
                "which says nothing about the policies of the case"
            )
        elif answer != oracle.ALLOWED:
            if decision.must:
                unsound.append(f"{_name(probe)}: the evaluator says definite, AWS says {answer}")
        elif not decision.may:
            ruled_out = ", ".join(
                f"{ref.slot.value} {ref.policy} statement {ref.index}" for ref in decision.denied_by
            )
            incomplete.append(
                f"{_name(probe)}: AWS allows it, the evaluator has it outside MAY"
                + (f" (denied by {ruled_out})" if ruled_out else " (no statement grants it)")
            )
        elif not decision.must:
            assert decision.certainty is not None
            cautious.append(
                f"{_name(probe)}: AWS allows it, the evaluator says {decision.certainty.value}"
            )
    for where, hidden in masked_documents(case):
        for probe, decision in decisions(case, hidden).items():
            answer = answers[probe]
            if answer == oracle.ALLOWED and not decision.may:
                masked.append(
                    f"{_name(probe)}: AWS allows it, but with {where} unknown it is outside MAY"
                )
            elif answer is not None and answer != oracle.ALLOWED and decision.must:
                masked.append(
                    f"{_name(probe)}: AWS says {answer}, but with {where} unknown it is definite"
                )
    return Comparison(
        unsound=tuple(unsound),
        incomplete=tuple(incomplete),
        masked=tuple(masked),
        unanswered=tuple(unanswered),
        cautious=tuple(cautious),
    )


def problems(case: Any, outcome: Any, exceptions: Mapping[str, str] | None = None) -> list[str]:
    """Everything that fails for one recorded case, each line led by the check it fails."""
    listed = case.id in (EXCEPTIONS if exceptions is None else exceptions)
    not_needed = "the case is listed in EXCEPTIONS, but needs no exception; remove it"
    if case.caveat is not None and case.caveat.scope == "all":
        # AWS's answer is not authoritative here; the caveat says why
        return [not_needed] if listed else []
    found = compare(case, outcome)
    lines = [f"soundness: {line}" for line in found.unsound]
    lines += [f"completeness: {line}" for line in found.incomplete]
    lines += [f"masking: {line}" for line in found.masked]
    lines += [f"no answer: {line}" for line in found.unanswered]
    if found.unanswered:
        lines.append(
            "if the simulator cannot answer for this resource, give the case a caveat in "
            "scripts/iam_oracle_corpus.py that cites why"
        )
    lines += [f"refused by AWS: {line}" for line in found.refused]
    excusable = found.cautious if is_plain(case) else ()
    if excusable and not listed:
        lines += [f"exactness: {line}" for line in excusable]
        lines.append(f'if that is intended, add EXCEPTIONS[{case.id!r}] = "<the reason>"')
    elif listed and not excusable:
        lines.append(not_needed)
    return lines


def _report(case: Any, lines: list[str]) -> str:
    report = [f"case {case.id} ({case.note}) does not agree with AWS:"]
    report += [f"  - {line}" for line in lines[:25]]
    if len(lines) > 25:
        report.append(f"  - and {len(lines) - 25} more")
    report += [f"  identity policy {index}: {text}" for index, text in enumerate(case.identity)]
    if case.boundary is not None:
        report.append(f"  boundary: {case.boundary}")
    if case.resource_policy is not None:
        report.append(f"  resource policy: {case.resource_policy} (caller {case.caller_arn})")
    if case.context:
        entries = ", ".join(f"{entry.name}={list(entry.values)}" for entry in case.context)
        report.append(f"  context: {entries}")
    return "\n".join(report)


def recorded_cases() -> list[Any]:
    """One test per recorded case, or one test that fails when nothing is recorded."""
    if OUTCOMES is None:
        return [pytest.param("", id="not-recorded")]
    return [
        pytest.param(case_id, id=case_id)
        for case_id, outcome in OUTCOMES.items()
        if case_id in CASES and outcome.digest == CASES[case_id].digest()
    ]


@pytest.mark.parametrize("case_id", recorded_cases())
def test_the_evaluator_agrees_with_aws(case_id: str) -> None:
    assert OUTCOMES is not None, NOT_RECORDED
    case = CASES[case_id]
    lines = problems(case, OUTCOMES[case_id])
    if lines:
        pytest.fail(_report(case, lines), pytrace=False)


def account_of(arn: str) -> str:
    """The account field of an ARN of the corpus."""
    return arn.split(":")[4]


def across_accounts() -> list[Any]:
    """The cases whose resources belong to another account than the caller."""
    return [
        case
        for case in CASES.values()
        if case.caller_arn is not None
        and case.resource_owner is not None
        and account_of(case.caller_arn) != account_of(case.resource_owner)
    ]


class TestRequestsAcrossAccounts:
    """The recorded requests on a resource of another account than the caller's.

    Their cases carry a caveat for the whole case, because the evaluator takes
    the caller and the resource to be in one account, so the comparison above
    leaves them out. One thing has to hold for them all the same: told the
    account of the resource (``resource_account``), the evaluator calls none
    of these requests ``definite`` and keeps what AWS allows inside MAY.
    """

    def test_aws_wants_an_allow_on_both_sides(self) -> None:
        assert OUTCOMES is not None, NOT_RECORDED
        answers = {
            case.id: {
                verdict.decision
                for probe in case.probes()
                if (verdict := oracle.verdict_for(OUTCOMES[case.id], *probe)) is not None
            }
            for case in across_accounts()
        }
        assert answers == {
            "beyond-cross-account-both-sides-allow": {oracle.ALLOWED},
            "beyond-cross-account-resource-side-names-account": {oracle.ALLOWED},
            "beyond-cross-account-identity-side-only": {"implicitDeny"},
            "beyond-cross-account-resource-side-only": {"implicitDeny"},
        }

    def test_told_the_account_nothing_is_definite_and_nothing_aws_allows_is_lost(self) -> None:
        assert OUTCOMES is not None, NOT_RECORDED
        probes = 0
        for case in across_accounts():
            owner = account_of(case.resource_owner)
            found = decisions(case, documents(case), resource_account=owner)
            for probe, decision in found.items():
                verdict = oracle.verdict_for(OUTCOMES[case.id], *probe)
                assert verdict is not None, (case.id, probe)
                assert decision.same_account is Tri.NO, (case.id, probe)
                assert not decision.must, (case.id, probe)
                if verdict.decision == oracle.ALLOWED:
                    assert decision.may, (case.id, probe)
                probes += 1
        assert probes == 8

    def test_not_told_the_account_a_rule_for_one_account_answers_for_two(self) -> None:
        # Why the account has to be passed in: taken to be in one account, the
        # identity grant alone and the grant by the bucket policy alone are each
        # enough, and AWS denies both requests
        assert OUTCOMES is not None, NOT_RECORDED
        wrongly_definite = {
            case.id
            for case in across_accounts()
            for probe, decision in decisions(case, documents(case)).items()
            if decision.must
            and (verdict := oracle.verdict_for(OUTCOMES[case.id], *probe)) is not None
            and verdict.decision != oracle.ALLOWED
        }
        assert wrongly_definite == {
            "beyond-cross-account-identity-side-only",
            "beyond-cross-account-resource-side-only",
        }


def test_the_recording_covers_the_corpus() -> None:
    """Fails when the two files disagree on a case, by id or by content hash."""
    assert RECORDED is not None, NOT_RECORDED
    gaps = oracle.coverage_problems(list(CASES.values()), RECORDED)
    assert not gaps, (
        f"recorded.json does not cover cases.json in {len(gaps)} places; run "
        "`python scripts/record_iam_oracle.py record --profile NAME` to record what is missing:\n"
        + "\n".join(f"  - {gap}" for gap in gaps[:40])
    )


def test_the_exception_table_names_cases_it_can_apply_to() -> None:
    assert OUTCOMES is not None, NOT_RECORDED
    # What a row has to be whether or not its case is recorded yet
    for case_id, reason in EXCEPTIONS.items():
        assert case_id in CASES, f"{case_id} is listed in EXCEPTIONS, but is not a case"
        assert is_plain(CASES[case_id]), f"{case_id} is not held to exactness, so needs no row"
        assert "docs.aws.amazon.com" in reason, f"{case_id}: the reason cites no AWS document"
        assert "{" not in reason.replace("${*}", "").replace("${?}", ""), reason
    for case_id in EXCEPTIONS:
        assert case_id in OUTCOMES, f"{case_id} is listed, but not recorded"
        assert OUTCOMES[case_id].kind == oracle.EVALUATED, f"{case_id}: AWS refused it"


def test_a_boundary_row_cites_the_rule_for_whom_the_grant_names() -> None:
    """A grant to ``*`` cites the rule on ``*``, a grant to a role or account the role ARN rule.

    Rule 4 of ``threatcode.iam.evaluate`` gives a sentence per principal; the row of a
    grant to everyone citing the sentence about a role ARN was a wrong citation.
    """
    for case_id, reason in EXCEPTIONS.items():
        if "-boundary-shut-" not in case_id:
            continue
        statement = json.loads(CASES[case_id].resource_policy)["Statement"][0]
        if statement["Principal"] == "*":
            assert "aws:PrincipalArn condition key with a wildcard(*)" in reason, case_id
            assert "IAM role ARN" not in reason, case_id
        else:
            assert "grant permissions to an IAM role ARN" in reason, case_id
            assert "aws:PrincipalArn" not in reason, case_id


def test_every_refusal_of_the_recording_is_one_the_comparison_knows() -> None:
    """Fails when AWS refused a request with a message ``REFUSALS`` does not classify."""
    assert RECORDED is not None, NOT_RECORDED
    refused = [outcome for outcome in RECORDED if outcome.kind == oracle.REJECTED]
    kinds = [refusal_kind(outcome) for outcome in refused]
    unknown = sorted({o.error_message for o, kind in zip(refused, kinds) if kind is None})
    assert not unknown, f"decide in REFUSALS what these refusals mean: {unknown}"
    # Every message of the table is one AWS gave: the table names nothing made up
    assert {_ITEM_NUMBER.sub("#", o.error_message) for o in refused} == set(REFUSALS)
    # 47: the 42 before, and the five nowhere-malformed-* cases of the nowhere round
    # (Resource a number, NotResource a boolean, Sid a number, Sid a boolean, the keys
    # of a condition operator a number), each refused as "Policy input list item #
    # has invalid content"
    assert (kinds.count(POLICY_REFUSED), kinds.count(REQUEST_REFUSED)) == (47, 9)
    newly = sorted(
        outcome.case_id
        for outcome in refused
        if CASES[outcome.case_id] in nowhere_round() + list(CASES.values())[NOWHERE_END:]
    )
    assert newly == sorted(
        f"nowhere-malformed-{slug}"
        for slug in (
            "resource-number",
            "not-resource-boolean",
            "sid-number",
            "sid-boolean",
            "condition-operator-number",
        )
    )
    # A request the simulator does not take is under a caveat, or names a principal
    # of a type that only a resource policy of some services takes
    for outcome, kind in zip(refused, kinds):
        case = CASES[outcome.case_id]
        if kind == REQUEST_REFUSED and case.caveat is None:
            assert '"Federated"' in case.resource_policy or '"CanonicalUser"' in (
                case.resource_policy
            )


def own_answers(case: Any, held: str) -> Any:
    """An outcome that allows what the evaluator itself calls ``definite``, or has in MAY."""
    found = decisions(case, documents(case))

    def allows(decision: Decision) -> bool:
        return decision.must if held == "definite" else decision.may

    answers = tuple(
        oracle.ActionAnswer(
            verdict=oracle.Verdict(action, "implicitDeny"),
            resources=tuple(
                oracle.Verdict(
                    arn, oracle.ALLOWED if allows(found[action, arn]) else "implicitDeny"
                )
                for arn in case.resources
            ),
        )
        for action in case.actions
    )
    return oracle.Outcome(case.id, case.digest(), oracle.EVALUATED, answers=answers)


@pytest.mark.parametrize("held", ["definite", "may"])
def test_hiding_a_value_never_adds_certainty_or_loses_reach(held: str) -> None:
    """Runs without a recording, with the evaluator's own answers in AWS's place.

    With ``definite`` taken for what AWS allows, hiding a value must make no
    other probe ``definite``. With MAY taken for what AWS allows, hiding a
    value must put no probe outside MAY. Any answer of AWS that passes
    soundness and completeness lies between those two, so a masking failure
    against a recording is one of these two failures first. It also shows that
    no case of the corpus makes the evaluator raise.
    """
    failures: list[str] = []
    probes = 0
    for case in CASES.values():
        found = compare(case, own_answers(case, held))
        probes += len(case.probes())
        assert not (found.unsound or found.incomplete or found.unanswered), case.id
        failures += [f"{case.id}: {line}" for line in found.masked]
    assert probes > 1000
    assert not failures, f"{len(failures)} masking failures:\n" + "\n".join(failures[:40])


def test_the_plain_subset_is_most_of_the_corpus() -> None:
    plain = [case for case in CASES.values() if is_plain(case)]
    assert len(plain) > len(CASES) // 3
    assert not any(case.id.startswith("condition-") for case in plain)
    assert not any("caveat" in case.features or "context" in case.features for case in plain)
    # A boundary does not take a case out of exactness; a condition in it does
    by_id = {case.id for case in plain}
    assert "boundary-s3-object-wide" in by_id and "boundary-s3-object-deny" in by_id
    assert "boundary-s3-object-condition-none" not in by_id
    assert "bounded-condition-beside-a-plain-allow-none" not in by_id
    bounded = [case for case in CASES.values() if case.boundary is not None]
    assert sum(1 for case in bounded if is_plain(case)) > len(bounded) // 2


# --------------------------------------------------------------------------
# The cases added when the evaluator began to evaluate a permissions boundary.
# These tests run with or without the recording of those cases: they say what
# the corpus asks, and what the evaluator predicts that AWS answers.

# The number of cases of the first recording, made on 2026-11-20
FIRST_RECORDING = 880
BOUNDED = ("bounded-", "generated-bounded-")


# The number of cases of the second recording, which added the boundary round
SECOND_RECORDING = 1120


def boundary_round() -> list[Any]:
    """The cases that were added for the evaluated permissions boundary."""
    return list(CASES.values())[FIRST_RECORDING:SECOND_RECORDING]


def _statements(text: str | None) -> list[dict[str, Any]]:
    if text is None:
        return []
    found = json.loads(text)["Statement"]
    return found if isinstance(found, list) else [found]


class TestThePermissionsBoundaryRound:
    def test_the_cases_come_after_the_first_recording_and_each_has_a_boundary(self) -> None:
        older, added = list(CASES.values())[:FIRST_RECORDING], boundary_round()
        assert older[-1].id == "generated-109"
        assert not any(case.id.startswith(BOUNDED) for case in older)
        assert len(added) == 240
        for case in added:
            assert case.id.startswith(BOUNDED), case.id
            # Each boundary is one the evaluator reads: none is there to be refused
            assert case.boundary is not None and parse_policy(case.boundary), case.id

    def test_they_ask_about_no_service_and_no_account_that_the_older_cases_do_not(self) -> None:
        older, added = list(CASES.values())[:FIRST_RECORDING], boundary_round()

        def services(cases: list[Any]) -> set[str]:
            return {action.split(":")[0] for case in cases for action in case.actions}

        def accounts(cases: list[Any]) -> set[str]:
            return set(re.findall(r"[0-9]{12}", "".join(case.payload() for case in cases)))

        assert services(added) <= services(older)
        assert accounts(added) <= accounts(older) == set(oracle.DOCUMENTATION_ACCOUNT_IDS)

    def test_every_shape_the_rule_names_is_asked(self) -> None:
        added = boundary_round()
        ids = {case.id for case in added}

        def count(wanted: Any) -> int:
            return sum(1 for case in added if wanted(case))

        def boundary_has(key: str, effect: str | None = None) -> Any:
            return lambda case: any(
                key in statement and effect in (None, statement["Effect"])
                for statement in _statements(case.boundary)
            )

        def identity_has(key: str, effect: str) -> Any:
            return lambda case: any(
                key in statement and statement["Effect"] == effect
                for text in case.identity
                for statement in _statements(text)
            )

        # Both sides allow, and only one of them does, for every kind of resource
        for kind in ("s3-object", "dynamodb", "lambda", "ac-runtime", "sqs", "secrets", "ecr"):
            assert {f"bounded-{kind}-both-wide", f"bounded-{kind}-crossed"} <= ids
        # A Deny on either side
        assert count(boundary_has("Effect", "Deny")) >= 30
        assert count(identity_has("Effect", "Deny")) >= 15
        # A condition in the boundary, with context that satisfies it, with context that
        # does not, and with none, as the older conditional cases are asked
        conditional = [case for case in added if boundary_has("Condition")(case)]
        assert len(conditional) >= 40
        for supplied in ("none", "met", "unmet"):
            asked = [case for case in conditional if case.id.endswith(f"-allow-{supplied}")]
            assert len(asked) >= 9 and all(
                bool(case.context) is (supplied != "none") for case in asked
            )
        assert count(boundary_has("Condition", "Deny")) >= 8
        # NotAction and NotResource in the boundary, in an Allow and in a Deny
        for element in ("NotAction", "NotResource"):
            assert count(boundary_has(element, "Allow")) >= 10
            assert count(boundary_has(element, "Deny")) >= 4
        # Resource patterns of the boundary whose wildcards have to cross a colon
        crossing = [case for case in added if case.id.startswith("bounded-arn-")]
        assert len(crossing) >= 25
        for pattern in (
            "arn:aws:dynamodb:us-*:table/orders",
            "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
            "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
            "arn:aws:lambda:us-east-1:123456789012:function?billing",
            "arn:aws:s3:*",
        ):
            assert any(pattern in case.boundary for case in crossing), pattern
        # Policy variables in the boundary, under both versions of the policy language
        for version in ("2012-10-17", "2008-10-17"):
            assert count(
                lambda case: "${aws:username}" in case.boundary and version in case.boundary
            )
        # A resource policy that names the role, the account and everyone, asked as a role
        # and as a user, beside a boundary that allows the request and one that does not
        for asked in ("role", "user"):
            for slug in ("same-caller", "open-account-root", "open-star", "elsewhere-caller"):
                assert f"bounded-resource-policy-s3-{asked}-{slug}" in ids
        assert "bounded-resource-policy-s3-role-half-account-root" in ids
        beside = [case for case in added if case.resource_policy is not None]
        assert len(beside) >= 35
        assert {case.caller_arn.split(":")[5].split("/")[0] for case in beside} == {"role", "user"}
        # And the generator, with a boundary in every case it draws
        assert count(lambda case: case.id.startswith("generated-bounded-")) == 30

    def test_a_plain_case_is_answered_definite_or_not_at_all(self) -> None:
        """What the evaluator predicts, written down before AWS has answered.

        On a plain case exactness leaves AWS one answer for each probe: allowed
        where the evaluator says ``definite``, denied where it has the probe
        outside MAY. So every plain case of this round is answered without
        anything in between, or it is listed in ``EXCEPTIONS``, which predicts
        that AWS allows what the evaluator keeps ``conditional`` on purpose.
        """
        plain = [case for case in boundary_round() if is_plain(case)]
        assert len(plain) == 171
        definite = outside = 0
        for case in plain:
            found = decisions(case, documents(case))
            between = [_name(probe) for probe, said in found.items() if said.may and not said.must]
            assert bool(between) is (case.id in EXCEPTIONS), (case.id, between[:3])
            definite += sum(1 for said in found.values() if said.must)
            outside += sum(1 for said in found.values() if not said.may)
        # Both sides of the decision are put to AWS: it has to allow the first number
        # of probes and deny the second
        assert (definite, outside) == (1052, 1460)

    def test_a_case_that_is_not_plain_is_never_held_to_more_than_it_can_show(self) -> None:
        # The rest of the round depends on the request context, or is under a caveat that
        # says which open point it records: there soundness and completeness are compared
        rest = [case for case in boundary_round() if not is_plain(case)]
        assert len(rest) == 69
        under_caveat = [case for case in rest if case.caveat is not None]
        assert len(under_caveat) == 11
        assert all(case.caveat.scope == "exactness" for case in under_caveat)
        assert not any(case.id in EXCEPTIONS for case in rest)


# --------------------------------------------------------------------------
# The cases added when ``grants`` began to hold a statement against the resources
# of its action (statements that may allow an action nowhere), with an empty
# Condition block and with values of the wrong type. Like the boundary round, these
# tests say what the evaluator predicts before AWS has answered.


NOWHERE_END = SECOND_RECORDING + 12


def nowhere_round() -> list[Any]:
    """The cases added after the second recording, for statements that allow nowhere."""
    return list(CASES.values())[SECOND_RECORDING:NOWHERE_END]


# Case id -> (probes definite, probes in MAY and out of MUST, probes outside MAY)
NOWHERE_PREDICTIONS: dict[str, tuple[int, int, int]] = {
    # Every ARN of the action is excluded: denied everywhere
    "nowhere-not-resource-whole-service": (0, 0, 6),
    "nowhere-not-resource-every-arn": (0, 0, 18),
    # Allowed on the four objects of oracle-data, for both actions, and nowhere else
    "nowhere-not-resource-every-bucket-but-one": (8, 0, 10),
    # Only the plain Allow grants: s3:GetObject on the four objects of oracle-data
    "nowhere-not-resource-s3-beside-a-plain-allow": (4, 0, 14),
    "nowhere-not-resource-agentcore-beside-a-plain-allow": (1, 0, 5),
    # An empty Condition block is read as no condition: allowed as without it. Nothing
    # recorded says that AWS takes such a document; the recording decides
    "nowhere-empty-condition-identity": (4, 0, 14),
    "nowhere-empty-condition-boundary": (4, 0, 14),
    # Refused by IAM, as malformed-action-number is: unreadable, so unknown
    "nowhere-malformed-resource-number": (0, 2, 0),
    "nowhere-malformed-not-resource-boolean": (0, 2, 0),
    # Recorded: IAM refuses a Sid written as a number, and so does the parser now
    "nowhere-malformed-sid-number": (0, 2, 0),
    "nowhere-malformed-sid-boolean": (0, 2, 0),
    "nowhere-malformed-condition-operator-number": (0, 2, 0),
}


class TestTheNowhereRound:
    def test_the_cases_come_after_the_second_recording(self) -> None:
        added = nowhere_round()
        assert [case.id for case in added] == list(NOWHERE_PREDICTIONS)
        assert all(case.id.startswith("nowhere-") for case in added)
        others = list(CASES.values())[:SECOND_RECORDING] + list(CASES.values())[NOWHERE_END:]
        assert not any(case.id.startswith("nowhere-") for case in others)

    @pytest.mark.parametrize("case_id", list(NOWHERE_PREDICTIONS))
    def test_what_the_evaluator_predicts(self, case_id: str) -> None:
        """Written down before AWS has answered; a recording that disagrees fails elsewhere."""
        case = CASES[case_id]
        found = decisions(case, documents(case))
        counted = (
            sum(1 for said in found.values() if said.must),
            sum(1 for said in found.values() if said.may and not said.must),
            sum(1 for said in found.values() if not said.may),
        )
        assert counted == NOWHERE_PREDICTIONS[case_id]
        # A plain case is answered definite or not at all, as exactness will ask
        if is_plain(case) and "malformed" not in case.features:
            assert counted[1] == 0

    def test_the_static_listing_agrees_with_the_answers(self) -> None:
        """``grants`` for the statements of a case, held against the resources of the action."""
        for case_id in (
            "nowhere-not-resource-whole-service",
            "nowhere-not-resource-every-arn",
            "nowhere-not-resource-s3-beside-a-plain-allow",
            "nowhere-not-resource-agentcore-beside-a-plain-allow",
            "nowhere-not-resource-every-bucket-but-one",
        ):
            case = CASES[case_id]
            policies = PolicySet(
                identity=tuple(load_policy(text, source="identity") for text in case.identity)
            )
            partition = Premises(bindings=(Binding(PARTITION_REF, "aws"),))
            for action in case.actions:
                listed = grants(policies, action, premises=partition)
                allowed = [
                    resource
                    for resource in case.resources
                    if decide(policies, action, resource).must
                ]
                # A statement that allows the action nowhere is not listed, and one that
                # allows it somewhere is, definite. NotResource arn:aws:s3:::* leaves the
                # ARNs of S3 access points out, which no probe asks about: unknown
                certain = [grant for grant in listed if not grant.scope_doubt]
                assert bool(certain) is bool(allowed), (case_id, action)
                assert all(grant.certainty is Certainty.DEFINITE for grant in certain), case_id
                doubted = [grant for grant in listed if grant.scope_doubt]
                assert all(grant.certainty is Certainty.UNKNOWN for grant in doubted)
                if doubted:
                    assert case_id == "nowhere-not-resource-s3-beside-a-plain-allow"
                    assert action in ("s3:GetObject", "s3:PutObject")


# --------------------------------------------------------------------------
# The Deny CDK's enforceSSL writes on a bucket (Bool aws:SecureTransport false), and
# its relatives, each asked with the key true, false and not given. The access
# analysis sets that statement aside; these cases are what the recording settles it
# by. Case id -> whether AWS is expected to deny s3:GetObject on the two objects.
SECURE_TRANSPORT_EXPECTED: dict[str, bool] = {
    # Bool: applies only when the key is given and matches
    **{
        f"secure-transport-{shape}-{given}": given == "false"
        for shape in ("bucket-bool", "bucket-bool-json-false", "identity-bool")
        for given in ("true", "false", "none")
    },
    # BoolIfExists: applies also when the key is not given
    **{
        f"secure-transport-bucket-bool-if-exists-{given}": given != "true"
        for given in ("true", "false", "none")
    },
    # The inverted value denies a request that is made over TLS
    **{
        f"secure-transport-bucket-bool-inverted-{given}": given == "true"
        for given in ("true", "false", "none")
    },
}


class TestTheSecureTransportRound:
    def test_the_cases_come_after_the_nowhere_round(self) -> None:
        added = list(CASES.values())[NOWHERE_END:]
        assert sorted(case.id for case in added) == sorted(SECURE_TRANSPORT_EXPECTED)
        for case in added:
            given = case.id.rsplit("-", 1)[1]
            assert [entry.values for entry in case.context] == (
                [] if given == "none" else [(given,)]
            ), case.id
            assert ("denied" if SECURE_TRANSPORT_EXPECTED[case.id] else "allowed") in case.note

    @pytest.mark.parametrize("case_id", sorted(SECURE_TRANSPORT_EXPECTED))
    def test_what_the_evaluator_predicts(self, case_id: str) -> None:
        """Conditions are not evaluated: the Deny may apply, so the Allow is in MAY only.

        MUST is empty and MAY holds both probes, in every context: sound whichever way
        AWS answers, and complete, since nothing AWS can allow here is outside MAY.
        """
        case = CASES[case_id]
        found = decisions(case, documents(case))
        assert len(found) == 2
        for said in found.values():
            assert said.may and not said.must, case_id
            assert {grant.certainty for grant in said.grants} == {Certainty.CONDITIONAL}


# --------------------------------------------------------------------------
# The comparison itself, on answers written by hand. These run with or
# without a recording, and show that a disagreement cannot pass unnoticed.


BUCKET = "arn:aws:s3:::oracle-data"
INSIDE = f"{BUCKET}/reports/q1.csv"
OUTSIDE = "arn:aws:s3:::oracle-logs/reports/q1.csv"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
CALLER = "arn:aws:iam::123456789012:role/oracle-caller"
IDLE = {"Effect": "Allow", "Action": "ec2:DescribeRegions", "Resource": "*"}
# An Allow for everyone but another role: AWS documents it as not supported, the
# simulator lets the caller in, and the evaluator says unknown
UNSUPPORTED_GRANT = {
    "Effect": "Allow",
    "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:role/oracle-bystander"},
    "Action": "s3:GetObject",
    "Resource": f"{BUCKET}/*",
}
INVALID_POLICY = "Policy input list item 1 has invalid content"
NO_SUCH_REQUEST = "Principal Id must be an ARN, an account Id or a '*'."


def _policy(*statements: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _allow(resource: str = f"{BUCKET}/*", **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource, **more}


def _case(*identity: str, **more: Any) -> Any:
    return oracle.Case(
        id="hand-made",
        features=("allow",),
        identity=identity,
        actions=("s3:GetObject",),
        resources=(INSIDE, OUTSIDE),
        **more,
    )


def _answered(case: Any, allowed: tuple[str, ...]) -> Any:
    """An outcome in which AWS allows exactly the given ARNs."""
    answers = tuple(
        oracle.ActionAnswer(
            verdict=oracle.Verdict(action, "implicitDeny"),
            resources=tuple(
                oracle.Verdict(arn, oracle.ALLOWED if arn in allowed else "implicitDeny")
                for arn in case.resources
            ),
        )
        for action in case.actions
    )
    return oracle.Outcome(case.id, case.digest(), oracle.EVALUATED, answers=answers)


def _refused(case: Any, message: str = INVALID_POLICY) -> Any:
    return oracle.Outcome(
        case.id, case.digest(), oracle.REJECTED, error_code="InvalidInput", error_message=message
    )


def _checks(lines: list[str]) -> list[str]:
    """The check each line names, in order, without the hints."""
    return [line.split(":", 1)[0] for line in lines if not line.startswith("if ")]


class TestTheComparisonNoticesDisagreement:
    def test_agreement_passes(self) -> None:
        case = _case(_policy(_allow()))
        outcome = _answered(case, (INSIDE,))
        assert is_plain(case)
        assert compare(case, outcome) == Comparison()
        assert problems(case, outcome, {}) == []

    def test_a_definite_allow_that_aws_denies_fails_soundness(self) -> None:
        case = _case(_policy(_allow()))
        outcome = _answered(case, ())
        lines = problems(case, outcome, {})
        assert _checks(lines) == ["soundness"]
        assert INSIDE in lines[0] and "AWS says implicitDeny" in lines[0]
        # Listing the case as an exception does not excuse an unsound answer
        listed = problems(case, outcome, {case.id: "wishful"})
        assert listed[0] == lines[0] and "remove it" in listed[-1]

    def test_an_allow_outside_may_fails_completeness_and_masking(self) -> None:
        case = _case(_policy(_allow()))
        outcome = _answered(case, (INSIDE, OUTSIDE))
        lines = problems(case, outcome, {})
        assert _checks(lines)[0] == "completeness"
        assert OUTSIDE in lines[0] and "no statement grants it" in lines[0]
        # Hiding the action still leaves the other bucket outside the Resource
        assert "masking" in _checks(lines)
        assert problems(case, outcome, {case.id: "wishful"})[: len(lines)] == lines

    def test_a_deny_that_rules_out_what_aws_allows_is_named(self) -> None:
        deny = {"Effect": "Deny", "Action": "s3:*", "Resource": f"{BUCKET}/reports/*"}
        case = _case(_policy(_allow(), deny))
        lines = problems(case, _answered(case, (INSIDE,)), {})
        assert "denied by identity identity-0 statement 1" in lines[0]

    def test_a_conditional_allow_is_sound_and_complete_and_not_held_to_exactness(self) -> None:
        case = _case(_policy(_allow(Condition=MFA)))
        assert not is_plain(case)
        for allowed in ((INSIDE,), ()):
            assert problems(case, _answered(case, allowed), {}) == []
        cautious = compare(case, _answered(case, (INSIDE,))).cautious
        assert len(cautious) == 1 and "conditional" in cautious[0]

    def test_a_cautious_answer_on_a_plain_case_has_to_be_listed(self) -> None:
        unsupported = _policy(UNSUPPORTED_GRANT)
        case = _case(_policy(IDLE), resource_policy=unsupported, caller_arn=CALLER)
        outcome = _answered(case, (INSIDE,))
        assert is_plain(case)
        lines = problems(case, outcome, {})
        assert _checks(lines) == ["exactness"]
        assert "the evaluator says unknown" in lines[0]
        assert lines[1].endswith("""add EXCEPTIONS['hand-made'] = "<the reason>\"""")
        assert problems(case, outcome, {case.id: "AWS does not support this Allow"}) == []
        # Where AWS denies the request, the careful answer needs no row
        assert problems(case, _answered(case, ()), {}) == []

    def test_a_listed_exception_that_is_not_needed_fails(self) -> None:
        agreeing = _case(_policy(_allow()))
        unreadable = _case("this is not a policy")
        for case, outcome in (
            (agreeing, _answered(agreeing, (INSIDE,))),
            (unreadable, _refused(unreadable)),
        ):
            lines = problems(case, outcome, {case.id: "out of date"})
            assert len(lines) == 1 and "remove it" in lines[0]

    @pytest.mark.parametrize("message", [INVALID_POLICY, NO_SUCH_REQUEST, "something new"])
    def test_a_definite_allow_for_a_request_aws_refused_fails_and_cannot_be_listed(
        self, message: str
    ) -> None:
        case = _case(_policy(_allow()))
        outcome = _refused(case, message)
        lines = problems(case, outcome, {})
        assert _checks(lines)[0] == "refused by AWS"
        assert f"InvalidInput: {message!r}" in lines[0] and INSIDE in lines[0]
        assert "the evaluator says definite" in lines[0]
        assert not any("EXCEPTIONS" in line for line in lines)
        # Listing the case does not excuse it
        listed = problems(case, outcome, {case.id: "AWS wants a Sid here"})
        assert listed[: len(lines)] == lines and "remove it" in listed[-1]

    def test_a_policy_aws_refuses_has_to_be_unreadable_to_the_evaluator_too(self) -> None:
        case = _case(_policy(_allow()), "this is not a policy")
        assert problems(case, _refused(case), {}) == []
        # Read as a policy that allows nothing, or as a conditional grant: both
        # report on a policy that cannot be attached
        nothing = _case(_policy(IDLE))
        conditional = _case(_policy(_allow(Condition=MFA)))
        for read in (nothing, conditional):
            lines = problems(read, _refused(read), {})
            assert set(_checks(lines)) == {"refused by AWS"}
            assert "the evaluator reads every policy of the case" in lines[0]

    def test_a_request_the_simulator_does_not_take_says_nothing_about_the_policies(self) -> None:
        for allowed in (_case(_policy(IDLE)), _case(_policy(_allow(Condition=MFA)))):
            assert problems(allowed, _refused(allowed, NO_SUCH_REQUEST), {}) == []

    def test_a_refusal_with_a_message_nobody_classified_fails(self) -> None:
        case = _case("this is not a policy")
        other_item = "Policy input list item 12 has invalid content"
        assert problems(case, _refused(case, other_item), {}) == []
        lines = problems(case, _refused(case, "something new"), {})
        assert _checks(lines) == ["refused by AWS"]
        assert "REFUSALS does not say what this message means" in lines[0]

    def test_a_probe_without_an_answer_fails(self) -> None:
        case = _case(_policy(_allow()))
        outcome = _answered(case, (INSIDE,))
        answer = outcome.answers[0]
        partial = oracle.Outcome(
            case.id,
            case.digest(),
            oracle.EVALUATED,
            answers=(oracle.ActionAnswer(verdict=answer.verdict, resources=answer.resources[:1]),),
        )
        lines = problems(case, partial, {})
        assert _checks(lines) == ["no answer"]
        assert OUTSIDE in lines[0] and "caveat" in lines[1]

    def test_an_answer_decided_by_the_recording_accounts_organization_is_no_answer(self) -> None:
        case = _case(_policy(_allow()))
        clean = _answered(case, (INSIDE,))
        answer = clean.answers[0]
        foreign = oracle.Verdict(INSIDE, "explicitDeny", organizations_allow=False)
        outcome = oracle.Outcome(
            case.id,
            case.digest(),
            oracle.EVALUATED,
            answers=(
                oracle.ActionAnswer(
                    verdict=answer.verdict, resources=(foreign, *answer.resources[1:])
                ),
            ),
        )
        lines = problems(case, outcome, {})
        # Not a soundness failure: the Deny is not one of the policies of the case
        assert _checks(lines) == ["no answer"]
        assert "organization policy of the recording account" in lines[0]

    def test_a_caveat_for_the_whole_case_takes_it_out_of_the_comparison(self) -> None:
        caveat = oracle.Caveat("all", "the simulator does not model this", "https://example.com")
        case = _case(_policy(_allow()), caveat=caveat)
        assert problems(case, _answered(case, ()), {}) == []
        assert problems(case, _refused(case), {}) == []
        assert "remove it" in problems(case, _answered(case, ()), {case.id: "x"})[0]

    def test_a_caveat_on_exactness_keeps_soundness_and_completeness(self) -> None:
        narrow = oracle.Caveat("exactness", "the answer is partial", "https://example.com")
        grant = _policy(UNSUPPORTED_GRANT)
        cautious = _case(_policy(IDLE), resource_policy=grant, caller_arn=CALLER, caveat=narrow)
        assert not is_plain(cautious)
        assert problems(cautious, _answered(cautious, (INSIDE,)), {}) == []
        unsound = _case(_policy(_allow()), caveat=narrow)
        assert _checks(problems(unsound, _answered(unsound, ()), {})) == ["soundness"]
        assert _checks(problems(unsound, _answered(unsound, (INSIDE, OUTSIDE)), {}))[0] == (
            "completeness"
        )

    def test_masking_hides_each_value_once(self) -> None:
        text = _policy(
            {
                "Effect": "Allow",
                "Principal": {"AWS": [CALLER, "123456789012"]},
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"{BUCKET}/*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": ["us-east-1", "eu-west-1"]}},
            }
        )
        case = _case(_policy(IDLE), resource_policy=text, caller_arn=CALLER)
        places = [where for where, _ in masked_documents(case)]
        assert len(places) == 2 + 2 + 2 + 1 + 2
        assert len(set(places)) == len(places)
        assert "resource policy, Statement/0/Principal/AWS/1" in places
        assert "resource policy, Statement/0/Condition/StringEquals/aws:RequestedRegion/0" in places

    def test_masking_notices_a_certainty_that_hiding_a_value_invents(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # An evaluator that reads an unknown Resource as "everything" would be unsound
        case = _case(_policy(_allow()))
        outcome = _answered(case, (INSIDE,))
        assert compare(case, outcome).masked == ()
        monkeypatch.setattr(f"{__name__}.unknown_value", lambda: PolicyValue.known("*"))
        masked = compare(case, outcome).masked
        assert any(OUTSIDE in line and "it is definite" in line for line in masked)
        assert _checks(problems(case, outcome, {})) == ["masking"]

    def test_a_user_caller_is_given_to_the_evaluator_as_a_role_of_the_same_name(self) -> None:
        user = "arn:aws:iam::123456789012:user/oracle-caller"
        named = {"Effect": "Allow", "Principal": {"AWS": user}, "Action": "s3:GetObject"}
        case = _case(
            _policy(IDLE),
            resource_policy=_policy({**named, "Resource": f"{BUCKET}/*"}),
            caller_arn=user,
        )
        given = documents(case)
        assert given.caller == RoleCaller(PolicyValue.known(CALLER))
        assert user not in given.resource_policy and CALLER in given.resource_policy
        found = decisions(case, given)
        assert found[("s3:GetObject", INSIDE)].must
        assert not found[("s3:GetObject", OUTSIDE)].may
        assert problems(case, _answered(case, (INSIDE,)), {}) == []

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (_policy(_allow()), False),
            (_policy(_allow(Condition=MFA)), True),
            (_policy(_allow(f"{BUCKET}/${{aws:username}}/*")), True),
            (_policy(_allow(f"{BUCKET}/${{$}}5")), False),
            (
                json.dumps({"Version": "2008-10-17", "Statement": [_allow(f"{BUCKET}/${{x}}")]}),
                False,
            ),
            ("this is not a policy", False),
        ],
    )
    def test_what_depends_on_the_request_context(self, text: str, expected: bool) -> None:
        assert depends_on_context(text) is expected

    def test_a_failure_names_the_case_and_shows_its_policies(self) -> None:
        case = _case(_policy(_allow()), boundary=_policy(_allow()), note="a hand-made case")
        report = _report(case, ["soundness: something"] * 30)
        assert report.startswith("case hand-made (a hand-made case) does not agree with AWS:")
        assert report.count("soundness: something") == 25 and "and 5 more" in report
        assert f"identity policy 0: {case.identity[0]}" in report
        assert f"boundary: {case.boundary}" in report


class TestTheMissingRecording:
    def test_the_recording_is_there(self) -> None:
        assert RECORDING_REQUIRED
        assert RECORDED is not None and OUTCOMES is not None, NOT_RECORDED
        assert len(OUTCOMES) == len(CASES) == 1147, NOT_ALL_RECORDED

    def test_it_is_a_failure_with_the_reason_and_never_a_skip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(f"{__name__}.OUTCOMES", None)
        monkeypatch.setattr(f"{__name__}.RECORDED", None)
        (only,) = recorded_cases()
        assert only.id == "not-recorded" and not only.marks
        assert "record_iam_oracle.py record --profile" in NOT_RECORDED
        for check in (
            lambda: test_the_evaluator_agrees_with_aws(*only.values),
            test_the_recording_covers_the_corpus,
            test_the_exception_table_names_cases_it_can_apply_to,
            test_every_refusal_of_the_recording_is_one_the_comparison_knows,
        ):
            with pytest.raises(AssertionError, match="recorded.json does not exist"):
                check()

    def test_a_recording_is_compared_case_by_case(self, monkeypatch: pytest.MonkeyPatch) -> None:
        first, second, third = list(CASES.values())[:3]
        stale = oracle.Outcome(third.id, oracle.content_digest("old"), oracle.EVALUATED)
        stray = oracle.Outcome("no-such-case", second.digest(), oracle.EVALUATED)
        outcomes = [_answered(first, ()), _refused(second), stale, stray]
        monkeypatch.setattr(f"{__name__}.RECORDED", outcomes)
        monkeypatch.setattr(f"{__name__}.OUTCOMES", {o.case_id: o for o in outcomes})
        # A stale or stray answer is left to the coverage test, which names it
        assert [param.id for param in recorded_cases()] == [first.id, second.id]
        with pytest.raises(AssertionError) as failed:
            test_the_recording_covers_the_corpus()
        message = str(failed.value)
        assert f"{third.id}: the recorded answer is for different content" in message
        assert "no-such-case: recorded, but no case has this id" in message
        assert f"{list(CASES)[3]}: not recorded" in message

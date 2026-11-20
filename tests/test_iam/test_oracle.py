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
  context, ``definite`` and "AWS allows" are the same set;
- masking: with any one value of any policy replaced by an unknown one, what
  AWS allows stays inside MAY and nothing AWS denies becomes ``definite``.

A request AWS refused to evaluate has no decisions to compare. For such a case
the evaluator must not report a ``definite`` allow either.

Soundness, completeness and masking have no exceptions. The two places where
the evaluator may differ on purpose are listed in one table, ``EXCEPTIONS``.
A case whose AWS answer is not authoritative is left out by a caveat in the
corpus, which cites why; see ``scripts/iam_oracle_corpus.py``.

Until ``recorded.json`` exists the comparison is one skipped test, never a
silent pass. ``RECORDING_REQUIRED`` turns that skip into a failure.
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
    Decision,
    PolicyParseError,
    PolicySet,
    PolicyValue,
    RoleCaller,
    decide,
    load_policy,
    parse_policy,
)

oracle = load_script("record_iam_oracle")

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "iam_oracle"
CASES_PATH = FIXTURES / oracle.CASES_NAME
RECORDED_PATH = FIXTURES / oracle.RECORDED_NAME

# Set this to True in the commit that adds recorded.json. From then on a
# missing recording fails the comparison instead of skipping it.
RECORDING_REQUIRED = False

NOT_RECORDED = (
    "tests/fixtures/iam_oracle/recorded.json does not exist: the IAM evaluator has not been "
    "compared with AWS. Record the answers once with "
    "`python scripts/record_iam_oracle.py record --profile NAME`."
)

# THE ONE TABLE of cases in which the evaluator differs from AWS on purpose.
# Case id -> the reason. A case can be listed for one of two things:
#
# - It is a plain case (no condition, no policy variable, no boundary, no
#   context entry, no caveat), AWS allows a request, and the evaluator keeps
#   that request out of `definite`: it is more careful than AWS.
# - AWS refused the request instead of evaluating it, and the evaluator still
#   reports a `definite` allow: it reads a policy that AWS does not accept.
#
# A listed case that does not need its row fails, so the table cannot go
# stale. A `definite` that AWS denies, and an AWS allow outside MAY, can never
# be listed.
EXCEPTIONS: dict[str, str] = {}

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


def decisions(case: Any, given: Documents) -> dict[Probe, Decision]:
    """The evaluator's decision for every probe of a case."""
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
        (action, resource): decide(policies, action, resource, resource_policy=attached)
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
    """True when AWS's answer for the case cannot depend on anything but the policies."""
    policies = [*case.identity, case.resource_policy]
    return (
        case.caveat is None
        and case.boundary is None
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
    in place of all others when AWS did not evaluate the request.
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
        return Comparison(
            refused=tuple(
                f"{_name(probe)}: {said}, the evaluator says definite"
                for probe, decision in found.items()
                if decision.must
            )
        )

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
    if outcome.kind == oracle.REJECTED:
        check, excusable = "refused by AWS", found.refused
    else:
        check, excusable = "exactness", found.cautious if is_plain(case) else ()
    if excusable and not listed:
        lines += [f"{check}: {line}" for line in excusable]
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
    """One test per recorded case, or one skipped (later: failing) test when nothing is recorded."""
    if OUTCOMES is None:
        skip = [] if RECORDING_REQUIRED else [pytest.mark.skip(reason=NOT_RECORDED)]
        return [pytest.param("", id="not-recorded", marks=skip)]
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


def test_the_recording_covers_the_corpus() -> None:
    """Fails when both files exist and disagree on a case, by id or by content hash."""
    if RECORDED is None:
        # Nothing to hold against the cases yet; the comparison above reports the missing file
        return
    gaps = oracle.coverage_problems(list(CASES.values()), RECORDED)
    assert not gaps, (
        f"recorded.json does not cover cases.json in {len(gaps)} places; run "
        "`python scripts/record_iam_oracle.py record --profile NAME` to record what is missing:\n"
        + "\n".join(f"  - {gap}" for gap in gaps[:40])
    )


def test_the_exception_table_names_cases_it_can_apply_to() -> None:
    for case_id, reason in EXCEPTIONS.items():
        assert case_id in CASES, f"{case_id} is listed in EXCEPTIONS, but is not a case"
        assert reason.strip(), f"{case_id} is listed in EXCEPTIONS without a reason"
        assert OUTCOMES is None or case_id in OUTCOMES, f"{case_id} is listed, but not recorded"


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
    assert not any(case.id.startswith(("condition-", "boundary-")) for case in plain)
    assert not any("caveat" in case.features or "context" in case.features for case in plain)


# --------------------------------------------------------------------------
# The comparison itself, on answers written by hand. These run with or
# without a recording, and show that a disagreement cannot pass unnoticed.


BUCKET = "arn:aws:s3:::oracle-data"
INSIDE = f"{BUCKET}/reports/q1.csv"
OUTSIDE = "arn:aws:s3:::oracle-logs/reports/q1.csv"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
CALLER = "arn:aws:iam::123456789012:role/oracle-caller"
IDLE = {"Effect": "Allow", "Action": "ec2:DescribeRegions", "Resource": "*"}
ACCOUNT_GRANT = {
    "Effect": "Allow",
    "Principal": {"AWS": "123456789012"},
    "Action": "s3:GetObject",
    "Resource": f"{BUCKET}/*",
}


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


def _refused(case: Any) -> Any:
    return oracle.Outcome(
        case.id, case.digest(), oracle.REJECTED, error_code="InvalidInput", error_message="no"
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
        # The resource policy names the account, which the evaluator caps at conditional
        case = _case(_policy(IDLE), resource_policy=_policy(ACCOUNT_GRANT), caller_arn=CALLER)
        outcome = _answered(case, (INSIDE,))
        assert is_plain(case)
        lines = problems(case, outcome, {})
        assert _checks(lines) == ["exactness"]
        assert "the evaluator says conditional" in lines[0]
        assert lines[1].endswith("""add EXCEPTIONS['hand-made'] = "<the reason>\"""")
        assert problems(case, outcome, {case.id: "an account principal may only delegate"}) == []

    def test_a_listed_exception_that_is_not_needed_fails(self) -> None:
        agreeing = _case(_policy(_allow()))
        unreadable = _case("this is not a policy")
        for case, outcome in (
            (agreeing, _answered(agreeing, (INSIDE,))),
            (unreadable, _refused(unreadable)),
        ):
            lines = problems(case, outcome, {case.id: "out of date"})
            assert len(lines) == 1 and "remove it" in lines[0]

    def test_a_definite_allow_for_a_request_aws_refused_has_to_be_listed(self) -> None:
        case = _case(_policy(_allow()))
        outcome = _refused(case)
        lines = problems(case, outcome, {})
        assert _checks(lines) == ["refused by AWS"]
        assert "InvalidInput: 'no'" in lines[0] and INSIDE in lines[0]
        assert "EXCEPTIONS['hand-made']" in lines[1]
        assert problems(case, outcome, {case.id: "AWS wants a Sid here"}) == []

    def test_a_refused_policy_the_evaluator_cannot_read_either_is_fine(self) -> None:
        case = _case(_policy(_allow()), "this is not a policy")
        assert problems(case, _refused(case), {}) == []
        conditional = _case(_policy(_allow(Condition=MFA)))
        assert problems(conditional, _refused(conditional), {}) == []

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
        account = _policy(ACCOUNT_GRANT)
        cautious = _case(_policy(IDLE), resource_policy=account, caller_arn=CALLER, caveat=narrow)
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
    def test_it_is_one_skip_with_the_reason(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(f"{__name__}.OUTCOMES", None)
        monkeypatch.setattr(f"{__name__}.RECORDING_REQUIRED", False)
        (only,) = recorded_cases()
        assert only.id == "not-recorded"
        (mark,) = only.marks
        assert mark.name == "skip" and mark.kwargs == {"reason": NOT_RECORDED}
        assert "recorded.json does not exist" in NOT_RECORDED
        assert "record_iam_oracle.py record --profile" in NOT_RECORDED

    def test_it_is_a_failure_once_the_recording_is_required(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(f"{__name__}.OUTCOMES", None)
        monkeypatch.setattr(f"{__name__}.RECORDING_REQUIRED", True)
        (only,) = recorded_cases()
        assert not only.marks
        with pytest.raises(AssertionError, match="recorded.json does not exist"):
            test_the_evaluator_agrees_with_aws(*only.values)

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

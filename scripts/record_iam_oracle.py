#!/usr/bin/env python3
"""Record what the IAM policy simulator answers for a fixed corpus of policy cases.

The IAM evaluator in ``threatcode.iam`` promises that everything it calls
``definite`` is allowed by AWS and that everything AWS allows is inside its MAY
set. ``tests/test_iam/test_oracle.py`` checks that promise offline against
answers recorded once from ``aws iam simulate-custom-policy``. This script owns
both files that test reads, under ``tests/fixtures/iam_oracle``:

``generate [--cases PATH]``
    Writes ``cases.json`` from the corpus in ``iam_oracle_corpus.py``, which
    sits beside this script. The output is byte-identical on every run and on
    every supported Python version. Makes no call to AWS.
``record --profile NAME [--limit N] [--cases PATH] [--recorded PATH]``
    Sends each case that has no recorded answer yet to the simulator, one
    request per case, and rewrites ``recorded.json`` after every answer, so an
    interrupted run loses nothing and a rerun continues where it stopped.
``check [--cases PATH] [--recorded PATH]``
    Offline. Verifies that ``recorded.json`` answers every case of
    ``cases.json``, by id and by content hash, that both files pass the
    scrubber, and that every text AWS sent back has a shape that may be stored.

``record`` and ``check`` read ``cases.json`` and nothing else of the corpus;
only ``generate`` imports ``iam_oracle_corpus``. What ``record`` may do is
deliberately narrow:

- It reaches AWS only by running the ``aws`` CLI as a subprocess, with an
  argument list and never a shell string. ``aws_command`` builds every argument
  list and refuses anything but ``sts get-caller-identity`` and
  ``iam simulate-custom-policy``. ``AwsCli._run`` is the only place a process is
  started, and it takes its command from ``aws_command`` alone.
- The profile comes from ``--profile`` only. ``child_environment`` builds the
  environment of the child process from a short list of names, so no other
  source of credentials, no proxy, no certificate bundle and no endpoint
  override reaches it, and the answers come from AWS itself. A call that then
  fails may work when the same command is typed in a shell, so the messages for
  a refused call, a lost connection and an expired session name the variables
  the child was given (``environment_note``).
- The child process has no standard input and no terminal, so the CLI cannot
  ask for anything, such as an MFA code.
- ``sts get-caller-identity`` is a preflight. Its output goes to the null
  device and is never read, stored or printed.
- Error text from the CLI is never printed or stored as it arrives, because an
  authorization error names the caller. Only a recognized error code is shown.
- Text that AWS sends back is stored only when it has a shape that is known to
  be safe: a name the request itself holds, or one of a few fixed forms.
  Everything else becomes a placeholder that names the kind of text withheld;
  see ``stored_text_problems``, which ``check`` holds a recording to.
- ``assert_scrubbed`` runs on the exact text of ``recorded.json`` before it is
  written, inside ``write_recorded``, as the second net. It refuses any run of
  twelve or more digits that is not a documentation account id, any access
  key or IAM unique id, and any caller field. Cases use the documentation
  account ids only.
- No more than ``MAX_AWS_CALLS`` processes are started in one run, preflight
  and retries included. Throttling, server errors, connection failures and
  timeouts are retried ``MAX_RETRIES`` times with backoff, and a policy AWS
  says it could not evaluate is asked about once more; nothing else is retried.

One case is one simulator request: its policies, a list of actions and a list
of resources. The simulator answers once per action, with the decision for each
resource under ``ResourceSpecificResults``, so a case holds several probes.

Exit codes: 0 done, 1 a check failed or a file is invalid, 2 usage, 3 the
session expired, 4 AWS refused the caller or failed in a way that is not
retried, 5 the call cap was reached, 6 retries were used up, 7 the scrubber
stopped the run, 130 interrupted.

The request and response shapes follow the AWS CLI reference for
``aws iam simulate-custom-policy`` (AWS CLI 2.41.1, read 2026-11-19):
https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-custom-policy.html
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

FORMAT_VERSION: Final = 1

# The account ids AWS reserves for documentation. No other account id may
# appear in a case or in a recorded answer.
DOCUMENTATION_ACCOUNT_IDS: Final = frozenset({"123456789012", "111122223333", "444455556666"})

REPO_ROOT: Final = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE_DIR: Final = REPO_ROOT / "tests" / "fixtures" / "iam_oracle"
CASES_NAME: Final = "cases.json"
RECORDED_NAME: Final = "recorded.json"

# Hard cap on processes started in one run of ``record``.
MAX_AWS_CALLS: Final = 1000
# Retries after the first attempt, for throttling, server errors, connection
# failures and timeouts.
MAX_RETRIES: Final = 4
# The simulator pages its answer at 100 results. It gives one result per
# action, and an older response shape gave one per action and resource; ten of
# each keeps a case to one page, and so to one request, either way.
MAX_ACTIONS_PER_CASE: Final = 10
MAX_RESOURCES_PER_CASE: Final = 10
# One request travels as one command-line argument.
MAX_PAYLOAD_CHARS: Final = 100_000

EVALUATED: Final = "evaluated"
REJECTED: Final = "rejected"
ALLOWED: Final = "allowed"
DECISIONS: Final = (ALLOWED, "explicitDeny", "implicitDeny")
CONTEXT_TYPES: Final = (
    "string",
    "stringList",
    "numeric",
    "numericList",
    "boolean",
    "booleanList",
    "ip",
    "ipList",
    "binary",
    "binaryList",
    "date",
    "dateList",
)
# "exactness": AWS's answer is right as far as it goes, so soundness and
# completeness are still compared. "all": nothing is compared.
CAVEAT_SCOPES: Final = ("exactness", "all")


class OracleError(Exception):
    """Base class. The message never holds text that came from AWS."""


class CorpusError(OracleError):
    """A case breaks a rule of the corpus or of the simulator's request shape."""


class FileFormatError(OracleError):
    """``cases.json`` or ``recorded.json`` is not in the format this script writes."""


class ScrubError(OracleError):
    """Text that was about to be written or printed could identify an account."""


class OperationNotAllowedError(OracleError):
    """Something other than the two allowed AWS CLI operations was asked for."""


class CallCapError(OracleError):
    """The run has started as many processes as it is allowed to."""


class SessionExpiredError(OracleError):
    """The credentials of the profile are no longer valid."""


class AwsRefusedError(OracleError):
    """AWS or the CLI failed in a way that a retry does not fix."""


class RetriesExhaustedError(OracleError):
    """Throttling or a server error outlasted every retry."""


class UnexpectedAnswerError(OracleError):
    """The simulator's answer is not shaped as the CLI reference documents it."""


# --------------------------------------------------------------------------
# Scrubber


_DIGIT_RUN = re.compile(r"[0-9]{12,}")
# An account id as the console writes it: three groups of four digits
_GROUPED_DIGITS = re.compile(r"(?<![0-9])[0-9]{4}([- ])[0-9]{4}\1[0-9]{4}(?![0-9])")
# Prefixes of IAM unique ids and access key ids (IAM User Guide, "IAM
# identifiers", section "Unique identifiers").
_KEY_ID = re.compile(
    r"(?:A3T[A-Z0-9]|ABIA|ACCA|AGPA|AIDA|AIPA|AKIA|ANPA|ANVA|APKA|AROA|ASCA|ASIA)[A-Z0-9]{12,}"
)
# The fields of an sts get-caller-identity answer.
_CALLER_FIELD = re.compile(r'"(?:UserId|Account|Arn)"\s*:')
# One character before the @ is enough to tell an address, and keeps the search
# linear on a long run of letters
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
_SESSION_MARKS: Final = (
    "assumed-role/",
    "federated-user/",
    "arn:aws:sts:",
    "AWSReservedSSO",
    "aws-reserved",
)


def identifying_marks(text: str) -> list[str]:
    """Describe everything in ``text`` that could identify an account or a caller.

    The descriptions say what kind of mark was found and where, and never
    repeat the text itself, so they are safe to print.
    """
    found: list[str] = []
    for match in _DIGIT_RUN.finditer(text):
        if match.group() not in DOCUMENTATION_ACCOUNT_IDS:
            found.append(
                f"{len(match.group())} digits in a row at offset {match.start()} "
                "that are not a documentation account id"
            )
    for match in _GROUPED_DIGITS.finditer(text):
        if match.group().replace(match.group(1), "") not in DOCUMENTATION_ACCOUNT_IDS:
            found.append(
                f"twelve digits in groups of four at offset {match.start()} "
                "that are not a documentation account id"
            )
    for match in _KEY_ID.finditer(text):
        found.append(f"an access key id or IAM unique id at offset {match.start()}")
    for match in _CALLER_FIELD.finditer(text):
        found.append(f"a caller identity field at offset {match.start()}")
    for match in _EMAIL.finditer(text):
        found.append(f"an email address at offset {match.start()}")
    for mark in _SESSION_MARKS:
        position = text.find(mark)
        if position >= 0:
            found.append(f"a session or caller ARN at offset {position}")
    return found


def assert_scrubbed(text: str, what: str) -> None:
    """THE SCRUBBER: raise :class:`ScrubError` unless ``text`` holds no identifying mark."""
    found = identifying_marks(text)
    if found:
        shown = "; ".join(found[:5])
        more = f" and {len(found) - 5} more" if len(found) > 5 else ""
        raise ScrubError(f"{what} did not pass the scrubber: {shown}{more}")


_DIGITS_TO_LETTERS = str.maketrans("0123456789", "ghijklmnop")


def content_digest(text: str) -> str:
    """SHA-256 of ``text`` in hexadecimal, with the digits 0-9 written as g-p.

    A plain hexadecimal digest can hold twelve digits in a row, which the
    scrubber would then have to excuse. Written this way no digest can look
    like an account id, and the scrubber needs no exception.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest().translate(_DIGITS_TO_LETTERS)


# --------------------------------------------------------------------------
# Cases


@dataclass(frozen=True)
class ContextEntry:
    """One ``ContextEntries`` member: a condition key and the values to supply."""

    name: str
    values: tuple[str, ...]
    type: str


@dataclass(frozen=True)
class Caveat:
    """Why AWS's answer for a case is not the last word, and where that is written."""

    scope: str
    reason: str
    source: str


@dataclass(frozen=True)
class Case:
    """One simulator request and what it is there to show.

    Policies are kept as the exact text that is sent, because spelling,
    element order and even invalid JSON are part of what is being tested.
    """

    id: str
    features: tuple[str, ...]
    identity: tuple[str, ...]
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    note: str = ""
    boundary: str | None = None
    resource_policy: str | None = None
    caller_arn: str | None = None
    resource_owner: str | None = None
    context: tuple[ContextEntry, ...] = ()
    caveat: Caveat | None = None

    def request(self) -> dict[str, object]:
        """The SimulateCustomPolicy input, with the parameter names of the API."""
        body: dict[str, object] = {"PolicyInputList": list(self.identity)}
        if self.boundary is not None:
            body["PermissionsBoundaryPolicyInputList"] = [self.boundary]
        body["ActionNames"] = list(self.actions)
        body["ResourceArns"] = list(self.resources)
        if self.resource_policy is not None:
            body["ResourcePolicy"] = self.resource_policy
        if self.resource_owner is not None:
            body["ResourceOwner"] = self.resource_owner
        if self.caller_arn is not None:
            body["CallerArn"] = self.caller_arn
        if self.context:
            body["ContextEntries"] = [
                {
                    "ContextKeyName": entry.name,
                    "ContextKeyValues": list(entry.values),
                    "ContextKeyType": entry.type,
                }
                for entry in self.context
            ]
        return body

    def payload(self) -> str:
        """The request as the JSON text handed to ``--cli-input-json``."""
        return _compact(self.request())

    def digest(self) -> str:
        """Hash of everything that is sent; metadata such as ``note`` is left out."""
        return content_digest(self.payload())

    def probes(self) -> list[tuple[str, str]]:
        """Every (action, resource) pair the request asks about."""
        return [(action, resource) for action in self.actions for resource in self.resources]


def _compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


_WORDS = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_ACTION_NAME = re.compile(r"[A-Za-z0-9-]+:[A-Za-z0-9]+")
_CALLER_ARN = re.compile(r"arn:aws:iam::[0-9]{12}:(?:user|role)/[A-Za-z0-9_+=,.@-]+")
_OWNER_ARN = re.compile(r"arn:aws:iam::[0-9]{12}:root")
_PRINTABLE = re.compile(r"[\t\n\r\x20-\x7e]+")


def case_problems(case: Case) -> list[str]:
    """What is wrong with a case, by the corpus rules and the API's own limits."""
    problems: list[str] = []
    if _WORDS.fullmatch(case.id) is None:
        problems.append("the id must be lower-case words joined by hyphens")
    if not case.features or any(_WORDS.fullmatch(tag) is None for tag in case.features):
        problems.append("features must be one or more lower-case tags")
    if not case.identity:
        problems.append("PolicyInputList needs at least one policy")
    for text in (*case.identity, case.boundary, case.resource_policy):
        if text is not None and (_PRINTABLE.fullmatch(text) is None or len(text) > 131_072):
            problems.append("a policy must be 1 to 131072 printable ASCII characters")
    if not 1 <= len(case.actions) <= MAX_ACTIONS_PER_CASE:
        problems.append(f"a case asks about 1 to {MAX_ACTIONS_PER_CASE} actions")
    for action in case.actions:
        if _ACTION_NAME.fullmatch(action) is None or not 3 <= len(action) <= 128:
            problems.append("an action must be service:Name, 3 to 128 characters, no wildcard")
    if len({action.split(":")[0].lower() for action in case.actions}) > 1:
        # A request the simulator refuses is lost whole, so keep one service to a request
        problems.append("the actions of one case must belong to one service")
    if not 1 <= len(case.resources) <= MAX_RESOURCES_PER_CASE:
        problems.append(f"a case asks about 1 to {MAX_RESOURCES_PER_CASE} resources")
    if len(set(case.actions)) != len(case.actions):
        problems.append("an action is listed twice")
    if len(set(case.resources)) != len(case.resources):
        problems.append("a resource is listed twice")
    for resource in case.resources:
        if _PRINTABLE.fullmatch(resource) is None or len(resource) > 2048 or " " in resource:
            problems.append("a resource must be 1 to 2048 printable characters without spaces")
    if "*" in case.resources and len(case.resources) > 1:
        problems.append('the resource "*" must be asked about on its own')
    for entry in case.context:
        if not 5 <= len(entry.name) <= 256 or entry.type not in CONTEXT_TYPES or not entry.values:
            problems.append("a context entry needs a 5 to 256 character name, a type and values")
    if len({entry.name.lower() for entry in case.context}) != len(case.context):
        problems.append("a context key is supplied twice")
    if case.resource_policy is not None and case.caller_arn is None:
        problems.append("a resource policy needs a caller ARN")
    if case.caller_arn is not None and _CALLER_ARN.fullmatch(case.caller_arn) is None:
        problems.append("the caller must be an IAM user or role ARN")
    if case.resource_owner is not None and _OWNER_ARN.fullmatch(case.resource_owner) is None:
        problems.append("the resource owner must be an account root ARN")
    if case.caveat is not None and (
        case.caveat.scope not in CAVEAT_SCOPES or not case.caveat.reason or not case.caveat.source
    ):
        problems.append("a caveat needs a known scope, a reason and a source")
    if len(case.payload()) > MAX_PAYLOAD_CHARS:
        problems.append(f"the request is longer than {MAX_PAYLOAD_CHARS} characters")
    problems.extend(identifying_marks(_compact([case.payload(), case.note, case.id])))
    return problems


# --------------------------------------------------------------------------
# Recorded answers


@dataclass(frozen=True)
class Verdict:
    """One decision of the simulator: for an action as a whole, or for one resource.

    ``name`` is the action name or the resource ARN. ``matched`` lists the
    ``SourcePolicyId`` of each statement AWS says decided the answer. Only
    ``name`` and ``decision`` are compared with the evaluator; the rest is kept
    to explain an answer. ``organizations_allow`` is False when a service
    control policy of the recording account's organization denied the request:
    such a decision says nothing about the policies of the case.
    """

    name: str
    decision: str
    missing_context: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()
    boundary_allows: bool | None = None
    organizations_allow: bool | None = None
    details: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ActionAnswer:
    """The simulator's ``EvaluationResult`` for one action.

    ``verdict`` is the aggregate over all resources asked about, ``template``
    is the top-level ``EvalResourceName`` (an ARN template or ``*``), and
    ``resources`` holds the per-resource decisions.
    """

    verdict: Verdict
    template: str | None = None
    resources: tuple[Verdict, ...] = ()


@dataclass(frozen=True)
class Outcome:
    """What AWS did with one case: evaluated it, or refused the request."""

    case_id: str
    digest: str
    kind: str
    answers: tuple[ActionAnswer, ...] = ()
    error_code: str | None = None
    error_message: str | None = None


def verdict_for(outcome: Outcome, action: str, resource: str) -> Verdict | None:
    """AWS's verdict for one probe, or None when the recording holds none for it.

    The verdict for a resource is the entry with its name under
    ``ResourceSpecificResults``. Two answers without such entries are read as
    well: the older response shape, which named the resource at the top level
    of one result per resource, and the answer for the resource ``*``, which a
    case asks about on its own, so that the top-level verdict is the one for
    it. An aggregate over several resources is never taken for one of them.
    """
    answers = [a for a in outcome.answers if a.verdict.name.lower() == action.lower()]
    for answer in answers:
        for specific in answer.resources:
            if specific.name == resource:
                return specific
    for answer in answers:
        if not answer.resources and (answer.template == resource or resource == "*"):
            return answer.verdict
    return None


def coverage_problems(cases: Sequence[Case], outcomes: Sequence[Outcome]) -> list[str]:
    """How a recording fails to cover the cases: by id and by content hash."""
    problems: list[str] = []
    recorded: dict[str, Outcome] = {}
    known = {case.id for case in cases}
    for outcome in outcomes:
        if outcome.case_id in recorded:
            problems.append(f"{outcome.case_id}: recorded more than once")
        recorded[outcome.case_id] = outcome
        if outcome.case_id not in known:
            problems.append(f"{outcome.case_id}: recorded, but no case has this id")
    for case in cases:
        found = recorded.get(case.id)
        if found is None:
            problems.append(f"{case.id}: not recorded")
        elif found.digest != case.digest():
            problems.append(f"{case.id}: the recorded answer is for different content")
    return problems


def decided_by_organization(outcome: Outcome) -> bool:
    """True when the recording account's organization denied part of what a case asks."""
    return any(
        verdict.organizations_allow is False
        for answer in outcome.answers
        for verdict in (answer.verdict, *answer.resources)
    )


def unanswered_probes(cases: Sequence[Case], outcomes: Sequence[Outcome]) -> list[str]:
    """Every probe of an evaluated case for which AWS's answer holds no decision."""
    recorded = {outcome.case_id: outcome for outcome in outcomes}
    missing: list[str] = []
    for case in cases:
        found = recorded.get(case.id)
        if found is None or found.kind != EVALUATED or found.digest != case.digest():
            continue
        for action, resource in case.probes():
            if verdict_for(found, action, resource) is None:
                missing.append(f"{case.id}: no answer for {action} on {resource}")
    return missing


# --------------------------------------------------------------------------
# What is kept of the text AWS sends back
#
# THE ALLOWLIST FOR TEXT: a response of AWS is free text in a few places, and
# free text can name an account, an organization, a policy or a person in ways
# no list of patterns foresees. So nothing of it is stored for what it says.
# Text is stored when it is a name the request itself holds, or has one of the
# fixed forms below, and is otherwise replaced by a placeholder that names the
# kind of text that was withheld. The scrubber still runs on every file.

WITHHELD_RESOURCE: Final = "(withheld: a resource name)"
WITHHELD_TEMPLATE: Final = "(withheld: a resource template)"
WITHHELD_POLICY_ID: Final = "(withheld: a policy id)"
WITHHELD_CONTEXT_KEY: Final = "(withheld: a context key)"
WITHHELD_DETAIL: Final = "(withheld: a decision detail)"
WITHHELD_MESSAGE: Final = "(withheld: an error message)"

# SourcePolicyId: which policy of the request a statement is in
_POLICY_ID = re.compile(
    r"(?:PolicyInputList|PermissionsBoundaryPolicyInputList)\.[1-9][0-9]{0,2}|ResourcePolicy"
)
# The top-level EvalResourceName: an ARN in which every part that could name
# something is a ${Placeholder}. In the resource part one word may stand before
# a placeholder, for the kind of resource ("repository/", "secret:"); a word
# with no placeholder after it stands where a name would, and is no template.
# Each character can be read in one way only, so the match takes linear time.
_ARN_TEMPLATE = re.compile(
    r"arn:(?:aws|\$\{Partition\}):[a-z0-9-]{1,64}:(?:\$\{Region\})?:(?:\$\{Account\})?:"
    r"(?:[a-z]{1,32}[/:])?\$\{[A-Za-z]{1,64}\}"
    r"(?:[/:](?:[a-z]{1,32}[/:])?\$\{[A-Za-z]{1,64}\})*"
)
_MAX_TEMPLATE_CHARS: Final = 256
# The keys of EvalDecisionDetails that the simulator has been seen to give
_DECISION_SOURCES: Final = frozenset({"IAM Policy", "Resource Policy"})
# What the simulator says when it will not take a request, as recorded on
# 2026-11-20. ``echo`` is text that the request itself has to hold.
_ERROR_MESSAGES: Final = (
    re.compile(r"Policy input list item [0-9]{1,3} has invalid content"),
    re.compile(r"Invalid Resource Policy\."),
    re.compile(r"Principal Id must be an ARN, an account Id or a '\*'\."),
    re.compile(r"ResourceNames are not in a valid ARN format: (?P<echo>.+)\."),
)
_MAX_MESSAGE_CHARS: Final = 300
# A context key is 256 characters at most, and a default value may follow it.
# The bound keeps the search linear on text that opens braces and closes none.
_POLICY_VARIABLE = re.compile(r"\$\{([^}]{0,512})\}")


def named_context_keys(case: Case) -> frozenset[str]:
    """Every context key a request names, in lower case.

    Those are the keys of its context entries, of the ``Condition`` blocks of
    its policies, and of the ``${...}`` variables in them. A missing context
    key that AWS reports is one of these, or it is not stored.
    """
    keys = {entry.name for entry in case.context}
    for text in (*case.identity, case.boundary, case.resource_policy):
        if text is None:
            continue
        # A variable may carry a default value after a comma
        keys.update(found.split(",", 1)[0].strip() for found in _POLICY_VARIABLE.findall(text))
        try:
            document: object = json.loads(text)
        except (ValueError, RecursionError):
            continue
        statements = document.get("Statement") if isinstance(document, dict) else None
        for statement in statements if isinstance(statements, list) else [statements]:
            condition = statement.get("Condition") if isinstance(statement, dict) else None
            for clause in condition.values() if isinstance(condition, dict) else ():
                if isinstance(clause, dict):
                    keys.update(key for key in clause if isinstance(key, str))
    return frozenset(key.lower() for key in keys)


def _template_may_be_stored(template: str, case: Case) -> bool:
    """True for ``*``, a resource of the case, and an ARN whose names are all placeholders."""
    if template == "*" or template in case.resources:
        return True
    return len(template) <= _MAX_TEMPLATE_CHARS and _ARN_TEMPLATE.fullmatch(template) is not None


def _message_may_be_stored(message: str, case: Case) -> bool:
    """True for a message of a known form whose every variable part the request holds.

    The whole message is judged, at any length, and one that is too long to
    store is not cut down to a part that looks harmless.
    """
    if len(message) > _MAX_MESSAGE_CHARS or _PRINTABLE.fullmatch(message) is None:
        return False
    for shape in _ERROR_MESSAGES:
        match = shape.fullmatch(message)
        if match is not None:
            echo = match.groupdict().get("echo")
            return echo is None or echo in case.payload()
    return False


def stored_text_problems(case: Case, outcome: Outcome) -> list[str]:
    """Text in a recorded answer that the allowlist for text would not have stored.

    ``parse_simulation`` and ``AwsCli.simulate`` store nothing else, so for a
    recording they made this is empty. ``check`` asks it of every recorded
    answer, whatever wrote the file. The descriptions say what kind of text is
    wrong and never repeat it, so they are safe to print.
    """
    problems: list[str] = []
    if outcome.kind == REJECTED:
        if outcome.error_code not in _INVALID_CODES | _UNEVALUABLE_CODES:
            problems.append("an error code that is not one of a refused request")
        message = outcome.error_message
        if message not in (None, WITHHELD_MESSAGE) and not _message_may_be_stored(message, case):
            problems.append("an error message of a form that is not known")
        return problems
    asked = {action.lower() for action in case.actions}
    keys = named_context_keys(case)
    for answer in outcome.answers:
        if answer.verdict.name.lower() not in asked:
            problems.append("an action the case does not ask about")
        template = answer.template
        if template not in (None, WITHHELD_TEMPLATE) and not _template_may_be_stored(
            template, case
        ):
            problems.append("a resource template of a form that is not known")
        for specific in answer.resources:
            if specific.name != WITHHELD_RESOURCE and specific.name not in case.resources:
                problems.append("a resource the case does not ask about")
        for verdict in (answer.verdict, *answer.resources):
            for policy in verdict.matched:
                if policy != WITHHELD_POLICY_ID and _POLICY_ID.fullmatch(policy) is None:
                    problems.append("a policy id of a form that is not known")
            for key in verdict.missing_context:
                if key != WITHHELD_CONTEXT_KEY and key.lower() not in keys:
                    problems.append("a context key the case does not name")
            for source, decision in verdict.details:
                if (source, decision) != (WITHHELD_DETAIL, WITHHELD_DETAIL) and (
                    source not in _DECISION_SOURCES or decision not in DECISIONS
                ):
                    problems.append("a decision detail of a form that is not known")
    return list(dict.fromkeys(problems))


# --------------------------------------------------------------------------
# Files


def _mapping(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise FileFormatError(f"{where} is not an object")
    return value


def _items(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        raise FileFormatError(f"{where} is not a list")
    return value


def _text(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise FileFormatError(f"{where} is not a string")
    return value


def _optional_text(value: object, where: str) -> str | None:
    return None if value is None else _text(value, where)


def _texts(value: object, where: str) -> tuple[str, ...]:
    return tuple(_text(item, where) for item in _items(value, where))


def _only_keys(raw: dict[str, object], allowed: Sequence[str], where: str) -> None:
    for key in raw:
        if key not in allowed:
            raise FileFormatError(f"{where} has an unknown field")


_CASE_KEYS: Final = (
    "id",
    "features",
    "note",
    "identity",
    "boundary",
    "resource_policy",
    "caller_arn",
    "resource_owner",
    "context",
    "actions",
    "resources",
    "caveat",
)


def _case_to_json(case: Case) -> dict[str, object]:
    return {
        "id": case.id,
        "features": list(case.features),
        "note": case.note,
        "identity": list(case.identity),
        "boundary": case.boundary,
        "resource_policy": case.resource_policy,
        "caller_arn": case.caller_arn,
        "resource_owner": case.resource_owner,
        "context": [
            {"name": entry.name, "values": list(entry.values), "type": entry.type}
            for entry in case.context
        ],
        "actions": list(case.actions),
        "resources": list(case.resources),
        "caveat": (
            None
            if case.caveat is None
            else {
                "scope": case.caveat.scope,
                "reason": case.caveat.reason,
                "source": case.caveat.source,
            }
        ),
        "hash": case.digest(),
    }


def _case_from_json(value: object, where: str, *, hashed: bool) -> Case:
    """One case of ``cases.json``, or of the corpus, which carries no hash yet."""
    raw = _mapping(value, where)
    keys = (*_CASE_KEYS, "hash") if hashed else _CASE_KEYS
    _only_keys(raw, keys, where)
    for key in keys:
        if key not in raw:
            raise FileFormatError(f"{where} lacks the field {key}")
    context: list[ContextEntry] = []
    for item in _items(raw["context"], f"{where} context"):
        entry = _mapping(item, f"{where} context entry")
        context.append(
            ContextEntry(
                name=_text(entry.get("name"), f"{where} context name"),
                values=_texts(entry.get("values"), f"{where} context values"),
                type=_text(entry.get("type"), f"{where} context type"),
            )
        )
    caveat: Caveat | None = None
    if raw["caveat"] is not None:
        about = _mapping(raw["caveat"], f"{where} caveat")
        caveat = Caveat(
            scope=_text(about.get("scope"), f"{where} caveat scope"),
            reason=_text(about.get("reason"), f"{where} caveat reason"),
            source=_text(about.get("source"), f"{where} caveat source"),
        )
    case = Case(
        id=_text(raw["id"], f"{where} id"),
        features=_texts(raw["features"], f"{where} features"),
        note=_text(raw["note"], f"{where} note"),
        identity=_texts(raw["identity"], f"{where} identity"),
        boundary=_optional_text(raw["boundary"], f"{where} boundary"),
        resource_policy=_optional_text(raw["resource_policy"], f"{where} resource_policy"),
        caller_arn=_optional_text(raw["caller_arn"], f"{where} caller_arn"),
        resource_owner=_optional_text(raw["resource_owner"], f"{where} resource_owner"),
        context=tuple(context),
        actions=_texts(raw["actions"], f"{where} actions"),
        resources=_texts(raw["resources"], f"{where} resources"),
        caveat=caveat,
    )
    if hashed and _text(raw["hash"], f"{where} hash") != case.digest():
        raise FileFormatError(f"{where} carries a hash that does not match its content")
    return case


def cases_from_items(items: Sequence[object], *, hashed: bool) -> list[Case]:
    """Read and validate cases; every rule of ``case_problems`` holds for the result."""
    cases: list[Case] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        case = _case_from_json(item, f"case {index}", hashed=hashed)
        problems = case_problems(case)
        if case.id in seen:
            problems.append("the id is used twice")
        if problems:
            raise CorpusError(f"case {index} ({case.id}): " + "; ".join(problems))
        seen.add(case.id)
        cases.append(case)
    return cases


def render_cases(cases: Sequence[Case]) -> str:
    """The exact text of ``cases.json``."""
    document = {
        "format": FORMAT_VERSION,
        "written_by": "scripts/record_iam_oracle.py generate",
        "accounts": sorted(DOCUMENTATION_ACCOUNT_IDS),
        "cases": [_case_to_json(case) for case in cases],
    }
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def parse_cases(text: str) -> list[Case]:
    """Read the text of ``cases.json``, refusing anything this script would not write."""
    assert_scrubbed(text, CASES_NAME)
    try:
        document = _mapping(json.loads(text), CASES_NAME)
    except ValueError as error:
        raise FileFormatError(f"{CASES_NAME} is not valid JSON") from error
    if document.get("format") != FORMAT_VERSION:
        raise FileFormatError(f"{CASES_NAME} is not in format {FORMAT_VERSION}")
    return cases_from_items(_items(document.get("cases"), f"{CASES_NAME} cases"), hashed=True)


def load_cases(path: Path) -> list[Case]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise FileFormatError(f"{CASES_NAME} cannot be read; run generate first") from error
    return parse_cases(text)


def _verdict_to_json(verdict: Verdict, name_key: str) -> dict[str, object]:
    body: dict[str, object] = {name_key: verdict.name, "decision": verdict.decision}
    if verdict.missing_context:
        body["missing_context"] = list(verdict.missing_context)
    if verdict.matched:
        body["matched"] = list(verdict.matched)
    if verdict.boundary_allows is not None:
        body["boundary_allows"] = verdict.boundary_allows
    if verdict.organizations_allow is not None:
        body["organizations_allow"] = verdict.organizations_allow
    if verdict.details:
        body["details"] = dict(verdict.details)
    return body


_VERDICT_KEYS: Final = (
    "decision",
    "missing_context",
    "matched",
    "boundary_allows",
    "organizations_allow",
    "details",
)


def _flag(value: object, where: str) -> bool | None:
    if value is not None and not isinstance(value, bool):
        raise FileFormatError(f"{where} is not a Boolean")
    return value


def _verdict_from_json(raw: dict[str, object], name_key: str, where: str) -> Verdict:
    decision = _text(raw.get("decision"), f"{where} decision")
    if decision not in DECISIONS:
        raise FileFormatError(f"{where} holds a decision the simulator does not have")
    details = _mapping(raw.get("details", {}), f"{where} details")
    return Verdict(
        name=_text(raw.get(name_key), f"{where} {name_key}"),
        decision=decision,
        missing_context=_texts(raw.get("missing_context", []), f"{where} missing_context"),
        matched=_texts(raw.get("matched", []), f"{where} matched"),
        boundary_allows=_flag(raw.get("boundary_allows"), f"{where} boundary_allows"),
        organizations_allow=_flag(raw.get("organizations_allow"), f"{where} organizations_allow"),
        details=tuple((key, _text(value, f"{where} details")) for key, value in details.items()),
    )


def _outcome_to_json(outcome: Outcome) -> dict[str, object]:
    body: dict[str, object] = {
        "id": outcome.case_id,
        "hash": outcome.digest,
        "outcome": outcome.kind,
    }
    if outcome.kind == REJECTED:
        body["error_code"] = outcome.error_code
        body["error_message"] = outcome.error_message
        return body
    answers: list[dict[str, object]] = []
    for answer in outcome.answers:
        entry = _verdict_to_json(answer.verdict, "action")
        if answer.template is not None:
            entry["template"] = answer.template
        entry["resources"] = [_verdict_to_json(item, "resource") for item in answer.resources]
        answers.append(entry)
    body["answers"] = answers
    return body


def _outcome_from_json(value: object, where: str) -> Outcome:
    raw = _mapping(value, where)
    case_id = _text(raw.get("id"), f"{where} id")
    digest = _text(raw.get("hash"), f"{where} hash")
    kind = _text(raw.get("outcome"), f"{where} outcome")
    if kind == REJECTED:
        _only_keys(raw, ("id", "hash", "outcome", "error_code", "error_message"), where)
        return Outcome(
            case_id=case_id,
            digest=digest,
            kind=REJECTED,
            error_code=_text(raw.get("error_code"), f"{where} error_code"),
            error_message=_optional_text(raw.get("error_message"), f"{where} error_message"),
        )
    if kind != EVALUATED:
        raise FileFormatError(f"{where} has an outcome that is neither evaluated nor rejected")
    _only_keys(raw, ("id", "hash", "outcome", "answers"), where)
    answers: list[ActionAnswer] = []
    for item in _items(raw.get("answers"), f"{where} answers"):
        entry = _mapping(item, f"{where} answer")
        _only_keys(entry, ("action", "template", "resources", *_VERDICT_KEYS), f"{where} answer")
        specifics: list[Verdict] = []
        for specific in _items(entry.get("resources"), f"{where} resources"):
            inner = _mapping(specific, f"{where} resource answer")
            _only_keys(inner, ("resource", *_VERDICT_KEYS), f"{where} resource answer")
            specifics.append(_verdict_from_json(inner, "resource", f"{where} resource answer"))
        answers.append(
            ActionAnswer(
                verdict=_verdict_from_json(entry, "action", f"{where} answer"),
                template=_optional_text(entry.get("template"), f"{where} template"),
                resources=tuple(specifics),
            )
        )
    return Outcome(case_id=case_id, digest=digest, kind=EVALUATED, answers=tuple(answers))


def render_recorded(outcomes: Sequence[Outcome], recorded_on: str) -> str:
    """The exact text of ``recorded.json``: one line per case, so a diff reads case by case."""
    rows = [json.dumps(_outcome_to_json(outcome), ensure_ascii=True) for outcome in outcomes]
    lines = [
        "{",
        f' "format": {FORMAT_VERSION},',
        ' "source": "aws iam simulate-custom-policy",',
        f' "recorded_on": {json.dumps(recorded_on)},',
        ' "results": [',
        ",\n".join(f"  {row}" for row in rows),
        " ]",
        "}",
    ]
    return "\n".join(line for line in lines if line) + "\n"


def parse_recorded(text: str) -> tuple[list[Outcome], str]:
    """Read the text of ``recorded.json``: the outcomes and the day they were recorded."""
    assert_scrubbed(text, RECORDED_NAME)
    try:
        document = _mapping(json.loads(text), RECORDED_NAME)
    except ValueError as error:
        raise FileFormatError(f"{RECORDED_NAME} is not valid JSON") from error
    if document.get("format") != FORMAT_VERSION:
        raise FileFormatError(f"{RECORDED_NAME} is not in format {FORMAT_VERSION}")
    results = _items(document.get("results"), f"{RECORDED_NAME} results")
    outcomes = [_outcome_from_json(item, f"result {index}") for index, item in enumerate(results)]
    return outcomes, _text(document.get("recorded_on"), f"{RECORDED_NAME} recorded_on")


def load_recorded(path: Path) -> tuple[list[Outcome], str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise FileFormatError(f"{RECORDED_NAME} cannot be read") from error
    return parse_recorded(text)


def _write_atomically(path: Path, text: str) -> None:
    """Replace ``path`` in one step, so a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    with partial.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(partial, path)


def write_cases(path: Path, cases: Sequence[Case]) -> None:
    text = render_cases(cases)
    assert_scrubbed(text, CASES_NAME)
    _write_atomically(path, text)


def write_recorded(path: Path, outcomes: Sequence[Outcome], recorded_on: str) -> None:
    """THE ONLY WRITER of ``recorded.json``; the scrubber runs on the exact text first."""
    text = render_recorded(outcomes, recorded_on)
    assert_scrubbed(text, RECORDED_NAME)
    _write_atomically(path, text)


# --------------------------------------------------------------------------
# The AWS CLI


SIMULATE: Final = ("iam", "simulate-custom-policy")
WHO_AM_I: Final = ("sts", "get-caller-identity")
_ALLOWED_OPERATIONS: Final = (WHO_AM_I, SIMULATE)
# Letters, digits and a few marks; no leading hyphen, no space, no path or
# shell character. A profile with another name has to be renamed first.
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+=-]{0,127}")


def aws_command(
    service: str, operation: str, profile: str, cli_input: str | None = None
) -> list[str]:
    """THE ALLOWLIST: build the argument list for one AWS CLI call.

    Only ``sts get-caller-identity`` (without input) and
    ``iam simulate-custom-policy`` (with its input as one JSON object) can be
    built. Anything else raises :class:`OperationNotAllowedError`, and so does a
    profile name that is not a plain name. The result is an argument list for
    ``subprocess``; no part of it is ever given to a shell.
    """
    if (service, operation) not in _ALLOWED_OPERATIONS:
        raise OperationNotAllowedError("only two AWS CLI operations may be run by this script")
    if _PROFILE_NAME.fullmatch(profile) is None:
        raise OperationNotAllowedError(
            "the profile name may hold letters, digits and _ . @ + = - only, "
            "and must start with a letter or a digit"
        )
    command = ["aws", service, operation, "--profile", profile, "--output", "json", "--no-paginate"]
    if (service, operation) == SIMULATE:
        # A value that starts with a brace is taken as JSON text, never as a file or URL
        if cli_input is None or not cli_input.startswith("{"):
            raise OperationNotAllowedError("the simulator input must be one JSON object")
        command += ["--cli-input-json", cli_input]
    elif cli_input is not None:
        raise OperationNotAllowedError("sts get-caller-identity takes no input")
    return command


# THE ALLOWLIST FOR THE ENVIRONMENT: the only variables of this process that the
# child process sees. Everything else is left out without being named: keys and
# tokens in any form, another profile, a web identity or container credential,
# a legacy credential or boto file, a proxy, a certificate bundle, an endpoint,
# and whatever a later version of the CLI learns to read. The profile on the
# command line is then the only source of credentials, and the request goes to
# AWS directly. A run behind a proxy that the CLI has to be told about is not
# supported.
_PASSED_ENVIRONMENT: Final = (
    # Where the aws executable is, and what a profile's credential_process runs
    "PATH",
    # Where ~/.aws is
    "HOME",
    "USERPROFILE",
    # Where the profile named on the command line is defined, when that is not
    # ~/.aws. They choose files, not credentials: the profile is still the one
    # on the command line.
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    # Which of AWS's own regions answers, where the profile does not say. A
    # region is no credential, and the CLI takes none that is not a host label.
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    # The character encoding of what the CLI reads and writes
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    # Where the runtime of the CLI unpacks itself
    "TMPDIR",
    "TEMP",
    "TMP",
    # Windows starts no process and opens no socket without these
    "SYSTEMROOT",
    "PATHEXT",
)
# One attempt per process, so that the call cap counts every request this
# script causes; errors as JSON where the CLI supports it; nothing interactive;
# no instance credentials; and AWS's own endpoints, whatever a profile or the
# environment configures, so that an answer cannot come from an emulator.
_FORCED_ENVIRONMENT: Final = {
    "AWS_MAX_ATTEMPTS": "1",
    "AWS_CLI_ERROR_FORMAT": "json",
    "AWS_PAGER": "",
    "AWS_CLI_AUTO_PROMPT": "off",
    "AWS_EC2_METADATA_DISABLED": "true",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
}
_CALL_TIMEOUT_SECONDS: Final = 120
_BACKOFF_BASE_SECONDS: Final = 2.0
_BACKOFF_CAP_SECONDS: Final = 60.0
_PAUSE_SECONDS: Final = 0.2


if sys.platform == "win32":
    # A process started with this flag has no console
    _NO_CONSOLE: Final = subprocess.CREATE_NO_WINDOW
else:
    _NO_CONSOLE: Final = 0


def child_environment() -> dict[str, str]:
    """The environment of the ``aws`` process: the allowlisted names, then the forced ones."""
    environment = {name: os.environ[name] for name in _PASSED_ENVIRONMENT if name in os.environ}
    environment.update(_FORCED_ENVIRONMENT)
    return environment


def environment_note() -> str:
    """Why a call that fails here can work in the user's own shell, for a failure message.

    The child process sees the allowlisted variables only and has no terminal.
    A profile that needs anything else (a proxy, a certificate bundle, a login
    cache in another place, a prompt) fails in this script and works when the
    same ``aws`` command is typed by hand, so a message that sends the user to
    try the command has to say what differs. It names variables, never values.
    """
    passed = ", ".join(_PASSED_ENVIRONMENT)
    forced = ", ".join(_FORCED_ENVIRONMENT)
    return (
        "This script runs the aws CLI with a minimal environment and without a terminal. Of "
        f"the variables of your shell the CLI gets only these: {passed}. The script sets "
        f"these itself: {forced}. Nothing else reaches the CLI: no proxy setting, no "
        "certificate bundle, no other place for the login cache, no other AWS_ variable. "
        "The same aws command can therefore work in your shell and fail here; to see the "
        "error this script got, run the command with only those variables set"
    )


THROTTLED: Final = "throttled"
SERVER: Final = "server"
# The request did not reach AWS, or its answer did not come back
CONNECTION: Final = "connection"
EXPIRED: Final = "expired"
REFUSED: Final = "refused"
INVALID: Final = "invalid"
UNEVALUABLE: Final = "unevaluable"
UNKNOWN: Final = "unknown"

_THROTTLING_CODES: Final = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "RequestThrottled",
        "RequestThrottledException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "SlowDown",
        "PriorRequestNotComplete",
    }
)
_SERVER_CODES: Final = frozenset(
    {
        "ServiceFailure",
        "ServiceFailureException",
        "InternalFailure",
        "InternalError",
        "InternalServerError",
        "InternalServerException",
        "ServiceUnavailable",
        "ServiceUnavailableException",
        "RequestTimeout",
        "RequestTimeoutException",
    }
)
# What the CLI calls a request that did not reach AWS or got no answer: the
# names of its own exceptions, and the two codes this script gives a failure
# that came without one.
CLI_TIMEOUT: Final = "CliTimeout"
CLI_CONNECTION: Final = "CliConnection"
_CONNECTION_CODES: Final = frozenset(
    {
        "ConnectTimeoutError",
        "ReadTimeoutError",
        "EndpointConnectionError",
        "ConnectionClosedError",
        "ProxyConnectionError",
        "ResponseStreamingError",
        CLI_TIMEOUT,
        CLI_CONNECTION,
    }
)
# How the CLI words such a failure when it gives no code, in lower case. The
# first six are the messages of the exceptions above. The rest is what the
# operating system or the TLS layer says when a connection breaks, which the
# CLI passes on inside "An HTTP Client raised an unhandled exception" and "SSL
# validation failed". A certificate that does not verify is not among them:
# waiting does not fix it.
_CONNECTION_PHRASES: Final = (
    "could not connect to the endpoint url",
    "connect timeout on endpoint url",
    "read timeout on endpoint url",
    "connection was closed before we received a valid response",
    "failed to connect to proxy url",
    "an error occurred while reading from response stream",
    "connection reset",
    "connection aborted",
    "connection refused",
    "connection broken",
    "remote end closed connection",
    "broken pipe",
    "network is unreachable",
    "no route to host",
    "temporary failure in name resolution",
    "name or service not known",
    "nodename nor servname provided",
    "eof occurred in violation of protocol",
)
_EXPIRED_CODES: Final = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
        "TokenRefreshRequired",
        "UnauthorizedSSOTokenError",
        "SSOTokenLoadError",
    }
)
_REFUSED_CODES: Final = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "SignatureDoesNotMatch",
        "AuthFailure",
        "MissingAuthenticationToken",
        "IncompleteSignature",
        "InvalidAccessKeyId",
        "NoCredentials",
        "NoCredentialsError",
        "PartialCredentialsError",
        "ProfileNotFound",
        "OptInRequired",
    }
)
# What the simulator answers when it will not take the request as written. The
# API reference lists InvalidInput; the next two are what IAM uses elsewhere
# for a policy it cannot read and for a parameter outside its limits, and the
# last is the CLI itself refusing a parameter before it sends anything.
_INVALID_CODES: Final = frozenset(
    {"InvalidInput", "MalformedPolicyDocument", "ValidationError", "ParamValidation"}
)
# "The request failed because a provided policy could not be successfully
# evaluated" (HTTP 500). It is an answer about the policy, so it is retried
# once and then recorded.
_UNEVALUABLE_CODES: Final = frozenset({"PolicyEvaluation"})

_ERROR_LINE = re.compile(
    r"An error occurred \(([A-Za-z0-9._]+)\)"
    r"(?: when calling the [A-Za-z0-9]+ operation)?(?: \([^)]*\))?: ?(.*)",
    re.DOTALL,
)
_SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9._]{1,63}")


@dataclass(frozen=True)
class Failure:
    """Why one CLI call failed. ``message`` is raw CLI text and is never printed."""

    kind: str
    code: str | None
    message: str | None

    def shown(self) -> str:
        """The error code if it is one, in a form that is safe to print."""
        if self.code is None or _SAFE_CODE.fullmatch(self.code) is None:
            return "an error without a recognizable code"
        if identifying_marks(self.code):
            return "an error whose code was withheld"
        return f"error code {self.code}"


def _error_parts(stderr: str) -> tuple[str | None, str | None]:
    """The error code and message in what the CLI wrote, in any of its formats."""
    text = stderr.strip()
    opening, closing = text.find("{"), text.rfind("}")
    if 0 <= opening < closing:
        # The JSON error format, possibly after a warning the CLI printed first
        try:
            parsed: object = json.loads(text[opening : closing + 1])
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code, message = parsed.get("Code"), parsed.get("Message")
            if isinstance(code, str):
                return code, message if isinstance(message, str) else None
    match = _ERROR_LINE.search(text)
    if match is not None:
        message = match.group(2).split("\n\nAdditional error details", 1)[0].strip()
        return match.group(1), message
    return None, text or None


def classify_failure(stderr: str) -> Failure:
    """Sort a failed CLI call into what to do about it."""
    code, message = _error_parts(stderr)
    if code is not None:
        for kind, codes in (
            (THROTTLED, _THROTTLING_CODES),
            (SERVER, _SERVER_CODES),
            (CONNECTION, _CONNECTION_CODES),
            (EXPIRED, _EXPIRED_CODES),
            (REFUSED, _REFUSED_CODES),
            (INVALID, _INVALID_CODES),
            (UNEVALUABLE, _UNEVALUABLE_CODES),
        ):
            if code in codes:
                return Failure(kind, code, message)
    lowered = (message or "").lower()
    if code is None and lowered.startswith("parameter validation failed"):
        return Failure(INVALID, "ParamValidation", message)
    # Before anything else is read into the text: a connection failure names the
    # URL it could not reach, and the URL the CLI fetches SSO role credentials
    # from holds the word "credentials". The CLI may also report one under a
    # code of its own that is not listed above.
    if any(phrase in lowered for phrase in _CONNECTION_PHRASES):
        return Failure(CONNECTION, CLI_CONNECTION, message)
    if code is not None:
        return Failure(UNKNOWN, code, message)
    if "expired" in lowered or ("sso" in lowered and "login" in lowered):
        return Failure(EXPIRED, None, message)
    if "credentials" in lowered or "could not be found" in lowered:
        return Failure(REFUSED, None, message)
    if "could not connect" in lowered:
        return Failure(CONNECTION, CLI_CONNECTION, message)
    if "timed out" in lowered or "timeout" in lowered:
        return Failure(CONNECTION, CLI_TIMEOUT, message)
    return Failure(UNKNOWN, None, message)


def _stored_message(message: str | None, case: Case) -> str:
    """The error message of a refused request as it is recorded.

    That is the message itself when all of it has a form the allowlist for
    text knows, and a placeholder otherwise. The whole message is judged and
    scrubbed before anything else is done with it: it is never shortened first,
    which could cut an identifier down to something that passes.
    """
    text = " ".join((message or "").split())
    if identifying_marks(text) or not _message_may_be_stored(text, case):
        return WITHHELD_MESSAGE
    return text


@dataclass(frozen=True)
class _Finished:
    """One CLI call: its standard output on success, or why it failed."""

    stdout: bytes
    failure: Failure | None


class AwsCli:
    """Runs the two allowed AWS CLI operations for one profile, under a call cap."""

    def __init__(
        self,
        profile: str,
        *,
        max_calls: int = MAX_AWS_CALLS,
        sleep: Callable[[float], None] | None = None,
        jitter: Callable[[], float] | None = None,
    ) -> None:
        # Fails here, before any process, when the profile name is not a plain name
        aws_command(*WHO_AM_I, profile)
        self._profile = profile
        self._max_calls = min(max_calls, MAX_AWS_CALLS)
        self._sleep = time.sleep if sleep is None else sleep
        self._jitter = random.random if jitter is None else jitter
        self.calls = 0
        self.retries = 0

    @property
    def max_calls(self) -> int:
        return self._max_calls

    def _run(self, operation: tuple[str, str], cli_input: str | None) -> _Finished:
        """THE ONLY PLACE a process is started. The command comes from ``aws_command``."""
        command = aws_command(operation[0], operation[1], self._profile, cli_input)
        if self.calls >= self._max_calls:
            raise CallCapError(f"the cap of {self._max_calls} AWS CLI calls for this run is used")
        self.calls += 1
        # The answer to the preflight names the caller; send it to the null device
        keep_output = operation == SIMULATE
        try:
            # An argument list from aws_command and no shell. The child gets no
            # standard input and, in a session (on Windows: without a console) of
            # its own, no terminal either: the CLI opens the terminal directly
            # to ask for an MFA code, and must find none.
            finished = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE if keep_output else subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=child_environment(),
                start_new_session=sys.platform != "win32",
                creationflags=_NO_CONSOLE,
                timeout=_CALL_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _Finished(b"", Failure(CONNECTION, CLI_TIMEOUT, None))
        except OSError as error:
            raise AwsRefusedError("the aws executable could not be started from PATH") from error
        if finished.returncode == 0:
            return _Finished(finished.stdout or b"", None)
        return _Finished(b"", classify_failure(finished.stderr.decode("utf-8", "replace")))

    def _run_with_retries(self, operation: tuple[str, str], cli_input: str | None) -> _Finished:
        """Run one call, retrying what waiting can fix, with backoff and jitter.

        That is throttling, a server error, and a connection failure or timeout
        of the CLI, ``MAX_RETRIES`` times each call, and a policy AWS could not
        evaluate once. Nothing else is retried.
        """
        attempt = 0
        while True:
            finished = self._run(operation, cli_input)
            failure = finished.failure
            if failure is None:
                return finished
            if failure.kind in (THROTTLED, SERVER, CONNECTION):
                allowed = MAX_RETRIES
            elif failure.kind == UNEVALUABLE:
                allowed = 1
            else:
                allowed = 0
            if attempt >= allowed:
                return finished
            delay = min(_BACKOFF_CAP_SECONDS, _BACKOFF_BASE_SECONDS * 2**attempt)
            self._sleep(delay * (0.5 + self._jitter()))
            attempt += 1
            self.retries += 1

    @staticmethod
    def _give_up(failure: Failure, doing: str) -> OracleError:
        # A session the CLI cannot find, an endpoint it cannot reach and a call it
        # refuses are also what the stripped environment of the child looks like
        # from here, so each of these messages says what the child was given
        if failure.kind == EXPIRED:
            return SessionExpiredError(
                f"the AWS session of this profile has expired ({failure.shown()}) while {doing}. "
                f"If signing in again does not help: {environment_note()}"
            )
        if failure.kind in (THROTTLED, SERVER):
            return RetriesExhaustedError(
                f"AWS kept failing after {MAX_RETRIES} retries ({failure.shown()}) while {doing}"
            )
        if failure.kind == CONNECTION:
            return RetriesExhaustedError(
                f"AWS could not be reached in {MAX_RETRIES} retries ({failure.shown()}) while "
                f"{doing}; every answer received so far is on file, rerun to continue. "
                f"If the network is up: {environment_note()}"
            )
        return AwsRefusedError(
            f"AWS or the CLI refused the call ({failure.shown()}) while {doing}. The full error "
            f"is not shown because it can name the caller. {environment_note()}"
        )

    def preflight(self) -> None:
        """Prove that the profile's credentials work. Nothing of the answer is kept."""
        finished = self._run_with_retries(WHO_AM_I, None)
        if finished.failure is not None:
            raise self._give_up(finished.failure, "checking the credentials")

    def simulate(self, case: Case) -> Outcome:
        """Ask the simulator about one case. A request AWS will not take is an outcome too."""
        finished = self._run_with_retries(SIMULATE, case.payload())
        failure = finished.failure
        if failure is None:
            answers = parse_simulation(case, finished.stdout)
            return Outcome(case.id, case.digest(), EVALUATED, answers=answers)
        if failure.kind in (INVALID, UNEVALUABLE) and failure.code is not None:
            return Outcome(
                case.id,
                case.digest(),
                REJECTED,
                error_code=failure.code,
                error_message=_stored_message(failure.message, case),
            )
        raise self._give_up(failure, f"simulating {case.id}")


# --------------------------------------------------------------------------
# The simulator's answer


def _answer_mapping(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise UnexpectedAnswerError(f"the simulator's answer has no object at {where}")
    return value


def _answer_list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _answer_text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise UnexpectedAnswerError(f"the simulator's answer has no text at {where}")
    return value


def _verdict_from_answer(
    raw: dict[str, object], name: str, decision_key: str, keys: frozenset[str]
) -> Verdict:
    """The decision, which has to be there, and what explains it, where that is there.

    ``name`` is text of the request, never of the answer. ``keys`` are the
    context keys the request names. Text that explains the decision is kept
    where the allowlist for text knows its form and withheld where it does not.
    """
    decision = _answer_text(raw.get(decision_key), decision_key)
    if decision not in DECISIONS:
        raise UnexpectedAnswerError(f"the simulator gave a decision outside {', '.join(DECISIONS)}")
    matched = [
        item.get("SourcePolicyId")
        for item in _answer_list(raw.get("MatchedStatements"))
        if isinstance(item, dict)
    ]
    boundary = raw.get("PermissionsBoundaryDecisionDetail")
    allows = boundary.get("AllowedByPermissionsBoundary") if isinstance(boundary, dict) else None
    organizations = raw.get("OrganizationsDecisionDetail")
    permits = (
        organizations.get("AllowedByOrganizations") if isinstance(organizations, dict) else None
    )
    details = raw.get("EvalDecisionDetails")
    return Verdict(
        name=name,
        decision=decision,
        missing_context=tuple(
            sorted(
                item if item.lower() in keys else WITHHELD_CONTEXT_KEY
                for item in _answer_list(raw.get("MissingContextValues"))
                if isinstance(item, str)
            )
        ),
        matched=tuple(
            item if _POLICY_ID.fullmatch(item) is not None else WITHHELD_POLICY_ID
            for item in matched
            if isinstance(item, str)
        ),
        boundary_allows=allows if isinstance(allows, bool) else None,
        organizations_allow=permits if isinstance(permits, bool) else None,
        details=tuple(
            sorted(
                {
                    (key, value)
                    if key in _DECISION_SOURCES and value in DECISIONS
                    else (WITHHELD_DETAIL, WITHHELD_DETAIL)
                    for key, value in (details.items() if isinstance(details, dict) else ())
                    if isinstance(key, str) and isinstance(value, str)
                }
            )
        ),
    )


def parse_simulation(case: Case, stdout: bytes) -> tuple[ActionAnswer, ...]:
    """Reduce a SimulateCustomPolicy response to the fields the recording keeps.

    Only decisions, the names that were asked about, matched policy ids,
    missing context keys and the boundary and organization flags are taken.
    Everything else in the response is dropped. Of what is taken, the names
    are stored as the request spells them, and every other text only in a
    form the allowlist for text knows; see ``stored_text_problems``.
    """
    try:
        document = _answer_mapping(json.loads(stdout.decode("utf-8")), "the top level")
    except ValueError as error:
        raise UnexpectedAnswerError("the simulator's answer is not JSON") from error
    if document.get("IsTruncated") is True:
        raise UnexpectedAnswerError(
            f"the answer for {case.id} was cut short; the case is too large"
        )
    asked = {action.lower(): action for action in reversed(case.actions)}
    keys = named_context_keys(case)
    answers: list[ActionAnswer] = []
    for item in _answer_list(document.get("EvaluationResults")):
        result = _answer_mapping(item, "EvaluationResults")
        given = _answer_text(result.get("EvalActionName"), "EvalActionName")
        # The name as the case spells it, also where AWS answers in another letter case
        action = given if given in case.actions else asked.get(given.lower())
        if action is None:
            raise UnexpectedAnswerError(
                f"the simulator answered for an action {case.id} did not ask"
            )
        template = result.get("EvalResourceName")
        if isinstance(template, str) and not _template_may_be_stored(template, case):
            template = WITHHELD_TEMPLATE
        specifics: list[Verdict] = []
        for inner in _answer_list(result.get("ResourceSpecificResults")):
            specific = _answer_mapping(inner, "ResourceSpecificResults")
            name = _answer_text(specific.get("EvalResourceName"), "EvalResourceName")
            if name not in case.resources:
                name = WITHHELD_RESOURCE
            specifics.append(_verdict_from_answer(specific, name, "EvalResourceDecision", keys))
        answers.append(
            ActionAnswer(
                verdict=_verdict_from_answer(result, action, "EvalDecision", keys),
                template=template if isinstance(template, str) else None,
                resources=tuple(specifics),
            )
        )
    if not answers:
        raise UnexpectedAnswerError(f"the simulator gave no result for {case.id}")
    return tuple(answers)


# --------------------------------------------------------------------------
# Commands


def say(text: str) -> None:
    """Print one line, unless it holds something that could identify an account."""
    if identifying_marks(text):
        text = "(a line was withheld because it did not pass the scrubber)"
    print(text, flush=True)


def _complain(text: str) -> None:
    if identifying_marks(text):
        text = "(a message was withheld because it did not pass the scrubber)"
    print(f"record_iam_oracle: {text}", file=sys.stderr, flush=True)


def generate(cases_path: Path) -> int:
    """Write ``cases.json`` from the corpus module that sits beside this script."""
    # Imported here and nowhere else: record and check work from cases.json alone
    import iam_oracle_corpus

    cases = cases_from_items(list(iam_oracle_corpus.build_corpus()), hashed=False)
    write_cases(cases_path, cases)
    probes = sum(len(case.probes()) for case in cases)
    say(f"wrote {len(cases)} cases ({probes} probes), one simulator call each")
    for feature in iam_oracle_corpus.FEATURES:
        count = sum(1 for case in cases if feature in case.features)
        say(f"  {feature:<16} {count:>4}")
    return 0


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def record(
    cases_path: Path,
    recorded_path: Path,
    profile: str,
    *,
    limit: int | None = None,
    max_calls: int = MAX_AWS_CALLS,
    sleep: Callable[[float], None] | None = None,
    jitter: Callable[[], float] | None = None,
) -> int:
    """Ask the simulator about every case that has no recorded answer yet.

    ``recorded.json`` is rewritten after every answer. An answer already on
    file is kept as long as its case still has the same content hash, so a
    rerun asks only about what is missing or has changed. An answer for a case
    that has changed or is gone is dropped.
    """
    cases = load_cases(cases_path)
    current = {case.id: case.digest() for case in cases}
    kept: dict[str, Outcome] = {}
    stale = 0
    recorded_on = _today()
    if recorded_path.exists():
        outcomes, recorded_on = load_recorded(recorded_path)
        for outcome in outcomes:
            if current.get(outcome.case_id) == outcome.digest and outcome.case_id not in kept:
                kept[outcome.case_id] = outcome
            else:
                stale += 1
    pending = [case for case in cases if case.id not in kept]
    if limit is not None:
        pending = pending[:limit]
    say(
        f"{len(cases)} cases, {len(kept)} already recorded, {stale} recorded answers out of "
        f"date and dropped, {len(pending)} to ask in this run"
    )
    if not pending:
        if stale:
            # Nothing new was recorded, so the file keeps the day it was recorded on
            write_recorded(recorded_path, [kept[c.id] for c in cases if c.id in kept], recorded_on)
        say("nothing to record")
        return 0

    pause = time.sleep if sleep is None else sleep
    cli = AwsCli(profile, max_calls=max_calls, sleep=pause, jitter=jitter)
    cli.preflight()
    say("the credentials of the profile work")
    for position, case in enumerate(pending, 1):
        outcome = cli.simulate(case)
        kept[case.id] = outcome
        write_recorded(recorded_path, [kept[c.id] for c in cases if c.id in kept], _today())
        answer = (
            f"{len(case.probes())} probes asked"
            if outcome.kind == EVALUATED
            else f"refused by AWS with error code {outcome.error_code}"
        )
        say(
            f"[{position:>4}/{len(pending)}] {case.id}: {answer} "
            f"(calls {cli.calls}/{cli.max_calls}, retries {cli.retries})"
        )
        if position < len(pending):
            pause(_PAUSE_SECONDS)
    left = len(cases) - len(kept)
    say(f"recorded {len(pending)} cases in this run; {left} of {len(cases)} are still missing")
    return 0


def check(cases_path: Path, recorded_path: Path) -> int:
    """Verify both files offline.

    Returns 0 when the recording covers the cases and holds no text from AWS
    that the allowlist for text would not have stored.
    """
    cases = load_cases(cases_path)
    say(f"{CASES_NAME}: {len(cases)} cases, {sum(len(case.probes()) for case in cases)} probes")
    if not recorded_path.exists():
        _complain(f"{RECORDED_NAME} does not exist; run record")
        return 1
    outcomes, recorded_on = load_recorded(recorded_path)
    evaluated = sum(1 for outcome in outcomes if outcome.kind == EVALUATED)
    say(
        f"{RECORDED_NAME}: recorded on {recorded_on}, {evaluated} evaluated, "
        f"{len(outcomes) - evaluated} refused by AWS"
    )
    unanswered = unanswered_probes(cases, outcomes)
    if unanswered:
        say(
            f"{len(unanswered)} probes of evaluated cases have no decision from AWS, "
            f"the first being {unanswered[0]}; tests/test_iam/test_oracle.py names them all"
        )
    foreign = sum(1 for outcome in outcomes if decided_by_organization(outcome))
    if foreign:
        say(
            f"{foreign} cases were denied by a service control policy of the recording "
            "account's organization; those answers say nothing about the policies of the case"
        )
    problems = coverage_problems(cases, outcomes)
    by_id = {case.id: case for case in cases}
    for outcome in outcomes:
        case = by_id.get(outcome.case_id)
        if case is not None and case.digest() == outcome.digest:
            problems += [
                f"{case.id}: the recorded answer holds {problem}"
                for problem in stored_text_problems(case, outcome)
            ]
    for problem in problems[:50]:
        _complain(problem)
    if len(problems) > 50:
        _complain(f"and {len(problems) - 50} more problems")
    if problems:
        return 1
    say(
        "both files pass: every case is recorded, nothing identifies an account, and every "
        "text from AWS has a known form"
    )
    return 0


def _positive(text: str) -> int:
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="record_iam_oracle.py",
        description="Generate, record and check the IAM oracle corpus.",
    )
    files = argparse.ArgumentParser(add_help=False)
    files.add_argument(
        "--cases",
        type=Path,
        default=DEFAULT_FIXTURE_DIR / CASES_NAME,
        help="where cases.json is (default: tests/fixtures/iam_oracle in this repository)",
    )
    answers = argparse.ArgumentParser(add_help=False)
    answers.add_argument(
        "--recorded",
        type=Path,
        default=DEFAULT_FIXTURE_DIR / RECORDED_NAME,
        help="where recorded.json is (default: tests/fixtures/iam_oracle in this repository)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("generate", parents=[files], help="write cases.json; makes no AWS call")
    recording = commands.add_parser(
        "record", parents=[files, answers], help="ask the IAM policy simulator about each case"
    )
    recording.add_argument(
        "--profile",
        required=True,
        help="AWS CLI profile to use; required, with no default and no environment fallback",
    )
    recording.add_argument(
        "--limit", type=_positive, default=None, help="ask about at most this many cases"
    )
    recording.add_argument(
        "--max-calls",
        type=_positive,
        default=MAX_AWS_CALLS,
        help=f"stop after this many AWS CLI calls (never more than {MAX_AWS_CALLS})",
    )
    commands.add_parser(
        "check", parents=[files, answers], help="verify cases.json and recorded.json offline"
    )
    return parser


_EXIT_CODES: Final = (
    (SessionExpiredError, 3),
    (AwsRefusedError, 4),
    (UnexpectedAnswerError, 4),
    (CallCapError, 5),
    (RetriesExhaustedError, 6),
    (ScrubError, 7),
)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "generate":
            return generate(args.cases)
        if args.command == "record":
            return record(
                args.cases, args.recorded, args.profile, limit=args.limit, max_calls=args.max_calls
            )
        return check(args.cases, args.recorded)
    except KeyboardInterrupt:
        _complain("interrupted; every answer received so far is on file, rerun to continue")
        return 130
    except OracleError as error:
        _complain(str(error))
        if isinstance(error, SessionExpiredError):
            _complain("sign in again and rerun the same command; it continues where it stopped")
        for kind, code in _EXIT_CODES:
            if isinstance(error, kind):
                return code
        return 1


if __name__ == "__main__":
    sys.exit(main())

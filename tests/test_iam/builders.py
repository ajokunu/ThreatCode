"""Small builders shared by the IAM tests."""

from __future__ import annotations

import os
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cache
from types import FrameType
from typing import Any

import pytest
from hypothesis import HealthCheck, settings

from threatcode.iam import (
    Certainty,
    Grant,
    OpaquePolicy,
    Policy,
    PolicySet,
    PolicyValue,
    RoleCaller,
    Tri,
    parse_policy,
)

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/agent"
ROLE = RoleCaller(PolicyValue.known(ROLE_ARN))
BUCKET_OBJECT = "arn:aws:s3:::bucket/key"

# Property tests are deterministic and write nothing to disk, so a failure
# reproduces on every run and on every interpreter. For a longer, randomized
# search set THREATCODE_IAM_EXAMPLES to the number of examples per property:
#
#     THREATCODE_IAM_EXAMPLES=5000 pytest tests/test_iam
_SOAK = os.environ.get("THREATCODE_IAM_EXAMPLES", "")
PROPERTY = settings(
    max_examples=int(_SOAK) if _SOAK else 200,
    deadline=None,
    database=None,
    derandomize=not _SOAK,
    # Timing says nothing about correctness and would make a busy machine fail
    suppress_health_check=[HealthCheck.too_slow],
)

# A test whose subject is a work limit must not rely on that limit to end. Such a
# test runs its subject inside ``deadline`` and carries ``needs_a_deadline``, so
# that where the guard cannot be armed the test does not run unguarded.
needs_a_deadline = pytest.mark.skipif(
    not hasattr(signal, "SIGALRM"), reason="the guard against a runaway test needs SIGALRM"
)


class _Overdue(BaseException):
    """Raised inside a guarded block by the alarm; no ``except Exception`` swallows it."""


@contextmanager
def deadline(seconds: float = 5.0) -> Iterator[None]:
    """Fail the enclosed block once it has run for ``seconds``, instead of waiting for it.

    The limit is a ceiling for a block that should take milliseconds, wide
    enough for a busy machine. It is not a timing assertion: what a test
    asserts about cost is a count of steps, which does not depend on the
    machine.
    """

    def overdue(signum: int, frame: FrameType | None) -> None:
        raise _Overdue

    previous = signal.signal(signal.SIGALRM, overdue)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    except _Overdue:
        pytest.fail(
            f"still running after {seconds} seconds: the work of this call is not bounded",
            pytrace=False,
        )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


DEFINITE = Certainty.DEFINITE
CONDITIONAL = Certainty.CONDITIONAL
UNKNOWN = Certainty.UNKNOWN
RANK: dict[Certainty | None, int] = {None: -1, UNKNOWN: 0, CONDITIONAL: 1, DEFINITE: 2}


def statement(effect: str, action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    """A statement mapping; pass resource=None to leave the element out."""
    body: dict[str, Any] = {"Effect": effect, "Action": action}
    if resource is not None:
        body["Resource"] = resource
    body.update(extra)
    return body


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return statement("Allow", action, resource, **extra)


def deny(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return statement("Deny", action, resource, **extra)


def document(*statements: dict[str, Any], version: str | None = "2012-10-17") -> dict[str, Any]:
    body: dict[str, Any] = {"Statement": list(statements)}
    if version is not None:
        body["Version"] = version
    return body


def policy(*statements: dict[str, Any], source: str = "inline", **kwargs: Any) -> Policy:
    """A parsed policy of the given statements; without any, an empty policy built by hand.

    AWS refuses a document without statements and so does the parser, but the
    evaluator still has to answer for a ``Policy`` that holds none.
    """
    if not statements:
        return Policy(statements=(), version=kwargs.get("version", "2012-10-17"), source=source)
    return parse_policy(document(*statements, **kwargs), source=source)


def role(
    *statements: dict[str, Any],
    boundary: Policy | OpaquePolicy | None = None,
    extra: tuple[Policy | OpaquePolicy, ...] = (),
) -> PolicySet:
    """A role with one inline identity policy made of the given statements."""
    identity = ((policy(*statements),) if statements else ()) + extra
    return PolicySet(identity=identity, boundary=boundary, caller=ROLE)


def certainties(found: tuple[Grant, ...]) -> list[Certainty]:
    return [grant.certainty for grant in found]


def reference_match(
    pattern: str,
    text: str,
    *,
    narrow: bool = False,
    deny: bool = False,
    resource_part: bool = False,
) -> bool:
    """The ARN wildcard rule, written as plain recursion over characters.

    A second, deliberately naive implementation that the property tests compare
    the matcher with. It only takes fully known text.

    Without ``narrow`` both wildcards match any character: the rule of the
    ``Resource`` element of an Allow statement, and the widest reading of
    every other pattern. With ``narrow`` it is the narrowest reading: of a
    ``NotResource`` pattern, a wildcard matches a colon only when no colon
    follows it in the pattern; of the ``Resource`` pattern of a Deny statement
    (``deny``), only a ``*`` that ends the pattern does. Those are the
    crossings the recording proves for each place.

    ``resource_part`` with ``narrow`` is the reading in between that the
    recording does not rule out for a ``NotResource`` pattern: a wildcard also
    matches a colon after the fifth colon of the pattern.
    """
    last_colon = pattern.rfind(":")
    last = len(pattern) - 1
    wildcards: list[tuple[str, bool]] = []
    colons = 0
    for index, char in enumerate(pattern):
        if char == ":":
            colons += 1
        if not narrow:
            crosses = True
        elif deny:
            crosses = char == "*" and index == last
        else:
            crosses = index > last_colon or (resource_part and colons >= 5)
        wildcards.append((char, crosses))

    @cache
    def matches(i: int, j: int) -> bool:
        if i == len(wildcards):
            return j == len(text)
        char, crosses = wildcards[i]
        if char == "*":
            if matches(i + 1, j):
                return True
            return j < len(text) and (crosses or text[j] != ":") and matches(i, j + 1)
        if j == len(text):
            return False
        if char == "?":
            return (crosses or text[j] != ":") and matches(i + 1, j + 1)
        return char == text[j] and matches(i + 1, j + 1)

    return matches(0, 0)


def reference_exclusion_match(pattern: str, text: str) -> Tri:
    """What a ``NotResource`` pattern says about a text: both readings, or neither, or one."""
    if reference_match(pattern, text, narrow=True):
        return Tri.YES
    return Tri.MAYBE if reference_match(pattern, text) else Tri.NO


def reference_deny_match(pattern: str, text: str) -> Tri:
    """The same for the ``Resource`` pattern of a Deny statement."""
    if reference_match(pattern, text, narrow=True, deny=True):
        return Tri.YES
    return Tri.MAYBE if reference_match(pattern, text) else Tri.NO


def reference_action_match(pattern: str, action: str) -> bool:
    """A case-blind glob in which both wildcards match any character."""
    return reference_match(pattern.lower(), action.lower())

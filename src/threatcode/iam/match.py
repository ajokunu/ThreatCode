"""Wildcard matching for IAM actions and ARNs, written without the ``re`` module.

IAM patterns use two wildcards: ``*`` for any run of characters and ``?`` for
any single character. This module answers four kinds of question about them:

- does a pattern match a piece of text (``match_action``, ``match_arn``);
- can two patterns match the same text, and does one match everything the
  other does (``actions_overlap``, ``action_covers``, ``arns_overlap``,
  ``arn_covers``, and ``arn_set_covers`` and ``arn_sets_overlap`` for the
  pattern lists of two statements);
- are two literal strings the same (``texts_equal``);
- what a resource pattern is, as it is written: every resource, a wildcard,
  one resource named by text or by reference, or what lies below one
  (``classify_resource``).

Values may hold unresolved segments (see ``PolicyValue``), so the match
functions answer with a :class:`Tri`. ``YES`` and ``NO`` are proofs that hold
whatever the unresolved text turns out to be; ``MAYBE`` means the known parts
are compatible and the answer depends on the unresolved text. What an
unresolved segment can stand for depends on the side it is on, see
``Unresolved``: in literal text it is text, in a pattern it may be a wildcard
or a policy variable unless it is marked ``literal``. An unresolved segment
proves a match only under a ``*`` that may match any character, or against a
segment with the same non-empty ``ref``; and against that only when one of
the two is ``literal``, or when both are pattern segments at the same place.

How the ARN wildcards treat the colon is decided in exactly one place,
:func:`arn_wildcard_crosses_colon`, from the answers recorded from AWS. In the
``Resource`` element of an Allow statement both wildcards match any character.
Everywhere else (a ``NotResource`` element, and the ``Resource`` element of a
Deny statement) the recording settles some wildcards and leaves the others
open, and there a pattern has two readings, a narrow one and a wide one: the
answer is ``YES`` when it matches under both, ``NO`` when it matches under
neither, and ``MAYBE`` in between, also when all the text is known.

Two points are open, and each is ``MAYBE`` in both directions until a
recording settles it (correct :func:`arn_wildcard_crosses_colon` then, and
nothing else):

1. ``NotResource``, a wildcard in the resource part (after the fifth colon)
   that a colon follows. Two rules fit every recorded case: "a wildcard
   matches a colon only when no colon follows it in the pattern", and the
   same with "or when it stands in the resource part" added. No recorded
   pattern has such a wildcard that must match a colon, so neither is taken:
   ``arn:aws:lambda:us-east-1:123456789012:function:*:prod`` may or may not
   match ``...:function:a:b:prod``. What settles it: that pattern in a
   ``NotResource`` element, under Allow and under Deny, probed with
   ``function:a:prod`` and ``function:a:b:prod``.
2. Deny with a ``Resource`` element, a wildcard that must match a colon and
   is not a ``*`` at the very end of the pattern. The recording shows a Deny
   only where its last ``*`` runs past colons (517 probes of 63 cases, such
   as ``basic-s3-object-deny-wider``). Whether a Deny reads the other
   wildcards like an Allow (any character) or like a ``NotResource`` element
   is not recorded, so a Deny that covers a request only through such a
   wildcard neither removes the request for certain nor leaves it alone for
   certain. What settles it: Deny twins of ``arn-dynamodb-29`` (``us-*`` at
   the end of a segment), ``arn-dynamodb-36`` (``?`` for a colon) and
   ``arn-dynamodb-37`` (``*`` inside a segment), each probed with the ARN the
   Allow form matches.

Work is counted in steps, and every question costs at least one:

- looking at a pair of values costs one step, whatever the outcome and
  however early it is settled;
- every token compiled for a search costs one step;
- every state a search visits costs one step.

Text that both values start or end with is compared as strings and compiled
for neither, so a long literal prefix costs a step, not a step per character.
A search visits each pair of positions at most once, so no pattern can make it
backtrack exponentially. One match may take ``MATCH_STEP_BUDGET`` search
steps, and all matches that share a :class:`StepBudget` may take what it
holds; past either, :class:`MatchLimitError` is raised instead of an answer.
A limit is never reported as ``MAYBE``, because a caller could mistake that
for an ordinary unresolved value.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import TypeAlias

from threatcode.exceptions import ThreatCodeError
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Segment, Unresolved

# Most search steps one match may take. An ordinary pattern needs about one
# step per character of the text between its first and its last wildcard.
MATCH_STEP_BUDGET = 50_000
# Default allowance of a StepBudget, shared by every match of one query.
QUERY_STEP_BUDGET = 1_000_000


class MatchLimitError(ThreatCodeError):
    """Raised when a match exceeds the length cap or a step budget."""


class Tri(IntEnum):
    """A three-valued answer.

    The order ``NO < MAYBE < YES`` is meaningful: ``min`` of two answers is
    their AND and ``max`` is their OR.
    """

    NO = 0
    MAYBE = 1
    YES = 2


def any_of(results: Iterable[Tri]) -> Tri:
    """Three-valued OR; ``NO`` for no results."""
    best = Tri.NO
    for result in results:
        if result is Tri.YES:
            return Tri.YES
        best = max(best, result)
    return best


def negate(result: Tri) -> Tri:
    """Three-valued NOT; ``MAYBE`` stays ``MAYBE``."""
    return Tri(Tri.YES - result)


class StepBudget:
    """An allowance of steps shared by a group of matches.

    Pass one budget to every match that belongs to one unit of work (a query,
    a role, a scan). Every comparison takes from it, the ones that are settled
    at a glance included, so the total work a hostile policy can cause is
    bounded by the allowance and not by the size of the policy. When it is
    used up the next comparison raises :class:`MatchLimitError`.
    """

    __slots__ = ("remaining",)

    def __init__(self, steps: int = QUERY_STEP_BUDGET) -> None:
        self.remaining = steps

    def charge(self, steps: int = 1) -> None:
        """Take ``steps`` from the allowance.

        Raises:
            MatchLimitError: if fewer than ``steps`` are left. The allowance is
                then empty, so every later comparison raises as well.
        """
        if steps > self.remaining:
            self.remaining = 0
            raise MatchLimitError("the comparisons of this query need more steps than its budget")
        self.remaining -= steps


def arn_wildcard_crosses_colon(
    not_resource: bool,
    segment: int | None,  # noqa: ARG001 - what open point 1 turns on; see Args
    colon_follows: bool | None,
    *,
    deny: bool = False,
    final_star: bool = False,
) -> bool | None:
    """THE ARN COLON RULE: may a wildcard of an ARN pattern match a colon?

    This is the only place that encodes how ARN wildcards treat ``:``. The rule
    is derived from the answers of the IAM policy simulator recorded in
    ``tests/fixtures/iam_oracle`` (2026-11-20); the case ids below prove each
    clause, and ``tests/test_iam/test_oracle.py`` holds the evaluator to every
    recorded ARN case in both directions.

    1. In the ``Resource`` element of an Allow statement ``*`` and ``?`` match
       any character, the colon included, wherever they stand: the pattern is
       a case-sensitive glob over the whole ARN, and the six ARN segments play
       no part. Across the 163 plain ``arn-*`` cases (1860 probes) and every
       other plain case that is an identity policy, that rule and AWS never
       disagree. What proves it:

       - ``?`` takes the place of a colon between two segments:
         ``arn-dynamodb-36``, ``arn-dynamodb-40``, ``arn-s3-object-39`` (the
         last one in the service segment).
       - ``*`` in the middle of a segment matches across a colon:
         ``arn-dynamodb-37``, ``-38``, ``-39``, ``-41``, ``-42``.
       - a pattern need not have the six segments of an ARN, nor start like
         one: ``arn-s3-object-46``, ``-47``, ``-48`` (``*q1.csv``),
         ``arn-dynamodb-43``, ``-44`` (``arn:aws:dynamodb:*/orders``),
         ``arn-lambda-21``, ``arn-sqs-11``.
       - ``*`` as the last character of a segment matches past the colon, which
         is the one crossing the IAM User Guide spells out:
         ``arn-dynamodb-29`` to ``-33``, ``arn-iam-role-13``,
         ``arn-lambda-19``, ``-20``, ``-23``, ``arn-s3-object-45``,
         ``arn-sqs-10``.

    2. In a ``NotResource`` element the simulator answers by another rule, the
       same under Allow and under Deny. What the recording proves of it: a
       wildcard matches a colon when no colon follows it in the pattern, and
       a wildcard before the resource part that a colon follows does not.

       - it does not cross: ``not-resource-dynamodb-allow-03`` and
         ``-deny-03`` (``arn:aws:dynamodb:us-*:table/orders`` does not match
         a table ARN), ``not-resource-dynamodb-allow-04`` and ``-deny-04``
         (``...us-east-1*123456789012:table/orders`` does not match the ARN
         that the same pattern matches in a ``Resource`` element,
         ``arn-dynamodb-37``).
       - it crosses: ``not-resource-s3-allow-03``, ``-deny-03`` (``*``),
         ``not-resource-s3-allow-07`` (``arn:aws:s3:*``),
         ``not-resource-s3-allow-08`` (``?`` for a colon in the resource
         part, with no colon after it).

       Where a colon follows, nothing is taken as proven. Before the resource
       part the simulator and the documentation disagree: the IAM User Guide
       ("IAM JSON policy elements: NotResource", read 2026-11-20) defines the
       element as one that "explicitly matches every resource except those
       specified", which is the ``Resource`` rule turned around, and for
       ``us-*:table/orders`` its Resource page says that a ``*`` that ends a
       segment "can expand to match beyond the colon boundaries". In the
       resource part no recorded case has such a wildcard that must match a
       colon, and two rules fit the recording: with and without "or when it
       stands in the resource part" (open point 1 of the module docstring).
       The answer is None for both, and a match that needs such a wildcard to
       cross a colon is ``MAYBE``.

    3. In the ``Resource`` element of a Deny statement the recording proves
       one crossing: a ``*`` that is the last character of the pattern matches
       past colons (``basic-s3-object-deny-wider`` and 62 more cases, 517
       probes, ``arn:aws:s3:*`` and the like). No recorded Deny has another
       wildcard that must match a colon. The element, not the effect, picks
       the rule in every case that was recorded, so a Deny is probably read
       like an Allow; but a rule as narrow as that of ``NotResource`` fits
       the recording as well, and a Deny that is read too widely takes a
       request out of MAY that AWS allows (open point 2 of the module
       docstring). The answer is None for every other wildcard, and a match
       that needs one of them to cross a colon is ``MAYBE``.

    Args:
        not_resource: Whether the pattern stands in a ``NotResource`` element.
        segment: Zero-based index of the pattern segment the wildcard is in,
            counted by the colons before it, where 5 or more is the resource
            part; None when unresolved text before it hides the count and
            fewer than five colons are known. No clause looks at it today: it
            is what open point 1 turns on.
        colon_follows: Whether a colon follows the wildcard anywhere in the
            pattern; None when unresolved text that follows may hold one.
        deny: Whether the statement of the pattern is a Deny. It matters for a
            ``Resource`` element only.
        final_star: Whether the wildcard is a ``*`` and the last character of
            the pattern. False for a wildcard inside unresolved text, of which
            that is not known.

    Returns:
        True or False when the rule decides, None when it does not: because
        two readings fit what was recorded, because the recording and the
        documentation disagree, or because it depends on unresolved text. A
        caller that needs a proof of a match then assumes False, and one that
        needs a proof of no match assumes True.

    If a later recording settles more, correct it here; nothing else needs to
    change.
    """
    if not_resource:
        return True if colon_follows is False else None
    if deny:
        return True if final_star else None
    return True


def match_action(
    pattern: PolicyValue | str, action: str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether an ``Action`` pattern matches a concrete action name.

    Matching ignores case, and both wildcards match any character.
    """
    return _matches(_segments(pattern), _segments(action.lower()), _ACTION, _ACTION, budget)


def match_arn(
    pattern: PolicyValue | str,
    arn: PolicyValue | str,
    *,
    not_resource: bool = False,
    deny: bool = False,
    budget: StepBudget | None = None,
) -> Tri:
    """Whether a ``Resource`` pattern matches an ARN.

    ``arn`` is literal text: a ``*`` in it is an asterisk, not a wildcard. It
    may hold unresolved segments, for example the ARN of a resource that the
    same template creates.

    Say where the pattern stands, because the colon rule depends on it. With
    ``not_resource`` it is one of a ``NotResource`` element, and the answer is
    still whether the pattern matches: the caller turns it around. With
    ``deny`` it is one of a Deny statement. In both places a pattern has two
    readings where the colon rule is not settled, see
    :func:`arn_wildcard_crosses_colon`, and a match under one of them only is
    ``MAYBE``, also when all the text is known. Without either it is the
    ``Resource`` pattern of an Allow statement, which has one reading.
    """
    strict, liberal = _narrow(not_resource, deny), _wide(not_resource, deny)
    return _matches(_segments(pattern), _segments(arn), strict, liberal, budget)


def action_covers(
    outer: PolicyValue | str, inner: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """True when ``outer`` provably matches every action that ``inner`` matches.

    False means "not proven", which is not the same as "does not cover".
    """
    return _related(_segments(outer), _ACTION, _segments(inner), _ACTION, _proof_moves, budget)


def actions_overlap(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """False only when no action can match both patterns."""
    left, right = _segments(first), _segments(second)
    return _related(left, _ACTION, right, _ACTION, _meeting_moves, budget)


def arn_covers(
    outer: PolicyValue | str,
    inner: PolicyValue | str,
    *,
    outer_not_resource: bool = False,
    inner_not_resource: bool = False,
    outer_deny: bool = False,
    inner_deny: bool = False,
    budget: StepBudget | None = None,
) -> bool:
    """True when ``outer`` provably matches every ARN that ``inner`` matches.

    False means "not proven", which is not the same as "does not cover". Say
    for each pattern whether it stands in a ``NotResource`` element and
    whether its statement is a Deny: a pattern with two readings is read as
    narrowly as the colon rule allows on the outside and as widely on the
    inside, so that the proof holds under either reading.
    """
    return _related(
        _segments(outer),
        _narrow(outer_not_resource, outer_deny),
        _segments(inner),
        _wide(inner_not_resource, inner_deny),
        _proof_moves,
        budget,
    )


def arns_overlap(
    first: PolicyValue | str,
    second: PolicyValue | str,
    *,
    first_not_resource: bool = False,
    second_not_resource: bool = False,
    budget: StepBudget | None = None,
) -> bool:
    """False only when no ARN can match both patterns, under any reading of either.

    The widest reading of a ``Resource`` pattern is the same in an Allow and
    in a Deny statement, so the effect is not asked for.
    """
    return _related(
        _segments(first),
        _LIBERAL if first_not_resource else _RESOURCE,
        _segments(second),
        _LIBERAL if second_not_resource else _RESOURCE,
        _meeting_moves,
        budget,
    )


def texts_equal(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether two literal strings are the same text; no character is a wildcard."""
    left, right = _segments(first), _segments(second)
    if _is_known(left) and _is_known(right):
        _charge(budget)
        return Tri.YES if left == right else Tri.NO
    if len(left) == len(right):
        # Segment by segment: the same known text and the same named references
        _charge(budget, len(left))
        if _same_text(left, right):
            return Tri.YES
    met = _related(left, _LITERAL, right, _LITERAL, _meeting_moves, budget)
    return Tri.MAYBE if met else Tri.NO


def has_wildcard(pattern: PolicyValue | str) -> bool:
    """True when the known text of a pattern contains ``*`` or ``?``."""
    return _wild(PolicyValue.wrap(pattern).segments)


class ArnSet:
    """The ``Resource`` or ``NotResource`` patterns of one statement, prepared for comparison.

    ``arn_set_covers`` and ``arn_sets_overlap`` answer for two statements what
    ``arn_covers`` and ``arns_overlap`` answer for two patterns, without
    looking at every pair: patterns that are plain text are kept in a set and
    found by lookup, and for the others the plain text they start and end
    with is kept beside them, so that a pair that cannot fit is passed over
    with two string comparisons. Every lookup and every pair passed over
    still costs a step.

    ``not_resource`` says that the patterns are those of a ``NotResource``
    element and ``deny`` that their statement is a Deny; the colon rule reads
    a pattern by both. The set stands for what the patterns match either way;
    turning an exclusion around is the caller's part.
    """

    __slots__ = ("deny", "everything", "globs", "literals", "not_resource")

    def __init__(
        self,
        patterns: Iterable[PolicyValue | str],
        *,
        not_resource: bool = False,
        deny: bool = False,
        budget: StepBudget | None = None,
    ) -> None:
        literals: set[str] = set()
        globs: list[tuple[str, str, PolicyValue]] = []
        everything = False
        for pattern in patterns:
            _charge(budget)
            value = PolicyValue.wrap(pattern)
            first, head, last, tail, whole = _ends(_segments(value), True)
            if whole:
                literals.add(first)
                continue
            globs.append((first[:head], last[len(last) - tail :], value))
            # A pattern made of stars alone matches every ARN, unresolved ones included
            everything = everything or (value.text is not None and not value.text.strip("*"))
        self.literals = frozenset(literals)
        self.globs = tuple(globs)
        self.everything = everything
        self.not_resource = not_resource
        self.deny = deny

    def __len__(self) -> int:
        return len(self.literals) + len(self.globs)


def arn_set_covers(outer: ArnSet, inner: ArnSet, *, budget: StepBudget | None = None) -> bool:
    """True when every pattern of ``inner`` is provably covered by one of ``outer``.

    False means "not proven". An empty ``inner`` is covered by anything.
    """
    _charge(budget)
    if outer.everything:
        return True

    def covers(wide: PolicyValue, narrow: PolicyValue | str) -> bool:
        return arn_covers(
            wide,
            narrow,
            outer_not_resource=outer.not_resource,
            inner_not_resource=inner.not_resource,
            outer_deny=outer.deny,
            inner_deny=inner.deny,
            budget=budget,
        )

    for text in inner.literals:
        _charge(budget, 1 + len(outer.globs))
        if text in outer.literals:
            continue
        if not any(
            text.startswith(head) and text.endswith(tail) and covers(wide, text)
            for head, tail, wide in outer.globs
        ):
            return False
    for head, tail, narrow in inner.globs:
        # Plain text matches itself alone, so it covers no pattern that matches more
        _charge(budget, 1 + len(outer.globs))
        if not any(
            head.startswith(wide_head) and tail.endswith(wide_tail) and covers(wide, narrow)
            for wide_head, wide_tail, wide in outer.globs
        ):
            return False
    return True


def arn_sets_overlap(first: ArnSet, second: ArnSet, *, budget: StepBudget | None = None) -> bool:
    """False only when no ARN can match a pattern of each set."""
    _charge(budget)
    if not first or not second:
        return False
    if first.everything or second.everything:
        return True
    _charge(budget, min(len(first.literals), len(second.literals)))
    if not first.literals.isdisjoint(second.literals):
        return True
    for one, other in ((first, second), (second, first)):
        for head, tail, pattern in one.globs:
            _charge(budget, len(other.literals))
            for text in other.literals:
                if (
                    text.startswith(head)
                    and text.endswith(tail)
                    and arns_overlap(
                        pattern, text, first_not_resource=one.not_resource, budget=budget
                    )
                ):
                    return True
    for head, tail, pattern in first.globs:
        _charge(budget, len(second.globs))
        for other_head, other_tail, counterpart in second.globs:
            if (
                (head.startswith(other_head) or other_head.startswith(head))
                and (tail.endswith(other_tail) or other_tail.endswith(tail))
                and arns_overlap(
                    pattern,
                    counterpart,
                    first_not_resource=first.not_resource,
                    second_not_resource=second.not_resource,
                    budget=budget,
                )
            ):
                return True
    return False


class ScopeKind(str, Enum):
    """What one ``Resource`` pattern is, as it is written; see ``classify_resource``.

    Only ``REFERENCE`` says that a pattern is a reference to a node and nothing
    else. The other two kinds with "reference" in their name say that the
    pattern holds one, among other text.
    """

    # Stars and nothing else: every resource
    EVERYTHING = "everything"
    # A pattern with a wildcard that is not confined to one resource
    GLOB = "glob"
    # Text without a wildcard and without a node reference: one resource, named by text
    LITERAL = "literal"
    # One reference to an attribute of a node, and nothing else
    REFERENCE = "reference"
    # One such reference with text before it, after it or both, and no wildcard:
    # one resource, named by text that is put together from the attribute
    REFERENCE_IN_TEXT = "reference_in_text"
    # One such reference, with or without text before it, followed by ``/`` or
    # ``:`` and a pattern with a wildcard: what lies below one resource
    REFERENCE_SUBRESOURCES = "reference_subresources"
    # Anything that cannot be told
    UNKNOWN = "unknown"


_NO_TEXT = PolicyValue()
_WITH_REFERENCE = (
    ScopeKind.REFERENCE,
    ScopeKind.REFERENCE_IN_TEXT,
    ScopeKind.REFERENCE_SUBRESOURCES,
)
_ONE_RESOURCE = (ScopeKind.LITERAL, *_WITH_REFERENCE)


@dataclass(frozen=True)
class ResourceScope:
    """What one ``Resource`` pattern is: the answer of ``classify_resource``.

    ``reference`` is the ``ref`` of the one node attribute in the pattern, for
    the three kinds that have one, and empty for the others. It says that the
    pattern holds that reference. Whether the pattern is that reference and
    nothing else is said by the kind alone: ``REFERENCE``.

    ``prefix`` and ``suffix`` are the text before and after the reference, in
    the order of the pattern, so that ``prefix``, the reference and ``suffix``
    put together are the pattern again. Both are empty for ``REFERENCE``. For
    ``REFERENCE_IN_TEXT`` at least one of them holds text, and neither holds a
    wildcard. For ``REFERENCE_SUBRESOURCES`` the suffix starts with ``/`` or
    ``:`` and holds a wildcard, as in ``/*``, and the prefix may be empty.
    Either may hold references that are ``literal`` and no node attribute,
    such as the region and the account of an ARN that is put together from
    pseudo parameters, which is why they are values and not strings.

    ``resource`` is the text that names the one resource the pattern is
    confined to, where there is one: the whole pattern for ``LITERAL``,
    ``REFERENCE`` and ``REFERENCE_IN_TEXT``, and the pattern without its
    suffix for ``REFERENCE_SUBRESOURCES``. None for ``EVERYTHING``, ``GLOB``
    and ``UNKNOWN``. Compare it with the ARN of a node to learn whether the
    pattern is about that node; the name of the reference does not say so,
    because ``arn:aws:sqs:us-east-1:111122223333:`` followed by the name of a
    bucket names a queue.

    Raises:
        ValueError: if the fields do not fit the kind as described here.
    """

    kind: ScopeKind
    reference: str = ""
    prefix: PolicyValue = _NO_TEXT
    suffix: PolicyValue = _NO_TEXT
    resource: PolicyValue | None = None

    def __post_init__(self) -> None:
        problem = self._problem()
        if problem:
            raise ValueError(f"a scope of kind {self.kind.value} {problem}")

    def _problem(self) -> str:
        kind = self.kind
        around = bool(self.prefix.segments or self.suffix.segments)
        if (kind in _ONE_RESOURCE) != (self.resource is not None):
            return "names a resource exactly when it is confined to one"
        if kind not in _WITH_REFERENCE:
            return "has no reference and no text around one" if self.reference or around else ""
        if not self.reference:
            return "has to name its reference"
        if _wild(self.prefix.segments):
            return "has no wildcard before its reference"
        if kind is ScopeKind.REFERENCE:
            return "is the reference and nothing else" if around else ""
        if kind is ScopeKind.REFERENCE_IN_TEXT:
            if not around:
                return "has text before or after its reference"
            return "has no wildcard" if _wild(self.suffix.segments) else ""
        if not _below(self.suffix.segments):
            return "has a suffix that starts with / or : and holds a wildcard"
        return ""


def _below(suffix: _Segments) -> bool:
    """Whether the text after a reference is a separator and a pattern with a wildcard."""
    if not suffix or not _wild(suffix):
        return False
    first = suffix[0]
    return isinstance(first, Known) and first.text[0] in "/:"


def classify_resource(pattern: PolicyValue | str) -> ResourceScope:
    """Say what one ``Resource`` pattern is. A pure function of the pattern.

    A node reference is an unresolved segment that is marked ``node`` and
    ``literal`` and has a name: an attribute of a resource of the same
    template, which holds no wildcard. Other ``literal`` references, such as
    the partition, region and account of an ARN that is put together from
    pseudo parameters, count as text without a wildcard.

    - ``EVERYTHING``: the pattern is ``*``, or more stars.
    - ``LITERAL``: no wildcard and no node reference. One resource, named by
      text, with at most ``literal`` references such as the region in it.
    - ``REFERENCE``: the pattern is one node reference and nothing else, not
      even empty text. It names what that attribute holds.
    - ``REFERENCE_IN_TEXT``: one node reference with text before it, after it
      or both, and no wildcard anywhere: ``arn:aws:s3:::`` and the name of a
      bucket, the ARN of a memory and ``/records/1``, the ARN of a bucket and
      ``-backup``. One resource, named by the text as a whole. That resource
      is the node only if the whole text is the ARN of the node, which the
      caller decides from ``ResourceScope.resource``.
    - ``REFERENCE_SUBRESOURCES``: one node reference, text without a wildcard
      before it or none, and after it ``/`` or ``:`` and more, with a wildcard:
      the ARN of a memory and ``/*``. The pattern matches only ARNs that
      start with ``ResourceScope.resource`` and that separator. For most
      services those are the sub-resources of that resource; that they are
      is knowledge about the service and not said here.
    - ``GLOB``: there is a wildcard and the pattern is none of the above.
      That includes a wildcard before a node reference, and one right after
      it with no separator, which also matches resources whose name merely
      starts the same way.
    - ``UNKNOWN``: everything else. A segment that is not ``literal`` may hold
      a wildcard, so nothing can be said about a pattern that has one, and a
      reference without a name is no reference to anything. A pattern with
      two node references or more is ``UNKNOWN`` as well: it is not about one
      node.

    The kind says how a pattern is written and nothing about which resource
    a caller has in mind. A pattern that holds a reference to a node is not
    thereby that node: only ``REFERENCE`` says "this reference and nothing
    else", and even then the caller has to know that the attribute is the ARN
    of the node and not, say, its name.
    """
    value = PolicyValue.wrap(pattern)
    segments = value.segments
    wild = _wild(segments)
    text = value.text
    if text is not None:
        if text and not text.strip("*"):
            return ResourceScope(ScopeKind.EVERYTHING)
        if wild:
            return ResourceScope(ScopeKind.GLOB)
        return ResourceScope(ScopeKind.LITERAL, resource=value)

    nodes: list[tuple[int, Unresolved]] = []
    for index, part in enumerate(segments):
        if isinstance(part, Known):
            continue
        if not part.literal or not part.ref:
            return ResourceScope(ScopeKind.UNKNOWN)
        if part.node:
            nodes.append((index, part))
    if not nodes:
        if wild:
            return ResourceScope(ScopeKind.GLOB)
        return ResourceScope(ScopeKind.LITERAL, resource=value)
    if len(nodes) > 1:
        return ResourceScope(ScopeKind.UNKNOWN)

    position, node = nodes[0]
    reference = node.ref
    before, after = segments[:position], segments[position + 1 :]
    if _wild(before):
        return ResourceScope(ScopeKind.GLOB)
    prefix, suffix = PolicyValue(before), PolicyValue(after)
    if not _wild(after):
        kind = ScopeKind.REFERENCE_IN_TEXT if before or after else ScopeKind.REFERENCE
        return ResourceScope(kind, reference, prefix, suffix, value)
    if _below(after):
        named = PolicyValue(segments[: position + 1])
        return ResourceScope(ScopeKind.REFERENCE_SUBRESOURCES, reference, prefix, suffix, named)
    return ResourceScope(ScopeKind.GLOB)


# A compiled pattern or text is a sequence of tokens: (kind, payload, colon).
#   _CHAR  exactly the character in payload
#   _ONE   any one character; a colon only when colon is True
#   _RUN   any run of characters; colons only when colon is True
#   _SYM   unresolved text; payload says which other _SYM holds text that matches
#          the same ("" when none does, see _symbol), and colon is False when the
#          text is known to match no colon
_Token: TypeAlias = tuple[int, str, bool]
_Moves: TypeAlias = Callable[[Sequence[_Token], Sequence[_Token], int, int], list[tuple[int, int]]]
_Segments: TypeAlias = tuple[Segment, ...]
# What _ends reports: (first, head, last, tail, whole)
_Ends: TypeAlias = tuple[str, int, str, int, bool]

_CHAR, _ONE, _RUN, _SYM = range(4)
_ANY_RUN: _Token = (_RUN, "", True)

# How a value is compiled.
#   _LITERAL       every known character stands for itself
#   _ACTION        an action pattern: compared in lower case, wildcards match any
#                  character
#   _RESOURCE      an ARN pattern of the Resource element of an Allow statement
#   _STRICT        an ARN pattern of a NotResource element, read narrowly: a
#                  wildcard the colon rule does not decide stops at a colon
#   _LIBERAL       the same, read widely: such a wildcard matches a colon
#   _DENY_STRICT   an ARN pattern of the Resource element of a Deny statement,
#   _DENY_LIBERAL  read narrowly and widely in the same way
# The colon rule itself is asked for every wildcard of the five ARN modes.
_LITERAL, _ACTION, _RESOURCE, _STRICT, _LIBERAL, _DENY_STRICT, _DENY_LIBERAL = range(7)
_NOT_RESOURCE_MODES = (_STRICT, _LIBERAL)
_DENY_MODES = (_DENY_STRICT, _DENY_LIBERAL)
_NARROW_MODES = (_STRICT, _DENY_STRICT)
# Where an unresolved segment of an action pattern stands: wildcards mean the same
# everywhere in an action, and an action holds no policy variable
_IN_ACTION = "action"
# Where an unresolved segment of an ARN pattern stands when the colon rule lets a
# wildcard there match a colon whatever follows it: in the Resource pattern of an
# Allow statement
_ANYWHERE = "resource"


def _narrow(not_resource: bool, deny: bool) -> int:
    """The mode that reads an ARN pattern as narrowly as the colon rule allows.

    A ``NotResource`` element is read by its own rule under either effect.
    """
    if not_resource:
        return _STRICT
    return _DENY_STRICT if deny else _RESOURCE


def _wide(not_resource: bool, deny: bool) -> int:
    """The mode that reads an ARN pattern as widely as the colon rule allows."""
    if not_resource:
        return _LIBERAL
    return _DENY_LIBERAL if deny else _RESOURCE


def _charge(budget: StepBudget | None, steps: int = 1) -> None:
    if budget is not None:
        budget.charge(steps)


def _segments(value: PolicyValue | str) -> _Segments:
    """The segments of a value that is within the length cap."""
    if isinstance(value, str):
        size = len(value)
        segments: _Segments = (Known(value),) if value else ()
    else:
        size, segments = value.size, value.segments
    if size > MAX_PATTERN_LENGTH:
        raise MatchLimitError(f"value of size {size} is over the cap of {MAX_PATTERN_LENGTH}")
    return segments


def _wild(segments: _Segments) -> bool:
    return any("*" in part.text or "?" in part.text for part in segments if isinstance(part, Known))


def _is_known(segments: _Segments) -> bool:
    return not segments or (len(segments) == 1 and isinstance(segments[0], Known))


def _same_text(left: _Segments, right: _Segments) -> bool:
    """True when two values of equal length are the same text and the same named references."""
    for one, two in zip(left, right, strict=True):
        if isinstance(one, Known) or isinstance(two, Known):
            if one != two:
                return False
        elif not one.ref or one.ref != two.ref:
            return False
    return True


def _ends(segments: _Segments, pattern: bool, fold: bool = False) -> _Ends:
    """The plain text a value starts with and ends with.

    Plain text is known text in which every character stands for itself: all
    the known text of a literal value, and in a pattern the known text before
    its first wildcard and after its last. The answer is ``(first, head, last,
    tail, whole)``: the first ``head`` characters of ``first`` and the last
    ``tail`` characters of ``last`` are plain. ``whole`` says that the value is
    plain text and nothing else; all of it is then counted as the head.

    With ``fold`` the text is reported in lower case, as actions are compared.

    This looks at the first and the last segment only and scans them with
    string methods, so its cost does not grow with the value in any way that
    matters.
    """
    if not segments:
        return "", 0, "", 0, True
    opening, closing = segments[0], segments[-1]
    first = opening.text if isinstance(opening, Known) else ""
    last = closing.text if isinstance(closing, Known) else ""
    if fold:
        first, last = first.lower(), last.lower()
    head, tail = len(first), len(last)
    if pattern:
        stars, marks = first.find("*"), first.find("?")
        if stars >= 0 or marks >= 0:
            head = min(position for position in (stars, marks) if position >= 0)
        tail = len(last) - 1 - max(last.rfind("*"), last.rfind("?"))
    if len(segments) == 1 and first and head == len(first):
        return first, head, first, 0, True
    return first, head, last, tail, False


def _common(left: _Ends, right: _Ends) -> tuple[int, int] | None:
    """How many plain characters two values share at their start and at their end.

    Plain characters at either end can only pair with each other, in a proof
    as in a meeting, so they are compared here as strings and left out of the
    search. None means that they differ, and then there is no text that both
    values stand for.
    """
    first, head, last, tail, whole = left
    other_first, other_head, other_last, other_tail, other_whole = right
    front = min(head, other_head)
    if front and not first.startswith(other_first[:front]):
        return None
    # Plain text has one supply of characters for both ends
    if whole:
        tail = head - front
    if other_whole:
        other_tail = other_head - front
    back = min(tail, other_tail)
    if back and not last.endswith(other_last[len(other_last) - back :]):
        return None
    return front, back


def _plain_refs(*values: _Segments) -> frozenset[str]:
    """The references that some segment of ``values`` promises to be ``literal``.

    One reference is one text, so the promise holds for every segment that
    carries the reference, in either value of a comparison.
    """
    return frozenset(
        part.ref
        for segments in values
        for part in segments
        if isinstance(part, Unresolved) and part.literal and part.ref
    )


def _symbol(part: Unresolved, mode: int, place: str, plain: frozenset[str]) -> _Token:
    """The token for an unresolved segment.

    The payload is what two tokens must share for one to match all that the
    other stands for. Tokens with an empty payload share nothing.

    Text that is ``literal``, by its own word or by that of another segment
    with its reference (``plain``), stands for itself wherever it is: no
    colon when it holds none, and the same text as every token of that
    reference. Its payload is ``=`` and the reference.

    Text that is not ``literal`` may hold a wildcard or a policy variable.
    In literal text that changes nothing about the text, but nothing follows
    from the reference: a pattern that holds ``${aws:username}`` does not
    match those characters, so the token shares nothing with a pattern. In a
    pattern the segment matches text of any shape. Between two patterns it
    matches the same texts in both when the wildcards and variables it may
    hold mean the same in both. That is certain when the segment is at the
    same ``place``: anywhere in an action; anywhere in the ``Resource``
    pattern of an Allow statement, where the colon rule lets every wildcard
    match everything; and in a pattern with two readings (a ``NotResource``
    pattern, the ``Resource`` pattern of a Deny statement) in a pattern of
    the same kind, in the same ARN segment and followed alike, see
    ``_place``. Text in a pattern with one reading and the same text in a
    pattern with two is not at the same place. The payload is the place and
    the reference; no place starts with ``=`` or holds the separator, so no
    two kinds of payload can be taken for each other whatever a reference is
    called.
    """
    if part.literal or part.ref in plain:
        return (_SYM, f"={part.ref}" if part.ref else "", part.colons != 0)
    if mode == _LITERAL:
        return (_SYM, "", part.colons != 0)
    if mode == _ACTION:
        place = _IN_ACTION
    return (_SYM, f"{place}\0{part.ref}" if place and part.ref else "", True)


def _place(
    mode: int,
    segments: _Segments,
    position: int,
    colons: int,
    hidden: bool,
    follows: bool | None,
) -> str:
    """Where in an ARN pattern the unresolved segment at ``position`` stands.

    Empty when that is not known. Two segments with the same place give the
    wildcards inside them the same reach, whichever way the colon rule is
    read: the place names everything the rule looks at. That is the element
    and the effect the pattern is read by, the segment, whether the text ends
    the pattern, which says whether a wildcard that ends the text ends the
    pattern, and whether a colon follows, which is what ``follows`` says of
    the pattern after the segment.
    """
    not_resource, deny = mode in _NOT_RESOURCE_MODES, mode in _DENY_MODES
    segment = None if hidden and colons < 5 else colons
    # A wildcard inside the text may have a colon of that text after it, and
    # may or may not be the last character
    if arn_wildcard_crosses_colon(not_resource, segment, None, deny=deny):
        return _ANYWHERE
    if segment is None or follows is None:
        return ""
    if position + 1 == len(segments):
        after = "$"
    else:
        following = segments[position + 1]
        if isinstance(following, Unresolved):
            return ""
        after = ":" if following.text[0] == ":" else "."
    return f"{'deny' if deny else 'not'}{segment}{after}{'+' if follows else '-'}"


def _colon_after(segments: _Segments, plain: frozenset[str]) -> list[bool | None]:
    """For each segment, whether a colon follows it in the pattern.

    None when unresolved text that follows may hold one: text that is not
    ``literal`` may hold anything, and ``literal`` text may come without a
    count.
    """
    after: list[bool | None] = []
    found: bool | None = False
    for part in reversed(segments):
        after.append(found)
        if found:
            continue
        if isinstance(part, Known):
            if ":" in part.text:
                found = True
        elif (part.literal or part.ref in plain) and part.colons is not None:
            if part.colons:
                found = True
        else:
            found = None
    after.reverse()
    return after


def _compile(
    segments: _Segments,
    mode: int,
    front: int,
    back: int,
    plain: frozenset[str],
    budget: StepBudget | None,
) -> list[_Token]:
    """Tokens for a value without its first ``front`` and its last ``back`` characters.

    ``plain`` are the references known to be ``literal`` text, see
    ``_plain_refs``. For an ARN pattern, :func:`arn_wildcard_crosses_colon`
    is asked about every wildcard, with the whole pattern in view, the
    characters left out at either end included. Where it does not decide, the
    mode picks the reading: a narrow mode stops the wildcard at a colon (the
    least text, for proving a match), the other modes let it match one (the
    most text, for proving that nothing matches).
    """
    tokens: list[_Token] = []
    final = len(segments) - 1
    not_resource, deny = mode in _NOT_RESOURCE_MODES, mode in _DENY_MODES
    follows = _colon_after(segments, plain) if mode >= _RESOURCE else []
    colons = 0  # colons before the current position, as far as they are known
    hidden = False  # text that may hold any number of colons came before
    for position, part in enumerate(segments):
        if isinstance(part, Unresolved):
            place = ""
            if mode >= _RESOURCE:
                place = _place(mode, segments, position, colons, hidden, follows[position])
            tokens.append(_symbol(part, mode, place, plain))
            if part.colons is not None and (part.literal or part.ref in plain):
                colons += part.colons
            else:
                # The count is not known, or the text may be a wildcard or a variable
                hidden = True
            continue
        # An action is compared in lower case, which is also how _ends counted
        text = part.text.lower() if mode == _ACTION else part.text
        start = front if position == 0 else 0
        stop = len(text) - (back if position == final else 0)
        if mode == _LITERAL:
            tokens.extend([(_CHAR, char, False) for char in text[start:stop]])
            continue
        if mode == _ACTION:
            for char in text[start:stop]:
                if char == "*":
                    _append(tokens, _ANY_RUN)
                elif char == "?":
                    tokens.append((_ONE, "", True))
                else:
                    tokens.append((_CHAR, char, False))
            continue
        colons += text.count(":", 0, start)
        last_colon = text.rfind(":")
        # A wildcard is never among the characters left out at the end
        last_character = len(text) - 1 if position == final else -1
        for index in range(start, stop):
            char = text[index]
            if char == ":":
                colons += 1
                tokens.append((_CHAR, char, False))
            elif char == "*" or char == "?":
                # Hidden colons can only push a wildcard further right, and from
                # the fifth colon on it is in the resource part either way
                segment = None if hidden and colons < 5 else colons
                later = True if index < last_colon else follows[position]
                crosses = arn_wildcard_crosses_colon(
                    not_resource,
                    segment,
                    later,
                    deny=deny,
                    final_star=char == "*" and index == last_character,
                )
                colon = mode not in _NARROW_MODES if crosses is None else crosses
                _append(tokens, (_RUN if char == "*" else _ONE, "", colon))
            else:
                tokens.append((_CHAR, char, False))
    _charge(budget, len(tokens))
    return tokens


def _append(tokens: list[_Token], token: _Token) -> None:
    """Add a token, folding a run that follows a run into one (X* Y* is one run)."""
    if token[0] == _RUN and tokens and tokens[-1][0] == _RUN:
        tokens[-1] = (_RUN, "", tokens[-1][2] or token[2])
    else:
        tokens.append(token)


def _matches(
    pattern: _Segments, text: _Segments, strict: int, liberal: int, budget: StepBudget | None
) -> Tri:
    """Match a pattern against literal text.

    ``strict`` and ``liberal`` are the modes of the two readings of the
    pattern: the one that proves a match and the one that rules one out. They
    are the same mode where a pattern has one reading only.
    """
    _charge(budget)
    shape, plain = _ends(pattern, True, strict == _ACTION), _ends(text, False)
    if shape[4] and plain[4]:
        return Tri.YES if shape[0] == plain[0] else Tri.NO
    common = _common(shape, plain)
    if common is None:
        return Tri.NO
    front, back = common
    stands = _plain_refs(pattern, text)
    proof = _compile(pattern, strict, front, back, stands, budget)
    exact = _is_known(pattern) and plain[4]
    if (
        len(proof) == 1
        and proof[0][0] == _RUN
        and (proof[0][2] or (exact and ":" not in plain[0][front : len(plain[0]) - back]))
    ):
        # One star between text that fits: no need to look at each character
        return Tri.YES
    literal = _compile(text, _LITERAL, front, back, stands, budget)
    if _search(proof, literal, _proof_moves, budget):
        return Tri.YES
    wide = proof if liberal == strict else _compile(pattern, liberal, front, back, stands, budget)
    if exact and wide == proof:
        # Nothing on either side is unresolved and the pattern has one reading,
        # so the proof search settles it
        return Tri.NO
    return Tri.MAYBE if _search(wide, literal, _meeting_moves, budget) else Tri.NO


def _related(
    left: _Segments,
    left_mode: int,
    right: _Segments,
    right_mode: int,
    moves: _Moves,
    budget: StepBudget | None,
) -> bool:
    """Whether two values are related as ``moves`` defines it."""
    _charge(budget)
    one = _ends(left, left_mode != _LITERAL, left_mode == _ACTION)
    two = _ends(right, right_mode != _LITERAL, right_mode == _ACTION)
    if one[4] and two[4]:
        return one[0] == two[0]
    common = _common(one, two)
    if common is None:
        return False
    front, back = common
    stands = _plain_refs(left, right)
    first = _compile(left, left_mode, front, back, stands, budget)
    if first == [_ANY_RUN]:
        # A run that takes any character covers, and meets, whatever the other side is
        return True
    second = _compile(right, right_mode, front, back, stands, budget)
    if second == [_ANY_RUN] and moves is _meeting_moves:
        return True
    return _search(first, second, moves, budget)


def _search(
    left: Sequence[_Token], right: Sequence[_Token], moves: _Moves, budget: StepBudget | None
) -> bool:
    """Whether the end of both sequences can be reached from their start.

    A state is a pair of positions; ``moves`` lists the states that follow one.
    Each state is expanded at most once, so the work is bounded by the product
    of the two lengths, and by the step budget before that.
    """
    allowed = MATCH_STEP_BUDGET if budget is None else min(MATCH_STEP_BUDGET, budget.remaining)
    goal = (len(left), len(right))
    seen = {(0, 0)}
    stack = [(0, 0)]
    steps = 0
    found = False
    while stack and not found:
        state = stack.pop()
        if state == goal:
            found = True
        elif steps == allowed:
            if budget is not None:
                if allowed < MATCH_STEP_BUDGET:
                    # What the query had left ran out, not the allowance of one match
                    budget.charge(allowed + 1)
                budget.remaining -= steps
            raise MatchLimitError(f"match needs more than {allowed} steps")
        else:
            steps += 1
            for following in moves(left, right, state[0], state[1]):
                if following not in seen:
                    seen.add(following)
                    stack.append(following)
    if budget is not None:
        budget.remaining -= steps
    return found


def _proof_moves(
    left: Sequence[_Token], right: Sequence[_Token], i: int, j: int
) -> list[tuple[int, int]]:
    """Moves that prove ``left`` matches every text ``right`` can stand for.

    Each token of ``right`` has to be consumed whole by a token of ``left``
    that is at least as wide. Only a run of ``left`` may match nothing. The
    search tries the last move first, so a run is left as early as possible.
    """
    if i == len(left):
        return []
    kind, payload, colon = left[i]
    following: list[tuple[int, int]] = []
    if kind == _RUN:
        if j < len(right) and _run_covers(colon, right[j]):
            following.append((i, j + 1))
        if i + 1 < len(left) or j == len(right):
            # Leaving the last run before the end of the text leads nowhere
            following.append((i + 1, j))
    elif j < len(right) and _single_covers(kind, payload, colon, right[j]):
        following.append((i + 1, j + 1))
    return following


def _run_covers(colon: bool, other: _Token) -> bool:
    """Whether a run that may (or may not) match colons covers ``other``."""
    kind, payload, other_colon = other
    if kind == _CHAR:
        return colon or payload != ":"
    return colon or not other_colon


def _single_covers(kind: int, payload: str, colon: bool, other: _Token) -> bool:
    """Whether a token that is not a run covers ``other``."""
    other_kind, other_payload, other_colon = other
    if kind == _CHAR:
        return other_kind == _CHAR and other_payload == payload
    if kind == _SYM:
        return other_kind == _SYM and payload != "" and other_payload == payload
    if other_kind == _CHAR:
        return colon or other_payload != ":"
    return other_kind == _ONE and (colon or not other_colon)


def _meeting_moves(
    left: Sequence[_Token], right: Sequence[_Token], i: int, j: int
) -> list[tuple[int, int]]:
    """Moves that find one text both sequences can stand for.

    Unresolved text counts as a run that may hold anything, so a search that
    finds no meeting point proves there is none.
    """
    left_open = i < len(left) and left[i][0] >= _RUN
    right_open = j < len(right) and right[j][0] >= _RUN
    following: list[tuple[int, int]] = []
    if i < len(left) and j < len(right):
        if left_open and not right_open:
            if _run_meets(left[i], right[j]):
                following.append((i, j + 1))
        elif right_open and not left_open:
            if _run_meets(right[j], left[i]):
                following.append((i + 1, j))
        elif not left_open and _singles_meet(left[i], right[j]):
            following.append((i + 1, j + 1))
    if right_open:
        following.append((i, j + 1))
    if left_open:
        following.append((i + 1, j))
    return following


def _run_meets(run: _Token, single: _Token) -> bool:
    """Whether a run or unresolved text can take the character ``single`` stands for."""
    return run[2] or single != (_CHAR, ":", False)


def _singles_meet(first: _Token, second: _Token) -> bool:
    """Whether two single-character tokens can stand for the same character."""
    if first[0] == _CHAR and second[0] == _CHAR:
        return first[1] == second[1]
    if first[0] == _CHAR:
        return second[2] or first[1] != ":"
    if second[0] == _CHAR:
        return first[2] or second[1] != ":"
    return True

"""Wildcard matching for IAM actions and ARNs, written without the ``re`` module.

IAM patterns use two wildcards: ``*`` for any run of characters and ``?`` for
any single character. This module answers four kinds of question about them:

- does a pattern match a piece of text (``match_action``, ``match_arn``);
- can two patterns match the same text, and does one match everything the
  other does (``actions_overlap``, ``action_covers``, ``arns_overlap``,
  ``arn_covers``, and ``arn_set_covers`` and ``arn_sets_overlap`` for the
  pattern lists of two statements);
- are two literal strings the same (``texts_equal``);
- what kind of scope is a resource pattern (``classify_resource``).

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
:func:`arn_wildcard_crosses_colon`.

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
    wildcard: str, segment: int | None, ends_segment: bool | None
) -> bool | None:
    """THE ARN SEGMENT RULE: may this wildcard match a colon?

    This is the only place that encodes how ARN wildcards treat ``:``. The rule
    is the one in the IAM User Guide, "IAM JSON policy elements: Resource",
    section "Using wildcards in resource ARNs" (read 2026-11-19):

    1. An ARN has six colon-separated segments:
       ``arn:partition:service:region:account-id:resource``. Wildcards work
       within a segment, so in the first five they do not match ``:``.
    2. ``*`` matches any run of characters, ``/`` included, which is no
       delimiter to IAM.
    3. "If the * wildcard is the last character of a resource ARN segment, it
       can expand to match beyond the colon boundaries."
    4. The sixth segment is the rest of the ARN and may itself contain colons
       (``log-group:name:log-stream:name``), so there a colon is an ordinary
       character for both wildcards.

    Args:
        wildcard: ``*`` or ``?``.
        segment: Zero-based index of the pattern segment the wildcard is in,
            counted by the colons before it, where 5 or more is the resource
            part; None when unresolved text before it hides the count and
            fewer than five colons are known.
        ends_segment: Whether the wildcard is the last character of its
            segment (followed by ``:`` or by the end of the pattern); None when
            unresolved text follows it.

    Returns:
        True or False when the rule decides, None when it depends on the
        unresolved text. A caller that needs a proof of a match then assumes
        False, and one that needs a proof of no match assumes True.

    The step 3 oracle checks this function against recorded AWS answers. If AWS
    disagrees, correct it here; nothing else needs to change.
    """
    if segment is None:
        return None
    if segment >= 5:
        return True
    if wildcard == "*":
        return ends_segment
    return False


def match_action(
    pattern: PolicyValue | str, action: str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether an ``Action`` pattern matches a concrete action name.

    Matching ignores case, and both wildcards match any character.
    """
    return _matches(_segments(pattern), _segments(action.lower()), True, budget)


def match_arn(
    pattern: PolicyValue | str, arn: PolicyValue | str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether a ``Resource`` pattern matches an ARN.

    ``arn`` is literal text: a ``*`` in it is an asterisk, not a wildcard. It
    may hold unresolved segments, for example the ARN of a resource that the
    same template creates.
    """
    return _matches(_segments(pattern), _segments(arn), False, budget)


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
    outer: PolicyValue | str, inner: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """True when ``outer`` provably matches every ARN that ``inner`` matches.

    False means "not proven", which is not the same as "does not cover".
    """
    return _related(_segments(outer), _STRICT, _segments(inner), _LIBERAL, _proof_moves, budget)


def arns_overlap(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """False only when no ARN can match both patterns."""
    return _related(_segments(first), _LIBERAL, _segments(second), _LIBERAL, _meeting_moves, budget)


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
    """The ``Resource`` patterns of one statement, prepared for comparison.

    ``arn_set_covers`` and ``arn_sets_overlap`` answer for two statements what
    ``arn_covers`` and ``arns_overlap`` answer for two patterns, without
    looking at every pair: patterns that are plain text are kept in a set and
    found by lookup, and for the others the plain text they start and end
    with is kept beside them, so that a pair that cannot fit is passed over
    with two string comparisons. Every lookup and every pair passed over
    still costs a step.
    """

    __slots__ = ("everything", "globs", "literals")

    def __init__(
        self, patterns: Iterable[PolicyValue | str], *, budget: StepBudget | None = None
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

    def __len__(self) -> int:
        return len(self.literals) + len(self.globs)


def arn_set_covers(outer: ArnSet, inner: ArnSet, *, budget: StepBudget | None = None) -> bool:
    """True when every pattern of ``inner`` is provably covered by one of ``outer``.

    False means "not proven". An empty ``inner`` is covered by anything.
    """
    _charge(budget)
    if outer.everything:
        return True
    for text in inner.literals:
        _charge(budget, 1 + len(outer.globs))
        if text in outer.literals:
            continue
        if not any(
            text.startswith(head) and text.endswith(tail) and arn_covers(wide, text, budget=budget)
            for head, tail, wide in outer.globs
        ):
            return False
    for head, tail, narrow in inner.globs:
        # Plain text matches itself alone, so it covers no pattern that matches more
        _charge(budget, 1 + len(outer.globs))
        if not any(
            head.startswith(wide_head)
            and tail.endswith(wide_tail)
            and arn_covers(wide, narrow, budget=budget)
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
                    and arns_overlap(pattern, text, budget=budget)
                ):
                    return True
    for head, tail, pattern in first.globs:
        _charge(budget, len(second.globs))
        for other_head, other_tail, counterpart in second.globs:
            if (
                (head.startswith(other_head) or other_head.startswith(head))
                and (tail.endswith(other_tail) or other_tail.endswith(tail))
                and arns_overlap(pattern, counterpart, budget=budget)
            ):
                return True
    return False


class ScopeKind(str, Enum):
    """What a ``Resource`` pattern is scoped to; see ``classify_resource``."""

    # ``*``: every resource
    EVERYTHING = "everything"
    # A pattern with a wildcard that is not confined to one resource
    GLOB = "glob"
    # One resource, named by an attribute of a resource of the same template
    REFERENCE = "reference"
    # Such a resource followed by ``/`` or ``:`` and more: its sub-resources
    REFERENCE_SUFFIX = "reference_suffix"
    # One resource, named by text: an ARN without a wildcard
    LITERAL = "literal"
    # Anything that cannot be told
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ResourceScope:
    """The scope of one ``Resource`` pattern.

    ``reference`` is the ``ref`` of the node attribute the pattern is anchored
    to, for ``REFERENCE`` and ``REFERENCE_SUFFIX``. ``suffix`` is the text that
    follows it for ``REFERENCE_SUFFIX``; it starts with ``/`` or ``:`` and may
    hold wildcards, as in ``/*``.
    """

    kind: ScopeKind
    reference: str = ""
    suffix: str = ""


def classify_resource(pattern: PolicyValue | str) -> ResourceScope:
    """Say what one ``Resource`` pattern is scoped to. A pure function of the pattern.

    The anchor of a pattern is its one unresolved segment that is marked
    ``node`` and ``literal``. Text and other ``literal`` references before the
    anchor, such as the partition, region and account of an ARN that is put
    together from pseudo parameters, do not change the kind as long as they
    hold no wildcard.

    - ``EVERYTHING``: the pattern is ``*``.
    - ``REFERENCE``: the pattern ends with its anchor, so it names exactly the
      resource the anchor stands for.
    - ``REFERENCE_SUFFIX``: the anchor is followed by ``/`` or ``:`` and more
      text, with or without wildcards: a sub-resource of that resource, or all
      of them, as in a memory ARN followed by ``/*``.
    - ``GLOB``: there is a wildcard and the pattern is not confined to one
      anchored resource. That includes an anchor followed by a wildcard with no
      separator before it, which also matches resources whose name merely
      starts the same way.
    - ``LITERAL``: no wildcard and no anchor: one resource named by text, with
      at most ``literal`` references such as the region in it.
    - ``UNKNOWN``: everything else. A segment that is not ``literal`` may hold
      a wildcard, so nothing can be said about a pattern that has one.

    The kind says how a pattern is written, not whether the anchor is the
    resource a caller has in mind: compare ``reference`` with that resource.
    """
    value = PolicyValue.wrap(pattern)
    text = value.text
    if text is not None:
        if text and not text.strip("*"):
            return ResourceScope(ScopeKind.EVERYTHING)
        return ResourceScope(ScopeKind.GLOB if _wild(value.segments) else ScopeKind.LITERAL)

    anchors: list[tuple[int, Unresolved]] = []
    for index, part in enumerate(value.segments):
        if isinstance(part, Known):
            continue
        if not part.literal or not part.ref:
            return ResourceScope(ScopeKind.UNKNOWN)
        if part.node:
            anchors.append((index, part))
    if not anchors:
        return ResourceScope(ScopeKind.GLOB if _wild(value.segments) else ScopeKind.LITERAL)
    if len(anchors) > 1:
        return ResourceScope(ScopeKind.UNKNOWN)

    position, anchor = anchors[0]
    before, after = value.segments[:position], value.segments[position + 1 :]
    if _wild(before):
        return ResourceScope(ScopeKind.GLOB)
    if not after:
        return ResourceScope(ScopeKind.REFERENCE, reference=anchor.ref)
    follows = after[0]
    if len(after) == 1 and isinstance(follows, Known) and follows.text[0] in "/:":
        return ResourceScope(ScopeKind.REFERENCE_SUFFIX, anchor.ref, follows.text)
    return ResourceScope(ScopeKind.GLOB if _wild(after) else ScopeKind.UNKNOWN)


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
#   _LITERAL  every known character stands for itself
#   _ACTION   a pattern whose wildcards match any character
#   _STRICT   an ARN pattern; a wildcard the segment rule cannot place stops at a colon
#   _LIBERAL  an ARN pattern; such a wildcard matches a colon
_LITERAL, _ACTION, _STRICT, _LIBERAL = range(4)
# Where an unresolved segment of an action pattern stands: wildcards mean the same
# everywhere in an action, and an action holds no policy variable
_IN_ACTION = "action"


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
    for one, two in zip(left, right):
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
    same ``place``: anywhere in an action, in the resource part of an ARN,
    where a wildcard matches everything, or in the same ARN segment and
    followed alike. The payload is the place and the reference; no place
    starts with ``=`` or holds the separator, so no two kinds of payload can
    be taken for each other whatever a reference is called.
    """
    if part.literal or part.ref in plain:
        return (_SYM, f"={part.ref}" if part.ref else "", part.colons != 0)
    if mode == _LITERAL:
        return (_SYM, "", part.colons != 0)
    if mode == _ACTION:
        place = _IN_ACTION
    return (_SYM, f"{place}\0{part.ref}" if place and part.ref else "", True)


def _place(segments: _Segments, position: int, colons: int, hidden: bool) -> str:
    """Where in an ARN pattern the unresolved segment at ``position`` stands.

    Empty when that is not known. Two segments with the same place give the
    wildcards inside them the same reach.
    """
    if colons >= 5:
        return "resource"
    if hidden:
        return ""
    if position + 1 == len(segments):
        return f"{colons}:"
    following = segments[position + 1]
    if isinstance(following, Unresolved):
        return ""
    # A star that ends the text ends its ARN segment only when a colon follows
    return f"{colons}:" if following.text[0] == ":" else f"{colons}"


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
    ``_plain_refs``. For an ARN pattern, where
    :func:`arn_wildcard_crosses_colon` cannot decide, the mode picks the
    reading: ``_LIBERAL`` lets the wildcard match a colon (the most text, for
    proving that nothing matches), the strict modes do not (the least text,
    for proving a match).
    """
    tokens: list[_Token] = []
    final = len(segments) - 1
    colons = 0  # colons before the current position, as far as they are known
    hidden = False  # text that may hold any number of colons came before
    for position, part in enumerate(segments):
        if isinstance(part, Unresolved):
            tokens.append(_symbol(part, mode, _place(segments, position, colons, hidden), plain))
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
        last = len(text) - 1
        for index in range(start, stop):
            char = text[index]
            if char == ":":
                colons += 1
                tokens.append((_CHAR, char, False))
            elif char == "*" or char == "?":
                # Hidden colons can only push a wildcard further right, and from
                # the fifth colon on it is in the resource part either way
                segment = None if hidden and colons < 5 else colons
                ends: bool | None
                if index < last:
                    ends = text[index + 1] == ":"
                else:
                    ends = True if position == final else None
                crosses = arn_wildcard_crosses_colon(char, segment, ends)
                colon = mode == _LIBERAL if crosses is None else crosses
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


def _matches(pattern: _Segments, text: _Segments, action: bool, budget: StepBudget | None) -> Tri:
    """Match a pattern against literal text."""
    _charge(budget)
    shape, plain = _ends(pattern, True, action), _ends(text, False)
    if shape[4] and plain[4]:
        return Tri.YES if shape[0] == plain[0] else Tri.NO
    common = _common(shape, plain)
    if common is None:
        return Tri.NO
    front, back = common
    stands = _plain_refs(pattern, text)
    strict = _compile(pattern, _ACTION if action else _STRICT, front, back, stands, budget)
    exact = _is_known(pattern) and plain[4]
    if len(strict) == 1 and strict[0][0] == _RUN:
        # One star between text that fits: no need to look at each character
        if strict[0][2]:
            return Tri.YES
        if exact:
            middle = plain[0][front : len(plain[0]) - back]
            return Tri.NO if ":" in middle else Tri.YES
    literal = _compile(text, _LITERAL, front, back, stands, budget)
    if _search(strict, literal, _proof_moves, budget):
        return Tri.YES
    if exact:
        # Nothing on either side is unresolved, so the proof search settles it
        return Tri.NO
    liberal = strict if action else _compile(pattern, _LIBERAL, front, back, stands, budget)
    return Tri.MAYBE if _search(liberal, literal, _meeting_moves, budget) else Tri.NO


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

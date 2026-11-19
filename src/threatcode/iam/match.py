"""Wildcard matching for IAM actions and ARNs, written without the ``re`` module.

IAM patterns use two wildcards: ``*`` for any run of characters and ``?`` for
any single character. This module answers three kinds of question about them:

- does a pattern match a piece of text (``match_action``, ``match_arn``);
- can two patterns match the same text, and does one match everything the
  other does (``actions_overlap``, ``action_covers``, ``arns_overlap``,
  ``arn_covers``);
- are two literal strings the same (``texts_equal``).

Values may hold unresolved segments (see ``PolicyValue``), so the match
functions answer with a :class:`Tri`. ``YES`` and ``NO`` are proofs that hold
whatever the unresolved text turns out to be; ``MAYBE`` means the known parts
are compatible and the answer depends on the unresolved text. An unresolved
segment proves a match only against a segment with the same non-empty ``ref``,
or under a ``*`` that may match any character.

How the ARN wildcards treat the colon is decided in exactly one place,
:func:`arn_wildcard_crosses_colon`. Everything else is a generic search over
two token sequences that visits each pair of positions at most once, so no
pattern can make it backtrack exponentially. The search is also capped: a
match that needs more than ``MATCH_STEP_BUDGET`` steps, or more than is left
in a shared :class:`StepBudget`, raises :class:`MatchLimitError` instead of
answering. A limit is never reported as ``MAYBE``, because a caller could
mistake that for an ordinary unresolved value.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from enum import IntEnum
from typing import TypeAlias

from threatcode.exceptions import ThreatCodeError
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Unresolved

# Most search steps one match may take. An ordinary pattern needs about one
# step per character of the text it is matched against.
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
    """An allowance of search steps shared by a group of matches.

    Pass one budget to every match that belongs to one unit of work (a query,
    a role, a scan). When it is used up the next match raises
    :class:`MatchLimitError`, which bounds the total work a hostile policy can
    cause.
    """

    __slots__ = ("remaining",)

    def __init__(self, steps: int = QUERY_STEP_BUDGET) -> None:
        self.remaining = steps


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
    value = _within_cap(PolicyValue.wrap(pattern))
    target = _within_cap(PolicyValue.known(action.lower()))
    known = value.text
    if known is not None:
        quick = _quick(known.lower(), action.lower())
        if quick is not None:
            return quick
    tokens = _action_tokens(value)
    return _three_way(tokens, tokens, _literal_tokens(target), known is not None, budget)


def match_arn(
    pattern: PolicyValue | str, arn: PolicyValue | str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether a ``Resource`` pattern matches an ARN.

    ``arn`` is literal text: a ``*`` in it is an asterisk, not a wildcard. It
    may hold unresolved segments, for example the ARN of a resource that the
    same template creates.
    """
    value = _within_cap(PolicyValue.wrap(pattern))
    target = _within_cap(PolicyValue.wrap(arn))
    known, text = value.text, target.text
    if known is not None and text is not None:
        quick = _quick(known, text)
        if quick is not None:
            return quick
    return _three_way(
        _arn_tokens(value, liberal=False),
        _arn_tokens(value, liberal=True),
        _literal_tokens(target),
        known is not None and text is not None,
        budget,
    )


def action_covers(
    outer: PolicyValue | str, inner: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """True when ``outer`` provably matches every action that ``inner`` matches.

    False means "not proven", which is not the same as "does not cover".
    """
    wide = _action_tokens(_within_cap(PolicyValue.wrap(outer)))
    narrow = _action_tokens(_within_cap(PolicyValue.wrap(inner)))
    return _search(wide, narrow, _proof_moves, budget)


def actions_overlap(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """False only when no action can match both patterns."""
    left = _action_tokens(_within_cap(PolicyValue.wrap(first)))
    right = _action_tokens(_within_cap(PolicyValue.wrap(second)))
    return _search(left, right, _meeting_moves, budget)


def arn_covers(
    outer: PolicyValue | str, inner: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """True when ``outer`` provably matches every ARN that ``inner`` matches.

    False means "not proven", which is not the same as "does not cover".
    """
    wide = _arn_tokens(_within_cap(PolicyValue.wrap(outer)), liberal=False)
    narrow = _arn_tokens(_within_cap(PolicyValue.wrap(inner)), liberal=True)
    return _search(wide, narrow, _proof_moves, budget)


def arns_overlap(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> bool:
    """False only when no ARN can match both patterns."""
    left = _arn_tokens(_within_cap(PolicyValue.wrap(first)), liberal=True)
    right = _arn_tokens(_within_cap(PolicyValue.wrap(second)), liberal=True)
    return _search(left, right, _meeting_moves, budget)


def texts_equal(
    first: PolicyValue | str, second: PolicyValue | str, *, budget: StepBudget | None = None
) -> Tri:
    """Whether two literal strings are the same text; no character is a wildcard."""
    left = _within_cap(PolicyValue.wrap(first))
    right = _within_cap(PolicyValue.wrap(second))
    if left.text is not None and right.text is not None:
        return Tri.YES if left.text == right.text else Tri.NO
    if left == right and all(s.ref for s in left.segments if isinstance(s, Unresolved)):
        return Tri.YES
    met = _search(_literal_tokens(left), _literal_tokens(right), _meeting_moves, budget)
    return Tri.MAYBE if met else Tri.NO


def has_wildcard(pattern: PolicyValue | str) -> bool:
    """True when the known text of a pattern contains ``*`` or ``?``."""
    return any(
        "*" in segment.text or "?" in segment.text
        for segment in PolicyValue.wrap(pattern).segments
        if isinstance(segment, Known)
    )


# A compiled pattern or text is a sequence of tokens: (kind, payload, colon).
#   _CHAR  exactly the character in payload
#   _ONE   any one character; a colon only when colon is True
#   _RUN   any run of characters; colons only when colon is True
#   _SYM   unresolved text; payload is its ref ("" when anonymous), and colon
#          is False when the text is known to hold no colon
_Token: TypeAlias = tuple[int, str, bool]
_Moves: TypeAlias = Callable[[Sequence[_Token], Sequence[_Token], int, int], list[tuple[int, int]]]

_CHAR, _ONE, _RUN, _SYM = range(4)
_ANY_RUN: _Token = (_RUN, "", True)


def _within_cap(value: PolicyValue) -> PolicyValue:
    if value.size > MAX_PATTERN_LENGTH:
        raise MatchLimitError(f"value of size {value.size} is over the cap of {MAX_PATTERN_LENGTH}")
    return value


def _quick(pattern: str, text: str) -> Tri | None:
    """Settle a fully known match by plain string comparison where that is enough."""
    stars, marks = pattern.find("*"), pattern.find("?")
    if stars < 0 and marks < 0:
        return Tri.YES if pattern == text else Tri.NO
    first = min(position for position in (stars, marks) if position >= 0)
    return None if text.startswith(pattern[:first]) else Tri.NO


def _append(tokens: list[_Token], token: _Token) -> None:
    """Add a token, folding a run that follows a run into one (X* Y* is one run)."""
    if token[0] == _RUN and tokens and tokens[-1][0] == _RUN:
        tokens[-1] = (_RUN, "", tokens[-1][2] or token[2])
    else:
        tokens.append(token)


def _action_tokens(value: PolicyValue) -> list[_Token]:
    """Compile an action pattern: case-insensitive, wildcards match anything."""
    tokens: list[_Token] = []
    for part in value.segments:
        if isinstance(part, Unresolved):
            tokens.append((_SYM, part.ref, part.colons != 0))
            continue
        for char in part.text.lower():
            if char == "*":
                _append(tokens, _ANY_RUN)
            elif char == "?":
                tokens.append((_ONE, "", True))
            else:
                tokens.append((_CHAR, char, False))
    return tokens


def _arn_tokens(value: PolicyValue, *, liberal: bool) -> list[_Token]:
    """Compile an ARN pattern.

    Where :func:`arn_wildcard_crosses_colon` cannot decide, ``liberal`` picks
    the reading: True lets the wildcard match a colon (the most text, for
    proving that nothing matches), False does not (the least text, for proving
    a match).
    """
    tokens: list[_Token] = []
    colons = 0  # colons before the current position, as far as they are known
    hidden = False  # unresolved text with an unknown number of colons came before
    final = len(value.segments) - 1
    for position, part in enumerate(value.segments):
        if isinstance(part, Unresolved):
            tokens.append((_SYM, part.ref, part.colons != 0))
            if part.colons is None:
                hidden = True
            else:
                colons += part.colons
            continue
        text = part.text
        last = len(text) - 1
        for index, char in enumerate(text):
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
                colon = liberal if crosses is None else crosses
                _append(tokens, (_RUN if char == "*" else _ONE, "", colon))
            else:
                tokens.append((_CHAR, char, False))
    return tokens


def _literal_tokens(value: PolicyValue) -> list[_Token]:
    """Compile literal text: every known character stands for itself."""
    tokens: list[_Token] = []
    for part in value.segments:
        if isinstance(part, Unresolved):
            tokens.append((_SYM, part.ref, part.colons != 0))
        else:
            tokens.extend((_CHAR, char, False) for char in part.text)
    return tokens


def _three_way(
    strict: Sequence[_Token],
    liberal: Sequence[_Token],
    text: Sequence[_Token],
    exact: bool,
    budget: StepBudget | None,
) -> Tri:
    """Match a pattern against literal text.

    ``strict`` and ``liberal`` are the two readings of the pattern; ``exact``
    says that nothing on either side is unresolved, so the proof search alone
    settles the answer.
    """
    if len(strict) == 1 and strict[0] == _ANY_RUN:
        return Tri.YES
    if _search(strict, text, _proof_moves, budget):
        return Tri.YES
    if exact:
        return Tri.NO
    return Tri.MAYBE if _search(liberal, text, _meeting_moves, budget) else Tri.NO


def _search(
    left: Sequence[_Token], right: Sequence[_Token], moves: _Moves, budget: StepBudget | None
) -> bool:
    """Whether the end of both sequences can be reached from their start.

    A state is a pair of positions; ``moves`` lists the states that follow one.
    Each state is expanded at most once, so the work is bounded by the product
    of the two lengths, and by the step budget before that.

    Plain characters at either end can only pair with each other, under both
    sets of moves, so they are compared directly and left out of the search.
    """
    start, left_end, right_end = 0, len(left), len(right)
    while start < min(left_end, right_end) and left[start][0] == right[start][0] == _CHAR:
        if left[start] != right[start]:
            return False
        start += 1
    while (
        min(left_end, right_end) > start
        and left[left_end - 1][0] == right[right_end - 1][0] == _CHAR
    ):
        if left[left_end - 1] != right[right_end - 1]:
            return False
        left_end -= 1
        right_end -= 1
    left, right = left[start:left_end], right[start:right_end]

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

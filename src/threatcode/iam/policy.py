"""IAM policy documents as immutable, typed values.

``parse_policy`` turns a policy document as it appears in infrastructure code
(a JSON string, or a mapping already loaded from JSON or YAML) into a
:class:`Policy`. Nothing here decides what a policy allows; that is
``threatcode.iam.evaluate``.

Five things a caller can rely on:

- A policy that cannot be read is never mistaken for one that allows nothing.
  ``parse_policy`` raises :class:`PolicyParseError`; ``load_policy`` returns an
  :class:`OpaquePolicy` instead, which the evaluator treats as "may allow and
  may deny anything". A caller that knows an unreadable policy holds no Deny
  says so with ``OpaquePolicy(allow_only=True)``.
- A policy that AWS refuses is not read either. IAM does not store such a
  policy, so it cannot be attached to anything, and reporting what it would
  allow would be reporting on a deployment that cannot exist. Every policy
  shape that the IAM policy simulator refused as invalid in the recording
  under ``tests/fixtures/iam_oracle`` raises here; ``parse_policy`` lists them.
- Text that is not known statically stays visible. Every action, resource,
  principal and condition value is a :class:`PolicyValue`: a sequence of
  :class:`Known` and :class:`Unresolved` segments. A reference resolver builds
  these for values such as CloudFormation ``Fn::Sub`` and ``Fn::Join`` results
  and passes them in wherever a string is accepted. :class:`Unresolved` says
  what its fields promise to the matcher; a resolver that knows less leaves
  them at their defaults, which promise nothing. Text that a resolver puts in
  as known is read as the policy language reads it, ``${...}`` included.
- The language version is never guessed. A document states it, and one
  without ``Version`` is a 2008-10-17 policy, as in AWS.
- Input size is capped (``MAX_*`` below), and no step recurses to a depth the
  input controls.

Element names (``Statement``, ``Effect`` and so on), principal types and
condition operators are matched exactly as AWS documents them; a document that
spells them differently is refused, as AWS refuses it. The value of ``Effect``
is read in any letter case, as AWS reads it.
"""

from __future__ import annotations

import datetime
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal, TypeAlias

from threatcode.exceptions import ParseError, ThreatCodeError
from threatcode.parsers.loading import load_json_text

# Largest policy accepted as a JSON string, in characters. The largest policy
# AWS stores is a 32 KiB KMS key policy.
MAX_DOCUMENT_CHARS = 262_144
# Most statements one policy may hold.
MAX_STATEMENTS = 1_000
# Most action, resource, principal and condition values one policy may hold.
MAX_VALUES = 10_000
# Largest action, ARN or other value, as PolicyValue.size. IAM caps an ARN at
# 2048 characters.
MAX_PATTERN_LENGTH = 2_048
# Most policies one role may hold for the evaluator: its identity policies and
# its permissions boundary together. A role in AWS holds far fewer: a quota
# limits the managed policies attached to it, and the total size of its inline
# policies is limited too.
MAX_POLICIES = 1_000

VERSION_2012 = "2012-10-17"
VERSION_2008 = "2008-10-17"

_VERSIONS = frozenset({VERSION_2012, VERSION_2008})
_DOCUMENT_KEYS = frozenset({"Version", "Id", "Statement"})
_STATEMENT_KEYS = frozenset(
    {
        "Sid",
        "Effect",
        "Principal",
        "NotPrincipal",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Condition",
    }
)


class PolicyParseError(ThreatCodeError):
    """Raised when input cannot be read as an IAM policy.

    This is the only exception ``parse_policy`` raises.
    """


class PolicyLimitError(PolicyParseError):
    """Raised when a policy is larger than one of the ``MAX_*`` caps."""


@dataclass(frozen=True)
class Known:
    """A run of text that is known."""

    text: str


@dataclass(frozen=True)
class Unresolved:
    """A run of text that is not known statically.

    ``ref`` names what the text stands for, for example a template parameter,
    an attribute of another resource, or a policy variable. Two segments with
    the same non-empty ``ref`` hold the same text, whatever else each of them
    says about it. An empty ``ref`` is anonymous and equals nothing, not even
    itself.

    ``literal`` promises that the text stands for itself where a pattern is
    expected: it holds no ``*``, no ``?`` and no ``${``. Set it for text AWS
    generates or constrains (an ARN, id or name of a resource that exists, a
    region, an account id, a partition). Leave it False for anything a person
    may have typed, such as a template parameter, and for policy variables.
    Because one ``ref`` is one text, the promise made by one segment holds
    for every segment that carries the same ``ref``.

    ``colons`` is the number of ``:`` characters in the text, when that is
    known: 0 for a region, an account id or a resource name, 5 (or more) for
    a whole ARN. None means the count is not known. The count is used only
    where the text stands for itself, and ignored everywhere else:

    - In literal text (a request ARN, a principal) and in a pattern segment
      that is ``literal``, 0 says that the text holds no colon: a wildcard
      that stops at a colon can match all of it, and it cannot be equal to
      text that has one. Any count also places what follows it in a pattern:
      which ARN segment a later wildcard is in follows from the colons
      before it.
    - In a pattern (an ``Action``, ``Resource`` or ``ArnLike`` value) without
      ``literal`` the text may itself hold a wildcard, and under the
      2012-10-17 rules a policy variable. A ``*`` has no colon and still
      matches ``a:b``, and ``${aws:username}`` matches text with any number
      of colons and not its own characters. Such a segment may match any
      text at all, and nothing is known about where the wildcards after it
      stand.

    What two segments with one ``ref`` prove therefore depends on where they
    are. In literal text they are equal. A pattern segment matches a text
    segment for certain only when one of the two is ``literal``. Two pattern
    segments match the same texts when one of them is ``literal``, or when
    both stand at the same place in their patterns, where the wildcards and
    variables the text may hold mean the same in both.

    One thing is not modeled: a ``${...}`` that opens in the text of one
    segment and closes in another, or in the known text beside it. A variable
    is taken to lie within one piece, except that known text after a ``${``
    that is never closed is not trusted.

    ``node`` says that the text is an attribute of a resource that the same
    template or plan creates, as opposed to a pseudo parameter, a parameter or
    anything else. ``classify_resource`` reads it to say which node attribute
    a resource pattern is, or holds.
    """

    ref: str = ""
    colons: int | None = None
    literal: bool = False
    node: bool = False


Segment: TypeAlias = Known | Unresolved


@dataclass(frozen=True)
class PolicyValue:
    """One string of a policy: known, unresolved, or a mix of both.

    The segments are kept in a canonical form (no empty and no adjacent
    ``Known`` segments), so equal text gives equal values however it was built.
    Whether the known text is a wildcard pattern or literal text depends on
    where the value is used: an ``Action`` or ``Resource`` entry is a pattern,
    a request ARN is literal.

    ``size`` is the number of known characters plus the number of unresolved
    segments; it is what the length cap counts. It is worked out once, when the
    value is built, so that checking the cap costs nothing however long the
    value is.
    """

    segments: tuple[Segment, ...] = ()
    size: int = field(default=0, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        merged: list[Segment] = []
        pending: list[str] = []
        size = 0
        for segment in self.segments:
            if isinstance(segment, Known):
                pending.append(segment.text)
                continue
            text = "".join(pending)
            pending.clear()
            if text:
                merged.append(Known(text))
                size += len(text)
            merged.append(segment)
            size += 1
        text = "".join(pending)
        if text:
            merged.append(Known(text))
            size += len(text)
        object.__setattr__(self, "segments", tuple(merged))
        object.__setattr__(self, "size", size)

    @classmethod
    def known(cls, text: str) -> PolicyValue:
        """A value whose whole text is known."""
        return cls((Known(text),))

    @classmethod
    def unresolved(cls, ref: str = "") -> PolicyValue:
        """A value of which nothing is known."""
        return cls((Unresolved(ref),))

    @classmethod
    def of(cls, *parts: str | Segment) -> PolicyValue:
        """A value from parts in order; a plain string is known text."""
        return cls(tuple(Known(part) if isinstance(part, str) else part for part in parts))

    @classmethod
    def wrap(cls, value: PolicyValue | str) -> PolicyValue:
        """``value`` itself, or a plain string as a fully known value."""
        return value if isinstance(value, PolicyValue) else cls.known(value)

    @property
    def text(self) -> str | None:
        """The whole text when all of it is known, otherwise None."""
        if not self.segments:
            return ""
        first = self.segments[0]
        if len(self.segments) == 1 and isinstance(first, Known):
            return first.text
        return None

    @property
    def is_known(self) -> bool:
        """True when the whole text is known."""
        return self.text is not None

    @property
    def is_unresolved(self) -> bool:
        """True when no part of the text is known."""
        return bool(self.segments) and not any(isinstance(s, Known) for s in self.segments)

    def __str__(self) -> str:
        return "".join(
            s.text if isinstance(s, Known) else f"<{s.ref or 'unresolved'}>" for s in self.segments
        )


class Effect(str, Enum):
    ALLOW = "Allow"
    DENY = "Deny"


class PrincipalKind(str, Enum):
    AWS = "AWS"
    SERVICE = "Service"
    FEDERATED = "Federated"
    CANONICAL_USER = "CanonicalUser"
    # The whole Principal element is an unresolved value
    UNRESOLVED = "unresolved"


_PRINCIPAL_KINDS: dict[str, PrincipalKind] = {
    kind.value: kind for kind in PrincipalKind if kind is not PrincipalKind.UNRESOLVED
}


@dataclass(frozen=True)
class Principal:
    """One entry of a ``Principal`` or ``NotPrincipal`` element.

    ``"Principal": "*"`` is stored as kind ``AWS`` with value ``*``, which AWS
    documents as equivalent.
    """

    kind: PrincipalKind
    value: PolicyValue

    @property
    def is_anyone(self) -> bool:
        """True for the wildcard principal, which matches every caller."""
        return self.kind is PrincipalKind.AWS and self.value.text == "*"


_SET_QUALIFIERS = ("forallvalues:", "foranyvalue:")
_IF_EXISTS = "ifexists"
# The condition operators of the policy language, as the IAM User Guide spells
# them ("IAM JSON policy elements: Condition operators", read 2026-11-20). AWS
# refuses an operator in another letter case and one it does not know.
_OPERATORS = frozenset(
    {
        "StringEquals",
        "StringNotEquals",
        "StringEqualsIgnoreCase",
        "StringNotEqualsIgnoreCase",
        "StringLike",
        "StringNotLike",
        "NumericEquals",
        "NumericNotEquals",
        "NumericLessThan",
        "NumericLessThanEquals",
        "NumericGreaterThan",
        "NumericGreaterThanEquals",
        "DateEquals",
        "DateNotEquals",
        "DateLessThan",
        "DateLessThanEquals",
        "DateGreaterThan",
        "DateGreaterThanEquals",
        "Bool",
        "BinaryEquals",
        "IpAddress",
        "NotIpAddress",
        "ArnEquals",
        "ArnLike",
        "ArnNotEquals",
        "ArnNotLike",
        "Null",
    }
)
_OPERATOR_QUALIFIERS = ("ForAllValues:", "ForAnyValue:")
_OPERATOR_SUFFIX = "IfExists"
# Operators that are true when the key is absent because they require a non-match
_NEGATED_OPERATORS = frozenset(
    {
        "stringnotequals",
        "stringnotequalsignorecase",
        "stringnotlike",
        "numericnotequals",
        "datenotequals",
        "notipaddress",
        "arnnotequals",
        "arnnotlike",
    }
)
# Operators that pin a key to chosen values
_PINNING_OPERATORS = frozenset(
    {"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike"}
)
# Of those, the ones whose values are wildcard patterns (ArnEquals behaves as ArnLike)
_PATTERN_OPERATORS = frozenset({"stringlike", "arnequals", "arnlike"})


@dataclass(frozen=True)
class ConditionClause:
    """One ``operator: {key: values}`` entry of a ``Condition`` block.

    Conditions are classified, never evaluated: the evaluator has no request
    context to evaluate them against. ``operator`` and ``key`` are kept as
    written; the properties compare them case-insensitively.
    """

    operator: str
    key: str
    values: tuple[PolicyValue, ...]

    def _parts(self) -> tuple[str, str, bool]:
        name = self.operator.strip().lower()
        qualifier = ""
        for prefix in _SET_QUALIFIERS:
            if name.startswith(prefix):
                qualifier = prefix[:-1]
                name = name[len(prefix) :]
                break
        if_exists = name.endswith(_IF_EXISTS)
        if if_exists:
            name = name[: -len(_IF_EXISTS)]
        return qualifier, name, if_exists

    @property
    def qualifier(self) -> str:
        """``forallvalues``, ``foranyvalue`` or an empty string."""
        return self._parts()[0]

    @property
    def base_operator(self) -> str:
        """The operator in lower case without set qualifier and ``IfExists``."""
        return self._parts()[1]

    @property
    def if_exists(self) -> bool:
        """True for an ``...IfExists`` operator."""
        return self._parts()[2]

    @property
    def holds_when_key_absent(self) -> bool:
        """True when a request that lacks the key satisfies this clause.

        That is the case for ``...IfExists``, for ``ForAllValues`` (an empty set
        passes), for negated operators such as ``StringNotLike``, and for
        ``Null`` tested against ``true``. Such a clause does not prove that the
        key was checked, so it is no guard against a request that omits it.
        """
        qualifier, base, if_exists = self._parts()
        if if_exists:
            return True
        if qualifier == "foranyvalue":
            return False
        if qualifier == "forallvalues" or base in _NEGATED_OPERATORS:
            return True
        if base == "null":
            return bool(self.values) and all((v.text or "").lower() == "true" for v in self.values)
        return False

    def restricts(self, key: str) -> bool | None:
        """Whether this clause pins ``key``: limits requests to chosen values of it.

        True when it does, False when it does not, None when that cannot be
        told. Only True is a pin; a caller that needs a guard must not take
        None for one.

        To pin, the clause must compare ``key`` with an equality or pattern
        operator, must fail when the key is absent, and every one of its
        values must restrict, because a request passes when one value matches:

        - Under an equality operator (``StringEquals`` and the like) a value is
          compared as text, so it restricts whatever it is. That is not known
          of a value with an unresolved segment that is not ``literal``: it
          may be a policy variable, which compares the key with the request
          and not with a chosen value.
        - Under a pattern operator (``StringLike``, ``ArnLike``, ``ArnEquals``)
          a value restricts when it is one text, with no wildcard in it, or an
          ARN pattern that fixes at least the account: no wildcard, and no
          unresolved segment that may hold one, before the fifth colon. Then
          the account is fixed however a wildcard treats a colon. A reference
          marked ``literal`` holds no wildcard, so it restricts like text.
        - A pattern that leaves the account open does not restrict: ``*``,
          ``**``, ``arn:aws:*:*:*:*``, ``arn:aws:sns:us-east-1:1234*:topic``.
        - In between is a pattern whose account field holds no wildcard but
          that has one before it, such as ``arn:aws:sns:*:123456789012:*``.
          The IAM User Guide ("IAM JSON policy elements: Condition operators",
          read 2026-11-21) says of ``ArnEquals`` and ``ArnLike``: "Each of the
          six colon-delimited components of the ARN is checked separately",
          which fixes the account, and of ``StringLike`` that a wildcard may
          stand "anywhere in the string", which does not: the first ``*`` may
          take the colons and a foreign account with them. The recording under
          ``tests/fixtures/iam_oracle`` does not show which holds for
          ``ArnLike`` (``condition-arn-like-allow-unmet`` has the foreign
          account where the pattern expects the account; what would settle it
          is a context ARN whose resource part holds ``:123456789012:``). In
          a ``Resource`` element the same documentation was wrong about the
          colon, so the answer here is None for every pattern operator.
        """
        if self.key.lower() != key.lower() or self.holds_when_key_absent or not self.values:
            return False
        base = self.base_operator
        if base not in _PINNING_OPERATORS:
            return False
        verdicts = [_restricting(value, base in _PATTERN_OPERATORS) for value in self.values]
        if False in verdicts:
            return False
        return None if None in verdicts else True


# How many colons stand before the resource part of an ARN. The account is the
# field between the fourth and the fifth.
_ARN_COLONS = 5


def _restricting(value: PolicyValue, pattern: bool) -> bool | None:
    """Whether one condition value limits its key to chosen text; see ``restricts``.

    ``pattern`` says that the operator reads ``*`` and ``?`` as wildcards.
    None means that it cannot be told: the value holds text that may be a
    wildcard or a policy variable, or the answer depends on whether a wildcard
    of the operator matches a colon, or on text that is known only by
    reference.
    """
    if not pattern:
        typed = any(isinstance(part, Unresolved) and not part.literal for part in value.segments)
        return None if typed else True
    scan = _AccountScan()
    for part in value.segments:
        if isinstance(part, Unresolved):
            if not part.literal:
                # May be a wildcard, and may hold any number of colons
                return None
            scan.reference(part)
            continue
        for char in part.text:
            answer = scan.character(char)
            if answer is not _Scan.GO_ON:
                return answer
    return scan.end()


class _Scan(Enum):
    """What a character leaves open in ``_AccountScan``: the answer is not known yet."""

    GO_ON = "go on"


@dataclass
class _AccountScan:
    """How far ``_restricting`` has read a pattern value, part by part."""

    # Colons passed so far, and whether that count is exact: a reference may
    # hold colons that nobody counted, and then no later place is known
    colons: int = 0
    exact: bool = True
    # Whether the account field holds text: True, False, or None when it lies
    # inside a reference
    filled: bool | None = False
    # Whether a wildcard stands before the account field
    crossed: bool = False

    def reference(self, part: Unresolved) -> None:
        """Take in a reference that holds no wildcard."""
        if part.colons is None:
            self.exact = False
        elif part.colons == 0:
            if self.colons == _ARN_COLONS - 1:
                self.filled = True
        else:
            before, self.colons = self.colons, self.colons + part.colons
            if before < _ARN_COLONS <= self.colons and not (
                before == _ARN_COLONS - 1 and self.filled
            ):
                # The reference spans the account field: an ARN of a service
                # that writes none into it reads the same from here
                self.filled = None
            elif self.colons == _ARN_COLONS - 1:
                self.filled = None

    def character(self, char: str) -> bool | None | Literal[_Scan.GO_ON]:
        """Take in one character of known text; the answer once it is settled."""
        if char == ":":
            self.colons += 1
        elif char not in "*?":
            if self.colons == _ARN_COLONS - 1:
                self.filled = True
        elif not self.exact:
            return None
        elif self.colons == _ARN_COLONS - 1:
            # A wildcard in the account field itself
            return False
        elif self.colons < _ARN_COLONS:
            self.crossed = True
        elif self.crossed or self.filled is None:
            return None
        elif not self.filled:
            # No account in the ARN and a wildcard in its resource part
            return False
        if self.colons >= _ARN_COLONS and self.exact and self.filled and not self.crossed:
            # Every later wildcard comes after an account that is fixed
            return True
        return _Scan.GO_ON

    def end(self) -> bool | None:
        """The answer when the whole value is read and none was settled before."""
        if not self.crossed:
            # One text
            return True
        if self.exact and self.colons < _ARN_COLONS - 1:
            # A wildcard and no account field after it: any account fits
            return False
        # The account field holds no wildcard, but one stands before it
        return None


@dataclass(frozen=True)
class Statement:
    """One policy statement.

    ``resources`` and ``principals`` are None when the element is absent, which
    is normal for a trust policy (no ``Resource``) and for an identity policy
    (no ``Principal``). ``not_action``, ``not_resource`` and ``not_principal``
    say that the values came from the ``Not...`` form of the element.
    ``condition_unresolved`` is True when all or part of the ``Condition`` block
    is an unresolved value, so the statement may carry conditions that are not
    listed in ``conditions``.

    ``assumed`` is True for a statement that holds only under an assumption of
    whoever built it: the statement is in the policy, or says what it says,
    only if something that the input does not settle is true. A document that
    was rebuilt and not read, and a statement that a condition of a template
    may leave out, are the cases. Such a statement can never make an answer
    certain. The evaluator answers ``conditional`` at most for an Allow that
    is ``assumed``, and a Deny that is ``assumed`` may apply: it caps what it
    covers at ``conditional`` and takes nothing away. What the assumption is
    stays with the caller; ``parse_policy`` never sets the flag, and a caller
    sets it on a parsed statement with ``dataclasses.replace``.

    A statement that AWS refuses cannot be built. ``parse_policy`` and a
    statement made by hand go through the same check, ``_shape_problem``: an
    ``Action``, ``Resource`` or ``Principal`` element that is there holds at
    least one value, the ``Not...`` form of an element says nothing without
    the element, and no value is over ``MAX_PATTERN_LENGTH``. Without the
    check ``NotAction`` with no action at all would read as "every action".

    Two things a statement made by hand does not get from that check, because
    they are decided before a statement exists. Its known text stands for
    itself: only ``parse_policy`` reads ``${...}`` as a policy variable, by the
    ``Version`` of the document. And the operator of a condition is not held
    to the grammar; a condition is never evaluated, so whatever it says it can
    only make an answer less certain.

    Raises:
        PolicyParseError: if the statement has a shape that AWS refuses.
        PolicyLimitError: if one of its values is over the size cap.
    """

    effect: Effect
    actions: tuple[PolicyValue, ...]
    not_action: bool = False
    resources: tuple[PolicyValue, ...] | None = None
    not_resource: bool = False
    principals: tuple[Principal, ...] | None = None
    not_principal: bool = False
    conditions: tuple[ConditionClause, ...] = ()
    condition_unresolved: bool = False
    sid: str | None = None
    assumed: bool = False

    def __post_init__(self) -> None:
        problem = _shape_problem(self)
        if problem:
            raise PolicyParseError(f"statement {problem}")
        for value in _values(self):
            if value.size > MAX_PATTERN_LENGTH:
                raise PolicyLimitError(
                    f"statement holds a value of size {value.size}, the cap is {MAX_PATTERN_LENGTH}"
                )

    @property
    def unconditional(self) -> bool:
        """True when the statement applies for certain, whatever the request context is.

        That is a statement without a condition that does not rest on an assumption.
        """
        return not self.conditions and not self.condition_unresolved and not self.assumed


def _shape_problem(statement: Statement) -> str:
    """What makes a statement one that AWS refuses, or an empty string.

    THE ONE CHECK of a statement's shape: the parser reaches it through the
    statement it builds, and nothing else can build one without it. Each line
    is a refusal that ``parse_policy`` documents with its recorded case.
    """
    if not statement.actions:
        return "has neither Action nor NotAction, or an empty one"
    if statement.resources is not None and not statement.resources:
        return "has an empty Resource or NotResource element"
    if statement.principals is not None and not statement.principals:
        return "has an empty Principal or NotPrincipal element"
    if statement.not_resource and statement.resources is None:
        return "is marked NotResource and has no such element"
    if statement.not_principal and statement.principals is None:
        return "is marked NotPrincipal and has no such element"
    return ""


def _values(statement: Statement) -> Iterator[PolicyValue]:
    """Every value a statement holds: actions, resources, principals, condition values."""
    yield from statement.actions
    yield from statement.resources or ()
    for principal in statement.principals or ():
        yield principal.value
    for clause in statement.conditions:
        yield from clause.values


@dataclass(frozen=True)
class Policy:
    """A parsed policy document.

    ``version`` is None when the document has no ``Version`` element; AWS then
    applies the 2008-10-17 rules, under which ``${...}`` is literal text.
    ``source`` is a caller-chosen label used when a decision cites a statement.

    ``parse_policy`` gives a policy at least one statement, because AWS refuses
    a document without any. One built by hand with none allows nothing.
    """

    statements: tuple[Statement, ...]
    version: str | None = None
    source: str = ""


@dataclass(frozen=True)
class OpaquePolicy:
    """A policy that exists but could not be parsed or evaluated.

    The evaluator assumes it may allow anything and may deny anything, so it
    adds reach of ``unknown`` certainty and keeps every other grant out of the
    ``definite`` set.

    ``allow_only`` is for a policy that is known to hold no Deny statement
    although its text is not available, such as an AWS managed policy that is
    not vendored. It still adds reach of ``unknown`` certainty, to any action
    on any resource, but it leaves the answers that come from the other
    policies as they are. Set it only on that knowledge: a Deny that was
    promised away turns a wrong ``definite`` into a false finding.

    ``over_limit`` says why the policy could not be read: it is larger than one
    of the ``MAX_*`` caps (``PolicyLimitError``). Such a policy is there in
    full and was not analyzed, which is a different thing to report than a
    policy whose text is not available. The evaluator treats both alike.
    """

    reason: str
    source: str = ""
    allow_only: bool = False
    over_limit: bool = False


PolicyDocument: TypeAlias = Policy | OpaquePolicy


def parse_policy(document: object, *, source: str = "") -> Policy:
    """Parse an IAM policy document.

    ``document`` is a JSON string or a mapping with a ``Statement`` element.
    ``Statement``, ``Action``, ``Resource`` and the other list-valued elements
    accept one value or a list. Wherever a string is expected a
    :class:`PolicyValue` is accepted too; given in place of a list it stands
    for an unresolved string or list of strings.

    YAML loaders turn an unquoted ``2012-10-17`` into a date and digits into an
    integer; a date is accepted for ``Version`` and an integer for an account
    id, a ``Sid`` and a condition value.

    Under ``Version`` 2012-10-17 each ``${...}`` policy variable in a resource
    or condition value becomes an :class:`Unresolved` segment whose ``ref`` is
    the variable as written. ``${$}`` becomes a literal dollar sign; ``${*}``
    and ``${?}`` stay unresolved because a pattern cannot express a literal
    wildcard character. Under 2008-10-17, and in a document with no
    ``Version``, which AWS reads as 2008-10-17, the text is kept literally.

    What AWS refuses is refused here. Beside text that is not JSON and
    elements of the wrong type, that is, with a recorded case for each:

    - statements without a document, one or a list of them
      (``malformed-bare-statement``, ``malformed-bare-statement-list``), and a
      document without statements (``malformed-empty-statement-list``,
      ``malformed-null-statement``);
    - an element name, a principal type or a condition operator in another
      letter case (``spelling-statement``, ``spelling-effect``,
      ``spelling-principal-type``, ``spelling-operator-lower-met`` and their
      siblings), and one that the grammar does not have
      (``malformed-unknown-statement-element``,
      ``malformed-condition-unknown-operator``);
    - an element twice, or beside its ``Not`` form
      (``malformed-duplicate-effect``, ``malformed-action-and-not-action``);
    - a ``Version`` that is no version, an ``Effect`` that is neither Allow
      nor Deny (``malformed-version-unknown``, ``malformed-effect-maybe``);
    - under 2012-10-17, a ``${`` that is never closed
      (``variable-unterminated``).

    The value of ``Effect`` is not among them: AWS reads ``allow`` and ``DENY``
    as it reads ``Allow`` and ``Deny`` (``spelling-allow-lower``,
    ``spelling-allow-upper``, ``spelling-deny-lower``).

    One refused shape cannot be told here, because it depends on where the
    policy is attached: a ``Principal`` in an identity policy
    (``malformed-principal-in-identity-policy``) is a valid statement of a
    resource policy. The evaluator refuses it, and every other statement that
    does not fit its place, when it puts the policy to use
    (``threatcode.iam.evaluate``, ``_usable``).

    Raises:
        PolicyParseError: if the input is not valid JSON, is not shaped like a
            policy document, uses an element the IAM grammar does not have, or
            leaves ``Version``, ``Effect`` or a statement itself unresolved.
        PolicyLimitError: if it exceeds one of the ``MAX_*`` caps.
    """
    data = _decode(document)
    if "Statement" not in data:
        if "Effect" in data:
            raise PolicyParseError(
                "policy is a statement without a document; AWS takes a statement only "
                "inside the Statement element of a policy document"
            )
        raise PolicyParseError("policy document has no Statement element")
    _only_keys(data, _DOCUMENT_KEYS, "policy document")
    version = _version(data.get("Version"))
    raw_statements = data["Statement"]

    items: list[object]
    if isinstance(raw_statements, Mapping):
        items = [raw_statements]
    elif isinstance(raw_statements, (list, tuple)):
        items = list(raw_statements)
    else:
        raise PolicyParseError(
            f"Statement is {_describe(raw_statements)}, expected a statement or a list"
        )
    if not items:
        raise PolicyParseError("Statement is an empty list; a policy needs a statement")
    if len(items) > MAX_STATEMENTS:
        raise PolicyLimitError(f"policy has {len(items)} statements, the cap is {MAX_STATEMENTS}")

    counter = _ValueCounter()
    variables = version == VERSION_2012
    statements = tuple(
        _statement(item, index, variables, counter) for index, item in enumerate(items)
    )
    return Policy(statements=statements, version=version, source=source)


def load_policy(document: object, *, source: str = "") -> PolicyDocument:
    """Parse a policy, returning an :class:`OpaquePolicy` where parsing fails.

    Use this when the result goes straight to the evaluator: a policy that
    cannot be read then counts as "may allow and may deny anything" instead of
    being dropped. One that is over a size cap says so (``over_limit``).
    """
    try:
        return parse_policy(document, source=source)
    except PolicyParseError as error:
        return OpaquePolicy(
            reason=str(error), source=source, over_limit=isinstance(error, PolicyLimitError)
        )


class _ValueCounter:
    """Counts values across one document against ``MAX_VALUES``."""

    __slots__ = ("total",)

    def __init__(self) -> None:
        self.total = 0

    def add(self, count: int) -> None:
        self.total += count
        if self.total > MAX_VALUES:
            raise PolicyLimitError(f"policy holds more than {MAX_VALUES} values")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyParseError(f"element {key!r} appears more than once")
        result[key] = value
    return result


def _decode(document: object) -> Mapping[object, object]:
    data = document
    if isinstance(document, str):
        if len(document) > MAX_DOCUMENT_CHARS:
            raise PolicyLimitError(
                f"policy text is {len(document)} characters, the cap is {MAX_DOCUMENT_CHARS}"
            )
        try:
            data = load_json_text(document, object_pairs_hook=_reject_duplicate_keys)
        except ParseError as error:
            raise PolicyParseError(f"policy is not valid JSON: {error}") from error
    if isinstance(data, PolicyValue):
        raise PolicyParseError("policy document is an unresolved value")
    if isinstance(data, Mapping):
        return data
    if isinstance(data, (list, tuple)):
        raise PolicyParseError(
            "policy is a list of statements without a document; AWS takes statements only "
            "inside the Statement element of a policy document"
        )
    raise PolicyParseError(f"policy is {_describe(data)}, expected a document")


def _describe(raw: object) -> str:
    return "null" if raw is None else f"a {type(raw).__name__}"


def _only_keys(mapping: Mapping[object, object], allowed: frozenset[str], where: str) -> None:
    for key in mapping:
        if key not in allowed:
            raise PolicyParseError(f"{where} has an element the IAM grammar does not: {key!r}")


def _version(raw: object) -> str | None:
    if raw is None:
        return None
    text: str | None
    if isinstance(raw, datetime.datetime):
        text = raw.date().isoformat()
    elif isinstance(raw, datetime.date):
        text = raw.isoformat()
    elif isinstance(raw, str):
        text = raw
    elif isinstance(raw, PolicyValue):
        text = raw.text
    else:
        raise PolicyParseError(f"Version is {_describe(raw)}, expected a date string")
    if text is None:
        raise PolicyParseError("Version is an unresolved value")
    if text not in _VERSIONS:
        raise PolicyParseError(f"Version {text!r} is not a policy language version")
    return text


def _statement(raw: object, index: int, variables: bool, counter: _ValueCounter) -> Statement:
    """One statement; ``variables`` says whether ``${...}`` is a policy variable in it."""
    where = f"statement {index}"
    if not isinstance(raw, Mapping):
        raise PolicyParseError(f"{where} is {_describe(raw)}, expected a mapping")
    _only_keys(raw, _STATEMENT_KEYS, where)

    action = _either(raw, "Action", "NotAction", where)
    if action is None:
        raise PolicyParseError(f"{where} has neither Action nor NotAction")
    resource = _either(raw, "Resource", "NotResource", where)
    principal = _either(raw, "Principal", "NotPrincipal", where)
    conditions, condition_unresolved = _conditions(
        raw.get("Condition"), f"{where} Condition", variables, counter
    )
    return Statement(
        effect=_effect(raw.get("Effect"), where),
        actions=_strings(action[0], f"{where} {action[1]}", False, counter),
        not_action=action[1] == "NotAction",
        resources=(
            None
            if resource is None
            else _strings(resource[0], f"{where} {resource[1]}", variables, counter)
        ),
        not_resource=resource is not None and resource[1] == "NotResource",
        principals=(
            None
            if principal is None
            else _principals(principal[0], f"{where} {principal[1]}", counter)
        ),
        not_principal=principal is not None and principal[1] == "NotPrincipal",
        conditions=conditions,
        condition_unresolved=condition_unresolved,
        sid=_sid(raw.get("Sid"), where),
    )


def _either(
    raw: Mapping[object, object], positive: str, negative: str, where: str
) -> tuple[object, str] | None:
    """The value and name of whichever of two exclusive elements is present."""
    if positive in raw and negative in raw:
        raise PolicyParseError(f"{where} has both {positive} and {negative}")
    for name in (positive, negative):
        if name in raw:
            return raw[name], name
    return None


def _effect(raw: object, where: str) -> Effect:
    """The effect, in whatever letter case it is written.

    AWS reads ``allow`` and ``ALLOW`` as Allow and ``deny`` as Deny: the
    recorded cases spelling-allow-lower, spelling-allow-upper and
    spelling-deny-lower are evaluated, not refused.
    """
    text = raw.text if isinstance(raw, PolicyValue) else raw
    if isinstance(text, str):
        for effect in Effect:
            if text.lower() == effect.value.lower():
                return effect
    if isinstance(raw, PolicyValue) and text is None:
        raise PolicyParseError(f"{where} Effect is an unresolved value")
    raise PolicyParseError(f"{where} Effect must be Allow or Deny")


def _sid(raw: object, where: str) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, PolicyValue):
        return raw.text
    if isinstance(raw, str):
        return raw
    # A number is refused too (recorded: nowhere-malformed-sid-number)
    raise PolicyParseError(f"{where} Sid is {_describe(raw)}, expected a string")


def _integer(raw: int, where: str) -> str:
    # str() of a huge int is refused by Python 3.11+ and is no account id anyway
    if raw.bit_length() > 128:
        raise PolicyParseError(f"{where} holds an integer too large to be a value")
    return str(raw)


def _items(raw: object, where: str, counter: _ValueCounter, *, allow_empty: bool) -> list[object]:
    items = list(raw) if isinstance(raw, (list, tuple)) else [raw]
    if not items and not allow_empty:
        raise PolicyParseError(f"{where} is an empty list")
    counter.add(max(1, len(items)))
    return items


def _capped(value: PolicyValue, where: str) -> PolicyValue:
    if value.size > MAX_PATTERN_LENGTH:
        raise PolicyLimitError(
            f"{where} holds a value of size {value.size}, the cap is {MAX_PATTERN_LENGTH}"
        )
    return value


def _strings(
    raw: object, where: str, variables: bool, counter: _ValueCounter
) -> tuple[PolicyValue, ...]:
    """Action or resource values: strings only."""
    values: list[PolicyValue] = []
    for item in _items(raw, where, counter, allow_empty=False):
        if isinstance(item, PolicyValue):
            value = item
        elif isinstance(item, str):
            value = PolicyValue.known(item)
        else:
            raise PolicyParseError(f"{where} holds {_describe(item)}, expected a string")
        value = _capped(value, where)
        values.append(_expand_variables(value, where) if variables else value)
    return tuple(values)


def _principals(raw: object, where: str, counter: _ValueCounter) -> tuple[Principal, ...]:
    if isinstance(raw, PolicyValue):
        if raw.text is None:
            counter.add(1)
            return (Principal(PrincipalKind.UNRESOLVED, _capped(raw, where)),)
        raw = raw.text
    if isinstance(raw, str):
        if raw != "*":
            raise PolicyParseError(f'{where} is a string other than "*"; name a principal type')
        counter.add(1)
        return (Principal(PrincipalKind.AWS, PolicyValue.known("*")),)
    if not isinstance(raw, Mapping):
        raise PolicyParseError(f'{where} is {_describe(raw)}, expected "*" or a mapping')
    if not raw:
        raise PolicyParseError(f"{where} is an empty mapping")

    principals: list[Principal] = []
    for key, entries in raw.items():
        kind = _PRINCIPAL_KINDS.get(key) if isinstance(key, str) else None
        if kind is None:
            raise PolicyParseError(f"{where} has an unknown principal type: {key!r}")
        for item in _items(entries, f"{where}.{key}", counter, allow_empty=False):
            if isinstance(item, PolicyValue):
                value = item
            elif isinstance(item, str):
                value = PolicyValue.known(item)
            elif isinstance(item, int) and not isinstance(item, bool):
                value = PolicyValue.known(_integer(item, f"{where}.{key}"))
            else:
                raise PolicyParseError(
                    f"{where}.{key} holds {_describe(item)}, expected a string or an account id"
                )
            principals.append(Principal(kind, _capped(value, f"{where}.{key}")))
    return tuple(principals)


def _conditions(
    raw: object, where: str, variables: bool, counter: _ValueCounter
) -> tuple[tuple[ConditionClause, ...], bool]:
    if raw is None:
        return (), False
    if isinstance(raw, PolicyValue):
        return (), True
    if not isinstance(raw, Mapping):
        raise PolicyParseError(f"{where} is {_describe(raw)}, expected a mapping")

    clauses: list[ConditionClause] = []
    unresolved = False
    for operator, keys in raw.items():
        if not isinstance(operator, str):
            raise PolicyParseError(f"{where} has an operator that is not a string: {operator!r}")
        if not _is_operator(operator):
            raise PolicyParseError(
                f"{where} has a condition operator the IAM grammar does not: {operator!r}"
            )
        if isinstance(keys, PolicyValue):
            unresolved = True
            continue
        if not isinstance(keys, Mapping):
            raise PolicyParseError(f"{where}.{operator} is {_describe(keys)}, expected a mapping")
        for key, entries in keys.items():
            if not isinstance(key, str):
                raise PolicyParseError(f"{where}.{operator} has a key that is not a string")
            spot = f"{where}.{operator}.{key}"
            values = tuple(
                _condition_value(item, spot, variables)
                for item in _items(entries, spot, counter, allow_empty=True)
            )
            clauses.append(ConditionClause(operator=operator, key=key, values=values))
    return tuple(clauses), unresolved


def _is_operator(name: str) -> bool:
    """Whether ``name`` is a condition operator, spelled as AWS spells it.

    That is one of ``_OPERATORS``, with ``IfExists`` after it or without, and
    with a set qualifier before it or without. AWS refuses any other letter
    case and any other name: the recorded cases spelling-operator-lower-met,
    spelling-operator-upper-unmet, spelling-qualifier-lower-unmet and
    malformed-condition-unknown-operator.
    """
    for qualifier in _OPERATOR_QUALIFIERS:
        if name.startswith(qualifier):
            name = name[len(qualifier) :]
            break
    if name.endswith(_OPERATOR_SUFFIX) and name != _OPERATOR_SUFFIX:
        name = name[: -len(_OPERATOR_SUFFIX)]
    return name in _OPERATORS


def _condition_value(raw: object, where: str, variables: bool) -> PolicyValue:
    """A condition value: a string, or the number, Boolean or date YAML and JSON allow."""
    if isinstance(raw, PolicyValue):
        value = raw
    elif isinstance(raw, str):
        value = PolicyValue.known(raw)
    elif isinstance(raw, bool):
        value = PolicyValue.known("true" if raw else "false")
    elif isinstance(raw, int):
        value = PolicyValue.known(_integer(raw, where))
    elif isinstance(raw, float):
        value = PolicyValue.known(repr(raw))
    elif isinstance(raw, datetime.date):
        value = PolicyValue.known(raw.isoformat())
    else:
        raise PolicyParseError(f"{where} holds {_describe(raw)}, expected a scalar")
    value = _capped(value, where)
    return _expand_variables(value, where) if variables else value


def _expand_variables(value: PolicyValue, where: str) -> PolicyValue:
    """Replace each ``${...}`` in the known text with an unresolved segment.

    This is the 2012-10-17 reading: a policy variable stands for a value of
    the request, and ``${$}`` is a dollar sign.

    Raises:
        PolicyParseError: if a ``${`` is never closed. AWS refuses such a
            policy (the recorded case variable-unterminated). Where unresolved
            text follows, the closing brace may be in it, and nothing after
            the ``${`` is trusted instead.
    """
    parts: list[Segment] = []
    unclosed = False
    final = len(value.segments) - 1
    for position, segment in enumerate(value.segments):
        if isinstance(segment, Unresolved):
            parts.append(segment)
            continue
        if unclosed:
            # The brace that closes the variable may be in this text: none of it
            # can be trusted to stand for itself
            parts.append(Unresolved())
            continue
        text = segment.text
        start = 0
        while True:
            opening = text.find("${", start)
            if opening < 0:
                parts.append(Known(text[start:]))
                break
            parts.append(Known(text[start:opening]))
            closing = text.find("}", opening + 2)
            if closing < 0:
                if position == final:
                    raise PolicyParseError(f"{where} holds a ${{ that is never closed")
                # No closing brace here: nothing after this point can be trusted as literal
                parts.append(Unresolved(text[opening:]))
                unclosed = True
                break
            variable = text[opening : closing + 1]
            parts.append(Known("$") if variable == "${$}" else Unresolved(variable))
            start = closing + 1
    return PolicyValue(tuple(parts))

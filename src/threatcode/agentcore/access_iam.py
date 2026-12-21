"""The questions the access analysis puts to the IAM evaluator, in one place.

Every use of ``threatcode.iam`` by the analysis is in this module, so that a change of
that package is a change here and nowhere else. It holds four things:

- ``shape_of``: how a resource pattern is written (everything, a glob, literal text,
  anchored to a node, or not known), from ``iam.classify_resource``. A pattern is
  anchored to a node by a reference to it, and just as much by the text of its ARN
  where the input states that text (``StatedArns``): a plan over infrastructure that
  is deployed already holds no reference to a deployed resource, it holds its ARN.
- ``Questions``: the questions of one analysis (``listed``, ``decide``, ``trusts``),
  each counted in ``operations``, each answered as ``Cited`` statements with the
  evidence and the assumptions a report needs.
- The one fact about a graph that the evaluator cannot know and that the analysis
  adds: two nodes are two resources. A pattern anchored to a node by reference never
  matches the ARN of another node, whether it stands in an Allow, a Deny or a
  permissions boundary. The evaluator sees two references that may hold the same text
  and answers "maybe", which would turn a Deny on one runtime into a doubt about every
  other one. So each question about a node is asked of the role's policies without the
  patterns that are anchored to other nodes (``_RoleView``). In the same way a pattern
  that names exactly one node does not match what lies under that node, and one that
  names what lies under a node does not match the node itself. The nodes a node's own
  ARN names are its parents (a policy engine for its policies): a pattern on what
  lies under a parent stays in the question, and a pattern that names one resource by
  several nodes (a policy by the ids of its engine and itself) is about that resource
  and no other. The one exception is stated by the input itself: nodes for which it
  gives the very same ARN are one resource under several addresses
  (``Questions.same_resource``), and a pattern anchored to one of them, a Deny above
  all, is kept in the questions about the others.
- ``proposed_assumptions``: a literal account, region or partition in a pattern
  matches the ARN of a node only if the input is deployed there. The evaluator takes
  an assumption as a reference and the text it is taken to have, so the text comes from
  the patterns of the role that is asked about.

How the evaluator's own notions are used:

- ``iam.classify_resource`` tells "is exactly this reference" from "holds this
  reference"; ``shape_of`` reads its kinds by value, and tells a pattern on a node from
  one on what lies under it by whether anything follows the reference.
- A statement that holds only under an assumption of the role assembly is marked
  ``Statement.assumed``, and a grant says so in ``Grant.assumed``. It is no condition of
  the input and is never listed as one: what the statement rests on is in
  ``RolePolicy.assumptions``, which every answer from the policy names.
- ``iam.decide`` is told the account of a resource the input does not create
  (``resource_account``), so that a rule for one account does not answer for two; the
  answer is then conditional unless the account is the role's own for certain.
- A binding may hold a composed value: ``access_adapters.RoleArns.bindings`` binds the
  reference of each node's ARN to the ARN written out.
- ``Questions.admitted`` is the gate of the capability catalog on the resource policy
  of a target: the policy is given to ``iam.decide`` as the policy on the resource, and
  the one form of Deny the evaluator cannot read, the caller pin, is read here.
"""

from __future__ import annotations

import dataclasses
import functools
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Final

from threatcode import iam
from threatcode.iam.policy import (
    Known,
    OpaquePolicy,
    Policy,
    PolicyDocument,
    PolicyValue,
    Segment,
    Statement,
)
from threatcode.iam.roles import (
    ACCOUNT_REFERENCE,
    ARN,
    PARTITION_REFERENCE,
    REGION_REFERENCE,
    RoleModel,
    RolePolicy,
    node_reference,
    split_node_reference,
    written_attribute,
)
from threatcode.models.threat import (
    AssumptionKind,
    BoundaryEvidence,
    DenySetAside,
    GrantEvidence,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
    weakest_certainty,
)

__all__ = [
    "ASSUME_ROLE",
    "CALLED_VIA_KEYS",
    "EVERY_RESOURCE",
    "GENERATED_SUFFIX",
    "GENERATED_SUFFIX_LENGTH",
    "ROLE_STEP_BUDGET",
    "SECURE_TRANSPORT",
    "Admission",
    "AllowSetAside",
    "CallerPin",
    "Cited",
    "LimitExceeded",
    "PASS_ROLE",
    "PatternKind",
    "PatternShape",
    "Questions",
    "StatedArns",
    "StepBudget",
    "account_of",
    "allowed_only_through_a_service",
    "applies_only_without_tls",
    "in_own_account",
    "other_account",
    "proposed_assumptions",
    "references_in",
    "shape_of",
    "trusted_principals",
]

# The steps the evaluator may take for one role, over all the questions about it. One
# question about an ordinary policy takes a few hundred steps, so this is room for some
# ten thousand questions; a policy built to be expensive uses it up in a second or two,
# and its role is then reported as not evaluable.
ROLE_STEP_BUDGET: Final = 5_000_000

# The action a trust policy has to allow for a role to be assumed
ASSUME_ROLE: Final = "sts:AssumeRole"
# The actions a request to assume a role may need beside sts:AssumeRole, which the trust
# policy of that role has to allow as well (``capabilities.FURTHER_ACTIONS``)
_WITH_THE_TRUST_POLICY: Final = frozenset(
    {"sts:assumerole", "sts:tagsession", "sts:setsourceidentity", "sts:setcontext"}
)

# The action that hands a role to a service, or to a resource that runs as it
PASS_ROLE: Final = "iam:PassRole"  # noqa: S105 - an IAM action, not a credential

# The resource of an action that takes no resource type: only `*` grants it
EVERY_RESOURCE: Final = PolicyValue.known("*")

# The attribute that stands for what AWS adds to a name to make an id: the six
# characters after the name of a secret. An ARN that ends in it is the ARN of one
# resource, and everything that starts as the ARN does up to there continues it:
# ``secret:name-??????`` is the way AWS documents to name one secret
# (``access_adapters.RoleArns``, ``Questions.confined_to``).
GENERATED_SUFFIX: Final = written_attribute("generated-suffix")
# How many characters AWS adds to the name of a secret, after the hyphen
GENERATED_SUFFIX_LENGTH: Final = 6

# Raised by every question when the evaluator runs out of steps or meets a value over
# its size cap. The role it was asked about is not evaluable.
LimitExceeded = iam.MatchLimitError
StepBudget = iam.StepBudget


class PatternKind(str, Enum):
    """How a resource pattern of a statement is written."""

    # `*`
    EVERYTHING = "everything"
    # A wildcard that is not confined to one resource of the input
    GLOB = "glob"
    # One resource named by text
    LITERAL = "literal"
    # One node of the input, or its sub-resources, named by reference
    ANCHORED = "anchored"
    # Part of it is not known, so what it covers cannot be said
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class PatternShape:
    """The kind of a pattern and, for an anchored one, what it is anchored to.

    ``node`` is the address of the node. ``exact`` says that the pattern names that
    node and nothing else; an anchored pattern that is not exact names what lies under
    the node (its ARN followed by ``/`` or ``:`` and more) and never the node itself.

    A pattern is anchored to a node when it is a reference to the ARN of the node, or
    the text the input states for that ARN, alone or followed by a sub-resource: a
    character that starts what lies under a resource of the node's kind
    (``StatedArns.continued``), and more. The two are the same grant, and nothing that
    reads a shape can tell them apart. The ARN of a role followed by ``/*`` is no
    sub-resource of the role but every role on a longer path: a ``GLOB`` that begins as
    the role does, as the same text written out is.

    A ``GLOB`` has a ``node`` too when it begins as one node of the input does: its one
    node reference, or the stated text of the node's ARN, stands before every wildcard,
    as in the ARN of a bucket followed by ``*``. Whatever such a pattern matches starts
    with the text up to there. It is still a glob: whether that text is the ARN of the
    node, so that the pattern is confined to the node and what continues its ARN, is
    for the matcher to say (``Questions.confined_to``), and it may match a second
    resource whose ARN starts the same way.

    ``beside`` marks a ``GLOB`` that is a reference to the ARN of its node followed by
    a character that is no wildcard and does not start what lies under the node, as
    ``${Role.Arn}/*``: such a pattern never matches the node itself, whatever else it
    matches, which the matcher cannot see in a reference. The same text written out
    needs no mark: it is a glob with no node (``StatedArns.holders``), and the matcher
    compares it with the node's ARN as text.
    """

    kind: PatternKind
    node: str = ""
    exact: bool = False
    beside: bool = False


# What can follow the ARN of a resource in the ARN of something that lies under it, for
# a resource of a kind the analysis was not told about (``StatedArns.continued``)
_SEPARATORS: Final = frozenset("/:")
_WILDCARDS: Final = frozenset("*?")


class StatedArns:
    """The nodes whose ARN the input states as text, by that text.

    A template names a resource of its own by reference. A plan over infrastructure
    that is deployed already knows the ARN of everything that exists, and a policy of
    the same plan that reads such an ARN holds its text and no reference. Text that is
    the stated ARN of a node names that node, exactly as a reference does: an ARN is
    the ARN of one resource. This table is what lets every reader of a pattern see
    that (``shape_of``).

    Where several nodes state one ARN (``Questions.same_resource``) the text stands
    for the first of them by address; the others are that resource too, and a question
    about any of them keeps what is anchored to the first.
    """

    def __init__(
        self,
        by_text: Mapping[str, str] | None = None,
        continued: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        self._by_text: dict[str, str] = {}
        for text in sorted(by_text or {}):
            if text and not _WILDCARDS.intersection(text):
                # Text that would be read as a wildcard names no one resource
                self._by_text[text] = (by_text or {})[text]
        self._lengths = tuple(sorted({len(text) for text in self._by_text}))
        self._continued: Mapping[str, frozenset[str]] = MappingProxyType(dict(continued or {}))

    def continued(self, node: str) -> frozenset[str]:
        """The characters that start the ARN of what lies under ``node``.

        What the ARN formats of the node's kind say (``access_adapters.continued_by``):
        ``/`` for a bucket, ``:`` for a function, nothing for a role or a secret, whose
        ARN followed by ``/`` and more is the ARN of another role or secret. The
        analysis says it of every node (``Questions.same_resource``); for a node it was
        not told about, ``/`` and ``:``, the separators of ARNs in general.
        """
        return self._continued.get(node, _SEPARATORS)

    def __bool__(self) -> bool:
        return bool(self._by_text)

    def node(self, text: str) -> str:
        """The node whose stated ARN is exactly ``text``; empty when there is none."""
        return self._by_text.get(text, "")

    def holders(self, text: str) -> tuple[tuple[str, str], ...]:
        """The nodes whose stated ARN ``text`` begins with, each with what follows it.

        The shortest ARN first. An ARN counts only where it ends in ``text``: at the
        end of the text, before a character that starts what lies under the node
        (``continued``), or before a wildcard. Text that merely starts with the same
        characters is the ARN of something else: ``runtime/a-0123456789x`` is not under
        ``runtime/a-0123456789``, and ``role/team/member`` is not under ``role/team``.

        The prefixes that are looked up are those as long as some stated ARN, so the
        cost follows the number of distinct lengths in the table and not the length of
        the text.
        """
        found: list[tuple[str, str]] = []
        for length in self._lengths:
            if length > len(text):
                break
            node = self._by_text.get(text[:length])
            if node is None:
                continue
            if length < len(text) and text[length] not in self.continued(node) | _WILDCARDS:
                continue
            found.append((node, text[length:]))
        return tuple(found)


_NOTHING_STATED: Final = StatedArns()

# iam.ScopeKind by value, so that the kinds the second IAM fix round adds are read
# without a change here: every kind that names one node by reference is anchored
_ANCHORED_KINDS: Final = frozenset(
    {"reference", "reference_suffix", "reference_in_text", "reference_subresources"}
)
_PLAIN_KINDS: Final[Mapping[str, PatternKind]] = MappingProxyType(
    {
        "everything": PatternKind.EVERYTHING,
        "glob": PatternKind.GLOB,
        "literal": PatternKind.LITERAL,
    }
)
_NOT_KNOWN: Final = PatternShape(PatternKind.UNKNOWN)


def shape_of(pattern: PolicyValue, stated: StatedArns = _NOTHING_STATED) -> PatternShape:
    """Say how a resource pattern is written. A pure function of its arguments.

    ``stated`` are the ARNs the input states as text. A pattern that is such a text,
    or begins with one, is read as the same pattern written with a reference to that
    node is: anchored to the node when the ARN stands alone or is followed by a
    sub-resource, and a glob that begins as the node when a wildcard follows it.
    Without the table, text names no node of the input. The analysis reads every
    pattern with the table of its input (``Questions.shape``).
    """
    scope = iam.classify_resource(pattern)
    kind = scope.kind.value
    if kind in _ANCHORED_KINDS:
        named = split_node_reference(scope.reference)
        if named is None:
            return _NOT_KNOWN
        if kind == _BELOW_A_REFERENCE and not _starts_under(scope.suffix, named[0], stated):
            # What follows the reference continues no ARN of the node's kind: the
            # pattern also names other resources whose ARN begins as the node's does
            return PatternShape(PatternKind.GLOB, named[0], beside=True)
        # The pattern names the node itself when nothing follows the reference; with
        # text after it, it names something under the node, one thing or all of them
        last = pattern.segments[-1]
        exact = not isinstance(last, Known) and last.ref == scope.reference
        return PatternShape(PatternKind.ANCHORED, named[0], exact)
    plain = _PLAIN_KINDS.get(kind)
    if plain is None:
        return _NOT_KNOWN
    if plain is PatternKind.EVERYTHING:
        return PatternShape(plain)
    by_text = _stated_shape(pattern, stated) if stated else None
    if by_text is not None:
        return by_text
    if plain is PatternKind.GLOB:
        return PatternShape(plain, _begins_as(pattern))
    return PatternShape(plain)


# The kind of scope (``iam.ScopeKind``) of a reference followed by ``/`` or ``:`` and a
# wildcard, which the IAM package reads as what lies below one resource
_BELOW_A_REFERENCE: Final = "reference_subresources"


def _starts_under(suffix: PolicyValue, node: str, stated: StatedArns) -> bool:
    """Whether what follows the ARN of ``node`` in a pattern starts what lies under it."""
    first = suffix.segments[0] if suffix.segments else None
    return isinstance(first, Known) and bool(first.text) and first.text[0] in stated.continued(node)


def _stated_shape(pattern: PolicyValue, stated: StatedArns) -> PatternShape | None:
    """The shape of text that begins with the stated ARN of a node; None for any other.

    Of the nodes whose ARN the text begins with, the one with the longest ARN is the
    one the text is about: a policy lies under its engine, and its ARN begins with the
    ARN of the engine.
    """
    written = pattern.text
    if written is None:
        return None
    holders = stated.holders(written)
    if not holders:
        return None
    node, rest = holders[-1]
    if not rest:
        return PatternShape(PatternKind.ANCHORED, node, exact=True)
    if rest[0] in stated.continued(node):
        return PatternShape(PatternKind.ANCHORED, node, exact=False)
    # A wildcard: holders lists a node only where what follows its ARN continues it
    return PatternShape(PatternKind.GLOB, node)


def _begins_as(pattern: PolicyValue) -> str:
    """The node whose reference a glob holds before its first wildcard; empty for none."""
    for segment in pattern.segments:
        if isinstance(segment, Known):
            if iam.has_wildcard(segment.text):
                return ""
        elif segment.node:
            named = split_node_reference(segment.ref)
            return named[0] if named is not None else ""
    return ""


def references_in(value: PolicyValue) -> frozenset[str]:
    """The addresses of the nodes a value names by reference."""
    found: set[str] = set()
    for segment in value.segments:
        if isinstance(segment, Known) or not segment.ref:
            continue
        named = split_node_reference(segment.ref)
        if named is not None:
            found.add(named[0])
    return frozenset(found)


def trusted_principals(document: PolicyDocument) -> tuple[PolicyValue, ...]:
    """The AWS principals the Allow statements of a trust policy name, each once.

    A role named here can assume the role the policy belongs to without a grant of its
    own, so the analysis asks about that role although no statement of the caller
    names it. Empty for a policy that could not be read.
    """
    if not isinstance(document, Policy):
        return ()
    found: dict[PolicyValue, None] = {}
    for statement in document.statements:
        if statement.effect is not iam.Effect.ALLOW or statement.not_principal:
            continue
        for principal in statement.principals or ():
            if principal.kind is iam.PrincipalKind.AWS:
                found.setdefault(principal.value)
    return tuple(found)


# -- Assumptions about where the input is deployed ---------------------------------------------

_ARN_FIELDS: Final = 6
# The fields up to the service: the partition is complete once a colon follows it
_PARTITION_FIELDS: Final = 3
_PLAIN_CHARACTERS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_ACCOUNT_DIGITS: Final = 12


def _arn_fields(value: PolicyValue, at_least: int = _ARN_FIELDS) -> list[list[Segment]]:
    """The six colon-separated fields of an ARN-shaped value, each as its segments.

    Empty when the value does not start with ``arn:`` or has fewer than ``at_least``
    fields (by default all six). The sixth field holds everything after the fifth
    colon. A pattern can end in a wildcard before the sixth field
    (``arn:aws-cn:bedrock-agentcore:*``): every field a colon follows is then complete,
    and the last one may stand for several.
    """
    fields: list[list[Segment]] = [[]]
    for segment in value.segments:
        if not isinstance(segment, Known):
            fields[-1].append(segment)
            continue
        first, *rest = segment.text.split(":", _ARN_FIELDS - len(fields))
        if first:
            fields[-1].append(Known(first))
        fields.extend([Known(piece)] if piece else [] for piece in rest)
    if len(fields) < at_least or fields[0] != [Known("arn")]:
        return []
    return fields


def _text_of(field: list[Segment]) -> str | None:
    """The text of a field; None when part of it is not known."""
    if not field:
        return ""
    only = field[0]
    return only.text if len(field) == 1 and isinstance(only, Known) else None


def in_own_account(value: PolicyValue) -> bool:
    """Whether an ARN names the account the input is deployed to, by reference.

    True only when the account field is the account reference itself. An account that
    is written out, or left empty as in the ARN of a bucket, may be another one, and a
    resource of another account is reached only if its own policy allows it as well.
    """
    fields = _arn_fields(value)
    if not fields:
        return False
    account = fields[4]
    return (
        len(account) == 1
        and not isinstance(account[0], Known)
        and account[0].ref == ACCOUNT_REFERENCE
    )


def account_of(value: PolicyValue) -> PolicyValue | None:
    """The account an ARN names, for ``iam.decide``; None when it names none.

    The account field as it is written: an account id, or a reference to one. None for
    a value that is no ARN and for an ARN whose account field is empty, as that of a
    bucket is: such a resource may be in any account, which ``in_own_account`` says.
    """
    fields = _arn_fields(value)
    if not fields or not fields[4]:
        return None
    return PolicyValue(tuple(fields[4]))


def _is_plain(text: str | None) -> bool:
    return text is not None and text != "" and _PLAIN_CHARACTERS.issuperset(text)


def proposed_assumptions(
    patterns: Iterable[PolicyValue], bound: frozenset[str]
) -> tuple[tuple[iam.Assumption, ...], ...]:
    """The sets of assumptions under which the patterns may match a node of the input.

    One set for each pattern that writes out a partition, a region or an account: that
    the input is deployed to exactly that partition, region and account. Equal sets are
    given once, in the order of the patterns. A reference in ``bound`` is known and is
    never assumed; a field that is a wildcard, a reference or empty names nothing to
    assume. Nothing else is ever proposed: not a node reference, not a parameter, not
    an import. A pattern that ends in a wildcard before its region
    (``arn:aws-cn:bedrock-agentcore:*``) writes out its partition all the same, which is
    proposed when the input does not bind it; the region and the account are read only
    from a pattern with all six fields, as the wildcard may stand for both.
    """
    found: dict[tuple[iam.Assumption, ...], None] = {}
    for pattern in patterns:
        fields = _arn_fields(pattern, _PARTITION_FIELDS)
        if not fields:
            continue
        partition = _text_of(fields[1])
        region, account = (
            (_text_of(fields[3]), _text_of(fields[4]))
            if len(fields) == _ARN_FIELDS
            else (None, None)
        )
        assumed: list[iam.Assumption] = []
        if partition is not None and _is_plain(partition) and PARTITION_REFERENCE not in bound:
            assumed.append(iam.Assumption(PARTITION_REFERENCE, partition))
        if region is not None and _is_plain(region) and REGION_REFERENCE not in bound:
            assumed.append(iam.Assumption(REGION_REFERENCE, region))
        if (
            account is not None
            and len(account) == _ACCOUNT_DIGITS
            and account.isascii()
            and account.isdigit()
            and ACCOUNT_REFERENCE not in bound
        ):
            assumed.append(iam.Assumption(ACCOUNT_REFERENCE, account))
        if assumed:
            found.setdefault(tuple(assumed))
    return tuple(found)


# -- What an answer cites ----------------------------------------------------------------------


@dataclass(frozen=True)
class Cited:
    """One Allow statement behind an answer.

    ``role`` is the address of the role whose policy holds the statement: the role that
    was asked about, or, for a statement of a trust policy, the role that is assumed or
    passed. ``certainty`` is the answer of the evaluator, capped by what the policy the
    statement is in can prove (``RolePolicy.certainty_cap``). ``patterns`` are the
    resource patterns of the statement that matched the request, or all of them for an
    answer that has no request (``Questions.listed``); for an exclusion
    (``not_resource``) they are the excluded patterns. ``resource_less`` marks a
    statement without a ``Resource`` element, such as one of a trust policy.
    ``assumptions`` say why a conditional answer is not definite; a definite one has
    none. ``supplied_from`` is the file the document of the policy was supplied in,
    where it was (``RolePolicy.supplied_from``). ``boundary`` is the statement of the
    permissions boundary of the role that asked that lets the grant through for
    certain (``threatcode.iam.Grant.boundary``), None where there is none.
    """

    role: str
    policy: str
    provenance: PolicyProvenance
    index: int
    sid: str | None
    action: str
    certainty: ReachCertainty
    patterns: tuple[PolicyValue, ...] = ()
    not_resource: bool = False
    resource_less: bool = False
    assumptions: tuple[PathAssumption, ...] = ()
    supplied_from: str = ""
    boundary: BoundaryEvidence | None = None

    @property
    def order(self) -> tuple[str, int]:
        """The policy and the position of the statement: a fixed order among answers."""
        return self.policy, self.index

    def evidence(self, resource: str) -> GrantEvidence:
        """The statement as evidence of a hop; ``resource`` is the pattern to show."""
        return GrantEvidence(
            role=self.role,
            policy=self.policy,
            provenance=self.provenance,
            statement_index=self.index,
            action=self.action,
            resource=resource,
            sid=self.sid,
            assumptions=self.assumptions,
            supplied_from=self.supplied_from,
            boundary=self.boundary,
        )


_REFERENCE_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        ACCOUNT_REFERENCE: "The account the input is deployed to",
        REGION_REFERENCE: "The region the input is deployed to",
        PARTITION_REFERENCE: "The partition the input is deployed to",
    }
)


def _place_taken(assumed: iam.Assumption) -> PathAssumption:
    """The assumption that the input is deployed to the place a policy writes out."""
    name = _REFERENCE_NAMES.get(assumed.ref, assumed.ref)
    return PathAssumption(
        AssumptionKind.REFERENCE_VALUE,
        assumed.ref,
        f"{name} is taken to be {assumed.text}, which the policy writes out.",
    )


def _statement_label(policy: str, index: int | None) -> str:
    return policy if index is None else f"{policy}.Statement.{index}"


def _limit(ref: iam.StatementRef, boundary: RolePolicy | None = None) -> PathAssumption:
    """Why a statement or policy that may take a grant away makes it conditional.

    ``boundary`` is the permissions boundary of the role that asked: a limit that is the
    boundary as a whole says whether it could not be read, or was read and only may
    allow the request.
    """
    if not ref.policy:
        which = "trust policy" if ref.slot is iam.PolicySlot.TRUST else "policy on the resource"
        return PathAssumption(
            AssumptionKind.LIMITED_BY,
            which,
            f"The {which} is not in the input, and it has to allow the request as well.",
        )
    subject = _statement_label(ref.policy, ref.index)
    if ref.slot is iam.PolicySlot.BOUNDARY and ref.index is None:
        if boundary is not None and not isinstance(boundary.document, OpaquePolicy):
            text = (
                "The permissions boundary of the role has to allow the request as well; it "
                "may allow it, but does not allow it for certain."
            )
        else:
            text = (
                "The permissions boundary of the role has to allow the request as well, and "
                "it could not be read."
            )
    elif ref.index is None:
        text = "A policy that could not be read may deny the request."
    else:
        text = "A Deny statement may apply to the request."
    return PathAssumption(AssumptionKind.LIMITED_BY, subject, text)


_OTHER_ACCOUNT: Final = (
    "The resource is not created by the input and may be in another account, where its "
    "own policy has to allow the request as well."
)


def other_account(resource: str) -> PathAssumption:
    """Why a grant on a resource the input does not create is conditional."""
    return PathAssumption(AssumptionKind.LIMITED_BY, resource, _OTHER_ACCOUNT)


def _assumptions(
    grant: iam.Grant,
    policy: RolePolicy,
    more: tuple[PathAssumption, ...] = (),
    boundary: RolePolicy | None = None,
) -> tuple[PathAssumption, ...]:
    """What a grant that is conditional rests on, each thing once.

    ``more`` are the reasons that are about the question and not about the statement:
    a resource that may be in another account. A statement the role assembly marked as
    assumed (``Grant.assumed``) rests on the assumptions of its policy, which are listed
    first; the mark itself is no condition and is not listed as one.
    """
    subject = _statement_label(grant.statement.policy, grant.statement.index)
    found: list[PathAssumption] = [*policy.assumptions, *more]
    stated = [clause.key for clause in grant.conditions]
    if stated or grant.condition_unresolved:
        keys = ", ".join(dict.fromkeys(stated))
        named = f" on {keys}" if keys else ""
        found.append(
            PathAssumption(
                AssumptionKind.CONDITION,
                subject,
                f"The statement has a Condition{named}; conditions are not evaluated.",
            )
        )
    found.extend(_limit(ref, boundary) for ref in grant.limited_by)
    found.extend(_place_taken(assumed) for assumed in grant.assumptions)
    if grant.delegated:
        found.append(
            PathAssumption(
                AssumptionKind.LIMITED_BY,
                subject,
                "The statement names the account and not the role, so the role's own "
                "policies have to allow the request as well.",
            )
        )
    if not found:
        found.append(
            PathAssumption(
                AssumptionKind.LIMITED_BY,
                subject,
                "The policies of the role do not show for certain that the request is allowed.",
            )
        )
    return tuple(dict.fromkeys(found))


# -- The policies of a role, as one node is asked about ----------------------------------------

_Positions = Mapping[str, tuple[int, ...]]


# The nodes a pattern names when it can match nothing that does not name them, and
# whether it names exactly one resource (True), only what lies under one (False), or
# the resource and what lies under it alike (None)
# What a pattern is anchored to: its nodes, and whether it names the node itself (True),
# what lies under it (False), both (None), or everything but the node itself (_BESIDE)
_BESIDE: Final = "beside"
_Anchor = tuple[frozenset[str], "bool | str | None"]
_NOTHING_SEALED: Final[frozenset[str]] = frozenset()


def _anchor_of(
    pattern: PolicyValue,
    sealed: frozenset[str] = _NOTHING_SEALED,
    stated: StatedArns = _NOTHING_STATED,
) -> _Anchor | None:
    """What a pattern is anchored to; None for one that may match other resources.

    A pattern the classifier anchors to one node, by reference or by the text the
    input states for its ARN (``stated``), and one that is nothing but text without a
    wildcard and references to several nodes: the ARN of a resource that lies under
    another, written with the ids of both.

    ``sealed`` are the nodes whose ARN no ARN of another resource begins with
    (``Questions.no_arn_begins_as``). The ARN of such a node, as a reference or as its
    stated text, followed by a wildcard matches that node and what lies under it, and
    nothing of any other node, so it is anchored like a reference. For any other node
    such a pattern stays a glob: a second resource may have an ARN that starts the
    same way.
    """
    shape = shape_of(pattern, stated)
    if shape.kind is PatternKind.ANCHORED:
        return frozenset({shape.node}), shape.exact
    if shape.kind is PatternKind.GLOB and shape.node in sealed:
        first = pattern.segments[0]
        named = None if isinstance(first, Known) else split_node_reference(first.ref)
        # A pattern that is text and nothing else got its node from the stated ARNs:
        # it begins with the whole ARN of the node, as one that begins with the ARN
        # reference does
        if pattern.is_known or (named is not None and named == (shape.node, ARN)):
            return frozenset({shape.node}), None
    if shape.kind is PatternKind.GLOB and shape.beside:
        # The whole ARN of the node and then text that ends it: never the node itself
        return frozenset({shape.node}), _BESIDE
    if shape.kind is not PatternKind.UNKNOWN:
        return None
    nodes: set[str] = set()
    for segment in pattern.segments:
        if isinstance(segment, Known):
            if "*" in segment.text or "?" in segment.text:
                return None
            continue
        if not segment.literal:
            # Text that may hold a wildcard: the pattern may match anything
            return None
        if segment.node:
            named = split_node_reference(segment.ref)
            if named is None:
                return None
            nodes.add(named[0])
    return (frozenset(nodes), True) if len(nodes) > 1 else None


@dataclass(frozen=True)
class _Asked:
    """What a question is about, as far as anchored patterns go.

    ``node`` is the address of the node, empty for a resource that is no node.
    ``parents`` are the nodes its ARN names. ``under`` says that the question is about
    a sub-resource of the node (its ARN followed by a suffix), not the node itself.
    ``same`` are the other nodes the input states the very same ARN for: one resource
    under several addresses, so a pattern anchored to any of them is about it.
    ``suffix`` is set for a node whose ARN ends in characters AWS adds to its name:
    the reference that stands for those characters (``GENERATED_SUFFIX``).
    """

    node: str = ""
    parents: frozenset[str] = frozenset()
    under: bool = False
    same: frozenset[str] = frozenset()
    suffix: Segment | None = None

    def keeps(self, anchor: _Anchor) -> bool:
        """Whether a pattern that names the nodes of ``anchor`` can match what is asked about."""
        nodes, exact = anchor
        if len(nodes) == 1:
            (node,) = nodes
            if exact == _BESIDE:
                # Not the node itself; anything else it may be
                return self.under or (node != self.node and node not in self.same)
            if node == self.node or node in self.same:
                return exact is None or exact is not self.under
            return node in self.parents and exact is not True
        # One resource named by several nodes (a policy by its engine and itself): it
        # is the node asked about only if it names that node and its parents and no other
        return not self.under and self.node in nodes and nodes <= self.parents | {self.node}


_NOTHING_ASKED: Final = _Asked()


@dataclass(frozen=True)
class _View:
    """The policies of a role as one question sees them.

    ``positions`` maps the label of each policy that lost a statement to the positions
    its statements had in the input. ``exclusions`` holds, by policy label and position
    in the input, the patterns of each exclusion (``NotResource``) that is asked as
    "every resource" because nothing it excludes can be what the question is about.
    Both are there so that an answer cites a statement as the input wrote it.
    """

    policies: iam.PolicySet
    # A factory and not a default: a mappingproxy is hashable only from Python 3.12, and
    # 3.11 refuses a default without a hash (tests/test_dataclass_defaults.py)
    positions: _Positions = dataclasses.field(default_factory=lambda: MappingProxyType({}))
    exclusions: Mapping[tuple[str, int], tuple[PolicyValue, ...]] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )
    # By each pattern that is asked with the suffix reference of the node in place of
    # the question marks that stand for it, the pattern as the input writes it
    written: Mapping[PolicyValue, PolicyValue] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )

    @functools.cached_property
    def references(self) -> frozenset[str]:
        """Every reference the policies hold, wherever a value of them holds one."""
        return references_of(self.policies)


class _RoleView:
    """The policies of one role without the patterns that cannot be about a question.

    ``full`` is the role as it is. ``view(asked)`` is the role as one question sees it:
    a pattern anchored to a node the question is not about is left out, a statement
    that is left without a pattern is left out with it, and an exclusion that is left
    without one excludes nothing.
    """

    def __init__(
        self,
        role: RoleModel,
        sealed: frozenset[str] = _NOTHING_SEALED,
        stated: StatedArns = _NOTHING_STATED,
    ) -> None:
        given = role.policy_set()
        # The policies whose statements are marked only for their attachment, by label
        attached_only = {
            policy.label: policy.assumptions
            for policy in role.identity
            if policy_doubts_only_its_attachment(policy)
        }
        # The Allow statements that allow no call the role makes itself are set aside
        # (``allowed_only_through_a_service``); ``base`` maps each policy that lost one
        # to the positions its statements had in the input
        identity: list[PolicyDocument] = []
        base: dict[str, tuple[int, ...]] = {}
        aside: list[AllowSetAside] = []
        for document in given.identity:
            if isinstance(document, Policy):
                kept: list[tuple[int, Statement]] = []
                resting = attached_only.get(document.source)
                for index, statement in enumerate(document.statements):
                    service = allowed_only_through_a_service(
                        statement, attached_only=resting is not None
                    )
                    if service is None:
                        kept.append((index, statement))
                    else:
                        aside.append(
                            AllowSetAside(
                                role.address,
                                document.source,
                                index,
                                service,
                                statement.sid,
                                resting if statement.assumed and resting else (),
                            )
                        )
                if len(kept) != len(document.statements):
                    base[document.source] = tuple(index for index, _ in kept)
                    document = Policy(
                        tuple(statement for _, statement in kept),
                        document.version,
                        document.source,
                    )
            identity.append(document)
        self.full = iam.PolicySet(tuple(identity), given.boundary, given.caller) if base else given
        self.base: _Positions = MappingProxyType(base)
        self.aside = tuple(aside)
        # Whether a pattern of the role writes out the characters AWS adds to a name
        self._marks = False
        self._anchors: dict[int, tuple[tuple[_Anchor | None, ...] | None, ...]] = {}
        anchored: set[str] = set()
        for document in self._documents():
            if not isinstance(document, Policy):
                continue
            per_statement: list[tuple[_Anchor | None, ...] | None] = []
            for statement in document.statements:
                anchors = tuple(
                    _anchor_of(pattern, sealed, stated) for pattern in statement.resources or ()
                )
                if any(anchor is not None for anchor in anchors):
                    for anchor in anchors:
                        if anchor is not None:
                            anchored.update(anchor[0])
                    per_statement.append(anchors)
                else:
                    per_statement.append(None)
            self._anchors[id(document)] = tuple(per_statement)
            self._marks = self._marks or any(
                _ends_in_marks(pattern)
                for statement in document.statements
                for pattern in statement.resources or ()
            )
        self.anchored = frozenset(anchored)
        self._views: dict[_Asked, _View] = {}
        self._full = _View(self.full, self.base)

    @property
    def references(self) -> frozenset[str]:
        """Every reference the policies of the role hold."""
        return self._full.references

    def _documents(self) -> tuple[PolicyDocument, ...]:
        boundary = self.full.boundary
        return (*self.full.identity, *((boundary,) if boundary is not None else ()))

    def view(self, asked: _Asked) -> _View:
        suffix = asked.suffix if self._marks else None
        if not self.anchored and suffix is None:
            return self._full
        # Questions that differ only in nodes no pattern is anchored to see the same policies
        same = asked.same & self.anchored
        node = asked.node if asked.node in self.anchored or same else ""
        under = asked.under and bool(node)
        key = _Asked(node, asked.parents & self.anchored, under, same, suffix)
        view = self._views.get(key)
        if view is None:
            view = self._build(key)
            self._views[key] = view
        return view

    def _build(self, asked: _Asked) -> _View:
        positions: dict[str, tuple[int, ...]] = {}
        exclusions: dict[tuple[str, int], tuple[PolicyValue, ...]] = {}
        written: dict[PolicyValue, PolicyValue] = {}
        identity = tuple(
            self._filtered(document, asked, positions, exclusions, written)
            for document in self.full.identity
        )
        boundary = self.full.boundary
        if boundary is not None:
            boundary = self._filtered(boundary, asked, positions, exclusions, written)
        policies = iam.PolicySet(identity, boundary, self.full.caller)
        for source, kept in self.base.items():
            # Positions in a policy that lost a statement set aside are positions in
            # what was left of it: name them by the positions of the input
            local = positions.get(source)
            positions[source] = kept if local is None else tuple(kept[i] for i in local)
        return _View(policies, positions, exclusions, written)

    def _filtered(
        self,
        document: PolicyDocument,
        asked: _Asked,
        positions: dict[str, tuple[int, ...]],
        exclusions: dict[tuple[str, int], tuple[PolicyValue, ...]],
        written: dict[PolicyValue, PolicyValue],
    ) -> PolicyDocument:
        anchors = self._anchors.get(id(document))
        if anchors is None or not isinstance(document, Policy):
            return document
        statements: list[Statement] = []
        original: list[int] = []
        for index, (statement, names) in enumerate(zip(document.statements, anchors, strict=False)):
            narrowed = statement if names is None else _without_others(statement, names, asked)
            if narrowed is not None and asked.suffix is not None:
                narrowed = _with_the_suffix(narrowed, asked.suffix, written)
            if narrowed is not None:
                if statement.not_resource and not narrowed.not_resource:
                    kept = self.base.get(document.source)
                    given = index if kept is None else kept[index]
                    exclusions[(document.source, given)] = statement.resources or ()
                statements.append(narrowed)
                original.append(index)
        if len(statements) == len(document.statements) and all(
            new is old for new, old in zip(statements, document.statements, strict=False)
        ):
            return document
        if len(statements) != len(document.statements):
            positions[document.source] = tuple(original)
        return Policy(tuple(statements), document.version, document.source)


def _without_others(
    statement: Statement, anchors: tuple[_Anchor | None, ...], asked: _Asked
) -> Statement | None:
    """The statement without the anchored patterns that cannot match what is asked about.

    None when no pattern is left and the statement names resources. An exclusion that
    is left without a pattern excludes nothing, so it applies to every resource.
    """
    resources = statement.resources or ()
    left = tuple(
        pattern
        for pattern, anchor in zip(resources, anchors, strict=False)
        if anchor is None or asked.keeps(anchor)
    )
    if len(left) == len(resources):
        return statement
    if left:
        return replace(statement, resources=left)
    if statement.not_resource:
        return replace(statement, resources=(EVERY_RESOURCE,), not_resource=False)
    return None


_MARKS: Final = "?" * GENERATED_SUFFIX_LENGTH


def _ends_in_marks(pattern: PolicyValue) -> bool:
    """Whether a pattern ends in the question marks that stand for a generated suffix."""
    last = pattern.segments[-1] if pattern.segments else None
    return isinstance(last, Known) and last.text.endswith(_MARKS)


def _with_the_suffix(
    statement: Statement, suffix: Segment, written: dict[PolicyValue, PolicyValue]
) -> Statement:
    """The statement as it reads for a resource whose ARN ends in ``suffix``.

    AWS adds ``GENERATED_SUFFIX_LENGTH`` characters to the name of a secret, and a
    policy names one secret by its name and that many question marks. A pattern
    ``X??????`` matches an ARN that ends in those characters exactly when ``X``
    matches what stands before them, whatever the characters are. The matcher knows a
    reference as text of no known length, so it cannot see that. For a question about
    one such resource the question marks are therefore written as the reference that
    stands for its characters, which says the same thing in a form the matcher can
    decide: for an Allow, a Deny and an exclusion alike. ``written`` collects, by
    each pattern that was changed, the pattern as the input has it.
    """
    resources = statement.resources or ()
    if not any(_ends_in_marks(pattern) for pattern in resources):
        return statement
    changed: list[PolicyValue] = []
    for pattern in resources:
        if not _ends_in_marks(pattern):
            changed.append(pattern)
            continue
        last = pattern.segments[-1]
        head = last.text[: -len(_MARKS)] if isinstance(last, Known) else ""
        as_asked = PolicyValue.of(*pattern.segments[:-1], *([head] if head else []), suffix)
        written[as_asked] = pattern
        changed.append(as_asked)
    return replace(statement, resources=tuple(changed))


# -- The caller pin of a resource policy -------------------------------------------------------


@dataclass(frozen=True)
class Admission:
    """Whether the resource policies of a target let a role make a request of it.

    ``because`` names what a ``MAYBE`` rests on: each Deny statement that may apply,
    each document that could not be read, each policy that would deny the request and
    may not be attached to the target. For ``NO`` it names, where it can, the Deny
    that applies; it is empty for ``YES``.
    ``set_aside`` names the Deny statements that apply only to requests not sent over
    TLS (``applies_only_without_tls``), which take nothing away and are no assumption.
    """

    answer: iam.Tri
    because: tuple[PathAssumption, ...] = ()
    set_aside: tuple[DenySetAside, ...] = ()


# The IAM User Guide, "AWS global condition context keys", aws:SecureTransport (read
# 2026-11-22, docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
# #condition-keys-securetransport): "Use this key to check whether the request was sent
# using TLS. The request context returns true or false." and "Availability - This key is
# always included in the request context." Data type Boolean, single-valued.
# AWS's own answers, recorded in tests/fixtures/iam_oracle (stream IAM-4), for the
# enforceSSL Deny on a bucket policy beside an identity Allow, with the key true, false
# and absent: secure-transport-bucket-bool-true, -false, -none (allowed, explicitDeny,
# allowed); secure-transport-bucket-bool-if-exists-true, -false, -none (allowed,
# explicitDeny, explicitDeny); secure-transport-bucket-bool-json-false-true, -false,
# -none (allowed, explicitDeny, allowed); secure-transport-bucket-bool-inverted-true,
# -false, -none (explicitDeny, allowed, allowed). A request sent over TLS is allowed
# under Bool and BoolIfExists with the value false, and the inverted Deny applies to it.
SECURE_TRANSPORT: Final = "aws:securetransport"
_WITHOUT_TLS: Final = (
    "This Deny applies only to requests that are not sent over TLS, which the caller "
    "avoids: whoever controls the agent sends the request over TLS, as the AWS SDK does."
)


def applies_only_without_tls(statement: Statement) -> bool:
    """Whether a statement is a Deny that applies only to requests not sent over TLS.

    The shape is matched exactly and nothing wider: a Deny whose ``Condition`` holds one
    operator, ``Bool`` or ``BoolIfExists`` (no set qualifier), with one key,
    ``aws:SecureTransport`` in any case, and one value, false (the boolean or the text
    in any case). The key is always in the request context, so ``IfExists`` changes
    nothing, and the caller chooses whether a request is sent over TLS: whoever controls
    the agent sends it over TLS, and the Deny applies to no such request. Anything else,
    the value true included (not every service accepts a request without TLS), is left
    to the evaluator, which reads a Deny with a condition as one that may apply.
    """
    if statement.effect is not iam.Effect.DENY or statement.assumed:
        return False
    if statement.condition_unresolved or len(statement.conditions) != 1:
        return False
    (clause,) = statement.conditions
    if clause.qualifier or clause.base_operator != "bool":
        return False
    if clause.key.lower() != SECURE_TRANSPORT or len(clause.values) != 1:
        return False
    text = clause.values[0].text
    return text is not None and text.lower() == "false"


# The IAM User Guide, "AWS global condition context keys" (read 2026-11-24, fact
# aws.iam.called-via-absent-on-direct-calls): aws:CalledVia, aws:CalledViaFirst and
# aws:CalledViaLast are present only when a service uses the credentials of an IAM
# principal to call another service; each "is also not present when the principal makes
# the call directly". A positive string operator is false for a key that is absent.
CALLED_VIA_KEYS: Final = frozenset({"aws:calledvia", "aws:calledviafirst", "aws:calledvialast"})
_FALSE_WHEN_ABSENT: Final = frozenset({"stringequals", "stringlike", "stringequalsignorecase"})
# A service principal as AWS writes it, with no wildcard: bedrock-agentcore.amazonaws.com
_SERVICE_PRINCIPAL: Final = re.compile(
    r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?"
)


def allowed_only_through_a_service(
    statement: Statement, *, attached_only: bool = False
) -> str | None:
    """The service a statement allows a call through, where it allows no direct call.

    The shape is matched exactly and nothing wider: an Allow, not assumed, whose
    ``Condition`` the input states in full and holds a clause on ``aws:CalledVia``,
    ``aws:CalledViaFirst`` or ``aws:CalledViaLast`` with ``StringEquals``,
    ``StringLike`` or ``StringEqualsIgnoreCase``, plain or ``ForAnyValue:``, and only
    service principals as values, as known text without a wildcard. Such a clause is
    false when the key is absent, and the key is absent when the role's own
    credentials make the call, so the statement allows no call the agent makes
    itself, whatever its other clauses say (the clauses of a ``Condition`` must all
    hold). The answer is the values of that clause, joined.

    None for everything else, which the evaluator reads as a condition: an
    ``IfExists`` operator, a negated operator, ``Null``, ``ForAllValues:``, a value
    that is not known text, a Deny.

    A statement marked ``assumed`` is read only with ``attached_only``: the caller has
    found that the one doubt about it is whether its policy is attached to the role or
    there at all (``policy_doubts_only_its_attachment``), and that the statement states
    its actions and resources as known text. Attached, it allows only what a service
    does; not attached, nothing. Any other mark stays a condition.
    """
    if statement.effect is not iam.Effect.ALLOW:
        return None
    if statement.assumed and not (attached_only and _stated_in_full(statement)):
        return None
    if statement.condition_unresolved:
        return None
    for clause in statement.conditions:
        if clause.key.lower() not in CALLED_VIA_KEYS or clause.if_exists:
            continue
        if clause.qualifier not in ("", "foranyvalue"):
            continue
        if clause.base_operator not in _FALSE_WHEN_ABSENT or not clause.values:
            continue
        texts = [value.text for value in clause.values]
        if not all(text and _SERVICE_PRINCIPAL.fullmatch(text) for text in texts):
            continue
        return " or ".join(text for text in texts if text)
    return None


# The kinds of what a policy as a whole rests on that can be about its attachment to a
# role or its presence, and never about what it says once the document is read as text
# and no condition of the template decides anything in it: a binding known only after
# apply (``COMPUTED_READ``), a reference that holds under a condition or is one of
# several (``CONDITIONAL_REFERENCE``), a role named by text taken to be the one of the
# input (``REFERENCE_VALUE``). ``RECOVERED_DOCUMENT`` is about what it says.
_ABOUT_ATTACHMENT: Final = frozenset(
    {
        AssumptionKind.COMPUTED_READ,
        AssumptionKind.CONDITIONAL_REFERENCE,
        AssumptionKind.REFERENCE_VALUE,
    }
)


def policy_doubts_only_its_attachment(policy: RolePolicy) -> bool:
    """Whether every mark on the statements of ``policy`` is about its attachment.

    True when the policy rests on something (``RolePolicy.assumptions``), every such
    thing is of a kind that can be about the attachment or the presence of the policy
    (``_ABOUT_ATTACHMENT``), and no condition of the template decides anything inside
    the document (no ``alternatives``, not ``too_many_ways``): a mark that a condition
    puts on a value of a statement is about what the statement says, and so is a
    rebuilt document. A computed read inside a statement leaves an unresolved value
    there, which ``_stated_in_full`` refuses on its own.
    """
    if not policy.assumptions or policy.alternatives or policy.too_many_ways:
        return False
    return all(assumption.kind in _ABOUT_ATTACHMENT for assumption in policy.assumptions)


def _stated_in_full(statement: Statement) -> bool:
    """Whether the actions and resources of ``statement`` are all known text."""
    values = (*statement.actions, *(statement.resources or ()))
    return all(value.text is not None for value in values)


@dataclass(frozen=True)
class AllowSetAside:
    """An Allow statement of a role that allows a call only when a service makes it.

    ``allowed_only_through_a_service``: the role's own reach does not rest on it.
    ``role`` is the address of the role, ``policy`` the label of the policy,
    ``statement_index`` the position of the statement in it, ``service`` what the
    condition names, and ``text`` one sentence.
    """

    role: str
    policy: str
    statement_index: int
    service: str
    sid: str | None = None
    assumptions: tuple[PathAssumption, ...] = ()
    """What the attachment of the policy to the role rests on, where it is not certain
    (``policy_doubts_only_its_attachment``); empty for a policy attached for certain."""

    @property
    def text(self) -> str:
        said = (
            f"Statement {self.statement_index} of {self.policy} allows its actions only when "
            f"{self.service} makes the call; a call the agent makes directly does not meet "
            "its condition."
        )
        if not self.assumptions:
            return said
        taken = " ".join(assumption.text for assumption in self.assumptions)
        return f"{said} The policy is taken to be attached to the role: {taken}"


def _without_tls(policy: str, index: int, statement: Statement) -> DenySetAside:
    return DenySetAside(policy, index, _WITHOUT_TLS, statement.sid)


def _limiting(decision: iam.Decision | None, positions: Sequence[int]) -> tuple[int, ...]:
    """The statements of a resource policy that limit an answer, by their position.

    ``positions`` gives the position in the document of each statement the evaluator
    was given, in order: the evaluator numbers what it was given.
    """
    found: list[int] = []
    for grant in decision.grants if decision is not None else ():
        for ref in grant.limited_by:
            if (
                ref.slot is iam.PolicySlot.RESOURCE
                and ref.index is not None
                and ref.index < len(positions)
            ):
                found.append(positions[ref.index])
    return tuple(dict.fromkeys(found))


def _may_deny(policy: str, index: int | None) -> PathAssumption:
    """A Deny of a resource policy that may apply to the request."""
    if index is None:
        text = "A Deny statement of the resource policy may apply to the request."
    else:
        text = "This Deny statement of the resource policy may apply to the request."
    return PathAssumption(AssumptionKind.LIMITED_BY, _statement_label(policy, index), text)


def _unreadable(policy: RolePolicy) -> PathAssumption:
    """A resource policy that could not be read, which may deny the request."""
    return PathAssumption(
        AssumptionKind.LIMITED_BY,
        policy.label,
        "The resource policy could not be read; it may deny the request.",
    )


@dataclass(frozen=True)
class CallerPin:
    """The Deny by which a resource policy lets named principals in and no one else.

    The form AWS documents for a resource policy of an AgentCore resource: a Deny whose
    principal is everyone and whose one condition says, with one of ``operators``, that
    the value of ``key`` (the ARN of the caller) is none of the listed values. The
    capability catalog names the operators and the key (``capabilities.RESOURCE_POLICY``);
    ``operators`` are in lower case, without ``IfExists``.
    """

    operators: tuple[str, ...]
    key: str

    def applies_to(
        self,
        statement: Statement,
        caller: PolicyValue,
        bound: Mapping[str, PolicyValue | str],
        budget: StepBudget,
    ) -> iam.Tri | None:
        """Whether a statement pins the caller out; None for a statement that is no pin.

        ``YES``: the caller matches none of the listed values, so the Deny applies to
        it. ``NO``: it matches one for certain, so the Deny does not. ``MAYBE``: a match
        cannot be told. How a value is compared depends on the operator (``_lists``).
        ``bound`` is what the premises of the analysis bind (``bound_texts``).
        """
        if statement.effect is not iam.Effect.DENY or statement.assumed:
            return None
        if statement.condition_unresolved or len(statement.conditions) != 1:
            return None
        if statement.not_principal or not any(
            principal.is_anyone for principal in statement.principals or ()
        ):
            return None
        (clause,) = statement.conditions
        if clause.base_operator not in self.operators or clause.key.lower() != self.key.lower():
            return None
        if clause.qualifier:
            return iam.Tri.MAYBE
        answer = iam.Tri.YES
        who = _read(caller, bound, pattern=False)
        for value in clause.values:
            listed = _lists(clause.base_operator, value, who, bound, budget)
            if listed is iam.Tri.YES:
                return iam.Tri.NO
            if listed is iam.Tri.MAYBE:
                answer = iam.Tri.MAYBE
        return answer


# The colons before the resource part of an ARN: a pattern with as many has its six fields
_ARN_FIELD_COLONS: Final = 5


def _lists(
    operator: str,
    value: PolicyValue,
    caller: PolicyValue,
    bound: Mapping[str, PolicyValue | str],
    budget: StepBudget,
) -> iam.Tri:
    """Whether one value of a caller pin lists the caller, by the operator of the pin.

    ``operator`` is in lower case, without ``IfExists``; ``caller`` is read already.

    - ``StringNotEquals`` compares text: no character is a wildcard.
    - ``StringNotLike`` is a glob over the whole text, in which a wildcard matches any
      character.
    - ``ArnNotEquals`` and ``ArnNotLike`` take wildcards in both spellings. The IAM
      User Guide says of the ARN operators that each of the six fields between the
      colons is compared by itself, which is not how a ``Resource`` pattern is read
      (``iam.arn_wildcard_crosses_colon``), and no recorded answer of AWS settles it
      for a condition. So neither reading is relied on. The caller is not listed for
      certain when it does not match under the widest reading, in which a wildcard
      matches a colon. It is listed for certain when the two are the same text, or
      when the value has its six fields and matches without a wildcard that crosses a
      colon before the resource part. Anything between is not decided.
    """
    if operator.startswith("string") and not operator.endswith("like"):
        return iam.texts_equal(_read(value, bound, pattern=False), caller, budget=budget)
    pattern = _read(value, bound, pattern=True)
    widest = iam.match_arn(pattern, caller, budget=budget)
    if widest is not iam.Tri.YES or operator.startswith("string"):
        return widest
    if iam.texts_equal(pattern, caller, budget=budget) is iam.Tri.YES:
        return iam.Tri.YES
    colons = _colons_of(pattern)
    # Read as the Resource of a Deny, a wildcard is not taken to match a colon unless it
    # ends the pattern, which is then in the resource part
    if (
        colons is not None
        and colons >= _ARN_FIELD_COLONS
        and iam.match_arn(pattern, caller, deny=True, budget=budget) is iam.Tri.YES
    ):
        return iam.Tri.YES
    return iam.Tri.MAYBE


def _colons_of(value: PolicyValue) -> int | None:
    """How many colons a value holds for certain; None when a reference hides the count."""
    total = 0
    for segment in value.segments:
        if isinstance(segment, Known):
            total += segment.text.count(":")
        elif segment.colons is None:
            return None
        else:
            total += segment.colons
    return total


def bound_texts(premises: iam.Premises) -> Mapping[str, PolicyValue | str]:
    """What the premises bind, by reference."""
    return {binding.ref: binding.text for binding in premises.bindings}


def _read(
    value: PolicyValue, bound: Mapping[str, PolicyValue | str], *, pattern: bool
) -> PolicyValue:
    """A value with the references that are bound written out, as the evaluator reads it.

    A reference bound to text becomes that text, and one bound to a composed value
    becomes that value, whose own references are read in turn (``iam.Premises`` refuses
    bindings that go round in a circle). So the ARN of a role that the input names by
    one reference is compared as the ARN it is, with the name the input states for it.
    In a pattern, text is not written where it would change what the pattern means:
    text with ``${``, and text with a wildcard for a reference marked ``literal``
    (``iam.Binding``); the reference then stays the unknown it is.
    """
    if not bound or value.is_known:
        return value
    parts: list[str | Segment] = []

    def write(segment: Segment) -> None:
        text = None if isinstance(segment, Known) else bound.get(segment.ref)
        if text is None:
            parts.append(segment)
        elif isinstance(text, PolicyValue):
            for inner in text.segments:
                write(inner)
        elif pattern and ("${" in text or (_stands_for_itself(segment) and iam.has_wildcard(text))):
            parts.append(segment)
        else:
            parts.append(text)

    for segment in value.segments:
        write(segment)
    return PolicyValue.of(*parts)


def _stands_for_itself(segment: Segment) -> bool:
    """True for a reference that promises to stand for itself in a pattern."""
    return not isinstance(segment, Known) and segment.literal


def _before_the_suffix(arn: PolicyValue) -> tuple[Segment, ...]:
    """The segments of an ARN without the characters AWS adds at its end, if it has such."""
    segments = arn.segments
    if segments:
        last = segments[-1]
        named = None if isinstance(last, Known) else split_node_reference(last.ref)
        if named is not None and named[1] == GENERATED_SUFFIX:
            return segments[:-1]
    return segments


# What stands for a wildcard in a witness: one character a name can hold, and no
# separator of an ARN
_SAMPLE: Final = "x"


def _witness(pattern: PolicyValue, form: PolicyValue, budget: StepBudget) -> bool:
    """Whether a text a glob matches is itself an ARN of the form ``form``.

    A proof that the glob names a resource of the form, by an example. The examples
    tried are texts the pattern matches by construction: the pattern with a letter put
    for every wildcard, and, for a pattern that ends in ``*``, the same with the rest
    of the form after that letter (``runtime/prod-*`` reaches the endpoints of such a
    runtime, ``arn:aws:s3:::logs-*`` the objects of such a bucket). An example is an
    ARN of the form when it can be equal to the form (``iam.texts_equal``) without a
    name of the form taking a slash: it has as many slashes as the form writes.

    So ``memory/prod-*`` is shown to name a memory, by ``memory/prod-x``. A pattern for
    what lies under a resource (``policy-engine/*/policy/*``) is not shown to name the
    resource above, because that would take a name with a slash in it, and which
    resource types allow one is not known here; for the same reason a pattern that
    names its resources by such a name is not shown to name any.

    False means "not shown". Both values are read under the bindings already.
    """
    if not iam.has_wildcard(pattern):
        return False
    stated = {part.ref for part in form.segments if not isinstance(part, Known)}
    if any(not isinstance(part, Known) and part.ref not in stated for part in pattern.segments):
        # Text the input does not state, other than the place the form is in as well:
        # an example made with it shows nothing
        return False
    wanted = _slashes(form)
    for sample in _samples(pattern, form):
        if _slashes(sample) == wanted and (
            iam.texts_equal(sample, form, budget=budget) is not iam.Tri.NO
        ):
            return True
    return False


def _samples(pattern: PolicyValue, form: PolicyValue) -> Iterable[PolicyValue]:
    """Texts a glob matches: a letter for every wildcard, then the rest of the form too."""
    parts: list[str | Segment] = [
        segment.text.replace("*", _SAMPLE).replace("?", _SAMPLE)
        if isinstance(segment, Known)
        else segment
        for segment in pattern.segments
    ]
    yield PolicyValue.of(*parts)
    last = pattern.segments[-1]
    if not isinstance(last, Known) or not last.text.endswith("*"):
        return
    # What the form writes after its last reference, with a letter for every name: the
    # path of the resource. A star that ends the pattern can stand for a name and for
    # everything the form writes after any of its slashes.
    path = ""
    for segment in reversed(form.segments):
        if isinstance(segment, Known):
            path = segment.text + path
        elif not segment.ref:
            path = _SAMPLE + path
        else:
            break
    for position, char in enumerate(path):
        if char == "/":
            yield PolicyValue.of(*parts, path[position:])


def _slashes(value: PolicyValue) -> int:
    """How many slashes the known text of a value holds."""
    return sum(part.text.count("/") for part in value.segments if isinstance(part, Known))


def references_of(*values: object) -> frozenset[str]:
    """Every reference in the values: in a policy value, and in whatever holds one.

    A policy set, a document, a statement, a principal and a condition are walked field
    by field, so a value that a later field holds is found without being named here.
    """
    found: set[str] = set()
    pending = list(values)
    while pending:
        value = pending.pop()
        if isinstance(value, PolicyValue):
            found.update(
                segment.ref
                for segment in value.segments
                if not isinstance(segment, Known) and segment.ref
            )
        elif isinstance(value, (tuple, list, frozenset)):
            pending.extend(value)
        elif isinstance(value, Mapping):
            pending.extend(value.values())
        elif dataclasses.is_dataclass(value) and not isinstance(value, type):
            pending.extend(getattr(value, entry.name) for entry in dataclasses.fields(value))
    return frozenset(found)


# -- The questions -----------------------------------------------------------------------------

_RANK: Final[Mapping[iam.Certainty | None, int]] = MappingProxyType(
    {None: 0, iam.Certainty.UNKNOWN: 1, iam.Certainty.CONDITIONAL: 2, iam.Certainty.DEFINITE: 3}
)
_OWN_SLOTS: Final = (iam.PolicySlot.IDENTITY, iam.PolicySlot.BOUNDARY)
_NO_ASSUMPTIONS: Final[tuple[tuple[iam.Assumption, ...], ...]] = ((),)


_PROBE: Final = "threatcode:any-resource"
"""The label of the policy ``_probing`` adds: never one of the input's."""


def _probing(view: _View, action: str) -> _View:
    """``view`` with ``action`` allowed on every resource, beside the role and in its boundary.

    Asked with it, the evaluator can answer only "allowed for certain", "taken away for
    certain" or "may be taken away": what decides is a Deny statement, a permissions
    boundary or a policy that could not be read, never whether a statement of the role
    allows ``action`` (``Questions.denied``). The statement goes at the end of the
    boundary, so that the boundary's own statements keep their positions, and a
    boundary that could not be read is left as it is: it may deny.
    """
    allow = Statement(iam.Effect.ALLOW, (PolicyValue.of(action),), resources=(PolicyValue.of("*"),))
    added = Policy((allow,), "2012-10-17", _PROBE)
    boundary = view.policies.boundary
    if isinstance(boundary, Policy):
        boundary = Policy((*boundary.statements, allow), boundary.version, boundary.source)
    policies = iam.PolicySet((*view.policies.identity, added), boundary, view.policies.caller)
    return _View(policies, view.positions, view.exclusions, view.written)


def _in_input(ref: iam.StatementRef, positions: _Positions) -> iam.StatementRef:
    """``ref`` with the position the input gave its statement (``_original``)."""
    if ref.index is None or ref.slot not in _OWN_SLOTS:
        return ref
    table = positions.get(ref.policy)
    if table is None or ref.index >= len(table):
        return ref
    return replace(ref, index=table[ref.index])


def _denies_further(
    ref: iam.StatementRef | None, action: str, role: RoleModel | None = None
) -> PathAssumption:
    """A statement or policy of the role that takes ``action`` away for certain."""
    if ref is None:
        subject = role.address if role is not None else ""
        return PathAssumption(
            AssumptionKind.LIMITED_BY, subject, f"The policies of the role deny {action}."
        )
    subject = _statement_label(ref.policy, ref.index)
    if ref.slot is iam.PolicySlot.BOUNDARY and ref.index is None:
        text = f"The permissions boundary of the role does not let {action} through."
    else:
        text = f"This Deny statement applies to {action}."
    return PathAssumption(AssumptionKind.LIMITED_BY, subject, text)


def _resource_denies(policy: str, index: int | None) -> PathAssumption:
    """A Deny of a resource policy that takes the request away for certain."""
    if index is None:
        text = "A Deny statement of the resource policy applies to the request."
    else:
        text = "This Deny statement of the resource policy applies to the request."
    return PathAssumption(AssumptionKind.LIMITED_BY, _statement_label(policy, index), text)


def _denied(decision: iam.Decision | None, positions: Sequence[int]) -> tuple[int, ...]:
    """The statements of a resource policy that deny a request, by their position."""
    found: list[int] = []
    for ref in decision.denied_by if decision is not None else ():
        if (
            ref.slot is iam.PolicySlot.RESOURCE
            and ref.index is not None
            and ref.index < len(positions)
        ):
            found.append(positions[ref.index])
    return tuple(dict.fromkeys(found))


def _may_deny_further(ref: iam.StatementRef, action: str) -> PathAssumption:
    """A statement or policy of the role that may take ``action`` away (``Questions.denied``)."""
    subject = _statement_label(ref.policy, ref.index)
    if ref.index is not None:
        text = f"This Deny statement may apply to {action}."
    elif ref.slot is iam.PolicySlot.BOUNDARY:
        text = f"The permissions boundary of the role could not be read; it may deny {action}."
    else:
        text = f"A policy that could not be read may deny {action}."
    return PathAssumption(AssumptionKind.LIMITED_BY, subject, text)


class Questions:
    """The questions one analysis puts to the evaluator, counted and answered with evidence.

    ``premises`` are what every question may take as given. ``operations`` counts the
    questions that reached the evaluator; an answer that was already worked out is not
    asked again and not counted again.

    Every question takes the ``StepBudget`` of the role it is about and raises
    ``LimitExceeded`` when it is used up.

    A question is put with the bindings it can touch and no others: those of the
    references its policies and its resource hold, and of the references inside what
    those are bound to. The premises of an analysis bind the ARN of every node, and the
    evaluator reads every binding it is given for every question, so handing all of
    them over would make one question cost as much as the input is large. A binding
    of a reference that no value of the question holds cannot change its answer.
    """

    def __init__(self, premises: iam.Premises) -> None:
        self._base = premises
        self._bound = frozenset(binding.ref for binding in premises.bindings) | frozenset(
            assumed.ref for assumed in premises.assumptions
        )
        self._texts = bound_texts(premises)
        self._order = {binding.ref: index for index, binding in enumerate(premises.bindings)}
        # By bound reference, the bound references its value holds, itself included
        self._reaches: dict[str, frozenset[str]] = {}
        self._premises: dict[tuple[frozenset[str], tuple[iam.Assumption, ...]], iam.Premises] = {}
        # The references of a document that is the policy on a resource, with the
        # document, so that its identity is not handed out again
        self._document_refs: dict[int, tuple[object, frozenset[str]]] = {}
        self._views: dict[str, _RoleView] = {}
        self._raw: dict[tuple[str, str], tuple[iam.Grant, ...]] = {}
        self._proposed: dict[tuple[str, str], tuple[tuple[iam.Assumption, ...], ...]] = {}
        self._same: dict[str, frozenset[str]] = {}
        self._suffixes: dict[str, Segment | None] = {}
        self._sealed: frozenset[str] = _NOTHING_SEALED
        self._stated: StatedArns = _NOTHING_STATED
        self._shapes: dict[PolicyValue, PatternShape] = {}
        self._confined: dict[tuple[PolicyValue, PolicyValue, frozenset[str], bool], bool] = {}
        self._names: dict[tuple[PolicyValue, PolicyValue, bool], iam.Tri] = {}
        # By the view of a role and an action, that view with the action allowed on
        # every resource (``_probing``), kept beside the view it was made from
        self._probes: dict[tuple[int, str], tuple[_View, _View]] = {}
        self.operations = 0

    # -- helpers --------------------------------------------------------------------------

    def _view(self, role: RoleModel) -> _RoleView:
        view = self._views.get(role.address)
        if view is None:
            view = _RoleView(role, self._sealed, self._stated)
            self._views[role.address] = view
        return view

    def _reach(self, reference: str) -> frozenset[str]:
        """The bound references a bound reference brings with it: itself and what it holds."""
        found = self._reaches.get(reference)
        if found is None:
            inside: set[str] = {reference}
            text = self._texts[reference]
            if isinstance(text, PolicyValue):
                for inner in references_of(text):
                    if inner in self._texts:
                        inside |= self._reach(inner)
            found = frozenset(inside)
            self._reaches[reference] = found
        return found

    def _refs_of(self, document: object) -> frozenset[str]:
        """The references of one document, worked out once."""
        if document is None:
            return frozenset()
        known = self._document_refs.get(id(document))
        if known is None:
            known = (document, references_of(document))
            self._document_refs[id(document)] = known
        return known[1]

    def _with(
        self, references: frozenset[str], assumed: tuple[iam.Assumption, ...] = ()
    ) -> iam.Premises:
        """The premises for a question whose values hold ``references``."""
        needed: set[str] = set()
        for reference in references:
            if reference in self._texts:
                needed |= self._reach(reference)
        key = (frozenset(needed), assumed)
        premises = self._premises.get(key)
        if premises is None:
            bindings = self._base.bindings
            chosen = tuple(bindings[index] for index in sorted(self._order[ref] for ref in needed))
            premises = iam.Premises(chosen, (*self._base.assumptions, *assumed))
            self._premises[key] = premises
        return premises

    def read(self, value: PolicyValue) -> PolicyValue:
        """A literal value as the evaluator reads it: with what the premises bind written out."""
        return _read(value, self._texts, pattern=False)

    def same_resource(
        self,
        arns: Mapping[str, PolicyValue],
        continued: Mapping[str, frozenset[str]] | None = None,
    ) -> None:
        """Say which nodes are one resource: those whose ARN, as it is read, is the same text.

        ``arns`` gives the ARN of each node by its address. Two nodes are taken to be
        two resources, which is what lets a pattern anchored to one be left out of the
        questions about the other. That does not hold where the input itself states
        one ARN for both: the text of an ARN that exists, or the same name for two
        resources of one type. Only an ARN that is stated in full counts, text and the
        references of the deployment: an ARN that holds the node's own reference is
        that node's and no other's.

        The ARNs that are text and nothing else are kept as well (``stated``): a plan
        over deployed infrastructure states the ARN of what exists, and a template
        that of a resource whose ARN is its stated name and no account or region. A
        pattern that holds such a text is read as a reference to the node is
        (``shape``). ``continued`` says, by the address of each node, which characters
        start the ARN of what lies under it (``StatedArns.continued``), for the ARN of a
        node written either way. To be said before the first question.
        """
        place = frozenset({PARTITION_REFERENCE, REGION_REFERENCE, ACCOUNT_REFERENCE})
        groups: dict[PolicyValue, list[str]] = {}
        by_text: dict[str, str] = {}
        for address in sorted(arns):
            value = self.read(arns[address])
            stated = any(isinstance(part, Known) for part in value.segments) and all(
                isinstance(part, Known) or part.ref in place for part in value.segments
            )
            if stated:
                groups.setdefault(value, []).append(address)
            if value.text:
                # All of it is text: a pattern that holds this text names this node
                by_text.setdefault(value.text, address)
        self._same = {
            address: frozenset(group) - {address}
            for group in groups.values()
            if len(group) > 1
            for address in group
        }
        self._stated = StatedArns(by_text, continued)
        self._shapes.clear()
        self._views.clear()

    @property
    def stated(self) -> StatedArns:
        """The nodes whose ARN the input states as text; see ``same_resource``."""
        return self._stated

    def shape(self, pattern: PolicyValue) -> PatternShape:
        """How a pattern is written, read with the ARNs the input states as text.

        ``shape_of`` with the table of this analysis. Every part of the analysis reads
        a pattern through this, so that text which is the ARN of a node of the input
        is anchored to that node wherever a reference would be.
        """
        found = self._shapes.get(pattern)
        if found is None:
            found = shape_of(pattern, self._stated)
            self._shapes[pattern] = found
        return found

    def no_arn_begins_as(self, nodes: Iterable[str]) -> None:
        """Say of which nodes no other resource has an ARN that begins with theirs.

        The ARN of a node followed by a wildcard (``${Runtime.Arn}*``) also matches a
        resource whose ARN merely starts the same way, which is why such a pattern is
        a glob and a Deny written that way may apply to any node of the kind. For the
        nodes named here that cannot happen: their ids have a shape no id of the type
        begins another of (``access_adapters.SEALED_KINDS``), so the pattern is about
        that node and what lies under it, and is left out of the questions about every
        other node. To be said before the first question.
        """
        self._sealed = frozenset(nodes)
        self._views.clear()

    def is_sealed(self, node: str) -> bool:
        """Whether no other resource has an ARN that begins with that of ``node``."""
        return node in self._sealed

    def _about(self, node: str, parents: frozenset[str], under: bool) -> _Asked:
        """What a question about a node is about, as far as anchored patterns go."""
        if not node:
            return _NOTHING_ASKED
        return _Asked(node, parents, under, self._same.get(node, frozenset()), self._suffix(node))

    def _suffix(self, node: str) -> Segment | None:
        """The reference for the characters AWS adds to the name of ``node``; None for most.

        Read from what the premises bind the ARN of the node to: the ARN written out
        ends in that reference where the input states the name and AWS adds to it
        (``access_adapters.RoleArns``).
        """
        if node not in self._suffixes:
            bound = self._texts.get(node_reference(node, ARN))
            last = bound.segments[-1] if isinstance(bound, PolicyValue) and bound.segments else None
            named = (
                None if last is None or isinstance(last, Known) else split_node_reference(last.ref)
            )
            self._suffixes[node] = last if named == (node, GENERATED_SUFFIX) else None
        return self._suffixes[node]

    def _readings(self, pattern: PolicyValue) -> Iterable[Mapping[str, PolicyValue | str]]:
        """What a pattern may be read under: the bindings, then each place it writes out.

        First the bindings of the analysis alone. Then, for a pattern that writes out a
        partition, a region or an account that is not bound, the bindings with those
        taken as the place the input is deployed to (``proposed_assumptions``). A
        question about what the pattern itself covers may be asked under the second
        reading: where the pattern reaches a node only if the input is deployed there,
        what it covers is said for that case.
        """
        yield self._texts
        for assumed in proposed_assumptions((pattern,), self._bound):
            yield {**self._texts, **{entry.ref: entry.text for entry in assumed}}

    def partition_taken(self, pattern: PolicyValue) -> PathAssumption | None:
        """What an answer about a pattern rests on when only the pattern names the partition.

        A role never reaches a resource of another partition, so a grant whose pattern
        writes out a partition grants something only if the input is deployed there.
        When the input does not bind the partition (``roles.deployment_partition``), a
        pattern that writes one out names a resource of a kind (``names``, ``is_a``)
        only under the assumption that the input is deployed to that partition, and
        this is that assumption, worded as it is on the evidence of a grant. None when
        the partition is bound, or the pattern writes none out (a wildcard, a
        reference): the account and the region a pattern writes out are no such
        condition, since a wildcard over another account is a wildcard grant all the
        same.
        """
        if PARTITION_REFERENCE in self._bound:
            return None
        for assumed in proposed_assumptions((pattern,), self._bound):
            for entry in assumed:
                if entry.ref == PARTITION_REFERENCE:
                    return _place_taken(entry)
        return None

    def confined_to(
        self,
        pattern: PolicyValue,
        arn: PolicyValue,
        budget: StepBudget,
        *,
        continued: frozenset[str] = frozenset(),
        sealed: bool = False,
    ) -> bool:
        """Whether a pattern provably matches nothing but one resource and what lies under it.

        ``arn`` is the ARN of that resource: a node of the input, or a resource the
        input does not create that a statement names by text. True when everything
        the pattern can match lies inside that one resource:

        - the pattern is the ARN itself, however it is written: by reference, spelled
          out around the id of the node, or as the text the input states for it;
        - or it is the ARN followed by a character that starts the ARN of something
          under a resource of that kind, and anything after it. ``continued`` are
          those characters (``access_adapters.continued_by``): ``/`` for a bucket,
          whose objects are ``<bucket>/<key>``, ``:`` for a function, whose versions
          are ``<function>:<version>``, and none for a kind nothing lies under;
        - or, for a resource whose id no id of its type begins (``sealed``), the ARN
          followed by anything.

        A pattern that merely begins as the ARN does is none of these: the ARN of a
        bucket followed by ``*`` also names every bucket whose name begins with that
        name, and it is a wildcard grant.

        An ARN that ends in characters AWS adds to the name the input states (the
        suffix of a secret, ``GENERATED_SUFFIX``) is one resource exactly when those
        characters are there: the stated name followed by a hyphen and
        ``GENERATED_SUFFIX_LENGTH`` characters, as ``secret:name-??????`` writes them
        or as the full ARN does. ``secret:name-*`` and ``secret:name*`` also name
        ``name-replica-AbCdEf`` and are wildcards. ``arn`` is the ARN written out
        (``NodeArns.spelled``), which shows where those characters start.

        It is asked of the matcher (``iam.arn_covers``), under the bindings of the
        analysis, and for a pattern that writes out a partition, a region or an
        account also on the assumption that the input is deployed there
        (``_readings``): a pattern that reaches the resource only under that
        assumption is confined to it under the same one.

        False means "not proven", and that is the answer for an ARN that is not known
        well enough to say what lies inside it.
        """
        key = (pattern, arn, continued, sealed)
        found = self._confined.get(key)
        if found is None:
            found = False
            # What AWS added to a stated name is cut before the ARN is read: a plan
            # that states the whole ARN binds those characters to their text, and a
            # template leaves them the reference they are. Either way they are
            # GENERATED_SUFFIX_LENGTH characters, which is what the pattern has to say
            stem = _before_the_suffix(arn)
            added = "?" * GENERATED_SUFFIX_LENGTH if len(stem) != len(arn.segments) else ""
            for texts in self._readings(pattern):
                whole = _read(PolicyValue(stem), texts, pattern=False)
                if iam.has_wildcard(whole):
                    # Text that would be read as a wildcard names no one resource
                    continue
                inside = [added, *(f"{added}{start}*" for start in sorted(continued))]
                if sealed and not added:
                    inside.append("*")
                within = [PolicyValue.of(*whole.segments, more) for more in inside]
                if added:
                    # And the ARN as it stands, with the reference for those characters
                    within.append(_read(arn, texts, pattern=False))
                written = _read(pattern, texts, pattern=True)
                if any(iam.arn_covers(outer, written, budget=budget) for outer in within):
                    found = True
                    break
            self._confined[key] = found
        return found

    def covers(
        self, pattern: PolicyValue, form: PolicyValue, budget: StepBudget, *, excluded: bool = False
    ) -> bool:
        """Whether a pattern provably matches every resource that has the ARN form ``form``.

        Every resource of the form in the place the input is deployed to, whatever its
        name. ``excluded`` says that the pattern stands in a ``NotResource`` element,
        which is read by another colon rule: an excluded pattern that covers the form
        takes every resource of that kind out of what its statement grants. False
        means "not proven".
        """
        answer = iam.match_arn(
            _read(pattern, self._texts, pattern=True),
            _read(form, self._texts, pattern=False),
            not_resource=excluded,
            budget=budget,
        )
        return answer is iam.Tri.YES

    def is_a(self, literal: PolicyValue, form: PolicyValue, budget: StepBudget) -> bool:
        """Whether a literal ARN is the ARN of a resource that has the ARN form ``form``.

        It can be equal to the form without a name of the form taking a slash, in the
        place the input is deployed to or in the one the ARN itself writes out. The
        ARN of one directory of workload identities is a directory; the ARN of a
        workload identity in it is none.
        """
        for texts in self._readings(literal):
            written = _read(literal, texts, pattern=False)
            resource = _read(form, texts, pattern=False)
            if _slashes(written) == _slashes(resource) and (
                iam.texts_equal(written, resource, budget=budget) is not iam.Tri.NO
            ):
                return True
        return False

    def names(self, pattern: PolicyValue, form: PolicyValue, budget: StepBudget) -> iam.Tri:
        """Whether a pattern can name a resource that has the ARN form ``form``.

        ``form`` is the ARN of a resource the input does not name: the ARN format of a
        resource type with a reference for the region and the account and an anonymous
        segment for every name (``access.Capability.probe``). The question is whether
        the pattern and the form can meet, and it is put to the matcher of the IAM
        package (``iam.match_arn``), which knows how a wildcard of IAM runs: ``*`` and
        ``?`` cross colons, so ``arn:aws:bedrock-agentcore:*`` names a memory as ``*``
        does, and a pattern for gateways names none.

        - ``YES``: it provably names one. Either it covers every resource of the form,
          in the place the input is deployed to or in the partition, region and
          account the pattern itself writes out; or it covers the ones whose name fits
          a narrower glob (``memory/prod-*``), which is shown by a text the pattern
          matches that is itself an ARN of the form (``_witness``).
        - ``NO``: it can match no ARN of the form, whatever the names and the place.
        - ``MAYBE``: neither is proven. The matcher knows a name, a region and an
          account as text without a colon and nothing more, so it cannot rule out a
          resource whose name holds a slash, or a pattern that is no ARN at all.

        A literal ARN is asked about in the same way: it names a resource of the form
        unless the answer is ``NO``.
        """
        key = (pattern, form, False)
        found = self._names.get(key)
        if found is None:
            found = iam.Tri.NO
            for index, texts in enumerate(self._readings(pattern)):
                written = _read(pattern, texts, pattern=True)
                resource = _read(form, texts, pattern=False)
                answer = iam.match_arn(written, resource, budget=budget)
                if answer is iam.Tri.MAYBE and _witness(written, resource, budget):
                    answer = iam.Tri.YES
                if answer is iam.Tri.YES or (index == 0 and answer is iam.Tri.NO):
                    # A proof for the place the input is in holds for every place
                    found = answer
                    break
                if answer is iam.Tri.MAYBE:
                    found = iam.Tri.MAYBE
            self._names[key] = found
        return found

    def _grants(self, role: RoleModel, action: str, budget: StepBudget) -> tuple[iam.Grant, ...]:
        key = (role.address, action)
        found = self._raw.get(key)
        if found is None:
            self.operations += 1
            view = self._view(role)
            premises = self._with(view.references)
            found = tuple(
                _original(grant, view.base)
                for grant in iam.grants(view.full, action, premises=premises, budget=budget)
            )
            self._raw[key] = found
        return found

    def _proposals(
        self, role: RoleModel, action: str, budget: StepBudget
    ) -> tuple[tuple[iam.Assumption, ...], ...]:
        key = (role.address, action)
        found = self._proposed.get(key)
        if found is None:
            patterns = (
                pattern
                for grant in self._grants(role, action, budget)
                if not grant.not_resource
                for pattern in grant.resources or ()
            )
            found = proposed_assumptions(patterns, self._bound) or _NO_ASSUMPTIONS
            self._proposed[key] = found
        return found

    def _cite(
        self,
        holder: RoleModel,
        grant: iam.Grant,
        action: str,
        patterns: tuple[PolicyValue, ...],
        excluded: bool | None = None,
        more: tuple[PathAssumption, ...] = (),
        asker: RoleModel | None = None,
    ) -> Cited | None:
        """The grant as a cited statement of ``holder``; None for a policy without statements.

        ``asker`` is the role that asked, whose permissions boundary the grant names
        (``Grant.boundary``); it is ``holder`` unless the statement is in the trust
        policy of another role.
        """
        index = grant.statement.index
        policy = holder.policy(grant.statement.policy)
        if index is None or policy is None or isinstance(policy.document, OpaquePolicy):
            # A policy that could not be read has no statement to cite
            return None
        certainty = weakest_certainty((ReachCertainty(grant.certainty.value), policy.certainty_cap))
        assumptions: tuple[PathAssumption, ...] = ()
        if certainty is ReachCertainty.CONDITIONAL:
            assumptions = _assumptions(grant, policy, more, (asker or holder).boundary)
        return Cited(
            role=holder.address,
            policy=policy.label,
            provenance=policy.provenance,
            index=index,
            sid=grant.statement.sid,
            action=action,
            certainty=certainty,
            patterns=patterns,
            not_resource=grant.not_resource if excluded is None else excluded,
            resource_less=grant.resources is None,
            assumptions=assumptions,
            supplied_from=policy.supplied_from,
            boundary=_boundary_evidence(asker or holder, grant.boundary),
        )

    # -- the questions ----------------------------------------------------------------------

    def set_aside(self, role: RoleModel) -> tuple[AllowSetAside, ...]:
        """The Allow statements of a role that allow only calls a service makes for it."""
        return self._view(role).aside

    def listed(self, role: RoleModel, action: str, budget: StepBudget) -> tuple[Cited, ...]:
        """The Allow statements of the role's identity policies that apply to ``action``.

        Each with the certainty of the statement over its whole scope and with all its
        resource patterns. A policy that could not be read is not listed: it has no
        statement, and its role says that it was not evaluated in full.
        """
        cited = (
            self._cite(role, grant, action, grant.resources or ())
            for grant in self._grants(role, action, budget)
        )
        return tuple(entry for entry in cited if entry is not None)

    def _decision(
        self,
        role: RoleModel,
        view: _View,
        action: str,
        resource: PolicyValue,
        budget: StepBudget,
        *,
        resource_policy: PolicyDocument | None = None,
        resource_account: PolicyValue | None = None,
    ) -> iam.Decision | None:
        """The surest answer of the evaluator over the assumptions the role's patterns offer."""
        best: iam.Decision | None = None
        references = (
            view.references
            | self._refs_of(resource_policy)
            | references_of(resource, resource_account)
        )
        for assumed in self._proposals(role, action, budget):
            self.operations += 1
            decision = iam.decide(
                view.policies,
                action,
                resource,
                resource_policy=resource_policy,
                resource_account=resource_account,
                premises=self._with(references, assumed),
                budget=budget,
            )
            if best is None or _RANK[decision.certainty] > _RANK[best.certainty]:
                best = decision
            # Assumptions are looked at only where the answer is unknown: an answer
            # that is anything else is the same under every set of them
            if decision.certainty is not iam.Certainty.UNKNOWN:
                break
        return best

    def decide(
        self,
        role: RoleModel,
        action: str,
        resource: PolicyValue,
        budget: StepBudget,
        *,
        node: str = "",
        parents: frozenset[str] = frozenset(),
        under: bool = False,
        assumed_role: RoleModel | None = None,
        resource_account: PolicyValue | None = None,
    ) -> tuple[Cited, ...] | None:
        """Whether the role may perform ``action`` on ``resource``, and by which statements.

        ``node`` is the address of the node that is asked about, empty for a resource
        that is no node; ``parents`` are the nodes its ARN names; ``under`` says that
        ``resource`` is a sub-resource of the node and not the node itself. Patterns
        anchored to a node that the question cannot be about are left out of it.
        ``assumed_role`` is the role that ``resource`` is the ARN of, for
        ``sts:AssumeRole``: its trust policy is the policy on the resource, and a
        statement of it is cited with that role as its holder.

        ``resource_account`` is the account of a resource the input does not create,
        as its ARN names it. The evaluator then answers definite only when that is the
        account of the role for certain; any other answer that would be definite is
        conditional, and says that the resource may be in another account.

        None when the request is outside what the policies may allow. Otherwise the
        statements that allow it, each with its own certainty; an empty tuple when only
        a policy that could not be read may allow it.
        """
        asked = self._about(node, parents, under)
        view = self._view(role).view(asked)
        trust: PolicyDocument | None = None
        if assumed_role is not None and action.lower() in _WITH_THE_TRUST_POLICY:
            trust = assumed_role.trust.document
        best = self._decision(
            role,
            view,
            action,
            resource,
            budget,
            resource_policy=trust,
            resource_account=resource_account,
        )
        if best is None or best.certainty is None:
            if node and under:
                # A plan may not state what the question is about: see ``_not_stated``
                unstated = self._not_stated(role, action, node, budget)
                if unstated:
                    return unstated
            return None
        more: tuple[PathAssumption, ...] = ()
        if best.same_account is not None and best.same_account is not iam.Tri.YES:
            more = (other_account(str(resource)),)
        cited: list[Cited] = []
        for grant in best.grants:
            holder = role
            if grant.statement.slot not in _OWN_SLOTS:
                if assumed_role is None:
                    continue
                holder = assumed_role
            grant = _original(grant, view.positions)
            # A pattern is cited as the input writes it, not as it was asked
            patterns = tuple(view.written.get(pattern, pattern) for pattern in grant.matched)
            excluded = grant.not_resource
            if excluded:
                patterns = tuple(
                    view.written.get(pattern, pattern) for pattern in grant.resources or ()
                )
            elif grant.statement.index is not None and holder is role:
                # An exclusion that was asked as "every resource" is cited as it is written
                written = view.exclusions.get((grant.statement.policy, grant.statement.index))
                if written is not None:
                    patterns, excluded = written, True
            entry = self._cite(holder, grant, action, patterns, excluded, more, role)
            if entry is not None:
                cited.append(entry)
        return tuple(cited)

    def denied_by(
        self,
        role: RoleModel,
        action: str,
        resource: PolicyValue,
        budget: StepBudget,
        *,
        node: str = "",
        parents: frozenset[str] = frozenset(),
    ) -> tuple[PathAssumption, ...]:
        """What takes ``action`` on ``resource`` away from the role, each as an assumption.

        For a request that ``decide`` answers None for although a statement would allow
        it: each Deny statement that removes it, or the permissions boundary that cannot
        allow it (``iam.Decision.denied_by``), by its label. Empty when nothing of the
        kind is named, as for a request that no statement allows at all.
        """
        view = self._view(role).view(self._about(node, parents, False))
        best = self._decision(role, view, action, resource, budget)
        if best is None:
            return ()
        found: list[PathAssumption] = []
        for ref in best.denied_by:
            subject = _statement_label(ref.policy, ref.index)
            if ref.slot is iam.PolicySlot.BOUNDARY and ref.index is None:
                text = (
                    f"The permissions boundary of the role does not allow {action} on {resource}."
                )
            else:
                text = f"A Deny statement takes {action} on {resource} away."
            found.append(PathAssumption(AssumptionKind.LIMITED_BY, subject, text))
        return tuple(dict.fromkeys(found))

    def _not_stated(
        self, role: RoleModel, action: str, node: str, budget: StepBudget
    ) -> tuple[Cited, ...]:
        """The statements that may allow ``action`` on what lies under ``node``, unknown each.

        A Terraform plan records what a value that is known only after apply reads, not
        its text: ``runtime.arn`` and ``"${runtime.arn}/runtime-endpoint/*"`` are the
        same read. The role assembly takes such a value to be exactly the attribute
        (``COMPUTED_READ``), which names the node and nothing under it. That is an
        assumption, and an answer of "not allowed" that follows from it alone would
        report as absent what the input does not state. So a statement that names the
        node through such a value is cited at unknown certainty for what lies under
        the node: reach that is listed and is never a path.
        """
        found: list[Cited] = []
        for grant in self._grants(role, action, budget):
            policy = role.policy(grant.statement.policy)
            if policy is None or not grant.assumed or grant.not_resource:
                continue
            computed = {
                assumption.subject
                for assumption in policy.assumptions
                if assumption.kind is AssumptionKind.COMPUTED_READ
            }
            for pattern in grant.resources or ():
                shape = self.shape(pattern)
                if shape.kind is not PatternKind.ANCHORED or shape.node != node or not shape.exact:
                    continue
                if iam.classify_resource(pattern).reference not in computed:
                    continue
                unknown = replace(grant, certainty=iam.Certainty.UNKNOWN)
                entry = self._cite(role, unknown, action, (pattern,))
                if entry is not None:
                    found.append(entry)
        return tuple(found)

    def admitted(
        self,
        role: RoleModel,
        action: str,
        resource: PolicyValue,
        policies: Sequence[RolePolicy],
        pin: CallerPin,
        budget: StepBudget,
        *,
        node: str = "",
        parents: frozenset[str] = frozenset(),
        under: bool = False,
        maybe: Sequence[tuple[RolePolicy, PathAssumption]] = (),
    ) -> Admission:
        """Whether the resource policies of a resource let the role use ``action`` on it.

        ``policies`` are the documents attached to the resource, each given to the
        evaluator as the policy on the resource; ``maybe`` are those that may be
        attached to it and may not, each with why it may not
        (``access_adapters.AttachedPolicies``). ``YES``
        when none of them takes the request away; ``NO`` when one that is attached
        denies it for certain; ``MAYBE`` when that cannot be told: a document that
        could not be read, a Deny that may apply, a policy that would deny it and may
        not be attached. A ``MAYBE`` names each statement or policy it rests on
        (``Admission.because``).

        The evaluator reads every Deny with a condition as one that may apply, for the
        role the condition lets in and for every other role alike. One such Deny is
        read here, because it is how AWS says to keep other principals out: the caller
        pin (``CallerPin``), a Deny for everyone whose only condition says that the
        caller's ARN is not one of the listed values. It denies a role that matches no
        value for certain, has no effect on a role that matches one for certain, and
        is not decided where a match cannot be told.

        What a resource policy allows on its own is not asked here: the answer is only
        about what it takes away from what the role's own policies allow.
        """
        if not policies and not maybe:
            return Admission(iam.Tri.YES)
        asked = self._about(node, parents, under)
        view = self._view(role).view(asked)
        base = self._decision(role, view, action, resource, budget)
        allowed = _RANK[base.certainty] if base is not None else 0
        return self._through(role, view, action, resource, allowed, policies, maybe, pin, budget)

    def _through(
        self,
        role: RoleModel,
        view: _View,
        action: str,
        resource: PolicyValue,
        allowed: int,
        policies: Sequence[RolePolicy],
        maybe: Sequence[tuple[RolePolicy, PathAssumption]],
        pin: CallerPin,
        budget: StepBudget,
        because: Sequence[PathAssumption] = (),
    ) -> Admission:
        """What the resource policies take away from what the role's policies allow.

        ``allowed`` is the rank of that (``_RANK``); ``because`` is what a ``MAYBE``
        rests on already. See ``admitted``.
        """
        resting: list[PathAssumption] = list(because)
        set_aside: list[DenySetAside] = []
        for policy in policies:
            found = self._one_policy(role, view, action, resource, policy, pin, budget, allowed)
            if found.answer is iam.Tri.NO:
                return found
            resting.extend(found.because)
            set_aside.extend(found.set_aside)
        for policy, why in maybe:
            found = self._one_policy(role, view, action, resource, policy, pin, budget, allowed)
            set_aside.extend(found.set_aside)
            if found.answer is iam.Tri.YES:
                continue
            # It would or may take the request away, and it may not be attached here: a
            # Deny that may apply is named, one that would apply for certain is the
            # policy's, which ``why`` names
            named = found.because if found.answer is iam.Tri.MAYBE else ()
            resting.extend((*named, why))
        aside = tuple(dict.fromkeys(set_aside))
        if not resting:
            return Admission(iam.Tri.YES, set_aside=aside)
        return Admission(iam.Tri.MAYBE, tuple(dict.fromkeys(resting)), aside)

    def denied(
        self,
        role: RoleModel,
        action: str,
        resource: PolicyValue,
        budget: StepBudget,
        *,
        node: str = "",
        parents: frozenset[str] = frozenset(),
        under: bool = False,
        policies: Sequence[RolePolicy] = (),
        pin: CallerPin | None = None,
        maybe: Sequence[tuple[RolePolicy, PathAssumption]] = (),
    ) -> Admission:
        """Whether an explicit Deny takes ``action`` on ``resource`` away, allowed or not.

        For a further action the role need not hold whose Deny still stops the action
        it goes with (``capabilities.FurtherKind.DENY_ONLY``). Nothing that allows
        ``action`` is asked for: the question is put with ``action`` allowed on every
        resource beside the role's own policies and in its permissions boundary
        (``_probing``), so that only a Deny statement, or a policy that could not be
        read, can take it away. Then the resource policies, ``policies`` and ``maybe``,
        are asked as ``admitted`` asks them, of what the role's policies leave of that
        grant. ``YES`` when nothing takes it away, ``NO`` when a Deny applies for
        certain, ``MAYBE`` when one may, naming each statement or policy it rests on.
        """
        view = self._view(role).view(self._about(node, parents, under))
        probe = self._probe(view, action)
        decision = self._decision(role, probe, action, resource, budget)
        if decision is None or decision.certainty is None:
            refs = decision.denied_by if decision is not None else ()
            named = tuple(
                dict.fromkeys(
                    _denies_further(_in_input(ref, probe.positions), action) for ref in refs
                )
            )
            return Admission(iam.Tri.NO, named or (_denies_further(None, action, role),))
        because: tuple[PathAssumption, ...] = ()
        if decision.certainty is not iam.Certainty.DEFINITE:
            because = self._denies_that_may_apply(role, probe, decision, action)
        given = pin if pin is not None else CallerPin((), "")
        allowed = _RANK[decision.certainty]
        return self._through(
            role, probe, action, resource, allowed, policies, maybe, given, budget, because
        )

    def _probe(self, view: _View, action: str) -> _View:
        """``view`` with ``action`` allowed on every resource; see ``_probing``."""
        key = (id(view), action)
        found = self._probes.get(key)
        if found is None or found[0] is not view:
            found = (view, _probing(view, action))
            self._probes[key] = found
        return found[1]

    def _denies_that_may_apply(
        self,
        role: RoleModel,
        probe: _View,
        decision: iam.Decision,
        action: str,
    ) -> tuple[PathAssumption, ...]:
        """What keeps the grant of ``_probing`` from being certain, each by name."""
        found: list[PathAssumption] = []
        for grant in decision.grants:
            if grant.statement.policy != _PROBE:
                continue
            for ref in grant.limited_by:
                if not ref.policy:
                    found.append(_limit(ref))
                else:
                    found.append(_may_deny_further(_in_input(ref, probe.positions), action))
        if not found:
            found.append(
                PathAssumption(
                    AssumptionKind.LIMITED_BY,
                    role.address,
                    f"The policies of the role may deny {action}.",
                )
            )
        return tuple(dict.fromkeys(found))

    def _one_policy(
        self,
        role: RoleModel,
        view: _View,
        action: str,
        resource: PolicyValue,
        policy: RolePolicy,
        pin: CallerPin,
        budget: StepBudget,
        allowed: int,
    ) -> Admission:
        """What one resource policy takes away from what the role's own policies allow.

        ``allowed`` is the rank of what they allow (``_RANK``). The statements a
        ``MAYBE`` rests on are named by the position the document gives them.
        """
        document = policy.document
        if not isinstance(document, Policy):
            return Admission(iam.Tri.MAYBE, (_unreadable(policy),))
        because: list[PathAssumption] = []
        set_aside: list[DenySetAside] = []
        kept: list[Statement] = []
        original: list[int] = []
        for index, statement in enumerate(document.statements):
            if applies_only_without_tls(statement):
                # Set aside before the evaluator is asked: it applies to no request
                # the caller sends, and the hop names it without resting on it
                set_aside.append(_without_tls(policy.label, index, statement))
                continue
            state = pin.applies_to(statement, role.arn, self._texts, budget)
            if state is None:
                kept.append(statement)
                original.append(index)
                continue
            if state is iam.Tri.NO:
                continue  # the pin lets this role in: it changes nothing for it
            # Whether the statement covers this action on this resource at all is
            # asked of the evaluator, of the statement without its condition
            bare = replace(statement, conditions=(), condition_unresolved=False)
            only = Policy((bare,), document.version, document.source)
            covered = self._decision(role, view, action, resource, budget, resource_policy=only)
            now = _RANK[covered.certainty] if covered is not None else 0
            if now == 0 and allowed and state is iam.Tri.YES:
                return Admission(iam.Tri.NO, (_resource_denies(policy.label, index),))
            if now < allowed or _limiting(covered, (index,)):
                because.append(_may_deny(policy.label, index))
            # Otherwise the Deny is about something else
        if kept:
            rest = Policy(tuple(kept), document.version, document.source)
            decided = self._decision(role, view, action, resource, budget, resource_policy=rest)
            now = _RANK[decided.certainty] if decided is not None else 0
            if now == 0 and allowed:
                named = [
                    _resource_denies(policy.label, index) for index in _denied(decided, original)
                ]
                return Admission(
                    iam.Tri.NO, tuple(named) or (_resource_denies(policy.label, None),)
                )
            # A Deny that may apply lowers the answer, or limits one that is conditional
            # already for another reason: either way it is named
            named = [_may_deny(policy.label, index) for index in _limiting(decided, original)]
            if now < allowed and not named:
                named.append(_may_deny(policy.label, None))
            because.extend(named)
        aside = tuple(set_aside)
        if not because:
            return Admission(iam.Tri.YES, set_aside=aside)
        return Admission(iam.Tri.MAYBE, tuple(dict.fromkeys(because)), aside)

    def allowed_but_for_trust(
        self,
        role: RoleModel,
        action: str,
        resource: PolicyValue,
        budget: StepBudget,
        *,
        node: str = "",
        parents: frozenset[str] = frozenset(),
        under: bool = False,
    ) -> bool:
        """Whether the role's own policies allow ``action`` on ``resource``, the trust policy aside.

        For ``sts:AssumeRole`` on a role whose trust policy could not be read. The
        question is put without that policy, as it is for a role the input does not
        create; the answer is then conditional at best, because the trust policy has to
        allow the request as well. True when that is all an Allow statement of the role
        is short of: it has no Condition, no Deny or boundary may take it away, it
        rests on no assumption, and its policy proves what it says. Then the trust
        policy is the one thing the request still needs. False means "not shown".
        """
        asked = self._about(node, parents, under)
        view = self._view(role).view(asked)
        best = self._decision(role, view, action, resource, budget)
        if best is None or best.certainty is not iam.Certainty.CONDITIONAL:
            return False
        for grant in best.grants:
            policy = role.policy(grant.statement.policy)
            if (
                grant.statement.slot in _OWN_SLOTS
                and policy is not None
                and policy.certainty_cap is ReachCertainty.DEFINITE
                and not grant.conditions
                and not grant.condition_unresolved
                and not grant.assumptions
                and not grant.assumed
                and not grant.delegated
                and grant.limited_by
                and all(not ref.policy and ref.slot not in _OWN_SLOTS for ref in grant.limited_by)
            ):
                return True
        return False

    def trusts(self, role: RoleModel, service: str, budget: StepBudget) -> tuple[Cited, ...] | None:
        """Whether the trust policy of ``role`` lets the service principal assume it.

        None when it does not. Otherwise the statements that trust the service; an empty
        tuple when the trust policy could not be read, so that it may.
        """
        self.operations += 1
        document = role.trust.document
        premises = self._with(self._refs_of(document))
        decision = iam.trust(document, iam.ServiceCaller(service), premises=premises, budget=budget)
        if decision.certainty is None:
            return None
        cited = (self._cite(role, grant, ASSUME_ROLE, ()) for grant in decision.grants)
        return tuple(entry for entry in cited if entry is not None)


def _original(grant: iam.Grant, positions: _Positions) -> iam.Grant:
    """The grant with every statement named by the position the input gave it."""
    if not positions:
        return grant

    def named(ref: iam.StatementRef) -> iam.StatementRef:
        if ref.index is None or ref.slot not in _OWN_SLOTS:
            return ref
        table = positions.get(ref.policy)
        return ref if table is None else replace(ref, index=table[ref.index])

    return replace(
        grant,
        statement=named(grant.statement),
        limited_by=tuple(named(ref) for ref in grant.limited_by),
        boundary=None if grant.boundary is None else named(grant.boundary),
    )


def _boundary_evidence(role: RoleModel, ref: iam.StatementRef | None) -> BoundaryEvidence | None:
    """The statement of the permissions boundary of ``role`` that ``ref`` names, as evidence."""
    boundary = role.boundary
    if ref is None or ref.index is None or boundary is None or ref.policy != boundary.label:
        return None
    return BoundaryEvidence(
        policy=boundary.label,
        provenance=boundary.provenance,
        statement_index=ref.index,
        sid=ref.sid,
        supplied_from=boundary.supplied_from,
    )

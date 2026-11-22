"""The questions the access analysis puts to the IAM evaluator, in one place.

Every use of ``threatcode.iam`` by the analysis is in this module, so that a change of
that package is a change here and nowhere else. It holds four things:

- ``shape_of``: how a resource pattern is written (everything, a glob, literal text,
  anchored to a node by reference, or not known), from ``iam.classify_resource``.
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
  and no other.
- ``proposed_assumptions``: a literal account, region or partition in a pattern
  matches the ARN of a node only if the input is deployed there. The evaluator takes
  an assumption as a reference and the text it is taken to have, so the text comes from
  the patterns of the role that is asked about.

What changes when the second IAM fix round is merged, all of it here:

- ``iam.classify_resource`` tells "is exactly this reference" from "holds this
  reference" and gives the text of the resource a pattern is confined to. ``shape_of``
  already reads the new kinds by value, and tells a pattern on a node from one on what
  lies under it by whether anything follows the reference, so it gives the same shapes
  before and after. What is left to do: a pattern that holds a reference inside text
  should count as anchored only when that text spells the ARN of the node
  (``ResourceScope.resource`` against the composed ARN).
- ``iam.propose_assumptions(pattern, resource, ...)`` replaces
  ``proposed_assumptions``.
- A binding may hold a composed value, which is what
  ``access_adapters.RoleArns.bindings`` is waiting for.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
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
    PARTITION_REFERENCE,
    REGION_REFERENCE,
    RoleModel,
    RolePolicy,
    split_node_reference,
)
from threatcode.models.threat import (
    AssumptionKind,
    GrantEvidence,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
    weakest_certainty,
)

__all__ = [
    "ASSUMED_CONDITION_KEY",
    "ASSUME_ROLE",
    "EVERY_RESOURCE",
    "ROLE_STEP_BUDGET",
    "Cited",
    "LimitExceeded",
    "PatternKind",
    "PatternShape",
    "Questions",
    "StepBudget",
    "in_own_account",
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

# The condition key with which the role assembly marks a statement that holds only under
# an assumption (``threatcode.iam.roles.ASSUMED_CONDITION_KEY``, which this branch does
# not hold yet). The evaluator answers conditional for such a statement. It is no
# condition of the input, so it is never listed as one: what the statement rests on is
# in ``RolePolicy.assumptions``, which every answer from the policy names.
ASSUMED_CONDITION_KEY: Final = "threatcode:Assumed"

# The resource of an action that takes no resource type: only `*` grants it
EVERY_RESOURCE: Final = PolicyValue.known("*")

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
    """

    kind: PatternKind
    node: str = ""
    exact: bool = False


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


def shape_of(pattern: PolicyValue) -> PatternShape:
    """Say how a resource pattern is written. A pure function of the pattern."""
    scope = iam.classify_resource(pattern)
    kind = scope.kind.value
    if kind in _ANCHORED_KINDS:
        named = split_node_reference(scope.reference)
        if named is None:
            return _NOT_KNOWN
        # The pattern names the node itself when nothing follows the reference; with
        # text after it, it names something under the node, one thing or all of them
        last = pattern.segments[-1]
        exact = not isinstance(last, Known) and last.ref == scope.reference
        return PatternShape(PatternKind.ANCHORED, named[0], exact)
    plain = _PLAIN_KINDS.get(kind)
    return _NOT_KNOWN if plain is None else PatternShape(plain)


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
_PLAIN_CHARACTERS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_ACCOUNT_DIGITS: Final = 12


def _arn_fields(value: PolicyValue) -> list[list[Segment]]:
    """The six colon-separated fields of an ARN-shaped value, each as its segments.

    Empty when the value does not start with ``arn:`` or has fewer than six fields. The
    sixth field holds everything after the fifth colon.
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
    if len(fields) < _ARN_FIELDS or fields[0] != [Known("arn")]:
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
    an import.
    """
    found: dict[tuple[iam.Assumption, ...], None] = {}
    for pattern in patterns:
        fields = _arn_fields(pattern)
        if not fields:
            continue
        partition, region, account = (_text_of(fields[index]) for index in (1, 3, 4))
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
    none.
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
        )


_REFERENCE_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        ACCOUNT_REFERENCE: "The account the input is deployed to",
        REGION_REFERENCE: "The region the input is deployed to",
        PARTITION_REFERENCE: "The partition the input is deployed to",
    }
)


def _statement_label(policy: str, index: int | None) -> str:
    return policy if index is None else f"{policy}.Statement.{index}"


def _limit(ref: iam.StatementRef) -> PathAssumption:
    """Why a statement or policy that may take a grant away makes it conditional."""
    if not ref.policy:
        which = "trust policy" if ref.slot is iam.PolicySlot.TRUST else "policy on the resource"
        return PathAssumption(
            AssumptionKind.LIMITED_BY,
            which,
            f"The {which} is not in the input, and it has to allow the request as well.",
        )
    subject = _statement_label(ref.policy, ref.index)
    if ref.slot is iam.PolicySlot.BOUNDARY and ref.index is None:
        text = "The permissions boundary of the role has to allow the request as well."
    elif ref.index is None:
        text = "A policy that could not be read may deny the request."
    else:
        text = "A Deny statement may apply to the request."
    return PathAssumption(AssumptionKind.LIMITED_BY, subject, text)


def _assumptions(grant: iam.Grant, policy: RolePolicy) -> tuple[PathAssumption, ...]:
    """What a grant that is conditional rests on, each thing once."""
    subject = _statement_label(grant.statement.policy, grant.statement.index)
    found: list[PathAssumption] = list(policy.assumptions)
    stated = [clause.key for clause in grant.conditions if clause.key != ASSUMED_CONDITION_KEY]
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
    found.extend(_limit(ref) for ref in grant.limited_by)
    for assumed in grant.assumptions:
        name = _REFERENCE_NAMES.get(assumed.ref, assumed.ref)
        found.append(
            PathAssumption(
                AssumptionKind.REFERENCE_VALUE,
                assumed.ref,
                f"{name} is taken to be {assumed.text}, which the policy writes out.",
            )
        )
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
_NO_POSITIONS: Final[_Positions] = MappingProxyType({})


# The nodes a pattern names when it can match nothing that does not name them, and
# whether it names exactly one resource (and not what lies under one)
_Anchor = tuple[frozenset[str], bool]


def _anchor_of(pattern: PolicyValue) -> _Anchor | None:
    """What a pattern is anchored to; None for one that may match other resources.

    A pattern the classifier anchors to one node, and one that is nothing but text
    without a wildcard and references to several nodes: the ARN of a resource that
    lies under another, written with the ids of both.
    """
    shape = shape_of(pattern)
    if shape.kind is PatternKind.ANCHORED:
        return frozenset({shape.node}), shape.exact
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
    """

    node: str = ""
    parents: frozenset[str] = frozenset()
    under: bool = False

    def keeps(self, anchor: _Anchor) -> bool:
        """Whether a pattern that names the nodes of ``anchor`` can match what is asked about."""
        nodes, exact = anchor
        if len(nodes) == 1:
            (node,) = nodes
            if node == self.node:
                return exact is not self.under
            return node in self.parents and not exact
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
    positions: _Positions = _NO_POSITIONS
    exclusions: Mapping[tuple[str, int], tuple[PolicyValue, ...]] = MappingProxyType({})


class _RoleView:
    """The policies of one role without the patterns that cannot be about a question.

    ``full`` is the role as it is. ``view(asked)`` is the role as one question sees it:
    a pattern anchored to a node the question is not about is left out, a statement
    that is left without a pattern is left out with it, and an exclusion that is left
    without one excludes nothing.
    """

    def __init__(self, role: RoleModel) -> None:
        self.full = role.policy_set()
        self._anchors: dict[int, tuple[tuple[_Anchor | None, ...] | None, ...]] = {}
        anchored: set[str] = set()
        for document in self._documents():
            if not isinstance(document, Policy):
                continue
            per_statement: list[tuple[_Anchor | None, ...] | None] = []
            for statement in document.statements:
                anchors = tuple(_anchor_of(pattern) for pattern in statement.resources or ())
                if any(anchor is not None for anchor in anchors):
                    for anchor in anchors:
                        if anchor is not None:
                            anchored.update(anchor[0])
                    per_statement.append(anchors)
                else:
                    per_statement.append(None)
            self._anchors[id(document)] = tuple(per_statement)
        self.anchored = frozenset(anchored)
        self._views: dict[_Asked, _View] = {}
        self._full = _View(self.full)

    def _documents(self) -> tuple[PolicyDocument, ...]:
        boundary = self.full.boundary
        return (*self.full.identity, *((boundary,) if boundary is not None else ()))

    def view(self, asked: _Asked) -> _View:
        if not self.anchored:
            return self._full
        # Questions that differ only in nodes no pattern is anchored to see the same policies
        node = asked.node if asked.node in self.anchored else ""
        key = _Asked(node, asked.parents & self.anchored, asked.under and bool(node))
        view = self._views.get(key)
        if view is None:
            view = self._build(key)
            self._views[key] = view
        return view

    def _build(self, asked: _Asked) -> _View:
        positions: dict[str, tuple[int, ...]] = {}
        exclusions: dict[tuple[str, int], tuple[PolicyValue, ...]] = {}
        identity = tuple(
            self._filtered(document, asked, positions, exclusions)
            for document in self.full.identity
        )
        boundary = self.full.boundary
        if boundary is not None:
            boundary = self._filtered(boundary, asked, positions, exclusions)
        return _View(iam.PolicySet(identity, boundary, self.full.caller), positions, exclusions)

    def _filtered(
        self,
        document: PolicyDocument,
        asked: _Asked,
        positions: dict[str, tuple[int, ...]],
        exclusions: dict[tuple[str, int], tuple[PolicyValue, ...]],
    ) -> PolicyDocument:
        anchors = self._anchors.get(id(document))
        if anchors is None or not isinstance(document, Policy):
            return document
        statements: list[Statement] = []
        original: list[int] = []
        for index, (statement, names) in enumerate(zip(document.statements, anchors)):
            narrowed = statement if names is None else _without_others(statement, names, asked)
            if narrowed is not None:
                if statement.not_resource and not narrowed.not_resource:
                    exclusions[(document.source, index)] = statement.resources or ()
                statements.append(narrowed)
                original.append(index)
        if len(statements) == len(document.statements) and all(
            new is old for new, old in zip(statements, document.statements)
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
        for pattern, anchor in zip(resources, anchors)
        if anchor is None or asked.keeps(anchor)
    )
    if len(left) == len(resources):
        return statement
    if left:
        return replace(statement, resources=left)
    if statement.not_resource:
        return replace(statement, resources=(EVERY_RESOURCE,), not_resource=False)
    return None


# -- The questions -----------------------------------------------------------------------------

_RANK: Final[Mapping[iam.Certainty | None, int]] = MappingProxyType(
    {None: 0, iam.Certainty.UNKNOWN: 1, iam.Certainty.CONDITIONAL: 2, iam.Certainty.DEFINITE: 3}
)
_OWN_SLOTS: Final = (iam.PolicySlot.IDENTITY, iam.PolicySlot.BOUNDARY)
_NO_ASSUMPTIONS: Final[tuple[tuple[iam.Assumption, ...], ...]] = ((),)


class Questions:
    """The questions one analysis puts to the evaluator, counted and answered with evidence.

    ``premises`` are what every question may take as given. ``operations`` counts the
    questions that reached the evaluator; an answer that was already worked out is not
    asked again and not counted again.

    Every question takes the ``StepBudget`` of the role it is about and raises
    ``LimitExceeded`` when it is used up.
    """

    def __init__(self, premises: iam.Premises) -> None:
        self._base = premises
        self._bound = frozenset(binding.ref for binding in premises.bindings) | frozenset(
            assumed.ref for assumed in premises.assumptions
        )
        self._premises: dict[tuple[iam.Assumption, ...], iam.Premises] = {(): premises}
        self._views: dict[str, _RoleView] = {}
        self._raw: dict[tuple[str, str], tuple[iam.Grant, ...]] = {}
        self._proposed: dict[tuple[str, str], tuple[tuple[iam.Assumption, ...], ...]] = {}
        self.operations = 0

    # -- helpers --------------------------------------------------------------------------

    def _view(self, role: RoleModel) -> _RoleView:
        view = self._views.get(role.address)
        if view is None:
            view = _RoleView(role)
            self._views[role.address] = view
        return view

    def _with(self, assumed: tuple[iam.Assumption, ...]) -> iam.Premises:
        premises = self._premises.get(assumed)
        if premises is None:
            premises = iam.Premises(self._base.bindings, (*self._base.assumptions, *assumed))
            self._premises[assumed] = premises
        return premises

    def _grants(self, role: RoleModel, action: str, budget: StepBudget) -> tuple[iam.Grant, ...]:
        key = (role.address, action)
        found = self._raw.get(key)
        if found is None:
            self.operations += 1
            found = iam.grants(self._view(role).full, action, premises=self._base, budget=budget)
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
    ) -> Cited | None:
        index = grant.statement.index
        policy = holder.policy(grant.statement.policy)
        if index is None or policy is None or isinstance(policy.document, OpaquePolicy):
            # A policy that could not be read has no statement to cite
            return None
        certainty = weakest_certainty((ReachCertainty(grant.certainty.value), policy.certainty_cap))
        assumptions: tuple[PathAssumption, ...] = ()
        if certainty is ReachCertainty.CONDITIONAL:
            assumptions = _assumptions(grant, policy)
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
        )

    # -- the questions ----------------------------------------------------------------------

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
    ) -> tuple[Cited, ...] | None:
        """Whether the role may perform ``action`` on ``resource``, and by which statements.

        ``node`` is the address of the node that is asked about, empty for a resource
        that is no node; ``parents`` are the nodes its ARN names; ``under`` says that
        ``resource`` is a sub-resource of the node and not the node itself. Patterns
        anchored to a node that the question cannot be about are left out of it.
        ``assumed_role`` is the role that ``resource`` is the ARN of, for
        ``sts:AssumeRole``: its trust policy is the policy on the resource, and a
        statement of it is cited with that role as its holder.

        None when the request is outside what the policies may allow. Otherwise the
        statements that allow it, each with its own certainty; an empty tuple when only
        a policy that could not be read may allow it.
        """
        asked = _Asked(node, parents, under) if node else _NOTHING_ASKED
        view = self._view(role).view(asked)
        trust: PolicyDocument | None = None
        if assumed_role is not None and action.lower() == ASSUME_ROLE.lower():
            trust = assumed_role.trust.document
        best: iam.Decision | None = None
        for assumed in self._proposals(role, action, budget):
            self.operations += 1
            decision = iam.decide(
                view.policies,
                action,
                resource,
                resource_policy=trust,
                premises=self._with(assumed),
                budget=budget,
            )
            if best is None or _RANK[decision.certainty] > _RANK[best.certainty]:
                best = decision
            # Assumptions are looked at only where the answer is unknown: an answer
            # that is anything else is the same under every set of them
            if decision.certainty is not iam.Certainty.UNKNOWN:
                break
        if best is None or best.certainty is None:
            return None
        cited: list[Cited] = []
        for grant in best.grants:
            holder = role
            if grant.statement.slot not in _OWN_SLOTS:
                if assumed_role is None:
                    continue
                holder = assumed_role
            grant = _original(grant, view.positions)
            patterns = grant.matched
            excluded = grant.not_resource
            if excluded:
                patterns = grant.resources or ()
            elif grant.statement.index is not None and holder is role:
                # An exclusion that was asked as "every resource" is cited as it is written
                written = view.exclusions.get((grant.statement.policy, grant.statement.index))
                if written is not None:
                    patterns, excluded = written, True
            entry = self._cite(holder, grant, action, patterns, excluded)
            if entry is not None:
                cited.append(entry)
        return tuple(cited)

    def trusts(self, role: RoleModel, service: str, budget: StepBudget) -> tuple[Cited, ...] | None:
        """Whether the trust policy of ``role`` lets the service principal assume it.

        None when it does not. Otherwise the statements that trust the service; an empty
        tuple when the trust policy could not be read, so that it may.
        """
        self.operations += 1
        decision = iam.trust(
            role.trust.document, iam.ServiceCaller(service), premises=self._base, budget=budget
        )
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
    )

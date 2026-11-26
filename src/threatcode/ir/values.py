"""Resolved property values: what an attribute holds once its references are followed.

A parser keeps the properties of a resource as it found them (``properties``). For the
two dialects that can refer from one resource to another, CloudFormation and Terraform
plans, it also resolves them into the types of this module, so that a consumer can ask of
any attribute path whether its value is known, unknown or absent, and what it refers to.

The rule every resolver follows:

- ``known`` is said only of a value that is exactly what will be deployed;
- ``absent`` is said only when the input positively shows that the attribute is not set;
- everything a resolver did not, could not or did not finish processing is ``unknown``,
  with a reason.

A resolved value is a small tree:

- ``Scalar``: a leaf, written as an ordered run of segments that concatenate to its text;
- ``ListValue`` and ``MapValue``: containers. A container can be open: its ``rest`` is
  then an unknown scalar that stands for every key or index it does not list, because
  the input cannot show that those are not set (a transform may add keys, the plan has
  no unknown marks, the resolution budget ran out, a snapshot holds only what the
  collector kept). An open mapping can still know of some keys it does not list that
  they are not set (``MapValue.unset``). A mapping with no entries, no such keys and a
  ``rest`` is a resource that is unknown as a whole;
- ``Choice``: one of several values, where the input decides at deploy time
  (CloudFormation ``Fn::If``). An option of ``None`` means "the property is not set".

A segment is one of:

- ``Literal``: text the input states;
- ``NodeAttribute``: an attribute of another resource of the same input, by node address
  and attribute name. Its text exists only once the resource is deployed, so it is never
  guessed here: ``access`` records how it was written, because a CloudFormation ``Ref``
  is a name for some resource types and an ARN for others;
- ``PseudoParameter``: a CloudFormation pseudo parameter such as ``AWS::AccountId``;
- ``Unknown``: a part that cannot be resolved from the input, with the reason and what
  it is computed from (``reads``).

What an unknown part reads, and what ``references`` list per attribute, is a ``Read``:

- ``NodeAttribute``: one node, with a certainty. ``definite`` means that the input
  states the reference; ``conditional`` that it holds under a condition or is inferred;
- ``AnyInstance``: unknown reach. The input names a block that has several instances
  without saying which of them is read, so any of them may be;
- ``Unfollowed``: something the expression reads that could not be followed to a node,
  with the reason (a local value, a chain of references that is too long).

Three invariants make the tree safe to consume:

- The segments of a scalar are exact and in order. Whatever cannot be placed exactly is
  inside an ``Unknown`` segment.
- A scalar is known exactly when every segment is a ``Literal``.
- A ``NodeAttribute`` that is a segment is the text at that position. A ``NodeAttribute``
  inside ``Unknown.reads`` is only an input of a computation: the value may be the
  attribute itself, a string built around it, or the result of a function applied to it.

The limit that follows for Terraform, and that every consumer of "this value is scoped
to exactly that node" must respect: a Terraform plan records what an expression refers
to, never its text. ``aws_s3_bucket.data.arn`` and
``"${substr(aws_s3_bucket.data.arn, 0, 13)}*"`` produce the same reads, and the second
one is every bucket. So a Terraform value that is unknown at plan time and reads exactly
one attribute of one node cannot be proven to equal that attribute: "scoped to exactly
one node" is at best ``conditional`` for it. It is ``definite`` only for a CloudFormation
scalar whose one segment is a definite ``NodeAttribute``, and for a Terraform value that
is known at plan time, which is text to compare. ``node_scope`` returns this as data.

Two unknown parts are equal only when they are the same unknown text. A parameter or an
imported value is the same text wherever it stands, so it is identified by its reason
and its name. Every other unknown part is an occurrence of its own (``Occurrence``): a
Terraform plan records ``aws_s3_bucket.data.arn`` and ``"${aws_s3_bucket.data.arn}/*"``
as the same read, and the two are different text, so they are different occurrences and
do not compare equal. What ``lookup`` returns for a key that an open container does not
list, or for a path below an unknown leaf, is the occurrence at that path: two
different keys are never the same text because they are unknown for the same reason.

This module holds what a consumer of resolved values reads: the types and the functions
that read them (``__all__``). What parsers use to build values is in
``threatcode.ir._build``, which is not part of the interface. This module depends on
nothing else in ThreatCode, so parsers and the graph can both import it.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Final, NamedTuple

__all__ = [
    "Access",
    "AnyInstance",
    "AttributePath",
    "Certainty",
    "Choice",
    "Element",
    "Gap",
    "GapReason",
    "ListValue",
    "Literal",
    "MapValue",
    "NodeAttribute",
    "NodeKey",
    "NodeScope",
    "NotCollected",
    "Occurrence",
    "PathKey",
    "PathPart",
    "PseudoParameter",
    "Read",
    "Scalar",
    "Segment",
    "Unfollowed",
    "Unknown",
    "UnknownReason",
    "Value",
    "ValueState",
    "elements",
    "format_path",
    "lookup",
    "node_scope",
    "path_key",
    "reads_of",
    "state_of",
]

# -- Hashing -------------------------------------------------------------------------------


def _hash_once(value: object, parts: tuple[object, ...]) -> int:
    """The hash of a frozen value, worked out from ``parts`` once and then kept.

    Values are trees, and the hash a dataclass makes walks the whole tree every time it
    is asked for. Kept on the value, the hash of a tree costs one walk in all, and
    asking whether a value is among others (the options of a ``Choice``, the entries
    of a set) costs one lookup, whatever the size of the values: two trees that differ
    only in their last leaf are told apart without being compared.
    """
    kept = value.__dict__
    found: int | None = kept.get("_hash")
    if found is None:
        found = hash(parts)
        kept["_hash"] = found
    return found


# -- Reads and segments --------------------------------------------------------------------


class Certainty(str, Enum):
    """How sure a reference to a node is."""

    # The input states the reference: a CloudFormation Ref or Fn::GetAtt outside Fn::If,
    # a Terraform reference to a resource that has one instance, or one with a constant
    # instance key (aws_iam_role.agent["billing"])
    DEFINITE = "definite"
    # The reference holds under a condition (Fn::If), or it is inferred. A Terraform plan
    # does not record index expressions, so a reference to a resource with count or
    # for_each that has no constant key is never definite: see AnyInstance
    CONDITIONAL = "conditional"


class Access(str, Enum):
    """How an attribute of a node was referred to."""

    # CloudFormation Ref: the physical id of the resource, which is a name for some
    # resource types and an ARN for others
    REF = "ref"
    # CloudFormation Fn::GetAtt
    GET_ATT = "getatt"
    # Terraform: a named attribute, as in aws_iam_role.agent.arn
    ATTRIBUTE = "attribute"
    # Terraform: the resource as a whole, or an attribute the plan does not name. The
    # plan names the attribute only when it follows a constant path: it is lost behind
    # every index that is not a constant (aws_iam_role.agent[each.key].arn,
    # aws_instance.web[count.index].id, a splat, a for expression) and behind a module
    # whose instance key is not a constant (module.agent[each.key].role_arn)
    OBJECT = "object"


class UnknownReason(str, Enum):
    """Why a part of a value cannot be resolved from the input."""

    PARAMETER = "parameter"
    IMPORT_VALUE = "import_value"
    FIND_IN_MAP = "find_in_map"
    UNSUPPORTED_INTRINSIC = "unsupported_intrinsic"
    MALFORMED_INTRINSIC = "malformed_intrinsic"
    NOT_DOCUMENTED = "not_documented"
    MALFORMED_INPUT = "malformed_input"
    UNDEFINED_REFERENCE = "undefined_reference"
    TRANSFORM = "transform"
    DYNAMIC_REFERENCE = "dynamic_reference"
    CONDITION = "condition"
    COMPUTED = "computed"
    EXPRESSION_NOT_IN_PLAN = "expression_not_in_plan"
    NO_UNKNOWN_MARKS = "no_unknown_marks"
    WRITE_ONLY = "write_only"
    LOCAL_VALUE = "local_value"
    REFERENCE_CHAIN = "reference_chain"
    DYNAMIC_BLOCK = "dynamic_block"
    HCL_NOT_EVALUATED = "hcl_not_evaluated"
    MALFORMED_POLICY = "malformed_policy"
    TOO_MANY_ALTERNATIVES = "too_many_alternatives"
    TOO_DEEP = "too_deep"
    BUDGET = "budget"
    NOT_COLLECTED = "not_collected"

    @property
    def explanation(self) -> str:
        """One clause that says why, for a report."""
        return _EXPLANATIONS[self]


_EXPLANATIONS: Final[Mapping[UnknownReason, str]] = {
    UnknownReason.PARAMETER: "a template parameter, set when the stack is deployed",
    UnknownReason.IMPORT_VALUE: "imported from another stack with Fn::ImportValue",
    UnknownReason.FIND_IN_MAP: "looked up with Fn::FindInMap, which is not evaluated",
    UnknownReason.UNSUPPORTED_INTRINSIC: "built with an intrinsic function that is not evaluated",
    UnknownReason.MALFORMED_INTRINSIC: (
        "an intrinsic function whose arguments do not have the documented shape"
    ),
    UnknownReason.NOT_DOCUMENTED: (
        "written in a way whose result the CloudFormation documentation does not state, "
        "so it is not guessed"
    ),
    UnknownReason.MALFORMED_INPUT: (
        "a part of the input that does not have the documented shape, so it cannot be read"
    ),
    UnknownReason.UNDEFINED_REFERENCE: "a reference to a name the template does not define",
    UnknownReason.TRANSFORM: (
        "written or rewritten when CloudFormation processes the template: a transform or "
        "macro can add to or replace what the template states here"
    ),
    UnknownReason.DYNAMIC_REFERENCE: (
        "a dynamic reference ({{resolve:...}}), which CloudFormation replaces by a value it "
        "fetches from Systems Manager or Secrets Manager when the stack is deployed"
    ),
    UnknownReason.CONDITION: (
        "one of several values; a condition decides between them when the template is deployed"
    ),
    UnknownReason.COMPUTED: (
        "known only after apply, and the plan records no expression for it: the provider "
        "computes it, or a dynamic block sets it"
    ),
    UnknownReason.EXPRESSION_NOT_IN_PLAN: (
        "known only after apply; the plan JSON records what the expression refers to, not its text"
    ),
    UnknownReason.NO_UNKNOWN_MARKS: (
        "left out of the planned values of a resource for which the plan holds no "
        "after_unknown, so it may be set after apply or not set at all"
    ),
    UnknownReason.WRITE_ONLY: (
        "set by the configuration, while the plan holds no value for it: that is how a plan "
        "shows a write-only argument, whose value Terraform records neither in a plan nor in "
        "state"
    ),
    UnknownReason.LOCAL_VALUE: "read through a local value, which the plan JSON does not carry",
    UnknownReason.REFERENCE_CHAIN: (
        "reached through a chain of module inputs, module outputs and data sources that is "
        "longer than is followed, or that loops"
    ),
    UnknownReason.DYNAMIC_BLOCK: (
        "set in a block that a dynamic block may have generated: the plan JSON does not "
        "carry dynamic blocks, so what such a block reads is not in the plan"
    ),
    UnknownReason.HCL_NOT_EVALUATED: (
        "an HCL expression; raw .tf files are not evaluated, scan the plan JSON "
        "(terraform show -json) instead"
    ),
    UnknownReason.MALFORMED_POLICY: "known, but not a JSON object that can be read as a policy",
    UnknownReason.TOO_MANY_ALTERNATIVES: "more Fn::If combinations than are followed",
    UnknownReason.TOO_DEEP: "nested more deeply than values are resolved",
    UnknownReason.BUDGET: "the input holds more values and references than are resolved",
    UnknownReason.NOT_COLLECTED: (
        "not collected from the account: the read that returns it was denied, throttled, "
        "failed, cut short or not made, or the collector withheld what AWS answered"
    ),
}


@dataclass(frozen=True)
class Literal:
    """Text the input states."""

    text: str


class NodeKey(NamedTuple):
    """What a ``NodeAttribute`` refers to, without how sure the reference is."""

    address: str
    attribute: str
    access: Access


@dataclass(frozen=True)
class NodeAttribute:
    """An attribute of another resource of the same input.

    ``address`` is the node address (``InfraNode.id``). ``attribute`` is the attribute
    name as written, with dots for nested names (``Endpoint.Address``); it is empty for a
    CloudFormation ``Ref`` and for a Terraform reference to a whole resource (see
    ``Access.OBJECT`` for where Terraform cannot name the attribute). A Terraform name
    that was written behind a module input, a module output or ``each.value`` is the
    path the expression wrote after it; it is the attribute of the node if what was
    passed through is the node itself, which is the idiom and not something the plan
    states.

    Equality includes ``certainty``. To collect references in a set or a dict whatever
    their certainty, use ``key``; ``strongest`` does that and keeps the surest of each.
    """

    address: str
    attribute: str = ""
    access: Access = Access.ATTRIBUTE
    certainty: Certainty = Certainty.DEFINITE

    @property
    def key(self) -> NodeKey:
        """The identity of the reference: the node, the attribute and how it was read."""
        return NodeKey(self.address, self.attribute, self.access)


@dataclass(frozen=True)
class AnyInstance:
    """Unknown reach: a read of some instance of a block, where the input says not which.

    A Terraform plan records ``aws_sqs_queue.per[each.key].arn`` and
    ``[for k, q in aws_sqs_queue.per : q.arn if k != each.key]`` as the same two names,
    ``aws_sqs_queue.per`` and ``each.key``. The instance with the key of the referring
    instance is recorded as a conditional ``NodeAttribute``, because indexing by
    ``each.key`` is the idiom, and this read stands beside it for every instance the
    expression may read instead or as well. It is never a dependency edge and never a
    finding on its own: it says what cannot be ruled out.

    ``block`` is the name of what was referred to, qualified by its module instance
    (``aws_sqs_queue.per``, ``module.agent.role_arn``); ``addresses`` are the nodes it
    may be, the same tuple for every read of the block.
    """

    block: str
    addresses: tuple[str, ...] = ()
    attribute: str = ""
    access: Access = Access.OBJECT

    def __hash__(self) -> int:
        # The addresses follow from the block; hashing them would cost their number
        return hash((self.block, self.attribute, self.access))


@dataclass(frozen=True)
class Unfollowed:
    """Something an expression reads that could not be followed to a node.

    ``reason`` says why and ``name`` what was read, as the input wrote it
    (``local.queue_arn``, ``module.network.vpc_id``).
    """

    reason: UnknownReason
    name: str = ""


# What an expression reads: a node, any instance of a block, or something not followed
Read = NodeAttribute | AnyInstance | Unfollowed


@dataclass(frozen=True)
class PseudoParameter:
    """A CloudFormation pseudo parameter, such as ``AWS::AccountId``."""

    name: str


# A path in its one spelling: every part as text. See path_key
PathKey = tuple[str, ...]


@dataclass(frozen=True)
class Occurrence:
    """Which unknown part an ``Unknown`` is: where it was found.

    ``resource`` is the address of the resource it was found in and ``serial`` its
    number among the unknown parts of that resource, in the order in which they were
    found. ``below`` is the path that was looked up below it: the part of an unknown
    value at a key, or the key that an open container does not list.

    An occurrence says nothing about the value. It is there so that two unknown parts
    that were written the same way, or that read the same attribute, are not taken for
    the same text.
    """

    resource: str
    serial: int
    below: PathKey = ()


@dataclass(frozen=True)
class Unknown:
    """A part of a value that the input does not determine.

    ``detail`` names what was unresolved (a parameter, an export, a function). ``reads``
    lists what the part is computed from, in no order: they are not text that stands at
    this position, and nothing says that the value equals any of them.

    ``occurrence`` says which unknown part this is. Two unknown parts are equal only
    when they are the same unknown text: with no occurrence, a part is identified by
    its reason and detail, which holds for a template parameter and an imported value
    (the same name is the same text wherever it stands); every other part carries the
    occurrence it is, and equals no other.
    """

    reason: UnknownReason
    detail: str = ""
    reads: tuple[Read, ...] = ()
    occurrence: Occurrence | None = None

    def __hash__(self) -> int:
        return _hash_once(self, (self.reason, self.detail, self.reads, self.occurrence))

    def below(self, parts: PathKey) -> Unknown:
        """The unknown part that stands at ``parts`` below this one."""
        base = self.occurrence or Occurrence("", 0)
        return replace(
            self, occurrence=Occurrence(base.resource, base.serial, (*base.below, *parts))
        )

    @property
    def explanation(self) -> str:
        """The reason as one clause, with the detail when there is one."""
        if not self.detail:
            return self.reason.explanation
        return f"{self.reason.explanation} ({self.detail})"


Segment = Literal | NodeAttribute | PseudoParameter | Unknown


# -- Values --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Scalar:
    """A leaf value: the segments that concatenate to its text.

    A boolean or a number is its JSON text (``true``, ``30``); the typed value stays in
    the raw properties. No segments at all is the empty string.
    """

    segments: tuple[Segment, ...] = ()

    def __hash__(self) -> int:
        return _hash_once(self, (Scalar, self.segments))

    @property
    def text(self) -> str | None:
        """The text of the value when the input states all of it, else None."""
        parts: list[str] = []
        for segment in self.segments:
            if not isinstance(segment, Literal):
                return None
            parts.append(segment.text)
        return "".join(parts)


@dataclass(frozen=True)
class ListValue:
    """A list. ``rest`` is what an index past the items holds; see ``MapValue.rest``."""

    items: tuple[Value, ...] = ()
    rest: Scalar | None = None

    def __hash__(self) -> int:
        return _hash_once(self, (ListValue, self.items, self.rest))


@dataclass(frozen=True)
class MapValue:
    """A mapping with string keys, in the order of the input.

    ``rest`` is what a key that is not among the entries holds. None, the default, means
    that such a key is not set. An unknown scalar means that the mapping is open: the
    input cannot show that a key it does not list is not set, for the reason the scalar
    gives. A mapping that is open is never known as a whole, while each entry it does
    list keeps its own state.

    ``unset`` names the keys of an open mapping that the input shows are not set, while
    it cannot show that of any other key it does not list: a snapshot of a deployed
    account states the attributes the collector kept, a value or "none" for each, and
    holds nothing of every other attribute (``parsers.agentcore_snapshot``). A key of
    ``unset`` is not listed and reads as not set; ``rest`` stands for every key that is
    neither listed nor in ``unset``. A closed mapping has no ``unset``, because every key
    it does not list is not set already, so that one mapping has one spelling.
    """

    entries: tuple[tuple[str, Value], ...] = ()
    rest: Scalar | None = None
    unset: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        unset = self.unset
        if not unset:
            return
        if self.rest is None:
            raise ValueError("a closed mapping names no keys as not set: none it omits is set")
        if not unset.isdisjoint(key for key, _ in self.entries):
            raise ValueError("a key a mapping lists is not one it names as not set")

    def __hash__(self) -> int:
        # A mapping that names no key as not set hashes as one without the field, so that
        # what every other mapping hashes to, and the order it takes in a set, is as it was
        if not self.unset:
            return _hash_once(self, (MapValue, self.entries, self.rest))
        return _hash_once(self, (MapValue, self.entries, self.rest, self.unset))

    @functools.cached_property
    def _index(self) -> dict[str, Value]:
        return dict(self.entries)

    def get(self, key: str) -> Value | None:
        """The value at ``key``; for a key that is not listed, what ``rest`` says of it.

        For an open mapping that is the unknown part that stands at ``key``: each key
        that is not listed is an unknown of its own. A key of ``unset`` is not set.
        """
        found = self._index.get(key)
        if found is not None or self.rest is None or key in self.unset:
            return found
        return _below(self.rest, (key,))

    def keys(self) -> tuple[str, ...]:
        """The keys the mapping lists."""
        return tuple(key for key, _ in self.entries)


@dataclass(frozen=True)
class Choice:
    """One of several values; which one is decided when the input is deployed.

    ``None`` as an option means that the property is not set in that case
    (``AWS::NoValue``). Node attributes inside an option carry conditional certainty.

    ``condition`` names what decides, where one named condition does: then there
    are exactly two options, the value when the condition is true and the value
    when it is false, in that order, and every choice with the same name is decided
    by the same condition, so that it falls the same way in all of them (a
    CloudFormation ``Fn::If``). Empty, the default, means a choice of its own: it
    may fall either way, whatever any other choice does.
    """

    options: tuple[Value | None, ...]
    condition: str = ""

    def __post_init__(self) -> None:
        if self.condition and len(self.options) != 2:
            raise ValueError("a choice a named condition decides has two options")

    def __hash__(self) -> int:
        return _hash_once(self, (Choice, self.options, self.condition))


Value = Scalar | ListValue | MapValue | Choice


class ValueState(str, Enum):
    """The three states an attribute can be in."""

    # Set, and the input states its whole value: it is exactly what will be deployed
    KNOWN = "known"
    # Set or possibly set, but at least part of the value is decided later or could not
    # be resolved: a reference to another resource, a parameter, an attribute the
    # provider computes, a condition, a transform, a limit of the resolver
    UNKNOWN = "unknown"
    # Not set: the input positively shows it
    ABSENT = "absent"


def state_of(value: Value | None) -> ValueState:
    """Tell whether a looked-up value is known, unknown or absent."""
    if value is None:
        return ValueState.ABSENT
    stack: list[Value] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            if any(not isinstance(segment, Literal) for segment in current.segments):
                return ValueState.UNKNOWN
        elif isinstance(current, ListValue):
            if current.rest is not None:
                return ValueState.UNKNOWN
            stack.extend(current.items)
        elif isinstance(current, MapValue):
            if current.rest is not None:
                return ValueState.UNKNOWN
            stack.extend(child for _, child in current.entries)
        else:
            return ValueState.UNKNOWN
    return ValueState.KNOWN


# -- Paths and lookup ----------------------------------------------------------------------

# One step of an attribute path: a mapping key, or an index into a list
PathPart = str | int
# The path of an attribute inside the properties of a resource, for example
# ("Policies", 0, "PolicyDocument", "Statement", 0, "Resource")
AttributePath = tuple[PathPart, ...]


def path_key(path: str | Sequence[PathPart]) -> PathKey:
    """The one spelling of a path, whichever way it was given.

    A path is given as parts, where an index into a list may be a number or its text,
    or as dotted text in the syntax of rule conditions ("blk.0.policy"). All of them
    name the same attribute, and every entry point that takes a path reads it through
    this function, so that all of them find the same thing: ``("blk", 0, "policy")``,
    ``("blk", "0", "policy")`` and ``"blk.0.policy"`` have one key. Within one resource
    the key is unambiguous, because what stands at a place is a list or a mapping and
    not both.

    Dotted text cannot name a mapping key that holds a dot; give such a path as parts.
    """
    if isinstance(path, str):
        return tuple(path.split(".")) if path else ()
    return tuple(str(part) for part in path)


def format_path(path: Sequence[PathPart]) -> str:
    """Write a path as dotted text, for messages."""
    return ".".join(str(part) for part in path)


def lookup(value: Value | None, path: str | Sequence[PathPart]) -> Value | None:
    """Return the value at ``path`` below ``value``; None when nothing is set there.

    What lies below a leaf that is not known is unknown, not absent: a path that
    continues below such a leaf returns the leaf, with each unknown part of it as the
    part at the rest of the path (``Unknown.below``). A key or an index that an open
    container does not list returns its ``rest`` in the same way, unless the mapping
    names the key as not set (``MapValue.unset``): it is None. Below a ``Choice``
    the result is the choice between what each option holds at the rest of the path.

    An index into a list is the index once the input is deployed. After a member that a
    condition may remove, the members move up, so an index there is a choice between
    the members that can stand at it and never one known value (``elements`` reads the
    members of such a list without their positions).
    """
    return _lookup(value, path_key(path), 0)


def _lookup(value: Value | None, parts: PathKey, start: int) -> Value | None:
    current = value
    for position in range(start, len(parts)):
        part = parts[position]
        if current is None:
            return None
        if isinstance(current, MapValue):
            current = current.get(part)
        elif isinstance(current, ListValue):
            index = _list_index(part)
            if index is None:
                return None
            current = _member(current, index, part)
        elif isinstance(current, Choice):
            return _choice(tuple(_lookup(option, parts, position) for option in current.options))
        elif state_of(current) is ValueState.UNKNOWN:
            return _below(current, parts[position:])
        else:
            # A known leaf has nothing below it
            return None
    return current


def _member(value: ListValue, index: int, part: str) -> Value | None:
    """What stands at ``index`` of a list once the input is deployed.

    A member that a condition may remove (a ``Choice`` with the option "not set", as
    ``Fn::If`` with ``AWS::NoValue`` makes it) moves every member after it up by one
    when it is removed. From that member on, an index does not name one stated member:
    the result is the choice between the members that can stand there, and "not set"
    when the list can end before it. Before the first such member, and in a list
    without one, an index is the stated member.
    """
    items = value.items
    first = next((at for at, item in enumerate(items) if _may_be_removed(item)), None)
    if first is None or index < first:
        if index < len(items):
            return items[index]
        return _below(value.rest, (part,)) if value.rest is not None else None
    candidates: list[Value | None] = []
    removable = 0
    for position, item in enumerate(items):
        if position - removable > index:
            break
        # The member stands at ``index`` when it is kept, and as many of the removable
        # members before it are removed as it is further down than ``index``
        optional = _may_be_removed(item)
        if position >= index:
            if isinstance(item, Choice) and optional:
                candidates.extend(option for option in item.options if option is not None)
            else:
                candidates.append(item)
        if optional:
            removable += 1
    if index >= len(items) - removable:
        # With every removable member removed, the list ends before this index
        candidates.append(_below(value.rest, (part,)) if value.rest is not None else None)
    return _choice(tuple(candidates))


def _may_be_removed(item: Value) -> bool:
    return isinstance(item, Choice) and None in item.options


def _below(leaf: Scalar, parts: PathKey) -> Scalar:
    """An unknown leaf as what stands at ``parts`` below it; see ``Unknown.below``."""
    return Scalar(
        tuple(
            segment.below(parts) if isinstance(segment, Unknown) else segment
            for segment in leaf.segments
        )
    )


def _list_index(part: str) -> int | None:
    """The index into a list that a part of a path key names; None if it names none."""
    return int(part) if part.isascii() and part.isdigit() else None


def _choice(options: tuple[Value | None, ...]) -> Value | None:
    """A choice between ``options``, without repeats; a single value when all agree."""
    # One lookup per option: values keep their hash
    unique = tuple(dict.fromkeys(options))
    if len(unique) == 1:
        return unique[0]
    return Choice(unique)


# -- Building and reading trees ------------------------------------------------------------


@dataclass(frozen=True)
class Element:
    """One member of a value read as a list; see ``elements``."""

    value: Scalar | MapValue
    # False when the member is there only under a condition (an option of a Choice)
    definite: bool


def elements(value: Value | None) -> tuple[Element, ...]:
    """Read a value the way IAM reads Action, Resource or Statement: one or many.

    A list gives its members, a single value gives itself, and a ``Choice`` gives the
    union of the members of its options, marked as not definite. The ``rest`` of an open
    list comes last, as one unknown member that stands for those the input does not show.
    """
    found: list[Element] = []
    stack: list[tuple[Value | None, bool]] = [(value, True)]
    while stack:
        current, definite = stack.pop()
        if current is None:
            continue
        if isinstance(current, ListValue):
            stack.append((current.rest, definite))
            stack.extend((item, definite) for item in reversed(current.items))
        elif isinstance(current, Choice):
            stack.extend((option, False) for option in reversed(current.options))
        else:
            found.append(Element(current, definite))
    return tuple(found)


def reads_of(value: Value | None) -> tuple[Read, ...]:
    """Everything a value reads, once each, in order of first appearance.

    That covers the node attributes among the segments of its scalars and what its
    unknown segments read, also in the ``rest`` of an open container.
    """
    found: dict[Read, None] = {}
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if isinstance(current, Scalar):
            for segment in current.segments:
                if isinstance(segment, NodeAttribute):
                    found.setdefault(segment)
                elif isinstance(segment, Unknown):
                    for read in segment.reads:
                        found.setdefault(read)
        elif isinstance(current, ListValue):
            stack.append(current.rest)
            stack.extend(reversed(current.items))
        elif isinstance(current, MapValue):
            stack.append(current.rest)
            stack.extend(child for _, child in reversed(current.entries))
        else:
            stack.extend(reversed(current.options))
    return tuple(found)


# -- What the input holds beyond the result ---------------------------------------------------


class GapReason(str, Enum):
    """Why a part of the input is not in the result, or is in it only as unknown."""

    # A macro or an included snippet can rewrite the template: every resource is unknown
    # as a whole, and resources it adds are not in the result
    TEMPLATE_REWRITTEN = "template_rewritten"
    # The serverless transform generates resources (roles, policies, permissions) that
    # are not in the template, and writes into resources that are
    SERVERLESS_GENERATED = "serverless_generated"
    # Fn::ForEach generates resources that are not in the template
    FOR_EACH_GENERATED = "for_each_generated"
    # Entries of Resources that are not a mapping: not resources that can be read
    ENTRIES_NOT_RESOURCES = "entries_not_resources"
    # Resources whose properties (planned values, body) are not a mapping
    PROPERTIES_NOT_READABLE = "properties_not_readable"
    # Resources for which a plan holds no after_unknown
    NO_UNKNOWN_MARKS = "no_unknown_marks"
    # Modules nested more deeply than is read: their resources are not in the result
    MODULES_TOO_DEEP = "modules_too_deep"
    # Resources whose derived facts could not be worked out: they keep their kind and
    # are reported as not evaluated (threatcode.agentcore.normalize)
    FACTS_NOT_DERIVED = "facts_not_derived"
    # The input was collected from a deployed account, and a read of what IAM holds about
    # a role (its inline and managed policies, attachments, boundary and trust policy)
    # was refused, failed or was cut short: the role, or every role, may hold policies
    # the input does not show (``Gap.role_policies_not_collected``)
    POLICIES_NOT_COLLECTED = "policies_not_collected"
    # The input was collected from a deployed account, and a read of a resource, of an
    # attribute of one or of a list of resources was refused, failed or was cut short:
    # what it would have returned is not in the input (``Gap.resource_not_collected``)
    NOT_COLLECTED = "not_collected"


# The reasons of the gaps that say a read of a deployed account did not return its answer
_NOT_COLLECTED_REASONS: Final = frozenset(
    {GapReason.POLICIES_NOT_COLLECTED, GapReason.NOT_COLLECTED}
)


@dataclass(frozen=True)
class NotCollected:
    """What a read of a deployed account did not return, for a gap that says so.

    The input holds no answer for it, so a consumer reads it as unknown: never as
    absent, never as false. ``subject`` names what the gap is about, as a report lists
    it: the node address of the resource or the role, or for a read that returned no
    names at all (a list of resources that was refused) a label for what was listed.
    It is empty only for a gap about the policies of every role. ``what`` says which
    part was not collected ("the environment variables", "the targets of the gateway")
    and ``because`` which read did not return it and how ("bedrock-agentcore:GetGateway
    was denied"). Neither may hold a value the read was to return.
    """

    subject: str
    what: str
    because: str

    @property
    def detail(self) -> str:
        """The clause a report gives for it: what was not collected, and why."""
        return f"{self.what} was not collected: {self.because}"


@dataclass(frozen=True)
class Gap:
    """Something the input holds that resolution could not make part of the result.

    ``reason`` and ``count`` are for counting and reporting; ``detail`` names what the
    gap is about (a transform, a key, the first resource concerned); ``sentence`` says
    it in words, for a report. That the resolution budget ran out is not a gap of this
    kind: it is reported per resource (``truncated``) and as ``resolution_truncated``.

    A parser over what was collected from a deployed account says that a read did not
    return its answer with the two constructors ``role_policies_not_collected`` and
    ``resource_not_collected``; such a gap, and only such a gap, carries ``not_collected``.
    """

    reason: GapReason
    sentence: str
    detail: str = ""
    # How many resources or entries it concerns; 0 when it concerns the input as a whole
    count: int = 0
    # What was not collected, for a gap of the two not-collected reasons and for no other
    not_collected: NotCollected | None = None

    def __post_init__(self) -> None:
        about = self.not_collected
        if (about is not None) is not (self.reason in _NOT_COLLECTED_REASONS):
            raise ValueError(
                f"a gap of the reason {self.reason.value} says what was not collected exactly "
                "when the reason says that something was not collected"
            )
        if about is not None and not about.subject and self.reason is GapReason.NOT_COLLECTED:
            raise ValueError("a gap about a resource that was not collected names its subject")
        if about is not None and not (about.what and about.because):
            raise ValueError("a gap that says something was not collected says what and why")

    @classmethod
    def role_policies_not_collected(cls, role: str, what: str, because: str) -> Gap:
        """The gap of a read of what IAM holds about ``role`` that did not return it.

        ``role`` is the node address of the role, or empty for every role of the input
        (a read of the whole account that was refused, or one that was cut short and may
        have held a policy attached to any role). Each role it concerns holds one policy
        that may allow and may deny anything, is not evaluable in full and is listed with
        ``NotEvaluableReason.NOT_COLLECTED``; see ``threatcode.iam.assembly``.
        """
        about = NotCollected(role, what, because)
        whose = f"of {role}" if role else "of every role"
        return cls(
            GapReason.POLICIES_NOT_COLLECTED,
            f"What IAM holds {whose} is not in the input: {about.detail}.",
            role,
            1 if role else 0,
            about,
        )

    @classmethod
    def resource_not_collected(cls, subject: str, what: str, because: str) -> Gap:
        """The gap of a read of ``subject`` that did not return ``what``.

        ``subject`` is required: the node address of the resource, or a label for what
        a list that returned nothing would have named. The attributes the read would
        have filled are for the parser to leave unknown; the gap makes the report list
        the subject with ``NotEvaluableReason.NOT_COLLECTED`` (see
        ``threatcode.agentcore.access_phase.resource_gaps``).
        """
        about = NotCollected(subject, what, because)
        return cls(
            GapReason.NOT_COLLECTED,
            f"Part of {subject} is not in the input: {about.detail}.",
            subject,
            1,
            about,
        )


# -- A value that stands for one node --------------------------------------------------------


@dataclass(frozen=True)
class NodeScope:
    """A scalar that stands for one attribute of one node, and how sure that is.

    ``certainty`` is definite only when the scalar is exactly that attribute: one
    segment, a definite ``NodeAttribute`` (a CloudFormation ``Ref`` or ``Fn::GetAtt``).
    It is conditional when the reference itself is conditional, and always for a
    Terraform value that is unknown at plan time and reads one node: the plan records
    the read and not the expression, so the value may be the attribute, a string around
    it or a function of it (see the module docstring). ``unknown_reach`` lists what the
    same value may read besides, which the plan cannot rule out.
    """

    reference: NodeAttribute
    certainty: Certainty
    unknown_reach: tuple[AnyInstance, ...] = ()


def node_scope(value: Value | None) -> NodeScope | None:
    """Whether a value stands for one attribute of one node; None when it does not.

    None is the answer for text (a value that is known is compared as text, by the
    consumer), for a scalar with several segments (a node plus more text is a pattern,
    not a node), for a value that reads several nodes, and for one that reads something
    that was not followed.
    """
    if not isinstance(value, Scalar) or len(value.segments) != 1:
        return None
    segment = value.segments[0]
    if isinstance(segment, NodeAttribute):
        return NodeScope(segment, segment.certainty)
    if not isinstance(segment, Unknown) or segment.reason not in _READS_ARE_THE_VALUE:
        return None
    nodes = [read for read in segment.reads if isinstance(read, NodeAttribute)]
    if len(nodes) != 1 or any(isinstance(read, Unfollowed) for read in segment.reads):
        return None
    reach = tuple(read for read in segment.reads if isinstance(read, AnyInstance))
    return NodeScope(nodes[0], Certainty.CONDITIONAL, reach)


# The reasons under which what an unknown part reads may be the whole value
_READS_ARE_THE_VALUE: Final = frozenset(
    {UnknownReason.EXPRESSION_NOT_IN_PLAN, UnknownReason.NO_UNKNOWN_MARKS}
)

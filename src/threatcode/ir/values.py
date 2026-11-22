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
  no unknown marks, the resolution budget ran out). A mapping with no entries and a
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

This module depends on nothing else in ThreatCode, so parsers and the graph can both
import it.
"""

from __future__ import annotations

import functools
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import Final, NamedTuple

# -- Limits ------------------------------------------------------------------------------

# The deepest nesting of containers that is resolved. The loaders admit 200 levels and
# resolution is recursive, with several interpreter frames per level; real properties
# nest about 15 levels. A value below this depth becomes one unknown leaf.
MAX_VALUE_DEPTH: Final = 100

# The most alternatives one scalar may have through nested Fn::If. Each Fn::If inside an
# Fn::Join or Fn::Sub doubles them; past this cap the scalar is one unknown segment.
MAX_ALTERNATIVES: Final = 16

# The resolution budget, in units: one per value that resolution creates and one per
# reference it follows. A resolver may spend BASE_BUDGET units plus
# BUDGET_PER_INPUT_VALUE for every distinct value of the input.
#
# The second part pays for everything that is linear in the input. Measured on the
# fixtures and on built inputs of several megabytes: a real Terraform plan costs 0.3 to
# 0.5 units per input value (most of a plan is not walked), a CloudFormation template
# 0.7 to 0.8, a value passed through thousands of modules 2.3, and an Fn::Join of
# 80,000 members 3. Eight per value leaves a wide margin over all of them.
#
# The first part pays for what is not linear in honest input. An expression that reaches
# every instance of a counted resource costs one unit per instance, for every resource
# that holds such an expression: 300 roles that each list 1,000 buckets three times are
# 908,500 units in a 330 KB plan, which a base of 200,000 cut short. Four million units
# cover that plan four times over, and a fan-out of 2,000 by 2,000. An Fn::Sub with
# many variables is the other case: three units per variable in one input value, at
# most 600,000 for a template of the largest size CloudFormation accepts (1 MB).
#
# What the budget stops is input that is built to multiply: a value shared many times
# over, or fan-out far beyond what a deployment holds. A unit takes between 0.1 and 5
# microseconds; the costliest input found for its size (2,000 instances of one block
# that each name 2,000 resources, 1 MB) spends the base part in about six seconds.
#
# When the budget runs out nothing is dropped: every value that was not resolved is
# unknown with the reason BUDGET, and the resource is marked as truncated.
BASE_BUDGET: Final = 4_000_000
BUDGET_PER_INPUT_VALUE: Final = 8
# Counting the input stops here; no input that the loaders accept holds more values.
_MAX_COUNTED_VALUES: Final = 50_000_000


class ResolutionBudget:
    """A count of units that resolution may still spend."""

    __slots__ = ("_remaining", "exhausted", "limit")

    def __init__(self, limit: int) -> None:
        self.limit = max(0, limit)
        self._remaining = self.limit
        self.exhausted = False

    def spend(self, amount: int = 1) -> bool:
        """Take ``amount`` from the budget; False, from then on, once it is used up."""
        if self.exhausted or self._remaining < amount:
            self.exhausted = True
            self._remaining = 0
            return False
        self._remaining -= amount
        return True

    @property
    def spent(self) -> int:
        """The units taken so far; the whole limit once the budget is used up."""
        return self.limit - self._remaining


def budget_for(data: object, limit: int | None = None) -> ResolutionBudget:
    """The budget for resolving ``data``: ``limit`` units, or sized by its distinct values."""
    if limit is not None:
        return ResolutionBudget(limit)
    return ResolutionBudget(BASE_BUDGET + BUDGET_PER_INPUT_VALUE * count_distinct_values(data))


def count_distinct_values(data: object) -> int:
    """Count the values in ``data``, each container once however often it is shared.

    A container that is reachable twice, or that contains itself, is one value here and
    many to a walker, which is the difference the resolution budget cuts off.
    """
    seen: set[int] = set()
    stack: list[object] = [data]
    count = 0
    while stack and count < _MAX_COUNTED_VALUES:
        value = stack.pop()
        count += 1
        if isinstance(value, Mapping):
            if id(value) not in seen:
                seen.add(id(value))
                stack.extend(value.values())
        elif isinstance(value, (list, tuple)):
            if id(value) not in seen:
                seen.add(id(value))
                stack.extend(value)
    return count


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
    HCL_NOT_EVALUATED = "hcl_not_evaluated"
    MALFORMED_POLICY = "malformed_policy"
    TOO_MANY_ALTERNATIVES = "too_many_alternatives"
    TOO_DEEP = "too_deep"
    BUDGET = "budget"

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
    UnknownReason.HCL_NOT_EVALUATED: (
        "an HCL expression; raw .tf files are not evaluated, scan the plan JSON "
        "(terraform show -json) instead"
    ),
    UnknownReason.MALFORMED_POLICY: "known, but not a JSON object that can be read as a policy",
    UnknownReason.TOO_MANY_ALTERNATIVES: "more Fn::If combinations than are followed",
    UnknownReason.TOO_DEEP: "nested more deeply than values are resolved",
    UnknownReason.BUDGET: "the input holds more values and references than are resolved",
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


def strongest(reads: Iterable[Read]) -> tuple[Read, ...]:
    """Each read once, in order of first appearance; a node reference definite if it ever is."""
    found: dict[object, Read] = {}
    for read in reads:
        identity: object = read.key if isinstance(read, NodeAttribute) else read
        known = found.get(identity)
        if known is None or (
            isinstance(known, NodeAttribute)
            and isinstance(read, NodeAttribute)
            and known.certainty is Certainty.CONDITIONAL
            and read.certainty is Certainty.DEFINITE
        ):
            found[identity] = read
    return tuple(found.values())


def weaken(read: Read) -> Read:
    """The same read with conditional certainty, where it has a certainty."""
    if isinstance(read, NodeAttribute) and read.certainty is Certainty.DEFINITE:
        return replace(read, certainty=Certainty.CONDITIONAL)
    return read


@dataclass(frozen=True)
class PseudoParameter:
    """A CloudFormation pseudo parameter, such as ``AWS::AccountId``."""

    name: str


@dataclass(frozen=True)
class Unknown:
    """A part of a value that the input does not determine.

    ``detail`` names what was unresolved (a parameter, an export, a function). ``reads``
    lists what the part is computed from, in no order: they are not text that stands at
    this position, and nothing says that the value equals any of them.
    """

    reason: UnknownReason
    detail: str = ""
    reads: tuple[Read, ...] = ()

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


@dataclass(frozen=True)
class MapValue:
    """A mapping with string keys, in the order of the input.

    ``rest`` is what a key that is not among the entries holds. None, the default, means
    that such a key is not set. An unknown scalar means that the mapping is open: the
    input cannot show that a key it does not list is not set, for the reason the scalar
    gives. A mapping that is open is never known as a whole, while each entry it does
    list keeps its own state.
    """

    entries: tuple[tuple[str, Value], ...] = ()
    rest: Scalar | None = None

    @functools.cached_property
    def _index(self) -> dict[str, Value]:
        return dict(self.entries)

    def get(self, key: str) -> Value | None:
        """The value at ``key``; for a key that is not listed, ``rest``."""
        return self._index.get(key, self.rest)

    def keys(self) -> tuple[str, ...]:
        """The keys the mapping lists."""
        return tuple(key for key, _ in self.entries)


@dataclass(frozen=True)
class Choice:
    """One of several values; which one is decided when the input is deployed.

    ``None`` as an option means that the property is not set in that case
    (``AWS::NoValue``). Node attributes inside an option carry conditional certainty.
    """

    options: tuple[Value | None, ...]


Value = Scalar | ListValue | MapValue | Choice

EMPTY_MAP: Final = MapValue()

# What stands in for a value that is not resolved because a limit was reached
TOO_DEEP: Final = Scalar((Unknown(UnknownReason.TOO_DEEP),))
OVER_BUDGET: Final = Scalar((Unknown(UnknownReason.BUDGET),))


def unknown_map(reason: UnknownReason, detail: str = "", reads: Iterable[Read] = ()) -> MapValue:
    """The resolved properties of a resource that is unknown as a whole."""
    return MapValue((), Scalar((Unknown(reason, detail, tuple(reads)),)))


# The resolved properties of a resource whose properties are not a mapping, for a parser
# that resolves nothing itself; see attribute_value and InfraGraph
UNREADABLE_PROPERTIES: Final = unknown_map(
    UnknownReason.MALFORMED_INPUT, "the properties of the resource are not a mapping"
)


def whole_unknown(resolved: MapValue | None) -> Unknown | None:
    """Why a resource is unknown as a whole; None when it is not.

    A resource is unknown as a whole when its resolved properties list nothing and are
    open: every attribute of it then reads as unknown, for this reason.
    """
    if resolved is None or resolved.entries or resolved.rest is None:
        return None
    for segment in resolved.rest.segments:
        if isinstance(segment, Unknown):
            return segment
    return None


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


def parse_path(path: str | Sequence[PathPart]) -> AttributePath:
    """Read a path given as parts, or as dotted text in the syntax of rule conditions.

    Dotted text cannot name a mapping key that holds a dot; give such a path as parts.
    """
    if isinstance(path, str):
        return tuple(path.split(".")) if path else ()
    return tuple(path)


def format_path(path: Sequence[PathPart]) -> str:
    """Write a path as dotted text, for messages."""
    return ".".join(str(part) for part in path)


def lookup(value: Value | None, path: str | Sequence[PathPart]) -> Value | None:
    """Return the value at ``path`` below ``value``; None when nothing is set there.

    A path that continues below a leaf that is not known returns that leaf: what lies
    below an unknown value is unknown, not absent. A key or an index that an open
    container does not list returns its ``rest``. Below a ``Choice`` the result is the
    choice between what each option holds at the rest of the path.
    """
    return _lookup(value, parse_path(path), 0)


def _lookup(value: Value | None, parts: AttributePath, start: int) -> Value | None:
    current = value
    for position in range(start, len(parts)):
        part = parts[position]
        if current is None:
            return None
        if isinstance(current, MapValue):
            current = current.get(str(part))
        elif isinstance(current, ListValue):
            index = _list_index(part)
            if index is None:
                return None
            current = current.items[index] if index < len(current.items) else current.rest
        elif isinstance(current, Choice):
            return _choice(tuple(_lookup(option, parts, position) for option in current.options))
        else:
            return current if state_of(current) is ValueState.UNKNOWN else None
    return current


def _list_index(part: PathPart) -> int | None:
    if isinstance(part, int):
        return part if part >= 0 else None
    return int(part) if part.isascii() and part.isdigit() else None


def _choice(options: tuple[Value | None, ...]) -> Value | None:
    """A choice between ``options``, without repeats; a single value when all agree."""
    unique: list[Value | None] = []
    for option in options:
        if option not in unique:
            unique.append(option)
    if len(unique) == 1:
        return unique[0]
    return Choice(tuple(unique))


def attribute_value(
    resolved: MapValue | None, properties: Mapping[str, object], path: str | Sequence[PathPart]
) -> Value | None:
    """Look up ``path`` in the resolved properties of a resource.

    A resource whose parser resolves nothing (``resolved`` is None) is read from its raw
    ``properties``, where every value that is set is known. Properties that are not a
    mapping cannot be read, which does not show that nothing is set: every path is then
    unknown, with the reason "malformed_input".
    """
    parts = parse_path(path)
    if resolved is not None:
        return lookup(resolved, parts)
    if not isinstance(properties, Mapping):
        return UNREADABLE_PROPERTIES.rest
    current: object = properties
    for part in parts:
        if isinstance(current, Mapping):
            current = current.get(str(part))
        elif isinstance(current, (list, tuple)):
            index = _list_index(part)
            if index is None or index >= len(current):
                return None
            current = current[index]
        else:
            return None
    return literal_value(current, budget_for(current))


# -- Building and reading trees ------------------------------------------------------------


def literal_text(value: str | bool | int | float) -> str:
    """The text of a plain scalar: JSON text for a boolean or a number."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return repr(value)


def text_scalar(text: str) -> Scalar:
    """A scalar that holds ``text`` and nothing else."""
    return Scalar((Literal(text),)) if text else Scalar()


def scalar(segments: Iterable[Segment]) -> Scalar:
    """A scalar in its one normal form: neighbouring literals merged, empty ones dropped.

    Two spellings of the same value, such as ``Fn::Join`` and ``Fn::Sub``, give equal
    scalars. The cost is linear in the text: a run of literals is joined once.
    """
    merged: list[Segment] = []
    run: list[str] = []
    for segment in segments:
        if isinstance(segment, Literal):
            if segment.text:
                run.append(segment.text)
            continue
        if run:
            merged.append(Literal("".join(run)))
            run = []
        merged.append(segment)
    if run:
        merged.append(Literal("".join(run)))
    return Scalar(tuple(merged))


def literal_value(data: object, budget: ResolutionBudget, _depth: int = 0) -> Value | None:
    """Turn plain data, in which nothing refers to anything, into a value.

    ``None`` is "not set" and gives None, also as an entry of a mapping. Inside a list a
    ``None`` keeps its place as an empty scalar, so that indexes stay those of the input.
    When the budget runs out, what was not turned is unknown: a container that was cut
    short is open.
    """
    if data is None:
        return None
    if not budget.spend():
        return OVER_BUDGET
    if isinstance(data, (str, bool, int, float)):
        return text_scalar(literal_text(data))
    if _depth >= MAX_VALUE_DEPTH:
        return TOO_DEEP
    if isinstance(data, Mapping):
        entries: list[tuple[str, Value]] = []
        for key, child in data.items():
            if budget.exhausted:
                return MapValue(tuple(entries), OVER_BUDGET)
            value = literal_value(child, budget, _depth + 1)
            if value is not None:
                entries.append((str(key), value))
        return MapValue(tuple(entries))
    if isinstance(data, (list, tuple)):
        items: list[Value] = []
        for child in data:
            if budget.exhausted:
                return ListValue(tuple(items), OVER_BUDGET)
            value = literal_value(child, budget, _depth + 1)
            items.append(value if value is not None else Scalar())
        return ListValue(tuple(items))
    # A type neither loader produces (a date from a caller's own YAML load, for one)
    return text_scalar(str(data))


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


def node_attributes(value: Value | None) -> tuple[NodeAttribute, ...]:
    """The reads of a value that name one node; see ``reads_of`` for all of them.

    A caller that needs to know what a value may reach must use ``reads_of``: unknown
    reach (``AnyInstance``) and reads that were not followed are not node attributes.
    """
    return tuple(read for read in reads_of(value) if isinstance(read, NodeAttribute))


def size_of(value: Value | None) -> int:
    """The number of values and segments a tree holds, each shared part counted once."""
    seen: set[int] = set()
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, Scalar):
            seen.update(id(segment) for segment in current.segments)
        elif isinstance(current, ListValue):
            stack.append(current.rest)
            stack.extend(current.items)
        elif isinstance(current, MapValue):
            stack.append(current.rest)
            stack.extend(child for _, child in current.entries)
        else:
            stack.extend(current.options)
    return len(seen)


def collect_references(value: Value | None) -> dict[AttributePath, tuple[Read, ...]]:
    """Map each attribute path of a resolved tree to what the value there reads.

    A path is that of the leaf that holds the reference. Everything inside a ``Choice``
    is recorded at the path of the choice, because the paths below it differ per option.
    What the ``rest`` of an open container reads is recorded at the path of the
    container, which is the empty path for a resource that is unknown as a whole.
    """
    references: dict[AttributePath, tuple[Read, ...]] = {}
    stack: list[tuple[AttributePath, Value | None]] = [((), value)]
    while stack:
        path, current = stack.pop()
        if isinstance(current, ListValue):
            _record_rest(references, path, current.rest)
            stack.extend(
                ((*path, index), item) for index, item in reversed(list(enumerate(current.items)))
            )
        elif isinstance(current, MapValue):
            _record_rest(references, path, current.rest)
            stack.extend(((*path, key), child) for key, child in reversed(current.entries))
        elif current is not None:
            found = reads_of(current)
            if found:
                references[path] = found
    return references


def _record_rest(
    references: dict[AttributePath, tuple[Read, ...]], path: AttributePath, rest: Scalar | None
) -> None:
    found = reads_of(rest)
    if found:
        references[path] = found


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

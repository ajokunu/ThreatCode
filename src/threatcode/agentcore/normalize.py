"""The normalization hook: derived facts under the reserved properties key ``_tc``.

The CloudFormation and Terraform shapes of an AgentCore resource differ in type name,
property names and nesting. Rules and the access analysis do not read either shape.
They read derived facts, which the normalizer works out once, inside the parser, where
the dialect is known, and stores under one reserved key of the properties, ``_tc``:
``_tc.kind``, ``_tc.inbound_auth``, ``_tc.network_mode`` and so on. The names, types,
meanings and derivations of the facts are the table of
``threatcode.agentcore.tc_facts``; this module holds what every writer and reader of
``_tc`` has to agree on, and the code that works a fact out from the table.

How a fact is written
=====================

- ``_tc`` is a flat mapping from fact name to value. A value is JSON ``true`` or
  ``false`` for a yes-or-no fact, a lower-case string for a fact with named values
  (and for ``kind``), or text.
- Every fact is tri-state: when the input does not determine it, its value is
  ``threatcode.values.Unknown("_tc.<fact>")``, 1.0.0's unknown value, which the rule
  matcher reads as its third truth value. The code here and the typed model spell it
  ``UNKNOWN`` (the string ``"unknown"``), and ``with_facts`` stores that spelling as the
  ``Unknown``. Unknown is never written as false or as an empty string.
- A fact is definite exactly when the attributes it is derived from are known or
  positively absent in the resolved properties (``threatcode.ir.resolved.ValueState``);
  anything else makes it unknown.
- Rules fire on definite values only. 1.0.0's matcher makes every check that touches an
  ``Unknown`` undecided, so no rule fires on an unknown fact. A rule condition compares
  a fact with ``equals`` or ``matches_any`` against the definite value it is about, so a
  missing fact does not match either; a rule never uses ``not_exists`` or ``is_empty``
  on a fact, which are true for a missing one.
- A reader treats a fact that is missing, or holds a value it does not know, like
  one that is unknown. Facts are read back through the typed model
  (``threatcode.agentcore.model.resource_from_facts``), which does exactly that.

Who writes it
=============

- ``normalize`` writes the facts an AgentCore resource has by its own properties
  (``tc_facts.Deriver.PARSER``), once per resource, at the call sites below.
- ``link_facts`` adds the facts of an AgentCore resource that need other resources of
  the same input (``tc_facts.Deriver.GRAPH`` with an AgentCore carrier), once per
  input, after every resource went through ``normalize``. Until it has run such a
  fact is missing, which reads as unknown.
- The graph-level role pass (``threatcode.iam.roles.role_facts``) adds the facts of
  IAM roles and policy resources, which need every node of the graph.

All of them store facts with ``with_facts`` and never touch the key any other way. The
properties a parser was given are never changed: a resource that gets facts gets a
copy of its properties.

``_tc`` is reserved. A property of that name in the input is not a fact, and neither is
one whose name starts with ``_tc.``: 1.0.0's matcher reads a condition key
``_tc.inbound_auth`` as the longest literal dotted key first, so a top-level property of
that name would be read as the fact (``is_reserved``). Both are dropped before any fact
is written (``without_facts``), so a template cannot state its own facts to raise or to
silence a rule. It is dropped from the resolution as well: from what the parser
resolved (``resolved_without_facts``) and from what each attribute of the resolution
reads or holds as a recovered policy (``paths_without_facts``). So no fact can be stated
by the input. 1.0.0's reference extraction is unchanged: an expression under such a key
stays in ``ParsedResource.references`` and makes 1.0.0's edge as it does on 1.0.0,
because an edge is not a fact.

Where the parsers call the hook
===============================

Each parser of a unit that is resolved for the AgentCore analysis (one that holds an
AgentCore resource; ``threatcode.ir.attributes``) calls ``normalize_unit`` once, after
it attached the resolution of every resource: it runs ``normalize`` on each resource with
a resolution, from that resolution only, and then ``link_facts`` on the whole input, and
its gaps go to the unit's resolution. A parser of a unit that is not resolved calls
``drop_planted_facts`` instead, so ``_tc`` is reserved in every input of the three. No
other parser of 1.0.0 takes the properties of an AWS resource from its input as they are.

- CloudFormation: ``_attach_resolution`` in ``threatcode/parsers/cloudformation.py``,
  with ``Dialect.CLOUDFORMATION`` and the ``Type`` the template writes for each entry.
  The type a resource gets is 1.0.0's from ``parsers._cfn_types``, whose AgentCore rows
  are the typed model's table; an AgentCore type the table does not list keeps its
  CloudFormation name, as 1.0.0 keeps every unmapped type.
- Terraform plan: ``_attach_resolution`` in ``threatcode/parsers/terraform_plan.py``, with
  ``Dialect.TERRAFORM``, what each attribute reads and the text the plan states for the
  attributes of each instance (``with_reads`` and ``known_text``).
- Raw Terraform: ``_resolve_unit`` in ``threatcode/parsers/terraform_hcl.py``, with
  ``Dialect.TERRAFORM``. A raw file is resolved without any variable, so only what the
  file itself states can make a fact definite there.

The snapshot of the collector is read by the plan parser and gets its facts there. No
other parser produces AgentCore resource types.

How a fact is worked out
========================

The table gives, per fact, kind and dialect, the properties to read (``Reading``).
The code here walks each path through the resolved properties and asks what the input
shows there:

- nothing is set (``absent``): the key is missing from a mapping that lists all its
  keys, the value is null or ``AWS::NoValue``, or it is an empty list or mapping;
- a value is set, whatever it is: a literal, a reference, a parameter, the result of a
  function, a list or mapping with an entry;
- Terraform only: an expression is assigned whose value is known after apply
  (``computed``). That is a value the configuration assigns. A value the provider
  computes on its own, without an expression in the configuration, is not: whether
  the argument is set is then not shown;
- none of these can be told: the mapping is open (a transform, a plan without unknown
  marks, the resolution budget), a condition decides (``Fn::If`` with
  ``AWS::NoValue``), an expression of a raw ``.tf`` file, a value of the wrong shape.

A reading then decides a fact value, decides nothing, or cannot be told; a fact is
definite when no reading of it is in the third state and all that decide agree. Under
``Fn::If`` a fact is definite only when every branch gives the same answer (``_agreed``);
for a reference fact a branch that sets nothing gives no answer. The facts
whose derivation says more than its readings (``Derivation.rule``) have a function of
their own in ``_EVALUATORS``, which still takes every path from the table.

What a resolved value (``threatcode.ir.resolved``) means for a fact is decided by the
functions in the section "Adapters over the resolved values".

The hook never raises. A resource it fails on keeps its ``kind``, has every other fact
unknown, and carries the reason as the text fact ``PROBLEM_FACT``, which the engine
reports as a resource that was not evaluated
(``NotEvaluableReason.NORMALIZATION_FAILED``); ``link_facts`` returns a typed gap about
such resources (``GapReason.FACTS_NOT_DERIVED``) for the parser's ``ParsedOutput.gaps``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from functools import partial
from types import MappingProxyType
from typing import Any, Final, Protocol, TypeVar, overload
from weakref import WeakKeyDictionary

from threatcode import values
from threatcode.agentcore import model, tc_facts
from threatcode.agentcore.model import KIND_FACT, UNKNOWN, FactValue, Kind
from threatcode.agentcore.model import RESERVED_KEY as TC_KEY
from threatcode.agentcore.tc_facts import DerivedFact, Deriver, Dialect, FactType, Reading
from threatcode.ir._build import Unknowns, budget_for, literal_value, unreadable_properties
from threatcode.ir.attributes import Resolution
from threatcode.ir.policy_documents import RenderedDocument, policy_document
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    Choice,
    Gap,
    GapReason,
    ListValue,
    MapValue,
    NodeAttribute,
    NodeKey,
    PathPart,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    elements,
)

__all__ = [
    "KIND_FACT",
    "PRODUCED",
    "PROBLEM_FACT",
    "TC_KEY",
    "UNKNOWN",
    "Dialect",
    "FactValue",
    "KnownText",
    "Normalized",
    "cedar_permits_everything",
    "derivation_plan",
    "drop_planted_facts",
    "is_reserved",
    "link_facts",
    "normalize",
    "normalize_unit",
    "paths_without_facts",
    "resolved_without_facts",
    "with_facts",
    "without_facts",
]

# TC_KEY (the reserved key of the properties that holds the derived facts), UNKNOWN (the
# value of a fact the input does not determine), KIND_FACT (the fact every AgentCore
# resource carries), FactValue and Dialect are those of the typed model and the fact
# table; they are imported above and exported here under the names of the contract.

# The text fact a resource carries when the normalizer failed on it: one sentence that
# says why. It is present only then.
PROBLEM_FACT: Final = "normalization_problem"

KnownText = Callable[[str, str], str | None]
"""The text an input states for an attribute of one of its resources, by node address
and attribute name; None when the input does not state it as text."""


@dataclass(frozen=True)
class Normalized:
    """What the hook hands back to the parser for one resource.

    ``resource_type`` is the ThreatCode resource type of the resource from the explicit
    type table: the same for both dialects, the Terraform type name
    (``aws_bedrockagentcore_agent_runtime`` for ``AWS::BedrockAgentCore::Runtime``). It
    is None for a type the table does not list; the parser then keeps the type it would
    have used without the hook.

    ``properties`` are the properties the parser stores: the mapping it passed in when
    there is nothing to add or drop, otherwise a copy with the facts under ``_tc``.
    They never hold a reserved key (``is_reserved``) that came from the input.
    """

    resource_type: str | None
    properties: dict[str, Any]


def normalize(
    dialect: Dialect,
    source_type: str,
    properties: dict[str, Any],
    resolved: MapValue | None,
    *,
    references: Mapping[AttributePath, tuple[Read, ...]] | None = None,
    known_text: KnownText | None = None,
) -> Normalized:
    """Work out the derived facts of one resource.

    ``source_type`` is the resource type as the input writes it:
    ``AWS::BedrockAgentCore::Runtime`` in a template,
    ``aws_bedrockagentcore_agent_runtime`` in a plan or a ``.tf`` file. ``properties``
    are the raw properties of the resource, an empty mapping when the input's were not
    a mapping. ``resolved`` are the same properties with references followed; None
    means that the parser resolves nothing, and every property that is set is then
    known.

    ``references`` and ``known_text`` are for a parser that records what each attribute
    reads beside its resolved value, as the Terraform plan parser does: the references
    of the resource (``ParsedResource.references``) and the text the input states for
    the attributes of every resource of the input. With them, a reference fact is also
    worked out for a value that is known when the plan is made, as on a plan of
    infrastructure that is already deployed; see ``_View.literal_reads``.

    What it returns, by type:

    - A type that is not an AgentCore type: ``Normalized(None, without_facts(properties))``.
      The mapping itself is returned when it holds no ``_tc``, so the hook costs
      nothing for the resources it has nothing to say about.
    - An AgentCore type the typed model describes: its ThreatCode type and a copy of
      the properties with every fact the fact table derives from the resource's own
      properties, each definite or ``UNKNOWN``, ``kind`` among them. The facts that
      need other resources are added by ``link_facts``.
    - Any other ``AWS::BedrockAgentCore::*`` or ``aws_bedrockagentcore_*`` type: no
      type of its own and the one fact ``kind``, with the value the model has for a
      kind it does not describe.

    A fact is read from ``resolved``, never from the raw properties alone: an attribute
    whose state is unknown makes the fact unknown, and "not set" is said only where the
    resolved properties show it. An enum value the table does not list makes the fact
    unknown. A resource that is unknown as a whole (a transform writes it, its
    properties are not a mapping, the resolution budget ran out) has every fact but
    ``kind`` unknown.

    The function is table-driven from ``threatcode.agentcore.tc_facts`` and the typed
    model: no property path of an AgentCore resource and no value of one of its enums
    is written in this module. It never raises; see the module docstring for what a
    failure leaves behind. It does not change ``properties``, and its cost is linear in
    the size of the resolved properties.
    """
    kind = (
        model.kind_of_cloudformation_type(source_type)
        if dialect is Dialect.CLOUDFORMATION
        else model.kind_of_terraform_type(source_type)
    )
    given: object = properties
    if kind is None:
        return Normalized(
            None, without_facts(properties) if isinstance(given, dict) else properties
        )
    clean: dict[str, Any] = without_facts(properties) if isinstance(given, dict) else {}
    try:
        stored = with_facts(
            clean, _derive(dialect, kind, clean, resolved, references or {}, known_text)
        )
    except Exception as error:  # noqa: BLE001 - the hook never raises: the failure becomes a fact
        stored = with_facts(clean, _failed(kind, error))
    listed = kind is not Kind.OTHER
    return Normalized(model.resource_type(kind).terraform if listed else None, stored)


def is_reserved(key: object) -> bool:
    """Whether a top-level property name is the reserved key or a fact's name in it.

    ``_tc`` and every name that starts with ``_tc.``: a rule addresses a fact as
    ``_tc.<fact>``, and 1.0.0's matcher tries that whole text as a literal key before it
    descends into ``_tc`` (``threatcode.engine.rules.matcher.resolve_path``). No provider
    argument and no CloudFormation property has such a name, so dropping one from the
    input drops nothing a resource deploys.
    """
    return isinstance(key, str) and (key == TC_KEY or key.startswith(f"{TC_KEY}."))


def without_facts(properties: dict[str, Any]) -> dict[str, Any]:
    """``properties`` without a reserved key that came from the input (``is_reserved``).

    The mapping itself when it has no such key, otherwise a copy without it. Call it on
    the properties of the input, before any fact is written; never on properties that
    already carry facts.
    """
    if not any(is_reserved(key) for key in properties):
        return properties
    return {key: value for key, value in properties.items() if not is_reserved(key)}


@overload
def resolved_without_facts(resolved: MapValue) -> MapValue: ...
@overload
def resolved_without_facts(resolved: None) -> None: ...
@overload
def resolved_without_facts(resolved: MapValue | None) -> MapValue | None: ...
def resolved_without_facts(resolved: MapValue | None) -> MapValue | None:
    """The resolved properties without a reserved entry that came from the input.

    The counterpart of ``without_facts`` for what a parser resolved: the value itself
    when it has no such entry, otherwise a copy without it. An open mapping stays open,
    so an entry it no longer lists reads as unknown, never as a value of the input.
    Call it on what the resolver returns, before ``normalize`` and before the
    references are collected from it.
    """
    if resolved is None or not any(is_reserved(key) for key, _ in resolved.entries):
        return resolved
    kept = tuple((key, value) for key, value in resolved.entries if not is_reserved(key))
    return replace(resolved, entries=kept)


_ByPath = TypeVar("_ByPath")
_Answer = TypeVar("_Answer")


def paths_without_facts(by_path: Mapping[AttributePath, _ByPath]) -> dict[AttributePath, _ByPath]:
    """What a parser records per attribute path, without the paths under a reserved key.

    For ``Resolution.reads`` and ``Resolution.recovered_policies``: a reserved key of
    the input (``is_reserved``) is not an attribute, so nothing it reads or holds is kept
    in the resolution. 1.0.0's ``ParsedResource.references`` are not changed.
    """
    return {path: found for path, found in by_path.items() if not path or not is_reserved(path[0])}


def with_facts(properties: dict[str, Any], facts: Mapping[str, FactValue]) -> dict[str, Any]:
    """A copy of ``properties`` with ``facts`` stored under ``_tc``.

    ``properties`` is not changed, and neither is a ``_tc`` mapping it already holds:
    the copy gets a new one with the facts that were there and the new ones. That is
    how the role pass adds to the facts the normalizer wrote. A ``_tc`` that is already
    there is taken to be facts, so input properties go through ``without_facts`` first.

    A value that is ``UNKNOWN``, or already a ``threatcode.values.Unknown``, is stored as
    ``Unknown("_tc.<name>")``: this is the one place where a fact becomes unknown in the
    properties, for every writer.

    Raises:
        ValueError: if a name is empty or holds a dot (a rule addresses a fact as
            ``_tc.<name>``), or if a fact is already stored with another value: two
            writers must not disagree about one fact.
        TypeError: if a name is not text, a value is neither a boolean nor text, or
            the ``_tc`` already there is not a mapping.
    """
    present = properties.get(TC_KEY, {})
    if not isinstance(present, Mapping):
        raise TypeError(f"the {TC_KEY} of the properties is not a mapping of facts")
    merged: dict[str, Any] = dict(present)
    for name, value in facts.items():
        if not isinstance(name, str):
            raise TypeError(f"a fact name is text, not {type(name).__name__}")
        if not name or "." in name:
            raise ValueError(f"{name!r} is not a fact name: it is empty or holds a dot")
        if not isinstance(value, (bool, str)):
            raise TypeError(
                f"the fact {name} is {type(value).__name__}; a fact is true, false or text, "
                f"and {UNKNOWN!r} when it is not determined"
            )
        if value == UNKNOWN or values.is_unknown(value):
            # What the input does not determine is 1.0.0's unknown value, which its matcher
            # reads as the third truth value, named after the fact
            value = values.Unknown(f"{TC_KEY}.{name}")
        if name in merged and not _same_fact(merged[name], value):
            raise ValueError(f"the fact {name} is already stored with another value")
        merged[name] = value
    copy = dict(properties)
    copy[TC_KEY] = merged
    return copy


def _same_fact(stored: object, value: FactValue) -> bool:
    """Whether a stored fact and a new value of it agree: both unknown, or equal and of
    one type (``True`` is not ``"true"``)."""
    if values.is_unknown(stored) or values.is_unknown(value):
        return values.is_unknown(stored) and values.is_unknown(value)
    return stored == value and type(stored) is type(value)


# ---------------------------------------------------------------------------
# Adapters over the resolved values
# ---------------------------------------------------------------------------
#
# What a value of threatcode.ir.resolved means for a fact is decided here: which reasons
# leave a value set, assigned or undetermined, what counts as text, as an entry of a
# mapping and as a read of another resource. The code below this section walks a tree
# through its four value classes and judges what it finds with these functions, so a
# change to the reasons or to how a value says "unknown" is a change to this section.


class _Presence(Enum):
    """What the input shows about whether a property is set."""

    # The input shows that nothing is set
    ABSENT = "absent"
    # A value is set, whatever it is
    SET = "set"
    # Terraform: the configuration assigns an expression whose value is known after apply
    ASSIGNED = "assigned"
    # The input does not show whether anything is set
    UNDETERMINED = "undetermined"


# The reasons for which a part of a scalar is unknown while a value is certainly there:
# it is written in the template and CloudFormation fills it in when it deploys
_A_VALUE_IS_SET: Final = frozenset(
    {
        UnknownReason.PARAMETER,
        UnknownReason.IMPORT_VALUE,
        UnknownReason.FIND_IN_MAP,
        UnknownReason.DYNAMIC_REFERENCE,
        UnknownReason.UNSUPPORTED_INTRINSIC,
    }
)
# The reasons for which a Terraform value is unknown while the configuration assigns it
_AN_EXPRESSION_IS_ASSIGNED: Final = frozenset(
    {UnknownReason.EXPRESSION_NOT_IN_PLAN, UnknownReason.WRITE_ONLY}
)
# The reasons under which what an unknown part reads may be the value itself: a
# Terraform plan records what an expression refers to and not its text. Under any other
# reason a read is an input of a function, and the value is something else.
_READS_MAY_BE_THE_VALUE: Final = frozenset(
    {
        UnknownReason.EXPRESSION_NOT_IN_PLAN,
        UnknownReason.NO_UNKNOWN_MARKS,
        UnknownReason.WRITE_ONLY,
    }
)
# Every other reason, and every reason added later, leaves a value undetermined.


def _text(value: Value | None) -> str | None:
    """The text of a value the input states in full; None for anything else."""
    return value.text if isinstance(value, Scalar) else None


def _scalar_presence(value: Scalar) -> _Presence:
    if not value.segments:
        # An empty string is no value and does not show that nothing is set either
        return _Presence.UNDETERMINED
    presence = _Presence.SET
    for segment in value.segments:
        if isinstance(segment, Unknown):
            if segment.reason in _AN_EXPRESSION_IS_ASSIGNED:
                presence = _Presence.ASSIGNED
            elif segment.reason not in _A_VALUE_IS_SET:
                return _Presence.UNDETERMINED
    return presence


def _surely_there(member: Value | None) -> bool:
    """Whether a member of a list or mapping is there, whatever is decided later.

    A member that a condition may remove (``Fn::If`` with ``AWS::NoValue``) is not, and
    neither is one that could not be read: it may be such a member.
    """
    if member is None:
        return False
    if isinstance(member, Choice):
        return bool(member.options) and all(_surely_there(option) for option in member.options)
    if isinstance(member, Scalar):
        return _scalar_presence(member) is not _Presence.UNDETERMINED
    return True


def _presence(value: Value | None) -> _Presence:
    """What a value that stands at a path shows about whether the property is set."""
    if value is None:
        return _Presence.ABSENT
    if isinstance(value, Scalar):
        return _scalar_presence(value)
    if isinstance(value, Choice):
        return _Presence.UNDETERMINED
    members: Iterable[Value] = (
        value.items if isinstance(value, ListValue) else (child for _, child in value.entries)
    )
    if any(_surely_there(member) for member in members):
        return _Presence.SET
    holds_nothing = not (value.items if isinstance(value, ListValue) else value.entries)
    return _Presence.ABSENT if holds_nothing and value.rest is None else _Presence.UNDETERMINED


def _entry(mapping: MapValue, key: str) -> tuple[bool, Value | None]:
    """Whether a mapping lists ``key``, and what it holds there.

    For a key it does not list, an open mapping holds the unknown part that stands at
    that key (``MapValue.get``): a scalar of its own per key, never the ``rest`` itself,
    so whether a key is listed is asked of the keys and not of what ``get`` returns.
    """
    held = mapping.get(key)
    if mapping.rest is None:
        return held is not None, held
    return key in _listed_keys(mapping), held


def _listed_keys(mapping: MapValue) -> frozenset[str]:
    """The keys an open mapping lists, worked out once per mapping.

    Asking for a key then costs one lookup however many keys the mapping lists, so a
    reading of the table does not cost the size of the mapping it is looked up in.
    """
    found = _LISTED_KEYS.get(mapping)
    if found is None:
        found = frozenset(mapping.keys())
        _LISTED_KEYS[mapping] = found
    return found


# Kept beside the mappings and not on them; an entry goes when its mapping does
_LISTED_KEYS: Final[WeakKeyDictionary[MapValue, frozenset[str]]] = WeakKeyDictionary()


def _nodes_read(value: Value | None) -> frozenset[str] | None:
    """The addresses of the resources a scalar stands for; None when that cannot be told.

    A node attribute among the segments is text of that resource (``Ref``,
    ``Fn::GetAtt``, ``Fn::Sub``). What an unknown part reads counts only where the read
    may be the value itself, which is how a Terraform plan shows a reference. A part
    that CloudFormation fills in from outside the template (a parameter, an import)
    names no resource, unless a function that is not followed computes it from one:
    then what the property holds is not told. Neither is it for a part that could not
    be read. Unknown reach (``AnyInstance``) stands beside the instance it was recorded
    with and names no resource.
    """
    if not isinstance(value, Scalar):
        return None
    addresses: set[str] = set()
    for segment in value.segments:
        if isinstance(segment, NodeAttribute):
            addresses.add(segment.address)
        elif isinstance(segment, Unknown):
            may_be_the_value = segment.reason in _READS_MAY_BE_THE_VALUE
            if not may_be_the_value and segment.reason not in _A_VALUE_IS_SET:
                return None
            for read in segment.reads:
                if isinstance(read, AnyInstance):
                    continue
                if not isinstance(read, NodeAttribute) or not may_be_the_value:
                    return None
                addresses.add(read.address)
    return frozenset(addresses)


def _literal_properties(properties: Mapping[str, Any]) -> MapValue:
    """The properties of a resource whose parser resolves nothing: all that is set is known."""
    unknowns = Unknowns("")
    value = literal_value(properties, budget_for(properties), unknowns)
    return value if isinstance(value, MapValue) else unreadable_properties("")


# ---------------------------------------------------------------------------
# Walking a path of the table through the resolved properties
# ---------------------------------------------------------------------------

# The path step that stands for every item of a list and every value of a mapping
_EVERY: Final = "*"


@dataclass(frozen=True)
class _Leaf:
    """What stands at the end of a path."""

    presence: _Presence
    value: Value | None = None
    # False when the value is not what the input writes at the path: it stands for what
    # an open container does not list, or the path leads below a value that is unknown
    stated: bool = True
    # Where the value stands in the properties, with the index of each list item: the
    # path under which a parser records what the attribute reads
    at: AttributePath = ()


@dataclass(frozen=True)
class _OneOf:
    """A condition decides between these when the input is deployed (``Fn::If``)."""

    options: tuple[_Found, ...]


@dataclass(frozen=True)
class _Each:
    """The path fans out over the members of a list or mapping; all of them apply.

    ``open`` says that the input cannot show that there are no further members.
    """

    members: tuple[_Found, ...]
    open: bool


_Found = _Leaf | _OneOf | _Each

_NOT_SET: Final = _Leaf(_Presence.ABSENT)


def _find(
    value: Value | None,
    steps: tuple[str, ...],
    position: int,
    blocks_are_lists: bool,
    at: AttributePath = (),
) -> _Found:
    """What stands at ``steps[position:]`` below ``value``, which stands at ``at``.

    ``blocks_are_lists`` is the Terraform shape: a nested block is a list, so a name
    that meets a list is looked up in each of its items.
    """
    if isinstance(value, Choice):
        return _OneOf(
            tuple(_find(option, steps, position, blocks_are_lists, at) for option in value.options)
        )
    if position == len(steps):
        return _Leaf(_presence(value), value, at=at)
    if value is None:
        return _NOT_SET
    step = steps[position]
    if isinstance(value, MapValue):
        if step == _EVERY:
            return _each(value.entries, value.rest, steps, position + 1, blocks_are_lists, at)
        stated, child = _entry(value, step)
        if stated:
            return _find(child, steps, position + 1, blocks_are_lists, (*at, step))
        if value.rest is None:
            return _NOT_SET
        return _Leaf(_Presence.UNDETERMINED, value.rest, stated=False)
    if isinstance(value, ListValue):
        items = tuple(enumerate(value.items))
        if step == _EVERY:
            return _each(items, value.rest, steps, position + 1, blocks_are_lists, at)
        if blocks_are_lists:
            return _each(items, value.rest, steps, position, blocks_are_lists, at)
    # A value of another shape than the path expects, a scalar or a CloudFormation list
    # where a mapping belongs, or a value that is not known: what lies below it is not
    # shown, and that is not the same as not set
    return _Leaf(_Presence.UNDETERMINED, value, stated=False)


def _each(
    children: Iterable[tuple[PathPart, Value]],
    rest: Scalar | None,
    steps: tuple[str, ...],
    position: int,
    blocks_are_lists: bool,
    at: AttributePath,
) -> _Found:
    members = tuple(
        _find(child, steps, position, blocks_are_lists, (*at, part)) for part, child in children
    )
    # A list or mapping that lists no member is "not set" only when it is closed: an
    # open one with no member is what a dynamic block that generates every member, or
    # a value the input does not show, leaves behind
    if not members and rest is None:
        return _NOT_SET
    return _Each(members, rest is not None)


def _agreed(answers: Iterable[_Answer], untold: _Answer) -> _Answer:
    """The one answer of the options of a choice (``Fn::If``); ``untold`` unless they agree.

    The readers of what a path leads to (``_fold``, ``_verdict``, ``_holds_entry`` and
    ``_addresses``) combine the answers of a choice's options here, so that none of them
    lets the options it reads decide while it drops another. An option that is
    unknown, or of a shape the reader cannot read, answers ``untold`` and so leaves the
    choice untold; a choice with no option tells nothing either.
    """
    distinct = set(answers)
    return distinct.pop() if len(distinct) == 1 else untold


def _fold(found: _Found, answer: Callable[[_Leaf], str]) -> str:
    """One answer for everything a path leads to: that of its leaves when they all agree."""
    if isinstance(found, _Leaf):
        return answer(found)
    if isinstance(found, _Each) and found.open:
        return UNKNOWN
    members = found.options if isinstance(found, _OneOf) else found.members
    return _agreed((_fold(member, answer) for member in members), UNKNOWN)


# ---------------------------------------------------------------------------
# What one reading decides
# ---------------------------------------------------------------------------


class _No(Enum):
    """The two ways in which a reading gives no fact value."""

    # The reading decides nothing here and rules nothing out
    SILENT = "silent"
    # The input does not show what the reading would decide
    UNDETERMINED = "undetermined"


_Verdict = str | _No


def _leaf_verdict(leaf: _Leaf, reading: Reading) -> _Verdict:
    if leaf.presence is _Presence.ABSENT:
        return reading.absent if reading.absent is not None else _No.SILENT
    if leaf.presence is _Presence.UNDETERMINED:
        return _No.UNDETERMINED
    if leaf.presence is _Presence.ASSIGNED:
        return reading.computed if reading.computed is not None else _No.UNDETERMINED
    if reading.values:
        text = _text(leaf.value)
        for literal, fact_value in reading.values:
            if literal == text:
                return fact_value
        # Not a literal, or one the table does not list
        return _No.UNDETERMINED
    return reading.present if reading.present is not None else _No.SILENT


def _verdict(found: _Found, reading: Reading) -> _Verdict:
    """What a reading decides for everything its path leads to."""
    if isinstance(found, _Leaf):
        return _leaf_verdict(found, reading)
    if isinstance(found, _OneOf):
        return _agreed((_verdict(option, reading) for option in found.options), _No.UNDETERMINED)
    if found.open:
        return _No.UNDETERMINED
    decided: set[str] = set()
    for member in found.members:
        verdict = _verdict(member, reading)
        if isinstance(verdict, str):
            decided.add(verdict)
        elif verdict is _No.UNDETERMINED:
            return verdict
    if not decided:
        return _No.SILENT
    return decided.pop() if len(decided) == 1 else _No.UNDETERMINED


# ---------------------------------------------------------------------------
# The table, compiled once
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Source:
    """One reading of the table, with its path split into steps."""

    reading: Reading
    steps: tuple[str, ...]


@dataclass(frozen=True)
class _Plan:
    """How one fact of one kind is worked out in one dialect."""

    fact: DerivedFact
    sources: tuple[_Source, ...]
    evaluate: _Evaluator


class _View:
    """The resolved properties of one resource, and the facts worked out from them so far."""

    def __init__(
        self,
        root: Value | None,
        dialect: Dialect,
        plans: tuple[_Plan, ...],
        references: Mapping[AttributePath, tuple[Read, ...]],
        known_text: KnownText | None,
    ) -> None:
        self._root = root
        self._blocks_are_lists = dialect is Dialect.TERRAFORM
        self._plans = {plan.fact.name: plan for plan in plans}
        self._answers: dict[str, str] = {}
        self._references = references
        self._known_text = known_text

    def literal_reads(self, leaf: _Leaf, text: str) -> set[str] | None:
        """The resource a value that the input states as text is, by what it reads.

        A Terraform plan records the text of a value that is known when the plan is
        made, and beside it what the expression that gave it refers to: a role that was
        deployed before has its ARN in the plan, and the expression ``role_arn =
        aws_iam_role.agent.arn`` is then the text of that ARN and a read of the role.
        That the value is the attribute it reads is proven only by the text: a root
        variable is known at plan time and refers to nothing, so ``coalesce(var.role,
        aws_iam_role.agent.arn)`` reads the role and may hold another ARN. So the value
        is the resource exactly when it reads one attribute of one resource and nothing
        that could not be followed, and the plan holds the same text for that
        attribute, and that text is not blank. A value that reads nothing names no
        resource (empty); every other case is not told (None), and so is a value whose
        reads the parser records only for a property above it, which one expression
        assigns as a whole.

        A parser that passes no ``known_text`` (CloudFormation, where a reference is a
        segment of the value, and a raw ``.tf`` file) has no such reads: text names no
        resource there.
        """
        if self._known_text is None:
            return set()
        path = leaf.at
        if any(self._references.get(path[:end]) for end in range(len(path))):
            return None
        nodes: set[NodeKey] = set()
        for read in self._references.get(path, ()):
            if isinstance(read, AnyInstance):
                # Unknown reach beside the instance it was recorded with names no resource
                continue
            if not isinstance(read, NodeAttribute):
                return None
            # Whether the read is definite or paired by its key does not matter here:
            # the text decides
            nodes.add(read.key)
        if not nodes:
            return set()
        if len(nodes) != 1:
            return None
        (node,) = nodes
        if not node.attribute:
            # The resource as a whole, or an attribute the plan does not name
            # (aws_iam_role.agent[each.key].arn): there is no text to compare
            return None
        if not text.strip() or self._known_text(node.address, node.attribute) != text:
            # Blank text is no name: equal blank text proves nothing about which it is
            return None
        return {node.address}

    def found(self, source: _Source) -> _Found:
        """What the path of a reading leads to."""
        return _find(self._root, source.steps, 0, self._blocks_are_lists)

    def fact(self, name: str) -> str:
        """A fact of the resource, as the table writes its values; unknown when it has none."""
        if name not in self._answers:
            plan = self._plans.get(name)
            # Unknown while it is being worked out, so that a fact cannot wait for itself
            self._answers[name] = UNKNOWN
            if plan is not None:
                self._answers[name] = plan.evaluate(self, plan)
        return self._answers[name]


_Evaluator = Callable[[_View, _Plan], str]


def _by_readings(view: _View, plan: _Plan) -> str:
    """A fact its readings decide: definite when none is undetermined and all that decide agree."""
    decided: set[str] = set()
    for source in plan.sources:
        verdict = _verdict(view.found(source), source.reading)
        if isinstance(verdict, str):
            decided.add(verdict)
        elif verdict is _No.UNDETERMINED:
            return UNKNOWN
    return decided.pop() if len(decided) == 1 else UNKNOWN


def _reference(view: _View, plan: _Plan) -> str:
    """A reference fact: the address of the one resource of the input the property reads."""
    addresses: set[str] = set()
    for source in plan.sources:
        read = _addresses(view.found(source), view)
        if read is None:
            return UNKNOWN
        if read is not _NOTHING_SET:
            addresses |= read
    return addresses.pop() if len(addresses) == 1 else UNKNOWN


class _NothingSet(Enum):
    """What a path of a reference fact leads to when the input shows that nothing is set."""

    NOTHING_SET = "nothing set"


_NOTHING_SET: Final = _NothingSet.NOTHING_SET

# What a path of a reference fact reads: the addresses of the resources of the input it
# reads, none for a value that names no resource of the input (a literal, a parameter, an
# import), _NOTHING_SET where nothing is set, and None when that cannot be told
_Reads = frozenset[str] | _NothingSet | None


def _addresses(found: _Found, view: _View) -> _Reads:
    """The resources everything a path leads to reads; None when that cannot be told.

    Under ``Fn::If`` every branch that sets the property must read the same resources
    (``_agreed``): a branch that reads another resource, a value that names no resource
    of the input (a literal, a parameter, ``Fn::ImportValue``) or a value that could not
    be read leaves the property untold. A branch that sets nothing gives no answer, so a
    property that reads one role in one branch and is not set in the other reads that
    role. A value the input states as text is the resource ``_View.literal_reads``
    proves it to be.
    """
    if isinstance(found, _Leaf):
        if found.presence is _Presence.ABSENT:
            return _NOTHING_SET
        nodes = _nodes_read(found.value) if found.stated else None
        if nodes is None:
            return None
        text = _text(found.value)
        if text is not None:
            literal = view.literal_reads(found, text)
            return None if literal is None else frozenset(literal)
        return nodes
    if isinstance(found, _OneOf):
        answers = [_addresses(option, view) for option in found.options]
        set_by = [answer for answer in answers if answer is not _NOTHING_SET]
        if answers and not set_by:
            return _NOTHING_SET
        return _agreed(set_by, None)
    if found.open:
        return None
    # Every member applies: the property reads what any of them reads
    collected: set[str] = set()
    sets_something = False
    for member in found.members:
        read = _addresses(member, view)
        if read is None:
            return None
        if read is not _NOTHING_SET:
            sets_something = True
            collected |= read
    return frozenset(collected) if sets_something else _NOTHING_SET


# -- jwt_issuer_only --------------------------------------------------------------------

# The fact that says how callers are authenticated, which jwt_issuer_only builds on
_INBOUND_AUTH: Final = "inbound_auth"


def _holds_entry(found: _Found) -> bool | None:
    """Whether a restriction of a JWT authorizer holds an entry; None when untold."""
    if isinstance(found, _Leaf):
        if found.presence is _Presence.ABSENT:
            return False
        if not found.stated:
            return None
        if isinstance(found.value, Scalar):
            # Text where a list is expected is still an entry; anything else may be empty
            return True if _text(found.value) else None
        return True if found.presence is _Presence.SET else None
    if isinstance(found, _OneOf):
        return _agreed((_holds_entry(option) for option in found.options), None)
    held = [_holds_entry(member) for member in found.members]
    if True in held:
        return True
    return None if found.open or None in held else False


def _jwt_issuer_only(view: _View, plan: _Plan) -> str:
    """``Derivation.rule`` of jwt_issuer_only: no restriction beside the issuer."""
    restrictions: list[bool | None] = []
    for source in plan.sources:
        holds = _holds_entry(view.found(source))
        if holds and source.reading.present is not None:
            return source.reading.present
        restrictions.append(holds)
    auth = view.fact(_INBOUND_AUTH)
    if auth == UNKNOWN:
        return UNKNOWN
    if auth != model.InboundAuth.CUSTOM_JWT.value:
        return tc_facts.FALSE
    nothing_restricts = bool(restrictions) and all(holds is False for holds in restrictions)
    return tc_facts.TRUE if nothing_restricts else UNKNOWN


# -- has_literal_secret_env ---------------------------------------------------------------


def _literal_secret_env(view: _View, plan: _Plan) -> str:
    """``Derivation.rule`` of has_literal_secret_env: ``tc_facts.literal_secret_env``."""
    answers: set[str] = set()
    for source in plan.sources:
        answers.add(_fold(view.found(source), partial(_secret_in, reading=source.reading)))
    return answers.pop() if len(answers) == 1 else UNKNOWN


def _secret_in(leaf: _Leaf, reading: Reading) -> str:
    """What one map of environment variables says: the table's rule, entry by entry.

    A value the input states in full is a literal. Any other value is one the input
    does not state (a reference, a parameter, a dynamic reference, a value computed at
    plan time), and so is everything an open map does not list. A literal that is
    there only under a condition (``Fn::If``) can make the fact true only where the
    condition holds, which the input does not say: a credential among those makes the
    fact unknown, never true and never false, and a variable whose every option is a
    literal that is no credential is one the input states.
    """
    if leaf.presence is _Presence.ABSENT:
        return reading.absent if reading.absent is not None else UNKNOWN
    variables = leaf.value
    if not leaf.stated or not isinstance(variables, MapValue):
        return UNKNOWN
    entries: list[tuple[str, str | None]] = []
    conditional: list[tuple[str, str]] = []
    for name, value in variables.entries:
        if not isinstance(value, Choice):
            entries.append((name, _text(value)))
            continue
        # An option of "not set" leaves the variable out; every other one is a value
        texts = [_text(option) for option in value.options if option is not None]
        conditional.extend((name, text) for text in texts if text is not None)
        if any(text is None for text in texts):
            entries.append((name, None))
    answer = tc_facts.literal_secret_env(entries)
    if answer is model.TriState.TRUE:
        return tc_facts.TRUE
    if (
        answer is model.TriState.UNKNOWN
        or variables.rest is not None
        or tc_facts.literal_secret_env(conditional) is model.TriState.TRUE
    ):
        return UNKNOWN
    return tc_facts.FALSE


# -- permits_everything -------------------------------------------------------------------

_NOT_WRITTEN: Final = ""


def _permits_everything(view: _View, plan: _Plan) -> str:
    """``Derivation.rule`` of permits_everything: read the statement of the definition set."""
    written = {
        answer
        for answer in (_fold(view.found(source), _statement_answer) for source in plan.sources)
        if answer != _NOT_WRITTEN
    }
    return written.pop() if len(written) == 1 else UNKNOWN


def _statement_answer(leaf: _Leaf) -> str:
    if leaf.presence is _Presence.ABSENT:
        return _NOT_WRITTEN
    text = _text(leaf.value) if leaf.stated else None
    return UNKNOWN if text is None else cedar_permits_everything(text)


# White space as Cedar reads it between tokens, ASCII only: other text that Python reads
# as white space (U+001C) is none in Cedar, and what else Cedar may read as white space is
# not read here, which leaves the statement unknown
_SPACE: Final = " \t\n\r\f\v"
_OPENING: Final = "([{"
_CLOSING: Final = ")]}"
_ANNOTATION: Final = re.compile(
    r'@[A-Za-z_][A-Za-z0-9_]*[ \t\n\r\f\v]*(?:\([ \t\n\r\f\v]*"(?:[^"\\]|\\.)*"[ \t\n\r\f\v]*\))?'
    r"[ \t\n\r\f\v]*"
)
_EFFECT: Final = re.compile(r"(permit|forbid)(?![A-Za-z0-9_])[ \t\n\r\f\v]*")
_CLAUSE: Final = re.compile(r"(?:when|unless)(?![A-Za-z0-9_])[ \t\n\r\f\v]*")
_SCOPE: Final = ("principal", "action", "resource")
_PERMIT: Final = "permit"


def cedar_permits_everything(text: str) -> str:
    """Whether a Cedar statement holds a permit for every principal and every action.

    The recognizer of ``permits_everything`` in the fact table: ``//`` comments outside
    strings are dropped, the text is split into policies at each ``;`` outside strings
    and brackets, and annotations in front of a policy are dropped. A policy is
    recognized when it is ``permit`` or ``forbid``, a parenthesized scope that the
    Cedar grammar of a scope allows (``_scope``), and any number of ``when { }`` and
    ``unless { }`` clauses that hold something. A scope that holds a template slot
    (``?principal``) is not recognized: a template is no policy.

    A policy whose principal and action are the words alone opens everything to
    everyone. A permit that does so is a permit for everything with no clause; with a
    clause it is one exactly when the clause holds, which is not evaluated. A forbid
    that does so is held against such a permit by its resource (``_Forbids``):

    - it takes back everything the permit allows when its resource is ``resource``
      alone or the same tokens as the permit's, string escapes decoded: with no clause
      it takes it back, and with a clause it may, which is not told either;
    - it takes nothing of the permit back when the two resources share no entity for
      certain (``_Forbids.may_share``), and when the permit's resource is ``resource``
      alone, since a request may name an entity of any type in no hierarchy, which no
      narrower resource holds;
    - otherwise it may take back all the permit allows, which the entities and their
      hierarchy decide (``resource in G::"a"`` holds ``G::"a"`` itself), and those are
      not in the statement: the permit is left untold.

    A forbid that names a narrower principal or action takes nothing of the permit back.

    True when every policy is recognized and a permit for everything with no clause
    is left that no forbid may take back: the policy lets every caller make every call
    that no other forbid names. False when every policy is recognized and no permit
    opens everything to everyone, or each one that does is taken back. Unknown
    otherwise: such a permit is left only under a clause or beside a forbid that may
    take it back, or the text holds anything that is not recognized, since a
    statement may be Dogwood, a superset of Cedar, in which such text can change what
    the recognized policies beside it mean.
    """
    policies = _cedar_policies(text)
    if not policies:
        return UNKNOWN
    recognized: list[_CedarPolicy] = []
    for written in policies:
        found = _recognize(written)
        if found is None:
            return UNKNOWN
        recognized.append(found)
    forbids = _Forbids()
    for policy in recognized:
        if not policy.permit and policy.opens_everything:
            forbids.add(policy.resource, clause=policy.clauses > 0)
    untold = False
    for policy in recognized:
        if not (policy.permit and policy.opens_everything):
            continue
        against = forbids.against(policy.resource)
        if against is _Against.TAKEN_BACK:
            continue
        if policy.clauses or against is _Against.MAY_TAKE_BACK:
            untold = True
            continue
        return tc_facts.TRUE
    return UNKNOWN if untold else tc_facts.FALSE


class _Against(Enum):
    """What the forbids of every principal and every action do to one such permit."""

    TAKEN_BACK = "taken back"
    MAY_TAKE_BACK = "may take back"
    LEFT = "left"


@dataclass(frozen=True)
class _Resource:
    """The resource part of a scope, its string escapes decoded.

    ``operator`` is ``""`` for ``resource`` alone, else ``==``, ``in``, ``is`` or
    ``is in``. ``entity_type`` is the entity type of every resource the part holds when
    the part tells it (``==`` by its entity, ``is`` by its path) and None when it does
    not (``resource`` alone, ``in``). ``entity`` is the type and the decoded id of the
    entity after ``==`` or ``in``.
    """

    operator: str
    entity_type: tuple[str, ...] | None
    entity: tuple[tuple[str, ...], str] | None


_EVERY_RESOURCE: Final = _Resource("", None, None)


class _Forbids:
    """The resources of the forbids of every principal and every action in a statement.

    Indexed so that holding every permit against every forbid takes one look per permit.
    """

    def __init__(self) -> None:
        # The resources of a forbid with no clause, and of one with a clause
        self.taken_back: set[_Resource] = set()
        self.maybe_taken_back: set[_Resource] = set()
        # Of the forbids whose resource is not ``resource`` alone: whether one does not
        # tell the entity type, the types that ``is`` tells, and those ``==`` tells
        self.untyped = False
        self.is_types: set[tuple[str, ...]] = set()
        self.equal_types: set[tuple[str, ...]] = set()
        self.narrower = False

    def add(self, resource: _Resource, *, clause: bool) -> None:
        (self.maybe_taken_back if clause else self.taken_back).add(resource)
        if resource == _EVERY_RESOURCE:
            return
        self.narrower = True
        if resource.entity_type is None:
            self.untyped = True
        elif resource.operator == "==":
            self.equal_types.add(resource.entity_type)
        else:
            self.is_types.add(resource.entity_type)

    def against(self, permitted: _Resource) -> _Against:
        if _EVERY_RESOURCE in self.taken_back or permitted in self.taken_back:
            return _Against.TAKEN_BACK
        if _EVERY_RESOURCE in self.maybe_taken_back or permitted in self.maybe_taken_back:
            return _Against.MAY_TAKE_BACK
        if permitted != _EVERY_RESOURCE and self.may_share(permitted):
            return _Against.MAY_TAKE_BACK
        return _Against.LEFT

    def may_share(self, permitted: _Resource) -> bool:
        """Whether a forbid of another narrower resource may hold an entity the permit does.

        Two resource parts share no entity for certain in two cases only. Both tell an
        entity type and the types differ: ``is`` holds the entities of exactly that type
        and ``==`` the one entity, whose type is its path, so ``A::G`` and ``G`` differ
        (https://docs.cedarpolicy.com/policies/syntax-operators.html, ``is``). Or both
        are ``==`` of entities with the same type and different decoded ids: ``==`` is
        one entity. A part that does not tell the type (``in``) shares with every
        other, as the hierarchy is in the entities, and ``in`` holds its entity itself.
        """
        if permitted.entity_type is None:
            return self.narrower
        if self.untyped or permitted.entity_type in self.is_types:
            return True
        # A forbid of the same entity is the same resource, which ``against`` decided
        return permitted.operator != "==" and permitted.entity_type in self.equal_types


def _cedar_policies(text: str) -> list[str] | None:
    """The policies of a statement, without comments; None when the text does not split.

    That is text in which a string or a bracket is not closed, or that goes on after
    the last ``;``.
    """
    policies: list[str] = []
    current: list[str] = []
    closers: list[str] = []
    position = 0
    length = len(text)
    while position < length:
        char = text[position]
        if char == '"':
            end = _string_end(text, position)
            if end < 0:
                return None
            current.append(text[position:end])
            position = end
            continue
        if char == "/" and text.startswith("//", position):
            end = text.find("\n", position)
            position = length if end < 0 else end
            continue
        if char in _OPENING:
            closers.append(_CLOSING[_OPENING.index(char)])
        elif char in _CLOSING:
            if not closers or closers.pop() != char:
                return None
        elif char == ";" and not closers:
            policies.append("".join(current))
            current = []
            position += 1
            continue
        current.append(char)
        position += 1
    if closers or "".join(current).strip(_SPACE):
        return None
    return policies


def _string_end(text: str, start: int) -> int:
    """The position after the quote that closes the string opened at ``start``; -1 if none."""
    position = start + 1
    while position < len(text):
        char = text[position]
        if char == "\\":
            position += 2
        elif char == '"':
            return position + 1
        else:
            position += 1
    return -1


def _closing(text: str, start: int) -> int:
    """The position of the bracket that closes the one at ``start``; -1 if there is none."""
    closers: list[str] = []
    position = start
    while position < len(text):
        char = text[position]
        if char == '"':
            position = _string_end(text, position)
            if position < 0:
                return -1
            continue
        if char in _OPENING:
            closers.append(_CLOSING[_OPENING.index(char)])
        elif char in _CLOSING:
            if not closers or closers.pop() != char:
                return -1
            if not closers:
                return position
        position += 1
    return -1


# The grammar of a policy scope, from https://docs.cedarpolicy.com/policies/syntax-grammar.html:
#   Scope     ::= Principal ',' Action ',' Resource
#   Principal ::= 'principal' [(['is' PATH] ['in' (Entity | '?principal')])
#                                | ('==' (Entity | '?principal'))]
#   Action    ::= 'action' [( '==' Entity | 'in' ('[' EntList ']' | Entity) )]
#   Resource  ::= 'resource' [(['is' PATH] ['in' (Entity | '?resource')])
#                              | ('==' (Entity | '?resource'))]
#   Entity    ::= Path '::' STR        EntList ::= Entity {',' Entity}
#   Path      ::= IDENT {'::' IDENT}   IDENT   ::= ANYIDENT - RESERVED
# A slot (?principal, ?resource) is "used in a policy template": a template is no policy,
# so a scope that holds one is not recognized.
_SCOPE_TOKEN: Final = re.compile(
    r"[ \t\n\r\f\v]*(?:(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<mark>::|==|,|\[|\])"
    r'|(?P<text>"(?:[^"\\]|\\.)*"))',
    re.DOTALL,
)
# The escapes of a string literal as the grammar gives them: Rust's, that is \" \\ \n \r
# \t \0, \' as Rust has it, \xHH of an ASCII character and \u{...} of one to six hex digits
_ESCAPE: Final = re.compile(r"\\(?:u\{([0-9A-Fa-f]{1,6})\}|x([0-7][0-9A-Fa-f])|(.))", re.DOTALL)
_ESCAPED: Final = MappingProxyType(
    {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}
)
_IDENTIFIER: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RESERVED: Final = frozenset(
    {"true", "false", "if", "then", "else", "in", "like", "has", "is", "__cedar"}
)
_STRING: Final = '"'


def _scope_tokens(scope: str) -> tuple[str, ...] | None:
    """The tokens of a scope, white space dropped; None when it holds any other text.

    A string literal is ``"`` and its decoded text, so that two literals that name the
    same id are the same token; one that does not decode makes the scope none.
    """
    tokens: list[str] = []
    position = 0
    while (token := _SCOPE_TOKEN.match(scope, position)) is not None:
        text = token.group(token.lastgroup or 0)
        if token.lastgroup == "text":
            decoded = _decoded(text[1:-1])
            if decoded is None:
                return None
            text = _STRING + decoded
        tokens.append(text)
        position = token.end()
    if scope[position:].strip(_SPACE):
        return None
    return tuple(tokens)


def _decoded(body: str) -> str | None:
    """The text a string literal holds between its quotes; None when it does not decode.

    That is an escape the grammar does not give, or ``\\u{...}`` of no Unicode scalar
    value (above U+10FFFF, or a surrogate).
    """
    pieces: list[str] = []
    position = 0
    # Each backslash begins an escape; ``(.)`` takes the one the grammar does not give
    for escape in _ESCAPE.finditer(body):
        unicode, ascii_code, other = escape.groups()
        if unicode is not None:
            code = int(unicode, 16)
            if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
                return None
            char = chr(code)
        elif ascii_code is not None:
            char = chr(int(ascii_code, 16))
        elif other in _ESCAPED:
            char = _ESCAPED[other]
        else:
            return None
        pieces.append(body[position : escape.start()])
        pieces.append(char)
        position = escape.end()
    pieces.append(body[position:])
    return "".join(pieces)


def _at(tokens: tuple[str, ...], position: int) -> str:
    return tokens[position] if position < len(tokens) else ""


def _is_identifier(token: str) -> bool:
    return _IDENTIFIER.fullmatch(token) is not None and token not in _RESERVED


def _path_end(tokens: tuple[str, ...], start: int) -> int | None:
    """The end of the Path at ``start``; None when there is none."""
    if not _is_identifier(_at(tokens, start)):
        return None
    position = start + 1
    while _at(tokens, position) == "::" and _is_identifier(_at(tokens, position + 1)):
        position += 2
    return position


def _entity_end(tokens: tuple[str, ...], start: int) -> int | None:
    """The end of the Entity at ``start``; None when there is none."""
    position = _path_end(tokens, start)
    if position is None or _at(tokens, position) != "::":
        return None
    return position + 2 if _at(tokens, position + 1).startswith('"') else None


def _entity_list_end(tokens: tuple[str, ...], start: int) -> int | None:
    """The end of ``EntList ']'`` at ``start``; None when there is none."""
    position = _entity_end(tokens, start)
    while position is not None and _at(tokens, position) == ",":
        position = _entity_end(tokens, position + 1)
    if position is None or _at(tokens, position) != "]":
        return None
    return position + 1


def _scope_part_end(tokens: tuple[str, ...], start: int, word: str) -> int | None:
    """The end of the part of the scope that ``word`` begins at ``start``; None if none."""
    if _at(tokens, start) != word:
        return None
    position = start + 1
    operator = _at(tokens, position)
    if operator == "==":
        return _entity_end(tokens, position + 1)
    if operator == "in":
        if word == "action" and _at(tokens, position + 1) == "[":
            return _entity_list_end(tokens, position + 2)
        return _entity_end(tokens, position + 1)
    if operator == "is" and word != "action":
        end = _path_end(tokens, position + 1)
        if end is not None and _at(tokens, end) == "in":
            return _entity_end(tokens, end + 1)
        return end
    return position


def _scope(scope: str) -> list[tuple[str, ...]] | None:
    """The tokens of each of the three parts of a scope; None when it is not one."""
    tokens = _scope_tokens(scope)
    if tokens is None:
        return None
    parts: list[tuple[str, ...]] = []
    position = 0
    for word in _SCOPE:
        if parts:
            if _at(tokens, position) != ",":
                return None
            position += 1
        end = _scope_part_end(tokens, position, word)
        if end is None:
            return None
        parts.append(tokens[position:end])
        position = end
    return parts if position == len(tokens) else None


@dataclass(frozen=True)
class _CedarPolicy:
    """What a recognized policy says, as ``cedar_permits_everything`` needs it."""

    permit: bool
    # The principal and the action are the words alone: the scope names every one
    opens_everything: bool
    # The third part of the scope: the same resources whatever the white space and the
    # comments between its tokens and however its strings are escaped
    resource: _Resource
    clauses: int


def _recognize(policy: str) -> _CedarPolicy | None:
    """What a policy says; None when it is not recognized."""
    rest = policy.strip(_SPACE)
    while rest.startswith("@"):
        annotation = _ANNOTATION.match(rest)
        if annotation is None:
            return None
        rest = rest[annotation.end() :]
    effect = _EFFECT.match(rest)
    if effect is None or not rest.startswith("(", effect.end()):
        return None
    close = _closing(rest, effect.end())
    if close < 0:
        return None
    parts = _scope(rest[effect.end() + 1 : close])
    if parts is None:
        return None
    rest = rest[close + 1 :].lstrip(_SPACE)
    clauses = 0
    while rest:
        clause = _CLAUSE.match(rest)
        if clause is None or not rest.startswith("{", clause.end()):
            return None
        close = _closing(rest, clause.end())
        if close < 0 or not rest[clause.end() + 1 : close].strip(_SPACE):
            # Not closed, or no expression in it
            return None
        clauses += 1
        rest = rest[close + 1 :].lstrip(_SPACE)
    return _CedarPolicy(
        permit=effect.group(1) == _PERMIT,
        opens_everything=parts[0] == _SCOPE[:1] and parts[1] == _SCOPE[1:2],
        resource=_resource(parts[2]),
        clauses=clauses,
    )


def _resource(part: tuple[str, ...]) -> _Resource:
    """The resource part of a scope from its tokens, which ``_scope`` read by the grammar."""
    words = part[1:]
    if not words:
        return _EVERY_RESOURCE
    operator, rest = words[0], words[1:]
    if operator == "is":
        if "in" not in rest:
            return _Resource("is", _path(rest), None)
        split = rest.index("in")
        entity = _entity(rest[split + 1 :])
        return _Resource("is in", _path(rest[:split]), entity)
    entity = _entity(rest)
    return _Resource(operator, entity[0] if operator == "==" else None, entity)


def _path(tokens: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(part for part in tokens if part != "::")


def _entity(tokens: tuple[str, ...]) -> tuple[tuple[str, ...], str]:
    """The type and the decoded id of an Entity's tokens."""
    return _path(tokens[:-1]), tokens[-1][len(_STRING) :]


# -- allows_any_principal -----------------------------------------------------------------

# The elements of an IAM policy document the fact reads, as AWS spells them; AWS refuses
# an element name in another letter case and reads the value of Effect in any
_STATEMENT: Final = "Statement"
_EFFECT_ELEMENT: Final = "Effect"
_ALLOW: Final = "allow"
_DENY: Final = "deny"
_PRINCIPAL: Final = "Principal"
_NOT_PRINCIPAL: Final = "NotPrincipal"
_AWS_PRINCIPAL: Final = "AWS"
_CONDITION: Final = "Condition"
_ANYONE: Final = "*"


def _allows_any_principal(view: _View, plan: _Plan) -> str:
    """``Derivation.rule`` of allows_any_principal: an Allow for everyone, unconditionally."""
    answers = {_fold(view.found(source), _document_answer) for source in plan.sources}
    return answers.pop() if len(answers) == 1 else UNKNOWN


def _document_answer(leaf: _Leaf) -> str:
    if leaf.presence is _Presence.ABSENT or not leaf.stated:
        return UNKNOWN
    document = policy_document(leaf.value)
    if not isinstance(document, RenderedDocument):
        return UNKNOWN
    stated, statements = _entry(document.document, _STATEMENT)
    if not stated:
        return UNKNOWN
    anyone = False
    every_statement_read = True
    members = elements(statements)
    for member in members:
        allows = (
            _statement_allows_anyone(member.value) if isinstance(member.value, MapValue) else None
        )
        if allows and member.definite:
            anyone = True
        elif allows is not False:
            every_statement_read = False
    if anyone:
        return tc_facts.TRUE
    return tc_facts.FALSE if members and every_statement_read else UNKNOWN


def _element(statement: MapValue, name: str) -> _Leaf | None:
    """An element of a policy statement; None when a condition decides what it holds."""
    found = _find(statement, (name,), 0, False)
    return found if isinstance(found, _Leaf) else None


def _statement_allows_anyone(statement: MapValue) -> bool | None:
    """Whether a statement allows every principal with no condition; None when untold."""
    effect = _element(statement, _EFFECT_ELEMENT)
    written = _text(effect.value) if effect is not None and effect.stated else None
    if written is None:
        return None
    if written.lower() == _DENY:
        return False
    if written.lower() != _ALLOW:
        return None
    excluded = _element(statement, _NOT_PRINCIPAL)
    if excluded is None or excluded.presence is not _Presence.ABSENT:
        return None
    principal = _element(statement, _PRINCIPAL)
    wildcard = _names_anyone(principal) if principal is not None else None
    if not wildcard:
        return wildcard
    condition = _element(statement, _CONDITION)
    unconditional = condition is not None and condition.presence is _Presence.ABSENT
    # A wildcard under a condition is not judged: whether it narrows the caller is untold
    return True if unconditional else None


def _names_anyone(principal: _Leaf) -> bool | None:
    """Whether a Principal element names everyone; None when that cannot be told."""
    if not principal.stated or principal.presence is not _Presence.SET:
        return None
    value = principal.value
    if isinstance(value, Scalar):
        # The only principal that is written as bare text is the wildcard
        return True if _text(value) == _ANYONE else None
    if not isinstance(value, MapValue) or value.rest is not None:
        return None
    untold = False
    for kind, named in value.entries:
        for member in elements(named):
            text = _text(member.value)
            if text is None:
                untold = True
            elif text == _ANYONE:
                if kind == _AWS_PRINCIPAL and member.definite:
                    return True
                untold = True
    return None if untold else False


_EVALUATORS: Final[Mapping[str, _Evaluator]] = MappingProxyType(
    {
        "jwt_issuer_only": _jwt_issuer_only,
        "has_literal_secret_env": _literal_secret_env,
        "permits_everything": _permits_everything,
        "allows_any_principal": _allows_any_principal,
    }
)
"""The facts whose ``Derivation.rule`` says more than their readings do, by name."""


def _compile() -> Mapping[tuple[Dialect, Kind], tuple[_Plan, ...]]:
    plans: dict[tuple[Dialect, Kind], tuple[_Plan, ...]] = {}
    for dialect in Dialect:
        for kind in Kind:
            plans[(dialect, kind)] = tuple(
                _Plan(
                    fact=fact,
                    sources=tuple(
                        _Source(reading, tuple(reading.path.split(".")))
                        for reading in fact.derivation(kind).of(dialect)
                    ),
                    evaluate=_EVALUATORS.get(
                        fact.name,
                        _reference if fact.type is FactType.REFERENCE else _by_readings,
                    ),
                )
                for fact in tc_facts.facts_of_kind(kind)
                if fact.deriver is Deriver.PARSER and fact.name != KIND_FACT
            )
    return MappingProxyType(plans)


_PLANS: Final = _compile()


def derivation_plan(dialect: Dialect, kind: Kind) -> tuple[tuple[DerivedFact, Reading], ...]:
    """Every reading ``normalize`` follows for a kind in a dialect, with its fact.

    For the checks that hold the normalizer to the vendored schemas
    (``threatcode.agentcore.validators.check_schema_rows``).
    """
    return tuple(
        (plan.fact, source.reading) for plan in _PLANS[(dialect, kind)] for source in plan.sources
    )


# ---------------------------------------------------------------------------
# From the answers to the stored facts
# ---------------------------------------------------------------------------

_TRI_STATE: Final[Mapping[str, FactValue]] = MappingProxyType(
    {tc_facts.TRUE: True, tc_facts.FALSE: False}
)


def _stored(fact: DerivedFact, answer: str) -> FactValue:
    """An answer in the values of the table, as it is stored under ``_tc``.

    What is stored is what the typed model reads back: a boolean or unknown for a
    tri-state fact, one of its values or unknown for a fact with named values, an
    address or unknown for a reference.
    """
    if fact.type is FactType.TRI_STATE:
        return _TRI_STATE.get(answer, UNKNOWN)
    if fact.type is FactType.ENUM:
        return answer if answer in fact.values else UNKNOWN
    return answer or UNKNOWN


def _derive(
    dialect: Dialect,
    kind: Kind,
    properties: dict[str, Any],
    resolved: MapValue | None,
    references: Mapping[AttributePath, tuple[Read, ...]],
    known_text: KnownText | None,
) -> dict[str, FactValue]:
    root = resolved if resolved is not None else _literal_properties(properties)
    plans = _PLANS[(dialect, kind)]
    view = _View(root, dialect, plans, references, known_text)
    facts: dict[str, FactValue] = {KIND_FACT: kind.value}
    for plan in plans:
        facts[plan.fact.name] = _stored(plan.fact, view.fact(plan.fact.name))
    return facts


def _failed(kind: Kind, error: Exception) -> dict[str, FactValue]:
    """The facts of a resource the normalizer failed on: its kind, and why nothing else."""
    facts: dict[str, FactValue] = {KIND_FACT: kind.value}
    for fact in tc_facts.facts_of_kind(kind):
        if fact.deriver is Deriver.PARSER and fact.name != KIND_FACT:
            facts[fact.name] = UNKNOWN
    facts[PROBLEM_FACT] = (
        f"the facts of this {kind.value} could not be derived, so nothing was evaluated on "
        f"it: the normalizer failed with {type(error).__name__}"
    )
    return facts


# ---------------------------------------------------------------------------
# Facts that need other resources of the same input
# ---------------------------------------------------------------------------


class _Addressed(Protocol):
    """What ``link_facts`` needs of a parsed resource."""

    address: str
    properties: dict[str, Any]


def _attached_to_inbound_auth(
    resource: model.Resource, others: Mapping[str, model.Resource]
) -> str:
    """``Derivation.rule`` of attached_to_inbound_auth, read through the typed model."""
    unknown = model.InboundAuth.UNKNOWN.value
    if not isinstance(resource, model.ResourcePolicy) or resource.attached_to is None:
        return unknown
    target = others.get(resource.attached_to)
    if isinstance(target, model.RuntimeEndpoint):
        target = others.get(target.runtime) if target.runtime is not None else None
        if not isinstance(target, model.Runtime):
            return unknown
    if isinstance(target, (model.Runtime, model.Gateway)):
        return target.inbound_auth.value
    if isinstance(target, model.Memory):
        # A memory has no authorizer property, so no inbound auth but SigV4
        return model.InboundAuth.AWS_IAM.value
    return unknown


_GraphEvaluator = Callable[[model.Resource, Mapping[str, model.Resource]], str]

_GRAPH_EVALUATORS: Final[Mapping[str, _GraphEvaluator]] = MappingProxyType(
    {"attached_to_inbound_auth": _attached_to_inbound_auth}
)
"""The facts of AgentCore resources that need other resources of the input, by name.

Each function gives the fact as the table writes its values."""


class _TypedResources(Mapping[str, model.Resource]):
    """The AgentCore resources of an input by address, each read into the typed model
    when it is asked for: most are never asked for."""

    def __init__(self, facts: Mapping[str, Mapping[str, object]]) -> None:
        self._facts = facts
        self._read: dict[str, model.Resource] = {}

    def __getitem__(self, address: str) -> model.Resource:
        if address not in self._read:
            resource = model.resource_from_facts(self._facts[address])
            if resource is None:
                raise KeyError(address)
            self._read[address] = resource
        return self._read[address]

    def __iter__(self) -> Iterator[str]:
        return iter(self._facts)

    def __len__(self) -> int:
        return len(self._facts)


def _graph_facts() -> Mapping[Kind, tuple[tuple[DerivedFact, _GraphEvaluator], ...]]:
    return MappingProxyType(
        {
            kind: tuple(
                (fact, _GRAPH_EVALUATORS[fact.name])
                for fact in tc_facts.facts_of_kind(kind)
                if fact.deriver is Deriver.GRAPH and fact.name in _GRAPH_EVALUATORS
            )
            for kind in Kind
        }
    )


_GRAPH_FACTS: Final = _graph_facts()


def link_facts(resources: Iterable[_Addressed]) -> list[Gap]:
    """Add the facts that need other resources of the same input; say what failed.

    Call it once per input, on the resources that went through ``normalize``. Each
    AgentCore resource whose kind has such a fact gets a copy of its properties with
    the fact added, definite or ``UNKNOWN``; no other resource is touched. A resource
    is found by its address, so two resources with one address name neither, and one
    whose address is not text is not linked.

    Returns the gaps for the parser's ``ParsedOutput.gaps``: one
    (``GapReason.FACTS_NOT_DERIVED``, with the first resource as its detail and their
    number as its count), when the normalizer failed on resources of the input (they
    carry ``PROBLEM_FACT``). The function never raises.
    """
    found = list(resources)
    stored: dict[str, Mapping[str, object]] = {}
    kinds: dict[str, Kind] = {}
    twice: set[str] = set()
    failed: list[tuple[str, str]] = []
    for resource in found:
        try:
            facts = model.facts_of(resource.properties)
            if facts is None:
                continue
            named: object = resource.address
            problem = facts.get(PROBLEM_FACT)
            if isinstance(problem, str):
                failed.append((str(named), problem))
            kind = model.kind_of_facts(facts)
            # A resource whose address is not text cannot be named by another one, and
            # is not linked: the facts it would get stay missing, which reads as unknown
            if kind is None or not isinstance(named, str):
                continue
        except Exception:  # noqa: BLE001, S112 - never raises: an unreadable resource is not linked
            continue
        if named in stored:
            twice.add(named)
        stored[named] = facts
        kinds[named] = kind
    for address in twice:
        del stored[address]
    typed = _TypedResources(stored)
    for resource in found:
        linked: object = resource.address
        if not isinstance(linked, str) or linked not in stored:
            continue
        added: dict[str, FactValue] = {}
        for fact, evaluate in _GRAPH_FACTS[kinds[linked]]:
            try:
                added[fact.name] = _stored(fact, evaluate(typed[linked], typed))
            except Exception:  # noqa: BLE001, S112 - never raises: a fact not added reads as unknown
                continue
        if added:
            try:
                resource.properties = with_facts(resource.properties, added)
            except Exception:  # noqa: BLE001, S112 - linked with another answer, or not writable
                continue
    if not failed:
        return []
    address, problem = failed[0]
    return [
        Gap(
            GapReason.FACTS_NOT_DERIVED,
            f"the AgentCore facts of {len(failed)} of {len(found)} resources could not be "
            f"derived (the first is {address}: {problem}); these resources are reported as "
            "not evaluated",
            detail=address,
            count=len(failed),
        )
    ]


# ---------------------------------------------------------------------------
# The hook of the parsers
# ---------------------------------------------------------------------------


class _Parsed(Protocol):
    """What ``normalize_unit`` reads and writes of a parsed resource."""

    address: str
    resource_type: str
    properties: dict[str, Any]
    resolution: Resolution | None


def normalize_unit(
    dialect: Dialect,
    resources: Sequence[_Parsed],
    source_types: Mapping[str, object] | None = None,
    *,
    with_reads: bool = False,
    known_text: KnownText | None = None,
) -> list[Gap]:
    """Derive the facts of every resource of one resolved input; say what failed.

    The parsers call it once per input whose resources carry a resolution
    (``threatcode.ir.attributes``), after the resolution is attached. For each resource:

    - a reserved key of the input (``is_reserved``) is dropped from its properties, from
      what was resolved and from what each attribute reads or holds as a recovered
      policy, so that the input states no fact; 1.0.0's references are left as they are;
    - a resource with a resolution goes through ``normalize``, which reads that
      resolution only, never the properties 1.0.0 translated for its rules (a parameter
      default or a variable default is no proof); its properties get the facts and its
      type the one of the explicit type table.

    ``source_types`` gives the type as the input writes it, by address, where it is not
    the resource's type (a template names ``AWS::BedrockAgentCore::Runtime``); a missing
    address takes ``resource_type``. ``with_reads`` passes what each attribute reads and
    ``known_text`` the text the input states, as the plan parser does (see
    ``normalize``). Then ``link_facts`` runs on the whole input, and its gaps are
    returned for the unit's resolution.
    """
    for resource in resources:
        resolution = resource.resolution
        if resolution is None:
            # ``normalize`` drops the reserved key of every other resource
            resource.properties = without_facts(resource.properties)
            continue
        resolution.resolved = resolved_without_facts(resolution.resolved)
        resolution.reads = paths_without_facts(resolution.reads)
        resolution.recovered_policies = paths_without_facts(resolution.recovered_policies)
        stated = (source_types or {}).get(resource.address, resource.resource_type)
        normalized = normalize(
            dialect,
            stated if isinstance(stated, str) else "",
            resource.properties,
            resolution.resolved,
            references=resolution.reads if with_reads else None,
            known_text=known_text,
        )
        resource.properties = normalized.properties
        # A resource whose entry cannot be read keeps the type its parser gave it: the
        # graph and 1.0.0's rules read it as 1.0.0 does, the analysis by its facts
        if not _unreadable(resolution):
            resource.resource_type = normalized.resource_type or resource.resource_type
    return link_facts(resources)


def _unreadable(resolution: Resolution) -> bool:
    """Whether a resolution is unknown as a whole because its entry cannot be read."""
    unresolved = resolution.unresolved
    return unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT


PRODUCED: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {row.terraform: frozenset({TC_KEY}) for row in model.RESOURCE_TYPES}
)
"""What ``normalize_unit`` writes, by resource type, for the provenance gate
(``tests/helpers/provenance.py``): the facts under ``_tc`` on every AgentCore type the
typed model describes. The gate reads a rule's property by its first segment, so it is
declared as ``_tc``; which fact names a rule may read is the table of ``tc_facts``, which
the tests of the rules hold the rules to. The facts of an IAM role are the role pass's."""


def drop_planted_facts(resources: Iterable[_Parsed]) -> None:
    """Drop a reserved key of the input from every resource of an input that is not resolved.

    The CloudFormation, plan and raw Terraform parsers call it, so that ``_tc`` is
    reserved in every input they read, AgentCore or not, and no input can state a fact, of
    an IAM role for one, that a rule would read; ``normalize_unit`` does the same for a
    resolved input. 1.0.0's references of the resource are left as they are. No other
    parser of 1.0.0 takes the properties of an AWS resource from its input as they are.
    """
    for resource in resources:
        resource.properties = without_facts(resource.properties)

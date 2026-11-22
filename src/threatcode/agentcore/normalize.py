"""The normalization hook: derived facts under the reserved properties key ``_tc``.

The CloudFormation and Terraform shapes of an AgentCore resource differ in type name,
property names and nesting. Rules and the access analysis do not read either shape.
They read derived facts, which the normalizer works out once, inside the parser, where
the dialect is known, and stores under one reserved key of the properties, ``_tc``:
``_tc.kind``, ``_tc.inbound_auth``, ``_tc.network_mode`` and so on. The names, types,
meanings and derivations of the facts are the table of stream KNOW
(``threatcode.agentcore.tc_facts``); this module holds only what every writer and
reader of ``_tc`` has to agree on, and the signature of the hook.

How a fact is written
=====================

- ``_tc`` is a flat mapping from fact name to value. A value is JSON ``true`` or
  ``false`` for a yes-or-no fact, a lower-case string for a fact with named values
  (and for ``kind``), or text.
- Every fact is tri-state: when the input does not determine it, its value is the
  string ``"unknown"`` (``UNKNOWN``). Unknown is never written as false, as an empty
  string, or by leaving the fact out. A fact is definite exactly when the attributes it
  is derived from are known or positively absent in the resolved properties
  (``threatcode.ir.values.ValueState``); anything else makes it unknown.
- Rules fire on definite values only. A rule condition compares a fact with ``equals``
  or ``matches_any`` against the definite value it is about, so neither ``"unknown"``
  nor a missing fact matches. A rule never uses ``is_true``, ``not_equals``,
  ``not_exists`` or ``is_empty`` on a fact: each of them is true for ``"unknown"``.
- A reader treats a fact that is missing, or holds a value it does not know, like
  one that is unknown. Facts are read back through the typed model of stream KNOW
  (``threatcode.agentcore.model.resource_from_facts``), which does exactly that.

Who writes it
=============

- The normalizer (``normalize``, stream NORMALIZE) writes the facts of AgentCore
  resources, once per resource, at the call sites below.
- The graph-level role pass (``threatcode.iam.roles.role_facts``, stream ROLES) adds
  the facts of IAM roles and policy resources, which need every node of the graph.

Both store facts with ``with_facts`` and never touch the key any other way. The
properties a parser was given are never changed: a resource that gets facts gets a
copy of its properties.

``_tc`` is reserved. A property of that name in the input is not a fact: it is dropped
before any fact is written (``without_facts``), so a template cannot state its own
facts to silence a rule.

Where the parsers call the hook
===============================

One call per resource in each dialect, after the properties are resolved and before
the ``ParsedResource`` is built. The line numbers are those of the merged tree before
the second step 4 fix round; the statements named are the landmarks.

- CloudFormation: ``CloudFormationParser.parse`` in
  ``threatcode/parsers/cloudformation.py``, inside the loop over
  ``resources_block.items()``, between ``resolved = _resolve_resource(...)`` (lines
  103 to 105) and ``resources.append(ParsedResource(...))`` (lines 109 to 122)::

      normalized = normalize(Dialect.CLOUDFORMATION, cfn_type, properties, resolved)

  with ``resource_type=normalized.resource_type or _cfn_to_terraform_type(cfn_type)``
  and ``properties=normalized.properties`` in the ``ParsedResource``. ``cfn_type`` is
  passed as an empty string when the template's ``Type`` is not text.
- Terraform plan: ``TerraformPlanParser.parse`` in
  ``threatcode/parsers/terraform_plan.py``, inside the loop over the planned
  instances, between ``resolution = resolver.resolve(instance)`` (line 74) and
  ``resources.append(ParsedResource(...))`` (lines 76 to 92)::

      normalized = normalize(Dialect.TERRAFORM, res.get("type", ""), properties, resolved)

  where ``properties`` is what the parser stores (``values``, or an empty mapping
  when that is not an object) and ``resolved`` is ``resolution.resolved``. A plan
  names the type the same way in both dialects' table, so ``resource_type`` only
  changes when the table says so.
- Raw Terraform (``.tf``): ``TerraformHCLParser._extract_resources`` in
  ``threatcode/parsers/terraform_hcl.py``, inside the loop over
  ``instances.items()``, between the statements that set ``props`` and ``resolved``
  (lines 110 to 116) and ``resources.append(ParsedResource(...))`` (lines 117 to
  128), with ``Dialect.TERRAFORM``. Every expression of a raw file is unknown, so
  only facts that rest on plain literals are definite there.

No other parser produces AgentCore resource types. A parser that takes resource types
and properties from its input as they are (a design input) passes the properties
through ``without_facts``.

The hook never raises. A resource it fails on keeps its ``kind`` when the type gives
one, has every other fact unknown, and carries the reason as the text fact
``PROBLEM_FACT``, which the engine reports as a resource that was not evaluated
(``NotEvaluableReason.NORMALIZATION_FAILED``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from threatcode.ir.values import MapValue

__all__ = [
    "KIND_FACT",
    "PROBLEM_FACT",
    "TC_KEY",
    "UNKNOWN",
    "Dialect",
    "FactValue",
    "Normalized",
    "normalize",
    "with_facts",
    "without_facts",
]

# The three constants below have the values of RESERVED_KEY, UNKNOWN and KIND_FACT in
# the typed model of stream KNOW (threatcode.agentcore.model), which this module cannot
# import until that stream lands; stream NORMALIZE replaces them by imports of those.

# The reserved key of the properties of a resource that holds its derived facts
TC_KEY: Final = "_tc"
# The value of a fact the input does not determine
UNKNOWN: Final = "unknown"
# The fact every AgentCore resource carries: its resource kind, as the typed model of
# stream KNOW names it
KIND_FACT: Final = "kind"
# The text fact a resource carries when the normalizer failed on it: one sentence that
# says why. It is present only then.
PROBLEM_FACT: Final = "normalization_problem"

# A fact is yes or no, a named value or text; UNKNOWN stands for "not determined" in
# all three
FactValue = bool | str


class Dialect(str, Enum):
    """The shape a resource is written in."""

    # A CloudFormation template, also as cdk synth prints it
    CLOUDFORMATION = "cloudformation"
    # A Terraform plan, or a raw .tf file
    TERRAFORM = "terraform"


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
    They never hold a ``_tc`` that came from the input.
    """

    resource_type: str | None
    properties: dict[str, Any]


def normalize(
    dialect: Dialect,
    source_type: str,
    properties: dict[str, Any],
    resolved: MapValue | None,
) -> Normalized:
    """Work out the derived facts of one resource. Stream NORMALIZE.

    ``source_type`` is the resource type as the input writes it:
    ``AWS::BedrockAgentCore::Runtime`` in a template,
    ``aws_bedrockagentcore_agent_runtime`` in a plan or a ``.tf`` file. ``properties``
    are the raw properties of the resource, an empty mapping when the input's were not
    a mapping. ``resolved`` are the same properties with references followed; None
    means that the parser resolves nothing, and every property that is set is then
    known.

    What it returns, by type:

    - A type that is not an AgentCore type: ``Normalized(None, without_facts(properties))``.
      The mapping itself is returned when it holds no ``_tc``, so the hook costs
      nothing for the resources it has nothing to say about.
    - An AgentCore type the typed model describes: its ThreatCode type and a copy of
      the properties with every fact the fact table lists for the kind, each definite
      or ``UNKNOWN``, ``kind`` among them.
    - Any other ``AWS::BedrockAgentCore::*`` or ``aws_bedrockagentcore_*`` type: no
      type of its own and the one fact ``kind``, with the value the model has for a
      kind it does not describe.

    A fact is read from ``resolved``, never from the raw properties alone: an attribute
    whose state is unknown makes the fact unknown, and "not set" is said only where the
    resolved properties show it. An enum value the vendored schema does not list makes
    the fact unknown. A resource that is unknown as a whole (a transform writes it, its
    properties are not a mapping, the resolution budget ran out) has every fact but
    ``kind`` unknown.

    The function is table-driven from ``threatcode.agentcore.tc_facts`` and the typed
    model: no property path or enum value is written in it. It never raises; see the
    module docstring for what a failure leaves behind. It does not change
    ``properties``, and its cost is linear in the size of the resolved properties.
    """
    raise NotImplementedError("stream NORMALIZE: normalize")


def without_facts(properties: dict[str, Any]) -> dict[str, Any]:
    """``properties`` without a ``_tc`` key that came from the input.

    The mapping itself when it has no such key, otherwise a copy without it. Call it on
    the properties of the input, before any fact is written; never on properties that
    already carry facts.
    """
    if TC_KEY not in properties:
        return properties
    return {key: value for key, value in properties.items() if key != TC_KEY}


def with_facts(properties: dict[str, Any], facts: Mapping[str, FactValue]) -> dict[str, Any]:
    """A copy of ``properties`` with ``facts`` stored under ``_tc``.

    ``properties`` is not changed, and neither is a ``_tc`` mapping it already holds:
    the copy gets a new one with the facts that were there and the new ones. That is
    how the role pass adds to the facts the normalizer wrote. A ``_tc`` that is already
    there is taken to be facts, so input properties go through ``without_facts`` first.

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
        if name in merged and (merged[name] != value or type(merged[name]) is not type(value)):
            raise ValueError(f"the fact {name} is already stored with another value")
        merged[name] = value
    copy = dict(properties)
    copy[TC_KEY] = merged
    return copy

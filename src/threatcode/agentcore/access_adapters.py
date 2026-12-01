"""Where the access analysis meets the rest of the AgentCore work: one function each.

The analysis (``threatcode.agentcore.access``) is pure logic over its own types. What
it needs from the other parts comes in through this module, through ``access_catalog``
(the capability catalog) and through ``access_iam`` (the IAM evaluator), so that
following a change of one of them is a change of a few lines in one place:

- ``facts_of`` and ``kind_of``: the derived facts of a node (``_tc``). The names and
  values below are those of the typed model (``threatcode.agentcore.model``) and of the
  fact table (``threatcode.agentcore.tc_facts``).
- ``NodeArns``: the ARN of a node as the policies of the same input refer to it, the
  same ARN written out, and the bindings that tie the two forms together. The default,
  ``RoleArns``, is ``threatcode.iam.roles.node_arn`` with the ARN formats of the
  vendored service reference.
- ``graph_roles``: the role assembly of a graph (``AccessScope.roles``).
- ``default_catalog``: the capability catalog (``threatcode.agentcore.capabilities``),
  adapted to ``access.CapabilityCatalog`` by ``access_catalog``.
- ``open_gateway_targets`` and ``resource_policies``: the two readings of the graph
  that are about AgentCore resources and not about roles: which targets a gateway
  forwards to, and which resource policy is attached to what.

Whether a policy that could not be read is one the input states, which decides the
class of the gap it leaves, is the role assembly's to say (``RolePolicy.stated``,
``threatcode.iam.assembly.read_policy``); a resource policy is read through it too.

Nothing here decides anything about access.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Protocol

from threatcode.agentcore import capabilities, model, snapshots, tc_facts
from threatcode.agentcore.access_iam import GENERATED_SUFFIX, GENERATED_SUFFIX_LENGTH
from threatcode.agentcore.access_regions import (
    ACCOUNT_ID_DIGITS,
    ACCOUNT_ID_LENGTH,
    KNOWN_FORM_PSEUDO_PARAMETERS,
    Deployment,
)
from threatcode.agentcore.access_scope import template_type
from threatcode.agentcore.normalize import KIND_FACT, PROBLEM_FACT, TC_KEY, UNKNOWN
from threatcode.iam import assembly as iam_assembly
from threatcode.iam import identity
from threatcode.iam import roles as iam_roles
from threatcode.iam.evaluate import Binding
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Segment, Unresolved
from threatcode.iam.roles import RoleAssembly, RolePolicy, ValuePosition
from threatcode.ir import resolved as ir
from threatcode.models.threat import AssumptionKind, PathAssumption
from threatcode.values import is_unknown

if TYPE_CHECKING:
    from threatcode.agentcore.access import Capability, CapabilityCatalog
    from threatcode.agentcore.access_scope import AccessScope, ScopeNode

__all__ = [
    "AGENT_KINDS",
    "ANONYMOUS",
    "BROWSER",
    "CODE_INTERPRETER",
    "GATEWAY",
    "GATEWAY_TARGET",
    "HARNESS",
    "HAS_EXECUTION_ROLE_FACT",
    "IAM_INBOUND_AUTH",
    "INBOUND_AUTH_FACT",
    "INBOUND_AUTH_KINDS",
    "INBOUND_AUTH_VALUES",
    "NAMED_ARN_PROPERTIES",
    "NAMED_ID_PROPERTIES",
    "NO_INBOUND_AUTH",
    "OPTIONAL_ROLE_KINDS",
    "ENFORCEMENT_MODE_FACT",
    "PERMITS_EVERYTHING_FACT",
    "POLICY_ENGINE_FACT",
    "POLICY_ENGINE_MODE_FACT",
    "RUNTIME",
    "SEALED_KINDS",
    "AttachedPolicies",
    "ENTRY_CONFIGURATION",
    "IDENTIFIERS",
    "NEVER_A_NAME",
    "EmptyCatalog",
    "EntryConfiguration",
    "ForwardedTo",
    "ImageRepository",
    "MaybeAttached",
    "NodeArns",
    "RoleArns",
    "arn_format_of",
    "NAMES_NO_RESOURCE",
    "UNREAD_REASONS",
    "UNSTATED_REASONS",
    "UnstatedValue",
    "can_name_a_resource",
    "stated_address",
    "could_not_be_read",
    "configured_choices",
    "configured_unstated",
    "container_choice",
    "container_unstated",
    "form_could_be_name",
    "ANY_VALUE",
    "StatedValues",
    "environment_unstated",
    "taken_to_be_a_region",
    "pseudo_name",
    "unstated_part",
    "options_of",
    "unstated_value",
    "composed_arn",
    "configured_forms",
    "configured_texts",
    "container_repositories",
    "continued_by",
    "cut_above",
    "declared_type",
    "default_catalog",
    "entry_configuration",
    "facts_of",
    "graph_roles",
    "identifier_values_of",
    "is_repository_type",
    "identifier_admits_slash",
    "identifier_pattern",
    "kind_of",
    "misread_references",
    "normalization_problem",
    "open_gateway_targets",
    "PolicyEngines",
    "policy_engine_assumption",
    "repository_of_arn",
    "repository_of_node",
    "reference_form",
    "repository_of_uri",
    "pattern_admits",
    "resource_policies",
    "spelled",
    "stated_identity",
    "name_could_be_text",
    "name_pattern",
    "name_values_of",
    "stated_name_of",
    "suffix_added",
    "suffix_segment",
    "while_it_exists",
]

# -- Derived facts (threatcode.agentcore.model and threatcode.agentcore.tc_facts) ---------------

# Values of the `kind` fact
RUNTIME: Final = model.Kind.RUNTIME.value
HARNESS: Final = model.Kind.HARNESS.value
GATEWAY: Final = model.Kind.GATEWAY.value
GATEWAY_TARGET: Final = model.Kind.GATEWAY_TARGET.value
CODE_INTERPRETER: Final = model.Kind.CODE_INTERPRETER.value
BROWSER: Final = model.Kind.BROWSER.value

# The kinds that run an agent
AGENT_KINDS: Final = frozenset(kind.value for kind in model.AGENT_KINDS)
# The kinds whose execution role is optional and that carry `has_execution_role`
OPTIONAL_ROLE_KINDS: Final = frozenset(kind.value for kind in model.OPTIONAL_ROLE_KINDS)

# The kinds whose id no id of the same type begins: the vendored CloudFormation schema
# documents each as a name without a hyphen, a hyphen and ten letters or digits
# (``[a-zA-Z][a-zA-Z0-9_]{0,99}-[a-zA-Z0-9]{10}`` for a runtime), so one id is never
# another one with more after it, and the ARN of such a resource followed by a wildcard
# matches that resource and what lies under it only. A memory, a gateway and a policy
# engine are not among them: their names may hold a hyphen or their suffix an
# underscore, so ``a-0123456789`` can begin ``a-0123456789-abcdefghij``.
SEALED_KINDS: Final = frozenset(
    {
        model.Kind.RUNTIME.value,
        model.Kind.HARNESS.value,
        model.Kind.CODE_INTERPRETER.value,
        model.Kind.BROWSER.value,
    }
)

INBOUND_AUTH_FACT: Final = "inbound_auth"
HAS_EXECUTION_ROLE_FACT: Final = "has_execution_role"
# The kinds that carry the `inbound_auth` fact
INBOUND_AUTH_KINDS: Final = frozenset(
    kind.value for kind in tc_facts.fact(INBOUND_AUTH_FACT).kinds if kind is not None
)
# Values of `inbound_auth` (model.InboundAuth, without its unknown member). A value
# outside this set is read as unknown, as the typed model reads it.
IAM_INBOUND_AUTH: Final = model.InboundAuth.AWS_IAM.value
NO_INBOUND_AUTH: Final = model.InboundAuth.NONE.value
INBOUND_AUTH_VALUES: Final = frozenset(
    auth.value for auth in model.InboundAuth if auth.value != UNKNOWN
)

_NO_FACTS: Final[Mapping[str, object]] = {}


def facts_of(node: ScopeNode) -> Mapping[str, object]:
    """The derived facts of a node: the mapping under ``_tc``, empty when it has none.

    At merge this can become ``model.facts_of(node.properties) or {}``; the behaviour is
    the same.
    """
    properties = node.properties
    found = properties.get(TC_KEY) if isinstance(properties, Mapping) else None
    return found if isinstance(found, Mapping) else _NO_FACTS


def stated_address(value: object) -> str | None:
    """The address a reference fact holds; None for one that is not known.

    A reference fact the input does not decide is stored as ``threatcode.values.Unknown``,
    which is text too: it is never read as an address, and nor is the text ``unknown``.
    """
    if not isinstance(value, str) or not value or is_unknown(value) or value == UNKNOWN:
        return None
    return value


def kind_of(node: ScopeNode) -> str | None:
    """The ``kind`` fact of a node; None for a node that states none."""
    kind = facts_of(node).get(KIND_FACT)
    if isinstance(kind, str) and kind and kind != UNKNOWN and not is_unknown(kind):
        return kind
    return None


def could_not_be_read(node: ScopeNode) -> ir.Unknown | None:
    """Why the properties of a node could not be read; None when they could.

    That is a node unknown as a whole with the reason "malformed_input": a stand-in for
    an entry 1.0.0 skipped (``Properties: [..]``, a ``Type`` that is not text, a body that
    is not an object). What names it names a resource that is there and unreadable.
    """
    unresolved = node.unresolved
    if unresolved is not None and unresolved.reason is ir.UnknownReason.MALFORMED_INPUT:
        return unresolved
    return None


def normalization_problem(node: ScopeNode) -> str | None:
    """The sentence the normalizer left on a node it failed on; None when it did not."""
    problem = facts_of(node).get(PROBLEM_FACT)
    return problem if isinstance(problem, str) and problem else None


def while_it_exists(node: ScopeNode) -> PathAssumption | None:
    """What reaching a node rests on when the input creates the node only under a condition.

    None for a node that is always there. A resource with a ``Condition`` exists only
    where the condition holds when the template is deployed, which the template does
    not say, and so on for each reason ``why_it_may_not_exist`` tells: a path into it, or
    out of it, holds on the assumption that it does.
    """
    if node.existence is not ir.Certainty.CONDITIONAL:
        return None
    return PathAssumption(
        AssumptionKind.CONDITIONAL_REFERENCE,
        node.id,
        f"{why_it_may_not_exist(node)}.",
    )


def why_it_may_not_exist(node: ScopeNode) -> str:
    """Why a node whose existence is conditional may not exist, as a clause on it.

    Three reasons, told apart by what the node's resolution holds:

    - a condition of the template: a resource with a ``Condition`` (named), or one a
      transform generated from a resource the template does not settle;
    - a count or for_each that the input does not settle: a Terraform block (its address,
      after any ``<input>::`` prefix, holds a dot, which no logical id of a template does)
      that 1.0.0 created by a
      variable default, or left out (``UnitResolution.left_out``);
    - a read of a snapshot that did not return: a resource whose resolution holds a value
      not collected (``parsers.agentcore_snapshot.documents_of_unknown_existence``), which
      only a snapshot's has.
    """
    # The snapshot parser imports the collector, which imports the access analysis
    from threatcode.parsers.agentcore_snapshot import not_collected_in

    if node.condition:
        return (
            f"{node.id} is created only when the condition {node.condition} of the template holds"
        )
    if not_collected_in(node.resolution.resolved):
        return (
            f"{node.id} is a resource whose read did not return, so whether it exists is not known"
        )
    if "." in node.id.rsplit("::", 1)[-1]:
        return (
            f"{node.id} is created only when a count or for_each that the input does not "
            "settle creates it"
        )
    return f"{node.id} is created only when a condition of the template holds"


# -- The ARN of a node (threatcode.iam.roles.node_arn and the vendored ARN formats) -------------


class NodeArns(Protocol):
    """The ARN of each node, in the forms the questions to the evaluator use."""

    def arn(self, node: ScopeNode) -> PolicyValue:
        """The ARN of ``node`` as the policies of the same input refer to it."""
        ...

    def spelled(self, node: ScopeNode) -> PolicyValue:
        """The same ARN written out: text, the references of the deployment and of names.

        A policy can name a node by the reference of its ARN or spell the ARN out
        around the id of the node; ``bindings`` says that the two are one. Where the
        ARN cannot be written out, or ``arn`` already is, this is ``arn(node)``. The
        analysis reads from it which other nodes the ARN names (the engine of a
        policy), and what the node lies under.
        """
        ...

    def bindings(self, nodes: Sequence[ScopeNode]) -> tuple[Binding, ...]:
        """What is known to hold between the forms of the ARNs of ``nodes``: facts."""
        ...


_FORMAT_VARIABLE: Final = re.compile(r"\$\{([^}]*)\}")
# The variables of an ARN format that every format writes the same way
_PLACES: Final[Mapping[str, str]] = {
    "Partition": "AWS::Partition",
    "Region": "AWS::Region",
    "Account": "AWS::AccountId",
}
_NAMING: Final = (iam_roles.ID, iam_roles.NAME)
_ARN_COLONS: Final = 5

# A name the input does not state: text AWS generates or constrains, so it holds no
# wildcard and no colon, and equal to nothing, so only a wildcard covers it
ANONYMOUS: Final = Unresolved("", 0, literal=True)


def arn_format_of(resource_type: str) -> str:
    """The ARN format of an IAM resource type, ``service:name``, of the service reference.

    Raises:
        LookupError: if the vendored reference has no such type, or no format for it.
    """
    service, _, name = resource_type.partition(":")
    found = snapshots.iam_resource_type(service, name)
    if found is None or not found.arn_formats:
        raise LookupError(f"the vendored service reference has no ARN format for {resource_type}")
    return found.arn_formats[0]


def declared_type(cloudformation: str, terraform: str) -> str:
    """The ThreatCode resource type of a node declared by these two types.

    The Terraform type when there is one, which a template node of the type carries as
    well. A type only CloudFormation has is the type a template node of it carries.

    Raises:
        LookupError: if neither names a type the identity table knows.
    """
    if terraform:
        return terraform
    for row in identity.IDENTITIES:
        if row.cloudformation == cloudformation and row.template_types:
            return row.template_types[0]
    raise LookupError(f"the identity table has no row for {cloudformation or 'an unnamed type'}")


def spelled(text: str, named: Mapping[str, Segment] | None = None) -> PolicyValue:
    """An ARN format, or a part of one, written out as a value.

    The partition, the region and the account become the references of the deployment
    (``PARTITION_REFERENCE`` and the two beside it). Every other variable becomes the
    segment ``named`` gives for it, and ``ANONYMOUS`` when it gives none: a name the
    input does not state, which only a wildcard covers.
    """
    parts: list[str | Segment] = []
    position = 0
    for found in _FORMAT_VARIABLE.finditer(text):
        parts.append(text[position : found.start()])
        position = found.end()
        variable = found.group(1)
        place = _PLACES.get(variable)
        if place is not None:
            parts.append(iam_roles.pseudo_parameter_segment(place))
        else:
            parts.append((named or {}).get(variable, ANONYMOUS))
    parts.append(text[position:])
    return PolicyValue.of(*parts)


def composed_arn(arn_format: str, named: Mapping[str, tuple[str, str]]) -> PolicyValue | None:
    """An ARN written out from the ARN format of its resource type.

    ``arn_format`` is a format of the vendored service reference, for example
    ``arn:${Partition}:bedrock-agentcore:${Region}:${Account}:runtime/${RuntimeId}``.
    The partition, the region and the account become the references of the deployment
    (``PARTITION_REFERENCE`` and the two beside it). ``named`` says, for every other
    variable, which node it names and by which attribute: its address and ``ID`` or
    ``NAME``; a resource that lies under another names both (the engine and the policy).
    Each becomes the reference of that attribute of that node, which is text AWS
    generates or constrains and holds no colon.

    This is the value the reference of a node's ARN is bound to, so that a policy that
    spells the ARN out matches the node as one that names it by reference does.

    None when the format has a variable ``named`` does not cover, or names an attribute
    that is neither an id nor a name: nothing is bound then, and nothing is guessed.
    """
    segments: dict[str, Segment] = {}
    for found in _FORMAT_VARIABLE.finditer(arn_format):
        variable = found.group(1)
        if variable in _PLACES:
            continue
        node = named.get(variable)
        if node is None or node[1] not in _NAMING:
            return None
        shape = iam_roles.AttributeShape(node[1], literal=True, colons=0)
        segments[variable] = iam_roles.node_attribute_segment(node[0], shape)
    return spelled(arn_format, segments)


@functools.cache
def _resource_types_by_kind() -> Mapping[str, str]:
    """By the name the capability catalog has for a kind of resource, its IAM resource type.

    A kind is the ``kind`` fact of an AgentCore resource, or the ThreatCode resource
    type of anything else (``access.Capability.target_kinds``).
    """
    found: dict[str, str] = {}
    for row in identity.IDENTITIES:
        if not row.iam_resource:
            continue
        kind = model.kind_of_cloudformation_type(row.cloudformation)
        if kind is not None and kind is not model.Kind.OTHER:
            found.setdefault(kind.value, row.iam_resource)
        for name in (row.terraform, *row.template_types):
            if name:
                found.setdefault(name, row.iam_resource)
    return found


@functools.cache
def continued_by(kind: str) -> frozenset[str]:
    """The characters after which the ARN of a resource of a kind goes on inside it.

    Read from the ARN formats of the vendored service reference: a resource type of
    the same service whose format is the format of the kind and more lies under it,
    and the character that follows there is what starts it. The objects of a bucket
    are ``<bucket>/<key>``, so ``/`` continues a bucket; the versions of a function
    are ``<function>:<version>``, so ``:`` continues a function; the reference lists
    nothing under a secret, a role or a repository, so nothing continues them, and
    ``<role>/more`` is another role. Empty for a kind the identity table does not
    know: nothing is then known to lie under it.

    ``/`` also continues a kind whose identifier cannot hold one
    (``identifier_admits_slash`` is False): the ARN of such a resource followed by
    ``/`` and more names no other resource of the kind, so ``<memory>/*`` names that
    memory and what may lie under it, and nothing else.
    """
    resource = _resource_types_by_kind().get(kind, "")
    service = resource.partition(":")[0]
    try:
        own = arn_format_of(resource)
        others = snapshots.iam_resource_types(service)
    except (LookupError, snapshots.SnapshotError):
        return frozenset()
    found = starts_under(own, [other for listed in others for other in listed.arn_formats])
    if identifier_admits_slash(kind) is False:
        found |= {"/"}
    return found


_LAST_VARIABLE: Final = re.compile(r"\$\{(\w+)\}$")


@functools.cache
def identifier_pattern(kind: str) -> str | None:
    """The pattern the vendored CloudFormation schema gives the identifier of a kind.

    The identifier is the variable that ends the ARN format of the kind's resource type
    in the service reference (``${MemoryId}`` for a memory). It is the property of the
    type's schema with that name or, where the schema has none (``${GatewayId}``), the
    attribute the identity table names as the type's id or name (``GatewayIdentifier``).
    None when the format does not end in a variable, no vendored schema declares the
    type, or the schema gives that property no pattern.
    """
    resource = _resource_types_by_kind().get(kind, "")
    try:
        found = _LAST_VARIABLE.search(arn_format_of(resource))
    except (LookupError, snapshots.SnapshotError):
        return None
    if found is None:
        return None
    variable = found.group(1)
    for row in identity.IDENTITIES:
        if row.iam_resource != resource or not snapshots.has_resource_type(row.cloudformation):
            continue
        wanted = identity.NAME if variable.endswith("Name") else identity.ID
        candidates = (
            variable,
            *(name for name, canonical in row.getatt if canonical == wanted),
        )
        for name in candidates:
            try:
                info = snapshots.property_info(row.cloudformation, name)
            except snapshots.SnapshotError:
                continue
            if info is not None:
                return info.pattern
    return None


def identifier_admits_slash(kind: str) -> bool | None:
    """Whether the identifier of a kind, by its vendored schema, may hold a ``/``.

    False only when the schema gives the identifier a pattern (``identifier_pattern``)
    that ``pattern_admits`` proves cannot match text with a slash in it. None when the
    schema gives no pattern: nothing is known. True otherwise.
    """
    pattern = identifier_pattern(kind)
    if pattern is None:
        return None
    return pattern_admits(pattern, "/")


# What a pattern may hold outside a bracket and be read: literal letters, digits, "-" and
# "_", groups, alternatives and quantifiers. Anything else is taken to admit any character
_PLAIN: Final = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
_STRUCTURE: Final = frozenset("()|?*+{},")
_ESCAPED: Final = frozenset(".-_")


def pattern_admits(pattern: str, char: str) -> bool:  # noqa: C901 - one branch per wildcard and character class of a pattern
    """Whether text that a schema ``pattern`` accepts may hold ``char``; True unless proven not.

    A JSON schema pattern is not anchored, so only a pattern that starts with ``^`` and
    ends with ``$``, with no alternative outside a group, says what the whole value is
    made of. Inside it, the reading is deliberately small: literal letters, digits,
    ``-`` and ``_``, the escapes ``\\.``, ``\\-`` and ``\\_``, groups, ``(?:``,
    alternatives, quantifiers, and bracket expressions that are not negated, made of
    such characters and ranges. A pattern with anything else (``.``, a class escape, a
    look-around, a negated bracket) is taken to admit every character.
    """
    if len(pattern) < 2 or pattern[0] != "^" or pattern[-1] != "$" or pattern[-2] == "\\":
        return True
    body = pattern[1:-1]
    depth = 0
    index = 0
    while index < len(body):
        current = body[index]
        if current == "\\":
            if index + 1 >= len(body) or body[index + 1] not in _ESCAPED:
                return True
            if body[index + 1] == char:
                return True
            index += 2
        elif current == "[":
            closed = _bracket_admits(body, index + 1, char)
            if closed is None:
                return True
            admits, index = closed
            if admits:
                return True
        elif current == "(":
            if body.startswith("(?", index):
                if not body.startswith("(?:", index):
                    return True
                index += 2
            depth += 1
            index += 1
        elif current == ")":
            depth -= 1
            if depth < 0:
                return True
            index += 1
        elif current == "|" and depth == 0:
            return True
        elif current in _PLAIN:
            if current == char:
                return True
            index += 1
        elif current in _STRUCTURE:
            index += 1
        else:
            return True
    return depth != 0


def _bracket_admits(body: str, index: int, char: str) -> tuple[bool, int] | None:
    """Whether the bracket expression that starts at ``index`` admits ``char``.

    The answer and the index after the closing bracket; None for a bracket that is
    negated, empty, unclosed or holds what ``pattern_admits`` does not read.
    """
    if index >= len(body) or body[index] in "^]":
        return None
    admits = False
    while index < len(body) and body[index] != "]":
        first, index = _bracket_atom(body, index)
        if first is None:
            return None
        if body.startswith("-", index) and index + 1 < len(body) and body[index + 1] != "]":
            last, index = _bracket_atom(body, index + 1)
            if last is None or last < first:
                return None
            admits = admits or first <= char <= last
        else:
            admits = admits or first == char
    if index >= len(body):
        return None
    return admits, index + 1


def _bracket_atom(body: str, index: int) -> tuple[str | None, int]:
    """One character of a bracket expression and the index after it; None if not read."""
    current = body[index]
    if current == "\\":
        if index + 1 < len(body) and body[index + 1] in _ESCAPED:
            return body[index + 1], index + 2
        return None, index + 1
    if current in _PLAIN:
        return current, index + 1
    return None, index + 1


def starts_under(own: str, formats: Sequence[str]) -> frozenset[str]:
    """The characters that follow the ARN format ``own`` in the formats that continue it.

    A format that goes on with a variable right after ``own`` (``${Name}${More}``)
    names a longer name of the same resource type, not something under it: it gives
    no character.
    """
    return frozenset(
        other[len(own)]
        for other in formats
        if other.startswith(own) and len(other) > len(own) and other[len(own)] != "$"
    )


def cut_above(arn: PolicyValue, keep: int) -> PolicyValue | None:
    """The ARN of what an ARN lies under: the same ARN up to ``keep`` parts of its path.

    The path is what follows the fifth colon, and its parts are what its slashes
    separate: ``policy-engine/<engine>/policy/<policy>`` cut to two parts is the ARN of
    the engine. Text is cut where it stands; a reference is one part or a piece of one,
    because an id and a name that AWS constrains hold no slash where a format has a
    name of its own after them. None when the ARN is not written out that far: a
    reference to a whole ARN has no part to cut at, and neither has an ARN that is
    shorter than ``keep`` parts.
    """
    kept: list[Segment] = []
    colons = 0
    slashes = 0
    for segment in arn.segments:
        if not isinstance(segment, Known):
            if colons < _ARN_COLONS and segment.colons != 0:
                # Where the path starts cannot be told
                return None
            kept.append(segment)
            continue
        text = segment.text
        for position, char in enumerate(text):
            if colons < _ARN_COLONS:
                colons += char == ":"
            elif char == "/":
                slashes += 1
                if slashes == keep:
                    kept.append(Known(text[:position]))
                    return PolicyValue.of(*kept)
        kept.append(segment)
    return None


def _parent_facts() -> Mapping[str, str]:
    """By ARN format, the fact that names the node of that format a resource lies under.

    A policy names its engine in the fact ``policy_engine`` and an endpoint its runtime
    in the fact ``runtime``: the fact is named as the kind it refers to.
    """
    found: dict[str, str] = {}
    for row in identity.IDENTITIES:
        kind = model.kind_of_cloudformation_type(row.cloudformation)
        if not row.iam_resource or kind is None or kind is model.Kind.OTHER:
            continue
        try:
            found[arn_format_of(row.iam_resource)] = kind.value
        except LookupError:
            continue
    return found


_PARENT_FACTS: Final[Mapping[str, str]] = _parent_facts()
# The IAM resource types whose id is the name the input gives followed by a hyphen and
# characters AWS adds, and the property that states that name in a template and in a
# plan. The id of a secret is its name and six characters (identity table: ``name-suffix``).
_SUFFIXED: Final[Mapping[str, tuple[str, str]]] = {"secretsmanager:Secret": ("Name", "name")}
# How many characters AWS adds to the name of a secret, after the hyphen
_SUFFIX_LENGTH: Final = GENERATED_SUFFIX_LENGTH
_SUFFIX_SHAPE: Final = iam_roles.AttributeShape(GENERATED_SUFFIX, literal=True, colons=0)


def suffix_added(kind: str) -> bool:
    """Whether AWS adds a hyphen and characters to the name of a resource of a kind.

    The id of a secret is its name followed by them (``_SUFFIXED``); a kind is the
    ``kind`` fact of an AgentCore resource or the resource type of anything else.
    """
    return _resource_types_by_kind().get(kind, "") in _SUFFIXED


def suffix_segment(address: str) -> Unresolved:
    """The reference that stands for the characters AWS adds to the name of a resource."""
    return iam_roles.node_attribute_segment(address, _SUFFIX_SHAPE)


# The property that states the path of a role or a managed policy, in either dialect
_PATH_PROPERTIES: Final = ("Path", "path")
# The IAM resource types whose ARN holds a path, and the text the path follows
_PATHED: Final[Mapping[str, str]] = {"iam:role": ":role/", "iam:policy": ":policy/"}
_NO_PATH: Final = "/"


@functools.cache
def _name_properties(resource_type: str, dialect: tc_facts.Dialect) -> tuple[str, ...]:
    """The properties that state the name of a resource of a type, in one dialect.

    In a template it is the one property ``Ref`` returns, for a type whose ``Ref`` is
    its name (``identity.Identity.ref``); in a plan, and in a snapshot, which is read
    as one, the attributes the identity table lists as the name. A reader that hands
    on what it reads, text or not, asks in the dialect of the graph (``_dialect``): on
    a snapshot, whose map is open beyond what the converter wrote, a property of the
    other dialect reads as not collected, which says nothing about the name.
    """
    found: list[str] = []
    if dialect is tc_facts.Dialect.CLOUDFORMATION:
        row = identity.template_identity(resource_type)
        if row is not None and row.ref == iam_roles.NAME:
            try:
                returned = snapshots.ref_returns(row.cloudformation)
            except snapshots.SnapshotError:
                returned = ()
            if len(returned) == 1:
                found.append(returned[0])
        return tuple(found)
    row = identity.plan_identity(resource_type)
    if row is not None:
        found.extend(name for name, canonical in row.attributes if canonical == iam_roles.NAME)
    return tuple(found)


def _name_properties_of_either_dialect(resource_type: str) -> tuple[str, ...]:
    """The name properties of a type in both dialects (``_name_properties``), for a reader
    that takes only text: a property of the other dialect is never text in a parsed
    graph (a template has no plan attribute, a plan no template property, and on a
    snapshot such a property reads as not collected), so it cannot mislead one."""
    return tuple(
        dict.fromkeys(
            (
                *_name_properties(resource_type, tc_facts.Dialect.CLOUDFORMATION),
                *_name_properties(resource_type, tc_facts.Dialect.TERRAFORM),
            )
        )
    )


def _stated_name(node: ScopeNode) -> str | None:
    """The name of a node, where the input states it as text."""
    for name in _name_properties_of_either_dialect(node.resource_type):
        value = node.attribute((name,))
        text = value.text if isinstance(value, ir.Scalar) else None
        if text:
            return text
    return None


def _own_variable(variable: str) -> str:
    """The canonical attribute an ARN format names a resource by: its name or its id."""
    return iam_roles.NAME if "Name" in variable else iam_roles.ID


class RoleArns:
    """The ARNs as the role model gives them, and the same ARNs written out.

    ``arn`` is ``threatcode.iam.roles.node_arn``: one reference for a node of a type
    the identity table knows, so that a policy which names the node by reference
    matches it for certain. ``spelled`` writes the same ARN out from the ARN format
    the vendored service reference gives the type (``identity.Identity.iam_resource``):
    the references of the deployment for the partition, the region and the account,
    and the reference of the node's own id or name where the format has its name. A
    resource that lies under another (a policy under its engine, an endpoint under its
    runtime) names that node by the fact that refers to it, and by an anonymous segment
    when the input does not say which it is. ``bindings`` binds the one to the other,
    so that a wildcard a template writes with the partition, region and account of the
    stack provably covers the nodes of the stack, and a policy that spells an ARN out
    around an id meets the node it names. Where the input states the name of a node as
    text (``RoleName``, ``function_name``), ``bindings`` also binds the name reference
    to that text, so that an ARN somebody typed with the name in it meets, or provably
    misses, the node.

    The id of a secret is the name the input gives it and six characters AWS adds.
    Where the input states that name as text, the ARN is written with the name and a
    reference for those characters (``access_iam.GENERATED_SUFFIX``), so that a grant
    on ``secret:<name>-??????``, the way AWS documents to name one secret, is seen to
    be a grant on that secret. A secret whose name the input does not state as text
    keeps one reference for its whole id. Where a plan states the whole ARN of a
    secret that exists, it is written the same way, the stated name and that
    reference, and ``bindings`` binds the reference to the characters the ARN ends
    in: the ARN reads as the text the plan states, and the same grant is seen to be a
    grant on that secret there too.

    A resource that a change creates under a resource that exists already (a new
    policy in a deployed policy engine) has no ARN yet, and the ARN it will have begins
    with the ARN of what it lies under: the same partition, region and account, and
    the identifier the plan states. Given the nodes of the graph (``nodes``), such an
    ARN is written as the text the input states for the ARN above, followed by the
    rest of the format with the reference of the node's own id. A grant on what lies
    under the deployed resource, written with the text of its ARN, then covers the new
    resource for certain, as it covers the ones that exist. Without ``nodes`` the ARN
    is written with the id of the node above as a reference, which nothing binds to
    the text.

    Two things are not written out, and such a node keeps the one reference it has:
    the ARN of a role or managed policy whose path the input does not state as text,
    and the ARN of a type whose two dialects disagree about it.
    """

    def __init__(self, nodes: Mapping[str, ScopeNode] | None = None) -> None:
        self._spelled: dict[str, PolicyValue] = {}
        self._nodes: Mapping[str, ScopeNode] = nodes if nodes is not None else {}

    def arn(self, node: ScopeNode) -> PolicyValue:
        return iam_roles.node_arn(node)

    def spelled(self, node: ScopeNode) -> PolicyValue:
        found = self._spelled.get(node.id)
        if found is None:
            found = self._write_out(node)
            self._spelled[node.id] = found
        return found

    def bindings(self, nodes: Sequence[ScopeNode]) -> tuple[Binding, ...]:
        found: list[Binding] = []
        for node in nodes:
            if identity.arn_colons_of(node.resource_type) is None:
                continue
            written = self.spelled(node)
            reference = iam_roles.node_reference(node.id, iam_roles.ARN)
            if written.segments != iam_roles.node_arn(node).segments or written.is_known:
                # Either the ARN written out, or the text a plan states for it: a policy
                # of the same input that names the node by reference means that
                found.append(Binding(reference, written))
            name = _stated_name(node)
            if name is not None:
                found.append(Binding(iam_roles.node_reference(node.id, iam_roles.NAME), name))
            added = self._stated_suffix(node, iam_roles.node_arn(node))
            if added is not None:
                reference = iam_roles.node_reference(node.id, GENERATED_SUFFIX)
                found.append(Binding(reference, added[1]))
        return tuple(found)

    def _write_out(self, node: ScopeNode) -> PolicyValue:
        arn = iam_roles.node_arn(node)
        if arn.is_known:
            added = self._stated_suffix(node, arn)
            if added is None:
                return arn
            return PolicyValue.of(added[0], suffix_segment(node.id))
        resource = self._resource_type(node)
        if not resource:
            return arn
        try:
            arn_format = arn_format_of(resource)
        except LookupError:
            return arn
        variables = [
            found.group(1)
            for found in _FORMAT_VARIABLE.finditer(arn_format)
            if found.group(1) not in _PLACES
        ]
        if not variables:
            return arn
        named: dict[str, Segment] = {}
        own = variables[-1]
        shape = iam_roles.AttributeShape(_own_variable(own), literal=True, colons=0)
        named[own] = iam_roles.node_attribute_segment(node.id, shape)
        facts = facts_of(node)
        prefix = arn_format
        stated_above: tuple[str, str] | None = None
        for variable in reversed(variables[:-1]):
            # The format up to this variable is the format of the resource above
            prefix = prefix[: prefix.index("${" + variable + "}") + len(variable) + 3]
            above = self._above(prefix, facts)
            if above is not None:
                kind_shape = iam_roles.AttributeShape(_own_variable(variable), True, 0)
                named[variable] = iam_roles.node_attribute_segment(above, kind_shape)
                holder = self._nodes.get(above)
                text = iam_roles.node_arn(holder).text if holder is not None else None
                if text and stated_above is None:
                    # The nearest resource above that exists: its ARN is text, and
                    # this one continues it
                    stated_above = (text, arn_format[len(prefix) :])
        if stated_above is not None:
            return PolicyValue.of(stated_above[0], *spelled(stated_above[1], named).segments)
        written = spelled(arn_format, named)
        before_path = _PATHED.get(resource)
        if before_path is not None:
            return self._with_path(node, written, arn, before_path)
        if resource in _SUFFIXED:
            return self._with_suffix(node, written, named[own], _SUFFIXED[resource])
        return written

    @staticmethod
    def _with_suffix(
        node: ScopeNode, written: PolicyValue, own: Segment, properties: Sequence[str]
    ) -> PolicyValue:
        """The ARN of a resource whose id is its stated name and characters AWS adds.

        The name as text, a hyphen, and one reference for the added characters. Where
        the input does not state the name as text the id stays the one reference it is.
        """
        for name in properties:
            value = node.attribute((name,))
            text = value.text if isinstance(value, ir.Scalar) else None
            if text:
                shape = iam_roles.AttributeShape(GENERATED_SUFFIX, literal=True, colons=0)
                suffix = iam_roles.node_attribute_segment(node.id, shape)
                parts: list[str | Segment] = []
                for segment in written.segments:
                    parts.extend([f"{text}-", suffix] if segment == own else [segment])
                return PolicyValue.of(*parts)
        return written

    @classmethod
    def _stated_suffix(cls, node: ScopeNode, arn: PolicyValue) -> tuple[str, str] | None:
        """A stated ARN cut before the characters AWS added to the stated name of the node.

        The text up to and with the hyphen, and the characters after it. None for an
        ARN that is not text, for a type AWS adds nothing to, and for an ARN that does
        not end in the stated name, a hyphen and that many letters or digits: nothing
        is cut on a guess.
        """
        stated = arn.text
        properties = _SUFFIXED.get(cls._resource_type(node))
        if stated is None or properties is None:
            return None
        head, added = stated[:-_SUFFIX_LENGTH], stated[-_SUFFIX_LENGTH:]
        if len(added) != _SUFFIX_LENGTH or not (added.isascii() and added.isalnum()):
            return None
        for name in properties:
            value = node.attribute((name,))
            text = value.text if isinstance(value, ir.Scalar) else None
            if text and head.endswith(f":{text}-"):
                return head, added
        return None

    @staticmethod
    def _resource_type(node: ScopeNode) -> str:
        """The IAM resource type of a node, where the dialects agree on it."""
        rows = [
            row
            for row in (
                identity.template_identity(node.resource_type),
                identity.plan_identity(node.resource_type),
            )
            if row is not None
        ]
        named = {row.iam_resource for row in rows}
        return named.pop() if len(named) == 1 else ""

    @staticmethod
    def _above(arn_format: str, facts: Mapping[str, object]) -> str | None:
        """The address of the node a resource lies under, by the format of that node's ARN."""
        fact = _PARENT_FACTS.get(arn_format)
        return stated_address(facts.get(fact)) if fact is not None else None

    @staticmethod
    def _with_path(
        node: ScopeNode, written: PolicyValue, arn: PolicyValue, before_path: str
    ) -> PolicyValue:
        """The ARN of a role or managed policy with its path, which stands before its name.

        A role without a path, or with the path ``/``, is ``role/<name>``. A path the
        input states as text is written in. Any other path leaves the ARN as the one
        reference it is: where the name starts is then not known.
        """
        path = _NO_PATH
        for name in _PATH_PROPERTIES:
            value = node.attribute((name,))
            if value is None:
                continue
            text = value.text if isinstance(value, ir.Scalar) else None
            if text is None:
                return arn
            path = text
        if path == _NO_PATH:
            return written
        if not (path.startswith("/") and path.endswith("/")):
            return arn
        segments = list(written.segments)
        for index, segment in enumerate(segments):
            if isinstance(segment, Known) and segment.text.endswith(before_path):
                segments[index] = Known(segment.text[:-1] + path)
                return PolicyValue.of(*segments)
        return arn


# -- The roles of a graph (AccessScope.roles) -----------------------------------------------------


def graph_roles(graph: AccessScope) -> RoleAssembly:
    """The role assembly of a graph; an empty one for a graph that carries none.

    The role pass of ``InfraGraph.from_units`` fills ``AccessScope.roles``. Something
    that stands in for a graph without that attribute has no role that is known: every
    entry point is then reported with a role that could not be evaluated.
    """
    found = getattr(graph, "roles", None)
    return found if isinstance(found, RoleAssembly) else RoleAssembly()


# -- The capability catalog (threatcode.agentcore.capabilities) --------------------------------


class EmptyCatalog:
    """A catalog without capabilities: nothing is asked and nothing is reached."""

    def capabilities(self) -> Sequence[Capability]:
        return ()

    def get(self, capability_id: str) -> Capability | None:  # noqa: ARG002 - the protocol's
        return None


def default_catalog() -> CapabilityCatalog:
    """The catalog the engine analyzes with: the real one, adapted.

    ``threatcode.agentcore.access_catalog`` says how each entry of
    ``threatcode.agentcore.capabilities`` becomes an ``access.Capability``: the
    requirements with where each is asked, the targets with their places and what
    counts on each, the gates, the open points and the families.
    """
    # Imported here: the adapted catalog is made of the types of the analysis, whose
    # module imports this one
    from threatcode.agentcore import access_catalog

    return access_catalog.adapted()


# -- What a gateway forwards to ----------------------------------------------------------------


@dataclass(frozen=True)
class ForwardedTo:
    """A target of a gateway: where the gateway sends what it is asked.

    ``address`` is the gateway target. ``assumptions`` are what its belonging to the
    gateway rests on; empty when the input states it (a CloudFormation reference), and
    the computed read of a Terraform plan otherwise, which makes it conditional.

    ``undecided`` says that the input does not settle which gateway the target belongs
    to, so it may be this one: the property that names the gateway is a parameter, a
    value a condition of the template decides, or something that cannot be read as one
    identifier. That is reach of unknown certainty: listed, and never a path.
    """

    address: str
    assumptions: tuple[PathAssumption, ...] = ()
    undecided: bool = False


def _dialect(graph: AccessScope) -> tc_facts.Dialect:
    template = graph.format_type == "cloudformation"
    return tc_facts.Dialect.CLOUDFORMATION if template else tc_facts.Dialect.TERRAFORM


def _reading_paths(fact: str, kind: model.Kind, graph: AccessScope) -> tuple[str, ...]:
    """The properties a fact of a kind is read from, in the dialect of a graph."""
    return tuple(
        reading.path for reading in tc_facts.fact(fact).derivation(kind).of(_dialect(graph))
    )


# The facts by which an AgentCore resource names one other resource: the role it runs
# as, the gateway of a target, the resource a policy is attached to
# (``tc_facts.FactType.REFERENCE``)
_ONE_REFERENCE: Final = tuple(
    fact for fact in tc_facts.FACTS if fact.type is tc_facts.FactType.REFERENCE
)


def _raw(properties: object, path: str) -> object:
    """The value at a dotted path of the raw properties; None where it is not a mapping."""
    value = properties
    for key in path.split("."):
        if not isinstance(value, Mapping):
            return None
        value = value.get(key)
    return value


def _held(value: ir.Value | None, raw: object) -> str:
    """What a property that takes one reference holds instead of one; empty when it is one."""
    if isinstance(raw, bool):
        return "a boolean"
    if isinstance(raw, (int, float)):
        return "a number"
    stack: list[ir.Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, ir.ListValue):
            return "a list"
        if isinstance(current, ir.MapValue):
            return "a mapping"
        if isinstance(current, ir.Choice):
            stack.extend(current.options)
    return ""


def misread_references(node: ScopeNode, graph: AccessScope) -> tuple[tuple[str, str], ...]:
    """The properties of a node that name one resource and hold a value of another type.

    Each as the property, as the dialect writes it, and what it holds: a list, a
    mapping, a number or a boolean where the ARN or the id of one resource belongs, also
    in one branch of a condition of the template. That is a ``RoleArn`` given as a
    list, or a ``GatewayIdentifier`` given as a number: the input holds the property
    and it cannot be read as what it is, which no scan of the same input can settle
    otherwise. The properties are those the normalizer reads the reference facts from
    (``tc_facts.FactType.REFERENCE``), so every one of them is covered, now and when a
    fact is added. A property that is not set, text, a reference and a parameter are
    no such thing.
    """
    kind = kind_of(node)
    if kind is None:
        return ()
    try:
        typed = model.Kind(kind)
    except ValueError:
        return ()
    dialect = _dialect(graph)
    found: dict[str, str] = {}
    for fact in _ONE_REFERENCE:
        if typed not in fact.kinds:
            continue
        for reading in fact.derivation(typed).of(dialect):
            held = _held(node.attribute(reading.path), _raw(node.properties, reading.path))
            if held:
                found.setdefault(reading.path, held)
    return tuple(sorted(found.items()))


def stated_identity(node: ScopeNode) -> frozenset[str]:
    """The texts the input states for what identifies a node: its ARN, its id, its name.

    A plan over infrastructure that is deployed already states them; a plan that
    creates the node, and a template, state at most the name. A property of another
    resource that holds one of these texts names this node, exactly as a reference to
    the attribute does: the text of an ARN or an id that AWS made is the text of no
    other resource.
    """
    names: list[str] = list(_name_properties_of_either_dialect(node.resource_type))
    row = identity.plan_identity(node.resource_type)
    if row is not None:
        names.extend(name for name, _ in row.attributes)
    found: set[str] = set()
    for name in dict.fromkeys(names):
        value = node.attribute((name,))
        text = value.text if isinstance(value, ir.Scalar) else None
        if text:
            found.add(text)
    return frozenset(found)


def _names(
    node: ScopeNode, paths: Sequence[str], named: ScopeNode, graph: AccessScope
) -> ForwardedTo | None:
    """How surely the property of a node that names another node is the node ``named``.

    The fact holds the address the normalizer read; whether the value is that node for
    certain is what the resolved value says:

    - a CloudFormation reference to the node is the node;
    - a Terraform value that is unknown at plan time only reads the node, which is an
      assumption (``ConvertedValue.assumptions``);
    - text is the node when it is what the input states for the node's id, ARN or name
      (``stated_identity``): a plan over a gateway that is deployed already knows the
      id of the gateway, and a target that reads it holds that text and no reference.

    None when no property of ``paths`` holds one value that stands for that node.
    """
    for path in paths:
        value = node.attribute(tuple(path.split(".")))
        if not isinstance(value, ir.Scalar):
            continue
        converted = iam_roles.policy_value(value, graph, ValuePosition.OTHER)
        if len(converted.value.segments) != 1:
            continue
        segment = converted.value.segments[0]
        if isinstance(segment, Known):
            if segment.text in stated_identity(named):
                return ForwardedTo(node.id)
            continue
        referred = iam_roles.split_node_reference(segment.ref)
        if referred is None or referred[0] != named.id:
            continue
        return ForwardedTo(node.id, converted.assumptions)
    return None


def _names_another(
    node: ScopeNode, paths: Sequence[str], named: ScopeNode, graph: AccessScope
) -> bool:
    """Whether the property of a node that names a gateway names another one for certain.

    A reference the input states to another node is that node. Text that is known and
    is none of what the input states for ``named`` names another gateway only where the
    input states the identifier of ``named`` itself, as a plan over a gateway that is
    deployed already does: identifiers are unique. A gateway the input creates has no
    identifier yet, so text proves nothing about it.
    """
    row = identity.plan_identity(named.resource_type)
    listed = row.attributes if row is not None else ()
    stated = False
    for name, canonical in listed:
        if canonical in (iam_roles.ID, iam_roles.ARN):
            value = named.attribute((name,))
            stated = stated or bool(value.text if isinstance(value, ir.Scalar) else None)
    known = stated_identity(named)
    for path in paths:
        value = node.attribute(tuple(path.split(".")))
        if not isinstance(value, ir.Scalar):
            continue
        if value.text is not None:
            if stated and value.text and value.text not in known:
                return True
            continue
        converted = iam_roles.policy_value(value, graph, ValuePosition.OTHER)
        if len(converted.value.segments) != 1 or converted.assumptions:
            continue
        segment = converted.value.segments[0]
        referred = (
            None if isinstance(segment, Known) else iam_roles.split_node_reference(segment.ref)
        )
        if referred is not None and referred[0] != named.id:
            return True
    return False


def open_gateway_targets(graph: AccessScope, gateway: str) -> tuple[ForwardedTo, ...]:
    """The targets of a gateway, sorted by address: every target whose gateway it is or may be.

    A target names its gateway in the fact ``gateway``. One whose fact names another
    gateway is not listed. One whose gateway the input does not settle is listed as
    ``undecided``: its fact names no gateway (a parameter, text that is the identifier
    of no gateway of the input, a value that cannot be read as an identifier), or names
    this gateway through a value that does not stand for it for certain (one branch of
    a condition of the template). It may be forwarded to, which is unknown reach: the
    analysis lists it and reports no path, and never drops it. The one thing that
    rules such a target out is known text where the input states the identifier of the
    gateway and the text is another (``_names_another``).
    """
    entry = graph.nodes.get(gateway)
    if entry is None:
        return ()
    paths = _reading_paths(GATEWAY, model.Kind.GATEWAY_TARGET, graph)
    found: list[ForwardedTo] = []
    for _, node in sorted(graph.nodes.items()):
        if kind_of(node) != GATEWAY_TARGET:
            continue
        fact = stated_address(facts_of(node).get(GATEWAY))
        if fact is not None and fact != gateway and fact in graph.nodes:
            continue
        named = _names(node, paths, entry, graph) if fact == gateway else None
        if named is not None:
            found.append(named)
        elif not _names_another(node, paths, entry, graph):
            found.append(ForwardedTo(node.id, undecided=True))
    return tuple(found)


# -- Resource policies -------------------------------------------------------------------------

_RUNTIME_ENDPOINT: Final = model.Kind.RUNTIME_ENDPOINT.value
# The kinds that carry the resource policy of an AgentCore resource; one on an endpoint
# governs its runtime (fact aws.resource-policy.supported-resources)
_AGENTCORE_CARRIERS: Final = frozenset({RUNTIME, GATEWAY, model.Kind.MEMORY.value})


@dataclass(frozen=True)
class AttachedPolicies:
    """The resource policies of a graph, by the node each is or may be attached to.

    ``by_target`` holds, by node address, the policies attached to the node for
    certain: to the node itself, and for a runtime also to one of its endpoints.
    ``maybe`` holds those that may be attached to it and may not: a policy whose
    attachment the input does not settle may be attached to any node of its service
    that can carry one, and one that the input creates only under a condition may be
    absent. ``pin_operators`` and ``pin_key`` describe the one Deny with a condition
    that is read (``access_iam.CallerPin``). ``unreadable`` are the labels of the
    policies whose document the input states and that could not be read
    (``RolePolicy.stated``): a hop that is conditional on one of them leaves the role
    that takes it not evaluated in full.
    """

    by_target: Mapping[str, tuple[RolePolicy, ...]]
    maybe: Mapping[str, tuple[MaybeAttached, ...]] = MappingProxyType({})
    pin_operators: tuple[str, ...] = ()
    pin_key: str = ""
    unreadable: frozenset[str] = frozenset()

    def of(self, address: str) -> tuple[RolePolicy, ...]:
        return self.by_target.get(address, ())

    def maybe_on(self, address: str) -> tuple[MaybeAttached, ...]:
        return self.maybe.get(address, ())

    def unreadable_on(self, address: str) -> tuple[RolePolicy, ...]:
        """The policies on a node, or maybe on it, that the input states unreadably."""
        maybe = tuple(found.policy for found in self.maybe_on(address))
        return tuple(
            policy for policy in (*self.of(address), *maybe) if policy.label in self.unreadable
        )


@dataclass(frozen=True)
class MaybeAttached:
    """A resource policy that may be attached to a node, and why it may not be.

    ``why`` is what a hop that the policy would take away rests on: that the policy is
    not attached to the node after all.
    """

    policy: RolePolicy
    why: PathAssumption


def _unattached(policy: RolePolicy) -> PathAssumption:
    return PathAssumption(
        AssumptionKind.LIMITED_BY,
        policy.label,
        "The input does not settle what this resource policy is attached to; it would "
        "deny the request if it is attached to the target.",
    )


def _absent(policy: RolePolicy, holder: ScopeNode) -> PathAssumption:
    return PathAssumption(
        AssumptionKind.LIMITED_BY,
        policy.label,
        f"{why_it_may_not_exist(holder)}; the resource policy would deny the request where it is.",
    )


class _Attachments:
    """The resource policies of a graph as they are found, for ``AttachedPolicies``."""

    def __init__(self) -> None:
        self.certain: dict[str, list[RolePolicy]] = {}
        self.maybe: dict[str, list[MaybeAttached]] = {}
        self.unreadable: set[str] = set()

    def add(
        self,
        policy: RolePolicy,
        holder: ScopeNode,
        certain: Sequence[str],
        maybe: Sequence[str],
    ) -> None:
        """A policy held by ``holder``, attached to ``certain`` and maybe to ``maybe``."""
        if policy.stated:
            self.unreadable.add(policy.label)
        if holder.existence is not ir.Certainty.DEFINITE:
            # The policy is there only where its holder exists (``why_it_may_not_exist``)
            absent = MaybeAttached(policy, _absent(policy, holder))
            for address in (*certain, *maybe):
                self.maybe.setdefault(address, []).append(absent)
            return
        for address in certain:
            self.certain.setdefault(address, []).append(policy)
        for address in maybe:
            self.maybe.setdefault(address, []).append(MaybeAttached(policy, _unattached(policy)))

    def result(self) -> AttachedPolicies:
        pin = capabilities.RESOURCE_POLICY
        return AttachedPolicies(
            {key: tuple(found) for key, found in self.certain.items()},
            MappingProxyType({key: tuple(found) for key, found in self.maybe.items()}),
            pin.caller_pin_operators,
            pin.caller_pin_key,
            frozenset(self.unreadable),
        )


def _agentcore_policies(graph: AccessScope, found: _Attachments) -> None:
    """The resource policies of AgentCore resources (``capabilities.RESOURCE_POLICY``).

    What each is attached to is the reference fact ``attached_by``: a policy on an
    endpoint governs the calls that go to its runtime through it. One whose fact names
    no node may be attached to every node that can carry one.
    """
    described = capabilities.RESOURCE_POLICY
    dialect = _dialect(graph).value
    paths = [path for written, _, path in described.document if written == dialect]
    if not paths:
        return
    nodes = graph.nodes
    carriers = [
        address for address, node in sorted(nodes.items()) if kind_of(node) in _AGENTCORE_CARRIERS
    ]
    for _, node in sorted(nodes.items()):
        if kind_of(node) != described.kind.value:
            continue
        policy = iam_assembly.read_policy(node, tuple(paths[0].split(".")), graph)
        attached = stated_address(facts_of(node).get(described.attached_by))
        target = nodes.get(attached) if attached is not None else None
        if target is not None and kind_of(target) == _RUNTIME_ENDPOINT:
            runtime = stated_address(facts_of(target).get(RUNTIME))
            target = nodes.get(runtime) if runtime is not None else None
        if target is None:
            found.add(policy, node, (), carriers)
        else:
            found.add(policy, node, (target.id,), ())


def _holder_type(holder: capabilities.PolicyHolder) -> str:
    """The resource type a node that holds a policy of ``holder`` carries."""
    if holder.dialect == tc_facts.Dialect.CLOUDFORMATION.value:
        return template_type(holder.type_name)
    return holder.type_name


def _target_type(target: capabilities.Target, dialect: str) -> str:
    """The resource type a node of a catalog target carries in a dialect."""
    if dialect == tc_facts.Dialect.CLOUDFORMATION.value:
        return template_type(target.cloudformation_type)
    return target.terraform_type


@dataclass(frozen=True)
class NamedBy:
    """How AWS accepts the target of a standalone resource policy in the property that names it.

    ``names``: the target's name; ``arns``: its complete ARN; ``arn_parts``: a part of
    its complete ARN, from the start (Secrets Manager finds a secret from part of its
    ARN). ``resource_type`` is the IAM resource type of the target, as ``service:name``,
    whose ARN format of the service reference says where an ARN holds the target's id;
    ``suffix`` is the length of what AWS adds to the name to make that id (the hyphen
    and six characters of a secret), 0 where the id is the name. ``fact`` is the
    registry fact that records the spellings, with AWS's sentence.
    ``name_properties`` are the properties of the target, in a template and in a plan,
    that state its name where the identity table names none (a secret's ``Ref`` is its
    ARN).
    """

    resource_type: str
    fact: str
    names: bool = False
    arns: bool = False
    arn_parts: bool = False
    suffix: int = 0
    name_properties: tuple[str, ...] = ()


_SECRET_ID = NamedBy(
    "secretsmanager:Secret",
    "aws.resource-policy.secret-id-spellings",
    names=True,
    arns=True,
    arn_parts=True,
    suffix=7,
    name_properties=("Name", "name"),
)
_BUCKET_NAME = NamedBy("s3:bucket", "aws.resource-policy.bucket-policy-bucket-name", names=True)

NAMED_BY: Final[Mapping[tuple[str, str], NamedBy]] = MappingProxyType(
    {
        ("aws_s3_bucket_policy", "Bucket"): _BUCKET_NAME,
        ("aws_s3_bucket_policy", "bucket"): _BUCKET_NAME,
        ("aws_secretsmanager_resource_policy", "SecretId"): _SECRET_ID,
        ("aws_secretsmanager_secret_policy", "secret_arn"): _SECRET_ID,
        ("aws_ecr_repository_policy", "repository"): NamedBy(
            "ecr:repository", "aws.resource-policy.repository-policy-name", names=True
        ),
        ("aws_dynamodb_resource_policy", "resource_arn"): NamedBy(
            "dynamodb:table", "aws.resource-policy.dynamodb-resource-arn", arns=True
        ),
    }
)
"""For each standalone resource policy of ``capabilities.SERVICE_POLICIES``, by the type
of the node that holds it and the property that names its target: how AWS accepts that
target there (``_is_another``). A Terraform resource is held to the API parameter it
sets. A kind that is missing here is decided by what an ARN is alone."""

_ARN_PART = re.compile(r"\$\{([A-Za-z]+)\}")


def _arn_pieces(resource_type: str) -> list[str] | None:
    """The ARN format of a resource type, split: text, a variable's name, text, and so on."""
    try:
        return _ARN_PART.split(arn_format_of(resource_type))
    except LookupError:
        return None


@functools.cache
def _arn_shape(resource_type: str) -> re.Pattern[str] | None:
    """The ARN format of a resource type as a pattern whose last group is the id."""
    pieces = _arn_pieces(resource_type)
    if pieces is None:
        return None
    pattern = ""
    for index, piece in enumerate(pieces):
        if index % 2 == 0:
            pattern += re.escape(piece)
        else:
            pattern += "(.+)" if index == len(pieces) - 2 else "([^:]*)"
    return re.compile(pattern)


def _begins_an_arn_of(text: str, resource_type: str) -> bool:
    """Whether text is the start of some ARN of the resource type (and so may be a part)."""
    pieces = _arn_pieces(resource_type)
    if pieces is None:
        return True
    at = 0
    for index, piece in enumerate(pieces):
        if index % 2 == 0:
            length = min(len(piece), len(text) - at)
            if text[at : at + length] != piece[:length]:
                return False
            at += length
            if at == len(text):
                return True
        elif index == len(pieces) - 2:
            return True
        else:
            # A partition, Region or account: up to the next colon
            colon = text.find(":", at)
            if colon < 0:
                return True
            at = colon
    return at == len(text)


def _made_from(held: str, name: str, named_by: NamedBy) -> bool:
    """Whether the id an ARN holds is that of a resource of this name, complete."""
    if not named_by.suffix:
        return held == name
    return (
        len(held) == len(name) + named_by.suffix
        and held.startswith(name)
        and held[len(name)] == "-"
    )


def _part_of(held: str, name: str, named_by: NamedBy) -> bool:
    """Whether the id an ARN holds may be the start of the id of a resource of this name."""
    if name.startswith(held):
        return True
    return (
        held.startswith(name)
        and len(held) <= len(name) + named_by.suffix
        and (len(held) == len(name) or held[len(name)] == "-")
    )


def _could_be(text: str, named_by: NamedBy, names: set[str], arns: set[str]) -> bool:
    """Whether known text may be a spelling of a resource that AWS accepts in the property.

    ``names`` and ``arns`` are what the input states for the resource; each is empty
    where it states none, and then any text of an accepted form may be one.
    """
    if not text.startswith("arn:"):
        return named_by.names and (not names or text in names)
    shape = _arn_shape(named_by.resource_type)
    matched = shape.fullmatch(text) if shape is not None else None
    held = matched.group(matched.lastindex or 0) if matched is not None else None
    if not (named_by.arns or named_by.arn_parts):
        # The property takes a name: an ARN is no spelling AWS accepts there. One whose
        # id is the resource's name may all the same be turned into the name on its way
        # to AWS (by the Terraform provider), which no page of AWS settles
        return held is not None and (not names or held in names)
    if arns:
        if text in arns:
            return named_by.arns
        return named_by.arn_parts and any(arn.startswith(text) for arn in arns)
    if held is None:
        return named_by.arn_parts and _begins_an_arn_of(text, named_by.resource_type)
    if not names:
        return True
    return any(
        (named_by.arns and _made_from(held, name, named_by))
        or (named_by.arn_parts and _part_of(held, name, named_by))
        for name in names
    )


def _arn_head(text: str) -> tuple[str, ...]:
    """The partition, service, region and account of an ARN."""
    return tuple(text.split(":", 5)[1:5])


def _is_another(node: ScopeNode, path: str, candidate: ScopeNode, graph: AccessScope) -> bool:
    """Whether the property of a policy that names its target names another node for certain.

    A reference to another node of the input is that node. Known text is another
    resource only where it cannot be any spelling of the candidate that AWS accepts in
    that property (``NAMED_BY``, a fact each): a name, a complete ARN or, for a secret,
    a part of its ARN, compared with the name and the ARN the input states for the
    candidate. Where the input states neither, text of an accepted form may name it. For
    a kind whose spellings are not recorded, only an ARN in another partition, service,
    region or account than the ARN the input states for the candidate is another
    resource. Anything else (a parameter, an import, a pattern) may name the candidate.
    """
    value = node.attribute(tuple(path.split(".")))
    if not isinstance(value, ir.Scalar):
        return False
    converted = iam_roles.policy_value(value, graph, ValuePosition.OTHER)
    if len(converted.value.segments) != 1:
        return False
    segment = converted.value.segments[0]
    if not isinstance(segment, Known):
        referred = iam_roles.split_node_reference(segment.ref)
        return referred is not None and referred[0] != candidate.id and referred[0] in graph.nodes
    text = segment.text
    if not text or "*" in text or "?" in text:
        return False
    named_by = NAMED_BY.get((node.resource_type, path))
    properties = (
        *_name_properties_of_either_dialect(candidate.resource_type),
        *(named_by.name_properties if named_by is not None else ()),
    )
    names: set[str] = set()
    for name in properties:
        stated = candidate.attribute((name,))
        if isinstance(stated, ir.Scalar) and stated.text:
            names.add(stated.text)
    row = identity.plan_identity(candidate.resource_type)
    arns = {
        found.text
        for name, canonical in (row.attributes if row is not None else ())
        if canonical == iam_roles.ARN
        for found in (candidate.attribute((name,)),)
        if isinstance(found, ir.Scalar) and found.text
    }
    if named_by is None:
        return (
            text.startswith("arn:")
            and bool(arns)
            and all(_arn_head(text) != _arn_head(arn) for arn in arns)
        )
    return not _could_be(text, named_by, names, arns)


def _holds_no_policy(node: ScopeNode, value: ir.Value | None) -> bool:
    """Whether the policy property of a target shows that the target has no policy there.

    Only a position the input shows to be empty is no policy: it is not set, or it is
    empty text, or it is the value the provider computes in a plan that creates the
    resource and whose configuration does not assign it (``UnknownReason.COMPUTED``, on
    a node whose ARN and id are not known yet). A resource the
    plan creates has no policy at that place but what the input attaches, which is read
    where the input writes it. Every other value that is not known text is a policy
    that may deny: a value the configuration assigns and the plan leaves unknown, a
    parameter of a template, a value the collector did not collect, and the computed
    value of a resource that exists already (its ARN or id is known), which is the
    policy the resource has, written by something the input does not show, the way the
    role assembly reads the computed policies of a role that exists already.
    """
    if value is None:
        return True
    if not isinstance(value, ir.Scalar):
        return False
    if value.text == "":
        return True
    computed = bool(value.segments) and all(
        isinstance(segment, ir.Unknown) and segment.reason is ir.UnknownReason.COMPUTED
        for segment in value.segments
    )
    return computed and not _exists_already(node)


def _exists_already(node: ScopeNode) -> bool:
    """Whether the input states the ARN or the id of a node as text (``identifier_values_of``):
    a resource that exists, such as one of a plan over deployed infrastructure."""
    return any(
        isinstance(value, ir.Scalar) and bool(value.text) for _, value in identifier_values_of(node)
    )


def _service_policies(graph: AccessScope, found: _Attachments) -> None:
    """The resource policies of the other services (``capabilities.SERVICE_POLICIES``).

    A policy written on the target itself is attached to it. One written as a resource
    of its own is attached to the node its ``names_target`` property names, the way a
    gateway target names its gateway (``_names``); where that property may name
    several nodes of the service, or none the input settles, it may be attached to
    each of them. One that names a resource outside the input is outside what a scan
    sees.
    """
    dialect = _dialect(graph).value
    nodes = graph.nodes
    for described in capabilities.SERVICE_POLICIES:
        target_types = {_target_type(target, dialect) for target in described.targets}
        carriers = [node for _, node in sorted(nodes.items()) if node.resource_type in target_types]
        if not carriers:
            continue
        for holder in described.holders:
            if holder.dialect != dialect:
                continue
            held_by = _holder_type(holder)
            attribute = tuple(holder.document.split("."))
            for _, node in sorted(nodes.items()):
                if node.resource_type != held_by:
                    continue
                if not holder.names_target:
                    if _holds_no_policy(node, node.attribute(attribute)):
                        continue
                    policy = iam_assembly.read_policy(node, attribute, graph)
                    found.add(policy, node, (node.id,), ())
                    continue
                policy = iam_assembly.read_policy(node, attribute, graph)
                certain: list[str] = []
                maybe: list[str] = []
                for carrier in carriers:
                    if _names(node, (holder.names_target,), carrier, graph) is not None:
                        certain.append(carrier.id)
                    elif not _is_another(node, holder.names_target, carrier, graph):
                        maybe.append(carrier.id)
                if len(certain) > 1:
                    # One policy is attached to one resource: the input does not say which
                    certain, maybe = [], [*certain, *maybe]
                elif certain:
                    maybe = []
                found.add(policy, node, certain, maybe)


def resource_policies(graph: AccessScope) -> AttachedPolicies:
    """Read every resource policy of a graph, with what it is or may be attached to.

    Where a resource policy is, which fact or property says what it is attached to,
    which property holds its document and what a caller pin looks like is what the
    capability catalog says (``capabilities.RESOURCE_POLICY`` for AgentCore resources,
    ``capabilities.SERVICE_POLICIES`` for the others). The document is read as the role
    assembly reads every policy document (``threatcode.iam.assembly.read_policy``): one
    that cannot be read is opaque, never one that says nothing, and says whether the
    input holds it. A policy on a resource the input does not hold, or one the service
    attaches by default, is not in the input and is not guessed.
    """
    found = _Attachments()
    _agentcore_policies(graph, found)
    _service_policies(graph, found)
    return found.result()


# -- What an entry's own configuration names by text ------------------------------------------

# The AgentCore kinds whose id AWS makes from the name the input states (the name, a
# hyphen and ten characters), so that the name is what their ARN is built from. Each
# with the property that states the name in a template and in a plan.
NAMED_ID_PROPERTIES: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        model.Kind.MEMORY.value: ("Name", "name"),
        model.Kind.CODE_INTERPRETER.value: ("Name", "name"),
        model.Kind.BROWSER.value: ("Name", "name"),
    }
)


# The AgentCore kinds whose ARN ends in the name the input states, as it stands: AWS adds
# nothing to it (the vendored service reference: ``.../oauth2credentialprovider/${Name}``),
# so that the name is what their ARN is built from. Each with the property that states the
# name in a template and in a plan. A credential provider's ``Ref`` is its ARN, so the
# identity table names no property of its name (``_name_properties``); an agent names its
# provider by that name when it asks the token vault for a credential
# (tests/test_agentcore/test_access_own_references.py holds the table to the vendored data)
NAMED_ARN_PROPERTIES: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        model.Kind.OAUTH2_CREDENTIAL_PROVIDER.value: ("Name", "name"),
        model.Kind.API_KEY_CREDENTIAL_PROVIDER.value: ("Name", "name"),
    }
)


def _suffixed_name_properties(resource_type: str) -> tuple[str, str] | None:
    """The properties, in a template and in a plan, that state the name of a resource whose
    id AWS makes from that name, a hyphen and characters it adds (``_SUFFIXED``: a
    secret's ``Name`` and ``name``), so that the name is what its ARN is built from;
    None for every other type."""
    row = identity.template_identity(resource_type) or identity.plan_identity(resource_type)
    return _SUFFIXED.get(row.iam_resource) if row is not None else None


def _in_dialect(properties: tuple[str, str], dialect: tc_facts.Dialect) -> str:
    """The one of a property's two spellings, (template, plan), that a dialect writes."""
    template, plan = properties
    return template if dialect is tc_facts.Dialect.CLOUDFORMATION else plan


def name_values_of(node: ScopeNode, graph: AccessScope) -> tuple[ir.Value | None, ...] | None:
    """The values of the properties that state the name the ARN of a node is built from.

    The name property of the identity table (``_name_properties``: ``RepositoryName``,
    ``BucketName``, ``FunctionName``); for an AgentCore kind whose id AWS makes from the
    name, the property ``NAMED_ID_PROPERTIES`` gives, and for one whose ARN ends in the
    name, a credential provider, the property ``NAMED_ARN_PROPERTIES`` gives; and for a
    secret, whose ARN AWS builds from its name, a hyphen and six characters, the name
    ``_SUFFIXED`` gives. In
    that order, each as the input holds it: None for one that is not set, a value with
    unknown parts for one the input does not state all of. None, instead of a tuple, for
    a node of a kind that has no such property.

    Each property is read as the dialect of ``graph`` spells it (``_dialect``), and only
    so: on a snapshot, open beyond what the converter wrote, the template's spelling
    would read as not collected and stand for the name in what is said about it.

    The vendored CloudFormation schema of a secret gives its ``Name`` no pattern, so
    nothing rules out what text a secret's name is (``name_pattern``).
    """
    dialect = _dialect(graph)
    names = list(_name_properties(node.resource_type, dialect))
    kind = kind_of(node)
    if kind is not None:
        for table in (NAMED_ID_PROPERTIES, NAMED_ARN_PROPERTIES):
            properties = table.get(kind)
            if properties is not None:
                names.append(_in_dialect(properties, dialect))
    suffixed = _suffixed_name_properties(node.resource_type)
    if suffixed is not None:
        names.append(_in_dialect(suffixed, dialect))
    if not names:
        return None
    return tuple(node.attribute((name,)) for name in dict.fromkeys(names))


def stated_name_of(node: ScopeNode, graph: AccessScope) -> str | None:
    """The name the ARN of a node is built from, where the input states all of it as text.

    The first of ``name_values_of`` that is text. None for a name that is not stated,
    or not all of it as text.
    """
    for value in name_values_of(node, graph) or ():
        text = value.text if isinstance(value, ir.Scalar) else None
        if text:
            return text
    return None


def _rows_of_kind(kind: str) -> tuple[identity.Identity, ...]:
    """The rows of the identity table for a kind: the ``kind`` fact of an AgentCore
    resource, or the ThreatCode resource type of anything else."""
    found: list[identity.Identity] = []
    for row in identity.IDENTITIES:
        agentcore = model.kind_of_cloudformation_type(row.cloudformation)
        if agentcore is not None and agentcore is not model.Kind.OTHER:
            if agentcore.value == kind:
                found.append(row)
        elif kind and kind in (row.terraform, *row.template_types):
            found.append(row)
    return tuple(found)


@functools.cache
def name_pattern(kind: str) -> str | None:
    """The pattern the vendored CloudFormation schema gives the name of a kind.

    The name is the property ``name_values_of`` reads first in a template: the one of
    ``NAMED_ID_PROPERTIES`` for an AgentCore kind whose id AWS makes from its name, or of
    ``NAMED_ARN_PROPERTIES`` for one whose ARN ends in it, and otherwise the one property
    ``Ref`` returns, for a type whose ``Ref`` is its name. Of the vendored schemas, the
    memory's ``Name``, the ``Name`` of either credential provider and the repository's
    ``RepositoryName`` give one; a custom code interpreter's and a custom browser's
    name, a secret's, a function's, a bucket's and a table's do not. None when the
    schema gives none, no vendored schema declares the type, or two rows of the kind
    give different ones: nothing is then known about the form of a name.
    """
    found: set[str | None] = set()
    for row in _rows_of_kind(kind):
        if not snapshots.has_resource_type(row.cloudformation):
            found.add(None)
            continue
        named = NAMED_ID_PROPERTIES.get(kind) or NAMED_ARN_PROPERTIES.get(kind)
        if named is not None:
            properties: tuple[str, ...] = (named[0],)
        elif row.ref == iam_roles.NAME:
            try:
                properties = snapshots.ref_returns(row.cloudformation)
            except snapshots.SnapshotError:
                properties = ()
        else:
            properties = ()
        if len(properties) != 1:
            found.add(None)
            continue
        try:
            info = snapshots.property_info(row.cloudformation, properties[0])
        except snapshots.SnapshotError:
            info = None
        found.add(info.pattern if info is not None else None)
    if len(found) != 1:
        return None
    return found.pop()


@functools.cache
def _name_admits(kind: str, char: str) -> bool:
    pattern = name_pattern(kind)
    return pattern is None or pattern_admits(pattern, char)


def name_could_be_text(kind: str, text: str) -> bool:
    """Whether a name of a kind could, by its form alone, be ``text``.

    False only where the kind's vendored name pattern (``name_pattern``) is proven not
    to admit a character the text holds (``pattern_admits``): a memory's name holds no
    ``-``, and its id always does, so no memory's name is another memory's id. True
    wherever no pattern is at hand, and for every character the reading of the pattern
    cannot rule out. The text is never matched against the pattern as a regular
    expression: each distinct character is looked up once, so the cost is linear in
    the length of the text, whatever the pattern.
    """
    return all(_name_admits(kind, char) for char in dict.fromkeys(text))


IDENTIFIERS: Final = (identity.ARN, identity.ID)
"""The two identifiers besides its name that a value can name a node by."""


def identifier_values_of(node: ScopeNode) -> tuple[tuple[str, ir.Value | None], ...]:
    """The values of the attributes that state a node's ARN or id, with which each is.

    The attributes are those the identity table lists for a plan
    (``identity.plan_identity``) as the canonical ARN or id of the type, each as the
    input holds it: None for one that is not set, a value with unknown parts for one the
    input does not state all of. A plan that creates a resource knows neither; a plan
    over deployed infrastructure, such as a converted snapshot, states both as text.
    Empty for a node of a type the table does not list for a plan, which is every node
    of a template: a template states no id or ARN as text.
    """
    row = identity.plan_identity(node.resource_type)
    if row is None:
        return ()
    return tuple(
        (canonical, node.attribute((name,)))
        for name, canonical in row.attributes
        if canonical in IDENTIFIERS
    )


@dataclass(frozen=True)
class EntryConfiguration:
    """Where an entry kind states, in one dialect, the two things that can name its own.

    ``environment`` is the path of the map of environment variables the entry passes to
    its code; ``container_uri`` the path of the URI of the image it runs, through the
    property that states its artifact (in Terraform each block is a list of one, in a
    plan and in a configuration alike). Both are exact paths: no other property of the
    entry counts, whatever its name.
    """

    environment: tuple[str, ...]
    container_uri: tuple[str, ...]


# The entry kinds that state environment variables or a container image, with the
# exact paths: from the vendored CloudFormation schemas, and from the provider's
# Terraform arguments (``tf.runtime.arguments``), which follow the same names. A
# gateway, the third kind of entry, states neither.
ENTRY_CONFIGURATION: Final[Mapping[str, Mapping[tc_facts.Dialect, EntryConfiguration]]] = (
    MappingProxyType(
        {
            model.Kind.RUNTIME.value: MappingProxyType(
                {
                    tc_facts.Dialect.CLOUDFORMATION: EntryConfiguration(
                        ("EnvironmentVariables",),
                        ("AgentRuntimeArtifact", "ContainerConfiguration", "ContainerUri"),
                    ),
                    tc_facts.Dialect.TERRAFORM: EntryConfiguration(
                        ("environment_variables",),
                        (
                            "agent_runtime_artifact",
                            "0",
                            "container_configuration",
                            "0",
                            "container_uri",
                        ),
                    ),
                }
            ),
            model.Kind.HARNESS.value: MappingProxyType(
                {
                    tc_facts.Dialect.CLOUDFORMATION: EntryConfiguration(
                        ("EnvironmentVariables",),
                        ("EnvironmentArtifact", "ContainerConfiguration", "ContainerUri"),
                    ),
                    tc_facts.Dialect.TERRAFORM: EntryConfiguration(
                        ("environment_variables",),
                        (
                            "environment_artifact",
                            "0",
                            "container_configuration",
                            "0",
                            "container_uri",
                        ),
                    ),
                }
            ),
        }
    )
)


def entry_configuration(node: ScopeNode, graph: AccessScope) -> EntryConfiguration | None:
    """Where an entry states what can name its own, in the dialect of the graph; None for
    a node of a kind that is no entry (``ENTRY_CONFIGURATION``)."""
    return _entry_configuration(node, graph)


def _entry_configuration(node: ScopeNode, graph: AccessScope) -> EntryConfiguration | None:
    kind = kind_of(node)
    by_dialect = ENTRY_CONFIGURATION.get(kind) if kind is not None else None
    return by_dialect.get(_dialect(graph)) if by_dialect is not None else None


# A value that names no resource, whatever the input holds: a switch or an empty
# setting (compared in lower case), a number (``_NUMBER``), and a value over the length
# cap of the matcher, as no AWS resource name is that long
NEVER_A_NAME: Final = frozenset({"true", "false", "yes", "no", "on", "off", "null", "none"})
_NUMBER: Final = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def can_name_a_resource(text: str) -> bool:
    """Whether a literal value may be the name of a resource: not empty, no number, none
    of the words of ``NEVER_A_NAME`` in any letter case, and not longer than
    ``MAX_PATTERN_LENGTH`` characters, longer than any AWS resource name."""
    if len(text) > MAX_PATTERN_LENGTH:
        return False
    if not text.strip() or _NUMBER.fullmatch(text.strip()):
        return False
    return text.strip().lower() not in NEVER_A_NAME


class StatedValues(Protocol):
    """What the resources of an input state, as the Region rule asks it
    (``access.StatedNames``)."""

    @property
    def deployment(self) -> Deployment:
        """Where the input is deployed (``access_regions.Deployment``)."""
        ...

    def states_text(self, text: str) -> bool:
        """Whether a resource of the input states ``text`` as its name, id or ARN."""
        ...

    def states_form(self, form: PolicyValue) -> bool:
        """Whether the name of a resource of the input has the form of a value whose text
        the input does not state (``reference_form``)."""
        ...


def taken_to_be_a_region(text: str, stated: StatedValues) -> bool:
    """The Region rule for a literal value of an entry: whether it is taken to be a Region,
    and so to name nothing and leave no resource of undetermined owner.

    It is where the value is, as a whole, a Region code of the partition the input is
    deployed to (``Deployment.is_region``) and no resource of the input states that
    text as its name, id or ARN. The rule only removes doubt, never a match: a value
    that a resource states is compared as any other (``access.StatedNames.matched_with``,
    which never asks this), and names that resource where nothing rivals it. So
    ``us-east-1`` beside a bucket whose name AWS makes is taken to be the Region, beside
    a bucket named ``us-east-1`` it names that bucket, and ``us-east-1-data`` is never
    taken to be one.
    """
    return stated.deployment.is_region(text) and not stated.states_text(text)


# The two pseudo parameters whose value, as a whole, is taken to name nothing where no
# resource's name is the same pseudo parameter: a Region code and an account id
_REGION_OR_ACCOUNT: Final = frozenset({"AWS::AccountId", "AWS::Region"})


def _whole_region_or_account(value: ir.Scalar) -> bool:
    """Whether a value is, as a whole, ``${AWS::Region}`` or ``${AWS::AccountId}``."""
    return (
        len(value.segments) == 1
        and isinstance(value.segments[0], ir.PseudoParameter)
        and value.segments[0].name in _REGION_OR_ACCOUNT
    )


def reference_form(value: ir.Value | None, graph: AccessScope) -> PolicyValue | None:
    """The form of a value that is the same text wherever the same form stands, though the
    input does not state all of it; None for every other value.

    Such a value is one leaf, outside an option of ``Fn::If``, made of text and at least
    one of: a pseudo parameter, a template parameter, and a reference to an attribute of
    a node of the input that holds for certain. Two such values with the same form are
    the same text once the input is deployed: the same parameter is one text, the same
    attribute of the same resource is one text. A part unknown for any other reason (a
    value known only after apply, a value not collected, an import, a condition) has no
    such form, and neither has a value whose text the input states: that is compared as
    text (``configured_texts``). The form is the one the IAM matcher compares
    (``iam.roles.policy_value``), so that a reference is one segment however the input
    spelled it.

    A Terraform plan records what an expression refers to, not its text, so no value of
    a plan that it leaves to the provider has such a form: two values that read the same
    attribute may still be different text.
    """
    if not isinstance(value, ir.Scalar) or value.text is not None:
        return None
    for segment in value.segments:
        if isinstance(segment, (ir.Literal, ir.PseudoParameter)):
            continue
        if isinstance(segment, ir.NodeAttribute) and segment.certainty is ir.Certainty.DEFINITE:
            continue
        if (
            isinstance(segment, ir.Unknown)
            and segment.reason is ir.UnknownReason.PARAMETER
            and segment.occurrence is None
            and segment.detail
        ):
            continue
        return None
    # Such parts convert without an assumption (a computed read or a reference under a
    # condition is no such part); a reference to an address that is no node of the graph
    # converts to an anonymous segment, which equals nothing, and has no form
    form = iam_roles.policy_value(value, graph, ValuePosition.OTHER).value
    if any(isinstance(segment, Unresolved) and not segment.ref for segment in form.segments):
        return None
    return form


def configured_forms(node: ScopeNode, graph: AccessScope) -> Mapping[PolicyValue, tuple[str, ...]]:
    """The values of a node's environment variables that are no text but have a form
    (``reference_form``), each with the variables that hold it (sorted).

    The same map as ``configured_texts`` reads, at its exact path, and nothing else; a
    map that is not known as a whole holds no value. ``${AWS::Region}`` and
    ``${AWS::AccountId}`` have a form as any pseudo parameter has: the value names a
    resource whose name is the same pseudo parameter, and only the doubt it leaves is
    the Region rule's (``unstated_value``).
    """
    variables = _environment(node, graph)
    if not isinstance(variables, ir.MapValue):
        return MappingProxyType({})
    return forms_of_map(variables, graph)


def forms_of_map(
    variables: ir.MapValue, graph: AccessScope
) -> Mapping[PolicyValue, tuple[str, ...]]:
    """``configured_forms`` of one map of environment variables: the map itself, or one
    option of a map that is one of several (``environment_options``)."""
    found: dict[PolicyValue, list[str]] = {}
    for key, value in variables.entries:
        form = reference_form(value, graph)
        if form is not None:
            found.setdefault(form, []).append(key)
    return MappingProxyType({form: tuple(sorted(keys)) for form, keys in found.items()})


def configured_texts(node: ScopeNode, graph: AccessScope) -> Mapping[str, tuple[str, ...]]:
    """The literal values of a node's environment variables, each with the variables
    that hold it (sorted).

    Only the map the entry passes to its code, at its exact path
    (``ENTRY_CONFIGURATION``), counts: no other property of the entry, whatever its
    name, and nothing outside its properties. Of that map, a value counts only where
    the input states all of it as text (not a parameter, a reference, a value computed
    at plan time, or a choice, whose options ``configured_choices`` gives), or where it is,
    as a whole, one reference to the name of a node whose name the input states as text,
    which it stands for (``text_of``, ACCESS-19, M2), and only where it can be a name
    (``can_name_a_resource``). A Region code counts as any other text here: what it
    names is compared, and only the doubt it leaves is the Region rule's
    (``taken_to_be_a_region``). A map that is not known as a whole holds no value.
    """
    variables = _environment(node, graph)
    if not isinstance(variables, ir.MapValue):
        return MappingProxyType({})
    return texts_of_map(variables, graph)


def texts_of_map(variables: ir.MapValue, graph: AccessScope) -> Mapping[str, tuple[str, ...]]:
    """``configured_texts`` of one map of environment variables: the map itself, or one
    option of a map that is one of several (``environment_options``)."""
    found: dict[str, list[str]] = {}
    for key, value in variables.entries:
        text = text_of(value, graph)
        if text is not None and can_name_a_resource(text):
            found.setdefault(text, []).append(key)
    return MappingProxyType({text: tuple(sorted(keys)) for text, keys in found.items()})


def _environment(node: ScopeNode, graph: AccessScope) -> ir.Value | None:
    """The map of environment variables of an entry, at its exact path, as the input holds
    it: a map, a value unknown as a whole, a choice of maps, or None."""
    where = _entry_configuration(node, graph)
    return node.attribute(where.environment) if where is not None else None


def environment_options(node: ScopeNode, graph: AccessScope) -> tuple[ir.Value | None, ...]:
    """The options of the map of environment variables of an entry where the map as a whole
    is one of several (``ir.Choice``, review V7a's M1: ``EnvironmentVariables: !If [C,
    {X: beta-two}, !Ref AWS::NoValue]``), each a map, None for one that leaves it not set
    (``AWS::NoValue``), or a value unknown as a whole (``options_of``); empty for a map
    that is no choice. Each option is compared as a map is (``access.ownership``): a target
    that every option names is the entry's own, and one that some option names and not
    every one is of undetermined owner (ACCESS-19)."""
    variables = _environment(node, graph)
    return options_of(variables) if isinstance(variables, ir.Choice) else ()


# -- A value of an entry that the input does not state -----------------------------------------

UNREAD_REASONS: Final = frozenset({ir.UnknownReason.NOT_COLLECTED})
"""What a snapshot did not collect, which ``access.UnreadConfiguration`` speaks of."""
NAMES_NO_RESOURCE: Final[Mapping[ir.UnknownReason, str]] = MappingProxyType({})
"""The reasons a part of an entry's value is unknown for that prove, by themselves, that
the value names no resource, each with why; such a value names nothing and leaves
nothing undetermined.

None does. Every other reason says only that the scan did not, or could not, evaluate
the part: a value looked up with ``Fn::FindInMap``, a dynamic reference
(``{{resolve:...}}``), a transform or a macro, an intrinsic function the scan does not
evaluate or whose result the documentation does not state, a condition, a value a plan
leaves out or holds through a local value, a chain of references or a dynamic block,
raw HCL, and a limit of the resolver are all text that exists once the input is
deployed, which the input does not state. A part of a shape the scan does not know
(``MALFORMED_INTRINSIC``, ``MALFORMED_INPUT``, ``MALFORMED_POLICY``) and a reference to
a name the template does not define (``UNDEFINED_REFERENCE``) may still deploy, through a
macro or a shape the scan does not read, so they prove nothing either. A reason that is
put here has to say why its value cannot name a resource (a test holds that)."""
UNSTATED_REASONS: Final = (
    frozenset(ir.UnknownReason) - UNREAD_REASONS - frozenset(NAMES_NO_RESOURCE)
)
"""The reasons for which a part of an entry's value is text the input does not state and
that could be any text: every reason, by construction, but what a snapshot did not
collect (``UNREAD_REASONS``) and a reason that proves the value to name nothing
(``NAMES_NO_RESOURCE``), so that a reason added to ``ir.UnknownReason`` later is one the
input does not state unless someone writes otherwise. A template parameter, an import, a
value a plan knows only after apply, a lookup in a mapping and a dynamic reference are
such parts alike, whatever they read (``unstated_part``); only a value that is, as a
whole, one reference to the ARN or the id of a node is settled by it
(``names_by_reference``), and one that is one reference to a node's name is that name
(``name_reference``)."""


# The attributes of an ECR repository that are its URI, which a container URI that reads
# one names the repository by
_REPOSITORY_URI: Final = frozenset({"RepositoryUri", "repository_url"})
# What a read of a repository's URI is (``read_identity``)
URI_READ: Final = "uri"
SETTLING_READS: Final = frozenset({identity.ARN, identity.ID, identity.REF, URI_READ})
"""What of a node a read is when a value that is, as a whole, that one reference is settled
by it (``names_by_reference``): its ARN, its id, what ``Ref`` returns for a runtime, a code
interpreter or a browser (an id or an ARN, both of which AWS makes), and the URI of an ECR
repository, which holds its account, its Region and its name. Each is text that no other
resource of the input has (review V7a found reads of an id or an ARN sound). A read of a
node's name is not among them: a value that is one stands for that name
(``name_reference``)."""
# How many names a value that reads a name stands for are followed through, one name read
# from another (``text_of``); past it the value could be any text
MAX_NAME_HOPS: Final = 8


def read_identity(
    read: ir.Read | ir.Segment, graph: AccessScope, *, uri: bool = False
) -> str | None:
    """What of the node a read is, by the identity table (``iam.roles.attribute_shape``):
    its ARN, its id or its name (``identity.ARN``, ``identity.ID``, ``identity.NAME``),
    what ``Ref`` returns for a runtime, a code interpreter or a browser (``identity.REF``),
    and with ``uri`` the URI of an ECR repository (``URI_READ``). None for every other
    read: an attribute that is no identifier (a random value, the value of a parameter
    store entry, a bucket's domain name), a ``Ref`` whose return the table does not say
    (a type the table has no row for, such as a queue, a topic or a parameter store
    entry, whose physical id may be its name or another text, and a custom resource,
    whose provider chooses it), a read of a whole resource, of some instance of a block
    (``ir.AnyInstance``) and of something not followed."""
    if not isinstance(read, ir.NodeAttribute):
        return None
    node = graph.get_node(read.address)
    if node is None:
        return None
    if uri and is_repository_type(node.resource_type) and read.attribute in _REPOSITORY_URI:
        return URI_READ
    shape = iam_roles.attribute_shape(node.resource_type, read.access, read.attribute)
    if not shape.literal or shape.canonical not in (*SETTLING_READS, identity.NAME):
        return None
    return shape.canonical


def reads_its_identifier(read: ir.Read, graph: AccessScope, *, uri: bool = False) -> bool:
    """Whether a read is of an identifier of the node it reads: its ARN, id or name, what
    ``Ref`` returns for a runtime, a code interpreter or a browser, or with ``uri`` the
    URI of an ECR repository (``read_identity``)."""
    return read_identity(read, graph, uri=uri) is not None


def names_by_reference(
    segments: Sequence[ir.Segment], graph: AccessScope, *, uri: bool = False
) -> bool:
    """Whether a value is, as a whole, one reference to an identifier of a node that
    settles what the value is (``SETTLING_READS``): its ARN, its id, an id or an ARN that
    ``Ref`` returns, or with ``uri`` a repository's URI, with nothing beside it. Such a
    value names that node, which is the entry's own by the reference
    (``access.own_targets``), and leaves nothing else undetermined. A value that is one
    reference to a node's name names that node all the same, and for every other target it
    stands for that name (``name_reference``, ACCESS-19, M2).

    That is one segment that is the reference, as a template writes it. A Terraform plan
    holds no such value: a part it knows only after apply records what the expression
    refers to, never its text, so ``aws_s3_bucket.logs.bucket`` and
    ``"${aws_s3_bucket.logs.bucket}-x"`` read alike, and nothing says that the value is
    the attribute it reads (``ir.Unknown.reads``). Such a part could be any text
    (``unstated_part``); the node it reads is the entry's own by the reference all the
    same."""
    if len(segments) != 1:
        return False
    found = read_identity(segments[0], graph, uri=uri)
    return found is not None and found in SETTLING_READS


def name_reference(segments: Sequence[ir.Segment], graph: AccessScope) -> str | None:
    """The address of the node a value is, as a whole, one reference to the name of: a
    ``Ref`` of a type whose ``Ref`` is its name, such as a bucket, a table, a function or a
    repository, or a read of the attribute the identity table lists as the name. None for
    every other value.

    Such a value names that node, the entry's own by the reference, and for every other
    target it stands for the node's name (ACCESS-19, M2 of review V7a): the name the input
    states, compared as a literal value is (``text_of``), or a name the input does not
    state, which leaves undetermined what such a name would (``unstated_value``)."""
    if len(segments) != 1:
        return None
    (segment,) = segments
    if read_identity(segment, graph) != identity.NAME or not isinstance(segment, ir.NodeAttribute):
        return None
    return segment.address


@dataclass(frozen=True)
class _NameRead:
    """What a value that is one reference to the name of the node at ``address`` stands for:
    ``value``, the name as the input holds it (None where it sets none, so that AWS makes
    one); ``readable`` is False where the scan does not know which property holds it."""

    address: str
    value: ir.Value | None
    readable: bool = True


def _name_read(value: ir.Value | None, graph: AccessScope) -> _NameRead | None:
    """The name a value stands for, where it is, as a whole, one reference to the name of a
    node (``name_reference``); None for every other value."""
    if not isinstance(value, ir.Scalar):
        return None
    address = name_reference(value.segments, graph)
    node = graph.get_node(address) if address is not None else None
    if address is None or node is None:
        return None
    properties = _name_properties(node.resource_type, _dialect(graph))
    if not properties:
        return _NameRead(address, None, readable=False)
    return _NameRead(address, node.attribute((properties[0],)))


def text_of(value: ir.Value | None, graph: AccessScope, hops: int = 0) -> str | None:
    """The text a value of an entry is: the text the input states, or for a value that is,
    as a whole, one reference to the name of a node, that name where the input states it as
    text, which the value stands for and is compared as a literal value is (ACCESS-19, M2):
    ``X: !Ref Table``, where the table is named ``beta-two``, names a bucket named
    ``beta-two`` as ``X: beta-two`` does. None for every other value."""
    if isinstance(value, ir.Scalar) and value.text is not None:
        return value.text
    name = _name_read(value, graph)
    if name is None or not name.readable or hops >= MAX_NAME_HOPS:
        return None
    return text_of(name.value, graph, hops + 1)


def unstated_part(segment: ir.Segment) -> bool:
    """Whether a part of an entry's value is text the input does not state, which could be
    any text: an unknown part of a reason of ``UNSTATED_REASONS``, whatever it reads; a
    reference to an attribute of a node, whose text the scan does not compute; or a
    pseudo parameter without a known form, such as ``AWS::StackName``
    (``access_regions.KNOWN_FORM_PSEUDO_PARAMETERS``). A value that is, as a whole, one
    reference to the ARN or the id of a node is settled by it before its parts are asked
    about (``names_by_reference``), one that is one reference to a node's name is that
    name (``name_reference``), and one that is the same expression as a node's name names
    that node (``reference_form``)."""
    if isinstance(segment, ir.PseudoParameter):
        return segment.name not in KNOWN_FORM_PSEUDO_PARAMETERS
    if isinstance(segment, ir.NodeAttribute):
        return True
    return isinstance(segment, ir.Unknown) and segment.reason in UNSTATED_REASONS


def _left(segment: ir.Segment) -> bool:
    """Whether a part leaves its value as it was: one not collected
    (``access.UnreadConfiguration``), or one of a reason of ``NAMES_NO_RESOURCE``."""
    return isinstance(segment, ir.Unknown) and not unstated_part(segment)


@dataclass(frozen=True)
class UnstatedValue:
    """A value of an entry that the input does not state, in the forms it can take.

    ``forms`` are the texts it can be, each in the matcher's form
    (``iam.roles.policy_value``): one for a value, one for each option of an
    ``Fn::If`` that has one, and for a container URI the forms of its repository part
    (``container_unstated``). A part that could be any text is a reference that
    stands for any run of text; a pseudo parameter of a known form keeps its
    reference, which ``access_regions.Deployment.texts_of`` reads. ``why`` says, as a
    clause that starts with ``which``, what of it the input does not state, never what
    it holds: a value can be a secret.
    """

    forms: tuple[PolicyValue, ...]
    why: str

    def __post_init__(self) -> None:
        if not self.forms:
            raise ValueError("an unstated value has at least one form")


def _why_unstated(segments: Sequence[ir.Segment]) -> str:
    """The clause that says what of a value is not stated: its first part that could be
    any text, and otherwise its first pseudo parameter."""
    for segment in segments:
        if isinstance(segment, ir.Unknown) and unstated_part(segment):
            return f"which is not known ({segment.explanation})"
    for segment in segments:
        if isinstance(segment, ir.NodeAttribute):
            return f"which is built from an attribute of {segment.address}"
    for segment in segments:
        if isinstance(segment, ir.PseudoParameter):
            return f"which holds {segment.name}, set when the stack is deployed"
    return "which the input does not state"  # pragma: no cover - only called on such a value


def _unstated_scalar(
    value: ir.Scalar, graph: AccessScope, stated: StatedValues
) -> UnstatedValue | None:
    """A scalar of an entry the input does not state (``unstated_value``); None for one it
    states, one taken to name nothing, one that a reference to an identifier of a node
    settles as a whole (``names_by_reference``), and one that is left, which is one a
    snapshot did not collect (``access.UnreadConfiguration``)."""
    segments = value.segments
    if value.text is not None or names_by_reference(segments, graph):
        return None
    unstated = any(unstated_part(segment) for segment in segments)
    if not unstated and any(_left(segment) for segment in segments):
        # Text, pseudo parameters of a known form and a part left
        return None
    form = iam_roles.policy_value(value, graph, ValuePosition.OTHER).value
    if _whole_region_or_account(value) and not stated.states_form(form):
        # The Region rule: a Region or an account, where no resource's name is the same
        # pseudo parameter (which the value then names, ``configured_forms``)
        return None
    return UnstatedValue((form,), _why_unstated(segments))


def unstated_value(
    value: ir.Value | None, graph: AccessScope, stated: StatedValues
) -> UnstatedValue | None:
    """The forms of a value of an entry that the input does not state; None for one it
    does, and for one that is left as it was.

    A value is unstated where a part of it could be any text (``unstated_part``), or
    where it is built from text and pseudo parameters of a known form alone, at least
    one of them (``${AWS::AccountId}-data``), which is compared by that form. A value
    that is, as a whole, ``${AWS::Region}`` or ``${AWS::AccountId}`` is taken to be a
    Region or an account and to name nothing where no resource's name is the same
    pseudo parameter (``StatedValues.states_form``); where one is, the value names it
    (``configured_forms``) and is compared with every other resource by its known form,
    as any such value is. A value that is, as a whole, one reference to the name of a
    node stands for that name (``name_reference``, ACCESS-19, M2): a name the input states
    is compared as text is (``text_of``), and a name it does not state is unstated as that
    name would be, with the forms of the name (``_unstated_name``). A choice (``Fn::If``)
    is unstated where one of its options is (``options_of``), and then has the forms of
    each of its options that is unstated: an option that is text, or that has the form of a
    reference, is compared as such a value is, option by option (``access.ownership``,
    ACCESS-18, A-2), and one that a reference settles (``names_by_reference``), or that is
    left, is what it was. A value with a part that was not collected and no part that
    could be any text is left as it was, and so is a choice none of whose options is
    unstated.
    """
    return _unstated(value, graph, stated, 0)


CHOSEN_WHY: Final = "which is one of several, chosen when the input is deployed"
"""What of a value that is one of several the input does not state."""


def _unstated(
    value: ir.Value | None, graph: AccessScope, stated: StatedValues, hops: int
) -> UnstatedValue | None:
    """``unstated_value``, ``hops`` names deep into the names a value stands for."""
    if isinstance(value, ir.Scalar):
        name = _name_read(value, graph)
        if name is not None:
            return _unstated_name(name, graph, stated, hops)
        return _unstated_scalar(value, graph, stated)
    if not isinstance(value, ir.Choice):
        return None
    forms: list[PolicyValue] = []
    for option in options_of(value):
        found = _unstated(option, graph, stated, hops)
        if found is not None:
            forms.extend(found.forms)
    if not forms:
        return None
    return UnstatedValue(tuple(dict.fromkeys(forms)), CHOSEN_WHY)


def _unstated_name(
    name: _NameRead, graph: AccessScope, stated: StatedValues, hops: int
) -> UnstatedValue | None:
    """What a value that is one reference to the name of a node leaves unstated
    (``name_reference``): nothing where the input states the name as text, which the value
    is compared as (``text_of``); otherwise the forms of the name, with what of it the
    input does not state, said of that node. A name that the input does not set, which AWS
    makes, a name the scan does not read, and a name past ``MAX_NAME_HOPS`` could be any
    text (``ANY_VALUE``); a name that is one of several has the form of each option, its
    text as well, as the value is compared with none of them as text; and a name that is
    the name of another node stands for that one in turn."""
    of = f"which is the name of {name.address}"
    value = name.value
    if not name.readable or hops >= MAX_NAME_HOPS:
        return UnstatedValue((ANY_VALUE,), f"{of}, which the scan does not read")
    if value is None:
        return UnstatedValue(
            (ANY_VALUE,),
            f"{of}, which the input does not set, so AWS makes one when it creates the resource",
        )
    if isinstance(value, ir.Choice):
        forms: list[PolicyValue] = []
        for option in options_of(value):
            text = text_of(option, graph, hops + 1)
            if option is None:
                forms.append(ANY_VALUE)
            elif text is not None:
                forms.append(PolicyValue((Known(text),)))
            else:
                found = _unstated(option, graph, stated, hops + 1)
                forms.extend(found.forms if found is not None else ())
        return UnstatedValue(tuple(dict.fromkeys(forms)) or (ANY_VALUE,), f"{of}, {CHOSEN_WHY}")
    if not isinstance(value, ir.Scalar):
        return UnstatedValue((ANY_VALUE,), f"{of}, which the input does not state as text")
    if text_of(value, graph, hops + 1) is not None:
        return None
    found = _unstated(value, graph, stated, hops + 1)
    if found is None:
        return None
    return UnstatedValue(found.forms, f"{of}, {found.why}")


def options_of(value: ir.Choice) -> tuple[ir.Value | None, ...]:
    """The options of a choice, with each option that is a choice itself replaced by its
    own options, in order: what the value can be once the input is deployed. ``None`` is
    an option that leaves the property not set (``AWS::NoValue``)."""
    found: list[ir.Value | None] = []
    pending: list[ir.Value | None] = list(reversed(value.options))
    while pending:
        option = pending.pop()
        if isinstance(option, ir.Choice):
            pending.extend(reversed(option.options))
        else:
            found.append(option)
    return tuple(found)


def configured_choices(
    node: ScopeNode, graph: AccessScope
) -> Mapping[str, tuple[ir.Value | None, ...]]:
    """The environment variables of a node whose value is one of several (``ir.Choice``),
    each with its options (``options_of``), in the order of the map, read from the same
    map as ``configured_texts``. Each option is compared as a whole value is
    (``access.ownership``): a target that every option names is the entry's own, and one
    that some option names and not every one is of undetermined owner."""
    variables = _environment(node, graph)
    if not isinstance(variables, ir.MapValue):
        return MappingProxyType({})
    return choices_of_map(variables)


def choices_of_map(variables: ir.MapValue) -> Mapping[str, tuple[ir.Value | None, ...]]:
    """``configured_choices`` of one map of environment variables: the map itself, or one
    option of a map that is one of several (``environment_options``)."""
    return MappingProxyType(
        {key: options_of(value) for key, value in variables.entries if isinstance(value, ir.Choice)}
    )


def configured_unstated(
    node: ScopeNode, graph: AccessScope, stated: StatedValues
) -> Mapping[UnstatedValue, tuple[str, ...]]:
    """The values of a node's environment variables that the input does not state
    (``unstated_value``), each with the variables that hold it (sorted), read from the
    same map as ``configured_texts``.

    A map that is not known as a whole holds no value of a variable here: what it could
    hold as a whole is ``environment_unstated``'s. Of a map that is one of several
    (``environment_options``), each variable that an option lists holds what the input
    holds for it once an option is chosen: the choice of its value in each option, None
    where an option does not set it (``threatcode.ir.resolved.lookup``), which is unstated
    as a choice of values is.
    """
    where = _entry_configuration(node, graph)
    variables = node.attribute(where.environment) if where is not None else None
    if isinstance(variables, ir.Choice) and where is not None:
        keys = dict.fromkeys(
            key
            for option in options_of(variables)
            if isinstance(option, ir.MapValue)
            for key, _ in option.entries
        )
        entries = tuple((key, node.attribute((*where.environment, key))) for key in keys)
    elif isinstance(variables, ir.MapValue):
        entries = tuple(variables.entries)
    else:
        return MappingProxyType({})
    found: dict[UnstatedValue, list[str]] = {}
    for key, value in entries:
        unstated = unstated_value(value, graph, stated)
        if unstated is not None:
            found.setdefault(unstated, []).append(key)
    return MappingProxyType({value: tuple(sorted(keys)) for value, keys in found.items()})


ANY_VALUE: Final = PolicyValue((Unresolved(),))
"""The form of a value that could be any text."""


def environment_unstated(node: ScopeNode, graph: AccessScope) -> UnstatedValue | None:
    """The map of an entry's environment variables, where the input does not state it as a
    whole; None for every other map.

    A map unknown as a whole for a reason of ``UNSTATED_REASONS`` was set by a person in
    a way the scan does not read (a Terraform plan that knows it only after apply and
    whose configuration sets an expression for it, ``UnknownReason.EXPRESSION_NOT_IN_PLAN``;
    a plan without unknown marks that leaves it out; a transform), so any variable of it
    could hold any value (``ANY_VALUE``), which each kind's name is compared with as any
    value the input does not state is. What the plan records that the expression reads
    settles nothing here: a variable of the map may hold what it reads or anything else,
    and a node it reads is the entry's own by that reference anyway. One exception is
    decided (ACCESS-17, W-1): a map known only after apply that the configuration does
    not set (``UnknownReason.COMPUTED``) is the provider's default and names nothing,
    whatever the type of the entry (a provider plans the unset map of a harness so, and
    the unset map of a runtime as null). A map a snapshot did not collect is
    ``access.UnreadConfiguration``'s. A map that is one of several, an option of which is
    such a map, could hold any value in that case (``environment_options``, ACCESS-19).
    """
    variables = _environment(node, graph)
    if isinstance(variables, ir.Choice):
        for option in options_of(variables):
            unknown = _unstated_whole(option)
            if unknown is not None:
                return UnstatedValue(
                    (ANY_VALUE,), f"{CHOSEN_WHY}, one of which is not known ({unknown.explanation})"
                )
        return None
    unknown = _unstated_whole(variables)
    if unknown is None:
        return None
    return UnstatedValue((ANY_VALUE,), f"which is not known ({unknown.explanation})")


def _unstated_whole(variables: ir.Value | None) -> ir.Unknown | None:
    """The unknown part a map of environment variables is as a whole, where it is one of a
    reason of ``UNSTATED_REASONS`` other than ``COMPUTED`` (``environment_unstated``)."""
    if not isinstance(variables, ir.Scalar) or len(variables.segments) != 1:
        return None
    (segment,) = variables.segments
    if (
        not isinstance(segment, ir.Unknown)
        or segment.reason not in UNSTATED_REASONS
        or segment.reason is ir.UnknownReason.COMPUTED
    ):
        return None
    return segment


def _known_text(form: PolicyValue) -> str:
    return "".join(segment.text for segment in form.segments if isinstance(segment, Known))


def pseudo_name(segment: Segment) -> str | None:
    """The name of the pseudo parameter a segment of the matcher's form stands for; None
    for any other segment."""
    if not isinstance(segment, Unresolved) or not segment.ref.startswith(_PSEUDO):
        return None
    name = segment.ref[len(_PSEUDO) :]
    return name or None


def form_could_be_name(kind: str, form: PolicyValue, deployment: Deployment) -> bool:
    """Whether a name of a kind could, by its form alone, be a value whose text the input
    does not state all of (``UnstatedValue``): the kind's vendored name pattern admits
    its known text (``name_could_be_text``), and for each pseudo parameter of a known
    form one of the texts it can be (a Region code, a partition, a URL suffix of
    ``deployment``, or twelve digits); any other part could be any text. The same
    question as ``name_could_be_text``, for a value with parts that are not text: a
    memory's name holds no ``-``, and every Region code does."""
    if not name_could_be_text(kind, _known_text(form)):
        return False
    for segment in form.segments:
        name = pseudo_name(segment)
        if name is None or name not in KNOWN_FORM_PSEUDO_PARAMETERS:
            continue
        texts = deployment.texts_of(name)
        if texts is None:
            texts = tuple(digit * ACCOUNT_ID_LENGTH for digit in ACCOUNT_ID_DIGITS)
        if not any(name_could_be_text(kind, text) for text in texts):
            return False
    return True


# One character of text, or the reference of a pseudo parameter (``pseudo:AWS::Region``),
# which is longer than one character, stands for one text and equals only the same
# pseudo parameter
_Atom = str
_PSEUDO: Final = iam_roles.pseudo_reference("")


def _atoms(value: PolicyValue) -> tuple[_Atom, ...] | None:
    """The characters of a value, with each pseudo parameter as one; None for anything else.

    A value with a segment that is neither text nor a pseudo parameter (a template
    parameter, a reference, an unknown part) has no text to compare.
    """
    found: list[_Atom] = []
    for segment in value.segments:
        if isinstance(segment, Known):
            found.extend(segment.text)
        elif segment.ref.startswith(_PSEUDO) and len(segment.ref) > len(_PSEUDO):
            found.append(segment.ref)
        else:
            return None
    return tuple(found)


def _split(atoms: tuple[_Atom, ...], separator: str) -> list[tuple[_Atom, ...]]:
    parts: list[tuple[_Atom, ...]] = []
    start = 0
    for index, atom in enumerate(atoms):
        if atom == separator:
            parts.append(atoms[start:index])
            start = index + 1
    parts.append(atoms[start:])
    return parts


@dataclass(frozen=True)
class ImageRepository:
    """An ECR repository, as a container URI or an ARN states it.

    ``repository`` is the name; ``account`` and ``region`` are empty where the text does
    not state them. Each is a sequence of characters and pseudo parameters (``_atoms``).
    """

    repository: tuple[_Atom, ...]
    account: tuple[_Atom, ...] = ()
    region: tuple[_Atom, ...] = ()

    def is_named_by(self, other: ImageRepository) -> bool:
        """Whether two statements name one repository: the same name, as a whole value,
        and the same account and Region wherever both state them."""
        if not self.repository or self.repository != other.repository:
            return False
        if self.account and other.account and self.account != other.account:
            return False
        return not (self.region and other.region and self.region != other.region)


_REPOSITORY_RESOURCE: Final = tuple("repository/")
_ECR_REPOSITORY: Final = "ecr:repository"


def repository_of_uri(value: PolicyValue) -> ImageRepository | None:
    """The repository a container URI pulls from; None when the URI does not say for certain.

    The URI is ``<account>.dkr.ecr.<region>.<suffix>/<repository>`` with an optional
    ``:<tag>`` or ``@<digest>``. The repository may hold ``/``; it ends at the first
    ``:`` or ``@``.
    """
    atoms = _atoms(value)
    if atoms is None or "/" not in atoms:
        return None
    cut = atoms.index("/")
    host = _ecr_host(atoms[:cut])
    if host is None:
        return None
    path = atoms[cut + 1 :]
    ends = [index for index, atom in enumerate(path) if atom in (":", "@")]
    repository = path[: ends[0]] if ends else path
    if not repository:
        return None
    return ImageRepository(repository, *host)


def _ecr_host(
    atoms: tuple[_Atom, ...],
) -> tuple[tuple[_Atom, ...], tuple[_Atom, ...]] | None:
    """The account and the Region of the host of an ECR image URI,
    ``<account>.dkr.ecr.<region>.<suffix>``; None for any other host."""
    host = _split(atoms, ".")
    if len(host) < 5 or host[1] != tuple("dkr") or host[2] != tuple("ecr"):
        return None
    if not host[0] or not host[3] or not all(host[4:]):
        return None
    return host[0], host[3]


def repository_of_arn(value: PolicyValue) -> ImageRepository | None:
    """The repository an ARN names; None when it is no ECR repository ARN stated as text."""
    atoms = _atoms(value)
    if atoms is None:
        return None
    parts = _split(atoms, ":")
    if len(parts) != 6 or parts[0] != tuple("arn") or parts[2] != tuple("ecr"):
        return None
    resource = parts[5]
    if resource[: len(_REPOSITORY_RESOURCE)] != _REPOSITORY_RESOURCE:
        return None
    name = resource[len(_REPOSITORY_RESOURCE) :]
    if not name:
        return None
    return ImageRepository(name, parts[4], parts[3])


def is_repository_type(resource_type: str) -> bool:
    """Whether a resource type (a node's, or a target's kind) is that of an ECR repository."""
    row = identity.plan_identity(resource_type) or identity.template_identity(resource_type)
    return row is not None and row.iam_resource == _ECR_REPOSITORY


def repository_of_node(node: ScopeNode, graph: AccessScope) -> ImageRepository | None:
    """The repository a node of the input is, by the name it states; None without one.

    The account and the Region are stated only where the input states the ARN of the
    node as text (a plan over a repository that exists); a template and a plan that
    creates it state neither, and the name alone is compared.
    """
    if not is_repository_type(node.resource_type):
        return None
    name = stated_name_of(node, graph)
    if not name:
        return None
    stated = repository_of_arn(iam_roles.node_arn(node))
    if stated is not None and stated.repository == tuple(name):
        return stated
    return ImageRepository(tuple(name))


def container_repositories(node: ScopeNode, graph: AccessScope) -> tuple[ImageRepository, ...]:
    """The repository the image of an entry is pulled from, where the input says.

    Read only from the property in which the entry states its artifact, at its exact
    path (``ENTRY_CONFIGURATION``): a tag, an environment variable or any other key
    that holds a URI names nothing. The URI counts where the input states it in text
    and pseudo parameters alone, outside an option of ``Fn::If``, and has the form of
    an ECR image URI; or where it states so its host and its repository part, and
    the tag or the digest after them is not stated (``_uri_parts``). A choice is read
    option by option (``container_choice``).
    """
    value = _container_value(node, graph)
    if not isinstance(value, ir.Scalar):
        return ()
    return _repository_of_value(value, graph)


def _repository_of_value(value: ir.Scalar, graph: AccessScope) -> tuple[ImageRepository, ...]:
    """The repository a container URI pulls from (``container_repositories``)."""
    converted = iam_roles.policy_value(value, graph, ValuePosition.OTHER)
    if converted.assumptions:
        return ()
    repository = repository_of_uri(converted.value)
    if repository is not None:
        return (repository,)
    parts = _uri_parts(value.segments)
    if parts is None or parts.host is None:
        return ()
    host_atoms = _atoms(_converted(parts.host, graph))
    name = _atoms(_converted(parts.repository, graph))
    if name is None:
        # A repository part that is one reference to a repository's name stands for that
        # name where the input states it (ACCESS-19, M2)
        stood_for = text_of(ir.Scalar(parts.repository), graph)
        name = tuple(stood_for) if stood_for is not None else None
    host = _ecr_host(host_atoms) if host_atoms is not None else None
    if host is None or not name:
        return ()
    return (ImageRepository(name, *host),)


def container_choice(node: ScopeNode, graph: AccessScope) -> tuple[ImageRepository | None, ...]:
    """The repository each option of the container URI of an entry pulls from, where the
    URI is one of several (``ir.Choice``); empty for a URI that is no choice.

    Each option is read as a whole URI is (``container_repositories``): its repository
    where the input states it, and None for an option that states none (one the input
    does not state, which ``container_unstated`` speaks of, one a reference settles, or
    one that is no ECR image URI). A repository that every option pulls from is the
    entry's own, and one that some option pulls from and not every one is of
    undetermined owner (``access.ownership``, ACCESS-18, A-2).
    """
    value = _container_value(node, graph)
    if not isinstance(value, ir.Choice):
        return ()
    found: list[ImageRepository | None] = []
    for option in options_of(value):
        named = _repository_of_value(option, graph) if isinstance(option, ir.Scalar) else ()
        found.append(named[0] if named else None)
    return tuple(found)


def container_reads_beside_text(  # noqa: C901 - one branch per form a container URI takes
    node: ScopeNode, graph: AccessScope
) -> frozenset[tuple[ir.PathKey, ir.NodeAttribute]]:
    """The reads of an entry's properties (``ScopeNode.references``, by the path key they
    are recorded at) that are reads of its container URI and name nothing by themselves
    (ACCESS-19, item 8 of review V7a): ``<host>/team/${R1}:latest`` names the repository
    ``team/<R1's name>``, not R1, so the reference does not make R1 the entry's own
    (``access.ownership``); the URI is compared with the text around it, as a value with a
    reference beside text is (``container_unstated``).

    A read of the URI names its node by itself, and stays a reference that makes the node
    the entry's own, where the scan cannot see that the URI names another repository: where
    the repository part of the URI, or of an option of it, is that one reference
    (``${Repo.RepositoryUri}:latest``, ``<host>/${Repo}:latest``), where the read is part
    of a repository part the input does not state, whose text around it is not shown (a
    Terraform plan's value known only after apply, which the plan records as what it reads
    and never as text), and where the URI is text that names the node's repository (a plan
    that knows the URI, whose configuration records what it reads). A read shown with text
    beside it, in the host, the repository part or the tag, a read of a host or a tag the
    scan does not evaluate (the ``Fn::Select`` of CDK's host), which adds only to the text
    around the repository part, and a read of a plan whose URI is text that names another
    repository, name nothing by themselves.

    A read recorded at a path above the URI (an ``Fn::If`` at ``ContainerConfiguration``)
    is the URI's only where the URI shows it and nothing else below that path reads the
    same."""
    where = _entry_configuration(node, graph)
    if where is None:
        return frozenset()
    uri_key = ir.path_key(where.container_uri)
    value = node.attribute(where.container_uri)
    options = [
        option
        for option in (options_of(value) if isinstance(value, ir.Choice) else (value,))
        if isinstance(option, ir.Scalar)
    ]
    if not options:
        return frozenset()
    shown: set[ir.Read] = set()
    naming: set[ir.Read] = set()
    images: list[ImageRepository] = []
    for option in options:
        parts = _uri_parts(option.segments)
        repository_part = parts.repository if parts is not None else ()
        for segment in option.segments:
            if isinstance(segment, ir.NodeAttribute):
                shown.add(segment)
            elif isinstance(segment, ir.Unknown) and segment not in repository_part:
                # What a part before or after the repository part reads (a host the scan
                # does not evaluate, a tag) adds to the text around it and names no
                # repository by itself; what an unknown repository part reads is not shown
                shown.update(segment.reads)
        if (
            parts is not None
            and len(parts.repository) == 1
            and (
                names_by_reference(parts.repository, graph, uri=True)
                or name_reference(parts.repository, graph)
            )
        ):
            naming.update(read for read in parts.repository if isinstance(read, ir.NodeAttribute))
        images.extend(_repository_of_value(option, graph))
    stated = all(option.text is not None for option in options)
    found: set[tuple[ir.PathKey, ir.NodeAttribute]] = set()
    for path, reads in node.references.items():
        key = ir.path_key(path)
        if key != uri_key[: len(key)]:
            continue
        exact = key == uri_key
        besides = set() if exact else _reads_besides(node.attribute(path), uri_key[len(key) :])
        for read in reads:
            if not isinstance(read, ir.NodeAttribute) or read in naming:
                continue
            if read in shown:
                if exact or read not in besides:
                    found.add((key, read))
                continue
            if not exact or not stated:
                continue
            referred = graph.get_node(read.address)
            repository = repository_of_node(referred, graph) if referred is not None else None
            if repository is None or not any(repository.is_named_by(image) for image in images):
                found.add((key, read))
    return frozenset(found)


def _reads_besides(value: ir.Value | None, rest: ir.PathKey) -> frozenset[ir.Read]:
    """What ``value`` reads outside what stands at ``rest`` below it, through choices."""
    if not rest:
        return frozenset()
    if isinstance(value, ir.Choice):
        return frozenset().union(*(_reads_besides(option, rest) for option in value.options))
    if isinstance(value, ir.MapValue):
        found: set[ir.Read] = set(ir.reads_of(value.rest))
        for key, child in value.entries:
            found.update(_reads_besides(child, rest[1:]) if key == rest[0] else ir.reads_of(child))
        return frozenset(found)
    if isinstance(value, ir.ListValue):
        found = set(ir.reads_of(value.rest))
        for index, item in enumerate(value.items):
            found.update(
                _reads_besides(item, rest[1:]) if str(index) == rest[0] else ir.reads_of(item)
            )
        return frozenset(found)
    return frozenset(ir.reads_of(value))


def _container_value(node: ScopeNode, graph: AccessScope) -> ir.Value | None:
    where = _entry_configuration(node, graph)
    return node.attribute(where.container_uri) if where is not None else None


def _converted(segments: Sequence[ir.Segment], graph: AccessScope) -> PolicyValue:
    """A part of a value in the matcher's form (``iam.roles.policy_value``)."""
    return iam_roles.policy_value(ir.Scalar(tuple(segments)), graph, ValuePosition.OTHER).value


@dataclass(frozen=True)
class _UriParts:
    """A container URI cut where the input states it: ``host`` is what comes before the
    first ``/`` of its text, None where none of its text holds one, and ``repository``
    what follows, up to the first ``:`` or ``@`` of its text after that, which starts
    the tag or the digest."""

    host: tuple[ir.Segment, ...] | None
    repository: tuple[ir.Segment, ...]


def _uri_parts(segments: Sequence[ir.Segment]) -> _UriParts | None:
    """The host and the repository part of a container URI (``_UriParts``); None where the
    URI has no repository part."""
    host: tuple[ir.Segment, ...] | None = None
    rest: tuple[ir.Segment, ...] = tuple(segments)
    for index, segment in enumerate(segments):
        if isinstance(segment, ir.Literal) and "/" in segment.text:
            cut = segment.text.index("/")
            head, tail = segment.text[:cut], segment.text[cut + 1 :]
            host = (*segments[:index], *((ir.Literal(head),) if head else ()))
            rest = (*((ir.Literal(tail),) if tail else ()), *segments[index + 1 :])
            break
    repository: list[ir.Segment] = []
    for segment in rest:
        if isinstance(segment, ir.Literal):
            ends = [at for at in (segment.text.find(":"), segment.text.find("@")) if at >= 0]
            if ends:
                if min(ends):
                    repository.append(ir.Literal(segment.text[: min(ends)]))
                break
        repository.append(segment)
    if not repository:
        return None
    return _UriParts(host, tuple(repository))


def _after_a_host(form: PolicyValue) -> PolicyValue:
    """The repository part ``form`` after a host that could be any text: such a host could
    hold a ``/``, and the repository part would then be longer, ending in ``/`` and
    ``form``."""
    return PolicyValue((Unresolved(), Known("/"), *form.segments))


def _unstated_uri(
    value: ir.Scalar, graph: AccessScope, stated: StatedValues
) -> UnstatedValue | None:
    """The repository part of a container URI the input does not state (``container_unstated``)."""
    segments = value.segments
    parts = _uri_parts(segments)
    if parts is None:
        return None
    head = (*(parts.host or ()), *parts.repository)
    host_unstated = any(unstated_part(segment) for segment in parts.host or ())
    if parts.host is not None and not host_unstated:
        host = _atoms(_converted(parts.host, graph))
        if host is None or _ecr_host(host) is None:
            # A host the input states, which is not that of an ECR registry, or left
            return None
    if names_by_reference(parts.repository, graph, uri=True):
        if not host_unstated:
            # A reference to the repository's URI names it
            return None
        # A host that could be any text could hold a ``/`` and make the repository part
        # longer, ending in what the reference is
        repository = _converted(parts.repository, graph)
        return UnstatedValue((_after_a_host(repository),), _why_unstated(parts.host or ()))
    name = _name_read(ir.Scalar(parts.repository), graph)
    if name is not None:
        # One reference to a repository's name: it stands for that name (ACCESS-19, M2)
        text = text_of(ir.Scalar(parts.repository), graph)
        if text is not None:
            if not host_unstated:
                # Compared as a stated URI is (``container_repositories``)
                return None
            known = PolicyValue((Known(text),))
            return UnstatedValue((known, _after_a_host(known)), _why_unstated(parts.host or ()))
        found = _unstated_name(name, graph, stated, 0)
        if found is None or not host_unstated:
            return found
        forms = (*found.forms, *(_after_a_host(form) for form in found.forms))
        return UnstatedValue(tuple(dict.fromkeys(forms)), _why_unstated(parts.host or ()))
    if not any(unstated_part(segment) for segment in head):
        # Stated up to the tag, or left
        return None
    repository = _converted(parts.repository, graph)
    if parts.host is not None and host_unstated:
        return UnstatedValue((repository, _after_a_host(repository)), _why_unstated(head))
    return UnstatedValue((repository,), _why_unstated(head))


def container_unstated(
    node: ScopeNode, graph: AccessScope, stated: StatedValues
) -> UnstatedValue | None:
    """The repository part of the container URI of an entry, where the input does not
    state it; None where it does (``container_repositories``), where a reference to a
    repository settles it, and where it has no repository part or a host the input
    states that is not one of ECR.

    The URI bears on repositories only, by its repository part, which is unstated where
    it or the host before it has a part that could be any text (``unstated_part``): a
    URI whose host and repository part are stated names its repository as a stated
    one does, whatever its tag. Where the host has such a part, that part could hold a
    ``/`` as well, and the repository part could then be longer: its forms are what
    the text after the host's first ``/`` says, and any text, ``/`` and that. A URI none
    of whose text holds a ``/`` has a repository part that could be any text, up to the
    tag its text may state. A repository part that is one reference to the URI of a
    repository, such as ``${Repo.RepositoryUri}``, after a host with no part that could
    be any text, settles which repository it is, as it did before
    (``names_by_reference``). One that is one reference to a repository's name, such as
    ``${Repo}``, is that name (ACCESS-19, M2 and m1 of review V7a): a stated name after a
    stated host is compared as a stated URI is (``container_repositories``), after a host
    that could be any text it has the forms of that name and of any text, ``/`` and that
    name, and a name the input does not state has the forms of that name
    (``_unstated_name``). Any other reference in the host or the repository part could be
    any text, as in an environment value: a reference with text beside it, which names
    nothing by itself either (``container_reads_beside_text``), one to an attribute that is
    no identifier, and a part a plan knows only after apply, whatever it reads
    (``unstated_part``). A choice is unstated
    where one of its options is, with the forms of each such option; an option that
    states its repository is compared as a stated URI is (``container_choice``).
    """
    value = _container_value(node, graph)
    if isinstance(value, ir.Scalar):
        return _unstated_uri(value, graph, stated)
    if not isinstance(value, ir.Choice):
        return None
    forms: list[PolicyValue] = []
    for option in options_of(value):
        found = _unstated_uri(option, graph, stated) if isinstance(option, ir.Scalar) else None
        if found is not None:
            forms.extend(found.forms)
    if not forms:
        return None
    return UnstatedValue(tuple(dict.fromkeys(forms)), CHOSEN_WHY)


# -- The policy engine of a gateway ------------------------------------------------------------

POLICY_ENGINE_MODE_FACT: Final = "policy_engine_mode"
POLICY_ENGINE_FACT: Final = "policy_engine"
PERMITS_EVERYTHING_FACT: Final = "permits_everything"
ENFORCEMENT_MODE_FACT: Final = "enforcement_mode"


# Where a gateway names its policy engine, in a template and in a plan
_ENGINE_ARN_PATHS: Final = (
    ("PolicyEngineConfiguration", "Arn"),
    ("policy_engine_configuration", "0", "arn"),
    ("policy_engine_configuration", "arn"),
)


def _engine_arn(gateway: ScopeNode) -> str:
    """The ARN of a gateway's policy engine where the input states it as text; else empty."""
    for path in _ENGINE_ARN_PATHS:
        value = gateway.attribute(path)
        text = value.text if isinstance(value, ir.Scalar) else None
        if text:
            return text
    return ""


@dataclass(frozen=True)
class PolicyEngines:
    """The policies of the input by the engine they are in, read once per analysis.

    For each policy only one answer is kept: whether it is a readable permit of
    everything that is enforced, that is ``permits_everything`` is true and the
    policy's own ``enforcement_mode`` is ``active``. A permit of everything that is
    only logged permits nothing, and a mode the input does not settle (a parameter, or
    any Terraform policy, whose provider has no such argument) may be that one.
    ``by_engine`` holds the answers of the policies the input places in an engine of
    the input. ``unsettled`` is whether the input holds a policy whose engine it does
    not settle as one of its nodes: that policy may be in any engine, so no engine's
    policies are then known, whatever the policy says.
    """

    by_engine: Mapping[str, tuple[bool, ...]]
    unsettled: bool

    @classmethod
    def of(cls, nodes: Mapping[str, ScopeNode]) -> PolicyEngines:
        """Read every policy of the input once."""
        by_engine: dict[str, list[bool]] = {}
        unsettled = False
        for node in nodes.values():
            if kind_of(node) != model.Kind.POLICY.value:
                continue
            facts = facts_of(node)
            answer = (
                facts.get(PERMITS_EVERYTHING_FACT) is True
                and facts.get(ENFORCEMENT_MODE_FACT) == model.EnforcementMode.ACTIVE.value
            )
            holder = stated_address(facts.get(POLICY_ENGINE_FACT))
            if holder is not None and holder in nodes:
                by_engine.setdefault(holder, []).append(answer)
            else:
                # A policy whose engine the input does not settle may be in any one
                unsettled = True
        return cls(
            MappingProxyType({engine: tuple(found) for engine, found in by_engine.items()}),
            unsettled,
        )

    def assumption(
        self, gateway: ScopeNode, nodes: Mapping[str, ScopeNode]
    ) -> PathAssumption | None:
        """What a call through a gateway rests on because of its policy engine; None for nothing.

        ThreatCode does not evaluate Cedar, so a call through a gateway whose policy
        engine may stop it is conditional. It is not when the gateway has no policy
        engine (``policy_engine_mode`` is ``none``), when the engine only logs
        (``log_only``), or when the engine is a node of the input, at least one policy
        of the input is in it, every policy of the input that is in it or may be in it
        is a readable permit of everything that is enforced (``permits_everything`` is
        true and its own ``enforcement_mode`` is ``active``), and no policy of the input
        may be in it without the input saying so. In every other case, among them an
        engine outside the input, an engine with no policy in the input, a permit of
        everything that is only logged or whose mode is not known, and a mode of the
        gateway the input does not settle, the call holds only if the engine's policies
        let it through, which is the assumption.
        """
        facts = facts_of(gateway)
        mode = facts.get(POLICY_ENGINE_MODE_FACT)
        if mode in (model.PolicyEngineMode.NONE.value, model.PolicyEngineMode.LOG_ONLY.value):
            return None
        engine = stated_address(facts.get(POLICY_ENGINE_FACT))
        named = engine if engine is not None and engine in nodes else None
        if mode != model.PolicyEngineMode.ENFORCE.value:
            text = (
                f"Whether {gateway.id} has a policy engine that enforces its decisions is not "
                "known; this holds if no policy of an engine stops the call, and Cedar "
                "policies are not evaluated."
            )
            return PathAssumption(AssumptionKind.LIMITED_BY, named or gateway.id, text)
        if named is None:
            arn = _engine_arn(gateway)
            which = f"The policy engine {arn}" if arn else "The policy engine"
            text = (
                f"{which} of {gateway.id} enforces its decisions and is not one the input "
                "holds, so its Cedar policies are not evaluated; this holds if they let the "
                "call through."
            )
            return PathAssumption(AssumptionKind.LIMITED_BY, arn or gateway.id, text)
        answers = self.by_engine.get(named, ())
        if answers and all(answers) and not self.unsettled:
            return None
        text = (
            f"The policy engine {named} of {gateway.id} enforces its decisions, and its Cedar "
            "policies are not evaluated; this holds if they let the call through."
        )
        return PathAssumption(AssumptionKind.LIMITED_BY, named, text)


def policy_engine_assumption(
    gateway: ScopeNode,
    nodes: Mapping[str, ScopeNode],
    engines: PolicyEngines | None = None,
) -> PathAssumption | None:
    """What a call through a gateway rests on because of its policy engine; None for nothing.

    The rule is ``PolicyEngines.assumption``. ``engines`` is the index of the policies
    of ``nodes``; a caller that asks about many gateways builds it once with
    ``PolicyEngines.of`` and passes it, and without it the policies are read again.
    """
    index = engines if engines is not None else PolicyEngines.of(nodes)
    return index.assumption(gateway, nodes)

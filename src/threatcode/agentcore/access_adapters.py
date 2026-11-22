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
- ``graph_roles``: the role assembly of a graph (``InfraGraph.roles``).
- ``default_catalog``: the capability catalog (``threatcode.agentcore.capabilities``),
  adapted to ``access.CapabilityCatalog`` by ``access_catalog``.
- ``open_gateway_targets`` and ``resource_policies``: the two readings of the graph
  that are about AgentCore resources and not about roles: which targets a gateway
  forwards to, and which resource policy is attached to what.
- ``stated_but_unreadable``: whether a policy that could not be read is one the input
  states. That decides the class of the gap it leaves: input that is there and was not
  analyzed makes a scan incomplete, a document the input does not hold does not.

Nothing here decides anything about access.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol

from threatcode.agentcore import capabilities, model, snapshots, tc_facts
from threatcode.agentcore.access_iam import GENERATED_SUFFIX, GENERATED_SUFFIX_LENGTH
from threatcode.agentcore.normalize import KIND_FACT, PROBLEM_FACT, TC_KEY, UNKNOWN
from threatcode.iam import identity
from threatcode.iam import roles as iam_roles
from threatcode.iam.evaluate import Binding
from threatcode.iam.policy import Known, OpaquePolicy, PolicyValue, Segment, Unresolved
from threatcode.iam.roles import AttributePath, RoleAssembly, RolePolicy, ValuePosition
from threatcode.ir import policy_documents as ir_documents
from threatcode.ir import values as ir
from threatcode.models.report import NotEvaluableReason
from threatcode.models.threat import AssumptionKind, PathAssumption

if TYPE_CHECKING:
    from threatcode.agentcore.access import Capability, CapabilityCatalog
    from threatcode.ir.graph import InfraGraph
    from threatcode.ir.nodes import InfraNode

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
    "NO_INBOUND_AUTH",
    "OPTIONAL_ROLE_KINDS",
    "RUNTIME",
    "SEALED_KINDS",
    "UNREADABLE_REASON",
    "AttachedPolicies",
    "EmptyCatalog",
    "ForwardedTo",
    "NodeArns",
    "RoleArns",
    "arn_format_of",
    "composed_arn",
    "continued_by",
    "cut_above",
    "declared_type",
    "default_catalog",
    "facts_of",
    "graph_roles",
    "kind_of",
    "normalization_problem",
    "open_gateway_targets",
    "resource_policies",
    "spelled",
    "stated_but_unreadable",
    "stated_identity",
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


def facts_of(node: InfraNode) -> Mapping[str, object]:
    """The derived facts of a node: the mapping under ``_tc``, empty when it has none.

    At merge this can become ``model.facts_of(node.properties) or {}``; the behaviour is
    the same.
    """
    properties = node.properties
    found = properties.get(TC_KEY) if isinstance(properties, Mapping) else None
    return found if isinstance(found, Mapping) else _NO_FACTS


def kind_of(node: InfraNode) -> str | None:
    """The ``kind`` fact of a node; None for a node that states none."""
    kind = facts_of(node).get(KIND_FACT)
    if isinstance(kind, str) and kind and kind != UNKNOWN:
        return kind
    return None


def normalization_problem(node: InfraNode) -> str | None:
    """The sentence the normalizer left on a node it failed on; None when it did not."""
    problem = facts_of(node).get(PROBLEM_FACT)
    return problem if isinstance(problem, str) and problem else None


def while_it_exists(node: InfraNode) -> PathAssumption | None:
    """What reaching a node rests on when the input creates the node only under a condition.

    None for a node that is always there. A resource with a ``Condition`` exists only
    where the condition holds when the template is deployed, which the template does
    not say: a path into it, or out of it, holds on the assumption that it does.
    """
    if node.existence is not ir.Certainty.CONDITIONAL:
        return None
    condition = f"the condition {node.condition}" if node.condition else "a condition"
    return PathAssumption(
        AssumptionKind.CONDITIONAL_REFERENCE,
        node.id,
        f"{node.id} is created only when {condition} of the template holds.",
    )


# -- The ARN of a node (threatcode.iam.roles.node_arn and the vendored ARN formats) -------------


class NodeArns(Protocol):
    """The ARN of each node, in the forms the questions to the evaluator use."""

    def arn(self, node: InfraNode) -> PolicyValue:
        """The ARN of ``node`` as the policies of the same input refer to it."""
        ...

    def spelled(self, node: InfraNode) -> PolicyValue:
        """The same ARN written out: text, the references of the deployment and of names.

        A policy can name a node by the reference of its ARN or spell the ARN out
        around the id of the node; ``bindings`` says that the two are one. Where the
        ARN cannot be written out, or ``arn`` already is, this is ``arn(node)``. The
        analysis reads from it which other nodes the ARN names (the engine of a
        policy), and what the node lies under.
        """
        ...

    def bindings(self, nodes: Sequence[InfraNode]) -> tuple[Binding, ...]:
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
    """The characters that start the ARN of what lies under a resource of a kind.

    Read from the ARN formats of the vendored service reference: a resource type of
    the same service whose format is the format of the kind and more lies under it,
    and the character that follows there is what starts it. The objects of a bucket
    are ``<bucket>/<key>``, so ``/`` continues a bucket; the versions of a function
    are ``<function>:<version>``, so ``:`` continues a function; the reference lists
    nothing under a secret, a role or a repository, so nothing continues them, and
    ``<role>/more`` is another role. Empty for a kind the identity table does not
    know: nothing is then known to lie under it.
    """
    resource = _resource_types_by_kind().get(kind, "")
    service = resource.partition(":")[0]
    try:
        own = arn_format_of(resource)
        others = snapshots.iam_resource_types(service)
    except (LookupError, snapshots.SnapshotError):
        return frozenset()
    return starts_under(own, [other for listed in others for other in listed.arn_formats])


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
            if colons < _ARN_COLONS:
                if segment.colons != 0:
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
# characters AWS adds, and the property that states that name in either dialect. The
# id of a secret is its name and six characters (identity table: ``name-suffix``).
_SUFFIXED: Final[Mapping[str, tuple[str, ...]]] = {"secretsmanager:Secret": ("Name", "name")}
# How many characters AWS adds to the name of a secret, after the hyphen
_SUFFIX_LENGTH: Final = GENERATED_SUFFIX_LENGTH
# The property that states the path of a role or a managed policy, in either dialect
_PATH_PROPERTIES: Final = ("Path", "path")
# The IAM resource types whose ARN holds a path, and the text the path follows
_PATHED: Final[Mapping[str, str]] = {"iam:role": ":role/", "iam:policy": ":policy/"}
_NO_PATH: Final = "/"


@functools.cache
def _name_properties(resource_type: str) -> tuple[str, ...]:
    """The properties that state the name of a resource of a type, in either dialect.

    In a template it is the one property ``Ref`` returns, for a type whose ``Ref`` is
    its name (``identity.Identity.ref``); in a plan the attributes the identity table
    lists as the name.
    """
    found: list[str] = []
    row = identity.template_identity(resource_type)
    if row is not None and row.ref == iam_roles.NAME:
        try:
            returned = snapshots.ref_returns(row.cloudformation)
        except snapshots.SnapshotError:
            returned = ()
        if len(returned) == 1:
            found.append(returned[0])
    row = identity.plan_identity(resource_type)
    if row is not None:
        found.extend(name for name, canonical in row.attributes if canonical == iam_roles.NAME)
    return tuple(found)


def _stated_name(node: InfraNode) -> str | None:
    """The name of a node, where the input states it as text."""
    for name in _name_properties(node.resource_type):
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

    def __init__(self, nodes: Mapping[str, InfraNode] | None = None) -> None:
        self._spelled: dict[str, PolicyValue] = {}
        self._nodes: Mapping[str, InfraNode] = nodes if nodes is not None else {}

    def arn(self, node: InfraNode) -> PolicyValue:
        return iam_roles.node_arn(node)

    def spelled(self, node: InfraNode) -> PolicyValue:
        found = self._spelled.get(node.id)
        if found is None:
            found = self._write_out(node)
            self._spelled[node.id] = found
        return found

    def bindings(self, nodes: Sequence[InfraNode]) -> tuple[Binding, ...]:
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

    def _write_out(self, node: InfraNode) -> PolicyValue:
        arn = iam_roles.node_arn(node)
        if arn.is_known:
            added = self._stated_suffix(node, arn)
            if added is None:
                return arn
            shape = iam_roles.AttributeShape(GENERATED_SUFFIX, literal=True, colons=0)
            return PolicyValue.of(added[0], iam_roles.node_attribute_segment(node.id, shape))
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
        node: InfraNode, written: PolicyValue, own: Segment, properties: Sequence[str]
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
    def _stated_suffix(cls, node: InfraNode, arn: PolicyValue) -> tuple[str, str] | None:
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
    def _resource_type(node: InfraNode) -> str:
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
        address = facts.get(fact) if fact is not None else None
        return address if isinstance(address, str) and address and address != UNKNOWN else None

    @staticmethod
    def _with_path(
        node: InfraNode, written: PolicyValue, arn: PolicyValue, before_path: str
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


# -- The roles of a graph (InfraGraph.roles) -----------------------------------------------------


def graph_roles(graph: InfraGraph) -> RoleAssembly:
    """The role assembly of a graph; an empty one for a graph that carries none.

    ``InfraGraph.from_parsed`` fills ``InfraGraph.roles``. Something that stands in for
    a graph without that attribute has no role that is known: every entry point is
    then reported with a role that could not be evaluated.
    """
    found = getattr(graph, "roles", None)
    return found if isinstance(found, RoleAssembly) else RoleAssembly()


# -- The capability catalog (threatcode.agentcore.capabilities) --------------------------------


class EmptyCatalog:
    """A catalog without capabilities: nothing is asked and nothing is reached."""

    def capabilities(self) -> Sequence[Capability]:
        return ()

    def get(self, capability_id: str) -> Capability | None:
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


def _dialect(graph: InfraGraph) -> tc_facts.Dialect:
    template = graph.format_type == "cloudformation"
    return tc_facts.Dialect.CLOUDFORMATION if template else tc_facts.Dialect.TERRAFORM


def _reading_paths(fact: str, kind: model.Kind, graph: InfraGraph) -> tuple[str, ...]:
    """The properties a fact of a kind is read from, in the dialect of a graph."""
    return tuple(
        reading.path for reading in tc_facts.fact(fact).derivation(kind).of(_dialect(graph))
    )


def stated_identity(node: InfraNode) -> frozenset[str]:
    """The texts the input states for what identifies a node: its ARN, its id, its name.

    A plan over infrastructure that is deployed already states them; a plan that
    creates the node, and a template, state at most the name. A property of another
    resource that holds one of these texts names this node, exactly as a reference to
    the attribute does: the text of an ARN or an id that AWS made is the text of no
    other resource.
    """
    names: list[str] = list(_name_properties(node.resource_type))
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
    node: InfraNode, paths: Sequence[str], named: InfraNode, graph: InfraGraph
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
    node: InfraNode, paths: Sequence[str], named: InfraNode, graph: InfraGraph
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


def open_gateway_targets(graph: InfraGraph, gateway: str) -> tuple[ForwardedTo, ...]:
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
        fact = facts_of(node).get(GATEWAY)
        if isinstance(fact, str) and fact != gateway and fact in graph.nodes:
            continue
        named = _names(node, paths, entry, graph) if fact == gateway else None
        if named is not None:
            found.append(named)
        elif not _names_another(node, paths, entry, graph):
            found.append(ForwardedTo(node.id, undecided=True))
    return tuple(found)


# -- Resource policies -------------------------------------------------------------------------

_RUNTIME_ENDPOINT: Final = model.Kind.RUNTIME_ENDPOINT.value


@dataclass(frozen=True)
class AttachedPolicies:
    """The resource policies of a graph, by the node each is attached to.

    ``by_target`` holds, by node address, the policies attached to the node: to the
    node itself, and for a runtime also to one of its endpoints. ``anywhere`` are the
    policies whose attachment the input does not settle: each may be attached to any
    resource that can carry one. ``pin_operators`` and ``pin_key`` describe the one
    Deny with a condition that is read (``access_iam.CallerPin``). ``unreadable`` are
    the labels of the policies whose document the input states and that could not be
    read (``stated_but_unreadable``): a hop that is conditional on one of them leaves
    the role that takes it not evaluated in full.
    """

    by_target: Mapping[str, tuple[RolePolicy, ...]]
    anywhere: tuple[RolePolicy, ...] = ()
    pin_operators: tuple[str, ...] = ()
    pin_key: str = ""
    unreadable: frozenset[str] = frozenset()

    def of(self, address: str) -> tuple[RolePolicy, ...]:
        return self.by_target.get(address, ())

    def unreadable_on(self, address: str) -> tuple[RolePolicy, ...]:
        """The policies on a node, or maybe on it, that the input states unreadably."""
        return tuple(
            policy
            for policy in (*self.of(address), *self.anywhere)
            if policy.label in self.unreadable
        )


def resource_policies(graph: InfraGraph) -> AttachedPolicies:
    """Read every resource policy of a graph, with what it is attached to.

    Where a resource policy is, which fact says what it is attached to, which property
    holds its document and what a caller pin looks like is what the capability catalog
    says (``capabilities.RESOURCE_POLICY``). The document is read as every other policy
    document is (``threatcode.iam.roles.role_policy``): one that cannot be read is
    opaque, never one that says nothing.
    """
    described = capabilities.RESOURCE_POLICY
    dialect = _dialect(graph).value
    paths = [path for written, _, path in described.document if written == dialect]
    nodes = graph.nodes
    by_target: dict[str, list[RolePolicy]] = {}
    anywhere: list[RolePolicy] = []
    unreadable: set[str] = set()
    for address, node in sorted(nodes.items()):
        if kind_of(node) != described.kind.value or not paths:
            continue
        policy = iam_roles.role_policy(node, tuple(paths[0].split(".")), graph)
        if stated_but_unreadable(policy, graph):
            unreadable.add(policy.label)
        attached = facts_of(node).get(described.attached_by)
        target = nodes.get(attached) if isinstance(attached, str) else None
        if target is not None and kind_of(target) == _RUNTIME_ENDPOINT:
            # A policy on an endpoint governs the calls that go to its runtime through it
            runtime = facts_of(target).get(RUNTIME)
            target = nodes.get(runtime) if isinstance(runtime, str) else None
        if target is None:
            anywhere.append(policy)
        else:
            by_target.setdefault(target.id, []).append(policy)
    attached_to = {key: tuple(found) for key, found in by_target.items()}
    return AttachedPolicies(
        attached_to,
        tuple(anywhere),
        described.caller_pin_operators,
        described.caller_pin_key,
        frozenset(unreadable),
    )


# -- What is in the input and could not be read -------------------------------------------------

# The reason a role is filed under when a policy the input states for it could not be
# read: of the class that makes a scan incomplete. The role assembly files every policy
# it cannot read under a reason of the other class (``POLICY_OPAQUE`` and the two beside
# it), because it does not tell a document that is computed when the input is deployed
# from text that is there and is no policy. The analysis tells them apart
# (``stated_but_unreadable``) and files the second kind under this reason. It is the one
# place that names the reason, so a reason of its own is a change of this line.
UNREADABLE_REASON: Final = NotEvaluableReason.PROPERTIES_UNREADABLE

# The property that holds the document of a managed policy resource, in either dialect:
# where the document of a permissions boundary is, seen from the role that names it
_MANAGED_DOCUMENTS: Final[tuple[AttributePath, ...]] = (("PolicyDocument",), ("policy",))


def _known_throughout(value: ir.Value) -> bool:
    """Whether a value holds nothing that is decided outside the input.

    No part of it is unknown (a parameter, an import, a value known after apply), no
    list or mapping in it is open, and no condition of the template chooses a part of
    it. A reference to a resource of the same input is something the input states.
    """
    stack: list[ir.Value | None] = [value]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if isinstance(current, ir.Scalar):
            if any(isinstance(segment, ir.Unknown) for segment in current.segments):
                return False
        elif isinstance(current, ir.ListValue):
            if current.rest is not None:
                return False
            stack.extend(current.items)
        elif isinstance(current, ir.MapValue):
            if current.rest is not None:
                return False
            stack.extend(child for _, child in current.entries)
        else:
            return False
    return True


def _stated(found: ir_documents.PolicyDocument | None) -> bool:
    """Whether the input holds a document itself, and all of it.

    True for text that is no policy document (``MALFORMED_POLICY``) and for a document
    the input states in which nothing is unknown: no parameter, no computed value, no
    part a transform may add to, no value a condition of the template decides. For a
    choice between documents that holds when it holds for every one of them that is
    set. A document that was rebuilt from a data source is what is probably deployed
    and not what the input holds; an attribute that is not set states nothing.
    """
    options = found.options if isinstance(found, ir_documents.DocumentChoice) else (found,)
    stated = False
    for option in options:
        if option is None:
            continue
        if isinstance(option, ir_documents.OpaqueDocument):
            if option.reason is not ir.UnknownReason.MALFORMED_POLICY:
                return False
        elif isinstance(option, ir_documents.RenderedDocument):
            if not _known_throughout(option.document):
                return False
        else:
            return False
        stated = True
    return stated


def _reads_as(
    node: InfraNode, attribute: AttributePath, graph: InfraGraph, policy: OpaquePolicy, reason: str
) -> bool:
    """Whether reading ``attribute`` of ``node`` is what gave an opaque policy its reason.

    The attribute is read again as the role assembly read it
    (``threatcode.iam.roles.role_policy``). So a policy that is opaque for another
    cause than its document, as every policy of a role is whose resolution was cut
    short, is never taken to be one the input states.
    """
    read = iam_roles.role_policy(node, attribute, graph).document
    return (
        isinstance(read, OpaquePolicy)
        and not read.over_limit
        and not policy.over_limit
        and reason == policy.reason
        and (read.reason == reason or f"{read.source}: {read.reason}" == reason)
    )


def stated_but_unreadable(policy: RolePolicy, graph: InfraGraph) -> bool:
    """Whether a policy could not be read although the input holds its document.

    That is input which is there and was not analyzed: text that is no JSON, a
    document that is no policy or that AWS would refuse. It is told from a document
    whose text the input does not hold (a value known only after apply, text built
    around references, a document a condition of the template decides), from one the
    input only names (a managed policy by ARN), and from one over a size limit of the
    evaluator, which has a reason of its own (``EVALUATION_LIMIT``).

    The answer is read from where the input states the document
    (``RolePolicy.holder`` and ``RolePolicy.attribute``) and from the kinds of document
    the resolver tells apart (``threatcode.ir.policy_documents``), never from the words
    of a reason. A permissions boundary is stated by the policy resource the role
    names: the document is looked for there. False for a policy that was read, and
    whenever the input does not prove the document to be its own.
    """
    document = policy.document
    if not isinstance(document, OpaquePolicy) or document.over_limit or document.allow_only:
        return False
    holder = graph.get_node(policy.holder) if policy.holder else None
    if holder is None or not policy.attribute:
        return False
    if _reads_as(holder, policy.attribute, graph, document, document.reason):
        return _stated(holder.policy_document(policy.attribute))
    # A boundary: the attribute names a policy resource, and that one holds the document
    for read in ir.reads_of(holder.attribute(policy.attribute)):
        named = graph.get_node(read.address) if isinstance(read, ir.NodeAttribute) else None
        if named is None or named.id == holder.id:
            continue
        for attribute in _MANAGED_DOCUMENTS:
            if named.attribute(attribute) is None:
                continue
            if _reads_as(named, attribute, graph, document, document.reason):
                return _stated(named.policy_document(attribute))
    return False

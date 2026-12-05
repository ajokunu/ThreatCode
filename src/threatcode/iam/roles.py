"""Roles as the IAM evaluator takes them, assembled from the resource graph.

This module is the one place where the resource graph and its resolved values
(``threatcode.ir``) meet the IAM evaluator (``threatcode.iam.policy``, ``match``
and ``evaluate``). The evaluator knows nothing about templates and plans; it is
handed policies whose strings are ``PolicyValue``. What is written here decides
how much the evaluator can prove, so it is a contract and not a convenience:

1. the naming of references: one stable string per attribute of a node, per
   pseudo parameter and per template parameter (``node_reference`` and the
   functions beside it);
2. the conversion of a resolved value into a ``PolicyValue``: exactly how
   ``literal``, ``colons`` and ``node`` are set (``policy_value``);
3. the role model: every policy that applies to a role, where each comes from,
   what the role is bound to, and what about it could not be evaluated
   (``RoleModel``, ``assemble_roles``).

The reference names, the pseudo parameter table, the conversion and the
consistency checks of the model are implemented here. The identity table is
``threatcode.iam.identity``, the reading of a policy document
``threatcode.iam.documents`` and the pass over the graph, with the facts it
derives, ``threatcode.iam.assembly``.

Reference names
===============

The evaluator compares references by their ``ref`` string: two segments with the
same non-empty ``ref`` hold the same text. So the same thing must always get the
same name, and two different things never the same one.

- An attribute of a node: ``node_reference(address, attribute)``, for example
  ``node:RuntimeA#arn``. ``address`` is the node address (``ScopeNode.id``).
  ``attribute`` is canonical: what the attribute is, not how the input spelled
  it. ``ARN``, ``ID`` and ``NAME`` are the three every resource can have; a
  CloudFormation ``Ref``, ``Fn::GetAtt X.Arn`` and a Terraform ``.arn`` that all
  return the ARN of one node all get ``node:X#arn``. ``attribute_shape`` maps
  the written form to the canonical one. ``REF`` is a CloudFormation ``Ref``
  whose return value is not settled (the id or the ARN of a runtime, a code
  interpreter or a browser; fact ``cfn.ref.runtime-value``). ``OBJECT`` is a
  Terraform read that does not name the attribute. Anything else is
  ``written_attribute(name)``: the attribute as the input wrote it, which is
  never one of the canonical names.
- A CloudFormation pseudo parameter: ``pseudo_reference(name)``, for example
  ``pseudo:AWS::AccountId``. The same three names (``ACCOUNT_REFERENCE``,
  ``REGION_REFERENCE``, ``PARTITION_REFERENCE``) stand for the account, region
  and partition a Terraform plan is applied to, so the ARN of a node is written
  the same way in both dialects.
- A template parameter: ``parameter_reference(name)``. A value imported from
  another stack: ``import_reference(export)``, when the export name is text.
  Both are the same text wherever they stand, which is why the name alone
  identifies them.
- Any other part that the input does not determine is the same text only as
  the very same part: ``threatcode.ir.resolved`` gives each one the occurrence it
  is (the resource it was found in, its number there, and the path that was
  looked up below it), and two parts that were written the same way, or that
  read the same attribute, are two occurrences. Its name is
  ``unknown_reference(resource, serial, below)``, for example
  ``unknown:Role#3``.
- A part whose occurrence names no resource gets no name (an empty ``ref``):
  nothing says that two such values hold the same text. What was looked up
  below a parameter is of that kind: the ``Statement`` of a document given by a
  parameter is a part of its own, not the text of the parameter.

Flags
=====

``policy_value`` turns each segment of a resolved scalar into one segment of a
``PolicyValue``. Read ``threatcode.iam.policy.Unresolved`` for what each flag
promises to the matcher; a wrong ``literal`` turns into a wrong ``definite``.

CloudFormation segments:

- ``Literal(text)``: ``Known(text)``.
- ``PseudoParameter(name)``: ``pseudo_parameter_segment(name)``. For the six
  parameters of ``PSEUDO_PARAMETERS`` the text is generated or constrained by
  AWS, so ``literal`` is True and ``colons`` is exact (0, or 5 for
  ``AWS::StackId``); any other name gets ``literal`` False and ``colons`` None.
  ``node`` is False.
- ``NodeAttribute``: ``node_attribute_segment(address, shape)`` with the shape
  ``attribute_shape`` gives: ``node`` is True; ``literal`` is True exactly when
  the attribute is an ARN, an id or a name that AWS generates or constrains
  (never for an attribute the table does not know, which may be text a person
  typed, such as the value of an SSM parameter or an attribute of a custom
  resource); ``colons`` is the exact count for the resource type (5 for most
  ARNs, 6 for the ARN of a Lambda function or a secret, 0 for an id or a name)
  and None where the table does not state it. The certainty of the reference
  is not a flag: a reference inside an option of an ``Fn::If`` reaches the
  policy as a statement that is conditional (see ``role_policy``).
- ``Unknown`` with the reason "parameter" and no occurrence:
  ``parameter_segment(name)``: ``literal`` False (a person types the value),
  ``colons`` None, ``node`` False.
- ``Unknown`` with the reason "import_value", an export name and no
  occurrence: the same with ``import_reference``.
- Any other ``Unknown``: a segment named by its occurrence
  (``unknown_reference``) that promises nothing else: ``literal`` False,
  ``colons`` None, ``node`` False. Without an occurrence that names a resource:
  ``Unresolved()``.

Terraform values:

- A value the plan knows is text: ``Known(text)``. A plan holds no expression
  text, so a known value has no reference in it; it is compared as text.
- A computed read: a scalar that is unknown at plan time and reads exactly one
  attribute of one node (``threatcode.ir.resolved.node_scope`` gives a scope).
  It becomes the same segment as a CloudFormation ``NodeAttribute`` of that
  node, so that a grant written as ``aws_bedrockagentcore_memory.m.arn``
  compares equal to the ARN of that memory. That is an assumption, not a fact:
  the plan records that the expression reads the attribute, not that it is the
  attribute. ``ConvertedValue.assumptions`` then holds a ``COMPUTED_READ``
  assumption, and everything that rests on the value is at best conditional.
  A read that does not name the attribute (``Access.OBJECT``) is taken to be
  the ARN of the node where an ARN is expected (``ValuePosition.RESOURCE``,
  ``PRINCIPAL`` and ``ARN``) and is ``OBJECT`` with ``literal`` False anywhere
  else. What the same expression may read besides (``AnyInstance``) is listed
  in ``ConvertedValue.unknown_reach`` and is never a finding.
- Any other unknown value (several reads, a read that was not followed, no
  read at all): a segment named by its occurrence, as in a template.

Recovered documents (``aws_iam_policy_document`` rebuilt from configuration):
their leaves are converted like any other Terraform value. The document as a
whole is an assumption: its ``RolePolicy`` has the provenance
``RECOVERED_ASSUMED``, carries a ``RECOVERED_DOCUMENT`` assumption with the
sentence of the resolver, and caps every grant from it at conditional
(``RolePolicy.certainty_cap``).

Raw ``.tf`` input: every expression is unknown and reads nothing, so a policy
that is not one plain JSON string is opaque and its role is not evaluable.

What a consumer must not do: build a ``PolicyValue`` for a node any other way.
``RoleModel.arn`` and ``node_arn`` give the ARN of a role and of any other node
in the form the policies use.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from threatcode.agentcore.kinds import AGENTCORE_SERVICE_PRINCIPAL
from threatcode.iam import identity
from threatcode.iam.evaluate import PolicySet, RoleCaller, ServiceCaller, trust
from threatcode.iam.match import MatchLimitError
from threatcode.iam.policy import (
    Known,
    OpaquePolicy,
    PolicyDocument,
    PolicyValue,
    Segment,
    Statement,
    Unresolved,
)
from threatcode.ir import resolved as ir
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import (
    AssumptionKind,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
    weakest_certainty,
)

if TYPE_CHECKING:
    from threatcode.agentcore.access_scope import AccessScope, ScopeNode
    from threatcode.ir.resolved import Access, Scalar

__all__ = [
    "ACCOUNT_REFERENCE",
    "ARN",
    "ID",
    "MAX_ALTERNATIVES",
    "NAME",
    "OBJECT",
    "PARTITION_REFERENCE",
    "PLAN_TRUST",
    "PSEUDO_PARAMETERS",
    "REF",
    "REGION_REFERENCE",
    "TEMPLATE_TRUST",
    "AttributePath",
    "AttributeShape",
    "BoundResource",
    "ConvertedValue",
    "ReferenceShape",
    "RoleAssembly",
    "RoleModel",
    "RolePolicy",
    "UnresolvedRole",
    "ValuePosition",
    "assemble_roles",
    "assumed",
    "attribute_shape",
    "deployment_partition",
    "import_reference",
    "may_trust_the_service",
    "node_arn",
    "not_collected_detail",
    "node_attribute_segment",
    "node_reference",
    "parameter_reference",
    "parameter_segment",
    "policy_label",
    "policy_value",
    "pseudo_parameter_segment",
    "pseudo_reference",
    "role_facts",
    "role_policy",
    "trust_attribute",
    "unknown_parts",
    "split_node_reference",
    "unknown_reference",
    "written_attribute",
]

# The path of an attribute inside the properties of a resource: mapping keys and list
# indexes. The same type as threatcode.ir.resolved.AttributePath.
AttributePath = tuple[str | int, ...]

# -- Reference names -------------------------------------------------------------------------

_NODE_PREFIX: Final = "node:"
_PSEUDO_PREFIX: Final = "pseudo:"
_PARAMETER_PREFIX: Final = "param:"
_IMPORT_PREFIX: Final = "import:"
_WRITTEN_PREFIX: Final = "attr:"
_UNKNOWN_PREFIX: Final = "unknown:"
_SEPARATOR: Final = "#"

# The canonical attributes of a node; see the module docstring. The first four are the
# ones the identity table can name.
ARN: Final = identity.ARN
ID: Final = identity.ID
NAME: Final = identity.NAME
REF: Final = identity.REF
OBJECT: Final = "object"
_CANONICAL: Final = frozenset({ARN, ID, NAME, REF, OBJECT})


def _escape(text: str) -> str:
    """Write ``text`` so that it holds no separator; ``_unescape`` reverses it."""
    return text.replace("%", "%25").replace(_SEPARATOR, "%23")


def _unescape(text: str) -> str:
    return text.replace("%23", _SEPARATOR).replace("%25", "%")


def written_attribute(attribute: str) -> str:
    """The name of an attribute the identity table does not know, as the input wrote it.

    The result starts with ``attr:``, so it is never one of the canonical names: a
    Terraform attribute called ``arn`` on a resource type the table does not know is
    ``attr:arn`` and promises nothing, while ``ARN`` promises an ARN.
    """
    return _WRITTEN_PREFIX + attribute


def node_reference(address: str, attribute: str) -> str:
    """The name of one attribute of one node: ``node:<address>#<attribute>``.

    ``attribute`` is ``ARN``, ``ID``, ``NAME``, ``REF``, ``OBJECT`` or the result of
    ``written_attribute``. The name is the same for every way the input can spell the
    attribute, and different for every other attribute and node: a ``#`` or ``%`` in
    either part is escaped, so no address can be mistaken for an address and an
    attribute.

    Raises:
        ValueError: if ``attribute`` is neither canonical nor from ``written_attribute``.
    """
    if attribute not in _CANONICAL and not attribute.startswith(_WRITTEN_PREFIX):
        raise ValueError(
            f"{attribute!r} is not a canonical attribute; pass it through written_attribute"
        )
    return f"{_NODE_PREFIX}{_escape(address)}{_SEPARATOR}{_escape(attribute)}"


def split_node_reference(reference: str) -> tuple[str, str] | None:
    """The node address and the attribute a reference names; None when it names no node.

    The inverse of ``node_reference``. Use it to compare
    ``threatcode.iam.ResourceScope.reference`` with a node.
    """
    if not reference.startswith(_NODE_PREFIX):
        return None
    address, separator, attribute = reference[len(_NODE_PREFIX) :].partition(_SEPARATOR)
    if not separator or _SEPARATOR in attribute:
        return None
    return _unescape(address), _unescape(attribute)


def pseudo_reference(name: str) -> str:
    """The name of a CloudFormation pseudo parameter, for example ``pseudo:AWS::Region``."""
    return _PSEUDO_PREFIX + name


def parameter_reference(name: str) -> str:
    """The name of a template parameter: ``param:<name>``."""
    return _PARAMETER_PREFIX + name


def import_reference(export: str) -> str:
    """The name of a value imported from another stack: ``import:<export name>``."""
    return _IMPORT_PREFIX + export


def unknown_reference(resource: str, serial: int, below: Sequence[str] = ()) -> str:
    """The name of one unknown part of one resource: ``unknown:<resource>#<serial>``.

    The three arguments are those of ``threatcode.ir.resolved.Occurrence``: the address
    of the resource the part was found in, its number among the unknown parts of that
    resource, and the path that was looked up below it, which follows as
    ``#<part>#<part>``. Two parts get the same name exactly when they are the same
    occurrence, so the name says "the same unknown text" and nothing about what the
    text is. Each component is escaped, so no two occurrences share a name.
    """
    parts = (resource, str(serial), *below)
    return _UNKNOWN_PREFIX + _SEPARATOR.join(_escape(part) for part in parts)


# The account, region and partition the input is deployed to. CloudFormation writes them
# as pseudo parameters; for a Terraform plan the same names stand for the account, region
# and partition of the provider.
ACCOUNT_REFERENCE: Final = pseudo_reference("AWS::AccountId")
REGION_REFERENCE: Final = pseudo_reference("AWS::Region")
PARTITION_REFERENCE: Final = pseudo_reference("AWS::Partition")

# A partition, where an ARN names one. Every partition AWS has starts with "aws".
_PARTITION: Final = re.compile(r"\barn:(aws(?:-[a-z]+)*):")
_DEFAULT_PARTITION: Final = "aws"


# What marks a policy document wherever it stands in the properties of a node: the
# element that holds the statements of a document (``Statement``, and ``statement`` in
# the blocks of the ``aws_iam_policy_document`` data source), and the same element
# quoted, which is how a document given as JSON text holds it
_STATEMENT_KEYS: Final = frozenset({"Statement", "statement"})
_STATEMENT_TEXT: Final = '"Statement"'


def deployment_partition(graph: AccessScope) -> str | None:
    """The partition the input is deployed to, as far as the input says; None when it does not.

    A role can never reach a resource of another partition, so a template is taken to
    be deployed where its own ARNs point. The evidence is the literal ARNs the input
    writes outside its policy documents, wherever they stand in the properties of its
    nodes (the ARN of a resource a plan states, a literal ARN another resource is
    given, the ARN a data source returns):

    - they name one partition: that one;
    - they name more than one: the input does not settle it, None;
    - they name none: ``aws``, unless a policy document names another partition, and
      then None.

    A policy document is not evidence of where the input is deployed: its statements
    are what the analysis judges, and an ARN in a grant may point at any partition. A
    document is told by its shape (an element that holds statements, as a mapping or as
    JSON text), wherever it stands, so that a resource policy, a trust policy and the
    blocks of a policy document data source are all left out. Where only a document
    names a partition other than ``aws``, which partition it is stays open, and a
    pattern that names it matches under an assumption that names the partition
    (``threatcode.agentcore.access_iam.proposed_assumptions``). A document that names
    only ``aws`` leaves the default as it is: the default is what is taken when nothing
    names any partition, and such a document does not contradict it. The pseudo
    parameter of the partition (``AWS::Partition``) is no evidence of either kind: it
    says only that the input is deployed somewhere.

    This is the rule by which the access analysis binds ``PARTITION_REFERENCE``
    (``threatcode.agentcore.access.analysis_premises``); role assembly reads a managed
    policy ARN that is written with the partition of the deployment
    (``arn:${AWS::Partition}:iam::aws:policy/...``) by the same rule, so that the two
    never disagree about where the input is deployed.

    The properties are read as they are in memory: a mapping or a list is looked into
    once (once inside a document and once outside), however often the properties hold
    it. Properties that a caller hands over without copying them first can share one
    value many times over (a YAML alias bomb is 41 lists that read as 2 ** 40 leaves) or
    contain themselves, and the walk must cost what they take in memory, not what they
    spell out.
    """
    outside: set[str] = set()
    in_documents: set[str] = set()
    seen: set[tuple[int, bool]] = set()
    pending: list[tuple[object, bool]] = [(node.properties, False) for node in graph.nodes.values()]
    while pending:
        value, in_document = pending.pop()
        if isinstance(value, str):
            if "arn:" in value:
                document = in_document or _STATEMENT_TEXT in value
                (in_documents if document else outside).update(_PARTITION.findall(value))
            continue
        if not isinstance(value, (Mapping, list, tuple)) or (id(value), in_document) in seen:
            continue
        seen.add((id(value), in_document))
        if isinstance(value, Mapping):
            pending.extend(
                (child, in_document or key in _STATEMENT_KEYS) for key, child in value.items()
            )
        else:
            pending.extend((child, in_document) for child in value)
    if len(outside) > 1:
        return None
    if outside:
        return next(iter(outside))
    if in_documents - {_DEFAULT_PARTITION}:
        return None
    return _DEFAULT_PARTITION


@dataclass(frozen=True)
class ReferenceShape:
    """What is known about the text a reference stands for.

    ``literal`` and ``colons`` are the flags of ``threatcode.iam.policy.Unresolved``:
    ``literal`` promises that the text holds no ``*``, no ``?`` and no ``${``, and
    ``colons`` is the number of colons in it, None when that is not known.
    """

    literal: bool
    colons: int | None


# What the text of each pseudo parameter promises. AWS generates the account id, the
# region, the partition, the URL suffix and the stack id, and limits a stack name to
# letters, digits and hyphens, so none of them holds a wildcard or a colon; a stack id
# is an ARN of the form arn:partition:cloudformation:region:account:stack/name/guid.
# AWS::NotificationARNs is a list and AWS::NoValue is no value: neither is in the table.
PSEUDO_PARAMETERS: Final[Mapping[str, ReferenceShape]] = MappingProxyType(
    {
        "AWS::AccountId": ReferenceShape(literal=True, colons=0),
        "AWS::Region": ReferenceShape(literal=True, colons=0),
        "AWS::Partition": ReferenceShape(literal=True, colons=0),
        "AWS::URLSuffix": ReferenceShape(literal=True, colons=0),
        "AWS::StackName": ReferenceShape(literal=True, colons=0),
        "AWS::StackId": ReferenceShape(literal=True, colons=5),
    }
)
_NOTHING_KNOWN: Final = ReferenceShape(literal=False, colons=None)


def pseudo_parameter_segment(name: str) -> Unresolved:
    """The policy segment of a pseudo parameter; see ``PSEUDO_PARAMETERS``."""
    shape = PSEUDO_PARAMETERS.get(name, _NOTHING_KNOWN)
    return Unresolved(pseudo_reference(name), shape.colons, shape.literal, node=False)


def parameter_segment(name: str) -> Unresolved:
    """The policy segment of a template parameter: a named text that promises nothing."""
    return Unresolved(parameter_reference(name), None, literal=False, node=False)


@dataclass(frozen=True)
class AttributeShape:
    """What an attribute of a node is, for IAM.

    ``canonical`` is the attribute part of the reference name: ``ARN``, ``ID``, ``NAME``,
    ``REF``, ``OBJECT`` or the result of ``written_attribute``. ``literal`` and ``colons``
    are as in ``ReferenceShape``.
    """

    canonical: str
    literal: bool
    colons: int | None


def node_attribute_segment(address: str, shape: AttributeShape) -> Unresolved:
    """The policy segment of an attribute of a node, with ``node`` set."""
    return Unresolved(
        node_reference(address, shape.canonical), shape.colons, shape.literal, node=True
    )


def attribute_shape(resource_type: str, access: Access, attribute: str) -> AttributeShape:
    """Say what an attribute of a resource is: the identity table.

    ``resource_type`` is the ThreatCode resource type of the node
    (``ScopeNode.resource_type``), ``access`` how the input referred to it and
    ``attribute`` the name as written (empty for a CloudFormation ``Ref`` and for a
    Terraform read of the whole resource).

    The rules, in this order:

    1. The table knows the attribute of the type: its canonical name with ``literal``
       True and the exact colon count. The table states, per resource type and dialect,
       which written attributes are the ARN, the id and the name, what ``Ref`` returns,
       and how many colons the ARN has. It covers at least ``aws_iam_role``, the policy
       resources, every resource kind the capability catalog names as a target, and
       every AgentCore kind; for the AgentCore types every row is checked against the
       vendored CloudFormation schemas (``threatcode.agentcore.validators``).
    2. A CloudFormation ``Ref`` whose return value the fact registry holds as unresolved
       (runtime, code interpreter, browser): ``REF``, ``literal`` True (an id and an ARN
       are both generated by AWS), ``colons`` None.
    3. Any other resource of an ``aws_`` type, attribute written ``Arn`` (``Fn::GetAtt``)
       or ``arn`` (Terraform): ``ARN``, ``literal`` True, ``colons`` None.
    4. ``Access.OBJECT``: ``OBJECT``, ``literal`` False, ``colons`` None.
    5. Everything else: ``written_attribute(attribute)`` (for a ``Ref`` the table does
       not know: ``REF``), ``literal`` False, ``colons`` None.

    A pure function of its arguments and the table; it never raises for an unknown type.

    The table is ``threatcode.iam.identity``. Two points the rules leave open are
    settled there: rule 3 is not applied to the few types whose ``Arn`` is not text AWS
    constrains (``identity.ARN_NOT_CONSTRAINED``), and for a type the table knows, rule
    3 gives the colon count of the table, or does not apply when the table says that
    the resource has no ARN.
    """
    template = access in (ir.Access.REF, ir.Access.GET_ATT)
    row = (
        identity.template_identity(resource_type)
        if template
        else identity.plan_identity(resource_type)
    )
    if row is not None:
        canonical: str | None = None
        if access is ir.Access.REF:
            canonical = row.ref
        elif access is ir.Access.GET_ATT:
            canonical = row.getatt_attribute(attribute)
        elif access is ir.Access.ATTRIBUTE:
            canonical = row.plan_attribute(attribute)
        if canonical in (ARN, ID, NAME):
            return AttributeShape(canonical, literal=True, colons=row.colons(canonical))
        if canonical == REF:
            return AttributeShape(REF, literal=True, colons=None)
    if access is ir.Access.OBJECT:
        return AttributeShape(OBJECT, literal=False, colons=None)
    if access is ir.Access.REF:
        return AttributeShape(REF, literal=False, colons=None)
    if attribute == ("Arn" if access is ir.Access.GET_ATT else "arn"):
        arn = _arn_shape(resource_type, row)
        if arn is not None:
            return arn
    return AttributeShape(written_attribute(attribute), literal=False, colons=None)


def _arn_shape(resource_type: str, row: identity.Identity | None) -> AttributeShape | None:
    """The shape of the ARN of a resource; None when it has none that is literal text.

    ``row`` is the row of the identity table for the type in the dialect at hand. For a
    type of the table the shape has its colon count. For any other ``aws_`` type it is
    an ARN whose colon count is not known, except for the types whose ARN holds text
    AWS does not constrain.
    """
    if row is not None:
        if row.arn_colons is None:
            return None
        return AttributeShape(ARN, literal=True, colons=row.arn_colons)
    if resource_type.startswith("aws_") and resource_type not in identity.ARN_NOT_CONSTRAINED:
        return AttributeShape(ARN, literal=True, colons=None)
    return None


# -- Conversion of resolved values -------------------------------------------------------------


class ValuePosition(str, Enum):
    """Where in a policy, or beside it, a value stands. It decides how a read is taken."""

    # An entry of Resource or NotResource: a pattern over ARNs
    RESOURCE = "resource"
    # The value of an AWS principal: the ARN of a role, user or account
    PRINCIPAL = "principal"
    # An attribute that names one resource by its ARN: the role of a runtime, the policy
    # of an attachment, a permissions boundary
    ARN = "arn"
    # Anything else: an action, a condition value, a name
    OTHER = "other"


@dataclass(frozen=True)
class ConvertedValue:
    """A resolved scalar as a ``PolicyValue``, with what the conversion took for granted.

    ``assumptions`` is empty when the value is exactly what the input states. Otherwise
    whatever rests on the value is at best conditional and names these. ``unknown_reach``
    are the addresses of the nodes the value may stand for instead of the one it was
    converted to (an ``AnyInstance`` read): inventory at unknown certainty, never a
    finding. They are every instance of the block the expression reads without saying
    which, so the node the value was converted to is among them when it is such an
    instance. For one such read the tuple is the one the resolver shares between all
    reads of the block: listing it costs nothing, however many instances there are.
    """

    value: PolicyValue
    assumptions: tuple[PathAssumption, ...] = ()
    unknown_reach: tuple[str, ...] = ()


def policy_value(value: Scalar, graph: AccessScope, position: ValuePosition) -> ConvertedValue:
    """Turn a resolved scalar into a ``PolicyValue``.

    The module docstring states, segment by segment, which ``ref`` each part gets and
    how ``literal``, ``colons`` and ``node`` are set; this function is that table and
    nothing else. ``graph`` gives the resource type of each node a segment names (for
    ``attribute_shape``); a reference to an address that is not a node of the graph is
    converted like any other unknown value, to ``Unresolved()``.

    The result is canonical in the sense of ``PolicyValue`` (neighbouring known text is
    merged), and equal scalars give equal results. The function does not read the
    policy language: ``${aws:username}`` in known text stays known text, and
    ``parse_policy`` decides what it means from the version of the document.

    A reference that holds under a condition (a node attribute inside an option of an
    ``Fn::If``) is converted like any other, and the result carries a
    ``CONDITIONAL_REFERENCE`` assumption: the text is that attribute only where the
    option is the one deployed.

    It never raises for a value the resolvers can produce, and it takes time linear in
    the number of segments.
    """
    computed = _computed_read(value)
    if computed is not None:
        return _computed_value(computed, graph, position)
    segments: list[Segment] = []
    assumptions: dict[PathAssumption, None] = {}
    for segment in value.segments:
        if isinstance(segment, ir.Literal):
            segments.append(Known(segment.text))
        elif isinstance(segment, ir.PseudoParameter):
            segments.append(pseudo_parameter_segment(segment.name))
        elif isinstance(segment, ir.NodeAttribute):
            converted = _node_segment(segment, graph)
            segments.append(converted)
            if converted.ref and segment.certainty is ir.Certainty.CONDITIONAL:
                assumptions.setdefault(_conditional_reference(segment.address, converted.ref))
        else:
            segments.append(_unknown_segment(segment))
    return ConvertedValue(PolicyValue(tuple(segments)), tuple(assumptions))


def _computed_read(value: Scalar) -> ir.NodeScope | None:
    """The one node a Terraform value that is unknown at plan time reads; None otherwise."""
    if len(value.segments) != 1 or not isinstance(value.segments[0], ir.Unknown):
        return None
    return ir.node_scope(value)


def _node_segment(read: ir.NodeAttribute, graph: AccessScope) -> Unresolved:
    """The policy segment of a node attribute; anonymous when the graph has no such node."""
    node = graph.get_node(read.address)
    if node is None:
        return Unresolved()
    shape = attribute_shape(node.resource_type, read.access, read.attribute)
    return node_attribute_segment(read.address, shape)


def _unknown_segment(segment: ir.Unknown) -> Unresolved:
    """The policy segment of a part the input does not determine.

    Two segments carry the same name only when the parts are the same unknown text. A
    part without an occurrence is identified by its reason and its name, which holds
    for a parameter and for an import under a known name. Every other part is the
    occurrence it is: the name is made of that, and of nothing the part has in common
    with another one (its reason, how it was written, what it reads). A part whose
    occurrence names no resource cannot be told from another such part, so it gets no
    name at all.
    """
    occurrence = segment.occurrence
    if occurrence is None:
        if segment.reason is ir.UnknownReason.PARAMETER and segment.detail:
            return parameter_segment(segment.detail)
        if segment.reason is ir.UnknownReason.IMPORT_VALUE and segment.detail:
            return Unresolved(import_reference(segment.detail), None, literal=False, node=False)
        return Unresolved()
    if not occurrence.resource:
        return Unresolved()
    name = unknown_reference(occurrence.resource, occurrence.serial, occurrence.below)
    return Unresolved(name, None, literal=False, node=False)


def _conditional_reference(address: str, reference: str) -> PathAssumption:
    return PathAssumption(
        AssumptionKind.CONDITIONAL_REFERENCE,
        reference,
        f"The reference to {address} holds under a condition of the input or is inferred "
        "from it: a branch of Fn::If, or the instance of the same key of a counted "
        "resource.",
    )


_ARN_POSITIONS: Final = frozenset(
    {ValuePosition.RESOURCE, ValuePosition.PRINCIPAL, ValuePosition.ARN}
)


def _computed_value(
    scope: ir.NodeScope, graph: AccessScope, position: ValuePosition
) -> ConvertedValue:
    """A Terraform computed read as the attribute it reads, on the assumption that it is it."""
    read = scope.reference
    node = graph.get_node(read.address)
    if node is None:
        return ConvertedValue(PolicyValue((Unresolved(),)))
    shape = attribute_shape(node.resource_type, read.access, read.attribute)
    if read.access is ir.Access.OBJECT and position in _ARN_POSITIONS:
        # The plan does not name the attribute; where an ARN is expected it is taken to
        # be the ARN of the node
        arn = _arn_shape(node.resource_type, identity.plan_identity(node.resource_type))
        if arn is not None:
            shape = arn
    segment = node_attribute_segment(read.address, shape)
    assumptions = [
        PathAssumption(
            AssumptionKind.COMPUTED_READ,
            segment.ref,
            f"The value is known only after apply and reads {read.address}; it is taken to "
            f"be exactly the {_attribute_words(shape.canonical)} of that resource, which a "
            "plan cannot show.",
        )
    ]
    if read.certainty is ir.Certainty.CONDITIONAL:
        assumptions.append(_conditional_reference(read.address, segment.ref))
    return ConvertedValue(
        PolicyValue((segment,)), tuple(assumptions), _unknown_reach(scope.unknown_reach)
    )


def _attribute_words(canonical: str) -> str:
    """A canonical attribute in words, for the sentence of an assumption."""
    if canonical == ARN:
        return "ARN"
    if canonical in (ID, NAME):
        return canonical
    if canonical == OBJECT:
        return "value"
    if canonical.startswith(_WRITTEN_PREFIX):
        return f"attribute {canonical[len(_WRITTEN_PREFIX) :]}"
    return "identifier"


def _unknown_reach(reach: Sequence[ir.AnyInstance]) -> tuple[str, ...]:
    """The addresses a value may stand for instead; see ``ConvertedValue.unknown_reach``."""
    if not reach:
        return ()
    if len(reach) == 1:
        return reach[0].addresses
    found: dict[str, None] = {}
    for entry in reach:
        for address in entry.addresses:
            found.setdefault(address)
    return tuple(found)


def node_arn(node: ScopeNode) -> PolicyValue:
    """The ARN of a node as the policies of the same input refer to it.

    For a node whose type the identity table knows this is one segment,
    ``node_attribute_segment(node.id, <the ARN shape of the type>)``, so that a policy
    which names the node by reference matches it for certain. When the input states
    the ARN as text (a Terraform plan that updates a resource that exists), it is that
    text. For a node whose type has no ARN in the table the result is ``Unresolved()``:
    nothing can be proven to match it.

    The access analysis asks the evaluator about this value and about nothing it built
    itself. To let a policy that spells the ARN out (a literal prefix followed by the id
    of the node) match as well, it passes a binding from the ARN reference to the
    composed form, with ``ACCOUNT_REFERENCE``, ``REGION_REFERENCE`` and
    ``PARTITION_REFERENCE`` where the ARN format has the account, region and partition.
    Where this function returns text, a policy of the same plan that reads the ARN
    through a value that is not known yet names it by reference
    (``node_reference(node.id, ARN)``); binding that reference to the text makes the two
    meet.

    A type that the two dialects use for resources of which only one has an ARN
    (``aws_iam_policy``; see ``threatcode.iam.identity``) has none here, because a node
    does not say which dialect it comes from.
    """
    colons = identity.arn_colons_of(node.resource_type)
    if colons is None:
        return PolicyValue((Unresolved(),))
    stated = _stated_arn(node)
    if stated is not None:
        return PolicyValue.known(stated)
    return PolicyValue((node_attribute_segment(node.id, AttributeShape(ARN, True, colons)),))


def _stated_arn(node: ScopeNode) -> str | None:
    """The ARN of a node where a plan states it as text; None when it does not."""
    row = identity.plan_identity(node.resource_type)
    if row is None:
        return None
    for name, canonical in row.attributes:
        if canonical != ARN:
            continue
        value = node.attribute((name,))
        text = value.text if isinstance(value, ir.Scalar) else None
        if text is not None and text.startswith("arn:"):
            return text
    return None


# -- The role model ----------------------------------------------------------------------------


def assumed(statement: Statement) -> Statement:
    """``statement`` marked as one that holds only under an assumption.

    The mark is ``threatcode.iam.Statement.assumed``. The evaluator then answers
    conditional where it would answer definite: for an Allow of the statement, and for
    a request a Deny of it would otherwise take away. What the assumption is stands in
    ``RolePolicy.assumptions``. The conditions of the statement stay as the input
    writes them, and a grant says that its statement is marked in ``Grant.assumed``.
    """
    return statement if statement.assumed else replace(statement, assumed=True)


def policy_label(holder: str, attribute: Sequence[str | int]) -> str:
    """The label of a policy the input states: ``<holder address>#<dotted path>``.

    ``holder`` is the address of the node whose property holds the document: the role
    for an inline policy and for the trust policy, the policy resource otherwise.
    ``attribute`` is the path of the document inside the properties of the holder, for
    example ``("Policies", 0, "PolicyDocument")``. The label is what
    ``threatcode.iam.StatementRef.policy`` and ``GrantEvidence.policy`` carry. An AWS
    managed policy that is attached by ARN has no holder; its label is the ARN as text.
    """
    path = ".".join(_escape(str(part)) for part in attribute)
    return f"{_escape(holder)}{_SEPARATOR}{path}"


# The most alternatives a policy lists (RolePolicy.alternatives): the ways the conditions
# of the template inside one document can fall. Each is one more document to read, and
# their number is that of the assignments of true and false to the named conditions in
# it, times the options of every choice without a name (threatcode.iam.documents._ways).
MAX_ALTERNATIVES: Final = 64


@dataclass(frozen=True)
class RolePolicy:
    """One policy that applies to a role, in the form the evaluator takes.

    ``label`` names the policy (``policy_label``, or the ARN of a managed policy) and
    equals ``document.source``, so that a statement the evaluator cites leads back
    here. ``provenance`` says where the document comes from; it is ``OPAQUE`` exactly
    when ``document`` is an ``OpaquePolicy``. ``holder`` and ``attribute`` say where
    the input states it; both are empty for a managed policy attached by ARN.

    ``supplied_from`` is the file a document came from that the user supplied for a
    customer managed policy the input names and does not define
    (``threatcode.iam.supplied``); it is set exactly when ``provenance`` is
    ``SUPPLIED``, and the evidence of every grant from the policy names it.

    ``stated`` says of a policy that could not be read that the input holds its
    document itself, so that it is input which is there and was not analyzed (text
    that is no JSON, a document AWS would refuse). It is never True for a policy that
    was read, and the role assembly is the one that sets it
    (``threatcode.iam.assembly.read_policy``); every other opaque policy leaves it
    False, which keeps the reason of a document the input does not hold.

    ``not_collected`` says of a policy that could not be read that a read of the account
    did not return it: an unknown part of its value has the reason
    ``UnknownReason.NOT_COLLECTED``, whatever the reasons of its other parts are. It
    holds what was not collected, in the words the role assembly files the gap of the
    policy with (``threatcode.iam.assembly``), and is empty for every other policy.
    ``role_policy`` sets it, so that whoever decides the reason of an opaque policy, the
    access analysis as well, files it as not collected first and never as a policy that
    lies outside the input. It is never set for a policy that was read, nor for one
    whose document the input holds (``stated``).

    ``assumptions`` are what the policy rests on. Some are about the policy as a whole:
    that a recovered document is the one deployed, that an attachment made through a
    conditional reference is in place. Its ``document`` then has every statement marked
    with ``assumed``, so the evaluator reports its Allow statements as conditional and
    treats its Deny statements as ones that may apply. The others are about single
    statements (a value that a condition of the template decides, a Terraform computed
    read): only those statements are marked, and a Deny that the input states for
    certain still denies for certain. Either way ``certainty_cap`` is conditional.

    ``alternatives`` are the documents the policy is in each way the conditions of the
    template (``Fn::If``) inside it can fall, for a fact that is about one document as
    it is deployed: such a fact holds for certain when it holds in each of them, and
    is certainly absent when it holds in none. ``document`` is what the evaluator
    takes, the one policy that says what may and what must hold over them. Every
    choice on one named condition falls the same way in a way (``ir.Choice.condition``);
    two conditions, and choices without a name, are taken to fall independently of each
    other, which may list ways the template cannot take, never fewer than it can: what
    holds in every listed way holds in every real one. An alternative is read as
    ``document`` is, without the marks a choice puts on it; one that AWS would refuse,
    or that cannot be read, is an ``OpaquePolicy``, and one in which the attribute is
    not set is a ``Policy`` without statements. ``each_way`` reads the field:

    - empty, with ``too_many_ways`` False: no condition decides anything in the
      document, which is then its only alternative (this is also so for an opaque
      policy, which has no alternatives of its own);
    - empty, with ``too_many_ways`` True: there are more than ``MAX_ALTERNATIVES``
      ways, and they are not listed. A fact then has to be read from ``document``, on
      which a statement that is not marked with ``assumed`` is there in every way.
    """

    label: str
    provenance: PolicyProvenance
    document: PolicyDocument
    holder: str = ""
    attribute: AttributePath = ()
    assumptions: tuple[PathAssumption, ...] = ()
    alternatives: tuple[PolicyDocument, ...] = ()
    too_many_ways: bool = False
    stated: bool = False
    supplied_from: str = ""
    not_collected: str = ""

    def __post_init__(self) -> None:
        if not self.label:
            raise ValueError("a policy of a role needs a label")
        if (self.provenance is PolicyProvenance.SUPPLIED) is not bool(self.supplied_from):
            raise ValueError(
                f"policy {self.label!r}: the file a document was supplied in is named exactly "
                "when it was supplied"
            )
        if self.document.source != self.label:
            raise ValueError(
                f"the document of policy {self.label!r} is labelled {self.document.source!r}; "
                "the two must be equal for a cited statement to lead back to its policy"
            )
        opaque = isinstance(self.document, OpaquePolicy)
        if opaque is not (self.provenance is PolicyProvenance.OPAQUE):
            raise ValueError(
                f"policy {self.label!r}: the provenance is opaque exactly when the "
                "document could not be read"
            )
        if self.provenance is PolicyProvenance.RECOVERED_ASSUMED and not any(
            entry.kind is AssumptionKind.RECOVERED_DOCUMENT for entry in self.assumptions
        ):
            raise ValueError(
                f"policy {self.label!r} is recovered, so it has to carry the assumption "
                "that says so"
            )
        if self.stated and not opaque:
            raise ValueError(
                f"policy {self.label!r} was read, so it is not one that could not be read"
            )
        if self.not_collected and (not opaque or self.stated):
            raise ValueError(
                f"policy {self.label!r} was not collected, so it could not be read and the "
                "input does not hold its document"
            )
        if opaque and (self.alternatives or self.too_many_ways):
            raise ValueError(f"policy {self.label!r} could not be read, so it has no alternatives")
        if self.too_many_ways and self.alternatives:
            raise ValueError(
                f"policy {self.label!r}: the alternatives are either listed or too many"
            )
        if len(self.alternatives) > MAX_ALTERNATIVES:
            raise ValueError(
                f"policy {self.label!r} lists {len(self.alternatives)} alternatives, "
                f"more than the {MAX_ALTERNATIVES} that are listed"
            )
        for alternative in self.alternatives:
            if alternative.source != self.label:
                raise ValueError(
                    f"an alternative of policy {self.label!r} is labelled "
                    f"{alternative.source!r}; the two must be equal"
                )

    def each_way(self) -> tuple[PolicyDocument, ...] | None:
        """The document in each way the conditions of the template can fall.

        ``(document,)`` when no condition decides anything in it; None when the ways
        are too many to list. See ``alternatives``.
        """
        if self.too_many_ways:
            return None
        return self.alternatives or (self.document,)

    @property
    def certainty_cap(self) -> ReachCertainty:
        """The most a grant from this policy can be.

        The cap of the provenance, and conditional at most when the policy rests on an
        assumption. The access analysis applies it to every grant it takes from the
        policy, whatever the evaluator answered.
        """
        cap = self.provenance.certainty_cap
        if self.assumptions:
            return weakest_certainty((cap, ReachCertainty.CONDITIONAL))
        return cap


@dataclass(frozen=True)
class BoundResource:
    """A resource that runs as a role: it is handed the role's credentials.

    ``address`` is the resource and ``attribute`` the path of the property that names
    the role (the execution role of a runtime, a code interpreter or a gateway, the
    role of a Lambda function). ``certainty`` is definite when the input states the
    binding (a CloudFormation reference outside ``Fn::If``, a Terraform value known at
    plan time that is the ARN or the name of exactly one role of the plan) and
    conditional when it rests on ``assumptions`` (a Terraform computed read, the
    instance of the same key of a ``for_each`` role, a branch of ``Fn::If``). It is
    never unknown: a resource whose role cannot be resolved to one role is listed in
    ``RoleAssembly.unresolved`` and bound to nothing.
    """

    address: str
    attribute: AttributePath
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("a binding of unknown certainty is not a binding")
        if (self.certainty is ReachCertainty.DEFINITE) is bool(self.assumptions):
            raise ValueError("a binding is conditional exactly when it rests on an assumption")


@dataclass(frozen=True)
class RoleModel:
    """Everything the input says about one IAM role.

    ``address`` and ``name`` are those of the role node. ``arn`` is the ARN of the role
    as policies refer to it (``node_arn``).

    ``identity`` holds every identity policy of the role, in the order of their labels:
    inline policies of the role, policy resources that name the role, policies attached
    to it, and one entry for each managed policy ARN. Whatever cannot be shown not to
    be attached is in the list, as a policy that is conditional as a whole or as an
    opaque one.

    ``trust`` is the trust policy; it is never missing, because every role has one, and
    is opaque when it cannot be read. ``boundary`` is the permissions boundary, None
    when the input shows that the role has none.

    The three ``managed_`` tuples split the managed policy ARNs of the role, each as
    text and sorted. A policy of the first has its document in ``identity`` with the
    provenance ``VENDORED``; one of the other two is there as an ``OpaquePolicy``:

    - ``managed_vendored``: an AWS managed policy whose document ships with ThreatCode;
    - ``managed_allow_only``: an AWS managed policy the index lists without a Deny:
      ``OpaquePolicy(allow_only=True)``, which adds unknown reach and leaves the answers
      of the other policies as they are;
    - ``managed_capping``: every other one (the index lists it with a Deny or not at
      all, it is customer managed and not in the input, its ARN is not known text):
      ``OpaquePolicy()``, which adds unknown reach and caps everything else at
      conditional.

    A customer managed policy the input only names and whose document the user supplied
    (``threatcode.iam.supplied``) is in none of the three: it is in ``identity`` with the
    provenance ``SUPPLIED``, read like any other.

    ``managed_ways`` is for a role whose own list of managed policy ARNs a condition of
    the template decides (``Fn::If`` around a member or the list): the ARNs, as known
    text, that the list holds in each way the conditions can fall, as
    ``RolePolicy.alternatives`` counts them; empty when none decides, or when the ways are more than
    ``MAX_ALTERNATIVES``. An ARN that every way holds is attached for certain; one that
    only some do is attached under the condition, which its policy in ``identity``
    rests on.

    ``bound`` lists the resources that run as the role, sorted by address.
    ``not_evaluable`` lists why the role is not evaluated in full, each with the kind
    ``ROLE`` and the address of the role; it is empty for a role whose every policy was
    read. A role with an entry is still evaluated as far as it can be.
    """

    address: str
    name: str
    arn: PolicyValue
    trust: RolePolicy
    identity: tuple[RolePolicy, ...] = ()
    boundary: RolePolicy | None = None
    managed_vendored: tuple[str, ...] = ()
    managed_allow_only: tuple[str, ...] = ()
    managed_capping: tuple[str, ...] = ()
    managed_ways: tuple[frozenset[str], ...] = ()
    bound: tuple[BoundResource, ...] = ()
    not_evaluable: tuple[NotEvaluable, ...] = ()

    def __post_init__(self) -> None:
        seen: set[str] = set()
        for policy in self.policies:
            if policy.label in seen:
                raise ValueError(
                    f"role {self.address!r} holds two policies with the label {policy.label!r}"
                )
            seen.add(policy.label)
        for entry in self.not_evaluable:
            if entry.kind is not NotEvaluableKind.ROLE or entry.address != self.address:
                raise ValueError(
                    f"role {self.address!r} lists a gap that is about {entry.address!r}"
                )

    @property
    def policies(self) -> tuple[RolePolicy, ...]:
        """Every policy of the role: the identity policies, the boundary and the trust."""
        boundary = (self.boundary,) if self.boundary is not None else ()
        return (*self.identity, *boundary, self.trust)

    @functools.cached_property
    def _by_label(self) -> dict[str, RolePolicy]:
        return {policy.label: policy for policy in self.policies}

    def policy(self, label: str) -> RolePolicy | None:
        """The policy with this label, as ``StatementRef.policy`` names it; None if none."""
        return self._by_label.get(label)

    @property
    def evaluable(self) -> bool:
        """True when every policy of the role was read: what is reported is all of it."""
        return not self.not_evaluable

    def reasons(self) -> tuple[NotEvaluableReason, ...]:
        """The reasons the role is not evaluated in full, each once, in order."""
        return tuple(dict.fromkeys(entry.reason for entry in self.not_evaluable))

    def policy_set(self) -> PolicySet:
        """The policies of the role as the evaluator takes them.

        The caller is the role itself. When its ARN is a reference, the account of the
        caller is the account the input is deployed to (``ACCOUNT_REFERENCE``).
        """
        account = None
        if not self.arn.is_known:
            account = PolicyValue((pseudo_parameter_segment("AWS::AccountId"),))
        return PolicySet(
            identity=tuple(policy.document for policy in self.identity),
            boundary=self.boundary.document if self.boundary is not None else None,
            caller=RoleCaller(self.arn, account),
        )


@dataclass(frozen=True)
class UnresolvedRole:
    """A resource that runs as a role the graph cannot name.

    ``resource`` and ``attribute`` say where the role is named and ``text`` what the
    input holds there, for a report (``str`` of the converted value). ``reason`` is
    ``ROLE_NOT_IN_INPUT`` when the value names a role the input does not create (a
    literal ARN, a parameter, an import), ``ROLE_REFERENCE_UNKNOWN`` when it cannot be
    resolved to one role, ``NOT_COLLECTED`` when the value is one a read of the
    account did not return (``threatcode.iam.assembly.not_collected_detail``): the
    resource is in the input and was not collected, ``PROPERTIES_UNREADABLE`` when
    the value names a resource of the input that cannot be read at all (an entry 1.0.0
    skipped): the role is in the input and unreadable, and ``RESOLUTION_TRUNCATED`` when
    the resolution budget ran out before the resource was resolved, so that the value
    was never read: the input is there and was not analyzed. ``candidates`` are the
    addresses of the roles it may be, as far as the input says (an ``AnyInstance``
    read); the resource is bound to none of them.
    """

    resource: str
    attribute: AttributePath
    reason: NotEvaluableReason
    text: str = ""
    candidates: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        allowed = (
            NotEvaluableReason.ROLE_NOT_IN_INPUT,
            NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
            NotEvaluableReason.NOT_COLLECTED,
            NotEvaluableReason.PROPERTIES_UNREADABLE,
            NotEvaluableReason.RESOLUTION_TRUNCATED,
        )
        if self.reason not in allowed:
            raise ValueError(
                "a role that cannot be named is not in the input or not resolved, "
                "was not collected, cannot be read or was cut short by the budget"
            )


@dataclass(frozen=True)
class RoleAssembly:
    """The roles of one graph. What ``assemble_roles`` returns and ``AccessScope.roles`` holds.

    ``roles`` are sorted by address, one per role node. ``unresolved`` lists the
    resources whose role is not one of them, sorted by resource address.
    """

    roles: tuple[RoleModel, ...] = ()
    unresolved: tuple[UnresolvedRole, ...] = ()

    def __post_init__(self) -> None:
        addresses = [role.address for role in self.roles]
        if addresses != sorted(set(addresses)):
            raise ValueError("the roles of an assembly are sorted by address, each once")

    @functools.cached_property
    def _by_address(self) -> dict[str, RoleModel]:
        return {role.address: role for role in self.roles}

    @functools.cached_property
    def _by_resource(self) -> dict[str, tuple[tuple[RoleModel, BoundResource], ...]]:
        found: dict[str, list[tuple[RoleModel, BoundResource]]] = {}
        for role in self.roles:
            for binding in role.bound:
                found.setdefault(binding.address, []).append((role, binding))
        return {resource: tuple(bindings) for resource, bindings in found.items()}

    def get(self, address: str) -> RoleModel | None:
        """The model of the role node at ``address``; None when there is none."""
        return self._by_address.get(address)

    def roles_of(self, resource: str) -> tuple[tuple[RoleModel, BoundResource], ...]:
        """The roles a resource runs as, each with its binding, in the order of ``roles``.

        A resource has one role per role-bearing property. More than one role for one
        property means that the input leaves open which it is; each binding is then
        conditional.
        """
        return self._by_resource.get(resource, ())


def role_policy(node: ScopeNode, attribute: AttributePath, graph: AccessScope) -> RolePolicy:
    """Read the policy document a property holds, as a ``RolePolicy``.

    ``node`` is the holder and ``attribute`` the path of the document in its
    properties; the document is read through ``ScopeNode.policy_document``, which says
    where it comes from (``threatcode.ir.policy_documents``). The label is
    ``policy_label(node.id, attribute)``.

    - A rendered document: every leaf is converted with ``policy_value`` and the tree
      is parsed with ``threatcode.iam.load_policy`` as a whole document, with its
      ``Version``. Provenance ``RENDERED``.
    - A recovered document: the same, with the provenance ``RECOVERED_ASSUMED`` and a
      ``RECOVERED_DOCUMENT`` assumption that carries the sentence of the resolver.
    - A choice (``Fn::If`` around an element or a statement, or a ``DocumentChoice``:
      ``Fn::If`` around the whole document, also one ``Fn::If`` inside another): what
      may and what must hold over the alternatives. The policy holds the statements of
      all of them (MAY is their union), and every statement that is not in all of them
      (MUST is their intersection) is marked with ``assumed``, so that an Allow under a
      condition is conditional and a Deny under a condition may apply. An alternative
      that cannot be read makes the policy opaque. A ``CONDITIONAL_REFERENCE``
      assumption names the choice. ``RolePolicy.alternatives`` lists the document in
      each way the conditions can fall, for the facts about one deployed document.
    - A leaf whose conversion made assumptions (a computed read): the statement is
      marked with ``assumed`` and the policy carries the assumptions.
    - An opaque document, and one that ``load_policy`` cannot read (AWS would refuse
      it): ``OpaquePolicy`` with the reason as text, provenance ``OPAQUE``. Whether
      the input holds such a document itself (``RolePolicy.stated``) is decided by
      ``threatcode.iam.assembly.read_policy``, which reads through this function; here
      it is left False. Whether a read of the account did not return it
      (``RolePolicy.not_collected``) is decided here, by the reasons of the unknown
      parts of the value, never by their words.

    The function never raises for input the resolvers can produce; a document over a
    size limit of the evaluator is opaque with that reason, and says that a limit is
    the reason (``OpaquePolicy.over_limit``).

    Three things are opaque that a reader might expect to be read
    (``threatcode.iam.documents`` says why): a document in which a list or a mapping is
    open or a statement is not known; one whose ``Version`` or ``Effect`` depends on a
    condition; and one in which a ``Not...`` element or a whole ``Principal`` holds a
    value that depends on a condition. A property that is not set gives an opaque
    policy too, with that reason: the caller decides what an absent document means.
    """
    from threatcode.iam import documents  # it imports this module

    policy = documents.read_policy(node, attribute, graph)
    if not isinstance(policy.document, OpaquePolicy):
        return policy
    # The one rule of what was not collected, which the role assembly files its gap by
    missing = not_collected_detail(node.attribute(attribute))
    return replace(policy, not_collected=missing) if missing else policy


def not_collected_detail(value: ir.Value | None) -> str:
    """What was not collected of a value: the details of its unknown parts that have the
    reason ``UnknownReason.NOT_COLLECTED``, when it has any; else empty. Decided by the
    reasons of the parts, never by their words.

    A value of which any part was not collected is one that was not collected, whatever
    the reasons of its other unknown parts are (a budget of the resolver, a parameter):
    that is the reason that makes the scan incomplete, and a value is filed under one
    reason. The detail names only the parts that were not collected.

    This is the one rule of what a read of the account did not return: the role assembly
    files its gaps by it and ``threatcode.iam.roles.role_policy`` records it in
    ``RolePolicy.not_collected``.
    """
    missing = (
        part.detail or part.reason.explanation
        for part in unknown_parts(value)
        if part.reason is ir.UnknownReason.NOT_COLLECTED
    )
    return "; ".join(dict.fromkeys(missing))


def unknown_parts(value: ir.Value | None) -> Iterator[ir.Unknown]:
    """Every unknown part of ``value``, through its lists, mappings and choices."""
    if isinstance(value, ir.Scalar):
        yield from (part for part in value.segments if isinstance(part, ir.Unknown))
    elif isinstance(value, (ir.ListValue, ir.MapValue)):
        items = value.items if isinstance(value, ir.ListValue) else [v for _, v in value.entries]
        for item in items:
            yield from unknown_parts(item)
        yield from unknown_parts(value.rest)
    elif isinstance(value, ir.Choice):
        for option in value.options:
            yield from unknown_parts(option)


# The attribute of a role that holds its trust policy, in a template and elsewhere
TEMPLATE_TRUST: Final = "AssumeRolePolicyDocument"
PLAN_TRUST: Final = "assume_role_policy"


def trust_attribute(format_type: str) -> str:
    """The attribute of a role of an input of ``format_type`` that holds its trust policy."""
    return TEMPLATE_TRUST if format_type == "cloudformation" else PLAN_TRUST


def may_trust_the_service(
    role: ScopeNode,
    graph: AccessScope,
    *,
    limit: list[str] | None = None,
    capped: list[str] | None = None,
    combined: list[str] | None = None,
) -> bool:
    """Whether the trust policy of ``role`` may let the AgentCore service in.

    The first half of the role-only gate (``access_scope.may_hold_execution_role``): False
    only where the role pass does not find the role to be an execution role by its trust
    policy (``iam.assembly._role_facts``: ``names_service``; on an input without an
    AgentCore resource no binding makes a role one). ``graph`` gives each node of the input
    its type and nothing else, which is all the reading of a document takes of another
    node (``policy_value``), so the document (``role_policy``) is the one the pass reads,
    from the same resolution of the role, with one difference that only makes this half say yes more
    often: the pass also refuses a document for a number or a boolean the input writes
    where IAM takes text (``documents._refused_type``, on the properties as written),
    which makes it opaque, and the role here holds no written properties. What the pass
    adds besides (whether the input states the document, what was not collected) does
    not change the document. The answers, each the pass's own:

    - a role cut short (``iam.assembly._Assembler._cut_short``: truncated by the
      resolution budget, or unknown as a whole) has its trust policy read as an opaque
      policy;
    - an opaque trust policy names nothing (``iam.assembly._for_the_service``): the
      evaluator lets every caller in with ``unknown`` certainty under an ``OpaquePolicy``,
      and the policy without the conditions of its Allow statements is the same policy;
    - a question that meets a limit of the evaluator names nothing, and it meets it here
      where it meets it in the pass;
    - otherwise the service may be named only where a statement may let it in, under some
      condition (``TrustDecision.certainty`` not None), which the pass's question (a
      ``definite`` or ``conditional`` answer, asked again without the conditions of the
      Allow statements where it is ``unknown``) asks of the same statements.

    A role that the parser resolved alone is cut short only if the input resolved as a
    whole cuts it short as well: the whole input spends at least as much of the same
    budget before it reaches the role.

    The message of a limit the question met is added to ``limit`` when it is given, as
    the pass adds it to the gaps of the role, so that a no for that cause is not taken for
    a no of the trust policy (``access_scope.may_hold_execution_role``). So is the reason
    of a trust policy larger than a size cap of the policy reader
    (``OpaquePolicy.over_limit``) to ``capped``, and the function whose ``Fn::If``
    choices left the document unread (``too_many_alternatives``) to ``combined``, each
    only where the service may be among the principals (``may_name_the_service``).
    """
    if role.truncated or role.unresolved is not None:
        return False
    document = role_policy(role, (trust_attribute(graph.format_type),), graph).document
    if isinstance(document, OpaquePolicy):
        if document.over_limit:
            if capped is not None and may_name_the_service(role, graph):
                capped.append(document.reason)
        elif combined is not None and (function := too_many_alternatives(role, graph)):
            combined.append(function)
        return False
    try:
        trusted = trust(document, ServiceCaller(AGENTCORE_SERVICE_PRINCIPAL))
    except MatchLimitError as met:
        if limit is not None:
            limit.append(str(met))
        return False
    return trusted.certainty is not None


def may_name_the_service(role: ScopeNode, graph: AccessScope) -> bool:
    """Whether the AgentCore service may be among the principals the trust policy of
    ``role`` lets in, for a policy a limit of the scanner left unread in part or whole.

    The rule for every such limit: where the principals can still be read
    (``documents.principals_only``: each statement without its conditions and
    resources), the answer is the trust question asked of them; where they cannot, the
    service cannot be ruled out, and the answer is True.
    """
    from threatcode.iam import documents  # it imports this module

    found = documents.principals_only(role, (trust_attribute(graph.format_type),), graph)
    if found is None:
        return True
    try:
        return trust(found, ServiceCaller(AGENTCORE_SERVICE_PRINCIPAL)).certainty is not None
    except MatchLimitError:
        return True


# What the gap of a role whose trust policy is a choice between documents says
# (``iam.assembly``, ``agentcore.access_threats``)
CHOICE_NOT_JUDGED: Final = (
    "the trust policy is a choice between documents (Fn::If), which the AgentCore role "
    "rules do not judge"
)


def chooses_between_documents(
    role: ScopeNode, attribute: AttributePath, policy: RolePolicy
) -> bool:
    """Whether ``policy``, read from ``attribute`` of ``role``, is a choice between whole
    documents (``Fn::If`` around them) that are not all the same: the AgentCore role rules
    judge one trust policy, and such a choice is not judged. Branches that are the same
    document are one document."""
    from threatcode.ir import policy_documents as ir_documents  # see role_policy

    if not isinstance(role.policy_document(attribute), ir_documents.DocumentChoice):
        return False
    ways = policy.alternatives
    return policy.too_many_ways or any(way != ways[0] for way in ways[1:])


def a_choice_may_name_the_service(policy: RolePolicy) -> bool:
    """Whether one of the documents a trust policy chooses between (``Fn::If`` around
    whole documents: ``RolePolicy.alternatives``) may let the AgentCore service in; True
    where the ways are more than are followed, or one of them cannot be read."""
    if policy.too_many_ways:
        return True
    for way in policy.alternatives:
        if isinstance(way, OpaquePolicy):
            return True
        try:
            if trust(way, ServiceCaller(AGENTCORE_SERVICE_PRINCIPAL)).certainty is not None:
                return True
        except MatchLimitError:
            return True
    return False


def too_many_alternatives(role: ScopeNode, graph: AccessScope) -> str:
    """The function of the trust policy of ``role`` that combines more ``Fn::If``
    choices than the resolver follows (``UnknownReason.TOO_MANY_ALTERNATIVES``), where
    the service may be among the principals (``may_name_the_service``); else "".

    The template states every combination, so such a value is not one the input leaves
    open: it is a limit of the scanner.
    """
    for part in unknown_parts(role.attribute((trust_attribute(graph.format_type),))):
        if part.reason is ir.UnknownReason.TOO_MANY_ALTERNATIVES:
            return part.detail if may_name_the_service(role, graph) else ""
    return ""


def assemble_roles(graph: AccessScope) -> RoleAssembly:
    """Assemble a ``RoleModel`` for every role node of ``graph``.

    One pass over the graph, run by ``InfraGraph.from_units`` (the role pass) after every node and
    edge is in place; the result is kept as ``AccessScope.roles``. A graph built by hand
    without that call has an empty assembly. The dialect is ``AccessScope.format_type``
    ("cloudformation", "terraform_plan", "terraform_hcl"), which the same stream adds.

    What it reads, in both dialects:

    - the role: its trust policy, inline policies, managed policy ARNs and permissions
      boundary (``aws_iam_role``; ``AWS::IAM::Role``);
    - policy resources that name roles (``aws_iam_role_policy``; ``AWS::IAM::Policy``,
      ``AWS::IAM::ManagedPolicy`` and ``AWS::IAM::RolePolicy`` with their role lists);
    - attachments (``aws_iam_role_policy_attachment``, ``aws_iam_policy_attachment``
      and the exclusive forms; ``ManagedPolicyArns``), with the policy they attach when
      the input creates it (``aws_iam_policy``);
    - the resources that run as the role: every node with a role-bearing property that
      resolves to the role (``BoundResource``). The role-bearing property of each
      AgentCore kind is the one the derived-fact table (``threatcode.agentcore.tc_facts``)
      derives the ``execution_role`` fact from; a Lambda function is the one other type.
      The fact holds the address the normalizer read; how sure the binding is comes from
      the resolved references of that property, here.

    Rules it follows:

    - A managed policy ARN that names no policy of the input, and for which the user
      supplied a document (``threatcode.iam.supplied``), is that document, with the
      provenance ``SUPPLIED``, as a permissions boundary and as an attached policy; it
      adds no ``not_evaluable`` entry.
    - Any other managed policy ARN is looked up with
      ``threatcode.agentcore.snapshots.managed_policy`` and filed as the ``RoleModel``
      docstring says; every one that is not vendored adds a ``not_evaluable`` entry
      (``MANAGED_POLICY_NOT_VENDORED`` or ``MANAGED_POLICY_UNKNOWN``). An ARN that is
      written out but for the partition of the deployment
      (``arn:${AWS::Partition}:iam::aws:policy/...``, as the CDK and SAM write it) is
      that ARN in the partition the input is deployed to (``deployment_partition``),
      and is looked up like one that is written out in full.
    - A policy that cannot be read adds ``POLICY_OPAQUE`` (``TRUST_POLICY_OPAQUE``,
      ``BOUNDARY_OPAQUE``) with the reason of the resolver as detail. One that is there
      and is over a size cap of the evaluator adds ``EVALUATION_LIMIT`` instead: it is
      input that was not analyzed, not an answer that lies outside the input.
    - A reference from a policy resource or an attachment to a role is definite,
      conditional or unknown as ``BoundResource`` describes for bindings. A conditional
      one makes the policy conditional as a whole for that role. One that cannot be
      resolved may be about any role: every role gets ``ATTACHMENT_UNRESOLVED`` and the
      policy as an ``OpaquePolicy``. A role that a policy names by a value that is set
      outside the input (a parameter, an import) is the role of the input with that
      very value as its name, and otherwise a role the input does not create; a policy
      attached that way that holds a Deny or cannot be read is still taken to reach
      every role, because it may take away what another policy allows.
    - A resource that exists only under a condition (``ScopeNode.existence``) says what
      it says only while it is there: the policy it attaches and the role it runs as
      are conditional, with an assumption that names the condition, unless the role is
      created under the same condition. What a role states about itself holds whenever
      the role exists.
    - A node whose resolution was cut short (``ScopeNode.truncated``) or that is
      unknown as a whole is not read as if it stated nothing: a role in that state has
      an opaque trust policy and one opaque identity policy, and a policy resource in
      that state is attached to every role as an ``OpaquePolicy``. While
      ``scope.resolution_truncated`` is set no role is evaluable in full,
      because a reference to it may be among those that were not followed.
    - Where the input holds resources the graph does not (``AccessScope.gaps``: what a
      transform, a macro or ``Fn::ForEach`` generates, a module that is nested too
      deeply), each of them may be a policy or an attachment that names a role. Every
      role then holds one ``OpaquePolicy`` for them and is not evaluable in full:
      ``REWRITTEN_BY_TRANSFORM`` for what is generated, which no scan of the input can
      read, and ``RESOLUTION_TRUNCATED`` for a module that was not read.
    - The result is deterministic: it does not depend on the order of the nodes of the
      graph or on the hash seed.

    It never raises for a graph the parsers can produce, but for one refusal of the
    documents the user supplied (``graph.supplied_policies``): ``SuppliedPolicyError``
    when two keys match one ARN or a key names a policy the input defines
    (``threatcode.iam.supplied``). No limit error of the IAM package
    (``PolicyLimitError``, ``MatchLimitError``) leaves it: each makes the one
    role it concerns not evaluable, with ``EVALUATION_LIMIT``, and changes nothing
    else. The pass says so for what it meets itself: a policy over a size cap, more
    policies than the evaluator takes (``MAX_POLICIES``), an ARN over the size cap, and
    a question of its own (the facts it derives) that the evaluator refuses. A limit
    that only another question meets is found by whoever asks it: the access analysis
    adds ``EVALUATION_LIMIT`` when it evaluates a role, to a role that does not carry
    it yet. The time is linear in the number of nodes plus the size of the policies.

    ``threatcode.iam.assembly`` is the pass, and says how each dialect names what it
    reads and which readings of the input are its own decisions.
    """
    from threatcode.iam.assembly import assemble

    return assemble(graph).roles


def role_facts(
    role: RoleModel, assembly: RoleAssembly, graph: AccessScope
) -> dict[str, bool | str]:
    """The derived facts of a role, for the ``_tc`` key of its node.

    The facts are those the derived-fact table (``threatcode.agentcore.tc_facts``) lists
    for IAM roles (``threatcode.agentcore.model.IamRoleFacts``:
    ``is_agentcore_execution_role`` on every role, the others where it is true). Which
    actions a policy allows and whether anyone can assume a role are 1.0.0's derived
    facts (``derived.allows_all_actions`` and friends), which its IAM rules read.
    Every fact is tri-state: a statement that could not be read makes a fact unknown,
    never false. A role is an AgentCore execution role when a resource of an AgentCore
    kind that names an execution role is bound to it (``RoleModel.bound``); a binding
    that is conditional makes the fact true all the same, and a resource whose role
    could not be resolved (``RoleAssembly.unresolved``) makes it unknown on every role
    that is not bound for certain.

    The role pass writes the result with ``threatcode.agentcore.normalize.with_facts``.

    A question the evaluator cannot answer within its limits (``MatchLimitError``) makes
    the facts that rest on it unknown for this role, and no other. The pass then lists
    the role as not evaluable in full (``EVALUATION_LIMIT``); this function only
    returns the facts.
    """
    from threatcode.iam import assembly as role_assembly

    return role_assembly.role_facts(role, assembly, graph)

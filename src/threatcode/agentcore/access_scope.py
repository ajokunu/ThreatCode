"""One input as the AgentCore analysis reads it: the scope of the role pass and the access phase.

1.0.0 builds one graph from many inputs (``InfraGraph.from_units``) and qualifies an
address that several inputs use as ``<input>::<address>``. The analysis was written for
one input, and its semantics rest on that: a grant on ``*`` reaches every resource of the
input, a reference names a resource of the same input, and the role of an agent is found
among the roles of its input. So it runs once per resolved input
(``InfraGraph.unit_resolutions``: one that holds an AgentCore resource, or an AgentCore
execution role without one, see ``resolved_for_its_roles``), through an ``AccessScope``:

- ``nodes`` are the resources of that input only, by their address inside it (the key
  1.0.0 binds the input's references with), each a ``ScopeNode`` that reads the
  resource's resolution (``threatcode.ir.attributes.Resolution``) and never the
  properties 1.0.0 translated for its rules, but for the derived facts under ``_tc``;
- a resource 1.0.0 skipped because it cannot be read (``UnitResolution.stand_ins``) is
  a node too, unknown as a whole with the reason "malformed_input", so that an agent or a
  role that names it reads it as there and unreadable (``properties_unreadable``), never
  as missing (``role_not_in_input``);
- a Terraform block 1.0.0 left out because a count or for_each came to nothing by a
  value the input does not decide (``UnitResolution.left_out``) is a node that exists
  under a condition, with the derived facts its own resolution gives, so that an agent
  or a role in it is not absent from the analysis;
- ``format_type``, ``gaps``, ``resolution_truncated`` and ``supplied_policies`` are those
  of the input, and ``roles`` its role assembly (``threatcode.iam.assembly``).

A node the parser did not resolve (only a resource built by hand has none) is read from
its raw properties, where every value that is set is known, as the branch's resolver
read such a resource.

What the analysis finds is in addresses of the input. ``qualify`` turns them into the
ids of the graph before anything is written: ids, targets and fingerprints of the
threats are then those of the graph, and two inputs with the same addresses give two
sets of findings that do not collide. A sentence the analysis wrote itself (the text of
an assumption, the detail of a gap) keeps the address as the input writes it; the
finding it belongs to names the input by its location.
"""

from __future__ import annotations

import copy
import dataclasses
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, TypeVar

from threatcode.agentcore import kinds
from threatcode.agentcore.reserved import RESERVED_KEY as TC_KEY
from threatcode.agentcore.reserved import is_reserved
from threatcode.diagnostics import Diagnostic
from threatcode.iam.policy import OpaquePolicy
from threatcode.iam.roles import (
    RoleAssembly,
    may_trust_the_service,
    trust_attribute,
    unknown_parts,
)
from threatcode.iam.supplied import SuppliedPolicies
from threatcode.ir._build import (
    Complete,
    ResolutionBudget,
    Unknowns,
    budget_for,
    closed_list,
    closed_map,
    literal_text,
    literal_value,
    unreadable_properties,
)
from threatcode.ir.attributes import Resolution, StandIn, UnitResolution
from threatcode.ir.catalog.types import TrustZone
from threatcode.ir.enrich import DERIVED
from threatcode.ir.nodes import InfraNode, categorize_resource
from threatcode.ir.policy_documents import PolicyDocument
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    Certainty,
    Gap,
    ListValue,
    Literal,
    MapValue,
    PathPart,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    ValueState,
)
from threatcode.models.report import NotEvaluable
from threatcode.models.threat import PathClass, path_rule_id, path_threat_id
from threatcode.parsers._cfn_properties import RAW_KEY
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.values import is_unknown

if TYPE_CHECKING:
    from threatcode.agentcore.model import FactValue
    from threatcode.agentcore.tc_facts import Dialect
    from threatcode.iam.assembly import Assembled

__all__ = [
    "AccessScope",
    "ScopeNode",
    "analysis_type",
    "build_scopes",
    "holds_execution_role",
    "keyed_resources",
    "may_hold_execution_role",
    "node_types",
    "qualify",
    "resolved_for_its_roles",
    "role_gate",
    "stated_resolution",
    "template_type",
    "unread_gaps",
    "unread_roles",
]

_CLOUDFORMATION: Final = "cloudformation"
_TERRAFORM_HCL: Final = "terraform_hcl"
# How deep the literal view of a resolved value goes; a resolved value is bounded far below
_STATED_DEPTH: Final = 256

# The type names the analysis's tables give the resources of a template, where they are
# not the generic form below (``template_type``)
_TEMPLATE_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "AWS::S3::Bucket": "aws_s3_bucket",
        "AWS::EC2::Instance": "aws_instance",
        "AWS::EC2::SecurityGroup": "aws_security_group",
        "AWS::EC2::VPC": "aws_vpc",
        "AWS::EC2::Subnet": "aws_subnet",
        "AWS::EC2::InternetGateway": "aws_internet_gateway",
        "AWS::RDS::DBInstance": "aws_db_instance",
        "AWS::Lambda::Function": "aws_lambda_function",
        "AWS::IAM::Role": "aws_iam_role",
        "AWS::IAM::Policy": "aws_iam_policy",
        "AWS::IAM::User": "aws_iam_user",
        "AWS::DynamoDB::Table": "aws_dynamodb_table",
        "AWS::SQS::Queue": "aws_sqs_queue",
        "AWS::SNS::Topic": "aws_sns_topic",
        "AWS::ECS::Service": "aws_ecs_service",
        "AWS::ECS::TaskDefinition": "aws_ecs_task_definition",
        "AWS::ElasticLoadBalancingV2::LoadBalancer": "aws_lb",
        "AWS::CloudFront::Distribution": "aws_cloudfront_distribution",
    }
)
_CAMEL_BOUNDARY: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def template_type(cfn_type: str) -> str:
    """The type the analysis gives a template resource of the CloudFormation type ``cfn_type``.

    An AgentCore type the typed model lists has its Terraform name, as on the graph. Every
    other type has the name the analysis's tables were written for
    (``threatcode.iam.identity``, the capability catalog): ``AWS::IAM::ManagedPolicy`` is
    ``aws_iam_managed_policy`` and ``AWS::IAM::Policy`` is ``aws_iam_policy``, which 1.0.0's
    graph both types ``aws_iam_policy``, and ``AWS::<Service>::<Name>`` is otherwise
    ``aws_<service>_<name in snake case>``. The findings are written with the graph's types.
    """
    kind = kinds.kind_of_cloudformation_type(cfn_type)
    if kind is not None and kind is not kinds.Kind.OTHER:
        return kinds.resource_type(kind).terraform
    known = _TEMPLATE_TYPES.get(cfn_type)
    if known is not None:
        return known
    parts = cfn_type.split("::")
    if not cfn_type.startswith("AWS::") or len(parts) < 3:
        return cfn_type.lower().replace("::", "_")
    return f"aws_{parts[1].lower()}_{_CAMEL_BOUNDARY.sub('_', parts[2]).lower()}"


_T = TypeVar("_T")


class ScopeNode:
    """One resource of an input as the analysis reads it.

    ``id`` is the address of the resource inside its input. ``properties`` are the
    properties as the input writes them, with the derived facts under ``_tc`` that the
    normalizer and the role pass wrote: for a template, the raw ``Properties`` 1.0.0 keeps
    under ``_cfn`` (its translated properties are for its rules, the analysis was written
    for the template's own names), and otherwise the properties of the graph node without
    the facts 1.0.0's enrichment derives (``derived``), or of the record for a resource
    the graph does not hold. Everything else is read from
    ``resolution``. ``graph_id`` is the id of the graph node, empty for a resource the
    graph does not hold.
    """

    __slots__ = (
        "_node",
        "_properties",
        "_stated_only",
        "graph_id",
        "id",
        "name",
        "resolution",
        "resource_type",
    )

    def __init__(
        self,
        address: str,
        resource_type: str,
        resolution: Resolution,
        *,
        node: InfraNode | None = None,
        properties: dict[str, Any] | None = None,
        name: str = "",
        stated_only: bool = False,
    ) -> None:
        self.id = address
        self.resource_type = resource_type
        self.resolution = resolution
        self.name = node.name if node is not None else name
        self.graph_id = node.id if node is not None else ""
        self._node = node
        self._properties: dict[str, Any] = {} if properties is None else properties
        # For a raw Terraform file: what 1.0.0 evaluated holds variable defaults, which are no
        # proof, so the properties are what the resolution states as literal text
        self._stated_only = stated_only

    def __repr__(self) -> str:
        return f"ScopeNode({self.id!r}, {self.resource_type!r})"

    @property
    def report_type(self) -> str:
        """The type a finding names: the graph node's, else the analysis's."""
        return self._node.resource_type if self._node is not None else self.resource_type

    @property
    def properties(self) -> dict[str, Any]:
        """The properties as the input writes them, with the derived facts; see the class.

        A new mapping on each call for a graph node: its raw properties (a template's
        ``_cfn`` copy, what a raw Terraform file states, or the node's properties without
        what 1.0.0's enrichment adds under ``derived``), without any reserved key of the
        input (``normalize.is_reserved``: ``_tc`` and ``_tc.<fact>``), and with the
        facts the normalizer and the role pass wrote, as they are now. A fact the input
        plants never reaches the analysis, whichever copy of the properties it reads.
        """
        if self._node is None:
            return self._properties
        held = self._node.properties
        raw = held.get(RAW_KEY)
        written: dict[str, Any]
        if isinstance(raw, dict):
            written = raw
        elif self._stated_only:
            written = _stated_tree(self.resolution.resolved, held)
        else:
            written = held
        view = {
            key: value
            for key, value in written.items()
            if not is_reserved(key) and (written is not held or key != DERIVED)
        }
        if TC_KEY in held:
            view[TC_KEY] = held[TC_KEY]
        return view

    def add_facts(self, facts: Mapping[str, FactValue]) -> None:
        """Store derived facts under ``_tc``: on the graph node, where the rules read them."""
        from threatcode.agentcore.normalize import with_facts  # see _dialect

        if self._node is not None:
            self._node.properties = with_facts(self._node.properties, facts)
        else:
            self._properties = with_facts(self._properties, facts)

    @property
    def mode(self) -> str:
        """The mode of the graph node ("managed" or "data"); "managed" for a resource the
        graph does not hold, which no input reads through a data source."""
        return self._node.mode if self._node is not None else "managed"

    @property
    def resolved(self) -> MapValue:
        return self.resolution.resolved

    @property
    def references(self) -> dict[AttributePath, tuple[Read, ...]]:
        """What each attribute reads, by its path (``Resolution.reads``)."""
        return self.resolution.reads

    @property
    def existence(self) -> Certainty:
        return self.resolution.existence

    @property
    def condition(self) -> str:
        return self.resolution.condition

    @property
    def truncated(self) -> bool:
        return self.resolution.truncated

    @property
    def unresolved(self) -> Unknown | None:
        return self.resolution.unresolved

    def attribute(self, path: str | Sequence[PathPart]) -> Value | None:
        return self.resolution.attribute(path)

    def attribute_state(self, path: str | Sequence[PathPart]) -> ValueState:
        return self.resolution.attribute_state(path)

    def policy_document(self, path: str | Sequence[PathPart]) -> PolicyDocument | None:
        return self.resolution.policy_document(path)

    def reads(self, path: str | Sequence[PathPart]) -> tuple[Read, ...]:
        return self.resolution.reads_at(path)

    def unknown_reach(self) -> tuple[AnyInstance, ...]:
        return self.resolution.unknown_reach()


class AccessScope:
    """One input that holds an AgentCore resource, as the role pass and the analysis read it.

    ``label`` is the input's label in the graph (``InfraGraph.node_units``). ``nodes`` are
    its resources by their address inside it, in input order, then its stand-ins and
    the blocks left out, each in their order. ``roles`` is set by the role pass.
    ``not_evaluable`` is what the access phase listed as not evaluated in this input,
    merged within it and in the graph's ids (``access_phase.run`` sets it): the report
    merges the lists of every input into one, and the coverage files an entry that names
    no node of the graph (every role of the input, a kind of resource) under each input
    whose list holds it. ``unread`` are the roles the role pass could not read because
    of a limit of the scanner (``unread_roles``, set with ``roles``); the access phase
    names in a gap each of them that no entry of ``not_evaluable`` names.
    """

    def __init__(
        self,
        label: str,
        format_type: str,
        resolution: UnitResolution,
        nodes: dict[str, ScopeNode],
        supplied_policies: SuppliedPolicies,
    ) -> None:
        self.label = label
        self.format_type = format_type
        self.gaps: list[Gap] = list(resolution.gaps)
        # True when the resolution budget of the input ran out: a reference to a role
        # may be among those that were not followed
        self.resolution_truncated = resolution.truncated
        self.nodes = nodes
        self.supplied_policies = supplied_policies
        self.roles = RoleAssembly()
        self.unread: tuple[UnreadRole, ...] = ()
        self.not_evaluable: tuple[NotEvaluable, ...] = ()
        # The blocks left out that are nodes of the scope, by address: the AgentCore rules
        # judge them from the facts of their nodes (``agentcore.left_out_rules``), which
        # the role pass completes for a role as it does for a node of the graph
        self.left_out: Mapping[str, StandIn] = MappingProxyType(
            {
                record.address: record
                for record in resolution.left_out
                if (node := nodes.get(record.address)) is not None and not node.graph_id
            }
        )
        # The address of each node whose graph id is another, by that address
        self.renamed: Mapping[str, str] = MappingProxyType(
            {
                address: node.graph_id
                for address, node in nodes.items()
                if node.graph_id and node.graph_id != address
            }
        )

    def get_node(self, address: str) -> ScopeNode | None:
        return self.nodes.get(address)

    def graph_id(self, address: str) -> str:
        """The graph id of what the analysis names ``address``: itself where it is the same."""
        return self.renamed.get(address, address)


def _dialect(format_type: str) -> Dialect:
    # Imported here, as the normalizer below: the first half of the role-only gate reads
    # this module, and an input it does not admit loads neither (amendment A29 C1)
    from threatcode.agentcore.tc_facts import Dialect

    return Dialect.CLOUDFORMATION if format_type == _CLOUDFORMATION else Dialect.TERRAFORM


class _Turned:
    """What ``_stated_value`` keeps while it turns one resource's properties."""

    __slots__ = ("active", "budget", "done", "unknowns")

    def __init__(self, budget: ResolutionBudget, unknowns: Unknowns) -> None:
        self.budget = budget
        self.unknowns = unknowns
        # Containers by identity: those turned, and those being turned (a cycle)
        self.done: dict[int, Value | None] = {}
        self.active: set[int] = set()


def _stated_value(data: object, turned: _Turned, depth: int) -> Value | None:
    """Plain data as a value, every part 1.0.0 holds as ``values.Unknown`` unknown.

    A container shared by several places is turned once; one that contains itself is
    unknown where it comes round again.
    """
    unknowns = turned.unknowns
    if is_unknown(data):
        return unknowns.scalar(UnknownReason.COMPUTED, "known after apply")
    if not isinstance(data, (Mapping, list, tuple)):
        return literal_value(data, turned.budget, unknowns)
    key = id(data)
    if key in turned.done:
        return turned.done[key]
    if key in turned.active or depth > _STATED_DEPTH:
        return unknowns.too_deep()
    if not turned.budget.spend():
        return unknowns.over_budget()
    turned.active.add(key)
    try:
        found = _stated_container(data, turned, depth)
    finally:
        turned.active.discard(key)
    turned.done[key] = found
    return found


def _stated_container(
    data: Mapping[object, object] | list[object] | tuple[object, ...], turned: _Turned, depth: int
) -> Value:
    if isinstance(data, Mapping):
        entries: list[tuple[str, Value]] = []
        for key, child in data.items():
            value = _stated_value(child, turned, depth + 1)
            if value is not None:
                entries.append((str(key), value))
        return closed_map(entries, Complete.READ_WHOLE)
    items: list[Value] = []
    for child in data:
        value = _stated_value(child, turned, depth + 1)
        items.append(
            value
            if value is not None
            else turned.unknowns.scalar(UnknownReason.MALFORMED_INPUT, "a null member of a list")
        )
    return closed_list(items, Complete.READ_WHOLE)


def _stated_properties(address: str, properties: object) -> Resolution:
    """The resolution of a resource the parser did not resolve: its raw properties as stated.

    A value 1.0.0 holds as ``values.Unknown`` (a plan's "known after apply") is unknown,
    never its text.
    """
    if not isinstance(properties, Mapping):
        return Resolution(address=address, resolved=unreadable_properties(address))
    value = _stated_value(properties, _Turned(budget_for(properties), Unknowns(address)), 0)
    resolved = value if isinstance(value, MapValue) else unreadable_properties(address)
    return Resolution(address=address, resolved=resolved)


def _stated(
    value: Value | None, evaluated: object, depth: int, seen: dict[tuple[int, int], object]
) -> object:
    """``value`` as plain data where the input states it as literal text; None elsewhere.

    ``evaluated`` is what 1.0.0 made of the same place. A number or a boolean that the
    input writes there keeps its kind: the resolution holds the literal's text, and
    where 1.0.0 holds a number or a boolean of that very text the input wrote that
    literal, so a property that takes one reference and holds a number or a boolean is
    seen as such (``access_adapters.misread_references``). Where the resolution states
    no literal (a variable, whatever its default) nothing is taken from 1.0.0.

    A value shared by several places is turned once for each thing 1.0.0 made of it
    (``seen``, by identity).
    """
    if depth > _STATED_DEPTH or value is None:
        return None
    if isinstance(value, Scalar):
        text = value.text
        if text is not None and _literal_of(evaluated, text):
            return evaluated
        return text
    key = (id(value), id(evaluated))
    known = seen.get(key, seen)
    if known is not seen:
        return known
    found: object = None
    if isinstance(value, ListValue):
        items = evaluated if isinstance(evaluated, list) else []
        found = [
            _stated(item, items[i] if i < len(items) else None, depth + 1, seen)
            for i, item in enumerate(value.items)
        ]
    elif isinstance(value, MapValue):
        by_key = evaluated if isinstance(evaluated, Mapping) else {}
        entries = {
            name: _stated(child, by_key.get(name), depth + 1, seen) for name, child in value.entries
        }
        found = {name: child for name, child in entries.items() if child is not None}
    seen[key] = found
    return found


def _literal_of(evaluated: object, text: str) -> bool:
    """Whether 1.0.0 holds a number or a boolean whose text is ``text``."""
    return isinstance(evaluated, (bool, int, float)) and literal_text(evaluated) == text


def _stated_tree(resolved: MapValue, evaluated: Mapping[str, Any]) -> dict[str, Any]:
    """The properties a raw Terraform file states as literal text, as plain data: a value
    the input leaves to a variable, a local or another resource is not in it. A number or
    a boolean keeps its kind (``_stated``)."""
    found = _stated(resolved, evaluated, 0, {})
    return dict(found) if isinstance(found, dict) else {}


class _Linked:
    """A resource as ``link_facts`` reads and writes it: a copy, so no node changes."""

    __slots__ = ("address", "properties")

    def __init__(self, address: str, properties: dict[str, Any]) -> None:
        self.address = address
        self.properties = properties


def _left_out_nodes(
    records: Iterable[StandIn], held: Mapping[str, ScopeNode], format_type: str
) -> list[ScopeNode]:
    """The blocks left out, each with the facts its own resolution gives.

    The facts of a resource alone come from ``normalize``; those that need other
    resources of the input come from ``link_facts``, run on copies of every node of the
    input and of the records, so that the facts the rules already read on the graph's
    nodes are not changed. In an input read as a plan (a snapshot holds the documents
    whose existence it does not know among them, ``parsers.agentcore_snapshot``)
    ``normalize`` is also given what each attribute reads and the text the input
    states, as the plan parser gives it for its resources (``normalize_unit``), so that
    a block left out has the facts it would have as a resource.
    """
    records = [record for record in records if record.address not in held]
    if not records:
        return []
    from threatcode.agentcore.normalize import link_facts, normalize  # see _dialect

    dialect = _dialect(format_type)
    planned = format_type not in (_CLOUDFORMATION, _TERRAFORM_HCL)
    known = (
        _stated_text(
            {
                **{address: node.resolution for address, node in held.items()},
                **{record.address: record.resolution for record in records},
            }
        )
        if planned
        else None
    )
    linked = [_Linked(address, dict(node.properties)) for address, node in held.items()]
    own: list[_Linked] = []
    for record in records:
        normalized = normalize(
            dialect,
            record.input_type,
            {},
            record.resolution.resolved,
            references=record.resolution.reads if planned else None,
            known_text=known,
        )
        own.append(_Linked(record.address, normalized.properties))
    link_facts([*linked, *own])
    return [
        ScopeNode(
            record.address, record.resource_type, record.resolution, properties=found.properties
        )
        for record, found in zip(records, own, strict=True)
    ]


def _stated_text(resolutions: Mapping[str, Resolution]) -> Callable[[str, str], str | None]:
    """The text an input states for a top-level attribute of a resource, by address.

    What the plan parser reads from ``planned_values`` (``terraform_plan._planned_text``):
    the value is text the input holds in full, and nothing that is unknown.
    """

    def known_text(address: str, attribute: str) -> str | None:
        resolution = resolutions.get(address)
        value = resolution.attribute((attribute,)) if resolution is not None else None
        if not isinstance(value, Scalar) or not value.segments:
            return None
        texts = [segment.text for segment in value.segments if isinstance(segment, Literal)]
        return "".join(texts) if len(texts) == len(value.segments) else None

    return known_text


def analysis_type(format_type: str, resource_type: str, input_type: str) -> str:
    """The type the analysis gives a resource of an input of ``format_type``.

    ``resource_type`` is 1.0.0's and ``input_type`` the one the input states
    (``UnitResolution.input_types``, ``StandIn.input_type``). A template resource has the
    type of its ``Type`` (``template_type``); a plan entry that leaves its type out has
    the one its address states, where 1.0.0's is empty.
    """
    if format_type == _CLOUDFORMATION and input_type:
        return template_type(input_type)
    return resource_type or input_type


def stated_resolution(address: str, properties: object) -> Resolution:
    """The resolution the analysis reads for a resource the parser gave none (a data
    source): its properties as stated, every part 1.0.0 holds as unknown unknown."""
    return _stated_properties(address, properties)


def keyed_resources(resources: Iterable[ParsedResource]) -> Iterator[tuple[str, ParsedResource]]:
    """Each resource by its key in the scope: its address, a repeat numbered ``#2``, ``#3``."""
    taken: set[str] = set()
    for resource in resources:
        key, number = resource.address, 2
        while key in taken:
            key, number = f"{resource.address}#{number}", number + 1
        taken.add(key)
        yield key, resource


def node_types(
    format_type: str,
    resources: Iterable[ParsedResource],
    input_types: Mapping[str, str],
    stand_ins: Iterable[StandIn],
    left_out: Iterable[tuple[str, str]],
) -> dict[str, str]:
    """The type of every node of the scope the role pass reads an input in, by its key.

    As ``holds_execution_role`` and ``_scope`` make the scope of the resolved input: the
    resources by their keys (``keyed_resources``), then each stand-in and each block left
    out (an address and its type) at an address no node holds. Only the types are read, which is
    all the reading of a policy document takes of the other nodes
    (``iam.roles.policy_value``).
    """
    types: dict[str, str] = {}
    for key, resource in keyed_resources(resources):
        stated = input_types.get(key, "")
        types[key] = analysis_type(format_type, resource.resource_type, stated)
    for record in stand_ins:
        if record.address not in types:
            types[record.address] = analysis_type(
                format_type, record.resource_type, record.input_type
            )
    for address, resource_type in left_out:
        types.setdefault(address, resource_type)
    return types


def _scope(
    label: str,
    format_type: str,
    resolution: UnitResolution,
    by_key: Mapping[str, InfraNode],
    supplied: SuppliedPolicies,
) -> AccessScope:
    nodes: dict[str, ScopeNode] = {}
    for address, node in by_key.items():
        found = node.resolution or _stated_properties(address, node.properties)
        stated = resolution.input_types.get(address, "")
        typed = analysis_type(format_type, node.resource_type, stated)
        nodes[address] = ScopeNode(
            address, typed, found, node=node, stated_only=format_type == _TERRAFORM_HCL
        )
    for record in resolution.stand_ins:
        if record.address not in nodes:
            typed = analysis_type(format_type, record.resource_type, record.input_type)
            nodes[record.address] = ScopeNode(record.address, typed, record.resolution)
    for added in _left_out_nodes(resolution.left_out, nodes, format_type):
        nodes[added.id] = added
    return AccessScope(label, format_type, resolution, nodes, supplied)


def build_scopes(
    units: Iterable[tuple[str, str, UnitResolution | None, Mapping[str, InfraNode]]],
    supplied: SuppliedPolicies,
) -> list[AccessScope]:
    """One scope per resolved input, in input order.

    Each unit is its label, its format, its resolution (None for an input the parser did
    not resolve, which gets no scope) and its nodes by address inside it.

    A node of a scope that is no node of the graph (a stand-in, a block left out) is
    qualified as the graph qualifies its nodes, ``<label>::<address>``, when another
    input of the scan uses its address as well, so every id and fingerprint the
    analysis writes is unique across the inputs (``AccessScope.renamed``).
    """
    listed = list(units)
    scopes = [
        _scope(label, format_type, resolution, by_key, supplied)
        for label, format_type, resolution, by_key in listed
        if resolution is not None
    ]
    held: dict[str, set[str]] = {}
    for label, _, _, by_key in listed:
        for address in by_key:
            held.setdefault(address, set()).add(label)
    for scope in scopes:
        for address in scope.nodes:
            held.setdefault(address, set()).add(scope.label)
    for scope in scopes:
        added = {
            address: f"{scope.label}::{address}"
            for address, node in scope.nodes.items()
            if not node.graph_id and len(held[address]) > 1
        }
        if added:
            scope.renamed = MappingProxyType({**scope.renamed, **added})
    return scopes


# The fact of the role pass that says a role is an AgentCore execution role
_EXECUTION_ROLE_FACT: Final = "is_agentcore_execution_role"
_IAM_ROLE: Final = "aws_iam_role"
# The coverage gap of an input with a role whose trust policy a limit of the scanner left
# unread, which no entry of the analysis names
ROLES_NOT_READ: Final = "agentcore.roles_not_read"
# The most roles one such gap names; the rest are counted
_NAMED_ROLES: Final = 20


class _Unread(Enum):
    """Which limit of the scanner left a trust policy unread."""

    BUDGET = "was not read because the resolution budget ran out"
    LIMIT = "raised a question that met a limit of the IAM evaluator"
    SIZE = "is larger than the scanner reads"
    ALTERNATIVES = "holds a value with more Fn::If combinations than the scanner follows"


@dataclasses.dataclass(frozen=True)
class UnreadRole:
    """A role whose trust policy a limit of the scanner left unread: by its key in the
    scope (``keyed_resources``), the limit, and the message of the limit where it has one
    (the question of the evaluator, or the size cap of the policy reader)."""

    key: str
    cause: _Unread
    limit: str = ""


def role_gate(
    output: ParsedOutput,
    types: Mapping[str, str],
    roles: Mapping[str, Resolution],
    attach: Callable[[ParsedOutput], None],
) -> ParsedOutput | None:
    """The role-only gate: ``output`` resolved when it holds an AgentCore execution role.

    For an input that holds an IAM role and no AgentCore resource, as each parser calls
    it: the first half (``may_hold_execution_role``) on ``types`` and ``roles``, and
    where it says yes the second (``resolved_for_its_roles``). None where the gate does
    not admit the input; then ``output`` stays as 1.0.0 made it, but for a coverage gap
    under ``ROLES_NOT_READ`` that names each role the gate could not read
    (``_report_unread``), so that a role cut short is never skipped without a word. An
    input the gate admits names such roles through the access phase, where the rows of
    the analysis are known (``AccessScope.unread``).
    """
    unread: list[UnreadRole] = []
    if may_hold_execution_role(output.format_type, types, roles, unread):
        return resolved_for_its_roles(output, attach)
    _report_unread(output, unread)
    return None


def resolved_for_its_roles(
    output: ParsedOutput, attach: Callable[[ParsedOutput], None]
) -> ParsedOutput | None:
    """``output`` resolved, when it holds an AgentCore execution role; None otherwise.

    For an input that holds an IAM role and no AgentCore resource: the execution role of
    an agent often lives in another stack than the agent, and the role rules judge it all
    the same. ``attach`` resolves a copy of ``output`` as the parser resolves an input
    that holds an AgentCore resource; the copy is kept when the role pass, run on it
    alone, finds that a role is an AgentCore execution role (``iam.assembly``: its trust
    policy as the input writes it names the service, under a condition or not), and
    dropped otherwise, so ``output`` stays as 1.0.0 made it, but for the gap that names
    each role the pass could not read (``_report_unread``). A trust policy that only
    may name the service (an unknown principal, a parameter with a default) does not
    make the role one.

    The copy is of each resource and of the lists ``attach`` adds to, not of what they
    hold: resolving and normalizing give a resource new properties, facts and a
    resolution and never change the ones it has (``normalize.with_facts``), and a copy
    of the input's values would cost a recursion as deep as the input nests them.
    """
    trial = dataclasses.replace(
        output,
        resources=[copy.copy(resource) for resource in output.resources],
        diagnostics=list(output.diagnostics),
        resolution=None,
    )
    attach(trial)
    unread: list[UnreadRole] = []
    if _holds_execution_role(trial, unread):
        return trial
    _report_unread(output, unread)
    return None


def may_hold_execution_role(
    format_type: str,
    types: Mapping[str, str],
    roles: Mapping[str, Resolution],
    unread: list[UnreadRole] | None = None,
) -> bool:
    """Whether one of ``roles`` may be an AgentCore execution role: the first half of the gate.

    ``types`` are the types of the nodes of the scope the role pass reads the input in
    (``node_types``), and ``roles`` the resolution the pass reads for each node typed
    ``aws_iam_role``, by its key: what the parser resolves of the input alone (the
    parsers' ``_role_resolutions``), or the stated values of a resource it resolves
    none of (``stated_resolution``). A role the parser resolves as unknown as a whole
    may be left out, since the pass reads it as naming nothing.

    False only when ``iam.roles.may_trust_the_service`` finds that the role pass
    finds none of them to be an execution role by its trust policy, so that
    ``resolved_for_its_roles`` would return None, and an input the gate does not admit
    pays only for reading the trust policies of its roles. True leaves the answer to
    ``resolved_for_its_roles``, which decides as before. Each trust policy is read in a
    scope that holds a node of the type of each node of the input and nothing else of
    it (``_TypesOnly``): the reading takes no more of another node than its type.

    Roles whose trust attribute holds an equal value (and an equal recovered document)
    read as the same document in this scope, so each such value is asked about once: an
    input of many roles holds a few trust policies.

    Where it answers False, each role it could not read is added to ``unread`` when it
    is given, as the pass would read them: one the resolution budget cut short, one
    whose question met a limit of the evaluator, and one whose trust policy is larger
    than a size cap of the policy reader. A no for such a role is no answer about its
    trust policy. A role unknown as a whole for another cause (an entry that cannot be
    read) is listed by its own gap, and a trust policy the input leaves open (a
    parameter, a variable, a value known only at deploy time) is no limit of the scanner.
    """
    scope = _TypesOnly(format_type, types)
    path = (trust_attribute(format_type),)
    # The limit each trust policy asked about met, or None where it met none
    asked: dict[object, UnreadRole | None] = {}
    for key, found in roles.items():
        # A role cut short is never answered for by another: the pass reads it as opaque
        cut = found.truncated or found.unresolved is not None
        held = None if cut else (found.attribute(path), found.recovered_document(path))
        if held is not None and held in asked:
            met = asked[held]
            if met is not None and unread is not None:
                unread.append(dataclasses.replace(met, key=key))
            continue
        limit: list[str] = []
        capped: list[str] = []
        node = ScopeNode(key, _IAM_ROLE, found)
        if may_trust_the_service(node, scope, limit=limit, capped=capped):
            return True
        if held is None:
            if unread is not None and _cut_by_the_budget(found.truncated, found.unresolved):
                unread.append(UnreadRole(key, _Unread.BUDGET))
            continue
        met = None
        if limit:
            met = UnreadRole(key, _Unread.LIMIT, limit[0])
        elif capped:
            met = UnreadRole(key, _Unread.SIZE, capped[0])
        asked[held] = met
        if met is not None and unread is not None:
            unread.append(met)
    return False


def _cut_by_the_budget(truncated: bool, unresolved: Unknown | None) -> bool:
    """Whether the resolution budget cut a role short (``iam.assembly._Assembler._cut_short``)."""
    return truncated or (unresolved is not None and unresolved.reason is UnknownReason.BUDGET)


def _report_unread(output: ParsedOutput, unread: Sequence[UnreadRole]) -> None:
    """Add to ``output`` the gaps of ``unread_gaps``."""
    output.diagnostics.extend(unread_gaps(unread, output.source_path))


def unread_gaps(unread: Sequence[UnreadRole], file: str) -> list[Diagnostic]:
    """One warning gap of ``file`` for each limit of the scanner that left roles unread.

    The gap says that the AgentCore role rules were not evaluated for the roles, and why;
    it names them, at most ``_NAMED_ROLES`` by address and the count of the rest, each
    with the message of its limit where the limit has one: the roles of one message
    together, the messages in their order. It is a warning and not an input error:
    nothing shows that such a role is an AgentCore execution role, so the exit code
    stays as it is and ``--strict`` turns it into 2. None where every role was read.
    """
    gaps: list[Diagnostic] = []
    for cause in _Unread:
        by_limit: dict[str, set[str]] = {}
        for role in unread:
            if role.cause is cause:
                by_limit.setdefault(role.limit, set()).add(role.key)
        if not by_limit:
            continue
        # A role met two limits only where it was asked twice: it is named once, with the first
        first: dict[str, str] = {}
        for limit in sorted(by_limit):
            for key in by_limit[limit]:
                first.setdefault(key, limit)
        left = _NAMED_ROLES
        parts: list[str] = []
        for limit in sorted(by_limit):
            keys = sorted(key for key in by_limit[limit] if first[key] == limit)
            shown = keys[:left]
            left -= len(shown)
            if shown:
                parts.append(", ".join(shown) + (f" ({limit})" if limit else ""))
        named = "; ".join(parts)
        if len(first) > _NAMED_ROLES:
            named += f" and {len(first) - _NAMED_ROLES} more"
        noun = "IAM role" if len(first) == 1 else "IAM roles"
        message = (
            f"the AgentCore role rules were not evaluated for {len(first)} {noun} "
            f"whose trust policy {cause.value}: {named}"
        )
        gaps.append(Diagnostic("warning", ROLES_NOT_READ, message, file))
    return gaps


class _TypesOnly(AccessScope):
    """The scope of an input as the reading of a policy document sees it: types alone.

    A node is made, with an empty resolution, the first time it is asked for; the
    reading of a document asks another node for its type and nothing else
    (``iam.roles.policy_value``).
    """

    def __init__(self, format_type: str, types: Mapping[str, str]) -> None:
        super().__init__(
            "", format_type, UnitResolution(format_type=format_type), {}, SuppliedPolicies()
        )
        self._types = types

    def get_node(self, address: str) -> ScopeNode | None:
        node = self.nodes.get(address)
        if node is None and address in self._types:
            empty = Resolution(address=address, resolved=closed_map((), Complete.READ_WHOLE))
            node = self.nodes[address] = ScopeNode(address, self._types[address], empty)
        return node


def holds_execution_role(parsed: ParsedOutput) -> bool:
    """Whether the role pass makes a role of one resolved input an AgentCore execution role.

    The scope is built from the parsed resources as ``InfraGraph.from_units`` builds it
    from the graph's nodes: by address inside the input, a repeated address numbered as
    the graph numbers it. The scope reads neither the category nor the zone of a node.
    """
    return _holds_execution_role(parsed, None)


def _holds_execution_role(parsed: ParsedOutput, unread: list[UnreadRole] | None) -> bool:
    """``holds_execution_role``; where it answers False, each role the pass could not read
    is added to ``unread`` when it is given: one the resolution budget cut short, and one
    whose trust question met a limit of the evaluator (``iam.assembly.Assembled.limited``;
    a role that is no execution role is asked nothing else)."""
    from threatcode.iam.assembly import assemble  # the role pass imports this module

    if parsed.resolution is None:
        return False
    by_key: dict[str, InfraNode] = {}
    for key, resource in keyed_resources(parsed.resources):
        by_key[key] = InfraNode(
            id=key,
            resource_type=resource.resource_type,
            name=resource.name,
            category=categorize_resource(resource.resource_type),
            trust_zone=TrustZone.PRIVATE,
            properties=resource.properties,
            mode=resource.mode,
            resolution=resource.resolution,
        )
    scope = _scope(
        parsed.source_path, parsed.format_type, parsed.resolution, by_key, SuppliedPolicies()
    )
    assembled = assemble(scope)
    found = assembled.facts
    if any(facts.get(_EXECUTION_ROLE_FACT) is True for facts in found.values()):
        return True
    if unread is not None:
        unread.extend(unread_roles(scope, assembled))
    return False


def unread_roles(scope: AccessScope, assembled: Assembled) -> tuple[UnreadRole, ...]:
    """The roles of ``scope`` whose trust policy the role pass could not read because of a
    limit of the scanner, in the order of the pass, each by its address in the scope.

    A role the resolution budget cut short (``iam.assembly._Assembler._cut_short``), one
    whose trust question met a limit of the evaluator (``Assembled.limited``), and one
    whose trust policy is larger than a size cap of the policy reader
    (``OpaquePolicy.over_limit``), or which holds a value with more ``Fn::If``
    combinations than the resolver follows (``_too_many_alternatives``). A role the pass
    finds to be an AgentCore execution role is left out: its rules were evaluated, and
    what they could not read is in the rows of the analysis. A role that is no execution
    role is asked nothing but whether its trust policy names the service, so a limit it
    met is one of that question. A trust policy the input leaves open is no limit of the
    scanner and is left out.
    """
    found: list[UnreadRole] = []
    for role in assembled.roles.roles:
        if assembled.facts.get(role.address, {}).get(_EXECUTION_ROLE_FACT) is True:
            continue
        node = scope.get_node(role.address)
        document = role.trust.document
        if node is not None and _cut_by_the_budget(node.truncated, node.unresolved):
            found.append(UnreadRole(role.address, _Unread.BUDGET))
        elif role.address in assembled.limited:
            found.append(
                UnreadRole(role.address, _Unread.LIMIT, assembled.limited[role.address][0])
            )
        elif isinstance(document, OpaquePolicy) and document.over_limit:
            found.append(UnreadRole(role.address, _Unread.SIZE, document.reason))
        elif node is not None and (combined := _too_many_alternatives(node, scope)):
            found.append(UnreadRole(role.address, _Unread.ALTERNATIVES, combined))
    return tuple(found)


def _too_many_alternatives(node: ScopeNode, scope: AccessScope) -> str:
    """The function of the trust policy of ``node`` whose ``Fn::If`` combinations are more
    than the resolver follows (``UnknownReason.TOO_MANY_ALTERNATIVES``), where that leaves
    open whether the policy lets the AgentCore service in; "" otherwise.

    Such a value is unknown, and the role pass reads no execution role in a policy that
    only may name the service. The input states every combination, so the value is not
    one the input leaves open. A trust policy that does not let the service in whatever
    the value is (``may_trust_the_service``, the question of the first half of the gate)
    was read, and is not named: the value then stands in a condition or for another
    principal.
    """
    value = node.attribute((trust_attribute(scope.format_type),))
    for part in unknown_parts(value):
        if part.reason is UnknownReason.TOO_MANY_ALTERNATIVES:
            return part.detail if may_trust_the_service(node, scope) else ""
    return ""


# -- Qualifying what the analysis found ------------------------------------------------------


def _renamed(value: _T, names: Mapping[str, str], ids: Mapping[str, str]) -> _T:
    """``value`` with every text that is an address of ``names`` replaced by its graph id.

    Walks the dataclasses, tuples, lists and mappings of the analysis's results; a text
    is replaced only when it is exactly such an address, and a field ``threat_id`` is
    mapped through ``ids``. Enums and every other value are kept as they are.
    """
    result: Any = value
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        result = names.get(value, value)
    elif isinstance(value, tuple):
        result = tuple(_renamed(item, names, ids) for item in value)
    elif isinstance(value, list):
        result = [_renamed(item, names, ids) for item in value]
    elif isinstance(value, Mapping):
        result = {
            _renamed(key, names, ids): _renamed(item, names, ids) for key, item in value.items()
        }
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        changes = {}
        for field in dataclasses.fields(value):
            if not field.init:
                continue
            held = getattr(value, field.name)
            if field.name == "threat_id" and isinstance(held, str):
                changed = ids.get(held, held)
            else:
                changed = _renamed(held, names, ids)
            if changed is not held:
                changes[field.name] = changed
        result = dataclasses.replace(value, **changes) if changes else value
    return result  # type: ignore[no-any-return]


def qualify(found: _T, scope: AccessScope, paths: Iterable[Any] = ()) -> _T:
    """``found`` with the addresses of ``scope`` that the graph qualifies as graph ids.

    ``paths`` are the agent paths of the analysis, whose threat ids a blast radius
    refers to; they are worked out again from the graph ids. The identity when the
    scope has no address the graph renamed, so that an input whose addresses no other
    input uses gives exactly what the analysis gave.
    """
    names = scope.renamed
    if not names:
        return found
    ids: dict[str, str] = {}
    for path in paths:
        rule_id = path_rule_id(PathClass.PATH, path.capability)
        ids[path_threat_id(rule_id, path.entry, path.target, path.capability)] = path_threat_id(
            rule_id, scope.graph_id(path.entry), scope.graph_id(path.target), path.capability
        )
    return _renamed(found, names, ids)

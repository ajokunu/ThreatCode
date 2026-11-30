"""One input as the AgentCore analysis reads it: the scope of the role pass and the access phase.

1.0.0 builds one graph from many inputs (``InfraGraph.from_units``) and qualifies an
address that several inputs use as ``<input>::<address>``. The analysis was written for
one input, and its semantics rest on that: a grant on ``*`` reaches every resource of the
input, a reference names a resource of the same input, and the role of an agent is found
among the roles of its input. So it runs once per input that holds an AgentCore resource
(``InfraGraph.unit_resolutions``), through an ``AccessScope``:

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

import dataclasses
import re
from collections.abc import Iterable, Mapping, Sequence
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, TypeVar

from threatcode.agentcore import model
from threatcode.agentcore.model import RESERVED_KEY as TC_KEY
from threatcode.agentcore.model import FactValue
from threatcode.agentcore.normalize import link_facts, normalize, with_facts
from threatcode.agentcore.tc_facts import Dialect
from threatcode.iam.roles import RoleAssembly
from threatcode.iam.supplied import SuppliedPolicies
from threatcode.ir._build import (
    Complete,
    ResolutionBudget,
    Unknowns,
    budget_for,
    closed_list,
    closed_map,
    literal_value,
    unreadable_properties,
)
from threatcode.ir.attributes import Resolution, StandIn, UnitResolution
from threatcode.ir.enrich import DERIVED
from threatcode.ir.nodes import InfraNode
from threatcode.ir.policy_documents import PolicyDocument
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    Certainty,
    Gap,
    ListValue,
    MapValue,
    PathPart,
    Read,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    ValueState,
)
from threatcode.models.threat import PathClass, path_rule_id, path_threat_id
from threatcode.parsers._cfn_properties import RAW_KEY
from threatcode.values import is_unknown

__all__ = ["AccessScope", "ScopeNode", "build_scopes", "qualify", "template_type"]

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
    kind = model.kind_of_cloudformation_type(cfn_type)
    if kind is not None and kind is not model.Kind.OTHER:
        return model.resource_type(kind).terraform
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

        A new mapping on each call for a graph node: its raw properties, without what
        1.0.0's enrichment adds under ``derived``, with the facts as they are now.
        """
        if self._node is None:
            return self._properties
        held = self._node.properties
        raw = held.get(RAW_KEY)
        if isinstance(raw, dict) or self._stated_only:
            view = dict(raw) if isinstance(raw, dict) else _stated_tree(self.resolution.resolved)
            if TC_KEY in held:
                view[TC_KEY] = held[TC_KEY]
            return view
        if DERIVED not in held:
            return held
        return {key: value for key, value in held.items() if key != DERIVED}

    def add_facts(self, facts: Mapping[str, FactValue]) -> None:
        """Store derived facts under ``_tc``: on the graph node, where the rules read them."""
        if self._node is not None:
            self._node.properties = with_facts(self._node.properties, facts)
        else:
            self._properties = with_facts(self._properties, facts)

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


def _stated(value: Value | None, depth: int, seen: dict[int, object]) -> object:
    """``value`` as plain data where the input states it as literal text; None elsewhere.

    A value shared by several places is turned once (``seen``, by identity).
    """
    if depth > _STATED_DEPTH or value is None:
        return None
    if isinstance(value, Scalar):
        return value.text
    known = seen.get(id(value), seen)
    if known is not seen:
        return known
    found: object = None
    if isinstance(value, ListValue):
        found = [_stated(item, depth + 1, seen) for item in value.items]
    elif isinstance(value, MapValue):
        entries = {key: _stated(child, depth + 1, seen) for key, child in value.entries}
        found = {key: child for key, child in entries.items() if child is not None}
    seen[id(value)] = found
    return found


def _stated_tree(resolved: MapValue) -> dict[str, Any]:
    """The properties a raw Terraform file states as literal text, as plain data: a value
    the input leaves to a variable, a local or another resource is not in it."""
    found = _stated(resolved, 0, {})
    return dict(found) if isinstance(found, dict) else {}


class _Linked:
    """A resource as ``link_facts`` reads and writes it: a copy, so no node changes."""

    __slots__ = ("address", "properties")

    def __init__(self, address: str, properties: dict[str, Any]) -> None:
        self.address = address
        self.properties = properties


def _left_out_nodes(
    records: Iterable[StandIn], held: Mapping[str, ScopeNode], dialect: Dialect
) -> list[ScopeNode]:
    """The blocks left out, each with the facts its own resolution gives.

    The facts of a resource alone come from ``normalize``; those that need other
    resources of the input come from ``link_facts``, run on copies of every node of the
    input and of the records, so that the facts the rules already read on the graph's
    nodes are not changed.
    """
    records = [record for record in records if record.address not in held]
    if not records:
        return []
    linked = [_Linked(address, dict(node.properties)) for address, node in held.items()]
    own: list[_Linked] = []
    for record in records:
        normalized = normalize(dialect, record.input_type, {}, record.resolution.resolved)
        own.append(_Linked(record.address, normalized.properties))
    link_facts([*linked, *own])
    return [
        ScopeNode(
            record.address, record.resource_type, record.resolution, properties=found.properties
        )
        for record, found in zip(records, own, strict=True)
    ]


def _scope(
    label: str,
    format_type: str,
    resolution: UnitResolution,
    by_key: Mapping[str, InfraNode],
    supplied: SuppliedPolicies,
) -> AccessScope:
    def analysis_type(resource_type: str, input_type: str) -> str:
        if format_type == _CLOUDFORMATION and input_type:
            return template_type(input_type)
        return resource_type

    nodes: dict[str, ScopeNode] = {}
    for address, node in by_key.items():
        found = node.resolution or _stated_properties(address, node.properties)
        stated = resolution.input_types.get(address, "")
        typed = analysis_type(node.resource_type, stated)
        nodes[address] = ScopeNode(
            address, typed, found, node=node, stated_only=format_type == _TERRAFORM_HCL
        )
    for record in resolution.stand_ins:
        if record.address not in nodes:
            typed = analysis_type(record.resource_type, record.input_type)
            nodes[record.address] = ScopeNode(record.address, typed, record.resolution)
    for added in _left_out_nodes(resolution.left_out, nodes, _dialect(format_type)):
        nodes[added.id] = added
    return AccessScope(label, format_type, resolution, nodes, supplied)


def build_scopes(
    units: Iterable[tuple[str, str, UnitResolution | None, Mapping[str, InfraNode]]],
    supplied: SuppliedPolicies,
) -> list[AccessScope]:
    """One scope per input that holds an AgentCore resource, in input order.

    Each unit is its label, its format, its resolution (None for an input that holds no
    AgentCore resource, which gets no scope) and its nodes by address inside it.
    """
    return [
        _scope(label, format_type, resolution, by_key, supplied)
        for label, format_type, resolution, by_key in units
        if resolution is not None
    ]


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

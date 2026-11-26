"""Cloud-agnostic infrastructure graph built on NetworkX."""

from __future__ import annotations

import logging
from typing import Any

import networkx as nx

from threatcode.agentcore.normalize import TC_KEY, with_facts, without_facts
from threatcode.exceptions import ParseError, ThreatCodeError
from threatcode.iam.roles import RoleAssembly
from threatcode.iam.supplied import SuppliedPolicies
from threatcode.ir._build import unreadable_properties
from threatcode.ir.edges import EdgeType, InfraEdge
from threatcode.ir.nodes import (
    InfraNode,
    TrustZone,
    categorize_resource,
    document_not_collected,
    infer_trust_zone,
    trust_zone_alternatives,
)
from threatcode.ir.values import Certainty, Gap, UnknownReason
from threatcode.parsers.base import ParsedEdge, ParsedOutput, ParsedResource

logger = logging.getLogger(__name__)

# Security: cap graph size to prevent resource exhaustion
MAX_NODES = 10_000
MAX_EDGES = 50_000

# Containment hint registry: (property_name, target_resource_type)
# When a resource has property_name set, look for nodes of target_resource_type.
_BUILTIN_CONTAINMENT_HINTS: tuple[tuple[str, str], ...] = (
    ("vpc_id", "aws_vpc"),
    ("vnet_id", "azurerm_virtual_network"),
    ("network_id", "google_compute_network"),
)
_custom_containment_hints: list[tuple[str, str]] = []


def register_containment_hint(property_name: str, target_type: str) -> None:
    """Register a custom containment hint for edge inference.

    When a resource has `property_name` in its properties, an edge is inferred
    to nodes matching `target_type`.
    """
    _custom_containment_hints.append((property_name, target_type))


def _all_containment_hints() -> list[tuple[str, str]]:
    return list(_BUILTIN_CONTAINMENT_HINTS) + _custom_containment_hints


# What a value that is not text is, in the words of the formats that are parsed
_WRITTEN_AS = {
    "int": "a number",
    "float": "a number",
    "bool": "a boolean",
    "list": "a list",
    "tuple": "a list",
    "dict": "an object",
    "NoneType": "null",
}


def _require_text(resource: ParsedResource) -> None:
    """Refuse a resource whose type or address is not text.

    The graph keys its nodes by address, sorts them and hands them to everything that
    follows, and it reads the type as text. An input can state anything where a parser
    reads the two: a plan whose ``address`` is a number, a list or an object. A parser
    keeps such a resource, because what it holds can still be read. It cannot be a
    node, and it cannot be named in a report, so it cannot be listed as not evaluated
    either: the input is refused here, where every resource of every parser enters the
    graph, before a value that is not text reaches anything that would fail on it.

    Raises:
        ParseError: if the type or the address of the resource is not text.
    """
    for label, value in (("type", resource.resource_type), ("address", resource.address)):
        if isinstance(value, str):
            continue
        other = resource.address if label == "type" else resource.resource_type
        named = f" ({other})" if isinstance(other, str) and other else ""
        found = _WRITTEN_AS.get(type(value).__name__, type(value).__name__)
        raise ParseError(
            f"The {label} of a resource{named} is not text but {found}. The input is not "
            "what the tool that writes this format writes, and a resource without a "
            f"{label} that is text cannot be named in a report, so nothing was analyzed."
        )


class InfraGraph:
    """Directed graph representing infrastructure topology."""

    def __init__(self) -> None:
        self._graph: nx.DiGraph[str] = nx.DiGraph()
        self._nodes: dict[str, InfraNode] = {}
        self._edges: list[InfraEdge] = []
        self._edge_index: dict[tuple[str, str, str], InfraEdge] = {}  # (source, target, type)
        self._type_index: dict[str, list[str]] = {}
        # What the parser says about the input as a whole (ParsedOutput.metadata). The
        # keys a consumer of resolved values needs: "resolution_truncated" is True when
        # the resolution budget ran out, so that references between nodes are incomplete
        # (see truncated_nodes), and "resolution_gaps" lists, as sentences, what else
        # the input holds that could not be resolved. The graph adds "edges_skipped",
        # the number of edges past MAX_EDGES that it did not take, when there are any.
        self.metadata: dict[str, Any] = {}
        # What the input holds that is not in the graph, or only as unknown, each with a
        # typed reason (ParsedOutput.gaps)
        self.gaps: list[Gap] = []
        # How many edges were not added because the graph already held MAX_EDGES
        self.edges_skipped = 0
        # The format the graph was parsed from (ParsedOutput.format_type): "cloudformation",
        # "terraform_plan", "terraform_hcl" and so on; empty for a graph built by hand. It
        # says in which dialect the properties of the nodes are written.
        self.format_type = ""
        # Every IAM role of the graph with the policies that apply to it, and the
        # resources whose role is not among them; see threatcode.iam.roles. Filled by
        # from_parsed, and empty for a graph built by hand.
        self.roles: RoleAssembly = RoleAssembly()
        # Documents the user supplied for managed policies the input only names, which
        # the role pass reads; see threatcode.iam.supplied
        self.supplied_policies: SuppliedPolicies = SuppliedPolicies()

    @classmethod
    def from_parsed(
        cls, parsed: ParsedOutput, *, managed_policies: SuppliedPolicies | None = None
    ) -> InfraGraph:
        """Build graph from parsed IaC output.

        ``managed_policies`` are documents the user supplied for customer managed
        policies the input names and does not define (``threatcode.iam.supplied``). A
        key of one that matches no policy the input names raises ``SuppliedPolicyError``,
        as do the other refusals listed there.
        """
        graph = cls()
        if managed_policies is not None:
            graph.supplied_policies = managed_policies
        graph.metadata = dict(parsed.metadata)
        graph.format_type = parsed.format_type
        graph.gaps = list(parsed.gaps)
        for resource in parsed.resources:
            graph._add_resource(resource)
        graph._infer_edges(parsed.resources)
        graph._add_declared_edges(parsed.edges)
        graph._mark_existence_not_known()
        graph._mark_trust_boundary_crossings()
        graph._assemble_roles()
        if graph.edges_skipped:
            # One line for all of them: a plan in which every role reads every bucket
            # has hundreds of thousands of dependencies, and a line for each drowns
            # everything else the scan says
            logger.warning(
                "%d edges past the limit of %d were not added to the graph",
                graph.edges_skipped,
                MAX_EDGES,
            )
            graph.metadata["edges_skipped"] = graph.edges_skipped
        return graph

    @property
    def nodes(self) -> dict[str, InfraNode]:
        return dict(self._nodes)

    @property
    def edges(self) -> list[InfraEdge]:
        return list(self._edges)

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    def get_node(self, node_id: str) -> InfraNode | None:
        return self._nodes.get(node_id)

    def get_neighbors(self, node_id: str) -> list[InfraNode]:
        if node_id not in self._graph:
            return []
        return [self._nodes[n] for n in self._graph.neighbors(node_id) if n in self._nodes]

    def get_edges_for_node(self, node_id: str) -> list[InfraEdge]:
        return [e for e in self._edges if e.source == node_id or e.target == node_id]

    def get_boundary_crossing_edges(self) -> list[InfraEdge]:
        return [e for e in self._edges if e.crosses_trust_boundary]

    def truncated_nodes(self) -> list[InfraNode]:
        """The nodes on which the resolution budget ran out; see InfraNode.truncated.

        A node listed here is not evaluable. While any node is listed, what the other
        nodes say about themselves still holds, but a question that needs every
        reference of the graph (who refers to this role?) has no complete answer.
        """
        return [node for node in self._nodes.values() if node.truncated]

    def nodes_by_zone(self) -> dict[TrustZone, list[InfraNode]]:
        zones: dict[TrustZone, list[InfraNode]] = {}
        for node in self._nodes.values():
            zones.setdefault(node.trust_zone, []).append(node)
        return zones

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": {nid: _node_to_dict(n) for nid, n in self._nodes.items()},
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "type": e.edge_type.value,
                    "crosses_trust_boundary": e.crosses_trust_boundary,
                }
                for e in self._edges
            ],
        }

    def _assemble_roles(self) -> None:
        """The role pass: assemble the IAM roles and write the derived facts of IAM nodes.

        It runs once every node and edge is in place, because what applies to a role is
        spread over the graph: policy resources, attachments, the resources that run as
        it. The facts go under the reserved key of the properties, on a copy: the
        properties the parser handed over are not changed. Only IAM roles and resources
        that hold identity policies get facts here, and no other writer gives those
        nodes any, so a reserved key that is already on one of them came from the input
        and is dropped first: an input cannot state its own facts to silence a rule.

        The facts of this pass are written by this pass and by nothing else, so on a
        node the pass gives none they are not facts, whatever the node is and whichever
        parser handed it over: they are dropped there too. The rules that read them
        match resource types by prefix, and so match types that never carry them; with
        this, such a rule can only fire where the pass wrote the fact it reads.
        """
        # Imported here: the pass reads the graph, and its modules import this one
        from threatcode.iam.assembly import PASS_FACTS, assemble

        assembled = assemble(self)
        self.roles = assembled.roles
        # A supplied document that applies to nothing is a mistake, never silence
        self.supplied_policies.unmatched(assembled.supplied)
        for address, node in self._nodes.items():
            facts = assembled.facts.get(address)
            unresolved = node.unresolved
            if unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT:
                # Properties that could not be read stay empty: the rules are evaluated
                # on such a node as on one that sets nothing, and a fact that is missing
                # reads as unknown, so no rule fires on a fact of it
                continue
            if facts is not None:
                node.properties = with_facts(without_facts(node.properties), facts)
            else:
                node.properties = _without_facts_named(node.properties, PASS_FACTS)

    def _add_resource(self, resource: ParsedResource) -> None:
        _require_text(resource)
        if len(self._nodes) >= MAX_NODES:
            raise ThreatCodeError(
                f"Infrastructure graph exceeds {MAX_NODES} node limit. "
                "Split your IaC into smaller modules or increase MAX_NODES."
            )

        if resource.evidence not in ("config", "design"):
            raise ThreatCodeError(
                f"Resource {resource.address} has unknown evidence '{resource.evidence}'. "
                "Valid: config, design"
            )
        properties = _readable_properties(resource)
        resolved = resource.resolved
        if properties is not resource.properties and resolved is None:
            # Properties that are not a mapping cannot be read. That does not show that
            # nothing is set: the node is unknown as a whole, unless its parser already
            # said what it is.
            resolved = unreadable_properties(resource.address)
        category = categorize_resource(resource.resource_type)
        trust_zone = _declared_or_inferred_zone(resource, properties)
        if resource.address in self._nodes:
            logger.warning(
                "Duplicate resource address '%s' — overwriting previous node",
                resource.address,
            )
            # Remove old entry from type index to avoid stale references
            old_type = self._nodes[resource.address].resource_type
            old_list = self._type_index.get(old_type, [])
            if resource.address in old_list:
                old_list.remove(resource.address)
        node = InfraNode(
            id=resource.address,
            resource_type=resource.resource_type,
            name=resource.name,
            category=category,
            trust_zone=trust_zone,
            properties=properties,
            provider=resource.provider,
            module=resource.module,
            boundary=resource.boundary,
            evidence=resource.evidence,
            references=resource.references,
            resolved=resolved,
            recovered_policies=resource.recovered_policies,
            truncated=resource.truncated,
            existence=resource.existence,
            condition=resource.condition,
            zone_alternatives=(
                trust_zone_alternatives(resource.resource_type, properties)
                if resource.trust_zone is None
                else frozenset()
            ),
        )
        self._nodes[resource.address] = node
        self._graph.add_node(resource.address)
        # Maintain type index for O(1) lookups during edge inference
        self._type_index.setdefault(resource.resource_type, []).append(resource.address)

    def _infer_edges(self, resources: list[ParsedResource]) -> None:
        for resource in resources:
            # Explicit dependencies
            for dep in resource.dependencies:
                if dep in self._nodes:
                    self._add_edge(
                        resource.address,
                        dep,
                        EdgeType.DEPENDENCY,
                        certainty=resource.dependency_certainty.get(dep, Certainty.DEFINITE),
                    )

            # Containment: subnet → VPC, instance → subnet, etc.
            self._infer_containment(resource)

            # IAM bindings
            self._infer_iam_edges(resource)

    def _add_declared_edges(self, edges: list[ParsedEdge]) -> None:
        """Add edges the input states explicitly, such as data flows in a design."""
        for edge in edges:
            missing = [a for a in (edge.source, edge.target) if a not in self._nodes]
            if missing:
                logger.debug(
                    "Skipping declared edge %s -> %s: unknown node %s",
                    edge.source,
                    edge.target,
                    ", ".join(missing),
                )
                continue
            try:
                edge_type = EdgeType(edge.edge_type)
            except ValueError as e:
                raise ThreatCodeError(
                    f"Edge {edge.source} -> {edge.target} has unknown type '{edge.edge_type}'. "
                    f"Valid: {', '.join(t.value for t in EdgeType)}"
                ) from e
            self._add_edge(edge.source, edge.target, edge_type, metadata=edge.metadata)

    def _infer_containment(self, resource: ParsedResource) -> None:
        props = _readable_properties(resource)

        # Registry-driven containment hints
        for prop_name, target_type in _all_containment_hints():
            value = props.get(prop_name)
            if value and isinstance(value, str):
                for nid in self._type_index.get(target_type, []):
                    if nid != resource.address:
                        self._add_edge(resource.address, nid, EdgeType.CONTAINMENT)
                        break

        # Subnet containment — match only if we have a reference
        subnet_id = props.get("subnet_id")
        subnet_ids = props.get("subnet_ids") or props.get("subnets") or []
        if subnet_id:
            # Merge single subnet_id into the list rather than clobbering it
            if isinstance(subnet_ids, list):
                subnet_ids = [subnet_id, *subnet_ids]
            else:
                subnet_ids = [subnet_id]
        if isinstance(subnet_ids, list) and subnet_ids:
            # Build set of referenced subnet IDs for matching
            ref_ids = set(str(s) for s in subnet_ids if s)
            for rtype, nids in self._type_index.items():
                if rtype.endswith("subnet"):
                    for nid in nids:
                        node = self._nodes.get(nid)
                        if node and nid != resource.address:
                            # Match by address or name against referenced IDs
                            if nid in ref_ids or (node.name and node.name in ref_ids):
                                self._add_edge(resource.address, nid, EdgeType.CONTAINMENT)

        # Security group attachment — match only if we have a reference
        sg_ids = props.get("security_groups") or props.get("vpc_security_group_ids") or []
        if isinstance(sg_ids, list) and sg_ids:
            ref_ids = set(str(s) for s in sg_ids if s)
            for rtype, nids in self._type_index.items():
                if "security_group" in rtype:
                    for nid in nids:
                        node = self._nodes.get(nid)
                        if node and nid != resource.address:
                            if nid in ref_ids or (node.name and node.name in ref_ids):
                                self._add_edge(resource.address, nid, EdgeType.NETWORK_FLOW)

    def _infer_iam_edges(self, resource: ParsedResource) -> None:
        rtype = resource.resource_type
        props = _readable_properties(resource)

        # Role attachment
        if rtype == "aws_iam_role_policy_attachment":
            role = props.get("role", "")
            if role:
                self._match_iam_role(resource.address, role)

        # Instance profile → role
        if rtype == "aws_iam_instance_profile":
            role = props.get("role", "")
            if role:
                self._match_iam_role(resource.address, role)

    def _match_iam_role(self, source_address: str, role_ref: str) -> None:
        """Match an IAM role reference, trying address-based match first."""
        # Try address-based match first (e.g., aws_iam_role.my_role)
        address_candidate = f"aws_iam_role.{role_ref}"
        if address_candidate in self._nodes:
            self._add_edge(source_address, address_candidate, EdgeType.IAM_BINDING)
            return

        # Fall back to name-based match
        for nid in self._type_index.get("aws_iam_role", []):
            node = self._nodes[nid]
            if node.name == role_ref:
                self._add_edge(source_address, nid, EdgeType.IAM_BINDING)
                return

    def _add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        metadata: dict[str, Any] | None = None,
        certainty: Certainty = Certainty.DEFINITE,
    ) -> None:
        # An edge to or from a node that exists only under a condition is there only
        # under that condition
        if any(
            self._nodes[address].existence is Certainty.CONDITIONAL
            for address in (source, target)
            if address in self._nodes
        ):
            certainty = Certainty.CONDITIONAL
        # Deduplicate edges; a repeated edge only contributes its metadata, and makes
        # the edge certain if it is
        key = (source, target, edge_type.value)
        existing = self._edge_index.get(key)
        if existing is not None:
            if metadata:
                existing.metadata.update(metadata)
            if certainty is Certainty.DEFINITE:
                existing.certainty = certainty
            return

        if len(self._edges) >= MAX_EDGES:
            if not self.edges_skipped:
                # Said once; from_parsed says how many there were
                logger.warning(
                    "Edge limit reached (%d) - skipping edge %s -> %s and every edge after it",
                    MAX_EDGES,
                    source,
                    target,
                )
            self.edges_skipped += 1
            return

        edge = InfraEdge(
            source=source,
            target=target,
            edge_type=edge_type,
            metadata=dict(metadata or {}),
            certainty=certainty,
        )
        # Only index the edge after confirming it will be added
        self._edge_index[key] = edge
        self._edges.append(edge)
        self._graph.add_edge(source, target, type=edge_type.value)

    def _mark_existence_not_known(self) -> None:
        """Mark each document of a snapshot whose read did not return as a node whose
        existence is not known (``InfraNode.existence_known``).

        A document whose read returned and whose value the collector withheld, because it
        did not fit the form the collector keeps, is there: AWS answered it. Its gap says
        so (``convert.WITHHELD``), and it keeps a known existence.
        """
        candidates = [node for node in self._nodes.values() if document_not_collected(node)]
        if not candidates:
            return
        # Imported here: the converter imports this module
        from threatcode.agentcore.collector.convert import WITHHELD

        answered = {
            gap.not_collected.subject
            for gap in self.gaps
            if gap.not_collected is not None and gap.not_collected.because == WITHHELD
        }
        for node in candidates:
            if node.id not in answered:
                node.existence_known = False

    def _mark_trust_boundary_crossings(self) -> None:
        for edge in self._edges:
            src_node = self._nodes.get(edge.source)
            tgt_node = self._nodes.get(edge.target)
            if not (src_node and tgt_node):
                continue
            # Only a crossing that holds in every zone each end may be in is claimed:
            # a zone that rests on a fact not known decides no crossing
            zones_differ = src_node.possible_zones.isdisjoint(tgt_node.possible_zones)
            # Declared boundaries are finer than zone classes: two private
            # subnets in a design are separate boundaries in the same zone
            # A node whose existence is not known is in every zone (``possible_zones``)
            # and crosses no declared boundary either
            boundaries_differ = bool(
                src_node.boundary
                and tgt_node.boundary
                and src_node.boundary != tgt_node.boundary
                and src_node.existence_known
                and tgt_node.existence_known
            )
            if zones_differ or boundaries_differ:
                edge.metadata["crosses_trust_boundary"] = True
                edge.metadata["source_zone"] = src_node.trust_zone.value
                edge.metadata["target_zone"] = tgt_node.trust_zone.value
                if boundaries_differ:
                    edge.metadata["source_boundary"] = src_node.boundary
                    edge.metadata["target_boundary"] = tgt_node.boundary


def _node_to_dict(node: InfraNode) -> dict[str, Any]:
    return {
        "resource_type": node.resource_type,
        "name": node.name,
        "category": node.category.value,
        "trust_zone": node.trust_zone.value,
        "stride_element": node.stride_element,
        "provider": node.provider,
        "boundary": node.boundary,
        "evidence": node.evidence,
    }


def _without_facts_named(properties: dict[str, Any], names: frozenset[str]) -> dict[str, Any]:
    """``properties`` without the facts of these names under the reserved key.

    The mapping itself when it holds none of them, otherwise a copy in which the
    reserved key holds the other facts only. A reserved key that is not a mapping holds
    no fact a rule could read, and is left as it is.
    """
    stated: object = properties.get(TC_KEY) if isinstance(properties, dict) else None
    if not isinstance(stated, dict) or names.isdisjoint(stated):
        return properties
    copy = dict(properties)
    copy[TC_KEY] = {name: value for name, value in stated.items() if name not in names}
    return copy


def _readable_properties(resource: ParsedResource) -> dict[str, Any]:
    """The properties of a resource; nothing to match on when they are not a mapping.

    A parser is meant to hand over a mapping. One that passes on input of another shape
    (``Properties: [..]``) must not take the whole graph down with it.
    """
    properties: object = resource.properties
    return resource.properties if isinstance(properties, dict) else {}


def _declared_or_inferred_zone(resource: ParsedResource, properties: dict[str, Any]) -> TrustZone:
    """Use the zone the input declares, else infer it from type and properties."""
    if resource.trust_zone is None:
        return infer_trust_zone(resource.resource_type, properties)
    try:
        return TrustZone(resource.trust_zone)
    except ValueError as e:
        raise ThreatCodeError(
            f"Resource {resource.address} declares unknown trust zone '{resource.trust_zone}'. "
            f"Valid: {', '.join(z.value for z in TrustZone)}"
        ) from e

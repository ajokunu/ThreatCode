"""Base parser types and abstract class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from threatcode.ir.attributes import ResolvedAttributes
from threatcode.ir.policy_documents import RecoveredDocument
from threatcode.ir.values import AttributePath, Certainty, Gap, MapValue, Read

# Where a resource's properties come from; see ParsedResource.evidence
Evidence = Literal["config", "design"]


@dataclass
class ParsedResource(ResolvedAttributes):
    resource_type: str
    address: str
    name: str
    provider: str
    properties: dict[str, Any] = field(default_factory=dict)
    # The resources this one is bound to. For a Terraform plan these are the instances
    # its expressions refer to with definite or conditional certainty, and what
    # depends_on names. Unknown reach (AnyInstance) is in ``references`` and is not a
    # dependency: the graph turns every dependency into an edge, and the engine reports
    # on edges.
    dependencies: list[str] = field(default_factory=list)
    # How sure each dependency is, by address; a dependency that is not listed is
    # definite. A dependency is conditional when every reference behind it is: an
    # instance that is paired by its for_each key or count index, or one of the
    # instances of a block that is read as a whole. The graph hands this on to the edge.
    dependency_certainty: dict[str, Certainty] = field(default_factory=dict)
    # Whether the resource exists once the input is deployed. Conditional for a
    # CloudFormation resource with a ``Condition``: the stack creates it only when the
    # condition holds, and ``condition`` is the name of that condition.
    existence: Certainty = Certainty.DEFINITE
    condition: str = ""
    module: str = ""
    source_location: str = ""
    # A TrustZone value declared by the input (a design's trust zone); None infers it
    trust_zone: str | None = None
    # A declared boundary id, finer than the zone class; crossing between two
    # different boundaries counts as a trust-boundary crossing
    boundary: str = ""
    # "config" when properties come from deployable configuration (IaC), where a
    # missing property is a fact; "design" when they come from a diagram or
    # threat model, where a missing property is unknown
    evidence: Evidence = "config"
    # What each attribute reads: the path of the attribute inside ``properties`` mapped
    # to its reads (nodes, unknown reach, and what could not be followed; see
    # threatcode.ir.values). Filled by the parsers of dialects that have references
    # (CloudFormation, Terraform plans). The Terraform meta-arguments count and for_each
    # are recorded under the paths ("count",) and ("for_each",).
    references: dict[AttributePath, tuple[Read, ...]] = field(default_factory=dict)
    # ``properties`` with every reference followed; see threatcode.ir.values. None when
    # the parser resolves nothing, in which case every property that is set is known. A
    # mapping with no entries that is open is a resource that is unknown as a whole; see
    # ``unresolved``.
    resolved: MapValue | None = None
    # Policy documents rebuilt for attributes whose value is unknown, by attribute path.
    # Read them through ``policy_document``, which says that they are assumed.
    recovered_policies: dict[AttributePath, RecoveredDocument] = field(default_factory=dict)
    # True when the resolution budget ran out before this resource was resolved in full:
    # what was not resolved is unknown with the reason "budget", and its references and
    # dependencies may be incomplete. A consumer reports such a resource as not evaluable.
    truncated: bool = False


@dataclass
class ParsedEdge:
    """An edge the input states explicitly, such as a data flow in a design."""

    source: str
    target: str
    edge_type: str = "data_flow"  # an EdgeType value
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedOutput:
    resources: list[ParsedResource] = field(default_factory=list)
    source_path: str = ""
    format_type: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    edges: list[ParsedEdge] = field(default_factory=list)
    # What the input holds that is not in the result, or only as unknown, with a typed
    # reason each; ``metadata["resolution_gaps"]`` holds their sentences
    gaps: list[Gap] = field(default_factory=list)


class BaseParser(ABC):
    @abstractmethod
    def parse(self, data: Any, source_path: str = "") -> ParsedOutput: ...

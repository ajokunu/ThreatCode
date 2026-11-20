"""Base parser types and abstract class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from threatcode.ir.values import (
    AttributePath,
    MapValue,
    NodeAttribute,
    PathPart,
    Value,
    ValueState,
    attribute_value,
    state_of,
)

# Where a resource's properties come from; see ParsedResource.evidence
Evidence = Literal["config", "design"]


@dataclass
class ParsedResource:
    resource_type: str
    address: str
    name: str
    provider: str
    properties: dict[str, Any] = field(default_factory=dict)
    dependencies: list[str] = field(default_factory=list)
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
    # Which other resources each attribute refers to: the path of the attribute inside
    # ``properties`` mapped to the node attributes it reads. Filled by the parsers of
    # dialects that have references (CloudFormation, Terraform plans). The Terraform
    # meta-arguments count and for_each are recorded under the paths ("count",) and
    # ("for_each",).
    references: dict[AttributePath, tuple[NodeAttribute, ...]] = field(default_factory=dict)
    # ``properties`` with every reference followed; see threatcode.ir.values. None when
    # the parser resolves nothing, in which case every property that is set is known.
    resolved: MapValue | None = None

    def attribute(self, path: str | Sequence[PathPart]) -> Value | None:
        """The resolved value at an attribute path; None when the attribute is not set.

        ``path`` is a tuple of keys and list indexes, or the same as dotted text
        ("network_configuration.0.network_mode").
        """
        return attribute_value(self.resolved, self.properties, path)

    def attribute_state(self, path: str | Sequence[PathPart]) -> ValueState:
        """Whether the attribute at ``path`` is known, unknown or absent."""
        return state_of(self.attribute(path))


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


class BaseParser(ABC):
    @abstractmethod
    def parse(self, data: Any, source_path: str = "") -> ParsedOutput: ...

"""Infrastructure graph edge types."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from threatcode.ir.values import Certainty


class EdgeType(str, Enum):
    DEPENDENCY = "dependency"
    CONTAINMENT = "containment"
    NETWORK_FLOW = "network_flow"
    IAM_BINDING = "iam_binding"
    DATA_FLOW = "data_flow"


@dataclass
class InfraEdge:
    source: str
    target: str
    edge_type: EdgeType
    metadata: dict[str, Any] = field(default_factory=dict)
    # Whether the edge is there for certain once the input is deployed. Conditional
    # when the dependency behind it is (see ParsedResource.dependency_certainty), or
    # when one of its two nodes exists only under a condition.
    certainty: Certainty = Certainty.DEFINITE

    @property
    def crosses_trust_boundary(self) -> bool:
        """Check if this edge crosses a trust boundary (set by graph builder)."""
        return bool(self.metadata.get("crosses_trust_boundary", False))

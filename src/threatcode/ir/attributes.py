"""Read access to the resolved properties of a resource.

``ParsedResource`` and ``InfraNode`` carry the same resolved data and answer the same
questions about it; ``ResolvedAttributes`` holds those answers once.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from threatcode.ir.policy_documents import PolicyDocument, RecoveredDocument, policy_document
from threatcode.ir.values import (
    UNREADABLE_PROPERTIES,
    AnyInstance,
    AttributePath,
    MapValue,
    PathPart,
    Read,
    Unknown,
    Value,
    ValueState,
    attribute_value,
    parse_path,
    state_of,
    whole_unknown,
)


class ResolvedAttributes:
    """What can be asked of a resource whose properties were resolved.

    The fields are declared by the dataclasses that mix this in.
    """

    properties: dict[str, Any]
    references: dict[AttributePath, tuple[Read, ...]]
    resolved: MapValue | None
    recovered_policies: dict[AttributePath, RecoveredDocument]

    def attribute(self, path: str | Sequence[PathPart]) -> Value | None:
        """The resolved value at an attribute path; None when the attribute is not set.

        ``path`` is a tuple of keys and list indexes, or the same as dotted text
        ("network_configuration.0.network_mode").
        """
        return attribute_value(self.resolved, self.properties, path)

    def attribute_state(self, path: str | Sequence[PathPart]) -> ValueState:
        """Whether the attribute at ``path`` is known, unknown or absent."""
        return state_of(self.attribute(path))

    def policy_document(self, path: str | Sequence[PathPart]) -> PolicyDocument | None:
        """The policy document the attribute at ``path`` holds; None when it is not set.

        The result says where the document comes from: rendered by the input, recovered
        on an assumption, or opaque with the reason. See
        ``threatcode.ir.policy_documents``.
        """
        return policy_document(self.attribute(path), self.recovered_policies.get(parse_path(path)))

    @property
    def unresolved(self) -> Unknown | None:
        """Why the resource is unknown as a whole; None when its properties were resolved.

        A resource that no parser resolved and whose raw properties are not a mapping is
        unknown as a whole too: they cannot be read (reason "malformed_input").
        """
        if self.resolved is None and not isinstance(self.properties, Mapping):
            return whole_unknown(UNREADABLE_PROPERTIES)
        return whole_unknown(self.resolved)

    def unknown_reach(self) -> tuple[AnyInstance, ...]:
        """The blocks of which some instance may be read, without the input saying which.

        These are not dependencies: see ``AnyInstance``.
        """
        found: dict[AnyInstance, None] = {}
        for reads in self.references.values():
            for read in reads:
                if isinstance(read, AnyInstance):
                    found.setdefault(read)
        return tuple(found)

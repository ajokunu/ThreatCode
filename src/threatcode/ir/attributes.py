"""Read access to the resolved properties of a resource.

``ParsedResource`` and ``InfraNode`` carry the same resolved data and answer the same
questions about it; ``ResolvedAttributes`` holds those answers once.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from threatcode.ir._build import attribute_value, unreadable_properties, whole_unknown
from threatcode.ir.policy_documents import PolicyDocument, RecoveredDocument, policy_document
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    MapValue,
    PathKey,
    PathPart,
    Read,
    Unknown,
    Value,
    ValueState,
    path_key,
    state_of,
)

__all__ = ["ResolvedAttributes"]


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
        ("network_configuration.0.network_mode"). Every method that takes a path reads
        it the same way; see ``threatcode.ir.resolved.path_key``.
        """
        return attribute_value(self.resolved, self.properties, path, self._address)

    def attribute_state(self, path: str | Sequence[PathPart]) -> ValueState:
        """Whether the attribute at ``path`` is known, unknown or absent."""
        return state_of(self.attribute(path))

    def policy_document(self, path: str | Sequence[PathPart]) -> PolicyDocument | None:
        """The policy document the attribute at ``path`` holds; None when it is not set.

        The result says where the document comes from: rendered by the input, recovered
        on an assumption, or opaque with the reason. See
        ``threatcode.ir.policy_documents``.
        """
        recovered = self._by_path_key("recovered_policies").get(path_key(path))
        return policy_document(self.attribute(path), recovered)

    def reads(self, path: str | Sequence[PathPart]) -> tuple[Read, ...]:
        """What the attribute at ``path`` reads: the entry of ``references`` for that path.

        ``references`` is keyed by paths whose list indexes are numbers. This takes a
        path in any spelling, as every other method here does.
        """
        found: tuple[Read, ...] = self._by_path_key("references").get(path_key(path), ())
        return found

    def _by_path_key(self, name: str) -> dict[PathKey, Any]:
        """A mapping that is keyed by attribute paths, keyed by their one spelling.

        Built once per mapping and kept on the object; a mapping that was replaced or
        that grew is indexed again.
        """
        mapping: dict[AttributePath, Any] = getattr(self, name)
        kept = self.__dict__.get(f"_path_keys_{name}")
        if kept is None or kept[0] is not mapping or kept[1] != len(mapping):
            kept = (
                mapping,
                len(mapping),
                {path_key(path): value for path, value in mapping.items()},
            )
            self.__dict__[f"_path_keys_{name}"] = kept
        index: dict[PathKey, Any] = kept[2]
        return index

    @property
    def unresolved(self) -> Unknown | None:
        """Why the resource is unknown as a whole; None when its properties were resolved.

        A resource that no parser resolved and whose raw properties are not a mapping is
        unknown as a whole too: they cannot be read (reason "malformed_input").
        """
        if self.resolved is None and not isinstance(self.properties, Mapping):
            return whole_unknown(unreadable_properties(self._address))
        return whole_unknown(self.resolved)

    @property
    def _address(self) -> str:
        """The address of the resource: ``address`` of a parsed resource, ``id`` of a node."""
        found = getattr(self, "address", None) or getattr(self, "id", "")
        return found if isinstance(found, str) else ""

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

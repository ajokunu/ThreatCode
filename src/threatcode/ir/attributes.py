"""The resolution of a resource: its properties with every reference followed.

1.0.0's parsers translate a resource's properties for its rules, and in doing so take a
parameter default, a default-decided ``Fn::If`` or a variable default as the value. The
AgentCore analysis must never take any of them as proof, so the parsers of a unit that
holds an AgentCore resource also resolve the raw input into a ``Resolution`` per resource
(``ParsedResource.resolution`` and ``InfraNode.resolution``) and a ``UnitResolution`` for
the input as a whole (``ParsedOutput.resolution``). Every other unit has neither, and its
scan is what it was.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from threatcode.ir._build import whole_unknown
from threatcode.ir.policy_documents import PolicyDocument, RecoveredDocument, policy_document
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    Certainty,
    Gap,
    MapValue,
    PathKey,
    PathPart,
    Read,
    Unknown,
    Value,
    ValueState,
    lookup,
    path_key,
    state_of,
)

__all__ = ["Resolution", "StandIn", "UnitResolution"]


@dataclass
class Resolution:
    """One resource with every reference followed, and what can be asked of it.

    ``resolved`` is the resource's properties as the input states them, with each
    reference followed and each value that the input does not decide unknown, with its
    reason (``threatcode.ir.resolved``). It is read from the raw input, never from the
    properties a parser translated for the rules: a parameter default, a default-decided
    ``Fn::If`` and a variable default are not proof of what is deployed. A mapping with
    no entries that is open is a resource that is unknown as a whole (``unresolved``).

    ``address`` is the resource's address inside its input, before the graph qualifies
    it; every unknown part of the tree is numbered for it.
    """

    address: str
    resolved: MapValue
    # What each attribute reads, by its path inside ``resolved``: nodes, unknown reach,
    # and what could not be followed. The Terraform meta-arguments count and for_each are
    # under the paths ("count",) and ("for_each",).
    reads: dict[AttributePath, tuple[Read, ...]] = field(default_factory=dict)
    # Policy documents rebuilt for attributes whose value is unknown, by attribute path;
    # read them through ``policy_document``, which says that they are assumed
    recovered_policies: dict[AttributePath, RecoveredDocument] = field(default_factory=dict)
    # The resources the resolver found this one bound to: for a Terraform plan the
    # instances its expressions refer to with definite or conditional certainty and what
    # depends_on names; for a template what DependsOn names. Unknown reach (AnyInstance)
    # is in ``reads`` and is not a dependency. 1.0.0's ``ParsedResource.dependencies``
    # drive the graph's edges; these do not.
    dependencies: list[str] = field(default_factory=list)
    # How sure each dependency is, by address; a dependency that is not listed is
    # definite. In a plan a dependency is as sure as the surest read of that instance
    # (what depends_on names is definite); in a template a DependsOn is conditional when
    # its target exists only under a condition, and definite otherwise.
    dependency_certainty: dict[str, Certainty] = field(default_factory=dict)
    # Whether the resource exists once the input is deployed. Conditional for a
    # CloudFormation resource with a Condition (``condition`` names it), whatever the
    # parameter defaults make of it, and for a Terraform block whose count or for_each
    # the input does not decide
    existence: Certainty = Certainty.DEFINITE
    condition: str = ""
    # True when the resolution budget ran out before this resource was resolved in full:
    # what was not resolved is unknown with the reason "budget", and its reads and
    # dependencies may be incomplete. A consumer reports such a resource as not evaluable.
    truncated: bool = False

    def attribute(self, path: str | Sequence[PathPart]) -> Value | None:
        """The resolved value at an attribute path; None when the attribute is not set.

        ``path`` is a tuple of keys and list indexes, or the same as dotted text
        ("network_configuration.0.network_mode"). Every method that takes a path reads
        it the same way; see ``threatcode.ir.resolved.path_key``.
        """
        return lookup(self.resolved, path)

    def attribute_state(self, path: str | Sequence[PathPart]) -> ValueState:
        """Whether the attribute at ``path`` is known, unknown or absent."""
        return state_of(self.attribute(path))

    def policy_document(self, path: str | Sequence[PathPart]) -> PolicyDocument | None:
        """The policy document the attribute at ``path`` holds; None when it is not set.

        The result says where the document comes from: rendered by the input, recovered
        on an assumption, or opaque with the reason. See
        ``threatcode.ir.policy_documents``.
        """
        return policy_document(self.attribute(path), self.recovered_document(path))

    def recovered_document(self, path: str | Sequence[PathPart]) -> RecoveredDocument | None:
        """The document recovered for the attribute at ``path`` (``recovered_policies``)."""
        found: RecoveredDocument | None = self._by_path_key("recovered_policies").get(
            path_key(path)
        )
        return found

    def reads_at(self, path: str | Sequence[PathPart]) -> tuple[Read, ...]:
        """What the attribute at ``path`` reads: the entry of ``reads`` for that path.

        ``reads`` is keyed by paths whose list indexes are numbers. This takes a path in
        any spelling, as every other method here does.
        """
        found: tuple[Read, ...] = self._by_path_key("reads").get(path_key(path), ())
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
        """Why the resource is unknown as a whole; None when its properties were resolved."""
        return whole_unknown(self.resolved)

    def unknown_reach(self) -> tuple[AnyInstance, ...]:
        """The blocks of which some instance may be read, without the input saying which.

        These are not dependencies: see ``AnyInstance``.
        """
        found: dict[AnyInstance, None] = {}
        for reads in self.reads.values():
            for read in reads:
                if isinstance(read, AnyInstance):
                    found.setdefault(read)
        return tuple(found)


@dataclass(frozen=True)
class StandIn:
    """A resource the input states that 1.0.0's parser did not model.

    It is one of two kinds, and the list of ``UnitResolution`` it is in says which:

    - in ``stand_ins``, a resource that cannot be read. 1.0.0 skips a CloudFormation
      entry it cannot model (``cfn.skipped_resource``) and a Terraform resource whose
      body is not an object. The analysis must not read an agent or a role that names
      such a resource as naming nothing (``role_not_in_input``): the stand-in says that
      the resource is there and cannot be read (``properties_unreadable``). Its
      resolution is unknown as a whole, with the reason "malformed_input".
    - in ``left_out``, a resource whose existence the input leaves open, kept out of the
      graph: a Terraform resource block that 1.0.0 left out because a count or for_each
      came to nothing by a value the input does not decide (a variable default, a tfvars
      value, a local), or because it is in a module call left out that way; or, in a
      snapshot of a deployed account, a document attached to a resource whose read did
      not return (``parsers.agentcore_snapshot.documents_of_unknown_existence``). The
      analysis treats it as a resource that exists under a condition: its resolution is
      its own, read like every other, with ``existence`` conditional.
    """

    # The address (a logical id in a template), and the type as the input names it and
    # as the graph would
    address: str
    input_type: str
    resource_type: str
    resolution: Resolution
    # Of a Terraform block left out: where the input writes it, as a resource's
    # ``source_location``, ``start_line`` and ``end_line`` say it, and what may switch it
    # off as the input writes it (``count = var.on ? 1 : 0``, ``for_each of module.agent =
    # var.agents``); empty where the input does not say
    source_location: str = ""
    start_line: int | None = None
    end_line: int | None = None
    switched_by: str = ""


@dataclass
class UnitResolution:
    """What resolving one input found about the input as a whole.

    Present on a ``ParsedOutput`` exactly when its resources carry a ``Resolution``.
    """

    # The format of the input, as ParsedOutput.format_type says it
    format_type: str = ""
    # What the input holds that is not in the result, or only as unknown, with a typed
    # reason each; ``sentences`` says them in words
    gaps: list[Gap] = field(default_factory=list)
    # True when the resolution budget ran out: references between resources are then
    # incomplete, and every resource that was not resolved in full is ``truncated``
    truncated: bool = False
    # The units of work resolution spent and the units it had (``ResolutionBudget``)
    steps: int = 0
    step_limit: int = 0
    # Resources the input states that 1.0.0's parser skipped because they cannot be
    # read, in input order; see ``StandIn``
    stand_ins: list[StandIn] = field(default_factory=list)
    # Terraform resource blocks that 1.0.0 left out by a count or for_each the input does
    # not decide, each existing under a condition, in parse order; see ``StandIn``
    left_out: list[StandIn] = field(default_factory=list)
    # The type of each resource as the input writes it, by address, where it is not the
    # resource's type: a template names ``AWS::IAM::ManagedPolicy`` and
    # ``AWS::IAM::Policy``, which 1.0.0 both types ``aws_iam_policy``. The AgentCore
    # analysis tells them apart by it (``threatcode.agentcore.access_scope``)
    input_types: dict[str, str] = field(default_factory=dict)

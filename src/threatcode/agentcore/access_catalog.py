"""The capability catalog in the shape the access analysis takes.

``threatcode.agentcore.capabilities`` is data about AWS: which IAM actions on which
resource types let a role do what, and what the published sources leave open. The
analysis (``threatcode.agentcore.access``) works on nodes of a graph and on its own
small shape, ``access.Capability``. This module turns the one into the other, entry by
entry and from the tables alone: no action, no resource type and no ARN format is
written here.

What becomes what:

- A target (``capabilities.Target``) is a kind of node: the ``kind`` fact of an
  AgentCore resource, or the ThreatCode resource type of anything else. Where the
  resource type the actions are checked against is not the node itself, the node is
  asked about in another place (``access.Place``): the objects of a bucket lie under
  the bucket, the endpoint of a runtime under the runtime, the engine of a policy above
  it. The places follow from the ARN formats of the vendored service reference.
- A requirement on the target is an ``access.ActionGroup`` with the actions that count
  on a target of that kind (``capabilities.actions_on``), and with what the catalog
  says of an action without a resource type (``unlisted``) and of an update that names
  a role (``with_pass_role``, ``without_pass_role``).
- A requirement beside the target is an ``access.Elsewhere``: on ``*`` for an action
  that acts on no resource of its own, and otherwise on one probe per resource type:
  its ARN format with the partition, region and account of the deployment and an
  anonymous segment for every name, which only a wildcard covers.
- An open point of the catalog (``capabilities.Assumed``) is a ``PathAssumption`` of
  the kind ``OPEN_QUESTION`` with the id of the open point as its subject.
- The gates on inbound auth, the execution role, the resource policy and whose the
  target is map by name. "The role trusts the service" is ``passes_role_to``. "The role
  trusts the caller" needs nothing: ``sts:AssumeRole`` is asked with the trust policy
  of the target as the policy on the resource.
- A family (``capabilities.Capability.family``) is one capability of the analysis with
  the id of the family and one way per member (``access.Capability.ways``): creating a
  runtime, a harness, a code interpreter or a browser that runs as a role of the
  caller's choosing reaches the same role by the same grant on it, so a finding names
  the family and cites the way that holds.

``adapted`` builds the catalog once. It raises ``CatalogShapeError`` for an entry the
shape cannot carry, which a test holds against the catalog as it is.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from threatcode.agentcore import capabilities as catalog
from threatcode.agentcore import snapshots
from threatcode.agentcore.access import (
    THE_TARGET,
    ActionGroup,
    Capability,
    Elsewhere,
    Gate,
    Place,
    Relation,
)
from threatcode.agentcore.access_adapters import arn_format_of, declared_type, spelled
from threatcode.agentcore.model import AGENTCORE_SERVICE_PRINCIPAL
from threatcode.iam import identity
from threatcode.models.threat import AssumptionKind, HopKind, PathAssumption, Severity

__all__ = ["CatalogCapability", "CatalogShapeError", "RealCatalog", "adapted", "open_question"]


class CatalogShapeError(ValueError):
    """An entry of the capability catalog says something the analysis has no shape for."""


def open_question(assumed: catalog.Assumed) -> PathAssumption:
    """An open point of the catalog as what a conditional reach rests on."""
    return PathAssumption(AssumptionKind.OPEN_QUESTION, assumed.id, assumed.text)


def _optional(assumed: catalog.Assumed | None) -> PathAssumption | None:
    return open_question(assumed) if assumed is not None else None


# -- Targets -----------------------------------------------------------------------------------

_VARIABLE: Final = re.compile(r"\$\{([^}]*)\}")
# The variables of an ARN format that name where a resource is, not which one it is
_WHERE: Final = frozenset({"Partition", "Region", "Account"})
_ARN_COLONS: Final = 5


def kind_name(target: catalog.Target) -> str:
    """The name the analysis has for a target: a ``kind`` fact, or a ThreatCode resource type."""
    if target.kind is not None:
        return target.kind.value
    return declared_type(target.cloudformation_type, target.terraform_type)


def _own_format(target: catalog.Target) -> str:
    """The ARN format of the node that declares a target."""
    cloudformation, terraform = target.declared_as
    row = _row(cloudformation, terraform)
    if row is None or not row.iam_resource:
        raise CatalogShapeError(
            f"the identity table has no ARN for {cloudformation or terraform}, which "
            f"declares the target {target.resource_type}"
        )
    return arn_format_of(row.iam_resource)


def _row(cloudformation: str, terraform: str) -> identity.Identity | None:
    for row in identity.IDENTITIES:
        if (cloudformation and row.cloudformation == cloudformation) or (
            terraform and row.terraform == terraform
        ):
            return row
    return None


def _path_parts(arn_format: str) -> int:
    """How many parts, between slashes, the resource path of an ARN format has."""
    return len(arn_format.split(":", _ARN_COLONS)[-1].split("/"))


def _place(own: str, wanted: str, what: str) -> Place:
    """Where a resource type is asked about, for a node whose ARN has the format ``own``."""
    if wanted == own:
        return THE_TARGET
    if wanted.startswith(own):
        return Place(Relation.UNDER, suffix=spelled(wanted[len(own) :]))
    if own.startswith(wanted):
        return Place(Relation.ABOVE, keep=_path_parts(wanted))
    raise CatalogShapeError(f"{what}: the ARN {wanted} neither is, holds nor lies under {own}")


def _places(target: catalog.Target, where: str) -> tuple[Place, ...]:
    own = _own_format(target)
    asked = (target.resource_type, *target.also)
    places = (_place(own, arn_format_of(name), f"{where}: {name}") for name in asked)
    return tuple(dict.fromkeys(places))


def _arn_form(arn_format: str) -> re.Pattern[str]:
    """What a literal ARN of an ARN format looks like.

    The last name of the format may hold slashes (the name of a repository, the key of
    an object); every name before it holds none.
    """
    pieces: list[str] = []
    position = 0
    found = list(_VARIABLE.finditer(arn_format))
    for index, variable in enumerate(found):
        pieces.append(re.escape(arn_format[position : variable.start()]))
        position = variable.end()
        if variable.group(1) in _WHERE:
            pieces.append("[^:]*")
        else:
            pieces.append("[^*?]+" if index == len(found) - 1 else "[^/:*?]+")
    pieces.append(re.escape(arn_format[position:]))
    return re.compile("".join(pieces))


# -- Requirements ------------------------------------------------------------------------------


def _group(requirement: catalog.Requirement, target: catalog.Target, where: str) -> ActionGroup:
    actions = catalog.actions_on(requirement, target)
    if not actions:
        raise CatalogShapeError(f"{where}: no action counts on {target.resource_type}")
    return ActionGroup(
        actions,
        unlisted=_optional(requirement.unlisted),
        with_pass_role=tuple(a for a in requirement.with_pass_role if a in actions),
        without_pass_role=_optional(requirement.without_pass_role),
    )


def _elsewhere(requirement: catalog.Requirement, where: str) -> Elsewhere:
    if requirement.on is catalog.On.ANY_RESOURCE:
        return Elsewhere(requirement.any_of)
    if requirement.with_pass_role:
        raise CatalogShapeError(f"{where}: an update that names a role is asked on a target")
    probes = tuple(spelled(arn_format_of(name)) for name in requirement.resource_types)
    if not probes:
        raise CatalogShapeError(f"{where}: names no resource type to be asked on")
    return Elsewhere(requirement.any_of, probes, _optional(requirement.unlisted))


# -- Capabilities ------------------------------------------------------------------------------

_GATES: Final[Mapping[catalog.Gate, Gate]] = MappingProxyType(
    {
        catalog.Gate.TARGET_USES_IAM_INBOUND_AUTH: Gate.TARGET_USES_IAM_INBOUND_AUTH,
        catalog.Gate.TARGET_HAS_EXECUTION_ROLE: Gate.TARGET_HAS_EXECUTION_ROLE,
        catalog.Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER: (
            Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER
        ),
        catalog.Gate.TARGET_IS_OWN: Gate.TARGET_IS_OWN,
        catalog.Gate.TARGET_IS_NOT_OWN: Gate.TARGET_IS_NOT_OWN,
    }
)
# Decided by a trust policy: the first is ``passes_role_to``, and the second is asked
# with every ``sts:AssumeRole``, whose question carries the trust policy of the target
_TRUST_GATES: Final = frozenset(
    {catalog.Gate.TARGET_ROLE_TRUSTS_AGENTCORE, catalog.Gate.TARGET_ROLE_TRUSTS_CALLER}
)


@dataclass(frozen=True)
class _OnKind:
    """What a capability says of the targets of one kind."""

    needs: tuple[ActionGroup, ...]
    places: tuple[Place, ...]
    assumed: PathAssumption | None
    forms: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class CatalogCapability:
    """One capability of the analysis, made of one entry of the catalog or of a family.

    ``members`` are the ids of the catalog entries behind it, one per way and in the
    order of ``ways``; a capability that stands alone has itself as its one member.
    """

    id: str
    hop: HopKind
    severity: Severity
    target_kinds: tuple[str, ...]
    gates: tuple[Gate, ...]
    passes_role_to: str | None
    ways: tuple[tuple[Elsewhere, ...], ...]
    metadata: Mapping[str, Any]
    members: tuple[str, ...]
    on_kind: Mapping[str, _OnKind]

    def needs(self, kind: str) -> tuple[ActionGroup, ...]:
        found = self.on_kind.get(kind)
        return found.needs if found is not None else ()

    def places(self, kind: str) -> tuple[Place, ...]:
        found = self.on_kind.get(kind)
        return found.places if found is not None else (THE_TARGET,)

    def assumed(self, kind: str) -> PathAssumption | None:
        found = self.on_kind.get(kind)
        return found.assumed if found is not None else None

    def kind_of_arn(self, arn: str) -> str | None:
        for kind in self.target_kinds:
            if any(form.fullmatch(arn) for form in self.on_kind[kind].forms):
                return kind
        return None


def _on_kinds(item: catalog.Capability) -> dict[str, _OnKind]:
    on_target = [need for need in item.needs if need.on is catalog.On.TARGET]
    if not on_target:
        raise CatalogShapeError(f"{item.id}: asks for nothing on its target")
    found: dict[str, _OnKind] = {}
    for target in item.targets:
        kind = kind_name(target)
        where = f"{item.id} on {kind}"
        if kind in found:
            raise CatalogShapeError(f"{where}: two targets of the capability are that kind")
        service, _, name = target.resource_type.partition(":")
        reference = snapshots.iam_resource_type(service, name)
        formats = reference.arn_formats if reference is not None else ()
        found[kind] = _OnKind(
            needs=tuple(_group(need, target, where) for need in on_target),
            places=_places(target, where),
            assumed=_optional(target.assumed),
            forms=tuple(_arn_form(arn_format) for arn_format in formats),
        )
    return found


def _gates(item: catalog.Capability) -> tuple[Gate, ...]:
    unknown = [gate for gate in item.gates if gate not in _GATES and gate not in _TRUST_GATES]
    if unknown:
        raise CatalogShapeError(f"{item.id}: the analysis does not decide the gate {unknown[0]}")
    return tuple(_GATES[gate] for gate in item.gates if gate in _GATES)


def _way(item: catalog.Capability) -> tuple[Elsewhere, ...]:
    return tuple(
        _elsewhere(need, f"{item.id}: {' or '.join(need.any_of)}")
        for need in item.needs
        if need.on is not catalog.On.TARGET
    )


def _unique(values: Sequence[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _metadata(capability_id: str, members: Sequence[catalog.Capability]) -> Mapping[str, Any]:
    """What a threat about the capability carries, in the keys a rule's metadata has."""
    first = members[0]
    summary = first.summary
    if len(members) > 1:
        summary = _FAMILY_SUMMARIES.get(capability_id, summary)
    data: dict[str, Any] = {
        "summary": summary,
        "owasp": {"agentic_top_10": _unique([i for m in members for i in m.owasp_agentic])},
        "mitre": {"techniques": _unique([t for m in members for t in m.attack])},
        "facts": _unique([fact for m in members for fact in m.facts]),
        "provenance": first.provenance.value,
    }
    caveats = _unique([caveat for m in members for caveat in m.caveats])
    if caveats:
        data["caveats"] = caveats
    if len(members) > 1:
        data["ways"] = [member.id for member in members]
    return MappingProxyType(data)


# What a family as a whole lets its holder do; a member says it of the one thing it creates
_FAMILY_SUMMARIES: Final[Mapping[str, str]] = MappingProxyType(
    {
        catalog.PASS_ROLE_CREATE: (
            "Create a runtime, a harness, a code interpreter or a browser that runs as a "
            "role of the caller's choosing and read that role's credentials from inside it."
        ),
    }
)


def _same(members: Sequence[catalog.Capability], what: str, read: Any) -> None:
    first = read(members[0])
    for member in members[1:]:
        if read(member) != first:
            raise CatalogShapeError(
                f"{members[0].family}: {member.id} and {members[0].id} differ in {what}, so "
                "they are not one capability done several ways"
            )


def _capability(capability_id: str, members: Sequence[catalog.Capability]) -> CatalogCapability:
    first = members[0]
    if len(members) > 1:
        _same(members, "what they gain", lambda item: (item.hop, item.gains))
        _same(members, "their targets", lambda item: item.targets)
        _same(members, "their gates", lambda item: item.gates)
        _same(members, "their severity", lambda item: item.severity)
        _same(members, "their provenance", lambda item: item.provenance)
        _same(
            members,
            "what they need on the target",
            lambda item: tuple(need for need in item.needs if need.on is catalog.On.TARGET),
        )
    on_kind = _on_kinds(first)
    trusts_service = catalog.Gate.TARGET_ROLE_TRUSTS_AGENTCORE in first.gates
    return CatalogCapability(
        id=capability_id,
        hop=HopKind(first.hop.value),
        severity=first.severity,
        target_kinds=tuple(on_kind),
        gates=_gates(first),
        passes_role_to=AGENTCORE_SERVICE_PRINCIPAL if trusts_service else None,
        ways=tuple(_way(member) for member in members),
        metadata=_metadata(capability_id, members),
        members=tuple(member.id for member in members),
        on_kind=MappingProxyType(on_kind),
    )


class RealCatalog:
    """The capabilities of ``threatcode.agentcore.capabilities``, as the analysis asks them."""

    def __init__(self, entries: Sequence[CatalogCapability]) -> None:
        self._entries = tuple(entries)
        self._by_id = {entry.id: entry for entry in self._entries}
        if len(self._by_id) != len(self._entries):
            raise CatalogShapeError("two capabilities of the catalog share an id")

    def capabilities(self) -> Sequence[Capability]:
        return self._entries

    def get(self, capability_id: str) -> Capability | None:
        return self._by_id.get(capability_id)


@functools.cache
def adapted() -> RealCatalog:
    """The real catalog, in catalog order; a family stands where its first member does.

    Raises:
        CatalogShapeError: for an entry the analysis has no shape for.
    """
    grouped: dict[str, list[catalog.Capability]] = {}
    for item in catalog.CAPABILITIES:
        grouped.setdefault(item.family_id, []).append(item)
    return RealCatalog([_capability(name, members) for name, members in grouped.items()])

"""Role assembly: every policy that applies to each IAM role of a resource graph.

``assemble`` is the graph-level pass behind ``threatcode.iam.roles.assemble_roles``,
which states the contract. It reads the roles, the policy resources, the attachments
and the resources that run as a role, in the shape of the dialect the graph was parsed
from, and returns the ``RoleAssembly`` together with the derived facts the pass writes
on IAM nodes (``facts``).

How the two dialects name things is in the tables below. Three readings of the input
are decisions of this module, each sound in the direction that matters (nothing is
reported as not attached because it could not be read):

- A reference to a role by text is the role whose name is that text. In a plan a name
  that is a constant in the configuration is known text in the planned values, so this
  is how ``role = aws_iam_role.agent.name`` usually arrives. A literal ARN is the role
  only for certain when the plan states the same ARN for the role, or when the
  configuration records that the expression reads the role; otherwise the account in
  the ARN is taken to be the one deployed to, which is an assumption.
- In a plan, ``inline_policy`` and ``managed_policy_arns`` of an ``aws_iam_role`` that
  are unknown with no expression behind them are not set by the role: the provider
  computes both when the configuration leaves them out, and then manages neither
  ("If this attribute is not configured, Terraform will ignore policy attachments to
  this resource", hashicorp/aws 6.73.0, ``iam_role``). One case reads the same and is
  missed: a ``dynamic "inline_policy"`` block whose ``for_each`` is not known at plan
  time, which a plan does not record at all.
- Attachments whose role cannot be resolved may be about any role. They reach every
  role as one opaque policy that stands for all of them, so that the cost stays linear
  in the size of the input however many there are. It caps what the other policies
  allow only when one of them cannot be read or holds a Deny. A role named by a
  parameter or an import is such a case where a policy is attached by name: the name
  that is typed in can be that of a role of the input. Where a resource says which role
  it runs as, the same value is a role the input does not create, as the interface
  defines it.

What the input holds beyond the graph (``InfraGraph.gaps``) can apply to any role of it.
A transform, a macro or ``Fn::ForEach`` generates resources when the template is
processed, and a module that is nested too deeply is not read; each such resource can be
a policy or an attachment that names a role of the input. Every role then holds one
opaque policy that stands for them, which may allow and may deny anything, and says why
it is not evaluated in full: what a transform generates lies outside the input
(``REWRITTEN_BY_TRANSFORM``), a module that was not read is input that was not analyzed
(``RESOLUTION_TRUNCATED``).

A resource that exists only under a condition (``InfraNode.existence``, the ``Condition``
of a CloudFormation resource) says what it says only while it is there. The policy such a
resource attaches to a role, and that such a resource runs as a role, are conditional,
with an assumption that names the condition. A role that is created under the very same
condition exists exactly when the resource does, so nothing is assumed for it. What a
role says about itself (its trust policy, its inline and managed policies, its boundary)
holds whenever the role exists, whatever its own condition.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from threatcode.agentcore import model as typed_model
from threatcode.agentcore import snapshots, tc_facts
from threatcode.agentcore.normalize import KIND_FACT, TC_KEY, UNKNOWN, FactValue
from threatcode.iam import documents
from threatcode.iam.evaluate import AnonymousCaller, Certainty, ServiceCaller, grants, trust
from threatcode.iam.match import MatchLimitError, action_covers, arn_covers
from threatcode.iam.policy import (
    MAX_PATTERN_LENGTH,
    MAX_POLICIES,
    Effect,
    OpaquePolicy,
    Policy,
    PolicyValue,
    Unresolved,
    load_policy,
)
from threatcode.iam.roles import (
    ALL_ACTIONS_FACT,
    OPEN_TRUST_FACT,
    AttributePath,
    BoundResource,
    RoleAssembly,
    RoleModel,
    RolePolicy,
    UnresolvedRole,
    ValuePosition,
    import_reference,
    node_arn,
    parameter_reference,
    policy_label,
    policy_value,
    role_policy,
)
from threatcode.ir import values as ir
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import (
    AssumptionKind,
    PathAssumption,
    PolicyProvenance,
    ReachCertainty,
)

if TYPE_CHECKING:
    from threatcode.ir.graph import InfraGraph
    from threatcode.ir.nodes import InfraNode

__all__ = [
    "AGENTCORE_SERVICE_PRINCIPAL",
    "EXECUTION_ROLE_PROPERTIES",
    "FULL_ACCESS_MANAGED_POLICIES",
    "ROLE_FACTS",
    "Assembled",
    "Dialect",
    "assemble",
    "dialect_of",
    "role_facts",
]

# -- What the fact table and the typed model say, as this module needs it -----------------------


def _execution_role_properties() -> Mapping[str, tuple[str, str]]:
    """The property that names the role of each kind that runs as one, per dialect.

    Read from the derivations of the ``execution_role`` fact, so that the pass binds a
    resource to its role through the same property the normalizer reads the fact from.
    """
    fact = tc_facts.fact("execution_role")
    found: dict[str, tuple[str, str]] = {}
    for kind in typed_model.EXECUTION_ROLE_KINDS:
        derivation = fact.derivation(kind)
        (template,) = derivation.of(tc_facts.Dialect.CLOUDFORMATION)
        (plan,) = derivation.of(tc_facts.Dialect.TERRAFORM)
        found[kind.value] = (template.path, plan.path)
    return MappingProxyType(found)


# The kinds of AgentCore resource that run as an IAM role, each with the property that
# names the role: (CloudFormation, Terraform)
EXECUTION_ROLE_PROPERTIES: Final[Mapping[str, tuple[str, str]]] = _execution_role_properties()
AGENTCORE_SERVICE_PRINCIPAL: Final = typed_model.AGENTCORE_SERVICE_PRINCIPAL
FULL_ACCESS_MANAGED_POLICIES: Final = frozenset(typed_model.FULL_ACCESS_MANAGED_POLICIES)
# The facts of an IAM role the typed model reads back, in its order
ROLE_FACTS: Final = tuple(typed_model.field_types(typed_model.IamRoleFacts))
_USER_ID_TOKEN_ACTION: Final = "bedrock-agentcore:GetWorkloadAccessTokenForUserId"
_SOURCE_KEYS: Final = ("aws:SourceAccount", "aws:SourceArn")


# -- The shapes of the two dialects ----------------------------------------------------------------


class Dialect(str, Enum):
    """The shape the IAM resources of a graph are written in."""

    TEMPLATE = "template"
    PLAN = "plan"


def dialect_of(graph: InfraGraph) -> Dialect:
    """The dialect of a graph: a template for CloudFormation, a plan for everything else.

    Resource types are Terraform types throughout ThreatCode, so a graph that does not
    say where it comes from is read in the Terraform shape.
    """
    return Dialect.TEMPLATE if graph.format_type == "cloudformation" else Dialect.PLAN


_ROLE: Final = "aws_iam_role"
_LAMBDA: Final = "aws_lambda_function"


@dataclass(frozen=True)
class _Holder:
    """A resource type that holds identity policy documents, and whom they apply to.

    ``document`` is the path of the one document, or ``inline`` the list of blocks and
    ``block_document`` the key of the document in each. ``roles`` is the path of the
    property that names the roles the document applies to; empty when the resource
    names none (a managed policy of a plan, a user).
    """

    document: str = ""
    inline: str = ""
    block_document: str = ""
    roles: str = ""
    # Can be attached to a role by its ARN: a managed policy
    by_arn: bool = False


@dataclass(frozen=True)
class _Attachment:
    """A resource type that attaches managed policies, by ARN, to roles, by name."""

    roles: str
    policies: str


@dataclass(frozen=True)
class _Shape:
    """The names one dialect gives to what the pass reads."""

    trust: str
    inline: str
    block_document: str
    managed: str
    boundary: str
    name: str
    holders: Mapping[str, _Holder]
    attachments: Mapping[str, _Attachment]
    lambda_role: str
    # Index into EXECUTION_ROLE_PROPERTIES
    execution_role: int


_TEMPLATE: Final = _Shape(
    trust="AssumeRolePolicyDocument",
    inline="Policies",
    block_document="PolicyDocument",
    managed="ManagedPolicyArns",
    boundary="PermissionsBoundary",
    name="RoleName",
    holders=MappingProxyType(
        {
            # AWS::IAM::Policy: an inline policy for the roles, users and groups it names
            "aws_iam_policy": _Holder(document="PolicyDocument", roles="Roles"),
            "aws_iam_managed_policy": _Holder(
                document="PolicyDocument", roles="Roles", by_arn=True
            ),
            "aws_iam_role_policy": _Holder(document="PolicyDocument", roles="RoleName"),
            "aws_iam_user_policy": _Holder(document="PolicyDocument"),
            "aws_iam_group_policy": _Holder(document="PolicyDocument"),
            "aws_iam_user": _Holder(inline="Policies", block_document="PolicyDocument"),
            "aws_iam_group": _Holder(inline="Policies", block_document="PolicyDocument"),
        }
    ),
    attachments=MappingProxyType({}),
    lambda_role="Role",
    execution_role=0,
)
_PLAN: Final = _Shape(
    trust="assume_role_policy",
    inline="inline_policy",
    block_document="policy",
    managed="managed_policy_arns",
    boundary="permissions_boundary",
    name="name",
    holders=MappingProxyType(
        {
            "aws_iam_role_policy": _Holder(document="policy", roles="role"),
            "aws_iam_policy": _Holder(document="policy", by_arn=True),
            "aws_iam_user_policy": _Holder(document="policy"),
            "aws_iam_group_policy": _Holder(document="policy"),
        }
    ),
    attachments=MappingProxyType(
        {
            "aws_iam_role_policy_attachment": _Attachment("role", "policy_arn"),
            "aws_iam_policy_attachment": _Attachment("roles", "policy_arn"),
            "aws_iam_role_policy_attachments_exclusive": _Attachment("role_name", "policy_arns"),
        }
    ),
    lambda_role="role",
    execution_role=1,
)
_SHAPES: Final = {Dialect.TEMPLATE: _TEMPLATE, Dialect.PLAN: _PLAN}

# Why a plan value is unknown when the provider computes it and no expression sets it
_NOT_SET_BY_THE_ROLE: Final = frozenset({ir.UnknownReason.COMPUTED})


# -- References to roles and to policies -----------------------------------------------------------


@dataclass(frozen=True)
class _Link:
    """One node a value names, and how sure that is."""

    address: str
    assumptions: tuple[PathAssumption, ...] = ()

    @property
    def certainty(self) -> ReachCertainty:
        return ReachCertainty.CONDITIONAL if self.assumptions else ReachCertainty.DEFINITE


@dataclass(frozen=True)
class _Named:
    """What a value that should name a role, or a policy, turned out to name.

    ``links`` are the nodes of the input it names. Without any, ``outside`` says that it
    names something the input does not create, and otherwise it could not be resolved:
    ``candidates`` are then the nodes it may be, as far as the input says, and
    ``anything`` is True when it may also be one the input does not list as read.
    ``by_parameter`` marks a value that is set outside the input (a parameter, an
    import): it is taken to name a role the input does not create where a resource says
    which role it runs as, and nothing is taken for granted about it where a policy is
    attached by name, because a name that is typed in can be that of any role.
    ``text`` is the value as text, for a report.
    """

    links: tuple[_Link, ...] = ()
    outside: bool = False
    by_parameter: bool = False
    candidates: tuple[str, ...] = ()
    anything: bool = True
    text: str = ""


def _assume(kind: AssumptionKind, subject: str, text: str) -> PathAssumption:
    return PathAssumption(kind, subject, text)


def _weakened(named: _Named, assumption: PathAssumption) -> _Named:
    """``named`` as one option of a choice: every link holds under the assumption too."""
    links = tuple(
        _Link(link.address, tuple(dict.fromkeys((*link.assumptions, assumption))))
        for link in named.links
    )
    return replace(named, links=links)


class _Assembler:
    """The pass over one graph. Everything it keeps is indexed once, up front."""

    def __init__(self, graph: InfraGraph) -> None:
        self.graph = graph
        self.dialect = dialect_of(graph)
        self.shape = _SHAPES[self.dialect]
        nodes = graph.nodes
        self.nodes: list[InfraNode] = [nodes[address] for address in sorted(nodes)]
        self.roles: list[InfraNode] = [n for n in self.nodes if n.resource_type == _ROLE]
        self.role_addresses = frozenset(node.id for node in self.roles)
        self.role_names = self._index(self.roles, self.shape.name)
        # Roles whose name is one parameter or one import, by the name of that reference
        self.role_name_references: dict[str, list[str]] = {}
        for role in self.roles:
            reference = self._outside_reference(role.attribute((self.shape.name,)))
            if reference:
                self.role_name_references.setdefault(reference, []).append(role.id)
        self.role_arns = self._index(self.roles, "arn") if self.dialect is Dialect.PLAN else {}
        managed = [
            node
            for node in self.nodes
            if (holder := self.shape.holders.get(node.resource_type)) is not None and holder.by_arn
        ]
        self.managed_addresses = frozenset(node.id for node in managed)
        self.managed_arns = self._index(managed, "arn") if self.dialect is Dialect.PLAN else {}
        # What the pass collects, by role address
        self.identity: dict[str, dict[str, RolePolicy]] = {a: {} for a in self.role_addresses}
        self.gaps: dict[str, dict[NotEvaluable, None]] = {a: {} for a in self.role_addresses}
        self.vendored: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        self.allow_only: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        self.capping: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        self.bound: dict[str, list[BoundResource]] = {a: [] for a in self.role_addresses}
        self.unresolved: list[UnresolvedRole] = []
        # Policies that may be attached to any role: (label, the policy as read, why)
        self.stray: list[tuple[str, RolePolicy | None, str]] = []
        # Every document a holder holds, by holder address, for the wildcard fact
        self.held: dict[str, list[RolePolicy]] = {}
        # Holders that may hold documents the input does not show
        self.incomplete: set[str] = set()
        self._policies: dict[tuple[str, AttributePath], RolePolicy] = {}

    @staticmethod
    def _outside_reference(value: ir.Value | None) -> str:
        """The name of the one parameter or import a value is; empty when it is not one."""
        if not isinstance(value, ir.Scalar) or len(value.segments) != 1:
            return ""
        segment = value.segments[0]
        if not isinstance(segment, ir.Unknown) or not segment.detail:
            return ""
        if segment.occurrence is not None:
            # A part of its own, such as what was looked up below a parameter: not the
            # text of the parameter itself
            return ""
        if segment.reason is ir.UnknownReason.PARAMETER:
            return parameter_reference(segment.detail)
        if segment.reason is ir.UnknownReason.IMPORT_VALUE:
            return import_reference(segment.detail)
        return ""

    @staticmethod
    def _index(nodes: Iterable[InfraNode], attribute: str) -> dict[str, list[str]]:
        """Nodes by the text of one of their attributes, where the input states it."""
        found: dict[str, list[str]] = {}
        for node in nodes:
            value = node.attribute((attribute,))
            text = value.text if isinstance(value, ir.Scalar) else None
            if text:
                found.setdefault(text, []).append(node.id)
        return found

    # -- reading ---------------------------------------------------------------------------

    def policy(self, node: InfraNode, path: AttributePath) -> RolePolicy:
        """The policy at ``path`` of ``node``, read once however often it is attached."""
        key = (node.id, path)
        found = self._policies.get(key)
        if found is None:
            found = self._policies[key] = role_policy(node, path, self.graph)
            self.held.setdefault(node.id, []).append(found)
        return found

    def gap(self, role: str, reason: NotEvaluableReason, detail: str) -> None:
        self.gaps[role].setdefault(NotEvaluable(role, NotEvaluableKind.ROLE, reason, detail))

    def attach(
        self, role: str, policy: RolePolicy, assumptions: Sequence[PathAssumption] = ()
    ) -> None:
        """Add an identity policy to a role; one that is there for certain stays so."""
        attached = documents.conditional_as_a_whole(policy, assumptions)
        present = self.identity[role].get(policy.label)
        if present is None or (present.assumptions and not attached.assumptions):
            self.identity[role][policy.label] = attached
        if isinstance(policy.document, OpaquePolicy):
            self.gap(
                role,
                _why_opaque(policy.document, NotEvaluableReason.POLICY_OPAQUE),
                f"{policy.label}: {policy.document.reason}",
            )

    # -- naming roles and policies ---------------------------------------------------------

    def named(
        self,
        node: InfraNode,
        path: AttributePath,
        value: ir.Value | None,
        *,
        policy: bool = False,
        by_arn: bool = False,
    ) -> list[_Named]:
        """What each member of a value names: roles, or managed policies with ``policy``.

        ``by_arn`` says that the property takes an ARN and not a name. A value that is
        not set names nothing, and gives an empty list.
        """
        found: list[_Named] = []
        for member in ir.elements(value):
            if not isinstance(member.value, ir.Scalar):
                found.append(_Named(text="a mapping where a name is expected"))
                continue
            named = self._scalar(node, path, member.value, policy=policy, by_arn=by_arn)
            if not member.definite:
                named = _weakened(
                    named,
                    _assume(
                        AssumptionKind.CONDITIONAL_REFERENCE,
                        policy_label(node.id, path),
                        f"The value at {ir.format_path(path)} of {node.id} is one of several; "
                        "a condition of the template (Fn::If) decides between them.",
                    ),
                )
            if not policy:
                named = self._while_it_exists(node, named)
            found.append(named)
        return found

    def _while_it_exists(self, node: InfraNode, named: _Named) -> _Named:
        """What ``node`` says of the roles it names, where ``node`` is not always there.

        See the module docstring: every link holds only while ``node`` exists, except
        to a role that is created under the same condition.
        """
        if node.existence is not ir.Certainty.CONDITIONAL or not named.links:
            return named
        condition = f"the condition {node.condition}" if node.condition else "a condition"
        assumption = _assume(
            AssumptionKind.CONDITIONAL_REFERENCE,
            node.id,
            f"{node.id} is created only when {condition} of the template holds.",
        )
        links: list[_Link] = []
        for link in named.links:
            role = self.graph.get_node(link.address)
            # The same named condition decides for both: one exists exactly when the other does
            together = (
                role is not None and bool(node.condition) and role.condition == node.condition
            )
            if together:
                links.append(link)
            else:
                resting = tuple(dict.fromkeys((*link.assumptions, assumption)))
                links.append(_Link(link.address, resting))
        return replace(named, links=tuple(links))

    def _scalar(
        self, node: InfraNode, path: AttributePath, value: ir.Scalar, *, policy: bool, by_arn: bool
    ) -> _Named:
        targets = self.managed_addresses if policy else self.role_addresses
        position = ValuePosition.ARN if (policy or by_arn) else ValuePosition.OTHER
        converted = policy_value(value, self.graph, position)
        text = str(converted.value)
        known = value.text
        if known is not None:
            return self._text(node, path, known, policy=policy, by_arn=by_arn)
        segments = value.segments
        if len(segments) == 1:
            segment = segments[0]
            if isinstance(segment, ir.NodeAttribute):
                if segment.address in targets:
                    return _Named((_Link(segment.address, converted.assumptions),), text=text)
                return _Named(text=text, anything=True)
            scope = ir.node_scope(value)
            if scope is not None:
                if scope.reference.address in targets:
                    return _Named(
                        (_Link(scope.reference.address, converted.assumptions),), text=text
                    )
                return _Named(text=text, anything=True)
            if isinstance(segment, ir.Unknown):
                if segment.reason in (ir.UnknownReason.PARAMETER, ir.UnknownReason.IMPORT_VALUE):
                    same = (
                        []
                        if policy
                        else self.role_name_references.get(self._outside_reference(value), [])
                    )
                    if same:
                        # The name of the role is this very parameter: the same text
                        return self._same_text(node, path, same, text, "name")
                    return _Named(outside=True, by_parameter=True, text=text)
                return self._candidates(segment.reads, targets, text)
            return _Named(text=text)
        return self._composed(node, path, value, text, policy=policy)

    def _candidates(self, reads: Sequence[ir.Read], targets: frozenset[str], text: str) -> _Named:
        """A value that reads several things: the nodes among them that it may be."""
        candidates: dict[str, None] = {}
        anything = not reads
        for read in reads:
            if isinstance(read, ir.NodeAttribute):
                if read.address in targets:
                    candidates.setdefault(read.address)
            elif isinstance(read, ir.AnyInstance):
                for address in read.addresses:
                    if address in targets:
                        candidates.setdefault(address)
            else:
                anything = True
        return _Named(candidates=tuple(candidates), anything=anything or not candidates, text=text)

    def _composed(
        self, node: InfraNode, path: AttributePath, value: ir.Scalar, text: str, *, policy: bool
    ) -> _Named:
        """Text built around one reference, as ``Fn::Sub`` builds an ARN around a name."""
        references = [s for s in value.segments if isinstance(s, ir.NodeAttribute)]
        plain = all(
            isinstance(s, (ir.Literal, ir.PseudoParameter, ir.NodeAttribute))
            for s in value.segments
        )
        last = value.segments[-1]
        if plain and not references and isinstance(last, ir.Literal) and ":role/" in last.text:
            # An ARN put together from pseudo parameters and a name written out
            name = last.text.rsplit(":role/", 1)[-1].rsplit("/", 1)[-1]
            matches = [] if policy else self.role_names.get(name, [])
            if not matches:
                return _Named(outside=True, text=text)
            assumption = _assume(
                AssumptionKind.REFERENCE_VALUE,
                policy_label(node.id, path),
                f"The ARN at {ir.format_path(path)} of {node.id} names a role called {name}; "
                "its account is taken to be the one the input is deployed to.",
            )
            return _Named(tuple(_Link(address, (assumption,)) for address in matches), text=text)
        targets = self.managed_addresses if policy else self.role_addresses
        if len(references) != 1 or not plain or references[0].address not in targets:
            return _Named(text=text)
        address = references[0].address
        assumption = _assume(
            AssumptionKind.REFERENCE_VALUE,
            policy_label(node.id, path),
            f"The value at {ir.format_path(path)} of {node.id} is text built around a "
            f"reference to {address}; it is taken to be the ARN of that resource.",
        )
        return _Named((_Link(address, (assumption,)),), text=text)

    def _text(
        self, node: InfraNode, path: AttributePath, text: str, *, policy: bool, by_arn: bool
    ) -> _Named:
        """What known text names: a node by its ARN or name, or something outside."""
        arns = self.managed_arns if policy else self.role_arns
        exact = arns.get(text, [])
        if exact:
            return self._same_text(node, path, exact, text, "ARN")
        if policy:
            return _Named(outside=True, text=text)
        name = text
        if text.startswith("arn:"):
            _, separator, rest = text.partition(":role/")
            name = rest.rsplit("/", 1)[-1] if separator else ""
        elif by_arn:
            name = ""
        matches = self.role_names.get(name, []) if name else []
        if not matches:
            return _Named(outside=True, text=text)
        if not text.startswith("arn:"):
            return self._same_text(node, path, matches, text, "name")
        read = {
            entry.address
            for entry in node.references.get(path, ())
            if isinstance(entry, ir.NodeAttribute)
        }
        if len(matches) == 1 and matches[0] in read:
            # The configuration records that the expression reads this role
            return _Named((_Link(matches[0]),), text=text)
        assumption = _assume(
            AssumptionKind.REFERENCE_VALUE,
            policy_label(node.id, path),
            f"The ARN at {ir.format_path(path)} of {node.id} names a role called {name}; "
            "its account is taken to be the one the input is deployed to.",
        )
        return _Named(tuple(_Link(address, (assumption,)) for address in matches), text=text)

    def _same_text(
        self, node: InfraNode, path: AttributePath, matches: Sequence[str], text: str, what: str
    ) -> _Named:
        if len(matches) == 1:
            return _Named((_Link(matches[0]),), text=text)
        assumption = _assume(
            AssumptionKind.CONDITIONAL_REFERENCE,
            policy_label(node.id, path),
            f"{len(matches)} resources of the input have the {what} {text}; the value at "
            f"{ir.format_path(path)} of {node.id} is one of them.",
        )
        return _Named(tuple(_Link(address, (assumption,)) for address in matches), text=text)

    # -- the pass ----------------------------------------------------------------------------

    def run(self) -> None:
        for node in self.nodes:
            holder = self.shape.holders.get(node.resource_type)
            if holder is not None:
                self._holder(node, holder)
            attachment = self.shape.attachments.get(node.resource_type)
            if attachment is not None:
                self._attachment(node, attachment)
            self._binding(node)
        for role in self.roles:
            self._inline(role)
            self._managed(role)
        self._strays()
        self._unseen()
        if self.graph.metadata.get("resolution_truncated"):
            for role in self.roles:
                self.gap(
                    role.id,
                    NotEvaluableReason.RESOLUTION_TRUNCATED,
                    "the resolution budget ran out, so a reference to the role may be among "
                    "those that were not followed",
                )

    def _cut_short(self, node: InfraNode) -> str:
        """Why a node cannot be read as stating what it states; empty when it can."""
        if node.truncated:
            return ir.UnknownReason.BUDGET.explanation
        unresolved = node.unresolved
        return unresolved.explanation if unresolved is not None else ""

    def _holder(self, node: InfraNode, holder: _Holder) -> None:
        """A policy resource: read its documents and apply them to the roles it names."""
        cut = self._cut_short(node)
        if cut:
            self.incomplete.add(node.id)
            if holder.roles or holder.by_arn:
                self.stray.append((policy_label(node.id, ()), None, cut))
            return
        if holder.inline:
            self._blocks(node, holder.inline, holder.block_document)
            return
        path: AttributePath = (holder.document,)
        if node.attribute_state(path) is ir.ValueState.ABSENT:
            return
        policy = self.policy(node, path)
        if not holder.roles:
            return
        roles_path: AttributePath = (holder.roles,)
        for named in self.named(node, roles_path, node.attribute(roles_path)):
            self._apply(named, policy, f"{node.id} names a role at {holder.roles}")

    def _apply(self, named: _Named, policy: RolePolicy, what: str) -> None:
        """Attach ``policy`` to the roles ``named`` names, or to every role it may name."""
        for link in named.links:
            self.attach(link.address, policy, link.assumptions)
        if named.links or (named.outside and not named.by_parameter):
            return
        if named.candidates and not named.anything:
            assumption = _assume(
                AssumptionKind.CONDITIONAL_REFERENCE,
                policy.label,
                f"{what} that the input does not settle ({named.text}); the policy is "
                "taken to apply to each role the value may be.",
            )
            for address in named.candidates:
                self.attach(address, policy, (assumption,))
            return
        self.stray.append((policy.label, policy, f"{what} that cannot be resolved ({named.text})"))

    def _blocks(self, node: InfraNode, inline: str, key: str) -> list[RolePolicy]:
        """The documents of a list of inline policy blocks; marks the holder if open."""
        value = node.attribute((inline,))
        if value is None:
            return []
        if isinstance(value, ir.Scalar) and self._not_set_by_the_role(value):
            return []
        if not isinstance(value, ir.ListValue):
            self.incomplete.add(node.id)
            return [self._unread(node, (inline,), documents.unknown_reason(value))]
        found: list[RolePolicy] = []
        for index in range(len(value.items)):
            path: AttributePath = (inline, index, key)
            if node.attribute_state(path) is not ir.ValueState.ABSENT:
                found.append(self.policy(node, path))
        if value.rest is not None:
            self.incomplete.add(node.id)
            found.append(self._unread(node, (inline,), documents.unknown_reason(value.rest)))
        return found

    def _not_set_by_the_role(self, value: ir.Scalar) -> bool:
        """A plan value the provider computes because the configuration leaves it out."""
        if self.dialect is not Dialect.PLAN or len(value.segments) != 1:
            return False
        segment = value.segments[0]
        return (
            isinstance(segment, ir.Unknown)
            and segment.reason in _NOT_SET_BY_THE_ROLE
            and not segment.reads
        )

    def _unread(self, node: InfraNode, path: AttributePath, reason: str) -> RolePolicy:
        """An opaque policy for policies of ``node`` that the input does not show."""
        label = policy_label(node.id, path)
        why = reason or "the input does not show what is set here"
        return RolePolicy(label, PolicyProvenance.OPAQUE, OpaquePolicy(why, label), node.id, path)

    def _inline(self, role: InfraNode) -> None:
        """The role itself: trust, inline policies and what a cut-short node hides."""
        cut = self._cut_short(role)
        if cut:
            self.incomplete.add(role.id)
            self.attach(role.id, self._unread(role, (), cut))
            reason = (
                NotEvaluableReason.RESOLUTION_TRUNCATED
                if role.truncated
                else _whole_reason(role.unresolved)
            )
            self.gap(role.id, reason, cut)
            return
        for policy in self._blocks(role, self.shape.inline, self.shape.block_document):
            self.attach(role.id, policy)

    def _managed(self, role: InfraNode) -> None:
        """The managed policy ARNs a role lists itself."""
        if self._cut_short(role):
            return
        path: AttributePath = (self.shape.managed,)
        value = role.attribute(path)
        if value is None or (isinstance(value, ir.Scalar) and self._not_set_by_the_role(value)):
            return
        if isinstance(value, ir.ListValue):
            for index, item in enumerate(value.items):
                for named in self.named(role, (*path, index), item, policy=True):
                    self._managed_policy(role.id, role, (*path, index), named)
            if value.rest is not None:
                self._more_managed(role, path, documents.unknown_reason(value.rest))
            return
        # The list as a whole is not known: what it reads is attached, and it may hold more
        for named in self.named(role, path, value, policy=True):
            if named.links:
                self._managed_policy(role.id, role, path, named)
        self._more_managed(role, path, documents.unknown_reason(value))

    def _more_managed(self, role: InfraNode, path: AttributePath, reason: str) -> None:
        policy = self._unread(role, path, reason or "the list is not known in full")
        self.identity[role.id][policy.label] = policy
        self.capping[role.id].add(policy.label)
        self.gap(
            role.id,
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
            f"{policy.label}: {reason or 'the list is not known in full'}",
        )

    def _managed_policy(
        self,
        role: str,
        holder: InfraNode,
        path: AttributePath,
        named: _Named,
        assumptions: Sequence[PathAssumption] = (),
    ) -> None:
        """Attach what one managed policy ARN names to a role.

        ``assumptions`` are what the attachment itself rests on: how the role was named.
        """
        for link in named.links:
            node = self.graph.get_node(link.address)
            shape = self.shape.holders.get(node.resource_type) if node is not None else None
            if node is None or shape is None:
                continue
            if self._cut_short(node):
                continue  # already a stray policy of every role
            resting = tuple(dict.fromkeys((*link.assumptions, *assumptions)))
            self.attach(role, self.policy(node, (shape.document,)), resting)
        if named.links:
            return
        if named.outside and named.text.startswith("arn:"):
            self._aws_managed(role, named.text, assumptions)
            return
        # Not known text, or text that is no ARN: nothing can be said about it
        label = policy_label(holder.id, path)
        reason = f"the managed policy is named by {named.text or 'a value'} that is not known"
        self.identity[role][label] = RolePolicy(
            label, PolicyProvenance.OPAQUE, OpaquePolicy(reason, label), holder.id, path
        )
        self.capping[role].add(named.text or label)
        self.gap(role, NotEvaluableReason.MANAGED_POLICY_UNKNOWN, f"{label}: {reason}")

    def _aws_managed(self, role: str, arn: str, assumptions: Sequence[PathAssumption] = ()) -> None:
        """File a managed policy ARN that is known text; see ``RoleModel``."""
        found = snapshots.managed_policy(arn)
        if found.policy is not None:
            document = load_policy(found.policy.document, source=arn)
            if isinstance(document, Policy):
                self.attach(role, RolePolicy(arn, PolicyProvenance.VENDORED, document), assumptions)
                self.vendored[role].add(arn)
                return
        if found.status is snapshots.ManagedPolicyStatus.INDEXED and found.has_deny is False:
            reason = (
                f"the AWS managed policy {found.name} is not vendored; the index of "
                f"{found.index_date} lists it without a Deny statement"
            )
            self.identity[role][arn] = RolePolicy(
                arn, PolicyProvenance.OPAQUE, OpaquePolicy(reason, arn, allow_only=True)
            )
            self.allow_only[role].add(arn)
            self.gap(role, NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED, arn)
            return
        if found.status is snapshots.ManagedPolicyStatus.INDEXED:
            reason = f"the AWS managed policy {found.name} is not vendored and holds a Deny"
        else:
            reason = (
                "the managed policy is not created by the input and is not an AWS managed "
                "policy the index knows"
            )
        self.identity[role][arn] = RolePolicy(
            arn, PolicyProvenance.OPAQUE, OpaquePolicy(reason, arn)
        )
        self.capping[role].add(arn)
        self.gap(role, NotEvaluableReason.MANAGED_POLICY_UNKNOWN, f"{arn}: {reason}")

    def _attachment(self, node: InfraNode, attachment: _Attachment) -> None:
        """A resource that attaches managed policies to roles."""
        cut = self._cut_short(node)
        if cut:
            self.stray.append((policy_label(node.id, ()), None, cut))
            return
        roles_path: AttributePath = (attachment.roles,)
        policies_path: AttributePath = (attachment.policies,)
        roles = self.named(node, roles_path, node.attribute(roles_path))
        policies = node.attribute(policies_path)
        open_ended = isinstance(policies, ir.ListValue) and policies.rest is not None
        members = self.named(node, policies_path, policies, policy=True)
        for role in roles:
            targets = [(link.address, link.assumptions) for link in role.links]
            if not role.links and (not role.outside or role.by_parameter):
                if role.candidates and not role.anything:
                    assumption = _assume(
                        AssumptionKind.CONDITIONAL_REFERENCE,
                        policy_label(node.id, roles_path),
                        f"{node.id} names a role the input does not settle ({role.text}); "
                        "it is taken to attach to each role the value may be.",
                    )
                    targets = [(address, (assumption,)) for address in role.candidates]
                else:
                    self.stray.append(
                        (
                            policy_label(node.id, policies_path),
                            None,
                            f"{node.id} attaches a policy to a role that cannot be resolved "
                            f"({role.text})",
                        )
                    )
                    continue
            for address, assumptions in targets:
                for named in members:
                    self._managed_policy(address, node, policies_path, named, assumptions)
                if open_ended:
                    self._more_attached(address, node, policies_path)

    def _more_attached(self, role: str, node: InfraNode, path: AttributePath) -> None:
        label = policy_label(node.id, path)
        reason = "the list of policies may hold more than the input shows"
        self.identity[role][label] = RolePolicy(
            label, PolicyProvenance.OPAQUE, OpaquePolicy(reason, label), node.id, path
        )
        self.capping[role].add(label)
        self.gap(role, NotEvaluableReason.MANAGED_POLICY_UNKNOWN, f"{label}: {reason}")

    def _strays(self) -> None:
        """Give every role the one policy that stands for what may be attached to any."""
        if not self.stray or not self.roles:
            return
        harmless = all(
            policy is not None
            and isinstance(policy.document, Policy)
            and all(statement.effect is not Effect.DENY for statement in policy.document.statements)
            for _, policy, _ in self.stray
        )
        labels = sorted({label for label, _, _ in self.stray})
        shown = ", ".join(labels[:3]) + (" and more" if len(labels) > 3 else "")
        reason = (
            f"{len(labels)} policies or attachments of the input may apply to this role, "
            f"because the role they name cannot be resolved: {shown}"
        )
        for role in self.roles:
            label = policy_label(role.id, ("attachments that cannot be resolved",))
            self.identity[role.id][label] = RolePolicy(
                label,
                PolicyProvenance.OPAQUE,
                OpaquePolicy(reason, label, allow_only=harmless),
            )
            self.gap(role.id, NotEvaluableReason.ATTACHMENT_UNRESOLVED, reason)

    def _unseen(self) -> None:
        """What the input holds beyond the graph may apply to any role; see ``_UNSEEN``.

        A resource that is generated when the template is processed, or that lies in a
        module that was not read, can be a policy or an attachment that names a role of
        the input. So every role gets one policy that stands for all of them and that
        may allow and may deny anything: what the other policies allow is conditional
        at most, and the role says why it is not evaluated in full.
        """
        if not self.roles:
            return
        by_reason: dict[NotEvaluableReason, list[str]] = {}
        for gap in self.graph.gaps:
            reason = _UNSEEN.get(gap.reason)
            if reason is not None:
                by_reason.setdefault(reason, []).append(gap.detail or gap.reason.value)
        for reason, sources in sorted(by_reason.items(), key=lambda entry: entry[0].value):
            named = sorted(set(sources))
            shown = ", ".join(named[:3]) + (" and more" if len(named) > 3 else "")
            detail = (
                f"resources that are not in the input may attach policies to this role: {shown} "
                + _UNSEEN_WHY[reason]
            )
            for role in self.roles:
                label = policy_label(
                    role.id, (f"policies the input does not show ({reason.value})",)
                )
                self.identity[role.id][label] = RolePolicy(
                    label, PolicyProvenance.OPAQUE, OpaquePolicy(detail, label)
                )
                self.gap(role.id, reason, detail)

    def _binding(self, node: InfraNode) -> None:
        """A resource that runs as a role: bind it, or list it as unresolved."""
        property_name = self._role_property(node)
        if not property_name:
            return
        path: AttributePath = (property_name,)
        cut = self._cut_short(node)
        if cut:
            # Which role it runs as cannot be read: it may be any of them
            reason = NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
            self.unresolved.append(UnresolvedRole(node.id, path, reason, cut))
            return
        for named in self.named(node, path, node.attribute(path), by_arn=True):
            for link in named.links:
                self.bound[link.address].append(
                    BoundResource(node.id, path, link.certainty, link.assumptions)
                )
            if named.links:
                continue
            reason = (
                NotEvaluableReason.ROLE_NOT_IN_INPUT
                if named.outside
                else NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
            )
            self.unresolved.append(
                UnresolvedRole(node.id, path, reason, named.text, named.candidates)
            )

    def _role_property(self, node: InfraNode) -> str:
        """The property of a node that names the role it runs as; empty when it has none."""
        if node.resource_type == _LAMBDA:
            return self.shape.lambda_role
        names = EXECUTION_ROLE_PROPERTIES.get(_kind(node))
        return names[self.shape.execution_role] if names is not None else ""

    # -- the result --------------------------------------------------------------------------

    def model(self, role: InfraNode) -> RoleModel:
        cut = self._cut_short(role)
        trust_path: AttributePath = (self.shape.trust,)
        if cut:
            trust_policy = self._unread(role, trust_path, cut)
        else:
            trust_policy = role_policy(role, trust_path, self.graph)
        if isinstance(trust_policy.document, OpaquePolicy):
            self.gap(
                role.id,
                _why_opaque(trust_policy.document, NotEvaluableReason.TRUST_POLICY_OPAQUE),
                f"{trust_policy.label}: {trust_policy.document.reason}",
            )
        boundary = None if cut else self._boundary(role)
        identity = self.identity[role.id]
        arn = node_arn(role)
        # What the evaluator refuses to answer about, whatever is asked; see
        # threatcode.iam.PolicySet and threatcode.iam.RoleCaller
        held = len(identity) + (boundary is not None)
        if held > MAX_POLICIES:
            self.gap(
                role.id,
                NotEvaluableReason.EVALUATION_LIMIT,
                f"the role holds {held} policies, the evaluator takes {MAX_POLICIES}",
            )
        if arn.size > MAX_PATTERN_LENGTH:
            self.gap(
                role.id,
                NotEvaluableReason.EVALUATION_LIMIT,
                f"the ARN of the role is of size {arn.size}, the evaluator takes values "
                f"of up to {MAX_PATTERN_LENGTH}",
            )
        gaps = sorted(self.gaps[role.id], key=lambda gap: (gap.reason.value, gap.detail))
        bound = sorted(self.bound[role.id], key=lambda entry: (entry.address, entry.attribute))
        return RoleModel(
            address=role.id,
            name=role.name,
            arn=arn,
            trust=trust_policy,
            identity=tuple(identity[label] for label in sorted(identity)),
            boundary=boundary,
            managed_vendored=tuple(sorted(self.vendored[role.id])),
            managed_allow_only=tuple(sorted(self.allow_only[role.id])),
            managed_capping=tuple(sorted(self.capping[role.id])),
            bound=tuple(bound),
            not_evaluable=tuple(gaps),
        )

    def _boundary(self, role: InfraNode) -> RolePolicy | None:
        """The permissions boundary of a role, under the role's own label; None if unset."""
        path: AttributePath = (self.shape.boundary,)
        value = role.attribute(path)
        if value is None:
            return None
        label = policy_label(role.id, path)
        found = self.named(role, path, value, policy=True)
        reason = "the permissions boundary cannot be resolved to one policy"
        why = NotEvaluableReason.BOUNDARY_OPAQUE
        over_limit = False
        if len(found) == 1 and len(found[0].links) == 1:
            link = found[0].links[0]
            node = self.graph.get_node(link.address)
            shape = self.shape.holders.get(node.resource_type) if node is not None else None
            if node is not None and shape is not None and not self._cut_short(node):
                read = self.policy(node, (shape.document,))
                if isinstance(read.document, OpaquePolicy):
                    reason = f"{read.label}: {read.document.reason}"
                    why = _why_opaque(read.document, why)
                    over_limit = read.document.over_limit
                elif link.assumptions or read.assumptions:
                    # A boundary that is assumed must not take away what the one that is
                    # deployed may allow: it only caps
                    reason = (
                        f"the permissions boundary {read.label} rests on an assumption, so "
                        "what it leaves out is not certain to be denied"
                    )
                else:
                    document = replace(read.document, source=label)
                    return RolePolicy(label, read.provenance, document, role.id, path)
        elif len(found) == 1 and found[0].outside and found[0].text.startswith("arn:"):
            managed = snapshots.managed_policy(found[0].text)
            if managed.policy is not None:
                vendored = load_policy(managed.policy.document, source=label)
                if isinstance(vendored, Policy):
                    return RolePolicy(label, PolicyProvenance.VENDORED, vendored, role.id, path)
            reason = f"the policy {found[0].text} is not in the input and is not vendored"
        elif len(found) == 1:
            reason = (
                f"the permissions boundary is named by a value that is not known: {found[0].text}"
            )
        self.gap(role.id, why, reason)
        unread = OpaquePolicy(reason, label, over_limit=over_limit)
        return RolePolicy(label, PolicyProvenance.OPAQUE, unread, role.id, path)


def _kind(node: InfraNode) -> str:
    """The AgentCore kind a node carries as a derived fact; empty when it carries none."""
    properties: object = node.properties
    facts = properties.get(TC_KEY) if isinstance(properties, Mapping) else None
    kind = facts.get(KIND_FACT) if isinstance(facts, Mapping) else None
    return kind if isinstance(kind, str) else ""


# The gaps of a graph (``InfraGraph.gaps``) that say resources exist which the graph does
# not hold, each with the reason it gives a role. What a transform generates is outside
# the input: no scan of the template can read it. A module that was not read is input
# that is there and was not analyzed.
_UNSEEN: Final[Mapping[ir.GapReason, NotEvaluableReason]] = MappingProxyType(
    {
        ir.GapReason.TEMPLATE_REWRITTEN: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.SERVERLESS_GENERATED: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.FOR_EACH_GENERATED: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.MODULES_TOO_DEEP: NotEvaluableReason.RESOLUTION_TRUNCATED,
    }
)
_UNSEEN_WHY: Final[Mapping[NotEvaluableReason, str]] = MappingProxyType(
    {
        NotEvaluableReason.REWRITTEN_BY_TRANSFORM: (
            "generates resources when the template is processed"
        ),
        NotEvaluableReason.RESOLUTION_TRUNCATED: (
            "is a module nested more deeply than modules are read"
        ),
    }
)


def _why_opaque(document: OpaquePolicy, otherwise: NotEvaluableReason) -> NotEvaluableReason:
    """Why a policy that could not be read leaves its role not evaluable.

    A policy over a size cap of the evaluator is there in full and was not analyzed:
    that is a limit of the evaluation. Any other one is ``otherwise``: what it says
    is not in the input.
    """
    return NotEvaluableReason.EVALUATION_LIMIT if document.over_limit else otherwise


def _whole_reason(unresolved: ir.Unknown | None) -> NotEvaluableReason:
    """Why a role that is unknown as a whole is not evaluable."""
    if unresolved is not None and unresolved.reason is ir.UnknownReason.TRANSFORM:
        return NotEvaluableReason.REWRITTEN_BY_TRANSFORM
    if unresolved is not None and unresolved.reason is ir.UnknownReason.BUDGET:
        return NotEvaluableReason.RESOLUTION_TRUNCATED
    return NotEvaluableReason.PROPERTIES_UNREADABLE


# -- Facts -------------------------------------------------------------------------------------


# What the facts below are handed to write down each limit of the evaluator they run
# into: the message of the ``MatchLimitError``. A fact that could not be worked out
# within the limits is unknown, and the role it is about is not evaluable in full.
_Met = list[str]


def _all_actions(policies: Sequence[RolePolicy], *, complete: bool, met: _Met) -> FactValue:
    """``ALL_ACTIONS_FACT`` for the documents one resource holds; see ``roles``."""
    unknown = not complete
    try:
        for policy in policies:
            if isinstance(policy.document, OpaquePolicy):
                unknown = True
                continue
            for statement in policy.document.statements:
                if statement.effect is not Effect.ALLOW or statement.not_action:
                    continue
                for action in statement.actions:
                    if action_covers(action, "*"):
                        return True
                    if not action.is_known:
                        unknown = True
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    return UNKNOWN if unknown else False


def _tri(value: bool | None) -> FactValue:
    return UNKNOWN if value is None else value


def _open_trust(role: RoleModel, met: _Met) -> FactValue:
    """``OPEN_TRUST_FACT``: whether anyone can assume the role whatever the request."""
    try:
        decision = trust(role.trust.document, AnonymousCaller())
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    if decision.certainty is Certainty.DEFINITE:
        return True
    if decision.certainty is None and isinstance(role.trust.document, Policy):
        return False
    return UNKNOWN


def _agentcore_bindings(role: RoleModel, graph: InfraGraph) -> list[BoundResource]:
    """The bindings of a role to resources of an AgentCore kind that names a role."""
    found = []
    for binding in role.bound:
        node = graph.get_node(binding.address)
        if node is not None and _kind(node) in EXECUTION_ROLE_PROPERTIES:
            found.append(binding)
    return found


@dataclass(frozen=True)
class _Unbound:
    """The roles an AgentCore resource whose role is not resolved may run as.

    ``anyone`` says that one such resource may run as any role of the input, and
    ``candidates`` are the roles the others may run as.
    """

    anyone: bool = False
    candidates: frozenset[str] = frozenset()

    def may_be(self, role: str) -> bool:
        return self.anyone or role in self.candidates


def _unbound(assembly: RoleAssembly, graph: InfraGraph) -> _Unbound:
    """Read ``RoleAssembly.unresolved`` once, for the facts of every role."""
    anyone = False
    candidates: set[str] = set()
    for entry in assembly.unresolved:
        if entry.reason is not NotEvaluableReason.ROLE_REFERENCE_UNKNOWN:
            continue
        node = graph.get_node(entry.resource)
        if node is None or _kind(node) not in EXECUTION_ROLE_PROPERTIES:
            continue
        if entry.candidates:
            candidates.update(entry.candidates)
        else:
            anyone = True
    return _Unbound(anyone, frozenset(candidates))


def role_facts(role: RoleModel, assembly: RoleAssembly, graph: InfraGraph) -> dict[str, FactValue]:
    """The derived facts of a role; see ``threatcode.iam.roles.role_facts``."""
    return _role_facts(role, assembly, graph, _unbound(assembly, graph), [])


def _role_facts(
    role: RoleModel, assembly: RoleAssembly, graph: InfraGraph, unbound: _Unbound, met: _Met
) -> dict[str, FactValue]:
    facts: dict[str, FactValue] = {OPEN_TRUST_FACT: _open_trust(role, met)}
    bindings = _agentcore_bindings(role, graph)
    undecided = unbound.may_be(role.address)
    service = ServiceCaller(AGENTCORE_SERVICE_PRINCIPAL)
    try:
        trusted = trust(role.trust.document, service)
    except MatchLimitError as limit:
        met.append(str(limit))
        trusted = None
    names_service = trusted is not None and trusted.certainty in (
        Certainty.DEFINITE,
        Certainty.CONDITIONAL,
    )
    readable = (
        trusted is not None
        and isinstance(role.trust.document, Policy)
        and trusted.certainty is not Certainty.UNKNOWN
    )
    is_execution_role: bool | None
    if bindings or names_service:
        is_execution_role = True
    elif readable and not undecided:
        is_execution_role = False
    else:
        is_execution_role = None
    facts["is_agentcore_execution_role"] = _tri(is_execution_role)
    if is_execution_role is not True:
        return facts

    # Every statement that lets the service in pins the source of the request
    pinned: bool | None = None
    if trusted is not None and names_service:
        pinned = True
        for grant in trusted.grants:
            if any(clause.restricts(key) for clause in grant.conditions for key in _SOURCE_KEYS):
                continue
            if not grant.condition_unresolved:
                pinned = False
                break
            pinned = None
    facts["trust_has_source_condition"] = _tri(pinned)
    facts["grants_all_agentcore_actions"] = _grants_all_agentcore(role, met)
    facts["allows_user_id_token"] = _allows_user_id_token(role, met)
    facts["attaches_full_access_policy"] = _attaches_full_access(role)

    # A resource that names this role and no other, however sure the reference is
    sole = [binding for binding in bindings if len(assembly.roles_of(binding.address)) == 1]
    shared: bool | None
    if len(sole) >= 2:
        shared = True
    elif undecided or len(bindings) > len(sole):
        shared = None
    else:
        shared = False
    facts["shared_by_agentcore_resources"] = _tri(shared)
    return facts


def _covers(values: Sequence[PolicyValue], covers: Callable[[PolicyValue], bool]) -> bool | None:
    """Whether one of ``values`` covers; None when none does and one of them may.

    A value may cover when a part of it is not known and not literal: a parameter can
    hold ``*``. The ARN of a node cannot.
    """
    undecided = False
    for value in values:
        if covers(value):
            return True
        if any(isinstance(part, Unresolved) and not part.literal for part in value.segments):
            undecided = True
    return None if undecided else False


def _grants_all_agentcore(role: RoleModel, met: _Met) -> FactValue:
    """One statement the input writes gives every AgentCore action on every resource."""
    unknown = False
    try:
        for policy in role.identity:
            if policy.label.startswith("arn:"):
                continue  # a managed policy by ARN: attaches_full_access_policy is about those
            if isinstance(policy.document, OpaquePolicy):
                unknown = True
                continue
            for statement in policy.document.statements:
                if statement.effect is not Effect.ALLOW or statement.not_action:
                    continue
                if statement.not_resource or statement.resources is None:
                    continue
                actions = _covers(
                    statement.actions, lambda value: action_covers(value, "bedrock-agentcore:*")
                )
                resources = _covers(
                    statement.resources,
                    lambda value: arn_covers(value, "arn:aws:bedrock-agentcore:*:*:*"),
                )
                if actions is False or resources is False:
                    continue
                if actions and resources and statement.unconditional:
                    return True
                # Under a condition, on an assumption, or a value that is not known
                unknown = True
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    return UNKNOWN if unknown else False


def _allows_user_id_token(role: RoleModel, met: _Met) -> FactValue:
    try:
        found = grants(role.policy_set(), _USER_ID_TOKEN_ACTION)
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    if any(grant.certainty is Certainty.DEFINITE for grant in found):
        return True
    return UNKNOWN if found else False


def _attaches_full_access(role: RoleModel) -> FactValue:
    unknown = any(
        reason
        in (NotEvaluableReason.ATTACHMENT_UNRESOLVED, NotEvaluableReason.RESOLUTION_TRUNCATED)
        for reason in role.reasons()
    )
    for text in (*role.managed_vendored, *role.managed_allow_only, *role.managed_capping):
        if not text.startswith("arn:") or "<" in text:
            unknown = True
            continue
        found = snapshots.managed_policy(text)
        if found.policy is not None and found.name in FULL_ACCESS_MANAGED_POLICIES:
            return True
    return UNKNOWN if unknown else False


# -- The pass --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Assembled:
    """What the pass returns: the roles, and the facts to write on IAM nodes by address."""

    roles: RoleAssembly = RoleAssembly()
    facts: Mapping[str, Mapping[str, FactValue]] = field(default_factory=dict)


def assemble(graph: InfraGraph) -> Assembled:
    """Assemble the roles of ``graph`` and work out the facts of its IAM nodes."""
    assembler = _Assembler(graph)
    if not assembler.roles and not any(
        node.resource_type in assembler.shape.holders
        or node.resource_type == _LAMBDA
        or _kind(node) in EXECUTION_ROLE_PROPERTIES
        for node in assembler.nodes
    ):
        return Assembled()
    assembler.run()
    models = tuple(assembler.model(role) for role in assembler.roles)
    unresolved = sorted(assembler.unresolved, key=lambda entry: (entry.resource, entry.attribute))
    assembly = RoleAssembly(roles=models, unresolved=tuple(unresolved))

    facts: dict[str, dict[str, FactValue]] = {}
    unbound = _unbound(assembly, graph)
    # The limits of the evaluator that working out the facts ran into: by role, and by
    # the resource that holds the document a question was about
    limited: dict[str, _Met] = {}
    for model in models:
        met: _Met = []
        facts[model.address] = _role_facts(model, assembly, graph, unbound, met)
        if met:
            limited[model.address] = met
    for node in assembler.nodes:
        holder = assembler.shape.holders.get(node.resource_type)
        inline_role = node.resource_type == _ROLE
        if holder is None and not inline_role:
            continue
        held = [policy for policy in assembler.held.get(node.id, ()) if policy.holder == node.id]
        complete = node.id not in assembler.incomplete
        if inline_role and not held and complete:
            continue  # a role without inline policies holds no identity policy document
        met = []
        facts.setdefault(node.id, {})[ALL_ACTIONS_FACT] = _all_actions(
            held, complete=complete, met=met
        )
        if met:
            limited.setdefault(node.id, []).extend(met)
    if limited:
        models = tuple(_limited(model, limited) for model in models)
        assembly = RoleAssembly(roles=models, unresolved=assembly.unresolved)
    return Assembled(assembly, facts)


def _limited(role: RoleModel, limited: Mapping[str, _Met]) -> RoleModel:
    """``role`` with the gap that says a question about it met a limit of the evaluator.

    ``limited`` holds the limits that were met, by the address of the role that was
    asked about and of the resource that holds a document that was. A role is not
    evaluable in full when a question about itself, or about a document that applies
    to it, could not be answered: the facts that rest on it are unknown, and so is
    what the role reaches through it. A role that already says that a limit of the
    evaluator was met says it once.
    """
    met = list(limited.get(role.address, ()))
    for policy in role.identity:
        if policy.holder != role.address:
            met.extend(limited.get(policy.holder, ()))
    if not met or NotEvaluableReason.EVALUATION_LIMIT in role.reasons():
        return role
    gap = NotEvaluable(
        role.address,
        NotEvaluableKind.ROLE,
        NotEvaluableReason.EVALUATION_LIMIT,
        f"a question about the policies of the role was not answered: {sorted(met)[0]}",
    )
    gaps = sorted({*role.not_evaluable, gap}, key=lambda entry: (entry.reason.value, entry.detail))
    return replace(role, not_evaluable=tuple(gaps))

"""Role assembly: every policy that applies to each IAM role of a resource graph.

``assemble`` is the graph-level pass behind ``threatcode.iam.roles.assemble_roles``,
which states the contract. It reads the roles, the policy resources, the attachments
and the resources that run as a role, in the shape of the dialect the graph was parsed
from, and returns the ``RoleAssembly`` together with the derived facts the pass writes
on IAM nodes (``facts``).

How the two dialects name things is in the tables below. Four readings of the input
are decisions of this module. Each is sound in the direction that matters (nothing is
reported as not attached because it could not be read) except where it says otherwise:
the second and the fourth each name the one case they give up, and why:

- A reference to a role by text is the role whose name is that text. In a plan a name
  that is a constant in the configuration is known text in the planned values, so this
  is how ``role = aws_iam_role.agent.name`` usually arrives. A literal ARN is the role
  only for certain when the plan states the same ARN for the role, or when the
  configuration records that the expression reads the role; otherwise the account in
  the ARN is taken to be the one deployed to, which is an assumption.
- In a plan that creates an ``aws_iam_role``, ``inline_policy`` and
  ``managed_policy_arns`` that are unknown with no expression behind them are not set
  by the role: the provider computes both when the configuration leaves them out, and
  then manages neither ("If this attribute is not configured, Terraform will ignore
  policy attachments to this resource", hashicorp/aws 6.73.0, ``iam_role``). Every
  plan that creates a role without them looks like this.

  A ``dynamic "inline_policy"`` block whose ``for_each`` is not known at plan time
  leaves the same two marks, because a plan does not record a ``dynamic`` block at
  all. Where the input tells the two apart, the role holds one opaque policy for the
  blocks and is not evaluated in full: in a raw ``.tf`` file, which shows the block;
  where blocks are written out beside the generated ones, so that the configuration
  assigns the argument; and for a role that exists already (the plan states its ARN),
  whose inline policies a provider that is not handed any plans as the ones the role
  has, so that an unknown list is one a block sets when the plan is applied. One case
  is left, and is read as "not set": a plan that creates the role and holds nothing
  but the generated blocks. It cannot be told from a role that sets no inline policy,
  and reading every such role as one that may hold unseen policies would leave no
  role of any plan evaluated in full.
- Attachments whose role cannot be resolved may be about any role. They reach every
  role as one opaque policy that stands for all of them, so that the cost stays linear
  in the size of the input however many there are. It caps what the other policies
  allow only when one of them cannot be read or holds a Deny.
- A role named by a value that is set outside the input (a parameter, an import) is the
  role of the input whose name is that very value, also where both build the name
  around the parameter (``Fn::Sub``), because equal references hold equal text. A
  value that is the name of no role of the input names a role the input does not
  create: that is how the interface defines it where a resource says which role it
  runs as, and it is read the same way where a policy is attached by name, since a
  template names its own roles by reference. One thing is kept from the stricter
  reading, because it is the one that could make a finding wrong: a policy that is
  attached that way and that holds a Deny, or that cannot be read, may take away what
  another policy allows if the name that is typed in is that of a role of the input
  after all. Such a policy still reaches every role, as an attachment that cannot be
  resolved does. A policy that only allows adds nothing that is reported for certain,
  and is left with the role outside the input that it names.

What the input holds beyond the graph (``InfraGraph.gaps``) can apply to any role of it.
A transform, a macro or ``Fn::ForEach`` generates resources when the template is
processed, and a module that is nested too deeply is not read; each such resource can be
a policy or an attachment that names a role of the input. Every role then holds one
opaque policy that stands for them, which may allow and may deny anything, and says why
it is not evaluated in full: what a transform generates lies outside the input
(``REWRITTEN_BY_TRANSFORM``), a module that was not read is input that was not analyzed
(``RESOLUTION_TRUNCATED``). In an input collected from a deployed account, a read of
what IAM holds about a role that did not return its answer does the same for the role it
names, or for every role, with ``NOT_COLLECTED``, and leaves the facts that rest on the
role's own documents unknown.

A policy that cannot be read is filed under the reason of its part (``POLICY_OPAQUE``,
``TRUST_POLICY_OPAQUE``, ``BOUNDARY_OPAQUE``) when the input does not hold its text: a
value known only after apply, text built around references, a document a condition of
the template decides, one rebuilt from a data source. When the input holds the document
itself and it cannot be read, the input is there and was not analyzed: that is
``POLICY_UNREADABLE`` (``read_policy`` decides it, ``why_opaque`` files it). A policy
whose value a read of the account did not return (``UnknownReason.NOT_COLLECTED``) is
filed as ``NOT_COLLECTED`` with what was not collected (``opaque_gap``), so that such a
role has that reason and no second one that places its policies outside the input.

A resource that exists only under a condition (``InfraNode.existence``, the ``Condition``
of a CloudFormation resource) says what it says only while it is there. The policy such a
resource attaches to a role, and that such a resource runs as a role, are conditional,
with an assumption that names the condition. A role that is created under the very same
condition exists exactly when the resource does, so nothing is assumed for it. What a
role says about itself (its trust policy, its inline and managed policies, its boundary)
holds whenever the role exists, whatever its own condition.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from threatcode.agentcore import model as typed_model
from threatcode.agentcore import snapshots, tc_facts
from threatcode.agentcore.normalize import KIND_FACT, TC_KEY, UNKNOWN, FactValue
from threatcode.iam import documents
from threatcode.iam.evaluate import (
    AnonymousCaller,
    Binding,
    Certainty,
    Premises,
    ServiceCaller,
    TrustDecision,
    grants,
    trust,
)
from threatcode.iam.match import MatchLimitError, action_covers, arn_covers
from threatcode.iam.policy import (
    MAX_PATTERN_LENGTH,
    MAX_POLICIES,
    Effect,
    Known,
    OpaquePolicy,
    Policy,
    PolicyDocument,
    PolicyValue,
    Principal,
    PrincipalKind,
    Segment,
    Statement,
    Unresolved,
    load_policy,
)
from threatcode.iam.roles import (
    ALL_ACTIONS_FACT,
    OPEN_TRUST_FACT,
    PARTITION_REFERENCE,
    AttributePath,
    BoundResource,
    ConvertedValue,
    RoleAssembly,
    RoleModel,
    RolePolicy,
    UnresolvedRole,
    ValuePosition,
    deployment_partition,
    node_arn,
    policy_label,
    policy_value,
    role_policy,
)
from threatcode.iam.supplied import (
    SuppliedPolicies,
    SuppliedPolicy,
    SuppliedPolicyError,
    account_of,
)
from threatcode.ir import policy_documents as ir_documents
from threatcode.ir import resolved as ir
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
    "PASS_FACTS",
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
# Every fact this pass writes. No other writer gives a node a fact of one of these names
PASS_FACTS: Final = frozenset({*ROLE_FACTS, ALL_ACTIONS_FACT, OPEN_TRUST_FACT})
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
    names none (a managed policy of a plan, a user). ``name`` is the path of the name
    under which the document becomes an inline policy of the role, where the role of
    the same dialect may list that policy itself (see ``_Shape.block_name``).
    """

    document: str = ""
    inline: str = ""
    block_document: str = ""
    roles: str = ""
    # Can be attached to a role by its ARN: a managed policy
    by_arn: bool = False
    name: str = ""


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
    # The name of a managed policy resource: a key for one of these is refused
    managed_name: str = ""
    # The key of the name in each inline block of a role, where the blocks of a role
    # may repeat what a policy resource states: in a plan, the provider reads every
    # inline policy of a role that exists into ``inline_policy`` when the configuration
    # does not set the argument, also the ones an ``aws_iam_role_policy`` puts there.
    # A role holds one inline policy of a name, so a block with the name of such a
    # resource is that policy, and is read once: from the resource, where the plan
    # states what is deployed. The block holds what the last refresh found.
    block_name: str = ""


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
    managed_name="ManagedPolicyName",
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
            "aws_iam_role_policy": _Holder(document="policy", roles="role", name="name"),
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
    block_name="name",
    managed_name="name",
)
_SHAPES: Final = {Dialect.TEMPLATE: _TEMPLATE, Dialect.PLAN: _PLAN}

# Why a plan value is unknown when the provider computes it and no expression sets it
_NOT_SET_BY_THE_ROLE: Final = frozenset({ir.UnknownReason.COMPUTED})
# Why the inline policies of a role that exists already are not known in a plan
_SET_ON_APPLY: Final = (
    "the plan does not show them although the role exists already, so they are set when "
    "the plan is applied: a dynamic block generates them"
)

# The pseudo parameter that stands for the partition of the deployment, and how the ARN
# of a managed policy starts when the input writes it with that parameter and does not
# settle which partition it is (``str`` of the converted value)
_PARTITION_PARAMETER: Final = "AWS::Partition"
_OPEN_PARTITION_ARN: Final = f"arn:<{PARTITION_REFERENCE}>:"
_ANY_PARTITION_ARN: Final = "arn:aws:"


def _in_a_partition(arn: str) -> str:
    """A managed policy ARN as the index of AWS managed policies takes it.

    The index is by the name of the policy and holds whatever the partition is. An ARN
    whose partition the input writes as the pseudo parameter, without settling which
    partition that is, is therefore looked up as the same ARN in a partition that is
    written out.
    """
    if arn.startswith(_OPEN_PARTITION_ARN):
        return _ANY_PARTITION_ARN + arn[len(_OPEN_PARTITION_ARN) :]
    return arn


def _managed_lookup(arn: str) -> snapshots.ManagedPolicyLookup:
    """Look up a managed policy by its ARN as a role model writes it."""
    return snapshots.managed_policy(_in_a_partition(arn))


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
    ``text`` is the value as text, for a report. ``assumptions`` are what a name that
    is ``outside`` rests on (each link carries its own): that a condition of the
    template chooses it. ``why`` says, where it can, why a value that names nothing is
    not known. ``supplied`` is the document the user supplied for a managed policy the
    value names and the input does not define (``threatcode.iam.supplied``).
    """

    links: tuple[_Link, ...] = ()
    outside: bool = False
    by_parameter: bool = False
    candidates: tuple[str, ...] = ()
    anything: bool = True
    text: str = ""
    assumptions: tuple[PathAssumption, ...] = ()
    why: str = ""
    supplied: SuppliedPolicy | None = None


def _assume(kind: AssumptionKind, subject: str, text: str) -> PathAssumption:
    return PathAssumption(kind, subject, text)


def _weakened(named: _Named, assumption: PathAssumption) -> _Named:
    """``named`` as one option of a choice: every link, and a name outside the input, holds
    under the assumption too."""
    links = tuple(
        _Link(link.address, tuple(dict.fromkeys((*link.assumptions, assumption))))
        for link in named.links
    )
    outside = tuple(dict.fromkeys((*named.assumptions, assumption)))
    return replace(named, links=links, assumptions=outside)


def _for_certain(named: _Named, always: frozenset[str]) -> _Named:
    """``named`` with no condition on it when it is an ARN outside the input that every way
    the conditions of the template can fall names (``_Assembler._in_every_way``)."""
    if named.outside and named.assumptions and named.text in always:
        return replace(named, assumptions=())
    return named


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
        # Roles whose name the input does not state as text, by the name as a value:
        # a parameter, or text built around parameters, pseudo parameters and
        # attributes of nodes. Two values that are equal and whose every part is
        # written out or carries a reference hold the same text (threatcode.iam.roles,
        # "Reference names"), so a value that equals such a name names that role.
        self.role_name_values: dict[PolicyValue, list[str]] = {}
        for role in self.roles:
            name = role.attribute((self.shape.name,))
            if isinstance(name, ir.Scalar) and name.text is None:
                converted = policy_value(name, graph, ValuePosition.OTHER)
                if _one_text(converted):
                    self.role_name_values.setdefault(converted.value, []).append(role.id)
        self.role_arns = self._index(self.roles, "arn") if self.dialect is Dialect.PLAN else {}
        managed = [
            node
            for node in self.nodes
            if (holder := self.shape.holders.get(node.resource_type)) is not None and holder.by_arn
        ]
        self.managed_addresses = frozenset(node.id for node in managed)
        self.managed_arns = self._index(managed, "arn") if self.dialect is Dialect.PLAN else {}
        # The documents the user supplied for managed policies the input only names, the
        # names of those the input defines, and by key the account of each ARN a key
        # matched as the input writes it (empty for the account of the deployment)
        self.supplied: SuppliedPolicies = graph.supplied_policies
        self.defined_policy_names = frozenset(self._index(managed, self.shape.managed_name))
        self.supplied_matched: dict[str, set[str]] = {}
        # What the pass collects, by role address
        self.identity: dict[str, dict[str, RolePolicy]] = {a: {} for a in self.role_addresses}
        self.gaps: dict[str, dict[NotEvaluable, None]] = {a: {} for a in self.role_addresses}
        self.vendored: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        self.allow_only: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        self.capping: dict[str, set[str]] = {a: set() for a in self.role_addresses}
        # RoleModel.managed_ways, by role address, where a condition decides the list
        self.managed_ways: dict[str, tuple[frozenset[str], ...]] = {}
        self.bound: dict[str, list[BoundResource]] = {a: [] for a in self.role_addresses}
        self.unresolved: list[UnresolvedRole] = []
        # Policies that may be attached to any role: (label, the policy as read, why)
        self.stray: list[tuple[str, RolePolicy | None, str]] = []
        # Every document a holder holds, by holder address, for the wildcard fact
        self.held: dict[str, list[RolePolicy]] = {}
        # Holders that may hold documents the input does not show
        self.incomplete: set[str] = set()
        # By role address, the names of the inline policies that a policy resource puts
        # on the role for certain; see _Shape.block_name
        self.inline_names: dict[str, set[str]] = {}
        self._policies: dict[tuple[str, AttributePath], RolePolicy] = {}

    @functools.cached_property
    def partition(self) -> str | None:
        """The partition the input is deployed to; None when the input does not settle it.

        Worked out when a value first needs it: it reads every property of the graph.
        """
        return deployment_partition(self.graph)

    def _same_name(self, converted: ConvertedValue, *, policy: bool) -> list[str]:
        """The roles whose name is this very value: the same text, whatever it is."""
        if policy or not _one_text(converted):
            return []
        return self.role_name_values.get(converted.value, [])

    @staticmethod
    def _index(nodes: Iterable[InfraNode], attribute: str) -> dict[str, list[str]]:
        """Nodes by the text of one of their attributes, where the input states it.

        Blank text, empty or white space alone, is no name or ARN: equal blank text says
        nothing about which node is meant, so it keys nothing (as in
        ``threatcode.agentcore.normalize``). Other text keys as it is written, padding
        and all: a name with white space around it is not the name without.
        """
        found: dict[str, list[str]] = {}
        for node in nodes:
            value = node.attribute((attribute,))
            text = value.text if isinstance(value, ir.Scalar) else None
            if text is not None and text.strip():
                found.setdefault(text, []).append(node.id)
        return found

    # -- reading ---------------------------------------------------------------------------

    def policy(self, node: InfraNode, path: AttributePath) -> RolePolicy:
        """The policy at ``path`` of ``node``, read once however often it is attached."""
        key = (node.id, path)
        found = self._policies.get(key)
        if found is None:
            found = self._policies[key] = read_policy(node, path, self.graph)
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
            self.opaque_gap(role, policy, NotEvaluableReason.POLICY_OPAQUE)

    def opaque_gap(self, role: str, policy: RolePolicy, otherwise: NotEvaluableReason) -> None:
        """File the gap an opaque policy of ``role`` leaves, under the reason of its part.

        A policy whose value a read of the account did not return (an unknown part of it
        has the reason ``UnknownReason.NOT_COLLECTED``) is filed as not collected, with
        the label and what was not collected (``RolePolicy.not_collected``): the role has
        that reason, never a second one that says the policy lies outside the input.
        ``why_opaque`` decides the reason in every case.
        """
        if not isinstance(policy.document, OpaquePolicy):
            return
        detail = policy.not_collected or policy.document.reason
        self.gap(role, why_opaque(policy, otherwise), f"{policy.label}: {detail}")

    def not_collected(self, holder: str, path: AttributePath) -> str:
        """What was not collected of the value at ``path`` of the node ``holder``, as the
        collector says it; empty for a value that is not one a read did not return."""
        node = self.graph.get_node(holder) if holder and path else None
        return not_collected_detail(node.attribute(path)) if node is not None else ""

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
            if policy and not named.links and self.supplied:
                named = self._with_supplied(member.value, named)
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

    def _with_supplied(self, value: ir.Scalar, named: _Named) -> _Named:
        """``named`` with the document the user supplied for it, where a key matches.

        Only for a managed policy ARN that names no policy of the input: one the input
        defines is read from the input, and a key with the name of such a policy is
        refused, because it would stand beside the document the input holds.
        """
        entry = self.supplied.match(value)
        if entry is None:
            return named
        if entry.key.name in self.defined_policy_names:
            raise SuppliedPolicyError(
                f"the key {entry.key.text}: the input defines a managed policy named "
                f"{entry.key.name}; its document is read from the input"
            )
        self.supplied_matched.setdefault(entry.key.text, set()).add(account_of(value))
        return replace(named, outside=True, supplied=entry, text=named.text or str(value))

    @staticmethod
    def _supplied_policy(
        label: str, entry: SuppliedPolicy, holder: str = "", attribute: AttributePath = ()
    ) -> RolePolicy:
        """The supplied document as a policy of a role, under ``label``.

        ``holder`` and ``attribute`` say where the role names it, for a boundary; an
        attached managed policy is labelled by its ARN and has neither, as an AWS
        managed policy attached by ARN has none.
        """
        document = replace(entry.document, source=label)
        return RolePolicy(
            label,
            PolicyProvenance.SUPPLIED,
            document,
            holder,
            attribute,
            supplied_from=entry.source,
        )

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
        if known is None and policy:
            known = self._with_the_partition(value)
        if known is not None:
            return self._text(node, path, known, policy=policy, by_arn=by_arn)
        segments = value.segments
        single = segments[0] if len(segments) == 1 else None
        scope = ir.node_scope(value) if single is not None else None
        if isinstance(single, ir.NodeAttribute) and single.address in targets:
            return _Named((_Link(single.address, converted.assumptions),), text=text)
        if scope is not None and scope.reference.address in targets:
            return _Named((_Link(scope.reference.address, converted.assumptions),), text=text)
        same = self._same_name(converted, policy=policy)
        if same:
            # The name of the role is this very value: the same text
            return self._same_text(node, path, same, text, "name")
        if single is None:
            return self._composed(node, path, value, converted.value, policy=policy)
        if isinstance(single, ir.NodeAttribute) or scope is not None:
            return _Named(text=text, anything=True)
        if isinstance(single, ir.Unknown):
            if single.reason in (ir.UnknownReason.PARAMETER, ir.UnknownReason.IMPORT_VALUE):
                return _Named(outside=True, by_parameter=True, text=text)
            found = self._candidates(single.reads, targets, text)
            return replace(found, why=single.explanation) if not found.links else found
        return _Named(text=text)

    def _with_the_partition(self, value: ir.Scalar) -> str | None:
        """The ARN a value writes out but for the partition of the deployment; else None.

        ``arn:${AWS::Partition}:iam::aws:policy/...`` is how the CDK (with ``Fn::Join``)
        and SAM (with ``Fn::Sub``) write the ARN of an AWS managed policy. The partition
        is the one the input is deployed to (``roles.deployment_partition``), so the
        value is the ARN as text with that partition. Where the input does not settle
        the partition the parameter stays in the text as ``str`` of the converted value
        writes it: the policy is the AWS managed policy of that name whichever partition
        it is, so it is still looked up (``_in_a_partition``).

        Only a value in which nothing else is left open is read this way: text, and the
        partition parameter once, exactly where an ARN names its partition.
        """
        texts: list[str] = []
        partition_at: int | None = None
        for segment in value.segments:
            if isinstance(segment, ir.Literal):
                texts.append(segment.text)
            elif (
                isinstance(segment, ir.PseudoParameter)
                and segment.name == _PARTITION_PARAMETER
                and partition_at is None
            ):
                partition_at = len(texts)
                texts.append("")
            else:
                return None
        if partition_at is None:
            return None
        before, after = "".join(texts[:partition_at]), "".join(texts[partition_at:])
        if before != "arn:" or not after.startswith(":"):
            return None
        if self.partition is None:
            return _OPEN_PARTITION_ARN + after[1:]
        return f"arn:{self.partition}{after}"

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
        self,
        node: InfraNode,
        path: AttributePath,
        value: ir.Scalar,
        converted: PolicyValue,
        *,
        policy: bool,
    ) -> _Named:
        """Text built around references, as ``Fn::Sub`` builds an ARN around a name."""
        text = str(converted)
        references = [s for s in value.segments if isinstance(s, ir.NodeAttribute)]
        plain = all(
            isinstance(s, (ir.Literal, ir.PseudoParameter, ir.NodeAttribute))
            for s in value.segments
        )
        name = None if policy else _role_name(converted)
        if name is not None:
            # The ARN of a role, put together around its name
            if name.text is not None:
                matches = self.role_names.get(name.text, [])
            else:
                matches = self.role_name_values.get(name, [])
            if matches:
                assumption = _assume(
                    AssumptionKind.REFERENCE_VALUE,
                    policy_label(node.id, path),
                    f"The ARN at {ir.format_path(path)} of {node.id} names a role called "
                    f"{name}; its account is taken to be the one the input is deployed to.",
                )
                return _Named(
                    tuple(_Link(address, (assumption,)) for address in matches), text=text
                )
            if plain and not references and name.text is not None:
                # Pseudo parameters and a name written out, which no role of the input has
                return _Named(outside=True, text=text)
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
        name = _stated_text(node.attribute((holder.name,))) if holder.name else ""
        for named in self.named(node, roles_path, node.attribute(roles_path)):
            self._apply(named, policy, f"{node.id} names a role at {holder.roles}")
            for link in named.links:
                if name and not link.assumptions:
                    self.inline_names.setdefault(link.address, set()).add(name)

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
        if named.by_parameter and _holds_no_deny(policy):
            # A name that is set outside the input and that no role of the input has:
            # a role the input does not create; see the module docstring
            return
        self.stray.append((policy.label, policy, f"{what} that cannot be resolved ({named.text})"))

    def _blocks(self, node: InfraNode, inline: str, key: str) -> list[RolePolicy]:
        """The documents of a list of inline policy blocks; marks the holder if open."""
        value = node.attribute((inline,))
        if value is None:
            return []
        if isinstance(value, ir.Scalar) and self._not_set_by_the_role(node, value):
            return []
        if not isinstance(value, ir.ListValue):
            self.incomplete.add(node.id)
            reason = documents.unknown_reason(value)
            if isinstance(value, ir.Scalar) and self._left_to_the_provider(value):
                reason = _SET_ON_APPLY
            return [self._unread(node, (inline,), reason)]
        found: list[RolePolicy] = []
        # The inline policies of the role that a policy resource states; see _Shape.block_name
        stated = self.inline_names.get(node.id) if self.shape.block_name else None
        for index in range(len(value.items)):
            if (
                stated
                and _stated_text(node.attribute((inline, index, self.shape.block_name))) in stated
            ):
                continue
            path: AttributePath = (inline, index, key)
            if node.attribute_state(path) is not ir.ValueState.ABSENT:
                found.append(self.policy(node, path))
        if value.rest is not None:
            self.incomplete.add(node.id)
            found.append(self._unread(node, (inline,), documents.unknown_reason(value.rest)))
        return found

    def _left_to_the_provider(self, value: ir.Scalar) -> bool:
        """A plan value that is unknown and that no expression of the configuration sets."""
        if self.dialect is not Dialect.PLAN or len(value.segments) != 1:
            return False
        segment = value.segments[0]
        return (
            isinstance(segment, ir.Unknown)
            and segment.reason in _NOT_SET_BY_THE_ROLE
            and not segment.reads
        )

    def _not_set_by_the_role(self, role: InfraNode, value: ir.Scalar) -> bool:
        """A plan value the provider computes because the configuration leaves it out.

        That is how a role the plan creates looks when it sets neither list. A role
        that exists already has both in the state, and a provider that is handed none
        plans the ones the role has: there an unknown list is one that is set when the
        plan is applied (see the module docstring), so it is not read as "not set".
        """
        return self._left_to_the_provider(value) and not node_arn(role).is_known

    def _unread(self, node: InfraNode, path: AttributePath, reason: str) -> RolePolicy:
        """An opaque policy for policies of ``node`` that the input does not show."""
        label = policy_label(node.id, path)
        why = reason or "the input does not show what is set here"
        return RolePolicy(
            label,
            PolicyProvenance.OPAQUE,
            OpaquePolicy(why, label),
            node.id,
            path,
            not_collected=self.not_collected(node.id, path),
        )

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
        if value is None or (
            isinstance(value, ir.Scalar) and self._not_set_by_the_role(role, value)
        ):
            return
        ways = self._ways_of_the_list(value)
        if ways:
            self.managed_ways[role.id] = ways
        always = frozenset.intersection(*ways) if ways else frozenset()
        if isinstance(value, ir.ListValue):
            for index, item in enumerate(value.items):
                for named in self.named(role, (*path, index), item, policy=True):
                    named = _for_certain(named, always)
                    self._managed_policy(role.id, role, (*path, index), named)
            if value.rest is not None:
                self._more_managed(role, path, documents.unknown_reason(value.rest))
            return
        if isinstance(value, ir.Choice) and all(
            option is None or (isinstance(option, ir.ListValue) and option.rest is None)
            for option in value.options
        ):
            # A condition chooses between lists that are known in full: each member is
            # attached under that condition, unless every list holds it
            for named in self.named(role, path, value, policy=True):
                self._managed_policy(role.id, role, path, _for_certain(named, always))
            return
        # The list as a whole is not known: what it reads is attached, and it may hold more
        for named in self.named(role, path, value, policy=True):
            if named.links:
                self._managed_policy(role.id, role, path, named)
        self._more_managed(role, path, documents.unknown_reason(value))

    def _ways_of_the_list(self, value: ir.Value) -> tuple[frozenset[str], ...]:
        """``RoleModel.managed_ways`` of a list of managed policy ARNs.

        A condition of the template may choose a member of the list or the list as a
        whole (``documents.ways_of``); an ARN that every way holds is attached for
        certain. Empty when no condition decides anything in the list, or when the ways
        are too many to list.
        """
        if not documents.holds_choice(value):
            return ()
        ways = documents.ways_of(value)
        if ways is None:
            return ()
        found = (
            frozenset(
                text
                for member in ir.elements(way)
                if isinstance(member.value, ir.Scalar)
                and (text := self._arn_text(member.value)) is not None
            )
            for way in ways
        )
        return tuple(sorted(set(found), key=sorted))

    def _arn_text(self, value: ir.Scalar) -> str | None:
        """A managed policy ARN as known text, as ``_scalar`` reads it; else None."""
        known = value.text
        return known if known is not None else self._with_the_partition(value)

    def _more_managed(self, role: InfraNode, path: AttributePath, reason: str) -> None:
        policy = self._unread(role, path, reason or "the list is not known in full")
        self.identity[role.id][policy.label] = policy
        self.capping[role.id].add(policy.label)
        self.opaque_gap(role.id, policy, NotEvaluableReason.MANAGED_POLICY_UNKNOWN)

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
        if named.supplied is not None:
            # A customer managed policy the input only names, with the document supplied
            resting = tuple(dict.fromkeys((*named.assumptions, *assumptions)))
            self.attach(role, self._supplied_policy(named.text, named.supplied), resting)
            return
        if named.outside and named.text.startswith("arn:"):
            resting = tuple(dict.fromkeys((*named.assumptions, *assumptions)))
            self._aws_managed(role, named.text, resting)
            return
        # Not known text, or text that is no ARN: nothing can be said about it
        label = policy_label(holder.id, path)
        if named.why:
            reason = f"the ARN of the managed policy is not known: {named.why}"
        else:
            reason = f"the managed policy is named by {named.text or 'a value'} that is not known"
        unread = RolePolicy(
            label,
            PolicyProvenance.OPAQUE,
            OpaquePolicy(reason, label),
            holder.id,
            path,
            not_collected=self.not_collected(holder.id, path),
        )
        self.identity[role][label] = unread
        self.capping[role].add(named.text or label)
        self.opaque_gap(role, unread, NotEvaluableReason.MANAGED_POLICY_UNKNOWN)

    def _aws_managed(self, role: str, arn: str, assumptions: Sequence[PathAssumption] = ()) -> None:
        """File a managed policy ARN that is known text; see ``RoleModel``."""
        found = _managed_lookup(arn)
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
        if found.status is snapshots.ManagedPolicyStatus.INDEXED and found.has_deny:
            reason = f"the AWS managed policy {found.name} is not vendored and holds a Deny"
        elif found.status is snapshots.ManagedPolicyStatus.INDEXED:
            # Only an entry that says "no Deny" is allow-only: one that does not say
            # may hold one
            reason = (
                f"the AWS managed policy {found.name} is not vendored, and the index does "
                "not say whether it holds a Deny"
            )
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
        rest = policies.rest if isinstance(policies, ir.ListValue) else None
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
                    # The role is what cannot be resolved: the label names where it is set
                    self.stray.append(
                        (
                            policy_label(node.id, roles_path),
                            None,
                            f"{node.id} attaches a policy to a role that cannot be resolved "
                            f"({role.text})",
                        )
                    )
                    continue
            for address, assumptions in targets:
                for named in members:
                    self._managed_policy(address, node, policies_path, named, assumptions)
                if rest is not None:
                    self._more_attached(address, node, policies_path, rest)

    def _more_attached(
        self, role: str, node: InfraNode, path: AttributePath, rest: ir.Scalar
    ) -> None:
        """What a list of policies may hold past its items (``rest``), as one policy.

        It is not collected when a read of the account did not return the rest.
        """
        label = policy_label(node.id, path)
        reason = "the list of policies may hold more than the input shows"
        more = RolePolicy(
            label,
            PolicyProvenance.OPAQUE,
            OpaquePolicy(reason, label),
            node.id,
            path,
            not_collected=not_collected_detail(rest),
        )
        self.identity[role][label] = more
        self.capping[role].add(label)
        self.opaque_gap(role, more, NotEvaluableReason.MANAGED_POLICY_UNKNOWN)

    def _strays(self) -> None:
        """Give every role the one policy that stands for what may be attached to any."""
        if not self.stray or not self.roles:
            return
        harmless = all(_holds_no_deny(policy) for _, policy, _ in self.stray)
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
        # By role address, what a read of the account did not return about the role
        uncollected: dict[str, list[str]] = {}
        for gap in self.graph.gaps:
            reason = _UNSEEN.get(gap.reason)
            if reason is None:
                continue
            if gap.not_collected is not None:
                about = gap.not_collected
                for role in self.roles:
                    if not about.subject or about.subject == role.id:
                        uncollected.setdefault(role.id, []).append(about.detail)
                continue
            by_reason.setdefault(reason, []).append(gap.detail or gap.reason.value)
        for address, details in sorted(uncollected.items()):
            self._uncollected(address, sorted(set(details)))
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

    def _uncollected(self, role: str, details: Sequence[str]) -> None:
        """A role whose policies a read of the account did not return; see ``_UNSEEN``.

        It holds one policy that stands for what the read would have returned and that
        may allow and may deny anything, and its own documents are not all known: the
        facts that rest on them are unknown. It says, for each read, why it is not
        evaluated in full.
        """
        label = policy_label(role, (_NOT_COLLECTED_LABEL,))
        reason = "; ".join(details)
        self.identity[role][label] = RolePolicy(
            label, PolicyProvenance.OPAQUE, OpaquePolicy(reason, label), not_collected=reason
        )
        self.incomplete.add(role)
        for detail in details:
            self.gap(role, NotEvaluableReason.NOT_COLLECTED, detail)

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
            # A value a read of the account did not return is said as such, never as
            # the placeholder of an unknown value, and is filed as not collected: the
            # input holds the resource, and collecting it again closes the gap
            missing = self.not_collected(node.id, path)
            if missing:
                reason = NotEvaluableReason.NOT_COLLECTED
            elif named.outside:
                reason = NotEvaluableReason.ROLE_NOT_IN_INPUT
            else:
                reason = NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
            text = f"a value that was not collected ({missing})" if missing else named.text
            self.unresolved.append(UnresolvedRole(node.id, path, reason, text, named.candidates))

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
            trust_policy = read_policy(role, trust_path, self.graph)
        self.opaque_gap(role.id, trust_policy, NotEvaluableReason.TRUST_POLICY_OPAQUE)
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
            managed_ways=self.managed_ways.get(role.id, ()),
            bound=tuple(bound),
            not_evaluable=tuple(gaps),
        )

    def _boundary(self, role: InfraNode) -> RolePolicy | None:
        """The permissions boundary of a role, under the role's own label; None if unset."""
        path: AttributePath = (self.shape.boundary,)
        value = role.attribute(path)
        if value is None or (isinstance(value, ir.Scalar) and value.text == ""):
            # Empty text is how a provider states a boundary that is not set
            return None
        label = policy_label(role.id, path)
        missing = not_collected_detail(value)
        if missing:
            # A read of the account did not return it: say so, of the role by its address
            reason = f"the permissions boundary of {role.id} is not known: {missing}"
            self.gap(role.id, NotEvaluableReason.NOT_COLLECTED, f"{label}: {missing}")
            unread = OpaquePolicy(reason, label)
            return RolePolicy(
                label, PolicyProvenance.OPAQUE, unread, role.id, path, not_collected=missing
            )
        found = self.named(role, path, value, policy=True)
        reason = "the permissions boundary cannot be resolved to one policy"
        why = NotEvaluableReason.BOUNDARY_OPAQUE
        over_limit = stated = False
        # What a read of the account did not return of the policy the boundary names
        missing = ""
        if len(found) == 1 and len(found[0].links) == 1:
            link = found[0].links[0]
            node = self.graph.get_node(link.address)
            shape = self.shape.holders.get(node.resource_type) if node is not None else None
            if node is not None and shape is not None and not self._cut_short(node):
                read = self.policy(node, (shape.document,))
                if isinstance(read.document, OpaquePolicy):
                    reason = f"{read.label}: {read.not_collected or read.document.reason}"
                    why = why_opaque(read, why)
                    over_limit, stated = read.document.over_limit, read.stated
                    missing = read.not_collected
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
        elif len(found) == 1 and found[0].supplied is not None:
            if not found[0].assumptions:
                return self._supplied_policy(
                    label, found[0].supplied, holder=role.id, attribute=path
                )
            reason = (
                f"the permissions boundary {found[0].text} rests on an assumption, so what "
                "it leaves out is not certain to be denied"
            )
        elif len(found) == 1 and found[0].outside and found[0].text.startswith("arn:"):
            managed = _managed_lookup(found[0].text)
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
        return RolePolicy(
            label,
            PolicyProvenance.OPAQUE,
            unread,
            role.id,
            path,
            stated=stated,
            not_collected=missing,
        )


def _holds_no_deny(policy: RolePolicy | None) -> bool:
    """Whether a policy was read and takes nothing away: it holds no Deny statement."""
    return (
        policy is not None
        and isinstance(policy.document, Policy)
        and all(statement.effect is not Effect.DENY for statement in policy.document.statements)
    )


def _one_text(converted: ConvertedValue) -> bool:
    """Whether a value is the same text wherever it stands, without an assumption.

    That holds when every part of it is written out or carries a reference: two parts
    with the same reference hold the same text. A part without one (what was looked up
    below a parameter) is a text of its own, and a value that was converted on an
    assumption (a Terraform computed read) is not known to be what it is taken to be.
    """
    parts = converted.value.segments
    return (
        bool(parts)
        and not converted.assumptions
        and all(isinstance(part, Known) or bool(part.ref) for part in parts)
    )


_ROLE_IN_ARN: Final = ":role/"


def _role_name(value: PolicyValue) -> PolicyValue | None:
    """The name of the role a value names when it is the ARN of a role; else None.

    The name is what follows ``:role/`` and the path of the role, if it has one. It is
    a value like the ARN it is taken from: text where the ARN writes the name out, and
    text and references where it builds the name around a parameter.
    """
    parts = value.segments
    first = parts[0] if parts else None
    if not isinstance(first, Known) or not first.text.startswith("arn:"):
        return None
    for index in range(len(parts) - 1, -1, -1):
        part = parts[index]
        if isinstance(part, Known) and _ROLE_IN_ARN in part.text:
            rest: list[Segment] = [Known(part.text.rsplit(_ROLE_IN_ARN, 1)[1]), *parts[index + 1 :]]
            break
    else:
        return None
    # What stands before the last slash is the path of the role
    for index in range(len(rest) - 1, -1, -1):
        part = rest[index]
        if isinstance(part, Known) and "/" in part.text:
            rest = [Known(part.text.rsplit("/", 1)[1]), *rest[index + 1 :]]
            break
    name = tuple(part for part in rest if not (isinstance(part, Known) and not part.text))
    return PolicyValue(name) if name else None


def _stated_text(value: ir.Value | None) -> str:
    """The text of a value the input states as text; empty when it does not."""
    return (value.text or "") if isinstance(value, ir.Scalar) else ""


def _kind(node: InfraNode) -> str:
    """The AgentCore kind a node carries as a derived fact; empty when it carries none."""
    properties: object = node.properties
    facts = properties.get(TC_KEY) if isinstance(properties, Mapping) else None
    kind = facts.get(KIND_FACT) if isinstance(facts, Mapping) else None
    return kind if isinstance(kind, str) else ""


# The gaps of a graph (``InfraGraph.gaps``) that say resources exist which the graph does
# not hold, each with the reason it gives a role. What a transform generates is outside
# the input: no scan of the template can read it. A module that was not read is input
# that is there and was not analyzed. A read of what IAM holds about a role that did
# not return its answer, in an input collected from a deployed account, is said of the
# role it names or of every role (``Gap.role_policies_not_collected``), each with the
# words of the read (``_uncollected``).
_UNSEEN: Final[Mapping[ir.GapReason, NotEvaluableReason]] = MappingProxyType(
    {
        ir.GapReason.TEMPLATE_REWRITTEN: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.SERVERLESS_GENERATED: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.FOR_EACH_GENERATED: NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
        ir.GapReason.MODULES_TOO_DEEP: NotEvaluableReason.RESOLUTION_TRUNCATED,
        ir.GapReason.POLICIES_NOT_COLLECTED: NotEvaluableReason.NOT_COLLECTED,
    }
)
# The label of the policy that stands for what a read of the account did not return
_NOT_COLLECTED_LABEL: Final = "policies the input does not show (not_collected)"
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


def not_collected_detail(value: ir.Value | None) -> str:
    """What was not collected of a value: the details of its unknown parts that have the
    reason ``UnknownReason.NOT_COLLECTED``, when it has any; else empty. Decided by the
    reasons of the parts, never by their words.

    A value of which any part was not collected is one that was not collected, whatever
    the reasons of its other unknown parts are (a budget of the resolver, a parameter):
    that is the reason that makes the scan incomplete, and a value is filed under one
    reason. The detail names only the parts that were not collected.

    This is the one rule of what a read of the account did not return: the role assembly
    files its gaps by it and ``threatcode.iam.roles.role_policy`` records it in
    ``RolePolicy.not_collected``.
    """
    missing = (
        part.detail or part.reason.explanation
        for part in _unknown_parts(value)
        if part.reason is ir.UnknownReason.NOT_COLLECTED
    )
    return "; ".join(dict.fromkeys(missing))


def _unknown_parts(value: ir.Value | None) -> Iterator[ir.Unknown]:
    if isinstance(value, ir.Scalar):
        yield from (part for part in value.segments if isinstance(part, ir.Unknown))
    elif isinstance(value, (ir.ListValue, ir.MapValue)):
        items = value.items if isinstance(value, ir.ListValue) else [v for _, v in value.entries]
        for item in items:
            yield from _unknown_parts(item)
        yield from _unknown_parts(value.rest)
    elif isinstance(value, ir.Choice):
        for option in value.options:
            yield from _unknown_parts(option)


def why_opaque(policy: RolePolicy, otherwise: NotEvaluableReason) -> NotEvaluableReason:
    """Why a policy that could not be read leaves its role not evaluable.

    A policy that a read of the account did not return (``RolePolicy.not_collected``)
    is looked at first: it is ``NOT_COLLECTED``, whatever the reason of its part is.
    A policy over a size cap of the evaluator is there in full and was not analyzed:
    that is a limit of the evaluation. A document the input holds itself and that
    cannot be read (``RolePolicy.stated``, which ``read_policy`` decides) is input that
    was not analyzed: ``POLICY_UNREADABLE``. Any other one is ``otherwise``, the reason
    of its part: what it says is not in the input. This is the one place that makes
    the choice; the access analysis asks it as well, for the entry it writes in place
    of the one filed here.
    """
    if policy.not_collected:
        return NotEvaluableReason.NOT_COLLECTED
    document = policy.document
    if isinstance(document, OpaquePolicy) and document.over_limit:
        return NotEvaluableReason.EVALUATION_LIMIT
    if policy.stated:
        return NotEvaluableReason.POLICY_UNREADABLE
    return otherwise


def read_policy(node: InfraNode, attribute: AttributePath, graph: InfraGraph) -> RolePolicy:
    """The policy at ``attribute`` of ``node``, with whether the input holds its document.

    It is read as ``threatcode.iam.roles.role_policy`` reads it. When it cannot be read
    and the input holds the document itself, ``RolePolicy.stated`` is True: text that
    is no JSON or no policy (``MALFORMED_POLICY``), or a document the input states that
    AWS refuses whatever the values the input leaves open turn out to be
    (``_refused_as_stated``). A document over a size cap of the evaluator has a reason
    of its own and is not marked, and so is one of which a part was not collected
    (``RolePolicy.not_collected``): what a read of the account did not return is the
    reason of such a document, also where what it states is refused as well. The
    decision is read from the kinds of document the resolver tells apart
    (``threatcode.ir.policy_documents``) and from the shape of the document, never from
    the words of a reason. Every policy the role assembly reads
    from a node is read here, and so is every resource policy the access analysis
    reads; an opaque policy that stands for what the input does not show is made
    elsewhere and is never marked.
    """
    policy = role_policy(node, attribute, graph)
    document = policy.document
    if (
        isinstance(document, OpaquePolicy)
        and not document.over_limit
        and not document.allow_only
        and not policy.not_collected
        and _stated(node.policy_document(attribute))
    ):
        return replace(policy, stated=True)
    return policy


def _stated(found: ir_documents.PolicyDocument | None) -> bool:
    """Whether the input holds a document itself, and AWS refuses it as it stands.

    True for text that is no policy document (``MALFORMED_POLICY``) and for a document
    the input states that is refused whatever its open values are
    (``_refused_as_stated``). For a choice between documents that holds when it holds
    for every one of them that is set. A document that was rebuilt from a data source
    is what is probably deployed and not what the input holds; an attribute that is not
    set states nothing.
    """
    options = found.options if isinstance(found, ir_documents.DocumentChoice) else (found,)
    stated = False
    for option in options:
        if option is None:
            continue
        if isinstance(option, ir_documents.OpaqueDocument):
            if option.reason is not ir.UnknownReason.MALFORMED_POLICY:
                return False
        elif isinstance(option, ir_documents.RenderedDocument):
            if not _refused_as_stated(option.document):
                return False
        else:
            return False
        stated = True
    return stated


# The elements of a document and of a statement that have to be known text for the
# refusal of a document to be the input's own: the parser does not take an open value
# in either ("Version is an unresolved value", "Effect is an unresolved value", in
# ``threatcode.iam.policy``), so there the refusal may be the open value's.
_KNOWN_FOR_A_REFUSAL: Final = frozenset({"Version", "Effect"})


def _refused_as_stated(document: ir.Value) -> bool:
    """Whether a rendered document that could not be read is refused for what it states.

    The document reaches the parser as a tree when nothing keeps it from being read so
    (``threatcode.iam.documents``): no list or mapping in it is open and no condition of
    the template chooses a part of it. A value the input leaves open (a parameter, an
    import, a value known after apply) is then handed to the parser as an open value,
    which it takes wherever a string or a list of strings belongs, and next to which it
    trusts no text that a value may complete (a ``${`` the value may close). So the
    refusal is of what the input states, whatever the open values turn out to be,
    unless an open value stands where the parser does not take one: as the ``Version``
    or an ``Effect``, or as a whole statement. A value that reads another resource of
    the same input is handed over the same way, and is judged alike.
    """
    stack: list[tuple[ir.Value | None, bool]] = [(document, False)]
    while stack:
        current, must_be_text = stack.pop()
        if current is None:
            continue
        if isinstance(current, ir.Scalar):
            if must_be_text and not all(
                isinstance(segment, ir.Literal) for segment in current.segments
            ):
                return False
        elif isinstance(current, ir.ListValue):
            if current.rest is not None:
                return False
            stack.extend((item, must_be_text) for item in current.items)
        elif isinstance(current, ir.MapValue):
            if current.rest is not None:
                return False
            top = current is document
            stack.extend(
                (child, key in _KNOWN_FOR_A_REFUSAL or (top and key == "Statement"))
                for key, child in current.entries
            )
        else:
            return False
    return True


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
    """``ALL_ACTIONS_FACT`` for the documents one resource holds; see ``roles``.

    True when one of them allows every action in each way the conditions of the
    template can fall, false when none does in any way, and unknown otherwise. The
    documents are separate policies, so the conditions inside one are taken to be
    independent of those inside another, also where one condition is named in both.
    """
    unknown = not complete
    try:
        for policy in policies:
            ways = policy.each_way()
            if ways is None:
                # Too many ways to list: a statement that is not marked is in each of them
                found = _allows_every_action(policy.document, marked_is_open=True)
            else:
                found = _in_every_way(_allows_every_action(way) for way in ways)
            if found is True:
                return True
            if found is not False:
                unknown = True
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    return UNKNOWN if unknown else False


def _allows_every_action(document: PolicyDocument, *, marked_is_open: bool = False) -> FactValue:
    """Whether an Allow statement of one document has the action ``*``; see ``roles``.

    ``marked_is_open`` reads a statement marked with ``assumed`` as one whose wildcard
    a condition of the template may leave out; without it a mark (a computed read, a
    recovered document) says nothing about the actions.
    """
    if isinstance(document, OpaquePolicy):
        return UNKNOWN
    unknown = False
    for statement in document.statements:
        if statement.effect is not Effect.ALLOW:
            continue
        everything = [action for action in statement.actions if action_covers(action, "*")]
        if statement.not_action:
            # Every action but the listed ones: nothing at all when one of them is
            # every action, and otherwise not judged here
            if not everything:
                unknown = True
            continue
        if everything and not (marked_is_open and statement.assumed):
            return True
        if everything or not all(action.is_known for action in statement.actions):
            # A wildcard that a condition of the template may leave out, or an action
            # that is not known and may be one
            unknown = True
    return UNKNOWN if unknown else False


def _in_every_way(values: Iterable[FactValue]) -> FactValue:
    """A fact over the ways the conditions of the template can fall.

    True or false when it is so in every way, unknown when it differs between them or
    is not known in one of them.
    """
    found = set(values)
    return found.pop() if len(found) == 1 else UNKNOWN


def _tri(value: bool | None) -> FactValue:
    return UNKNOWN if value is None else value


# The actions by which a role is assumed, each with the kinds of principal whose wildcard
# lets in everyone who can call it, beside "*" and {"AWS": "*"}, which let in everyone
# for each of the three. A federated identity assumes a role with one of the two
# federated actions ("Requesting temporary security credentials", IAM User Guide), and
# nothing AWS documents says that IAM refuses {"Federated": "*"}, so it is taken to let
# in every federated identity. A service assumes a role with sts:AssumeRole, but
# {"Service": "*"} lets nobody in: "The service principal in an IAM policy can't be
# "Service": "*"" ("AWS JSON policy elements: Principal", AWS service principals, IAM
# User Guide), so a trust policy that holds it names no service.
_ASSUME_ACTIONS: Final[tuple[tuple[str, frozenset[PrincipalKind]], ...]] = (
    ("sts:AssumeRole", frozenset()),
    ("sts:AssumeRoleWithWebIdentity", frozenset({PrincipalKind.FEDERATED})),
    ("sts:AssumeRoleWithSAML", frozenset({PrincipalKind.FEDERATED})),
)
_ANYONE: Final = "*"


def _may_be_anyone(value: PolicyValue) -> bool:
    """Whether the text of a principal is ``*``, or is not known and can be ``*``.

    It can be when nothing of it is written out but that wildcard, and every other part
    is text a person sets (a parameter, an import), which can be anything. A part that
    AWS generates or constrains (a pseudo parameter, the ARN of a node) is never a
    wildcard, and neither is text written around a parameter.
    """
    if value.text is not None:
        return value.text == _ANYONE
    written = "".join(part.text for part in value.segments if isinstance(part, Known))
    return written in ("", _ANYONE) and not any(
        isinstance(part, Unresolved) and part.literal for part in value.segments
    )


def _wildcards_as_anyone(
    document: PolicyDocument, kinds: frozenset[PrincipalKind]
) -> PolicyDocument:
    """``document`` with a wildcard principal of one of ``kinds`` written as anyone.

    The evaluator knows one principal that is everyone: ``"*"``, which is
    ``{"AWS": "*"}``. ``{"Federated": "*"}`` is everyone of its kind, which is everyone
    that a federated action lets in that way, so for that action it is asked about as
    the same thing (``_ASSUME_ACTIONS`` says which kinds count for which action). A
    principal of such a kind whose text is not known and may be that wildcard
    (``_may_be_anyone``) is asked about as an ``AWS`` principal that is not known,
    which the evaluator takes as one that may be ``"*"``. The statement is otherwise
    what it was: its effect, its actions and its conditions decide as before.
    """
    if not isinstance(document, Policy):
        return document

    def may_be_everyone(principal: Principal) -> bool:
        return principal.kind in kinds and _may_be_anyone(principal.value)

    statements: list[Statement] = []
    changed = False
    for statement in document.statements:
        principals = statement.principals
        if principals is not None and any(map(may_be_everyone, principals)):
            principals = tuple(
                Principal(PrincipalKind.AWS, principal.value)
                if may_be_everyone(principal)
                else principal
                for principal in principals
            )
            statement = replace(statement, principals=principals)
            changed = True
        statements.append(statement)
    return replace(document, statements=tuple(statements)) if changed else document


def _without_allow_conditions(document: PolicyDocument) -> PolicyDocument:
    """``document`` with the ``Condition`` of every Allow statement left out.

    What it then lets in is what its Allow statements name, whatever they ask of the
    request. A Deny keeps its conditions: without them it would take away more than
    the document does.
    """
    if not isinstance(document, Policy):
        return document
    statements = tuple(
        replace(statement, conditions=(), condition_unresolved=False)
        if statement.effect is Effect.ALLOW
        and (statement.conditions or statement.condition_unresolved)
        else statement
        for statement in document.statements
    )
    return replace(document, statements=statements)


def _open_trust(role: RoleModel, met: _Met) -> FactValue:
    """``OPEN_TRUST_FACT``: whether anyone can assume the role whatever the request.

    Worked out for the trust policy in each way the conditions of the template can
    fall (``_in_every_way``); where those are too many, for the one policy that says
    what may and what must hold over them, on which a statement under a condition lets
    nobody in for certain.
    """
    try:
        ways = role.trust.each_way()
        if ways is None:
            return _lets_anyone_in(role.trust.document)
        return _in_every_way(_lets_anyone_in(way) for way in ways)
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN


def _lets_anyone_in(document: PolicyDocument) -> FactValue:
    """Whether one trust policy lets anyone assume the role whatever the request.

    Asked once for each action that assumes a role, so that a trust policy written for
    web identity or SAML federation, or with a wildcard over the actions, is read like
    one written for ``sts:AssumeRole``. True when one answer is certain; false when the
    trust policy was read and every answer is that nobody is let in; unknown otherwise.
    """
    unknown = not isinstance(document, Policy)
    for action, kinds in _ASSUME_ACTIONS:
        asked = _wildcards_as_anyone(document, kinds)
        decision = trust(asked, AnonymousCaller(), action=action)
        if decision.certainty is Certainty.DEFINITE:
            return True
        if decision.certainty is not None:
            unknown = True
    return UNKNOWN if unknown else False


def _for_the_service(document: PolicyDocument, met: _Met) -> tuple[TrustDecision | None, bool]:
    """What a trust policy answers the AgentCore service, and whether it names it.

    The decision is None when the question met a limit of the evaluator, which then
    names nothing.
    """
    service = ServiceCaller(AGENTCORE_SERVICE_PRINCIPAL)
    named = (Certainty.DEFINITE, Certainty.CONDITIONAL)
    try:
        trusted = trust(document, service)
        names_service = trusted.certainty in named
        if trusted.certainty is Certainty.UNKNOWN:
            # A statement may name the service, or names it under a condition that is
            # not known. The second is a statement for the service all the same: asked
            # without the conditions of the Allow statements, it lets the service in
            bare = trust(_without_allow_conditions(document), service)
            names_service = bare.certainty in named
    except MatchLimitError as limit:
        met.append(str(limit))
        return None, False
    return trusted, names_service


def _source_pinned(
    role: RoleModel, trusted: TrustDecision | None, names_service: bool, met: _Met
) -> FactValue:
    """``trust_has_source_condition``: every statement for the service pins the source.

    Worked out for the trust policy in each way the conditions of the template can
    fall (``_in_every_way``), and for the one policy over them (``trusted``) where those
    are too many. A way in which the service is not let in says nothing either way.
    """
    ways = role.trust.each_way()
    if ways is None:
        return _tri(_pins(trusted, names_service))
    found: list[FactValue] = []
    for way in ways:
        decision, names = (
            (trusted, names_service) if way is role.trust.document else _for_the_service(way, met)
        )
        found.append(_tri(_pins(decision, names)))
    return _in_every_way(found)


def _pins(trusted: TrustDecision | None, names_service: bool) -> bool | None:
    """Whether every statement of one trust policy that lets the service in pins the source.

    A statement does when one of its clauses pins one of the two keys; it does not when
    every clause was read and none can; and it cannot be told when a clause may pin
    (``ConditionClause.restricts`` is None) or the conditions are not all known.
    """
    if trusted is None or not names_service:
        return None
    pinned: bool | None = True
    for grant in trusted.grants:
        pins = [clause.restricts(key) for clause in grant.conditions for key in _SOURCE_KEYS]
        if True in pins:
            continue
        if None not in pins and not grant.condition_unresolved:
            return False
        pinned = None
    return pinned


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
    unbound = _unbound(assembly, graph)
    return _role_facts(role, assembly, graph, unbound, [], _partition_of(graph))


def _role_facts(
    role: RoleModel,
    assembly: RoleAssembly,
    graph: InfraGraph,
    unbound: _Unbound,
    met: _Met,
    partition: Callable[[], str | None],
) -> dict[str, FactValue]:
    facts: dict[str, FactValue] = {OPEN_TRUST_FACT: _open_trust(role, met)}
    bindings = _agentcore_bindings(role, graph)
    undecided = unbound.may_be(role.address)
    trusted, names_service = _for_the_service(role.trust.document, met)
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

    facts["trust_has_source_condition"] = _source_pinned(role, trusted, names_service, met)
    facts["grants_all_agentcore_actions"] = _grants_all_agentcore(role, met)
    facts["allows_user_id_token"] = _allows_user_id_token(role, met, partition)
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


def _partition_of(graph: InfraGraph) -> Callable[[], str | None]:
    """``deployment_partition`` of ``graph``, worked out when first asked for and once.

    It reads every property of the graph, so a graph whose facts never need it is
    never read for it.
    """
    return functools.cache(lambda: deployment_partition(graph))


def _allows_user_id_token(
    role: RoleModel, met: _Met, partition: Callable[[], str | None]
) -> FactValue:
    """``allows_user_id_token``: an identity grant of the action that is definite.

    Where a ``NotResource`` statement may cover every ARN of the action in some
    partition and not in another (``Grant.scope_doubt``), the question is asked again
    with the partition the input is deployed to bound (``roles.deployment_partition``,
    the rule by which the access analysis binds ``PARTITION_REFERENCE``): in it, such a
    statement is no grant, or a definite one. Only then is the graph read for its
    partition.
    """
    try:
        found = grants(role.policy_set(), _USER_ID_TOKEN_ACTION)
        deployed = partition() if any(grant.scope_doubt for grant in found) else None
        if deployed is not None:
            bound = Premises((Binding(PARTITION_REFERENCE, deployed),))
            found = grants(role.policy_set(), _USER_ID_TOKEN_ACTION, premises=bound)
    except MatchLimitError as limit:
        met.append(str(limit))
        return UNKNOWN
    if any(grant.certainty is Certainty.DEFINITE for grant in found):
        return True
    return UNKNOWN if found else False


def _attaches_full_access(role: RoleModel) -> FactValue:
    """``attaches_full_access_policy``: a full-access AWS managed policy is attached.

    True for one that is attached for certain; one that is attached only under a
    condition of the template, an attachment that cannot be resolved, or attachments a
    read of the account did not return, leaves it unknown.
    """
    unknown = any(
        reason
        in (
            NotEvaluableReason.ATTACHMENT_UNRESOLVED,
            NotEvaluableReason.RESOLUTION_TRUNCATED,
            NotEvaluableReason.NOT_COLLECTED,
        )
        for reason in role.reasons()
    )
    for text in (*role.managed_vendored, *role.managed_allow_only, *role.managed_capping):
        arn = _in_a_partition(text)
        if not arn.startswith("arn:") or "<" in arn:
            unknown = True
            continue
        if not _full_access(text):
            continue
        attached = role.policy(text)
        if attached is not None and not attached.assumptions:
            return True
        unknown = True
    if role.managed_ways and all(any(map(_full_access, way)) for way in role.managed_ways):
        return True  # each way the role's own list can be holds one
    return UNKNOWN if unknown else False


def _full_access(text: str) -> bool:
    """Whether a managed policy ARN, as a role model writes it, is a vendored full-access one."""
    arn = _in_a_partition(text)
    if not arn.startswith("arn:") or "<" in arn:
        return False
    found = snapshots.managed_policy(arn)
    return found.policy is not None and found.name in FULL_ACCESS_MANAGED_POLICIES


# -- The pass --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Assembled:
    """What the pass returns: the roles, and the facts to write on IAM nodes by address."""

    roles: RoleAssembly = RoleAssembly()
    facts: Mapping[str, Mapping[str, FactValue]] = field(default_factory=dict)
    # By the text of each key of a supplied document that matched an ARN of the input,
    # the accounts of those ARNs as the input writes them (empty for the deployment's)
    supplied: Mapping[str, frozenset[str]] = field(default_factory=dict)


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
    partition = _partition_of(graph)
    # The limits of the evaluator that working out the facts ran into: by role, and by
    # the resource that holds the document a question was about
    limited: dict[str, _Met] = {}
    for model in models:
        met: _Met = []
        facts[model.address] = _role_facts(model, assembly, graph, unbound, met, partition)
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
    matched = {key: frozenset(accounts) for key, accounts in assembler.supplied_matched.items()}
    return Assembled(assembly, facts, matched)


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

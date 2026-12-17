"""Access analysis: what an agent that is already prompt-injected can reach.

Every agent runtime and every harness is taken to be under the control of whoever
controls its prompt, and every gateway without inbound auth is open to anyone. The
analysis asks what such an entry point can do with the IAM role it runs as, and with
the roles it can gain from there, and reports the answer hop by hop.

This module is the face of that analysis: its types, its caps, the predicates that
tell a finding from inventory, and ``analyze`` and ``threats``. The work is done in the
modules beside it: ``access_iam`` puts the questions to the IAM evaluator,
``access_reach`` works out what one role holds, ``access_paths`` follows the hops from
each entry point, ``access_threats`` writes the findings, ``access_catalog`` hands the
capability catalog over in the shape asked for here, and ``access_adapters`` is where
the facts, the role assembly and the ARNs of the nodes come in.

The model
=========

Access lives in a graph of its own: entry point, role, grant, target. It is never
added to the edges of ``AccessScope``, because that graph merges edges between the same
pair of nodes, reports a boundary crossing for each, and drops edges past its limit.

- Entry points (``entry_points``): every node whose ``_tc.kind`` is runtime or harness,
  and every gateway whose inbound auth is ``none``. A graph without such a node has no
  entry, so nothing here changes what is reported for it.
- A principal is an entry point acting with a role: its own (``RoleAssembly.roles_of``)
  or one it gained through ``ASSUME`` hops. Any role reached from an entry is
  evaluated, whatever resource it belongs to.
- Capabilities come from the catalog (``CapabilityCatalog``; the real one is
  ``threatcode.agentcore.capabilities``, adapted by ``access_catalog``, which this
  module does not import). A capability names the actions a principal needs on a
  target of each kind (``Capability.needs``), where each is asked
  (``Capability.places``), what it needs beside the target (``Capability.ways``),
  whether using it gains a role (``HopKind.ASSUME``), acts on another agent
  (``HopKind.INFLUENCE``) or reads or writes a resource (``HopKind.ACCESS``), and its
  gates. A family of the catalog (create a resource and pass it a role, four ways) is
  one capability here, with one way per member.
- Targets (``targets``): the nodes of the kinds the catalog names, and one external
  target for each scope that names something the input does not create and that can
  be a resource of such a kind (``Capability.probe``).

How a role's reach is worked out, so that the cost grows with roles plus targets and
not with their product, and so that a grant on one node is never tested against the
others:

1. For each role, once, and for each action of each capability: ``iam.grants`` lists
   the Allow statements that apply. Each resource pattern is classified
   (``grant_scope``). A pattern anchored to one node reaches that node and no other, in
   an Allow and in a Deny alike. It is anchored by a reference to the node, and as
   much by the text of its ARN where the input states that text, as a plan over
   infrastructure that is deployed already does (``access_iam.StatedArns``): a known
   value that equals what the input states for a node names that node, exactly as a
   reference does. Two nodes are two resources, which the
   evaluator cannot know, so a question about a node is asked without the patterns
   anchored to other nodes (``access_iam``). Nodes for which the input states the very
   same ARN are the exception: they are one resource under several addresses, and what
   is anchored to one of them, a Deny included, is asked for the others as well. A
   pattern that is not anchored is tested
   with ``iam.decide`` against the targets of the capability's kinds; a pattern that
   names something by text which is no node of the input reaches one external target,
   and one whose text is not known reaches one external target at unknown certainty.
2. The ARN a target is asked about is ``NodeArns.arn`` (by default
   ``threatcode.iam.roles.node_arn``), with the premises of ``analysis_premises``,
   which bind that reference to the same ARN written out (``NodeArns.spelled``).
   Nothing else builds a ``PolicyValue`` for a node.
3. A capability holds on a target when every group of ``Capability.needs`` holds
   there: one action of the group (``ActionGroup.actions``, any of them), allowed on
   every place of ``Capability.places``: the target itself, a resource under it (the
   endpoint of a runtime, the objects of a bucket) or the resource it lies under (the
   engine of a policy). Its certainty is that of the weakest answer. Beyond the
   grants, a group says three things the service reference does not:

   - an action that lists no resource type is certain only on ``*``; on anything
     narrower it counts as the catalog says (``ActionGroup.unlisted``: conditional,
     under the open point it names);
   - an update that always carries a role needs ``iam:PassRole`` on the role the
     target runs as (``ActionGroup.with_pass_role``); without it the action counts as
     ``ActionGroup.without_pass_role`` says, or not at all;
   - what no source settles about a target of a kind (``Capability.assumed``) makes
     every hold on such a target conditional and names the open point
     (``AssumptionKind.OPEN_QUESTION``).

   What a capability needs beside its target (``Capability.ways``: an action that
   takes no resource and is granted on ``*`` only, an action on a resource the
   principal creates) is asked once per role, and the way that holds best counts. A
   create-and-pass-role capability holds when ``iam:PassRole`` is allowed on the role,
   one of its ways is allowed, and the role trusts the service; that is the
   conjunction of ``iam.pass_role``, asked leg by leg because the capability says
   where each action has to be allowed. ``sts:AssumeRole`` is asked with the trust
   policy of the target role as the resource policy, and the account of the target
   (``access_iam.account_of``) as the account of the resource.
4. The certainty of a grant is the answer of the evaluator, capped by
   ``RolePolicy.certainty_cap`` of the policy the statement is in: a recovered
   document and a Terraform computed read are at best conditional. Every conditional
   answer names why (``PathAssumption``). A policy that could not be read adds nothing
   to the reach: its role is listed as not evaluated in full, which says that what is
   listed is a lower bound ("What could not be read" below).
5. A role whose evaluation raises ``iam.MatchLimitError`` is not evaluable
   (``EVALUATION_LIMIT``); any other error on one role is ``ANALYSIS_ERROR``. Neither
   stops the analysis, and neither is reported as a role that reaches nothing.

Hops
====

A hop exists when the grants hold and no gate says no:

- ``Gate.TARGET_USES_IAM_INBOUND_AUTH``: a runtime or harness that takes JWT inbound
  auth rejects the IAM invoke and exec actions, so those hops do not exist; inbound
  auth that is not known makes them conditional.
- ``Gate.TARGET_HAS_EXECUTION_ROLE``: a code interpreter or a browser hands out a role
  only when one is attached; without one there is nothing to gain and the hop does not
  exist; not known makes it conditional.
- ``Gate.TARGET_IS_OWN`` and ``Gate.TARGET_IS_NOT_OWN``: the capability is about the
  entry's own resources only, or about the resources of others only. They are decided
  per entry (``own_targets``), not from a fact of the target. Another runtime, harness
  or gateway is never the entry's own, so changing one is never self-modification.
- ``Gate.TARGET_RESOURCE_POLICY_ADMITS_CALLER``: the resource policies attached to the
  target (``access_adapters.resource_policies``: those of AgentCore resources and of
  buckets, secrets, repositories and tables) can take away what the role's own
  policies allow. A Deny that applies for certain closes the hop; one that may apply
  and a document that cannot be read make it conditional, and so does a policy whose
  attachment the input does not settle, or that exists only under a condition, where
  it would deny the request (``access_iam.Questions.admitted``). The hop names each
  statement or policy it rests on. What a resource policy allows on its own, to a
  role whose identity policies allow nothing, is not asked.

A target that exists only under a condition of the template is reached conditionally
(``access_adapters.while_it_exists``), and an entry that exists only under one is a
conditional entry.

One hop needs no grant. A gateway without inbound auth forwards the calls of anyone to
its targets: for each target it forwards to (``access_adapters.open_gateway_targets``)
there is a hop of the capability ``OPEN_GATEWAY_CAPABILITY`` that rests on the fact
that the gateway is open (``AgentHop.open_access``) and cites no statement. The
gateway's role is still evaluated, because the tools act with it; what it reaches is
reported as conditional at most, under ``AssumptionKind.GATEWAY_TOOL``: a caller acts
through the tools the gateway offers and not with the role itself, so the role is an
upper bound of what the caller reaches.

The certainty of a hop is that of the weakest of: its grants, the binding of the
source to the role it acts with (``BoundResource.certainty``; a Terraform computed
read is conditional), its gates, and, for the first hop, the entry itself
(``EntryPoint.certainty``).

Only ``ASSUME`` hops are followed, to at most ``MAX_ASSUME_DEPTH`` of them. An
``ASSUME`` hop gains the role its destination runs as, or the destination itself when
that is a role. Each role is entered once per entry, by its best path
(``AgentPath.order_key``): the surest, then the shortest.

What could not be read
======================

Nothing the analysis depends on and cannot read is dropped without a word, and nothing
is reported as definite on it. A hop that such a policy decides is not decided: that
is "not evaluated", never "absent".

- An identity policy or the permissions boundary of a role an entry acts with: the
  evaluator takes it to allow and to deny anything, so every other grant of the role is
  conditional at most, and the role is listed as not evaluated in full.
- The trust policy of a role an entry could gain by a hop that the trust policy
  decides: ``sts:AssumeRole``, or creating a resource that runs as the role, which
  needs the role to trust the service. The hop is of unknown certainty and is not
  followed, and the role is listed with the hop it leaves open and with whether
  everything else the hop needs holds for certain. Such a policy may name any role,
  and a role that is named needs no grant of its own, so a role whose trust policy
  could not be read is asked about for every role that is evaluated
  (``access_reach.RoleReaches._trusted_by``).
- A resource policy on a target: the hop into the target is conditional, and the role
  that takes it is listed.
- A target of an open gateway whose gateway the input does not settle: reach of
  unknown certainty (``access_adapters.ForwardedTo.undecided``).

What class the gap is of follows from whether the input holds the document, which the
role assembly decides where it finds the policy opaque (``RolePolicy.stated``,
``threatcode.iam.assembly.read_policy``). Text that is no JSON, a document that is no
policy and one AWS would refuse are input that is there and was not analyzed: the role
is filed under ``POLICY_UNREADABLE``, which makes the scan incomplete. A document that
is decided when the input is deployed (a parameter, a value known after apply, text
built around references) keeps the reason the role assembly gave it, which is reported
and leaves the scan complete. A document that holds such a value counts as the first
kind only where AWS refuses what the input states of it whatever the value turns out
to be: the open value stands where the parser takes one, never as the ``Version``, an
``Effect`` or a whole statement, and nothing in the document is open or chosen by a
condition of the template. Each policy is one entry per role it leaves open, however
many paths it concerns, and the entry names the policy, the entry points and the hops.

What is a finding
=================

Everything an entry reaches is listed in its blast radius (``AgentBlastRadius``). A
reach is also a path threat when one of the two predicates says so:

- ``is_direct_finding``: one hop, with the entry's own role.
- ``is_escalation_finding``: several hops, through roles the entry gained.

Gaining a role is not a finding by itself; what the gained role adds is. The one
exception is an ``ASSUME`` hop into another agent, a shell command in its runtime or
harness: it runs code inside that agent, past its model and its guardrails, so it is
judged like a hop that acts on the agent, and it is followed for what the role adds as
well.

The scope of a hop (``GrantScope``) is that of the statements it cites: for one action
the widest among the statements that allow it as surely as the answer says, and for a
capability of several actions the narrowest of its actions, because the capability
reaches only what every one of them reaches. What a capability needs elsewhere, and
the permission to pass the role an update names, say nothing about which resources it
reaches and have no part in the scope.

A statement is scoped to one resource when everything its pattern can match lies
inside that resource (``grant_scope``): its ARN, or its ARN and a character that
starts the ARN of what lies under a resource of that kind. Which characters those are
is read from the ARN formats of the vendored service reference
(``access_adapters.continued_by``): ``/`` after a bucket, whose objects are
``<bucket>/<key>``, ``:`` after a function, nothing after a secret, a role or a
repository, where ``<role>/more`` is another role. How the ARN is spelled does not
matter: a reference to the node, the text the input states for it, the ARN written
out around its name. A pattern that merely begins as the ARN does (the ARN of a bucket
and ``*``) also names every resource whose name begins so, and is a wildcard; the one
exception is a kind whose ids never begin one another (``SEALED_KINDS``). A secret is
its stated name, a hyphen and the six characters AWS adds: ``name-??????`` is that
secret, and ``name-*`` also names ``name-replica-AbCdEf``. Whether a pattern that is
not a reference is confined in that way is asked of the IAM matcher
(``access_iam.Questions.confined_to``), never read off the text.

The one resource may be a node of the input or a resource the input does not create
that a statement names by text, alone or with what lies under it
(``arn:aws:s3:::their-bucket/*``). Either way the grant was written for that resource:
it is listed in the blast radius, it raises no role-level finding, and it is a path
only where two or more agents run as the role. A scope that cannot be resolved to one
resource (a parameter, an import) is reach of unknown certainty.

A reach of unknown certainty is never a path threat. Beside the paths, a grant that is
not confined to named resources (``*``, a glob, an exclusion) raises one finding per
role and capability (``is_unscoped_grant_finding``), for the capabilities whose
targets its pattern can name. The pattern is held against the ARN form of each kind
the capability applies to (``Capability.probe``), in every place the capability asks
its actions on, with the matcher of the IAM package, which lets ``*`` and ``?`` run
across colons (``access_iam.Questions.names``):

- a pattern that provably names a resource of that form (``*``,
  ``arn:aws:bedrock-agentcore:*``, the form with ``*`` or ``prod-*`` for the name)
  raises the finding as surely as its statement holds;
- a pattern that can name none raises nothing: a wildcard on gateways is no grant on
  a memory, a runtime or a code interpreter;
- a pattern of which neither can be proven raises the finding as conditional and says
  so. The matcher knows a name as text without a colon and nothing more, so that is
  the answer for a pattern that names resources by a name with a slash in it, for one
  that names what lies under a resource when the resource itself is asked about, and
  for one that is no ARN at all.

A glob that is confined to one resource, such as the ARN of a bucket followed by
``/*``, is a grant on that resource and no wildcard grant, and so is one resource that
is named by text. A role-level finding that is conditional says what it rests on, as a
path does: what a statement rests on is on the statement it cites, and what is open
about the finding itself is on the finding (``UnscopedGrant.assumptions``): a pattern
of which it cannot be told whether it names a resource of the kind, and an open point
of the capability catalog (an action without a resource type that is granted on less
than ``*``, an update that names a role without a wildcard to pass it, a kind of
target no source settles). Every role that was not evaluated in full raises one
finding of severity info and one ``NotEvaluable`` entry per reason.

Per entry at most ``MAX_PATH_THREATS_PER_ENTRY`` paths become threats: the most severe
capabilities first, then the surest paths, then the shortest, and among equals the
capabilities take turns, the first path of each before the second of any, each in the
order of ``AgentPath.order_key``, so that a cap keeps the one path that reads a secret
beside the many that run a command in another agent. The paths that are kept are
reported in the order of that key; the others stay in the blast radius as reach
without a threat id. At most ``MAX_LISTED_REACH_PER_ENTRY`` reaches are listed one by
one, the ones a threat reports first. What is not listed is counted per role
and capability (``AggregatedReach``), and the entry's blast radius is marked
``truncated`` when a cap cut something; the same mark is set when the depth cap
stopped a traversal that had an ``ASSUME`` hop left to follow.

The work is bounded as well as the output. The evaluator may take
``access_iam.ROLE_STEP_BUDGET`` steps per role, and the hops looked at over all entries
are capped at ``MAX_REACH_VISITS``; an entry past that cap is listed with an empty
reach, marked ``truncated``, and reported as not evaluated (``EVALUATION_LIMIT``).

Where it runs
=============

``HybridEngine.analyze`` in ``threatcode/engine/hybrid.py`` calls
``access_phase.run`` after the boundary phase and before the LLM phase. That calls
``analyze`` with ``graph.roles`` and the real catalog, adds ``threats(...)`` to the
report, sets ``ThreatReport.agent_blast_radius`` and extends
``ThreatReport.not_evaluable``, where it also lists every resource the engine reports
as ``RESOURCE_NOT_EVALUABLE`` and every resource that carries the normalizer's problem
fact.

The result is deterministic: it does not depend on the order of the nodes, on the
names of logical ids beyond their use as addresses, or on the hash seed.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

from threatcode.agentcore import access_adapters as adapters
from threatcode.agentcore.access_adapters import NodeArns
from threatcode.agentcore.access_iam import (
    EVERY_RESOURCE,
    AllowSetAside,
    PatternKind,
    PatternShape,
    shape_of,
)
from threatcode.agentcore.access_regions import (
    ACCOUNT_ID_LENGTH,
    KNOWN_FORM_PSEUDO_PARAMETERS,
    Deployment,
)
from threatcode.iam.evaluate import Binding, Premises
from threatcode.iam.match import MATCH_STEP_BUDGET, MatchLimitError, Tri, texts_equal
from threatcode.iam.policy import MAX_PATTERN_LENGTH, Known, PolicyValue, Unresolved
from threatcode.iam.roles import (
    PARTITION_REFERENCE,
    RoleAssembly,
    RoleModel,
    ValuePosition,
    deployment_partition,
    policy_value,
)
from threatcode.ir.resolved import (
    Choice,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    path_key,
)
from threatcode.models.report import (
    AgentBlastRadius,
    EntryKind,
    NotEvaluable,
    OwnNamedBy,
    OwnNamedByKind,
    OwnNamedWith,
)
from threatcode.models.threat import (
    AgentPath,
    AssumptionKind,
    GrantEvidence,
    HopKind,
    PathAssumption,
    PathClass,
    ReachCertainty,
    Severity,
    Threat,
)

if TYPE_CHECKING:
    from threatcode.agentcore.access_scope import AccessScope, ScopeNode

__all__ = [
    "EXTERNAL_TARGET_PREFIX",
    "FILED_PIECE_LENGTH",
    "MAX_ASSUME_DEPTH",
    "MAX_LISTED_REACH_PER_ENTRY",
    "MAX_PATH_THREATS_PER_ENTRY",
    "MAX_REACH_VISITS",
    "METADATA_AGENTS",
    "METADATA_AGENTS_THROUGH_A_HOP",
    "METADATA_ASSUMPTIONS",
    "METADATA_CAPABILITY",
    "METADATA_CERTAINTY",
    "METADATA_CLASS",
    "METADATA_EVIDENCE",
    "METADATA_REASONS",
    "NOT_OWNED_KINDS",
    "OPEN_GATEWAY_CAPABILITY",
    "THE_TARGET",
    "AccessAnalysis",
    "ActionGroup",
    "Capability",
    "CapabilityCatalog",
    "Elsewhere",
    "EntryPoint",
    "Gate",
    "GrantScope",
    "OpenNames",
    "Ownership",
    "Place",
    "Relation",
    "StatedNames",
    "Target",
    "TargetKind",
    "UnscopedGrant",
    "analysis_premises",
    "analyze",
    "entry_points",
    "external_target_id",
    "gate_state",
    "grant_scope",
    "is_direct_finding",
    "is_escalation_finding",
    "is_unscoped_grant_finding",
    "own_targets",
    "ownership",
    "role_is_shared",
    "targets",
    "threats",
]

# -- Caps --------------------------------------------------------------------------------------

# The most ASSUME hops one path may hold. Real chains are one to three long (a code
# interpreter, then a role it may assume, then a role that one may pass); a path of
# five hops is the longest a reader can still follow. The cap bounds the length of a
# report, not the cost: each role is entered once per entry.
MAX_ASSUME_DEPTH: Final = 4

# The most path threats one entry raises. A role with a wildcard grant reaches every
# node of a kind; past this number the paths that are not kept raise no threat and stay
# in the blast radius as reach without a threat id (the module docstring says which are
# kept), and the unscoped grant itself is reported once per role and capability
# whatever the count.
MAX_PATH_THREATS_PER_ENTRY: Final = 50

# The most reaches listed one by one in the blast radius of one entry
MAX_LISTED_REACH_PER_ENTRY: Final = 200

# The most hops the analysis looks at, over all entries: one for each thing a role an
# entry acts with holds. What an entry reaches is the product of its roles and their
# targets, and with many agents on one wildcard role the sum over the entries grows
# with the square of the input. An ordinary input stays far below this (three hundred
# agents on one role that reaches fifteen hundred things are under half of it); past
# it the remaining entries are listed, marked truncated and reported as not evaluated.
MAX_REACH_VISITS: Final = 1_000_000

# The capability an open gateway gives whoever calls it: its tools. A gateway without
# inbound auth needs no grant for it (fact aws.gateway.none-unauthenticated), so the
# hop from such a gateway to each of its targets rests on ``OpenAccess`` and on no role.
OPEN_GATEWAY_CAPABILITY: Final = "gateway.invoke"

# -- Keys of Threat.metadata on the threats of the analysis ------------------------------------

# Every threat of the analysis: the PathClass value, the capability id (absent for a
# role that is not evaluable) and the ReachCertainty value (absent likewise). The
# catalog's own metadata of the capability (owasp, mitre, references, facts, whether it
# is live-proven or docs-derived) is copied beside them under its own keys.
METADATA_CLASS: Final = "path_class"
METADATA_CAPABILITY: Final = "capability"
METADATA_CERTAINTY: Final = "certainty"
# PathClass.UNSCOPED_GRANT: the grants as GrantEvidence.to_dict(), and the addresses
# of every entry that acts with the role: those that run as it and those that reach it
# only through a hop
METADATA_EVIDENCE: Final = "evidence"
METADATA_AGENTS: Final = "agents"
# PathClass.UNSCOPED_GRANT, only where an entry reaches the role only through hops: one
# ActsThrough.to_dict() per such entry, with its hops in order and what each uses
METADATA_AGENTS_THROUGH_A_HOP: Final = "agents_through_a_hop"
# PathClass.UNSCOPED_GRANT, only where the finding rests on something its statements do
# not say of themselves: those assumptions as PathAssumption.to_dict(). Among them is
# every open point about what the finding is: an open point of the capability catalog,
# and a pattern of which it cannot be told whether it names a resource of the kind
METADATA_ASSUMPTIONS: Final = "assumptions"
# PathClass.ROLE_NOT_EVALUABLE: the gaps of the role as NotEvaluable.to_dict()
METADATA_REASONS: Final = "reasons"

# -- The capability catalog, as the analysis sees it -------------------------------------------


class Gate(str, Enum):
    """What decides whether a hop exists; see ``gate_state``."""

    # The target takes IAM (SigV4) inbound auth. With JWT inbound auth the IAM invoke
    # and exec actions are rejected (fact research.beyondtrust.jwt-not-reachable).
    TARGET_USES_IAM_INBOUND_AUTH = "target_uses_iam_inbound_auth"
    # The target has an execution role attached. A code interpreter or a browser
    # without one has no credentials to expose (fact research.beyondtrust.role-optional).
    TARGET_HAS_EXECUTION_ROLE = "target_has_execution_role"
    # The resource policy attached to the target does not deny the caller. It is decided
    # per role and action, with the policy as the policy on the resource
    # (``access_iam.Questions.admitted``), not from a fact of the target.
    TARGET_RESOURCE_POLICY_ADMITS_CALLER = "target_resource_policy_admits_caller"
    # The target is one of the entry's own resources (``own_targets``): the capability
    # is about what an agent can do to itself. Decided per entry, not from a fact.
    TARGET_IS_OWN = "target_is_own"
    # The target is not one of the entry's own resources: the capability is about what
    # an agent can do to others. Decided per entry, not from a fact.
    TARGET_IS_NOT_OWN = "target_is_not_own"


@dataclass(frozen=True)
class Elsewhere:
    """Something a capability needs that is not asked on its target.

    One of the actions ``any_of`` has to be allowed on every one of ``resources``. The
    default, ``*``, is for an action that takes no resource type: only a statement on
    ``*`` grants it (``ecr:GetAuthorizationToken``, a create action). A resource can
    also be the ARN of something the principal creates as part of the hop, written
    with an anonymous segment for the id it will get, which only a wildcard covers.
    """

    any_of: tuple[str, ...]
    resources: tuple[PolicyValue, ...] = (EVERY_RESOURCE,)
    # Set when the service reference lists no resource type for the actions: see
    # ``ActionGroup.unlisted``, which says the same of an action asked on a target
    unlisted: PathAssumption | None = None

    def __post_init__(self) -> None:
        if not self.any_of:
            raise ValueError("a requirement names at least one action")
        if not self.resources:
            raise ValueError("a requirement names the resources its action is asked on")


@dataclass(frozen=True)
class ActionGroup:
    """Actions of which one is enough, asked on the target of a capability.

    ``unlisted`` is set when the service reference lists no resource type for the
    actions. By IAM's rule only a statement on ``*`` grants such an action, and AWS's
    own policies grant some of them on ARNs all the same. So a statement on ``*`` grants
    it as surely as the evaluator says, and a statement on anything narrower that
    covers the resource grants it under this assumption: conditional, never definite
    and never absent.

    ``with_pass_role`` are the actions of the group whose request always names a role:
    each counts as the evaluator says only when ``iam:PassRole`` is allowed on the role
    the target runs as too. Without that, such an action holds under
    ``without_pass_role``, which makes it conditional; with None there it does not
    count at all.
    """

    actions: tuple[str, ...]
    unlisted: PathAssumption | None = None
    with_pass_role: tuple[str, ...] = ()
    without_pass_role: PathAssumption | None = None

    def __post_init__(self) -> None:
        if not self.actions:
            raise ValueError("a group names at least one action")
        if not set(self.with_pass_role) <= set(self.actions):
            raise ValueError("the actions that name a role are actions of the group")


class Relation(str, Enum):
    """How a resource an action is asked on lies to the target of the capability."""

    # The target itself: its ARN
    ITSELF = "itself"
    # Something that lies under the target: its ARN followed by ``Place.suffix`` (the
    # endpoint of a runtime, the objects of a bucket)
    UNDER = "under"
    # What the target lies under: its ARN cut after ``Place.keep`` parts of its
    # resource path (the engine of a policy, the token vault of a credential provider)
    ABOVE = "above"


@dataclass(frozen=True)
class Place:
    """One resource the actions of a capability are asked on, seen from its target.

    A capability asks each action on every place of the target's kind, and holds on the
    target only when the action is allowed on all of them. ``suffix`` is what follows
    the ARN of the target for ``UNDER``: text, and an anonymous segment for a name the
    input cannot state (the name of an endpoint, the key of an object), which only a
    wildcard covers. ``keep`` says for ``ABOVE`` how many parts of the resource path,
    between its slashes, the resource above has.
    """

    relation: Relation = Relation.ITSELF
    suffix: PolicyValue | None = None
    keep: int = 0

    def __post_init__(self) -> None:
        if (self.relation is Relation.UNDER) is (self.suffix is None):
            raise ValueError("what lies under a target is named by a suffix, and nothing else is")
        if (self.relation is Relation.ABOVE) is (self.keep < 1):
            raise ValueError("what a target lies under keeps at least one part of its path")


THE_TARGET: Final = Place()
"""The place every capability asks on unless it says otherwise: the target itself."""


class Capability(Protocol):
    """One thing a principal can do, as the catalog describes it.

    The real entries are those of ``threatcode.agentcore.capabilities``;
    ``threatcode.agentcore.access_catalog`` adapts them to this shape.
    """

    @property
    def id(self) -> str:
        """The capability id, for example ``memory.read``; see ``path_rule_id``."""
        ...

    @property
    def hop(self) -> HopKind:
        """What using the capability gives: the role of the target (``ASSUME``), sway
        over another agent (``INFLUENCE``), or the data of a resource (``ACCESS``)."""
        ...

    @property
    def severity(self) -> Severity:
        """The severity of a definite path that ends in this capability."""
        ...

    @property
    def target_kinds(self) -> tuple[str, ...]:
        """The kinds of resource the capability applies to, as the catalog names them.

        A kind is the ``kind`` fact of an AgentCore resource (``runtime``, ``memory``)
        or, for any other resource, its ThreatCode resource type (``aws_iam_role``,
        ``aws_secretsmanager_secret``). It holds no colon.
        """
        ...

    def needs(self, kind: str) -> tuple[ActionGroup, ...]:
        """What the principal needs on a target of ``kind``: every group, one action of each.

        The actions of a group are the ones that count on a target of that kind: a
        capability over several kinds names for each the actions that apply to it.
        """
        ...

    def places(self, kind: str) -> tuple[Place, ...]:
        """Where each action is asked for a target of ``kind``; ``(THE_TARGET,)`` for most."""
        ...

    def assumed(self, kind: str) -> PathAssumption | None:
        """What the capability rests on for every target of ``kind``; None for most.

        Set where no source settles that the capability applies to such a target at
        all (a command sent to a harness): the reach is then conditional under it.
        """
        ...

    def probe(self, kind: str) -> PolicyValue | None:
        """The ARN of a resource of ``kind`` that the input does not name.

        The ARN format of the kind written out: the references of the deployment for
        the partition, the region and the account, and an anonymous segment for every
        name (``access_adapters.ANONYMOUS``), which stands for any text without a
        colon. The analysis holds a pattern against it with the IAM matcher, in two
        places. For a wildcard, place by place: can it name a resource of the kind at
        all? A wildcard on gateways holds nothing on a memory. For a literal ARN that
        is no node of the input: can it be the ARN of such a resource? Then it is one
        external target of that kind, with the kind as its ``resource_kind`` and what
        ``needs``, ``places`` and ``assumed`` are asked with; the ARN of a workload
        identity directory is no workload identity. None when the catalog knows no ARN
        format for the kind; nothing can be ruled out then, and what a wildcard holds
        on the kind is conditional at most.
        """
        ...

    @property
    def ways(self) -> tuple[tuple[Elsewhere, ...], ...]:
        """What the principal needs beside the target: one of these sets, every entry of it.

        Most capabilities have one way, and many an empty one. A capability that is
        one thing done several ways (create a runtime, a harness, a code interpreter or
        a browser that runs as a role the cited iam:PassRole grant lets the caller pass)
        has one set per way and holds when one of them does; the surest is the one cited.
        """
        ...

    @property
    def gates(self) -> tuple[Gate, ...]:
        """What must hold of the target for the hop to exist."""
        ...

    @property
    def passes_role_to(self) -> str | None:
        """The service principal a create-and-pass-role capability hands a role to.

        None for every other capability. When it is set, ``needs`` holds
        ``iam:PassRole``, ``ways`` the create actions, the target is the role that is
        passed, and that role has to trust the service.
        """
        ...

    @property
    def metadata(self) -> Mapping[str, Any]:
        """What a threat about the capability carries: owasp, mitre, references, facts.

        Three keys are read when a threat is written, each optional: ``summary`` (one
        sentence that says what the principal can do), ``stride`` (a STRIDE category)
        and ``mitre`` (a mapping with ``techniques`` and ``tactics``, as a rule has).
        """
        ...


class CapabilityCatalog(Protocol):
    """The capabilities the analysis asks about."""

    def capabilities(self) -> Sequence[Capability]:
        """Every capability, in a fixed order."""
        ...

    def get(self, capability_id: str) -> Capability | None:
        """The capability with this id; None when the catalog has none."""
        ...


# -- Entry points and targets ------------------------------------------------------------------


@dataclass(frozen=True)
class EntryPoint:
    """Where an attacker starts: a node taken to be under their control.

    ``certainty`` is definite for a runtime, a harness and a gateway whose inbound auth
    is ``none`` for certain. A gateway whose inbound auth the input does not determine
    is an entry of conditional certainty with a ``GATE`` assumption, and every path
    from it is conditional at best. A gateway that has inbound auth for certain is no
    entry.
    """

    address: str
    kind: EntryKind
    certainty: ReachCertainty = ReachCertainty.DEFINITE
    assumptions: tuple[PathAssumption, ...] = ()

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("an entry point of unknown certainty is not an entry point")
        if (self.certainty is ReachCertainty.DEFINITE) is bool(self.assumptions):
            raise ValueError("an entry is conditional exactly when it rests on an assumption")


class TargetKind(str, Enum):
    """Whether a target is a node of the input."""

    NODE = "node"
    # Something the input does not create: a scope that names it by literal ARN, by a
    # parameter or by an import. One target per such scope, never every node of a kind.
    EXTERNAL = "external"


EXTERNAL_TARGET_PREFIX: Final = "external:"


def external_target_id(resource_kind: str, scope: str) -> str:
    """The id of an external target: ``external:<resource kind>:<scope as text>``.

    ``resource_kind`` is the catalog's name for what the capability applies to and
    ``scope`` the resource pattern as text (``str`` of the ``PolicyValue``), so the same
    scope gives the same target wherever it is granted. The id stands where a node
    address stands in a path, a reach and a threat id. An address the input chose can
    start with the same prefix; ``Target.kind`` tells the two apart, the text does not.

    A capability that applies to several kinds cannot tell which of them a scope it
    does not create is; its external targets carry the kinds joined by ``/``.

    Raises:
        ValueError: if the kind is empty or holds a colon, or the scope is empty.
    """
    if not resource_kind or ":" in resource_kind:
        raise ValueError(f"{resource_kind!r} is not the name of a resource kind")
    if not scope:
        raise ValueError("an external target is named by the scope that reaches it")
    return f"{EXTERNAL_TARGET_PREFIX}{resource_kind}:{scope}"


@dataclass(frozen=True)
class Target:
    """Something a capability can be used on.

    ``address`` is the node address, or ``external_target_id(...)`` for an external
    target. ``resource_kind`` is the catalog's name for what it is. ``scope`` is, for an
    external target named by literal text, that text as the grant wrote it, from which
    its address is made; it takes no part in comparing two targets, which the address
    already does.
    """

    address: str
    kind: TargetKind
    resource_kind: str
    scope: PolicyValue | None = field(default=None, compare=False)


# -- The finding predicate ---------------------------------------------------------------------

# The kinds of node that are never another entry's own, whatever refers to them: the
# kinds an entry point can be of (``EntryKind``). See ``own_targets``.
NOT_OWNED_KINDS: Final = frozenset(kind.value for kind in EntryKind)


class GrantScope(str, Enum):
    """What a resource pattern of a grant covers, seen from one target it reaches."""

    # The pattern covers nothing but the target and what lies under it: it is anchored
    # to the target by reference, or it is text or a glob that the matcher proves to
    # be confined to the target. The grant was written for exactly this resource,
    # which is a node of the input or one resource outside it that is named by text.
    TARGET = "target"
    # The pattern can cover resources other than the target: `*`, or a wildcard that
    # can name more than one resource
    UNSCOPED = "unscoped"
    # Part of the pattern is not known (a parameter, an import, an unknown value), so
    # what it covers cannot be said: reach of unknown certainty
    UNDETERMINED = "undetermined"

    @property
    def width(self) -> int:
        """0 for the target alone, 1 for what cannot be said, 2 for unscoped."""
        return _SCOPE_WIDTHS[self.value]


_SCOPE_WIDTHS: Final = {"target": 0, "undetermined": 1, "unscoped": 2}
# The kinds of pattern that can be confined to one node without naming it by
# reference: text, and a glob. ``*`` names every resource and never one.
_CONFINABLE_KINDS: Final = (PatternKind.LITERAL, PatternKind.GLOB)


def grant_scope(
    pattern: PolicyValue,
    target: Target,
    *,
    confined: bool = False,
    shape: PatternShape | None = None,
) -> GrantScope | None:
    """Classify one resource pattern of a grant against one target.

    The answer follows from ``iam.classify_resource(pattern)`` and
    ``threatcode.iam.roles.split_node_reference``, and from what the caller learned
    from the matcher and from the input:

    - the pattern is nothing but a reference to the target, or that reference with
      text around it that spells the target's own ARN, or followed by a sub-resource
      suffix: ``TARGET``. The text the input states for the ARN of the target is the
      same as a reference to it: ``shape`` is how the caller read the pattern with the
      ARNs the input states (``access_iam.Questions.shape``), and without it the
      pattern is read by itself, where text names no node;
    - the pattern is anchored the same way to another node: None, it grants nothing on
      this target. That holds for an external target too, which is no node;
    - the pattern is text or a glob that is confined to the target: ``TARGET``.
      ``confined`` says so, and the caller sets it when the matcher proves that
      everything the pattern can match lies inside the one resource the target is
      (``access_iam.Questions.confined_to``): its ARN, by the text the input states
      for it or spelled out around its name, and its ARN followed by what starts a
      resource under it, as the objects of one bucket. A grant written for one
      resource is scoped to it however the ARN is spelled, and whether the resource
      is a node of the input or one the input does not create and a statement names
      by text: someone gave this role this one resource. A pattern that merely begins
      as the ARN does (the ARN of a bucket and ``*``) also names other resources and
      is a wildcard;
    - everything, any other glob, or any other literal text: ``UNSCOPED``;
    - a pattern the classifier cannot tell: ``UNDETERMINED``.

    ``NotResource`` is always ``UNSCOPED``; the caller knows that it has an exclusion
    in hand, the pattern does not say. A pure function of its arguments.
    """
    if shape is None:
        shape = shape_of(pattern)
    if shape.kind is PatternKind.ANCHORED:
        if target.kind is TargetKind.NODE and shape.node == target.address:
            return GrantScope.TARGET
        return None
    if shape.kind is PatternKind.UNKNOWN:
        return GrantScope.UNDETERMINED
    if confined and shape.kind in _CONFINABLE_KINDS:
        return GrantScope.TARGET
    return GrantScope.UNSCOPED


_CONTAINER_URI: Final = (OwnNamedBy(OwnNamedByKind.CONTAINER_URI),)

NAMED_BY_A_COLLECTED_VALUE: Final = frozenset(
    {
        "api_key_credential_provider",
        "browser",
        "code_interpreter",
        "memory",
        "oauth2_credential_provider",
        "policy",
        "policy_engine",
        "workload_identity",
        "aws_dynamodb_table",
        "aws_ecr_repository",
        "aws_lambda_function",
        "aws_s3_bucket",
        "aws_secretsmanager_secret",
    }
)
"""The kinds of target (``Target.resource_kind``: the ``kind`` fact of an AgentCore
resource, the resource type of any other) whose names, ids and ARNs the collector
compares an environment value with before it keeps it (amendment A4 of the collector's
plan, ``collector.allowlist.RESOURCE_NAMES``; tests/test_collector/test_unread_configuration.py
holds the two together): in a snapshot an environment value can name a resource of these
kinds only. A value the collector withheld equals none of the identifiers it collected,
so it is proof against a resource of these kinds only where all of that resource's
identifiers were collected (``UnreadConfiguration``)."""


def _not_collected(value: Value | None) -> bool:
    """Whether ``value`` is unknown, as a whole, for the reason NOT_COLLECTED."""
    return isinstance(value, Scalar) and any(
        isinstance(segment, Unknown) and segment.reason is UnknownReason.NOT_COLLECTED
        for segment in value.segments
    )


@dataclass(frozen=True)
class UnreadConfiguration:
    """What of an entry's configuration that can name its own was not collected, where a
    snapshot does not hold it (``UnknownReason.NOT_COLLECTED``), and which targets it
    could have named (``doubt``).

    - ``environment``: the map of environment variables as a whole. It could have named
      any resource of a kind an environment value can name (``NAMED_BY_A_COLLECTED_VALUE``).
    - ``withheld``: the variables whose value the collector withheld. Such a value equals
      none of the names, ids and ARNs the run collected, so it names no resource all of
      whose identifiers were collected, and could name any other of those kinds: one the
      snapshot holds with an identifier not known (``uncollected``), and one it does not
      hold at all, which a grant names by text.
    - ``container_uri``: the URI of the image. It could have named any repository.

    A value unknown for any other reason (a parameter of a template, a value a plan
    computes) is none of these: it is one the input does not state, with a rule of its
    own (``Unstated``), and so is a map that a plan knows only after apply and the
    configuration sets (``access_adapters.environment_unstated``). ``uncollected`` is the
    index of ``StatedNames``, shared by every entry, so that asking costs a lookup.
    """

    entry: str
    environment: bool
    withheld: tuple[str, ...]
    container_uri: bool
    uncollected: Mapping[str, tuple[str, ...]]

    def doubt(self, target: Target) -> PathAssumption | None:
        """The assumption under which ``target``, which is not the entry's own, is taken
        not to be because what could have named it was not collected; None where what
        the snapshot holds says whose it is."""
        kind = target.resource_kind
        if self.container_uri and adapters.is_repository_type(kind):
            return self._assumption(target, "the container URI of {entry} was not collected")
        if kind not in NAMED_BY_A_COLLECTED_VALUE:
            return None
        if self.environment:
            return self._assumption(
                target, "the environment variables of {entry} were not collected"
            )
        if not self.withheld:
            return None
        if target.kind is TargetKind.NODE:
            missing = self.uncollected.get(target.address)
            if missing is None:
                return None
            unread = f"neither was the {' nor the '.join(missing)} of {target.address}"
        else:
            unread = f"{target.address} is not in the snapshot"
        variables = " and ".join(self.withheld)
        values = "the value" if len(self.withheld) == 1 else "the values"
        variable = "variable" if len(self.withheld) == 1 else "variables"
        return self._assumption(
            target,
            f"{values} of the environment {variable} {variables} of {{entry}} "
            f"{'was' if len(self.withheld) == 1 else 'were'} not collected, and {unread}",
        )

    def _assumption(self, target: Target, what: str) -> PathAssumption:
        text = (
            f"{_first_upper(what.format(entry=self.entry))}, so whether {target.address} is "
            "the agent's own cannot be told, and it is taken not to be."
        )
        return PathAssumption(AssumptionKind.NOT_OWN, target.address, text)


def unread_configuration(
    entry: str, node: ScopeNode, graph: AccessScope
) -> UnreadConfiguration | None:
    """What of the configuration of the entry at ``node`` was not collected; None where
    nothing that can name its own was (``UnreadConfiguration``). Its ``uncollected`` is
    empty: ``ownership`` gives it the index of the analysis."""
    where = adapters.entry_configuration(node, graph)
    if where is None:
        return None
    variables = node.attribute(where.environment)
    environment = _not_collected(variables)
    withheld: tuple[str, ...] = ()
    if isinstance(variables, MapValue):
        environment = variables.rest is not None and _not_collected(variables.rest)
        withheld = tuple(sorted(key for key, value in variables.entries if _not_collected(value)))
    container_uri = _not_collected(_container_uri(node, where.container_uri))
    if not (environment or withheld or container_uri):
        return None
    return UnreadConfiguration(entry, environment, withheld, container_uri, MappingProxyType({}))


def _container_uri(node: ScopeNode, path: tuple[str, ...]) -> Value | None:
    """The container URI at ``path``, or the first block above it that is unknown as a
    whole: a block that was not collected holds no URI the snapshot knows."""
    for end in range(1, len(path) + 1):
        value = node.attribute(path[:end])
        if value is None or end == len(path) or _not_collected(value):
            return value
    return None  # pragma: no cover - the loop returns at the last part


@dataclass(frozen=True)
class Chosen:
    """Which values of an entry are one of several (``ir.Choice``): the environment
    variables ``variables`` and, with ``uri``, the container URI. A sentence says that
    such a value can hold a text, never that it holds it: it holds it in one case."""

    variables: frozenset[str] = frozenset()
    uri: bool = False

    def holds(self, named: OwnNamedBy) -> str:
        """The verb for what ``named`` holds: ``holds``, or ``can hold`` for a choice."""
        if named.by is OwnNamedByKind.CONTAINER_URI:
            return "can pull from" if self.uri else "pulls from"
        return "can hold" if named.name in self.variables else "holds"


NO_CHOICE: Final = Chosen()


@dataclass(frozen=True)
class Contested:
    """A value of an entry that equals an identifier of the node at ``matched``, of
    ``kind``, and does not name it, because another node could carry the same text: the
    values (``named``), what of the node they equal (``what``), and the text, or for a
    value whose text the input does not state its form
    (``access_adapters.reference_form``)."""

    kind: str
    matched: str
    named: tuple[OwnNamedBy, ...]
    what: OwnNamedWith
    text: str | None = None
    form: PolicyValue | None = None


@dataclass(frozen=True)
class Unmatched:
    """A literal value of an entry, of which no node of the kinds in ``stated`` is the
    rival rule's to decide, and which every other node whose name the input does not
    state may carry (``Rivals``).

    ``text`` is the value: the value of the environment variables ``variables``, or the
    repository part of the container URI (``container_uri``), which names a repository
    and nothing else. ``stated`` holds the kinds of which a node states the text as its
    name, id or ARN, or for a container URI the kind of a repository the URI names by
    its name: there the value matched a node, and which other nodes of the kind could
    carry its text is the rule of the match (``Contested``, ``StatedNames.rivalled``).
    """

    text: str
    stated: frozenset[str]
    variables: tuple[str, ...] = ()
    container_uri: bool = False

    def __post_init__(self) -> None:
        if bool(self.variables) == self.container_uri:
            raise ValueError("a value is held by environment variables or by the container URI")


@dataclass(frozen=True)
class Unstated:
    """A value of an entry that the input does not state (``access_adapters.UnstatedValue``),
    which leaves of undetermined owner every target whose identifier it could be
    (``Rivals.unstated_doubt``).

    It is held by exactly one of: the environment variables ``variables``; the map of
    environment variables as a whole (``environment``), which the input does not state
    (``access_adapters.environment_unstated``), so that a variable of it could hold the
    value; and the container URI (``container_uri``), whose value is then its
    repository part.
    """

    value: adapters.UnstatedValue
    variables: tuple[str, ...] = ()
    container_uri: bool = False
    environment: bool = False

    def __post_init__(self) -> None:
        if [bool(self.variables), self.environment, self.container_uri].count(True) != 1:
            raise ValueError(
                "a value is held by environment variables, by the map of them or by the "
                "container URI"
            )


class Rivals:
    """The other nodes a value of an entry leaves of undetermined owner (``Ownership.doubt``).

    Where a value of an entry equals an identifier of one node and another node could
    carry the same text, neither is known to be the entry's own: the matched node is in
    ``Ownership.undetermined``, and every node that could carry the text is found here
    when a path ends in it, by the rule that found the match blocked
    (``StatedNames.could_carry``, ``StatedNames.could_carry_form``).

    Where no node of a kind states the text of a literal value (``Unmatched``), the
    input proves a node of that kind not to be the entry's own only where its name, the
    one identifier it does not state that is compared, cannot be that text: a node
    whose name the input does not state (a parameter, ``${AWS::StackName}``, a value
    known only after apply, none at all, which AWS then makes) and could be the text
    (``StatedNames.could_have_as_name``) is of undetermined owner as well. Its id and
    its ARN, which the input does not state either, are not compared, as they are not
    for a rival (``StatedNames.rivalled``): in a template and in a plan that creates a
    resource no value names one by them.

    The mirror holds for a value of the entry whose text the input does not state
    (``Unstated``): a template parameter, a value imported, a value a plan knows only
    after apply, any other part the scan does not evaluate, a reference that does not
    settle the value (``access_adapters.names_by_reference``), among them one to a name
    the input does not state (``access_adapters.name_reference``), a value built with such a
    part, or from pseudo parameters, which are compared by their known form. The input
    proves a target not to be the entry's own only where none of its identifiers could be
    that value: a target whose name, stated or not, could be it where the vendored form
    of its kind's names admits what is known of the value, or whose stated id or ARN
    could be it, is of undetermined owner (``StatedNames.could_carry_unstated``). An
    environment value bears on nodes only, as a literal one names nodes only; a
    container URI bears on repositories only, by its repository part, those of the
    input and those a grant names by ARN.

    A node that another value names, or that the entry refers to, is its own and never
    asked about. Each target is asked once and the answer kept, so that the cost does
    not grow with the number of paths that end in it.
    """

    __slots__ = (
        "_alone",
        "_found",
        "_unstated",
        "chosen",
        "contested",
        "entry",
        "names",
        "unmatched",
        "unstated",
    )

    def __init__(
        self,
        entry: str,
        contested: tuple[Contested, ...],
        names: StatedNames,
        unmatched: tuple[Unmatched, ...] = (),
        unstated: tuple[Unstated, ...] = (),
        chosen: Chosen = NO_CHOICE,
    ) -> None:
        self.entry = entry
        self.contested = contested
        self.names = names
        self.unmatched = unmatched
        self.unstated = unstated
        self.chosen = chosen
        self._found: dict[str, PathAssumption | None] = {}
        self._alone: dict[str, PathAssumption | None] = {}
        self._unstated: dict[str, PathAssumption | None] = {}

    def doubt(self, address: str) -> PathAssumption | None:
        """The assumption under which the node at ``address`` is taken not to be the
        entry's own because it could carry the text of a contested match (the first one
        it could, in the order of the matches); None where it could carry none."""
        if address in self._found:
            return self._found[address]
        found: PathAssumption | None = None
        kind = self.names.kind_at(address)
        for contest in self.contested:
            if kind is None or contest.kind != kind or contest.matched == address:
                continue
            clause: str | None = None
            if contest.form is not None:
                clause = self.names.could_carry_form(address, contest.form)
            elif contest.text is not None and self.names.could_carry(
                address, contest.text, contest.what
            ):
                clause = self.names.carrying(address)
            if clause is not None:
                found = rival_assumption(self.entry, address, contest, clause, self.chosen)
                break
        self._found[address] = found
        return found

    def unmatched_doubt(self, address: str) -> PathAssumption | None:
        """The assumption under which the node at ``address`` is taken not to be the
        entry's own because its name could be the text of a literal value that no node
        of its kind states (the first such value, in the order of the values); None
        where it could be none of them."""
        if address in self._alone:
            return self._alone[address]
        found: PathAssumption | None = None
        kind = self.names.kind_at(address)
        for value in self.unmatched:
            if kind is None:
                break
            if kind in value.stated:
                continue
            if value.container_uri and not adapters.is_repository_type(kind):
                continue
            if self.names.could_have_as_name(address, value.text):
                found = unmatched_assumption(
                    self.entry, address, value, self.names.carrying(address), self.chosen
                )
                break
        self._alone[address] = found
        return found

    def unstated_doubt(self, target: Target) -> PathAssumption | None:
        """The assumption under which ``target`` is taken not to be the entry's own because
        an identifier of it could be a value of the entry that the input does not state;
        None where none could be. The sentence names every such value, in a stable order
        (``unstated_assumption``)."""
        if target.address in self._unstated:
            return self._unstated[target.address]
        bearing: list[tuple[Unstated, str]] = []
        repository = adapters.is_repository_type(target.resource_kind)
        for value in sorted(self.unstated, key=_holder_order):
            if value.container_uri and not repository:
                continue
            clause: str | None = None
            if target.kind is TargetKind.NODE:
                clause = self.names.could_carry_unstated(
                    target.address, value.value, names_only=value.container_uri
                )
            elif value.container_uri and target.scope is not None:
                clause = self._external_repository(target, value.value)
            if clause is not None:
                bearing.append((value, clause))
        found = unstated_assumption(self.entry, target.address, bearing) if bearing else None
        self._unstated[target.address] = found
        return found

    def _external_repository(self, target: Target, value: adapters.UnstatedValue) -> str | None:
        """Why a repository outside the input, which a grant names by ARN, could be the one
        a container URI the input does not state pulls from; None where it cannot be."""
        if target.scope is None:
            return None
        named = adapters.repository_of_arn(target.scope)
        if named is None or any(len(atom) > 1 for atom in named.repository):
            return None
        text = "".join(named.repository)
        if any(value_could_spell(form, text, self.names.deployment) for form in value.forms):
            return f"{target.address} has a name that value could be"
        return None


@dataclass(frozen=True)
class Ownership:
    """What is an entry's own: the nodes (``own_targets``) and the image repositories its
    container URI names, which may be resources the input does not create.

    ``named_by`` says, for each node that is the entry's own only because a literal
    value of its configuration names it, which values those are, and for an environment
    variable what of the node its value equals: its name, its id or its ARN
    (``OwnNamedBy.holds``). A node the entry's properties refer to has no entry,
    whatever else names it.

    ``undetermined`` holds, for each node that is not the entry's own although a value of
    its configuration equals the node's name, id or ARN, because another node could
    carry the same text (``StatedNames.matched_with``), the assumption under which it is
    taken not to be the entry's own (``AssumptionKind.NOT_OWN``). Whose it is cannot be
    told, so what the entry can do to it is reported, as to a node that is not its own,
    at conditional certainty at most and under that assumption (``doubt``). The same
    holds for every other node that could carry the text of such a match (``rivals``):
    neither is known to be the entry's own; for every node whose name the input does
    not state and could be the text of a literal value that no node of its kind states
    (``rivals``, ``Unmatched``); for every target that a value of the entry that the
    input does not state could name (``rivals``, ``Unstated``); and for every target
    that a part of the entry's configuration that was not collected could have named
    (``unread``, ``UnreadConfiguration``).
    """

    nodes: frozenset[str]
    images: tuple[adapters.ImageRepository, ...] = ()
    named_by: Mapping[str, tuple[OwnNamedBy, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    undetermined: Mapping[str, PathAssumption] = field(default_factory=lambda: MappingProxyType({}))
    unread: UnreadConfiguration | None = None
    rivals: Rivals | None = field(default=None, compare=False)
    chosen_images: tuple[adapters.ImageRepository, ...] = ()

    def __post_init__(self) -> None:
        if not self.nodes.isdisjoint(self.undetermined):
            raise ValueError("a node that is the entry's own is not of undetermined owner")

    def owns(self, target: Target) -> bool:
        """Whether a target is the entry's own.

        A node is when it is one of ``nodes``. An external target is when it is a
        repository named by a literal ARN that names one of ``images``
        (``access_adapters.ImageRepository.is_named_by``).
        """
        if target.kind is TargetKind.NODE:
            return target.address in self.nodes
        if target.scope is None or not adapters.is_repository_type(target.resource_kind):
            return False
        named = adapters.repository_of_arn(target.scope)
        return named is not None and any(image.is_named_by(named) for image in self.images)

    def _chosen_image(self, target: Target) -> bool:
        """Whether ``target``, outside the input, is a repository that some option of the
        container URI pulls from (``chosen_images``)."""
        if not self.chosen_images or target.scope is None:
            return False
        if not adapters.is_repository_type(target.resource_kind):
            return False
        named = adapters.repository_of_arn(target.scope)
        return named is not None and any(image.is_named_by(named) for image in self.chosen_images)

    def reason(self, target: Target) -> tuple[OwnNamedBy, ...]:
        """Why an own target is the entry's own, where only a literal value makes it so.

        Empty for a target that is not own and for one the entry refers to. An external
        repository is own only through the container URI.
        """
        if target.kind is TargetKind.NODE:
            return self.named_by.get(target.address, ())
        return _CONTAINER_URI if self.owns(target) else ()

    def doubt(self, target: Target) -> PathAssumption | None:
        """The assumption under which a target that is not the entry's own is taken not to
        be: a rival could carry the text that names it (``undetermined``), it could carry
        the text of a value that matches another node (``rivals``), what of the entry's
        configuration could have named it was not collected (``unread``), its name,
        which the input does not state, could be a literal value that no node of its
        kind states (``Rivals.unmatched_doubt``), or an identifier of it could be a
        value of the entry that the input does not state (``Rivals.unstated_doubt``);
        the last two asked last, in that order, so that they only fill what the others
        leave. None for an own target and for every target whose owner the input tells."""
        if self.owns(target):
            return None
        node = target.kind is TargetKind.NODE
        if node:
            found = self.undetermined.get(target.address)
            if found is None and self.rivals is not None:
                found = self.rivals.doubt(target.address)
            if found is not None:
                return found
        elif self.rivals is not None and self._chosen_image(target):
            return chosen_assumption(self.rivals.entry, target.address, _CONTAINER_URI)
        unread = self.unread.doubt(target) if self.unread is not None else None
        if unread is not None or self.rivals is None:
            return unread
        if node:
            alone = self.rivals.unmatched_doubt(target.address)
            if alone is not None:
                return alone
        return self.rivals.unstated_doubt(target)


def name_could_be(form: PolicyValue, text: str) -> bool:
    """Whether a name with unknown parts could be ``text``, for a name and text of any length.

    Within the length cap this is ``iam.texts_equal`` of the two, not ``Tri.NO``, with a
    comparison that runs out of steps counted as a match. Past the cap the matcher
    cannot compare at all, and the same question is answered by ``_could_spell``, which
    reads the name as ``texts_equal`` reads literal text: each known character stands
    for itself and each unknown part for any run of characters, one that holds no
    colon where the part says it holds none. A name over the cap is never taken to be
    any name, nor a value over the cap to be any name of its kind.
    """
    if form.size <= MAX_PATTERN_LENGTH and len(text) <= MAX_PATTERN_LENGTH:
        try:
            return texts_equal(form, text) is not Tri.NO
        except MatchLimitError:
            return True
    return _could_spell(form, text)


def value_could_spell(form: PolicyValue, text: str, deployment: Deployment) -> bool:
    """Whether a value of an entry whose text the input does not state all of
    (``access_adapters.UnstatedValue``) could be ``text``, an identifier a node states.

    ``name_could_be``, with each pseudo parameter of a known form taken as what it can
    be (``access_regions.Deployment.texts_of``: a Region code, a partition, a URL
    suffix, or for ``AWS::AccountId`` twelve digits), where the value holds one
    (``_could_spell``): ``${AWS::Region}-data`` could be ``us-east-1-data`` and not
    ``billing-data``. Every other part could be any text, as in ``name_could_be``.
    """
    if not name_could_be(form, text):
        return False
    if not any(
        adapters.pseudo_name(segment) in KNOWN_FORM_PSEUDO_PARAMETERS for segment in form.segments
    ):
        return True
    return _could_spell(form, text, deployment)


def _known_form_step(
    segment: Unresolved, deployment: Deployment, text: str, at: int
) -> list[int] | None:
    """Where a pseudo parameter of a known form that starts at ``at`` of ``text`` can end;
    None for a segment of no known form."""
    name = adapters.pseudo_name(segment)
    if name is None or name not in KNOWN_FORM_PSEUDO_PARAMETERS:
        return None
    texts = deployment.texts_of(name)
    if texts is not None:
        return [at + len(item) for item in texts if text.startswith(item, at)]
    piece = text[at : at + ACCOUNT_ID_LENGTH]
    return (
        [at + ACCOUNT_ID_LENGTH]
        if len(piece) == ACCOUNT_ID_LENGTH and piece.isascii() and piece.isdigit()
        else []
    )


def _could_spell(form: PolicyValue, text: str, deployment: Deployment | None = None) -> bool:  # noqa: C901 - one pass over the segments, a branch per kind of segment
    """Whether the segments of ``form`` can spell ``text`` exactly; see ``name_could_be``.

    With ``deployment``, a pseudo parameter of a known form spells only what it can be
    (``value_could_spell``), one step per position and text it can be.

    First what proves no at no cost: the known start and end of the name must be the
    start and end of the text, apart, and each known segment must occur in order
    between them (``_in_order``). Then the positions of ``text`` that the segments read
    so far can end at are kept as a set, one byte per position: a known segment moves
    each to the end of an occurrence of its text that starts there, an unknown part
    spreads each over what follows, up to the next colon for a part that holds none.
    Each step of those loops counts against ``MATCH_STEP_BUDGET``; past it the
    comparison is counted as a match, as the matcher's is (``name_could_be``). Only a
    name whose known segments all occur in order and where a part that holds no colon
    decides can reach that limit.
    """
    if not _in_order(form, text):
        return False
    size = len(text)
    reach = bytearray(size + 1)
    reach[0] = 1
    steps = 0
    for segment in form.segments:
        if isinstance(segment, Known):
            moved = bytearray(size + 1)
            piece = segment.text
            at = text.find(piece)
            while at >= 0:
                steps += 1
                if steps > MATCH_STEP_BUDGET:
                    return True
                if reach[at]:
                    moved[at + len(piece)] = 1
                at = text.find(piece, at + 1)
            reach = moved
        elif (
            deployment is not None
            and isinstance(segment, Unresolved)
            and adapters.pseudo_name(segment) in KNOWN_FORM_PSEUDO_PARAMETERS
        ):
            moved = bytearray(size + 1)
            for at in range(size + 1):
                if not reach[at]:
                    continue
                ends = _known_form_step(segment, deployment, text, at) or ()
                steps += 1 + len(ends)
                if steps > MATCH_STEP_BUDGET:
                    return True
                for end in ends:
                    moved[end] = 1
            reach = moved
        elif isinstance(segment, Unresolved) and segment.colons == 0:
            # Within each run of text between two colons, from the first position
            # reached to the colon that ends it
            start = 0
            while start <= size:
                steps += 1
                if steps > MATCH_STEP_BUDGET:
                    return True
                colon = text.find(":", start)
                stop = size if colon < 0 else colon
                first = reach.find(1, start, stop + 1)
                if first >= 0:
                    reach[first : stop + 1] = b"\x01" * (stop + 1 - first)
                start = stop + 1
        else:
            first = reach.find(1)
            if first >= 0:
                reach[first:] = b"\x01" * (size + 1 - first)
        if not any(reach):
            return False
    return bool(reach[size])


def _in_order(form: PolicyValue, text: str) -> bool:
    """Whether the known segments of ``form`` occur in ``text`` in order, the first at its
    start and the last at its end where the name starts and ends with known text.

    What any part of the name holds is not looked at, so False proves that the name
    cannot be the text, and True proves nothing.
    """
    segments = form.segments
    if not segments:
        return not text
    start, stop = 0, len(text)
    first, last = segments[0], segments[-1]
    if isinstance(first, Known):
        if not text.startswith(first.text):
            return False
        if len(segments) == 1:
            return text == first.text
        start = len(first.text)
    if isinstance(last, Known):
        if len(last.text) > stop - start or not text.endswith(last.text):
            return False
        stop -= len(last.text)
    inner = segments[1 if isinstance(first, Known) else 0 : -1 if isinstance(last, Known) else None]
    for segment in inner:
        if isinstance(segment, Known):
            found = text.find(segment.text, start, stop)
            if found < 0:
                return False
            start = found + len(segment.text)
    return True


# How much of a name's longest known segment ``OpenNames`` files it under: the windows a
# value is read in then have at most this many lengths
FILED_PIECE_LENGTH: Final = 32


def _pieces(text: str, length: int) -> dict[str, None]:
    """Each distinct run of ``length`` characters of ``text`` once, in the order ``text``
    holds them: one window for each position a run can start at."""
    return dict.fromkeys(text[at : at + length] for at in range(len(text) - length + 1))


class OpenNames:
    """The names of one kind that the input does not state all of as text.

    A name is a ``PolicyValue`` with unknown parts (a parameter, ``${AWS::StackName}``, a
    value known only after apply), or no name at all (``add_anything``), which could be
    any name. ``could_be(text)`` says whether one of them could be ``text``
    (``name_could_be``, for a name and text of any length).

    The index only narrows which names are compared; ``name_could_be`` decides. A name
    whose known text cannot all occur in a value cannot be that value: in literal text
    every known character stands for itself, so each known segment of a name is a run
    of the value's characters, the first one at its start and the last one at its end.
    Each name is therefore filed under the first ``FILED_PIECE_LENGTH`` characters of
    its longest known segment (the first of the longest), a run of the value's
    characters as well, and for a value only the names filed under a piece of text the
    value holds are looked at, and of those only the ones whose known start and end the
    value has. Finding the candidates slides a window of each length that a filed piece
    has over the value (``_pieces``): at most ``FILED_PIECE_LENGTH`` lengths, so at most
    ``FILED_PIECE_LENGTH`` windows for each character of the value, never more with the
    number of names or the length of their pieces. A name over the length cap is not
    filed and is compared with every value; a value over the cap, which names no
    resource (``access_adapters.can_name_a_resource``), slides no window and is compared
    with every name.

    The answers are those of comparing the value with every name (``every_name``),
    with one difference that only makes an answer more exact: where ``texts_equal``
    would run out of steps on a name whose filed piece the value does not hold, the
    absent piece already proves that the name is not the value, so no match is
    assumed.
    """

    __slots__ = ("_anything", "_by_owner", "_by_piece", "_forms", "_long")

    def __init__(self) -> None:
        # By the length of the filed piece, by the piece: the known start and end of each
        # name, the name and the node it is the name of
        self._by_piece: dict[int, dict[str, list[tuple[str, str, PolicyValue, str]]]] = {}
        self._forms: list[tuple[PolicyValue, str]] = []
        # The names over the length cap, compared with every value
        self._long: list[tuple[PolicyValue, str]] = []
        # The nodes whose name could be any name: two at most, which is all that
        # ``could_be`` needs to tell whether one besides a given node is among them
        self._anything: list[str] = []
        # By node, its names; None for a node whose name could be any name
        self._by_owner: dict[str, list[PolicyValue] | None] = {}

    def add_anything(self, owner: str = "") -> None:
        """A name that could be any name: none is set, or it has no known text.

        ``owner`` is the address of the node it is the name of, and empty for a name of
        no node in particular, which is never the node a value is matched with."""
        if owner:
            self._by_owner[owner] = None
        if owner not in self._anything and len(self._anything) < 2:
            self._anything.append(owner)

    def names_of(self, owner: str) -> tuple[PolicyValue, ...] | None:
        """The names of the node at ``owner`` that ``add`` was given; None where its name
        could be any name (``add_anything``), and empty for a node not added."""
        if owner not in self._by_owner:
            return ()
        found = self._by_owner[owner]
        return None if found is None else tuple(found)

    def could_carry(self, owner: str, text: str) -> bool:
        """Whether the name of the node at ``owner`` could be ``text`` (``name_could_be``)."""
        names = self.names_of(owner)
        return names is None or any(name_could_be(form, text) for form in names)

    def add(self, form: PolicyValue, owner: str = "") -> None:
        """A name with unknown parts and some known text; one without is ``add_anything``.

        ``owner`` is as for ``add_anything``."""
        segments = form.segments
        pieces = [segment.text for segment in segments if isinstance(segment, Known)]
        if not pieces:
            raise ValueError("a name with no known text could be any name: add_anything")
        self._forms.append((form, owner))
        if owner:
            held = self._by_owner.setdefault(owner, [])
            if held is not None:
                held.append(form)
        if form.size > MAX_PATTERN_LENGTH:
            self._long.append((form, owner))
            return
        first, last = segments[0], segments[-1]
        start = first.text if isinstance(first, Known) else ""
        end = last.text if isinstance(last, Known) and len(segments) > 1 else ""
        piece = max(pieces, key=len)[:FILED_PIECE_LENGTH]
        self._by_piece.setdefault(len(piece), {}).setdefault(piece, []).append(
            (start, end, form, owner)
        )

    @property
    def every_name(self) -> tuple[PolicyValue, ...]:
        """Every name ``add`` was given, in that order; what ``candidates`` narrows."""
        return tuple(form for form, _ in self._forms)

    @property
    def every_owned_name(self) -> tuple[tuple[PolicyValue, str], ...]:
        """``every_name``, each with the node it is the name of."""
        return tuple(self._forms)

    def owned_candidates(self, text: str) -> list[tuple[PolicyValue, str]]:
        """The names that could be ``text`` by their known start, end and filed piece,
        and every name over the length cap; every name for a value over the cap. Each
        with the node it is the name of."""
        size = len(text)
        if size > MAX_PATTERN_LENGTH:
            return list(self._forms)
        found: list[tuple[PolicyValue, str]] = []
        for length in sorted(self._by_piece):
            if length > size:
                break
            filed = self._by_piece[length]
            for piece in _pieces(text, length):
                for start, end, form, owner in filed.get(piece, ()):
                    if text.startswith(start) and text.endswith(end):
                        found.append((form, owner))
        found.extend(self._long)
        return found

    def candidates(self, text: str) -> list[PolicyValue]:
        """``owned_candidates`` without the nodes."""
        return [form for form, _ in self.owned_candidates(text)]

    def could_be(self, text: str, besides: str | None = None) -> bool:
        """Whether one of the names could be ``text``.

        ``besides`` is the address of a node whose own name does not count: a node is
        never a rival to its own match. A name of no node in particular always counts.
        """
        return self.rival(text, besides) is not None

    def rival(self, text: str, besides: str | None = None) -> str | None:
        """The node of the first of the names that could be ``text``, other than the node
        at ``besides`` (``could_be``): empty for a name of no node in particular, and None
        where none could be."""
        for owner in self._anything:
            if owner != besides or not owner:
                return owner
        for form, owner in self.owned_candidates(text):
            if (owner != besides or not owner) and name_could_be(form, text):
                return owner
        return None


def _identifiers_not_known(node: ScopeNode, graph: AccessScope) -> tuple[str, ...]:
    """Which of the name, the id and the ARN of a node the input does not state as text,
    in words, for a node of a kind an environment value can name in a snapshot
    (``NAMED_BY_A_COLLECTED_VALUE``); empty for every other node."""
    if (adapters.kind_of(node) or node.resource_type) not in NAMED_BY_A_COLLECTED_VALUE:
        return ()
    missing: list[str] = []
    if adapters.name_values_of(node, graph) is not None and not adapters.stated_name_of(
        node, graph
    ):
        missing.append("name")
    for canonical, value in adapters.identifier_values_of(node):
        text = value.text if isinstance(value, Scalar) else None
        word = _HOLDS_WORD[OwnNamedWith(canonical)]
        if not text and word not in missing:
            missing.append(word)
    return tuple(missing)


class StatedNames:
    """The names the nodes of a graph state, read once per analysis.

    For each name, the nodes of each kind that state it (``access_adapters.stated_name_of``),
    and for each repository name, the repositories that state it
    (``access_adapters.repository_of_node``). A runtime, a harness and a gateway are left
    out: they are never another entry's own (``NOT_OWNED_KINDS``).

    A node of a kind that has a name, whose name the input does not state all of as text
    (a parameter, ``${AWS::StackName}``, a value known only after apply, an option of
    ``Fn::If``, or no name at all, which AWS then makes), may have any name its known
    parts allow. Such a node keeps a value of its kind from naming another node: the
    value names a node only where no other node of the kind could have that name
    (``could_be_named``), and never keeps a value from naming itself; which unknown
    identifier can rival which match is ``rivalled``. Whether a name could be a value
    is ``iam.texts_equal`` of the two, with an unknown part standing for any text; a
    name with no known part could be anything.

    Finding what an entry's literal values name is then a lookup, so the cost for each
    entry does not grow with the size of the input: the names with unknown parts of
    each kind are indexed by a known piece of each (``OpenNames``), and a value is
    compared only with the names whose piece it holds.
    """

    __slots__ = (
        "_asked",
        "_carried",
        "_ends",
        "_form_rivals",
        "_graph",
        "_kinds",
        "_open_ended",
        "_open",
        "_stated",
        "_unstated",
        "by_form",
        "by_identifier",
        "by_name",
        "deployment",
        "repositories",
        "uncollected",
    )

    def __init__(self, graph: AccessScope) -> None:
        self._graph = graph
        # Where the input is deployed, for a value that is a Region code and for the forms
        # of the pseudo parameters; its partition is read only when a value needs it
        self.deployment = Deployment(functools.partial(deployment_partition, graph))
        by_name: dict[str, dict[str, list[str]]] = {}
        by_identifier: dict[str, dict[str, dict[str, OwnNamedWith]]] = {}
        repositories: dict[tuple[str, ...], list[tuple[str, str, adapters.ImageRepository]]] = {}
        # For each kind, the names that the input does not state all of as text
        self._open: dict[str, OpenNames] = {}
        self._asked: dict[tuple[str, str, str | None], bool] = {}
        # For each name that is the same text wherever its form stands
        # (``access_adapters.reference_form``), the nodes of each kind that have it
        by_form: dict[PolicyValue, dict[str, list[str]]] = {}
        # By kind, every node of it, and by node its kind and the identifiers it states as
        # text (name first), for the rivals of a value of that form (``_form_rival``); and
        # by kind the nodes that could have an identifier ending in a text, by its last
        # ``END_PIECE_LENGTH`` characters, beside the nodes that could have one ending in
        # any text
        self._kinds: dict[str, list[str]] = {}
        self._ends: dict[str, dict[str, list[str]]] = {}
        self._open_ended: dict[str, list[str]] = {}
        self._stated: dict[str, tuple[str, tuple[tuple[OwnNamedWith, str], ...]]] = {}
        self._form_rivals: dict[tuple[str, PolicyValue, str], str | None] = {}
        self._carried: dict[tuple[str, str], bool] = {}
        # By node, value and whether names alone count, why the node could carry a value
        # the input does not state (``could_carry_unstated``): entries share their values
        self._unstated: dict[tuple[str, adapters.UnstatedValue, bool], str | None] = {}
        uncollected: dict[str, tuple[str, ...]] = {}
        for address, node in graph.nodes.items():
            kind = adapters.kind_of(node) or node.resource_type
            if kind in NOT_OWNED_KINDS:
                continue
            missing = _identifiers_not_known(node, graph)
            if missing:
                uncollected[address] = missing
            stated: list[tuple[OwnNamedWith, str]] = []
            name = adapters.stated_name_of(node, graph)
            if name:
                by_name.setdefault(name, {}).setdefault(kind, []).append(address)
                stated.append((OwnNamedWith.NAME, name))
            else:
                self._add_open(kind, address, node, graph)
                form = _name_form(node, graph)
                if form is not None:
                    by_form.setdefault(form, {}).setdefault(kind, []).append(address)
            for canonical, value in adapters.identifier_values_of(node):
                what = OwnNamedWith(canonical)
                text = value.text if isinstance(value, Scalar) else None
                if text:
                    held = by_identifier.setdefault(text, {}).setdefault(kind, {})
                    # An ARN stated twice (``arn`` and ``id`` of a secret) is one ARN
                    held.setdefault(address, what)
                    stated.append((what, text))
                # An id or an ARN that is not known is no rival to anything (``rivalled``)
            self._kinds.setdefault(kind, []).append(address)
            self._stated[address] = (kind, tuple(dict.fromkeys(stated)))
            self._file_ends(kind, address, [text for _, text in stated])
            repository = adapters.repository_of_node(node, graph)
            if repository is not None:
                repositories.setdefault(repository.repository, []).append(
                    (address, kind, repository)
                )
        self.by_name = by_name
        self.by_identifier = by_identifier
        self.by_form = by_form
        self.repositories = repositories
        # The nodes of a type an environment value can name in a snapshot, whose name,
        # id or ARN the input does not state as text, with which (``UnreadConfiguration``)
        self.uncollected: Mapping[str, tuple[str, ...]] = MappingProxyType(uncollected)

    def _file_ends(self, kind: str, owner: str, stated: list[str]) -> None:
        """File a node by how each identifier it has, or may have, ends (``_form_rival``).

        A stated identifier ends in its text; a name the input does not state all of ends
        in its last known text, where it ends in text, and in anything otherwise; a name
        that could be any name ends in anything. An end shorter than
        ``END_PIECE_LENGTH`` is filed as one that could be anything."""
        ends: list[str | None] = list(stated)
        names = self._open.get(kind)
        open_names = names.names_of(owner) if names is not None else ()
        if open_names is None:
            ends.append(None)
        else:
            for form in open_names:
                last = form.segments[-1] if form.segments else None
                ends.append(last.text if isinstance(last, Known) else None)
        for end in dict.fromkeys(ends):
            if end is None or len(end) < END_PIECE_LENGTH:
                held = self._open_ended.setdefault(kind, [])
                if not held or held[-1] != owner:
                    held.append(owner)
            else:
                filed = self._ends.setdefault(kind, {}).setdefault(end[-END_PIECE_LENGTH:], [])
                if not filed or filed[-1] != owner:
                    filed.append(owner)

    def _ending_like(self, kind: str, form: PolicyValue) -> list[str]:
        """The nodes of ``kind`` that could have an identifier ending as ``form`` does: for
        a form that ends in text of ``END_PIECE_LENGTH`` characters or more, those filed
        under its last characters and those that could end in anything; every node of the
        kind otherwise. A text the form can be ends in that text, so a node filed under
        other last characters has no identifier the form can be."""
        last = form.segments[-1] if form.segments else None
        end = last.text if isinstance(last, Known) else ""
        if len(end) < END_PIECE_LENGTH:
            return self._kinds.get(kind, [])
        filed = self._ends.get(kind, {}).get(end[-END_PIECE_LENGTH:], [])
        return list(dict.fromkeys((*filed, *self._open_ended.get(kind, ()))))

    def _add_open(self, kind: str, owner: str, node: ScopeNode, graph: AccessScope) -> None:
        """Index the name of a node that does not state all of it as text, if its kind has one."""
        values = adapters.name_values_of(node, graph)
        if values is None:
            return
        names = self._open.setdefault(kind, OpenNames())
        forms: list[PolicyValue] = []
        pending: list[Value | None] = [value for value in values if value is not None]
        if not pending:
            # No name is set, and AWS makes one when the resource is created
            names.add_anything(owner)
            return
        while pending:
            value = pending.pop()
            if isinstance(value, Choice):
                pending.extend(value.options)
                continue
            if not isinstance(value, Scalar):
                # No name in one case (``AWS::NoValue``), or a value that is no text
                names.add_anything(owner)
                return
            form = policy_value(value, graph, ValuePosition.OTHER).value
            segments = form.segments
            if not segments or not any(isinstance(segment, Known) for segment in segments):
                names.add_anything(owner)
                return
            forms.append(form)
        for form in forms:
            names.add(form, owner)

    def could_be_named(self, kind: str, text: str, besides: str | None = None) -> bool:
        """Whether a node of ``kind`` whose name the input does not state all of may be
        named ``text``, other than the node at ``besides``. A comparison past its limit
        may be a match."""
        key = (kind, text, besides)
        found = self._asked.get(key)
        if found is None:
            names = self._open.get(kind)
            found = names is not None and names.could_be(text, besides)
            self._asked[key] = found
        return found

    def rivalled(self, kind: str, text: str, matched: str, what: OwnNamedWith) -> bool:
        """Whether a node of ``kind`` other than ``matched`` could have ``text`` as an
        identifier the input does not state, where ``text`` is what of ``matched`` says.

        The one place that says which identifier of another node can be equal to a
        value that names a node; a stated identifier equal to the value is found by
        lookup (``named_with``). Like is compared with like:

        - a node is never a rival to itself, whatever is or is not known of its name;
        - an id or an ARN that is not known rivals nothing: an ARN is equal to nothing
          but an ARN, an id holds no colon, and two resources of one kind never share
          an id or an ARN, so where the matched node's id or ARN is known no other's is
          that text, and a match by name keeps the rule it had, which compares names;
        - a name that is not known rivals a match by ARN never, a match by id only
          where the kind's vendored name pattern admits the value
          (``access_adapters.name_could_be_text``: a memory's name holds no ``-``,
          which its id always does), and a match by name wherever it could be that
          name (``could_be_named``).
        """
        if what is OwnNamedWith.ARN:
            return False
        if what is OwnNamedWith.ID and not adapters.name_could_be_text(kind, text):
            return False
        return self.could_be_named(kind, text, matched)

    def rival_of(self, kind: str, text: str, matched: str) -> str:
        """Which node of ``kind`` other than ``matched`` could have ``text`` as its name,
        and why, as a clause of ``not_own_assumption``; for a match that ``rivalled``
        holds rivalled."""
        names = self._open.get(kind)
        owner = names.rival(text, matched) if names is not None else None
        node = self._graph.nodes.get(owner) if owner else None
        if node is None:
            return (
                "a resource of the same kind whose name the input does not state could "
                "have that text as its name"
            )
        return f"{owner} could have that text as its name, {_why_not_stated(node, self._graph)}"

    def kind_at(self, address: str) -> str | None:
        """The kind of the node at ``address`` as the index files it; None for a node it
        does not hold (a runtime, a harness, a gateway, or no node)."""
        found = self._stated.get(address)
        return found[0] if found is not None else None

    def could_carry(self, owner: str, text: str, what: OwnNamedWith) -> bool:
        """Whether the node at ``owner`` could have ``text`` as a name the input does not
        state, where ``text`` is what of another node of its kind a value equals: the
        rule of ``rivalled``, for one node. A node whose name is stated is compared by
        lookup, never here (``matched_with``)."""
        kind = self.kind_at(owner)
        if kind is None or what is OwnNamedWith.ARN:
            return False
        if what is OwnNamedWith.ID:
            return self.could_have_as_name(owner, text)
        return self._open_name_could_be(owner, kind, text)

    def could_have_as_name(self, owner: str, text: str) -> bool:
        """Whether the node at ``owner`` could have ``text`` as a name the input does not
        state: the vendored form of its kind's names admits the text
        (``access_adapters.name_could_be_text``), and its name with unknown parts could
        be it, or it has none (``OpenNames.could_carry``). False for a node whose name
        the input states, and for one of a kind without a name. The rule of ``rivalled``
        for a match by id, and the one by which a literal value that no node of a kind
        states leaves a node of that kind of undetermined owner (``Rivals``)."""
        kind = self.kind_at(owner)
        if kind is None or not adapters.name_could_be_text(kind, text):
            return False
        return self._open_name_could_be(owner, kind, text)

    def _open_name_could_be(self, owner: str, kind: str, text: str) -> bool:
        """Whether the name the input does not state of the node at ``owner``, of ``kind``,
        could be ``text`` (``OpenNames.could_carry``), worked out once for each."""
        key = (owner, text)
        found = self._carried.get(key)
        if found is None:
            names = self._open.get(kind)
            found = names is not None and names.could_carry(owner, text)
            self._carried[key] = found
        return found

    def stated_kinds(self, text: str) -> frozenset[str]:
        """The kinds of which a node states ``text`` as its name, or as its id or ARN."""
        return frozenset(self.by_name.get(text, {})) | frozenset(self.by_identifier.get(text, {}))

    def states_text(self, text: str) -> bool:
        """Whether a node states ``text`` as its name, or as its id or ARN: the lookup by
        which a value names a node (``matched_with``), as the Region rule asks it
        (``access_adapters.StatedValues``)."""
        return bool(self.by_name.get(text)) or bool(self.by_identifier.get(text))

    def states_form(self, form: PolicyValue) -> bool:
        """Whether the name of a node has the form of a value whose text the input does not
        state: the lookup by which such a value names a node (``matched_with_form``)."""
        return bool(self.by_form.get(form))

    def carrying(self, owner: str) -> str:
        """Why the node at ``owner`` could have a text as its name, as a clause: what of its
        name the input does not state (``_why_not_stated``)."""
        node = self._graph.nodes.get(owner)
        why = (
            _why_not_stated(node, self._graph)
            if node is not None
            else "which the input does not state"
        )
        return f"{owner} could have that text as its name, {why}"

    def could_carry_form(self, owner: str, form: PolicyValue) -> str | None:
        """Why the node at ``owner`` could have the text of ``form`` as an identifier, as a
        clause of a sentence; None where it cannot. ``form`` is the form of a value whose
        text the input does not state (``access_adapters.reference_form``): it may be any
        name, id or ARN the node states that the known parts of the form allow, and any
        name the node may have."""
        kind = self.kind_at(owner)
        if kind is None:
            return None
        names = self._open.get(kind)
        open_names = names.names_of(owner) if names is not None else ()
        if open_names is None or any(_texts_may_be_equal(form, name) for name in open_names):
            return self.carrying(owner)
        for what, text in self._stated[owner][1]:
            if _texts_may_be_equal(form, PolicyValue.known(text)):
                return (
                    f"{owner} states {_A_HOLDS_WORD[what]} that text could be, because the "
                    "input does not state that text"
                )
        return None

    def could_carry_unstated(
        self, owner: str, value: adapters.UnstatedValue, *, names_only: bool = False
    ) -> str | None:
        """Why the node at ``owner`` could have, as its name, id or ARN, the text of a value
        of an entry that the input does not state (``access_adapters.UnstatedValue``), as
        a clause of a sentence; None where it cannot.

        Its name is compared where the vendored form of its kind's names admits what is
        known of the value (``access_adapters.form_could_be_name``): a name it states,
        as text (``value_could_spell``), and a name it does not state, by its form
        (``OpenNames``), where any one of the value's forms could be it. An id or an
        ARN it states is compared as text, whatever the form of names; with
        ``names_only`` (the repository part of a container URI, which is a name) it is
        not. An id or an ARN the input does not state is not compared: no value, stated
        or not, names a node by one (``rivalled``). Worked out once for each node and
        value.
        """
        key = (owner, value, names_only)
        if key not in self._unstated:
            self._unstated[key] = self._could_carry_unstated(owner, value, names_only)
        return self._unstated[key]

    def _could_carry_unstated(
        self, owner: str, value: adapters.UnstatedValue, names_only: bool
    ) -> str | None:
        kind = self.kind_at(owner)
        if kind is None:
            return None
        names = self._open.get(kind)
        open_names = names.names_of(owner) if names is not None else ()
        for form in value.forms:
            if adapters.form_could_be_name(kind, form, self.deployment) and (
                open_names is None or any(_texts_may_be_equal(form, name) for name in open_names)
            ):
                return self._carrying_value(owner)
            for what, text in self._stated[owner][1]:
                if what is OwnNamedWith.NAME:
                    if not adapters.form_could_be_name(kind, form, self.deployment):
                        continue
                elif names_only:
                    continue
                if value_could_spell(form, text, self.deployment):
                    return f"{owner} states {_A_HOLDS_WORD[what]} that value could be"
        return None

    def _carrying_value(self, owner: str) -> str:
        node = self._graph.nodes.get(owner)
        why = (
            _why_not_stated(node, self._graph)
            if node is not None
            else "which the input does not state"
        )
        return f"{owner} could have that value as its name, {why}"

    def matched_with_form(
        self, form: PolicyValue
    ) -> tuple[tuple[str, OwnNamedWith, str | None], ...]:
        """Every node whose name has the form of a value (``access_adapters.reference_form``),
        each with None where the value names it and otherwise the clause that says which
        other node could carry the same text and why, as ``matched_with`` gives it for text.

        The value is the same text as such a name for certain. It names the node where
        exactly one node of the kind has that name and no other node of the kind could
        have the same text: none whose name, id or ARN, stated or not, the text of the
        form could be (``_form_rival``).
        """
        found: list[tuple[str, OwnNamedWith, str | None]] = []
        for kind, addresses in sorted(self.by_form.get(form, {}).items()):
            if len(addresses) > 1:
                for address in addresses:
                    other = next(other for other in addresses if other != address)
                    found.append((address, OwnNamedWith.NAME, f"{other} has the same name as it"))
                continue
            (address,) = addresses
            found.append((address, OwnNamedWith.NAME, self._form_rival(kind, form, address)))
        return tuple(found)

    def _form_rival(self, kind: str, form: PolicyValue, matched: str) -> str | None:
        """The clause that names a node of ``kind`` other than ``matched`` that could carry
        the text of ``form`` (``could_carry_form``); None where none could.

        Only the nodes that could have an identifier ending as the form does are compared
        (``_ending_like``), and of those at most ``FORM_RIVALS_COMPARED``, so that the cost
        of one value does not grow with the input; where there are more and none of
        those compared could carry the text, one of the others is taken to be able to,
        and the clause says so. Worked out once for each form and node."""
        key = (kind, form, matched)
        if key in self._form_rivals:
            return self._form_rivals[key]
        found: str | None = None
        compared = 0
        for owner in self._ending_like(kind, form):
            if owner == matched:
                continue
            if compared == FORM_RIVALS_COMPARED:
                found = (
                    f"the input holds more resources of the same kind than the {compared} "
                    "that are compared with a value it does not state, and one of the others "
                    "may have that text as its name"
                )
                break
            compared += 1
            found = self.could_carry_form(owner, form)
            if found is not None:
                break
        self._form_rivals[key] = found
        return found

    def named(self, text: str) -> tuple[str, ...]:
        """The nodes a whole value names (``named_with``), without what it names them by."""
        return tuple(address for address, _ in self.named_with(text))

    def named_with(self, text: str) -> tuple[tuple[str, OwnNamedWith], ...]:
        """The nodes a whole value names, each with what of it the value equals.

        Of each kind, the one node whose stated name, or whose id or ARN stated as text
        (``access_adapters.identifier_values_of``), the value equals, where exactly one
        node of the kind does and no other node of the kind could (``rivalled``):

        - by its name, where no other node of the kind whose name the input does not
          state all of could have that name;
        - by its id, where no other node of the kind whose name the input does not state
          could have the value as its name, which the vendored form of the kind's names
          may rule out; the unknown id or ARN of another node is never the value;
        - by its ARN, where no other node states the same text.

        A template and a plan that creates its resources state no id or ARN as text, so
        they name nothing by one.

        Equality is of the whole value, never a prefix: an id that begins another's,
        and an ARN of another account or Region, are other texts. Empty for a value that
        names no resource (``access_adapters.can_name_a_resource``).
        """
        return tuple(
            (address, what) for address, what, rival in self.matched_with(text) if rival is None
        )

    def matched_with(self, text: str) -> tuple[tuple[str, OwnNamedWith, str | None], ...]:
        """Every node whose stated name, id or ARN a whole value equals, each with what of
        it the value equals, and with None where the value names it (``named_with``).

        Where the value does not name it because another node of the kind states the same
        text, or could have it as its name (``rivalled``), the third is the clause that
        says which node and why, for ``not_own_assumption``: whose node the value means
        cannot be told. Empty for a value that names no resource.
        """
        if not adapters.can_name_a_resource(text):
            return ()
        by_name = self.by_name.get(text, {})
        by_identifier = self.by_identifier.get(text, {})
        found: list[tuple[str, OwnNamedWith, str | None]] = []
        for kind in sorted(set(by_name) | set(by_identifier)):
            named = by_name.get(kind, [])
            identified = by_identifier.get(kind, {})
            stated = {
                **dict.fromkeys(named, OwnNamedWith.NAME),
                **{address: what for address, what in identified.items() if address not in named},
            }
            if len(stated) > 1:
                # Two nodes of one kind state the same text: the value names neither
                for address, what in stated.items():
                    other, holds = next(
                        (other, holds) for other, holds in stated.items() if other != address
                    )
                    rival = f"{other} states the same text as its {_HOLDS_WORD[holds]}"
                    found.append((address, what, rival))
                continue
            ((address, what),) = stated.items()
            if self.rivalled(kind, text, address, what):
                found.append((address, what, self.rival_of(kind, text, address)))
                continue
            found.append((address, what, None))
        return tuple(found)

    def pulled(self, image: adapters.ImageRepository) -> str | None:
        """The one repository of the input an image names; None for none or several, and
        None where another repository of the input could have its name. None as well for
        a repository name over the length cap, which no repository has."""
        found = self.pulled_with(image)
        return found[0][0] if len(found) == 1 and found[0][1] is None else None

    def pulled_with(self, image: adapters.ImageRepository) -> tuple[tuple[str, str | None], ...]:
        """Every repository of the input whose name an image's repository part is, each
        with None where the image names it (``pulled``), and otherwise the clause that
        says which other repository could be the one it means, and why
        (``matched_with``). Empty for a repository name over the length cap."""
        if len("".join(image.repository)) > MAX_PATTERN_LENGTH:
            return ()
        found = [
            (address, kind, repository)
            for address, kind, repository in self.repositories.get(image.repository, ())
            if image.is_named_by(repository)
        ]
        if len(found) > 1:
            return tuple(
                (
                    address,
                    f"{next(other for other, _, _ in found if other != address)} has the same name",
                )
                for address, _, _ in found
            )
        if not found:
            return ()
        address, kind, repository = found[0]
        text = "".join(repository.repository)
        if self.rivalled(kind, text, address, OwnNamedWith.NAME):
            return ((address, self.rival_of(kind, text, address)),)
        return ((address, None),)


# How many other nodes of its kind a value whose text the input does not state is compared
# with at most (``StatedNames._form_rival``)
FORM_RIVALS_COMPARED: Final = 256
# How many last characters of an identifier the nodes of a kind are filed under, for the
# rivals of such a value (``StatedNames._file_ends``)
END_PIECE_LENGTH: Final = 4


def _name_form(node: ScopeNode, graph: AccessScope) -> PolicyValue | None:
    """The form of the name of a node whose name the input does not state as text, where it
    is the same text wherever that form stands (``access_adapters.reference_form``): the
    one name value that is set. None for any other name."""
    values = [value for value in adapters.name_values_of(node, graph) or () if value is not None]
    if len(values) != 1:
        return None
    return adapters.reference_form(values[0], graph)


def _texts_may_be_equal(first: PolicyValue, second: PolicyValue) -> bool:
    """Whether two values could be the same text, with a comparison past its limit counted
    as a match (``name_could_be``)."""
    if first.size > MAX_PATTERN_LENGTH or second.size > MAX_PATTERN_LENGTH:
        return True
    try:
        return texts_equal(first, second) is not Tri.NO
    except MatchLimitError:
        return True


Named = dict[str, list[OwnNamedBy]]
"""The nodes a value names, each with what of the entry names it."""


def together(each: Sequence[tuple[Named, Named]]) -> tuple[Named, Named]:
    """What the options of one choice name together, each option given as what it names in
    every case of its own and what it names in some case only: a node that every option
    names in every case is named in every case, and any other node an option names is named
    in some case only (ACCESS-18, A-2; ACCESS-19, M1, for a choice of maps whose options
    hold choices of their own)."""
    every = set.intersection(*(set(certain) for certain, _ in each)) if each else set()
    certain_found: Named = {}
    some_found: Named = {}
    for certain, possible in each:
        for address, named in certain.items():
            into = certain_found if address in every else some_found
            into.setdefault(address, []).extend(named)
        for address, named in possible.items():
            some_found.setdefault(address, []).extend(named)
    return certain_found, some_found


def ownership(entry: EntryPoint, graph: AccessScope, names: StatedNames | None = None) -> Ownership:
    """What is the entry's own: ``own_targets``, the repositories its image is in, and
    why each target that only a literal value names is its own.

    ``names`` is the index of the graph's stated names; an analysis builds it once and
    passes it for every entry. Without it, it is built here.
    """
    node = graph.get_node(entry.address)
    if node is None:
        return Ownership(frozenset({entry.address}))
    own = _referred_own(entry.address, node, graph)
    if names is None:
        names = StatedNames(graph)
    texts = adapters.configured_texts(node, graph)
    forms = adapters.configured_forms(node, graph)
    images = adapters.container_repositories(node, graph)
    choices = adapters.configured_choices(node, graph)
    uri_options = adapters.container_choice(node, graph)
    maps = adapters.environment_options(node, graph)
    # A variable of a map that is one of several holds a value only under a condition
    chosen_keys = {
        key for option in maps if isinstance(option, MapValue) for key, _ in option.entries
    }
    chosen = Chosen(frozenset(choices) | frozenset(chosen_keys), bool(uri_options))
    unread = unread_configuration(entry.address, node, graph)
    if unread is not None:
        unread = replace(unread, uncollected=names.uncollected)
    unstated = _unstated(node, graph, names)
    if not (texts or forms or images or unstated or choices or uri_options or maps):
        return Ownership(frozenset(own), images, unread=unread)
    matches = _OwnMatches(names, graph)
    for text, variables in texts.items():
        _add_named(matches.reasons, matches.text_named(text, variables))
    for form, variables in forms.items():
        _add_named(matches.reasons, matches.form_named(form, variables))
    for image in images:
        for address in matches.pull(image):
            matches.reasons.setdefault(address, []).extend(_CONTAINER_URI)
    # A choice: each option is a value of its own, and the options are put together
    for variable, options in choices.items():
        matches.combine([(matches.option_named(option, variable), {}) for option in options])
    # A map that is one of several: each option is a map of its own, compared as a map is,
    # and the options are put together (ACCESS-19, M1); an option that sets no map, or one
    # unknown as a whole, names nothing
    if maps:
        matches.combine(
            [
                matches.map_named(option) if isinstance(option, MapValue) else ({}, {})
                for option in maps
            ]
        )
    matches.combine(
        [
            (
                dict.fromkeys(matches.pull(image), list(_CONTAINER_URI))
                if image is not None
                else {},
                {},
            )
            for image in uri_options
        ]
    )
    images, chosen_images = _stated_uri_options(images, uri_options)
    return _owned(entry.address, own, images, chosen_images, matches, unread, unstated, chosen)


def _referred_own(address: str, node: ScopeNode, graph: AccessScope) -> set[str]:
    """The entry and every node of an owned kind that its properties refer to."""
    own = {address}
    # A read of the container URI with text beside it names nothing by itself (ACCESS-19)
    beside_text = adapters.container_reads_beside_text(node, graph)
    for path, reads in node.references.items():
        key = path_key(path)
        for read in reads:
            if not isinstance(read, NodeAttribute) or (key, read) in beside_text:
                continue
            referred = graph.get_node(read.address)
            if referred is not None and adapters.kind_of(referred) not in NOT_OWNED_KINDS:
                own.add(read.address)
    return own


def _add_named(into: dict[str, list[OwnNamedBy]], found: Named) -> None:
    for address, named in found.items():
        into.setdefault(address, []).extend(named)


def _by_variables(variables: tuple[str, ...], what: OwnNamedWith) -> tuple[OwnNamedBy, ...]:
    return tuple(OwnNamedBy(OwnNamedByKind.ENVIRONMENT_VARIABLE, name, what) for name in variables)


class _OwnMatches:
    """What the literal values of one entry name, gathered as ``ownership`` compares them."""

    def __init__(self, names: StatedNames, graph: AccessScope) -> None:
        self.names = names
        self.graph = graph
        self.reasons: dict[str, list[OwnNamedBy]] = {}
        # The nodes a value equals an identifier of and does not name: by what, and the rival
        self.doubts: dict[str, dict[OwnNamedBy, str]] = {}
        # The nodes some option of a choice names and not every one: by what
        self.conditional: dict[str, list[OwnNamedBy]] = {}
        # The matches a rival blocks, whose rivals are of undetermined owner as well
        self.contested: list[Contested] = []
        # The literal values, each with the kinds whose rule is that of a match; a value
        # taken to be a Region names nothing, so it leaves nothing undetermined either, and
        # one that a node states is compared as any other
        # (``access_adapters.taken_to_be_a_region``)
        self.unmatched: list[Unmatched] = []

    def match(self, address: str, rival: str | None, contest: Contested) -> None:
        if rival is None:
            self.reasons.setdefault(address, []).extend(contest.named)
        else:
            self.doubts.setdefault(address, {}).update(dict.fromkeys(contest.named, rival))
            self.contested.append(contest)

    def text_named(self, text: str, variables: tuple[str, ...]) -> Named:
        """What a literal value held by ``variables`` names cleanly; a match a rival blocks
        is contested (``match``), and the value leaves of undetermined owner what a text
        no node of a kind states would (``Unmatched``)."""
        names = self.names
        found: Named = {}
        for address, what, rival in names.matched_with(text):
            kind = names.kind_at(address) or ""
            named = _by_variables(variables, what)
            if rival is None:
                found.setdefault(address, []).extend(named)
            else:
                self.match(address, rival, Contested(kind, address, named, what, text=text))
        if not adapters.taken_to_be_a_region(text, names):
            self.unmatched.append(Unmatched(text, names.stated_kinds(text), variables=variables))
        return found

    def form_named(self, form: PolicyValue, variables: tuple[str, ...]) -> Named:
        """What a value of a form (``access_adapters.reference_form``) names cleanly."""
        names = self.names
        found: Named = {}
        for address, what, rival in names.matched_with_form(form):
            kind = names.kind_at(address) or ""
            named = _by_variables(variables, what)
            if rival is None:
                found.setdefault(address, []).extend(named)
            else:
                self.match(address, rival, Contested(kind, address, named, what, form=form))
        return found

    def pull(self, image: adapters.ImageRepository) -> set[str]:
        """Match one repository the URI, or an option of it, pulls from; the addresses
        it names."""
        names = self.names
        text = "".join(image.repository)
        pulled: set[str] = set()
        named: set[str] = set()
        for address, rival in names.pulled_with(image):
            kind = names.kind_at(address) or ""
            pulled.add(kind)
            if rival is None:
                named.add(address)
                continue
            self.match(
                address,
                rival,
                Contested(kind, address, _CONTAINER_URI, OwnNamedWith.NAME, text=text),
            )
        if len(text) <= MAX_PATTERN_LENGTH:
            self.unmatched.append(Unmatched(text, frozenset(pulled), container_uri=True))
        return named

    def option_named(self, option: Value | None, variable: str) -> Named:
        """What one option of a choice held by ``variable`` names cleanly, compared as a
        whole value is: its text, and its form."""
        found: Named = {}
        option_text = adapters.text_of(option, self.graph)
        if option_text is not None and adapters.can_name_a_resource(option_text):
            _add_named(found, self.text_named(option_text, (variable,)))
        option_form = adapters.reference_form(option, self.graph)
        if option_form is not None:
            _add_named(found, self.form_named(option_form, (variable,)))
        return found

    def map_named(self, variables: MapValue) -> tuple[Named, Named]:
        """What one map of environment variables, an option of a map that is one of
        several, names cleanly in every case and in some case (``together``)."""
        certain: Named = {}
        for text, held in adapters.texts_of_map(variables, self.graph).items():
            _add_named(certain, self.text_named(text, held))
        for form, held in adapters.forms_of_map(variables, self.graph).items():
            _add_named(certain, self.form_named(form, held))
        possible: Named = {}
        for variable, options in adapters.choices_of_map(variables).items():
            every, some = together(
                [(self.option_named(option, variable), {}) for option in options]
            )
            _add_named(certain, every)
            _add_named(possible, some)
        return certain, possible

    def combine(self, each: list[tuple[Named, Named]]) -> None:
        """What the options of one choice name, together: a node that every option names
        is named; one that some option names and not every one is named under a
        condition (ACCESS-18, A-2)."""
        every, some = together(each)
        _add_named(self.reasons, every)
        _add_named(self.conditional, some)


def _stated_uri_options(
    images: tuple[adapters.ImageRepository, ...],
    uri_options: Sequence[adapters.ImageRepository | None],
) -> tuple[tuple[adapters.ImageRepository, ...], tuple[adapters.ImageRepository, ...]]:
    """The repositories the entry's image is in, with the one every option of a container
    URI that is one of several pulls from; else the options, chosen under a condition."""
    stated_options = [image for image in uri_options if image is not None]
    chosen_images: tuple[adapters.ImageRepository, ...] = ()
    if stated_options:
        first = stated_options[0]
        if len(stated_options) == len(uri_options) and all(
            image.is_named_by(first) and first.is_named_by(image) for image in stated_options
        ):
            # Every option pulls from the one repository: a repository outside the input
            # that a grant names by its ARN is the entry's own as for a stated URI
            images = (*images, first)
        else:
            chosen_images = tuple(dict.fromkeys(stated_options))
    return images, chosen_images


def _owned(
    address: str,
    own: set[str],
    images: tuple[adapters.ImageRepository, ...],
    chosen_images: tuple[adapters.ImageRepository, ...],
    matches: _OwnMatches,
    unread: UnreadConfiguration | None,
    unstated: tuple[Unstated, ...],
    chosen: Chosen,
) -> Ownership:
    """The ownership of an entry from what its values were found to name."""
    reasons = {
        target: found
        for target, found in matches.reasons.items()
        if target not in own and target != address
    }
    named_by = MappingProxyType(
        {target: tuple(dict.fromkeys(found)) for target, found in sorted(reasons.items())}
    )
    nodes = frozenset(own | set(named_by))
    # A node that a value names, or that the entry refers to, is its own, whatever
    # another value leaves open
    found_doubts = {
        target: not_own_assumption(address, target, found, chosen)
        for target, found in matches.doubts.items()
        if target not in nodes
    }
    for target, options_named in matches.conditional.items():
        if target not in nodes and target not in found_doubts:
            found_doubts[target] = chosen_assumption(
                address, target, tuple(dict.fromkeys(options_named))
            )
    undetermined = MappingProxyType(dict(sorted(found_doubts.items())))
    rivals = (
        Rivals(
            address,
            tuple(dict.fromkeys(matches.contested)),
            matches.names,
            tuple(matches.unmatched),
            unstated,
            chosen,
        )
        if matches.contested or matches.unmatched or unstated or chosen_images
        else None
    )
    return Ownership(nodes, images, named_by, undetermined, unread, rivals, chosen_images)


def _unstated(node: ScopeNode, graph: AccessScope, names: StatedNames) -> tuple[Unstated, ...]:
    """The values of the entry at ``node`` that the input does not state (``Unstated``): of
    its environment variables (``access_adapters.configured_unstated``), its map of them
    as a whole (``access_adapters.environment_unstated``) and its container URI
    (``access_adapters.container_unstated``)."""
    configured = adapters.configured_unstated(node, graph, names)
    found = [Unstated(value, variables=variables) for value, variables in configured.items()]
    environment = adapters.environment_unstated(node, graph)
    if environment is not None:
        found.append(Unstated(environment, environment=True))
    image = adapters.container_unstated(node, graph, names)
    if image is not None:
        found.append(Unstated(image, container_uri=True))
    return tuple(found)


# What of a node a value equals, in words (``OwnNamedWith``), and with its article
_HOLDS_WORD: Final[Mapping[OwnNamedWith, str]] = {
    OwnNamedWith.NAME: "name",
    OwnNamedWith.ID: "id",
    OwnNamedWith.ARN: "ARN",
}
_A_HOLDS_WORD: Final[Mapping[OwnNamedWith, str]] = {
    OwnNamedWith.NAME: "a name",
    OwnNamedWith.ID: "an id",
    OwnNamedWith.ARN: "an ARN",
}


def _why_not_stated(node: ScopeNode, graph: AccessScope) -> str:
    """Why the input does not state the name of a node, as a clause that starts with
    ``which``: the first part of its name that is not text, or that none is set."""
    values = [value for value in adapters.name_values_of(node, graph) or () if value is not None]
    if not values:
        return "which the input does not set, so AWS makes one when it creates the resource"
    pending: list[Value | None] = list(values)
    while pending:
        value = pending.pop(0)
        if isinstance(value, Choice):
            return "which is one of several, chosen when the input is deployed"
        if not isinstance(value, Scalar):
            return "which the input does not state as text"
        for segment in value.segments:
            if isinstance(segment, Unknown):
                return f"which is not known ({segment.explanation})"
            if isinstance(segment, PseudoParameter):
                return f"which holds {segment.name}, set when the stack is deployed"
            if isinstance(segment, NodeAttribute):
                return f"which is read from {segment.address}, and the input does not state it"
    return "which the input does not state as text"


def _held(entry: str, target: str, named: OwnNamedBy, chosen: Chosen) -> str:
    """What of ``entry`` holds an identifier of ``target``, as a clause: the environment
    variable and what of the target it holds, or the container URI; a value that is a
    choice can hold it (``Chosen``)."""
    if named.by is OwnNamedByKind.CONTAINER_URI:
        return f"the container URI of {entry} {chosen.holds(named)} {target}"
    return (
        f"the environment variable {named.name} of {entry} {chosen.holds(named)} the "
        f"{_HOLDS_WORD[named.holds]} of {target}"
    )


def not_own_assumption(
    entry: str, target: str, found: Mapping[OwnNamedBy, str], chosen: Chosen = NO_CHOICE
) -> PathAssumption:
    """The assumption under which a node that a value of an entry equals an identifier
    of, and does not name, is taken not to be the entry's own (``Ownership.undetermined``).

    One sentence: which values of the entry hold which identifier of the node, which
    other node could carry the same text and why (``found``, by value, as
    ``StatedNames.matched_with`` gives it), and that whose it is cannot be told.
    """
    held = [_held(entry, target, named, chosen) for named in found]
    rivals = " and ".join(dict.fromkeys(found.values()))
    text = (
        f"{_first_upper(' and '.join(held))}, and {rivals}, so whether {target} is the "
        "agent's own cannot be told, and it is taken not to be."
    )
    return PathAssumption(AssumptionKind.NOT_OWN, target, text)


def rival_assumption(
    entry: str, target: str, contest: Contested, clause: str, chosen: Chosen = NO_CHOICE
) -> PathAssumption:
    """The assumption under which a node that could carry the text of a contested match
    is taken not to be the entry's own (``Rivals``): one sentence that names the values
    of the entry, the node whose identifier they equal, and why ``target`` could carry
    the same text (``clause``)."""
    held = [_held(entry, contest.matched, named, chosen) for named in contest.named]
    text = (
        f"{_first_upper(' and '.join(held))}, and {clause}, so whether {target} is the "
        "agent's own cannot be told, and it is taken not to be."
    )
    return PathAssumption(AssumptionKind.NOT_OWN, target, text)


def unmatched_assumption(
    entry: str, target: str, value: Unmatched, clause: str, chosen: Chosen = NO_CHOICE
) -> PathAssumption:
    """The assumption under which a node that could carry the text of a literal value no
    node of its kind states is taken not to be the entry's own (``Rivals``): one sentence
    that names what of the entry holds the value, and why ``target`` could carry the same
    text (``clause``). The text itself is never written: an environment value can be a
    secret. A value that is a choice can hold the text (``Chosen``)."""
    if value.container_uri:
        names = "can name" if chosen.uri else "names"
        held = (
            f"the container URI of {entry} {names} a repository by a text that matches no "
            "repository of the input"
        )
    else:
        variables = value.variables
        can = all(variable in chosen.variables for variable in variables)
        if len(variables) == 1:
            verb = "can hold" if can else "holds"
            held = f"the environment variable {variables[0]} of {entry} {verb} a text"
        else:
            listed = ", ".join(variables[:-1]) + f" and {variables[-1]}"
            verb = "can hold" if can else "hold"
            held = f"the environment variables {listed} of {entry} {verb} a text"
        held += f" that no resource of the same kind as {target} states as its name, id or ARN"
    text = (
        f"{_first_upper(held)}, and {clause}, so whether {target} is the agent's own cannot "
        "be told, and it is taken not to be."
    )
    return PathAssumption(AssumptionKind.NOT_OWN, target, text)


def chosen_assumption(entry: str, target: str, named: tuple[OwnNamedBy, ...]) -> PathAssumption:
    """The assumption under which a target that some option of a value of an entry names,
    and not every one, is taken not to be the entry's own (ACCESS-18, A-2): one sentence
    that names the values and what of the target they hold, that each is one of several,
    chosen when the input is deployed, and that not every one of them names the target."""
    held = [_held(entry, target, item, NO_CHOICE) for item in named]
    each = "it is" if len(held) == 1 else "each is"
    text = (
        f"{_first_upper(' and '.join(held))} only under a condition, as {each} one of "
        f"several values, chosen when the input is deployed, and not every one of them names "
        f"{target}, so whether {target} is the agent's own cannot be told, and it is taken "
        "not to be."
    )
    return PathAssumption(AssumptionKind.NOT_OWN, target, text)


def _holder_order(value: Unstated) -> tuple[int, tuple[str, ...]]:
    """The order in which the values of an entry are named: its environment variables by
    name, then its map of them as a whole, then its container URI."""
    if value.variables:
        return (0, value.variables)
    return (1 if value.environment else 2, ())


# How many more environment variables a sentence names by name; past it, it says how many
OTHER_VARIABLES_NAMED: Final = 4


def _others(values: Sequence[Unstated]) -> str:
    """What of the entry holds the values after the first that bear on a target, as a
    clause: the environment variables by name (at most ``OTHER_VARIABLES_NAMED``, then how
    many more), its map of them as a whole, and its container URI."""
    variables = sorted({variable for value in values for variable in value.variables})
    parts: list[str] = []
    if variables:
        shown = variables[:OTHER_VARIABLES_NAMED]
        rest = len(variables) - len(shown)
        if rest:
            more = "variable" if rest == 1 else "variables"
            listed = ", ".join(shown) + f" and {rest} more {more}"
        elif len(shown) == 1:
            listed = shown[0]
        else:
            listed = ", ".join(shown[:-1]) + f" and {shown[-1]}"
        word = "variable" if len(variables) == 1 else "variables"
        parts.append(f"of the environment {word} {listed}")
    if any(value.environment for value in values):
        parts.append("of any variable of its map of environment variables")
    if any(value.container_uri for value in values):
        parts.append("of its container URI")
    holders = len(variables) + any(value.environment for value in values)
    holders += any(value.container_uri for value in values)
    return ("the value " if holders == 1 else "the values ") + " and ".join(parts)


def unstated_assumption(
    entry: str, target: str, bearing: Sequence[tuple[Unstated, str]]
) -> PathAssumption:
    """The assumption under which a target that an identifier of which could be a value of
    the entry that the input does not state is taken not to be the entry's own
    (``Rivals.unstated_doubt``): one sentence that names what of the entry holds the
    first such value (``bearing``, in the order of ``_holder_order``) and what of it the
    input does not state (``access_adapters.UnstatedValue.why``), and why ``target``
    could have that value (its clause); then, where more values bear on the target, what
    holds each of the others (``_others``), so that every value is named and the
    sentence stays short. What a value holds is never written."""
    value, clause = bearing[0]
    why = value.value.why
    if value.container_uri:
        held = f"the container URI of {entry} names its repository by a value {why}"
    elif value.environment:
        held = (
            f"a variable of the map of environment variables of {entry} could hold any "
            f"value, as the map is a value {why}"
        )
    else:
        variables = value.variables
        if len(variables) == 1:
            held = f"the environment variable {variables[0]} of {entry} holds a value {why}"
        else:
            listed = ", ".join(variables[:-1]) + f" and {variables[-1]}"
            held = f"the environment variables {listed} of {entry} hold a value {why}"
    also = ""
    if len(bearing) > 1:
        others = _others([other for other, _ in bearing[1:]])
        also = (
            f", and {others}, which the input does not state either, could be an "
            f"identifier of {target} as well"
        )
    text = (
        f"{_first_upper(held)}, and {clause}{also}, so whether {target} is the agent's own "
        "cannot be told, and it is taken not to be."
    )
    return PathAssumption(AssumptionKind.NOT_OWN, target, text)


def _first_upper(text: str) -> str:
    return text[:1].upper() + text[1:]


def own_targets(
    entry: EntryPoint, graph: AccessScope, names: StatedNames | None = None
) -> frozenset[str]:
    """The addresses that are the entry's own: reach to them is inventory.

    The rule, in one sentence: an entry's own targets are the entry itself and every
    node its properties refer to directly that is not itself a runtime, a harness or a
    gateway, by reference or by a literal value (below).

    "Refer to directly" is each ``NodeAttribute`` read in ``ScopeNode.references`` of
    the entry, definite or conditional (the role it runs as, its memory, its image
    repository, a code interpreter it is handed). A conditional reference counts,
    because a Terraform plan has no other kind; unknown reach (``AnyInstance``) and
    reads that were not followed do not, and neither does a read of the container URI with
    text beside it, which names nothing by itself: ``<host>/team/${Repo}:latest`` pulls
    from ``team/<Repo's name>`` (``access_adapters.container_reads_beside_text``,
    ACCESS-19). References of other nodes to the entry do not
    make them its own, and neither does a second step: what the entry's memory refers
    to is not the entry's.

    A runtime, a harness and a gateway are never another entry's own, however the entry
    names them (``NOT_OWNED_KINDS``): each is an agent, or a door to agents, with
    callers, a role and guardrails of its own. A coordinator that holds the ARN of a
    worker runtime does not own the worker, so a shell command in the worker is a hop
    into another agent, and changing the worker is tampering and never
    self-modification. The same holds for a gateway with inbound auth, which is no
    entry point: several agents call it, and none of them owns it.

    A node is also the entry's own when the entry's own configuration names it by a
    literal value, deliberately narrowly, and only in two properties of the entry, each
    at its exact path (``access_adapters.ENTRY_CONFIGURATION``):

    - the value of one of the environment variables the entry passes to its code
      (``access_adapters.configured_texts``) is exactly, as a whole value, the name the
      node's ARN is built from (``access_adapters.stated_name_of``), and no other node
      of the same kind could have that name: none states it, and none whose name has a
      part the input does not state (a parameter, ``${AWS::StackName}``, a value known
      only after apply, an option of ``Fn::If``) or that states no name, which AWS then
      makes, could be it (``StatedNames.could_be_named``). The value names the node
      the same way when it is exactly the node's id or its ARN, where the input states
      that identifier as text (a plan over deployed infrastructure, a converted
      snapshot) and no other node of the kind could have it: none states it, and for
      an id none whose name is not known could be named so, which the form of the
      kind's names may rule out (``StatedNames.rivalled``). An empty value, a number, a
      word such as ``true`` or ``none`` and a value over the length cap never name a
      resource (``access_adapters.can_name_a_resource``);
      a tag, a description, a setting and every other property name nothing;
    - or the node is a repository that the entry's container URI, in the property that
      states its artifact, pulls from (``access_adapters.container_repositories``): the
      repository part of the URI is the node's name, with the same account and Region
      wherever both state them, and no other repository could have that name, in the
      same sense; a repository part over the length cap names none.

    Never by a substring or a prefix, and never from a value with a part the input
    does not state (a parameter, an unknown value), with one exception: a value of an
    environment variable that is the same unresolved reference as the name of the node
    (the same template parameter, pseudo parameter or reference to an attribute, with
    the same text around it, read from the normalized value:
    ``access_adapters.reference_form``) is the same text for certain, and names the node
    under the same rule: where no other node of the kind could have that text
    (``StatedNames.matched_with_form``). A value that is, as a whole, one reference to a
    node's name is that name for every other node (``access_adapters.text_of``, ACCESS-19,
    M2). A value that is one of several (``ir.Choice``), at any level of the map of
    environment variables, is compared option by option: a node every option names is the
    entry's own, and one that some option names and not every one is of undetermined owner
    (``chosen_assumption``, ACCESS-18, A-2; ``together``, ACCESS-19, M1). A literal that equals a
    name is read as naming it, even where the input meant something else by it; the
    blast radius says which value made a target the entry's own, and what of the target
    it equals (``Ownership.named_by``).
    ``Ownership`` adds the repositories outside the input that the URI names by a
    literal ARN, and says which targets that are not the entry's own may be: a node of
    a kind of which no node states the text of a literal value is proven not to be the
    entry's own only where its name cannot be that text, and a target only where none
    of its identifiers could be a value of the entry that the input does not state
    (``Rivals``, ``Unstated``). A value that is, as a whole, a Region code of the
    partition the input is deployed to, ``${AWS::Region}`` or ``${AWS::AccountId}`` is
    taken to be a Region or an account, and to leave nothing undetermined, only where no
    node states it, as text or as the same pseudo parameter; a node that does is named
    by it under the rule above (``access_adapters.taken_to_be_a_region``,
    ``access_adapters.unstated_value``).
    """
    return ownership(entry, graph, names).nodes


def role_is_shared(role: RoleModel, entries: Sequence[EntryPoint]) -> bool:
    """Whether two or more entry points run as the role.

    Counts the entries among ``role.bound``, with definite and conditional bindings
    alike. Resources that are no entry (a code interpreter, a Lambda function) do not
    count: the predicate is about one agent acting on what was granted to another.
    """
    addresses = {entry.address for entry in entries}
    return len({binding.address for binding in role.bound if binding.address in addresses}) > 1


def gate_state(gate: Gate, target: ScopeNode) -> Tri:
    """Whether a gate holds of a target: yes, no, or cannot tell.

    Read from the derived facts of the node: ``inbound_auth`` for
    ``TARGET_USES_IAM_INBOUND_AUTH`` (``aws_iam`` is yes, any other definite value is
    no) and ``has_execution_role`` for ``TARGET_HAS_EXECUTION_ROLE``. A fact that is
    unknown or missing is ``MAYBE``, which makes the hop conditional with a ``GATE``
    assumption; ``NO`` means the hop does not exist. A node of a kind the gate does not
    apply to is ``YES``.

    ``TARGET_IS_OWN`` and ``TARGET_IS_NOT_OWN`` are no facts of a target: whose it is
    depends on the entry, and the traversal decides them. Neither is
    ``TARGET_RESOURCE_POLICY_ADMITS_CALLER``: what a resource policy takes away depends
    on the role and the action, and is asked where a role is asked about
    (``access_iam.Questions.admitted``). Here all three are ``YES``.
    """
    kind = adapters.kind_of(target)
    facts = adapters.facts_of(target)
    if gate is Gate.TARGET_USES_IAM_INBOUND_AUTH:
        if kind not in adapters.INBOUND_AUTH_KINDS:
            return Tri.YES
        auth = facts.get(adapters.INBOUND_AUTH_FACT)
        if not isinstance(auth, str) or auth not in adapters.INBOUND_AUTH_VALUES:
            return Tri.MAYBE
        return Tri.YES if auth == adapters.IAM_INBOUND_AUTH else Tri.NO
    if gate is Gate.TARGET_HAS_EXECUTION_ROLE:
        if kind not in adapters.OPTIONAL_ROLE_KINDS:
            return Tri.YES
        attached = facts.get(adapters.HAS_EXECUTION_ROLE_FACT)
        if attached is True:
            return Tri.YES
        return Tri.NO if attached is False else Tri.MAYBE
    return Tri.YES


def is_direct_finding(
    *,
    own: bool,
    hop: HopKind,
    certainty: ReachCertainty,
    scope: GrantScope,
    shared: bool,
    into_agent: bool = False,
) -> bool:
    """Whether a reach in one hop, with the entry's own role, is a path threat.

    ``own`` says the target is one of ``own_targets``; ``hop`` is the kind of the hop;
    ``certainty`` its certainty; ``scope`` the scope of the grants it cites (the module
    docstring says how several grants combine); ``shared`` is ``role_is_shared`` of the
    entry's role; ``into_agent`` says that the hop runs code inside another agent: an
    ``ASSUME`` hop whose destination is a runtime or a harness.

    True exactly when all of these hold:

    - the target is not the entry's own;
    - the certainty is definite or conditional;
    - the hop acts on its destination (``INFLUENCE`` or ``ACCESS``), or it is an
      ``ASSUME`` hop into another agent. Gaining any other role is not a finding by
      itself, what the gained role adds is (``is_escalation_finding``);
    - the grant is ``UNSCOPED``, or the role is shared.

    So a grant written for exactly this node, on a role only this entry runs as, is
    inventory: someone gave this agent this resource. The same grant on a role two
    agents run as is a finding for the agent the resource is not the own of.
    """
    if own or certainty is ReachCertainty.UNKNOWN:
        return False
    if hop is HopKind.ASSUME and not into_agent:
        return False
    return scope is GrantScope.UNSCOPED or shared


def is_escalation_finding(
    *,
    own: bool,
    hop: HopKind,
    certainty: ReachCertainty,
    without: ReachCertainty | None,
    into_agent: bool = False,
) -> bool:
    """Whether a reach through gained roles is a path threat.

    For a path of two or more hops. ``own``, ``hop`` and ``certainty`` are those of the
    target, the last hop and the whole path. ``without`` is the best certainty with
    which the entry reaches the same target with the same capability in fewer hops,
    None when it does not. ``into_agent`` is as in ``is_direct_finding``, for the last
    hop.

    True exactly when all of these hold:

    - the target is not the entry's own;
    - the certainty of the path is definite or conditional;
    - the last hop acts on its destination (``INFLUENCE`` or ``ACCESS``), or it is an
      ``ASSUME`` hop into another agent;
    - the entry could not do it in fewer hops, or only less surely: ``without`` is None
      or ranks below ``certainty``.

    The scope of the grants does not matter here: the gained role may hold a grant
    written for exactly that node, and the finding is that the entry reaches it at all.
    A gained role that adds nothing the entry could not do raises nothing; the hop that
    gains it stays inventory.
    """
    if own or certainty is ReachCertainty.UNKNOWN:
        return False
    if hop is HopKind.ASSUME and not into_agent:
        return False
    return without is None or without.rank < certainty.rank


def is_unscoped_grant_finding(
    *, certainty: ReachCertainty, scope: GrantScope, reached_from_entry: bool
) -> bool:
    """Whether a role's grant for a capability raises the role-level finding.

    True exactly when the role is one an entry acts with (its own or a gained one), the
    capability holds on a scope that is ``UNSCOPED``, and the certainty is definite or
    conditional. One finding per role and capability, whether the scope covers no node
    of the input or a thousand. A role no entry reaches raises nothing.

    For this finding a scope is ``UNSCOPED`` when it is not confined to named
    resources: ``*``, a glob or an exclusion, for every action the capability needs,
    in every place it asks on, and able to name a target of the capability there (the
    module docstring says how that is decided). One resource named by text is a named
    resource, and so is one node of the input with what continues its ARN: the
    analysis passes such a scope as ``TARGET`` here.
    """
    return (
        reached_from_entry
        and scope is GrantScope.UNSCOPED
        and certainty is not ReachCertainty.UNKNOWN
    )


# -- The analysis ------------------------------------------------------------------------------


@dataclass(frozen=True)
class ThroughHop:
    """One hop by which an entry gains a role, with what the hop uses.

    ``on`` is the resource whose role the hop gains: the runtime the entry runs a
    command in, the code interpreter it starts. ``by`` is the role that makes the hop
    where the hop gains a role itself, as ``sts.assume`` does: the role that assumes.
    Exactly one of the two is set.
    """

    capability: str
    on: str = ""
    by: str = ""

    def __post_init__(self) -> None:
        if bool(self.on) == bool(self.by):
            raise ValueError("a hop uses a resource or a role, one of the two")

    def to_dict(self) -> dict[str, str]:
        used = {"on": self.on} if self.on else {"by": self.by}
        return {"capability": self.capability, **used}


@dataclass(frozen=True)
class ActsThrough:
    """An entry that does not run as a role and acts with it through hops.

    ``agent`` is the entry, and ``hops`` the hops that gain it the role, in order, from
    the entry to the role (``ThroughHop``).
    """

    agent: str
    hops: tuple[ThroughHop, ...]

    def __post_init__(self) -> None:
        if not self.hops:
            raise ValueError("an entry acts with a role through at least one hop")

    def to_dict(self) -> dict[str, object]:
        return {"agent": self.agent, "hops": [hop.to_dict() for hop in self.hops]}


@dataclass(frozen=True)
class UnscopedGrant:
    """A role holds a capability on a scope that is not confined to named resources.

    ``role`` is the address of the role, ``evidence`` the grants (one per action the
    capability needs), ``certainty`` that of the weakest, and ``agents`` the addresses
    of the entries that act with the role, sorted: those that run as it and those that
    reach it only through a hop. ``through`` says, for each of the latter, by which hop
    (``ActsThrough``), sorted; an entry of ``agents`` that is not in it runs as the role.

    A conditional finding says what it rests on, as a path does. What a statement
    rests on (a Condition, a Deny that may apply) is on its evidence entry.
    ``assumptions`` are what the finding rests on beyond what its statements say of
    themselves: a pattern of which it cannot be told whether it names a resource of
    the kind, and the open points of the capability catalog (an action that lists no
    resource type and is granted on less than ``*``, an update that names a role
    without the permission to pass it, a kind of target no source settles). A definite
    finding rests on nothing and has none.
    """

    role: str
    capability: str
    certainty: ReachCertainty
    evidence: tuple[GrantEvidence, ...]
    agents: tuple[str, ...]
    assumptions: tuple[PathAssumption, ...] = ()
    through: tuple[ActsThrough, ...] = ()

    @property
    def running_as(self) -> tuple[str, ...]:
        """The entries that run as the role: ``agents`` without those of ``through``."""
        reaching = {entry.agent for entry in self.through}
        return tuple(agent for agent in self.agents if agent not in reaching)

    def __post_init__(self) -> None:
        if self.certainty is ReachCertainty.UNKNOWN:
            raise ValueError("a grant of unknown certainty is not a finding")
        if not {entry.agent for entry in self.through} <= set(self.agents):
            raise ValueError("an entry that acts with the role through a hop is one of agents")
        if len({entry.agent for entry in self.through}) != len(self.through):
            raise ValueError("an entry acts with the role through one hop")
        if not self.evidence:
            raise ValueError("an unscoped grant needs the statement it is in as evidence")
        if not self.agents:
            raise ValueError("a role no entry acts with raises no finding")
        stated = bool(self.assumptions) or any(entry.assumptions for entry in self.evidence)
        if self.certainty is ReachCertainty.CONDITIONAL and not stated:
            raise ValueError("a conditional finding says what it rests on")
        if self.certainty is ReachCertainty.DEFINITE and self.assumptions:
            raise ValueError("a definite finding rests on no assumption")

    def to_metadata(self) -> dict[str, Any]:
        """The entries of ``Threat.metadata`` that carry this finding."""
        found: dict[str, Any] = {
            METADATA_CLASS: PathClass.UNSCOPED_GRANT.value,
            METADATA_CAPABILITY: self.capability,
            METADATA_CERTAINTY: self.certainty.value,
            METADATA_EVIDENCE: [entry.to_dict() for entry in self.evidence],
            METADATA_AGENTS: list(self.agents),
        }
        if self.assumptions:
            found[METADATA_ASSUMPTIONS] = [entry.to_dict() for entry in self.assumptions]
        if self.through:
            found[METADATA_AGENTS_THROUGH_A_HOP] = [entry.to_dict() for entry in self.through]
        return found


@dataclass(frozen=True)
class AccessAnalysis:
    """What ``analyze`` found.

    ``entries`` are the entry points, sorted by address. ``paths`` are the path
    findings, at most ``MAX_PATH_THREATS_PER_ENTRY`` per entry and one per entry,
    target and capability, sorted by entry and then by ``AgentPath.order_key``.
    ``unscoped`` are the role-level findings, sorted by role and capability.
    ``not_evaluable`` lists the roles that were not evaluated in full, one entry per
    role and reason, sorted: the roles the entries act with, and the roles a hop could
    not be decided for because their trust policy could not be read. ``blast_radius``
    has one entry per entry point, in the
    order of ``entries``. ``operations`` counts the questions put to the IAM evaluator
    (``grants``, ``decide``, ``trust``); the scaling test asserts on it.
    """

    entries: tuple[EntryPoint, ...] = ()
    paths: tuple[AgentPath, ...] = ()
    unscoped: tuple[UnscopedGrant, ...] = ()
    not_evaluable: tuple[NotEvaluable, ...] = ()
    blast_radius: tuple[AgentBlastRadius, ...] = ()
    operations: int = 0
    # The Allow statements of the roles the entries act with that allow a call only when
    # a service makes it (``access_iam.allowed_only_through_a_service``), set aside for
    # the roles' own reach; sorted by role, policy and position
    set_aside: tuple[AllowSetAside, ...] = ()


_ENTRY_KINDS: Final[Mapping[str, EntryKind]] = {kind.value: kind for kind in EntryKind}


def entry_points(
    graph: AccessScope,
    roles: RoleAssembly,  # noqa: ARG001 - decides nothing here; see the docstring
) -> tuple[EntryPoint, ...]:
    """The entry points of a graph, sorted by address; see ``EntryPoint``.

    Read from the derived facts of each node: its kind, and for a gateway its inbound
    auth. An entry that the input creates only under a condition is conditional, with
    the assumption that names the condition. An entry whose role is not in ``roles`` is
    still an entry: it has an empty reach and a ``NotEvaluable`` entry that says why.
    So ``roles`` decides nothing here; it is taken so that the callers of the analysis
    pass what belongs together.
    """
    found: list[EntryPoint] = []
    for address, node in sorted(graph.nodes.items()):
        kind = _ENTRY_KINDS.get(adapters.kind_of(node) or "")
        if kind is None:
            continue
        assumptions: list[PathAssumption] = []
        if kind is EntryKind.GATEWAY:
            auth = adapters.facts_of(node).get(adapters.INBOUND_AUTH_FACT)
            if isinstance(auth, str) and auth in adapters.INBOUND_AUTH_VALUES:
                if auth != adapters.NO_INBOUND_AUTH:
                    continue
            else:
                assumptions.append(
                    PathAssumption(
                        AssumptionKind.GATE,
                        address,
                        "The inbound auth of the gateway is not known; it is taken to "
                        "accept anyone.",
                    )
                )
        there = adapters.while_it_exists(node)
        if there is not None:
            assumptions.append(there)
        certainty = ReachCertainty.CONDITIONAL if assumptions else ReachCertainty.DEFINITE
        found.append(EntryPoint(address, kind, certainty, tuple(assumptions)))
    return tuple(found)


def _resource_kind(node: ScopeNode, kinds: frozenset[str]) -> str | None:
    """The catalog's name for what a node is, when a capability applies to it."""
    kind = adapters.kind_of(node)
    if kind is not None and kind in kinds:
        return kind
    return node.resource_type if node.resource_type in kinds else None


def targets(graph: AccessScope, catalog: CapabilityCatalog) -> tuple[Target, ...]:
    """The nodes a capability of the catalog applies to, sorted by address.

    A node is named by its ``kind`` fact when a capability names that kind, and by its
    resource type otherwise. External targets are not listed here; they come out of the
    scopes of the grants.
    """
    kinds = frozenset(
        kind for capability in catalog.capabilities() for kind in capability.target_kinds
    )
    found: list[Target] = []
    for address, node in sorted(graph.nodes.items()):
        kind = _resource_kind(node, kinds)
        if kind is not None:
            found.append(Target(address, TargetKind.NODE, kind))
    return tuple(found)


def analysis_premises(graph: AccessScope, *, arns: NodeArns | None = None) -> Premises:
    """What every question to the evaluator may take as given.

    Bindings, which are facts and do not lower a certainty:

    - what ``arns`` knows to hold between the forms of the ARN of a node
      (``NodeArns.bindings``; by default ``access_adapters.RoleArns``): its ARN
      reference bound to the composed form of its ARN (the ARN format of its type with
      ``PARTITION_REFERENCE``, ``REGION_REFERENCE`` and ``ACCOUNT_REFERENCE`` and the
      id or name reference of the node), so that a policy that spells the ARN out
      matches the node as one that names it by reference does;
    - ``PARTITION_REFERENCE`` bound to the one partition the literal ARNs of the input
      name outside its policy documents, and to ``aws`` when nothing names any. A role
      can never reach a resource of another partition, so a statement that names
      another partition than the deployment's grants nothing, and a template is taken
      to be deployed where its own ARNs point. The statements being judged are no
      evidence of it: when only a policy document names a partition other than
      ``aws``, or the literal ARNs name more than one, nothing is bound, and a pattern
      that writes out a partition matches under the assumption that the input is
      deployed there (``access_iam.Questions.partition_taken`` for a wildcard grant).
      The partition is the one role assembly reads its managed policy ARNs with
      (``threatcode.iam.roles.deployment_partition``): one function says where the
      input is deployed, and it reads properties that share or contain themselves in
      the time they take in memory.

    Never bound: the account and the region. A literal account or region in a pattern
    matches a node only under an assumption that it is the deployment's own
    (``iam.Assumption`` on ``ACCOUNT_REFERENCE`` or ``REGION_REFERENCE``), which makes
    the answer conditional and names the assumption. An assumption is a reference and
    the text it is taken to have, and that text is the one the pattern in question
    writes, so the assumptions are not part of what this function returns: they are
    added per question, from the patterns of the role that is asked about
    (``access_iam.proposed_assumptions``). They are offered only for these two
    references and for the partition when it is not bound; never for a node reference,
    a parameter or an import.
    """
    source: NodeArns = arns if arns is not None else adapters.RoleArns(graph.nodes)
    bindings: dict[str, Binding] = {}
    partition = deployment_partition(graph)
    if partition is not None:
        bindings[PARTITION_REFERENCE] = Binding(PARTITION_REFERENCE, partition)
    nodes = [node for _, node in sorted(graph.nodes.items())]
    for binding in source.bindings(nodes):
        if binding.ref:
            bindings.setdefault(binding.ref, binding)
    return Premises(bindings=tuple(bindings.values()))


def analyze(
    graph: AccessScope,
    roles: RoleAssembly,
    catalog: CapabilityCatalog,
    *,
    arns: NodeArns | None = None,
) -> AccessAnalysis:
    """Work out what every entry point of ``graph`` can reach.

    The module docstring is the specification: the model, how a role's reach is worked
    out, when a hop exists and how sure it is, the two finding predicates, the
    role-level finding, the caps and what happens past them. ``arns`` says what the ARN
    of a node is; by default that is ``threatcode.iam.roles.node_arn``.

    It never raises for a graph the parsers can produce and a catalog that passes its
    own checks: a role it fails on is listed as not evaluable. A graph without an entry
    point gives an empty result without asking the evaluator anything. The number of
    questions to the evaluator grows linearly with the number of roles plus the number
    of targets: a role is evaluated once however many entries act with it, and a grant
    on one node is asked about for that node only.
    """
    from threatcode.agentcore import access_paths

    return access_paths.run(graph, roles, catalog, arns)


def threats(
    analysis: AccessAnalysis, catalog: CapabilityCatalog, graph: AccessScope
) -> list[Threat]:
    """The threats of an analysis, in a fixed order.

    Every threat has the source ``ThreatSource.AGENT_PATH``, the rule id of its class
    (``path_rule_id``) and the id ``path_threat_id`` gives for what its docstring says
    each class passes.

    - A path: ``Threat.agent_path`` is the path; the severity is ``path_severity`` of the
      capability's severity and the path's certainty, the confidence
      ``path_confidence``; ``resource_address`` and ``resource_type`` are those of the
      entry; the metadata holds the class, the capability, the certainty and the
      catalog's metadata of the capability.
    - An unscoped grant: ``resource_address`` is the role; severity and confidence by
      the same mapping; the metadata is ``UnscopedGrant.to_metadata()`` and the
      catalog's metadata.
    - A role that is not evaluable: one threat per role, severity info, confidence
      1.0, ``resource_address`` the role, or the resource that names it when the role
      is no node of the input; ``METADATA_REASONS`` lists its gaps.

    The order: paths as in ``analysis.paths``, then unscoped grants, then the roles
    that are not evaluable.
    """
    from threatcode.agentcore import access_threats

    return access_threats.render(analysis, catalog, graph.nodes)

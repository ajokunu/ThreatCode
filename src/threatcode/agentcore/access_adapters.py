"""Where the access analysis meets what the other streams build: one function each.

The analysis (``threatcode.agentcore.access``) is pure logic over its own types. What
it needs from the other parts of the AgentCore work comes in through this module and
through ``access_iam`` (the IAM evaluator), so that wiring a part in, or following a
change of its interface, is a change of a few lines in one place:

- ``facts_of`` and ``kind_of``: the derived facts of a node (``_tc``). The names and
  values below are those of the typed model of stream KNOW
  (``threatcode.agentcore.model``); the tests hold them equal once that module exists.
- ``NodeArns``: the ARN of a node as the policies of the same input refer to it, and
  the bindings that tie the forms of that ARN together. The default, ``RoleArns``, is
  ``threatcode.iam.roles.node_arn`` of stream ROLES.
- ``graph_roles``: the role assembly of a graph (``InfraGraph.roles`` of stream ROLES).
- ``default_catalog``: the capability catalog (``threatcode.agentcore.capabilities`` of
  stream KNOW), adapted to ``access.CapabilityCatalog``.

Nothing here decides anything about access.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Final, Protocol

from threatcode.agentcore.normalize import KIND_FACT, PROBLEM_FACT, TC_KEY, UNKNOWN
from threatcode.iam import roles as iam_roles
from threatcode.iam.evaluate import Binding
from threatcode.iam.policy import PolicyValue, Segment
from threatcode.iam.roles import RoleAssembly

if TYPE_CHECKING:
    from threatcode.agentcore.access import Capability, CapabilityCatalog
    from threatcode.ir.graph import InfraGraph
    from threatcode.ir.nodes import InfraNode

__all__ = [
    "AGENT_KINDS",
    "BROWSER",
    "CODE_INTERPRETER",
    "GATEWAY",
    "HARNESS",
    "HAS_EXECUTION_ROLE_FACT",
    "IAM_INBOUND_AUTH",
    "INBOUND_AUTH_FACT",
    "INBOUND_AUTH_KINDS",
    "INBOUND_AUTH_VALUES",
    "NO_INBOUND_AUTH",
    "OPTIONAL_ROLE_KINDS",
    "RUNTIME",
    "EmptyCatalog",
    "NodeArns",
    "RoleArns",
    "composed_arn",
    "default_catalog",
    "facts_of",
    "graph_roles",
    "kind_of",
    "normalization_problem",
]

# -- Derived facts (stream KNOW: threatcode.agentcore.model) -----------------------------------

# Values of the `kind` fact (model.Kind)
RUNTIME: Final = "runtime"
HARNESS: Final = "harness"
GATEWAY: Final = "gateway"
CODE_INTERPRETER: Final = "code_interpreter"
BROWSER: Final = "browser"

# The kinds that run an agent (model.AGENT_KINDS)
AGENT_KINDS: Final = frozenset({RUNTIME, HARNESS})
# The kinds that carry the `inbound_auth` fact
INBOUND_AUTH_KINDS: Final = frozenset({RUNTIME, HARNESS, GATEWAY})
# The kinds whose execution role is optional and that carry `has_execution_role`
# (model.OPTIONAL_ROLE_KINDS)
OPTIONAL_ROLE_KINDS: Final = frozenset({CODE_INTERPRETER, BROWSER})

INBOUND_AUTH_FACT: Final = "inbound_auth"
HAS_EXECUTION_ROLE_FACT: Final = "has_execution_role"
# Values of `inbound_auth` (model.InboundAuth, without its unknown member). A value
# outside this set is read as unknown, as the typed model reads it.
IAM_INBOUND_AUTH: Final = "aws_iam"
NO_INBOUND_AUTH: Final = "none"
INBOUND_AUTH_VALUES: Final = frozenset(
    {IAM_INBOUND_AUTH, "custom_jwt", NO_INBOUND_AUTH, "authenticate_only"}
)

_NO_FACTS: Final[Mapping[str, object]] = {}


def facts_of(node: InfraNode) -> Mapping[str, object]:
    """The derived facts of a node: the mapping under ``_tc``, empty when it has none.

    At merge this can become ``model.facts_of(node.properties) or {}``; the behaviour is
    the same.
    """
    properties = node.properties
    found = properties.get(TC_KEY) if isinstance(properties, Mapping) else None
    return found if isinstance(found, Mapping) else _NO_FACTS


def kind_of(node: InfraNode) -> str | None:
    """The ``kind`` fact of a node; None for a node that states none."""
    kind = facts_of(node).get(KIND_FACT)
    if isinstance(kind, str) and kind and kind != UNKNOWN:
        return kind
    return None


def normalization_problem(node: InfraNode) -> str | None:
    """The sentence the normalizer left on a node it failed on; None when it did not."""
    problem = facts_of(node).get(PROBLEM_FACT)
    return problem if isinstance(problem, str) and problem else None


# -- The ARN of a node (stream ROLES: threatcode.iam.roles.node_arn) ---------------------------


class NodeArns(Protocol):
    """The ARN of each node, in the form the questions to the evaluator use."""

    def arn(self, node: InfraNode) -> PolicyValue:
        """The ARN of ``node`` as the policies of the same input refer to it."""
        ...

    def bindings(self, nodes: Sequence[InfraNode]) -> tuple[Binding, ...]:
        """What is known to hold between the forms of the ARNs of ``nodes``: facts."""
        ...


_FORMAT_VARIABLE: Final = re.compile(r"\$\{([^}]*)\}")
# The variables of an ARN format that every format writes the same way
_PLACES: Final[Mapping[str, str]] = {
    "Partition": "AWS::Partition",
    "Region": "AWS::Region",
    "Account": "AWS::AccountId",
}
_NAMING: Final = (iam_roles.ID, iam_roles.NAME)


def composed_arn(arn_format: str, named: Mapping[str, tuple[str, str]]) -> PolicyValue | None:
    """An ARN written out from the ARN format of its resource type.

    ``arn_format`` is a format of the vendored service reference, for example
    ``arn:${Partition}:bedrock-agentcore:${Region}:${Account}:runtime/${RuntimeId}``.
    The partition, the region and the account become the references of the deployment
    (``PARTITION_REFERENCE`` and the two beside it). ``named`` says, for every other
    variable, which node it names and by which attribute: its address and ``ID`` or
    ``NAME``; a resource that lies under another names both (the engine and the policy).
    Each becomes the reference of that attribute of that node, which is text AWS
    generates or constrains and holds no colon.

    This is the value the reference of a node's ARN is bound to, so that a policy that
    spells the ARN out matches the node as one that names it by reference does.

    None when the format has a variable ``named`` does not cover, or names an attribute
    that is neither an id nor a name: nothing is bound then, and nothing is guessed.
    """
    parts: list[str | Segment] = []
    position = 0
    for found in _FORMAT_VARIABLE.finditer(arn_format):
        parts.append(arn_format[position : found.start()])
        position = found.end()
        variable = found.group(1)
        place = _PLACES.get(variable)
        if place is not None:
            parts.append(iam_roles.pseudo_parameter_segment(place))
            continue
        node = named.get(variable)
        if node is None or node[1] not in _NAMING:
            return None
        shape = iam_roles.AttributeShape(node[1], literal=True, colons=0)
        parts.append(iam_roles.node_attribute_segment(node[0], shape))
    parts.append(arn_format[position:])
    return PolicyValue.of(*parts)


class RoleArns:
    """The ARNs as stream ROLES gives them: ``threatcode.iam.roles.node_arn``.

    ``bindings`` is where the composed form of an ARN goes: for each node the reference
    of its ARN (``node_reference(address, ARN)``) bound to ``composed_arn`` of the ARN
    format of its type, so that a policy that spells the ARN out matches the node as
    one that names it by reference does. That needs a binding whose text is a
    ``PolicyValue`` (the second IAM fix round), the ARN format of each target kind (the
    capability catalog reads them from the vendored service reference) and the id or
    name attribute of each type (the identity table of stream ROLES). Until they are
    wired in there is nothing to bind, and a wildcard that a template writes with the
    partition, region and account of the stack does not provably cover a node, so its
    reach is unknown and no path is reported for it.

    One more thing rests on the form of the ARN. The analysis takes the nodes an ARN
    names beside its own as the parents of the node (a policy engine for its policies),
    so that a grant on what lies under an engine reaches its policies. An ARN that is
    one reference names no parent; once the composed form is bound, the parents are the
    nodes that form names, and ``access_reach.RoleReaches._parents`` has to read them
    from the binding.
    """

    def arn(self, node: InfraNode) -> PolicyValue:
        return iam_roles.node_arn(node)

    def bindings(self, nodes: Sequence[InfraNode]) -> tuple[Binding, ...]:
        return ()


# -- The roles of a graph (stream ROLES: InfraGraph.roles) -------------------------------------


def graph_roles(graph: InfraGraph) -> RoleAssembly:
    """The role assembly of a graph; an empty one for a graph that carries none.

    ``InfraGraph.roles`` is added by stream ROLES. A graph built before that stream
    lands, or by hand, has no such attribute, and then no role is known: every entry
    point is reported with a role that could not be evaluated.
    """
    found = getattr(graph, "roles", None)
    return found if isinstance(found, RoleAssembly) else RoleAssembly()


# -- The capability catalog (stream KNOW: threatcode.agentcore.capabilities) -------------------


class EmptyCatalog:
    """A catalog without capabilities: nothing is asked and nothing is reached."""

    def capabilities(self) -> Sequence[Capability]:
        return ()

    def get(self, capability_id: str) -> Capability | None:
        return None


def default_catalog() -> CapabilityCatalog:
    """The catalog the engine analyzes with.

    The real one is ``threatcode.agentcore.capabilities`` of stream KNOW, which this
    branch does not hold. Until it is merged this is an empty catalog: entry points are
    found and their roles are listed, and no capability is asked about. At merge this
    function returns the adapted catalog.

    What an entry has to state is ``access.Capability``. How the catalog of stream KNOW,
    as it stood when this was written, maps onto it:

    - a requirement on the target with one action goes to ``all_of``, one with several
      actions to ``any_of``; the analysis takes one such group per capability;
    - a requirement on any resource is ``Elsewhere(actions)``, which asks on ``*``; one on
      a resource the caller creates, or on the caller's workload identity, is
      ``Elsewhere(actions, probes)`` with one probe per resource type: its ARN format
      written with the partition, region and account references and an anonymous
      literal segment for every other variable, which only a wildcard grant covers. An
      action that AWS's own policies also grant on ARN patterns of a type is asked on a
      probe of that type, which a grant on ``*`` covers as well;
    - a target is named by the ``kind`` fact of its AgentCore kind, or by the ThreatCode
      resource type that declares it; a further resource type of the same target that
      lies under it (the endpoint of a runtime) is a suffix in ``sub_resources``;
    - the gates on inbound auth, the execution role and whose the target is map by name;
      "the role trusts the service" is ``passes_role_to``; "the role trusts the caller"
      needs nothing, because ``sts:AssumeRole`` is asked with the trust policy;
    - ``hop``: assume stays; influence is ``ACCESS`` for a read or write of data (a
      memory read, an image pull, a secret, a vault, a bucket or table) and
      ``INFLUENCE`` for what acts on another agent (an invoke, a memory write, a change
      of its configuration);
    - the summary, the OWASP and ATT&CK ids (``mitre.techniques``), the facts, the
      provenance and the caveats go to ``metadata``.

    What the shape cannot say yet: an action that counts only with ``iam:PassRole`` on
    the role the target runs as, and a policy on the target itself (a resource policy of
    a runtime), which no question reads.
    """
    return EmptyCatalog()

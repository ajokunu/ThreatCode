"""Why a resource whose existence is conditional may not exist, in words.

Role assembly (``threatcode.iam.assembly``) says it of an agent or a resource that names a
role, and the access analysis (``access_adapters.while_it_exists``) of a hop's target; both
take the sentence from here, so the same node is never given two reasons.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from threatcode.agentcore.access_scope import ScopeNode


def why_it_may_not_exist(node: ScopeNode) -> str:
    """Why a node whose existence is conditional may not exist, as a clause on it.

    Three reasons, told apart by what the node's resolution holds:

    - a condition of the template: a resource with a ``Condition`` (named), or one a
      transform generated from a resource the template does not settle;
    - a count or for_each that the input does not settle: a Terraform block (its address,
      after any ``<input>::`` prefix, holds a dot, which no logical id of a template does)
      that 1.0.0 created by a variable default, or left out (``UnitResolution.left_out``);
    - a read of a snapshot that did not return: a resource whose resolution holds a value
      not collected (``parsers.agentcore_snapshot.documents_of_unknown_existence``), which
      only a snapshot's has.
    """
    # The snapshot parser imports the collector, which imports the access analysis
    from threatcode.parsers.agentcore_snapshot import not_collected_in

    if node.condition:
        return (
            f"{node.id} is created only when the condition {node.condition} of the template holds"
        )
    if not_collected_in(node.resolution.resolved):
        return (
            f"{node.id} is a resource whose read did not return, so whether it exists is not known"
        )
    if "." in node.id.rsplit("::", 1)[-1]:
        return (
            f"{node.id} is created only when a count or for_each that the input does not "
            "settle creates it"
        )
    return f"{node.id} is created only when a condition of the template holds"

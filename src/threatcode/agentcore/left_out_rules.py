"""The AgentCore rules on the blocks of an input that 1.0.0 left out.

1.0.0 evaluates a Terraform ``count`` or ``for_each`` with variable defaults and drops a
block that comes to nothing by them (``hcl.default_disabled``); a snapshot leaves out a
document whose read did not return. Neither is proof that the resource is not deployed,
so the parsers record such a block in ``UnitResolution.left_out`` and the analysis reads
it as a node of its input that exists under a condition (``access_scope``). The rules of
``bedrock_agentcore.yml`` (the resource rules, and the role rules gated on
``_tc.is_agentcore_execution_role``) judge it here, from the facts its node holds: those
the normalizer derives from the block as written under the strict reading (no variable
default, local, module output or data source is proof, and an unknown fires nothing) and
those the role pass adds to a role. A planted ``_tc`` never reaches them
(``normalize.is_reserved``).

A finding has the rule's own id and severity and counts for the gate like any finding.
Its id is the rule's over the node's id in the graph's ids (``AccessScope.graph_id``,
qualified like the node when another input uses its address), its location is where the
input writes the block, and its text adds what the access analysis says of an entry that
exists under a condition (``existence.why_it_may_not_exist``) and what may switch the
block off as the input writes it; the sentence is also in ``metadata["condition"]``, which
the SARIF message carries. Nothing is added to the graph: 1.0.0's own rules, its
boundaries, attack paths and diagram never see the block.
"""

from __future__ import annotations

import functools
import os
from typing import TYPE_CHECKING, Final

from threatcode.agentcore.existence import why_it_may_not_exist
from threatcode.engine.rules.loader import BUILTIN_RULES_DIR, Rule, load_rules_from_file
from threatcode.engine.rules.matcher import matches_rule
from threatcode.ir.addressing import split_location
from threatcode.ir.catalog.types import TrustZone
from threatcode.ir.nodes import InfraNode, categorize_resource

if TYPE_CHECKING:
    from threatcode.agentcore.access_scope import AccessScope, ScopeNode
    from threatcode.ir.attributes import StandIn
    from threatcode.models.report import ThreatReport
    from threatcode.models.threat import Threat

__all__ = ["CONDITION", "EXISTENCE", "RULE_FILE", "findings"]

RULE_FILE: Final = BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml"
# The metadata keys of a finding on a block that exists under a condition: the mark, and
# the sentence that ends its description and says which condition
EXISTENCE: Final = "existence"
CONDITION: Final = "condition"


@functools.cache
def _rules() -> tuple[Rule, ...]:
    return tuple(load_rules_from_file(RULE_FILE))


def findings(scope: AccessScope, report: ThreatReport) -> list[Threat]:
    """The findings of the AgentCore rules on the blocks of ``scope`` left out, in order.

    A rule that raises on a block is recorded in ``report.rule_errors``, as 1.0.0's rule
    phase records it, and re-raised under ``THREATCODE_STRICT_RULES=1``.
    """
    # Imported here: the engine imports the access phase, which imports this module
    from threatcode.engine.hybrid import STRICT_RULES_ENV, _rule_to_threat

    strict = os.environ.get(STRICT_RULES_ENV) == "1"
    found: list[Threat] = []
    for address, record in scope.left_out.items():
        node = scope.nodes[address]
        for rule in _rules():
            try:
                judged = _judged(scope, node, record)
                if not matches_rule(rule, judged):
                    continue
                threat = _rule_to_threat(rule, judged)
                condition = _condition(node, record)
                threat.description = f"{threat.description.rstrip()}\n\n{condition}"
                threat.metadata[EXISTENCE] = "conditional"
                threat.metadata[CONDITION] = condition
            except Exception as error:
                if strict:
                    raise
                report.rule_errors.append(
                    {
                        "rule_id": rule.id,
                        "node_id": scope.graph_id(address),
                        "error": f"{type(error).__name__}: {error}",
                    }
                )
                continue
            found.append(threat)
    return found


def _judged(scope: AccessScope, node: ScopeNode, record: StandIn) -> InfraNode:
    """The block as a rule reads it: a node of no graph, with the facts of its scope node."""
    source_file, line = split_location(record.source_location)
    return InfraNode(
        id=scope.graph_id(node.id),
        resource_type=node.resource_type,
        name=node.name or node.id.rsplit(".", 1)[-1],
        category=categorize_resource(node.resource_type),
        trust_zone=TrustZone.PRIVATE,
        properties=dict(node.properties),
        source_file=source_file,
        start_line=record.start_line if record.start_line is not None else line,
        end_line=record.end_line,
        resolution=node.resolution,
    )


def _condition(node: ScopeNode, record: StandIn) -> str:
    """What the finding rests on: the block exists only under a condition, and which."""
    switch = f" ({record.switched_by})" if record.switched_by else ""
    return f"{why_it_may_not_exist(node)}{switch}."

"""Safe declarative condition evaluator for rule matching.

Supports structured dict operators — no eval() ever.
Security: recursion depth is capped to prevent stack overflow from malicious rules.

A value that was not collected decides nothing. A node that holds a value unknown for
the reason ``UnknownReason.NOT_COLLECTED`` (an attribute a read of a deployed account
did not return, or that the collector never reads) is matched in three values: a
condition on a key whose value is, as a whole or in the part the condition reads,
unknown for that reason is undecided, whatever its operator; the combinators combine
in the usual three-valued logic (``not`` of undecided is undecided, ``all_of`` is false
when a part is false and else undecided when a part is, ``any_of`` true when a part is
true and else undecided when a part is, ``none_of`` the ``not`` of ``any_of``); and a
rule matches only when its condition is true. Every other node, and so every value
unknown for any other reason, is matched as it always was, on its raw properties, in
which an unknown attribute is not set (the "known after apply" defect of a Terraform
plan, the repository's issue #5, is left as it is).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from enum import Enum
from typing import Any

from threatcode.engine.rules.loader import Rule
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.values import (
    Choice,
    ListValue,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)

logger = logging.getLogger(__name__)

# Max nesting depth for logical operators (all_of, any_of, none_of, not)
MAX_CONDITION_DEPTH = 10


def evaluate_condition(condition: dict[str, Any], node: InfraNode, _depth: int = 0) -> bool:
    """Evaluate a rule condition against an infrastructure node.

    True only when the condition holds; on a node that holds a value not collected,
    a condition that such a value leaves undecided is not true (see the module).
    """
    if _holds_not_collected(node):
        return _truth(condition, node, _depth) is _Truth.TRUE
    if _depth > MAX_CONDITION_DEPTH:
        return False  # Fail closed on excessively nested conditions

    op = _detect_operator(condition)
    if op:
        return bool(_OPERATORS[op](condition[op], node, _depth + 1))
    return _evaluate_property_conditions(condition, node)


def evaluate_rule(condition: dict[str, Any], properties: dict[str, Any]) -> bool:
    """Evaluate a rule condition against a flat properties dict.

    Convenience wrapper that creates a minimal InfraNode for the matcher.
    Used by tests and simple rule evaluation without full graph context.
    """
    node = InfraNode(
        id="__eval__",
        resource_type="__eval__",
        name="__eval__",
        category=NodeCategory.UNKNOWN,
        trust_zone=TrustZone.PRIVATE,
        properties=properties,
    )
    return evaluate_condition(condition, node)


def could_not_be_read(node: InfraNode) -> Unknown | None:
    """Why the properties of a node could not be read; None when they could.

    That is a node whose input held properties of the wrong shape (``Properties: [..]``).
    It has no properties to match on: rules are evaluated on it as on a node that sets
    nothing, as they always were, and the engine reports beside their findings that
    the node could not be evaluated (``HybridEngine``).
    """
    unresolved = node.unresolved
    if unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT:
        return unresolved
    return None


def matches_rule(rule: Rule, node: InfraNode) -> bool:
    """Check if a rule matches a given node.

    A node whose properties could not be read is matched on no properties, like a node
    that sets nothing; see ``could_not_be_read``.
    """
    # Check resource type match (prefix matching)
    if not node.resource_type.startswith(rule.resource_type):
        return False
    return evaluate_condition(rule.condition, node)


def _detect_operator(condition: dict[str, Any]) -> str | None:
    """Detect top-level logical operator."""
    found: list[str] = [op for op in ("all_of", "any_of", "none_of", "not") if op in condition]
    if len(found) > 1:
        logger.warning("Condition has multiple operator keys %s — using first", found)
    return found[0] if found else None


def _evaluate_property_conditions(condition: dict[str, Any], node: InfraNode) -> bool:
    """Evaluate a flat dict of property conditions (implicit AND)."""
    for key, check in condition.items():
        if not _evaluate_single(key, check, node):
            return False
    return True


def _evaluate_single(key: str, check: Any, node: InfraNode) -> bool:
    """Evaluate a single property condition."""
    props = node.properties
    value = _resolve_path(props, key)

    if isinstance(check, dict):
        return _evaluate_check_operators(check, value, props, key)

    # Direct equality
    return bool(value == check)


def _evaluate_check_operators(
    check: dict[str, Any], value: Any, props: dict[str, Any], key: str
) -> bool:
    """Evaluate operator-based checks on a property value."""
    for op, expected in check.items():
        if op == "not_exists":
            result = value is None
            if not (result if expected else not result):
                return False
        elif op == "exists":
            result = value is not None
            if not (result if expected else not result):
                return False
        elif op == "equals":
            if value != expected:
                return False
        elif op == "not_equals":
            if value == expected:
                return False
        elif op == "contains":
            if not isinstance(value, str | list | dict):
                return False
            if expected not in value:
                return False
        elif op == "not_contains":
            if isinstance(value, str | list | dict) and expected in value:
                return False
        elif op == "matches_any":
            if not isinstance(expected, list):
                return False
            if value not in expected:
                return False
        elif op == "greater_than":
            if not isinstance(value, int | float) or value <= expected:
                return False
        elif op == "less_than":
            if not isinstance(value, int | float) or value >= expected:
                return False
        elif op == "is_true":
            if bool(value) != expected:
                return False
        elif op == "is_empty":
            result = value is None or value == "" or value == [] or value == {}
            if not (result if expected else not result):
                return False
        elif op == "property_path":
            # Check a nested path
            nested_value = _resolve_path(props, expected)
            if nested_value is None:
                return False
        else:
            # Unknown operator — fail closed
            return False
    return True


def _resolve_path(data: dict[str, Any], path: str) -> Any:
    """Resolve a dot-separated path in nested data."""
    current: Any = data
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


# -- Three values, for a node that holds a value not collected ----------------------------


class _Truth(Enum):
    """What a condition is on a node: true, false, or undecided by a value not collected."""

    TRUE = "true"
    FALSE = "false"
    UNDECIDED = "undecided"


def _of(decided: bool) -> _Truth:
    return _Truth.TRUE if decided else _Truth.FALSE


def _negated(truth: _Truth) -> _Truth:
    if truth is _Truth.UNDECIDED:
        return _Truth.UNDECIDED
    return _Truth.FALSE if truth is _Truth.TRUE else _Truth.TRUE


def _conjunction(truths: list[_Truth]) -> _Truth:
    """False when one is false; else undecided when one is; else true (none is true)."""
    if _Truth.FALSE in truths:
        return _Truth.FALSE
    return _Truth.UNDECIDED if _Truth.UNDECIDED in truths else _Truth.TRUE


def _disjunction(truths: list[_Truth]) -> _Truth:
    """True when one is true; else undecided when one is; else false (none is false)."""
    if _Truth.TRUE in truths:
        return _Truth.TRUE
    return _Truth.UNDECIDED if _Truth.UNDECIDED in truths else _Truth.FALSE


def _not_collected_in(value: Value | None) -> bool:
    """Whether a part of ``value`` is unknown because it was not collected."""
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            if any(
                isinstance(segment, Unknown) and segment.reason is UnknownReason.NOT_COLLECTED
                for segment in current.segments
            ):
                return True
        elif isinstance(current, (ListValue, MapValue)):
            stack.append(current.rest)
            if isinstance(current, ListValue):
                stack.extend(current.items)
            else:
                stack.extend(child for _, child in current.entries)
        elif isinstance(current, Choice):
            stack.extend(current.options)
    return False


def _holds_not_collected(node: InfraNode) -> bool:
    """Whether a value of the node's resolved properties was not collected.

    Only such a node is matched in three values; every other is matched by the code
    that always matched it. Worked out once per resolved tree and kept on the node, as
    ``ResolvedAttributes`` keeps its indexes: every rule asks it of every node.
    """
    resolved = node.resolved
    kept = node.__dict__.get("_holds_not_collected")
    if kept is None or kept[0] is not resolved:
        kept = (resolved, _not_collected_in(resolved))
        node.__dict__["_holds_not_collected"] = kept
    found: bool = kept[1]
    return found


def _not_collected_at(node: InfraNode, key: object) -> bool:
    """Whether the value a condition reads at ``key`` was not collected, as a whole or
    in a part of it."""
    return isinstance(key, str) and _not_collected_in(node.attribute(key))


def _truth(condition: dict[str, Any], node: InfraNode, depth: int) -> _Truth:
    """``evaluate_condition`` in three values; the same limits, the same operators."""
    if depth > MAX_CONDITION_DEPTH:
        return _Truth.FALSE  # Fail closed on excessively nested conditions
    op = _detect_operator(condition)
    if op:
        return _THREE_VALUED[op](condition[op], node, depth + 1)
    return _property_truth(condition, node)


def _property_truth(condition: dict[str, Any], node: InfraNode) -> _Truth:
    """A flat dict of property conditions (implicit AND), each undecided when the value
    it reads was not collected: the key's, and the path of ``property_path``."""
    truths: list[_Truth] = []
    for key, check in condition.items():
        read = [key]
        if isinstance(check, dict) and "property_path" in check:
            read.append(check["property_path"])
        if any(_not_collected_at(node, path) for path in read):
            truths.append(_Truth.UNDECIDED)
        else:
            truths.append(_of(_evaluate_single(key, check, node)))
    return _conjunction(truths)


def _truth_all_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> _Truth:
    if not isinstance(conditions, list):
        return _Truth.FALSE
    return _conjunction([_truth(c, node, depth) for c in conditions])


def _truth_any_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> _Truth:
    if not isinstance(conditions, list):
        return _Truth.FALSE
    return _disjunction([_truth(c, node, depth) for c in conditions])


def _truth_none_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> _Truth:
    if not isinstance(conditions, list):
        return _Truth.FALSE
    return _negated(_disjunction([_truth(c, node, depth) for c in conditions]))


def _truth_not(condition: dict[str, Any], node: InfraNode, depth: int) -> _Truth:
    if not isinstance(condition, dict):
        return _Truth.FALSE
    return _negated(_truth(condition, node, depth))


_THREE_VALUED: dict[str, Callable[..., _Truth]] = {
    "all_of": _truth_all_of,
    "any_of": _truth_any_of,
    "none_of": _truth_none_of,
    "not": _truth_not,
}


# Logical operators (depth-limited)
def _op_all_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> bool:
    if not isinstance(conditions, list):
        return False
    return all(evaluate_condition(c, node, depth) for c in conditions)


def _op_any_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> bool:
    if not isinstance(conditions, list):
        return False
    return any(evaluate_condition(c, node, depth) for c in conditions)


def _op_none_of(conditions: list[dict[str, Any]], node: InfraNode, depth: int) -> bool:
    if not isinstance(conditions, list):
        return False
    return not any(evaluate_condition(c, node, depth) for c in conditions)


def _op_not(condition: dict[str, Any], node: InfraNode, depth: int) -> bool:
    if not isinstance(condition, dict):
        return False
    return not evaluate_condition(condition, node, depth)


_OPERATORS: dict[str, Callable[..., bool]] = {
    "all_of": _op_all_of,
    "any_of": _op_any_of,
    "none_of": _op_none_of,
    "not": _op_not,
}

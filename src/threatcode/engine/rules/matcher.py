"""Safe declarative condition evaluator for rule matching.

Supports structured dict operators — no eval() ever.
Security: recursion depth is capped to prevent stack overflow from malicious rules.

A value that was not collected decides nothing. A node that holds a value unknown for
the reason ``UnknownReason.NOT_COLLECTED`` (an attribute a read of a deployed account
did not return, one the collector never reads, or any attribute a snapshot does not
hold at all) is matched in three values: a
condition is undecided when the part of the value it reads is unknown for that reason;
the combinators combine in the usual three-valued logic (``not`` of undecided is
undecided, ``all_of`` is false when a part is false and else undecided when a part is,
``any_of`` true when a part is true and else undecided when a part is, ``none_of`` the
``not`` of ``any_of``); and a rule matches only when its condition is true. Every other
node, and so every value unknown for any other reason, is matched as it always was, on
its raw properties, in which an unknown attribute is not set (the "known after apply"
defect of a Terraform plan, the repository's issue #5, is left as it is). Every node of a
snapshot is matched in three values: its resolved properties are open, so that an
attribute the converter does not write at all reads as not collected, for a builtin
rule and a custom one alike, and one it wrote as null reads as not set
(``parsers.agentcore_snapshot.open_every_map``, ``MapValue.unset``).

A derived fact is no value of the input. A key under ``_tc`` (``RESERVED_KEY``) names a
fact the normalizer or the role pass worked out, kept in the raw properties with its own
value, which is ``unknown`` where the input does not decide it; a condition on it is
decided by that value alone and never by what the resolved properties hold or do not
hold (``_resolved_at``, the one place the three-valued matcher reads them), so that the
open properties of a snapshot leave no condition on a fact undecided.

What an operator reads (``_PRESENCE``): ``exists`` and ``not_exists`` read whether the
value is set, so a list or a mapping that is there exists, whatever one of its members
is, and they are undecided only where the value itself, or an option of it, was not
collected; ``property_path`` reads the key's value as a whole and whether the path it
names is set; every other operator, and a direct equality, reads the whole value, so
a part of it not collected leaves it undecided. A key that names a member reads that
member alone: a comparison on one member of a block looks at that member, whatever
the others are. Each operator of a check is decided on its own, and the check is their
conjunction.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from enum import Enum
from typing import Any, Final

from threatcode.agentcore.model import RESERVED_KEY
from threatcode.engine.rules.loader import Rule
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone, not_collected_in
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
    if node.holds_not_collected:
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
    that sets nothing; see ``could_not_be_read``. A node whose existence is not known
    (``InfraNode.existence_known``, a document of a snapshot that was not collected)
    matches no rule.
    """
    # Check resource type match (prefix matching)
    if not node.resource_type.startswith(rule.resource_type):
        return False
    # A node whose existence is not known raises nothing of its own
    if not node.existence_known:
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


def _is_derived_fact(key: object) -> bool:
    """Whether a key of a condition names a derived fact: ``_tc`` or a path below it."""
    return isinstance(key, str) and key.split(".", 1)[0] == RESERVED_KEY


def _resolved_at(node: InfraNode, key: object) -> Value | None:
    """The resolved value a condition reads at ``key``; None for a key that is no
    attribute path and for a derived fact (``_is_derived_fact``), which is decided by its
    own value in the raw properties. The one place the three-valued matcher reads the
    resolved properties, so that no fact is ever undecided because of what they hold, or
    do not hold."""
    if not isinstance(key, str) or _is_derived_fact(key):
        return None
    return node.attribute(key)


def _not_collected_at(node: InfraNode, key: object) -> bool:
    """Whether the value a condition reads at ``key`` was not collected, as a whole or
    in a part of it."""
    return not_collected_in(_resolved_at(node, key))


# The operators that read whether a value is set, and nothing of the value
_PRESENCE: Final = frozenset({"exists", "not_exists"})


def _presence_not_collected(node: InfraNode, key: object) -> bool:
    """Whether it is not known that the value at ``key`` is set, or that it is not,
    because it was not collected: a leaf with a part not collected, or a choice of
    which an option is one. A list or a mapping is there, whatever its members are,
    and a value that is not set is not there.

    The operator is then decided on the raw properties, which hold every list and
    mapping the resolved values do; where they do not hold one that the resolved values
    say is there, the raw answer would be wrong, and it is not known either. A leaf
    unknown for another reason is read as before, as not set (issue #5)."""
    resolved = _resolved_at(node, key)
    if not isinstance(key, str) or resolved is None:
        return False
    if isinstance(resolved, (ListValue, MapValue)) and _resolve_path(node.properties, key) is None:
        return True
    pending: list[Value | None] = [resolved]
    while pending:
        current = pending.pop()
        if isinstance(current, Choice):
            pending.extend(current.options)
        elif isinstance(current, Scalar) and not_collected_in(current):
            return True
    return False


def _operator_undecided(node: InfraNode, key: str, op: str, expected: object) -> bool:
    """Whether the part of the value that one operator of a check reads was not collected
    (the module says which part each reads)."""
    if op in _PRESENCE:
        return _presence_not_collected(node, key)
    if op == "property_path":
        return _not_collected_at(node, key) or _presence_not_collected(node, expected)
    return _not_collected_at(node, key)


def _truth(condition: dict[str, Any], node: InfraNode, depth: int) -> _Truth:
    """``evaluate_condition`` in three values; the same limits, the same operators."""
    if depth > MAX_CONDITION_DEPTH:
        return _Truth.FALSE  # Fail closed on excessively nested conditions
    op = _detect_operator(condition)
    if op:
        return _THREE_VALUED[op](condition[op], node, depth + 1)
    return _property_truth(condition, node)


def _property_truth(condition: dict[str, Any], node: InfraNode) -> _Truth:
    """A flat dict of property conditions (implicit AND). Each operator of a check is
    undecided when the part of the value it reads was not collected, and is otherwise
    decided as ``_evaluate_check_operators`` decides it; a direct equality, and a check
    with no operator, read the value as a whole."""
    truths: list[_Truth] = []
    for key, check in condition.items():
        if isinstance(check, dict) and check and isinstance(key, str):
            value = _resolve_path(node.properties, key)
            truths.extend(
                _Truth.UNDECIDED
                if _operator_undecided(node, key, op, expected)
                else _of(_evaluate_check_operators({op: expected}, value, node.properties, key))
                for op, expected in check.items()
            )
        elif _not_collected_at(node, key):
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


# -- What a condition can be where some values are never collected ---------------------------

# The operators of a check that ``_evaluate_check_operators`` knows; any other is false
_CHECK_OPERATORS: Final = frozenset(
    {
        "not_exists",
        "exists",
        "equals",
        "not_equals",
        "contains",
        "not_contains",
        "matches_any",
        "greater_than",
        "less_than",
        "is_true",
        "is_empty",
        "property_path",
    }
)


def can_hold_without(condition: dict[str, Any], never: Callable[[str], bool]) -> bool:
    """Whether a rule's condition can be true on a node on which every value at a path that
    ``never`` takes is not collected as a whole, whatever every other value is.

    Read as ``_truth`` reads a condition, by the same operators, limits and shapes, with
    each check that reads such a value undecided and every other check either true or
    false (``_possible``). A rule whose condition cannot be true there fires on no
    snapshot that holds none of those values: every way it can fire needs one of them.
    The answer only ever errs towards true, where one check could be true and another
    false that no value makes both: such a rule is said to fire on what was collected.
    """
    return _possible(condition, never, 0)[0]


def _possible(
    condition: dict[str, Any], never: Callable[[str], bool], depth: int
) -> tuple[bool, bool]:
    """Whether ``condition`` can be true and whether it can be false (``can_hold_without``)."""
    if depth > MAX_CONDITION_DEPTH:
        return False, True
    op = _detect_operator(condition)
    if op is None:
        return _property_possible(condition, never)
    part = condition[op]
    if op == "not":
        if not isinstance(part, dict):
            return False, True
        true, false = _possible(part, never, depth + 1)
        return false, true
    if not isinstance(part, list):
        return False, True
    parts = [_possible(item, never, depth + 1) for item in part]
    if op == "all_of":
        return all(true for true, _ in parts), any(false for _, false in parts)
    either = any(true for true, _ in parts), all(false for _, false in parts)
    return either if op == "any_of" else (either[1], either[0])


def _property_possible(
    condition: dict[str, Any], never: Callable[[str], bool]
) -> tuple[bool, bool]:
    """``_possible`` of a flat dict of property conditions: their conjunction, each operator
    of a check undecided where the value it reads is never collected
    (``_operator_undecided``: a path at or below one such value), false for an operator
    the matcher does not know, and else either."""
    parts: list[tuple[bool, bool]] = []
    for key, check in condition.items():
        read = [key] if isinstance(key, str) else []
        if isinstance(check, dict) and check and isinstance(key, str):
            for op, expected in check.items():
                paths = [*read, expected] if op == "property_path" else read
                if any(_never_collected(path, never) for path in paths):
                    parts.append((False, False))
                elif op not in _CHECK_OPERATORS or (
                    op == "matches_any" and not isinstance(expected, list)
                ):
                    parts.append((False, True))
                else:
                    parts.append((True, True))
        elif any(_never_collected(path, never) for path in read):
            parts.append((False, False))
        else:
            parts.append((True, True))
    return all(true for true, _ in parts), any(false for _, false in parts)


def _never_collected(path: object, never: Callable[[str], bool]) -> bool:
    """Whether ``never`` takes a path a check reads; never for a derived fact, which is
    decided by its own value as ``_resolved_at`` says."""
    return isinstance(path, str) and not _is_derived_fact(path) and never(path)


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

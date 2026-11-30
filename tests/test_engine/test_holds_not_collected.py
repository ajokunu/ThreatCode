"""Whether a node holds a value not collected: the node's own typed property.

The matcher asks ``InfraNode.holds_not_collected`` of every node a rule applies to, and
writes into no object of another module: the answer is worked out by the node, once per
resolved tree, so that a scan reads each node's values once whatever the number of
rules.
"""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from threatcode.engine.rules import matcher
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import matches_rule
from threatcode.ir import nodes
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.resolved import Literal, MapValue, Scalar, Unknown, UnknownReason

NOT_COLLECTED = Scalar((Unknown(UnknownReason.NOT_COLLECTED, "a test value not collected"),))
COMPUTED = Scalar((Unknown(UnknownReason.COMPUTED, "known after apply"),))
KNOWN = Scalar((Literal("x"),))


def _node(resolved: MapValue | None, resource_type: str = "aws_s3_bucket") -> InfraNode:
    return InfraNode(
        id=f"{resource_type}.b",
        resource_type=resource_type,
        name="b",
        category=NodeCategory.STORAGE,
        trust_zone=TrustZone.DATA,
        properties={},
        resolved=resolved,
    )


def test_it_is_read_from_the_tree_and_read_again_when_the_tree_is_replaced() -> None:
    node = _node(MapValue((("a", KNOWN),)))
    assert node.holds_not_collected is False
    node.resolved = MapValue((("a", KNOWN), ("b", MapValue((("c", NOT_COLLECTED),)))))
    assert node.holds_not_collected is True
    node.resolved = MapValue((("a", COMPUTED),))
    assert node.holds_not_collected is False
    assert _node(None).holds_not_collected is False


def test_a_scan_reads_each_node_s_values_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []
    real = nodes.not_collected_in

    def counted(value: object) -> bool:
        calls.append(value)
        return real(value)  # type: ignore[arg-type]

    monkeypatch.setattr(nodes, "not_collected_in", counted)
    node = _node(MapValue((("versioning", NOT_COLLECTED),)))
    rules = [
        rule for rule in load_builtin_rules() if node.resource_type.startswith(rule.resource_type)
    ]
    assert len(rules) > 1
    for rule in rules:
        matches_rule(rule, node)
    whole = [value for value in calls if value is node.resolved]
    assert len(whole) == 1


def test_the_cache_is_a_field_of_the_node_that_takes_no_part_in_comparing() -> None:
    (field,) = (f for f in dataclasses.fields(InfraNode) if f.name == "_not_collected")
    assert not field.init and not field.compare and not field.repr
    a, b = _node(MapValue((("a", NOT_COLLECTED),))), _node(MapValue((("a", NOT_COLLECTED),)))
    assert a.holds_not_collected
    assert a == b


def test_the_matcher_writes_into_no_object_of_another_module() -> None:
    """No ``__dict__``, ``setattr`` or attribute assignment on anything but a local name."""
    tree = ast.parse(Path(matcher.__file__).read_text(encoding="utf-8"))
    for found in ast.walk(tree):
        if isinstance(found, ast.Attribute):
            assert found.attr != "__dict__", found.lineno
        if isinstance(found, ast.Call) and isinstance(found.func, ast.Name):
            assert found.func.id not in ("setattr", "vars"), found.lineno
        if isinstance(found, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = found.targets if isinstance(found, ast.Assign) else [found.target]
            for target in targets:
                assert not isinstance(target, (ast.Attribute, ast.Subscript)) or (
                    isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                ), found.lineno

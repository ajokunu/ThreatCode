"""A rule is not decided on a value that was not collected.

On a node that holds a value unknown for the reason ``UnknownReason.NOT_COLLECTED``, a
condition on a key whose value is, as a whole or in the part the condition reads, not
collected is undecided whatever its operator; the combinators combine in three values;
and a rule matches only when its condition is true (``engine/rules/matcher.py``). Every
other reason is matched as before (``test_matcher``, which pins issue #5).

A condition's truth is read from outside as the pair (it matches, its ``not`` matches):
true is (True, False), false is (False, True) and undecided is (False, False).
"""

from __future__ import annotations

import copy
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import evaluate_condition, matches_rule
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.values import (
    ListValue,
    Literal,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import FORMAT_TYPE, no_plan_reasons
from threatcode.parsers.terraform_plan import TerraformPlanParser

NOT_COLLECTED = Scalar((Unknown(UnknownReason.NOT_COLLECTED, "a test value not collected"),))
COMPUTED = Scalar((Unknown(UnknownReason.COMPUTED, "known after apply"),))
ABSENT = object()
"""A value of the table that is not set at all."""

TRUE, FALSE, UNDECIDED = (True, False), (False, True), (False, False)


def _value(python: object) -> Value:
    """The resolved value a parser makes of a known value of the input."""
    if isinstance(python, dict):
        return MapValue(tuple((key, _value(item)) for key, item in python.items()))
    if isinstance(python, list):
        return ListValue(tuple(_value(item) for item in python))
    text = str(python).lower() if isinstance(python, bool) else str(python)
    return Scalar((Literal(text),))


def _node(known: dict[str, object], unknown: dict[str, Value], *, elsewhere: bool) -> InfraNode:
    """A node with ``known`` values (in its properties and its resolved values alike) and
    ``unknown`` ones (in its resolved values only, as the parser leaves them); with
    ``elsewhere``, it also holds an attribute no condition reads that was not collected,
    so that it is matched in three values."""
    entries = [(key, _value(value)) for key, value in known.items() if value is not ABSENT]
    entries.extend(unknown.items())
    if elsewhere:
        entries.append(("unread_setting", NOT_COLLECTED))
    return InfraNode(
        id="aws_s3_bucket.t",
        resource_type="aws_s3_bucket",
        name="t",
        category=NodeCategory.STORAGE,
        trust_zone=TrustZone.DATA,
        properties={key: value for key, value in known.items() if value is not ABSENT},
        resolved=MapValue(tuple(entries)),
    )


def _truth(condition: dict[str, Any], node: InfraNode) -> tuple[bool, bool]:
    return evaluate_condition(condition, node), evaluate_condition({"not": condition}, node)


SKIP = object()
# (name, check on key "x", a value of x that makes it true, one that makes it false)
OPERATORS: tuple[tuple[str, object, object, object], ...] = (
    ("not_exists", {"not_exists": True}, ABSENT, "a"),
    ("not_exists_false", {"not_exists": False}, "a", ABSENT),
    ("exists", {"exists": True}, "a", ABSENT),
    ("exists_false", {"exists": False}, ABSENT, "a"),
    ("equals", {"equals": "a"}, "a", "b"),
    ("not_equals", {"not_equals": "a"}, "b", "a"),
    ("contains", {"contains": "a"}, ["a"], ["b"]),
    ("not_contains", {"not_contains": "a"}, ["b"], ["a"]),
    ("matches_any", {"matches_any": ["a", "b"]}, "a", "c"),
    ("greater_than", {"greater_than": 5}, 7, 3),
    ("less_than", {"less_than": 5}, 3, 7),
    ("is_true", {"is_true": True}, True, False),
    ("is_empty", {"is_empty": True}, [], ["a"]),
    ("is_empty_false", {"is_empty": False}, ["a"], []),
    ("direct_equality", "a", "a", "b"),
    ("two_operators", {"exists": True, "not_equals": "b"}, "a", "b"),
    ("unknown_operator", {"no_such_operator": 1}, SKIP, "a"),
)


@pytest.mark.parametrize("elsewhere", [False, True], ids=["plain_node", "node_not_collected"])
@pytest.mark.parametrize(
    ("check", "true", "false"),
    [row[1:] for row in OPERATORS],
    ids=[row[0] for row in OPERATORS],
)
def test_a_known_value_decides_every_operator_as_before(
    check: object, true: object, false: object, elsewhere: bool
) -> None:
    """On a plain node, and on one that holds a value not collected that no condition
    reads, a known value decides the condition as it always did."""
    condition = {"x": check}
    if true is not SKIP:
        assert _truth(condition, _node({"x": true}, {}, elsewhere=elsewhere)) == TRUE
    assert _truth(condition, _node({"x": false}, {}, elsewhere=elsewhere)) == FALSE


@pytest.mark.parametrize("check", [row[1] for row in OPERATORS], ids=[row[0] for row in OPERATORS])
def test_a_value_not_collected_leaves_every_operator_undecided(check: object) -> None:
    node = _node({}, {"x": NOT_COLLECTED}, elsewhere=False)
    assert _truth({"x": check}, node) == UNDECIDED


def test_property_path_is_undecided_when_the_path_it_reads_was_not_collected() -> None:
    condition = {"x": {"property_path": "y"}}
    assert _truth(condition, _node({"x": "a", "y": "b"}, {}, elsewhere=True)) == TRUE
    assert _truth(condition, _node({"x": "a"}, {}, elsewhere=True)) == FALSE
    assert _truth(condition, _node({"x": "a"}, {"y": NOT_COLLECTED}, elsewhere=False)) == UNDECIDED
    assert _truth(condition, _node({"y": "b"}, {"x": NOT_COLLECTED}, elsewhere=False)) == UNDECIDED


def test_a_part_not_collected_leaves_the_condition_on_its_whole_undecided() -> None:
    """The value a condition reads counts when it is not collected as a whole, when a
    part of it is, and when it lies below a value that is."""
    block = ListValue((MapValue((("enabled", NOT_COLLECTED), ("mode", _value("on")))),))
    node = _node({}, {"versioning": block}, elsewhere=False)
    assert _truth({"versioning": {"not_exists": True}}, node) == UNDECIDED
    assert _truth({"versioning": {"is_empty": True}}, node) == UNDECIDED
    assert _truth({"versioning.0.enabled": {"is_true": True}}, node) == UNDECIDED
    # The known part of the same block is read as it always was
    node.properties["versioning"] = [{"mode": "on"}]
    assert _truth({"versioning.0.mode": {"equals": "on"}}, node) == TRUE
    whole = _node({}, {"versioning": NOT_COLLECTED}, elsewhere=False)
    assert _truth({"versioning.0.enabled": {"is_true": True}}, whole) == UNDECIDED
    open_list = _node({}, {"rules": ListValue((_value("a"),), NOT_COLLECTED)}, elsewhere=False)
    assert _truth({"rules": {"contains": "b"}}, open_list) == UNDECIDED


def test_a_node_not_collected_as_a_whole_decides_nothing() -> None:
    node = _node({}, {}, elsewhere=False)
    node.resolved = MapValue((), NOT_COLLECTED)
    assert _truth({"anything": {"not_exists": True}}, node) == UNDECIDED


# -- The combinators -----------------------------------------------------------------------

CONDITIONS = {
    TRUE: {"t": {"exists": True}},
    FALSE: {"t": {"not_exists": True}},
    UNDECIDED: {"u": {"exists": True}},
}
NAMES = {TRUE: "true", FALSE: "false", UNDECIDED: "undecided"}
ORDER = {FALSE: 0, UNDECIDED: 1, TRUE: 2}


def _and(left: tuple[bool, bool], right: tuple[bool, bool]) -> tuple[bool, bool]:
    return min(left, right, key=ORDER.__getitem__)


def _or(left: tuple[bool, bool], right: tuple[bool, bool]) -> tuple[bool, bool]:
    return max(left, right, key=ORDER.__getitem__)


def _not(truth: tuple[bool, bool]) -> tuple[bool, bool]:
    return {TRUE: FALSE, FALSE: TRUE, UNDECIDED: UNDECIDED}[truth]


PAIRS = [(left, right) for left in CONDITIONS for right in CONDITIONS]


@pytest.fixture
def node() -> InfraNode:
    return _node({"t": "a"}, {"u": NOT_COLLECTED}, elsewhere=False)


@pytest.mark.parametrize(("left", "right"), PAIRS, ids=[f"{NAMES[a]}-{NAMES[b]}" for a, b in PAIRS])
def test_the_combinators_are_three_valued(
    node: InfraNode, left: tuple[bool, bool], right: tuple[bool, bool]
) -> None:
    parts = [CONDITIONS[left], CONDITIONS[right]]
    assert _truth({"all_of": parts}, node) == _and(left, right)
    assert _truth({"any_of": parts}, node) == _or(left, right)
    assert _truth({"none_of": parts}, node) == _not(_or(left, right))
    # A flat mapping of keys is their conjunction
    flat = {**CONDITIONS[left], **CONDITIONS[right]} if left != right else CONDITIONS[left]
    if set(CONDITIONS[left]) != set(CONDITIONS[right]):
        assert _truth(flat, node) == _and(left, right)


@pytest.mark.parametrize("truth", list(CONDITIONS), ids=list(NAMES.values()))
def test_not_is_three_valued(node: InfraNode, truth: tuple[bool, bool]) -> None:
    assert _truth(CONDITIONS[truth], node) == truth
    assert _truth({"not": CONDITIONS[truth]}, node) == _not(truth)
    assert _truth({"not": {"not": CONDITIONS[truth]}}, node) == truth


def test_combinators_of_the_wrong_shape_and_too_deep_fail_closed_as_before(
    node: InfraNode,
) -> None:
    for combinator in ("all_of", "any_of", "none_of"):
        assert _truth({combinator: CONDITIONS[UNDECIDED]}, node) == FALSE
    assert _truth({"not": [CONDITIONS[UNDECIDED]]}, node) == FALSE
    deep: dict[str, Any] = CONDITIONS[UNDECIDED]
    for _ in range(12):
        deep = {"all_of": [deep]}
    assert _truth(deep, node) == FALSE


def test_a_value_unknown_for_another_reason_is_read_as_not_set_as_before() -> None:
    """Issue #5, pinned: a value known after apply reads as not set, on a plain node and
    on one that holds a value not collected elsewhere."""
    for elsewhere in (False, True):
        node = _node({}, {"x": COMPUTED}, elsewhere=elsewhere)
        assert _truth({"x": {"not_exists": True}}, node) == TRUE


# -- Every builtin rule, every snapshot fixture --------------------------------------------
#
# The value is replaced where the snapshot's plan states it, before the plan is parsed: the
# facts the rules on AgentCore resources read (``_tc``) are derived from it by the parser,
# so that a rule on a fact sees the value not collected as one on a raw attribute does.

SNAPSHOTS = sorted(Path(__file__).parents[1].glob("fixtures/agentcore_snapshot/*/snapshot.json"))
RULES = load_builtin_rules()
Json = dict[str, Any]
PathParts = tuple[str | int, ...]


def _known_paths(value: object, path: PathParts = ()) -> Iterator[PathParts]:
    """Every path of a planned value that holds something: containers and leaves."""
    if path and value is not None:
        yield path
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _known_paths(child, (*path, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _known_paths(child, (*path, index))


def _marked(marks: object, path: PathParts) -> bool:
    """Whether the plan's unknown marks already mark ``path`` or a place above it."""
    for part in path:
        if marks is True:
            return True
        if isinstance(marks, dict) and isinstance(part, str):
            marks = marks.get(part)
        elif isinstance(marks, list) and isinstance(part, int) and part < len(marks):
            marks = marks[part]
        else:
            return False
    return marks is True


def _unknown_at(after: Any, marks: Any, path: PathParts) -> Any:
    """The marks with ``path`` marked unknown, in the shape of ``after``; ``after`` loses
    the value as Terraform leaves it out (a key is not there, a member is null)."""
    head, rest = path[0], path[1:]
    if isinstance(after, dict):
        assert isinstance(head, str)
        marks = dict(marks) if isinstance(marks, dict) else {}
        if not rest:
            del after[head]
            marks[head] = True
        else:
            marks[head] = _unknown_at(after[head], marks.get(head), rest)
        return marks
    assert isinstance(after, list) and isinstance(head, int)
    marks = list(marks) if isinstance(marks, list) else [False] * len(after)
    marks = [mark if mark is not None else False for mark in marks]
    if not rest:
        after[head] = None
        marks[head] = True
    else:
        marks[head] = _unknown_at(after[head], marks[head], rest)
    return marks


def _without(plan: Json, address: str, path: PathParts) -> Json:
    """``plan`` with the value at ``path`` of the resource at ``address`` not collected."""
    plan = copy.deepcopy(plan)
    for change in plan["resource_changes"]:
        if change["address"] == address:
            body = change["change"]
            body["after_unknown"] = _unknown_at(body["after"], body["after_unknown"], path)
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            values = resource["values"]
            *heads, last = path
            for part in heads:
                values = values[part]
            if isinstance(values, dict):
                values.pop(last, None)
            else:
                values[last] = None
    return plan


def _findings(plan: Json) -> set[tuple[str, str]]:
    """The findings of every builtin rule on the plan, read as the snapshot parser reads
    the converter's plan: every unknown value of it not collected."""
    parsed = TerraformPlanParser().parse(copy.deepcopy(plan))
    no_plan_reasons(parsed)
    parsed.format_type = FORMAT_TYPE
    graph = InfraGraph.from_parsed(parsed)
    return {
        (rule.id, address)
        for address, node in graph.nodes.items()
        for rule in RULES
        if matches_rule(rule, node)
    }


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=[path.parent.name for path in SNAPSHOTS])
def test_a_value_not_collected_in_place_of_a_known_one_never_adds_a_finding(
    snapshot: Path,
) -> None:
    plan: Json = convert(load_snapshot(snapshot.read_bytes())).plan
    before = _findings(plan)
    assert before == {
        (threat.rule_id, threat.resource_address)
        for threat in HybridEngine()
        .analyze(InfraGraph.from_parsed(detect_and_parse(str(snapshot))), input_file="s")
        .threats
        if threat.rule_id in {rule.id for rule in RULES}
    }
    tried = 0
    for change in plan["resource_changes"]:
        body = change["change"]
        for path in _known_paths(body["after"]):
            if _marked(body["after_unknown"], path):
                continue
            gained = _findings(_without(plan, change["address"], path)) - before
            assert not gained, (change["address"], path, sorted(gained))
            tried += 1
    assert tried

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
from threatcode.engine.rules.loader import Rule, load_builtin_rules
from threatcode.engine.rules.matcher import evaluate_condition, matches_rule
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone
from threatcode.ir.values import (
    Choice,
    ListValue,
    Literal,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import read_as_snapshot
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
    assert _truth({"versioning": {"is_empty": True}}, node) == UNDECIDED
    assert _truth({"versioning": {"contains": {"mode": "on"}}}, node) == UNDECIDED
    assert _truth({"versioning": [{"mode": "on"}]}, node) == UNDECIDED
    assert _truth({"versioning.0.enabled": {"is_true": True}}, node) == UNDECIDED
    # The known part of the same block is read as it always was
    node.properties["versioning"] = [{"mode": "on"}]
    assert _truth({"versioning.0.mode": {"equals": "on"}}, node) == TRUE
    whole = _node({}, {"versioning": NOT_COLLECTED}, elsewhere=False)
    assert _truth({"versioning.0.enabled": {"is_true": True}}, whole) == UNDECIDED
    open_list = _node({}, {"rules": ListValue((_value("a"),), NOT_COLLECTED)}, elsewhere=False)
    assert _truth({"rules": {"contains": "b"}}, open_list) == UNDECIDED


# -- A condition reads the part of the value it is about ------------------------------------

WITHHELD_MEMBER = MapValue((("variables", MapValue((("PASSWORD", NOT_COLLECTED),))),))
"""A block that is there, of which one member was withheld: the raw properties hold the
block without the member, as the snapshot's plan leaves it out."""
BLOCKS: dict[str, tuple[Value, object]] = {
    "mapping": (WITHHELD_MEMBER, {"variables": {}}),
    "list": (ListValue((WITHHELD_MEMBER,)), [{"variables": {}}]),
    "list_with_a_member_withheld": (ListValue((_value("a"), NOT_COLLECTED)), ["a", None]),
    "open_list": (ListValue((_value("a"),), NOT_COLLECTED), ["a"]),
    "open_mapping": (MapValue((("a", _value("b")),), NOT_COLLECTED), {"a": "b"}),
}


def _block_node(block: Value, raw: object) -> InfraNode:
    node = _node({}, {"environment": block}, elsewhere=False)
    node.properties["environment"] = raw
    return node


@pytest.mark.parametrize("block", sorted(BLOCKS))
def test_a_block_that_is_there_exists_whatever_a_member_is(block: str) -> None:
    node = _block_node(*BLOCKS[block])
    assert _truth({"environment": {"exists": True}}, node) == TRUE
    assert _truth({"environment": {"exists": False}}, node) == FALSE
    assert _truth({"environment": {"not_exists": True}}, node) == FALSE
    assert _truth({"environment": {"not_exists": False}}, node) == TRUE
    # The block as the path a check names, which is there; and a path that is not
    assert _truth({"x": {"property_path": "environment"}}, _with_x(node)) == TRUE
    assert _truth({"x": {"property_path": "absent"}}, node) == FALSE


@pytest.mark.parametrize("block", sorted(BLOCKS))
def test_an_operator_that_reads_the_whole_block_stays_undecided(block: str) -> None:
    node = _block_node(*BLOCKS[block])
    for check in (
        {"is_empty": True},
        {"is_empty": False},
        {"is_true": True},
        {"contains": "PASSWORD"},
        {"not_contains": "PASSWORD"},
        {"equals": BLOCKS[block][1]},
        {"not_equals": BLOCKS[block][1]},
        {"exists": True, "is_empty": False},
        {"no_such_operator": 1},
    ):
        assert _truth({"environment": check}, node) == UNDECIDED, check
    assert _truth({"environment": BLOCKS[block][1]}, node) == UNDECIDED


def test_a_check_is_the_conjunction_of_what_each_operator_reads() -> None:
    """An operator that is false for certain decides a check whatever another leaves open."""
    node = _block_node(*BLOCKS["mapping"])
    assert _truth({"environment": {"exists": False, "is_empty": False}}, node) == FALSE
    assert _truth({"environment": {"not_exists": True, "is_empty": True}}, node) == FALSE


def test_whether_a_withheld_value_is_set_is_not_known() -> None:
    """A leaf not collected, a block not collected as a whole, a member past what an open
    container lists, and a choice of which an option was not collected."""
    for value, path in (
        (NOT_COLLECTED, "environment"),
        (MapValue((("variables", NOT_COLLECTED),)), "environment.variables"),
        (WITHHELD_MEMBER, "environment.variables.PASSWORD"),
        (ListValue((_value("a"),), NOT_COLLECTED), "environment.1"),
        (MapValue((), NOT_COLLECTED), "environment.anything"),
        (Choice((_value("a"), NOT_COLLECTED)), "environment"),
        (NOT_COLLECTED, "environment.0.below"),
    ):
        node = _node({}, {"environment": value}, elsewhere=False)
        for check in ({"exists": True}, {"not_exists": True}):
            assert _truth({path: check}, node) == UNDECIDED, (value, path, check)
        assert _truth({"x": {"property_path": path}}, _with_x(node)) == UNDECIDED


def _with_x(node: InfraNode) -> InfraNode:
    node.properties["x"] = "a"
    node.resolved = MapValue((*(node.resolved or MapValue()).entries, ("x", _value("a"))))
    return node


def test_a_block_the_raw_properties_leave_out_is_not_decided_by_them() -> None:
    """Presence is decided on the raw properties, which hold every block the resolved
    values hold (``fix14x``: 295 blocks of the snapshot fixtures, none left out); were one
    left out, it is not known, never "not set"."""
    node = _block_node(WITHHELD_MEMBER, None)
    del node.properties["environment"]
    for check in ({"exists": True}, {"not_exists": True}):
        assert _truth({"environment": check}, node) == UNDECIDED
    assert _truth({"x": {"property_path": "environment"}}, _with_x(node)) == UNDECIDED


def test_a_comparison_on_one_member_looks_at_that_member() -> None:
    block = MapValue(
        (("variables", MapValue((("MODE", _value("on")), ("PASSWORD", NOT_COLLECTED)))),)
    )
    node = _block_node(block, {"variables": {"MODE": "on"}})
    assert _truth({"environment.variables.MODE": {"equals": "on"}}, node) == TRUE
    assert _truth({"environment.variables.MODE": {"equals": "off"}}, node) == FALSE
    assert _truth({"environment.variables.MODE": "on"}, node) == TRUE
    assert _truth({"environment.variables.MODE": {"exists": True}}, node) == TRUE
    assert _truth({"environment.variables.OTHER": {"exists": True}}, node) == FALSE
    # On the member that was withheld
    for check in ({"equals": "x"}, {"not_equals": "x"}, {"exists": True}, {"not_exists": True}):
        assert _truth({"environment.variables.PASSWORD": check}, node) == UNDECIDED, check


def test_a_block_whose_members_are_known_is_read_as_before() -> None:
    """Without a part not collected, every operator decides on the raw value as it always
    did, on a node that holds a value not collected elsewhere and on a plain one."""
    known = {"variables": {"MODE": "on"}}
    for elsewhere in (False, True):
        node = _node({"environment": known}, {}, elsewhere=elsewhere)
        for check, truth in (
            ({"exists": True}, TRUE),
            ({"not_exists": True}, FALSE),
            ({"is_empty": False}, TRUE),
            ({"contains": "variables"}, TRUE),
            ({"equals": known}, TRUE),
            ({"exists": True, "is_empty": True}, FALSE),
        ):
            assert _truth({"environment": check}, node) == truth, (elsewhere, check)


def test_a_custom_rule_on_a_block_with_a_withheld_member_fires_on_a_snapshot() -> None:
    """Review V4a: ``environment`` of a function is known to be there, with the value of one
    variable withheld; ``exists`` fires, ``not_exists`` does not, and a rule on the
    withheld variable decides nothing."""
    snapshot = next(path for path in SNAPSHOTS if path.parent.name == "lambda_target_modify")
    graph = InfraGraph.from_parsed(detect_and_parse(str(snapshot)))
    (address,) = [a for a, n in graph.nodes.items() if n.resource_type == "aws_lambda_function"]
    node = graph.nodes[address]
    assert node.holds_not_collected

    def rule(condition: dict[str, Any]) -> Rule:
        return Rule("CUSTOM", "t", "d", "tampering", "low", "aws_lambda_function", condition)

    assert matches_rule(rule({"environment": {"exists": True}}), node)
    assert not matches_rule(rule({"environment": {"not_exists": True}}), node)
    variables = node.attribute("environment.0.variables")
    assert isinstance(variables, MapValue) and variables.keys()
    withheld = f"environment.0.variables.{variables.keys()[0]}"
    assert not matches_rule(rule({withheld: {"exists": True}}), node)
    assert not matches_rule(rule({withheld: {"not_exists": True}}), node)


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
    read_as_snapshot(parsed, ())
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


# -- What a condition can be where some values are never collected -------------------------


def _never(*attributes: str) -> Any:
    return lambda path: path.split(".", 1)[0] in attributes


@pytest.mark.parametrize(
    ("condition", "holds"),
    [
        ({"acl": {"equals": "public-read"}}, False),
        ({"policy": {"contains": "*"}}, True),
        ({"any_of": [{"acl": {"equals": "x"}}, {"policy": {"contains": "*"}}]}, True),
        ({"all_of": [{"acl": {"equals": "x"}}, {"policy": {"contains": "*"}}]}, False),
        ({"acl": {"exists": True}, "policy": {"contains": "*"}}, False),
        ({"policy": {"contains": "*", "not_equals": "x"}}, True),
        ({"acl.0.grant": {"equals": "x"}}, False),
        ({"not": {"acl": {"equals": "x"}}}, False),
        ({"not": {"policy": {"contains": "*"}}}, True),
        ({"none_of": [{"acl": {"equals": "x"}}]}, False),
        ({"none_of": [{"policy": {"contains": "*"}}, {"acl": {"equals": "x"}}]}, False),
        ({"not": {"all_of": [{"acl": {"equals": "x"}}, {"policy": {"equals": "y"}}]}}, True),
        ({"policy": {"property_path": "acl"}}, False),
        ({"policy": {"no_such_operator": 1}}, False),
        ({"policy": {"matches_any": "not a list"}}, False),
        ({"any_of": {"policy": {"contains": "*"}}}, False),
        ({"all_of": []}, True),
        ({"any_of": []}, False),
        ({"acl": "public-read"}, False),
        ({"policy": "x"}, True),
    ],
)
def test_whether_a_condition_can_hold_without_what_is_never_collected(
    condition: dict[str, Any], holds: bool
) -> None:
    from threatcode.engine.rules.matcher import can_hold_without

    assert can_hold_without(condition, _never("acl")) is holds


def test_a_condition_too_deep_can_never_hold() -> None:
    from threatcode.engine.rules.matcher import can_hold_without

    deep: dict[str, Any] = {"policy": {"contains": "*"}}
    for _ in range(12):
        deep = {"all_of": [deep]}
    assert can_hold_without(deep, _never("acl")) is False


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=[path.parent.name for path in SNAPSHOTS])
def test_a_rule_that_fires_on_a_snapshot_is_one_that_can_hold_without_its_unread_settings(
    snapshot: Path,
) -> None:
    """``can_hold_without`` errs only towards true: a builtin rule that fires on a node of a
    snapshot, where the settings ``convert.NOT_READ`` lists are never collected, is one it
    says can fire there; and its negation, where it does not fire, can be false."""
    from threatcode.agentcore.collector.convert import NOT_READ
    from threatcode.engine.rules.matcher import can_hold_without

    graph = InfraGraph.from_parsed(detect_and_parse(str(snapshot)))
    for node in graph.nodes.values():
        unread = NOT_READ.get(node.resource_type, frozenset())

        def never(path: str, unread: frozenset[str] = unread) -> bool:
            return path.split(".", 1)[0] in unread

        for rule in RULES:
            if not node.resource_type.startswith(rule.resource_type):
                continue
            if matches_rule(rule, node):
                assert can_hold_without(rule.condition, never), (node.id, rule.id)
            if matches_rule(replace_condition(rule, {"not": rule.condition}), node):
                assert can_hold_without({"not": rule.condition}, never), (node.id, rule.id)


def replace_condition(rule: Rule, condition: dict[str, Any]) -> Rule:
    from dataclasses import replace

    return replace(rule, condition=condition)


def test_every_block_of_a_snapshot_is_in_its_raw_properties() -> None:
    checked = 0
    for snapshot in SNAPSHOTS:
        graph = InfraGraph.from_parsed(detect_and_parse(str(snapshot)))
        checked += _blocks_in_raw(graph)
    assert checked > 100


def _blocks_in_raw(graph: InfraGraph) -> int:
    """How many lists and mappings the resolved values of the graph hold, each asserted to
    be in the raw properties at the same path."""
    checked = 0
    for node in graph.nodes.values():
        pending: list[tuple[tuple[str, ...], Value | None]] = [((), node.resolved)]
        while pending:
            parts, value = pending.pop()
            if not isinstance(value, (ListValue, MapValue)):
                continue
            if parts:
                checked += 1
                assert _raw_at(node.properties, parts) is not None, (node.id, parts)
            children = (
                ((str(index), item) for index, item in enumerate(value.items))
                if isinstance(value, ListValue)
                else iter(value.entries)
            )
            pending.extend(((*parts, key), child) for key, child in children)
    return checked


def _raw_at(data: object, parts: tuple[str, ...]) -> object:
    for part in parts:
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    return data


# -- A derived fact is decided by its own value (review V4a, L-1) ----------------------------
#
# Every node of a snapshot is open: an attribute the converter does not write reads as not
# collected. A fact under ``_tc`` is no attribute: it is kept in the raw properties with its
# own value, and a condition on it is decided by that value, never by the open rest.


def _snapshot_node(facts: dict[str, object]) -> InfraNode:
    """A node as the snapshot parser leaves one: resolved properties open, every key they do
    not list not collected, ``policy`` written as null, the facts in the raw properties."""
    from threatcode.ir._build import Complete, opened_map

    resolved = opened_map(
        MapValue((("name", _value("tools")),)),
        "aws_bedrockagentcore_gateway.t",
        UnknownReason.NOT_COLLECTED,
        "not written",
        ("policy",),
        Complete.PLANNED,
    )
    return InfraNode(
        id="aws_bedrockagentcore_gateway.t",
        resource_type="aws_bedrockagentcore_gateway",
        name="t",
        category=NodeCategory.NETWORK,
        trust_zone=TrustZone.PRIVATE,
        properties={"name": "tools", "policy": None, "_tc": facts},
        resolved=resolved,
    )


FACT_CHECKS: tuple[tuple[str, dict[str, Any], dict[str, object], dict[str, object]], ...] = (
    # (name, condition, facts that make it true, facts that make it false)
    (
        "equals",
        {"_tc.inbound_auth": {"equals": "none"}},
        {"inbound_auth": "none"},
        {"inbound_auth": "jwt"},
    ),
    (
        "direct_equality",
        {"_tc.inbound_auth": "none"},
        {"inbound_auth": "none"},
        {"inbound_auth": "unknown"},
    ),
    ("exists", {"_tc.inbound_auth": {"exists": True}}, {"inbound_auth": "none"}, {}),
    ("not_exists", {"_tc.inbound_auth": {"not_exists": True}}, {}, {"inbound_auth": "none"}),
    ("whole_facts", {"_tc": {"is_empty": False}}, {"kind": "gateway"}, {}),
    (
        "two_facts",
        {"_tc.kind": {"equals": "gateway"}, "_tc.uses_customer_managed_key": {"equals": False}},
        {"kind": "gateway", "uses_customer_managed_key": False},
        {"kind": "gateway", "uses_customer_managed_key": "unknown"},
    ),
)


@pytest.mark.parametrize(
    ("condition", "true", "false"),
    [row[1:] for row in FACT_CHECKS],
    ids=[row[0] for row in FACT_CHECKS],
)
def test_a_condition_on_a_fact_is_decided_by_its_own_value_on_an_open_node(
    condition: dict[str, Any], true: dict[str, object], false: dict[str, object]
) -> None:
    for facts, truth in ((true, TRUE), (false, FALSE)):
        node = _snapshot_node(facts)
        assert node.holds_not_collected
        assert _truth(condition, node) == truth, (facts, truth)


def test_the_same_condition_on_an_attribute_the_node_does_not_hold_is_undecided() -> None:
    node = _snapshot_node({"inbound_auth": "none"})
    for check in ({"equals": "none"}, {"exists": True}, {"not_exists": True}):
        assert _truth({"inbound_auth": check}, node) == UNDECIDED, check
    assert _truth({"inbound_auth": "none"}, node) == UNDECIDED
    # One written as null is known not set
    assert _truth({"policy": {"not_exists": True}}, node) == TRUE
    assert _truth({"policy": {"exists": True}}, node) == FALSE


def test_a_condition_on_a_fact_can_hold_whatever_is_never_collected() -> None:
    from threatcode.engine.rules.matcher import can_hold_without

    def every_path(path: str) -> bool:
        return True

    assert can_hold_without({"_tc.inbound_auth": {"equals": "none"}}, every_path)
    assert can_hold_without({"not": {"_tc.inbound_auth": {"equals": "none"}}}, every_path)
    assert not can_hold_without({"inbound_auth": {"equals": "none"}}, every_path)


def test_a_builtin_rule_on_facts_fires_on_an_open_snapshot_node() -> None:
    snapshot = next(path for path in SNAPSHOTS if path.parent.name == "anonymous_gateway")
    graph = InfraGraph.from_parsed(detect_and_parse(str(snapshot)))
    node = graph.nodes["aws_bedrockagentcore_gateway.tools_gateway"]
    assert node.resolved is not None and node.resolved.rest is not None
    assert node.holds_not_collected
    (rule,) = [rule for rule in RULES if rule.id == "AGENTCORE_GATEWAY_NO_AUTH"]
    assert all(key.startswith("_tc.") for key in rule.condition)
    assert matches_rule(rule, node)

"""``paths_read``: the property paths a rule condition reads, as the matcher reads them."""

from __future__ import annotations

from typing import Any

import pytest

from threatcode.agentcore.access_phase import paths_read
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import evaluate_rule


def test_a_flat_condition_reads_its_keys_and_its_property_path() -> None:
    condition = {"a.b": {"exists": True}, "c": "x", "d": {"property_path": "e.f"}}
    assert paths_read(condition) == {"a.b", "c", "d", "e.f"}


def test_every_combinator_at_any_depth() -> None:
    condition = {
        "all_of": [
            {"a": {"not_exists": True}},
            {"any_of": [{"b": 1}, {"none_of": [{"c": 2}, {"not": {"d": {"is_empty": True}}}]}]},
        ]
    }
    assert paths_read(condition) == {"a", "b", "c", "d"}


def test_only_the_operator_the_matcher_evaluates() -> None:
    """A dict with an operator is evaluated by it alone (``_detect_operator``)."""
    assert paths_read({"not": {"a": 1}, "ignored": 2}) == {"a"}
    assert evaluate_rule({"not": {"a": 1}, "ignored": 2}, {"ignored": 3}) is True


@pytest.mark.parametrize("condition", [None, [], "text", 3, {"all_of": "x"}])
def test_what_is_no_condition_reads_nothing(condition: Any) -> None:
    assert paths_read(condition) == frozenset()


def test_every_builtin_rule_reads_what_its_condition_names() -> None:
    """Each key of a builtin condition that is no operator is read."""
    for rule in load_builtin_rules():
        read = paths_read(rule.condition)
        assert read, rule.id
        assert not read & {"all_of", "any_of", "none_of", "not"}, rule.id


def test_the_combinators_are_the_matcher_s_in_its_order() -> None:
    from threatcode.agentcore import access_phase
    from threatcode.engine.rules import matcher

    both = {"any_of": [{"a": 1}], "all_of": [{"b": 1}], "none_of": [{"c": 1}], "not": {"d": 1}}
    order = list(access_phase._COMBINATORS)
    assert matcher._detect_operator(both) == order[0]
    for index in range(len(order)):
        rest = {name: both[name] for name in order[index:]}
        assert matcher._detect_operator(rest) == order[index]
    assert set(order) == set(matcher._OPERATORS)

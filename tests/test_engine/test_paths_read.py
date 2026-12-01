"""``paths_read``: the property paths a rule condition reads, as 1.0.0's matcher reads them."""

from __future__ import annotations

from typing import Any

import pytest

from threatcode.agentcore.unread_settings import paths_read
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.engine.rules.matcher import (
    ELEMENT_PREDICATES,
    EXPOSURE_PROPERTY,
    LOGICAL_OPERATORS,
    parse_path,
)


def test_a_flat_condition_reads_its_keys() -> None:
    condition = {"a.b": {"exists": True}, "c": "x", "d": {"any_item": {"e": 1}}}
    # Under a quantifier a key is a property of a list member, not of the resource
    assert paths_read(condition) == {"a.b", "c", "d"}


def test_every_combinator_at_any_depth() -> None:
    condition = {
        "all_of": [
            {"a": {"not_exists": True}},
            {"any_of": [{"b": 1}, {"none_of": [{"c": 2}, {"not": {"d": {"is_empty": True}}}]}]},
        ]
    }
    assert paths_read(condition) == {"a", "b", "c", "d"}


def test_an_element_predicate_names_no_path() -> None:
    assert paths_read({"port_overlaps": "22", "e": 1}) == {"e"}


@pytest.mark.parametrize("condition", [None, [], "text", 3, {"all_of": "x"}])
def test_what_is_no_condition_reads_nothing(condition: Any) -> None:
    assert paths_read(condition) == frozenset()


def test_every_builtin_rule_reads_what_the_loader_says_it_reads() -> None:
    """The first segment of each path is a property ``Rule.properties_read`` names (1.0.0's
    own reading of a condition), and the logical operators are never a path."""
    for rule in load_builtin_rules():
        read = paths_read(rule.condition)
        assert read, rule.id
        assert not read & LOGICAL_OPERATORS, rule.id
        assert not read & ELEMENT_PREDICATES, rule.id
        tops = {parse_path(path)[0].text for path in read} - {EXPOSURE_PROPERTY}
        assert tops == set(rule.properties_read), rule.id

"""No reserved key reaches the plan a snapshot is read as, so no snapshot states a fact.

A reserved key is ``_tc`` or a name that starts with ``_tc.`` (``normalize.is_reserved``):
the facts the normalizer derives are written under it, and a rule reads them there. The
snapshot parser once dropped such keys from the converter's plan (``without_reserved_keys``);
no input reached that code, because the snapshot's keep-lists refuse the key at load and the
converter writes only the attributes of its own lists, so it was removed (plan amendment
A23, item 3). These tests hold both reasons, so the removal stays safe.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector.convert import ATTRIBUTES, convert
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.agentcore.normalize import is_reserved

# Where the converter's plan holds a resource's arguments, each a mapping whose keys are
# the arguments: the values of planned_values, the change's before, after and
# after_unknown, and the configuration's expressions
ARGUMENT_MAPS = (
    ("planned_values", "root_module", "resources", "values"),
    ("resource_changes", "change", "before"),
    ("resource_changes", "change", "after"),
    ("resource_changes", "change", "after_unknown"),
    ("configuration", "root_module", "resources", "expressions"),
)


def _mappings(tree: Any, path: tuple[str, ...]) -> Iterator[dict[str, Any]]:
    """The mappings at ``path`` of ``tree``, every member of a list on the way."""
    if not path:
        if isinstance(tree, dict):
            yield tree
        return
    if isinstance(tree, list):
        for item in tree:
            yield from _mappings(item, path)
    elif isinstance(tree, dict) and path[0] in tree:
        yield from _mappings(tree[path[0]], path[1:])


def test_no_attribute_the_converter_writes_is_reserved() -> None:
    reserved = {
        (kind, name) for kind, names in ATTRIBUTES.items() for name in names if is_reserved(name)
    }
    assert reserved == set()


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_no_argument_of_a_converted_plan_is_reserved(case: str) -> None:
    plan = convert(cases.build(case)).plan
    held = 0
    for path in ARGUMENT_MAPS:
        for arguments in _mappings(plan, path):
            held += 1
            assert not [key for key in arguments if is_reserved(key)], (case, path)
    assert held > 0


@pytest.mark.parametrize("key", ["_tc", "_tc.network_public", "_tc.kind"])
def test_a_reserved_key_planted_in_an_answer_is_refused_at_load(key: str) -> None:
    data = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    call = next(call for call in data["calls"] if call["operation"] == "GetAgentRuntime")
    call["result"]["pages"][0]["data"][key] = {"value": True} if key == "_tc" else True
    with pytest.raises(SnapshotError) as refused:
        load_snapshot(json.dumps(data).encode())
    assert f"{key} is not on the keep-list" in str(refused.value)

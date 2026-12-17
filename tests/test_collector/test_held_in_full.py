"""A key missing from a block a snapshot holds in full is absent as a fact (plan amendment A18).

A snapshot holds some blocks whole: a list AWS answered every member of, or none of, and a
map of every environment variable AWS answered. There a key the block does not hold is
absent, as the converted plan read as a plan says, and a rule on its absence fires; only
what the collector did not collect stays unknown (``values.held_in_full_settles``,
``engine.rules.matcher._held_absent``). The matcher reads a path one key a step, and a
step that is no index reads every member of a list, so the resolution is read the same
way. On ``config`` and ``design`` evidence nothing changes.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector.test_open_snapshot import (
    GATEWAY,
    INPUTS,
    RUNTIME,
    _addresses,
    _fired_on,
    _parse,
    _plan_of,
    _rule,
)
from threatcode.cli import cli
from threatcode.engine.rules.matcher import Tri, evaluate_condition_tri
from threatcode.ir import resolved as ir
from threatcode.ir.attributes import Resolution
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode, NodeCategory, TrustZone

# The paths of the cases of test_open_snapshot.py in the other spellings the matcher reads:
# without the index of a block of one member (it steps into the block), with a wildcard
# (it reads every member) and with a quoted key (one key, dots and all)
HELD_WITHOUT_INDEXES = [
    (
        "jwt_gateway",
        GATEWAY,
        {"authorizer_configuration.custom_jwt_authorizer.allowed_scopes.0": {"not_exists": True}},
    ),
    (
        "jwt_gateway",
        GATEWAY,
        {"authorizer_configuration.custom_jwt_authorizer.allowed_scopes": {"is_empty": True}},
    ),
    # A wildcard reads every member of a closed list, and a quoted key is one key
    (
        "jwt_gateway",
        GATEWAY,
        {
            "authorizer_configuration.*.custom_jwt_authorizer.*.allowed_scopes.0": {
                "not_exists": True
            }
        },
    ),
    (
        "deployed_stack",
        RUNTIME,
        {'environment_variables["NO.SUCH.VARIABLE"]': {"not_exists": True}},
    ),
]
NOT_COLLECTED_WITHOUT_INDEXES = [
    (
        "code_runtime",
        RUNTIME,
        {"agent_runtime_artifact.code_configuration.runtime": {"not_exists": True}},
    ),
    (
        "jwt_gateway",
        GATEWAY,
        {"authorizer_configuration.custom_jwt_authorizer.private_endpoint": {"not_exists": True}},
    ),
    (
        "code_runtime",
        RUNTIME,
        {"agent_runtime_artifact.*.code_configuration.*.runtime": {"not_exists": True}},
    ),
    (
        "jwt_gateway",
        GATEWAY,
        {
            'authorizer_configuration.0.custom_jwt_authorizer.0["private.endpoint"]': {
                "not_exists": True
            }
        },
    ),
]


@pytest.mark.parametrize(("case", "kind", "condition"), HELD_WITHOUT_INDEXES)
def test_a_held_block_read_through_a_block_of_one_member_decides_as_on_a_plan(
    case: str, kind: str, condition: dict[str, Any]
) -> None:
    rule = _rule(kind, condition)
    snapshot = _parse(INPUTS[case])
    plan = _plan_of(INPUTS[case])
    assert _fired_on(rule, snapshot) == _fired_on(rule, plan) != set()


@pytest.mark.parametrize(("case", "kind", "condition"), NOT_COLLECTED_WITHOUT_INDEXES)
def test_a_key_not_collected_read_through_a_block_of_one_member_stays_unknown(
    case: str, kind: str, condition: dict[str, Any]
) -> None:
    rule = _rule(kind, condition)
    snapshot = _parse(INPUTS[case])
    assert _addresses(snapshot, kind)
    assert _fired_on(rule, snapshot) == set()
    plan = _plan_of(INPUTS[case])
    assert _fired_on(rule, plan) == _addresses(plan, kind) != set()


@pytest.mark.parametrize("evidence", ["design", "deployed"])
def test_only_a_snapshot_settles_a_key_its_block_does_not_hold(evidence: str) -> None:
    """The same node, its resolution and all, read as a design's: a missing key is a
    question there, whatever the resolution holds."""
    condition = {"environment_variables.NO_SUCH_VARIABLE": {"not_exists": True}}
    graph = InfraGraph.from_parsed(_parse(INPUTS["deployed_stack"]))
    runtimes = [node for node in graph.nodes.values() if node.resource_type == RUNTIME]
    assert runtimes and all(node.resolution is not None for node in runtimes)
    for node in runtimes:
        node.evidence = evidence  # type: ignore[assignment]
        expected = Tri.TRUE if evidence == "deployed" else Tri.UNKNOWN
        assert evaluate_condition_tri(condition, node) is expected


def test_a_scan_of_a_snapshot_reports_a_variable_no_environment_names(tmp_path: Path) -> None:
    rules = tmp_path / "rules.yml"
    rule = {
        "id": "CUSTOM_NO_SUCH_VARIABLE",
        "title": "t",
        "description": "d",
        "stride_category": "spoofing",
        "severity": "low",
        "resource_type": RUNTIME,
        "condition": {"environment_variables.NO_SUCH_VARIABLE": {"not_exists": True}},
        "mitigation": "x",
    }
    rules.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    snapshot = tmp_path / "deployed.snapshot.json"
    snapshot.write_bytes(INPUTS["deployed_stack"])
    result = CliRunner().invoke(
        cli,
        ["scan", str(snapshot), "--rules", str(rules), "--no-llm", "--format", "json"],
    )
    report = json.loads(result.stdout)
    fired = {
        threat["resource_address"]
        for threat in report["threats"]
        if threat["rule_id"] == "CUSTOM_NO_SUCH_VARIABLE"
    }
    assert fired == _addresses(_parse(INPUTS["deployed_stack"]), RUNTIME) != set(), result.output


# -- What a container that is not held in full leaves open, on a resolution of its own -----

_NOT_COLLECTED = ir.Scalar((ir.Unknown(ir.UnknownReason.NOT_COLLECTED, "a test"),))
_CLOSED_EMPTY = ir.MapValue(())


def _deployed(properties: dict[str, Any], resolved: ir.MapValue) -> InfraNode:
    return InfraNode(
        id="r",
        resource_type="aws_bedrockagentcore_agent_runtime",
        name="r",
        category=NodeCategory.UNKNOWN,
        trust_zone=TrustZone.PRIVATE,
        properties=properties,
        evidence="deployed",
        resolution=Resolution(address="r", resolved=resolved),
    )


@pytest.mark.parametrize(
    ("path", "properties", "held"),
    [
        # Every member the snapshot holds is a closed map without the key, and the container
        # may hold more members that were not collected
        pytest.param(
            "m.*.x",
            {"m": {"a": {}}},
            ir.MapValue((("a", _CLOSED_EMPTY),), rest=_NOT_COLLECTED),
            id="a wildcard over an open map",
        ),
        pytest.param(
            "l.x",
            {"l": [{}]},
            ir.ListValue((_CLOSED_EMPTY,), rest=_NOT_COLLECTED),
            id="a step into an open list",
        ),
        pytest.param(
            "l.*.x",
            {"l": [{}]},
            ir.ListValue((_CLOSED_EMPTY,), rest=_NOT_COLLECTED),
            id="a wildcard over an open list",
        ),
        # One option holds the key: whether it is set is decided only when deployed
        pytest.param(
            "c.x",
            {"c": {}},
            ir.Choice((_CLOSED_EMPTY, ir.MapValue((("x", ir.Scalar((ir.Literal("v"),))),)))),
            id="a choice",
        ),
    ],
)
def test_a_container_not_held_in_full_leaves_a_missing_key_unknown(
    path: str, properties: dict[str, Any], held: ir.Value
) -> None:
    root = path.split(".", 1)[0]
    node = _deployed(properties, ir.MapValue(((root, held),)))
    assert evaluate_condition_tri({path: {"not_exists": True}}, node) is Tri.UNKNOWN
    # The same container held in full settles it
    if isinstance(held, ir.MapValue | ir.ListValue):
        closed = dataclasses.replace(held, rest=None)
        node = _deployed(properties, ir.MapValue(((root, closed),)))
        assert evaluate_condition_tri({path: {"not_exists": True}}, node) is Tri.TRUE

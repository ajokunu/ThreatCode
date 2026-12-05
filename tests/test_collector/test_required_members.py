"""A member that botocore's model requires and an answer leaves out is not collected.

An answer that holds a structure without a member its model requires is not one AWS's
model allows, so it says nothing of that member: the member is unknown, never absent,
and the collection is incomplete, with the reason (review V5b, 4). Deleting a runtime's
``containerUri`` from an answer gained a definite MEDIUM image-pull path in a scan that
called itself complete, and deleting its ``roleArn`` lost another agent's HIGH definite
path. The members are those of ``allowlist.REQUIRED``, which the drift test below holds
equal to botocore's model, of those the converter reads (``allowlist.READ_REQUIRED``).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.botocore_support import require_botocore, service_model
from tests.test_collector.test_convert import scan_bytes
from tests.test_collector.test_nulls_from_aws import absences
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    NEEDED,
    READ_REQUIRED,
    REQUIRED,
    ListOf,
    Struct,
    missing_required,
)
from threatcode.agentcore.collector.convert import LEFT_OUT, convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport

Json = dict[str, Any]
SNAPSHOTS = sorted(cases.FIXTURES.glob("*/snapshot.json"))
_INDEX = re.compile(r"\[[0-9]+\]")


# -- The table is the model's -------------------------------------------------------------------


def _required_by_the_model(service: str, operation: str) -> set[str]:
    spec = ALLOWLIST[(service, operation)]
    found: set[str] = set()
    stack: list[tuple[Struct, Any, str]] = [
        (spec.tree, service_model(service).operation_model(operation).output_shape, "")
    ]
    while stack:
        node, shape, prefix = stack.pop()
        for name, child in node.members.items():
            member = shape.members[name]
            path = f"{prefix}{name}"
            if name in shape.required_members:
                found.add(path)
            if isinstance(child, ListOf):
                child, member, path = child.item, member.member, f"{path}[]"
            if isinstance(child, Struct):
                stack.append((child, member, f"{path}."))
    return found


@pytest.mark.parametrize("key", sorted(ALLOWLIST), ids=lambda key: f"{key[0]}-{key[1]}")
def test_the_required_members_are_those_of_botocore_s_model(key: tuple[str, str]) -> None:
    require_botocore()
    assert REQUIRED.get(key, frozenset()) == _required_by_the_model(*key)


def test_the_converter_reads_the_required_members_that_hold_a_needed_value() -> None:
    for key, paths in REQUIRED.items():
        needed = NEEDED.get(key, frozenset())
        holds = {
            path
            for path in paths
            if any(kept == path or kept.startswith((f"{path}.", f"{path}[")) for kept in needed)
        }
        assert READ_REQUIRED.get(key, frozenset()) == holds, key
    # The state of a resource is required and read by no part of the analysis
    runtimes = ("bedrock-agentcore-control", "ListAgentRuntimes")
    assert "agentRuntimes[].status" in REQUIRED[runtimes]
    assert "agentRuntimes[].status" not in READ_REQUIRED[runtimes]


# -- Each one left out --------------------------------------------------------------------------


def _positions(data: object) -> Iterator[str]:
    stack: list[tuple[object, str]] = [(data, "")]
    while stack:
        current, at = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                here = f"{at}.{key}" if at else key
                yield here
                stack.append((value, here))
        elif isinstance(current, list):
            for index, value in enumerate(current):
                stack.append((value, f"{at}[{index}]"))


def _parent(tree: Struct, parts: list[str]) -> Struct:
    """The structure of the keep tree that holds the member at ``parts``."""
    node: Any = tree
    for part in parts[:-1]:
        if part.startswith("["):
            continue
        node = node.members[part]
        if isinstance(node, ListOf):
            node = node.item
    assert isinstance(node, Struct)
    return node


def _left_out(raw: Json) -> Iterator[tuple[str, str, Json]]:
    """Each member of ``READ_REQUIRED`` that a page of ``raw`` holds, deleted in turn, in
    the page redaction would write of such an answer: the operation, the keep path and the
    snapshot. A withheld value under the member goes with it, and a name kept only because
    the ARN beside it ends with it (``Keep.arn_sibling``) is withheld when that ARN is the
    member left out."""
    for index, call in enumerate(raw["calls"]):
        key = (call["service"], call["operation"])
        required = READ_REQUIRED.get(key, frozenset())
        for number, page in enumerate(call["result"].get("pages", [])):
            for path in _positions(page["data"]):
                general = _INDEX.sub("[]", path)
                if general not in required:
                    continue
                mutant = copy.deepcopy(raw)
                kept = mutant["calls"][index]["result"]["pages"][number]
                parts = re.findall(r"[^.\[\]]+|\[[0-9]+\]", path)
                data = kept["data"]
                for part in parts[:-1]:
                    data = data[int(part[1:-1])] if part.startswith("[") else data[part]
                del data[parts[-1]]
                withheld = [
                    other
                    for other in kept.get("withheld", [])
                    if not (other == path or other.startswith((f"{path}.", f"{path}[")))
                ]
                where = path[: -len(parts[-1])]
                for name, node in _parent(ALLOWLIST[key].tree, parts).members.items():
                    if getattr(node, "arn_sibling", None) == parts[-1] and name in data:
                        del data[name]
                        withheld.append(f"{where}{name}")
                kept["withheld"] = withheld
                yield call["operation"], general, mutant


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=[path.parent.name for path in SNAPSHOTS])
def test_a_required_member_left_out_is_not_collected(snapshot: Path) -> None:
    """Every member of ``READ_REQUIRED`` that the fixture's answers hold, deleted in turn:
    the snapshot is incomplete and names it, the converter states its gap with the reason,
    and no null, empty list or empty map stands where the fixture holds a value."""
    raw: Json = json.loads(snapshot.read_bytes())
    original = load_snapshot(snapshot.read_bytes())
    assert not any(call.missing_required for call in original.calls)
    base = absences(convert(original).plan)
    tried = 0
    for operation, path, mutant in _left_out(raw):
        loaded = load_snapshot(json.dumps(mutant).encode())
        assert not loaded.complete, (operation, path)
        (call,) = [c for c in loaded.calls if c.missing_required]
        assert call.operation == operation and call.missing_required == (path,)
        converted = convert(loaded)
        stated = [
            gap
            for gap in converted.gaps
            if gap.not_collected is not None
            and gap.not_collected.because == LEFT_OUT
            and f"its value at {path}" in gap.not_collected.what
        ]
        assert stated, (operation, path)
        for address, places in absences(converted.plan).items():
            assert places <= base.get(address, places), (operation, path, address)
        tried += 1
    assert tried


def test_the_fixtures_leave_out_a_required_member_of_every_operation_that_has_one() -> None:
    """The test above deletes each such member of every operation the fixtures answer:
    the operations with a required member the converter reads are each covered."""
    covered: set[str] = set()
    for snapshot in SNAPSHOTS:
        covered |= {operation for operation, _, _ in _left_out(json.loads(snapshot.read_bytes()))}
    answered = {
        call["operation"]
        for snapshot in SNAPSHOTS
        for call in json.loads(snapshot.read_bytes())["calls"]
        if call["result"]["outcome"] in ("ok", "truncated")
    }
    assert {key[1] for key in READ_REQUIRED} & answered <= covered
    assert {"GetAgentRuntime", "GetGateway", "GetGatewayTarget", "GetHarness"} <= covered
    assert {"GetCodeInterpreter", "GetBrowser", "GetMemory", "ListPolicies"} <= covered


def test_a_member_below_a_structure_the_answer_does_not_hold_is_not_asked_for() -> None:
    spec = ALLOWLIST[("bedrock-agentcore-control", "GetAgentRuntime")]
    held = {
        "agentRuntimeArn": "a",
        "agentRuntimeId": "b",
        "agentRuntimeName": "c",
        "roleArn": "d",
    }
    # No artifact, no network, protocol or identity block: nothing below them is asked for
    assert missing_required(spec, held, ()) == ()
    with_artifact = {**held, "agentRuntimeArtifact": {"containerConfiguration": {}}}
    assert missing_required(spec, with_artifact, ()) == (
        "agentRuntimeArtifact.containerConfiguration.containerUri",
    )
    # Withheld is not left out: its gap is that of a withheld value
    withheld = ("agentRuntimeArtifact.containerConfiguration.containerUri",)
    assert missing_required(spec, with_artifact, withheld) == ()
    assert missing_required(spec, {k: v for k, v in held.items() if k != "roleArn"}, ()) == (
        "roleArn",
    )


# -- Review V5b's two scans ---------------------------------------------------------------------


def _definite(report: ThreatReport) -> set[tuple[str, str, str]]:
    """The paths a scan reports as definite: what an agent reaches for certain."""
    return {
        (threat.rule_id, threat.resource_address, threat.agent_path.hops[-1].destination)
        for threat in report.threats
        if threat.agent_path is not None and threat.agent_path.certainty.value == "definite"
    }


def _without(case: str, operation: str, path: str) -> bytes:
    raw: Json = json.loads(cases.path_of(case).read_bytes())
    for found, general, mutant in _left_out(raw):
        if (found, general) == (operation, path):
            return json.dumps(mutant).encode()
    raise AssertionError(f"{case} holds no {operation} {path}")


@pytest.mark.parametrize(
    ("case", "path"),
    [
        ("shared_wildcard_role", "agentRuntimeArtifact.containerConfiguration.containerUri"),
        ("deployed_stack", "roleArn"),
    ],
)
def test_a_scan_of_an_answer_without_a_required_member_gains_nothing_definite_and_is_incomplete(
    tmp_path: Path, case: str, path: str
) -> None:
    engine = HybridEngine()
    before = scan_bytes(engine, cases.path_of(case).read_bytes(), tmp_path, "before")
    after = scan_bytes(engine, _without(case, "GetAgentRuntime", path), tmp_path, "after")
    assert not before.incomplete and after.incomplete
    assert _definite(after) <= _definite(before)
    named = [entry for entry in after.not_evaluable if LEFT_OUT in entry.detail]
    assert named and all(path in entry.detail for entry in named)

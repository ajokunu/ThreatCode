"""A null, an empty list or an empty map comes only from an answer in which AWS said none.

The converter writes a value AWS answered as known, one AWS answered none of as null (or
as an empty block or list), and everything else as unknown: a read that was denied,
throttled, failed, cut short or not made, and a value redaction withheld. A null where
the snapshot holds no answer is "not set" to every rule, a custom one included, so a
mistake there is a finding at full confidence on a value nobody read (review V5b, 2:
mutations M02, M03 and M13 wrote one and passed every other test).

The test is review V5b's probe. For every fixture, and for the fixture with every
optional value it leaves out filled in, so that a null in place of one is visible, it
fails each call in each way an outcome can (denied, throttled, failed, not made, cut
short with every page or with none) and withholds each kept value of each page in turn,
and holds that the converted plan holds no null, ``[]`` or ``{}`` that the unmutated
answer does not hold at the same place.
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
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    FOLLOW_UPS,
    Leaf,
    LeafKind,
    ListOf,
    Struct,
    leaf_paths,
)
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import (
    NOT_MADE_REASONS,
    SnapshotError,
    load_snapshot,
)

Json = dict[str, Any]
Absence = tuple[tuple[str | int, ...], str]

SNAPSHOTS = sorted(cases.FIXTURES.glob("*/snapshot.json"))
IDS = [path.parent.name for path in SNAPSHOTS]

FAILURES: tuple[Json, ...] = (
    {"outcome": "denied", "code": "AccessDeniedException"},
    {"outcome": "throttled", "code": "ThrottlingException"},
    {"outcome": "failed", "code": "InternalFailure"},
)
"""The outcomes of a call that returned no answer, with a code each."""


def absences(plan: Json) -> dict[str, set[Absence]]:
    """Every place of every instance of a plan that says "none": null, ``[]`` or ``{}``,
    outside what its marks say is unknown."""
    found: dict[str, set[Absence]] = {}
    changes: list[Json] = plan["resource_changes"]
    for change in changes:
        places = found.setdefault(change["address"], set())
        stack: list[tuple[object, object, tuple[str | int, ...]]] = [
            (change["change"]["after"], change["change"]["after_unknown"], ())
        ]
        while stack:
            value, marks, path = stack.pop()
            if marks is True:
                continue
            if value is None:
                places.add((path, "null"))
            elif isinstance(value, list):
                if not value:
                    places.add((path, "[]"))
                for index, item in enumerate(value):
                    below = marks[index] if isinstance(marks, list) else False
                    stack.append((item, below, (*path, index)))
            elif isinstance(value, dict):
                if not value and path and not marks:
                    places.add((path, "{}"))
                for key, item in value.items():
                    below = marks.get(key, False) if isinstance(marks, dict) else False
                    stack.append((item, below, (*path, key)))
    return found


def _general(path: str) -> str:
    return re.sub(r"\[[0-9]+\]", "[]", path)


def _positions(data: object, prefix: str = "") -> Iterator[str]:
    """Every concrete place of a kept page: each member and each item of a list."""
    stack: list[tuple[object, str]] = [(data, prefix)]
    while stack:
        current, at = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                here = f"{at}.{key}" if at else key
                yield here
                stack.append((value, here))
        elif isinstance(current, list):
            for index, value in enumerate(current):
                here = f"{at}[{index}]"
                yield here
                stack.append((value, here))


def _inside_a_value(kinds: dict[str, Leaf], general: str) -> bool:
    """Whether a place lies inside a kept value of its own: a policy document or a Cedar
    statement, whose parts are no kept value, or below a variable of an environment."""
    for path, leaf in kinds.items():
        if general.startswith((f"{path}.", f"{path}[")):
            if leaf.kind is not LeafKind.ENVIRONMENT:
                return True
            if "." in general[len(path) + 1 :]:
                return True
    return False


def _withheld(page: Json, path: str) -> Json:
    """The page with the value at ``path`` withheld, as redaction writes it."""
    page = copy.deepcopy(page)
    parts = re.findall(r"[^.\[\]]+|\[[0-9]+\]", path)
    current = page["data"]
    for part in parts[:-1]:
        current = current[int(part[1:-1])] if part.startswith("[") else current[part]
    last = parts[-1]
    if last.startswith("["):
        current[int(last[1:-1])] = None
    else:
        del current[last]
    page["withheld"] = [
        other
        for other in page.get("withheld", [])
        if not (other == path or other.startswith((f"{path}.", f"{path}[")))
    ] + [path]
    return page


def mutants(raw: Json) -> Iterator[tuple[str, Json]]:
    """Each call failed in each way, and each kept value of each page withheld in turn."""
    for index, call in enumerate(raw["calls"]):
        result = call["result"]
        tag = f"calls[{index}] {call['operation']}"
        spec = ALLOWLIST[(call["service"], call["operation"])]
        if result["outcome"] in ("ok", "absent", "truncated"):
            for failure in FAILURES:
                yield f"{tag} {failure['outcome']}", _with_result(raw, index, failure)
            for reason in NOT_MADE_REASONS:
                made = {"outcome": "not_made", "reason": reason}
                yield f"{tag} not made ({reason})", _with_result(raw, index, made)
        if result["outcome"] == "ok" and spec.paginated:
            for cap in ("pages", "items"):
                for pages in (result["pages"], []):
                    cut = {"outcome": "truncated", "pages": pages, "cap": cap}
                    yield f"{tag} truncated ({cap}, {len(pages)})", _with_result(raw, index, cut)
        if result["outcome"] not in ("ok", "truncated"):
            continue
        kinds = dict(leaf_paths(spec.tree))
        for number, page in enumerate(result["pages"]):
            for path in _positions(page["data"]):
                general = _general(path)
                leaf = kinds.get(general)
                if leaf is not None and leaf.kind is LeafKind.PRESENCE:
                    continue  # a value that only says "set" is never withheld
                if leaf is None and _inside_a_value(kinds, general):
                    continue
                if _value_at(page["data"], path) is None:
                    continue  # withheld already
                mutant = copy.deepcopy(raw)
                mutant["calls"][index]["result"]["pages"][number] = _withheld(page, path)
                yield f"{tag} page {number} withholds {path}", mutant


def _with_result(raw: Json, index: int, result: Json) -> Json:
    mutant = copy.deepcopy(raw)
    mutant["calls"][index]["result"] = result
    return mutant


def _value_at(data: object, path: str) -> object:
    current = data
    for part in re.findall(r"[^.\[\]]+|\[[0-9]+\]", path):
        if part.startswith("["):
            current = current[int(part[1:-1])] if isinstance(current, list) else None
        else:
            current = current.get(part) if isinstance(current, dict) else None
    return current


# -- Every optional value filled in ----------------------------------------------------------

_SOURCES: frozenset[tuple[tuple[str, str], str]] = frozenset(
    (key, path) for key, paths in FOLLOW_UPS.items() for path in paths
)
"""The kept values a later read is derived from: filling one in would need an answer of
that read, which the fixture does not hold."""


def _filler(leaf: Leaf, region: str, account: str) -> object:
    """A value of ``leaf``'s kind that redaction keeps, or None for one it fills none of."""
    kind = leaf.kind
    if kind is LeafKind.ARN:
        return f"arn:aws:kms:{region}:{account}:key/filled-0000"
    if kind is LeafKind.ID:
        return "filled-value"
    if kind is LeafKind.ENUM:
        return "FILLED"
    if kind is LeafKind.BOOL:
        return True
    if kind is LeafKind.INT:
        return 1
    if kind is LeafKind.POLICY_DOCUMENT:
        return {"Version": "2012-10-17", "Statement": []}
    if kind is LeafKind.CEDAR:
        return "permit(principal, action, resource);"
    if kind is LeafKind.ECR_IMAGE:
        return f"{account}.dkr.ecr.{region}.amazonaws.com/filled:latest"
    return None  # presence, a name in an ARN, an environment map


def _fill(node: Struct, data: Json, at: str, general: str, key: tuple[str, str], raw: Json) -> int:
    """Fill in every kept leaf a structure of a page leaves out; the count filled."""
    filled = 0
    source = raw["source"]
    for name, child in node.members.items():
        here, kept = f"{at}{name}", f"{general}{name}"
        value = data.get(name)
        if isinstance(child, Leaf):
            if value is None and (key, kept) not in _SOURCES:
                found = _filler(child, source["region"], source["account"])
                if found is not None:
                    data[name], filled = found, filled + 1
        elif isinstance(child, Struct) and isinstance(value, dict):
            filled += _fill(child, value, f"{here}.", f"{kept}.", key, raw)
        elif isinstance(child, ListOf) and isinstance(child.item, Struct) and value:
            for index, item in enumerate(value):
                if isinstance(item, dict):
                    filled += _fill(child.item, item, f"{here}[{index}].", f"{kept}[].", key, raw)
    return filled


def filled(raw: Json) -> Json:
    """The snapshot with every optional value its kept answers leave out filled in: for
    each call, the fill is kept where the snapshot still validates and converts."""
    result = copy.deepcopy(raw)
    for index, call in enumerate(result["calls"]):
        if call["result"]["outcome"] not in ("ok", "truncated"):
            continue
        key = (call["service"], call["operation"])
        trial = copy.deepcopy(result)
        count = sum(
            _fill(ALLOWLIST[key].tree, page["data"], "", "", key, trial)
            for page in trial["calls"][index]["result"]["pages"]
            if isinstance(page["data"], dict)
        )
        if count and _converts(trial):
            result = trial
    return result


def _converts(raw: Json) -> bool:
    try:
        convert(load_snapshot(json.dumps(raw).encode()))
    except Exception:  # noqa: BLE001 - a fill the snapshot or the converter refuses
        return False
    return True


# -- The probe ----------------------------------------------------------------------------------


def nulls_not_from_aws(raw: Json) -> tuple[int, list[tuple[str, str, Absence]]]:
    """The mutants of ``raw`` tried, and each null, ``[]`` or ``{}`` of a mutant's plan
    that the plan of ``raw`` does not hold: at the same address, or for an instance the
    plan of ``raw`` does not hold, at any instance of its kind."""
    base = absences(convert(load_snapshot(json.dumps(raw).encode())).plan)
    by_kind: dict[str, set[Absence]] = {}
    for address, places in base.items():
        by_kind.setdefault(address.split(".", 1)[0], set()).update(places)
    tried = 0
    found: list[tuple[str, str, Absence]] = []
    for label, mutant in mutants(raw):
        try:
            snapshot = load_snapshot(json.dumps(mutant).encode())
        except SnapshotError:
            continue  # an outcome the snapshot's model does not allow for that call
        tried += 1
        for address, places in absences(convert(snapshot).plan).items():
            known = base.get(address, by_kind.get(address.split(".", 1)[0], set()))
            found.extend((label, address, place) for place in sorted(places - known, key=str))
    return tried, found


def _load(path: Path) -> Json:
    data: Json = json.loads(path.read_bytes())
    return data


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=IDS)
def test_no_failed_or_withheld_read_writes_none(snapshot: Path) -> None:
    tried, found = nulls_not_from_aws(_load(snapshot))
    assert tried and found == []


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=IDS)
def test_no_failed_or_withheld_read_writes_none_with_every_optional_value(
    snapshot: Path,
) -> None:
    tried, found = nulls_not_from_aws(filled(_load(snapshot)))
    assert tried and found == []


def test_the_filled_fixtures_hold_the_values_the_mutations_of_review_v5b_need() -> None:
    """M02 writes the key of a memory whose read failed as null, M03 the key and the
    exception level of a gateway whose read failed, M13 a withheld exception level: the
    filled fixtures hold each, so that a null in its place is one the probe sees."""
    held: set[tuple[str, str]] = set()
    for snapshot in SNAPSHOTS:
        for call in filled(_load(snapshot))["calls"]:
            for page in call["result"].get("pages", []):
                data = page["data"]
                if call["operation"] == "GetMemory" and "encryptionKeyArn" in data.get(
                    "memory", {}
                ):
                    held.add(("GetMemory", "memory.encryptionKeyArn"))
                for name in ("kmsKeyArn", "exceptionLevel"):
                    if call["operation"] == "GetGateway" and name in data:
                        held.add(("GetGateway", name))
    assert held == {
        ("GetMemory", "memory.encryptionKeyArn"),
        ("GetGateway", "kmsKeyArn"),
        ("GetGateway", "exceptionLevel"),
    }

"""Every pass of the loader, the converter and the parser grows with the snapshot.

Review V4b (J-1) found that a hostile snapshot hung the scan: for each read not made for a
value not known, the converter searched every call of the snapshot again, so 16,000
copies of one such record (2.5 MB) took 23 seconds and a file at the scan's size limit
about 2.6 hours. A collection records each call once, so the loader now refuses two
records of one call (``snapshot.record_key``), and the converter indexes what it looks up.

The same pattern, a loop over records or values inside a loop over them, was looked for
in every other pass, and these were found and are tested here:

- a free name for an instance was searched from the first number on for each instance,
  so many resources of one name cost the square of their number;
- a listing that names one runtime (gateway, engine) many times wrote what belongs to it
  (its endpoints) once for each, so the plan grew with the product of the two lists;
- the node a reference reads was searched for among every node that holds its text;
- the parser relabelled each value not collected by copying every list on its way, so a
  role with ten thousand withheld inline policies cost ten thousand copies of that list.

Each test counts the work, never the time, and fails on the old code in well under a
second, before it builds the large input.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.parsers import agentcore_snapshot as snapshot_parser
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]
AC = "bedrock-agentcore-control"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:{cases.REGION}:{cases.ACCOUNT}:runtime/"


def _deployed() -> Json:
    data: Json = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    return data


def _of(data: Json, operation: str) -> Json:
    found: Json = next(call for call in data["calls"] if call["operation"] == operation)
    return found


def _raw(data: Json) -> bytes:
    return json.dumps(data).encode()


def _not_made(operation: str, parameters: Json, reason: str = "value_withheld") -> Json:
    return {
        "service": AC,
        "operation": operation,
        "parameters": parameters,
        "result": {"outcome": "not_made", "reason": reason},
    }


# -- One record per call ---------------------------------------------------------------------


def test_the_reviewer_s_copies_of_one_record_not_made_are_refused() -> None:
    """Review V4b's case: 16,000 copies of one read not made (2.5 MB); the old converter
    took 23 seconds over it. The loader refuses it, and says why without a value."""
    data = _deployed()
    data["calls"] += [_not_made("GetResourcePolicy", {})] * 16_000
    with pytest.raises(SnapshotError) as raised:
        load_snapshot(_raw(data))
    message = str(raised.value)
    assert "calls[25] and calls[26] are two records of" in message
    assert f"{AC} GetResourcePolicy with the same parameters" in message
    assert "validate: value_error" in message  # no empty place in front of it


@pytest.mark.parametrize(
    "second",
    [
        pytest.param({"outcome": "absent", "code": "ResourceNotFoundException"}, id="made"),
        pytest.param({"outcome": "not_made", "reason": "another_account"}, id="not-made"),
    ],
)
def test_a_call_made_and_recorded_again_is_refused(second: Json) -> None:
    """A call is made once, or recorded as not made once: two records with the same
    parameters are refused whatever their outcomes, as the converter would read only one."""
    data = _deployed()
    first = _of(data, "GetAgentRuntime")
    data["calls"].append({**first, "result": second})
    with pytest.raises(SnapshotError, match="two records of bedrock-agentcore-control"):
        load_snapshot(_raw(data))


def test_one_read_not_made_for_each_reason_is_one_record_each() -> None:
    """A read not made for a value not known holds only the known parameters, so one item
    of a listing whose value was withheld and another whose value is missing give one
    record of each reason with the same parameters (``aws._Run.follow``)."""
    data = _deployed()
    data["calls"] += [
        _not_made("GetResourcePolicy", {}, "value_withheld"),
        _not_made("GetResourcePolicy", {}, "value_missing"),
    ]
    assert not load_snapshot(_raw(data)).complete
    data["calls"].append(_not_made("GetResourcePolicy", {}, "value_missing"))
    with pytest.raises(SnapshotError, match="two records of"):
        load_snapshot(_raw(data))


# -- Reads not made for a value not known ----------------------------------------------------


class _Counted(tuple):  # type: ignore[type-arg]
    """The calls of a snapshot, counting each call any pass takes from them."""

    taken = 0

    def __iter__(self) -> Iterator[Any]:
        for item in super().__iter__():
            _Counted.taken += 1
            yield item


def _counted(raw: bytes) -> tuple[converter.Converted, int, int]:
    """The conversion, how many calls the snapshot holds and how many the passes took."""
    snapshot = load_snapshot(raw)
    calls = _Counted(snapshot.calls)
    # The model is frozen; the passes read the calls through this attribute only
    object.__setattr__(snapshot, "calls", calls)
    _Counted.taken = 0
    return convert(snapshot), len(calls), _Counted.taken


def _with_reads_not_made(count: int) -> bytes:
    data = _deployed()
    data["calls"] += [
        _not_made("GetAgentRuntime", {"agentRuntimeId": f"r{index:06d}-AbCdEf1234"})
        for index in range(count)
    ]
    return _raw(data)


def test_reads_not_made_are_converted_in_work_linear_in_their_number() -> None:
    """20,000 distinct reads not made: each pass takes each call a fixed number of times,
    so the work grows as the snapshot does (the old code took every call once more for
    each read not made). A small input first, so that the old code fails here at once."""
    _, held, taken = _counted(_with_reads_not_made(200))
    assert taken <= 6 * held, (taken, held)
    converted, held_large, taken_large = _counted(_with_reads_not_made(20_000))
    assert taken_large <= 6 * held_large, (taken_large, held_large)
    assert taken_large / taken < 1.2 * held_large / held
    gaps = [gap for gap in converted.gaps if "GetAgentRuntime was not called" in gap.sentence]
    assert len(gaps) == 20_000


def test_the_gap_of_a_read_not_made_names_its_places_from_the_index() -> None:
    """The places the index gives are the ones the answers hold: the endpoint whose live
    version was withheld, named by its name and ARN, under its runtime's id."""
    data = _deployed()
    endpoints = _of(data, "ListAgentRuntimeEndpoints")
    runtime_id = endpoints["parameters"]["agentRuntimeId"]
    page = endpoints["result"]["pages"][0]
    del page["data"]["runtimeEndpoints"][0]["liveVersion"]
    page["withheld"] = ["runtimeEndpoints[0].liveVersion"]
    data["calls"] = [
        call
        for call in data["calls"]
        if not (
            call["operation"] == "GetAgentRuntime"
            and call["parameters"] == {"agentRuntimeId": runtime_id, "agentRuntimeVersion": "1"}
        )
    ]
    data["calls"].append(_not_made("GetAgentRuntime", {"agentRuntimeId": runtime_id}))
    gaps = [
        gap.sentence
        for gap in convert(load_snapshot(_raw(data))).gaps
        if "bedrock-agentcore:GetAgentRuntime was not called" in gap.sentence
    ]
    assert len(gaps) == 1
    assert (
        "what the read would have returned for the item runtimeEndpoints[0] (name DEFAULT, "
        "id DEFAULT) of the answer of bedrock-agentcore:ListAgentRuntimeEndpoints "
        f"(agentRuntimeId {runtime_id}) was not collected"
    ) in gaps[0]


# -- Names, listings and references ----------------------------------------------------------


def _with_runtimes(count: int, name: str) -> bytes:
    """``deployed_stack`` with ``count`` more runtimes of one name, none of them read."""
    data = _deployed()
    _of(data, "ListAgentRuntimes")["result"]["pages"][0]["data"]["agentRuntimes"] += [
        {
            "agentRuntimeArn": f"{RUNTIME_ARN}{name}-{index:06d}",
            "agentRuntimeId": f"{name}-{index:06d}",
            "agentRuntimeVersion": "1",
            "agentRuntimeName": name,
            "status": "READY",
        }
        for index in range(count)
    ]
    return _raw(data)


def test_many_resources_of_one_name_are_named_in_work_linear_in_their_number(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each search for a free name goes on from where the last one of its name ended: a
    few names tried per instance, not one more for each instance of the name before it."""
    tried: list[str] = []
    original = converter._numbered

    def numbered(base: str, number: int) -> str:
        tried.append(base)
        return original(base, number)

    monkeypatch.setattr(converter, "_numbered", numbered)
    converted = convert(load_snapshot(_with_runtimes(3_000, "same")))
    named = [
        change["address"]
        for change in converted.plan["resource_changes"]  # type: ignore[union-attr]
        if change["name"].startswith("same")
    ]
    # Each runtime, and the resource policy that is written for it as not read
    assert len(named) == 2 * 3_000
    assert tried.count("same") <= 2 * len(named)
    addresses = [
        change["address"]
        for change in converted.plan["resource_changes"]  # type: ignore[union-attr]
        if change["type"] == "aws_bedrockagentcore_agent_runtime"
        and change["address"].startswith("aws_bedrockagentcore_agent_runtime.same")
    ]
    assert addresses[:3] == [
        "aws_bedrockagentcore_agent_runtime.same",
        "aws_bedrockagentcore_agent_runtime.same__2",
        "aws_bedrockagentcore_agent_runtime.same__3",
    ]
    assert len(set(addresses)) == len(addresses) == 3_000


def test_a_runtime_listed_many_times_is_written_once_with_its_endpoints() -> None:
    """A listing that names one runtime 100 times more and its 100 endpoints more: the old
    code wrote the endpoints once for each listing of the runtime (10,201 instances), and
    with both lists at their cap of 10,000 items it would write a hundred million."""
    data = _deployed()
    listed = _of(data, "ListAgentRuntimes")["result"]["pages"][0]["data"]["agentRuntimes"]
    listed += [copy.deepcopy(listed[0]) for _ in range(100)]
    endpoints = _of(data, "ListAgentRuntimeEndpoints")
    items = endpoints["result"]["pages"][0]["data"]["runtimeEndpoints"]
    first = items[0]
    items += [
        {
            **first,
            "name": f"E{index:04d}",
            "id": f"E{index:04d}",
            "agentRuntimeEndpointArn": f"{first['agentRuntimeArn']}/runtime-endpoint/E{index:04d}",
        }
        for index in range(100)
    ]
    whole = convert(load_snapshot(cases.path_of("deployed_stack").read_bytes()))
    converted = convert(load_snapshot(_raw(data)))
    kinds = [change["type"] for change in converted.plan["resource_changes"]]  # type: ignore[union-attr]
    before = [change["type"] for change in whole.plan["resource_changes"]]  # type: ignore[union-attr]
    runtime = "aws_bedrockagentcore_agent_runtime"
    assert kinds.count(runtime) == before.count(runtime)
    assert kinds.count(f"{runtime}_endpoint") == before.count(f"{runtime}_endpoint") + 100


def test_the_node_a_reference_reads_is_found_without_a_search(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One runtime with 1,500 endpoints, each serving a version of its own: each endpoint
    reads the runtime node of its version, which is looked up, never compared with the
    other 1,499 nodes of the runtime (about a million comparisons in the old code)."""
    data = _deployed()
    endpoints = _of(data, "ListAgentRuntimeEndpoints")
    items = endpoints["result"]["pages"][0]["data"]["runtimeEndpoints"]
    first = items[0]
    items[:] = [
        {
            **first,
            "name": f"E{index:04d}",
            "id": f"E{index:04d}",
            "liveVersion": str(index + 1),
            "agentRuntimeEndpointArn": f"{first['agentRuntimeArn']}/runtime-endpoint/E{index:04d}",
        }
        for index in range(1_500)
    ]
    snapshot = load_snapshot(_raw(data))
    compared = 0
    original = converter._Instance.__eq__

    def counted(self: Any, other: Any) -> Any:
        nonlocal compared
        compared += 1
        return original(self, other)

    monkeypatch.setattr(converter, "NODE_BUDGET", 10**6)
    monkeypatch.setattr(converter._Instance, "__eq__", counted)
    converted = convert(snapshot)
    assert compared < 100, compared
    reads = [
        item
        for item in converted.plan["configuration"]["root_module"]["resources"]  # type: ignore[index]
        if item["type"] == "aws_bedrockagentcore_agent_runtime_endpoint"
        and item["name"].startswith("ledger_agent__E")
    ]
    assert len(reads) == 1_500


# -- The parser -----------------------------------------------------------------------------


def _with_withheld_inline_policies(count: int) -> bytes:
    data = _deployed()
    page = _of(data, "GetAccountAuthorizationDetails")["result"]["pages"][0]
    role = page["data"]["RoleDetailList"][0]
    start = len(role["RolePolicyList"])
    role["RolePolicyList"] += [None] * count
    page["withheld"] = [f"RoleDetailList[0].RolePolicyList[{start + i}]" for i in range(count)]
    return _raw(data)


def test_values_not_collected_are_placed_in_work_linear_in_their_number(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A role with 9,990 withheld inline policies: each is a value not collected in one
    list, placed without copying the list for each (the old code copied about 10**8
    items for it). Counted: the items and entries of every list and map rebuilt."""
    copied = 0
    original = snapshot_parser.replace

    def counted(value: Any, **changes: Any) -> Any:
        nonlocal copied
        copied += len(changes.get("items", ())) + len(changes.get("entries", ()))
        return original(value, **changes)

    converted = convert(load_snapshot(_with_withheld_inline_policies(9_990)))
    parsed = TerraformPlanParser().parse(converted.plan)
    monkeypatch.setattr(snapshot_parser, "replace", counted)
    assert snapshot_parser.mark_not_collected(parsed, converted.not_collected) == ()
    assert len(converted.not_collected) >= 9_990
    assert copied <= 2 * len(converted.not_collected) + 1_000, copied
    role = next(
        resource for resource in parsed.resources if resource.resource_type == "aws_iam_role"
    )
    assert role.resolution.resolved is not None
    text = repr(role.resolution.resolved)
    assert text.count("an inline policy of the role, which was not collected") >= 9_990


def test_a_later_value_not_collected_is_placed_over_an_earlier_one() -> None:
    """Values are placed in order: where two places overlap, the later one's detail
    stands, as when each was placed on its own; one that changes nothing is returned."""
    converted = convert(load_snapshot(_with_withheld_inline_policies(2)))
    parsed = TerraformPlanParser().parse(converted.plan)
    role = next(value for value in converted.not_collected if value.path[:1] == ("inline_policy",))
    whole = converter.NotCollectedValue(role.address, (), "the whole role", "a test")
    again = converter.NotCollectedValue(role.address, role.path, "the policy again", "a test")
    values = (*converted.not_collected, whole, again, again)
    missed = snapshot_parser.mark_not_collected(parsed, values)
    assert missed == (again,)
    resource = next(item for item in parsed.resources if item.address == role.address)
    text = repr(resource.resolution.resolved)
    assert "the policy again, which was not collected: a test" in text
    assert "the whole role, which was not collected: a test" in text

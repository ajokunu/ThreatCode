"""What a gap for a read not made is about, and why a runtime's version is not known.

Review V3 left two minor points in the words of the collector's gaps.

C-2: when the ARN of an endpoint was withheld, the read of its resource policy is recorded
as not made, and the gap named no subject (the read has no parameter that is known), so a
reader could not tell which endpoint's policy was not read. Every gap for a read not made
because a value it would carry is not known now names the place of the earlier answer the
value was to come from, by the best identifier that answer holds.

C-3: when the version an endpoint serves was withheld, the read of the runtime was
recorded as not made twice (once for the withheld value, once as ``version_unknown``), and
the gap said no endpoint names a version. The one reason is the withheld value.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_aws import home  # noqa: F401 - fixture, used by name
from tests.test_collector.test_follow_ups import (
    POSITIONS,
    Position,
    collect,
)
from tests.test_collector.test_withheld import withhold
from threatcode.agentcore.collector.allowlist import FOLLOW_UPS
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import load_snapshot

Json = dict[str, Any]
AC = "bedrock-agentcore-control"
LIVE = Position("deployed_stack", AC, "ListAgentRuntimeEndpoints", "runtimeEndpoints[].liveVersion")
pytestmark = pytest.mark.usefixtures("home")


@pytest.fixture
def directories(tmp_path: Path) -> tuple[Path, Path]:
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    out.chmod(0o700)
    scans = tmp_path / "scans"
    scans.mkdir()
    return out, scans


def _records(raw: bytes, operation: str) -> list[tuple[str, dict[str, str]]]:
    """The calls of one operation that were not made, as (reason, parameters)."""
    return [
        (call["result"]["reason"], call["parameters"])
        for call in json.loads(raw)["calls"]
        if call["operation"] == operation and call["result"]["outcome"] == "not_made"
    ]


def _sentences(raw: bytes) -> list[str]:
    return [gap.sentence for gap in convert(load_snapshot(raw)).gaps]


def _runtime_gap(name: str, what: str, because: str) -> str:
    """The sentence of a gap about a runtime's resource, in full."""
    return (
        f"Part of aws_bedrockagentcore_agent_runtime.{name} is not in the input: "
        f"{what} was not collected: {because}."
    )


WITHHELD_TEXT = (
    "AWS answered a value that did not fit the form the collector keeps, so it was withheld"
)
NO_VERSION = "no endpoint of the runtime names a version"
VERSION_WITHHELD = "the version an endpoint of the runtime serves was withheld"


def _withheld_runtime(raw: bytes) -> str:
    """The id of the runtime whose endpoints' answer holds a withheld version."""
    (found,) = {
        call["parameters"]["agentRuntimeId"]
        for call in json.loads(raw)["calls"]
        if call["operation"] == "ListAgentRuntimeEndpoints"
        and any(
            ".liveVersion" in path for page in call["result"]["pages"] for path in page["withheld"]
        )
    }
    return str(found)


def _two_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every served runtime of the cases has a second endpoint, serving the same version."""

    def endpoints(self: cases.Runtime) -> Json:
        if not self.served:
            return {"runtimeEndpoints": []}
        return {
            "runtimeEndpoints": [
                {
                    "name": name,
                    "liveVersion": self.version,
                    "agentRuntimeEndpointArn": f"{self.arn}/runtime-endpoint/{name}",
                    "agentRuntimeArn": self.arn,
                    "status": "READY",
                    "createdAt": cases.CREATED,
                    "lastUpdatedAt": cases.CREATED,
                    "id": name,
                }
                for name in ("DEFAULT", "second")
            ]
        }

    monkeypatch.setattr(cases.Runtime, "endpoints", endpoints)
    original: Callable[[], cases.Recorder] = cases.CASES["deployed_stack"]

    def build() -> cases.Recorder:
        recorder = original()
        for runtime in (cases.LEDGER, cases.OPS):
            recorder.absent(
                "ResourceNotFoundException",
                AC,
                "GetResourcePolicy",
                resourceArn=f"{runtime.arn}/runtime-endpoint/second",
            )
        return recorder

    monkeypatch.setitem(cases.CASES, "two_endpoints", build)


def test_a_withheld_version_is_the_one_reason_the_runtime_was_not_read(
    monkeypatch: pytest.MonkeyPatch,
    directories: tuple[Path, Path],
) -> None:
    """One endpoint, its version withheld: the read of the runtime is recorded once, as
    not made for the withheld value, and the gap says the version was withheld."""
    out, _ = directories
    run = collect(monkeypatch, out, "deployed_stack", LIVE)
    runtime = _withheld_runtime(run.raw)
    assert _records(run.raw, "GetAgentRuntime") == [("value_withheld", {"agentRuntimeId": runtime})]
    said = [line for line in run.said if "GetAgentRuntime" in line]
    assert said == ["  bedrock-agentcore-control GetAgentRuntime: not made (value_withheld)"]
    sentences = _sentences(run.raw)
    name = runtime.split("-")[0]
    assert _runtime_gap(name, "the configuration of the runtime", VERSION_WITHHELD) in sentences, (
        sentences
    )
    assert (
        _runtime_gap(name, "what 1 endpoint of the runtime is and serves", WITHHELD_TEXT)
        in sentences
    ), sentences
    assert not any(NO_VERSION in s or "1 endpoints" in s for s in sentences)


def test_one_of_two_endpoints_withheld_is_the_one_reason_and_the_other_is_read(
    monkeypatch: pytest.MonkeyPatch,
    directories: tuple[Path, Path],
) -> None:
    out, _ = directories
    _two_endpoints(monkeypatch)
    run = collect(monkeypatch, out, "two_endpoints", replace(LIVE, case="two_endpoints"))
    runtime = _withheld_runtime(run.raw)
    assert _records(run.raw, "GetAgentRuntime") == [("value_withheld", {"agentRuntimeId": runtime})]
    read = [
        call["parameters"]
        for call in json.loads(run.raw)["calls"]
        if call["operation"] == "GetAgentRuntime" and call["result"]["outcome"] == "ok"
    ]
    assert {"agentRuntimeId": runtime, "agentRuntimeVersion": "1"} in read
    sentences = _sentences(run.raw)
    name = runtime.split("-")[0]
    assert (
        _runtime_gap(name, "what 1 endpoint of the runtime is and serves", WITHHELD_TEXT)
        in sentences
    ), sentences
    assert _runtime_gap(name, "the configuration of the runtime", VERSION_WITHHELD) not in sentences
    assert not any("names a version" in s or "1 endpoints" in s for s in sentences)


def test_two_endpoints_withheld_say_two_endpoints(
    monkeypatch: pytest.MonkeyPatch,
    directories: tuple[Path, Path],
) -> None:
    """Both versions withheld (the second by hand, in the file the first one wrote)."""
    out, _ = directories
    _two_endpoints(monkeypatch)
    run = collect(monkeypatch, out, "two_endpoints", replace(LIVE, case="two_endpoints"))
    snapshot: Json = json.loads(run.raw)
    runtime = _withheld_runtime(run.raw)
    for call in snapshot["calls"]:
        if (
            call["operation"] == "ListAgentRuntimeEndpoints"
            and call["parameters"]["agentRuntimeId"] == runtime
        ):
            page = call["result"]["pages"][0]
            withhold(page, "runtimeEndpoints[1].liveVersion")
    sentences = _sentences(json.dumps(snapshot).encode())
    name = runtime.split("-")[0]
    assert (
        _runtime_gap(name, "what 2 endpoints of the runtime are and serve", WITHHELD_TEXT)
        in sentences
    ), sentences
    assert _runtime_gap(name, "the configuration of the runtime", VERSION_WITHHELD) in sentences, (
        sentences
    )
    assert not any("names a version" in s for s in sentences)


def test_no_endpoint_is_version_unknown_and_says_no_endpoint_names_a_version(
    monkeypatch: pytest.MonkeyPatch,
    directories: tuple[Path, Path],
) -> None:
    out, _ = directories
    run = collect(monkeypatch, out, "runtime_without_endpoint", None)
    assert _records(run.raw, "GetAgentRuntime") == [
        ("version_unknown", {"agentRuntimeId": cases.OPS.id})
    ]
    sentences = _sentences(run.raw)
    name = cases.OPS.name
    assert _runtime_gap(name, "the configuration of the runtime", NO_VERSION) in sentences
    assert not any("was withheld" in s and "version" in s for s in sentences)


# -- C-2 ---------------------------------------------------------------------------------


def _names(page: Json, call: Json, concrete: str) -> tuple[set[str], set[str]]:
    """What names the place ``concrete`` of a kept page: the places (the item that holds it,
    which is all an item redaction withheld has) and the identifiers (the text members of
    that item or of an item around it, and the parameters of the answer)."""
    places = {concrete[: found.end()] for found in re.finditer(r"\[[0-9]+\]", concrete)}
    places = places or {concrete}
    idents = {value for value in call["parameters"].values() if isinstance(value, str)}
    for place in places:
        item = page["data"]
        for part in re.findall(r"[^.\[\]]+|\[[0-9]+\]", place):
            if part.startswith("["):
                item = item[int(part[1:-1])] if isinstance(item, list) else None
            else:
                item = item.get(part) if isinstance(item, dict) else None
        if isinstance(item, dict):
            idents.update(
                value
                for key, value in item.items()
                if isinstance(value, str) and key.endswith(("name", "Name", "id", "Id", "rn"))
            )
    return places, idents


def _about(raw: bytes, position: Position) -> tuple[set[str], set[str], list[str]]:
    """What names the withheld place of ``position`` in a written snapshot, and the gaps
    for the reads not made because of it."""
    places: set[str] = set()
    idents: set[str] = set()
    for call in json.loads(raw)["calls"]:
        if (call["service"], call["operation"]) != (position.service, position.operation):
            continue
        for page in call["result"].get("pages", []):
            for concrete in page["withheld"]:
                general = re.sub(r"\[[0-9]+\]", "[]", concrete)
                if general == position.path or position.path.startswith(general):
                    more = _names(page, call, concrete)
                    places |= more[0]
                    idents |= more[1]
    gaps = [s for s in _sentences(raw) if "what the read would have returned" in s]
    return places, idents, gaps


SOURCES = [
    position
    for position in POSITIONS
    if position.path in FOLLOW_UPS.get((position.service, position.operation), {})
]
NOT_IN_A_CASE = {
    ("bedrock-agentcore-control", "ListAgentRuntimeEndpoints", "runtimeEndpoints[].targetVersion"),
    (
        "iam",
        "GetAccountAuthorizationDetails",
        "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn",
    ),
}
"""The sources no case of ``snapshot_cases`` holds a value at: an endpoint that is being
updated, and a permissions boundary. They are held by the hand-edited snapshots of
``test_withheld`` and tried below on the file, with the record the collector writes."""


def test_every_source_of_the_table_of_follow_ups_is_tried() -> None:
    held = {(p.service, p.operation, p.path) for p in SOURCES}
    table = {(s, o, path) for (s, o), paths in FOLLOW_UPS.items() for path in paths}
    assert table - held == NOT_IN_A_CASE


@pytest.mark.parametrize("position", SOURCES, ids=[position.name for position in SOURCES])
def test_the_gap_of_a_withheld_source_names_what_it_is_about(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path], position: Position
) -> None:
    """Through the collector: each read not made for the withheld value has a gap that
    names the place of the answer, as the item (by what names it) or the answer's own
    parameters, never the operation alone (review V3, C-2)."""
    out, _ = directories
    run = collect(monkeypatch, out, position.case, position)
    reads = FOLLOW_UPS[(position.service, position.operation)][position.path]
    places, idents, gaps = _about(run.raw, position)
    assert places, position
    recorded = {
        call["operation"]
        for call in json.loads(run.raw)["calls"]
        if call["result"]["outcome"] == "not_made" and call["result"]["reason"] == "value_withheld"
    }
    for read in reads:
        assert read.operation in recorded, (read, run.said)
        mine = [gap for gap in gaps if f":{read.operation} was not called" in gap]
        assert mine, (read, gaps)
        for gap in mine:
            assert " for the " in gap and "of the answer of" in gap, gap
        assert any(place in gap for place in places for gap in mine), (places, mine)
        if idents:
            assert any(name in gap for name in idents for gap in mine), (idents, mine)


@pytest.mark.parametrize(
    "source", sorted(NOT_IN_A_CASE), ids=[path for _, _, path in sorted(NOT_IN_A_CASE)]
)
def test_the_gap_of_a_withheld_source_no_case_holds_names_what_it_is_about(
    source: tuple[str, str, str],
) -> None:
    from tests.test_collector.test_withheld import withheld_case

    service, operation, path = source
    snapshot, concrete = withheld_case(service, operation, path)
    known: dict[str, str] = {}
    for call in snapshot["calls"]:
        if (call["service"], call["operation"]) == (service, operation):
            if any(concrete in page["withheld"] for page in call["result"].get("pages", [])):
                known = {
                    name: value
                    for name, value in call["parameters"].items()
                    if name == "agentRuntimeId"
                }
    (read,) = FOLLOW_UPS[(service, operation)][path]
    snapshot["calls"] = [
        call
        for call in snapshot["calls"]
        if not ((call["service"], call["operation"]) == (read.service, read.operation))
    ] + [
        {
            "service": read.service,
            "operation": read.operation,
            "parameters": known,
            "result": {"outcome": "not_made", "reason": "value_withheld"},
        }
    ]
    sentences = _sentences(json.dumps(snapshot).encode())
    mine = [s for s in sentences if f":{read.operation} was not called" in s]
    assert mine, sentences
    assert all(" for the " in s and "of the answer of" in s for s in mine), mine
    assert any(concrete.split(".")[0] in s or concrete in s for s in mine), (concrete, mine)


def test_a_source_with_a_value_withheld_and_one_missing_records_both_reasons() -> None:
    """Two things at once in one answer: an item whose value was withheld and an item that
    holds none. Each read derived from the source is recorded once for each reason."""
    from types import SimpleNamespace

    from threatcode.agentcore.collector import aws
    from threatcode.agentcore.collector.allowlist import ALLOWLIST

    recorded: list[tuple[str, str, str, dict[str, Any]]] = []

    class Run:
        def not_made(self, service: str, operation: str, reason: str, **known: Any) -> None:
            recorded.append((service, operation, reason, known))

    spec = ALLOWLIST[(AC, "ListPolicyEngines")]
    page = SimpleNamespace(
        data={"policyEngines": [None, {"status": "ACTIVE"}, {"policyEngineId": "e-1"}]},
        withheld=["policyEngines[0]"],
    )
    made = aws._Made(spec, {}, [page])  # type: ignore[list-item]
    found = aws._Run.follow(Run(), made, "policyEngines[].policyEngineId")  # type: ignore[arg-type]
    assert found == ["e-1"]
    assert sorted((operation, reason) for _, operation, reason, _ in recorded) == [
        ("GetPolicyEngine", "value_missing"),
        ("GetPolicyEngine", "value_withheld"),
        ("ListPolicies", "value_missing"),
        ("ListPolicies", "value_withheld"),
    ]


def test_an_endpoint_whose_arn_was_withheld_has_no_resource_policy_and_these_gaps() -> None:
    """Review V4b (m14): no resource policy is written for an endpoint whose ARN was
    withheld, since whether it has one is not known, and the gaps are exactly these
    three: the two withheld values, and the read of its policy that was not made. A
    policy written for it would add a false gap, that the allowlist does not let the
    read carry a value."""
    data = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    endpoints = next(c for c in data["calls"] if c["operation"] == "ListAgentRuntimeEndpoints")
    page = endpoints["result"]["pages"][0]
    item = page["data"]["runtimeEndpoints"][0]
    arn = item.pop("agentRuntimeEndpointArn")
    # The name of an endpoint is kept only as a part of its ARN, so it goes with it
    item.pop("name")
    page["withheld"] = ["runtimeEndpoints[0].agentRuntimeEndpointArn", "runtimeEndpoints[0].name"]
    data["calls"] = [
        call
        for call in data["calls"]
        if not (
            call["operation"] == "GetResourcePolicy"
            and call["parameters"].get("resourceArn") == arn
        )
    ]
    data["calls"].append(
        {
            "service": AC,
            "operation": "GetResourcePolicy",
            "parameters": {},
            "result": {"outcome": "not_made", "reason": "value_withheld"},
        }
    )
    converted = convert(load_snapshot(json.dumps(data).encode()))
    runtime = endpoints["parameters"]["agentRuntimeId"]
    listing = (
        f"the answer of bedrock-agentcore:ListAgentRuntimeEndpoints (agentRuntimeId {runtime})"
    )
    withheld = (
        "AWS answered a value that did not fit the form the collector keeps, so it was withheld"
    )
    assert {gap.sentence for gap in converted.gaps} == {
        f"Part of {listing} is not in the input: its value at "
        f"runtimeEndpoints[].agentRuntimeEndpointArn was not collected: {withheld}.",
        f"Part of {listing} is not in the input: its value at runtimeEndpoints[].name was "
        f"not collected: {withheld}.",
        "Part of the answer of bedrock-agentcore:GetResourcePolicy is not in the input: what "
        "the read would have returned for the item runtimeEndpoints[0] (id DEFAULT, "
        f"agentRuntimeArn {item['agentRuntimeArn']}) of {listing} was not collected: "
        "bedrock-agentcore:GetResourcePolicy was not called: the value of an earlier answer "
        "it would carry was withheld, as AWS answered a value that did not fit the form the "
        "collector keeps.",
    }
    policies = [
        change["change"]["after"]
        for change in converted.plan["resource_changes"]  # type: ignore[union-attr]
        if change["type"] == "aws_bedrockagentcore_resource_policy"
    ]
    assert [policy["resource_arn"] for policy in policies] == [item["agentRuntimeArn"]]


@pytest.mark.parametrize("denied", ["GetPolicy", "GetPolicyVersion"])
def test_the_gap_of_an_aws_managed_policy_names_the_role_and_the_policy(denied: str) -> None:
    """Review V4b (J-5): the gap of an AWS managed policy whose document was not read
    named the role and not the policy; it names both, as that of a customer managed
    policy does."""
    data = json.loads(cases.path_of("harness_engine_browser").read_text(encoding="utf-8"))
    call = next(c for c in data["calls"] if c["operation"] == denied)
    call["result"] = {"outcome": "denied", "code": "AccessDenied"}
    gaps = [gap.sentence for gap in convert(load_snapshot(json.dumps(data).encode())).gaps]
    assert (
        "What IAM holds of aws_iam_role.research_harness is not in the input: the document "
        f"of the AWS managed policy {cases.UNVENDORED_POLICY} the role attaches was not "
        f"collected: iam:{denied} was denied (AccessDenied)."
    ) in gaps

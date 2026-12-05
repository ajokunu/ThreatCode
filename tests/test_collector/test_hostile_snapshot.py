"""Snapshot files the collector never writes, and the messages that quote one (review V1, W-6).

A snapshot file is input like any other. The loader refuses, with a clear message:

- a version that is not the whole number 1 (``true`` and ``1.0`` equal 1 in Python);
- a withheld path that names no place redaction writes: an index past the end of its
  list, a path under another withheld path (a parent and its child both withheld), a
  path listed twice.

Every message of the collector and of the loader that quotes a text from a file or from
AWS passes it through ``allowlist.shown``, which makes control characters visible and
caps the length, so that a hostile key cannot write escape sequences to a terminal.

A resource whose name was withheld is written under an address no resource with a
known name can have (``withheld-<n>``), and two such resources never share one.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.allowlist import MAX_SHOWN, shown, spec_for
from threatcode.agentcore.collector.convert import UNKNOWN, convert
from threatcode.agentcore.collector.redact import RedactionError, check_kept
from threatcode.agentcore.collector.snapshot import Snapshot, SnapshotError, load_snapshot
from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser

Json = dict[str, Any]
ESCAPE = "\x1b]0;owned\x07\x1b[2J"


def fixture(case: str = "lambda_target_modify") -> Json:
    loaded: Json = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    return loaded


def call_of(snapshot: Json, operation: str) -> Json:
    (call,) = [call for call in snapshot["calls"] if call["operation"] == operation]
    return call


@pytest.mark.parametrize("version", [True, 1.0, "1", 2])
def test_a_version_that_is_not_the_number_one_is_refused(version: object) -> None:
    snapshot = fixture()
    snapshot["version"] = version
    with pytest.raises(SnapshotError, match="of version 1"):
        load_snapshot(json.dumps(snapshot).encode())
    with pytest.raises(ValueError):
        Snapshot.model_validate_json(json.dumps(snapshot))


def test_the_version_one_is_read() -> None:
    assert load_snapshot(json.dumps(fixture()).encode()).version == 1


@pytest.mark.parametrize(
    ("operation", "change", "problem"),
    [
        (
            "ListTables",
            lambda data: (data, ["TableNames[7]"]),
            "past the end of its list",
        ),
        (
            "GetGatewayTarget",
            lambda data: (
                {key: value for key, value in data.items() if key != "targetConfiguration"},
                ["targetConfiguration", "targetConfiguration.mcp.lambda.lambdaArn"],
            ),
            "lies under a part the answer does not hold",
        ),
        (
            "GetGatewayTarget",
            lambda data: (
                {key: value for key, value in data.items() if key != "targetConfiguration"},
                ["targetConfiguration", "targetConfiguration"],
            ),
            "listed twice",
        ),
    ],
    ids=["index-past-the-end", "parent-and-child", "twice"],
)
def test_a_withheld_path_redaction_never_writes_is_refused(
    operation: str, change: Any, problem: str
) -> None:
    snapshot = fixture()
    page = call_of(snapshot, operation)["result"]["pages"][0]
    page["data"], added = change(page["data"])
    page["withheld"] = [*page["withheld"], *added]
    with pytest.raises(SnapshotError, match=problem):
        load_snapshot(json.dumps(snapshot).encode())


def test_a_withheld_item_of_a_list_is_read_and_leaves_the_collection_incomplete() -> None:
    snapshot = fixture("resource_policy_deny")
    page = call_of(snapshot, "ListTables")["result"]["pages"][0]
    page["data"]["TableNames"][0] = None
    page["withheld"] = [*page["withheld"], "TableNames[0]"]
    assert not load_snapshot(json.dumps(snapshot).encode()).complete


def test_shown_makes_control_characters_visible_and_caps_the_length() -> None:
    quoted = shown(f"key{ESCAPE}\n‮end")
    assert all(" " <= character <= "~" for character in quoted)
    assert "\\x1b" in quoted and "\\n" in quoted and "\\u202e" in quoted
    long = shown("a" * 10_000)
    assert long == "a" * MAX_SHOWN + "..."
    assert shown("plain text") == "plain text"


def test_a_key_with_escape_sequences_is_quoted_visibly_in_the_refusal() -> None:
    """The reviewer's case: an unknown data key holding terminal escape sequences."""
    snapshot = fixture()
    page = call_of(snapshot, "GetGatewayTarget")["result"]["pages"][0]
    page["data"][f"x{ESCAPE}" + "y" * 500] = "v"
    with pytest.raises(SnapshotError) as raised:
        load_snapshot(json.dumps(snapshot).encode())
    message = str(raised.value)
    assert "\x1b" not in message and "\x07" not in message
    assert "\\x1b" in message
    assert "y" * (MAX_SHOWN + 1) not in message


@pytest.mark.parametrize(
    ("where", "change"),
    [
        ("service", lambda call: call.update(service=f"s3{ESCAPE}")),
        ("operation", lambda call: call.update(operation=f"Get{ESCAPE}")),
        ("parameter", lambda call: call["parameters"].update({f"p{ESCAPE}": "v"})),
    ],
)
def test_every_text_of_a_call_is_quoted_visibly(where: str, change: Any) -> None:
    snapshot = fixture()
    change(call_of(snapshot, "GetGatewayTarget"))
    with pytest.raises(SnapshotError) as raised:
        load_snapshot(json.dumps(snapshot).encode())
    assert "\x1b" not in str(raised.value), where


def test_a_withheld_path_with_escape_sequences_is_quoted_visibly() -> None:
    spec = spec_for("dynamodb", "ListTables")
    with pytest.raises(RedactionError) as raised:
        check_kept(spec, {"TableNames": ["a"]}, (f"TableNames{ESCAPE}",))
    assert "\x1b" not in str(raised.value)


def test_a_name_that_was_withheld_gets_an_address_no_known_name_has() -> None:
    converted = converter._Converter(cases.build("deployed_stack"))
    kind = "aws_lambda_function"
    first = converted.add(kind, UNKNOWN, {})
    second = converted.add(kind, UNKNOWN, {})
    named_unknown = converted.add(kind, "UNKNOWN", {})
    named_like = converted.add(kind, "withheld-1", {})
    addresses = [first.address, second.address, named_unknown.address, named_like.address]
    assert len(set(addresses)) == 4
    assert first.address == f"{kind}.withheld-1" and second.address == f"{kind}.withheld-2"
    assert "-" not in named_unknown.address and "-" not in named_like.address


def test_a_function_whose_name_was_withheld_is_scanned_under_its_own_address() -> None:
    snapshot = fixture()
    page = call_of(snapshot, "GetFunctionConfiguration")["result"]["pages"][0]
    del page["data"]["FunctionName"]
    page["withheld"] = [*page["withheld"], "FunctionName"]
    raw = json.dumps(snapshot).encode()
    loaded = load_snapshot(raw)
    assert not loaded.complete
    addresses = {
        change["address"]
        for change in convert(loaded).plan["resource_changes"]  # type: ignore[union-attr]
        if change["type"] == "aws_lambda_function"
    }
    assert addresses == {"aws_lambda_function.withheld-1"}
    parsed = AgentCoreSnapshotParser().parse(raw)
    assert "aws_lambda_function.withheld-1" in {resource.address for resource in parsed.resources}

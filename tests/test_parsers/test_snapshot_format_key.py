"""A snapshot whose format key is not its first is read as a snapshot all the same.

The quick check reads the head of a file for the format key; a snapshot written with its
keys in another order is found by the detector that reads the parsed object
(``parsers._detect_agentcore_snapshot``), which imports the collector's modules only for
an object whose ``format`` is text (amendment A29 C1 of plans/port-1.0.0.md).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatcode.exceptions import UnsupportedFormatError
from threatcode.parsers import detect_and_parse

SNAPSHOT = (
    Path(__file__).resolve().parent.parent
    / "fixtures"
    / "agentcore_snapshot"
    / "anonymous_gateway"
    / "snapshot.json"
)


def _format_last(tmp_path: Path) -> Path:
    data = json.loads(SNAPSHOT.read_text("utf-8"))
    form = data.pop("format")
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps({**data, "format": form}, indent=1), "utf-8")
    return path


def test_a_snapshot_with_its_format_key_last_is_read_as_a_snapshot(tmp_path: Path) -> None:
    first = detect_and_parse(SNAPSHOT)
    last = detect_and_parse(_format_last(tmp_path))
    assert first.format_type == last.format_type == "agentcore_snapshot"
    assert last.resolution is not None
    assert [r.address for r in last.resources] == [r.address for r in first.resources]


def test_an_object_whose_format_is_another_text_is_no_snapshot(tmp_path: Path) -> None:
    data = json.loads(SNAPSHOT.read_text("utf-8"))
    data.pop("format")
    path = tmp_path / "other.json"
    path.write_text(json.dumps({**data, "format": "something.else"}), "utf-8")
    with pytest.raises(UnsupportedFormatError):
        detect_and_parse(path)

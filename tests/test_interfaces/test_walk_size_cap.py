"""A directory walk never reads more than the cap of one file, whatever the file is called.

Only a path the user names is read past it, up to the limit of a snapshot (256 MiB). A walked
file over the cap that begins as a snapshot is not read and is the coverage gap
``discovery.snapshot_too_large``, also when its name is one of a plan's (``plan.json``,
``tfplan.json``, ``plan-*.json``, ``*.tfplan.json``) or of an MCP config, which make any other
file a unit (``discovery.classify_name``). A walked file of such a name over the cap that is
no snapshot stays a unit, and its read refuses it as 1.0.0 does (plan amendment A23, item 1).

Both caps of a walked file, the walk's (``discover(max_file_bytes=...)``) and the read's
(``parsers._text.MAX_INPUT_SIZE_BYTES``), are lowered to the size of a small snapshot, so a
large file is that snapshot with trailing white space, one byte over the cap. What is tested
is unchanged: which files the walk reads, and what it reports of the others.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode import discovery, parsers
from threatcode.agentcore.collector import snapshot as snapshot_module
from threatcode.cli import cli
from threatcode.exceptions import ParseError
from threatcode.parsers import _text as text_module

SNAPSHOT = cases.path_of("deployed_stack").read_bytes()
# The cap of one file, lowered for the test: the small snapshot is within it
CAP = len(SNAPSHOT) + 64
# Trailing white space, which JSON allows, takes a file one byte over the cap
LARGE = SNAPSHOT + b" " * (CAP + 1 - len(SNAPSHOT))
# A plan that no parser takes for a snapshot, as large
PLAN = b'{"format_version": "1.2", "terraform_version": "1.9.0", "planned_values": {}}'
LARGE_PLAN = PLAN + b" " * (CAP + 1 - len(PLAN))
DOCKERFILE = b"FROM alpine:3.19\nUSER app\n"

PLAN_NAMES = ("plan.json", "tfplan.json", "plan-x.json", "x.tfplan.json")
# Every name that makes a JSON file a unit by its name alone, and one that does not
WALKED_NAMES = (*PLAN_NAMES, "mcp.json", "a.json")


@pytest.fixture
def read(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Both caps of a walked file lowered to ``CAP``; the list of every file the scan parsed."""
    original = discovery.discover

    def capped(*args: Any, **kwargs: Any) -> Any:
        return original(*args, **{**kwargs, "max_file_bytes": CAP})

    monkeypatch.setattr("threatcode.pipeline.discover", capped)
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", CAP)
    parsed: list[Path] = []
    detect = parsers.detect_and_parse

    def recorded(path: str | Path) -> Any:
        parsed.append(Path(path))
        return detect(path)

    # The pipeline imports it at the call, so the module's name is the one it calls
    monkeypatch.setattr(parsers, "detect_and_parse", recorded)
    return parsed


def _scan(*args: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *args, "--no-llm", "-f", "json", "--fail-on", "none"])


def _gaps(report: dict[str, Any], code: str) -> list[str]:
    return [gap["file"] for gap in report["coverage"]["gaps"] if gap["code"] == code]


def test_the_large_inputs_cross_the_cap_by_one_byte() -> None:
    assert len(SNAPSHOT) <= CAP
    assert len(LARGE) == CAP + 1
    assert len(LARGE_PLAN) == CAP + 1
    assert CAP < parsers.MAX_INPUT_SIZE_BYTES < snapshot_module.MAX_SNAPSHOT_BYTES


@pytest.mark.parametrize("name", WALKED_NAMES)
def test_a_walked_snapshot_over_the_cap_is_a_gap_whatever_its_name(
    tmp_path: Path, read: list[Path], name: str
) -> None:
    """The file is not read; the gap names it, and it counts among the files discovered."""
    (tmp_path / name).write_bytes(LARGE)
    (tmp_path / "Dockerfile").write_bytes(DOCKERFILE)
    done = _scan(str(tmp_path))
    assert done.exit_code == 0, done.output
    report = json.loads(done.stdout)
    assert _gaps(report, "discovery.snapshot_too_large") == [name], report["coverage"]
    assert tmp_path / name not in read
    assert read == [tmp_path / "Dockerfile"]
    coverage = report["coverage"]
    assert coverage["errors"] == []
    assert coverage["units_parsed"] == 1
    # The snapshot and the Dockerfile
    assert coverage["files_discovered"] == 2
    assert coverage["not_iac"]["count"] == 0
    strict = _scan(str(tmp_path), "--strict")
    assert strict.exit_code == 2, strict.output


@pytest.mark.parametrize("name", PLAN_NAMES)
def test_a_walked_snapshot_within_the_cap_is_read_whatever_its_name(
    tmp_path: Path, read: list[Path], name: str
) -> None:
    (tmp_path / name).write_bytes(SNAPSHOT)
    done = _scan(str(tmp_path))
    assert done.exit_code == 0, done.output
    report = json.loads(done.stdout)
    coverage = report["coverage"]
    assert read == [tmp_path / name]
    assert coverage["errors"] == []
    assert _gaps(report, "discovery.snapshot_too_large") == []
    assert coverage["units_parsed"] == 1
    assert coverage["files_discovered"] == 1


@pytest.mark.parametrize("name", PLAN_NAMES)
def test_a_named_snapshot_over_the_cap_is_read(tmp_path: Path, read: list[Path], name: str) -> None:
    """Only a path the user names is read past the cap, by any name."""
    path = tmp_path / name
    path.write_bytes(LARGE)
    done = _scan(str(path))
    assert done.exit_code == 0, done.output
    report = json.loads(done.stdout)
    coverage = report["coverage"]
    assert read == [path]
    assert coverage["errors"] == []
    assert _gaps(report, "discovery.snapshot_too_large") == []
    assert coverage["units_parsed"] == 1


@pytest.mark.parametrize("name", PLAN_NAMES)
def test_a_walked_plan_over_the_cap_is_refused_as_in_1_0_0(
    tmp_path: Path, read: list[Path], name: str
) -> None:
    """A file named as a plan is a unit by its name, so its read refuses it: an input error,
    exit 2, never "not infrastructure" and never the gap of a snapshot."""
    (tmp_path / name).write_bytes(LARGE_PLAN)
    done = _scan(str(tmp_path))
    assert done.exit_code == 2, done.output
    report = json.loads(done.stdout)
    (error,) = report["coverage"]["errors"]
    assert error["file"] == name
    assert "exceeding the 0 MB limit" in error["message"], error
    assert _gaps(report, "discovery.snapshot_too_large") == []
    assert read == [tmp_path / name]


@pytest.mark.parametrize(
    "head",
    [
        b'{"format": "threatcode.agentcore.other", "version": 1}',
        b'{"format": "threatcode.agentcore.snapshotx", "version": 1}',
        b'{"format": "threatcode.agentcore.snapsho", "version": 1}',
        b'{"format": "", "version": 1}',
        b'{"version": 1, "format": "threatcode.agentcore.snapshot"}',
        b'["threatcode.agentcore.snapshot"]',
    ],
)
def test_the_sniff_takes_only_the_snapshot_format_as_the_first_key(
    tmp_path: Path, read: list[Path], head: bytes
) -> None:
    """Another ``format`` value, or the format not as the first key, is no snapshot by its
    head: walked over the cap it is a candidate file over the cap, not the snapshot's gap."""
    path = tmp_path / "a.json"
    path.write_bytes(head + b" " * (CAP + 1 - len(head)))
    assert not parsers.begins_as_a_snapshot(path)
    (tmp_path / "Dockerfile").write_bytes(DOCKERFILE)
    report = json.loads(_scan(str(tmp_path)).stdout)
    assert _gaps(report, "discovery.snapshot_too_large") == []
    assert report["coverage"]["not_iac"]["count"] == 1
    assert report["coverage"]["files_discovered"] == 2
    assert read == [tmp_path / "Dockerfile"]


@pytest.mark.parametrize(
    "head",
    [
        SNAPSHOT,
        b"\xef\xbb\xbf" + SNAPSHOT,
        b' \n\t{ "format" :\n "threatcode.agentcore.snapshot", "version": 1}',
    ],
)
def test_the_sniff_takes_the_snapshot_format(tmp_path: Path, head: bytes) -> None:
    path = tmp_path / "a.json"
    path.write_bytes(head)
    assert parsers.begins_as_a_snapshot(path)


def test_a_named_snapshot_over_its_limit_is_refused_with_the_size_of_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, read: list[Path]
) -> None:
    """The message states the size of the file, not the bytes read to find it too large
    (plan amendment A23, item 2). The limit of a snapshot is lowered to half the file."""
    path = tmp_path / "snapshot.json"
    path.write_bytes(LARGE)
    limit = len(LARGE) // 2
    monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", limit)
    words = f"{len(LARGE)} bytes, more than the limit of a snapshot, {limit} bytes"
    with pytest.raises(ParseError) as refused:
        parsers.detect_and_parse(path)
    assert f"Input file snapshot.json is {words} " in str(refused.value)
    done = _scan(str(path))
    assert done.exit_code == 2, done.output
    (error,) = json.loads(done.stdout)["coverage"]["errors"]
    assert words in error["message"], error

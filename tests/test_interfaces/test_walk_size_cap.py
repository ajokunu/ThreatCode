"""A directory walk never reads more than the cap of one file, whatever the file is called.

Only a path the user names is read past it, up to the limit of a snapshot (256 MiB). A walked
file over the cap that begins as a snapshot is not read and is the coverage gap
``discovery.snapshot_too_large``, also when its name is one of a plan's (``plan.json``,
``tfplan.json``, ``plan-*.json``, ``*.tfplan.json``) or of an MCP config, which make any other
file a unit (``discovery.classify_name``). A walked file of such a name over the cap that is
no snapshot stays a unit, and its read refuses it as 1.0.0 does (plan amendment A23, item 1).

The bound is the read's too, not only the walk's ``stat``: the scan passes the cap to the
read of a walked file (``detect_and_parse(snapshot_limit=...)``), so a walked snapshot that
grew past the cap after the walk measured it is read no further than the cap and is the same
gap; a named one is read up to the snapshot's own limit (stream PORT-FIX-10B).

Every cap of a walked file, the walk's (``discover(max_file_bytes=...)``), the read's
(``parsers._text.MAX_INPUT_SIZE_BYTES``) and the one the scan passes to the read of a snapshot
(``pipeline.MAX_INPUT_SIZE_BYTES``), is lowered to the size of a small snapshot, so a large
file is that snapshot with trailing white space, one byte over the cap. What is tested is
unchanged: which files the walk reads, and what it reports of the others.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import IO, Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode import discovery, parsers
from threatcode import pipeline as pipeline_module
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
def limits() -> dict[Path, int | None]:
    """The ``snapshot_limit`` the scan passed to the read of each file it parsed."""
    return {}


@pytest.fixture
def read(monkeypatch: pytest.MonkeyPatch, limits: dict[Path, int | None]) -> list[Path]:
    """Every cap of a walked file lowered to ``CAP``; the list of every file the scan parsed."""
    original = discovery.discover

    def capped(*args: Any, **kwargs: Any) -> Any:
        return original(*args, **{**kwargs, "max_file_bytes": CAP})

    monkeypatch.setattr("threatcode.pipeline.discover", capped)
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", CAP)
    monkeypatch.setattr("threatcode.pipeline.MAX_INPUT_SIZE_BYTES", CAP)
    parsed: list[Path] = []
    detect = parsers.detect_and_parse

    def recorded(path: str | Path, **kwargs: Any) -> Any:
        parsed.append(Path(path))
        limits[Path(path)] = kwargs.get("snapshot_limit")
        return detect(path, **kwargs)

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


@pytest.mark.parametrize("name", WALKED_NAMES)
def test_a_walked_snapshot_that_grew_past_the_cap_after_the_walk_is_the_same_gap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    read: list[Path],
    limits: dict[Path, int | None],
    name: str,
) -> None:
    """Within the cap when the walk measures it, over it when the scan reads it: the read
    stops at the cap, and the scan reports the file exactly as when the walk finds it over the
    cap (the same gap, the same coverage), never an input error and never "not
    infrastructure". The file grows between the two in a wrapper of the walk, which rewrites
    it after the walk returned its units."""
    path = tmp_path / name
    (tmp_path / "Dockerfile").write_bytes(DOCKERFILE)
    path.write_bytes(LARGE)
    found_at_the_walk = json.loads(_scan(str(tmp_path)).stdout)["coverage"]
    path.write_bytes(SNAPSHOT)
    read.clear()
    walk = pipeline_module.discover

    def grows(*args: Any, **kwargs: Any) -> Any:
        found = walk(*args, **kwargs)
        path.write_bytes(LARGE)
        return found

    monkeypatch.setattr("threatcode.pipeline.discover", grows)
    done = _scan(str(tmp_path))
    assert done.exit_code == 0, done.output
    coverage = json.loads(done.stdout)["coverage"]
    # The walk took it for a unit, and the scan passed the cap to its read
    assert sorted(read) == sorted([path, tmp_path / "Dockerfile"])
    assert limits[path] == CAP
    assert [g for g in coverage["gaps"] if g["code"] == "discovery.snapshot_too_large"] == [
        g for g in found_at_the_walk["gaps"] if g["code"] == "discovery.snapshot_too_large"
    ]
    assert _gaps({"coverage": coverage}, "discovery.snapshot_too_large") == [name]
    assert coverage["errors"] == []
    assert coverage["units_parsed"] == 1
    assert coverage["files_discovered"] == 2
    assert coverage["not_iac"]["count"] == 0
    path.write_bytes(SNAPSHOT)
    strict = _scan(str(tmp_path), "--strict")
    assert strict.exit_code == 2, strict.output
    assert _gaps(json.loads(strict.stdout), "discovery.snapshot_too_large") == [name]


@pytest.mark.parametrize("name", PLAN_NAMES)
def test_a_named_snapshot_over_the_cap_is_read(
    tmp_path: Path, read: list[Path], limits: dict[Path, int | None], name: str
) -> None:
    """Only a path the user names is read past the cap, by any name."""
    path = tmp_path / name
    path.write_bytes(LARGE)
    done = _scan(str(path))
    assert done.exit_code == 0, done.output
    report = json.loads(done.stdout)
    coverage = report["coverage"]
    assert read == [path]
    assert limits[path] is None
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


class _CountedReads:
    """A file handle that records the size of every read asked of it."""

    def __init__(self, handle: IO[bytes], sizes: list[int]) -> None:
        self._handle = handle
        self._sizes = sizes

    def __enter__(self) -> _CountedReads:
        return self

    def __exit__(self, *exc: object) -> None:
        self._handle.close()

    def read(self, size: int = -1) -> bytes:
        self._sizes.append(size)
        return self._handle.read(size)

    def fileno(self) -> int:
        return self._handle.fileno()


@pytest.fixture
def read_sizes(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The size of every read of a file opened in binary mode through ``Path.open``."""
    sizes: list[int] = []
    opened = Path.open

    def counted(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = opened(self, mode, *args, **kwargs)
        return _CountedReads(handle, sizes) if mode == "rb" else handle

    monkeypatch.setattr(Path, "open", counted)
    return sizes


def test_a_limit_bounds_the_read_itself(tmp_path: Path, read_sizes: list[int]) -> None:
    """With a limit, no more than the limit and one byte is asked of the file, and the
    refusal is its own error, a ``ParseError`` that states the size of the file."""
    path = tmp_path / "a.json"
    path.write_bytes(LARGE)
    with pytest.raises(parsers.SnapshotOverLimitError) as refused:
        parsers.detect_and_parse(path, snapshot_limit=CAP)
    assert isinstance(refused.value, ParseError)
    assert f"is {len(LARGE)} bytes" in str(refused.value)
    assert max(read_sizes) == CAP + 1
    within = tmp_path / "b.json"
    within.write_bytes(SNAPSHOT)
    assert parsers.detect_and_parse(within, snapshot_limit=CAP).resources


def test_the_default_reads_a_snapshot_up_to_its_own_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, read_sizes: list[int]
) -> None:
    """A caller that passes no limit, as every caller but the scan's walk does, reads a
    snapshot over the cap of one file, up to the collector's limit."""
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", CAP)
    path = tmp_path / "a.json"
    path.write_bytes(LARGE)
    assert parsers.detect_and_parse(path).resources
    assert max(read_sizes) == snapshot_module.MAX_SNAPSHOT_BYTES + 1
    # A limit at or over the collector's own changes nothing: the collector's still refuses
    assert parsers.detect_and_parse(path, snapshot_limit=2**40).resources

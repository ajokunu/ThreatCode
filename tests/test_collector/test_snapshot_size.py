"""One limit for the size of a snapshot, for the collector that writes it and the scan that
reads it (review V4b, J-2).

The collector wrote a snapshot of up to 256 MiB, and ``threatcode scan`` refused every
input over 50 MB, so a valid snapshot of a legal account could be written and never
scanned. ``collector.snapshot.MAX_SNAPSHOT_BYTES`` is now the one limit: the collector
writes no larger file, and the loader and the scan read every file up to it, each saying
the limit in the words of ``beyond_the_limit``. Every other input keeps the 50 MB limit,
and a scan reads no more of a large file than its head unless it begins as a snapshot.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode import parsers
from threatcode.agentcore.collector import snapshot as snapshot_module
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.cli import cli
from threatcode.exceptions import ParseError
from threatcode.parsers import _text as text_module
from threatcode.parsers import detect_and_parse

Json = dict[str, Any]
SECRET = f"arn:aws:secretsmanager:{cases.REGION}:{cases.ACCOUNT}:secret:"
MIB = 2**20


def _write_large(path: Path, at_least: int) -> int:
    """``deployed_stack`` with as many secrets as it takes to pass ``at_least`` bytes, each
    with a resource policy of about 16 KB (AWS allows 20 KB), written to ``path``."""
    data: Json = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    listing = next(call for call in data["calls"] if call["operation"] == "ListSecrets")
    listed = listing["result"]["pages"][0]["data"]["SecretList"]
    principals = [f"arn:aws:iam::{cases.ACCOUNT}:role/readers/reader-{i:03d}" for i in range(300)]
    count = at_least // 19_000 + 1
    for index in range(count):
        arn = f"{SECRET}app/{index:05d}-AbCdEf"
        listed.append({"ARN": arn, "Name": f"app/{index:05d}"})
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": "*",
                    "Condition": {"StringNotEquals": {"aws:PrincipalArn": principals}},
                }
            ],
        }
        data["calls"].append(
            {
                "service": "secretsmanager",
                "operation": "GetResourcePolicy",
                "parameters": {"SecretId": arn},
                "result": {
                    "outcome": "ok",
                    "pages": [{"data": {"ARN": arn, "ResourcePolicy": policy}, "withheld": []}],
                },
            }
        )
    raw = (json.dumps(data, indent=1) + "\n").encode()
    assert len(raw) > at_least
    path.write_bytes(raw)
    return len(raw)


def test_a_snapshot_over_the_limit_of_other_inputs_and_within_its_own_is_scanned(
    tmp_path: Path,
) -> None:
    """Just over 50 MB and well under 256 MiB: the scan reads it, as it reads every file
    the collector writes. The file is deleted at the end."""
    path = tmp_path / "large.json"
    try:
        size = _write_large(path, parsers.MAX_INPUT_SIZE_BYTES + MIB // 2)
        assert parsers.MAX_INPUT_SIZE_BYTES < size < snapshot_module.MAX_SNAPSHOT_BYTES
        parsed = detect_and_parse(path)
        assert parsed.format_type == "agentcore_snapshot"
        secrets = [r for r in parsed.resources if r.resource_type == "aws_secretsmanager_secret"]
        assert len(secrets) > 2_700
        assert parsed.metadata["agentcore_snapshot"]["complete"] is True
    finally:
        path.unlink(missing_ok=True)
    assert not path.exists()


def test_the_limit_is_not_less_than_what_a_scan_of_the_measured_size_needs() -> None:
    """The limit chosen by measuring a scan (docs/agentcore.md): 256 MiB, a power of two
    in MiB, above the limit of every other input."""
    assert snapshot_module.MAX_SNAPSHOT_BYTES == 256 * MIB
    assert snapshot_module.MAX_SNAPSHOT_BYTES > parsers.MAX_INPUT_SIZE_BYTES
    # The help of the snapshot command and the docs name it as the code holds it
    shown = CliRunner().invoke(cli, ["agentcore", "snapshot", "--help"]).output
    named = f"the limit of a snapshot, {snapshot_module.MAX_SNAPSHOT_BYTES // MIB} MiB"
    assert named in " ".join(shown.split())


def test_the_loader_and_the_scan_name_the_one_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A snapshot one byte over the limit is refused by the loader and by the scan, each
    naming the limit in the same words as the collector (``test_follow_ups``). The limit
    and the scan's own are lowered for it, so that the file stays small."""
    raw = cases.path_of("deployed_stack").read_bytes()
    path = tmp_path / "over.json"
    path.write_bytes(raw)
    limit = len(raw) - 1
    monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", limit)
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", 100)
    words = f"{len(raw)} bytes, more than the limit of a snapshot, {limit} bytes"
    with pytest.raises(SnapshotError) as loaded:
        load_snapshot(raw)
    assert words in str(loaded.value)
    with pytest.raises(ParseError) as scanned:
        detect_and_parse(path)
    assert f"Input file over.json is {words}" in str(scanned.value)
    monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", len(raw))
    assert detect_and_parse(path).format_type == "agentcore_snapshot"


def test_a_large_snapshot_with_a_byte_order_mark_is_read_as_a_small_one_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "marked.json"
    path.write_bytes(b"\xef\xbb\xbf" + cases.path_of("deployed_stack").read_bytes())
    small = detect_and_parse(path)
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", 100)
    large = detect_and_parse(path)
    assert [r.address for r in large.resources] == [r.address for r in small.resources]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        pytest.param("plan.json", json.dumps({"format_version": "1.2", "x": "y" * 300}), id="plan"),
        # A snapshot whose first key is not the format, as no collector writes one
        pytest.param(
            "reordered.json",
            json.dumps({"version": 1, "format": snapshot_module.FORMAT, "x": "y" * 300}),
            id="reordered-snapshot",
        ),
        pytest.param(
            "snapshot.yaml",
            f'{{"format": "{snapshot_module.FORMAT}", "x": "{"y" * 300}"}}',
            id="not-json-name",
        ),
    ],
)
def test_any_other_input_over_its_limit_is_refused_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, text: str
) -> None:
    """Only a file that begins as the collector writes a snapshot is read past the 50 MB
    limit (lowered here); every other one is refused before it is read."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", 100)
    with pytest.raises(ParseError, match=f"Input file {name} is 0.0 MB, exceeding the 0 MB limit"):
        detect_and_parse(path)


# -- Discovery: a snapshot named as a path, and one a directory walk finds ---------------------


def _scan(*args: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *args, "--no-llm", "-f", "json"])


def test_a_named_snapshot_over_the_cap_of_other_inputs_is_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through ``scan``: a snapshot named as a path is read past the cap of a file (lowered
    here), by the head of the file, as ``detect_and_parse`` reads it."""
    path = tmp_path / "snapshot.json"
    path.write_bytes(cases.path_of("deployed_stack").read_bytes())
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", 100)
    done = _scan(str(path), "--fail-on", "none")
    assert done.exit_code == 0, done.output
    report = json.loads(done.stdout)
    assert report["coverage"]["errors"] == []
    assert report["coverage"]["units_parsed"] == 1


def test_a_walked_snapshot_over_the_cap_is_a_gap_that_names_it_and_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory walk keeps the cap of every file: the snapshot is not read, and a coverage
    gap names it and says how to scan it. A plan beside it is scanned as before."""
    from threatcode import discovery

    (tmp_path / "account").mkdir()
    snapshot = tmp_path / "account" / "snapshot.json"
    plan = Path(__file__).parents[1] / "fixtures" / "agentcore" / "deployed_stack" / "plan.json"
    (tmp_path / "plan.json").write_bytes(plan.read_bytes())
    cap = (tmp_path / "plan.json").stat().st_size
    # Trailing white space, which JSON allows, takes the snapshot over the cap
    snapshot.write_bytes(cases.path_of("deployed_stack").read_bytes() + b" " * (cap + 1))
    assert snapshot.stat().st_size > cap
    original = discovery.discover

    def capped(*args: Any, **kwargs: Any) -> Any:
        return original(*args, **{**kwargs, "max_file_bytes": cap})

    # The pipeline's discovery, with the cap of a walked file lowered so the file stays small
    monkeypatch.setattr("threatcode.pipeline.discover", capped)
    done = _scan(str(tmp_path), "--fail-on", "none")
    report = json.loads(done.stdout)
    gaps = [
        gap for gap in report["coverage"]["gaps"] if gap["code"] == "discovery.snapshot_too_large"
    ]
    assert [gap["file"] for gap in gaps] == ["account/snapshot.json"], report["coverage"]
    assert "name it as a path" in gaps[0]["message"]
    assert report["coverage"]["units_parsed"] == 1
    assert report["coverage"]["not_iac"]["count"] == 0
    assert done.exit_code == 0, done.output
    strict = _scan(str(tmp_path), "--fail-on", "none", "--strict")
    assert strict.exit_code == 2, strict.output


def test_a_named_file_over_the_cap_that_is_no_snapshot_is_an_input_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "plan.json"
    plan = Path(__file__).parents[1] / "fixtures" / "agentcore" / "deployed_stack" / "plan.json"
    path.write_bytes(plan.read_bytes())
    monkeypatch.setattr(text_module, "MAX_INPUT_SIZE_BYTES", 100)
    done = _scan(str(path))
    assert done.exit_code == 2, done.output
    (error,) = json.loads(done.stdout)["coverage"]["errors"]
    assert "exceeding the 0 MB limit" in error["message"]

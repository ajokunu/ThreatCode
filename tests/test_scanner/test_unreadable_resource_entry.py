"""A ``Resources`` entry that is not a mapping, through the command line.

The entry is a resource the template states and ThreatCode cannot read. It is handled as
a resource whose ``Properties`` is not a mapping: listed under ``not_evaluable`` with
the reason ``properties_unreadable`` and its logical id, the other resources scanned as
usual, and the scan incomplete (exit code 3). It is never dropped, and a file whose
only entry it is is not a template without resources.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner, Result

from threatcode.cli import cli

BUCKET: dict[str, Any] = {"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}}
BUCKET_YAML = (
    "  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      AccessControl: PublicRead\n"
)

# The entry as JSON and as YAML for each kind of value that is not a mapping
ENTRIES: dict[str, tuple[Any, str]] = {
    "text": ("not a mapping", "  Queue: not a mapping\n"),
    "number": (7, "  Queue: 7\n"),
    "list": (["a", "b"], "  Queue:\n    - a\n    - b\n"),
    "null": (None, "  Queue:\n"),
}
SHAPES = [(kind, fmt, with_bucket) for kind in ENTRIES for fmt in ("json", "yaml")
          for with_bucket in (False, True)]  # fmt: skip

WITH_BUCKET = [shape for shape in SHAPES if shape[2]]


def _write(directory: Path, kind: str, fmt: str, with_bucket: bool) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    value, yaml_entry = ENTRIES[kind]
    path = directory / f"stack.{fmt}"
    if fmt == "json":
        resources: dict[str, Any] = {"Queue": value}
        if with_bucket:
            resources["Bucket"] = BUCKET
        template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
        path.write_text(json.dumps(template), encoding="utf-8")
    else:
        text = "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n" + yaml_entry
        path.write_text(text + (BUCKET_YAML if with_bucket else ""), encoding="utf-8")
    return path


def _bucket_only(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "stack.json"
    template = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Bucket": BUCKET}}
    path.write_text(json.dumps(template), encoding="utf-8")
    return path


def _run(*args: str) -> Result:
    return CliRunner().invoke(cli, [*args])


def _rule_ids(threats: list[dict[str, Any]], address: str) -> list[str]:
    return sorted(t["rule_id"] for t in threats if t["resource_address"] == address)


@pytest.fixture(scope="module")
def bucket_alone(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    path = _bucket_only(tmp_path_factory.mktemp("bucket"))
    report = json.loads(_run("scan", str(path), "--no-llm").stdout)
    return _rule_ids(report["threats"], "Bucket")


class TestScan:
    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), SHAPES)
    def test_the_entry_is_listed_and_the_scan_is_incomplete(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool
    ) -> None:
        path = _write(tmp_path, kind, fmt, with_bucket)
        result = _run("scan", str(path), "--no-llm")
        assert result.exit_code == 3
        assert "1 resource could not be evaluated: Queue (properties_unreadable)" in result.stderr
        assert "NoResourcesError" not in result.stderr
        report = json.loads(result.stdout)
        assert [(e["address"], e["reason"]) for e in report["not_evaluable"]] == [
            ("Queue", "properties_unreadable")
        ]
        assert report["scanned_resources"] == (2 if with_bucket else 1)

    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), WITH_BUCKET)
    def test_the_valid_resource_is_scanned_as_usual(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool, bucket_alone: list[str]
    ) -> None:
        report = json.loads(_run("scan", str(_write(tmp_path, kind, fmt, True)), "--no-llm").stdout)
        assert _rule_ids(report["threats"], "Bucket") == bucket_alone

    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), SHAPES)
    def test_allow_unanalyzed_leaves_what_the_findings_give(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool
    ) -> None:
        path = _write(tmp_path, kind, fmt, with_bucket)
        result = _run("scan", str(path), "--no-llm", "--allow-unanalyzed")
        assert result.exit_code == 1
        assert "is incomplete" not in result.stderr
        # The gap is still named and listed
        assert "Queue (properties_unreadable)" in result.stderr
        assert json.loads(result.stdout)["not_evaluable"][0]["address"] == "Queue"


class TestFs:
    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), SHAPES)
    def test_the_entry_is_listed_and_the_scan_is_incomplete(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool
    ) -> None:
        _write(tmp_path, kind, fmt, with_bucket)
        result = _run("fs", str(tmp_path), "-s", "misconfig", "--no-llm")
        assert result.exit_code == 3
        section = json.loads(result.stdout)["misconfig"]
        assert section["resources_not_evaluable"] == 1
        assert [(e["address"], e["reason"]) for e in section["not_evaluable"]] == [
            ("Queue", "properties_unreadable")
        ]
        assert section["not_evaluable"][0]["scan_incomplete"] is True
        assert section["failed_files"] == []
        assert "templates_without_resources" not in section
        assert "Queue (properties_unreadable)" in result.stderr
        assert "The scan is incomplete, so the exit code is 3" in result.stderr

    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), WITH_BUCKET)
    def test_the_valid_resource_is_scanned_as_usual(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool, bucket_alone: list[str]
    ) -> None:
        _write(tmp_path, kind, fmt, True)
        section = json.loads(_run("fs", str(tmp_path), "-s", "misconfig", "--no-llm").stdout)[
            "misconfig"
        ]
        assert _rule_ids(section["findings"], "Bucket") == bucket_alone

    @pytest.mark.parametrize(("kind", "fmt", "with_bucket"), SHAPES)
    def test_allow_unanalyzed_leaves_what_the_findings_give(
        self, tmp_path: Path, kind: str, fmt: str, with_bucket: bool
    ) -> None:
        _write(tmp_path, kind, fmt, with_bucket)
        result = _run("fs", str(tmp_path), "-s", "misconfig", "--no-llm", "--allow-unanalyzed")
        assert result.exit_code == 1
        assert "is incomplete" not in result.stderr
        assert json.loads(result.stdout)["misconfig"]["resources_not_evaluable"] == 1


def test_repo_is_incomplete_the_same_way(tmp_path: Path) -> None:
    source = _write(tmp_path / "src", "text", "json", True).parent

    def clone(url: str, dest: str, *, branch: str | None = None) -> None:
        shutil.copytree(source, Path(dest), dirs_exist_ok=True)

    with (
        patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"),
        patch("threatcode.scanner.repo._clone_repo", side_effect=clone),
    ):
        result = _run("repo", "https://example.com/org/infra.git", "-s", "misconfig", "--no-llm")
    assert result.exit_code == 3
    section = json.loads(result.stdout)["misconfig"]
    assert section["resources_not_evaluable"] == 1
    assert section["not_evaluable"][0]["address"] == "Queue"


def test_a_directory_with_a_normal_template_next_to_it_stays_incomplete(tmp_path: Path) -> None:
    _write(tmp_path / "a", "text", "json", False)
    _bucket_only(tmp_path / "b")
    result = _run("fs", str(tmp_path), "-s", "misconfig", "--no-llm")
    assert result.exit_code == 3
    section = json.loads(result.stdout)["misconfig"]
    assert section["resources_not_evaluable"] == 1 and section["failed_files"] == []

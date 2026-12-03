"""JSON nested too deep is refused alike on every Python version, by every reader of a file.

How deep ``json.loads`` goes is the interpreter's: Python 3.10 and 3.11 raise
RecursionError below 1,000 levels, 3.12 and 3.13 near 10,000, and 3.14 follows the native
stack past 100,000. So a file 2,000 levels deep was "nesting is too deep" on 3.11, "Cannot
detect format" on 3.12 and 3.14, and a crash in the baseline and diff readers on 3.11.
``json_too_deep`` counts the text before it is decoded, and each reader refuses past
``MAX_JSON_DEPTH`` with one message and exit 2.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.exceptions import ParseError
from threatcode.parsers.loading import MAX_JSON_DEPTH, json_too_deep, load_json_text

TOO_DEEP = f"nesting is too deep (more than {MAX_JSON_DEPTH} levels)"


def lists(depth: int) -> str:
    return "[" * depth + "]" * depth


def objects(depth: int) -> str:
    return '{"a": ' * depth + "1" + "}" * depth


def template(tags: str) -> str:
    """A CloudFormation template whose bucket's Tags hold ``tags`` inside four objects."""
    return (
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Bucket": {"Type": '
        '"AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead", "Tags": ' + tags + "}}}}"
    )


def run(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli, list(args))
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code, result.stderr


class TestCount:
    @pytest.mark.parametrize("deep", [lists, objects])
    def test_the_limit_is_allowed_and_one_more_level_is_not(self, deep: Any) -> None:
        assert not json_too_deep(deep(MAX_JSON_DEPTH))
        assert json_too_deep(deep(MAX_JSON_DEPTH + 1))

    def test_a_bracket_in_a_string_does_not_count(self) -> None:
        inside = json.dumps({"a": "[{" * 5000, "b": ["]}" * 5000, "\\[", '"[']})
        assert not json_too_deep(inside)
        assert not json_too_deep(json.dumps([[["x" + "[" * 1000]]]))
        wrapped = json.dumps({"a": "]" * 3}) + lists(MAX_JSON_DEPTH + 1)
        assert json_too_deep("[" + wrapped + "]")

    def test_escaped_quotes_and_backslashes_end_no_string(self) -> None:
        # Each string ends in an escaped backslash or holds an escaped quote; the brackets
        # after them are outside a string or inside one, as the decoder reads them
        deep = json.loads(lists(MAX_JSON_DEPTH))
        for value in ("\\", '"', '\\"', '\\\\"', "x\\"):
            assert json_too_deep(json.dumps([value, deep]))
            assert not json_too_deep(json.dumps([value + "[" * 1000]))

    def test_a_count_matches_the_decoder_s_depth(self) -> None:
        for depth in (1, 7, MAX_JSON_DEPTH - 1, MAX_JSON_DEPTH, MAX_JSON_DEPTH + 1):
            value: Any = "[]x"
            for level in range(depth):
                value = [value, {"k": "]"}] if level % 2 else {"k": value, "j": "[["}
            assert json_too_deep(json.dumps(value)) is (depth > MAX_JSON_DEPTH), depth

    def test_json_text_inside_the_input_is_refused_before_it_is_decoded(self) -> None:
        with pytest.raises(ParseError, match="nested too deeply"):
            load_json_text(lists(MAX_JSON_DEPTH + 1))
        assert load_json_text(lists(3)) == [[[]]]


@pytest.mark.parametrize("depth", [MAX_JSON_DEPTH + 1, 2_000, 100_000])
class TestEveryReaderRefusesAlike:
    """The same message and exit 2 on every Python, never "Cannot detect format" and
    never a crash. 2,000 levels load on 3.12 and later, 100,000 on 3.14."""

    @pytest.mark.parametrize(
        ("name", "text"),
        [
            ("lists.json", lists),
            ("objects.json", objects),
            ("deep.template", lambda depth: template(objects(depth))),
            ("main.tf.json", lambda depth: '{"locals": {"x": ' + objects(depth) + "}}"),
            (".mcp.json", lambda depth: '// "\n{"mcpServers": {"s": ' + lists(depth) + "}}"),
        ],
    )
    def test_a_scanned_file(self, tmp_path: Path, depth: int, name: str, text: Any) -> None:
        path = tmp_path / name
        path.write_text(text(depth), encoding="utf-8")
        out = tmp_path / "report.json"
        code, stderr = run("scan", str(path), "--no-llm", "--format", "json", "-o", str(out))
        assert code == 2, stderr
        errors = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
        assert [error["code"] for error in errors] == ["parse.failed"]
        assert f"Invalid JSON in {name}: {TOO_DEEP}" in errors[0]["message"]

    def test_a_terraform_module(self, tmp_path: Path, depth: int) -> None:
        """A directory is one module, read by the Terraform parser and not by the loader."""
        (tmp_path / "module").mkdir()
        text = '{"locals": {"x": ' + objects(depth) + "}}"
        (tmp_path / "module" / "main.tf.json").write_text(text, encoding="utf-8")
        out = tmp_path / "report.json"
        code, stderr = run(
            "scan", str(tmp_path / "module"), "--no-llm", "-f", "json", "-o", str(out)
        )
        assert code == 2, stderr
        (error,) = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
        assert "Invalid JSON in main.tf.json: nested too deeply to read" in error["message"]

    def test_a_walked_file_that_looks_like_a_plan(self, tmp_path: Path, depth: int) -> None:
        (tmp_path / "in").mkdir()
        plan = '{"format_version": "1.2", "planned_values": ' + objects(depth) + "}"
        (tmp_path / "in" / "plan.json").write_text(plan, encoding="utf-8")
        out = tmp_path / "report.json"
        code, stderr = run("scan", str(tmp_path / "in"), "--no-llm", "-f", "json", "-o", str(out))
        assert code == 2, stderr
        (error,) = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
        assert f"Invalid JSON in plan.json: {TOO_DEEP}" in error["message"]

    def test_the_other_json_files_of_a_scan_and_a_diff(self, tmp_path: Path, depth: int) -> None:
        good = tmp_path / "good.json"
        good.write_text(template("[]"), encoding="utf-8")
        deep = tmp_path / "deep.json"
        deep.write_text(objects(depth), encoding="utf-8")
        out = str(tmp_path / "o.json")
        scan = ("scan", str(good), "--no-llm", "-f", "json", "-o", out)
        for args, message in (
            ((*scan, "--ingest", str(deep)), f"not valid JSON ({TOO_DEEP})"),
            ((*scan, "--baseline", str(deep)), f"Cannot read baseline {deep}: {TOO_DEEP}"),
            (("diff", str(deep), str(deep), "-f", "json"), f"{deep} is not valid JSON: {TOO_DEEP}"),
        ):
            code, stderr = run(*args)
            assert code == 2, stderr
            assert message in stderr and "unexpected" not in stderr, stderr


def test_a_template_nested_to_the_limit_is_scanned(tmp_path: Path) -> None:
    """Four objects of template around the Tags, and the rest of the limit inside them; one
    level more is refused."""
    path = tmp_path / "deep.json"
    path.write_text(template(objects(MAX_JSON_DEPTH - 4)), encoding="utf-8")
    assert not json_too_deep(path.read_text(encoding="utf-8"))
    assert json_too_deep(template(objects(MAX_JSON_DEPTH - 3)))
    out = tmp_path / "report.json"
    code, stderr = run(
        "scan", str(path), "--no-llm", "--fail-on", "none", "-f", "json", "-o", str(out)
    )
    assert code == 0, stderr
    threats = json.loads(out.read_text(encoding="utf-8"))["threats"]
    assert {threat["resource_address"] for threat in threats} == {"Bucket"}


def test_a_quote_in_a_comment_does_not_hide_the_depth_of_an_mcp_config(tmp_path: Path) -> None:
    """The comment's quote pairs with the next quote of the JSON, so the brackets between
    them are not counted in the text with its comments; without them they are."""
    path = tmp_path / ".mcp.json"
    text = '{"mcpServers": {"s": // a "\n' + lists(MAX_JSON_DEPTH + 1) + ', "x": "y"}}'
    assert not json_too_deep(text)
    path.write_text(text, encoding="utf-8")
    out = tmp_path / "report.json"
    code, stderr = run("scan", str(path), "--no-llm", "-f", "json", "-o", str(out))
    assert code == 2, stderr
    (error,) = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
    assert f"Invalid JSON in .mcp.json: {TOO_DEEP}" in error["message"]

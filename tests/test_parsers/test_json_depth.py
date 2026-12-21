"""JSON nested too deep is refused alike on every Python version, by every reader of a file.

How deep ``json.loads`` goes is the interpreter's: Python 3.10 and 3.11 raise
RecursionError below 1,000 levels, 3.12 and 3.13 near 10,000, and 3.14 follows the native
stack past 100,000. So a file 2,000 levels deep was "nesting is too deep" on 3.11, "Cannot
detect format" on 3.12 and 3.14, and a crash in the baseline and diff readers on 3.11.
``loads_within_depth`` counts the text it decodes before it decodes it, and each reader
refuses past ``MAX_JSON_DEPTH`` with one message and exit 2. The count reads the text in
pieces, so its memory does not grow with the text, and a JSONC text is counted without its
comments, so that a comment can neither cause a refusal nor hide depth.
"""

from __future__ import annotations

import json
import random
import re
import sys
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.exceptions import ParseError
from threatcode.parsers import loading
from threatcode.parsers.loading import (
    JSON_TOO_DEEP,
    JSON_TOO_DEEP_FOR_THE_STACK,
    MAX_JSON_DEPTH,
    json_too_deep,
    load_json_text,
)
from threatcode.parsers.mcp_config import strip_jsonc

TOO_DEEP = f"nesting is too deep (more than {MAX_JSON_DEPTH} levels)"
NO_STACK = "nesting is too deep for Python's recursion limit"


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
        with pytest.raises(ParseError, match=rf"^Invalid JSON: {re.escape(TOO_DEEP)}$"):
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
        assert f"Invalid JSON in main.tf.json: {TOO_DEEP}" in error["message"]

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


def test_every_reader_words_a_refusal_alike() -> None:
    assert (JSON_TOO_DEEP, JSON_TOO_DEEP_FOR_THE_STACK) == (TOO_DEEP, NO_STACK)


# -- The count reads the text in pieces ------------------------------------------------------

_PIECES = ["\\", '"', "[", "]", "{", "}", "a", "é", "\U0001f600", "/", "\n", '\\"', "\\" * 5]


def _document(rng: random.Random, depth: int) -> Any:
    """A value ``depth`` containers deep or a little less, its strings full of brackets,
    quotes and backslashes."""

    def text() -> str:
        return "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 6)))

    value: Any = text() if rng.random() < 0.5 else rng.randint(0, 9)
    for _ in range(depth):
        kind = rng.random()
        if kind < 0.33:
            value = [text(), value, text()] if rng.random() < 0.5 else [value]
        elif kind < 0.66:
            value = {text(): text(), "k" + text(): value}
        else:
            value = [{text(): [text()]}, value]
    return value


def _depth(value: Any) -> int:
    deepest, stack = 0, [(value, 0)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, (list, dict)):
            deepest = max(deepest, level + 1)
            stack.extend(
                (inner, level + 1) for inner in (item.values() if isinstance(item, dict) else item)
            )
    return deepest


@pytest.mark.parametrize("chunk", [1, 2, 3, 7, 64, None], ids=lambda chunk: f"chunk={chunk}")
def test_valid_documents_are_counted_at_their_true_depth(
    monkeypatch: pytest.MonkeyPatch, chunk: int | None
) -> None:
    """Pieces as small as one character cut every escape and every string in two
    somewhere; the state carried across them keeps the count exact. Small pieces are tried
    under a small limit, so that each document crosses many of them quickly."""
    limit = MAX_JSON_DEPTH if chunk is None else 24
    if chunk is not None:
        monkeypatch.setattr(loading, "_CHUNK", chunk)
        monkeypatch.setattr(loading, "MAX_JSON_DEPTH", limit)
    rng = random.Random(chunk or 0)
    for _ in range(100 if chunk is None else 200):
        value = _document(rng, rng.randint(limit - 5, limit + 5))
        text = json.dumps(value, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, 1]))
        assert json_too_deep(text) is (_depth(value) > limit), (chunk, _depth(value), text)


@pytest.mark.parametrize(
    "make",
    [
        # Strings that hold brackets, many short ones: the text is read to its end
        lambda size: "[" * MAX_JSON_DEPTH + '"[[[[",' * (size // 7),
        lambda size: "[" * (MAX_JSON_DEPTH - 1) + '[],"ab",' * (size // 8),
        # json.loads refuses it at once; the count stops at its first piece
        lambda size: "[" * (MAX_JSON_DEPTH + 1) + '"ab' * (size // 3),
    ],
    ids=["strings-of-brackets", "short-strings", "deep-then-unterminated"],
)
def test_the_count_takes_the_memory_of_a_piece_not_of_the_text(
    make: Callable[[int], str],
) -> None:
    """It took about 1.8 GB for 50 MiB once. Now it takes what the parts of one piece take,
    under 1 MiB, and no more for 4 MiB of text than for 1 MiB."""
    peaks = []
    for size in (1024 * 1024, 4 * 1024 * 1024):
        text = make(size)
        tracemalloc.start()
        try:
            json_too_deep(text)
            peaks.append(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
    assert max(peaks) < 1024 * 1024, peaks
    assert peaks[1] < peaks[0] * 1.25 + 64 * 1024, peaks


def test_the_count_stops_at_the_first_piece_past_the_limit() -> None:
    class Pieces(str):
        taken: list[object]

        def __getitem__(self, key: Any) -> str:
            self.taken.append(key)
            return str.__getitem__(self, key)

    text = Pieces(lists(MAX_JSON_DEPTH + 1) + " " * (4 * 1024 * 1024))
    text.taken = []
    assert json_too_deep(text)
    (taken,) = text.taken
    assert isinstance(taken, slice) and taken.start == 0 and taken.stop < len(text)


# -- A reader counts the text it decodes ----------------------------------------------------

_SERVERS = '{"servers": {"a": {"command": "npx", "args": ["x"]}}}'


@pytest.mark.parametrize(
    ("text", "refused"),
    [
        # Brackets in a comment are not in the text that is decoded
        ("// " + "[" * 900 + "\n" + _SERVERS + "\n", False),
        # A quote in a comment pairs with one of the JSON in the text as written, and puts
        # the brackets in a string outside it; without the comment they are in the string
        ('// "\n{"servers": {"a": {"command": "npx", "args": ["' + "[" * 900 + '"]}}}\n', False),
        # A comment marker in a string is no comment, and hides nothing
        ('{"servers": {"a": {"command": "// x", "args": ' + lists(900) + "}}}\n", True),
        # The brackets between two quotes in comments are deep in the text without them
        ('{"servers": {"a": {"command": "npx"}}, // "\n "x": ' + lists(900) + ' // "\n}\n', True),
    ],
    ids=["brackets-in-a-comment", "quote-in-a-comment", "marker-in-a-string", "depth-hidden"],
)
def test_a_comment_neither_causes_a_refusal_nor_hides_depth(
    tmp_path: Path, text: str, refused: bool
) -> None:
    path = tmp_path / "mcp.json"
    path.write_text(text, encoding="utf-8")
    out = tmp_path / "report.json"
    code, stderr = run(
        "scan", str(path), "--no-llm", "--fail-on", "none", "-f", "json", "-o", str(out)
    )
    errors = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
    if refused:
        assert code == 2, stderr
        assert [error["message"] for error in errors] == [f"Invalid JSON in mcp.json: {TOO_DEEP}"]
    else:
        assert (code, errors) == (0, []), stderr


@pytest.mark.parametrize(
    ("comment", "refused"),
    [("// " + "[" * 900 + "\n", False), ('// "\n "x": ' + lists(900) + ', // "\n', True)],
    ids=["brackets-in-a-comment", "depth-hidden"],
)
def test_a_walked_template_with_comments_is_judged_by_its_text_without_them(
    tmp_path: Path, comment: str, refused: bool
) -> None:
    """A file that reads like a template and that nothing claims is an input error only when
    it is not well formed even without its comments (pipeline._malformed). Its text
    without them is counted, so the outcome is the same on every Python."""
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "good.json").write_text(template("[]"), encoding="utf-8")
    text = '{"AWSTemplateFormatVersion": "2010-09-09", ' + comment + '"Resources": {}}'
    json.loads(strip_jsonc(text.replace(lists(900), lists(3))))  # well formed without comments
    (tmp_path / "in" / "t.json").write_text(text, encoding="utf-8")
    out = tmp_path / "report.json"
    code, stderr = run(
        "scan", str(tmp_path / "in"), "--no-llm", "--fail-on", "none", "-f", "json", "-o", str(out)
    )
    errors = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
    assert (code, [error["code"] for error in errors]) == (
        (2, ["parse.failed"]) if refused else (0, [])
    ), stderr


def test_a_walked_template_too_deep_without_its_comments_is_refused_for_its_depth(
    tmp_path: Path,
) -> None:
    """The parser decodes the text as written and fails on the comments; the refusal is
    for the depth of the text without them, and says so, as every other reader does."""
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "good.json").write_text(template("[]"), encoding="utf-8")
    comment = '// "\n "x": ' + lists(900) + ', // "\n'
    text = '{"AWSTemplateFormatVersion": "2010-09-09", ' + comment + '"Resources": {}}'
    (tmp_path / "in" / "t.json").write_text(text, encoding="utf-8")
    out = tmp_path / "report.json"
    code, stderr = run(
        "scan", str(tmp_path / "in"), "--no-llm", "--fail-on", "none", "-f", "json", "-o", str(out)
    )
    errors = json.loads(out.read_text(encoding="utf-8"))["coverage"]["errors"]
    assert code == 2, stderr
    assert errors == [
        {"file": "t.json", "code": "parse.failed", "message": f"Invalid JSON in t.json: {TOO_DEEP}"}
    ]


def test_the_cloudformation_parser_s_own_api_refuses_alike(tmp_path: Path) -> None:
    """detect_and_parse loads a template before the parser sees it; parse_file and
    parse_text, the parser's API, decode it themselves."""
    from threatcode.parsers.cloudformation import CloudFormationParser

    path = tmp_path / "t.json"
    path.write_text(template(objects(MAX_JSON_DEPTH)), encoding="utf-8")
    with pytest.raises(ParseError, match=rf"^Invalid JSON in t\.json: {re.escape(TOO_DEEP)}$"):
        CloudFormationParser().parse_file(path)


# -- When the stack runs out under the limit, the message says so -----------------------------


def _readers(tmp_path: Path) -> list[tuple[str, Callable[[], object], str]]:
    from threatcode.formatters.diff import load_report
    from threatcode.ingest import _load_json as ingest_json
    from threatcode.parsers import detect_and_parse
    from threatcode.parsers.cloudformation import CloudFormationParser
    from threatcode.parsers.terraform_hcl import _load_json_syntax
    from threatcode.suppressions import load_baseline

    path = tmp_path / "deep.json"
    path.write_text("[[]]", encoding="utf-8")
    mcp = tmp_path / "mcp.json"
    mcp.write_text("// c\n" + _SERVERS, encoding="utf-8")
    return [
        ("scan", lambda: detect_and_parse(path), f"Invalid JSON in deep.json: {NO_STACK}"),
        ("scan, JSONC", lambda: detect_and_parse(mcp), f"Invalid JSON in mcp.json: {NO_STACK}"),
        (
            "CloudFormation",
            lambda: CloudFormationParser().parse_text("[]", "t.json"),
            f"Invalid JSON in t.json: {NO_STACK}",
        ),
        (
            "Terraform JSON",
            lambda: _load_json_syntax("{}", "main.tf.json"),
            f"Invalid JSON in main.tf.json: {NO_STACK}",
        ),
        ("JSON text", lambda: load_json_text("[]"), f"Invalid JSON: {NO_STACK}"),
        ("baseline", lambda: load_baseline(path), f"Cannot read baseline {path}: {NO_STACK}"),
        ("diff", lambda: load_report(str(path)), f"{path} is not valid JSON: {NO_STACK}"),
        ("ingest", lambda: ingest_json(path), f"not valid JSON ({NO_STACK})"),
    ]


def test_the_stack_running_out_is_not_called_more_than_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On 3.10 and 3.11 json.loads raises RecursionError at the recursion limit less the
    frames in use, so a text under the limit can meet it deep in a call."""

    def no_stack(*args: object, **kwargs: object) -> object:
        raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")

    readers = _readers(tmp_path)
    monkeypatch.setattr(json, "loads", no_stack)
    for name, read, message in readers:
        with pytest.raises(Exception) as caught:
            read()
        assert message in str(caught.value), name
        assert TOO_DEEP not in str(caught.value), name


@pytest.mark.skipif(sys.version_info >= (3, 12), reason="json.loads follows the C stack")
def test_the_stack_running_out_under_the_limit_on_3_10_and_3_11(tmp_path: Path) -> None:
    from threatcode.exceptions import UnsupportedFormatError
    from threatcode.parsers import detect_and_parse

    path = tmp_path / "deep.json"
    path.write_text(lists(MAX_JSON_DEPTH - 10), encoding="utf-8")
    frames = len(list(_callers(sys._getframe())))
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(frames + 300)
    try:
        with pytest.raises(
            UnsupportedFormatError, match=f"^Invalid JSON in deep.json: {NO_STACK}$"
        ):
            detect_and_parse(path)
    finally:
        sys.setrecursionlimit(limit)


def _callers(frame: Any) -> Any:
    while frame is not None:
        yield frame
        frame = frame.f_back

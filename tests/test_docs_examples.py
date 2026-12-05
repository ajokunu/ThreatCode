"""The output excerpts in the documentation are the real output of the scanner.

Every example in README.md and docs/*.md is marked in the Markdown with an HTML comment
that names the command, directly above the fenced block that holds the text::

    <!-- doc-example: command="scan FIXTURE --no-llm --format markdown -o report.md"
                      show="file" mode="trimmed" -->

The comment sits on one line.
Its keys are:

``command``
    The arguments after ``threatcode``.
    The value of ``-o`` is replaced by a path in a temporary directory, and a word that
    names a ``doc-input`` block of the same file is replaced by the path of a file with
    that text.
``show``
    What the block shows: ``stdout``, ``stderr``, ``file`` (what ``-o`` wrote) or
    ``console`` (stdout and stderr together, without blank lines and without the
    "Report written to" line, which names a temporary path).
``mode``
    ``exact``: the block is the whole text.
    ``trimmed``: the block is an excerpt.
    For text, the lines of the block are a run of consecutive lines of the real text, and
    ``...`` inside a line stands for any text that does not start or end with a space.
    For JSON, the block is written in the canonical layout (two spaces) and every key and
    every list item in it is in the real document, with the list items in order.
``from``
    Optional.
    The real text is cut to start at the first line that begins with this text.
``select``
    Optional, for JSON.
    A path in the real document: ``threats[rule_id=X]`` is the threat with that rule id,
    ``[2]`` an index and ``.name`` a key.

A comment ``<!-- doc-input: name="agent.json" -->`` above a fenced block makes that block
an input file that the commands of the same Markdown file can name.

The tests below run each command in process and compare.
They also change every character of every block, one at a time, and require the comparison
to fail each time, so that an excerpt cannot drift by a single character without a test
failing.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from threatcode.cli import cli

ROOT = Path(__file__).resolve().parent.parent
DOCUMENTS = (ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")))

_MARKER = re.compile(r"^<!-- (doc-example|doc-input): (.*) -->$")
_ATTRIBUTE = re.compile(r'(\w+)="([^"]*)"')
_FENCE = re.compile(r"^```(\w*)$")
_ELLIPSIS = "..."

# What the real documentation holds today. A marker that disappears, or a document that
# loses its examples, fails the count below.
_MINIMUM_EXAMPLES = {"README.md": 2, "agentcore.md": 8}


@dataclass(frozen=True)
class Example:
    """One marked block of a Markdown file."""

    document: str
    line: int
    command: str
    show: str
    mode: str
    start: str
    select: str
    language: str
    text: str
    inputs: tuple[tuple[str, str], ...]

    @property
    def label(self) -> str:
        return f"{self.document}:{self.line}"


def _blocks(path: Path) -> list[Example]:
    lines = path.read_text(encoding="utf-8").split("\n")
    inputs: dict[str, str] = {}
    found: list[tuple[int, dict[str, str], str, str]] = []
    index = 0
    while index < len(lines):
        marker = _MARKER.match(lines[index])
        if marker is None:
            index += 1
            continue
        attributes = dict(_ATTRIBUTE.findall(marker.group(2)))
        fence = _FENCE.match(lines[index + 1]) if index + 1 < len(lines) else None
        assert fence is not None, f"{path.name}:{index + 1}: the marker is not above a fenced block"
        end = index + 2
        while lines[end] != "```":
            end += 1
        text = "\n".join(lines[index + 2 : end])
        if marker.group(1) == "doc-input":
            inputs[attributes["name"]] = text + "\n"
        else:
            found.append((index + 1, attributes, fence.group(1), text))
        index = end + 1
    return [
        Example(
            document=path.name,
            line=line,
            command=attributes["command"],
            show=attributes["show"],
            mode=attributes["mode"],
            start=attributes.get("from", ""),
            select=attributes.get("select", ""),
            language=language,
            text=text,
            inputs=tuple(sorted(inputs.items())),
        )
        for line, attributes, language, text in found
    ]


def _all_examples() -> list[Example]:
    return [example for path in DOCUMENTS for example in _blocks(path)]


EXAMPLES = _all_examples()


def _runner() -> CliRunner:
    # Click before 8.2 mixes stderr into stdout unless it is told not to, and from 8.2 on
    # the argument is gone and the two are always kept apart.
    try:
        return CliRunner(mix_stderr=False)  # type: ignore[call-arg]
    except TypeError:
        return CliRunner()


@dataclass(frozen=True)
class Real:
    stdout: str
    stderr: str
    file: str


@cache
def _run(command: str, inputs: tuple[tuple[str, str], ...], scratch: str) -> Real:
    """Run one documented command from the repository root and keep what it wrote."""
    directory = Path(scratch)
    directory.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, text in inputs:
        path = directory / name
        path.write_text(text, encoding="utf-8")
        files[name] = str(path)
    words = shlex.split(command)
    assert words[0] == "scan", command
    output = directory / "output"
    arguments: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word in {"-o", "--output"}:
            arguments += [word, str(output)]
            skip = True
        else:
            arguments.append(files.get(word, word))
    previous = Path.cwd()
    os.chdir(ROOT)
    try:
        result: Result = _runner().invoke(cli, arguments)
    finally:
        os.chdir(previous)
    written = output.read_text(encoding="utf-8") if output.exists() else ""
    return Real(stdout=result.stdout, stderr=result.stderr, file=written)


def _real_text(example: Example, scratch_root: Path) -> str:
    scratch = scratch_root / f"{example.document}-{example.line}"
    real = _run(example.command, example.inputs, str(scratch))
    if example.show == "stdout":
        text = real.stdout
    elif example.show == "stderr":
        text = real.stderr
    elif example.show == "file":
        text = real.file
    elif example.show == "console":
        kept = [
            line
            for line in (real.stdout + real.stderr).split("\n")
            if line.strip() and not line.startswith("Report written to")
        ]
        text = "\n".join(kept)
    else:
        raise AssertionError(f"{example.label}: unknown show={example.show!r}")
    if example.start:
        lines = text.split("\n")
        for position, line in enumerate(lines):
            if line.startswith(example.start):
                text = "\n".join(lines[position:])
                break
        else:
            raise AssertionError(f"{example.label}: no line starts with {example.start!r}")
    return text.rstrip("\n")


_STEP = re.compile(r"\.(\w+)|\[(\d+)\]|\[(\w+)=([^\]]*)\]|(\w+)")


def _select(document: Any, path: str) -> Any:
    """Follow a path such as ``threats[rule_id=X].path.hops[0]`` into a document."""
    position = 0
    while position < len(path):
        step = _STEP.match(path, position)
        assert step is not None, f"cannot read the path {path!r} at {path[position:]!r}"
        position = step.end()
        key, index, field, wanted, first = step.groups()
        if key or first:
            document = document[key or first]
        elif index:
            document = document[int(index)]
        else:
            matches = [item for item in document if str(item.get(field)) == wanted]
            assert len(matches) == 1, f"{path!r}: {len(matches)} items with {field}={wanted}"
            document = matches[0]
    return document


def _is_subset(shown: Any, real: Any) -> bool:
    """Whether everything in ``shown`` is in ``real``: keys, values and list items in order."""
    if isinstance(shown, dict):
        return (
            isinstance(real, dict)
            and all(key in real for key in shown)
            and all(_is_subset(value, real[key]) for key, value in shown.items())
        )
    if isinstance(shown, list):
        if not isinstance(real, list):
            return False
        position = 0
        for item in shown:
            while position < len(real) and not _is_subset(item, real[position]):
                position += 1
            if position == len(real):
                return False
            position += 1
        return True
    return type(shown) is type(real) and shown == real


def _line_matches(shown: str, real: str) -> bool:
    if _ELLIPSIS not in shown:
        return shown == real
    # The text an ellipsis stands for starts and ends with a character that is not white
    # space, so that a space next to it is part of what the block says and cannot be lost.
    pattern = r"\S(?:.*\S)?".join(re.escape(part) for part in shown.split(_ELLIPSIS))
    return re.fullmatch(pattern, real) is not None


def problems(example: Example, shown: str, real_text: str) -> list[str]:
    """What is wrong with the text ``shown`` as an excerpt of ``real_text``; empty when right."""
    if example.language == "json":
        try:
            document = json.loads(shown)
        except ValueError as error:
            return [f"the block is not JSON: {error}"]
        if shown != json.dumps(document, indent=2, ensure_ascii=False):
            return ["the block is not in the canonical layout (two spaces)"]
        real = json.loads(real_text)
        if example.select:
            real = _select(real, example.select)
        if example.mode == "exact":
            return [] if document == real else ["the JSON differs from the real document"]
        return [] if _is_subset(document, real) else ["the JSON is not part of the real document"]
    shown_lines = shown.split("\n")
    real_lines = real_text.split("\n")
    if example.mode == "exact":
        return [] if shown_lines == real_lines else ["the text differs from the real output"]
    size = len(shown_lines)
    for start in range(len(real_lines) - size + 1):
        if all(_line_matches(a, b) for a, b in zip(shown_lines, real_lines[start:], strict=False)):
            return []
    return ["the lines are not a run of consecutive lines of the real output"]


def _ids(examples: list[Example]) -> list[str]:
    return [example.label for example in examples]


@pytest.fixture(scope="module")
def scratch_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("docs-examples")


def test_every_document_keeps_its_examples() -> None:
    counts: dict[str, int] = {}
    for example in EXAMPLES:
        counts[example.document] = counts.get(example.document, 0) + 1
    for document, minimum in _MINIMUM_EXAMPLES.items():
        assert counts.get(document, 0) >= minimum, (document, counts)


def test_every_marker_names_a_known_command_and_mode() -> None:
    for example in EXAMPLES:
        assert example.mode in {"exact", "trimmed"}, example.label
        assert example.show in {"stdout", "stderr", "file", "console"}, example.label
        assert example.language in {"text", "markdown", "json"}, example.label
        assert example.select == "" or example.language == "json", example.label


@pytest.mark.parametrize("example", EXAMPLES, ids=_ids(EXAMPLES))
def test_the_documented_text_is_the_real_output(example: Example, scratch_root: Path) -> None:
    real = _real_text(example, scratch_root)
    assert problems(example, example.text, real) == []


def _edits(text: str) -> Iterator[tuple[str, str]]:
    """Every text that differs from ``text`` by one character: a change or a deletion."""
    for position, character in enumerate(text):
        other = "Z" if character != "Z" else "Y"
        yield f"change at {position}", text[:position] + other + text[position + 1 :]
        yield f"deletion at {position}", text[:position] + text[position + 1 :]


@pytest.mark.parametrize("example", EXAMPLES, ids=_ids(EXAMPLES))
def test_an_excerpt_edited_by_one_character_is_caught(example: Example, scratch_root: Path) -> None:
    real = _real_text(example, scratch_root)
    assert problems(example, example.text, real) == []
    survivors = [
        name for name, edited in _edits(example.text) if not problems(example, edited, real)
    ]
    assert survivors == [], f"{example.label}: edits that no check notices: {survivors[:5]}"


def test_the_comparison_catches_the_edits_the_checks_exist_for() -> None:
    example = Example(
        document="x.md",
        line=1,
        command="scan x",
        show="file",
        mode="trimmed",
        start="",
        select="",
        language="json",
        text="",
        inputs=(),
    )
    real = json.dumps(
        {"items": [{"index": 0, "name": "a"}, {"index": 1, "name": "b"}], "total": 2}, indent=2
    )
    shown = json.dumps({"items": [{"index": 0, "name": "a"}]}, indent=2)
    assert problems(example, shown, real) == []
    # Index 1 belongs to name "b": the item is in the real document, but not with this key.
    assert problems(example, shown.replace('"index": 0', '"index": 1'), real)
    assert problems(example, shown.replace("  ", " ", 1), real)
    text = replace(example, language="text")
    run = "one\ntwo | secret |\nthree"
    assert problems(text, "two | ... |", run) == []
    assert problems(text, "two | .. |", run), "a broken wildcard is a literal"
    assert problems(text, "one\nthree", run), "lines that are not consecutive"
    assert problems(text, "two | secret", run)

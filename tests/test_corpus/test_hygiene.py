"""What every file of the corpus tooling must respect, whatever it does."""

from __future__ import annotations

import ast
import re
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.test_corpus.loading import CORPUS_DIR

TESTS_DIR = Path(__file__).resolve().parent
TEXT_FILES = sorted(
    path
    for directory in (CORPUS_DIR, TESTS_DIR)
    for path in directory.rglob("*")
    if path.is_file()
    and path.suffix in {".py", ".md", ".json", ".sh", ""} | {".jsonl"}
    and "__pycache__" not in path.parts
    and ".mypy_cache" not in path.parts
)
SCRIPTS = sorted(CORPUS_DIR.glob("*.py")) + sorted((CORPUS_DIR / "container").glob("*.py"))

EM_DASH = chr(0x2014)
# Built from code points, so that this file holds none of the characters it looks for.
_RANGES = ((0x1F000, 0x1FAFF), (0x2600, 0x27BF), (0x2B00, 0x2BFF), (0xFE0F, 0xFE0F))
PICTOGRAPHS = re.compile("[" + "".join(f"{chr(low)}-{chr(high)}" for low, high in _RANGES) + "]")


@pytest.mark.parametrize("path", TEXT_FILES, ids=lambda path: path.name)
def test_no_em_dash_and_no_emoji(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert EM_DASH not in text
    assert PICTOGRAPHS.search(text) is None


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
def test_a_script_imports_the_standard_library_and_its_neighbours_only(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    neighbours = {script.stem for script in SCRIPTS}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [(node.module or "").split(".")[0]]
        else:
            continue
        for name in names:
            assert name in sys.stdlib_module_names or name in neighbours, f"{path.name}: {name}"


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
def test_a_script_is_python_3_10_syntax(path: Path) -> None:
    try:
        ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 10))
    except SyntaxError as error:
        pytest.fail(f"{path.name} is not Python 3.10 syntax: {error}")


def _text_writes(tree: ast.AST) -> Iterator[ast.Call]:
    """``write_text`` calls and ``open`` calls of a text mode that writes."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", getattr(node.func, "id", None))
        if name == "write_text":
            yield node
        elif name == "open" and not (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("os", "tarfile")
        ):
            modes = [k.value for k in node.keywords if k.arg == "mode"] + node.args[:2]
            for mode in modes:
                if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
                    if "b" not in mode.value and set(mode.value) & set("wax+"):
                        yield node


@pytest.mark.parametrize("path", sorted(CORPUS_DIR.glob("*.py")), ids=lambda path: path.name)
def test_a_host_script_writes_utf8_text_with_lf_newlines(path: Path) -> None:
    """The host scripts run on any machine and write files that are committed (the
    manifest, the results) or compared as bytes. Text mode on Windows would turn each
    ``\\n`` into ``\\r\\n``, and the default encoding there is not UTF-8 without
    ``PYTHONUTF8``, so every text write names both."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for call in _text_writes(tree):
        keywords = {k.arg: k.value for k in call.keywords}
        newline = keywords.get("newline")
        where = f"{path.name}:{call.lineno}"
        assert isinstance(newline, ast.Constant) and newline.value == "\n", where
        positional_encoding = (
            getattr(call.func, "attr", None) == "write_text" and len(call.args) >= 2
        )
        assert "encoding" in keywords or positional_encoding, where


def test_no_script_runs_the_aws_cli_or_reads_credentials() -> None:
    for path in SCRIPTS:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r'\[\s*"aws"\s*,', text), path.name
        assert "boto3" not in text and "botocore" not in text, path.name
        assert ".aws/credentials" not in text, path.name


def test_markdown_has_one_sentence_per_line() -> None:
    for path in sorted(CORPUS_DIR.glob("*.md")):
        fenced = False
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("```"):
                fenced = not fenced
            if fenced or line.startswith(("|", "#", "    ")):
                continue
            sentence = re.sub(r"^\s*(\d+\.|-)\s+", "", line)
            # a sentence end followed by another sentence on the same line
            assert not re.search(r"[a-z0-9`)][.!?] +[A-Z]", sentence), f"{path.name}:{number}"

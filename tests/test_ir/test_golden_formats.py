"""Golden test: Markdown, SARIF and SVG diagram output must not change by accident.

Every input in ``ALL_GOLDEN_INPUTS`` (the lists ``test_golden.py`` snapshots: the inputs
without an AgentCore resource and the AgentCore fixtures) is parsed, built
into an InfraGraph and analyzed without an LLM, exactly as ``test_golden.py`` does. The
report then goes through the CLI's own output dispatch, so the recordings are what
``threatcode scan --no-llm --format markdown|sarif|diagram`` writes, and the text is
compared with a recording in ``tests/fixtures/golden/``. The comparison is exact apart
from line endings, which are read back as ``\n`` so a CRLF checkout still matches.

The report's timestamp and version are fixed on the report object before formatting,
because all three formats print one or both of them. Nothing else is normalized: the
formatters gave identical text under different ``PYTHONHASHSEED`` values and on Python
3.10, 3.12 and 3.13 when these recordings were made.

To re-record after an intended change in output, run::

    THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_ir/test_golden_formats.py

and review the diff of ``tests/fixtures/golden/`` before committing it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_ir.test_golden import (
    ALL_GOLDEN_INPUTS,
    GOLDEN_DIR,
    REPO_ROOT,
    UPDATE,
    _golden_path,
)
from threatcode.cli import _format_output
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

# Fixed stand-ins for the two report fields that differ between runs and releases.
GOLDEN_TIMESTAMP = "2026-01-01T00:00:00+00:00"
GOLDEN_VERSION = "0.0.0-golden"

# CLI ``--format`` value -> extension of the recording. SARIF is stored as ``.sarif.json``
# because the repository's .gitignore excludes ``*.sarif`` as tool output.
OUTPUT_FORMATS: dict[str, str] = {
    "markdown": ".md",
    "sarif": ".sarif.json",
    "diagram": ".svg",
}


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    """One engine for the module: loading the built-in rules is most of a scan's cost."""
    return HybridEngine()


def _render(engine: HybridEngine, relpath: str, output_format: str) -> str:
    parsed = detect_and_parse(REPO_ROOT / relpath)
    graph = InfraGraph.from_parsed(parsed)
    report = engine.analyze(graph, input_file=relpath)
    report.timestamp = GOLDEN_TIMESTAMP
    report.version = GOLDEN_VERSION
    # The same dispatch ``threatcode scan`` uses to pick a formatter and pass it the graph
    return _format_output(report, output_format, graph=graph)


def _format_golden_path(relpath: str, output_format: str) -> Path:
    snapshot = _golden_path(relpath)
    return snapshot.with_name(snapshot.name.removesuffix(".json") + OUTPUT_FORMATS[output_format])


@pytest.mark.parametrize("output_format", list(OUTPUT_FORMATS))
@pytest.mark.parametrize("relpath", ALL_GOLDEN_INPUTS)
def test_formatted_output_matches_golden(
    engine: HybridEngine, relpath: str, output_format: str
) -> None:
    actual = _render(engine, relpath, output_format)
    path = _format_golden_path(relpath, output_format)
    if UPDATE:
        GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
        # newline="\n" keeps the recording's line endings the same on every platform
        path.write_text(actual, encoding="utf-8", newline="\n")
        return
    assert path.exists(), (
        f"No {output_format} golden recording for {relpath}; see the module docstring."
    )
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, (
        f"{output_format} output for {relpath} differs from {path.name}; "
        "see the module docstring to re-record after an intended change."
    )

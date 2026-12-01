"""A blast-radius row whose finding the scan removed says why (port amendment A22).

The scan removes findings by a suppression, then the baseline, then ``--min-severity``. A row of
``agent_blast_radius`` that cites a removed finding keeps its ``threat_id`` and carries
``left_out`` in the JSON (``suppressed``, ``baselined`` or ``min_severity``); Markdown and text
say the cause where they say that the finding is left out. A finding two causes apply to carries
the first in the order of the scan. Each case runs through ``run_scan`` on the fixture
``shared_wildcard_role``, the way ``threatcode scan`` runs it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from threatcode.formatters import RenderOptions
from threatcode.formatters.json_out import format_json
from threatcode.formatters.markdown import format_markdown
from threatcode.formatters.text import format_text
from threatcode.models.analysis import AnalysisResult
from threatcode.models.report import LeftOut
from threatcode.pipeline import ScanResult, prepare_request, run_scan

FIXTURES = Path(__file__).parent.parent / "fixtures"
TEMPLATE = FIXTURES / "agentcore" / "shared_wildcard_role" / "template.json"

# Rows of the blast radius, by (agent, capability, target): a medium path, a medium path that is
# also suppressed, and a high path that the baseline holds
MEDIUM = ("BillingAgentRuntimeB8EACD0B", "image.pull", "SupportAgentRepository8AE66C91")
SUPPRESSED = ("BillingAgentRuntimeB8EACD0B", "runtime.invoke", "SupportAgentRuntime36676EF7")
BASELINED = ("BillingAgentRuntimeB8EACD0B", "secrets.read", "WarehouseCredentials2C08DF26")


def _scan(paths: list[Path], **options: Any) -> ScanResult:
    options.setdefault("no_ignore", "ignore_file" not in options)
    options.setdefault("min_severity", "info")
    prepared = prepare_request(paths, no_timestamp=True, env={}, **options)
    return run_scan(prepared.request)


def _rows(document: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {
        (agent["agent"], row["capability"], row["target"]): row
        for agent in document["agent_blast_radius"]
        for row in agent["reach"]
    }


@pytest.fixture(scope="module")
def full() -> dict[tuple[str, str, str], dict[str, Any]]:
    """Every row of an unfiltered scan, each path row with the id and fingerprint of its finding."""
    document = json.loads(format_json(_scan([TEMPLATE]).analysis))
    fingerprints = {threat["id"]: threat for threat in document["threats"]}
    rows = _rows(document)
    for key in (MEDIUM, SUPPRESSED, BASELINED):
        assert rows[key]["threat_id"] in fingerprints
        assert "left_out" not in rows[key]
    assert fingerprints[rows[MEDIUM]["threat_id"]]["severity"] == "medium"
    assert fingerprints[rows[SUPPRESSED]["threat_id"]]["severity"] == "medium"
    assert fingerprints[rows[BASELINED]["threat_id"]]["severity"] == "high"
    return {
        key: {**row, "fingerprint": fingerprints[row["threat_id"]]["fingerprint"]}
        for key, row in rows.items()
        if row["threat_id"]
    }


def _ignore_file(tmp_path: Path, threat_id: str) -> Path:
    path = tmp_path / "ignore"
    path.write_text(f'{threat_id} reason="accepted in this test"\n', encoding="utf-8")
    return path


def _baseline(tmp_path: Path, fingerprint: str) -> Path:
    """A baseline that holds exactly one finding, written by the scan itself and then cut."""
    written = tmp_path / "full-baseline.json"
    _scan([TEMPLATE], write_baseline=written)
    document = json.loads(written.read_text(encoding="utf-8"))
    document["entries"] = [e for e in document["entries"] if e["fingerprint"] == fingerprint]
    document["attack_paths"] = []
    assert len(document["entries"]) == 1
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _outputs(analysis: AnalysisResult) -> tuple[dict[str, Any], str, str]:
    """The JSON document, the Markdown and the text (wide enough that no row is wrapped)."""
    return (
        json.loads(format_json(analysis)),
        format_markdown(analysis.report, analysis.graph),
        format_text(analysis, RenderOptions(width=400)),
    )


def _assert_says(
    analysis: AnalysisResult, key: tuple[str, str, str], threat_id: str, value: str, words: str
) -> None:
    document, markdown, text = _outputs(analysis)
    row = _rows(document)[key]
    assert row["threat_id"] == threat_id
    assert row["left_out"] == value
    assert list(row)[list(row).index("threat_id") + 1] == "left_out"
    assert f"`{threat_id}` (left out of this report: {words}) |" in markdown
    assert f"; {threat_id}, left out: {words})" in text


class TestEachCause:
    def test_min_severity(self, full: dict[tuple[str, str, str], dict[str, Any]]) -> None:
        analysis = _scan([TEMPLATE], min_severity="high").analysis
        _assert_says(analysis, MEDIUM, full[MEDIUM]["threat_id"], "min_severity", "below high")

    def test_a_suppression(
        self, full: dict[tuple[str, str, str], dict[str, Any]], tmp_path: Path
    ) -> None:
        threat_id = full[SUPPRESSED]["threat_id"]
        analysis = _scan([TEMPLATE], ignore_file=_ignore_file(tmp_path, threat_id)).analysis
        _assert_says(analysis, SUPPRESSED, threat_id, "suppressed", "suppressed")

    def test_the_baseline(
        self, full: dict[tuple[str, str, str], dict[str, Any]], tmp_path: Path
    ) -> None:
        baseline = _baseline(tmp_path, full[BASELINED]["fingerprint"])
        analysis = _scan([TEMPLATE], baseline=baseline).analysis
        threat_id = full[BASELINED]["threat_id"]
        _assert_says(analysis, BASELINED, threat_id, "baselined", "in the baseline")


def test_all_three_at_once_and_the_first_cause_wins(
    full: dict[tuple[str, str, str], dict[str, Any]], tmp_path: Path
) -> None:
    """The suppressed medium path is also below high: it carries the suppression, the first."""
    result = _scan(
        [TEMPLATE],
        ignore_file=_ignore_file(tmp_path, full[SUPPRESSED]["threat_id"]),
        baseline=_baseline(tmp_path, full[BASELINED]["fingerprint"]),
        min_severity="high",
    )
    analysis = result.analysis
    _assert_says(analysis, SUPPRESSED, full[SUPPRESSED]["threat_id"], "suppressed", "suppressed")
    _assert_says(analysis, BASELINED, full[BASELINED]["threat_id"], "baselined", "in the baseline")
    _assert_says(analysis, MEDIUM, full[MEDIUM]["threat_id"], "min_severity", "below high")
    # Each removed path is counted once, under the cause its row names
    rows = _rows(json.loads(format_json(analysis))).values()
    causes = [row["left_out"] for row in rows if "left_out" in row]
    coverage = result.coverage
    assert causes.count("suppressed") == coverage.suppressed == 1
    assert causes.count("baselined") == coverage.baselined == 1
    assert causes.count("min_severity") == 3
    # A row whose finding the report holds, and a row without a finding, never carry the key
    shown = {threat.id for threat in analysis.report.threats}
    for row in rows:
        assert ("left_out" in row) is bool(row["threat_id"] and row["threat_id"] not in shown)


def test_the_cause_never_reaches_a_report_outside_the_rows(tmp_path: Path) -> None:
    """A scan without agents writes exactly what it wrote before, with or without the causes."""
    template = FIXTURES / "cloudformation" / "insecure_stack.yml"
    unfiltered = _scan([template]).analysis.report
    assert not unfiltered.agent_blast_radius
    high = next(t for t in unfiltered.threats if t.severity.value in {"high", "critical"})
    ignore = _ignore_file(tmp_path, high.id)
    analysis = _scan([template], ignore_file=ignore, min_severity="high").analysis
    assert set(analysis.report.left_out.values()) == {LeftOut.SUPPRESSED, LeftOut.MIN_SEVERITY}
    before = _outputs(analysis)
    analysis.report.left_out.clear()
    assert _outputs(analysis) == before
    assert "left_out" not in json.dumps(before[0])

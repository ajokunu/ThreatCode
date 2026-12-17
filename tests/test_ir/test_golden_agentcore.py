"""Golden test of the AgentCore fixtures: what a scan of one reports must not change by accident.

Every AgentCore input (``template.json``, ``template.yml`` and ``plan.json`` of each fixture
directory under ``tests/fixtures/agentcore``) has a directory under ``tests/fixtures/golden/``,
named as ``test_golden.py`` names one (``agentcore__<fixture>__<form>``)::

    tests/fixtures/golden/agentcore__harness__plan.json/
        graph.json             node category, zone and exposure; edges (as test_golden.py)
        findings/<group>.json  rule findings of one rule file (as test_golden.py)
        secrets.json           findings whose source is "secret" (as test_golden.py)
        model.json             boundary threats, attack paths, severity changes (as test_golden.py)
        agentcore.json         agent paths, the blast radius of every agent, what was not evaluated
        formats/report.md      what ``threatcode scan --format markdown`` writes
        formats/report.sarif.json  ... ``--format sarif`` (``*.sarif`` is ignored by git)
        formats/report.svg     ... ``--format diagram``

A section with no content has no file.
The directories hold no ``meta.json``: that file is how ``test_golden.py`` finds its inputs, and
its harness reads every file of a directory it finds as JSON, so it stays exactly 1.0.0's and
these recordings stay out of it.
The inputs are read from the fixture directories instead, so a new fixture is recorded without
being listed, and a directory whose input is gone fails ``test_every_recording_has_its_input``.

Each recording is what ``threatcode scan --no-llm --no-timestamp --min-severity info --fail-on high
--no-ignore --source-root . --format <format> <input>`` writes when run from the repository root,
but that the environment is not read, so no ``THREATCODE_*`` variable changes a recording.
The report's version is fixed before formatting, because SARIF prints it.
The four 1.0.0 sections are projected with ``test_golden.py``'s own functions.
Every file is compared as text, exactly (line endings are read back as ``\\n``).

To re-record after an intended change, run::

    THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_ir/test_golden_agentcore.py
    python scripts/check_golden_scope.py --allow 'tests/fixtures/golden/agentcore__*/**'

and review the diff of ``tests/fixtures/golden/`` before committing it.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from tests.test_ir.test_golden import (
    FINDINGS_DIR,
    GOLDEN_DIR,
    GRAPH,
    META,
    MODEL,
    REPO_ROOT,
    SECRETS,
    UPDATE,
    builtin_rule_groups,
    golden_key,
    project_findings,
    project_graph,
    project_model,
    project_secrets,
)
from threatcode.formatters import RenderOptions, render
from threatcode.formatters.terminal_coverage import unique_gaps
from threatcode.pipeline import ScanResult, prepare_request, run_scan

AGENTCORE_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "agentcore"
# The forms of a fixture that are recorded, where the fixture has them
AGENTCORE_FORMS = ("template.json", "template.yml", "plan.json")
PREFIX = "agentcore__"

AGENTCORE = "agentcore.json"
FORMATS_DIR = "formats"
# --format value -> the file of its recording below formats/
FORMAT_FILES: dict[str, str] = {
    "markdown": "report.md",
    "sarif": "report.sarif.json",
    "diagram": "report.svg",
}
# Stands in for the release in every recording, because SARIF prints it
GOLDEN_VERSION = "0.0.0-golden"
FAIL_ON = "high"

AGENTCORE_INPUTS: list[str] = sorted(
    path.relative_to(REPO_ROOT).as_posix()
    for directory in AGENTCORE_FIXTURES.iterdir()
    if directory.is_dir()
    for path in (directory / form for form in AGENTCORE_FORMS)
    if path.is_file()
)


# ---------------------------------------------------------------------------
# Scanning and projection
# ---------------------------------------------------------------------------


def scan_input(relpath: str) -> ScanResult:
    """Scan one input as ``threatcode scan`` does, free of the environment."""
    prepared = prepare_request(
        [str(REPO_ROOT / relpath)],
        llm=False,
        no_timestamp=True,
        min_severity="info",
        fail_on=FAIL_ON,
        no_ignore=True,
        env={},
    )
    result = run_scan(prepared.request)
    # As the CLI does before it renders: a parser that meets one cause twice reports it twice
    result.coverage.gaps[:] = unique_gaps(result.coverage.gaps)
    result.report.version = GOLDEN_VERSION
    return result


def _agent_path_entry(threat: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": threat.id,
        "rule_id": threat.rule_id,
        "severity": str(threat.severity.value),
    }
    entry.update(threat.agent_path.to_dict())
    return entry


def project_agentcore(data: Mapping[str, Any], threats: list[Any]) -> dict[str, Any]:
    """Agent paths, blast radius and what was not evaluated; empty keys omitted."""
    section: dict[str, Any] = {}
    paths = [_agent_path_entry(t) for t in threats if getattr(t, "agent_path", None) is not None]
    paths.sort(key=lambda p: (p["entry"], p["target"], p["capability"], p["rule_id"], p["id"]))
    if paths:
        section["agent_paths"] = paths
    if data.get("agent_blast_radius"):
        section["blast_radius"] = data["agent_blast_radius"]
    if data.get("not_evaluable"):
        section["not_evaluable"] = data["not_evaluable"]
    return section


def _render_json(content: Any) -> str:
    return json.dumps(content, indent=2, sort_keys=True) + "\n"


def recording_files(relpath: str) -> dict[str, str]:
    """Every file of one input's recording: its path below the directory -> its text."""
    result = scan_input(relpath)
    report = result.report
    threats = list(report.threats)
    sections: dict[str, Any] = {}
    graph_section = project_graph(result.graph)
    if graph_section is not None:
        sections[GRAPH] = graph_section
    for group, entries in project_findings(threats, builtin_rule_groups()).items():
        sections[f"{FINDINGS_DIR}/{group}.json"] = entries
    secrets = project_secrets(threats)
    if secrets:
        sections[SECRETS] = secrets
    model = project_model(report)
    if model:
        sections[MODEL] = model
    agentcore = project_agentcore(result.to_dict(), threats)
    if agentcore:
        sections[AGENTCORE] = agentcore
    files = {name: _render_json(content) for name, content in sections.items()}
    options = RenderOptions(repo_root=str(REPO_ROOT), fail_on=FAIL_ON)
    for output_format, name in FORMAT_FILES.items():
        text = render(output_format, result.analysis, options)
        files[f"{FORMATS_DIR}/{name}"] = text if text.endswith("\n") else text + "\n"
    return files


# ---------------------------------------------------------------------------
# Recording on disk
# ---------------------------------------------------------------------------


def read_files(directory: Path) -> dict[str, str]:
    """Every file below a recording directory, keyed by posix path, as text."""
    found: dict[str, str] = {}
    if directory.is_dir():
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                found[path.relative_to(directory).as_posix()] = path.read_text(encoding="utf-8")
    return found


def diff_files(directory: Path, actual: Mapping[str, str]) -> list[str]:
    recorded = read_files(directory)
    problems = [f"missing file {rel}" for rel in sorted(set(actual) - set(recorded))]
    problems += [f"unexpected file {rel}" for rel in sorted(set(recorded) - set(actual))]
    problems += [
        f"file {rel} differs"
        for rel in sorted(set(actual) & set(recorded))
        if actual[rel] != recorded[rel]
    ]
    return problems


def write_files(directory: Path, actual: Mapping[str, str]) -> None:
    """Rewrite changed files and delete stale ones."""
    recorded = read_files(directory)
    for rel, text in actual.items():
        if recorded.get(rel) != text:
            target = directory / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            # newline="\n" keeps the recording's line endings the same on every platform
            target.write_text(text, encoding="utf-8", newline="\n")
    for rel in sorted(set(recorded) - set(actual)):
        (directory / rel).unlink()
    for sub in sorted(directory.rglob("*"), reverse=True):
        if sub.is_dir() and not any(sub.iterdir()):
            sub.rmdir()


def recording_directories() -> list[Path]:
    return sorted(path for path in GOLDEN_DIR.glob(f"{PREFIX}*") if path.is_dir())


# ---------------------------------------------------------------------------
# The golden test
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("relpath", AGENTCORE_INPUTS)
def test_agentcore_output_matches_golden(relpath: str) -> None:
    directory = GOLDEN_DIR / golden_key(relpath)
    actual = recording_files(relpath)
    problems = diff_files(directory, actual)
    if UPDATE and problems:
        write_files(directory, actual)
        problems = diff_files(directory, actual)
    assert not problems, (
        f"{relpath}: golden recording out of date ({'; '.join(problems)}). "
        "See the module docstring to re-record."
    )


def test_every_fixture_is_recorded_in_each_of_its_forms() -> None:
    described = sorted(path.parent.name for path in AGENTCORE_FIXTURES.glob("*/intent.json"))
    assert len(described) >= 16
    for name in described:
        for form in ("template.json", "plan.json"):
            assert f"tests/fixtures/agentcore/{name}/{form}" in AGENTCORE_INPUTS
    assert len(AGENTCORE_INPUTS) >= 60
    assert all(golden_key(relpath).startswith(PREFIX) for relpath in AGENTCORE_INPUTS)


def test_every_recording_has_its_input() -> None:
    """A directory left behind by a removed fixture or form fails here, and an update removes it."""
    expected = {golden_key(relpath) for relpath in AGENTCORE_INPUTS}
    stale = [path for path in recording_directories() if path.name not in expected]
    if UPDATE:
        for directory in stale:
            shutil.rmtree(directory)
        stale = [path for path in recording_directories() if path.name not in expected]
    assert not stale, [path.name for path in stale]


def test_the_recordings_stay_out_of_the_1_0_0_harness() -> None:
    """``test_golden.py`` reads every file of a directory with a meta.json as JSON."""
    for directory in recording_directories():
        assert not (directory / META).exists(), directory.name


def test_no_recording_names_the_machine() -> None:
    """Paths are relative to the repository root, so a recording is the same in every checkout."""
    root = str(REPO_ROOT)
    for directory in recording_directories():
        for rel, text in read_files(directory).items():
            assert root not in text, f"{directory.name}/{rel}"
            assert "file://" not in text, f"{directory.name}/{rel}"

"""The reach row of a target whose owner cannot be told says why.

A path to a target that a rival keeps the agent's value from naming is conditional under
a ``not_own`` assumption (``test_access_own_undetermined``). Its row in the blast radius
is conditional, not own, and links to the threat; it also carries the sentence of that
assumption (``Reach.own_undetermined``), in JSON and in Markdown. A row without it
serializes exactly as before.
"""

from __future__ import annotations

import json

from tests.test_agentcore.test_access_own_undetermined import (
    BILLING,
    BILLING_MEMORY,
    COPY,
    analyze,
    doubts,
    graph_of,
    paths_to,
    plan_of,
    rows_to,
    twin,
)
from threatcode.formatters._utils import escape_md
from threatcode.formatters.json_out import report_dict
from threatcode.formatters.markdown import format_markdown
from threatcode.models.report import ThreatReport

ROW_KEYS = {"capability", "target", "certainty", "role", "hops", "own", "threat_id"}


def _undetermined() -> ThreatReport:
    plan = plan_of()
    twin(plan, BILLING_MEMORY, COPY, lambda values: None)
    return analyze(graph_of(plan))


def test_the_row_of_an_undetermined_target_carries_the_sentence_of_the_assumption() -> None:
    report = _undetermined()
    found = paths_to(report, BILLING_MEMORY)
    rows = rows_to(report, BILLING_MEMORY)
    assert found and set(found) <= set(rows)
    for capability, threat in found.items():
        (doubt,) = doubts(threat)
        row = rows[capability]
        assert row.own is False and row.threat_id
        assert row.own_undetermined == doubt.text
        assert row.to_dict()["own_undetermined"] == doubt.text


def test_the_sentence_is_in_the_json_and_the_markdown_of_the_report() -> None:
    report = _undetermined()
    (threat, *_) = paths_to(report, BILLING_MEMORY).values()
    (doubt,) = doubts(threat)
    data = report_dict(report, None)
    written = [
        row
        for radius in data["agent_blast_radius"]
        if radius["agent"] == BILLING
        for row in radius["reach"]
        if row["target"] == BILLING_MEMORY
    ]
    assert len(written) == 2 and all(row["own_undetermined"] == doubt.text for row in written)
    # The other agent's rows to the same memory, which is not its own for certain, say nothing
    others = [
        row
        for radius in data["agent_blast_radius"]
        if radius["agent"] != BILLING
        for row in radius["reach"]
        if row["target"] == BILLING_MEMORY
    ]
    assert others and not any("own_undetermined" in row for row in others)
    json.dumps(data)
    markdown = format_markdown(report)
    table_rows = [
        line for line in markdown.splitlines() if line.startswith("|") and BILLING_MEMORY in line
    ]
    with_sentence = [line for line in table_rows if escape_md(doubt.text) in line]
    assert len(with_sentence) == 2, table_rows
    assert all(f"; {escape_md(doubt.text)} |" in line for line in with_sentence)


def test_a_row_without_it_serializes_as_before() -> None:
    report = analyze(graph_of(plan_of()))
    rows = [row for radius in report.agent_blast_radius for row in radius.reach]
    assert rows
    for row in rows:
        assert row.own_undetermined == ""
        assert set(row.to_dict()) - {"own_named_by"} == ROW_KEYS
    assert "own_undetermined" not in json.dumps(report_dict(report, None))
    assert "it is taken not to be" not in format_markdown(report)

"""``ThreatReport.left_out``: why the scan removed a finding, written only on blast-radius rows.

The map is not serialized; a row of ``agent_blast_radius`` whose finding the report does not hold
carries the cause as ``left_out``, and no other row does (port amendment A22).
"""

from __future__ import annotations

import pytest

from tests.test_formatters import agent_reports
from threatcode.models.report import LeftOut, Reach, ReachCertainty


def _rows(data: dict[str, object]) -> list[dict[str, object]]:
    agents = data["agent_blast_radius"]
    assert isinstance(agents, list)
    return [row for agent in agents for row in agent["reach"]]


def test_the_values_are_the_three_steps_of_the_scan() -> None:
    assert [cause.value for cause in LeftOut] == ["suppressed", "baselined", "min_severity"]


@pytest.mark.parametrize(
    ("cause", "words"),
    [
        (LeftOut.SUPPRESSED, "suppressed"),
        (LeftOut.BASELINED, "in the baseline"),
        (LeftOut.MIN_SEVERITY, "below high"),
    ],
)
def test_words(cause: LeftOut, words: str) -> None:
    assert cause.words("high") == words


def test_words_without_a_minimum() -> None:
    assert LeftOut.MIN_SEVERITY.words() == "below the minimum severity"


def test_a_row_without_a_cause_is_written_as_before() -> None:
    reach = Reach("memory.read", "MemoryB", ReachCertainty.DEFINITE, "Role", threat_id="abc")
    assert reach.to_dict() == reach.to_dict(None)
    assert "left_out" not in reach.to_dict()
    assert reach.to_dict(LeftOut.BASELINED)["left_out"] == "baselined"


def test_a_row_without_a_finding_never_carries_a_cause() -> None:
    reach = Reach("memory.read", "MemoryB", ReachCertainty.DEFINITE, "Role")
    assert "left_out" not in reach.to_dict(LeftOut.SUPPRESSED)


def test_only_a_row_whose_finding_is_not_in_the_report_carries_the_cause() -> None:
    report = agent_reports.agent_report()
    removed, kept = report.threats[0], report.threats[1]
    before = report.to_dict()
    report.threats = report.threats[1:]
    report.left_out = {removed.id: LeftOut.MIN_SEVERITY, kept.id: LeftOut.SUPPRESSED}
    assert report.left_out_causes() == {removed.id: LeftOut.MIN_SEVERITY}
    data = report.to_dict()
    assert "left_out" not in data
    marked = [row for row in _rows(data) if "left_out" in row]
    assert [(row["threat_id"], row["left_out"]) for row in marked] == [(removed.id, "min_severity")]
    # Every other row is written as it was before the finding was removed
    unmarked = [row for row in _rows(before) if row["threat_id"] != removed.id]
    assert [row for row in _rows(data) if "left_out" not in row] == unmarked


def test_the_map_is_not_part_of_equality_or_the_repr() -> None:
    report = agent_reports.agent_report()
    other = agent_reports.agent_report()
    report.left_out = {"x": LeftOut.BASELINED}
    assert "left_out" not in repr(report)
    assert report.to_dict() == other.to_dict()
    assert report == other

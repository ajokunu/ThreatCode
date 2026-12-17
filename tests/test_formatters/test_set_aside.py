"""A Deny that the access analysis set aside is shown in the Markdown report and in SARIF.

The analysis sets one statement shape of a resource policy aside: a Deny that applies
only to requests not sent over TLS, which is what CDK's ``enforceSSL`` writes. The hop
that passes such a policy names the statement in ``AgentHop.set_aside``, and the JSON
report shows it. These tests scan a copy of the fixture ``resource_policy_deny`` with
that statement as the bucket policy (the fixture itself is not touched), through the
real engine, and hold the other two formats to the same information:

- Markdown: one line per statement and hop below the hop table, with the text of
  ``DenySetAside``, every name escaped like the other evidence;
- SARIF: the entry in the properties of the hop's location of the code flow, where the
  hop's grants and assumptions are, and the document still validates;
- a report with no such statement shows nothing new.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any

import jsonschema
import pytest

from tests.test_agentcore.test_access_resource_policies import _with_further
from tests.test_agentcore.test_access_unread import TEMPLATE, changed, prop, scan
from tests.test_formatters.test_markdown_agents import _gfm_cells, _shape, _tables
from tests.test_formatters.test_sarif_agents import SCHEMA_PATH, _errors
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.markdown import format_markdown
from threatcode.formatters.sarif import format_sarif
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AgentHop

FIXTURE = "resource_policy_deny"
ARCHIVE = "ArchiveBucket5C9D1E27"
ARCHIVE_POLICY = "ArchiveBucketPolicy0A4F7B62"
SID = "AllowSSLRequestsOnly"
ANALYST = "AnalystAgentRuntime2A7C5E91"
REPORTER = "ReporterAgentRuntime6E3B0D48"

BUCKET_ARN = {"Fn::GetAtt": [ARCHIVE, "Arn"]}

# The statement CDK's enforceSSL writes, in the order and shape it writes it
ENFORCE_SSL: dict[str, Any] = {
    "Sid": SID,
    "Action": "s3:*",
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    "Effect": "Deny",
    "Principal": {"AWS": "*"},
    "Resource": [BUCKET_ARN, {"Fn::Join": ["", [BUCKET_ARN, "/*"]]}],
}

# A pipe, a backtick, a mention and a line break that starts a heading
HOSTILE_ID = "Pol|`icy@octocat\n# Forged heading"
HOSTILE_SID = "Sid|`@octocat\n## Forged"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


@pytest.fixture(scope="module")
def validator() -> jsonschema.Draft4Validator:
    return jsonschema.Draft4Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def _scan(engine: HybridEngine, *, policy_id: str = ARCHIVE_POLICY, sid: str = SID) -> ThreatReport:
    """The fixture template with the enforceSSL Deny as the policy of the archive bucket."""
    statement = {**ENFORCE_SSL, "Sid": sid}
    document = {"Version": "2012-10-17", "Statement": [statement]}
    edit = prop(ARCHIVE_POLICY, "PolicyDocument", value=document)
    data = changed(FIXTURE, TEMPLATE, edit, _with_further)
    data["Resources"][policy_id] = data["Resources"].pop(ARCHIVE_POLICY)
    return scan(engine, data, TEMPLATE)


@pytest.fixture(scope="module")
def tls_report(engine: HybridEngine) -> ThreatReport:
    return _scan(engine)


@pytest.fixture(scope="module")
def hostile_report(engine: HybridEngine) -> ThreatReport:
    return _scan(engine, policy_id=HOSTILE_ID, sid=HOSTILE_SID)


@pytest.fixture(scope="module")
def plain_report(engine: HybridEngine) -> ThreatReport:
    """The fixture as it is: its bucket policy denies on a condition that is not TLS."""
    return scan(engine, changed(FIXTURE, TEMPLATE), TEMPLATE)


def _set_aside_hops(report: ThreatReport) -> list[tuple[str, AgentHop]]:
    """Each hop with a set-aside statement, with the entry of its path."""
    return [
        (threat.agent_path.entry, hop)
        for threat in report.threats
        if threat.agent_path is not None
        for hop in threat.agent_path.hops
        if hop.set_aside
    ]


def _without_set_aside(report: ThreatReport) -> ThreatReport:
    """The same report with no hop naming a set-aside statement."""
    threats = []
    for threat in report.threats:
        if threat.agent_path is not None:
            hops = tuple(replace(hop, set_aside=()) for hop in threat.agent_path.hops)
            threat = replace(threat, agent_path=replace(threat.agent_path, hops=hops))
        threats.append(threat)
    return replace(report, threats=threats)


def _one_line(name: str) -> str:
    """A name as a code span shows it: each line break is one space."""
    return re.sub(r"\s", " ", name)


def _lines(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if "was set aside." in line]


class TestTheScan:
    def test_two_paths_pass_the_deny_and_stay_definite(self, tls_report: ThreatReport) -> None:
        hops = _set_aside_hops(tls_report)

        assert sorted(entry for entry, _ in hops) == [ANALYST, REPORTER]
        for _, hop in hops:
            assert hop.destination == ARCHIVE
            assert hop.certainty.value == "definite"
            assert hop.assumptions == ()
            (entry,) = hop.set_aside
            assert (entry.policy, entry.statement_index, entry.sid) == (
                f"{ARCHIVE_POLICY}#PolicyDocument",
                0,
                SID,
            )

    def test_the_fixture_as_it_is_sets_nothing_aside(self, plain_report: ThreatReport) -> None:
        assert _set_aside_hops(plain_report) == []


class TestMarkdown:
    def test_one_line_per_statement_and_hop(self, tls_report: ThreatReport) -> None:
        text = format_markdown(tls_report)
        hops = _set_aside_hops(tls_report)
        entry = hops[0][1].set_aside[0]

        assert _lines(text) == [
            f"- Hop 1: statement 0 `{SID}` of `{ARCHIVE_POLICY}#PolicyDocument` was set aside. "
            f"{entry.text}"
        ] * len(hops)
        assert len(hops) == 2

    def test_the_line_says_why_in_the_words_of_the_model(self, tls_report: ThreatReport) -> None:
        lines = _lines(format_markdown(tls_report))

        assert len(lines) == 2
        for line in lines:
            for _, hop in _set_aside_hops(tls_report):
                assert line.endswith(hop.set_aside[0].text)

    def test_the_line_comes_after_the_hop_table(self, tls_report: ThreatReport) -> None:
        lines = format_markdown(tls_report).splitlines()
        at = next(i for i, line in enumerate(lines) if "was set aside." in line)

        assert lines[at - 1] == ""
        assert lines[at - 2].startswith("| 1 |")

    def test_nothing_else_changes(self, tls_report: ThreatReport) -> None:
        """Without the lines, the report is the one the same paths gave before."""
        with_lines = format_markdown(tls_report).splitlines(keepends=True)
        kept = [line for line in with_lines if "was set aside." not in line]
        before = format_markdown(_without_set_aside(tls_report)).splitlines(keepends=True)

        # Each removed line sat in a list of its own, followed by one empty line
        assert len(with_lines) - len(kept) == 2
        assert [line for line in kept if line != "\n"] == [line for line in before if line != "\n"]

    def test_a_report_with_no_set_aside_statement_has_no_such_line(
        self, plain_report: ThreatReport
    ) -> None:
        assert "set aside" not in format_markdown(plain_report)

    def test_the_hostile_names_keep_the_shape_of_the_report(
        self, tls_report: ThreatReport, hostile_report: ThreatReport
    ) -> None:
        benign = format_markdown(tls_report)
        hostile = format_markdown(hostile_report)

        assert _shape(hostile) == _shape(benign)
        assert [[len(row) for row in table] for table in _tables(hostile)] == [
            [len(row) for row in table] for table in _tables(benign)
        ]
        for table in _tables(hostile):
            assert {len(_gfm_cells("| " + " | ".join(row) + " |")) for row in table} == {
                len(table[0])
            }

    def test_the_hostile_names_stay_on_one_line_in_code_spans(
        self, hostile_report: ThreatReport
    ) -> None:
        text = format_markdown(hostile_report)
        lines = _lines(text)
        label = _set_aside_hops(hostile_report)[0][1].set_aside[0].policy

        assert len(lines) == 2
        assert "# Forged heading" not in text.splitlines()
        assert not any(line.startswith("#") and "Forged" in line for line in text.splitlines())
        for line in lines:
            assert line.startswith("- Hop 1: statement 0 ``")
            # Both names sit in code spans whose delimiter the backtick cannot close
            assert f"``{_one_line(HOSTILE_SID)}`` of ``{_one_line(label)}``" in line
            outside_code = re.sub(r"(`+).+?\1", "", line)
            assert "@" not in outside_code and "|" not in outside_code


class TestSarif:
    def _locations(self, report: ThreatReport) -> list[dict[str, Any]]:
        document = json.loads(format_sarif(report))
        return [
            location
            for result in document["runs"][0]["results"]
            for flow in result.get("codeFlows", [])
            for location in flow["threadFlows"][0]["locations"]
        ]

    def test_the_hop_carries_the_statement_with_its_other_evidence(
        self, tls_report: ThreatReport
    ) -> None:
        carried = [
            location["properties"]
            for location in self._locations(tls_report)
            if "set_aside" in location.get("properties", {})
        ]

        assert len(carried) == 2
        for properties in carried:
            assert properties["evidence"], "the grants are in the same properties"
            assert properties["set_aside"] == [
                {
                    "policy": f"{ARCHIVE_POLICY}#PolicyDocument",
                    "statement_index": 0,
                    "sid": SID,
                    "text": _set_aside_hops(tls_report)[0][1].set_aside[0].text,
                }
            ]

    def test_it_validates_against_the_schema(
        self, validator: jsonschema.Draft4Validator, tls_report: ThreatReport
    ) -> None:
        assert _errors(validator, json.loads(format_sarif(tls_report))) == []

    def test_hostile_names_validate_and_arrive_unchanged(
        self, validator: jsonschema.Draft4Validator, hostile_report: ThreatReport
    ) -> None:
        document = json.loads(format_sarif(hostile_report))

        assert _errors(validator, document) == []
        entries = [
            entry
            for location in self._locations(hostile_report)
            for entry in location.get("properties", {}).get("set_aside", [])
        ]
        assert len(entries) == 2
        for entry in entries:
            # The address of the policy is built before the report, which may encode it
            assert entry["policy"].startswith("Pol|`icy@octocat")
            assert entry["policy"].endswith("#PolicyDocument")
            assert entry["sid"] == HOSTILE_SID

    def test_a_hop_with_no_set_aside_statement_has_no_such_key(
        self, plain_report: ThreatReport
    ) -> None:
        for location in self._locations(plain_report):
            assert "set_aside" not in location.get("properties", {})

    def test_nothing_else_changes(self, tls_report: ThreatReport) -> None:
        document = json.loads(format_sarif(tls_report))
        before = json.loads(format_sarif(_without_set_aside(tls_report)))
        for run in (document, before):
            for result in run["runs"][0]["results"]:
                for flow in result.get("codeFlows", []):
                    for location in flow["threadFlows"][0]["locations"]:
                        location.get("properties", {}).pop("set_aside", None)

        assert document == before

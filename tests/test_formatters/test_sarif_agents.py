"""SARIF output of a report with agents, and validation of all SARIF output.

Every document here is validated against the SARIF 2.1.0 JSON schema, which is vendored
next to this file so that the tests need no network:

- file: ``tests/test_formatters/schemas/sarif-schema-2.1.0.json``
- source: ``SCHEMA_SOURCE`` below, the schema of SARIF 2.1.0 Errata 01 as OASIS
  publishes it (the ``id`` the schema itself states). The file at
  ``https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json``,
  which the formatter names in ``$schema``, was byte-identical when this was vendored.
- retrieved: 2026-11-22, 112768 bytes
- SHA-256: ``SCHEMA_SHA256`` below; a test fails when the file differs.

The schema is a draft-04 JSON Schema and is checked with ``jsonschema``, a development
dependency.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from tests.test_formatters import agent_reports
from tests.test_formatters.test_markdown_agents import HOSTILE
from threatcode.formatters.sarif import format_sarif
from threatcode.models.report import ThreatReport
from threatcode.models.threat import (
    AttackPath,
    HopKind,
    PathClass,
    Severity,
    Threat,
    ThreatSource,
    path_rule_id,
)

SCHEMA_PATH = Path(__file__).parent / "schemas" / "sarif-schema-2.1.0.json"
SCHEMA_SOURCE = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"

GOLDEN_DIR = Path(__file__).parent.parent / "fixtures" / "golden"


@pytest.fixture(scope="module")
def validator() -> jsonschema.Draft4Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft4Validator.check_schema(schema)
    return jsonschema.Draft4Validator(schema)


def _errors(validator: jsonschema.Draft4Validator, document: Any) -> list[str]:
    return [
        f"{'/'.join(str(part) for part in error.absolute_path)}: {error.message}"
        for error in validator.iter_errors(document)
    ]


def _sarif(report: ThreatReport) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(format_sarif(report))
    return document


def _run(report: ThreatReport) -> dict[str, Any]:
    run: dict[str, Any] = _sarif(report)["runs"][0]
    return run


def _result_of(report: ThreatReport, threat: Threat) -> dict[str, Any]:
    result: dict[str, Any] = _run(report)["results"][report.threats.index(threat)]
    return result


def _rule(report: ThreatReport, rule_id: str) -> dict[str, Any]:
    rules = [rule for rule in _run(report)["tool"]["driver"]["rules"] if rule["id"] == rule_id]
    assert len(rules) == 1
    rule: dict[str, Any] = rules[0]
    return rule


class TestVendoredSchema:
    def test_the_file_is_the_one_that_was_vendored(self) -> None:
        assert hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest() == SCHEMA_SHA256

    def test_it_is_the_schema_of_sarif_2_1_0(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        assert schema["id"] == SCHEMA_SOURCE
        assert schema["$schema"] == "http://json-schema.org/draft-04/schema#"
        assert schema["properties"]["version"]["enum"] == ["2.1.0"]

    @pytest.mark.parametrize(
        "damage",
        [
            lambda doc: doc.pop("version"),
            lambda doc: doc["runs"][0].pop("tool"),
            lambda doc: doc["runs"][0]["results"][0].update(level="fatal"),
            lambda doc: doc["runs"][0]["results"][0].update(hops=[]),
            lambda doc: doc["runs"][0]["results"][0]["codeFlows"][0].update(threadFlows=[]),
            lambda doc: doc["runs"][0]["invocations"][0].pop("executionSuccessful"),
        ],
        ids=[
            "no_version",
            "no_tool",
            "unknown_level",
            "unknown_property",
            "code_flow_without_thread_flow",
            "invocation_without_outcome",
        ],
    )
    def test_the_validator_refuses_a_document_that_is_not_sarif(
        self, validator: jsonschema.Draft4Validator, damage: Any
    ) -> None:
        """The control of every validation below: the schema is one that can fail."""
        document = _sarif(agent_reports.agent_report())
        assert _errors(validator, document) == []
        damage(document)
        assert _errors(validator, document) != []


class TestOutputIsValidSarif:
    def test_report_with_every_class_of_finding(
        self, validator: jsonschema.Draft4Validator
    ) -> None:
        document = _sarif(agent_reports.agent_report(resource_gap=True))
        assert _errors(validator, document) == []

    def test_empty_report(self, validator: jsonschema.Draft4Validator) -> None:
        assert _errors(validator, _sarif(ThreatReport(version="1.2.3"))) == []

    def test_report_whose_findings_were_filtered_away(
        self, validator: jsonschema.Draft4Validator
    ) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        report.threats = []
        assert _errors(validator, _sarif(report)) == []

    @pytest.mark.parametrize("name", list(HOSTILE))
    def test_hostile_names(self, validator: jsonschema.Draft4Validator, name: str) -> None:
        document = _sarif(agent_reports.hostile_report(HOSTILE[name]))
        assert _errors(validator, document) == []

    @pytest.mark.parametrize("kind", list(HopKind), ids=lambda kind: kind.value)
    def test_every_kind_of_hop(self, validator: jsonschema.Draft4Validator, kind: HopKind) -> None:
        path = AttackPath(
            "RuntimeA",
            "MemoryB",
            "memory.read",
            (agent_reports.hop("RuntimeA", "MemoryB", kind=kind),),
        )
        report = ThreatReport()
        report.add(agent_reports.path_threat(path))
        document = _sarif(report)
        assert _errors(validator, document) == []
        flow = document["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]
        assert flow["locations"][1]["kinds"] == [kind.value]

    @pytest.mark.parametrize(
        "golden", sorted(GOLDEN_DIR.glob("*.sarif.json")), ids=lambda path: path.name
    )
    def test_every_recorded_output(
        self, validator: jsonschema.Draft4Validator, golden: Path
    ) -> None:
        """What the formatter wrote for the existing fixtures is valid SARIF too."""
        assert _errors(validator, json.loads(golden.read_text(encoding="utf-8"))) == []

    def test_there_are_recorded_outputs_to_check(self) -> None:
        assert len(list(GOLDEN_DIR.glob("*.sarif.json"))) >= 20


class TestHopsAsLogicalLocations:
    def test_a_path_is_one_flow_from_the_entry_through_every_hop(self) -> None:
        report = agent_reports.agent_report()
        threat = report.threats[1]
        assert threat.path is not None and len(threat.path.hops) == 2
        result = _result_of(report, threat)

        assert len(result["codeFlows"]) == 1
        flow = result["codeFlows"][0]
        assert flow["message"]["text"] == (
            "RuntimeA reaches Secret in 2 hops (secrets.read, conditional)"
        )
        assert len(flow["threadFlows"]) == 1
        locations = flow["threadFlows"][0]["locations"]
        assert [entry["location"]["logicalLocations"] for entry in locations] == [
            [{"fullyQualifiedName": "RuntimeA", "kind": "resource"}],
            [{"fullyQualifiedName": "Interpreter", "kind": "resource"}],
            [{"fullyQualifiedName": "Secret", "kind": "resource"}],
        ]
        assert [entry["executionOrder"] for entry in locations] == [0, 1, 2]
        assert [entry.get("kinds") for entry in locations] == [None, ["assume"], ["influence"]]

    def test_each_hop_carries_its_evidence(self) -> None:
        report = agent_reports.agent_report()
        threat = report.threats[1]
        assert threat.path is not None
        locations = _result_of(report, threat)["codeFlows"][0]["threadFlows"][0]["locations"]

        assert "properties" not in locations[0]
        assert [entry["properties"] for entry in locations[1:]] == [
            hop.to_dict() for hop in threat.path.hops
        ]
        assert locations[1]["location"]["message"]["text"] == (
            "assume: interpreter.invoke on Interpreter (definite; allowed by "
            "bedrock-agentcore:StartCodeInterpreterSession, "
            "bedrock-agentcore:InvokeCodeInterpreter)"
        )
        assert locations[0]["location"]["message"]["text"].startswith("Entry: ")

    def test_no_location_of_a_flow_is_physical(self) -> None:
        """A hop has no file position, and none is made up for it."""
        for result in _run(agent_reports.agent_report())["results"]:
            for flow in result.get("codeFlows", []):
                for entry in flow["threadFlows"][0]["locations"]:
                    assert set(entry["location"]) == {"logicalLocations", "message"}

    def test_the_result_stays_on_the_entry(self) -> None:
        report = agent_reports.agent_report()
        result = _result_of(report, report.threats[0])
        assert result["locations"][0]["logicalLocations"] == [
            {"fullyQualifiedName": "RuntimeA", "kind": "resource"}
        ]
        assert result["properties"] == {
            "severity": "high",
            "stride_category": "information_disclosure",
            "source": "path",
            "confidence": 1.0,
            "resource_type": agent_reports.RUNTIME_TYPE,
            "entry": "RuntimeA",
            "target": "MemoryB",
            "capability": "memory.read",
            "certainty": "definite",
        }

    def test_an_external_target_is_named_as_it_is(self) -> None:
        target = "external:memory:arn:aws:bedrock-agentcore:*:*:memory/*"
        report = ThreatReport()
        report.add(agent_reports.path_threat(agent_reports.direct_path(target=target)))
        locations = _run(report)["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
        assert locations[-1]["location"]["logicalLocations"][0]["fullyQualifiedName"] == target

    def test_only_a_path_has_a_flow(self) -> None:
        report = agent_reports.agent_report()
        flows = ["codeFlows" in result for result in _run(report)["results"]]
        assert flows == [threat.path is not None for threat in report.threats]
        assert flows == [True, True, False, False]

    def test_a_finding_of_a_rule_is_written_as_before(self) -> None:
        threat = Threat(
            id="t1",
            title="Bucket is public",
            description="Body.",
            stride_category="information_disclosure",
            severity=Severity.HIGH,
            source=ThreatSource.RULE,
            resource_type="aws_s3_bucket",
            resource_address="aws_s3_bucket.a",
            mitigation="Block public access.",
            rule_id="S3_PUBLIC",
        )
        report = ThreatReport()
        report.add(threat)
        run = _run(report)
        assert run["results"][0]["message"]["text"] == (
            "[INFORMATION_DISCLOSURE] Bucket is public\n\nBody.\n\n"
            "Resource: aws_s3_bucket.a (aws_s3_bucket)"
        )
        assert set(run["results"][0]) == {
            "ruleId",
            "ruleIndex",
            "level",
            "message",
            "locations",
            "properties",
        }
        assert run["tool"]["driver"]["rules"][0]["shortDescription"] == {"text": "Bucket is public"}
        assert set(run["tool"]["driver"]) == {"name", "version", "informationUri", "rules"}


def _two_paths_one_rule() -> ThreatReport:
    """Two agents reach each other's memory: two results, one rule."""
    report = ThreatReport()
    report.add(
        agent_reports.path_threat(
            agent_reports.direct_path("RuntimeA", "MemoryB"),
            title="RuntimeA can read the memory of RuntimeB",
            mitigation="Scope the grant of SharedRole to MemoryA.",
        )
    )
    conditional = agent_reports.direct_path("RuntimeB", "MemoryA")
    conditional = replace(
        conditional,
        hops=(
            replace(
                conditional.hops[0],
                certainty=agent_reports.CONDITIONAL,
                assumptions=(agent_reports.CONDITION,),
            ),
        ),
    )
    report.add(
        agent_reports.path_threat(
            conditional,
            title="RuntimeB can read the memory of RuntimeA",
            mitigation="Scope the grant of SharedRole to MemoryB.",
            stride_category="tampering",
            mitre_techniques=["T1565"],
        )
    )
    return report


class TestGenericRules:
    RULE_ID = "AGENTCORE_PATH_MEMORY_READ"

    def test_two_results_share_one_rule(self) -> None:
        run = _run(_two_paths_one_rule())
        assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [self.RULE_ID]
        assert [(r["ruleId"], r["ruleIndex"]) for r in run["results"]] == [(self.RULE_ID, 0)] * 2

    def test_the_rule_names_no_resource_of_any_result(self) -> None:
        rule = _rule(_two_paths_one_rule(), self.RULE_ID)
        text = json.dumps(rule)
        for specific in ("RuntimeA", "RuntimeB", "MemoryA", "MemoryB", "SharedRole"):
            assert specific not in text
        assert rule["shortDescription"] == {"text": "Agent attack path: memory read"}
        assert rule["name"] == "AgentAttackPathMemoryRead"

    def test_what_to_do_about_one_result_is_said_in_the_result(self) -> None:
        results = _run(_two_paths_one_rule())["results"]
        assert results[0]["message"]["text"].endswith(
            "\n\nMitigation: Scope the grant of SharedRole to MemoryA."
        )
        assert results[1]["message"]["text"].endswith(
            "\n\nMitigation: Scope the grant of SharedRole to MemoryB."
        )

    def test_the_rule_does_not_depend_on_which_result_comes_first(self) -> None:
        report = _two_paths_one_rule()
        forward = _rule(report, self.RULE_ID)
        report.threats.reverse()
        backward = _rule(report, self.RULE_ID)

        assert forward["defaultConfiguration"] == backward["defaultConfiguration"]
        assert sorted(forward["properties"]["tags"]) == sorted(backward["properties"]["tags"])
        without_tags = copy.deepcopy(forward), copy.deepcopy(backward)
        for rule in without_tags:
            rule["properties"].pop("tags")
        assert without_tags[0] == without_tags[1]

    def test_the_default_level_is_that_of_the_most_severe_result(self) -> None:
        report = _two_paths_one_rule()
        assert [t.severity for t in report.threats] == [Severity.HIGH, Severity.MEDIUM]
        report.threats.reverse()
        assert _rule(report, self.RULE_ID)["defaultConfiguration"] == {"level": "error"}
        assert [r["level"] for r in _run(report)["results"]] == ["warning", "error"]

    def test_the_tags_are_those_of_every_result(self) -> None:
        assert _rule(_two_paths_one_rule(), self.RULE_ID)["properties"]["tags"] == [
            "security",
            "stride/information_disclosure",
            "source/path",
            "mitre/T1530",
            "owasp-agentic-top-10/ASI03",
            "stride/tampering",
            "mitre/T1565",
        ]

    @pytest.mark.parametrize(
        ("rule_id", "title", "name"),
        [
            (
                path_rule_id(PathClass.PATH, "identity.mint_user_token"),
                "Agent attack path: identity mint user token",
                "AgentAttackPathIdentityMintUserToken",
            ),
            (
                path_rule_id(PathClass.UNSCOPED_GRANT, "memory.read"),
                "Unscoped grant on an agent role: memory read",
                "UnscopedGrantOnAnAgentRoleMemoryRead",
            ),
            (
                path_rule_id(PathClass.ROLE_NOT_EVALUABLE),
                "Agent role not evaluated in full",
                "AgentRoleNotEvaluatedInFull",
            ),
            (
                "AGENTCORE_SOMETHING_NEW",
                "Finding of the agent access analysis",
                "FindingOfTheAgentAccessAnalysis",
            ),
        ],
        ids=["path", "unscoped_grant", "role_not_evaluable", "a_class_added_later"],
    )
    def test_the_title_comes_from_the_rule_id(self, rule_id: str, title: str, name: str) -> None:
        threat = agent_reports.unscoped_threat()
        threat.rule_id = rule_id
        report = ThreatReport()
        report.add(threat)
        rule = _rule(report, rule_id)
        assert rule["shortDescription"] == {"text": title}
        assert rule["name"] == name
        assert rule["fullDescription"]["text"] and rule["help"]["text"]
        assert "SharedRole" not in json.dumps(rule)

    def test_every_class_of_the_report_has_its_rule(self) -> None:
        run = _run(agent_reports.agent_report())
        assert [rule["shortDescription"]["text"] for rule in run["tool"]["driver"]["rules"]] == [
            "Agent attack path: memory read",
            "Agent attack path: secrets read",
            "Unscoped grant on an agent role: memory read",
            "Agent role not evaluated in full",
        ]


class TestNotEvaluatedNotifications:
    def test_one_notification_per_entry(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        invocation = _run(report)["invocations"][0]

        assert invocation["executionSuccessful"] is True
        assert invocation["toolExecutionNotifications"] == [
            {
                "descriptor": {"id": "NOT_EVALUATED", "index": 0},
                "level": "warning",
                "message": {
                    "text": (
                        "InterpreterRole (role) was not evaluated: managed policy not vendored "
                        "(arn:aws:iam::aws:policy/SomeNewPolicy is not vendored)"
                    )
                },
                "locations": [
                    {
                        "logicalLocations": [
                            {"fullyQualifiedName": "InterpreterRole", "kind": "resource"}
                        ]
                    }
                ],
                "properties": agent_reports.ROLE_GAP.to_dict(),
            },
            {
                "descriptor": {"id": "NOT_EVALUATED", "index": 0},
                # The resource leaves the scan incomplete, the role's answer lies outside
                # the input: SARIF's "error" says the results are incomplete
                "level": "error",
                "message": {
                    "text": (
                        "Queue (resource) was not evaluated: properties unreadable "
                        "(Properties is not a mapping)"
                    )
                },
                "locations": [
                    {"logicalLocations": [{"fullyQualifiedName": "Queue", "kind": "resource"}]}
                ],
                "properties": agent_reports.RESOURCE_GAP.to_dict(),
            },
        ]

    def test_the_descriptor_is_declared(self) -> None:
        driver = _run(agent_reports.agent_report())["tool"]["driver"]
        assert [descriptor["id"] for descriptor in driver["notifications"]] == ["NOT_EVALUATED"]

    def test_an_entry_without_detail(self) -> None:
        gap = replace(agent_reports.RESOURCE_GAP, detail="")
        notification = _run(ThreatReport(not_evaluable=[gap]))["invocations"][0][
            "toolExecutionNotifications"
        ][0]
        assert notification["message"]["text"] == (
            "Queue (resource) was not evaluated: properties unreadable"
        )

    def test_a_severity_filter_leaves_the_notifications(self) -> None:
        report = agent_reports.agent_report(resource_gap=True)
        report.threats = report.filter_by_severity(Severity.CRITICAL)
        run = _run(report)
        assert run["results"] == []
        assert len(run["invocations"][0]["toolExecutionNotifications"]) == 2

    def test_a_report_that_evaluated_everything_has_none(self) -> None:
        report = agent_reports.agent_report()
        report.not_evaluable = []
        run = _run(report)
        assert run["invocations"] == [
            {"executionSuccessful": True, "toolExecutionNotifications": []}
        ]
        assert "notifications" not in run["tool"]["driver"]


class TestPathFingerprints:
    """Each path result has a fingerprint of its own, so no two merge into one alert.

    One entry reaching several targets with one capability gives results with one rule
    id and one location. GitHub's documentation ("SARIF support for code scanning") says
    code scanning uses ``partialFingerprints`` when they exist and "only uses the
    ``primaryLocationLineHash``"; the formatter writes that key.
    """

    @staticmethod
    def _two_targets() -> ThreatReport:
        report = ThreatReport(scanned_resources=3)
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryB")))
        report.add(agent_reports.path_threat(agent_reports.direct_path("RuntimeA", "MemoryC")))
        return report

    def test_results_that_share_rule_and_location_have_different_fingerprints(self) -> None:
        results = _run(self._two_targets())["results"]
        assert results[0]["ruleId"] == results[1]["ruleId"]
        assert results[0]["locations"] == results[1]["locations"]
        hashes = [result["partialFingerprints"]["primaryLocationLineHash"] for result in results]
        assert len(set(hashes)) == 2
        assert all(re.fullmatch(r"[0-9a-f]{16}:1", value) for value in hashes)

    def test_the_fingerprint_is_stable_and_ignores_the_hops(self) -> None:
        """Derived from the parts of the threat id: a shorter or surer path keeps it."""
        first = _run(agent_reports.agent_report())["results"]
        report = agent_reports.agent_report()
        direct = report.threats[0]
        assert direct.path is not None
        other = agent_reports.evidence(sid="AnotherStatement", statement_index=3)
        hops = tuple(replace(hop, evidence=(other,)) for hop in direct.path.hops)
        direct.path = replace(direct.path, hops=hops)
        again = _run(report)["results"]
        assert again[0]["codeFlows"] != first[0]["codeFlows"]
        assert [r.get("partialFingerprints") for r in first] == [
            r.get("partialFingerprints") for r in again
        ]

    def test_only_path_results_carry_one(self) -> None:
        report = agent_reports.agent_report()
        carried = ["partialFingerprints" in result for result in _run(report)["results"]]
        assert carried == [threat.path is not None for threat in report.threats]

    def test_the_output_stays_valid(self, validator: jsonschema.Draft4Validator) -> None:
        assert _errors(validator, _sarif(self._two_targets())) == []

"""SARIF output of a report with agents, and validation of all SARIF output.

Every document here is validated against the SARIF 2.1.0 JSON schema, which is vendored
next to this file so that the tests need no network:

- file: ``tests/fixtures/schemas/sarif-schema-2.1.0.json`` (1.0.0 vendors the same bytes)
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
from threatcode.fingerprint import compute_fingerprint
from threatcode.formatters.sarif import FINGERPRINT_KEY, format_sarif
from threatcode.models.report import ThreatReport
from threatcode.models.threat import (
    AgentPath,
    AssumptionKind,
    HopKind,
    PathAssumption,
    PathClass,
    Severity,
    Threat,
    ThreatSource,
    path_rule_id,
)

SCHEMA_PATH = Path(__file__).parents[1] / "fixtures" / "schemas" / "sarif-schema-2.1.0.json"
SCHEMA_SOURCE = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"

GOLDEN_DIR = Path(__file__).parent.parent / "fixtures" / "golden"
# The SARIF that step 13's goldens record for each AgentCore input
RECORDED_SARIF = "agentcore__*/formats/report.sarif.json"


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
    """The result of a finding: 1.0.0 orders results by severity and carries no threat id, so a
    result is found by its fingerprint (``sarif._fingerprints``)."""
    fingerprint = compute_fingerprint(threat)
    (result,) = [
        result
        for result in _run(report)["results"]
        if result["partialFingerprints"][FINGERPRINT_KEY]
        in (fingerprint, f"{fingerprint}.{threat.id}")
    ]
    return result


def _logical(address: str) -> dict[str, str]:
    """A logical location as 1.0.0 writes one for an address the graph does not hold."""
    return {"name": address, "fullyQualifiedName": address, "kind": "resource"}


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
        path = AgentPath(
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
        "golden", sorted(GOLDEN_DIR.glob(RECORDED_SARIF)), ids=lambda path: path.parts[-3]
    )
    def test_every_recorded_output(
        self, validator: jsonschema.Draft4Validator, golden: Path
    ) -> None:
        """What the formatter wrote for the existing fixtures is valid SARIF too."""
        assert _errors(validator, json.loads(golden.read_text(encoding="utf-8"))) == []

    def test_there_are_recorded_outputs_to_check(self) -> None:
        assert len(list(GOLDEN_DIR.glob(RECORDED_SARIF))) >= 20


class TestHopsAsLogicalLocations:
    def test_a_path_is_one_flow_from_the_entry_through_every_hop(self) -> None:
        report = agent_reports.agent_report()
        threat = report.threats[1]
        assert threat.agent_path is not None and len(threat.agent_path.hops) == 2
        result = _result_of(report, threat)

        assert len(result["codeFlows"]) == 1
        flow = result["codeFlows"][0]
        assert flow["message"]["text"] == (
            "RuntimeA reaches Secret in 2 hops (secrets.read, conditional)"
        )
        assert len(flow["threadFlows"]) == 1
        locations = flow["threadFlows"][0]["locations"]
        assert [entry["location"]["logicalLocations"] for entry in locations] == [
            [_logical("RuntimeA")],
            [_logical("Interpreter")],
            [_logical("Secret")],
        ]
        assert [entry["executionOrder"] for entry in locations] == [0, 1, 2]
        assert [entry.get("kinds") for entry in locations] == [None, ["assume"], ["influence"]]

    def test_each_hop_carries_its_evidence(self) -> None:
        report = agent_reports.agent_report()
        threat = report.threats[1]
        assert threat.agent_path is not None
        locations = _result_of(report, threat)["codeFlows"][0]["threadFlows"][0]["locations"]

        assert "properties" not in locations[0]
        assert [entry["properties"] for entry in locations[1:]] == [
            hop.to_dict() for hop in threat.agent_path.hops
        ]
        assert locations[1]["location"]["message"]["text"] == (
            "Hop 1: assume with interpreter.invoke on Interpreter (definite; allowed by "
            "bedrock-agentcore:StartCodeInterpreterSession, "
            "bedrock-agentcore:InvokeCodeInterpreter)"
        )
        assert locations[0]["location"]["message"]["text"].startswith("Entry: ")

    def test_no_location_of_a_flow_is_physical_without_a_graph(self) -> None:
        """A hop is shown at the file of its resource (1.0.0's code flows); without a graph
        none has a file, and none is made up."""
        for result in _run(agent_reports.agent_report())["results"]:
            for flow in result.get("codeFlows", []):
                for entry in flow["threadFlows"][0]["locations"]:
                    assert set(entry["location"]) == {"logicalLocations", "message"}

    def test_the_result_stays_on_the_entry(self) -> None:
        report = agent_reports.agent_report()
        result = _result_of(report, report.threats[0])
        assert result["locations"][0]["logicalLocations"] == [_logical("RuntimeA")]
        assert result["properties"] == {
            "severity": "high",
            "stride_category": "information_disclosure",
            "source": "agent_path",
            "confidence": 1.0,
            "security-severity": "8.0",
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
        flows = ["codeFlows" in _result_of(report, threat) for threat in report.threats]
        assert flows == [threat.agent_path is not None for threat in report.threats]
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
        # 1.0.0's result of a rule: one sentence, no code flow, no property of the analysis
        assert run["results"][0]["message"]["text"] == "Bucket is public on aws_s3_bucket.a"
        assert set(run["results"][0]) == {
            "ruleId",
            "ruleIndex",
            "level",
            "message",
            "locations",
            "partialFingerprints",
            "properties",
        }
        assert not {"entry", "target", "capability", "certainty"} & set(
            run["results"][0]["properties"]
        )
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
        """Two results of one severity share the rule; 1.0.0 gives another severity a variant
        rule (``<id>/<severity>``), because GitHub ranks an alert by its rule."""
        report = _two_paths_one_rule()
        report.threats[1].severity = Severity.HIGH
        run = _run(report)
        assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [self.RULE_ID]
        assert [(r["ruleId"], r["ruleIndex"]) for r in run["results"]] == [(self.RULE_ID, 0)] * 2
        variants = _run(_two_paths_one_rule())["tool"]["driver"]["rules"]
        assert [rule["id"] for rule in variants] == [self.RULE_ID, f"{self.RULE_ID}/medium"]

    def test_the_rule_names_no_resource_of_any_result(self) -> None:
        rule = _rule(_two_paths_one_rule(), self.RULE_ID)
        text = json.dumps(rule)
        for specific in ("RuntimeA", "RuntimeB", "MemoryA", "MemoryB", "SharedRole"):
            assert specific not in text
        assert rule["shortDescription"] == {"text": "Agent path: memory read"}
        # 1.0.0 names a rule after its id, never after its title
        assert rule["name"] == "AgentcorePathMemoryRead"

    def test_what_to_do_about_one_result_is_said_in_the_result(self) -> None:
        """The mitigation names what the result's code flow shows, the action that allows its
        hop, and nothing a SARIF reader cannot see (A25 5: it said "the statements cited above")."""
        report = _two_paths_one_rule()
        for threat in report.threats:
            text = _result_of(report, threat)["message"]["text"]
            mitigation = text.split(" Mitigation: ", 1)[1]
            assert "bedrock-agentcore:GetMemory" in mitigation
            assert "this code flow" in mitigation
            assert "above" not in mitigation
            assert threat.mitigation not in text

    def test_the_rule_does_not_depend_on_which_result_comes_first(self) -> None:
        report = _two_paths_one_rule()
        report.threats[1].severity = Severity.HIGH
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
        """The bare rule id keeps the most severe level; the less severe result has its own
        variant at its own level, the most severe first (1.0.0)."""
        report = _two_paths_one_rule()
        assert [t.severity for t in report.threats] == [Severity.HIGH, Severity.MEDIUM]
        report.threats.reverse()
        assert _rule(report, self.RULE_ID)["defaultConfiguration"] == {"level": "error"}
        assert _rule(report, f"{self.RULE_ID}/medium")["defaultConfiguration"] == {
            "level": "warning"
        }
        assert [r["level"] for r in _run(report)["results"]] == ["error", "warning"]

    def test_the_tags_are_those_of_every_result(self) -> None:
        report = _two_paths_one_rule()
        report.threats[1].severity = Severity.HIGH
        # 1.0.0 orders them: STRIDE, source, CWE, OWASP, then ATT&CK
        assert _rule(report, self.RULE_ID)["properties"]["tags"] == [
            "security",
            "stride/information_disclosure",
            "stride/tampering",
            "source/agent_path",
            "owasp-agentic-top-10/ASI03",
            "mitre/T1530",
            "mitre/T1565",
        ]

    @pytest.mark.parametrize(
        ("rule_id", "title", "name"),
        [
            (
                path_rule_id(PathClass.PATH, "identity.mint_user_token"),
                "Agent path: identity mint user token",
                "AgentcorePathIdentityMintUserToken",
            ),
            (
                path_rule_id(PathClass.UNSCOPED_GRANT, "memory.read"),
                "Unscoped grant on an agent role: memory read",
                "AgentcoreUnscopedMemoryRead",
            ),
            (
                path_rule_id(PathClass.ROLE_NOT_EVALUABLE),
                "Agent role not evaluated in full",
                "AgentcoreRoleNotEvaluable",
            ),
            (
                "AGENTCORE_SOMETHING_NEW",
                "Finding of the agent access analysis",
                "AgentcoreSomethingNew",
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
        # In 1.0.0's order of results: most severe first, then by resource and rule id
        assert [rule["shortDescription"]["text"] for rule in run["tool"]["driver"]["rules"]] == [
            "Agent path: memory read",
            "Agent path: secrets read",
            "Unscoped grant on an agent role: memory read",
            "Agent role not evaluated in full",
        ]


class TestNotEvaluatedNotifications:
    """What was not evaluated reaches SARIF through 1.0.0's coverage: the scan files each entry as
    an input error (level ``error``, the run not successful) or a warning gap
    (``pipeline._agent_coverage``), whatever severity filter was applied to the results."""

    @staticmethod
    def _covered() -> ThreatReport:
        report = agent_reports.agent_report(resource_gap=True)
        report.coverage.errors = [
            {
                "file": "stack.json",
                "code": "agentcore.properties_unreadable",
                "message": "resource Queue was not evaluated (properties_unreadable): "
                "Properties is not a mapping",
            }
        ]
        report.coverage.gaps = [
            {
                "level": "warning",
                "code": "agentcore.managed_policy_not_vendored",
                "message": "role InterpreterRole was not evaluated (managed_policy_not_vendored): "
                "arn:aws:iam::aws:policy/SomeNewPolicy is not vendored",
                "file": "stack.json",
            }
        ]
        return report

    def test_one_notification_per_entry(self) -> None:
        invocation = _run(self._covered())["invocations"][0]
        assert invocation["executionSuccessful"] is False
        found = {
            (note["level"], note["descriptor"]["id"], note["message"]["text"].split(" was ")[0])
            for note in invocation["toolExecutionNotifications"]
        }
        assert found == {
            ("error", "agentcore.properties_unreadable", "resource Queue"),
            ("warning", "agentcore.managed_policy_not_vendored", "role InterpreterRole"),
        }

    def test_a_severity_filter_leaves_the_notifications(self) -> None:
        report = self._covered()
        report.threats = report.filter_by_severity(Severity.CRITICAL)
        report.threats = []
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

    One entry reaching several targets with one capability gives results with one rule id and
    one location. 1.0.0 writes the finding's fingerprint (``threatcode/v1``), which the producer
    separates by entry and target (``metadata["fingerprint_hint"]``), so it is stable across runs
    and ignores the hops.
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
        hashes = [result["partialFingerprints"][FINGERPRINT_KEY] for result in results]
        assert len(set(hashes)) == 2
        # Told apart by the hint, not by 1.0.0's fallback of a threat id
        assert all(re.fullmatch(r"[0-9a-f]{16}", value) for value in hashes), hashes

    def test_the_fingerprint_is_stable_and_ignores_the_hops(self) -> None:
        """A shorter or surer path to the same target keeps it."""
        report = agent_reports.agent_report()
        direct = report.threats[0]
        assert direct.agent_path is not None
        first = _result_of(report, direct)
        other = agent_reports.evidence(sid="AnotherStatement", statement_index=3)
        hops = tuple(replace(hop, evidence=(other,)) for hop in direct.agent_path.hops)
        direct.agent_path = replace(direct.agent_path, hops=hops)
        again = _result_of(report, direct)
        assert again["codeFlows"] != first["codeFlows"]
        assert again["partialFingerprints"] == first["partialFingerprints"]

    def test_the_output_stays_valid(self, validator: jsonschema.Draft4Validator) -> None:
        assert _errors(validator, _sarif(self._two_targets())) == []


class TestTheMessageOfAnAgentPath:
    """One sentence states the entry, the capability, the target and the certainty (A25 5)."""

    @staticmethod
    def _sentence(report: ThreatReport, threat: Threat) -> str:
        text: str = _result_of(report, threat)["message"]["text"]
        return text.split(". ", 1)[1].split(" Mitigation: ", 1)[0]

    def test_an_agent_is_taken_to_be_prompt_injected(self) -> None:
        report = agent_reports.agent_report()
        threat = next(
            t for t in report.threats if t.agent_path is not None and len(t.agent_path.hops) == 2
        )
        assert self._sentence(report, threat) == (
            "RuntimeA is taken to be prompt-injected, so whoever controls it can use "
            "secrets.read on Secret, which is not its own (certainty: conditional)."
        )

    def test_a_target_that_may_be_the_agents_own_says_so(self) -> None:
        path = agent_reports.direct_path()
        not_own = PathAssumption(AssumptionKind.NOT_OWN, "MemoryB", "MemoryB may be its own.")
        hop = replace(path.hops[0], certainty=agent_reports.CONDITIONAL, assumptions=(not_own,))
        path = replace(path, hops=(hop,))
        report = ThreatReport()
        threat = agent_reports.path_threat(path)
        report.add(threat)
        assert self._sentence(report, threat).endswith(
            "can use memory.read on MemoryB, which may not be its own (certainty: conditional)."
        )

    def test_a_gateway_anyone_can_call_is_not_called_prompt_injected(self) -> None:
        report = agent_reports.open_gateway_report()
        (threat,) = report.threats
        text = _result_of(report, threat)["message"]["text"]
        assert self._sentence(report, threat) == (
            "ToolsGateway accepts requests from anyone, so whoever calls it can use "
            "gateway.invoke on PartnerTools (certainty: definite)."
        )
        assert text.endswith(" Mitigation: Require inbound auth on ToolsGateway.")
        assert "prompt-injected" not in text

    def test_the_certainty_property_is_the_paths(self) -> None:
        """The result's ``certainty`` property is that of its path, not a constant."""
        report = agent_reports.agent_report()
        for threat in report.threats:
            if threat.agent_path is not None:
                properties = _result_of(report, threat)["properties"]
                assert properties["certainty"] == threat.agent_path.certainty.value
        assert {
            t.agent_path.certainty.value for t in report.threats if t.agent_path is not None
        } == {"definite", "conditional"}


class TestALoneSurrogate:
    """A lone surrogate cannot be encoded as UTF-8; a scan refuses such an input (step 4), but
    the formatter called directly must still write a document (A25 6)."""

    def test_the_formatter_writes_it_as_the_replacement_character(
        self, validator: jsonschema.Draft4Validator
    ) -> None:
        report = agent_reports.agent_report()
        report.threats[0].resource_address = "Runtime\ud800A"
        # A finding without a fingerprint hint: its address goes into the fingerprint
        report.threats[0].metadata.pop("fingerprint_hint")
        text = format_sarif(report)
        text.encode("utf-8")
        document = json.loads(text)
        assert not _errors(validator, document)
        addresses = [
            location["logicalLocations"][0]["fullyQualifiedName"]
            for result in document["runs"][0]["results"]
            for location in result["locations"]
        ]
        assert "Runtime\ufffdA" in addresses
        (notice,) = [
            note
            for note in document["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            if note["descriptor"]["id"] == "sarif.surrogate_replaced"
        ]
        assert notice["level"] == "warning"

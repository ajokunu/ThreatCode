"""Tests for the hybrid threat engine."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from threatcode.engine.hybrid import NOT_EVALUABLE_RULE_ID, HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import Severity, Threat, ThreatSource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser


class TestHybridEngine:
    def test_rules_only_finds_threats(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph, input_file="test.json")

        assert len(report.threats) > 0
        assert report.scanned_resources == 7

    def test_s3_public_access_detected(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        public_threats = [t for t in report.threats if t.rule_id == "S3_PUBLIC_ACCESS"]
        assert len(public_threats) == 1
        assert public_threats[0].severity == Severity.CRITICAL
        assert public_threats[0].resource_address == "aws_s3_bucket.public_assets"

    def test_s3_no_encryption_detected(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        enc_threats = [t for t in report.threats if t.rule_id == "S3_NO_ENCRYPTION"]
        # data and public_assets buckets lack encryption
        assert len(enc_threats) >= 1

    def test_iam_wildcard_detected(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        wildcard_threats = [t for t in report.threats if t.rule_id == "IAM_WILDCARD_ACTION"]
        assert len(wildcard_threats) == 1
        assert wildcard_threats[0].resource_address == "aws_iam_policy.s3_full"

    def test_ec2_public_ip_detected(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        ec2_threats = [t for t in report.threats if t.rule_id == "EC2_PUBLIC_IP"]
        assert len(ec2_threats) == 1

    def test_rds_public_access_detected(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        rds_threats = [t for t in report.threats if t.rule_id == "RDS_PUBLIC_ACCESS"]
        assert len(rds_threats) == 1
        assert rds_threats[0].severity == Severity.CRITICAL

    def test_boundary_threats_generated(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        boundary_threats = [t for t in report.threats if t.source == ThreatSource.BOUNDARY]
        assert len(boundary_threats) > 0

    def test_secure_bucket_has_fewer_threats(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        logs_threats = [
            t
            for t in report.threats
            if t.resource_address == "aws_s3_bucket.logs" and t.source == ThreatSource.RULE
        ]
        data_threats = [
            t
            for t in report.threats
            if t.resource_address == "aws_s3_bucket.data" and t.source == ThreatSource.RULE
        ]
        # Logs bucket is well-configured, should have fewer rule-based threats
        assert len(logs_threats) < len(data_threats)

    def test_report_to_dict(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        data = report.to_dict()
        assert "threats" in data
        assert "summary" in data
        assert "total_threats" in data
        assert data["total_threats"] == len(report.threats)

    def test_filter_by_severity(self, simple_s3_graph: InfraGraph) -> None:
        engine = HybridEngine()
        report = engine.analyze(simple_s3_graph)

        critical_only = report.filter_by_severity(Severity.CRITICAL)
        all_threats = report.threats
        assert len(critical_only) <= len(all_threats)
        for t in critical_only:
            assert t.severity >= Severity.CRITICAL


def _by_resource(report: ThreatReport) -> dict[str, list[Threat]]:
    found: dict[str, list[Threat]] = {}
    for threat in report.threats:
        found.setdefault(threat.resource_address, []).append(threat)
    return found


def _template_graph(properties: object) -> InfraGraph:
    """A bucket whose ``Properties`` are ``properties``, beside one that sets nothing."""
    template = {
        "Resources": {
            "Unreadable": {"Type": "AWS::S3::Bucket", "Properties": properties},
            "Empty": {"Type": "AWS::S3::Bucket"},
        }
    }
    return InfraGraph.from_parsed(CloudFormationParser().parse(template))


def _plan_graph(values: object) -> InfraGraph:
    def bucket(name: str, planned: object) -> dict[str, Any]:
        return {
            "address": f"aws_s3_bucket.{name}",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": name,
            "values": planned,
        }

    plan = {
        "planned_values": {
            "root_module": {"resources": [bucket("unreadable", values), bucket("empty", {})]}
        },
        "resource_changes": [
            {"address": f"aws_s3_bucket.{name}", "change": {"after_unknown": {}}}
            for name in ("unreadable", "empty")
        ],
    }
    return InfraGraph.from_parsed(TerraformPlanParser().parse(plan))


def _hcl_graph(body: object) -> InfraGraph:
    document = {"resource": [{"aws_s3_bucket": {"unreadable": body, "empty": {}}}]}
    return InfraGraph.from_parsed(TerraformHCLParser().parse(document))


def _rule_ids(threats: list[Threat]) -> list[str]:
    return sorted(threat.rule_id for threat in threats)


def _unreadable(address: str, detail: str) -> NotEvaluable:
    """The entry of ``ThreatReport.not_evaluable`` for a resource that could not be read."""
    return NotEvaluable(
        address, NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE, detail
    )


class TestResourcesThatCouldNotBeRead:
    """A resource whose properties could not be read keeps its findings and gets one more.

    Its properties do not have the shape of properties, so they show neither what the
    resource sets nor what it lacks. The rules are evaluated on it as on a resource that
    sets nothing, which is what a scan always reported for it, and one finding more says
    that it could not be evaluated: nothing that was reported is lost, and what is
    reported is not read as the whole story.
    """

    @pytest.mark.parametrize(
        "properties", ["oops", ["a"], [{"AccessControl": "PublicRead"}], 7, [], "", 0, False]
    )
    def test_a_template_resource_keeps_its_findings_and_gets_the_one_more(
        self, properties: object
    ) -> None:
        report = HybridEngine().analyze(_template_graph(properties))
        by_resource = _by_resource(report)
        empty = _rule_ids(by_resource["Empty"])
        assert {"S3_NO_ENCRYPTION", "S3_NO_LOGGING", "S3_NO_VERSIONING"} <= set(empty)
        # Everything the rules say about a bucket that sets nothing, and the one more
        assert _rule_ids(by_resource["Unreadable"]) == sorted([*empty, NOT_EVALUABLE_RULE_ID])
        (finding,) = [threat for threat in by_resource["Unreadable"] if threat.rule_id not in empty]
        assert finding.rule_id == NOT_EVALUABLE_RULE_ID == "RESOURCE_NOT_EVALUABLE"
        assert finding.severity is Severity.INFO
        assert finding.source is ThreatSource.RULE
        assert finding.resource_type == "aws_s3_bucket"
        assert finding.resource_address == "Unreadable"
        assert finding.title == "Resource could not be evaluated"
        assert finding.description == (
            "The properties of Unreadable could not be read (Properties is not a mapping). "
            "The rules were evaluated on it as on a resource that sets nothing, so the other "
            "findings on it, and their absence, say nothing about what it sets."
        )
        assert finding.mitigation.startswith("Correct the input")
        assert finding.metadata == {
            "reason": "malformed_input",
            "detail": "Properties is not a mapping",
        }
        assert finding.confidence == 1.0
        assert report.not_evaluable == [_unreadable("Unreadable", "Properties is not a mapping")]
        assert report.incomplete

    @pytest.mark.parametrize("properties", [[], "", 0, False, ["a"], "oops"])
    def test_a_severity_filter_does_not_empty_the_result(self, properties: object) -> None:
        # What a gate with --min-severity sees: the findings such a resource always
        # had, of which one is high. A scan that failed on it still fails
        report = HybridEngine().analyze(_template_graph(properties))
        kept = [
            threat
            for threat in report.filter_by_severity(Severity.LOW)
            if threat.resource_address == "Unreadable"
        ]
        assert "S3_NO_ENCRYPTION" in _rule_ids(kept)
        assert any(threat.severity is Severity.HIGH for threat in kept)
        assert NOT_EVALUABLE_RULE_ID not in _rule_ids(kept)
        # The filter does not take the resource off the list of what was not evaluated
        report.threats = report.filter_by_severity(Severity.LOW)
        assert report.not_evaluable == [_unreadable("Unreadable", "Properties is not a mapping")]
        assert report.incomplete

    @pytest.mark.parametrize(
        ("graph", "detail"),
        [
            (lambda: _plan_graph(["oops"]), "the planned values are not an object"),
            (lambda: _plan_graph("oops"), "the planned values are not an object"),
            (lambda: _plan_graph([]), "the planned values are not an object"),
            (lambda: _hcl_graph(["oops"]), "the body of the resource is not a mapping"),
            (lambda: _hcl_graph(7), "the body of the resource is not a mapping"),
        ],
        ids=["plan_list", "plan_text", "plan_empty_list", "hcl_list", "hcl_number"],
    )
    def test_a_terraform_resource_keeps_its_findings_and_gets_the_one_more(
        self, graph: Callable[[], InfraGraph], detail: str
    ) -> None:
        report = HybridEngine().analyze(graph())
        by_resource = _by_resource(report)
        empty = _rule_ids(by_resource["aws_s3_bucket.empty"])
        assert "S3_NO_ENCRYPTION" in empty
        unreadable = by_resource["aws_s3_bucket.unreadable"]
        assert _rule_ids(unreadable) == sorted([*empty, NOT_EVALUABLE_RULE_ID])
        (finding,) = [threat for threat in unreadable if threat.rule_id == NOT_EVALUABLE_RULE_ID]
        assert finding.severity is Severity.INFO
        assert finding.metadata == {"reason": "malformed_input", "detail": detail}
        assert f"({detail})" in finding.description
        assert report.not_evaluable == [_unreadable("aws_s3_bucket.unreadable", detail)]
        assert report.incomplete

    def test_the_finding_has_a_stable_id_per_resource(self) -> None:
        template = {
            "Resources": {
                "A": {"Type": "AWS::S3::Bucket", "Properties": "oops"},
                "B": {"Type": "AWS::SQS::Queue", "Properties": ["oops"]},
            }
        }
        ids = []
        for _ in range(2):
            graph = InfraGraph.from_parsed(CloudFormationParser().parse(template))
            ids.append([threat.id for threat in HybridEngine().analyze(graph).threats])
        assert ids[0] == ids[1]
        assert len(set(ids[0])) == len(ids[0]) >= 2

    def test_the_finding_is_in_the_report_as_any_other(self) -> None:
        report = HybridEngine().analyze(_template_graph(["oops"]), input_file="template.yml")
        (entry,) = [
            threat
            for threat in report.to_dict()["threats"]
            if threat["resource_address"] == "Unreadable"
            and threat["rule_id"] == "RESOURCE_NOT_EVALUABLE"
        ]
        assert entry["severity"] == "info"
        assert entry["stride_category"] == "information_disclosure"
        assert report.scanned_resources == 2
        assert report.filter_by_severity(Severity.LOW) == [
            threat for threat in report.threats if threat.rule_id != NOT_EVALUABLE_RULE_ID
        ]

    def test_a_graph_without_such_a_resource_has_no_such_finding(self) -> None:
        template = {"Resources": {"Empty": {"Type": "AWS::S3::Bucket"}}}
        graph = InfraGraph.from_parsed(CloudFormationParser().parse(template))
        report = HybridEngine().analyze(graph)
        fired = {threat.rule_id for threat in report.threats}
        assert fired and NOT_EVALUABLE_RULE_ID not in fired
        assert report.not_evaluable == [] and not report.incomplete
        # A report without a gap serializes as it always did
        assert "not_evaluable" not in report.to_dict()

    def test_each_such_resource_is_listed_once_in_the_order_of_its_address(self) -> None:
        template = {
            "Resources": {
                "Zeta": {"Type": "AWS::S3::Bucket", "Properties": "oops"},
                "Fine": {"Type": "AWS::S3::Bucket"},
                "Alpha": {"Type": "AWS::SQS::Queue", "Properties": ["oops"]},
            }
        }
        graph = InfraGraph.from_parsed(CloudFormationParser().parse(template))

        report = HybridEngine().analyze(graph)

        assert report.not_evaluable == [
            _unreadable("Alpha", "Properties is not a mapping"),
            _unreadable("Zeta", "Properties is not a mapping"),
        ]
        # One entry and one finding per resource: the list says which, the finding why
        assert sorted(
            threat.resource_address
            for threat in report.threats
            if threat.rule_id == NOT_EVALUABLE_RULE_ID
        ) == ["Alpha", "Zeta"]

    def test_the_list_is_serialized_with_the_class_of_its_reason(self) -> None:
        report = HybridEngine().analyze(_template_graph(["oops"]))

        assert report.to_dict()["not_evaluable"] == [
            {
                "address": "Unreadable",
                "kind": "resource",
                "reason": "properties_unreadable",
                "reason_class": "input_not_analyzed",
                "detail": "Properties is not a mapping",
            }
        ]

    def test_entries_are_added_once_and_kept_in_the_order_of_the_report(self) -> None:
        """Whoever adds an entry: by address, kind and reason, each once."""
        from threatcode.engine.hybrid import _list_not_evaluable

        role = NotEvaluable("Queue", NotEvaluableKind.ROLE, NotEvaluableReason.POLICY_OPAQUE)
        resource = _unreadable("Queue", "why")
        first = _unreadable("Alpha", "why")
        report = ThreatReport(not_evaluable=[role])

        _list_not_evaluable(report, [resource, first, resource])
        _list_not_evaluable(report, [first])

        # A role of the same address does not stand for the resource
        assert report.not_evaluable == [first, resource, role]

    def test_a_resource_that_is_unknown_for_another_reason_has_no_such_finding(self) -> None:
        # A macro may rewrite the resource: rules are matched on what the template
        # states, as before
        template = {
            "Transform": "MyMacro",
            "Resources": {"Rewritten": {"Type": "AWS::S3::Bucket", "Properties": {}}},
        }
        graph = InfraGraph.from_parsed(CloudFormationParser().parse(template))
        node = graph.get_node("Rewritten")
        assert node is not None and node.unresolved is not None
        fired = {threat.rule_id for threat in HybridEngine().analyze(graph).threats}
        assert "S3_NO_ENCRYPTION" in fired and NOT_EVALUABLE_RULE_ID not in fired

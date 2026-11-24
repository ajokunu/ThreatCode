"""A plan that creates the role still sets aside a grant that works only through a service.

Found by stream SET-ASIDE-OUTPUT: in the plan form of ``service_only_grant`` the
statement under ``aws:CalledViaLast`` was not set aside, because the plan attaches the
inline policy to the role through a computed reference, which marks every statement of
the policy ``assumed``, and ``access_iam.allowed_only_through_a_service`` refused every
assumed statement. What matters is what the mark is about. Where the only doubt is
whether the policy is attached to the role or there at all, setting the statement aside
is sound either way: attached, it allows only what a service does; not attached,
nothing (``access_iam.policy_doubts_only_its_attachment``). Where the doubt is about
what the statement says, a rebuilt document or a value of its condition, effect,
action or resource that is not known, it stays a condition.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    allow,
    bucket,
    role,
    runtime,
    scan,
    template,
)
from tests.test_agentcore.test_access_policy_engine import scan_plan
from threatcode.agentcore.access_iam import (
    allowed_only_through_a_service,
    policy_doubts_only_its_attachment,
)
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import PolicyValue, Unresolved, parse_policy
from threatcode.iam.roles import RolePolicy
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AssumptionKind, PathAssumption, PolicyProvenance

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
SERVICE = "bedrock-agentcore.amazonaws.com"
DOCUMENT = "data.aws_iam_policy_document.research_harness"
HARNESS_ROLE = "aws_iam_role.research_harness"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def load(name: str, file: str) -> dict[str, Any]:
    found: dict[str, Any] = json.loads((FIXTURES / name / file).read_text(encoding="utf-8"))
    return found


def data_reads(report: ThreatReport) -> list[tuple[str, str]]:
    return sorted(
        (threat.rule_id, threat.metadata["certainty"])
        for threat in report.threats
        if threat.metadata.get("capability") == "data.read"
    )


def listed(report: ThreatReport) -> list[tuple[str, int, str]]:
    return [
        (aside.policy, aside.statement_index, aside.text)
        for radius in report.agent_blast_radius
        for aside in radius.set_aside
    ]


class TestThePlanOfTheFixture:
    def test_the_statement_is_set_aside_as_in_the_templates(self, engine: HybridEngine) -> None:
        report = scan_plan(engine, load("service_only_grant", "plan.json"))

        assert data_reads(report) == []
        ((policy, index, text),) = listed(report)
        assert (policy, index) == ("aws_iam_role_policy.courier#policy", 0)
        # The assumption is kept: the block says the policy is taken to be attached
        assert "The policy is taken to be attached to the role" in text
        assert "aws_iam_role.courier" in text

    @pytest.mark.parametrize("form", ["template.json", "template.yml"])
    def test_a_template_attaches_it_for_certain_and_says_nothing_more(
        self, engine: HybridEngine, form: str
    ) -> None:
        from tests.test_agentcore import test_normalize_support as support

        report = engine.analyze(support.graph("service_only_grant", form), input_file=form)

        assert data_reads(report) == []
        ((_, index, text),) = listed(report)
        assert index == 0
        assert "taken to be attached" not in text


def harness_plan(condition_known: bool) -> dict[str, Any]:
    """The plan of ``harness``, its harness role allowed s3:GetObject only through a service.

    The role's policy is rebuilt from an ``aws_iam_policy_document`` data source (a
    recovered document); with ``condition_known`` False the value of the condition is
    known only after apply as well.
    """
    plan = copy.deepcopy(load("harness", "plan.json"))
    values: list[Any] = [SERVICE] if condition_known else [None]
    statement = {
        "actions": ["s3:GetObject"],
        "condition": [{"test": "StringEquals", "variable": "aws:CalledViaLast", "values": values}],
        "effect": None,
        "not_actions": None,
        "not_principals": [],
        "not_resources": None,
        "principals": [],
        "resources": ["*"],
        "sid": "ReadThroughAgentCore",
    }
    unknown = {
        "actions": [False],
        "condition": [{"values": [not condition_known]}],
        "not_principals": [],
        "principals": [],
        "resources": [False],
    }
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] == DOCUMENT:
            resource["values"]["statement"] = [statement]
    for change in plan["resource_changes"]:
        if change["address"] == DOCUMENT:
            change["change"]["after"]["statement"] = [statement]
            change["change"]["after_unknown"]["statement"] = [unknown]
            change["change"]["after_sensitive"]["statement"] = [
                {**unknown, "condition": [{}], "resources": [False]}
            ]
    value: dict[str, Any] = (
        {"constant_value": [SERVICE]}
        if condition_known
        else {"references": ["aws_secretsmanager_secret.research.arn"]}
    )
    for resource in plan["configuration"]["root_module"]["resources"]:
        if resource["address"] == DOCUMENT:
            resource["expressions"]["statement"] = [
                {
                    "actions": {"constant_value": ["s3:GetObject"]},
                    "resources": {"constant_value": ["*"]},
                    "sid": {"constant_value": "ReadThroughAgentCore"},
                    "condition": [
                        {
                            "test": {"constant_value": "StringEquals"},
                            "variable": {"constant_value": "aws:CalledViaLast"},
                            "values": value,
                        }
                    ],
                }
            ]
    return plan


def harness_role_finding(report: ThreatReport) -> tuple[str, set[str]]:
    (found,) = [
        threat
        for threat in report.threats
        if threat.metadata.get("capability") == "data.read"
        and threat.resource_address == HARNESS_ROLE
    ]
    kinds = {entry["kind"] for entry in found.metadata.get("assumptions", [])}
    kinds |= {
        entry["kind"]
        for evidence in found.metadata["evidence"]
        for entry in evidence.get("assumptions", [])
    }
    return found.metadata["certainty"], kinds


class TestADoubtAboutWhatTheStatementSaysStays:
    @pytest.mark.parametrize("known", [True, False])
    def test_a_recovered_document_stays_a_condition(
        self, engine: HybridEngine, known: bool
    ) -> None:
        report = scan_plan(engine, harness_plan(condition_known=known))

        certainty, kinds = harness_role_finding(report)
        assert certainty == "conditional"
        assert {"recovered_document", "condition"} <= kinds
        assert listed(report) == []

    def test_a_condition_of_the_template_that_may_drop_the_clause_stays(
        self, engine: HybridEngine
    ) -> None:
        """Review P2's input: Fn::If between the clause and no condition at all."""
        clause = {"StringEquals": {"aws:CalledViaLast": SERVICE}}
        condition = {"Fn::If": ["C", clause, {"Ref": "AWS::NoValue"}]}
        data = template(
            Data=bucket("agent-data"),
            Role=role(allow("s3:GetObject", "*", Condition=condition)),
            Agent=runtime("Role"),
        )
        data["Conditions"] = {"C": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}

        report = scan(engine, data)

        assert listed(report) == []


def _policy(*assumptions: PathAssumption, **more: Any) -> RolePolicy:
    document = parse_policy(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
        },
        source="P",
    )
    return RolePolicy("P", PolicyProvenance.RENDERED, document, assumptions=assumptions, **more)


class TestWhichKindsAreAboutTheAttachment:
    BINDING = PathAssumption(AssumptionKind.COMPUTED_READ, "node:aws_iam_role.r#name", "t")

    @pytest.mark.parametrize(
        "kind",
        [
            AssumptionKind.COMPUTED_READ,
            AssumptionKind.CONDITIONAL_REFERENCE,
            AssumptionKind.REFERENCE_VALUE,
        ],
    )
    def test_a_binding_kind_alone_is(self, kind: AssumptionKind) -> None:
        assert policy_doubts_only_its_attachment(_policy(PathAssumption(kind, "s", "t")))

    @pytest.mark.parametrize(
        "kind",
        [
            kind
            for kind in AssumptionKind
            if kind
            not in {
                AssumptionKind.COMPUTED_READ,
                AssumptionKind.CONDITIONAL_REFERENCE,
                AssumptionKind.REFERENCE_VALUE,
            }
        ],
    )
    def test_any_other_kind_beside_it_is_not(self, kind: AssumptionKind) -> None:
        other = PathAssumption(kind, "s", "t")
        assert not policy_doubts_only_its_attachment(_policy(self.BINDING, other))

    def test_nothing_to_doubt_is_no_doubt_about_the_attachment(self) -> None:
        assert not policy_doubts_only_its_attachment(_policy())

    def test_a_condition_inside_the_document_is_about_what_it_says(self) -> None:
        assert not policy_doubts_only_its_attachment(_policy(self.BINDING, too_many_ways=True))
        way = _policy().document
        assert not policy_doubts_only_its_attachment(_policy(self.BINDING, alternatives=(way,)))


class TestAMarkedStatementIsReadOnlyWhenItSaysAllInText:
    """``attached_only`` lets a marked statement be read only where it states every value."""

    def statement(self, resource: object) -> Any:
        document = parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": resource,
                        "Condition": {"StringEquals": {"aws:CalledViaLast": SERVICE}},
                    }
                ],
            },
            source="P",
        )
        return dataclasses.replace(document.statements[0], assumed=True)

    def test_a_marked_statement_is_read_with_attached_only(self) -> None:
        marked = self.statement("*")

        assert allowed_only_through_a_service(marked) is None
        assert allowed_only_through_a_service(marked, attached_only=True) == SERVICE

    def test_a_value_it_does_not_state_keeps_it_a_condition(self) -> None:
        unknown = PolicyValue((Unresolved("node:aws_s3_bucket.reports#arn"),))
        marked = dataclasses.replace(self.statement("*"), resources=(unknown,))

        assert allowed_only_through_a_service(marked, attached_only=True) is None

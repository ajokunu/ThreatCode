"""A grant that works only when a service makes the call gives the agent's own calls nothing.

Statement 8 of ``BedrockAgentCoreFullAccess`` allows ``s3:GetObject`` under
``StringEquals aws:CalledViaLast = bedrock-agentcore.amazonaws.com``. The IAM User Guide
says that ``aws:CalledVia``, ``aws:CalledViaFirst`` and ``aws:CalledViaLast`` are absent
when the principal makes the call directly (fact
``aws.iam.called-via-absent-on-direct-calls``), and a positive string operator is false
for an absent key. Such an Allow is set aside for the role's own reach
(``access_iam.allowed_only_through_a_service``): no finding rests on it, and another
statement that gives the same reach is cited instead. Every other form stays a
condition.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.test_access_findings import (
    CATALOG,
    allow,
    bucket,
    deny,
    role,
    roles_of,
    runtime,
    scan,
    template,
)
from threatcode.agentcore import access, capabilities, facts
from threatcode.agentcore.access_iam import AllowSetAside, allowed_only_through_a_service
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam.policy import parse_policy
from threatcode.models.report import ThreatReport

GET = "s3:GetObject"
EVERY_BUCKET = "arn:aws:s3:::*"
SERVICE = "bedrock-agentcore.amazonaws.com"
KEYS = ("aws:CalledVia", "aws:CalledViaFirst", "aws:CalledViaLast")
# What the service reference lists for GetObject beside it, granted where a test needs a
# definite read (``capabilities.FURTHER_ACTIONS``)
FURTHER = allow([item.further for item in capabilities.second_permissions(GET)], "*")


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def through(operator: str, key: str = "aws:CalledViaLast", value: object = SERVICE) -> Any:
    return {operator: {key: value}}


def stack(*statements: dict[str, Any]) -> dict[str, Any]:
    data = template(Data=bucket("agent-data"), Role=role(*statements), Agent=runtime("Role"))
    data["Parameters"] = {"Service": {"Type": "String"}}
    return data


def data_read(report: ThreatReport) -> list[Any]:
    return [
        threat
        for threat in report.threats
        if threat.metadata.get("capability") == "data.read"
        and (threat.path is not None or threat.rule_id.startswith("AGENTCORE_UNSCOPED"))
    ]


def reached(report: ThreatReport) -> set[tuple[str, str]]:
    (radius,) = report.agent_blast_radius
    return {
        (row.target, row.certainty.value) for row in radius.reach if row.capability == "data.read"
    }


class TestTheShape:
    @pytest.mark.parametrize("key", KEYS)
    @pytest.mark.parametrize(
        "operator",
        [
            "StringEquals",
            "StringLike",
            "StringEqualsIgnoreCase",
            "ForAnyValue:StringEquals",
            "ForAnyValue:StringLike",
            "ForAnyValue:StringEqualsIgnoreCase",
        ],
    )
    def test_gives_a_direct_call_nothing(
        self, engine: HybridEngine, operator: str, key: str
    ) -> None:
        report = scan(engine, stack(allow(GET, EVERY_BUCKET, Condition=through(operator, key))))

        assert data_read(report) == []
        assert reached(report) == set()

    def test_a_second_condition_key_beside_it_changes_nothing(self, engine: HybridEngine) -> None:
        # The clauses of a Condition must all hold, and this one cannot
        condition = {
            "StringEquals": {"aws:CalledViaLast": SERVICE, "s3:ResourceAccount": "123456789012"}
        }
        report = scan(engine, stack(allow(GET, EVERY_BUCKET, Condition=condition)))

        assert data_read(report) == []

    @pytest.mark.parametrize(
        "condition",
        [
            through("StringEqualsIfExists"),
            through("StringNotEquals"),
            through("StringNotLike"),
            through("ForAllValues:StringEquals", "aws:CalledVia"),
            through("Null", value="false"),
            through("StringEquals", value={"Ref": "Service"}),
            through("StringEquals", "aws:ViaAWSService", "true"),
            through("StringLike", value="*"),
            through("StringEquals", value="example.com"),
        ],
        ids=[
            "if-exists",
            "not-equals",
            "not-like",
            "for-all-values",
            "null",
            "parameter",
            "other",
            "wildcard",
            "no-service",
        ],
    )
    def test_every_other_form_stays_a_condition(
        self, engine: HybridEngine, condition: dict[str, Any]
    ) -> None:
        report = scan(engine, stack(allow(GET, EVERY_BUCKET, Condition=condition)))

        (finding,) = [t for t in data_read(report) if t.rule_id.startswith("AGENTCORE_UNSCOPED")]
        assert finding.metadata["certainty"] == "conditional"

    def test_a_deny_with_the_condition_is_not_touched(self, engine: HybridEngine) -> None:
        report = scan(
            engine,
            stack(
                allow(GET, EVERY_BUCKET),
                deny(GET, EVERY_BUCKET, Condition=through("StringEquals")),
            ),
        )

        (finding,) = [t for t in data_read(report) if t.rule_id.startswith("AGENTCORE_UNSCOPED")]
        assert finding.metadata["certainty"] == "conditional"


class TestAnotherStatement:
    def test_that_gives_the_same_reach_is_cited_by_its_position(self, engine: HybridEngine) -> None:
        report = scan(
            engine,
            stack(
                allow(GET, EVERY_BUCKET, Condition=through("StringEquals")),
                allow("s3:ListBucket", EVERY_BUCKET),
                allow(GET, EVERY_BUCKET),
                FURTHER,
            ),
        )

        (finding,) = [t for t in data_read(report) if t.rule_id.startswith("AGENTCORE_UNSCOPED")]
        assert finding.metadata["certainty"] == "definite"
        evidence = finding.metadata["evidence"]
        assert [entry["statement_index"] for entry in evidence if entry["action"] == GET] == [2]

    def test_a_scoped_grant_after_it_names_its_own_position(self, engine: HybridEngine) -> None:
        report = scan(
            engine,
            stack(
                allow(GET, EVERY_BUCKET, Condition=through("StringEquals")),
                allow(GET, {"Fn::Sub": "${Data.Arn}/*"}),
                FURTHER,
            ),
        )

        assert reached(report) == {("Data", "definite")}
        assert data_read(report) == []

    def path_evidence(self, report: ThreatReport) -> set[tuple[str, int]]:
        return {
            (threat.path.entry, evidence.statement_index)
            for threat in report.threats
            if threat.path is not None and threat.path.capability == "data.read"
            for hop in threat.path.hops
            for evidence in hop.evidence
            if evidence.action == GET
        }

    def test_a_path_cites_the_position_the_input_gave_the_statement(
        self, engine: HybridEngine
    ) -> None:
        # No pattern of the role names a node: the question sees the role as it is
        report = scan(
            engine,
            stack(
                allow(GET, EVERY_BUCKET, Condition=through("StringEquals")),
                allow("s3:ListBucket", EVERY_BUCKET),
                allow(GET, EVERY_BUCKET),
            ),
        )

        assert self.path_evidence(report) == {("Agent", 2)}

    def test_a_path_on_a_pattern_that_names_a_node_does_too(self, engine: HybridEngine) -> None:
        # A shared role, so a grant on one bucket is a finding; the pattern names the node
        data = stack(
            allow(GET, EVERY_BUCKET, Condition=through("StringEquals")),
            allow(GET, {"Fn::Sub": "${Data.Arn}/*"}),
        )
        data["Resources"]["Second"] = runtime("Role")
        report = scan(engine, data)

        assert self.path_evidence(report) == {("Agent", 1), ("Second", 1)}


class TestWhatIsSetAside:
    def test_the_analysis_names_each_statement_by_its_position(self) -> None:
        graph, roles = roles_of(
            stack(
                allow("s3:ListBucket", EVERY_BUCKET, Sid="List"),
                allow(GET, EVERY_BUCKET, Sid="ThroughAgentCore", Condition=through("StringEquals")),
            )
        )

        (aside,) = access.analyze(graph, roles, CATALOG).set_aside
        assert (aside.role, aside.statement_index, aside.sid, aside.service) == (
            "Role",
            1,
            "ThroughAgentCore",
            SERVICE,
        )
        assert "only when bedrock-agentcore.amazonaws.com makes the call" in aside.text

    @pytest.mark.parametrize("form", sorted(support.FORMS))
    @pytest.mark.parametrize(
        "name", [name for name in support.NAMES if name != "service_only_grant"]
    )
    def test_no_fixture_but_the_one_made_for_it_has_such_a_statement(
        self, name: str, form: str
    ) -> None:
        graph = support.graph(name, support.FORMS[form])

        assert access.analyze(graph, graph.roles, CATALOG).set_aside == ()


class TestTheReading:
    def statement(self, condition: dict[str, Any], effect: str = "Allow") -> Any:
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": effect, "Action": GET, "Resource": "*", "Condition": condition}
            ],
        }
        return parse_policy(document, source="P").statements[0]

    def test_names_the_service(self) -> None:
        found = allowed_only_through_a_service(self.statement(through("StringEquals")))

        assert found == SERVICE
        assert SERVICE in AllowSetAside("Role", "P", 0, SERVICE).text

    def test_a_deny_is_no_allow(self) -> None:
        assert (
            allowed_only_through_a_service(self.statement(through("StringEquals"), "Deny")) is None
        )

    def test_a_condition_the_input_does_not_state_in_full_is_not_read(self) -> None:
        """Part of the block may be what the reader cannot list: only a stated one is read.

        Review P2 found the guard alive under no test: on the inputs it tried, the reach
        was already unknown. The reading is held to its shape directly here.
        """
        stated = self.statement(through("StringEquals"))
        assert allowed_only_through_a_service(stated) == SERVICE

        unstated = dataclasses.replace(stated, condition_unresolved=True)
        assert allowed_only_through_a_service(unstated) is None

    def test_the_fact_is_recorded_and_verified(self) -> None:
        registry = facts.load_facts()

        assert registry.is_verified("aws.iam.called-via-absent-on-direct-calls")

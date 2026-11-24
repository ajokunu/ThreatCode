"""The grants that only a service can use are listed in the blast radius, never counted.

An Allow whose condition requires ``aws:CalledVia``, ``aws:CalledViaFirst`` or
``aws:CalledViaLast`` to name a service principal allows a call only when that service
makes it for the role (``access_iam.allowed_only_through_a_service``); the analysis rests
no finding on it. So that a reader sees the grant was read and why it was not counted,
the block of every entry that acts with the role lists it under
``AgentBlastRadius.set_aside``, with the capabilities it would have given. The list is
no finding: it changes no threat, no count and nothing the exit code rests on.

Everything here runs through the real engine, on the fixture ``service_only_grant`` in
its three forms and on small templates written here.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.test_access_findings import (
    CATALOG,
    allow,
    bucket,
    get_att,
    role,
    runtime,
    scan,
    template,
)
from threatcode.agentcore import access
from threatcode.agentcore.access_iam import Questions
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import AgentBlastRadius, GrantSetAside, ThreatReport

GET = "s3:GetObject"
SERVICE = "bedrock-agentcore.amazonaws.com"
THROUGH = {"StringEquals": {"aws:CalledViaLast": SERVICE}}
FIXTURE = "service_only_grant"
TERRAFORM_DEFECT = (
    "access_iam.allowed_only_through_a_service refuses a statement marked Statement.assumed, "
    "and the plan marks the statements of a policy attached by a computed reference so"
)


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def through(actions: str | list[str], resources: object = "*", **more: Any) -> dict[str, Any]:
    """An Allow that only a call the AgentCore service makes for the role can use."""
    return allow(actions, resources, Condition=THROUGH, **more)


def stack(*statements: dict[str, Any]) -> dict[str, Any]:
    return template(Data=bucket("agent-data"), Role=role(*statements), Agent=runtime("Role"))


def block(report: ThreatReport, agent: str = "Agent") -> AgentBlastRadius:
    (found,) = [radius for radius in report.agent_blast_radius if radius.agent == agent]
    return found


def listed(radius: AgentBlastRadius) -> list[tuple[str, str, int, tuple[str, ...]]]:
    return [
        (entry.role, entry.policy, entry.statement_index, entry.capabilities)
        for entry in radius.set_aside
    ]


def data_read(report: ThreatReport) -> list[Any]:
    return [threat for threat in report.threats if threat.metadata.get("capability") == "data.read"]


def counted(report: ThreatReport) -> tuple[Any, ...]:
    """Everything a count, a summary line or the exit code can rest on."""
    return (
        sorted((threat.rule_id, threat.severity.value, threat.title) for threat in report.threats),
        report.summary,
        report.incomplete,
        [radius.reach for radius in report.agent_blast_radius],
        [radius.aggregated for radius in report.agent_blast_radius],
        [radius.truncated for radius in report.agent_blast_radius],
        [radius.not_evaluable for radius in report.agent_blast_radius],
        report.not_evaluable,
    )


# -- The fixture --------------------------------------------------------------------------------


def _forms() -> list[Any]:
    marks = {"terraform": [pytest.mark.xfail(strict=True, reason=TERRAFORM_DEFECT)]}
    return [pytest.param(form, marks=marks.get(form, []), id=form) for form in support.FORMS]


class TestTheFixture:
    @pytest.mark.parametrize("form", _forms())
    def test_the_block_lists_the_statement_with_the_capability_it_would_give(
        self, form: str
    ) -> None:
        report = support.report(FIXTURE, support.FORMS[form])
        names = support.names_by_address(FIXTURE, form)

        (radius,) = report.agent_blast_radius
        (entry,) = radius.set_aside
        assert names.get(radius.agent) == "courier_runtime"
        assert names.get(entry.role) == "courier_role"
        assert entry.policy.startswith(entry.role) or form == "terraform"
        assert (entry.statement_index, entry.sid, entry.service, entry.capabilities) == (
            0,
            "ReadThroughAgentCore",
            SERVICE,
            ("data.read",),
        )
        assert radius.to_dict()["set_aside"] == [entry.to_dict()]

    @pytest.mark.parametrize("form", _forms())
    def test_no_finding_rests_on_the_statement(self, form: str) -> None:
        report = support.report(FIXTURE, support.FORMS[form])

        assert data_read(report) == []
        assert [threat for threat in report.threats if threat.path is not None] == []

    @pytest.mark.parametrize("form", _forms())
    def test_the_analysis_sets_the_statement_aside(self, form: str) -> None:
        graph = support.graph(FIXTURE, support.FORMS[form])
        analysis = access.analyze(graph, graph.roles, CATALOG)

        assert [entry.statement_index for entry in analysis.set_aside] == [0]

    @pytest.mark.parametrize("form", ["json", "yaml"])
    def test_the_label_is_the_one_the_evidence_of_a_finding_uses(self, form: str) -> None:
        # The role of the fixture as the analysis holds it: a policy of that label holds
        # the statement at that position
        graph = support.graph(FIXTURE, support.FORMS[form])
        report = support.report(FIXTURE, support.FORMS[form])
        (entry,) = report.agent_blast_radius[0].set_aside
        (model,) = [found for found in graph.roles.roles if found.address == entry.role]
        policy = model.policy(entry.policy)

        assert policy is not None
        assert policy.label == entry.policy
        statement = policy.document.statements[entry.statement_index]  # type: ignore[union-attr]
        assert statement.sid == entry.sid


# -- Not a finding ------------------------------------------------------------------------------


class TestNotAFinding:
    def test_the_report_is_the_one_without_the_statement_but_for_the_list(
        self, engine: HybridEngine
    ) -> None:
        kept = allow("ecr:GetAuthorizationToken", "*")
        with_it = scan(engine, stack(kept, through(GET)))
        without = scan(engine, stack(kept))

        assert counted(with_it) == counted(without)
        assert block(with_it).set_aside != ()
        assert block(without).set_aside == ()

    def test_a_block_without_one_serializes_as_it_always_did(self, engine: HybridEngine) -> None:
        report = scan(engine, stack(allow(GET, "*")))

        assert "set_aside" not in block(report).to_dict()

    def test_the_key_is_written_exactly_when_the_list_has_an_entry(
        self, engine: HybridEngine
    ) -> None:
        radius = block(scan(engine, stack(through(GET))))

        assert [entry["statement_index"] for entry in radius.to_dict()["set_aside"]] == [0]


# -- Which statements are listed ----------------------------------------------------------------


class TestWhatIsListed:
    def test_if_exists_stays_a_conditional_finding_and_is_not_listed(
        self, engine: HybridEngine
    ) -> None:
        statement = allow(GET, "*", Condition={"StringEqualsIfExists": THROUGH["StringEquals"]})
        report = scan(engine, stack(statement))

        unscoped = [t for t in data_read(report) if t.rule_id.startswith("AGENTCORE_UNSCOPED")]
        assert [threat.metadata["certainty"] for threat in unscoped] == ["conditional"]
        assert block(report).set_aside == ()

    def test_a_second_statement_is_cited_and_the_first_still_listed(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, stack(through(GET), allow(GET, "*")))

        (finding,) = [t for t in data_read(report) if t.rule_id.startswith("AGENTCORE_UNSCOPED")]
        assert finding.metadata["certainty"] == "definite"
        assert [entry["statement_index"] for entry in finding.metadata["evidence"]] == [1]
        assert [(index, given) for _, _, index, given in listed(block(report))] == [
            (0, ("data.read",))
        ]

    def test_a_statement_that_allows_no_counted_action_is_not_listed(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, stack(through(["s3:ListBucket", "logs:PutLogEvents"])))

        assert block(report).set_aside == ()

    def test_an_action_beside_the_target_counts(self, engine: HybridEngine) -> None:
        # The token the image pull needs is asked on *, beside the repository
        report = scan(engine, stack(through("ecr:GetAuthorizationToken")))

        assert [given for _, _, _, given in listed(block(report))] == [("image.pull",)]

    def test_an_action_that_may_match_counts(self, engine: HybridEngine) -> None:
        # Part of the action is a parameter: it may be any S3 action
        data = stack(through({"Fn::Sub": "s3:${Verb}Object"}))
        data["Parameters"] = {"Verb": {"Type": "String"}}
        report = scan(engine, data)

        assert [given for _, _, _, given in listed(block(report))] == [("data.read", "data.write")]

    def test_not_action_lists_what_it_leaves_allowed(self, engine: HybridEngine) -> None:
        statement = {
            "Effect": "Allow",
            "NotAction": ["s3:*", "dynamodb:*"],
            "Resource": "*",
            "Condition": THROUGH,
        }
        report = scan(engine, stack(statement))

        ((_, _, _, given),) = listed(block(report))
        assert "data.read" not in given
        assert "memory.read" in given

    def test_the_capabilities_are_sorted(self, engine: HybridEngine) -> None:
        report = scan(engine, stack(through(["s3:PutObject", "s3:GetObject"])))

        assert [given for _, _, _, given in listed(block(report))] == [("data.read", "data.write")]


# -- Which blocks list them, and in which order -------------------------------------------------


def _assume(target: str) -> dict[str, Any]:
    return allow("sts:AssumeRole", get_att(target, "Arn"))


def _trusting_role(trusted: str, *statements: dict[str, Any]) -> dict[str, Any]:
    """A role that ``trusted`` can assume, with one inline policy of ``statements``."""
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": get_att(trusted, "Arn")},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            "Policies": [
                {
                    "PolicyName": "access",
                    "PolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
                }
            ],
        },
    }


class TestWhichBlocks:
    def test_two_entries_that_share_the_role_each_list_it(self, engine: HybridEngine) -> None:
        data = template(
            Data=bucket("agent-data"),
            Role=role(through(GET)),
            First=runtime("Role"),
            Second=runtime("Role"),
        )
        report = scan(engine, data)

        for agent in ("First", "Second"):
            assert listed(block(report, agent)) == [
                ("Role", "Role#Policies.0.PolicyDocument", 0, ("data.read",))
            ]

    def test_a_role_gained_through_a_hop_is_listed_under_the_entry_that_gains_it(
        self, engine: HybridEngine
    ) -> None:
        # The gained role sorts before the agent's own: the list follows ``roles``
        data = template(
            Data=bucket("agent-data"),
            Zeta=role(_assume("Alpha"), through("s3:PutObject")),
            Alpha=_trusting_role("Zeta", through(GET)),
            Agent=runtime("Zeta"),
        )
        report = scan(engine, data)
        radius = block(report)

        assert radius.roles == ("Zeta", "Alpha")
        assert [(entry.role, entry.capabilities) for entry in radius.set_aside] == [
            ("Zeta", ("data.write",)),
            ("Alpha", ("data.read",)),
        ]
        assert data_read(report) == []

    def test_within_a_role_the_order_is_by_label_then_position(self, engine: HybridEngine) -> None:
        # The managed policy's label sorts before the inline policy's, which the role
        # holds first
        data = stack(through(GET), allow("s3:ListBucket", "*"), through("s3:PutObject"))
        data["Resources"]["AManaged"] = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {
                "Roles": [{"Ref": "Role"}],
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [through(GET)]},
            },
        }
        report = scan(engine, data)

        found = [(policy, index) for _, policy, index, _ in listed(block(report))]
        assert found == sorted(found)
        assert found[0][0].startswith("AManaged")
        assert [index for policy, index in found if policy.startswith("Role")] == [0, 2]

    def test_the_order_does_not_rest_on_the_order_the_analysis_names_them(
        self, engine: HybridEngine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The role assembly holds the policies by label already; the list is sorted
        # whatever order the statements come in
        named = Questions.set_aside

        def reversed_order(self: Questions, held: Any) -> tuple[Any, ...]:
            return tuple(reversed(named(self, held)))

        monkeypatch.setattr(Questions, "set_aside", reversed_order)
        data = stack(through(GET), allow("s3:ListBucket", "*"), through("s3:PutObject"))
        data["Resources"]["AManaged"] = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {
                "Roles": [{"Ref": "Role"}],
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [through(GET)]},
            },
        }
        report = scan(engine, data)

        found = [(policy, index) for _, policy, index, _ in listed(block(report))]
        assert found == [
            ("AManaged#PolicyDocument", 0),
            ("Role#Policies.0.PolicyDocument", 0),
            ("Role#Policies.0.PolicyDocument", 2),
        ]


# -- The item ----------------------------------------------------------------------------------


class TestTheItem:
    def make(self, **changed: Any) -> GrantSetAside:
        fields: dict[str, Any] = {
            "role": "Role",
            "policy": "Role#Policies.0.PolicyDocument",
            "statement_index": 0,
            "service": SERVICE,
            "capabilities": ("data.read",),
            "text": "Statement 0 allows its actions only when a service makes the call.",
        }
        fields.update(changed)
        return GrantSetAside(**fields)

    @pytest.mark.parametrize(
        "changed",
        [
            {"role": ""},
            {"policy": ""},
            {"service": ""},
            {"text": ""},
            {"statement_index": -1},
            {"capabilities": ()},
            {"capabilities": ("data.write", "data.read")},
            {"capabilities": ("data.read", "data.read")},
        ],
    )
    def test_an_item_that_says_less_than_it_must_cannot_be_made(
        self, changed: dict[str, Any]
    ) -> None:
        with pytest.raises(ValueError):
            self.make(**changed)

    def test_the_json_names_every_field(self) -> None:
        assert self.make(sid="S").to_dict() == {
            "role": "Role",
            "policy": "Role#Policies.0.PolicyDocument",
            "statement_index": 0,
            "sid": "S",
            "service": SERVICE,
            "capabilities": ["data.read"],
            "text": "Statement 0 allows its actions only when a service makes the call.",
        }

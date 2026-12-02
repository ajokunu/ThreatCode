"""Statements that may allow an action nowhere: ``grants`` against the resources of the action.

See "Statements that may allow the action nowhere" in ``threatcode.iam.grants``. A
``NotResource`` element whose patterns cover every ARN the action can take allows the
action on no request; before, every such statement but ``NotResource: "*"`` was listed
as a definite grant, and ``AGENTCORE_ROLE_USER_ID_TOKEN`` fired on it at confidence 1.0.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_iam.builders import allow, certainties, policy, role
from threatcode.cli import cli
from threatcode.iam import Certainty, PolicySet, decide, grants
from threatcode.iam.evaluate import PARTITION_REF, Assumption, Binding, Premises
from threatcode.iam.roles import PARTITION_REFERENCE

DEFINITE, CONDITIONAL, UNKNOWN = Certainty.DEFINITE, Certainty.CONDITIONAL, Certainty.UNKNOWN
TOKEN = "bedrock-agentcore:GetWorkloadAccessTokenForUserId"
GET = "s3:GetObject"
IDENTITY = (
    "arn:aws:bedrock-agentcore:us-east-1:123456789012:"
    "workload-identity-directory/default/workload-identity/agent_a"
)
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def excluding(action: Any, *patterns: str, **extra: Any) -> dict[str, Any]:
    pattern: object = patterns[0] if len(patterns) == 1 else list(patterns)
    return {"Effect": "Allow", "Action": action, "NotResource": pattern, **extra}


def bound(partition: str) -> Premises:
    return Premises(bindings=(Binding(PARTITION_REF, partition),))


def test_the_partition_reference_is_the_one_of_role_assembly() -> None:
    assert PARTITION_REF == PARTITION_REFERENCE


class TestNotResource:
    @pytest.mark.parametrize("pattern", ["arn:*", "arn:*:bedrock-agentcore:*", "arn:*:*"])
    def test_patterns_that_cover_every_partition_are_no_grant(self, pattern: str) -> None:
        subject = role(excluding(TOKEN, pattern))
        assert grants(subject, TOKEN) == ()
        assert grants(subject, TOKEN, premises=bound("aws")) == ()

    def test_a_whole_service_in_the_partition_of_the_deployment_is_no_grant(self) -> None:
        subject = role(excluding(TOKEN, "arn:aws:bedrock-agentcore:*"))
        assert grants(subject, TOKEN, premises=bound("aws")) == ()
        # In another partition the pattern leaves every resource out
        assert certainties(grants(subject, TOKEN, premises=bound("aws-cn"))) == [DEFINITE]
        # Where the partition is not known it may be either
        (open_one,) = grants(subject, TOKEN)
        assert open_one.certainty is UNKNOWN
        assert "partition of the deployment" in open_one.scope_doubt

    def test_an_assumed_partition_raises_only_what_it_settles(self) -> None:
        assumed = Premises(assumptions=(Assumption(PARTITION_REF, "aws-cn"),))
        (raised,) = grants(
            role(excluding(TOKEN, "arn:aws:bedrock-agentcore:*")), TOKEN, premises=assumed
        )
        assert raised.certainty is CONDITIONAL
        assert raised.assumptions == assumed.assumptions
        # An assumption never removes a grant: under "aws" it would, so it stays unknown
        assumed = Premises(assumptions=(Assumption(PARTITION_REF, "aws"),))
        (kept,) = grants(
            role(excluding(TOKEN, "arn:aws:bedrock-agentcore:*")), TOKEN, premises=assumed
        )
        assert kept.certainty is UNKNOWN

    def test_one_resource_left_out_is_a_definite_grant(self) -> None:
        subject = role(excluding(GET, "arn:aws:s3:::secret/*"))
        (found,) = grants(subject, GET)
        assert found.certainty is DEFINITE and found.scope_doubt == ""

    def test_the_second_invented_name_is_tried(self) -> None:
        # The first name begins with "t", the second does not
        (found,) = grants(role(excluding(GET, "arn:*:s3:::t*", "arn:*:s3:*:*:accesspoint/*")), GET)
        assert found.certainty is DEFINITE

    def test_the_listed_types_of_a_service_are_not_all_of_it(self) -> None:
        # Every object, and not the ARNs of S3 access points
        (found,) = grants(role(excluding(GET, "arn:aws:s3:::*")), GET, premises=bound("aws"))
        assert found.certainty is UNKNOWN and found.scope_doubt
        assert grants(role(excluding(GET, "arn:aws:s3:*")), GET, premises=bound("aws")) == ()

    def test_beside_a_plain_allow_only_the_plain_one_is_a_grant(self) -> None:
        subject = role(excluding(GET, "arn:*:s3:*"), allow(GET, "arn:aws:s3:::oracle-data/*"))
        (found,) = grants(subject, GET)
        assert found.certainty is DEFINITE and found.statement.index == 1
        assert decide(subject, GET, "arn:aws:s3:::oracle-data/x").must

    @pytest.mark.parametrize("action", ["s3:ListAllMyBuckets", "ec2:RunInstances", "s3:NoSuch"])
    def test_an_action_without_formats_is_read_as_star_or_an_arn_of_its_service(
        self, action: str
    ) -> None:
        # Neither reading of the request is covered: a definite grant
        (found,) = grants(role(excluding("*", "arn:aws:s3:::x")), action, premises=bound("aws"))
        assert found.certainty is DEFINITE and found.scope_doubt == ""
        service = action.split(":")[0]
        for pattern in (f"arn:aws:{service}:*", "?", "*?*"):
            (found,) = grants(role(excluding("*", pattern)), action, premises=bound("aws"))
            assert found.certainty is UNKNOWN, pattern
            assert "the NotResource patterns may cover what it is asked for" in found.scope_doubt
        # A plain statement for the same action is left as it is
        assert certainties(grants(role(allow("*", "arn:aws:s3:::x")), action)) == [DEFINITE]

    def test_a_condition_or_a_deny_still_caps(self) -> None:
        conditional = excluding(GET, "arn:aws:s3:::secret/*", Condition={"Bool": {"aws:x": "true"}})
        assert certainties(grants(role(conditional), GET)) == [CONDITIONAL]
        denied = role(
            excluding(GET, "arn:aws:s3:::secret/*"),
            {"Effect": "Deny", "Action": GET, "Resource": "*"},
        )
        assert grants(denied, GET) == ()

    def test_the_answer_for_one_scope_is_worked_out_once(self) -> None:
        from threatcode.iam.match import StepBudget

        def spent(count: int) -> int:
            budget = StepBudget()
            statements = [excluding(TOKEN, "arn:aws:bedrock-agentcore:*")] * count
            grants(PolicySet(identity=(policy(*statements),)), TOKEN, budget=budget)
            return 1_000_000 - budget.remaining

        assert spent(200) - spent(100) < 100 * 40


class TestResourceInAnotherPartition:
    def test_it_is_no_grant_where_the_partition_is_known(self) -> None:
        subject = role(allow(GET, "arn:aws-cn:s3:::*"))
        assert grants(subject, GET, premises=bound("aws")) == ()
        assert certainties(grants(subject, GET, premises=bound("aws-cn"))) == [DEFINITE]
        # Not known: the pattern may be in it
        assert certainties(grants(subject, GET)) == [DEFINITE]

    def test_one_pattern_in_the_partition_keeps_the_statement(self) -> None:
        subject = role(allow(GET, ["arn:aws-cn:s3:::*", "arn:aws:s3:::a/*"]))
        assert certainties(grants(subject, GET, premises=bound("aws"))) == [DEFINITE]

    def test_resources_of_another_type_are_not_looked_at(self) -> None:
        # The reference is not known to list every type: a command is reported to be
        # accepted on the ARN of a harness, which it does not list
        command = "bedrock-agentcore:InvokeAgentRuntimeCommand"
        harness = "arn:aws:bedrock-agentcore:us-east-1:123456789012:harness/h"
        assert certainties(grants(role(allow(command, harness)), command)) == [DEFINITE]
        assert certainties(grants(role(allow(TOKEN, "arn:aws:s3:::*")), TOKEN)) == [DEFINITE]


class TestTheUserIdTokenRuleEndToEnd:
    """``AGENTCORE_ROLE_USER_ID_TOKEN`` through ``threatcode scan``, as the review found it."""

    def scan(self, tmp_path: Path, scope: dict[str, object]) -> list[tuple[str, float]]:
        source = FIXTURES / "agentcore" / "permissions_boundary" / "template.json"
        template = json.loads(source.read_text(encoding="utf-8"))
        role_address = "AgentRoleF4A42D6B"
        resources = template["Resources"]
        attached = [
            entry
            for entry in resources.values()
            if entry["Type"] == "AWS::IAM::Policy"
            and {"Ref": role_address} in entry["Properties"].get("Roles", [])
        ]
        assert attached, "the fixture attaches a policy to the agent role"
        statements = attached[0]["Properties"]["PolicyDocument"]["Statement"]
        statements.append({"Effect": "Allow", "Action": TOKEN, **scope})
        # Without the boundary, so that the identity policy alone decides
        resources[role_address]["Properties"].pop("PermissionsBoundary", None)
        path = tmp_path / "template.json"
        path.write_text(json.dumps(template), encoding="utf-8")
        report = tmp_path / "report.json"
        done = CliRunner().invoke(
            cli, ["scan", str(path), "--no-llm", "-o", str(report), "--fail-on", "none"]
        )
        written = json.loads(report.read_text(encoding="utf-8"))
        # Under --fail-on none findings do not gate: 0, and never an input error
        assert done.exit_code == 0, (written["coverage"]["errors"], done.output)
        threats = written["threats"]
        return [
            (threat["rule_id"], threat["confidence"])
            for threat in threats
            if threat["rule_id"] == "AGENTCORE_ROLE_USER_ID_TOKEN"
        ]

    @pytest.mark.parametrize("pattern", ["arn:aws:bedrock-agentcore:*", "arn:*", "*"])
    def test_a_statement_that_allows_it_nowhere_raises_nothing(
        self, tmp_path: Path, pattern: str
    ) -> None:
        assert self.scan(tmp_path, {"NotResource": pattern}) == []

    @pytest.mark.parametrize(
        "scope", [{"NotResource": "arn:aws:s3:::*"}, {"Resource": "*"}], ids=["s3-only", "star"]
    )
    def test_a_statement_that_allows_it_somewhere_raises_it(
        self, tmp_path: Path, scope: dict[str, object]
    ) -> None:
        assert self.scan(tmp_path, scope) == [("AGENTCORE_ROLE_USER_ID_TOKEN", 1.0)]

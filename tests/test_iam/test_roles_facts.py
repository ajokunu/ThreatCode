"""The derived facts of IAM nodes, and the two rules that read them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_iam.test_roles_support import (
    allow,
    cfn_role,
    document,
    graph_of,
    plan_graph,
    resource,
    template_graph,
    trust,
)
from tests.test_ir.test_golden import GOLDEN_INPUTS, REPO_ROOT
from tests.test_parsers.terraform_plans import change, plan, planned
from threatcode.agentcore import model, normalize, tc_facts
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import assembly
from threatcode.iam.roles import ALL_ACTIONS_FACT, OPEN_TRUST_FACT, role_facts
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

UNKNOWN = "unknown"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
SERVICE = "bedrock-agentcore.amazonaws.com"
RUNTIME = "AWS::BedrockAgentCore::Runtime"
CONDITIONS = {"Conditions": {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}}
WILDCARD = "IAM_WILDCARD_ACTION"
OPEN_ROLE = "IAM_OVERPERMISSIVE_ROLE"


def facts(graph: InfraGraph, address: str) -> dict[str, Any]:
    node = graph.get_node(address)
    assert node is not None
    found = node.properties.get("_tc", {})
    assert isinstance(found, dict)
    return found


def fired(graph: InfraGraph) -> set[tuple[str, str]]:
    report = HybridEngine().analyze(graph, input_file="input")
    return {
        (threat.rule_id, threat.resource_address)
        for threat in report.threats
        if threat.rule_id in (WILDCARD, OPEN_ROLE)
    }


def policy_resource(policy: object) -> dict[str, Any]:
    return {"Type": "AWS::IAM::ManagedPolicy", "Properties": {"PolicyDocument": policy}}


ALL_ACTIONS = [
    (document(allow("*")), True),
    (document(allow(["*"])), True),
    (document(allow(["s3:GetObject", "*"])), True),
    (document(allow("s3:GetObject"), allow("*", "arn:aws:s3:::b/*")), True),
    ({"Version": "2012-10-17", "Statement": allow("*")}, True),
    # a condition does not make the statement another one
    (document(allow("*", Condition={"Bool": {"aws:SecureTransport": "true"}})), True),
    (document(allow("s3:*")), False),
    (document(allow(["s3:*", "iam:*"])), False),
    (document({"Effect": "Deny", "Action": "*", "Resource": "*"}), False),
    (document({"Effect": "Allow", "NotAction": "*", "Resource": "*"}), False),
    (document({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}), False),
    # what cannot be read is not known, in either direction
    ({"Ref": "Document"}, UNKNOWN),
    (document(allow({"Ref": "Action"})), UNKNOWN),
    (document(allow(["s3:GetObject", {"Ref": "Action"}])), UNKNOWN),
    ({"Version": "2012-10-17", "Statement": []}, UNKNOWN),
    # a wildcard beside a part that is not known is still a wildcard
    (document(allow(["*", {"Ref": "Action"}])), True),
]


class TestAllActionsFact:
    @pytest.mark.parametrize(("policy", "expected"), ALL_ACTIONS)
    def test_a_policy_resource_says_whether_it_allows_every_action(
        self, policy: object, expected: object
    ) -> None:
        graph = template_graph(
            {"Policy": policy_resource(policy)},
            Parameters={"Document": {"Type": "Json"}, "Action": {"Type": "String"}},
        )

        assert facts(graph, "Policy") == {ALL_ACTIONS_FACT: expected}
        assert ((WILDCARD, "Policy") in fired(graph)) is (expected is True)

    def test_a_statement_under_a_condition_of_the_template_is_still_stated(self) -> None:
        chosen = {"Fn::If": ["Prod", allow("*"), {"Ref": "AWS::NoValue"}]}
        graph = template_graph({"Policy": policy_resource(document(chosen))}, **CONDITIONS)

        assert facts(graph, "Policy") == {ALL_ACTIONS_FACT: True}

    @pytest.mark.parametrize(
        ("cfn_type", "properties"),
        [
            (
                "AWS::IAM::Policy",
                {"PolicyName": "p", "Roles": [], "PolicyDocument": document(allow("*"))},
            ),
            ("AWS::IAM::ManagedPolicy", {"PolicyDocument": document(allow("*"))}),
            (
                "AWS::IAM::RolePolicy",
                {"PolicyName": "p", "RoleName": "r", "PolicyDocument": document(allow("*"))},
            ),
            (
                "AWS::IAM::UserPolicy",
                {"PolicyName": "p", "UserName": "u", "PolicyDocument": document(allow("*"))},
            ),
            (
                "AWS::IAM::GroupPolicy",
                {"PolicyName": "p", "GroupName": "g", "PolicyDocument": document(allow("*"))},
            ),
            (
                "AWS::IAM::User",
                {"Policies": [{"PolicyName": "p", "PolicyDocument": document(allow("*"))}]},
            ),
            (
                "AWS::IAM::Group",
                {"Policies": [{"PolicyName": "p", "PolicyDocument": document(allow("*"))}]},
            ),
            (
                "AWS::IAM::Role",
                {
                    "AssumeRolePolicyDocument": trust(),
                    "Policies": [{"PolicyName": "p", "PolicyDocument": document(allow("*"))}],
                },
            ),
        ],
    )
    def test_every_template_resource_that_holds_an_identity_policy_is_read(
        self, cfn_type: str, properties: dict[str, Any]
    ) -> None:
        graph = template_graph({"Holder": {"Type": cfn_type, "Properties": properties}})

        assert facts(graph, "Holder")[ALL_ACTIONS_FACT] is True
        assert (WILDCARD, "Holder") in fired(graph)

    @pytest.mark.parametrize(
        ("resource_type", "values"),
        [
            ("aws_iam_policy", {"policy": json.dumps(document(allow("*")))}),
            (
                "aws_iam_role_policy",
                {"role": "r", "policy": json.dumps(document(allow("*")), indent=4)},
            ),
            ("aws_iam_user_policy", {"user": "u", "policy": json.dumps(document(allow(["*"])))}),
            ("aws_iam_group_policy", {"group": "g", "policy": json.dumps(document(allow("*")))}),
            (
                "aws_iam_role",
                {
                    "assume_role_policy": json.dumps(trust()),
                    "inline_policy": [{"name": "i", "policy": json.dumps(document(allow("*")))}],
                },
            ),
        ],
    )
    def test_every_plan_resource_that_holds_an_identity_policy_is_read(
        self, resource_type: str, values: dict[str, Any]
    ) -> None:
        address = f"{resource_type}.x"
        graph = plan_graph(
            plan([planned(resource_type, "x", **values)], [], changes=[change(address, {})])
        )

        assert facts(graph, address)[ALL_ACTIONS_FACT] is True
        assert (WILDCARD, address) in fired(graph)

    def test_a_role_without_inline_policies_carries_no_such_fact(self) -> None:
        graph = template_graph({"Role": cfn_role()})

        assert ALL_ACTIONS_FACT not in facts(graph, "Role")

    def test_a_wildcard_in_a_role_policy_resource_is_one_finding_on_that_resource(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Inline": {
                    "Type": "AWS::IAM::RolePolicy",
                    "Properties": {
                        "PolicyName": "p",
                        "RoleName": {"Ref": "Role"},
                        "PolicyDocument": document(allow("*")),
                    },
                },
            }
        )

        assert fired(graph) == {(WILDCARD, "Inline")}
        assert ALL_ACTIONS_FACT not in facts(graph, "Role")

    def test_a_graph_that_does_not_say_its_format_is_read_as_a_plan(self) -> None:
        """Hand-built graphs and other inputs carry Terraform types and properties."""
        graph = graph_of(
            resource(
                "aws_iam_policy",
                "aws_iam_policy.p",
                {"policy": '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'},
            ),
            format_type="",
        )

        assert facts(graph, "aws_iam_policy.p") == {ALL_ACTIONS_FACT: True}

    @pytest.mark.parametrize(
        "stated", [{"grants_all_actions": False}, {"grants_all_actions": "unknown"}, "text", None]
    )
    def test_an_input_cannot_state_the_fact_itself(self, stated: object) -> None:
        template = policy_resource(document(allow("*")))
        template["Properties"]["_tc"] = stated
        graph = template_graph({"Policy": template})

        assert facts(graph, "Policy") == {ALL_ACTIONS_FACT: True}
        assert (WILDCARD, "Policy") in fired(graph)

    def test_a_plan_cannot_state_the_fact_itself(self) -> None:
        values = {"policy": json.dumps(document(allow("*"))), "_tc": {"grants_all_actions": False}}
        graph = plan_graph(
            plan(
                [planned("aws_iam_policy", "p", **values)],
                [],
                changes=[change("aws_iam_policy.p", {})],
            )
        )

        assert facts(graph, "aws_iam_policy.p") == {ALL_ACTIONS_FACT: True}


def role_with_trust(principal: object, **statement: Any) -> dict[str, Any]:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **statement}
        ],
    }
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": policy}}


ORG = {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}
OPEN_TRUST = [
    (role_with_trust("*"), True),
    (role_with_trust({"AWS": "*"}), True),
    (role_with_trust({"AWS": ["*"]}), True),
    (role_with_trust({"AWS": ["arn:aws:iam::123456789012:root", "*"]}), True),
    # a wildcard principal under a condition is not open trust, and not proven closed
    (role_with_trust({"AWS": "*"}, Condition=ORG), UNKNOWN),
    (role_with_trust("*", Condition=ORG), UNKNOWN),
    (role_with_trust({"Service": "lambda.amazonaws.com"}), False),
    (role_with_trust({"AWS": "arn:aws:iam::123456789012:root"}), False),
    (role_with_trust({"AWS": {"Ref": "Principal"}}), UNKNOWN),
    (
        {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {"Ref": "Document"}}},
        UNKNOWN,
    ),
    ({"Type": "AWS::IAM::Role", "Properties": {}}, UNKNOWN),
]


class TestOpenTrustFact:
    @pytest.mark.parametrize(("role", "expected"), OPEN_TRUST)
    def test_a_role_says_whether_anyone_can_assume_it(
        self, role: dict[str, Any], expected: object
    ) -> None:
        graph = template_graph(
            {"Role": role},
            Parameters={"Principal": {"Type": "String"}, "Document": {"Type": "Json"}},
        )

        assert facts(graph, "Role")[OPEN_TRUST_FACT] == expected
        assert ((OPEN_ROLE, "Role") in fired(graph)) is (expected is True)

    @pytest.mark.parametrize(
        ("principal", "expected"),
        [
            ('"*"', True),
            ('{"AWS":"*"}', True),
            ('{"AWS":["*"]}', True),
            ('{"Service":"ec2.amazonaws.com"}', False),
        ],
    )
    def test_a_plan_role_says_it_too_however_the_text_is_written(
        self, principal: str, expected: bool
    ) -> None:
        text = (
            '{\n  "Version": "2012-10-17",\n  "Statement": [{"Effect": "Allow", "Principal": '
            + principal
            + ', "Action": "sts:AssumeRole"}]\n}'
        )
        graph = plan_graph(
            plan(
                [planned("aws_iam_role", "r", name="r", assume_role_policy=text)],
                [],
                changes=[
                    change(
                        "aws_iam_role.r",
                        {"arn": True, "inline_policy": True, "managed_policy_arns": True},
                    )
                ],
            )
        )

        assert facts(graph, "aws_iam_role.r")[OPEN_TRUST_FACT] is expected
        assert ((OPEN_ROLE, "aws_iam_role.r") in fired(graph)) is expected


# The findings of the two rules on the recorded inputs before the rules moved to
# derived facts, and the ones the move adds. Nothing was removed.
BEFORE = {
    (
        "tests/fixtures/realistic/01_aws_ecommerce_platform.json",
        WILDCARD,
        "aws_iam_policy.s3_full_access",
    ),
    (
        "tests/fixtures/realistic/08_aws_ml_training_platform.json",
        WILDCARD,
        "aws_iam_policy.sagemaker_execution",
    ),
    ("tests/fixtures/realistic/10_aws_gaming_backend.json", WILDCARD, "aws_iam_policy.game_server"),
    (
        "tests/fixtures/terraform/multi_service_insecure.plan.json",
        WILDCARD,
        "aws_iam_policy.wildcard_policy",
    ),
    (
        "tests/fixtures/terraform/multi_service_insecure.plan.json",
        OPEN_ROLE,
        "aws_iam_role.overpermissive_role",
    ),
    ("tests/fixtures/terraform/simple_s3.plan.json", WILDCARD, "aws_iam_policy.s3_full"),
}
ADDED = {
    # CloudFormation: the rules matched a Terraform-only key before
    ("tests/fixtures/cloudformation/insecure_stack.yml", WILDCARD, "WildcardPolicy"),
    ("tests/fixtures/cloudformation/insecure_stack.yml", OPEN_ROLE, "OverpermissiveRole"),
    # inline policies of roles, which hold Action "*" on Resource "*"
    ("tests/fixtures/realistic/03_aws_data_pipeline.yaml", WILDCARD, "LambdaProcessorRole"),
    (
        "tests/fixtures/realistic/04_aws_java_microservices.json",
        WILDCARD,
        "aws_iam_role.payment_service_task_role",
    ),
    ("tests/fixtures/realistic/06_aws_serverless_api.yaml", WILDCARD, "AuditLogAdminRole"),
    ("tests/fixtures/realistic/09_aws_healthcare_hipaa.yaml", WILDCARD, "EmergencyAdminRole"),
}


class TestTheRulesOnTheRecordedInputs:
    def test_the_findings_are_the_old_ones_and_an_explicit_list_of_new_ones(self) -> None:
        engine = HybridEngine()
        found = set()
        for relpath in GOLDEN_INPUTS:
            graph = InfraGraph.from_parsed(detect_and_parse(REPO_ROOT / relpath))
            for threat in engine.analyze(graph, input_file=relpath).threats:
                if threat.rule_id in (WILDCARD, OPEN_ROLE):
                    found.add((relpath, threat.rule_id, threat.resource_address))

        assert BEFORE <= found, "a finding of before the migration is gone"
        assert found - BEFORE == ADDED
        assert not BEFORE & ADDED

    def test_the_wildcard_principal_under_an_organization_condition_does_not_fire(self) -> None:
        path = REPO_ROOT / "tests/fixtures/realistic/09_aws_healthcare_hipaa.yaml"
        graph = InfraGraph.from_parsed(detect_and_parse(path))

        assert facts(graph, "EmergencyAdminRole")[OPEN_TRUST_FACT] == UNKNOWN
        assert (OPEN_ROLE, "EmergencyAdminRole") not in fired(graph)

    def test_every_recorded_golden_holds_exactly_these_findings(self) -> None:
        golden = Path(REPO_ROOT) / "tests" / "fixtures" / "golden"
        found = set()
        for relpath in GOLDEN_INPUTS:
            name = relpath.removeprefix("tests/fixtures/").replace("/", "__")
            recorded = json.loads((golden / f"{name}.json").read_text(encoding="utf-8"))
            for threat in recorded["report"]["threats"]:
                if threat.get("rule_id") in (WILDCARD, OPEN_ROLE):
                    found.add((relpath, threat["rule_id"], threat["resource_address"]))

        assert found == BEFORE | ADDED


def runtime(role: object) -> dict[str, Any]:
    return {"Type": RUNTIME, "Properties": {"AgentRuntimeName": "a", "RoleArn": role}}


def arn_of(logical_id: str) -> dict[str, Any]:
    return {"Fn::GetAtt": [logical_id, "Arn"]}


def agent_trust(condition: dict[str, Any] | None = None, service: str = SERVICE) -> dict[str, Any]:
    statement: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"Service": service},
        "Action": "sts:AssumeRole",
    }
    if condition is not None:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def agent_role(trust_policy: object = None, **properties: Any) -> dict[str, Any]:
    document_ = trust_policy if trust_policy is not None else agent_trust()
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {"AssumeRolePolicyDocument": document_, **properties},
    }


def inline(*statements: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"PolicyName": "p", "PolicyDocument": document(*statements)}]


class TestExecutionRoleFacts:
    def one(self, role: dict[str, Any], **sections: Any) -> dict[str, Any]:
        return facts(template_graph({"Role": role}, **sections), "Role")

    def test_a_role_that_has_nothing_to_do_with_agentcore_carries_one_fact_of_them(self) -> None:
        found = self.one(agent_role(agent_trust(service="lambda.amazonaws.com")))

        assert found == {OPEN_TRUST_FACT: False, "is_agentcore_execution_role": False}

    def test_a_role_the_service_may_assume_is_an_execution_role(self) -> None:
        found = self.one(agent_role())

        assert found["is_agentcore_execution_role"] is True
        assert set(assembly.ROLE_FACTS) <= set(found)

    def test_a_role_a_runtime_runs_as_is_one_whatever_its_trust_says(self) -> None:
        graph = template_graph(
            {
                "Role": agent_role(agent_trust(service="lambda.amazonaws.com")),
                "Runtime": runtime(arn_of("Role")),
            },
            kinds={"Runtime": "runtime"},
        )

        assert facts(graph, "Role")["is_agentcore_execution_role"] is True

    def test_a_lambda_function_does_not_make_an_execution_role(self) -> None:
        graph = template_graph(
            {
                "Role": agent_role(agent_trust(service="lambda.amazonaws.com")),
                "Function": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {"Role": arn_of("Role")},
                },
            }
        )

        assert facts(graph, "Role")["is_agentcore_execution_role"] is False

    def test_a_runtime_whose_role_is_not_resolved_leaves_every_other_role_open(self) -> None:
        graph = template_graph(
            {
                "Role": agent_role(agent_trust(service="lambda.amazonaws.com")),
                "Runtime": runtime({"Fn::GetAtt": ["Lookup", "RoleArn"]}),
                "Lookup": {
                    "Type": "Custom::Lookup",
                    "Properties": {"ServiceToken": "arn:aws:lambda:x"},
                },
            },
            kinds={"Runtime": "runtime"},
        )

        assert facts(graph, "Role")["is_agentcore_execution_role"] == UNKNOWN

    def test_a_trust_that_cannot_be_read_leaves_it_open(self) -> None:
        found = self.one(agent_role({"Ref": "Document"}), Parameters={"Document": {"Type": "Json"}})

        assert found["is_agentcore_execution_role"] == UNKNOWN

    @pytest.mark.parametrize(
        ("condition", "expected"),
        [
            ({"StringEquals": {"aws:SourceAccount": "123456789012"}}, True),
            (
                {
                    "ArnLike": {
                        "aws:SourceArn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:*"
                    }
                },
                True,
            ),
            (None, False),
            ({"StringEquals": {"aws:RequestedRegion": "us-east-1"}}, False),
            ({"StringEqualsIfExists": {"aws:SourceAccount": "123456789012"}}, False),
        ],
    )
    def test_whether_the_trust_pins_the_source(
        self, condition: dict[str, Any] | None, expected: bool
    ) -> None:
        assert (
            self.one(agent_role(agent_trust(condition)))["trust_has_source_condition"] is expected
        )

    @pytest.mark.parametrize(
        ("statement", "expected"),
        [
            (allow("bedrock-agentcore:*", "*"), True),
            (allow("*", "*"), True),
            (allow(["s3:GetObject", "bedrock-agentcore:*"], ["*"]), True),
            (allow("bedrock-agentcore:*", "arn:aws:bedrock-agentcore:*:*:*"), True),
            (
                allow(
                    "bedrock-agentcore:*",
                    "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*",
                ),
                False,
            ),
            (allow("bedrock-agentcore:Get*", "*"), False),
            (allow("bedrock-agentcore:*", {"Fn::GetAtt": ["Role", "Arn"]}), False),
            (
                allow(
                    "bedrock-agentcore:*", "*", Condition={"Bool": {"aws:SecureTransport": "true"}}
                ),
                UNKNOWN,
            ),
            (allow("bedrock-agentcore:*", {"Ref": "Scope"}), UNKNOWN),
            (allow({"Ref": "Scope"}, "*"), UNKNOWN),
        ],
    )
    def test_whether_one_statement_gives_every_agentcore_action(
        self, statement: dict[str, Any], expected: object
    ) -> None:
        found = self.one(
            agent_role(Policies=inline(statement)), Parameters={"Scope": {"Type": "String"}}
        )

        assert found["grants_all_agentcore_actions"] == expected

    def test_a_managed_policy_by_arn_is_not_a_statement_the_input_writes(self) -> None:
        found = self.one(agent_role(ManagedPolicyArns=[ADMIN]))

        assert found["grants_all_agentcore_actions"] is False
        assert found["attaches_full_access_policy"] is True
        assert found["allows_user_id_token"] is True

    @pytest.mark.parametrize(
        ("properties", "expected"),
        [
            (
                {"Policies": inline(allow("bedrock-agentcore:GetWorkloadAccessTokenForUserId"))},
                True,
            ),
            ({"Policies": inline(allow("bedrock-agentcore:*"))}, True),
            ({"Policies": inline(allow("bedrock-agentcore:GetWorkloadAccessToken"))}, False),
            ({}, False),
            (
                {
                    "Policies": inline(
                        allow(
                            "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
                            Condition={"Bool": {"aws:SecureTransport": "true"}},
                        )
                    )
                },
                UNKNOWN,
            ),
            ({"ManagedPolicyArns": ["arn:aws:iam::123456789012:policy/team"]}, UNKNOWN),
        ],
    )
    def test_whether_the_role_can_mint_a_token_for_a_user_id(
        self, properties: dict[str, Any], expected: object
    ) -> None:
        assert self.one(agent_role(**properties))["allows_user_id_token"] == expected

    @pytest.mark.parametrize(
        ("arns", "expected"),
        [
            ([ADMIN], True),
            (["arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"], True),
            (["arn:aws:iam::aws:policy/PowerUserAccess"], True),
            (["arn:aws:iam::aws:policy/AWSLambda_ReadOnlyAccess"], False),
            (["arn:aws:iam::123456789012:policy/AdministratorAccess"], False),
            ([], False),
            ([{"Ref": "Scope"}], UNKNOWN),
        ],
    )
    def test_whether_a_full_access_policy_is_attached(
        self, arns: list[object], expected: object
    ) -> None:
        found = self.one(
            agent_role(ManagedPolicyArns=arns), Parameters={"Scope": {"Type": "String"}}
        )

        assert found["attaches_full_access_policy"] == expected

    @pytest.mark.parametrize(
        ("runtimes", "expected"), [(0, False), (1, False), (2, True), (3, True)]
    )
    def test_whether_several_resources_run_as_the_role(self, runtimes: int, expected: bool) -> None:
        resources: dict[str, Any] = {"Role": agent_role()}
        for index in range(runtimes):
            resources[f"Runtime{index}"] = runtime(arn_of("Role"))
        graph = template_graph(
            resources, kinds={name: "runtime" for name in resources if name != "Role"}
        )

        assert facts(graph, "Role")["shared_by_agentcore_resources"] is expected

    def test_one_binding_and_a_runtime_that_is_not_resolved_leave_sharing_open(self) -> None:
        graph = template_graph(
            {
                "Role": agent_role(),
                "RuntimeA": runtime(arn_of("Role")),
                "RuntimeB": runtime({"Fn::GetAtt": ["Lookup", "RoleArn"]}),
                "Lookup": {
                    "Type": "Custom::Lookup",
                    "Properties": {"ServiceToken": "arn:aws:lambda:x"},
                },
            },
            kinds={"RuntimeA": "runtime", "RuntimeB": "runtime"},
        )

        assert facts(graph, "Role")["shared_by_agentcore_resources"] == UNKNOWN

    def test_a_question_over_the_limits_of_the_evaluator_is_unknown_for_that_role_only(
        self,
    ) -> None:
        action = "bedrock-agentcore:GetWorkloadAccessTokenForUserId"
        hostile = inline(
            allow(action, "*a" * 1000 + "b"),
            {"Effect": "Deny", "Action": action, "Resource": "*a" * 900 + "c*"},
        )
        graph = template_graph(
            {
                "Hostile": agent_role(Policies=hostile),
                "Honest": agent_role(Policies=inline(allow(action))),
            }
        )

        assert facts(graph, "Honest")["allows_user_id_token"] is True
        assert facts(graph, "Hostile")["allows_user_id_token"] == UNKNOWN
        # The facts that need no such question are still worked out for the hostile role
        assert facts(graph, "Hostile")["is_agentcore_execution_role"] is True
        assert facts(graph, "Hostile")["trust_has_source_condition"] is False

    def test_role_facts_is_what_the_pass_writes(self) -> None:
        graph = template_graph(
            {"Role": agent_role(Policies=inline(allow("*"))), "Runtime": runtime(arn_of("Role"))},
            kinds={"Runtime": "runtime"},
        )
        role = graph.roles.get("Role")
        assert role is not None

        found = role_facts(role, graph.roles, graph)

        written = facts(graph, "Role")
        assert {name: written[name] for name in found} == found
        assert set(written) - set(found) == {ALL_ACTIONS_FACT}

    def test_every_fact_is_one_the_reserved_key_can_hold(self) -> None:
        graph = template_graph(
            {"Role": agent_role({"Ref": "Document"})}, Parameters={"Document": {"Type": "Json"}}
        )

        stored = normalize.with_facts({}, facts(graph, "Role"))

        assert all(
            value is True or value is False or value == UNKNOWN for value in stored["_tc"].values()
        )


class TestTheTablesOfTheFactTableAndTheTypedModel:
    """Role assembly holds no copy of what the fact table and the typed model say."""

    def test_the_execution_role_properties_are_those_the_fact_table_derives(self) -> None:
        fact = tc_facts.fact("execution_role")
        derived = {}
        for kind in model.EXECUTION_ROLE_KINDS:
            readings = fact.derivation(kind)
            (template,) = readings.of(tc_facts.Dialect.CLOUDFORMATION)
            (planned_,) = readings.of(tc_facts.Dialect.TERRAFORM)
            derived[kind.value] = (template.path, planned_.path)

        assert dict(assembly.EXECUTION_ROLE_PROPERTIES) == derived
        # What the table says today, written out: a change of it changes what binds
        assert derived == {
            "runtime": ("RoleArn", "role_arn"),
            "harness": ("ExecutionRoleArn", "execution_role_arn"),
            "gateway": ("RoleArn", "role_arn"),
            "code_interpreter": ("ExecutionRoleArn", "execution_role_arn"),
            "browser": ("ExecutionRoleArn", "execution_role_arn"),
            "memory": ("MemoryExecutionRoleArn", "memory_execution_role_arn"),
        }

    def test_a_property_the_table_names_is_the_one_that_binds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pass reads the table, so a kind bound through another property follows it."""
        resources = {
            "Role": agent_role(),
            "Agent": {
                "Type": "AWS::BedrockAgentCore::Runtime",
                "Properties": {"AgentRuntimeName": "a", "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]}},
            },
        }
        bound = template_graph(resources).roles.get("Role")
        assert bound is not None and [entry.address for entry in bound.bound] == ["Agent"]

        elsewhere = {**assembly.EXECUTION_ROLE_PROPERTIES, "runtime": ("OtherArn", "other_arn")}
        monkeypatch.setattr(assembly, "EXECUTION_ROLE_PROPERTIES", elsewhere)
        unbound = template_graph(resources).roles.get("Role")
        assert unbound is not None and unbound.bound == ()

    def test_the_role_facts_and_constants_are_those_of_the_typed_model(self) -> None:
        assert assembly.ROLE_FACTS == tuple(model.field_types(model.IamRoleFacts))
        assert assembly.ROLE_FACTS == (
            "is_agentcore_execution_role",
            "trust_has_source_condition",
            "grants_all_agentcore_actions",
            "allows_user_id_token",
            "attaches_full_access_policy",
            "shared_by_agentcore_resources",
        )
        assert assembly.AGENTCORE_SERVICE_PRINCIPAL is model.AGENTCORE_SERVICE_PRINCIPAL
        assert assembly.AGENTCORE_SERVICE_PRINCIPAL == "bedrock-agentcore.amazonaws.com"
        assert (
            frozenset(model.FULL_ACCESS_MANAGED_POLICIES) == assembly.FULL_ACCESS_MANAGED_POLICIES
        )
        assert (model.RESERVED_KEY, model.UNKNOWN, model.KIND_FACT) == (
            normalize.TC_KEY,
            normalize.UNKNOWN,
            normalize.KIND_FACT,
        )

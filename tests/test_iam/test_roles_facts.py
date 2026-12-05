"""The derived facts of IAM nodes, and the two rules that read them."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_normalize_support import stored_facts
from tests.test_iam.test_roles_support import (
    allow,
    cfn_role,
    document,
    graph_of,
    resource,
    template_graph,
    template_parsed,
    trust,
)
from threatcode.agentcore import model, normalize, tc_facts
from threatcode.agentcore.access_scope import AccessScope
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import assembly
from threatcode.iam.roles import (
    deployment_partition,
    role_facts,
)
from threatcode.ir.graph import InfraGraph
from threatcode.values import is_unknown

UNKNOWN = "unknown"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
FULL_ACCESS_PATH = ":iam::aws:policy/BedrockAgentCoreFullAccess"
SOURCE_ARN_OF_THE_STACK = "arn:aws:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:*"
SERVICE = "bedrock-agentcore.amazonaws.com"
RUNTIME = "AWS::BedrockAgentCore::Runtime"
CONDITIONS = {"Conditions": {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}}


def facts(graph: AccessScope, address: str) -> dict[str, Any]:
    """The facts a node carries, with a fact that is not known read as ``UNKNOWN``."""
    node = graph.get_node(address)
    assert node is not None
    return stored_facts(node.properties) or {}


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
    (document({"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}), False),
    # every action but every action is no action
    (document({"Effect": "Allow", "NotAction": "*", "Resource": "*"}), False),
    (document({"Effect": "Allow", "NotAction": ["iam:*", "*"], "Resource": "*"}), False),
    # every action but some is neither the wildcard the rule reports nor its absence
    (document({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}), UNKNOWN),
    (document({"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"}), UNKNOWN),
    (document({"Effect": "Allow", "NotAction": "none:None", "Resource": "*"}), UNKNOWN),
    (document({"Effect": "Allow", "NotAction": {"Ref": "Action"}, "Resource": "*"}), UNKNOWN),
    # ... and a wildcard beside it is still one
    (document({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, allow("*")), True),
    # what cannot be read is not known, in either direction
    ({"Ref": "Document"}, UNKNOWN),
    (document(allow({"Ref": "Action"})), UNKNOWN),
    (document(allow(["s3:GetObject", {"Ref": "Action"}])), UNKNOWN),
    ({"Version": "2012-10-17", "Statement": []}, UNKNOWN),
    # a wildcard beside a part that is not known is still a wildcard
    (document(allow(["*", {"Ref": "Action"}])), True),
]


READS = document(allow("s3:GetObject"))
READS_JSON = json.dumps(READS)


class TestAnInputCannotStateTheFactsOfThePass:
    """``_tc`` is where the scanner writes what it derived; nothing an input puts there counts."""

    def test_a_reserved_key_that_holds_no_facts_is_left_alone(self) -> None:
        """The pass writes nothing on such a node and does not raise. The view of a graph
        node is a new mapping on each call (the review of port step 9, finding 1), so it
        is compared by value."""
        properties = {"_tc": "text", "name": "p"}
        graph = graph_of(resource("aws_iam_instance_profile", "Profile", properties))

        node = graph.get_node("Profile")
        assert node is not None and node.properties == {"_tc": "text", "name": "p"}
        assert properties == {"_tc": "text", "name": "p"}


class TestANodeThatCouldNotBeRead:
    """Properties of the wrong shape stay empty: no fact is written on such a node."""

    def test_a_role_of_that_kind_is_listed_as_not_evaluable(self) -> None:
        parsed = template_parsed(
            {"Broken": {"Type": "AWS::IAM::Role", "Properties": ["not", "a", "mapping"]}}
        )
        graph = InfraGraph.from_parsed(parsed)

        (role,) = only_scope(graph).roles.roles
        assert not role.evaluable
        report = HybridEngine().analyze(graph, input_file="input")
        assert any(entry.address == "Broken" for entry in report.not_evaluable)


def role_with_trust(principal: object, **statement: Any) -> dict[str, Any]:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **statement}
        ],
    }
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": policy}}


ORG = {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}
AUDIENCE = {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
WEB = "sts:AssumeRoleWithWebIdentity"
SAML = "sts:AssumeRoleWithSAML"
GOOGLE = {"Federated": "accounts.google.com"}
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
    # every action that assumes a role, written out or covered by a pattern
    (role_with_trust("*", Action=WEB), True),
    (role_with_trust("*", Action=SAML), True),
    (role_with_trust({"AWS": "*"}, Action=WEB), True),
    (role_with_trust("*", Action=[WEB, "sts:TagSession"]), True),
    (role_with_trust("*", Action="sts:AssumeRoleWith*"), True),
    (role_with_trust("*", Action="sts:*"), True),
    (role_with_trust("*", Action="*"), True),
    (role_with_trust("*", Action="STS:assumerolewithwebidentity"), True),
    # the wildcard of the kind of principal that calls the action
    (role_with_trust({"Federated": "*"}, Action=WEB), True),
    (role_with_trust({"Federated": "*"}, Action=SAML), True),
    (role_with_trust({"Federated": ["accounts.google.com", "*"]}, Action=WEB), True),
    (role_with_trust({"Federated": "*"}, Action="sts:AssumeRoleWith*"), True),
    # "The service principal in an IAM policy can't be "Service": "*"" (IAM User Guide,
    # "AWS JSON policy elements: Principal"): it names no service, and lets nobody in
    (role_with_trust({"Service": "*"}), False),
    (role_with_trust({"Service": "*"}, Action="sts:*"), False),
    (role_with_trust({"Service": "*"}, Condition=ORG), False),
    (role_with_trust({"Service": {"Ref": "Principal"}}), False),
    # ... and the wildcard of a kind that does not call the action: nobody is let in
    (role_with_trust({"Federated": "*"}), False),
    (role_with_trust({"Service": "*"}, Action=WEB), False),
    (role_with_trust({"CanonicalUser": "*"}), False),
    # a condition narrows the wildcard, here as there
    (role_with_trust("*", Action=WEB, Condition=AUDIENCE), UNKNOWN),
    (role_with_trust({"Federated": "*"}, Action=WEB, Condition=AUDIENCE), UNKNOWN),
    (role_with_trust({"Federated": "*"}, Action=SAML, Condition=ORG), UNKNOWN),
    # one provider, no action that assumes a role, an action that is not known
    (role_with_trust(GOOGLE, Action=WEB), False),
    (role_with_trust("*", Action="sts:TagSession"), False),
    (role_with_trust("*", Action="sts:GetCallerIdentity"), False),
    (role_with_trust("*", Action={"Ref": "Principal"}), UNKNOWN),
    (role_with_trust({"Federated": "*"}, Action={"Ref": "Principal"}), UNKNOWN),
    # a principal that is not known may be the wildcard of its kind
    (role_with_trust({"Federated": {"Ref": "Principal"}}, Action=WEB), UNKNOWN),
    (role_with_trust({"Service": {"Ref": "Principal"}}, Action=WEB), False),
    (role_with_trust({"Federated": {"Fn::Sub": "${Principal}.example.com"}}, Action=WEB), False),
    (role_with_trust({"Service": {"Fn::Sub": "lambda.${AWS::URLSuffix}"}}), False),
    (role_with_trust({"Service": {"Ref": "AWS::URLSuffix"}}), False),
    (role_with_trust({"AWS": {"Ref": "Principal"}}), UNKNOWN),
    (
        {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {"Ref": "Document"}}},
        UNKNOWN,
    ),
    ({"Type": "AWS::IAM::Role", "Properties": {}}, UNKNOWN),
]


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

        assert found == {"is_agentcore_execution_role": False}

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

    @pytest.mark.parametrize(
        "condition",
        [
            {"Ref": "Condition"},
            {"StringEquals": {"Ref": "Condition"}},
            {
                "Fn::If": [
                    "Prod",
                    {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                    {"Ref": "AWS::NoValue"},
                ]
            },
        ],
    )
    def test_a_statement_for_the_service_under_a_condition_that_is_not_known_is_one(
        self, condition: dict[str, Any]
    ) -> None:
        """The role trusts the service; what the statement asks of the request is open."""
        found = self.one(
            agent_role(agent_trust(condition)),
            Parameters={"Condition": {"Type": "String"}},
            **CONDITIONS,
        )

        assert found["is_agentcore_execution_role"] is True
        assert found["trust_has_source_condition"] == UNKNOWN

    @pytest.mark.parametrize(
        "principal", [{"Service": {"Ref": "Condition"}}, {"AWS": {"Ref": "Condition"}}]
    )
    def test_a_statement_that_may_name_the_service_is_not_known_to_be_one(
        self, principal: dict[str, Any]
    ) -> None:
        trusting = agent_trust({"Ref": "Condition"})
        trusting["Statement"][0]["Principal"] = principal

        found = self.one(agent_role(trusting), Parameters={"Condition": {"Type": "String"}})

        assert found["is_agentcore_execution_role"] == UNKNOWN
        assert "trust_has_source_condition" not in found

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
            ({"StringLike": {"aws:SourceArn": "*"}}, False),
            # as a template writes what AWS documents: with the account of the stack
            ({"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}}, True),
            ({"ArnLike": {"aws:SourceArn": {"Fn::Sub": SOURCE_ARN_OF_THE_STACK}}}, True),
            # a condition that is not known may pin the source, and may not
            ({"Ref": "Condition"}, UNKNOWN),
            ({"StringEquals": {"Ref": "Condition"}}, UNKNOWN),
            (
                {
                    "Fn::If": [
                        "Prod",
                        {"StringEquals": {"aws:SourceAccount": "123456789012"}},
                        {"Ref": "AWS::NoValue"},
                    ]
                },
                UNKNOWN,
            ),
            ({"StringEquals": {"aws:SourceAccount": {"Ref": "Condition"}}}, UNKNOWN),
            # a pattern that names the account behind a wildcard: not settled either way
            (
                {"ArnLike": {"aws:SourceArn": "arn:aws:bedrock-agentcore:*:123456789012:*"}},
                UNKNOWN,
            ),
        ],
    )
    def test_whether_the_trust_pins_the_source(
        self, condition: dict[str, Any] | None, expected: object
    ) -> None:
        found = self.one(
            agent_role(agent_trust(condition)),
            Parameters={"Condition": {"Type": "String"}},
            **CONDITIONS,
        )

        assert found["trust_has_source_condition"] == expected
        assert type(found["trust_has_source_condition"]) is type(expected)

    @pytest.mark.parametrize(
        ("second", "expected"),
        [
            ({"StringEquals": {"aws:SourceAccount": "210987654321"}}, True),
            ({"Ref": "Condition"}, UNKNOWN),
            (None, False),
        ],
    )
    def test_every_statement_that_lets_the_service_in_has_to_pin_it(
        self, second: dict[str, Any] | None, expected: object
    ) -> None:
        pinned = agent_trust({"StringEquals": {"aws:SourceAccount": "123456789012"}})
        (other,) = agent_trust(second)["Statement"]
        pinned["Statement"].append(other)

        found = self.one(agent_role(pinned), Parameters={"Condition": {"Type": "String"}})

        assert found["trust_has_source_condition"] == expected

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
            # As cdk synth and SAM write the ARN of an AWS managed policy
            ([{"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, FULL_ACCESS_PATH]]}], True),
            ([{"Fn::Sub": "arn:${AWS::Partition}" + FULL_ACCESS_PATH}], True),
            (
                [{"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AWSLambda_ReadOnlyAccess"}],
                False,
            ),
            ([{"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/${Scope}"}], UNKNOWN),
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
        "arn",
        [
            {"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ADMIN[len("arn:aws") :]]]},
            {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess"},
        ],
        ids=["cdk", "sam"],
    )
    def test_a_full_access_policy_in_the_partition_of_an_input_that_spans_two(
        self, arn: dict[str, Any]
    ) -> None:
        """The input does not settle the partition; the policy is the same in each."""
        elsewhere = cfn_role(
            AssumeRolePolicyDocument=trust(),
            Policies=inline(allow("s3:GetObject", ["arn:aws:s3:::b/*", "arn:aws-cn:s3:::b/*"])),
        )
        graph = template_graph({"Role": agent_role(ManagedPolicyArns=[arn]), "Other": elsewhere})

        assert deployment_partition(graph) is None
        assert facts(graph, "Role")["attaches_full_access_policy"] is True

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

        assert facts(graph, "Role") == found

    def test_every_fact_is_one_the_reserved_key_can_hold(self) -> None:
        graph = template_graph(
            {"Role": agent_role({"Ref": "Document"})}, Parameters={"Document": {"Type": "Json"}}
        )

        stored = normalize.with_facts({}, facts(graph, "Role"))

        assert all(
            value is True or value is False or is_unknown(value) for value in stored["_tc"].values()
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

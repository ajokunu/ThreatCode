"""The derived facts of IAM nodes, and the two rules that read them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_iam.test_roles_support import (
    CLOUDFORMATION,
    TERRAFORM_PLAN,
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
from threatcode.engine.rules.loader import load_builtin_rules
from threatcode.iam import assembly
from threatcode.iam.roles import (
    ALL_ACTIONS_FACT,
    OPEN_TRUST_FACT,
    deployment_partition,
    role_facts,
)
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

UNKNOWN = "unknown"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
FULL_ACCESS_PATH = ":iam::aws:policy/BedrockAgentCoreFullAccess"
SOURCE_ARN_OF_THE_STACK = "arn:aws:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:*"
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

    @pytest.mark.parametrize(
        ("policy", "expected"),
        [
            pytest.param(
                document({"Fn::If": ["Prod", allow("*"), {"Ref": "AWS::NoValue"}]}),
                UNKNOWN,
                id="the statement is there in one case",
            ),
            pytest.param(
                document(allow({"Fn::If": ["Prod", "s3:GetObject", "*"]})),
                UNKNOWN,
                id="the action is the wildcard in one case",
            ),
            pytest.param(
                document(
                    allow(["s3:GetObject", {"Fn::If": ["Prod", "*", {"Ref": "AWS::NoValue"}]}])
                ),
                UNKNOWN,
                id="the wildcard is in the list in one case",
            ),
            pytest.param(
                {"Fn::If": ["Prod", document(allow("*")), document(allow("s3:GetObject"))]},
                UNKNOWN,
                id="one of two documents has it",
            ),
            pytest.param(
                {
                    "Fn::If": [
                        "Prod",
                        document(allow({"Fn::If": ["Prod", "*", "s3:GetObject"]})),
                        document(allow({"Fn::If": ["Prod", "*", "s3:GetObject"]})),
                    ]
                },
                UNKNOWN,
                id="both documents have it in one case",
            ),
            # What every alternative holds is stated, whatever else a condition decides
            pytest.param(
                document(allow("*", {"Fn::If": ["Prod", "arn:aws:s3:::a", "arn:aws:s3:::b"]})),
                True,
                id="the resource depends on a condition",
            ),
            pytest.param(
                document(
                    allow(
                        "*",
                        Condition={
                            "Fn::If": [
                                "Prod",
                                {"Bool": {"aws:SecureTransport": "true"}},
                                {"Ref": "AWS::NoValue"},
                            ]
                        },
                    )
                ),
                True,
                id="the condition block depends on a condition",
            ),
            pytest.param(
                {
                    "Fn::If": [
                        "Prod",
                        document(allow("*"), allow("s3:GetObject")),
                        document(allow("*"), allow("sqs:SendMessage")),
                    ]
                },
                True,
                id="both documents have the same statement",
            ),
            pytest.param(
                document({"Fn::If": ["Prod", allow("*"), {"Ref": "AWS::NoValue"}]}, allow("*")),
                True,
                id="in one case twice, in the other once",
            ),
            pytest.param(
                document(allow("*"), allow({"Fn::If": ["Prod", "s3:GetObject", "sqs:*"]})),
                True,
                id="another statement depends on a condition",
            ),
        ],
    )
    def test_the_fact_is_definite_only_when_every_alternative_has_it(
        self, policy: object, expected: object
    ) -> None:
        """A wildcard that a condition of the template may leave out is not a finding."""
        graph = template_graph({"Policy": policy_resource(policy)}, **CONDITIONS)

        assert facts(graph, "Policy") == {ALL_ACTIONS_FACT: expected}
        assert ((WILDCARD, "Policy") in fired(graph)) is (expected is True)

    def test_an_inline_policy_whose_wildcard_depends_on_a_condition_is_not_a_finding(self) -> None:
        chosen = allow({"Fn::If": ["Prod", "s3:GetObject", "*"]})
        role = cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": document(chosen)}])
        graph = template_graph({"Role": role}, **CONDITIONS)

        assert facts(graph, "Role")[ALL_ACTIONS_FACT] == UNKNOWN
        assert fired(graph) == set()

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

    def test_a_wildcard_an_existing_role_repeats_from_its_policy_resource_is_one_finding(
        self,
    ) -> None:
        """An update plan lists the policy of an ``aws_iam_role_policy`` on the role as well."""
        wild = json.dumps(document(allow("*")))
        role = planned(
            "aws_iam_role",
            "r",
            name="r",
            arn="arn:aws:iam::123456789012:role/r",
            assume_role_policy=json.dumps(trust("lambda.amazonaws.com")),
            inline_policy=[{"name": "wild", "policy": wild}],
            managed_policy_arns=[],
        )
        policy = planned("aws_iam_role_policy", "wild", name="wild", role="r", policy=wild)
        graph = plan_graph(
            plan(
                [role, policy],
                [],
                changes=[change("aws_iam_role.r", {}), change("aws_iam_role_policy.wild", {})],
            )
        )

        assert fired(graph) == {(WILDCARD, "aws_iam_role_policy.wild")}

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


# Every fact of the role pass, stated as an input would state it to raise or silence a rule
PLANTED: dict[str, Any] = {
    **{name: True for name in sorted(assembly.PASS_FACTS)},
    ALL_ACTIONS_FACT: True,
    OPEN_TRUST_FACT: True,
}
READS = document(allow("s3:GetObject"))
# The IAM resource types of a template, each with properties that hold no wildcard and no
# open trust. The first eight carry facts of the pass; the others never do.
TEMPLATE_IAM_TYPES: dict[str, dict[str, Any]] = {
    "AWS::IAM::Role": {"AssumeRolePolicyDocument": trust("lambda.amazonaws.com")},
    "AWS::IAM::Policy": {"PolicyName": "p", "Roles": [], "PolicyDocument": READS},
    "AWS::IAM::ManagedPolicy": {"PolicyDocument": READS},
    "AWS::IAM::RolePolicy": {"PolicyName": "p", "RoleName": "r", "PolicyDocument": READS},
    "AWS::IAM::UserPolicy": {"PolicyName": "p", "UserName": "u", "PolicyDocument": READS},
    "AWS::IAM::GroupPolicy": {"PolicyName": "p", "GroupName": "g", "PolicyDocument": READS},
    "AWS::IAM::User": {"Policies": [{"PolicyName": "p", "PolicyDocument": READS}]},
    "AWS::IAM::Group": {"Policies": [{"PolicyName": "p", "PolicyDocument": READS}]},
    "AWS::IAM::InstanceProfile": {"Roles": ["r"]},
    "AWS::IAM::AccessKey": {"UserName": "u"},
    "AWS::IAM::OIDCProvider": {"Url": "https://example.com"},
    "AWS::IAM::SAMLProvider": {"SamlMetadataDocument": "x"},
    "AWS::IAM::ServiceLinkedRole": {"AWSServiceName": "autoscaling.amazonaws.com"},
    "AWS::IAM::UserToGroupAddition": {"GroupName": "g", "Users": ["u"]},
    "AWS::IAM::VirtualMFADevice": {"Users": ["u"]},
    "AWS::IAM::ServerCertificate": {"ServerCertificateName": "c"},
    "AWS::IAM::GroupPolicyAttachment": {"GroupName": "g", "PolicyArn": ADMIN},
    "AWS::IAM::RolePolicyAttachment": {"RoleName": "r", "PolicyArn": ADMIN},
    "AWS::IAM::UserPolicyAttachment": {"UserName": "u", "PolicyArn": ADMIN},
}
READS_JSON = json.dumps(READS)
PLAN_IAM_TYPES: dict[str, dict[str, Any]] = {
    "aws_iam_role": {"name": "r", "assume_role_policy": json.dumps(trust("lambda.amazonaws.com"))},
    "aws_iam_policy": {"name": "m", "policy": READS_JSON},
    "aws_iam_role_policy": {"name": "p", "role": "r", "policy": READS_JSON},
    "aws_iam_user_policy": {"name": "p", "user": "u", "policy": READS_JSON},
    "aws_iam_group_policy": {"name": "p", "group": "g", "policy": READS_JSON},
    "aws_iam_user": {"name": "u"},
    "aws_iam_group": {"name": "g"},
    "aws_iam_instance_profile": {"name": "i", "role": "r"},
    "aws_iam_access_key": {"user": "u"},
    "aws_iam_role_policy_attachment": {"role": "r", "policy_arn": ADMIN},
    "aws_iam_policy_attachment": {"name": "a", "roles": ["r"], "policy_arn": ADMIN},
    "aws_iam_user_policy_attachment": {"user": "u", "policy_arn": ADMIN},
    "aws_iam_group_policy_attachment": {"group": "g", "policy_arn": ADMIN},
    "aws_iam_role_policy_attachments_exclusive": {"role_name": "r", "policy_arns": [ADMIN]},
    "aws_iam_role_policies_exclusive": {"role_name": "r", "policy_names": ["p"]},
    "aws_iam_openid_connect_provider": {"url": "https://example.com"},
    "aws_iam_saml_provider": {"name": "s", "saml_metadata_document": "x"},
    "aws_iam_service_linked_role": {"aws_service_name": "autoscaling.amazonaws.com"},
    "aws_iam_user_login_profile": {"user": "u"},
    "aws_iam_user_group_membership": {"user": "u", "groups": ["g"]},
    "aws_iam_group_membership": {"name": "gm", "group": "g", "users": ["u"]},
    "aws_iam_account_password_policy": {"minimum_password_length": 14},
    "aws_iam_account_alias": {"account_alias": "a"},
    "aws_iam_server_certificate": {"name": "c"},
    "aws_iam_virtual_mfa_device": {"virtual_mfa_device_name": "d"},
}


def pass_facts(graph: InfraGraph, address: str) -> dict[str, Any]:
    """The facts of the role pass a node carries."""
    return {
        name: value for name, value in facts(graph, address).items() if name in assembly.PASS_FACTS
    }


class TestAnInputCannotStateTheFactsOfThePass:
    """``_tc`` is where the scanner writes what it derived; nothing an input puts there counts."""

    @pytest.mark.parametrize("cfn_type", sorted(TEMPLATE_IAM_TYPES))
    def test_a_template_cannot_on_any_iam_resource(self, cfn_type: str) -> None:
        properties = {**TEMPLATE_IAM_TYPES[cfn_type], "_tc": PLANTED}
        graph = template_graph({"Planted": {"Type": cfn_type, "Properties": properties}})

        assert True not in pass_facts(graph, "Planted").values()
        assert fired(graph) == set()

    @pytest.mark.parametrize("kind", sorted(PLAN_IAM_TYPES))
    def test_a_plan_cannot_on_any_iam_resource(self, kind: str) -> None:
        values = {**PLAN_IAM_TYPES[kind], "_tc": PLANTED}
        graph = plan_graph(
            plan(
                [planned(kind, "planted", **values)],
                [],
                changes=[change(f"{kind}.planted", {"inline_policy": True}, values)],
            )
        )

        assert True not in pass_facts(graph, f"{kind}.planted").values()
        assert fired(graph) == set()

    def test_a_terraform_file_cannot(self, tmp_path: Path) -> None:
        planted = "  _tc = {\n    grants_all_actions = true\n    trust_allows_anyone = true\n  }\n"
        source = tmp_path / "main.tf"
        source.write_text(
            'resource "aws_iam_instance_profile" "p" {\n  name = "p"\n'
            + planted
            + '}\n\nresource "aws_iam_access_key" "k" {\n  user = "u"\n'
            + planted
            + "}\n",
            encoding="utf-8",
        )
        graph = InfraGraph.from_parsed(detect_and_parse(source))

        assert {address: pass_facts(graph, address) for address in graph.nodes} == {
            "aws_iam_instance_profile.p": {},
            "aws_iam_access_key.k": {},
        }
        assert fired(graph) == set()

    @pytest.mark.parametrize("format_type", [CLOUDFORMATION, TERRAFORM_PLAN])
    @pytest.mark.parametrize(
        "resource_type",
        sorted(
            {
                *(kind for kind in PLAN_IAM_TYPES),
                "aws_iam_managed_policy",
                "aws_iam_oidc_provider",
                "aws_iam_user_to_group_addition",
                "aws_s3_bucket",
                "aws_lambda_function",
            }
        ),
    )
    def test_a_graph_that_no_parser_cleaned_cannot_either(
        self, resource_type: str, format_type: str
    ) -> None:
        """The pass owns its facts whichever parser built the resources."""
        graph = graph_of(
            resource(resource_type, "Planted", {"_tc": dict(PLANTED)}), format_type=format_type
        )

        assert True not in pass_facts(graph, "Planted").values()
        assert fired(graph) == set()

    def test_the_other_facts_of_such_a_node_stay(self) -> None:
        stated = {"kind": "runtime", "network_mode": "public", **PLANTED}
        graph = graph_of(resource("aws_bedrockagentcore_agent_runtime", "Runtime", {"_tc": stated}))

        assert facts(graph, "Runtime") == {"kind": "runtime", "network_mode": "public"}

    def test_a_reserved_key_that_holds_no_facts_is_left_alone(self) -> None:
        properties = {"_tc": "text", "name": "p"}
        graph = graph_of(resource("aws_iam_instance_profile", "Profile", properties))

        node = graph.get_node("Profile")
        assert node is not None and node.properties is properties

    def test_the_properties_of_the_parser_are_not_changed(self) -> None:
        properties = {"_tc": dict(PLANTED), "name": "p"}
        graph = graph_of(resource("aws_iam_instance_profile", "Profile", properties))

        assert properties == {"_tc": PLANTED, "name": "p"}
        node = graph.get_node("Profile")
        assert node is not None and node.properties == {"_tc": {}, "name": "p"}

    def test_each_rule_names_a_prefix_of_every_type_that_carries_its_fact(self) -> None:
        """A narrower prefix must not leave out a resource that holds a policy document."""
        rules = {rule.id: rule for rule in load_builtin_rules()}
        holders = {
            kind
            for shape in (assembly._TEMPLATE, assembly._PLAN)
            for kind in (*shape.holders, "aws_iam_role")
        }

        assert all(kind.startswith(rules[WILDCARD].resource_type) for kind in holders)
        assert rules[WILDCARD].condition == {f"_tc.{ALL_ACTIONS_FACT}": {"equals": True}}
        assert "aws_iam_role".startswith(rules[OPEN_ROLE].resource_type)
        assert rules[OPEN_ROLE].condition == {f"_tc.{OPEN_TRUST_FACT}": {"equals": True}}


class TestAHolderThatWasNotReadInFull:
    """What a resource may hold beyond what was read is not known not to be a wildcard."""

    @pytest.mark.parametrize(
        "resource_type",
        ["aws_iam_managed_policy", "aws_iam_policy", "aws_iam_role", "aws_iam_user"],
    )
    def test_a_resource_on_which_the_budget_ran_out_does_not_say_it_allows_nothing(
        self, resource_type: str
    ) -> None:
        properties = {
            "PolicyDocument": READS,
            "AssumeRolePolicyDocument": trust("lambda.amazonaws.com"),
        }
        graph = graph_of(resource(resource_type, "Cut", properties, truncated=True))

        assert facts(graph, "Cut")[ALL_ACTIONS_FACT] == UNKNOWN
        assert fired(graph) == set()

    @pytest.mark.parametrize("cfn_type", ["AWS::IAM::ManagedPolicy", "AWS::IAM::Role"])
    def test_a_resource_a_transform_may_rewrite_does_not_either(self, cfn_type: str) -> None:
        properties = {
            "Fn::Transform": {"Name": "AWS::Include", "Parameters": {"Location": "s3://b/k"}}
        }
        graph = template_graph({"Rewritten": {"Type": cfn_type, "Properties": properties}})

        assert facts(graph, "Rewritten")[ALL_ACTIONS_FACT] == UNKNOWN


class TestANodeThatCouldNotBeRead:
    """Properties of the wrong shape stay empty: no fact is written on such a node."""

    @pytest.mark.parametrize(
        "cfn_type", ["AWS::IAM::Role", "AWS::IAM::ManagedPolicy", "AWS::IAM::User"]
    )
    def test_no_fact_is_written_on_it_although_the_pass_works_them_out(self, cfn_type: str) -> None:
        graph = template_graph(
            {"Broken": {"Type": cfn_type, "Properties": ["not", "a", "mapping"]}}
        )

        node = graph.get_node("Broken")
        assert node is not None and node.properties == {}
        # The pass has facts for it, all of them unknown: the node says nothing
        worked_out = assembly.assemble(graph).facts["Broken"]
        assert worked_out and set(worked_out.values()) == {UNKNOWN}
        assert fired(graph) == set()

    def test_a_role_of_that_kind_is_listed_as_not_evaluable(self) -> None:
        graph = template_graph(
            {"Broken": {"Type": "AWS::IAM::Role", "Properties": ["not", "a", "mapping"]}}
        )

        (role,) = graph.roles.roles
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
    @pytest.mark.parametrize("action", ["sts:AssumeRole", WEB, SAML])
    def test_a_plan_role_says_it_too_however_the_text_is_written(
        self, principal: str, expected: bool, action: str
    ) -> None:
        text = (
            '{\n  "Version": "2012-10-17",\n  "Statement": [{"Effect": "Allow", "Principal": '
            + principal
            + ', "Action": "'
            + action
            + '"}]\n}'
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

"""``assemble_roles``: every policy that applies to each role, in both dialects."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_iam.test_roles_policy import OVER_BUDGET, TREES
from tests.test_iam.test_roles_support import (
    allow,
    cfn_role,
    document,
    graph_of,
    plan_graph,
    resource,
    template_graph,
    trust,
    unknown_as_a_whole,
)
from tests.test_parsers.terraform_plans import block, change, const, plan, planned, refs
from threatcode import iam
from threatcode.agentcore import access, snapshots
from threatcode.agentcore.normalize import without_facts
from threatcode.iam.policy import OpaquePolicy, Policy
from threatcode.iam.roles import (
    PARTITION_REFERENCE,
    BoundResource,
    RoleAssembly,
    RoleModel,
    RolePolicy,
    assemble_roles,
    deployment_partition,
    node_arn,
)
from threatcode.ir import resolved as ir
from threatcode.ir._build import parse_policy_json, text_scalar, unreadable_properties
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableKind, NotEvaluableReason
from threatcode.models.threat import AssumptionKind, PolicyProvenance, ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser

FIXTURES = Path(__file__).parent.parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent.parent
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
NOT_VENDORED = "arn:aws:iam::aws:policy/AIDevOpsAgentAccessPolicy"
WITH_DENY = "arn:aws:iam::aws:policy/AWSCertificateManagerPrivateCAUser"
CUSTOMER = "arn:aws:iam::123456789012:policy/team-policy"
BASIC_EXECUTION = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
SERVICE_LINKED = "arn:aws:iam::aws:policy/aws-service-role/BedrockAgentCoreNetworkServiceRolePolicy"
SERVICE_LINKED_INDEXED = "arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy"
CONDITIONS = {"Conditions": {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}}
TRUST_JSON = json.dumps(trust())
RUNTIME = "AWS::BedrockAgentCore::Runtime"
READ = allow("s3:GetObject", "*")


def model(graph: InfraGraph, address: str = "Role") -> RoleModel:
    found = graph.roles.get(address)
    assert found is not None, [role.address for role in graph.roles.roles]
    return found


def reasons(role: RoleModel) -> set[NotEvaluableReason]:
    return set(role.reasons())


def labels(role: RoleModel) -> list[str]:
    return [policy.label for policy in role.identity]


def statements_of(policy: Any) -> tuple[iam.Statement, ...]:
    assert isinstance(policy.document, Policy), policy.document
    return policy.document.statements


def arn_of(logical_id: str) -> dict[str, Any]:
    return {"Fn::GetAtt": [logical_id, "Arn"]}


def joined(arn: str) -> dict[str, Any]:
    """A managed policy ARN as ``cdk synth`` writes it: joined around the partition."""
    assert arn.startswith("arn:aws:")
    return {"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, arn[len("arn:aws") :]]]}


def substituted(arn: str) -> dict[str, Any]:
    """A managed policy ARN as SAM writes it: ``Fn::Sub`` with the partition."""
    assert arn.startswith("arn:aws:")
    return {"Fn::Sub": "arn:${AWS::Partition}" + arn[len("arn:aws") :]}


def elsewhere(*arns: str) -> dict[str, Any]:
    """A resource that has nothing to do with IAM and writes these ARNs out."""
    return {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": "t", "Tags": list(arns)}}


def inline(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"PolicyName": "p", "PolicyDocument": document(*statements)}


class TestTheGraphHoldsItsRoles:
    def test_from_parsed_assembles_the_roles_and_says_the_format(self) -> None:
        graph = template_graph({"Role": cfn_role(Policies=[inline(READ)])})

        assert graph.format_type == "cloudformation"
        assert graph.roles == assemble_roles(graph)
        assert [role.address for role in graph.roles.roles] == ["Role"]

    def test_a_graph_built_by_hand_has_an_empty_assembly(self) -> None:
        assert InfraGraph().roles == RoleAssembly()
        assert InfraGraph().format_type == ""

    def test_a_graph_without_iam_resources_has_no_roles_and_gains_no_fact(self) -> None:
        graph = graph_of(resource("aws_s3_bucket", "Bucket", {"bucket": "b"}))

        assert graph.roles == RoleAssembly()
        node = graph.get_node("Bucket")
        assert node is not None and "_tc" not in node.properties

    def test_the_properties_of_the_parser_are_not_changed(self) -> None:
        template = {"Resources": {"Role": cfn_role(Policies=[inline(allow("*"))])}}
        parsed = CloudFormationParser().parse(template)
        before = json.dumps(parsed.resources[0].properties, sort_keys=True)

        graph = InfraGraph.from_parsed(parsed)

        assert json.dumps(parsed.resources[0].properties, sort_keys=True) == before
        node = graph.get_node("Role")
        assert node is not None and node.properties is not parsed.resources[0].properties


class TestTemplateRole:
    def test_a_role_with_everything_the_input_can_state(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(
                    RoleName="agent",
                    Policies=[inline(READ)],
                    ManagedPolicyArns=[ADMIN, {"Ref": "Managed"}],
                    PermissionsBoundary={"Ref": "Boundary"},
                ),
                "Managed": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {"PolicyDocument": document(allow("sqs:SendMessage"))},
                },
                "Boundary": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {"PolicyDocument": document(allow("*"))},
                },
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "extra",
                        "Roles": [{"Ref": "Role"}],
                        "PolicyDocument": document(allow("sns:Publish")),
                    },
                },
                "Other": {
                    "Type": "AWS::IAM::RolePolicy",
                    "Properties": {
                        "PolicyName": "other",
                        "RoleName": {"Ref": "Role"},
                        "PolicyDocument": document(allow("kms:Decrypt")),
                    },
                },
            }
        )

        role = model(graph)

        assert labels(role) == [
            "Extra#PolicyDocument",
            "Managed#PolicyDocument",
            "Other#PolicyDocument",
            "Role#Policies.0.PolicyDocument",
            ADMIN,
        ]
        assert labels(role) == sorted(labels(role))
        assert role.name == "Role"
        assert role.arn == node_arn(graph.get_node("Role"))  # type: ignore[arg-type]
        assert role.trust.label == "Role#AssumeRolePolicyDocument"
        assert role.boundary is not None
        assert role.boundary.label == "Role#PermissionsBoundary"
        assert role.boundary.provenance is PolicyProvenance.RENDERED
        assert role.boundary.document.source == role.boundary.label
        assert role.managed_vendored == (ADMIN,)
        assert role.evaluable
        assert all(not policy.assumptions for policy in role.policies)
        # The evaluator cites statements that lead back to the policies of the role
        cited = {
            grant.statement.policy for grant in iam.grants(role.policy_set(), "sqs:SendMessage")
        }
        assert {"Managed#PolicyDocument", ADMIN} <= cited

    def test_a_role_without_anything_but_its_trust(self) -> None:
        role = model(template_graph({"Role": cfn_role()}))

        assert role.identity == ()
        assert role.boundary is None
        assert role.evaluable

    def test_a_role_named_by_its_literal_name(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(RoleName="agent"),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": ["agent"],
                        "PolicyDocument": document(READ),
                    },
                },
                "Elsewhere": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "y",
                        "Roles": ["other"],
                        "PolicyDocument": document(READ),
                    },
                },
            }
        )

        role = model(graph)

        assert labels(role) == ["Extra#PolicyDocument"]
        assert role.evaluable

    @staticmethod
    def _named_by(role_name: str, named: str) -> RoleModel:
        return model(
            template_graph(
                {
                    "Role": cfn_role(RoleName=role_name),
                    "Extra": {
                        "Type": "AWS::IAM::Policy",
                        "Properties": {
                            "PolicyName": "x",
                            "Roles": [named],
                            "PolicyDocument": document(READ),
                        },
                    },
                }
            )
        )

    @pytest.mark.parametrize("blank", ["", " ", "  ", "\t", "\n ", " \r\n\t"])
    def test_blank_text_names_no_role(self, blank: str) -> None:
        """NORMALIZE-FIX2: equal blank text says nothing about which role is meant."""
        assert labels(self._named_by(blank, blank)) == []

    @pytest.mark.parametrize(
        ("role_name", "named", "attached"),
        [(" agent", " agent", True), ("agent ", "agent ", True), (" agent", "agent", False)],
    )
    def test_text_around_a_name_is_part_of_it(
        self, role_name: str, named: str, attached: bool
    ) -> None:
        assert labels(self._named_by(role_name, named)) == (
            ["Extra#PolicyDocument"] if attached else []
        )


class TestManagedPolicies:
    def role(self, *arns: object, **sections: Any) -> RoleModel:
        return model(template_graph({"Role": cfn_role(ManagedPolicyArns=list(arns))}, **sections))

    def test_a_vendored_policy_comes_with_its_document(self) -> None:
        role = self.role(ADMIN)

        (policy,) = role.identity
        assert policy.provenance is PolicyProvenance.VENDORED
        assert (policy.label, policy.holder, policy.attribute) == (ADMIN, "", ())
        assert role.managed_vendored == (ADMIN,)
        assert role.evaluable
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.DEFINITE

    def test_a_policy_the_index_lists_without_a_deny_is_allow_only(self) -> None:
        assert snapshots.managed_policy(NOT_VENDORED).has_deny is False
        role = model(
            template_graph(
                {"Role": cfn_role(ManagedPolicyArns=[NOT_VENDORED], Policies=[inline(READ)])}
            )
        )

        opaque = role.policy(NOT_VENDORED)
        assert opaque is not None and isinstance(opaque.document, OpaquePolicy)
        assert opaque.document.allow_only
        assert role.managed_allow_only == (NOT_VENDORED,)
        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED}
        # What the other policies allow stands
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.DEFINITE

    @pytest.mark.parametrize("arn", [WITH_DENY, CUSTOMER, "arn:aws:iam::aws:policy/NoSuchPolicy"])
    def test_any_other_policy_caps_what_the_rest_allows(self, arn: str) -> None:
        role = model(
            template_graph({"Role": cfn_role(ManagedPolicyArns=[arn], Policies=[inline(READ)])})
        )

        opaque = role.policy(arn)
        assert opaque is not None and isinstance(opaque.document, OpaquePolicy)
        assert not opaque.document.allow_only
        assert role.managed_capping == (arn,)
        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_UNKNOWN}
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.CONDITIONAL

    def test_an_arn_that_is_not_known_text_caps_too(self) -> None:
        role = self.role({"Ref": "PolicyArn"}, Parameters={"PolicyArn": {"Type": "String"}})

        assert role.managed_capping == ("<param:PolicyArn>",)
        assert labels(role) == ["Role#ManagedPolicyArns.0"]
        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_UNKNOWN}

    @pytest.mark.parametrize(
        ("written", "arn"),
        [
            pytest.param(joined(ADMIN), ADMIN, id="cdk"),
            pytest.param(joined(BASIC_EXECUTION), BASIC_EXECUTION, id="cdk, service-role path"),
            pytest.param(joined(SERVICE_LINKED), SERVICE_LINKED, id="cdk, aws-service-role path"),
            pytest.param(substituted(ADMIN), ADMIN, id="sam"),
            pytest.param(
                substituted(BASIC_EXECUTION), BASIC_EXECUTION, id="sam, service-role path"
            ),
            pytest.param(
                {
                    "Fn::Join": [
                        "",
                        [
                            "arn:",
                            {"Ref": "AWS::Partition"},
                            ":iam::aws:policy/",
                            "service-role/",
                            "AWSLambdaBasicExecutionRole",
                        ],
                    ]
                },
                BASIC_EXECUTION,
                id="joined from more parts",
            ),
            pytest.param(
                {"Fn::Sub": ["arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess", {}]},
                ADMIN,
                id="sub with an empty mapping",
            ),
        ],
    )
    def test_an_arn_written_with_the_partition_of_the_deployment_is_that_policy(
        self, written: dict[str, Any], arn: str
    ) -> None:
        """What ``cdk synth`` and SAM emit for an AWS managed policy is not an unknown."""
        role = model(
            template_graph({"Role": cfn_role(ManagedPolicyArns=[written], Policies=[inline(READ)])})
        )

        vendored = role.policy(arn)
        assert vendored is not None and vendored.provenance is PolicyProvenance.VENDORED
        assert (vendored.holder, vendored.attribute) == ("", ())
        assert role.managed_vendored == (arn,)
        assert (role.managed_allow_only, role.managed_capping) == ((), ())
        assert role.evaluable, role.not_evaluable
        # Nothing caps what the role's own policies allow
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.DEFINITE

    def test_such_an_arn_and_the_same_arn_written_out_are_one_policy(self) -> None:
        role = self.role(joined(ADMIN), ADMIN, substituted(ADMIN))

        assert labels(role) == [ADMIN]
        assert role.managed_vendored == (ADMIN,)

    def test_such_an_arn_of_a_policy_that_is_not_vendored_is_filed_by_the_index(self) -> None:
        assert snapshots.managed_policy(SERVICE_LINKED_INDEXED).has_deny is False
        role = self.role(joined(SERVICE_LINKED_INDEXED), joined(WITH_DENY))

        assert role.managed_allow_only == (SERVICE_LINKED_INDEXED,)
        assert role.managed_capping == (WITH_DENY,)
        assert reasons(role) == {
            NotEvaluableReason.MANAGED_POLICY_NOT_VENDORED,
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
        }

    def test_the_right_name_under_a_path_aws_does_not_use_is_not_that_policy(self) -> None:
        wrong = "arn:aws:iam::aws:policy/AWSLambdaBasicExecutionRole"
        role = self.role(joined(wrong))

        assert role.managed_vendored == ()
        assert role.managed_capping == (wrong,)

    @pytest.mark.parametrize("partition", ["aws-cn", "aws-us-gov"])
    def test_the_partition_is_the_one_the_literal_arns_of_the_input_name(
        self, partition: str
    ) -> None:
        topic = f"arn:{partition}:sns:cn-north-1:123456789012:t"
        graph = template_graph(
            {"Role": cfn_role(ManagedPolicyArns=[joined(ADMIN)]), "Topic": elsewhere(topic)}
        )

        role = model(graph)

        there = f"arn:{partition}:iam::aws:policy/AdministratorAccess"
        assert role.managed_vendored == (there,)
        assert role.evaluable
        (policy,) = role.identity
        assert policy.provenance is PolicyProvenance.VENDORED

    def test_an_input_that_names_two_partitions_still_names_the_policy(self) -> None:
        """The partition is then not settled; the policy of that name is, in each of them."""
        graph = template_graph(
            {
                "Role": cfn_role(ManagedPolicyArns=[joined(ADMIN)], Policies=[inline(READ)]),
                "Topic": elsewhere("arn:aws:sns:us-east-1:1:t", "arn:aws-us-gov:sns:us-gov-1:1:t"),
            }
        )

        role = model(graph)

        open_partition = "arn:<pseudo:AWS::Partition>:iam::aws:policy/AdministratorAccess"
        assert role.managed_vendored == (open_partition,)
        assert role.evaluable
        vendored = role.policy(open_partition)
        assert vendored is not None and vendored.provenance is PolicyProvenance.VENDORED
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.DEFINITE

    def test_a_partition_only_a_policy_names_does_not_settle_it(self) -> None:
        """The grant is what is judged: it is no evidence of where the input is deployed."""
        in_china = allow("s3:GetObject", "arn:aws-cn:s3:::b/*")
        graph = template_graph(
            {"Role": cfn_role(ManagedPolicyArns=[joined(ADMIN)], Policies=[inline(in_china)])}
        )

        role = model(graph)

        assert deployment_partition(graph) is None
        open_partition = "arn:<pseudo:AWS::Partition>:iam::aws:policy/AdministratorAccess"
        assert role.managed_vendored == (open_partition,)
        assert role.evaluable
        vendored = role.policy(open_partition)
        assert vendored is not None and vendored.provenance is PolicyProvenance.VENDORED

    def test_a_literal_arn_outside_the_policies_settles_it_over_them(self) -> None:
        in_china = allow("s3:GetObject", "arn:aws-cn:s3:::b/*")
        topic = "arn:aws-cn:sns:cn-north-1:123456789012:t"
        graph = template_graph(
            {
                "Role": cfn_role(ManagedPolicyArns=[joined(ADMIN)], Policies=[inline(in_china)]),
                "Topic": elsewhere(topic),
            }
        )

        assert deployment_partition(graph) == "aws-cn"
        assert model(graph).managed_vendored == ("arn:aws-cn:iam::aws:policy/AdministratorAccess",)

    @pytest.mark.parametrize(
        "written",
        [
            pytest.param(
                {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/team"},
                id="the account is open too",
            ),
            pytest.param(
                {"Fn::Sub": "arn:aws:iam::aws:policy/${AWS::Partition}"},
                id="the partition parameter is not where an ARN names its partition",
            ),
            pytest.param(
                {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/${AWS::Partition}"},
                id="the partition parameter twice",
            ),
            pytest.param(
                {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/${Name}"},
                id="a template parameter beside it",
            ),
            pytest.param({"Fn::Sub": "${AWS::Partition}:iam::aws:policy/x"}, id="no ARN"),
        ],
    )
    def test_a_value_that_leaves_more_than_the_partition_open_stays_unknown(
        self, written: dict[str, Any]
    ) -> None:
        role = self.role(written, Parameters={"Name": {"Type": "String"}})

        assert role.managed_vendored == ()
        assert labels(role) == ["Role#ManagedPolicyArns.0"]
        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_UNKNOWN}

    @pytest.mark.parametrize(
        ("has_deny", "allow_only"), [(False, True), (True, False), (None, False)]
    )
    def test_only_an_index_entry_that_says_no_deny_is_allow_only(
        self, has_deny: bool | None, allow_only: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An entry that does not say whether the policy holds a Deny may hold one."""
        listed = "arn:aws:iam::aws:policy/SomethingTheIndexLists"

        def lookup(arn: str) -> snapshots.ManagedPolicyLookup:
            assert arn == listed
            return snapshots.ManagedPolicyLookup(
                "SomethingTheIndexLists",
                snapshots.ManagedPolicyStatus.INDEXED,
                None,
                has_deny,
                "2026-11-21",
            )

        monkeypatch.setattr(snapshots, "managed_policy", lookup)
        role = model(
            template_graph({"Role": cfn_role(ManagedPolicyArns=[listed], Policies=[inline(READ)])})
        )

        opaque = role.policy(listed)
        assert opaque is not None and isinstance(opaque.document, OpaquePolicy)
        assert opaque.document.allow_only is allow_only
        assert (role.managed_allow_only == (listed,)) is allow_only
        assert (role.managed_capping == (listed,)) is not allow_only
        assert ("and holds a Deny" in opaque.document.reason) is (has_deny is True)
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        expected = iam.Certainty.DEFINITE if allow_only else iam.Certainty.CONDITIONAL
        assert decision.certainty is expected

    def test_the_three_kinds_are_filed_apart_and_sorted(self) -> None:
        role = self.role(WITH_DENY, NOT_VENDORED, ADMIN, CUSTOMER)

        assert role.managed_vendored == (ADMIN,)
        assert role.managed_allow_only == (NOT_VENDORED,)
        assert role.managed_capping == tuple(sorted([WITH_DENY, CUSTOMER]))
        assert len(role.not_evaluable) == 3

    def test_a_list_that_is_not_known_may_hold_anything(self) -> None:
        role = (
            self.role(**{})
            if False
            else model(
                template_graph(
                    {"Role": cfn_role(ManagedPolicyArns={"Ref": "Arns"})},
                    Parameters={"Arns": {"Type": "CommaDelimitedList"}},
                )
            )
        )

        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_UNKNOWN}
        assert all(isinstance(policy.document, OpaquePolicy) for policy in role.identity)


class TestThePartitionOfTheDeployment:
    @pytest.mark.parametrize(
        ("arns", "expected"),
        [
            pytest.param((), "aws", id="no ARN written out"),
            pytest.param(("arn:aws:s3:::b", "arn:aws:s3:::c"), "aws", id="one partition"),
            pytest.param(("arn:aws-cn:s3:::b",), "aws-cn", id="another one"),
            pytest.param(("see arn:aws-us-gov:s3:::b for it",), "aws-us-gov", id="inside text"),
            pytest.param(("arn:aws:s3:::b", "arn:aws-us-gov:s3:::b"), None, id="two partitions"),
            pytest.param(("arn:elsewhere:s3:::b",), "aws", id="no partition of AWS"),
        ],
    )
    def test_it_is_the_one_the_literal_arns_name_and_the_one_the_analysis_binds(
        self, arns: tuple[str, ...], expected: str | None
    ) -> None:
        """Role assembly and the access analysis must not disagree about the partition."""
        graph = template_graph({"Role": cfn_role(), "Topic": elsewhere(*arns)})

        assert deployment_partition(graph) == expected
        bound = {binding.ref: binding.text for binding in access.analysis_premises(graph).bindings}
        assert bound.get(PARTITION_REFERENCE) == expected

    def test_properties_that_share_a_value_many_times_over_cost_what_they_hold(self) -> None:
        """41 lists that read as 2 ** 40 leaves: an alias bomb that was not copied first."""
        bomb: Any = ["arn:aws-cn:s3:::b"]
        for _ in range(40):
            bomb = [bomb, bomb]
        graph = graph_of(
            resource("aws_iam_role", "Role", {"AssumeRolePolicyDocument": trust(), "Tags": bomb}),
            resource("aws_sns_topic", "Topic", {"Tags": bomb}),
        )

        assert deployment_partition(graph) == "aws-cn"

    def test_properties_that_contain_themselves_are_read_once(self) -> None:
        loop: dict[str, Any] = {"Arn": "arn:aws-us-gov:s3:::b", "Items": []}
        loop["Items"].extend([loop, loop, (loop,)])
        loop["Self"] = loop
        graph = graph_of(resource("aws_sns_topic", "Topic", loop))

        assert deployment_partition(graph) == "aws-us-gov"

    def test_a_graph_that_needs_no_partition_is_not_read_for_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The walk over every property is paid only by an input that writes the parameter."""
        calls: list[InfraGraph] = []

        def counted(graph: InfraGraph) -> str | None:
            calls.append(graph)
            return deployment_partition(graph)

        monkeypatch.setattr("threatcode.iam.assembly.deployment_partition", counted)

        template_graph({"Role": cfn_role(ManagedPolicyArns=[ADMIN])})
        assert calls == []
        template_graph({"Role": cfn_role(ManagedPolicyArns=[joined(ADMIN), joined(WITH_DENY)])})
        assert len(calls) == 1


class TestAttachments:
    def test_a_conditional_attachment_makes_the_policy_conditional_for_that_role(self) -> None:
        graph = template_graph(
            {
                "RoleA": cfn_role(),
                "RoleB": cfn_role(),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [
                            {"Ref": "RoleA"},
                            {"Fn::If": ["Prod", {"Ref": "RoleB"}, {"Ref": "AWS::NoValue"}]},
                        ],
                        "PolicyDocument": document(READ),
                    },
                },
            },
            **CONDITIONS,
        )

        certain = model(graph, "RoleA").policy("Extra#PolicyDocument")
        conditional = model(graph, "RoleB").policy("Extra#PolicyDocument")

        assert certain is not None and conditional is not None
        assert certain.assumptions == ()
        assert conditional.assumptions[0].kind is AssumptionKind.CONDITIONAL_REFERENCE
        assert conditional.certainty_cap is ReachCertainty.CONDITIONAL
        assert isinstance(conditional.document, Policy)
        assert all(s.assumed for s in conditional.document.statements)
        assert isinstance(certain.document, Policy)
        assert not any(s.assumed for s in certain.document.statements)
        assert model(graph, "RoleB").evaluable

    def test_a_policy_attached_for_certain_and_under_a_condition_is_there_for_certain(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [
                            {"Fn::If": ["Prod", {"Ref": "Role"}, {"Ref": "AWS::NoValue"}]},
                            {"Ref": "Role"},
                        ],
                        "PolicyDocument": document(READ),
                    },
                },
            },
            **CONDITIONS,
        )

        (policy,) = model(graph).identity
        assert policy.assumptions == ()

    def test_an_opaque_policy_resource_is_a_gap_of_the_role_it_names(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Other": cfn_role(),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [{"Ref": "Role"}],
                        "PolicyDocument": {"Ref": "Doc"},
                    },
                },
            },
            Parameters={"Doc": {"Type": "Json"}},
        )

        role = model(graph)

        assert role.identity[0].provenance is PolicyProvenance.OPAQUE
        assert reasons(role) == {NotEvaluableReason.POLICY_OPAQUE}
        assert role.not_evaluable[0].kind is NotEvaluableKind.ROLE
        assert "Extra#PolicyDocument" in role.not_evaluable[0].detail
        assert model(graph, "Other").evaluable

    @pytest.mark.parametrize(
        ("statement", "allow_only"),
        [(READ, True), ({"Effect": "Deny", "Action": "s3:*", "Resource": "*"}, False)],
    )
    def test_an_attachment_that_cannot_be_resolved_may_be_about_any_role(
        self, statement: dict[str, Any], allow_only: bool
    ) -> None:
        graph = template_graph(
            {
                "RoleA": cfn_role(Policies=[inline(READ)]),
                "RoleB": cfn_role(),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [{"Fn::GetAtt": ["Lookup", "RoleName"]}],
                        "PolicyDocument": document(statement),
                    },
                },
                "Lookup": {
                    "Type": "Custom::Lookup",
                    "Properties": {"ServiceToken": "arn:aws:lambda:x"},
                },
            }
        )

        for address in ("RoleA", "RoleB"):
            role = model(graph, address)
            assert NotEvaluableReason.ATTACHMENT_UNRESOLVED in reasons(role)
            stray = [p for p in role.identity if "cannot be resolved" in p.label]
            assert len(stray) == 1
            assert isinstance(stray[0].document, OpaquePolicy)
            assert stray[0].document.allow_only is allow_only
            assert "Extra#PolicyDocument" in stray[0].document.reason
        decision = iam.decide(
            model(graph, "RoleA").policy_set(), "s3:GetObject", "arn:aws:s3:::b/k"
        )
        expected = iam.Certainty.DEFINITE if allow_only else iam.Certainty.CONDITIONAL
        assert decision.certainty is expected

    @staticmethod
    def attached_by_parameter(statement: dict[str, Any], roles: object = None) -> InfraGraph:
        """Two roles, and a policy for a role whose name is typed in at deployment."""
        return template_graph(
            {
                "Named": cfn_role(RoleName="app-role", Policies=[inline(READ)]),
                "Generated": cfn_role(Policies=[inline(READ)]),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": roles if roles is not None else [{"Ref": "RoleName"}],
                        "PolicyDocument": document(statement),
                    },
                },
            },
            Parameters={"RoleName": {"Type": "String"}},
        )

    @pytest.mark.parametrize(
        "roles",
        [
            pytest.param(None, id="a parameter"),
            pytest.param([{"Fn::ImportValue": "shared-role-name"}], id="an import"),
            pytest.param([{"Ref": "RoleName"}, {"Fn::ImportValue": "other"}], id="both"),
        ],
    )
    def test_a_policy_that_only_allows_stays_with_the_role_outside_that_a_parameter_names(
        self, roles: object
    ) -> None:
        """One such attachment does not leave every role of the input not evaluable."""
        graph = self.attached_by_parameter(READ, roles)

        for address in ("Named", "Generated"):
            role = model(graph, address)
            assert role.evaluable, role.not_evaluable
            assert labels(role) == [f"{address}#Policies.0.PolicyDocument"]

    @pytest.mark.parametrize(
        "statement",
        [
            pytest.param({"Effect": "Deny", "Action": "s3:*", "Resource": "*"}, id="a Deny"),
            pytest.param({"Ref": "RoleName"}, id="a statement that cannot be read"),
        ],
    )
    def test_one_that_may_take_something_away_still_reaches_every_role(
        self, statement: dict[str, Any]
    ) -> None:
        """If the name that is typed in is that of a role here, its Deny applies to it."""
        graph = self.attached_by_parameter(statement)

        for address in ("Named", "Generated"):
            role = model(graph, address)
            assert reasons(role) == {NotEvaluableReason.ATTACHMENT_UNRESOLVED}
            stray = [policy for policy in role.identity if "cannot be resolved" in policy.label]
            assert len(stray) == 1
            assert isinstance(stray[0].document, OpaquePolicy)
            assert not stray[0].document.allow_only
            decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
            assert decision.certainty is iam.Certainty.CONDITIONAL

    @pytest.mark.parametrize(
        ("role_name", "written"),
        [
            pytest.param({"Fn::Sub": "${Env}-agent"}, {"Fn::Sub": "${Env}-agent"}, id="sub"),
            pytest.param(
                {"Fn::Sub": "${Env}-agent"},
                {"Fn::Join": ["", [{"Ref": "Env"}, "-agent"]]},
                id="sub and the same text joined",
            ),
            pytest.param(
                {"Fn::Sub": "${AWS::StackName}-${Env}"},
                {"Fn::Sub": "${AWS::StackName}-${Env}"},
                id="a pseudo parameter and a parameter",
            ),
            pytest.param(
                {"Fn::Sub": "agent-${AWS::Region}"},
                {"Fn::Sub": "agent-${AWS::Region}"},
                id="a pseudo parameter only",
            ),
            pytest.param(
                {"Fn::Sub": "${Bucket}-reader"},
                {"Fn::Sub": "${Bucket}-reader"},
                id="around the name of another resource",
            ),
            pytest.param(
                {"Fn::ImportValue": "role-name"},
                {"Fn::ImportValue": "role-name"},
                id="an import",
            ),
        ],
    )
    def test_a_role_named_by_the_very_value_that_is_its_name_is_that_role(
        self, role_name: object, written: object
    ) -> None:
        """Equal references hold equal text, however much text stands around them."""
        graph = template_graph(
            {
                "Role": cfn_role(RoleName=role_name),
                "Other": cfn_role(RoleName={"Fn::Sub": "${Env}-other"}),
                "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}},
                "ByList": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [written],
                        "PolicyDocument": document(READ),
                    },
                },
                "ByName": {
                    "Type": "AWS::IAM::RolePolicy",
                    "Properties": {
                        "PolicyName": "y",
                        "RoleName": written,
                        "PolicyDocument": document(allow("sqs:SendMessage")),
                    },
                },
            },
            Parameters={"Env": {"Type": "String"}},
        )

        role = model(graph)
        assert labels(role) == ["ByList#PolicyDocument", "ByName#PolicyDocument"]
        assert all(policy.assumptions == () for policy in role.identity)
        assert role.evaluable
        assert model(graph, "Other").identity == () and model(graph, "Other").evaluable

    @pytest.mark.parametrize(
        "written",
        [
            pytest.param({"Fn::Sub": "${Env}-agents"}, id="other text around the parameter"),
            pytest.param({"Fn::Sub": "${Stage}-agent"}, id="another parameter"),
            pytest.param({"Fn::Sub": "${Env}-agent-${Env}"}, id="the parameter once more"),
        ],
    )
    def test_a_value_that_is_not_the_name_of_the_role_is_not_that_role(
        self, written: object
    ) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(RoleName={"Fn::Sub": "${Env}-agent"}),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [written],
                        "PolicyDocument": document(
                            {"Effect": "Deny", "Action": "*", "Resource": "*"}
                        ),
                    },
                },
            },
            Parameters={"Env": {"Type": "String"}, "Stage": {"Type": "String"}},
        )

        assert "Extra#PolicyDocument" not in labels(model(graph))

    def test_a_role_named_by_the_parameter_that_is_its_own_name_is_that_role(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(RoleName={"Ref": "RoleName"}),
                "Other": cfn_role(),
                "Extra": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [{"Ref": "RoleName"}],
                        "PolicyDocument": document(READ),
                    },
                },
            },
            Parameters={"RoleName": {"Type": "String"}},
        )

        (policy,) = model(graph).identity
        assert policy.label == "Extra#PolicyDocument"
        assert policy.assumptions == ()
        assert model(graph).evaluable
        assert model(graph, "Other").evaluable

    def test_a_part_looked_up_below_a_parameter_is_not_the_parameter_itself(self) -> None:
        """Only the parameter as a whole is one text wherever it stands."""
        trusting = parse_policy_json(json.dumps(trust()))
        reading = parse_policy_json(json.dumps(document(READ)))
        assert trusting is not None and reading is not None

        def named_by(name: ir.Scalar) -> RoleModel:
            role = ir.MapValue((("AssumeRolePolicyDocument", trusting), ("RoleName", name)))
            policy = ir.MapValue((("PolicyDocument", reading), ("Roles", ir.ListValue((name,)))))
            return model(
                graph_of(
                    resource("aws_iam_role", "Role", resolved=role),
                    resource("aws_iam_policy", "Extra", resolved=policy),
                )
            )

        whole = ir.Unknown(ir.UnknownReason.PARAMETER, "Names")
        below = ir.Unknown(ir.UnknownReason.PARAMETER, "Names", (), ir.Occurrence("", 0, ("0",)))

        # The parameter that is the name of the role names that role, for certain
        certain = named_by(ir.Scalar((whole,)))
        assert labels(certain) == ["Extra#PolicyDocument"] and certain.evaluable
        # A member of it is another text: the policy is not the one of this role. It
        # only allows, so it stays with the role outside the input that the member names
        uncertain = named_by(ir.Scalar((below,)))
        assert labels(uncertain) == [] and uncertain.evaluable


class TestBoundary:
    def boundary(self, value: object, **more: Any) -> RoleModel:
        resources = {"Role": cfn_role(PermissionsBoundary=value, Policies=[inline(READ)])}
        resources.update(more.pop("resources", {}))
        return model(template_graph(resources, **more))

    def test_a_vendored_boundary_is_read(self) -> None:
        role = self.boundary(ADMIN)

        assert role.boundary is not None
        assert role.boundary.provenance is PolicyProvenance.VENDORED
        assert role.boundary.label == "Role#PermissionsBoundary"
        assert role.evaluable

    @pytest.mark.parametrize("written", [joined(ADMIN), substituted(ADMIN)])
    def test_a_vendored_boundary_written_with_the_partition_is_read(
        self, written: dict[str, Any]
    ) -> None:
        role = self.boundary(written)

        assert role.boundary is not None
        assert role.boundary.provenance is PolicyProvenance.VENDORED
        assert role.boundary.label == "Role#PermissionsBoundary"
        assert role.evaluable

    def test_such_a_boundary_is_read_when_the_partition_is_not_settled(self) -> None:
        role = self.boundary(
            joined(ADMIN),
            resources={"Topic": elsewhere("arn:aws:sns:r:1:t", "arn:aws-cn:sns:r:1:t")},
        )

        assert role.boundary is not None
        assert role.boundary.provenance is PolicyProvenance.VENDORED
        assert role.evaluable

    @pytest.mark.parametrize("value", [CUSTOMER, NOT_VENDORED, {"Ref": "Arn"}, "not-an-arn"])
    def test_a_boundary_that_cannot_be_read_is_opaque(self, value: object) -> None:
        role = self.boundary(value, Parameters={"Arn": {"Type": "String"}})

        assert role.boundary is not None
        assert isinstance(role.boundary.document, OpaquePolicy)
        assert reasons(role) == {NotEvaluableReason.BOUNDARY_OPAQUE}
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.CONDITIONAL

    def test_a_boundary_under_a_condition_only_caps(self) -> None:
        """Read as a document it would take away what the stack without it allows."""
        managed = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {"PolicyDocument": document(allow("sqs:*"))},
        }
        role = self.boundary(
            {"Fn::If": ["Prod", {"Ref": "Managed"}, {"Ref": "AWS::NoValue"}]},
            resources={"Managed": managed},
            **CONDITIONS,
        )

        assert role.boundary is not None
        assert isinstance(role.boundary.document, OpaquePolicy)
        assert NotEvaluableReason.BOUNDARY_OPAQUE in reasons(role)
        decision = iam.decide(role.policy_set(), "s3:GetObject", "arn:aws:s3:::b/k")
        assert decision.certainty is iam.Certainty.CONDITIONAL

    def test_a_boundary_that_is_also_attached_keeps_both_labels_apart(self) -> None:
        role = model(
            template_graph({"Role": cfn_role(PermissionsBoundary=ADMIN, ManagedPolicyArns=[ADMIN])})
        )

        assert [policy.label for policy in role.policies] == [
            ADMIN,
            "Role#PermissionsBoundary",
            "Role#AssumeRolePolicyDocument",
        ]


def runtime(role: object) -> dict[str, Any]:
    return {"Type": RUNTIME, "Properties": {"AgentRuntimeName": "a", "RoleArn": role}}


class TestTemplateBindings:
    def test_a_reference_binds_for_certain_and_a_shared_role_lists_both(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "RuntimeB": runtime(arn_of("Role")),
                "RuntimeA": runtime(arn_of("Role")),
                "Function": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {"Role": arn_of("Role")},
                },
            },
            kinds={"RuntimeA": "runtime", "RuntimeB": "runtime"},
        )

        assert model(graph).bound == (
            BoundResource("Function", ("Role",)),
            BoundResource("RuntimeA", ("RoleArn",)),
            BoundResource("RuntimeB", ("RoleArn",)),
        )
        assert [found.address for found, _ in graph.roles.roles_of("RuntimeA")] == ["Role"]
        assert graph.roles.unresolved == ()

    @pytest.mark.parametrize(
        ("kind", "written", "cfn_type"),
        [
            ("runtime", "RoleArn", "Runtime"),
            ("harness", "ExecutionRoleArn", "Harness"),
            ("gateway", "RoleArn", "Gateway"),
            ("code_interpreter", "ExecutionRoleArn", "CodeInterpreterCustom"),
            ("browser", "ExecutionRoleArn", "BrowserCustom"),
            ("memory", "MemoryExecutionRoleArn", "Memory"),
        ],
    )
    def test_each_kind_names_its_role_in_its_own_property(
        self, kind: str, written: str, cfn_type: str
    ) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Agent": {
                    "Type": f"AWS::BedrockAgentCore::{cfn_type}",
                    "Properties": {written: arn_of("Role")},
                },
            },
            kinds={"Agent": kind},
        )

        assert model(graph).bound == (BoundResource("Agent", (written,)),)

    def test_a_resource_without_the_kind_fact_is_not_bound(self) -> None:
        """The kind is read from the facts the normalizer writes, not from the type."""
        resources = {"Role": cfn_role(), "Runtime": runtime(arn_of("Role"))}
        parsed = CloudFormationParser().parse({"Resources": resources})
        assert model(InfraGraph.from_parsed(parsed)).bound == (
            BoundResource("Runtime", ("RoleArn",)),
        )

        # The same resource as a producer that does not normalize would hand it over
        stripped = CloudFormationParser().parse({"Resources": resources})
        for found in stripped.resources:
            found.properties = without_facts(found.properties)

        assert model(InfraGraph.from_parsed(stripped)).bound == ()

    def test_a_choice_between_roles_binds_each_under_the_condition(self) -> None:
        graph = template_graph(
            {
                "RoleA": cfn_role(),
                "RoleB": cfn_role(),
                "Runtime": runtime({"Fn::If": ["Prod", arn_of("RoleA"), arn_of("RoleB")]}),
            },
            kinds={"Runtime": "runtime"},
            **CONDITIONS,
        )

        bindings = graph.roles.roles_of("Runtime")

        assert [found.address for found, _ in bindings] == ["RoleA", "RoleB"]
        assert all(binding.certainty is ReachCertainty.CONDITIONAL for _, binding in bindings)
        assert all(
            AssumptionKind.CONDITIONAL_REFERENCE in {entry.kind for entry in binding.assumptions}
            for _, binding in bindings
        )

    def test_an_arn_built_around_the_name_of_the_role_binds_on_an_assumption(self) -> None:
        built = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${Role}"}
        graph = template_graph(
            {"Role": cfn_role(), "Runtime": runtime(built)}, kinds={"Runtime": "runtime"}
        )

        (binding,) = model(graph).bound
        assert binding.certainty is ReachCertainty.CONDITIONAL
        assert binding.assumptions[0].kind is AssumptionKind.REFERENCE_VALUE

    @pytest.mark.parametrize(
        ("role_name", "arn"),
        [
            pytest.param(
                {"Fn::Sub": "${Env}-agent"},
                "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${Env}-agent",
                id="a name built around a parameter",
            ),
            pytest.param(
                {"Fn::Sub": "${Env}-agent"},
                "arn:aws:iam::123456789012:role/service/${Env}-agent",
                id="under a path",
            ),
            pytest.param(
                {"Ref": "Env"},
                "arn:aws:iam::${AWS::AccountId}:role/${Env}",
                id="a name that is a parameter",
            ),
            pytest.param(
                "agent",
                "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/team/agent",
                id="a name written out, under a path",
            ),
        ],
    )
    def test_an_arn_built_around_the_value_that_is_the_name_of_the_role_binds_too(
        self, role_name: object, arn: str
    ) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(RoleName=role_name),
                "Other": cfn_role(RoleName={"Fn::Sub": "${Env}-other"}),
                "Runtime": runtime({"Fn::Sub": arn}),
            },
            kinds={"Runtime": "runtime"},
            Parameters={"Env": {"Type": "String"}},
        )

        (binding,) = model(graph).bound
        assert binding.address == "Runtime"
        assert binding.certainty is ReachCertainty.CONDITIONAL
        assert [entry.kind for entry in binding.assumptions] == [AssumptionKind.REFERENCE_VALUE]
        assert model(graph, "Other").bound == ()
        assert graph.roles.unresolved == ()

    @pytest.mark.parametrize(
        ("arn", "reason"),
        [
            pytest.param(
                "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/elsewhere",
                NotEvaluableReason.ROLE_NOT_IN_INPUT,
                id="a name written out that no role of the input has",
            ),
            pytest.param(
                "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/agent-${AWS::Region}",
                NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
                id="a name that is not written out may be that of a role here",
            ),
        ],
    )
    def test_whether_such_an_arn_names_a_role_outside_the_input(
        self, arn: str, reason: NotEvaluableReason
    ) -> None:
        graph = template_graph(
            {"Role": cfn_role(RoleName="agent-us-east-1"), "Runtime": runtime({"Fn::Sub": arn})},
            kinds={"Runtime": "runtime"},
        )

        assert model(graph).bound == ()
        (unresolved,) = graph.roles.unresolved
        assert unresolved.reason is reason

    def test_an_arn_built_around_another_value_names_no_role_of_the_input(self) -> None:
        built = {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/${Env}-agents"}
        graph = template_graph(
            {"Role": cfn_role(RoleName={"Fn::Sub": "${Env}-agent"}), "Runtime": runtime(built)},
            kinds={"Runtime": "runtime"},
            Parameters={"Env": {"Type": "String"}},
        )

        assert model(graph).bound == ()
        (unresolved,) = graph.roles.unresolved
        assert unresolved.reason is NotEvaluableReason.ROLE_REFERENCE_UNKNOWN

    @pytest.mark.parametrize(
        ("written", "reason", "text"),
        [
            (
                "arn:aws:iam::123456789012:role/elsewhere",
                NotEvaluableReason.ROLE_NOT_IN_INPUT,
                "arn:aws:iam::123456789012:role/elsewhere",
            ),
            ({"Ref": "RoleArn"}, NotEvaluableReason.ROLE_NOT_IN_INPUT, "<param:RoleArn>"),
            (
                {"Fn::ImportValue": "SharedRoleArn"},
                NotEvaluableReason.ROLE_NOT_IN_INPUT,
                "<import:SharedRoleArn>",
            ),
            (
                {"Fn::GetAtt": ["Lookup", "RoleArn"]},
                NotEvaluableReason.ROLE_REFERENCE_UNKNOWN,
                "<node:Lookup#attr:RoleArn>",
            ),
        ],
    )
    def test_a_role_the_graph_cannot_name_is_listed_and_bound_to_nothing(
        self, written: object, reason: NotEvaluableReason, text: str
    ) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Runtime": runtime(written),
                "Lookup": {
                    "Type": "Custom::Lookup",
                    "Properties": {"ServiceToken": "arn:aws:lambda:x"},
                },
            },
            kinds={"Runtime": "runtime"},
            Parameters={"RoleArn": {"Type": "String"}},
        )

        (entry,) = graph.roles.unresolved
        assert (entry.resource, entry.attribute, entry.reason, entry.text) == (
            "Runtime",
            ("RoleArn",),
            reason,
            text,
        )
        assert model(graph).bound == ()
        assert graph.roles.roles_of("Runtime") == ()

    def test_a_runtime_that_was_cut_short_may_run_as_any_role(self) -> None:
        graph = graph_of(
            resource("aws_iam_role", "Role", {"AssumeRolePolicyDocument": trust()}),
            resource(
                "aws_bedrockagentcore_agent_runtime",
                "Runtime",
                {"_tc": {"kind": "runtime"}},
                truncated=True,
            ),
        )

        (entry,) = graph.roles.unresolved
        assert (entry.resource, entry.attribute) == ("Runtime", ("RoleArn",))
        assert entry.reason is NotEvaluableReason.ROLE_REFERENCE_UNKNOWN
        assert entry.candidates == ()

    def test_an_interpreter_without_a_role_is_neither_bound_nor_unresolved(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Interpreter": {
                    "Type": "AWS::BedrockAgentCore::CodeInterpreterCustom",
                    "Properties": {"Name": "i"},
                },
            },
            kinds={"Interpreter": "code_interpreter"},
        )

        assert model(graph).bound == ()
        assert graph.roles.unresolved == ()


def role_block(name: str = "agent", **expressions: Any) -> dict[str, Any]:
    return block(
        "aws_iam_role",
        name,
        expressions={"name": const(name), "assume_role_policy": const(TRUST_JSON), **expressions},
    )


def planned_role(name: str = "agent", **values: Any) -> dict[str, Any]:
    return planned("aws_iam_role", name, name=name, assume_role_policy=TRUST_JSON, **values)


# What a real plan marks as unknown on a role that sets neither attribute
COMPUTED_ROLE = {"arn": True, "id": True, "inline_policy": True, "managed_policy_arns": True}


def role_change(name: str = "agent", **unknown: Any) -> dict[str, Any]:
    return change(f"aws_iam_role.{name}", {**COMPUTED_ROLE, **unknown})


class TestPlanRole:
    def test_a_role_of_a_real_plan_is_evaluable_although_the_provider_computes_two_lists(
        self,
    ) -> None:
        graph = InfraGraph.from_parsed(
            detect_and_parse(FIXTURES / "agentcore" / "for_each_roles" / "plan.json")
        )

        for role in graph.roles.roles:
            assert role.evaluable, role.not_evaluable
            assert role.boundary is None
            (policy,) = role.identity
            assert policy.provenance is PolicyProvenance.RECOVERED_ASSUMED
        # Each inline policy reached the role of its own key and no other
        assert {role.address: labels(role) for role in graph.roles.roles} == {
            'aws_iam_role.agent["billing"]': ['aws_iam_role_policy.agent["billing"]#policy'],
            'aws_iam_role.agent["support"]': ['aws_iam_role_policy.agent["support"]#policy'],
        }

    def test_a_name_the_plan_knows_binds_the_policy_for_certain(self) -> None:
        graph = plan_graph(
            plan(
                [
                    planned_role(),
                    planned(
                        "aws_iam_role_policy", "p", role="agent", policy=json.dumps(document(READ))
                    ),
                ],
                [
                    role_block(),
                    block(
                        "aws_iam_role_policy",
                        "p",
                        expressions={"role": refs("aws_iam_role.agent.name", "aws_iam_role.agent")},
                    ),
                ],
                changes=[role_change(), change("aws_iam_role_policy.p", {"id": True})],
            )
        )

        role = model(graph, "aws_iam_role.agent")

        (policy,) = role.identity
        assert policy.label == "aws_iam_role_policy.p#policy"
        assert policy.assumptions == ()
        assert role.evaluable

    def test_a_computed_reference_binds_on_the_assumption_that_it_is_the_attribute(self) -> None:
        graph = plan_graph(
            plan(
                [
                    planned_role(),
                    planned("aws_iam_role_policy", "p", policy=json.dumps(document(READ))),
                ],
                [
                    role_block(),
                    block(
                        "aws_iam_role_policy",
                        "p",
                        expressions={"role": refs("aws_iam_role.agent.id", "aws_iam_role.agent")},
                    ),
                ],
                changes=[
                    role_change(),
                    change("aws_iam_role_policy.p", {"id": True, "role": True}),
                ],
            )
        )

        (policy,) = model(graph, "aws_iam_role.agent").identity
        assert [entry.kind for entry in policy.assumptions] == [AssumptionKind.COMPUTED_READ]
        assert policy.certainty_cap is ReachCertainty.CONDITIONAL

    def test_two_roles_of_one_name_leave_open_which_is_meant(self) -> None:
        graph = plan_graph(
            plan(
                [
                    planned("aws_iam_role", "a", name="same", assume_role_policy=TRUST_JSON),
                    planned("aws_iam_role", "b", name="same", assume_role_policy=TRUST_JSON),
                    planned(
                        "aws_iam_role_policy", "p", role="same", policy=json.dumps(document(READ))
                    ),
                ],
                [],
                changes=[role_change("a"), role_change("b"), change("aws_iam_role_policy.p", {})],
            )
        )

        for address in ("aws_iam_role.a", "aws_iam_role.b"):
            (policy,) = model(graph, address).identity
            assert policy.assumptions[0].kind is AssumptionKind.CONDITIONAL_REFERENCE

    def test_inline_blocks_and_attachments_of_a_plan(self) -> None:
        managed = json.dumps(document(allow("sqs:SendMessage")))
        graph = plan_graph(
            plan(
                [
                    planned_role(
                        inline_policy=[{"name": "i", "policy": json.dumps(document(READ))}, {}],
                        managed_policy_arns=[ADMIN],
                        permissions_boundary=None,
                    ),
                    planned("aws_iam_policy", "m", name="m", policy=managed),
                    planned("aws_iam_role_policy_attachment", "a", role="agent"),
                    planned(
                        "aws_iam_policy_attachment",
                        "b",
                        name="b",
                        roles=["agent", "other"],
                        policy_arn=WITH_DENY,
                    ),
                    planned(
                        "aws_iam_role_policy_attachments_exclusive",
                        "c",
                        role_name="agent",
                        policy_arns=[NOT_VENDORED],
                    ),
                ],
                [
                    role_block(),
                    block(
                        "aws_iam_role_policy_attachment",
                        "a",
                        expressions={
                            "policy_arn": refs("aws_iam_policy.m.arn", "aws_iam_policy.m")
                        },
                    ),
                ],
                changes=[
                    change("aws_iam_role.agent", {"arn": True, "id": True}),
                    change("aws_iam_policy.m", {"arn": True, "id": True}),
                    change("aws_iam_role_policy_attachment.a", {"policy_arn": True}),
                    change("aws_iam_policy_attachment.b", {}),
                    change("aws_iam_role_policy_attachments_exclusive.c", {}),
                ],
            )
        )

        role = model(graph, "aws_iam_role.agent")

        assert labels(role) == sorted(
            [
                "aws_iam_role.agent#inline_policy.0.policy",
                "aws_iam_policy.m#policy",
                ADMIN,
                WITH_DENY,
                NOT_VENDORED,
            ]
        )
        attached = role.policy("aws_iam_policy.m#policy")
        assert attached is not None
        assert [entry.kind for entry in attached.assumptions] == [AssumptionKind.COMPUTED_READ]
        assert role.managed_vendored == (ADMIN,)
        assert role.managed_allow_only == (NOT_VENDORED,)
        assert role.managed_capping == (WITH_DENY,)
        assert role.boundary is None

    @pytest.mark.parametrize("arn", [ADMIN, BASIC_EXECUTION, SERVICE_LINKED])
    def test_an_arn_a_plan_builds_from_the_partition_data_source_is_text(self, arn: str) -> None:
        """``"arn:${data.aws_partition.current.partition}:iam::aws:policy/..."``.

        Terraform reads the data source while it plans, so the plan holds the ARN as
        text, and the configuration that it reads the data source.
        """
        through = refs("data.aws_partition.current.partition", "data.aws_partition.current")
        graph = plan_graph(
            plan(
                [
                    planned_role("listing", managed_policy_arns=[arn]),
                    planned_role("attached"),
                    planned("aws_iam_role_policy_attachment", "a", role="attached", policy_arn=arn),
                ],
                [
                    role_block("listing", managed_policy_arns=through),
                    role_block("attached"),
                    block(
                        "aws_iam_role_policy_attachment",
                        "a",
                        expressions={"role": const("attached"), "policy_arn": through},
                    ),
                    block("aws_partition", "current", mode="data"),
                ],
                changes=[
                    role_change("listing", managed_policy_arns=False),
                    role_change("attached"),
                    change("aws_iam_role_policy_attachment.a", {"id": True}),
                ],
            )
        )

        for address in ("aws_iam_role.listing", "aws_iam_role.attached"):
            role = model(graph, address)
            assert role.managed_vendored == (arn,), address
            assert role.evaluable, role.not_evaluable
            (policy,) = role.identity
            assert policy.provenance is PolicyProvenance.VENDORED

    def test_a_plan_without_unknown_marks_cannot_show_that_nothing_else_is_attached(self) -> None:
        graph = plan_graph(plan([planned_role()], [role_block()]))

        role = model(graph, "aws_iam_role.agent")

        assert reasons(role) == {
            NotEvaluableReason.POLICY_OPAQUE,
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
            NotEvaluableReason.BOUNDARY_OPAQUE,
        }

    def test_a_runtime_of_a_plan_is_bound_through_a_computed_read(self) -> None:
        graph = plan_graph(
            plan(
                [
                    planned_role(),
                    planned("aws_bedrockagentcore_agent_runtime", "a", agent_runtime_name="a"),
                ],
                [
                    role_block(),
                    block(
                        "aws_bedrockagentcore_agent_runtime",
                        "a",
                        expressions={
                            "role_arn": refs("aws_iam_role.agent.arn", "aws_iam_role.agent")
                        },
                    ),
                ],
                changes=[
                    role_change(),
                    change("aws_bedrockagentcore_agent_runtime.a", {"role_arn": True}),
                ],
            ),
            kinds={"aws_bedrockagentcore_agent_runtime.a": "runtime"},
        )

        (binding,) = model(graph, "aws_iam_role.agent").bound
        assert binding.address == "aws_bedrockagentcore_agent_runtime.a"
        assert binding.attribute == ("role_arn",)
        assert binding.certainty is ReachCertainty.CONDITIONAL
        assert [entry.kind for entry in binding.assumptions] == [AssumptionKind.COMPUTED_READ]

    def test_an_arn_the_plan_states_for_the_role_binds_for_certain(self) -> None:
        arn = "arn:aws:iam::123456789012:role/agent"
        graph = plan_graph(
            plan(
                [
                    planned_role(arn=arn),
                    planned("aws_bedrockagentcore_agent_runtime", "a", role_arn=arn),
                    planned(
                        "aws_bedrockagentcore_agent_runtime",
                        "b",
                        role_arn="arn:aws:iam::999999999999:role/agent",
                    ),
                    planned(
                        "aws_bedrockagentcore_agent_runtime",
                        "c",
                        role_arn="arn:aws:iam::123456789012:role/other",
                    ),
                ],
                [],
                changes=[
                    change("aws_iam_role.agent", {}),
                    change("aws_bedrockagentcore_agent_runtime.a", {}),
                    change("aws_bedrockagentcore_agent_runtime.b", {}),
                    change("aws_bedrockagentcore_agent_runtime.c", {}),
                ],
            ),
            kinds={f"aws_bedrockagentcore_agent_runtime.{name}": "runtime" for name in "abc"},
        )

        bound = {entry.address: entry for entry in model(graph, "aws_iam_role.agent").bound}

        assert bound["aws_bedrockagentcore_agent_runtime.a"].certainty is ReachCertainty.DEFINITE
        # The same name in an ARN of another account is that role only on an assumption
        other = bound["aws_bedrockagentcore_agent_runtime.b"]
        assert other.assumptions[0].kind is AssumptionKind.REFERENCE_VALUE
        (outside,) = graph.roles.unresolved
        assert outside.resource == "aws_bedrockagentcore_agent_runtime.c"
        assert outside.reason is NotEvaluableReason.ROLE_NOT_IN_INPUT


ROLE_ARN = "arn:aws:iam::123456789012:role/agent"
WRITTEN_OUT = {"name": const("fixed"), "policy": const(json.dumps(document(READ)))}


class TestInlinePoliciesAPlanDoesNotShow:
    """``dynamic "inline_policy"`` whose ``for_each`` is not known when the plan is made.

    A plan does not record a ``dynamic`` block, and marks the whole set as unknown. The
    shapes below are what ``terraform show -json`` holds in each case, written by hand.
    """

    def open_role(self, graph: InfraGraph) -> RoleModel:
        role = model(graph, "aws_iam_role.agent")
        (policy,) = role.identity
        assert policy.label == "aws_iam_role.agent#inline_policy"
        assert isinstance(policy.document, OpaquePolicy) and not policy.document.allow_only
        assert reasons(role) == {NotEvaluableReason.POLICY_OPAQUE}
        node = graph.get_node("aws_iam_role.agent")
        assert node is not None and node.properties["_tc"]["grants_all_actions"] == "unknown"
        return role

    def test_blocks_written_out_beside_the_generated_ones_leave_the_role_open(self) -> None:
        """The configuration assigns the argument, so the unknown set is not the provider's."""
        graph = plan_graph(
            plan(
                [planned_role()],
                [role_block(inline_policy=[WRITTEN_OUT])],
                changes=[role_change()],
            )
        )

        self.open_role(graph)

    def test_a_role_that_exists_already_and_whose_blocks_the_plan_leaves_open(self) -> None:
        """A provider that manages none plans the ones the role has; unknown is set on apply."""
        graph = plan_graph(
            plan(
                [planned_role(arn=ROLE_ARN, id="agent", managed_policy_arns=[])],
                [role_block()],
                changes=[change("aws_iam_role.agent", {"inline_policy": True})],
            )
        )

        role = self.open_role(graph)
        (policy,) = role.identity
        assert isinstance(policy.document, OpaquePolicy)
        assert "dynamic block" in policy.document.reason
        # What the role's other policies allow is capped: a generated block may deny it
        assert role.managed_capping == ()

    def test_a_list_of_managed_policies_such_a_role_leaves_open_may_hold_anything(self) -> None:
        graph = plan_graph(
            plan(
                [planned_role(arn=ROLE_ARN, id="agent", inline_policy=[])],
                [role_block()],
                changes=[change("aws_iam_role.agent", {"managed_policy_arns": True})],
            )
        )

        role = model(graph, "aws_iam_role.agent")
        assert reasons(role) == {NotEvaluableReason.MANAGED_POLICY_UNKNOWN}
        assert role.managed_capping == ("aws_iam_role.agent#managed_policy_arns",)

    def test_a_plan_that_creates_the_role_cannot_show_them(self) -> None:
        """The limit that is left: this is also what a role without inline policies looks like.

        See the module docstring of ``threatcode.iam.assembly``. The role is read as one
        that sets no inline policy; this test holds that reading in place, so that a
        change to it is a decision and not an accident.
        """
        graph = plan_graph(plan([planned_role()], [role_block()], changes=[role_change()]))

        role = model(graph, "aws_iam_role.agent")
        assert role.identity == () and role.evaluable

    @pytest.mark.parametrize("attribute", ["inline_policy", "managed_policy_arns"])
    def test_a_value_that_reads_something_is_one_an_expression_sets(self, attribute: str) -> None:
        """Only a value with no expression behind it is the provider's to compute."""
        reading = ir.Unknown(
            ir.UnknownReason.COMPUTED,
            "",
            (ir.NodeAttribute("aws_s3_bucket.b", "arn"),),
            ir.Occurrence("aws_iam_role.agent", 0),
        )
        resolved = ir.MapValue(
            (
                ("name", text_scalar("agent")),
                ("assume_role_policy", text_scalar(TRUST_JSON)),
                (attribute, ir.Scalar((reading,))),
            )
        )
        graph = graph_of(
            resource("aws_iam_role", "aws_iam_role.agent", resolved=resolved),
            resource("aws_s3_bucket", "aws_s3_bucket.b"),
            format_type="terraform_plan",
        )

        role = model(graph, "aws_iam_role.agent")
        assert not role.evaluable
        assert all(isinstance(policy.document, OpaquePolicy) for policy in role.identity)
        assert len(role.identity) == 1


WILD_JSON = json.dumps(document(allow("*")))
READ_JSON = json.dumps(document(READ))


def existing_role(*blocks: dict[str, Any], **values: Any) -> dict[str, Any]:
    """A role that exists, as the state holds it: the provider lists its inline policies."""
    state = {"arn": ROLE_ARN, "id": "agent", "managed_policy_arns": [], "permissions_boundary": ""}
    return planned_role(inline_policy=list(blocks), **{**state, **values})


def role_policy(name: str, policy: str, role: str = "agent", **values: Any) -> dict[str, Any]:
    return planned("aws_iam_role_policy", name, name=name, role=role, policy=policy, **values)


class TestARoleThatExistsAlready:
    """An update plan: the planned values of a role repeat what its policy resources state.

    The provider reads every inline policy of a role into ``inline_policy`` when the
    configuration does not set the argument, so the state lists the policy of an
    ``aws_iam_role_policy`` a second time. Written by hand after that behaviour; no
    Terraform ran.
    """

    def update(self, *resources: dict[str, Any]) -> InfraGraph:
        return plan_graph(
            plan(
                list(resources),
                [role_block()],
                changes=[change(str(entry["address"]), {}) for entry in resources],
            )
        )

    def test_a_block_with_the_name_of_a_policy_resource_is_that_policy_read_once(self) -> None:
        graph = self.update(
            existing_role({"name": "wild", "policy": WILD_JSON}), role_policy("wild", WILD_JSON)
        )

        role = model(graph, "aws_iam_role.agent")
        assert labels(role) == ["aws_iam_role_policy.wild#policy"]
        assert role.evaluable and role.boundary is None
        tc = {address: node.properties.get("_tc", {}) for address, node in graph.nodes.items()}
        assert "grants_all_actions" not in tc["aws_iam_role.agent"]
        assert tc["aws_iam_role_policy.wild"] == {"grants_all_actions": True}

    def test_what_the_plan_deploys_is_the_document_of_the_resource(self) -> None:
        """The block holds what the last refresh found; the resource what is planned."""
        graph = self.update(
            existing_role({"name": "p", "policy": WILD_JSON}), role_policy("p", READ_JSON)
        )

        role = model(graph, "aws_iam_role.agent")
        assert labels(role) == ["aws_iam_role_policy.p#policy"]
        decision = iam.decide(role.policy_set(), "iam:CreateUser", "*")
        assert decision.certainty is None

    def test_a_block_no_policy_resource_states_is_the_role_s_own(self) -> None:
        graph = self.update(
            existing_role(
                {"name": "by-hand", "policy": WILD_JSON}, {"name": "p", "policy": READ_JSON}
            ),
            role_policy("p", READ_JSON),
        )

        role = model(graph, "aws_iam_role.agent")
        assert labels(role) == [
            "aws_iam_role.agent#inline_policy.0.policy",
            "aws_iam_role_policy.p#policy",
        ]
        node = graph.get_node("aws_iam_role.agent")
        assert node is not None and node.properties["_tc"]["grants_all_actions"] is True

    def test_a_policy_resource_of_another_role_or_of_an_unknown_name_takes_no_block(self) -> None:
        other = planned_role("other", arn="arn:aws:iam::123456789012:role/other")
        unnamed = planned("aws_iam_role_policy", "generated", role="agent", policy=READ_JSON)
        resources = [
            existing_role({"name": "p", "policy": WILD_JSON}),
            other,
            role_policy("p", READ_JSON, role="other"),
            unnamed,
        ]
        graph = plan_graph(
            plan(
                resources,
                [role_block(), role_block("other")],
                changes=[
                    change("aws_iam_role.agent", {}),
                    change("aws_iam_role.other", {}),
                    change("aws_iam_role_policy.p", {}),
                    change("aws_iam_role_policy.generated", {"name": True}),
                ],
            )
        )

        assert labels(model(graph, "aws_iam_role.agent")) == [
            "aws_iam_role.agent#inline_policy.0.policy",
            "aws_iam_role_policy.generated#policy",
        ]

    def test_a_policy_resource_that_names_the_role_on_an_assumption_takes_no_block(self) -> None:
        """Only a policy that is on the role for certain stands for the block of its name."""
        resources = [
            existing_role({"name": "p", "policy": WILD_JSON}),
            planned("aws_iam_role_policy", "p", name="p", policy=READ_JSON),
        ]
        graph = plan_graph(
            plan(
                resources,
                [
                    role_block(),
                    block(
                        "aws_iam_role_policy",
                        "p",
                        expressions={"role": refs("aws_iam_role.agent.name", "aws_iam_role.agent")},
                    ),
                ],
                changes=[
                    change("aws_iam_role.agent", {}),
                    change("aws_iam_role_policy.p", {"role": True}),
                ],
            )
        )

        role = model(graph, "aws_iam_role.agent")
        assert labels(role) == [
            "aws_iam_role.agent#inline_policy.0.policy",
            "aws_iam_role_policy.p#policy",
        ]
        attached = role.policy("aws_iam_role_policy.p#policy")
        assert attached is not None and attached.assumptions

    def test_a_template_role_keeps_the_policies_it_writes_itself(self) -> None:
        """A template has no state: what a role lists is what the template sets."""
        graph = template_graph(
            {
                "Role": cfn_role(Policies=[named_inline("p", allow("*"))]),
                "Extra": {
                    "Type": "AWS::IAM::RolePolicy",
                    "Properties": {
                        "PolicyName": "p",
                        "RoleName": {"Ref": "Role"},
                        "PolicyDocument": document(READ),
                    },
                },
            }
        )

        assert labels(model(graph)) == ["Extra#PolicyDocument", "Role#Policies.0.PolicyDocument"]

    def test_a_boundary_the_provider_states_as_empty_text_is_not_set(self) -> None:
        graph = self.update(existing_role(permissions_boundary=""))

        role = model(graph, "aws_iam_role.agent")
        assert role.boundary is None and role.evaluable


class TestWhatWasCutShort:
    def test_a_truncated_graph_leaves_no_role_evaluable(self) -> None:
        graph = graph_of(
            resource("aws_iam_role", "A", {"AssumeRolePolicyDocument": trust()}),
            resource("aws_iam_role", "B", {"AssumeRolePolicyDocument": trust()}),
            resolution_truncated=True,
        )

        for address in ("A", "B"):
            assert reasons(model(graph, address)) == {NotEvaluableReason.RESOLUTION_TRUNCATED}

    def test_a_role_on_which_the_budget_ran_out_is_opaque(self) -> None:
        graph = graph_of(
            resource("aws_iam_role", "Cut", {"AssumeRolePolicyDocument": trust()}, truncated=True),
            resource("aws_iam_role", "Whole", {"AssumeRolePolicyDocument": trust()}),
        )

        role = model(graph, "Cut")

        assert isinstance(role.trust.document, OpaquePolicy)
        assert [isinstance(p.document, OpaquePolicy) for p in role.identity] == [True]
        assert reasons(role) == {
            NotEvaluableReason.RESOLUTION_TRUNCATED,
            NotEvaluableReason.POLICY_OPAQUE,
            NotEvaluableReason.TRUST_POLICY_OPAQUE,
        }
        assert model(graph, "Whole").evaluable

    @pytest.mark.parametrize(
        ("resolved", "reason"),
        [
            (unreadable_properties("Role"), NotEvaluableReason.PROPERTIES_UNREADABLE),
            (
                unknown_as_a_whole("Role", ir.UnknownReason.TRANSFORM, "a macro"),
                NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
            ),
            (
                unknown_as_a_whole("Role", ir.UnknownReason.BUDGET),
                NotEvaluableReason.RESOLUTION_TRUNCATED,
            ),
        ],
    )
    def test_a_role_that_is_unknown_as_a_whole_is_not_read_as_stating_nothing(
        self, resolved: ir.MapValue, reason: NotEvaluableReason
    ) -> None:
        graph = graph_of(resource("aws_iam_role", "Role", resolved=resolved))

        role = model(graph)

        assert reason in reasons(role)
        assert isinstance(role.trust.document, OpaquePolicy)
        assert len(role.identity) == 1

    def test_a_policy_resource_that_was_cut_short_may_apply_to_every_role(self) -> None:
        graph = graph_of(
            resource("aws_iam_role", "A", {"AssumeRolePolicyDocument": trust()}),
            resource("aws_iam_role", "B", {"AssumeRolePolicyDocument": trust()}),
            resource("aws_iam_policy", "P", {"PolicyDocument": document(READ)}, truncated=True),
        )

        for address in ("A", "B"):
            role = model(graph, address)
            assert reasons(role) == {NotEvaluableReason.ATTACHMENT_UNRESOLVED}
            (stray,) = role.identity
            assert isinstance(stray.document, OpaquePolicy) and not stray.document.allow_only

    def test_many_unresolved_attachments_stay_one_policy_per_role(self) -> None:
        resources = [
            resource("aws_iam_role", f"R{n}", {"AssumeRolePolicyDocument": trust()})
            for n in range(40)
        ]
        resources += [
            resource("aws_iam_policy", f"P{n}", {"PolicyDocument": document(READ)}, truncated=True)
            for n in range(40)
        ]

        graph = graph_of(*resources)

        assert all(len(role.identity) == 1 for role in graph.roles.roles)
        assert all(len(role.not_evaluable) == 1 for role in graph.roles.roles)


TWO_CONDITIONS = {
    "Conditions": {
        "Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
        "Big": {"Fn::Equals": [{"Ref": "AWS::Partition"}, "aws"]},
    }
}


def under(condition: str | None, definition: dict[str, Any]) -> dict[str, Any]:
    """A template resource that is created only when ``condition`` holds; always, for None."""
    return definition if condition is None else {**definition, "Condition": condition}


def extra_policy(*statements: dict[str, Any], roles: list[Any]) -> dict[str, Any]:
    properties = {"PolicyName": "x", "Roles": roles, "PolicyDocument": document(*statements)}
    return {"Type": "AWS::IAM::Policy", "Properties": properties}


class TestWhatTheInputHoldsBeyondTheGraph:
    """Resources the graph does not hold may attach policies to the roles it does hold."""

    SERVERLESS = "AWS::Serverless-2016-10-31"
    FUNCTION = {
        "Type": "AWS::Serverless::Function",
        "Properties": {"Handler": "index.handler", "Runtime": "python3.13", "CodeUri": "."},
    }
    FOR_EACH = {
        "Fn::ForEach::Topics": [
            "Name",
            ["a", "b"],
            {"Topic${Name}": {"Type": "AWS::SNS::Topic", "Properties": {}}},
        ]
    }

    def unseen(self, role: RoleModel) -> list[RolePolicy]:
        return [policy for policy in role.identity if "the input does not show" in policy.label]

    @pytest.mark.parametrize(
        ("more", "sections", "named"),
        [
            ({"Fn": FUNCTION}, {"Transform": SERVERLESS}, SERVERLESS),
            (FOR_EACH, {"Transform": "AWS::LanguageExtensions"}, "Fn::ForEach::Topics"),
        ],
        ids=["serverless", "for each"],
    )
    def test_what_a_transform_generates_may_be_attached_to_every_role(
        self, more: dict[str, Any], sections: dict[str, Any], named: str
    ) -> None:
        graph = template_graph(
            {"A": cfn_role(Policies=[inline(READ)]), "B": cfn_role(), **more}, **sections
        )

        assert graph.gaps, "the parser reports what the template generates"
        for address in ("A", "B"):
            role = model(graph, address)
            (gap,) = [g for g in role.not_evaluable if "not in the input" in g.detail]
            assert gap.reason is NotEvaluableReason.REWRITTEN_BY_TRANSFORM
            assert named in gap.detail
            # No scan of the template can read what is generated: the scan is complete
            assert not gap.reason.leaves_scan_incomplete
            (policy,) = self.unseen(role)
            assert isinstance(policy.document, OpaquePolicy) and not policy.document.allow_only
            assert policy.provenance is PolicyProvenance.OPAQUE

    def test_what_such_a_role_allows_is_conditional_at_most(self) -> None:
        resources = {"A": cfn_role(Policies=[inline(READ)])}
        plain = model(template_graph(resources), "A")
        generating = model(
            template_graph({**resources, "Fn": self.FUNCTION}, Transform=self.SERVERLESS), "A"
        )
        bucket = "arn:aws:s3:::bucket/key"

        assert iam.decide(plain.policy_set(), "s3:GetObject", bucket).certainty is (
            iam.Certainty.DEFINITE
        )
        # A policy the transform generates may hold a Deny for the same request
        assert iam.decide(generating.policy_set(), "s3:GetObject", bucket).certainty is (
            iam.Certainty.CONDITIONAL
        )
        assert plain.evaluable and not generating.evaluable

    def test_a_template_that_generates_nothing_leaves_its_roles_as_they_are(self) -> None:
        graph = template_graph({"A": cfn_role(Policies=[inline(READ)])})

        assert graph.gaps == []
        assert model(graph, "A").evaluable
        assert self.unseen(model(graph, "A")) == []

    def test_a_module_that_was_not_read_is_input_that_was_not_analyzed(self) -> None:
        """The resources of a module nested too deeply may attach policies as well."""
        role = planned("aws_iam_role", "agent", name="agent", assume_role_policy=TRUST_JSON)
        deepest: dict[str, Any] = {"address": "module.deep", "resources": []}
        for _ in range(60):
            deepest = {"address": "module.outer", "resources": [], "child_modules": [deepest]}
        changes = [change("aws_iam_role.agent", {})]
        graph = plan_graph(
            plan([role], [block("aws_iam_role", "agent")], child_modules=[deepest], changes=changes)
        )

        assert [gap.reason for gap in graph.gaps] == [ir.GapReason.MODULES_TOO_DEEP]
        found = model(graph, "aws_iam_role.agent")
        (gap,) = [g for g in found.not_evaluable if "not in the input" in g.detail]
        assert gap.reason is NotEvaluableReason.RESOLUTION_TRUNCATED
        assert gap.reason.leaves_scan_incomplete
        assert len(self.unseen(found)) == 1

    def test_a_gap_that_is_about_single_resources_adds_nothing_to_the_roles(self) -> None:
        """Entries that are no resources and unreadable properties say so themselves."""
        unreadable = {"Type": "AWS::S3::Bucket", "Properties": 7}
        graph = template_graph({"A": cfn_role(), "Odd": "not a resource", "Bad": unreadable})

        assert {gap.reason for gap in graph.gaps} == {
            ir.GapReason.ENTRIES_NOT_RESOURCES,
            ir.GapReason.PROPERTIES_NOT_READABLE,
        }
        assert model(graph, "A").evaluable


class TestResourcesThatExistUnderACondition:
    """What a resource with a ``Condition`` says about a role holds only while it is there."""

    # (the condition of the role, the condition of the resource that names it, certain)
    PAIRS = [
        pytest.param(None, None, True, id="neither"),
        pytest.param(None, "Prod", False, id="the resource only"),
        pytest.param("Prod", "Prod", True, id="both under the same condition"),
        pytest.param("Big", "Prod", False, id="each under its own condition"),
        pytest.param("Prod", None, True, id="the role only"),
    ]

    @pytest.mark.parametrize(("of_role", "of_policy", "certain"), PAIRS)
    def test_a_policy_resource_under_a_condition_applies_under_that_condition(
        self, of_role: str | None, of_policy: str | None, certain: bool
    ) -> None:
        graph = template_graph(
            {
                "Role": under(of_role, cfn_role()),
                "Extra": under(of_policy, extra_policy(READ, roles=[{"Ref": "Role"}])),
            },
            **TWO_CONDITIONS,
        )

        (policy,) = model(graph).identity
        granted = iam.grants(model(graph).policy_set(), "s3:GetObject")

        assert isinstance(policy.document, Policy)
        assert [s.assumed for s in policy.document.statements] == [not certain]
        expected = iam.Certainty.DEFINITE if certain else iam.Certainty.CONDITIONAL
        assert [grant.certainty for grant in granted] == [expected]
        if certain:
            assert policy.assumptions == ()
            assert policy.certainty_cap is ReachCertainty.DEFINITE
        else:
            (assumption,) = policy.assumptions
            assert assumption.kind is AssumptionKind.CONDITIONAL_REFERENCE
            assert assumption.subject == "Extra"
            assert "the condition Prod" in assumption.text
            assert policy.certainty_cap is ReachCertainty.CONDITIONAL
        # The role was read in full either way: a condition is no gap
        assert model(graph).evaluable

    def test_a_deny_of_such_a_policy_may_apply_and_does_not_take_the_allow_away(self) -> None:
        deny = {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*"}
        graph = template_graph(
            {
                "Role": cfn_role(Policies=[inline(READ)]),
                "Extra": under("Prod", extra_policy(deny, roles=[{"Ref": "Role"}])),
            },
            **TWO_CONDITIONS,
        )

        granted = iam.grants(model(graph).policy_set(), "s3:GetObject")

        assert [grant.certainty for grant in granted] == [iam.Certainty.CONDITIONAL]

    def test_a_managed_policy_resource_under_a_condition_names_its_roles_under_it(self) -> None:
        managed = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {"PolicyDocument": document(READ), "Roles": [{"Ref": "Role"}]},
        }
        graph = template_graph(
            {"Role": cfn_role(), "Managed": under("Prod", managed)}, **TWO_CONDITIONS
        )

        (policy,) = model(graph).identity

        assert [entry.subject for entry in policy.assumptions] == ["Managed"]

    def test_a_policy_a_role_lists_itself_is_attached_whenever_the_role_exists(self) -> None:
        """A reference to a resource that is not created fails the deployment as a whole."""
        managed = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {"PolicyDocument": document(READ)},
        }
        graph = template_graph(
            {
                "Role": under("Big", cfn_role(ManagedPolicyArns=[{"Ref": "Managed"}])),
                "Managed": under("Prod", managed),
            },
            **TWO_CONDITIONS,
        )

        (policy,) = model(graph).identity

        assert policy.assumptions == ()
        assert not any(s.assumed for s in statements_of(policy))

    @pytest.mark.parametrize(("of_role", "of_runtime", "certain"), PAIRS)
    def test_a_runtime_under_a_condition_runs_as_its_role_under_that_condition(
        self, of_role: str | None, of_runtime: str | None, certain: bool
    ) -> None:
        graph = template_graph(
            {
                "Role": under(of_role, cfn_role()),
                "Runtime": under(of_runtime, runtime(arn_of("Role"))),
            },
            kinds={"Runtime": "runtime"},
            **TWO_CONDITIONS,
        )

        (binding,) = model(graph).bound

        if certain:
            assert binding == BoundResource("Runtime", ("RoleArn",))
        else:
            assert binding.certainty is ReachCertainty.CONDITIONAL
            (assumption,) = binding.assumptions
            assert assumption.kind is AssumptionKind.CONDITIONAL_REFERENCE
            assert assumption.subject == "Runtime"
            assert "Runtime is created only when the condition Prod" in assumption.text
        assert graph.roles.unresolved == ()

    def test_a_reference_under_a_condition_in_such_a_resource_keeps_both_assumptions(self) -> None:
        chosen = {"Fn::If": ["Big", {"Ref": "Role"}, {"Ref": "AWS::NoValue"}]}
        graph = template_graph(
            {"Role": cfn_role(), "Extra": under("Prod", extra_policy(READ, roles=[chosen]))},
            **TWO_CONDITIONS,
        )

        (policy,) = model(graph).identity

        # The reference under Fn::If (the value, and the reference in it), and the resource
        assert sorted(entry.subject for entry in policy.assumptions) == [
            "Extra",
            "Extra#Roles",
            "node:Role#name",
        ]


# A cross product that no shortcut of the matcher settles: 2,495 Allow patterns against
# 2,495 Deny patterns is more comparisons than one question may cost, inside every size cap
_NAMES = [
    f"{a}{b}{c}"
    for a in "abcdefghijklmnopqrstuvwxyz"
    for b in "abcdefghijklmnopqrstuvwxyz"
    for c in "abcd"
]


def flood(action: str) -> dict[str, Any]:
    """An inline policy that is inside every size cap and costs more steps than a query has."""
    return inline(
        allow(action, [f"?{name}?" for name in _NAMES[:2495]]),
        {
            "Effect": "Deny",
            "Action": action,
            "Resource": [f"?{name}?" for name in _NAMES[2495:4990]],
        },
    )


def named_inline(name: str, *statements: dict[str, Any]) -> dict[str, Any]:
    return {"PolicyName": name, "PolicyDocument": document(*statements)}


USER_ID_TOKEN = "bedrock-agentcore:GetWorkloadAccessTokenForUserId"
# Each limit error of the IAM package, as an inline policy list that provokes it: the
# error the package raises, a word of its message, and the policies
LIMITS = [
    pytest.param(
        iam.MatchLimitError,
        "steps",
        [flood("bedrock-agentcore:*")],
        id="MatchLimitError: more steps than the budget of a query",
    ),
    pytest.param(
        iam.MatchLimitError,
        "policies",
        [named_inline(f"p{n}", READ) for n in range(iam.MAX_POLICIES + 1)],
        id="MatchLimitError: more policies than a role may hold",
    ),
    pytest.param(
        iam.PolicyLimitError,
        "statements",
        [inline(*[READ] * (iam.MAX_STATEMENTS + 1))],
        id="PolicyLimitError: statements",
    ),
    pytest.param(
        iam.PolicyLimitError,
        "values",
        [inline(allow(["s3:GetObject"] * (iam.MAX_VALUES + 1)))],
        id="PolicyLimitError: values",
    ),
    pytest.param(
        iam.PolicyLimitError,
        "size",
        [inline(allow("s3:GetObject", "a" * (iam.MAX_PATTERN_LENGTH + 1)))],
        id="PolicyLimitError: one value",
    ),
]


class TestHostilePolicy:
    """A limit of the IAM package leaves one role not evaluable, and changes nothing else."""

    @staticmethod
    def honest_alone() -> InfraGraph:
        return template_graph({"Honest": cfn_role(Policies=[inline(READ)])})

    @pytest.mark.parametrize(("error", "says", "policies"), LIMITS)
    def test_the_iam_package_raises_this_error_for_the_input(
        self, error: type[Exception], says: str, policies: list[dict[str, Any]]
    ) -> None:
        """The inputs below really are over the limits as they are now."""
        with pytest.raises(error, match=says) as raised:
            documents = [iam.parse_policy(entry["PolicyDocument"]) for entry in policies]
            iam.grants(iam.PolicySet(identity=tuple(documents)), USER_ID_TOKEN)

        assert type(raised.value) is error

    @pytest.mark.parametrize(("error", "says", "policies"), LIMITS)
    def test_each_limit_error_makes_one_role_not_evaluable_and_nothing_else(
        self, error: type[Exception], says: str, policies: list[dict[str, Any]]
    ) -> None:
        graph = template_graph(
            {"Hostile": cfn_role(Policies=policies), "Honest": cfn_role(Policies=[inline(READ)])}
        )

        hostile = model(graph, "Hostile")
        assert [entry.reason for entry in hostile.not_evaluable] == [
            NotEvaluableReason.EVALUATION_LIMIT
        ]
        assert says in hostile.not_evaluable[0].detail
        # What rests on the question that was not answered is unknown, never false
        facts = graph.nodes["Hostile"].properties["_tc"]
        assert facts["allows_user_id_token"] == "unknown"
        # The other role is what it is without the hostile one
        alone = self.honest_alone()
        assert model(graph, "Honest") == model(alone, "Honest")
        assert graph.nodes["Honest"].properties == alone.nodes["Honest"].properties
        granted = iam.grants(model(graph, "Honest").policy_set(), "s3:GetObject")
        assert [grant.certainty for grant in granted] == [iam.Certainty.DEFINITE]

    def test_a_limit_that_only_another_question_meets_is_left_to_whoever_asks_it(self) -> None:
        """The pass asks about one action; the access analysis asks about the others."""
        graph = template_graph(
            {
                "Hostile": cfn_role(Policies=[flood("s3:GetObject")]),
                "Honest": cfn_role(Policies=[inline(READ)]),
            }
        )

        assert model(graph, "Hostile").evaluable
        assert graph.nodes["Hostile"].properties["_tc"]["allows_user_id_token"] is False
        with pytest.raises(iam.MatchLimitError, match="steps"):
            iam.grants(model(graph, "Hostile").policy_set(), "s3:GetObject")
        honest = iam.grants(model(graph, "Honest").policy_set(), "s3:GetObject")
        assert [grant.certainty for grant in honest] == [iam.Certainty.DEFINITE]

    def test_a_role_that_holds_too_many_policies_says_so_once_and_without_being_asked(self) -> None:
        """A role that no fact asks the evaluator about is refused all the same."""
        many = [named_inline(f"p{n}", READ) for n in range(iam.MAX_POLICIES + 1)]
        plain_trust = {"AssumeRolePolicyDocument": trust("lambda.amazonaws.com"), "Policies": many}
        graph = template_graph({"Role": {"Type": "AWS::IAM::Role", "Properties": plain_trust}})

        role = model(graph)

        assert graph.nodes["Role"].properties["_tc"]["is_agentcore_execution_role"] is False
        assert [entry.reason for entry in role.not_evaluable] == [
            NotEvaluableReason.EVALUATION_LIMIT
        ]
        assert "1001 policies" in role.not_evaluable[0].detail
        with pytest.raises(iam.MatchLimitError, match="policies"):
            iam.grants(role.policy_set(), "s3:GetObject")

    def test_a_role_whose_arn_is_over_the_size_cap_is_not_evaluable(self) -> None:
        arn = "arn:aws:iam::123456789012:role/" + "r" * iam.MAX_PATTERN_LENGTH
        graph = plan_graph(
            plan(
                [
                    planned_role("big", arn=arn, inline_policy=[], managed_policy_arns=[]),
                    planned_role("small"),
                ],
                [role_block("big"), role_block("small")],
                changes=[change("aws_iam_role.big", {"id": True}), role_change("small")],
            )
        )

        big = model(graph, "aws_iam_role.big")

        assert reasons(big) == {NotEvaluableReason.EVALUATION_LIMIT}
        assert "the ARN of the role" in big.not_evaluable[0].detail
        with pytest.raises(iam.MatchLimitError, match="the ARN of the caller"):
            iam.grants(big.policy_set(), "s3:GetObject")
        assert model(graph, "aws_iam_role.small").evaluable

    def test_policy_text_over_the_size_cap_is_a_limit_too(self) -> None:
        text = json.dumps(document(READ)) + " " * iam.MAX_DOCUMENT_CHARS
        graph = plan_graph(
            plan(
                [planned_role(), planned("aws_iam_role_policy", "p", role="agent", policy=text)],
                [role_block()],
                changes=[role_change(), change("aws_iam_role_policy.p", {"id": True})],
            )
        )

        role = model(graph, "aws_iam_role.agent")

        assert reasons(role) == {NotEvaluableReason.EVALUATION_LIMIT}
        assert "characters" in role.not_evaluable[0].detail

    def test_a_trust_policy_and_a_boundary_over_a_cap_are_limits_too(self) -> None:
        big = document(*[READ] * (iam.MAX_STATEMENTS + 1))
        graph = template_graph(
            {
                "Boundary": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {"PolicyDocument": big},
                },
                "Bounded": cfn_role(PermissionsBoundary={"Ref": "Boundary"}),
                "Trusting": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [trust()["Statement"][0]] * (iam.MAX_STATEMENTS + 1),
                        }
                    },
                },
            }
        )

        assert reasons(model(graph, "Bounded")) == {NotEvaluableReason.EVALUATION_LIMIT}
        assert reasons(model(graph, "Trusting")) == {NotEvaluableReason.EVALUATION_LIMIT}
        bounded = model(graph, "Bounded").boundary
        assert bounded is not None
        assert isinstance(bounded.document, OpaquePolicy) and bounded.document.over_limit
        trusting = model(graph, "Trusting").trust.document
        assert isinstance(trusting, OpaquePolicy) and trusting.over_limit

    def test_a_policy_resource_over_a_cap_limits_the_roles_it_applies_to_and_no_other(self) -> None:
        big = document(*[READ] * (iam.MAX_STATEMENTS + 1))
        graph = template_graph(
            {
                "A": cfn_role(),
                "B": cfn_role(),
                "C": cfn_role(),
                "Big": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "big",
                        "PolicyDocument": big,
                        "Roles": [{"Ref": "A"}, {"Ref": "B"}],
                    },
                },
            }
        )

        assert reasons(model(graph, "A")) == {NotEvaluableReason.EVALUATION_LIMIT}
        assert reasons(model(graph, "B")) == {NotEvaluableReason.EVALUATION_LIMIT}
        assert model(graph, "C").evaluable

    def test_a_limit_met_on_a_document_reaches_the_roles_the_document_applies_to(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Whatever question about a held document is refused, no role it applies to looks clean."""
        from threatcode.iam import assembly

        covers = assembly.action_covers

        def refusing(outer: Any, inner: Any) -> bool:
            if "hostile" in str(outer):
                raise iam.MatchLimitError("match needs more than 50000 steps")
            return covers(outer, inner)

        def plain_role(**properties: Any) -> dict[str, Any]:
            # No execution role: the one question asked is about the documents held
            assume = {"AssumeRolePolicyDocument": trust("lambda.amazonaws.com")}
            return {"Type": "AWS::IAM::Role", "Properties": {**assume, **properties}}

        monkeypatch.setattr(assembly, "action_covers", refusing)
        graph = template_graph(
            {
                "Own": plain_role(Policies=[inline(allow("hostile:Act"))]),
                "Attached": plain_role(),
                "Other": plain_role(Policies=[inline(READ)]),
                "Shared": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "shared",
                        "PolicyDocument": document(allow("hostile:Act")),
                        "Roles": [{"Ref": "Attached"}],
                    },
                },
            }
        )

        for address in ("Own", "Attached"):
            (gap,) = model(graph, address).not_evaluable
            assert gap.reason is NotEvaluableReason.EVALUATION_LIMIT
            assert "50000 steps" in gap.detail
        assert graph.nodes["Own"].properties["_tc"]["grants_all_actions"] == "unknown"
        assert graph.nodes["Shared"].properties["_tc"]["grants_all_actions"] == "unknown"
        assert model(graph, "Other").evaluable
        assert graph.nodes["Other"].properties["_tc"]["grants_all_actions"] is False

    def test_one_document_of_a_choice_over_a_cap_is_a_limit(self) -> None:
        big = document(*[READ] * (iam.MAX_STATEMENTS + 1))
        chosen = {"Fn::If": ["Prod", big, document(READ)]}
        graph = template_graph(
            {"Role": cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": chosen}])},
            **CONDITIONS,
        )

        assert reasons(model(graph)) == {NotEvaluableReason.EVALUATION_LIMIT}

    def test_a_policy_aws_would_refuse_is_opaque_and_no_limit(self) -> None:
        """The input holds the document and it was not analyzed: the first class."""
        refused = {"Version": "2012-10-17", "Statement": []}
        graph = template_graph(
            {"Role": cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": refused}])}
        )

        assert reasons(model(graph)) == {NotEvaluableReason.POLICY_UNREADABLE}
        (policy,) = model(graph).identity
        assert policy.stated
        assert NotEvaluableReason.POLICY_UNREADABLE.leaves_scan_incomplete


# What a parameter stands in for, in a document that is otherwise the input's own
_SUPPLIED = {"Parameters": {"Supplied": {"Type": "String"}}, **CONDITIONS}
_TRUSTED = {"Service": "bedrock-agentcore.amazonaws.com"}


def _trust_with(**statement: object) -> dict[str, Any]:
    base: dict[str, object] = {
        "Effect": "Allow",
        "Principal": _TRUSTED,
        "Action": "sts:AssumeRole",
    }
    return {"Version": "2012-10-17", "Statement": [{**base, **statement}]}


class TestWhetherTheInputHoldsAnUnreadableDocument:
    """``POLICY_UNREADABLE`` when the input holds the document; the part's reason when not.

    The role assembly decides it where it reads the document (``assembly.read_policy``)
    and files it by ``why_opaque``, for each part of a role alike.
    """

    @pytest.mark.parametrize(
        "trust",
        [
            "this is not json",
            _trust_with(Effect="Maybe"),
            # Refused whatever the parameter is: it stands where the parser takes a value
            _trust_with(Effect="Maybe", Principal={"AWS": {"Ref": "Supplied"}}),
            _trust_with(Bogus="x", Condition={"StringEquals": {"k": {"Ref": "Supplied"}}}),
        ],
        ids=["no-json", "refused", "refused-with-a-parameter", "unknown-element-with-a-parameter"],
    )
    def test_a_trust_policy_the_input_holds(self, trust: object) -> None:
        graph = template_graph({"Role": cfn_role(AssumeRolePolicyDocument=trust)}, **_SUPPLIED)

        role = model(graph)
        assert role.trust.stated
        assert reasons(role) == {NotEvaluableReason.POLICY_UNREADABLE}
        (gap,) = role.not_evaluable
        assert gap.detail.startswith(f"{role.trust.label}: ")

    @pytest.mark.parametrize(
        "trust",
        [
            {"Ref": "Supplied"},
            _trust_with(Effect={"Ref": "Supplied"}),
            _trust_with(Effect={"Fn::Join": ["", ["Al", {"Ref": "Supplied"}]]}),
            {**_trust_with(), "Version": {"Ref": "Supplied"}},
            {"Version": "2012-10-17", "Statement": [{"Ref": "Supplied"}]},
            _trust_with(Effect="Maybe", Sid={"Fn::If": ["Prod", "A", "B"]}),
        ],
        ids=[
            "a-parameter",
            "effect-parameter",
            "effect-around-a-parameter",
            "version-parameter",
            "statement-parameter",
            "a-condition-inside",
        ],
    )
    def test_a_trust_policy_decided_when_the_input_is_deployed(self, trust: object) -> None:
        graph = template_graph({"Role": cfn_role(AssumeRolePolicyDocument=trust)}, **_SUPPLIED)

        role = model(graph)
        assert isinstance(role.trust.document, iam.OpaquePolicy)
        assert not role.trust.stated
        assert reasons(role) == {NotEvaluableReason.TRUST_POLICY_OPAQUE}

    @pytest.mark.parametrize("where", ["Statement", "Action"])
    def test_a_refused_document_with_an_open_list_keeps_its_reason(self, where: str) -> None:
        """An open list may hold what AWS takes, so the refusal is not the input's own.

        The same document with the list closed is the input's (``_refused_as_stated``).
        """
        refused = parse_policy_json(json.dumps(_trust_with(Effect="Maybe")))
        assert isinstance(refused, ir.MapValue)
        rest = ir.Scalar((ir.Unknown(ir.UnknownReason.TRANSFORM, "Transform"),))

        def opened(value: ir.Value, open_it: bool) -> ir.Value:
            if isinstance(value, ir.MapValue):
                return ir.MapValue(
                    tuple((key, opened(child, open_it)) for key, child in value.entries),
                    value.rest,
                )
            if isinstance(value, ir.ListValue):
                items = tuple(opened(item, open_it) for item in value.items)
                return ir.ListValue(items, rest if open_it else value.rest)
            return value

        def trust_of(open_it: bool) -> RoleModel:
            document = opened(refused, False)
            if where == "Statement":
                document = opened(refused, open_it)
            else:
                (statement,) = refused.get("Statement").items  # type: ignore[union-attr]
                assert isinstance(statement, ir.MapValue)
                action = ir.ListValue((statement.get("Action"),), rest if open_it else None)  # type: ignore[arg-type]
                changed = ir.MapValue(
                    tuple(
                        (key, action if key == "Action" else child)
                        for key, child in statement.entries
                    )
                )
                document = ir.MapValue(
                    tuple(
                        (key, ir.ListValue((changed,)) if key == "Statement" else child)
                        for key, child in refused.entries
                    )
                )
            role = ir.MapValue((("AssumeRolePolicyDocument", document),))
            return model(graph_of(resource("aws_iam_role", "Role", resolved=role)))

        closed, open_one = trust_of(False), trust_of(True)
        assert closed.trust.stated
        assert reasons(closed) == {NotEvaluableReason.POLICY_UNREADABLE}
        assert isinstance(open_one.trust.document, iam.OpaquePolicy)
        assert not open_one.trust.stated
        assert reasons(open_one) == {NotEvaluableReason.TRUST_POLICY_OPAQUE}

    def test_a_policy_known_to_hold_no_deny_is_never_the_inputs_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``read_policy`` marks no ``allow_only`` policy as stated, whatever the input holds.

        Such a policy stands for one the input names and does not show (an AWS managed
        policy the index lists without a Deny), so an unreadable document beside it is
        not what it is.
        """
        from threatcode.iam import assembly as iam_assembly

        graph = template_graph({"Role": cfn_role(AssumeRolePolicyDocument="this is not json")})
        node = graph.get_node("Role")
        assert node is not None
        path = ("AssumeRolePolicyDocument",)
        assert iam_assembly.read_policy(node, path, graph).stated
        real = iam_assembly.role_policy

        def allow_only(*args: Any) -> Any:
            found = real(*args)
            return replace(found, document=OpaquePolicy("listed", found.label, allow_only=True))

        monkeypatch.setattr(iam_assembly, "role_policy", allow_only)
        assert not iam_assembly.read_policy(node, path, graph).stated

    @pytest.mark.parametrize(
        "statement",
        [
            allow(5),
            allow(["s3:GetObject", 5]),
            allow(True),
            allow("s3:GetObject", 7),
            allow("s3:GetObject", [True]),
            allow("s3:GetObject", 1.5),
            {"Effect": "Allow", "NotAction": 5, "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": 5},
            allow("s3:GetObject", Sid=True),
            allow("s3:GetObject", Sid=1.5),
            allow("s3:GetObject", Sid=12),
            allow("s3:GetObject", Condition=5),
            allow("s3:GetObject", Condition="x"),
            allow("s3:GetObject", Condition={"StringEquals": 5}),
            allow("s3:GetObject", Condition={"StringEquals": "aws:SourceAccount"}),
        ],
        ids=[
            "action-number",
            "action-list-member-number",
            "action-boolean",
            "resource-number",
            "resource-list-member-boolean",
            "resource-float",
            "not-action-number",
            "not-resource-number",
            "sid-boolean",
            "sid-float",
            "sid-integer",
            "condition-number",
            "condition-text",
            "operator-number",
            "operator-text",
        ],
    )
    @pytest.mark.parametrize("form", ["json", "yaml"])
    def test_a_value_of_the_wrong_type_is_the_inputs_refusal(
        self, statement: dict[str, Any], form: str, tmp_path: Path
    ) -> None:
        """IAM refuses a number or a boolean where it takes a string, as the parser does.

        Once references are followed ``5`` and ``"5"`` read the same, so the document
        is judged as the input writes it. Before, ``"Action": 5`` was read as the action
        ``5``: the path disappeared and nothing said so.
        """
        resources = {"Role": cfn_role(Policies=[inline(statement)])}
        if form == "json":
            graph = template_graph(resources)
        else:
            import yaml

            path = tmp_path / "template.yml"
            text = yaml.safe_dump(
                {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
            )
            path.write_text(text, encoding="utf-8")
            graph = InfraGraph.from_parsed(detect_and_parse(path))

        role = model(graph)
        (policy,) = role.identity
        assert isinstance(policy.document, iam.OpaquePolicy)
        assert policy.stated
        assert reasons(role) == {NotEvaluableReason.POLICY_UNREADABLE}

    @pytest.mark.parametrize(
        "statement",
        [
            allow("s3:GetObject", Condition={"NumericLessThan": {"aws:MultiFactorAuthAge": 3600}}),
            allow("s3:GetObject", Condition={"Bool": {"aws:SecureTransport": True}}),
            allow("s3:GetObject", Condition={"StringEquals": {"aws:SourceAccount": [1, 2.5]}}),
        ],
        ids=["condition-number", "condition-boolean", "condition-list"],
    )
    def test_a_number_where_iam_takes_one_is_read(self, statement: dict[str, Any]) -> None:
        role = model(template_graph({"Role": cfn_role(Policies=[inline(statement)])}))
        (policy,) = role.identity
        assert isinstance(policy.document, Policy)
        assert reasons(role) == set()

    def test_an_account_id_written_as_a_number_is_a_principal(self) -> None:
        trusting = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": 123456789012}, "Action": "sts:AssumeRole"}
            ],
        }
        role = model(template_graph({"Role": cfn_role(AssumeRolePolicyDocument=trusting)}))
        assert isinstance(role.trust.document, Policy)
        for principal in ({"AWS": True}, {"AWS": [1.5]}, 7):
            refused = {
                **trusting,
                "Statement": [{**trusting["Statement"][0], "Principal": principal}],
            }
            role = model(template_graph({"Role": cfn_role(AssumeRolePolicyDocument=refused)}))
            assert role.trust.stated, principal
            assert reasons(role) == {NotEvaluableReason.POLICY_UNREADABLE}, principal

    def test_an_identity_policy_by_a_parameter_keeps_its_reason(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(
                    Policies=[{"PolicyName": "p", "PolicyDocument": {"Ref": "Supplied"}}]
                )
            },
            **_SUPPLIED,
        )

        assert reasons(model(graph)) == {NotEvaluableReason.POLICY_OPAQUE}

    def test_a_policy_resource_the_input_holds(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(),
                "Attached": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {
                        "PolicyName": "x",
                        "Roles": [{"Ref": "Role"}],
                        "PolicyDocument": "{not json",
                    },
                },
            }
        )

        assert reasons(model(graph)) == {NotEvaluableReason.POLICY_UNREADABLE}

    def test_a_permissions_boundary_the_input_holds(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(PermissionsBoundary={"Ref": "Boundary"}),
                "Boundary": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {"PolicyDocument": {"Version": "2012-10-17", "Statement": []}},
                },
            }
        )

        role = model(graph)
        assert role.boundary is not None and role.boundary.stated
        assert reasons(role) == {NotEvaluableReason.POLICY_UNREADABLE}

    def test_a_permissions_boundary_by_a_parameter_keeps_its_reason(self) -> None:
        graph = template_graph(
            {
                "Role": cfn_role(PermissionsBoundary={"Ref": "Boundary"}),
                "Boundary": {
                    "Type": "AWS::IAM::ManagedPolicy",
                    "Properties": {"PolicyDocument": {"Ref": "Supplied"}},
                },
            },
            **_SUPPLIED,
        )

        role = model(graph)
        assert role.boundary is not None and not role.boundary.stated
        assert reasons(role) == {NotEvaluableReason.BOUNDARY_OPAQUE}


def shared_template() -> dict[str, Any]:
    return {
        "Shared": cfn_role(Policies=[inline(READ)], ManagedPolicyArns=[ADMIN, NOT_VENDORED]),
        "Own": cfn_role(),
        "RuntimeA": runtime(arn_of("Shared")),
        "RuntimeB": runtime(arn_of("Shared")),
        "Extra": {
            "Type": "AWS::IAM::Policy",
            "Properties": {
                "PolicyName": "x",
                "Roles": [{"Ref": "Own"}, {"Ref": "Shared"}],
                "PolicyDocument": document(allow("sqs:*")),
            },
        },
    }


SEED_SCRIPT = """
import json, sys
from tests.test_iam.test_roles_assembly import shared_template
from tests.test_iam.test_roles_support import template_graph
graph = template_graph(shared_template(), kinds={"RuntimeA": "runtime", "RuntimeB": "runtime"})
print(repr(graph.roles))
facts = {a: n.properties.get("_tc") for a, n in sorted(graph.nodes.items())}
print(json.dumps(facts, sort_keys=True))
"""


class TestDeterminism:
    def test_the_result_does_not_depend_on_the_order_of_the_resources(self) -> None:
        kinds = {"RuntimeA": "runtime", "RuntimeB": "runtime"}
        resources = shared_template()
        forward = template_graph(resources, kinds=kinds)
        backward = template_graph(dict(reversed(list(resources.items()))), kinds=kinds)

        assert forward.roles == backward.roles
        assert [role.address for role in forward.roles.roles] == ["Own", "Shared"]
        for address in resources:
            assert forward.get_node(address).properties.get("_tc") == backward.get_node(  # type: ignore[union-attr]
                address
            ).properties.get("_tc")  # type: ignore[union-attr]

    def test_the_result_does_not_depend_on_the_hash_seed(self) -> None:
        outputs = set()
        for seed in ("0", "1", "4242"):
            env = {**os.environ, "PYTHONHASHSEED": seed}
            done = subprocess.run(
                [sys.executable, "-c", SEED_SCRIPT],
                capture_output=True,
                text=True,
                cwd=REPO_ROOT,
                env=env,
                check=True,
            )
            outputs.add(done.stdout)

        assert len(outputs) == 1
        assert "Shared" in outputs.pop()


class TestReasons:
    def test_what_was_cut_short_says_so_with_a_reason_of_its_own_class(self) -> None:
        """A truncated input must not look like one whose answer lies outside it."""

        def incomplete(role: RoleModel) -> set[bool]:
            return {reason.leaves_scan_incomplete for reason in role.reasons()}

        truncated = graph_of(
            resource("aws_iam_role", "A", {"AssumeRolePolicyDocument": trust()}, truncated=True),
            resolution_truncated=True,
        )
        unreadable = graph_of(resource("aws_iam_role", "A", resolved=unreadable_properties("A")))
        outside = template_graph(
            {"A": cfn_role(ManagedPolicyArns=[CUSTOMER], PermissionsBoundary={"Ref": "P"})},
            Parameters={"P": {"Type": "String"}},
        )

        assert True in incomplete(model(truncated, "A"))
        assert True in incomplete(model(unreadable, "A"))
        assert incomplete(model(outside, "A")) == {False}


PROPERTY_NAMES = st.sampled_from(
    [
        "AssumeRolePolicyDocument",
        "Policies",
        "PolicyDocument",
        "ManagedPolicyArns",
        "PermissionsBoundary",
        "RoleName",
        "Roles",
        "RoleArn",
        "Role",
        "assume_role_policy",
        "inline_policy",
        "policy",
        "managed_policy_arns",
        "permissions_boundary",
        "name",
        "role",
        "roles",
        "role_name",
        "policy_arn",
        "policy_arns",
        "role_arn",
        "arn",
        "_tc",
    ]
)
RESOURCE_TYPES = st.sampled_from(
    [
        "aws_iam_role",
        "aws_iam_policy",
        "aws_iam_managed_policy",
        "aws_iam_role_policy",
        "aws_iam_user",
        "aws_iam_role_policy_attachment",
        "aws_iam_policy_attachment",
        "aws_iam_role_policy_attachments_exclusive",
        "aws_lambda_function",
        "aws_bedrockagentcore_agent_runtime",
        "aws_s3_bucket",
    ]
)
ROLE_VALUES = st.one_of(
    TREES,
    st.sampled_from(
        [
            ir.Scalar((ir.NodeAttribute("R0", "Arn", ir.Access.GET_ATT),)),
            ir.Scalar((ir.NodeAttribute("R1", "", ir.Access.REF, ir.Certainty.CONDITIONAL),)),
            ir.Scalar(
                (
                    ir.Unknown(
                        ir.UnknownReason.EXPRESSION_NOT_IN_PLAN,
                        "",
                        (ir.NodeAttribute("R0", "arn"), ir.AnyInstance("b", ("R0", "R1"))),
                    ),
                )
            ),
            text_scalar("R0"),
            text_scalar("arn:aws:iam::aws:policy/AdministratorAccess"),
            text_scalar("arn:aws:iam::123456789012:role/R1"),
            ir.Scalar((ir.Unknown(ir.UnknownReason.COMPUTED),)),
        ]
    ),
)
RESOLVED = st.builds(
    ir.MapValue,
    st.dictionaries(PROPERTY_NAMES, ROLE_VALUES, max_size=5).map(lambda d: tuple(d.items())),
    st.one_of(st.none(), OVER_BUDGET),
)


class TestAssemblyNeverFails:
    @settings(max_examples=150, deadline=None)
    @given(
        shapes=st.lists(st.tuples(RESOURCE_TYPES, RESOLVED, st.booleans()), max_size=5),
        format_type=st.sampled_from(["cloudformation", "terraform_plan", "terraform_hcl", ""]),
        truncated=st.booleans(),
    )
    def test_any_graph_assembles(
        self,
        shapes: list[tuple[str, ir.MapValue, bool]],
        format_type: str,
        truncated: bool,
    ) -> None:
        resources = [
            resource(
                kind,
                f"R{index}",
                {"_tc": {"kind": "runtime"}} if kind.startswith("aws_bedrock") else {},
                resolved=resolved,
                truncated=cut,
            )
            for index, (kind, resolved, cut) in enumerate(shapes)
        ]
        metadata = {"resolution_truncated": True} if truncated else {}

        graph = graph_of(*resources, format_type=format_type, **metadata)

        roles = [index for index, (kind, _, _) in enumerate(shapes) if kind == "aws_iam_role"]
        assert [role.address for role in graph.roles.roles] == [f"R{index}" for index in roles]
        for role in graph.roles.roles:
            # Whatever the input, the model holds together and can be put to the evaluator
            assert role.policy(role.trust.label) is role.trust
            assert len({policy.label for policy in role.policies}) == len(role.policies)
            if truncated:
                assert not role.evaluable
            try:
                iam.grants(role.policy_set(), "s3:GetObject")
            except iam.MatchLimitError:
                pass
        for entry in graph.roles.unresolved:
            assert graph.get_node(entry.resource) is not None


_PARTITION_ARN = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"


def terraform_attachment(tmp_path: Path, role: str, policy_arn: str) -> InfraGraph:
    """Two roles in a raw .tf file, and one attachment with the given expressions."""
    roles = "".join(
        f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n'
        '  assume_role_policy = "{}"\n}\n\n'
        for name in ("agent", "other")
    )
    source = tmp_path / "main.tf"
    source.write_text(
        'data "aws_partition" "current" {}\n\n'
        + roles
        + 'resource "aws_iam_role_policy_attachment" "admin" {\n'
        + f"  role       = {role}\n  policy_arn = {policy_arn}\n}}\n",
        encoding="utf-8",
    )
    return InfraGraph.from_parsed(detect_and_parse(source))


class TestAnAttachmentWhosePolicyIsNotKnown:
    """What cannot be resolved is the policy, the role, or both; each role hears what is so."""

    def test_raw_terraform_with_a_known_role_affects_that_role_only(self, tmp_path: Path) -> None:
        graph = terraform_attachment(tmp_path, '"agent"', f'"{_PARTITION_ARN}"')
        agent = model(graph, "aws_iam_role.agent")
        other = model(graph, "aws_iam_role.other")

        assert NotEvaluableReason.MANAGED_POLICY_UNKNOWN in reasons(agent)
        assert NotEvaluableReason.ATTACHMENT_UNRESOLVED not in reasons(agent)
        assert not reasons(other) & {
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
            NotEvaluableReason.ATTACHMENT_UNRESOLVED,
        }
        (detail,) = [
            entry.detail
            for entry in agent.not_evaluable
            if entry.reason is NotEvaluableReason.MANAGED_POLICY_UNKNOWN
        ]
        assert detail.startswith(
            "aws_iam_role_policy_attachment.admin#policy_arn: the ARN of the managed policy "
            "is not known: "
        )
        assert "raw .tf" in detail
        assert "<unknown:" not in detail

    @pytest.mark.parametrize("policy_arn", [f'"{_PARTITION_ARN}"', f'"{ADMIN}"'])
    def test_raw_terraform_that_refers_to_the_role_names_the_role_as_what_is_not_resolved(
        self, tmp_path: Path, policy_arn: str
    ) -> None:
        """Raw .tf is not evaluated, so the reference may be to any role, whatever the ARN."""
        graph = terraform_attachment(tmp_path, "aws_iam_role.agent.name", policy_arn)

        for address in ("aws_iam_role.agent", "aws_iam_role.other"):
            (detail,) = [
                entry.detail
                for entry in model(graph, address).not_evaluable
                if entry.reason is NotEvaluableReason.ATTACHMENT_UNRESOLVED
            ]
            assert "the role they name cannot be resolved" in detail
            assert detail.endswith("aws_iam_role_policy_attachment.admin#role")

    def test_a_plan_whose_policy_arn_is_computed_affects_the_role_it_names(self) -> None:
        attachment = block(
            "aws_iam_role_policy_attachment",
            "admin",
            expressions={
                "role": refs("aws_iam_role.agent.name", "aws_iam_role.agent"),
                "policy_arn": refs(
                    "data.aws_partition.current.partition", "data.aws_partition.current"
                ),
            },
        )
        graph = plan_graph(
            plan(
                [
                    planned_role("agent"),
                    planned_role("other"),
                    planned("aws_iam_role_policy_attachment", "admin", role="agent"),
                ],
                [role_block("agent"), role_block("other"), attachment],
                changes=[
                    role_change("agent"),
                    role_change("other"),
                    change("aws_iam_role_policy_attachment.admin", {"policy_arn": True}),
                ],
            )
        )
        agent = model(graph, "aws_iam_role.agent")
        other = model(graph, "aws_iam_role.other")

        assert "aws_iam_role_policy_attachment.admin#policy_arn" in labels(agent)
        assert "aws_iam_role_policy_attachment.admin#policy_arn" not in labels(other)
        assert NotEvaluableReason.ATTACHMENT_UNRESOLVED not in reasons(agent) | reasons(other)

    def test_a_template_whose_managed_policy_arn_is_not_known_affects_that_role_only(
        self,
    ) -> None:
        unknown = {"Fn::GetAtt": ["Missing", "Arn"]}
        graph = template_graph(
            {
                "Role": cfn_role(ManagedPolicyArns=[unknown]),
                "Other": cfn_role(),
            }
        )

        assert NotEvaluableReason.MANAGED_POLICY_UNKNOWN in reasons(model(graph, "Role"))
        assert not reasons(model(graph, "Other")) & {
            NotEvaluableReason.MANAGED_POLICY_UNKNOWN,
            NotEvaluableReason.ATTACHMENT_UNRESOLVED,
        }

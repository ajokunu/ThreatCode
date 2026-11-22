"""``assemble_roles``: every policy that applies to each role, in both dialects."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_iam.test_roles_policy import TREES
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
from tests.test_parsers.terraform_plans import block, change, const, plan, planned, refs
from threatcode import iam
from threatcode.agentcore import snapshots
from threatcode.iam.policy import OpaquePolicy, Policy
from threatcode.iam.roles import (
    BoundResource,
    RoleAssembly,
    RoleModel,
    assemble_roles,
    holds_under_assumption,
    node_arn,
)
from threatcode.ir import values as ir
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


def arn_of(logical_id: str) -> dict[str, Any]:
    return {"Fn::GetAtt": [logical_id, "Arn"]}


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
        assert all(holds_under_assumption(s) for s in conditional.document.statements)
        assert isinstance(certain.document, Policy)
        assert not any(holds_under_assumption(s) for s in certain.document.statements)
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

    def test_a_role_named_by_a_parameter_may_be_any_role_of_the_input(self) -> None:
        """A name that is typed in when the stack is deployed can be that of a role here."""
        graph = template_graph(
            {
                "Role": cfn_role(),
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

        role = model(graph)

        assert reasons(role) == {NotEvaluableReason.ATTACHMENT_UNRESOLVED}
        (stray,) = role.identity
        assert isinstance(stray.document, OpaquePolicy) and stray.document.allow_only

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
        graph = template_graph({"Role": cfn_role(), "Runtime": runtime(arn_of("Role"))})

        assert model(graph).bound == ()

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
            (ir.UNREADABLE_PROPERTIES, NotEvaluableReason.PROPERTIES_UNREADABLE),
            (
                ir.unknown_map(ir.UnknownReason.TRANSFORM, "a macro"),
                NotEvaluableReason.REWRITTEN_BY_TRANSFORM,
            ),
            (ir.unknown_map(ir.UnknownReason.BUDGET), NotEvaluableReason.RESOLUTION_TRUNCATED),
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


class TestHostilePolicy:
    def test_one_hostile_policy_makes_one_role_not_evaluable(self) -> None:
        """Inside every size cap, and still more work than one comparison may cost."""
        hostile = inline(
            allow("s3:GetObject", "*a" * 1000 + "b"),
            {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*a" * 900 + "c*"},
        )
        graph = template_graph(
            {"Hostile": cfn_role(Policies=[hostile]), "Honest": cfn_role(Policies=[inline(READ)])}
        )

        # Assembly reads both roles; the limit is met when the hostile one is evaluated
        assert model(graph, "Hostile").evaluable
        honest = iam.grants(model(graph, "Honest").policy_set(), "s3:GetObject")
        assert [grant.certainty for grant in honest] == [iam.Certainty.DEFINITE]
        with pytest.raises(iam.MatchLimitError):
            iam.grants(model(graph, "Hostile").policy_set(), "s3:GetObject")

    def test_a_policy_over_a_size_limit_is_opaque_for_its_role_only(self) -> None:
        many = [allow("s3:GetObject", f"arn:aws:s3:::b{n}") for n in range(1001)]
        graph = template_graph(
            {"Big": cfn_role(Policies=[inline(*many)]), "Small": cfn_role(Policies=[inline(READ)])}
        )

        assert reasons(model(graph, "Big")) == {NotEvaluableReason.POLICY_OPAQUE}
        assert model(graph, "Small").evaluable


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
        from threatcode.iam.roles import (
            ROLE_REASONS_INPUT_NOT_ANALYZED,
            ROLE_REASONS_OUTSIDE_THE_INPUT,
        )

        truncated = graph_of(
            resource("aws_iam_role", "A", {"AssumeRolePolicyDocument": trust()}, truncated=True),
            resolution_truncated=True,
        )
        unreadable = graph_of(resource("aws_iam_role", "A", resolved=ir.UNREADABLE_PROPERTIES))
        outside = template_graph(
            {"A": cfn_role(ManagedPolicyArns=[CUSTOMER], PermissionsBoundary={"Ref": "P"})},
            Parameters={"P": {"Type": "String"}},
        )

        assert reasons(model(truncated, "A")) & ROLE_REASONS_INPUT_NOT_ANALYZED
        assert reasons(model(unreadable, "A")) & ROLE_REASONS_INPUT_NOT_ANALYZED
        assert reasons(model(outside, "A")) <= ROLE_REASONS_OUTSIDE_THE_INPUT
        for graph in (truncated, unreadable, outside):
            for role in graph.roles.roles:
                assert (
                    reasons(role)
                    <= ROLE_REASONS_INPUT_NOT_ANALYZED | ROLE_REASONS_OUTSIDE_THE_INPUT
                )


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
            ir.text_scalar("R0"),
            ir.text_scalar("arn:aws:iam::aws:policy/AdministratorAccess"),
            ir.text_scalar("arn:aws:iam::123456789012:role/R1"),
            ir.Scalar((ir.Unknown(ir.UnknownReason.COMPUTED),)),
        ]
    ),
)
RESOLVED = st.builds(
    ir.MapValue,
    st.dictionaries(PROPERTY_NAMES, ROLE_VALUES, max_size=5).map(lambda d: tuple(d.items())),
    st.one_of(st.none(), st.just(ir.OVER_BUDGET)),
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

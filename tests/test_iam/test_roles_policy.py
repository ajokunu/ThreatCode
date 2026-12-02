"""``role_policy``: a policy document of the graph as the IAM evaluator takes it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.test_agentcore.scope_support import only_scope, scope_of
from tests.test_iam.test_roles_support import (
    TERRAFORM_PLAN,
    allow,
    cfn_role,
    document,
    graph_of,
    over_budget,
    plan_graph,
    resource,
    template_graph,
)
from tests.values_support import parse_resolved
from threatcode import iam
from threatcode.iam.policy import OpaquePolicy, Policy
from threatcode.iam.roles import RolePolicy, assumed, node_arn, role_policy
from threatcode.ir import resolved as ir
from threatcode.ir._build import text_scalar
from threatcode.ir.attributes import Resolution
from threatcode.ir.graph import InfraGraph
from threatcode.models.threat import AssumptionKind, PolicyProvenance, ReachCertainty

FIXTURES = Path(__file__).parent.parent / "fixtures"
INLINE = ("Policies", 0, "PolicyDocument")
MEMORY = {"Type": "AWS::BedrockAgentCore::Memory", "Properties": {"Name": "m"}}
CONDITIONS = {"Conditions": {"Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}}
GET_MEMORY = "bedrock-agentcore:GetMemory"


def arn(logical_id: str) -> dict[str, Any]:
    return {"Fn::GetAtt": [logical_id, "MemoryArn"]}


def choose(first: object, second: object) -> dict[str, Any]:
    return {"Fn::If": ["Prod", first, second]}


def inline(policy: object, **sections: Any) -> tuple[InfraGraph, RolePolicy]:
    """A template role with one inline policy and two memories, and that policy read."""
    graph = template_graph(
        {
            "Role": cfn_role(Policies=[{"PolicyName": "p", "PolicyDocument": policy}]),
            "MemoryA": MEMORY,
            "MemoryB": MEMORY,
        },
        **sections,
    )
    node = graph.get_node("Role")
    assert node is not None
    return graph, role_policy(node, INLINE, graph)


def statements(policy: RolePolicy) -> tuple[iam.Statement, ...]:
    assert isinstance(policy.document, Policy), policy.document
    return policy.document.statements


def decide(graph: InfraGraph, policy: RolePolicy, action: str, address: str) -> iam.Decision:
    node = graph.get_node(address)
    assert node is not None
    return iam.decide(iam.PolicySet(identity=(policy.document,)), action, node_arn(node))


def reason(policy: RolePolicy) -> str:
    assert isinstance(policy.document, OpaquePolicy), policy.document
    assert policy.provenance is PolicyProvenance.OPAQUE
    assert policy.assumptions == ()
    return policy.document.reason


class TestRenderedTemplateDocument:
    def test_a_document_is_read_with_its_label_holder_and_path(self) -> None:
        graph, policy = inline(document(allow([GET_MEMORY], [arn("MemoryA")])))

        assert policy.label == "Role#Policies.0.PolicyDocument"
        assert policy.document.source == policy.label
        assert (policy.holder, policy.attribute) == ("Role", INLINE)
        assert policy.provenance is PolicyProvenance.RENDERED
        assert policy.assumptions == ()
        assert policy.certainty_cap is ReachCertainty.DEFINITE
        assert isinstance(policy.document, Policy)
        assert policy.document.version == "2012-10-17"

    def test_a_grant_by_reference_is_definite_on_that_node_only(self) -> None:
        graph, policy = inline(document(allow(GET_MEMORY, arn("MemoryA"))))

        assert decide(graph, policy, GET_MEMORY, "MemoryA").certainty is iam.Certainty.DEFINITE
        assert decide(graph, policy, GET_MEMORY, "MemoryB").certainty is not iam.Certainty.DEFINITE

    def test_one_statement_and_one_value_are_read_like_lists_of_one(self) -> None:
        _, single = inline({"Version": "2012-10-17", "Statement": allow("s3:GetObject", "*")})
        _, listed = inline(document(allow(["s3:GetObject"], ["*"])))

        assert statements(single) == statements(listed)

    def test_a_parameter_is_named_and_proves_nothing(self) -> None:
        graph, policy = inline(
            document(allow(GET_MEMORY, {"Ref": "Target"})),
            Parameters={"Target": {"Type": "String"}},
        )

        assert [str(value) for value in statements(policy)[0].resources or ()] == ["<param:Target>"]
        assert policy.assumptions == ()
        assert decide(graph, policy, GET_MEMORY, "MemoryA").certainty is iam.Certainty.UNKNOWN

    def test_an_arn_put_together_with_sub_keeps_every_part(self) -> None:
        prefix = "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}"
        pattern = {"Fn::Sub": prefix + ":${AWS::AccountId}:memory/*"}
        _, policy = inline(document(allow(GET_MEMORY, pattern)))

        assert [str(value) for value in statements(policy)[0].resources or ()] == [
            "arn:<pseudo:AWS::Partition>:bedrock-agentcore:<pseudo:AWS::Region>:"
            "<pseudo:AWS::AccountId>:memory/*"
        ]

    def test_conditions_and_principals_are_read(self) -> None:
        trust = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}},
                        "Bool": {"aws:SecureTransport": True},
                    },
                }
            ],
        }
        graph = template_graph(
            {"Role": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": trust}}}
        )
        node = graph.get_node("Role")
        assert node is not None

        policy = role_policy(node, ("AssumeRolePolicyDocument",), graph)

        (statement,) = statements(policy)
        assert [(p.kind, p.value.text) for p in statement.principals or ()] == [
            (iam.PrincipalKind.SERVICE, "bedrock-agentcore.amazonaws.com")
        ]
        assert {(c.operator, c.key) for c in statement.conditions} == {
            ("StringEquals", "aws:SourceAccount"),
            ("Bool", "aws:SecureTransport"),
        }
        assert not statement.condition_unresolved
        service = iam.ServiceCaller("bedrock-agentcore.amazonaws.com")
        assert iam.trust(policy.document, service).guarded_by("aws:SourceAccount") is True


class TestChoices:
    def test_a_value_under_a_condition_makes_its_statement_conditional_and_no_other(self) -> None:
        graph, policy = inline(
            document(
                allow("s3:GetObject", "*"),
                allow(GET_MEMORY, choose(arn("MemoryA"), arn("MemoryB"))),
            ),
            **CONDITIONS,
        )

        plain, chosen = statements(policy)
        assert not plain.assumed
        assert chosen.assumed
        assert {str(value) for value in chosen.resources or ()} == {
            "<node:MemoryA#arn>",
            "<node:MemoryB#arn>",
        }
        assert AssumptionKind.CONDITIONAL_REFERENCE in {entry.kind for entry in policy.assumptions}
        assert "Role#Policies.0.PolicyDocument.Statement.1" in {
            entry.subject for entry in policy.assumptions
        }
        assert policy.certainty_cap is ReachCertainty.CONDITIONAL
        for memory in ("MemoryA", "MemoryB"):
            assert decide(graph, policy, GET_MEMORY, memory).certainty is iam.Certainty.CONDITIONAL

    def test_a_statement_under_a_condition_is_conditional(self) -> None:
        _, policy = inline(
            document(
                allow("s3:GetObject", "*"),
                choose(allow("s3:PutObject", "*"), {"Ref": "AWS::NoValue"}),
            ),
            **CONDITIONS,
        )

        assert [(s.actions[0].text, s.assumed) for s in statements(policy)] == [
            ("s3:GetObject", False),
            ("s3:PutObject", True),
        ]

    def test_a_deny_under_a_condition_may_apply(self) -> None:
        deny = {"Effect": "Deny", "Action": GET_MEMORY, "Resource": "*"}
        graph, policy = inline(
            document(allow(GET_MEMORY, arn("MemoryA")), choose(deny, {"Ref": "AWS::NoValue"})),
            **CONDITIONS,
        )

        decision = decide(graph, policy, GET_MEMORY, "MemoryA")

        assert decision.certainty is iam.Certainty.CONDITIONAL

    def test_a_choice_between_documents_is_their_union(self) -> None:
        common = allow("s3:GetObject", "*")
        graph, policy = inline(
            choose(
                document(common, allow(GET_MEMORY, arn("MemoryA"))),
                document(allow(GET_MEMORY, arn("MemoryB")), common),
            ),
            **CONDITIONS,
        )

        found = {(s.actions[0].text, str((s.resources or ())[0])): s for s in statements(policy)}
        assert set(found) == {
            ("s3:GetObject", "*"),
            (GET_MEMORY, "<node:MemoryA#arn>"),
            (GET_MEMORY, "<node:MemoryB#arn>"),
        }
        # What every option states holds whichever is deployed
        assert not found["s3:GetObject", "*"].assumed
        assert found[GET_MEMORY, "<node:MemoryA#arn>"].assumed
        assert found[GET_MEMORY, "<node:MemoryB#arn>"].assumed
        assert policy.provenance is PolicyProvenance.RENDERED
        assert policy.assumptions[0].kind is AssumptionKind.CONDITIONAL_REFERENCE
        assert policy.assumptions[0].subject == policy.label

    def test_a_choice_between_a_document_and_none_makes_every_statement_conditional(self) -> None:
        _, policy = inline(
            choose(document(allow("s3:GetObject", "*")), {"Ref": "AWS::NoValue"}), **CONDITIONS
        )

        assert [s.assumed for s in statements(policy)] == [True]

    def test_what_every_document_of_a_choice_states_must_hold_and_the_rest_may(self) -> None:
        """MUST is what all alternatives state, MAY what any of them does."""
        common = allow("s3:GetObject", "*")
        deny = {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}
        graph, policy = inline(
            choose(
                document(common, allow(GET_MEMORY, arn("MemoryA")), allow("s3:DeleteObject")),
                document(common, deny, allow("s3:DeleteObject")),
            ),
            **CONDITIONS,
        )

        def certainty(action: str, address: str = "MemoryA") -> iam.Certainty | None:
            return decide(graph, policy, action, address).certainty

        assert certainty("s3:GetObject") is iam.Certainty.DEFINITE
        assert certainty(GET_MEMORY) is iam.Certainty.CONDITIONAL
        # A Deny that one alternative states may apply; it does not take the Allow away
        assert certainty("s3:DeleteObject") is iam.Certainty.CONDITIONAL

    def test_a_choice_between_choices_of_documents_is_read_over_all_of_them(self) -> None:
        common = allow("s3:GetObject", "*")
        conditions = {
            "Conditions": {
                "Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
                "Big": {"Fn::Equals": [{"Ref": "AWS::Partition"}, "aws"]},
            }
        }
        nested = {
            "Fn::If": [
                "Prod",
                {
                    "Fn::If": [
                        "Big",
                        document(common, allow(GET_MEMORY, arn("MemoryA"))),
                        document(common, allow("sqs:SendMessage")),
                    ]
                },
                document(common, allow(GET_MEMORY, arn("MemoryB"))),
            ]
        }
        graph, policy = inline(nested, **conditions)

        found = {
            (s.actions[0].text, str((s.resources or ())[0])): s.assumed for s in statements(policy)
        }
        assert found == {
            ("s3:GetObject", "*"): False,
            (GET_MEMORY, "<node:MemoryA#arn>"): True,
            ("sqs:SendMessage", "*"): True,
            (GET_MEMORY, "<node:MemoryB#arn>"): True,
        }
        assert policy.assumptions[0].subject == policy.label
        assert decide(graph, policy, "s3:GetObject", "MemoryA").certainty is iam.Certainty.DEFINITE

    def test_a_statement_that_all_but_an_unset_alternative_state_is_not_certain(self) -> None:
        common = allow("s3:GetObject", "*")
        conditions = {
            "Conditions": {
                "Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
                "Big": {"Fn::Equals": [{"Ref": "AWS::Partition"}, "aws"]},
            }
        }
        nested = {
            "Fn::If": [
                "Prod",
                {"Fn::If": ["Big", document(common), {"Ref": "AWS::NoValue"}]},
                document(common),
            ]
        }
        _, policy = inline(nested, **conditions)

        assert [s.assumed for s in statements(policy)] == [True]

    def test_a_document_of_a_choice_that_is_held_as_text_is_judged_on_the_text(self) -> None:
        """A tree made from the text would hide the first Effect of the second document."""
        twice = (
            '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Effect":"Allow",'
            '"Action":"*","Resource":"*"}]}'
        )
        once = json.dumps(document(allow("s3:GetObject", "*")))
        _, refused = inline(choose(once, twice), **CONDITIONS)
        _, read = inline(choose(once, json.dumps(document(allow("sqs:SendMessage")))), **CONDITIONS)

        assert "more than once" in reason(refused)
        assert sorted(s.actions[0].text or "" for s in statements(read)) == [
            "s3:GetObject",
            "sqs:SendMessage",
        ]

    @pytest.mark.parametrize("text_first", [True, False])
    def test_text_beside_a_mapping_is_the_text_of_its_own_alternative(
        self, text_first: bool
    ) -> None:
        text = json.dumps(document(allow("s3:GetObject", "*")))
        mapping = document(allow("sqs:SendMessage"))
        _, policy = inline(
            choose(text, mapping) if text_first else choose(mapping, text), **CONDITIONS
        )

        assert sorted(s.actions[0].text or "" for s in statements(policy)) == [
            "s3:GetObject",
            "sqs:SendMessage",
        ]

    def test_each_document_of_a_choice_is_read_from_its_own_text(self) -> None:
        """Three alternatives, two of them text: none is read in place of another."""
        conditions = {
            "Conditions": {
                "Prod": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
                "Big": {"Fn::Equals": [{"Ref": "AWS::Partition"}, "aws"]},
            }
        }
        nested = {
            "Fn::If": [
                "Prod",
                {
                    "Fn::If": [
                        "Big",
                        json.dumps(document(allow("s3:GetObject", "*"))),
                        document(allow("sqs:SendMessage")),
                    ]
                },
                json.dumps(document(allow("sns:Publish"))),
            ]
        }
        _, policy = inline(nested, **conditions)

        assert sorted(s.actions[0].text or "" for s in statements(policy)) == [
            "s3:GetObject",
            "sns:Publish",
            "sqs:SendMessage",
        ]

    def test_an_alternative_that_was_rebuilt_from_a_data_source_is_assumed_as_a_whole(self) -> None:
        """No dialect writes this today; if one does, a rebuilt document proves nothing."""
        from threatcode.ir._build import Unknowns, parse_policy_json
        from threatcode.ir.policy_documents import RecoveredDocument
        from threatcode.parsers.base import ParsedResource

        stated = parse_policy_json(json.dumps(document(allow("s3:GetObject", "*"))))
        assert stated is not None
        unknown = Unknowns("P").scalar(ir.UnknownReason.EXPRESSION_NOT_IN_PLAN)
        holder = ParsedResource(
            resource_type="aws_iam_policy",
            address="P",
            name="P",
            provider="aws",
            properties={},
            resolution=Resolution(
                address="P",
                resolved=ir.MapValue((("policy", ir.Choice((unknown, stated))),)),
                recovered_policies={
                    ("policy",): RecoveredDocument(stated, "data.aws_iam_policy_document.d", "why")
                },
            ),
        )
        graph = scope_of([holder], TERRAFORM_PLAN)
        node = graph.get_node("P")
        assert node is not None

        policy = role_policy(node, ("policy",), graph)

        # Both alternatives state the statement, and one of them only on an assumption
        assert [s.assumed for s in statements(policy)] == [True]
        assert policy.provenance is PolicyProvenance.RECOVERED_ASSUMED
        assert [entry.kind for entry in policy.assumptions] == [
            AssumptionKind.CONDITIONAL_REFERENCE,
            AssumptionKind.RECOVERED_DOCUMENT,
        ]
        assert policy.assumptions[1].subject == "data.aws_iam_policy_document.d"

    def test_an_alternative_that_cannot_be_read_makes_the_policy_opaque(self) -> None:
        _, policy = inline(
            choose(document(allow("s3:GetObject", "*")), {"Ref": "Document"}),
            Parameters={"Document": {"Type": "String"}},
            **CONDITIONS,
        )

        assert "one of the documents a condition chooses between" in reason(policy)
        assert "template parameter" in reason(policy)

    @pytest.mark.parametrize(
        ("policy", "clue"),
        [
            (
                document(
                    {
                        "Effect": "Allow",
                        "NotAction": ["iam:*", choose("s3:*", "sqs:*")],
                        "Resource": "*",
                    }
                ),
                "NotAction",
            ),
            (
                document(
                    {
                        "Effect": "Allow",
                        "Action": "s3:*",
                        "NotResource": choose("arn:aws:s3:::a", "arn:aws:s3:::b"),
                    }
                ),
                "NotResource",
            ),
            (
                document({"Effect": choose("Allow", "Deny"), "Action": "s3:*", "Resource": "*"}),
                "Effect",
            ),
            (
                {"Version": choose("2012-10-17", "2008-10-17"), "Statement": [allow("s3:*", "*")]},
                "Version",
            ),
            (
                choose(
                    document(allow("s3:*", "*")),
                    {"Version": "2008-10-17", "Statement": [allow("sqs:*", "*")]},
                ),
                "versions",
            ),
        ],
    )
    def test_a_choice_whose_union_would_mislead_makes_the_document_opaque(
        self, policy: object, clue: str
    ) -> None:
        _, found = inline(policy, **CONDITIONS)

        assert clue in reason(found)

    def test_a_condition_block_under_a_choice_is_not_listed(self) -> None:
        guarded = allow("s3:GetObject", "*")
        guarded["Condition"] = choose(
            {"StringEquals": {"aws:SourceAccount": "111122223333"}}, {"Ref": "AWS::NoValue"}
        )
        _, policy = inline(document(guarded), **CONDITIONS)

        (statement,) = statements(policy)
        assert statement.condition_unresolved
        assert statement.conditions == ()


class TestWhatCannotBeRead:
    def test_a_document_given_by_a_parameter(self) -> None:
        _, policy = inline({"Ref": "Document"}, Parameters={"Document": {"Type": "Json"}})

        assert "template parameter" in reason(policy)

    def test_text_built_around_references(self) -> None:
        statement = '{"Effect":"Allow","Action":"*","Resource":"${MemoryA.MemoryArn}"}'
        text = '{"Version":"2012-10-17","Statement":[' + statement + "]}"
        _, policy = inline({"Fn::Sub": text})

        assert "references" in reason(policy)

    @pytest.mark.parametrize(
        ("policy", "clue"),
        [
            ({"Version": "2012-10-17", "Statement": []}, "empty"),
            ({"Version": "2012-10-17"}, "no Statement"),
            (document({"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Foo": 1}), "grammar"),
            ({"Version": "2012-10-17", "Statement": [allow("s3:*")], "Extra": 1}, "grammar"),
            (document({"Effect": "Allow", "Resource": "*"}), "Action"),
            (document({"Effect": "Allow", "Action": {"a": "b"}, "Resource": "*"}), "string"),
            ({"Version": "2012-10-17", "Statement": ["text"]}, "mapping"),
            ({"Version": "2011-01-01", "Statement": [allow("s3:*")]}, "version"),
        ],
    )
    def test_a_document_aws_would_refuse(self, policy: object, clue: str) -> None:
        _, found = inline(policy)

        assert clue in reason(found)

    def test_a_document_over_a_size_limit_of_the_evaluator(self) -> None:
        many = [allow("s3:GetObject", f"arn:aws:s3:::b{index}") for index in range(1001)]
        _, policy = inline(document(*many))

        assert "the cap is 1000" in reason(policy)

    def test_a_property_that_is_not_set(self) -> None:
        graph = template_graph({"Role": cfn_role()})
        node = graph.get_node("Role")
        assert node is not None

        assert "sets no policy document" in reason(role_policy(node, INLINE, graph))

    @pytest.mark.parametrize(
        "resolved",
        [
            # the document may hold more elements than the input shows
            ir.MapValue(
                (("Statement", ir.ListValue((ir.MapValue(()),))),),
                ir.Scalar((ir.Unknown(ir.UnknownReason.TRANSFORM, "a macro"),)),
            ),
            # the list of statements is cut short
            ir.MapValue((("Statement", ir.ListValue((), over_budget())),)),
            # one statement may hold more elements
            ir.MapValue(
                (
                    (
                        "Statement",
                        ir.ListValue(
                            (
                                ir.MapValue(
                                    (
                                        ("Effect", text_scalar("Allow")),
                                        ("Action", text_scalar("s3:GetObject")),
                                        ("Resource", text_scalar("*")),
                                    ),
                                    over_budget(),
                                ),
                            )
                        ),
                    ),
                )
            ),
        ],
    )
    def test_a_document_that_may_hold_more_than_the_input_shows(
        self, resolved: ir.MapValue
    ) -> None:
        holder = resource(
            "aws_iam_policy", "P", resolved=ir.MapValue((("PolicyDocument", resolved),))
        )
        graph = graph_of(holder)
        node = graph.get_node("P")
        assert node is not None

        assert "not known" in reason(role_policy(node, ("PolicyDocument",), graph))

    def test_an_open_list_of_condition_values_leaves_the_conditions_unlisted(self) -> None:
        values = ir.ListValue((text_scalar("111122223333"),), over_budget())
        statement = ir.MapValue(
            (
                ("Effect", text_scalar("Allow")),
                ("Action", text_scalar("s3:GetObject")),
                ("Resource", text_scalar("*")),
                (
                    "Condition",
                    ir.MapValue((("StringEquals", ir.MapValue((("aws:SourceAccount", values),))),)),
                ),
            )
        )
        resolved = ir.MapValue(
            (("Version", text_scalar("2012-10-17")), ("Statement", ir.ListValue((statement,))))
        )
        graph = graph_of(
            resource("aws_iam_policy", "P", resolved=ir.MapValue((("PolicyDocument", resolved),)))
        )
        node = graph.get_node("P")
        assert node is not None

        (found,) = statements(role_policy(node, ("PolicyDocument",), graph))

        assert found.condition_unresolved
        assert found.conditions == ()


class TestTheMarkOfAnAssumption:
    """Why a statement under an assumption is not marked ``condition_unresolved``."""

    ALLOW = iam.parse_policy(document(allow("s3:GetObject", "*")), source="p").statements[0]
    DENY = iam.parse_policy(
        document({"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*"}), source="p"
    ).statements[0]

    def answer(self, *found: iam.Statement) -> iam.Certainty | None:
        policy = Policy(statements=tuple(found), version="2012-10-17", source="p")
        policies = iam.PolicySet(identity=(policy,))
        return iam.decide(policies, "s3:GetObject", "arn:aws:s3:::b/k").certainty

    def test_an_allow_under_an_assumption_is_conditional(self) -> None:
        assert self.answer(self.ALLOW) is iam.Certainty.DEFINITE
        assert self.answer(assumed(self.ALLOW)) is iam.Certainty.CONDITIONAL

    def test_the_evaluator_calls_an_unknown_condition_block_unknown(self) -> None:
        """Unknown reach is never a finding, so that mark would hide what the input shows."""
        unresolved = iam.Statement(
            self.ALLOW.effect,
            self.ALLOW.actions,
            resources=self.ALLOW.resources,
            condition_unresolved=True,
        )

        assert self.answer(unresolved) is iam.Certainty.UNKNOWN

    def test_a_deny_under_an_assumption_may_apply(self) -> None:
        assert self.answer(self.ALLOW, self.DENY) is None
        assert self.answer(self.ALLOW, assumed(self.DENY)) is iam.Certainty.CONDITIONAL

    def test_the_mark_is_a_flag_of_the_statement_and_no_condition_of_it(self) -> None:
        marked = assumed(self.ALLOW)

        assert marked.assumed and not self.ALLOW.assumed
        assert assumed(marked) is marked
        assert marked.conditions == self.ALLOW.conditions == ()
        assert not marked.condition_unresolved
        (grant,) = iam.grants(
            iam.PolicySet(identity=(Policy((marked,), "2012-10-17", "p"),)), "s3:GetObject"
        )
        assert grant.assumed and grant.conditions == ()

    def test_the_mark_does_not_pin_the_source_of_a_trust(self) -> None:
        trust = iam.parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            source="t",
        )
        marked = Policy((assumed(trust.statements[0]),), trust.version, trust.source)

        decision = iam.trust(marked, iam.ServiceCaller("bedrock-agentcore.amazonaws.com"))

        assert decision.certainty is iam.Certainty.CONDITIONAL
        assert decision.guarded_by("aws:SourceAccount") is False
        assert decision.source_arn is False


def plan_node(values: dict[str, Any]) -> tuple[InfraGraph, RolePolicy]:
    graph = graph_of(
        resource("aws_iam_policy", "aws_iam_policy.p", values), format_type=TERRAFORM_PLAN
    )
    node = graph.get_node("aws_iam_policy.p")
    assert node is not None
    return graph, role_policy(node, ("policy",), graph)


class TestPlanDocument:
    def test_text_the_plan_holds_is_parsed_as_it_is(self) -> None:
        text = json.dumps(document(allow(["s3:GetObject"], ["arn:aws:s3:::b/*"])), indent=2)
        _, policy = plan_node({"policy": text})

        assert policy.provenance is PolicyProvenance.RENDERED
        assert policy.label == "aws_iam_policy.p#policy"
        assert [s.actions[0].text for s in statements(policy)] == ["s3:GetObject"]

    def test_an_element_written_twice_is_refused_as_aws_refuses_it(self) -> None:
        """The text is what AWS gets; a tree made from it would hide the first Effect."""
        text = (
            '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Effect":"Allow",'
            '"Action":"*","Resource":"*"}]}'
        )
        _, policy = plan_node({"policy": text})

        assert "more than once" in reason(policy)

    @pytest.mark.parametrize("text", ["", "not json", "[]", '"text"', "{"])
    def test_text_that_is_no_document(self, text: str) -> None:
        _, policy = plan_node({"policy": text})

        assert reason(policy)

    def test_a_document_recovered_from_a_data_source_is_assumed_as_a_whole(self) -> None:
        graph = only_scope(
            InfraGraph.from_parsed(
                parse_resolved(FIXTURES / "terraform_refs" / "policies" / "plan.json")
            )
        )
        node = graph.get_node("aws_iam_role_policy.read")
        assert node is not None

        policy = role_policy(node, ("policy",), graph)

        assert policy.provenance is PolicyProvenance.RECOVERED_ASSUMED
        assert policy.assumptions[0].kind is AssumptionKind.RECOVERED_DOCUMENT
        assert policy.assumptions[0].subject == "data.aws_iam_policy_document.read"
        assert AssumptionKind.COMPUTED_READ in {entry.kind for entry in policy.assumptions}
        assert policy.certainty_cap is ReachCertainty.CONDITIONAL
        allowed, denied = statements(policy)
        assert allowed.assumed and denied.assumed
        assert not allowed.condition_unresolved
        assert "<node:aws_s3_bucket.data#arn>" in {str(value) for value in allowed.resources or ()}
        # The Deny of an assumed document may apply; it is never certain to
        bucket = graph.get_node("aws_s3_bucket.data")
        assert bucket is not None
        decision = iam.decide(
            iam.PolicySet(identity=(policy.document,)), "s3:ListBucket", node_arn(bucket)
        )
        assert decision.certainty is iam.Certainty.CONDITIONAL

    @pytest.mark.parametrize(
        "address", ["aws_iam_role_policy.encoded", "aws_iam_role_policy.through_local"]
    )
    def test_a_policy_computed_at_plan_time_is_opaque(self, address: str) -> None:
        graph = only_scope(
            InfraGraph.from_parsed(
                parse_resolved(FIXTURES / "terraform_refs" / "policies" / "plan.json")
            )
        )
        node = graph.get_node(address)
        assert node is not None

        assert "known only after apply" in reason(role_policy(node, ("policy",), graph))

    def test_a_raw_terraform_expression_is_opaque(self) -> None:
        source = FIXTURES / "terraform_refs" / "policies" / "main.tf"
        graph = only_scope(InfraGraph.from_parsed(parse_resolved(source)))
        node = graph.get_node("aws_iam_role_policy.encoded")
        assert node is not None

        assert "scan the plan JSON" in reason(role_policy(node, ("policy",), graph))

    def test_a_plan_built_by_hand_reads_like_a_real_one(self) -> None:
        graph = plan_graph(
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_iam_policy.p",
                                "mode": "managed",
                                "type": "aws_iam_policy",
                                "name": "p",
                                "values": {"policy": json.dumps(document(allow("*", "*")))},
                            }
                        ]
                    }
                },
            }
        )
        node = graph.get_node("aws_iam_policy.p")
        assert node is not None

        assert statements(role_policy(node, ("policy",), graph))[0].actions[0].text == "*"


# A value the budget did not reach: one of a few unknown parts of the holder, so that a
# tree holds the same part twice as well as two different ones
OVER_BUDGET = st.integers(min_value=0, max_value=3).map(lambda serial: over_budget("P", serial))
LEAVES = st.one_of(
    st.text(max_size=8).map(text_scalar),
    st.sampled_from(
        [
            ir.Scalar((ir.Unknown(ir.UnknownReason.PARAMETER, "P"),)),
            ir.Scalar((ir.NodeAttribute("MemoryA", "MemoryArn", ir.Access.GET_ATT),)),
            ir.Scalar((ir.Literal("arn:"), ir.PseudoParameter("AWS::Region"))),
        ]
    ),
    OVER_BUDGET,
)
KEYS = st.sampled_from(
    [
        "Version",
        "Statement",
        "Effect",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Principal",
        "NotPrincipal",
        "Condition",
        "Sid",
        "AWS",
        "StringEquals",
        "x",
    ]
)
RESTS = st.one_of(st.none(), OVER_BUDGET)
TREES = st.recursive(
    LEAVES,
    lambda children: st.one_of(
        st.builds(ir.ListValue, st.lists(children, max_size=3).map(tuple), RESTS),
        st.builds(
            ir.MapValue,
            st.dictionaries(KEYS, children, max_size=4).map(lambda found: tuple(found.items())),
            RESTS,
        ),
        st.builds(
            ir.Choice, st.lists(st.one_of(st.none(), children), min_size=2, max_size=3).map(tuple)
        ),
    ),
    max_leaves=12,
)


class TestReadingNeverFails:
    @given(tree=TREES)
    def test_any_resolved_tree_reads_as_a_policy_or_as_opaque(self, tree: ir.Value) -> None:
        graph = graph_of(
            resource("aws_iam_policy", "P", resolved=ir.MapValue((("PolicyDocument", tree),))),
            resource("aws_bedrockagentcore_memory", "MemoryA"),
        )
        node = graph.get_node("P")
        assert node is not None

        policy = role_policy(node, ("PolicyDocument",), graph)

        assert policy.document.source == policy.label == "P#PolicyDocument"
        if isinstance(policy.document, Policy):
            marked = [s.assumed for s in policy.document.statements]
            if policy.assumptions:
                assert any(marked)

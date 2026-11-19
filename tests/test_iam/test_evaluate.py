"""Tests for the IAM evaluator: decisions, grant scopes, trust and PassRole."""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_iam.builders import (
    ACCOUNT,
    CONDITIONAL,
    DEFINITE,
    ROLE,
    ROLE_ARN,
    UNKNOWN,
    allow,
    certainties,
    deny,
    policy,
    role,
)
from threatcode.iam import (
    DECLINED,
    AnonymousCaller,
    Caller,
    Certainty,
    MatchLimitError,
    OpaquePolicy,
    PolicySet,
    PolicySlot,
    PolicyValue,
    RoleCaller,
    ServiceCaller,
    StatementRef,
    StepBudget,
    Unresolved,
    decide,
    grants,
    load_policy,
    pass_role,
    trust,
)

REGION = "us-east-1"
AGENTCORE = f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}"
REPOSITORIES = "arn:aws:ecr:*:*:repository/*"
MEMORIES = "arn:aws:bedrock-agentcore:*:*:memory/*"
RUNTIMES = "arn:aws:bedrock-agentcore:*:*:runtime/*"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
OPAQUE = OpaquePolicy(reason="managed policy is not vendored", source="arn:aws:iam::aws:policy/X")

# The execution role behind the four published cross-agent paths (Unit 42, Mitigant)
SHARED_ROLE = role(
    allow("ecr:BatchGetImage", REPOSITORIES, Sid="PullAnyImage"),
    allow("bedrock-agentcore:*", MEMORIES, Sid="AnyMemory"),
    allow("bedrock-agentcore:InvokeCodeInterpreter", "*", Sid="AnyInterpreter"),
    allow("bedrock-agentcore:InvokeAgentRuntime", RUNTIMES, Sid="AnyRuntime"),
)


def not_resource(effect: str, action: Any, resource: Any) -> dict[str, Any]:
    return {"Effect": effect, "Action": action, "NotResource": resource}


class TestPublishedAgentCoreRole:
    @pytest.mark.parametrize(
        ("action", "sid", "scope"),
        [
            pytest.param("ecr:BatchGetImage", "PullAnyImage", REPOSITORIES, id="image pull"),
            pytest.param("bedrock-agentcore:GetMemory", "AnyMemory", MEMORIES, id="memory read"),
            pytest.param(
                "bedrock-agentcore:RetrieveMemoryRecords", "AnyMemory", MEMORIES, id="memory search"
            ),
            pytest.param("bedrock-agentcore:CreateEvent", "AnyMemory", MEMORIES, id="memory write"),
            pytest.param(
                "bedrock-agentcore:InvokeCodeInterpreter", "AnyInterpreter", "*", id="interpreter"
            ),
            pytest.param(
                "bedrock-agentcore:InvokeAgentRuntime", "AnyRuntime", RUNTIMES, id="runtime invoke"
            ),
        ],
    )
    def test_each_statement_is_a_definite_wildcard_grant(
        self, action: str, sid: str, scope: str
    ) -> None:
        by_sid = {grant.statement.sid: grant for grant in grants(SHARED_ROLE, action)}
        grant = by_sid[sid]
        assert grant.certainty is DEFINITE
        assert grant.wildcard and not grant.unresolved and not grant.opaque
        assert grant.resources == (PolicyValue.known(scope),)
        assert grant.conditions == () and grant.limited_by == ()
        assert grant.statement.slot is PolicySlot.IDENTITY

    @pytest.mark.parametrize(
        "action",
        [
            "s3:GetObject",
            "ecr:PutImage",
            "bedrock:InvokeModel",
            "iam:PassRole",
            "bedrock-agentcore-control:CreateAgentRuntime",
        ],
    )
    def test_an_unrelated_action_has_no_grant(self, action: str) -> None:
        assert grants(SHARED_ROLE, action) == ()
        assert decide(SHARED_ROLE, action, "*").certainty is None

    def test_the_service_wildcard_also_grants_the_named_actions_on_memory(self) -> None:
        found = grants(SHARED_ROLE, "bedrock-agentcore:InvokeAgentRuntime")
        assert [grant.statement.sid for grant in found] == ["AnyMemory", "AnyRuntime"]

    @pytest.mark.parametrize(
        ("action", "resource", "expected"),
        [
            pytest.param(
                "bedrock-agentcore:InvokeAgentRuntime",
                f"{AGENTCORE}:runtime/other_agent-AbCdEf",
                DEFINITE,
                id="another agent's runtime",
            ),
            pytest.param(
                "bedrock-agentcore:InvokeAgentRuntime",
                f"{AGENTCORE}:runtime/other_agent-AbCdEf/runtime-endpoint/DEFAULT",
                DEFINITE,
                id="another agent's endpoint",
            ),
            pytest.param(
                "bedrock-agentcore:GetMemory",
                f"{AGENTCORE}:memory/other_memory-123",
                DEFINITE,
                id="another agent's memory",
            ),
            pytest.param(
                "bedrock-agentcore:InvokeCodeInterpreter",
                f"{AGENTCORE}:code-interpreter-custom/privileged",
                DEFINITE,
                id="any code interpreter",
            ),
            pytest.param(
                "ecr:BatchGetImage",
                f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/other-agent",
                DEFINITE,
                id="another agent's image",
            ),
            pytest.param(
                "bedrock-agentcore:InvokeAgentRuntime",
                f"{AGENTCORE}:gateway/tools",
                None,
                id="a gateway is not a runtime",
            ),
            pytest.param(
                "ecr:BatchGetImage",
                f"arn:aws:s3:::{ACCOUNT}-images/layer",
                None,
                id="not an ECR repository",
            ),
        ],
    )
    def test_reach(self, action: str, resource: str, expected: Certainty | None) -> None:
        assert decide(SHARED_ROLE, action, resource).certainty is expected

    def test_reach_is_definite_for_a_runtime_the_template_itself_creates(self) -> None:
        other_runtime = PolicyValue.of(
            "arn:aws:bedrock-agentcore:",
            Unresolved("AWS::Region", colons=0),
            ":",
            Unresolved("AWS::AccountId", colons=0),
            ":runtime/",
            Unresolved("OtherRuntime.AgentRuntimeId", colons=0),
        )
        decision = decide(SHARED_ROLE, "bedrock-agentcore:InvokeAgentRuntime", other_runtime)
        assert decision.must
        assert [grant.statement.sid for grant in decision.grants] == ["AnyRuntime"]


OBJECT_A = "arn:aws:s3:::a/x"
A = "arn:aws:s3:::a/*"
B = "arn:aws:s3:::b/*"
ALL_S3 = "arn:aws:s3:::*"
GET = "s3:GetObject"


class TestGrantScopes:
    @pytest.mark.parametrize(
        ("statements", "expected"),
        [
            pytest.param([allow(GET, A), deny(GET, A)], [], id="a Deny over the whole scope voids"),
            pytest.param([allow(GET, A), deny(GET, ALL_S3)], [], id="a wider Deny voids"),
            pytest.param([allow(GET, A), deny("s3:*", "*")], [], id="a Deny of everything voids"),
            pytest.param(
                [allow(GET, ALL_S3), deny(GET, A)], [CONDITIONAL], id="a Deny over part caps"
            ),
            pytest.param([allow(GET, A), deny(GET, B)], [DEFINITE], id="a Deny elsewhere is moot"),
            pytest.param(
                [allow(GET, A), deny("s3:Put*", "*")], [DEFINITE], id="a Deny of another action"
            ),
            pytest.param(
                [allow(GET, A), deny(GET, A, Condition=MFA)],
                [CONDITIONAL],
                id="a conditional Deny over the whole scope only caps",
            ),
            pytest.param(
                [allow(GET, A), deny(GET, PolicyValue.unresolved())],
                [CONDITIONAL],
                id="a Deny on an unresolved resource caps",
            ),
            pytest.param(
                [allow(GET, A), deny(PolicyValue.unresolved(), A)],
                [CONDITIONAL],
                id="a Deny of an unresolved action caps",
            ),
            pytest.param(
                [allow(GET, [A, B]), deny(GET, [B, A])], [], id="every pattern is covered"
            ),
            pytest.param(
                [allow(GET, [A, B]), deny(GET, A)], [CONDITIONAL], id="one pattern of two covered"
            ),
            pytest.param(
                [allow(GET, A), not_resource("Deny", GET, B)],
                [],
                id="Deny NotResource covers what it does not list",
            ),
            pytest.param(
                [allow(GET, A), not_resource("Deny", GET, A)],
                [DEFINITE],
                id="Deny NotResource spares what it lists",
            ),
            pytest.param(
                [allow(GET, ALL_S3), not_resource("Deny", GET, A)],
                [CONDITIONAL],
                id="Deny NotResource covers part of a wider scope",
            ),
            pytest.param(
                [not_resource("Allow", GET, A), deny(GET, "*")],
                [],
                id="only a Deny of everything covers an Allow NotResource",
            ),
            pytest.param(
                [not_resource("Allow", GET, A), deny(GET, OBJECT_A)],
                [DEFINITE],
                id="a Deny inside the excluded part misses an Allow NotResource",
            ),
            pytest.param(
                [not_resource("Allow", GET, A), deny(GET, B)],
                [CONDITIONAL],
                id="a Deny outside the excluded part caps an Allow NotResource",
            ),
            pytest.param(
                [not_resource("Allow", GET, A), not_resource("Deny", GET, OBJECT_A)],
                [],
                id="a Deny that excludes less than the Allow excludes covers it",
            ),
            pytest.param(
                [not_resource("Allow", GET, OBJECT_A), not_resource("Deny", GET, A)],
                [CONDITIONAL],
                id="a Deny that excludes more than the Allow excludes covers part",
            ),
            pytest.param(
                [not_resource("Allow", GET, OBJECT_A), not_resource("Deny", GET, "*")],
                [DEFINITE],
                id="a Deny that excludes everything denies nothing",
            ),
        ],
    )
    def test_deny_against_scope(
        self, statements: list[dict[str, Any]], expected: list[Certainty]
    ) -> None:
        assert certainties(grants(role(*statements), GET)) == expected

    def test_a_capped_grant_names_what_capped_it(self) -> None:
        (grant,) = grants(role(allow(GET, ALL_S3), deny(GET, A, Sid="NoA")), GET)
        assert grant.limited_by == (StatementRef(PolicySlot.IDENTITY, "inline", 1, "NoA"),)

    @pytest.mark.parametrize(
        ("boundary", "expected"),
        [
            pytest.param(policy(allow("s3:*", "*")), [CONDITIONAL], id="boundary allows: capped"),
            pytest.param(policy(allow("s3:*", OBJECT_A)), [CONDITIONAL], id="allows part: capped"),
            pytest.param(policy(allow("s3:*", B)), [], id="boundary allows elsewhere: void"),
            pytest.param(policy(allow("ec2:*", "*")), [], id="boundary allows other actions: void"),
            pytest.param(policy(), [], id="empty boundary: void"),
            pytest.param(
                policy(allow("s3:*", "*"), deny(GET, A)), [], id="Deny in the boundary: void"
            ),
            pytest.param(OPAQUE, [CONDITIONAL], id="unreadable boundary: capped"),
            pytest.param(
                policy(allow("s3:*", "*", Principal="*")),
                [CONDITIONAL],
                id="boundary with a Principal is not a valid boundary: capped",
            ),
        ],
    )
    def test_boundary_against_scope(self, boundary: Any, expected: list[Certainty]) -> None:
        assert certainties(grants(role(allow(GET, A), boundary=boundary), GET)) == expected

    def test_a_boundary_is_named_as_the_limit(self) -> None:
        boundary = policy(allow("s3:*"), source="boundary")
        (grant,) = grants(role(allow(GET, A), boundary=boundary), GET)
        assert grant.limited_by == (StatementRef(PolicySlot.BOUNDARY, "boundary", None),)

    def test_an_unreadable_policy_is_an_unknown_grant_and_caps_the_others(self) -> None:
        found = grants(role(allow(GET, A), extra=(OPAQUE,)), GET)
        assert certainties(found) == [CONDITIONAL, UNKNOWN]
        known, opaque = found
        assert not known.opaque and opaque.opaque
        assert opaque.statement == StatementRef(PolicySlot.IDENTITY, OPAQUE.source, None)
        assert opaque.unresolved and not opaque.wildcard and opaque.condition_unresolved
        assert known.limited_by == (opaque.statement,)
        assert opaque.limited_by == ()

    def test_a_deny_of_everything_also_removes_the_unknown_grant(self) -> None:
        assert grants(role(deny("*"), extra=(OPAQUE,)), GET) == ()
        assert decide(role(deny("*"), extra=(OPAQUE,)), GET, OBJECT_A).certainty is None

    def test_grant_scope_properties(self) -> None:
        reference = PolicyValue.of(Unresolved("Bucket.Arn", colons=5))
        named, by_reference, pattern, excluded = grants(
            role(
                allow(GET, OBJECT_A),
                allow(GET, reference),
                allow(GET, [OBJECT_A, A]),
                not_resource("Allow", GET, OBJECT_A),
            ),
            GET,
        )
        assert (named.wildcard, named.unresolved) == (False, False)
        assert (by_reference.wildcard, by_reference.unresolved) == (False, True)
        assert (pattern.wildcard, pattern.unresolved) == (True, False)
        assert (excluded.wildcard, excluded.not_resource) == (True, True)
        assert certainties((named, by_reference, pattern, excluded)) == [DEFINITE] * 4

    def test_conditions_travel_with_the_grant(self) -> None:
        (grant,) = grants(role(allow(GET, A, Condition=MFA)), GET)
        assert grant.certainty is CONDITIONAL
        assert [(c.operator, c.key) for c in grant.conditions] == [
            ("Bool", "aws:MultiFactorAuthPresent")
        ]

    def test_unresolved_action_or_condition_is_unknown(self) -> None:
        found = grants(
            role(
                allow(PolicyValue.unresolved("Actions"), A),
                allow(GET, A, Condition=PolicyValue.unresolved("C")),
                allow(PolicyValue.of("ec2:", Unresolved("Verb")), A),
            ),
            GET,
        )
        assert certainties(found) == [UNKNOWN, UNKNOWN]

    def test_a_key_or_trust_gated_action_is_conditional_until_the_resource_policy_is_seen(
        self,
    ) -> None:
        (grant,) = grants(role(allow("kms:Decrypt")), "kms:Decrypt")
        assert grant.certainty is CONDITIONAL
        assert grant.limited_by == (StatementRef(PolicySlot.RESOURCE, "", None),)
        (assume,) = grants(role(allow("sts:AssumeRole")), "STS:AssumeRole")
        assert assume.certainty is CONDITIONAL

    def test_no_policies_no_grants(self) -> None:
        assert grants(PolicySet(), GET) == ()
        assert decide(PolicySet(), GET, OBJECT_A).certainty is None


class TestDecisionDetail:
    def test_a_decision_cites_the_statements_behind_it(self) -> None:
        decision = decide(
            role(allow("ec2:*", Sid="Compute"), allow(GET, A, Sid="ReadA"), allow("s3:*", B)),
            GET,
            OBJECT_A,
        )
        assert decision.action == GET
        assert decision.resource == PolicyValue.known(OBJECT_A)
        assert [grant.statement for grant in decision.grants] == [
            StatementRef(PolicySlot.IDENTITY, "inline", 1, "ReadA")
        ]
        assert decision.denied_by == ()

    def test_the_strongest_grant_decides(self) -> None:
        decision = decide(
            role(allow(GET, A, Condition=MFA), allow(GET, PolicyValue.unresolved()), allow(GET, A)),
            GET,
            OBJECT_A,
        )
        assert certainties(decision.grants) == [CONDITIONAL, UNKNOWN, DEFINITE]
        assert decision.certainty is DEFINITE

    def test_identity_policies_add_up(self) -> None:
        second = policy(allow(GET, A), source="managed")
        decision = decide(role(allow("ec2:*"), extra=(second,)), GET, OBJECT_A)
        assert decision.must
        assert decision.grants[0].statement.policy == "managed"

    def test_a_reference_matches_itself_exactly(self) -> None:
        memory = PolicyValue.of(Unresolved("MemoryA.Arn", colons=5))
        other = PolicyValue.of(Unresolved("MemoryB.Arn", colons=5))
        scoped = role(allow("bedrock-agentcore:GetMemory", memory))
        assert decide(scoped, "bedrock-agentcore:GetMemory", memory).certainty is DEFINITE
        assert decide(scoped, "bedrock-agentcore:GetMemory", other).certainty is UNKNOWN

    def test_an_unresolved_target_is_definite_only_under_a_lone_star(self) -> None:
        target = PolicyValue.unresolved("Param")
        assert decide(role(allow(GET)), GET, target).certainty is DEFINITE
        assert decide(role(allow(GET, A)), GET, target).certainty is UNKNOWN
        assert decide(role(allow(GET), deny(GET, A)), GET, target).certainty is CONDITIONAL

    def test_the_action_must_be_concrete(self) -> None:
        for call in (
            lambda: decide(role(allow("s3:*")), "s3:*", OBJECT_A),
            lambda: grants(role(allow("s3:*")), "s3:Get?bject"),
            lambda: trust(policy(), ServiceCaller("x.amazonaws.com"), action="sts:*"),
            lambda: pass_role(
                role(allow("*")),
                role_arn=ROLE_ARN,
                trust_policy=None,
                service="x.amazonaws.com",
                launch_actions=["x:Create*"],
            ),
        ):
            with pytest.raises(ValueError, match="one action name"):
                call()

    def test_a_pattern_that_exhausts_the_matcher_raises_instead_of_answering(self) -> None:
        hostile = role(allow(GET, "*a" * 1000 + "b*"))
        with pytest.raises(MatchLimitError):
            decide(hostile, GET, "a" * 2047)
        with pytest.raises(MatchLimitError):
            grants(role(allow(GET, "*a" * 1000 + "b*"), deny(GET, "*a" * 1000 + "c*")), GET)

    def test_a_shared_budget_is_spent_across_calls(self) -> None:
        budget = StepBudget(40)
        subject = role(allow("s3:Get*", A))
        assert decide(subject, GET, OBJECT_A, budget=budget).must
        spent = 40 - budget.remaining
        assert 0 < spent < 40
        with pytest.raises(MatchLimitError):
            for _ in range(40):
                decide(subject, GET, OBJECT_A, budget=budget)

    @pytest.mark.parametrize(
        ("statement", "slot"),
        [
            pytest.param(allow(GET, Principal="*"), "identity", id="identity with a Principal"),
            pytest.param(allow(GET, None), "identity", id="identity without a Resource"),
            pytest.param(allow(GET), "resource", id="resource policy without a Principal"),
        ],
    )
    def test_a_statement_that_does_not_fit_its_slot_makes_the_policy_unreadable(
        self, statement: dict[str, Any], slot: str
    ) -> None:
        misplaced = policy(statement, deny("ec2:*"), source="misplaced")
        if slot == "identity":
            decision = decide(PolicySet(identity=(misplaced,)), GET, OBJECT_A)
        else:
            decision = decide(role(), GET, OBJECT_A, resource_policy=misplaced)
        assert decision.certainty is UNKNOWN
        assert [grant.statement.index for grant in decision.grants] == [None]

    def test_the_reason_a_policy_does_not_fit_is_spelled_out(self) -> None:
        # The evaluator turns the policy into an opaque one; the same reading is
        # what a caller gets from load_policy for a policy that does not parse
        with_principal = policy(allow(GET, Principal="*"), source="inline")
        decision = decide(PolicySet(identity=(with_principal,)), GET, OBJECT_A)
        assert decision.grants[0].statement == StatementRef(PolicySlot.IDENTITY, "inline", None)

    def test_declined_names_what_is_not_modeled(self) -> None:
        text = " ".join(DECLINED).lower()
        for topic in ("service control", "session policies", "session scoping", "cross-account"):
            assert topic in text


SYMBOLIC_ROLE = RoleCaller(
    arn=PolicyValue.of(Unresolved("Role.Arn", colons=5)),
    account=PolicyValue.of(Unresolved("AWS::AccountId", colons=0)),
)
ACCOUNT_REF = Unresolved("AWS::AccountId", colons=0)


def resource_statement(principal: Any, effect: str = "Allow", **extra: Any) -> dict[str, Any]:
    body = {"Effect": effect, "Principal": principal, "Action": GET, "Resource": "*"}
    body.update(extra)
    return body


class TestResourcePolicyPrincipals:
    @pytest.mark.parametrize(
        ("principal", "expected"),
        [
            pytest.param({"AWS": ROLE_ARN}, DEFINITE, id="the role's ARN"),
            pytest.param({"AWS": f"arn:aws:iam::{ACCOUNT}:role/other"}, None, id="another role"),
            pytest.param(
                {"AWS": f"arn:aws:iam::{ACCOUNT}:role/Agent"},
                UNKNOWN,
                id="the role's name in another case is not ruled out",
            ),
            pytest.param({"AWS": ACCOUNT}, CONDITIONAL, id="the account id"),
            pytest.param({"AWS": int(ACCOUNT)}, CONDITIONAL, id="the account id as an integer"),
            pytest.param({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, CONDITIONAL, id="the root ARN"),
            pytest.param({"AWS": "999999999999"}, None, id="another account id"),
            pytest.param({"AWS": "arn:aws:iam::999999999999:root"}, None, id="another root ARN"),
            pytest.param("*", DEFINITE, id="bare wildcard"),
            pytest.param({"AWS": "*"}, DEFINITE, id="AWS wildcard"),
            pytest.param({"Service": "s3.amazonaws.com"}, None, id="a service"),
            pytest.param({"Federated": "accounts.google.com"}, None, id="an identity provider"),
            pytest.param({"CanonicalUser": "abc123"}, UNKNOWN, id="a canonical user id"),
            pytest.param({"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"}, None, id="a user"),
            pytest.param(
                {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/agent/session"},
                UNKNOWN,
                id="a session of the account",
            ),
            pytest.param(
                {"AWS": "arn:aws:sts::999999999999:assumed-role/agent/session"},
                None,
                id="a session of another account",
            ),
            pytest.param(PolicyValue.unresolved("P"), UNKNOWN, id="unresolved Principal element"),
            pytest.param({"AWS": PolicyValue.unresolved("P")}, UNKNOWN, id="unresolved AWS value"),
            pytest.param({"AWS": "AROAEXAMPLEROLEID"}, UNKNOWN, id="a unique id"),
            pytest.param({"AWS": "arn:aws:iam::123456789012:group/x"}, UNKNOWN, id="an odd ARN"),
            pytest.param({"AWS": "not:an:arn"}, UNKNOWN, id="text that is no ARN"),
            pytest.param(
                {"AWS": [f"arn:aws:iam::{ACCOUNT}:role/other", ROLE_ARN]}, DEFINITE, id="in a list"
            ),
            pytest.param({"AWS": [ACCOUNT, ROLE_ARN]}, DEFINITE, id="named and by account"),
            pytest.param(
                {"AWS": PolicyValue.of("arn:aws:iam::", ACCOUNT_REF, ":role/agent")},
                UNKNOWN,
                id="role ARN with an unresolved account",
            ),
            pytest.param(
                {"AWS": PolicyValue.of("arn:aws:iam::", ACCOUNT_REF, ":role/other")},
                None,
                id="another role with an unresolved account",
            ),
            pytest.param(
                {"AWS": PolicyValue.of("arn:aws:iam::", ACCOUNT_REF, ":root")},
                UNKNOWN,
                id="root ARN with an unresolved account",
            ),
        ],
    )
    def test_literal_role(self, principal: Any, expected: Certainty | None) -> None:
        attached = policy(resource_statement(principal), source="bucket-policy")
        decision = decide(role(), GET, OBJECT_A, resource_policy=attached)
        assert decision.certainty is expected
        if expected is not None:
            assert decision.grants[0].statement.slot is PolicySlot.RESOURCE

    @pytest.mark.parametrize(
        ("principal", "expected"),
        [
            pytest.param(
                {"AWS": PolicyValue.of(Unresolved("Role.Arn", colons=5))},
                DEFINITE,
                id="the same reference is the same role",
            ),
            pytest.param(
                {"AWS": PolicyValue.of(Unresolved("Other.Arn", colons=5))},
                UNKNOWN,
                id="another reference may be the same role",
            ),
            pytest.param(
                {"AWS": PolicyValue.of("arn:aws:iam::", ACCOUNT_REF, ":root")},
                CONDITIONAL,
                id="root ARN built from the account reference",
            ),
            pytest.param({"AWS": PolicyValue.of(ACCOUNT_REF)}, CONDITIONAL, id="the account ref"),
            pytest.param({"AWS": ACCOUNT}, UNKNOWN, id="a literal account id may be the account"),
        ],
    )
    def test_role_known_by_reference(self, principal: Any, expected: Certainty | None) -> None:
        subject = PolicySet(caller=SYMBOLIC_ROLE)
        attached = policy(resource_statement(principal))
        assert decide(subject, GET, OBJECT_A, resource_policy=attached).certainty is expected

    @pytest.mark.parametrize(
        ("caller", "principal", "expected"),
        [
            pytest.param(None, "*", DEFINITE, id="no caller: the wildcard still matches"),
            pytest.param(None, {"AWS": ROLE_ARN}, UNKNOWN, id="no caller: a named role may match"),
            pytest.param(None, {"Service": "x.amazonaws.com"}, UNKNOWN, id="no caller: a service"),
            pytest.param(
                RoleCaller(PolicyValue.known("not-an-arn")),
                {"AWS": ACCOUNT},
                UNKNOWN,
                id="caller whose account is not known",
            ),
            pytest.param(
                RoleCaller(PolicyValue.known("not-an-arn"), PolicyValue.known(ACCOUNT)),
                {"AWS": ACCOUNT},
                CONDITIONAL,
                id="caller with the account given",
            ),
        ],
    )
    def test_other_callers(
        self, caller: RoleCaller | None, principal: Any, expected: Certainty | None
    ) -> None:
        attached = policy(resource_statement(principal))
        subject = PolicySet(caller=caller)
        assert decide(subject, GET, OBJECT_A, resource_policy=attached).certainty is expected

    @pytest.mark.parametrize(
        ("statements", "identity", "expected"),
        [
            pytest.param(
                [{**resource_statement(None), "NotPrincipal": {"AWS": "arn:aws:iam::1:role/x"}}],
                [],
                DEFINITE,
                id="Allow NotPrincipal reaches a caller it does not list",
            ),
            pytest.param(
                [{**resource_statement(None), "NotPrincipal": {"AWS": ROLE_ARN}}],
                [],
                UNKNOWN,
                id="Allow NotPrincipal listing the role is not ruled out",
            ),
            pytest.param(
                [{**resource_statement(None, "Deny"), "NotPrincipal": {"AWS": ROLE_ARN}}],
                [allow(GET)],
                CONDITIONAL,
                id="Deny NotPrincipal listing only the role may still hit its session",
            ),
            pytest.param(
                [
                    {
                        **resource_statement(None, "Deny"),
                        "NotPrincipal": {"AWS": "arn:aws:iam::1:role/x"},
                    }
                ],
                [allow(GET)],
                None,
                id="Deny NotPrincipal hits a caller it does not list",
            ),
            pytest.param(
                [resource_statement({"AWS": ACCOUNT}, "Deny")],
                [allow(GET)],
                None,
                id="a Deny that names the account denies the role",
            ),
            pytest.param(
                [resource_statement({"AWS": "999999999999"}, "Deny")],
                [allow(GET)],
                DEFINITE,
                id="a Deny that names another account does not",
            ),
            pytest.param(
                [resource_statement({"AWS": ROLE_ARN}, Resource="arn:aws:s3:::other/*")],
                [],
                None,
                id="the resource policy's Resource must match too",
            ),
        ],
    )
    def test_statement_forms(
        self, statements: list[dict[str, Any]], identity: list[dict[str, Any]], expected: Any
    ) -> None:
        for statement in statements:
            if statement.get("Principal") is None:
                statement.pop("Principal", None)
        decision = decide(role(*identity), GET, OBJECT_A, resource_policy=policy(*statements))
        assert decision.certainty is expected

    def test_a_statement_without_resource_applies_to_the_resource_it_is_attached_to(self) -> None:
        repository_policy = policy(
            {"Effect": "Allow", "Principal": {"AWS": ROLE_ARN}, "Action": "ecr:BatchGetImage"}
        )
        decision = decide(
            role(),
            "ecr:BatchGetImage",
            f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/agent",
            resource_policy=repository_policy,
        )
        assert decision.must
        assert decision.grants[0].resources is None and not decision.grants[0].wildcard

    def test_an_unreadable_resource_policy_may_allow_and_may_deny(self) -> None:
        assert decide(role(), GET, OBJECT_A, resource_policy=OPAQUE).certainty is UNKNOWN
        with_identity = decide(role(allow(GET)), GET, OBJECT_A, resource_policy=OPAQUE)
        assert certainties(with_identity.grants) == [CONDITIONAL, UNKNOWN]

    def test_a_boundary_caps_but_never_removes_a_resource_policy_grant(self) -> None:
        attached = policy(resource_statement({"AWS": ROLE_ARN}))
        closed = role(allow(GET), boundary=policy(allow("ec2:*")))
        decision = decide(closed, GET, OBJECT_A, resource_policy=attached)
        assert certainties(decision.grants) == [CONDITIONAL]
        assert decision.grants[0].statement.slot is PolicySlot.RESOURCE
        assert decision.denied_by == ()


TARGET_ROLE = f"arn:aws:iam::{ACCOUNT}:role/target"
ASSUME = "sts:AssumeRole"


def trusting(principal: Any, effect: str = "Allow", **extra: Any) -> dict[str, Any]:
    body = {"Effect": effect, "Principal": principal, "Action": ASSUME}
    body.update(extra)
    return body


class TestActionsGatedByTheResourcePolicy:
    @pytest.mark.parametrize(
        ("identity", "trust_statements", "expected"),
        [
            pytest.param([allow(ASSUME)], None, CONDITIONAL, id="identity Allow, trust not given"),
            pytest.param([], [trusting({"AWS": ROLE_ARN})], DEFINITE, id="trust names the role"),
            pytest.param(
                [allow(ASSUME, TARGET_ROLE)],
                [trusting({"AWS": ACCOUNT})],
                DEFINITE,
                id="trust names the account and the identity policy allows",
            ),
            pytest.param(
                [], [trusting({"AWS": ACCOUNT})], None, id="trust names the account, no identity"
            ),
            pytest.param(
                [allow(ASSUME)],
                [trusting({"Service": "lambda.amazonaws.com"})],
                None,
                id="identity Allow but the trust names someone else",
            ),
            pytest.param(
                [allow(ASSUME)],
                [trusting({"AWS": ACCOUNT}, Condition=MFA)],
                CONDITIONAL,
                id="account trust with a condition",
            ),
            pytest.param(
                [allow(ASSUME, Condition=MFA)],
                [trusting({"AWS": ACCOUNT})],
                CONDITIONAL,
                id="identity Allow with a condition",
            ),
            pytest.param(
                [deny(ASSUME)],
                [trusting({"AWS": ROLE_ARN})],
                None,
                id="an identity Deny beats a trust that names the role",
            ),
            pytest.param(
                [allow(ASSUME)],
                [trusting({"AWS": ACCOUNT}), trusting({"AWS": ACCOUNT}, "Deny")],
                None,
                id="a Deny in the trust policy wins",
            ),
        ],
    )
    def test_assume_role(
        self,
        identity: list[dict[str, Any]],
        trust_statements: list[dict[str, Any]] | None,
        expected: Certainty | None,
    ) -> None:
        trust_policy = None if trust_statements is None else policy(*trust_statements)
        decision = decide(role(*identity), ASSUME, TARGET_ROLE, resource_policy=trust_policy)
        assert decision.certainty is expected

    def test_an_unreadable_trust_policy_leaves_the_answer_unknown(self) -> None:
        decision = decide(role(allow(ASSUME)), ASSUME, TARGET_ROLE, resource_policy=OPAQUE)
        assert decision.certainty is UNKNOWN

    def test_a_kms_key_policy_gates_the_identity_policy(self) -> None:
        key = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/1234"
        subject = role(allow("kms:Decrypt"))
        enable_iam = {"Effect": "Allow", "Principal": {"AWS": ACCOUNT}, "Action": "kms:*"}
        only_admin = {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/admin"},
            "Action": "kms:*",
            "Resource": "*",
        }
        assert decide(subject, "kms:Decrypt", key).certainty is CONDITIONAL
        assert decide(subject, "kms:Decrypt", key, resource_policy=policy(enable_iam)).must
        assert decide(subject, "kms:Decrypt", key, resource_policy=policy(only_admin)).may is False


AGENTCORE_SERVICE = "bedrock-agentcore.amazonaws.com"
SOURCE_GUARD = {
    "StringEquals": {"aws:SourceAccount": ACCOUNT},
    "ArnLike": {"aws:SourceArn": f"arn:aws:bedrock-agentcore:{REGION}:{ACCOUNT}:*"},
}


class TestTrust:
    @pytest.mark.parametrize(
        ("statements", "caller", "expected"),
        [
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE})],
                ServiceCaller(AGENTCORE_SERVICE),
                DEFINITE,
                id="trusts the service",
            ),
            pytest.param(
                [trusting({"Service": "Bedrock-AgentCore.amazonaws.com"})],
                ServiceCaller(AGENTCORE_SERVICE),
                DEFINITE,
                id="service names match whatever their case",
            ),
            pytest.param(
                [trusting({"Service": ["lambda.amazonaws.com", AGENTCORE_SERVICE]})],
                ServiceCaller(AGENTCORE_SERVICE),
                DEFINITE,
                id="one of several services",
            ),
            pytest.param(
                [trusting({"Service": "lambda.amazonaws.com"})],
                ServiceCaller(AGENTCORE_SERVICE),
                None,
                id="trusts another service",
            ),
            pytest.param(
                [trusting({"AWS": ROLE_ARN})],
                ServiceCaller(AGENTCORE_SERVICE),
                None,
                id="trusts a role, not a service",
            ),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE}, Condition=SOURCE_GUARD)],
                ServiceCaller(AGENTCORE_SERVICE),
                CONDITIONAL,
                id="trust with source conditions is conditional",
            ),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE}), trusting({"Service": "*"}, "Deny")],
                ServiceCaller(AGENTCORE_SERVICE),
                DEFINITE,
                id="a Deny for a service named * is no wildcard",
            ),
            pytest.param(
                [
                    trusting({"Service": AGENTCORE_SERVICE}),
                    trusting({"Service": AGENTCORE_SERVICE}, "Deny"),
                ],
                ServiceCaller(AGENTCORE_SERVICE),
                None,
                id="a Deny for the service wins",
            ),
            pytest.param(
                [
                    trusting({"Service": AGENTCORE_SERVICE}),
                    trusting({"Service": AGENTCORE_SERVICE}, "Deny", Condition=MFA),
                ],
                ServiceCaller(AGENTCORE_SERVICE),
                CONDITIONAL,
                id="a conditional Deny caps the trust",
            ),
            pytest.param(
                [
                    trusting({"Service": AGENTCORE_SERVICE}),
                    {
                        **trusting({"Service": AGENTCORE_SERVICE}, "Deny"),
                        "Action": "sts:TagSession",
                    },
                ],
                ServiceCaller(AGENTCORE_SERVICE),
                DEFINITE,
                id="a Deny of another action leaves the trust alone",
            ),
            pytest.param(
                [{**trusting({"Service": AGENTCORE_SERVICE}), "Action": "sts:AssumeRoleWithSAML"}],
                ServiceCaller(AGENTCORE_SERVICE),
                None,
                id="the trusted action must be the one asked about",
            ),
            pytest.param(
                [trusting("*")],
                ServiceCaller(AGENTCORE_SERVICE),
                UNKNOWN,
                id="whether a wildcard trust reaches a service is not known",
            ),
            pytest.param(
                [trusting({"Service": PolicyValue.unresolved("S")})],
                ServiceCaller(AGENTCORE_SERVICE),
                UNKNOWN,
                id="unresolved service",
            ),
            pytest.param(
                [trusting({"AWS": PolicyValue.unresolved("P")})],
                ServiceCaller(AGENTCORE_SERVICE),
                UNKNOWN,
                id="an unresolved AWS principal may be the wildcard",
            ),
            pytest.param([trusting("*")], AnonymousCaller(), DEFINITE, id="open to anyone"),
            pytest.param(
                [trusting({"AWS": "*"}, Condition={"StringEquals": {"sts:ExternalId": "x"}})],
                AnonymousCaller(),
                CONDITIONAL,
                id="a wildcard principal with a condition is not open",
            ),
            pytest.param(
                [trusting({"AWS": ACCOUNT})], AnonymousCaller(), None, id="an account is not anyone"
            ),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE})],
                AnonymousCaller(),
                None,
                id="a service is not anyone",
            ),
            pytest.param(
                [trusting({"AWS": PolicyValue.unresolved("P")})],
                AnonymousCaller(),
                UNKNOWN,
                id="an unresolved principal may be anyone",
            ),
            pytest.param([trusting({"AWS": ROLE_ARN})], ROLE, DEFINITE, id="trusts the role"),
            pytest.param([trusting({"AWS": ACCOUNT})], ROLE, DEFINITE, id="trusts the account"),
            pytest.param([trusting({"AWS": "999999999999"})], ROLE, None, id="another account"),
        ],
    )
    def test_trust(
        self, statements: list[dict[str, Any]], caller: Caller, expected: Certainty | None
    ) -> None:
        assert trust(policy(*statements), caller).certainty is expected

    def test_no_trust_policy_trusts_no_one(self) -> None:
        decision = trust(None, ServiceCaller(AGENTCORE_SERVICE))
        assert decision.certainty is None and decision.grants == ()
        assert decision.source_account is None and decision.source_arn is None

    def test_a_denied_trust_names_the_deny(self) -> None:
        decision = trust(
            policy(trusting({"Service": AGENTCORE_SERVICE}, "Deny", Sid="No"), source="trust"),
            ServiceCaller(AGENTCORE_SERVICE),
        )
        assert decision.denied_by == (StatementRef(PolicySlot.TRUST, "trust", 0, "No"),)

    def test_account_trust_is_flagged_as_delegated(self) -> None:
        (by_account,) = trust(policy(trusting({"AWS": ACCOUNT})), ROLE).grants
        (by_name,) = trust(policy(trusting({"AWS": ROLE_ARN})), ROLE).grants
        assert by_account.delegated and not by_name.delegated

    def test_another_action_can_be_asked_about(self) -> None:
        tagging = policy({**trusting({"Service": AGENTCORE_SERVICE}), "Action": "sts:TagSession"})
        caller = ServiceCaller(AGENTCORE_SERVICE)
        assert trust(tagging, caller, action="sts:TagSession").certainty is DEFINITE
        assert trust(tagging, caller).certainty is None

    @pytest.mark.parametrize(
        ("policy_or_statements", "account", "arn"),
        [
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE}, Condition=SOURCE_GUARD)],
                True,
                True,
                id="the trust policy AWS documents pins both",
            ),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE})], False, False, id="no condition"
            ),
            pytest.param(
                [
                    trusting(
                        {"Service": AGENTCORE_SERVICE},
                        Condition={"StringEquals": {"aws:SourceAccount": ACCOUNT}},
                    )
                ],
                True,
                False,
                id="account only",
            ),
            pytest.param(
                [
                    trusting(
                        {"Service": AGENTCORE_SERVICE},
                        Condition={"StringEqualsIfExists": {"aws:SourceAccount": ACCOUNT}},
                    )
                ],
                False,
                False,
                id="IfExists does not pin the source",
            ),
            pytest.param(
                [
                    trusting(
                        {"Service": AGENTCORE_SERVICE},
                        Condition={"ArnLike": {"aws:SourceArn": "*"}},
                    )
                ],
                False,
                False,
                id="a pattern that accepts everything does not pin the source",
            ),
            pytest.param(
                [
                    trusting({"Service": AGENTCORE_SERVICE}, Condition=SOURCE_GUARD),
                    trusting({"Service": AGENTCORE_SERVICE}),
                ],
                False,
                False,
                id="one unguarded statement opens the trust",
            ),
            pytest.param(
                [
                    trusting({"Service": AGENTCORE_SERVICE}, Condition=SOURCE_GUARD),
                    trusting({"Service": "lambda.amazonaws.com"}),
                ],
                True,
                True,
                id="a statement for another service does not count",
            ),
            pytest.param(
                [
                    trusting(
                        {"Service": AGENTCORE_SERVICE},
                        Condition={
                            "StringEquals": {"aws:SourceAccount": PolicyValue.unresolved("Acct")}
                        },
                    )
                ],
                True,
                False,
                id="an unresolved value still pins",
            ),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE}, Condition=PolicyValue.unresolved("C"))],
                None,
                None,
                id="unresolved conditions cannot be judged",
            ),
            pytest.param(OPAQUE, None, None, id="an unreadable trust policy cannot be judged"),
            pytest.param(
                [trusting({"Service": "lambda.amazonaws.com"})], None, None, id="no trust to judge"
            ),
        ],
    )
    def test_source_conditions(
        self, policy_or_statements: Any, account: bool | None, arn: bool | None
    ) -> None:
        trust_policy = (
            policy_or_statements
            if isinstance(policy_or_statements, OpaquePolicy)
            else policy(*policy_or_statements)
        )
        decision = trust(trust_policy, ServiceCaller(AGENTCORE_SERVICE))
        assert decision.source_account is account
        assert decision.source_arn is arn

    def test_an_unreadable_trust_policy_is_unknown(self) -> None:
        decision = trust(load_policy("{", source="trust"), ServiceCaller(AGENTCORE_SERVICE))
        assert decision.certainty is UNKNOWN
        assert decision.grants[0].opaque

    def test_a_trust_statement_with_a_resource_makes_the_policy_unreadable(self) -> None:
        odd = policy({**trusting({"Service": AGENTCORE_SERVICE}), "Resource": "*"})
        assert trust(odd, ServiceCaller(AGENTCORE_SERVICE)).certainty is UNKNOWN


LAUNCH = ["bedrock-agentcore:CreateCodeInterpreter", "bedrock-agentcore:CreateAgentRuntime"]
AGENT_TRUST = policy(trusting({"Service": AGENTCORE_SERVICE}), source="trust")


class TestPassRole:
    def passing(self, *statements: dict[str, Any], trust_policy: Any = AGENT_TRUST) -> Any:
        return pass_role(
            role(*statements),
            role_arn=TARGET_ROLE,
            trust_policy=trust_policy,
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
        )

    def test_all_three_legs_definite(self) -> None:
        decision = self.passing(
            allow("iam:PassRole", TARGET_ROLE), allow("bedrock-agentcore:CreateAgentRuntime")
        )
        assert decision.certainty is DEFINITE
        assert decision.pass_role.must
        assert decision.launch_action == "bedrock-agentcore:CreateAgentRuntime"
        assert certainties(decision.launch_grants) == [DEFINITE]
        assert decision.trust.certainty is DEFINITE

    @pytest.mark.parametrize(
        ("statements", "expected"),
        [
            pytest.param(
                [allow("bedrock-agentcore:*")], None, id="no PassRole: the conjunction fails"
            ),
            pytest.param([allow("iam:PassRole")], None, id="no create or update action: it fails"),
            pytest.param(
                [allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/other"), allow("*")],
                DEFINITE,
                id="a wildcard grant carries PassRole on every role",
            ),
            pytest.param(
                [
                    allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/other"),
                    allow("bedrock-agentcore:*"),
                ],
                None,
                id="PassRole on another role only: it fails",
            ),
            pytest.param(
                [
                    allow(
                        "iam:PassRole",
                        Condition={"StringEquals": {"iam:PassedToService": AGENTCORE_SERVICE}},
                    ),
                    allow("bedrock-agentcore:*"),
                ],
                CONDITIONAL,
                id="a conditional PassRole makes the whole thing conditional",
            ),
            pytest.param(
                [allow("iam:PassRole"), allow("bedrock-agentcore:Create*", Condition=MFA)],
                CONDITIONAL,
                id="a conditional launch action makes the whole thing conditional",
            ),
            pytest.param(
                [allow("iam:PassRole", PolicyValue.unresolved("R")), allow("bedrock-agentcore:*")],
                UNKNOWN,
                id="PassRole on an unresolved role is unknown",
            ),
            pytest.param(
                [allow("iam:PassRole"), allow("bedrock-agentcore:*"), deny("iam:PassRole")],
                None,
                id="a Deny on PassRole fails it",
            ),
        ],
    )
    def test_legs(self, statements: list[dict[str, Any]], expected: Certainty | None) -> None:
        assert self.passing(*statements).certainty is expected

    @pytest.mark.parametrize(
        ("trust_policy", "expected"),
        [
            pytest.param(
                policy(trusting({"Service": "lambda.amazonaws.com"})), None, id="other service"
            ),
            pytest.param(None, None, id="no trust policy"),
            pytest.param(
                policy(trusting({"Service": AGENTCORE_SERVICE}, Condition=SOURCE_GUARD)),
                CONDITIONAL,
                id="trust with source conditions",
            ),
            pytest.param(OPAQUE, UNKNOWN, id="unreadable trust policy"),
        ],
    )
    def test_trust_leg(self, trust_policy: Any, expected: Certainty | None) -> None:
        decision = self.passing(allow("iam:PassRole"), allow("*"), trust_policy=trust_policy)
        assert decision.certainty is expected

    def test_the_strongest_launch_action_is_reported(self) -> None:
        decision = self.passing(
            allow("iam:PassRole"),
            allow("bedrock-agentcore:CreateCodeInterpreter", Condition=MFA),
            allow("bedrock-agentcore:CreateAgentRuntime"),
        )
        assert decision.launch_action == "bedrock-agentcore:CreateAgentRuntime"
        assert decision.certainty is DEFINITE

    def test_a_failed_launch_leg_reports_no_action(self) -> None:
        decision = self.passing(allow("iam:PassRole"))
        assert decision.launch_action is None and decision.launch_grants == ()
        assert decision.pass_role.must and decision.certainty is None

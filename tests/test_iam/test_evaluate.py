"""Tests for the IAM evaluator: decisions, grant scopes, trust and PassRole."""

from __future__ import annotations

import json
from itertools import product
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
    deadline,
    deny,
    document,
    needs_a_deadline,
    policy,
    role,
)
from threatcode.iam import (
    DECLINED,
    MAX_DOCUMENT_CHARS,
    MAX_PATTERN_LENGTH,
    MAX_VALUES,
    QUERY_STEP_BUDGET,
    AnonymousCaller,
    Assumption,
    Binding,
    Caller,
    Certainty,
    Grant,
    MatchLimitError,
    OpaquePolicy,
    PolicySet,
    PolicySlot,
    PolicyValue,
    Premises,
    ResourceScope,
    RoleCaller,
    ScopeKind,
    ServiceCaller,
    StatementRef,
    StepBudget,
    Unresolved,
    classify_resource,
    decide,
    grants,
    load_policy,
    parse_policy,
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
        memory = PolicyValue.of(Unresolved("MemoryA.Arn", colons=5, literal=True))
        other = PolicyValue.of(Unresolved("MemoryB.Arn", colons=5, literal=True))
        scoped = role(allow("bedrock-agentcore:GetMemory", memory))
        assert decide(scoped, "bedrock-agentcore:GetMemory", memory).certainty is DEFINITE
        assert decide(scoped, "bedrock-agentcore:GetMemory", other).certainty is UNKNOWN

    def test_a_typed_reference_is_not_known_to_match_itself(self) -> None:
        # It may be "${aws:username}", which a 2012-10-17 policy does not match
        # with those characters: neither an Allow nor a Deny on it is certain
        typed = PolicyValue.of("arn:aws:s3:::home/", Unresolved("HomeParam"))
        assert decide(role(allow(GET, typed)), GET, typed).certainty is UNKNOWN
        assert decide(role(allow(GET), deny(GET, typed)), GET, typed).certainty is CONDITIONAL
        # The ARN of a resource that exists holds no variable, and it is the same text
        real = PolicyValue.of("arn:aws:s3:::home/", Unresolved("HomeParam", literal=True))
        assert decide(role(allow(GET, typed)), GET, real).certainty is DEFINITE
        assert decide(role(allow(GET), deny(GET, typed)), GET, real).certainty is None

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

    def test_answers_and_what_they_are_asked_with_are_values(self) -> None:
        decision = decide(role(allow(GET, A)), GET, OBJECT_A)
        trusted = trust(AGENT_TRUST, ServiceCaller(AGENTCORE_SERVICE))
        passed = pass_role(
            role(allow("iam:PassRole")),
            role_arn=TARGET_ROLE,
            trust_policy=AGENT_TRUST,
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
        )
        values = [
            decision,
            decision.grants[0],
            decision.grants[0].statement,
            trusted,
            passed,
            role(allow(GET, A)),
            ROLE,
            ServiceCaller(AGENTCORE_SERVICE),
            AnonymousCaller(),
            Binding("R", "a"),
            Assumption("R", "a"),
            Premises(bindings=(Binding("R", "a"),)),
        ]
        # Frozen, so that one can be a key and none changes under a caller
        assert len({*values, *values}) == len(values)
        for value in values:
            with pytest.raises(AttributeError):
                value.certainty = DEFINITE  # type: ignore[union-attr,misc]

    def test_a_grant_says_nothing_it_was_not_told(self) -> None:
        grant = Grant(StatementRef(PolicySlot.IDENTITY, "inline", 0), DEFINITE)
        assert (grant.not_resource, grant.condition_unresolved, grant.delegated) == (False,) * 3
        assert grant.resources is None and grant.conditions == ()
        assert (grant.limited_by, grant.matched, grant.assumptions) == ((), (), ())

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
            pytest.param({"AWS": ACCOUNT}, DEFINITE, id="the account id"),
            pytest.param({"AWS": int(ACCOUNT)}, DEFINITE, id="the account id as an integer"),
            pytest.param({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, DEFINITE, id="the root ARN"),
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
                DEFINITE,
                id="root ARN built from the account reference",
            ),
            pytest.param({"AWS": PolicyValue.of(ACCOUNT_REF)}, DEFINITE, id="the account ref"),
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
                DEFINITE,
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
                UNKNOWN,
                id="Allow NotPrincipal is not supported by AWS, so it proves nothing",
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
            pytest.param(
                [trusting({"AWS": ACCOUNT})],
                ROLE,
                CONDITIONAL,
                id="trusting the account only switches the role's own policies on",
            ),
            pytest.param(
                [trusting({"AWS": f"arn:aws:iam::{ACCOUNT}:root"})],
                ROLE,
                CONDITIONAL,
                id="the root ARN names the account too",
            ),
            pytest.param(
                [trusting({"AWS": [ACCOUNT, ROLE_ARN]})],
                ROLE,
                DEFINITE,
                id="naming the role beside the account is a trust of the role",
            ),
            pytest.param(
                [trusting({"AWS": ACCOUNT}, Condition=MFA)],
                ROLE,
                CONDITIONAL,
                id="an account trust with a condition",
            ),
            pytest.param([trusting({"AWS": "999999999999"})], ROLE, None, id="another account"),
        ],
    )
    def test_trust(
        self, statements: list[dict[str, Any]], caller: Caller, expected: Certainty | None
    ) -> None:
        assert trust(policy(*statements), caller).certainty is expected

    @pytest.mark.parametrize("caller", [ServiceCaller(AGENTCORE_SERVICE), AnonymousCaller(), ROLE])
    def test_a_trust_policy_that_is_not_given_is_conditional_as_in_decide(
        self, caller: Caller
    ) -> None:
        decision = trust(None, caller)
        assert decision.certainty is CONDITIONAL
        (grant,) = decision.grants
        assert grant.certainty is CONDITIONAL
        assert grant.statement == StatementRef(PolicySlot.TRUST, "", None)
        assert grant.opaque and grant.resources is None
        # Nothing can be said about conditions that were not seen
        assert decision.source_account is None and decision.source_arn is None
        # The same answer as for an identity Allow whose trust policy is not given
        assumed = decide(role(allow(ASSUME)), ASSUME, TARGET_ROLE)
        assert assumed.certainty is decision.certainty
        assert assumed.grants[0].limited_by == (StatementRef(PolicySlot.RESOURCE, "", None),)

    def test_an_account_trust_only_delegates_where_an_account_grant_is_enough(self) -> None:
        # A trust policy that names the account switches the caller's own policies
        # on. Any other resource policy that names it allows the request by itself
        trusted = trust(policy(trusting({"AWS": ACCOUNT})), ROLE)
        granted = decide(
            role(), GET, OBJECT_A, resource_policy=policy(resource_statement({"AWS": ACCOUNT}))
        )
        assert trusted.certainty is CONDITIONAL and granted.certainty is DEFINITE
        assert trusted.grants[0].delegated and granted.grants[0].delegated
        # Without an identity grant the account trust lets nobody in
        alone = decide(
            role(), ASSUME, TARGET_ROLE, resource_policy=policy(trusting({"AWS": ACCOUNT}))
        )
        assert alone.certainty is None
        # With the identity side in view the delegation is complete
        both = decide(
            role(allow(ASSUME)),
            ASSUME,
            TARGET_ROLE,
            resource_policy=policy(trusting({"AWS": ACCOUNT})),
        )
        assert both.certainty is DEFINITE

    def test_a_deny_whose_action_is_not_known_limits_the_trust(self) -> None:
        service = {"Service": AGENTCORE_SERVICE}
        guarded = policy(
            trusting(service), trusting(service, "Deny", Action=PolicyValue.unresolved("Verb"))
        )
        decision = trust(guarded, ServiceCaller(AGENTCORE_SERVICE))
        assert decision.certainty is CONDITIONAL
        assert [limit.index for limit in decision.grants[0].limited_by] == [1]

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

    def test_the_three_legs_share_the_budget_of_the_call(self) -> None:
        statements = (allow("iam:PassRole", TARGET_ROLE), allow("bedrock-agentcore:*"))
        budget = StepBudget()
        decision = pass_role(
            role(*statements),
            role_arn=TARGET_ROLE,
            trust_policy=AGENT_TRUST,
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
            budget=budget,
        )
        assert decision.certainty is DEFINITE
        spent = QUERY_STEP_BUDGET - budget.remaining
        assert spent > 0
        with pytest.raises(MatchLimitError):
            pass_role(
                role(*statements),
                role_arn=TARGET_ROLE,
                trust_policy=AGENT_TRUST,
                service=AGENTCORE_SERVICE,
                launch_actions=LAUNCH,
                budget=StepBudget(spent - 1),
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
            pytest.param(None, CONDITIONAL, id="trust policy not given"),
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


NOT_ROLE_X = {"AWS": f"arn:aws:iam::{ACCOUNT}:role/x"}


def not_principal(effect: str, listed: Any = None, **extra: Any) -> dict[str, Any]:
    body = {"Effect": effect, "NotPrincipal": listed or NOT_ROLE_X, "Action": ASSUME}
    body.update(extra)
    return body


class TestNotPrincipal:
    """AWS documents NotPrincipal for Deny in a resource policy and for nothing else."""

    @pytest.mark.parametrize("caller", [ServiceCaller(AGENTCORE_SERVICE), AnonymousCaller(), ROLE])
    @pytest.mark.parametrize(
        "statements",
        [
            pytest.param([not_principal("Allow")], id="Allow NotPrincipal"),
            pytest.param(
                [trusting({"Service": AGENTCORE_SERVICE}), not_principal("Deny")],
                id="Deny NotPrincipal beside a real trust",
            ),
            pytest.param(
                [trusting("*"), not_principal("Deny", {"Service": AGENTCORE_SERVICE})],
                id="Deny NotPrincipal that spares the caller",
            ),
        ],
    )
    def test_a_trust_policy_that_uses_it_cannot_exist_and_is_unknown(
        self, statements: list[dict[str, Any]], caller: Caller
    ) -> None:
        decision = trust(policy(*statements, source="trust"), caller)
        assert decision.certainty is UNKNOWN
        (grant,) = decision.grants
        assert grant.opaque and grant.statement == StatementRef(PolicySlot.TRUST, "trust", None)
        assert decision.denied_by == ()
        assert decision.source_arn is None

    def test_the_same_statement_with_principal_star_was_never_definite_either(self) -> None:
        service = ServiceCaller(AGENTCORE_SERVICE)
        assert trust(policy(trusting("*")), service).certainty is UNKNOWN
        assert trust(policy(not_principal("Allow")), service).certainty is UNKNOWN

    def test_pass_role_to_a_role_with_such_a_trust_policy_is_not_definite(self) -> None:
        decision = pass_role(
            role(allow("iam:PassRole"), allow("bedrock-agentcore:*")),
            role_arn=TARGET_ROLE,
            trust_policy=policy(not_principal("Allow")),
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
        )
        assert decision.pass_role.must and certainties(decision.launch_grants) == [DEFINITE]
        assert decision.trust.certainty is UNKNOWN
        assert decision.certainty is UNKNOWN

    @pytest.mark.parametrize(
        "statements",
        [
            pytest.param([not_principal("Allow")], id="Allow NotPrincipal"),
            pytest.param(
                [trusting({"AWS": ROLE_ARN}), not_principal("Deny")],
                id="Deny NotPrincipal would otherwise take the role out of MAY",
            ),
        ],
    )
    def test_decide_reads_the_trust_policy_of_a_role_assumption_the_same_way(
        self, statements: list[dict[str, Any]]
    ) -> None:
        decision = decide(
            role(allow(ASSUME)), ASSUME, TARGET_ROLE, resource_policy=policy(*statements)
        )
        assert decision.certainty is UNKNOWN
        assert decision.denied_by == ()

    @pytest.mark.parametrize(
        ("listed", "expected"),
        [
            pytest.param(NOT_ROLE_X, None, id="a role is denied by a list of other roles"),
            pytest.param({"AWS": "999999999999"}, None, id="and by a list of other accounts"),
            pytest.param(
                {"Service": "lambda.amazonaws.com"},
                CONDITIONAL,
                id="a list of services may leave a role alone, as the simulator does",
            ),
            pytest.param(
                {"Federated": "accounts.google.com"},
                CONDITIONAL,
                id="so may a list of identity providers",
            ),
            pytest.param(
                {"Service": "lambda.amazonaws.com", "AWS": f"arn:aws:iam::{ACCOUNT}:role/x"},
                None,
                id="a list that names a role beside a service denies another role",
            ),
            pytest.param({"AWS": ROLE_ARN}, CONDITIONAL, id="a listed role may be spared"),
            pytest.param({"AWS": ACCOUNT}, CONDITIONAL, id="a role of a listed account too"),
        ],
    )
    def test_a_deny_applies_for_certain_only_to_a_caller_of_a_listed_kind(
        self, listed: dict[str, Any], expected: Certainty | None
    ) -> None:
        # Recorded: resource-policy-s3-role-deny-not-principal-service is allowed,
        # resource-policy-s3-role-deny-not-principal-other-role is denied
        guard = {"Effect": "Deny", "NotPrincipal": listed, "Action": GET, "Resource": "*"}
        attached = policy(resource_statement("*"), guard, source="bucket-policy")
        decision = decide(role(), GET, OBJECT_A, resource_policy=attached)
        assert decision.certainty is expected
        if expected is None:
            assert [ref.index for ref in decision.denied_by] == [1]
        else:
            assert [limit.index for limit in decision.grants[0].limited_by] == [1]

    def test_an_allow_with_it_in_any_resource_policy_is_never_definite(self) -> None:
        for listed in ({"AWS": "arn:aws:iam::1:role/x"}, {"AWS": ROLE_ARN}, {"AWS": ACCOUNT}):
            statement = {**resource_statement(None), "NotPrincipal": listed}
            del statement["Principal"]
            for caller in (ROLE, None):
                decision = decide(
                    PolicySet(caller=caller), GET, OBJECT_A, resource_policy=policy(statement)
                )
                assert decision.certainty is UNKNOWN, (listed, caller)
                assert not decision.grants[0].delegated

    @pytest.mark.parametrize(
        ("principal", "caller", "expected"),
        [
            pytest.param({"AWS": ROLE_ARN}, ROLE, [(False, DEFINITE)], id="the role"),
            pytest.param({"AWS": "*"}, ROLE, [(False, DEFINITE)], id="everyone"),
            pytest.param({"AWS": ACCOUNT}, ROLE, [(True, DEFINITE)], id="the account"),
            pytest.param(
                {"AWS": PolicyValue.of(ACCOUNT_REF)},
                SYMBOLIC_ROLE,
                [(True, DEFINITE)],
                id="the account by reference",
            ),
            pytest.param(
                {"CanonicalUser": "0123abcd"}, ROLE, [(True, UNKNOWN)], id="a canonical user"
            ),
            pytest.param(
                {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/agent/session"},
                ROLE,
                [(False, UNKNOWN)],
                id="a session of the role",
            ),
            pytest.param({"AWS": "arn:aws:iam"}, ROLE, [(False, UNKNOWN)], id="half an ARN"),
            pytest.param(
                {"AWS": f"x:aws:iam::{ACCOUNT}:role/agent"},
                ROLE,
                [(False, UNKNOWN)],
                id="six fields that are no ARN",
            ),
        ],
    )
    def test_a_grant_says_whether_the_caller_or_its_account_was_named(
        self, principal: Any, caller: RoleCaller, expected: list[tuple[bool, Certainty]]
    ) -> None:
        attached = policy(resource_statement(principal))
        found = decide(PolicySet(caller=caller), GET, OBJECT_A, resource_policy=attached).grants
        assert [(grant.delegated, grant.certainty) for grant in found] == expected

    def test_a_caller_whose_arn_is_no_arn_has_no_known_account(self) -> None:
        for text in ("arn:aws:iam", f"x:aws:iam::{ACCOUNT}:role/agent"):
            subject = PolicySet(caller=RoleCaller(PolicyValue.known(text)))
            by_account = policy(resource_statement({"AWS": ACCOUNT}))
            decision = decide(subject, GET, OBJECT_A, resource_policy=by_account)
            assert decision.certainty is UNKNOWN and decision.grants[0].delegated, text

    def test_a_deny_that_may_cover_the_resource_does_not_limit_a_caller_it_does_not_name(
        self,
    ) -> None:
        other = {"AWS": f"arn:aws:iam::{ACCOUNT}:role/other"}
        unknown_scope = resource_statement(other, "Deny", Resource=PolicyValue.unresolved("R"))
        decision = decide(
            role(allow(GET)), GET, OBJECT_A, resource_policy=policy(unknown_scope, source="bucket")
        )
        assert decision.certainty is DEFINITE and decision.grants[0].limited_by == ()
        # The same Deny for this role may apply, and then it limits
        mine = resource_statement({"AWS": ROLE_ARN}, "Deny", Resource=PolicyValue.unresolved("R"))
        limited = decide(role(allow(GET)), GET, OBJECT_A, resource_policy=policy(mine))
        assert limited.certainty is CONDITIONAL

    def test_a_deny_with_it_in_a_resource_policy_still_denies(self) -> None:
        statement = {**resource_statement(None, "Deny"), "NotPrincipal": NOT_ROLE_X}
        del statement["Principal"]
        decision = decide(role(allow(GET)), GET, OBJECT_A, resource_policy=policy(statement))
        assert decision.certainty is None
        assert [ref.slot for ref in decision.denied_by] == [PolicySlot.RESOURCE]


MEMORY = Unresolved("Memory.Arn", colons=5, literal=True, node=True)
GET_MEMORY = "bedrock-agentcore:GetMemory"
OTHER_MEMORY = f"{AGENTCORE}:memory/other_memory-123"


class TestWhatProducedTheAnswer:
    def test_a_decision_names_the_statement_and_the_pattern_behind_it(self) -> None:
        own = PolicyValue.of(MEMORY)
        subject = role(
            allow("s3:*", "*", Sid="Storage"),
            allow(GET_MEMORY, [MEMORIES, own], Sid="ReadMemory"),
        )
        by_reference = decide(subject, GET_MEMORY, own)
        (grant,) = by_reference.decisive
        assert by_reference.must and grant.statement.sid == "ReadMemory"
        assert grant.matched == (own,)
        assert classify_resource(grant.matched[0]) == ResourceScope(
            ScopeKind.REFERENCE, "Memory.Arn"
        )

        by_wildcard = decide(subject, GET_MEMORY, OTHER_MEMORY)
        (grant,) = by_wildcard.decisive
        assert grant.statement.sid == "ReadMemory"
        assert grant.matched == (PolicyValue.known(MEMORIES),)
        assert classify_resource(grant.matched[0]).kind is ScopeKind.GLOB
        # Every pattern of the statement stays on the grant
        assert grant.resources == (PolicyValue.known(MEMORIES), own)

    def test_a_sub_resource_of_a_node_is_told_from_a_wildcard(self) -> None:
        records = PolicyValue.of(MEMORY, "/*")
        decision = decide(
            role(allow(GET_MEMORY, records)), GET_MEMORY, PolicyValue.of(MEMORY, "/records/7")
        )
        (grant,) = decision.decisive
        assert classify_resource(grant.matched[0]) == ResourceScope(
            ScopeKind.REFERENCE_SUFFIX, "Memory.Arn", "/*"
        )

    def test_every_pattern_that_matches_as_strongly_is_named_in_statement_order(self) -> None:
        subject = role(allow(GET, [B, "*", PolicyValue.unresolved("P"), A, OBJECT_A]))
        (grant,) = decide(subject, GET, OBJECT_A).grants
        assert grant.certainty is DEFINITE
        assert [str(pattern) for pattern in grant.matched] == ["*", A, OBJECT_A]

    def test_a_weaker_match_is_named_only_when_nothing_matches_for_certain(self) -> None:
        unresolved = PolicyValue.unresolved("P")
        (grant,) = decide(role(allow(GET, [unresolved, B])), GET, OBJECT_A).grants
        assert grant.certainty is UNKNOWN and grant.matched == (unresolved,)
        # Every pattern that may match is named, as every one that does
        other = PolicyValue.of("arn:aws:s3:::", Unresolved("Q"))
        (grant,) = decide(role(allow(GET, [unresolved, B, other])), GET, OBJECT_A).grants
        assert grant.certainty is UNKNOWN and grant.matched == (unresolved, other)

    def test_an_exclusion_and_a_statement_without_resource_name_no_pattern(self) -> None:
        (excluded,) = decide(role(not_resource("Allow", GET, B)), GET, OBJECT_A).grants
        assert excluded.certainty is DEFINITE
        assert excluded.matched == () and excluded.not_resource
        attached = policy({"Effect": "Allow", "Principal": {"AWS": ROLE_ARN}, "Action": GET})
        (bare,) = decide(role(), GET, OBJECT_A, resource_policy=attached).grants
        assert bare.matched == () and bare.resources is None

    def test_a_resource_policy_grant_names_its_pattern_by_name_and_by_account(self) -> None:
        attached = policy(
            resource_statement({"AWS": ROLE_ARN}, Resource=A),
            resource_statement({"AWS": ACCOUNT}, Resource=[OBJECT_A, B]),
        )
        named, by_account = decide(role(), GET, OBJECT_A, resource_policy=attached).grants
        assert named.matched == (PolicyValue.known(A),) and not named.delegated
        assert by_account.matched == (PolicyValue.known(OBJECT_A),) and by_account.delegated

    def test_a_policy_that_could_not_be_read_names_a_pattern_of_unknown_scope(self) -> None:
        (grant,) = decide(PolicySet(identity=(OPAQUE,)), GET, OBJECT_A).grants
        (pattern,) = grant.matched
        assert classify_resource(pattern).kind is ScopeKind.UNKNOWN

    def test_grants_have_no_request_and_so_no_matched_pattern(self) -> None:
        (grant,) = grants(role(allow(GET, [A, B])), GET)
        assert grant.matched == ()
        assert [classify_resource(pattern).kind for pattern in grant.resources or ()] == [
            ScopeKind.GLOB,
            ScopeKind.GLOB,
        ]

    def test_decisive_is_what_is_as_certain_as_the_decision(self) -> None:
        subject = role(allow(GET, A, Condition=MFA, Sid="Guarded"), allow(GET, A, Sid="Plain"))
        decision = decide(subject, GET, OBJECT_A)
        assert [grant.statement.sid for grant in decision.grants] == ["Guarded", "Plain"]
        assert [grant.statement.sid for grant in decision.decisive] == ["Plain"]
        assert decide(subject, GET, "arn:aws:s3:::b/x").decisive == ()

    def test_a_star_before_unresolved_text_does_not_settle_an_exclusion(self) -> None:
        # The decision behind the mutant in the matcher's `_colon_after`: whether
        # the star of a NotResource pattern crosses depends on what the text holds
        name = Unresolved("X", literal=True)
        pattern = PolicyValue.of("arn:aws:*", name)
        target = PolicyValue.of("arn:aws:s3:::b", name)
        assert decide(role(not_resource("Allow", GET, pattern)), GET, target).certainty is UNKNOWN
        guarded = role(allow(GET), not_resource("Deny", GET, pattern))
        assert decide(guarded, GET, target).certainty is CONDITIONAL
        # In a Resource element the star crosses whatever follows it
        assert decide(role(allow(GET, pattern)), GET, target).certainty is DEFINITE

    def test_a_deny_on_a_colon_caps_a_grant_on_a_question_mark(self) -> None:
        # The decision behind the mutant in the matcher's _singles_meet
        logs = "arn:aws:logs:us-east-1:1:log-group:"
        found = grants(role(allow(GET, logs + "a?*"), deny(GET, logs + "a:b*")), GET)
        assert certainties(found) == [CONDITIONAL]

    def test_a_shared_unknown_lets_a_deny_void_a_grant_wherever_it_stands(self) -> None:
        # Wildcards reach the same at every place of a Resource pattern, so the
        # unknown text means the same in both, and "*:" covers what comes before it
        name = Unresolved("X")
        scoped = allow(GET, PolicyValue.of("a:b:c:d:e:", name))
        assert grants(role(scoped, deny(GET, PolicyValue.of("*:", name))), GET) == ()
        # Another text, or the same text after a prefix that takes only some of it, voids nothing
        for guard in (PolicyValue.of("*:", Unresolved("Y")), PolicyValue.of("a:*:f:", name)):
            assert certainties(grants(role(scoped, deny(GET, guard)), GET)) == [CONDITIONAL]

    def test_between_exclusions_a_shared_unknown_counts_only_at_the_same_place(self) -> None:
        # With X = "?" a Deny on everything but "*:?" read narrowly spares less than
        # an Allow on everything but "a:b:c:d:e:?" grants, so it does not void it
        name = Unresolved("X")
        granted = not_resource("Allow", GET, PolicyValue.of("a:b:c:d:e:", name))
        spared = not_resource("Deny", GET, PolicyValue.of("*:", name))
        assert certainties(grants(role(granted, spared), GET)) == [CONDITIONAL]
        # An exclusion that excludes no more than the grant does covers all of it
        same = not_resource("Deny", GET, PolicyValue.of("a:b:c:d:e:", name))
        assert grants(role(granted, same), GET) == ()

    def test_a_pattern_unknown_without_a_colon_still_reaches_text_with_one(self) -> None:
        # The unknown piece may be "*"
        open_name = role(allow(GET, PolicyValue.of("arn:aws:s3:::", Unresolved("N", colons=0))))
        assert decide(open_name, GET, "arn:aws:s3:::b/k:v").certainty is UNKNOWN
        plain = Unresolved("N", colons=0, literal=True)
        plain_name = role(allow(GET, PolicyValue.of("arn:aws:s3:::", plain)))
        assert decide(plain_name, GET, "arn:aws:s3:::b/k:v").certainty is None
        assert decide(plain_name, GET, "arn:aws:s3:::b/k").certainty is UNKNOWN
        # A Deny written that way cannot be ruled out either
        denied = role(allow(GET), deny(GET, PolicyValue.of("arn:aws:s3:::", Unresolved("N", 0))))
        assert decide(denied, GET, "arn:aws:s3:::b/k:v").certainty is CONDITIONAL


IN_PARTITION = Unresolved("AWS::Partition", colons=0, literal=True)
IN_REGION = Unresolved("AWS::Region", colons=0, literal=True)
IN_ACCOUNT = Unresolved("AWS::AccountId", colons=0, literal=True)
RUNTIME_ID = Unresolved("Runtime.AgentRuntimeId", colons=0, literal=True, node=True)
# The ARN of a runtime as its own template writes it
OWN_RUNTIME = PolicyValue.of(
    "arn:", IN_PARTITION, ":bedrock-agentcore:", IN_REGION, ":", IN_ACCOUNT, ":runtime/", RUNTIME_ID
)
INVOKE = "bedrock-agentcore:InvokeAgentRuntime"
HERE_ONLY = role(allow(INVOKE, f"{AGENTCORE}:runtime/*", Sid="RuntimesHere"))
ANYWHERE = role(allow(INVOKE, RUNTIMES, Sid="AnyRuntime"))
AWS = Binding("AWS::Partition", "aws")
THIS_REGION = Assumption("AWS::Region", REGION)
THIS_ACCOUNT = Assumption("AWS::AccountId", ACCOUNT)
STACK = Premises(bindings=(AWS,), assumptions=(THIS_REGION, THIS_ACCOUNT))


class TestPremises:
    def test_a_policy_that_names_a_region_and_an_account_reaches_the_stacks_own_runtime(
        self,
    ) -> None:
        # Nothing says where the stack is deployed, so nothing can be said
        assert decide(HERE_ONLY, INVOKE, OWN_RUNTIME).certainty is UNKNOWN
        bound = Premises(bindings=(AWS,))
        assert decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=bound).certainty is UNKNOWN

        decision = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=STACK)
        assert decision.certainty is CONDITIONAL
        assert decision.assumptions == (THIS_REGION, THIS_ACCOUNT)
        (grant,) = decision.decisive
        assert grant.statement.sid == "RuntimesHere"
        assert grant.assumptions == (THIS_REGION, THIS_ACCOUNT)
        assert grant.matched == (PolicyValue.known(f"{AGENTCORE}:runtime/*"),)
        assert decision.resource == OWN_RUNTIME

    def test_a_policy_that_names_neither_needs_no_assumption(self) -> None:
        assert decide(ANYWHERE, INVOKE, OWN_RUNTIME).certainty is UNKNOWN
        for premises in (Premises(bindings=(AWS,)), STACK):
            decision = decide(ANYWHERE, INVOKE, OWN_RUNTIME, premises=premises)
            assert decision.certainty is DEFINITE
            assert decision.assumptions == () and decision.grants[0].assumptions == ()

    @pytest.mark.parametrize(
        ("resource", "needed"),
        [
            pytest.param(
                f"arn:aws:bedrock-agentcore:*:{ACCOUNT}:runtime/*", (THIS_ACCOUNT,), id="account"
            ),
            pytest.param(
                f"arn:aws:bedrock-agentcore:{REGION}:*:runtime/*", (THIS_REGION,), id="region"
            ),
            pytest.param(
                [f"arn:aws:bedrock-agentcore:{REGION}:*:runtime/*", f"{AGENTCORE}:runtime/*"],
                (THIS_REGION,),
                id="the fewest that one pattern needs",
            ),
        ],
    )
    def test_only_the_assumptions_that_are_needed_are_named(
        self, resource: Any, needed: tuple[Assumption, ...]
    ) -> None:
        decision = decide(role(allow(INVOKE, resource)), INVOKE, OWN_RUNTIME, premises=STACK)
        assert decision.certainty is CONDITIONAL
        assert decision.assumptions == needed

    def test_an_assumption_that_plays_no_part_is_not_named(self) -> None:
        idle = Assumption("AWS::StackName", "agents")
        premises = Premises(bindings=(AWS,), assumptions=(idle, THIS_REGION, THIS_ACCOUNT))
        decision = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=premises)
        assert decision.assumptions == (THIS_REGION, THIS_ACCOUNT)
        nothing_to_settle = Premises(bindings=(AWS,), assumptions=(idle,))
        assert decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=nothing_to_settle).assumptions == ()

    def test_an_assumption_that_is_read_but_not_needed_is_not_named(self) -> None:
        # The id is put into the ARN of the request, where a star takes it either way
        runtime = Assumption("Runtime.AgentRuntimeId", "agent_a-0123456789")
        for assumptions in (
            (THIS_REGION, THIS_ACCOUNT, runtime),
            (runtime, THIS_REGION, THIS_ACCOUNT),
            (THIS_REGION, runtime, THIS_ACCOUNT),
        ):
            premises = Premises(bindings=(AWS,), assumptions=assumptions)
            decision = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=premises)
            assert decision.certainty is CONDITIONAL
            assert decision.assumptions == (THIS_REGION, THIS_ACCOUNT)
            (grant,) = decision.decisive
            assert grant.assumptions == (THIS_REGION, THIS_ACCOUNT)

    def test_an_assumption_is_not_a_fact_so_it_never_makes_an_answer_definite(self) -> None:
        assumed = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=STACK)
        facts = Premises(
            bindings=(AWS, Binding("AWS::Region", REGION), Binding("AWS::AccountId", ACCOUNT))
        )
        known = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=facts)
        assert assumed.certainty is CONDITIONAL and known.certainty is DEFINITE
        assert known.assumptions == ()

    def test_an_assumption_never_lowers_an_answer(self) -> None:
        # Under the assumption the Deny would apply; it is not a fact, so MAY stays
        elsewhere = deny(INVOKE, f"arn:aws:bedrock-agentcore:{REGION}:*")
        subject = role(allow(INVOKE), elsewhere)
        plain = decide(subject, INVOKE, OWN_RUNTIME, premises=Premises(bindings=(AWS,)))
        assumed = decide(subject, INVOKE, OWN_RUNTIME, premises=STACK)
        assert plain.certainty is assumed.certainty is CONDITIONAL
        assert assumed.assumptions == ()
        # As a fact the same text does deny
        facts = Premises(bindings=(AWS, Binding("AWS::Region", REGION)))
        assert decide(subject, INVOKE, OWN_RUNTIME, premises=facts).certainty is None

    def test_a_deny_that_the_assumptions_bring_in_keeps_an_unknown_answer_unknown(self) -> None:
        subject = role(
            allow(INVOKE, f"{AGENTCORE}:runtime/*"),
            deny(INVOKE, f"arn:aws:bedrock-agentcore:*:{ACCOUNT}:*"),
        )
        decision = decide(subject, INVOKE, OWN_RUNTIME, premises=STACK)
        assert decision.certainty is UNKNOWN and decision.assumptions == ()

    def test_an_answer_that_is_already_better_than_unknown_is_left_alone(self) -> None:
        subject = role(
            allow(INVOKE, RUNTIMES, Condition=MFA, Sid="Guarded"),
            allow(INVOKE, f"{AGENTCORE}:runtime/*", Sid="RuntimesHere"),
        )
        decision = decide(subject, INVOKE, OWN_RUNTIME, premises=STACK)
        assert decision.certainty is CONDITIONAL and decision.assumptions == ()
        assert certainties(decision.grants) == [CONDITIONAL, UNKNOWN]

    def test_a_binding_reads_like_the_text_written_into_the_policy(self) -> None:
        name = Unresolved("BucketParam")
        subject = role(allow(GET, PolicyValue.of("arn:aws:s3:::", name, "/*")))
        assert decide(subject, GET, OBJECT_A).certainty is UNKNOWN
        bound = Premises(bindings=(Binding("BucketParam", "a"),))
        decision = decide(subject, GET, OBJECT_A, premises=bound)
        assert decision.certainty is DEFINITE
        # The grant names the pattern as the policy writes it, reference and all
        assert decision.grants[0].matched == (PolicyValue.of("arn:aws:s3:::", name, "/*"),)
        assert decide(subject, GET, "arn:aws:s3:::b/x", premises=bound).certainty is None
        # In a pattern the text is pattern text, as it would be in the policy
        starred = Premises(bindings=(Binding("BucketParam", "*"),))
        assert decide(subject, GET, "arn:aws:s3:::b/x", premises=starred).certainty is DEFINITE
        # In an ARN it is text: the bucket would have to be called "*"
        target = PolicyValue.of("arn:aws:s3:::", name, "/x")
        assert decide(role(allow(GET, A)), GET, target, premises=starred).certainty is None

    def test_a_wildcard_is_not_read_into_a_segment_that_is_marked_literal(self) -> None:
        plain = Unresolved("Name", colons=0, literal=True)
        subject = role(allow(GET, PolicyValue.of("arn:aws:s3:::", plain, "/*")))
        starred = Premises(bindings=(Binding("Name", "*"),))
        assert decide(subject, GET, OBJECT_A, premises=starred).certainty is UNKNOWN
        named = Premises(bindings=(Binding("Name", "a"),))
        assert decide(subject, GET, OBJECT_A, premises=named).certainty is DEFINITE
        # The same in an action
        by_verb = role(allow(PolicyValue.of("s3:", plain), A))
        assert decide(by_verb, GET, OBJECT_A, premises=starred).certainty is UNKNOWN
        typed = role(allow(PolicyValue.of("s3:", Unresolved("Name")), A))
        assert decide(typed, GET, OBJECT_A, premises=starred).certainty is DEFINITE

    def test_a_principal_reference_that_is_bound_to_a_star_is_everyone_unless_it_is_literal(
        self,
    ) -> None:
        everyone = Premises(bindings=(Binding("Owner", "*"),))
        typed = policy(resource_statement({"AWS": PolicyValue.of(Unresolved("Owner"))}))
        decision = decide(role(), GET, OBJECT_A, resource_policy=typed, premises=everyone)
        assert decision.certainty is DEFINITE
        # A role ARN holds no star: the binding contradicts the promise, so nothing is known
        plain = Unresolved("Owner", colons=5, literal=True)
        promised = policy(resource_statement({"AWS": PolicyValue.of(plain)}))
        decision = decide(role(), GET, OBJECT_A, resource_policy=promised, premises=everyone)
        assert decision.certainty is UNKNOWN
        bound = Premises(bindings=(Binding("Owner", ROLE_ARN),))
        decision = decide(role(), GET, OBJECT_A, resource_policy=promised, premises=bound)
        assert decision.certainty is DEFINITE

    def test_text_that_reads_as_a_policy_variable_is_not_written_into_a_pattern(self) -> None:
        name = Unresolved("HomeParam")
        subject = role(allow(GET, PolicyValue.of("arn:aws:s3:::home/", name, "/*")))
        variable = Premises(bindings=(Binding("HomeParam", "${aws:username}"),))
        # A 2012-10-17 policy reads it as the name of the caller, so it may match
        # any text and is not known to match its own characters
        for key in ("alice", "${aws:username}"):
            decision = decide(subject, GET, f"arn:aws:s3:::home/{key}/x", premises=variable)
            assert decision.certainty is UNKNOWN, key
        # What is known beside it still rules a request out
        other = decide(subject, GET, "arn:aws:s3:::work/alice/x", premises=variable)
        assert other.certainty is None
        # In an ARN the same text stands for itself, here against a 2008-10-17
        # policy, in which the pattern does too
        older = policy(allow(GET, "arn:aws:s3:::home/${aws:username}/*"), version="2008-10-17")
        target = PolicyValue.of("arn:aws:s3:::home/", name, "/x")
        literal = decide(PolicySet(identity=(older,)), GET, target, premises=variable)
        assert literal.certainty is DEFINITE
        # An assumption of such text raises nothing either
        supposed = Premises(assumptions=(Assumption("HomeParam", "${aws:username}"),))
        assumed = decide(subject, GET, "arn:aws:s3:::home/alice/x", premises=supposed)
        assert assumed.certainty is UNKNOWN and assumed.assumptions == ()

    def test_bound_text_cannot_make_a_value_larger_than_the_cap(self) -> None:
        name = Unresolved("P")
        many = PolicyValue(tuple(name for _ in range(2000)))
        subject = role(allow(GET, [many] * 20))
        long = Premises(bindings=(Binding("P", "k" * 2000),))
        budget = StepBudget()
        # Refused before the first value is put together, not when it is matched
        with deadline(), pytest.raises(MatchLimitError, match="in place a value is over the cap"):
            decide(subject, GET, OBJECT_A, premises=long, budget=budget)
        assert QUERY_STEP_BUDGET - budget.remaining < 2_100
        # An assumption is only read where something is unknown, and then it counts too
        supposed = Premises(assumptions=(Assumption("P", "k" * 2000),))
        assert certainties(grants(subject, GET, premises=supposed)) == [DEFINITE]
        by_verb = role(allow(PolicyValue.of("s3:", Unresolved("Verb")), [many] * 20))
        with deadline(), pytest.raises(MatchLimitError, match="in place"):
            grants(by_verb, GET, premises=supposed)
        # In the ARN of the request too
        with deadline(), pytest.raises(MatchLimitError, match="in place"):
            decide(role(allow(GET)), GET, many, premises=long)
        short = Premises(bindings=(Binding("P", "k"),))
        fits = decide(role(allow(GET, many)), GET, "k" * 2000, premises=short)
        assert fits.certainty is DEFINITE
        # A value of exactly the cap is within it
        full = PolicyValue(tuple(name for _ in range(MAX_PATTERN_LENGTH // 2)))
        pair = Premises(bindings=(Binding("P", "kk"),))
        exact = decide(role(allow(GET, full)), GET, "k" * MAX_PATTERN_LENGTH, premises=pair)
        assert exact.certainty is DEFINITE

    def test_the_caller_is_read_under_the_premises_too(self) -> None:
        attached = policy(resource_statement({"AWS": ROLE_ARN}))
        subject = PolicySet(caller=SYMBOLIC_ROLE)
        assert decide(subject, GET, OBJECT_A, resource_policy=attached).certainty is UNKNOWN
        bound = Premises(bindings=(Binding("Role.Arn", ROLE_ARN),))
        decision = decide(subject, GET, OBJECT_A, resource_policy=attached, premises=bound)
        assert decision.certainty is DEFINITE
        assumed = Premises(assumptions=(Assumption("Role.Arn", ROLE_ARN),))
        decision = decide(subject, GET, OBJECT_A, resource_policy=attached, premises=assumed)
        assert decision.certainty is CONDITIONAL
        assert decision.assumptions == assumed.assumptions
        by_account = policy(resource_statement({"AWS": ACCOUNT}))
        account = Premises(bindings=(Binding("AWS::AccountId", ACCOUNT),))
        decision = decide(subject, GET, OBJECT_A, resource_policy=by_account, premises=account)
        assert decision.certainty is DEFINITE and decision.grants[0].delegated

    def test_grants_take_bindings_as_facts_and_assumptions_as_conditions(self) -> None:
        verb = PolicyValue.of("s3:", Unresolved("Verb"))
        subject = role(allow(verb, A, Sid="ByParameter"), allow("ec2:*", Sid="Compute"))
        assert certainties(grants(subject, GET)) == [UNKNOWN]
        (bound,) = grants(subject, GET, premises=Premises(bindings=(Binding("Verb", "Get*"),)))
        assert bound.certainty is DEFINITE and bound.assumptions == ()
        supposed = Assumption("Verb", "GetObject")
        idle = Assumption("Other", "x")
        (assumed,) = grants(subject, GET, premises=Premises(assumptions=(idle, supposed)))
        assert assumed.certainty is CONDITIONAL and assumed.assumptions == (supposed,)
        assert assumed.statement.sid == "ByParameter"
        wrong = Premises(assumptions=(Assumption("Verb", "PutObject"),))
        assert certainties(grants(subject, GET, premises=wrong)) == [UNKNOWN]

    def test_in_grants_every_raised_grant_keeps_what_it_needs(self) -> None:
        subject = role(
            allow(PolicyValue.of("s3:", Unresolved("Read")), A),
            allow(PolicyValue.of("s3:", Unresolved("Write")), B),
            allow(GET, OBJECT_A),
        )
        both = (Assumption("Read", "GetObject"), Assumption("Write", "Get*"))
        found = grants(subject, GET, premises=Premises(assumptions=both))
        assert certainties(found) == [CONDITIONAL, CONDITIONAL, DEFINITE]
        # Each names what it needs itself, not what the others need
        assert found[0].assumptions == (both[0],)
        assert found[1].assumptions == (both[1],)
        assert found[2].assumptions == ()

    def test_in_a_decision_every_raised_grant_names_its_own_assumptions(self) -> None:
        account_only = f"arn:aws:bedrock-agentcore:*:{ACCOUNT}:runtime/*"
        subject = role(
            allow(INVOKE, f"{AGENTCORE}:runtime/*", Sid="Both"),
            allow(INVOKE, account_only, Sid="Account"),
            allow(INVOKE, f"arn:aws:bedrock-agentcore:{REGION}:999999999999:runtime/*", Sid="No"),
        )
        decision = decide(subject, INVOKE, OWN_RUNTIME, premises=STACK)
        assert certainties(decision.grants) == [CONDITIONAL, CONDITIONAL, UNKNOWN]
        both, account, neither = decision.grants
        assert both.assumptions == (THIS_REGION, THIS_ACCOUNT)
        assert account.assumptions == (THIS_ACCOUNT,)
        assert neither.assumptions == ()
        # The answer rests on the grant that needs the least
        assert decision.assumptions == (THIS_ACCOUNT,)
        assert [grant.statement.sid for grant in decision.decisive] == ["Both", "Account"]

    def test_no_set_of_assumptions_is_worked_out_twice(self) -> None:
        # Three grants that need the same two assumptions are settled in the
        # worlds that settle one: all of them, and each one left out
        def cost(subject: PolicySet, premises: Premises) -> int:
            budget = StepBudget()
            decide(subject, INVOKE, OWN_RUNTIME, premises=premises, budget=budget)
            return QUERY_STEP_BUDGET - budget.remaining

        one = role(allow(INVOKE, f"{AGENTCORE}:runtime/*"))
        three = role(*(allow(INVOKE, f"{AGENTCORE}:runtime/*") for _ in range(3)))
        bound = Premises(bindings=(AWS,))
        for_one = cost(one, STACK) / cost(one, bound)
        for_three = cost(three, STACK) / cost(three, bound)
        assert 2 < for_one < 4
        assert for_three < for_one * 1.1

    def test_two_policies_with_one_label_are_not_taken_for_each_other(self) -> None:
        # A grant is told from another by where its policy stands, not by the label
        first = policy(allow(PolicyValue.of("s3:", Unresolved("Read")), A), source="same")
        second = policy(allow(PolicyValue.of("s3:", Unresolved("Write")), B), source="same")
        subject = PolicySet(identity=(first, second), caller=ROLE)
        supposed = Assumption("Write", "GetObject")
        premises = Premises(assumptions=(supposed, Assumption("Read", "PutObject")))
        by_read, by_write = grants(subject, GET, premises=premises)
        assert by_read.statement == by_write.statement
        assert (by_read.certainty, by_read.assumptions) == (UNKNOWN, ())
        assert (by_write.certainty, by_write.assumptions) == (CONDITIONAL, (supposed,))
        assert by_write.resources == (PolicyValue.known(B),)

        on_a = decide(subject, GET, OBJECT_A, premises=premises)
        assert on_a.certainty is UNKNOWN and on_a.assumptions == ()
        on_b = decide(subject, GET, "arn:aws:s3:::b/x", premises=premises)
        assert on_b.certainty is CONDITIONAL and on_b.assumptions == (supposed,)
        assert [grant.resources for grant in on_b.decisive] == [(PolicyValue.known(B),)]

    def test_a_statement_that_grants_by_account_under_an_assumption_is_raised_too(self) -> None:
        # Without the assumption the principal may be the role or its account;
        # with it the statement names the account, which delegates
        principal = {"AWS": PolicyValue.of(Unresolved("Owner"))}
        attached = policy(resource_statement(principal))
        owner = Assumption("Owner", ACCOUNT)
        assert decide(role(), GET, OBJECT_A, resource_policy=attached).certainty is UNKNOWN
        decision = decide(
            role(), GET, OBJECT_A, resource_policy=attached, premises=Premises(assumptions=(owner,))
        )
        assert decision.certainty is CONDITIONAL and decision.assumptions == (owner,)
        assert decision.grants[0].delegated
        trusted = trust(policy(trusting(principal)), ROLE, premises=Premises(assumptions=(owner,)))
        assert trusted.certainty is CONDITIONAL and trusted.assumptions == (owner,)
        assert trusted.grants[0].delegated

    def test_a_binding_decides_whether_a_deny_covers_a_scope(self) -> None:
        name = Unresolved("BucketParam")
        subject = role(allow(GET, A), deny(GET, PolicyValue.of("arn:aws:s3:::", name, "/*")))
        assert certainties(grants(subject, GET)) == [CONDITIONAL]
        same = Premises(bindings=(Binding("BucketParam", "a"),))
        assert grants(subject, GET, premises=same) == ()
        other = Premises(bindings=(Binding("BucketParam", "b"),))
        assert certainties(grants(subject, GET, premises=other)) == [DEFINITE]

    def test_trust_takes_premises(self) -> None:
        by_account_ref = policy(
            trusting({"AWS": PolicyValue.of("arn:aws:iam::", ACCOUNT_REF, ":role/agent")})
        )
        assert trust(by_account_ref, ROLE).certainty is UNKNOWN
        assumed = trust(by_account_ref, ROLE, premises=Premises(assumptions=(THIS_ACCOUNT,)))
        assert assumed.certainty is CONDITIONAL and assumed.assumptions == (THIS_ACCOUNT,)
        assert assumed.grants[0].assumptions == (THIS_ACCOUNT,)
        facts = Premises(bindings=(Binding("AWS::AccountId", ACCOUNT),))
        known = trust(by_account_ref, ROLE, premises=facts)
        assert known.certainty is DEFINITE and known.assumptions == ()

    def test_the_launch_leg_of_pass_role_rests_on_the_grant_that_needs_least(self) -> None:
        service, verb = Unresolved("Prefix"), Unresolved("Verb")
        prefix = Assumption("Prefix", "bedrock-agentcore")
        create = Assumption("Verb", "Create*")
        decision = pass_role(
            role(
                allow("iam:PassRole", TARGET_ROLE),
                allow(PolicyValue.of(service, ":", verb), Sid="Both"),
                allow(PolicyValue.of("bedrock-agentcore:", verb), Sid="Verb"),
            ),
            role_arn=TARGET_ROLE,
            trust_policy=AGENT_TRUST,
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
            premises=Premises(assumptions=(prefix, create)),
        )
        assert decision.certainty is CONDITIONAL
        assert [grant.assumptions for grant in decision.launch_grants] == [
            (prefix, create),
            (create,),
        ]
        assert decision.assumptions == (create,)

    def test_pass_role_collects_the_assumptions_of_its_legs(self) -> None:
        target = PolicyValue.of("arn:aws:iam::", IN_ACCOUNT, ":role/target")
        verb = PolicyValue.of("bedrock-agentcore:", Unresolved("Verb"))
        service = PolicyValue.of(Unresolved("Service"))
        supposed = (THIS_ACCOUNT, Assumption("Verb", "Create*"), Assumption("Service", "x"))
        decision = pass_role(
            role(allow("iam:PassRole", TARGET_ROLE), allow(verb)),
            role_arn=target,
            trust_policy=policy(trusting({"Service": [AGENTCORE_SERVICE, service]})),
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
            premises=Premises(assumptions=supposed),
        )
        assert decision.certainty is CONDITIONAL
        assert decision.pass_role.assumptions == (THIS_ACCOUNT,)
        assert decision.trust.certainty is DEFINITE and decision.trust.assumptions == ()
        assert decision.assumptions == supposed[:2]
        plain = pass_role(
            role(allow("iam:PassRole", TARGET_ROLE), allow("bedrock-agentcore:*")),
            role_arn=TARGET_ROLE,
            trust_policy=AGENT_TRUST,
            service=AGENTCORE_SERVICE,
            launch_actions=LAUNCH,
            premises=Premises(assumptions=supposed),
        )
        assert plain.certainty is DEFINITE and plain.assumptions == ()

    @pytest.mark.parametrize(
        ("bindings", "assumptions", "message"),
        [
            pytest.param((Binding("", "x"),), (), "has to name", id="a binding without a name"),
            pytest.param((), (Assumption("", "x"),), "has to name", id="an anonymous assumption"),
            pytest.param(
                (Binding("R", "a"), Binding("R", "b")), (), "more than once", id="bound twice"
            ),
            pytest.param(
                (Binding("R", "a"),),
                (Assumption("R", "a"),),
                "more than once",
                id="bound and assumed",
            ),
        ],
    )
    def test_premises_name_each_reference_once(
        self, bindings: tuple[Binding, ...], assumptions: tuple[Assumption, ...], message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            Premises(bindings=bindings, assumptions=assumptions)

    def test_empty_premises_change_nothing_and_cost_nothing(self) -> None:
        plain, given = StepBudget(), StepBudget()
        first = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, budget=plain)
        second = decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=Premises(), budget=given)
        assert first == second and plain.remaining == given.remaining

    def test_assumptions_are_worked_out_within_the_same_budget(self) -> None:
        plain, supposed = StepBudget(), StepBudget()
        decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=Premises(bindings=(AWS,)), budget=plain)
        decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=STACK, budget=supposed)
        assert supposed.remaining < plain.remaining < QUERY_STEP_BUDGET
        with pytest.raises(MatchLimitError):
            decide(HERE_ONLY, INVOKE, OWN_RUNTIME, premises=STACK, budget=StepBudget(8))


ALLOW_ONLY = OpaquePolicy(
    reason="AWS managed policy that is not vendored",
    source="arn:aws:iam::aws:policy/Y",
    allow_only=True,
)


class TestAllowOnlyUnreadablePolicy:
    def test_it_adds_unknown_reach_and_lowers_nothing(self) -> None:
        subject = role(allow(GET, A), extra=(ALLOW_ONLY,))
        known, opaque = grants(subject, GET)
        assert certainties((known, opaque)) == [DEFINITE, UNKNOWN]
        assert known.limited_by == () and opaque.opaque
        assert opaque.statement == StatementRef(PolicySlot.IDENTITY, ALLOW_ONLY.source, None)
        decision = decide(subject, GET, OBJECT_A)
        assert decision.must and certainties(decision.grants) == [DEFINITE, UNKNOWN]

    def test_its_reach_is_any_action_on_any_resource(self) -> None:
        subject = role(allow(GET, A), extra=(ALLOW_ONLY,))
        for action, resource in (("ec2:RunInstances", "*"), (GET, "arn:aws:s3:::b/x")):
            decision = decide(subject, action, resource)
            assert decision.certainty is UNKNOWN and decision.grants[0].opaque
        assert certainties(grants(subject, "iam:PassRole")) == [UNKNOWN]

    def test_the_default_still_caps(self) -> None:
        unreadable = load_policy("{")
        assert isinstance(unreadable, OpaquePolicy)
        assert not OPAQUE.allow_only and not unreadable.allow_only
        capped = decide(role(allow(GET, A), extra=(OPAQUE,)), GET, OBJECT_A)
        assert certainties(capped.grants) == [CONDITIONAL, UNKNOWN]

    def test_a_deny_in_another_policy_still_removes_its_reach(self) -> None:
        subject = role(deny("s3:*"), extra=(ALLOW_ONLY,))
        assert grants(subject, GET) == ()
        assert decide(subject, GET, OBJECT_A).certainty is None
        assert decide(subject, "ec2:RunInstances", "*").certainty is UNKNOWN

    def test_a_conditional_deny_caps_its_reach_like_any_other(self) -> None:
        subject = role(allow(GET, A), deny(GET, A, Condition=MFA), extra=(ALLOW_ONLY,))
        assert certainties(grants(subject, GET)) == [CONDITIONAL, UNKNOWN]

    def test_as_a_permissions_boundary_it_caps_like_any_boundary(self) -> None:
        subject = role(allow(GET, A), boundary=ALLOW_ONLY)
        assert certainties(grants(subject, GET)) == [CONDITIONAL]
        assert decide(subject, GET, OBJECT_A).certainty is CONDITIONAL

    def test_as_a_resource_policy_it_leaves_an_identity_grant_definite(self) -> None:
        decision = decide(role(allow(GET)), GET, OBJECT_A, resource_policy=ALLOW_ONLY)
        assert certainties(decision.grants) == [DEFINITE, UNKNOWN]
        capped = decide(role(allow(GET)), GET, OBJECT_A, resource_policy=OPAQUE)
        assert certainties(capped.grants) == [CONDITIONAL, UNKNOWN]

    def test_as_a_trust_policy_it_is_unknown_trust(self) -> None:
        assert trust(ALLOW_ONLY, ServiceCaller(AGENTCORE_SERVICE)).certainty is UNKNOWN
        # A role assumption still depends on what the trust policy says
        decision = decide(role(allow(ASSUME)), ASSUME, TARGET_ROLE, resource_policy=ALLOW_ONLY)
        assert decision.certainty is UNKNOWN


# 10,000 different two-character resource names, none with a wildcard
NAMES = ["".join(pair) for pair in product([chr(code) for code in range(0x100, 0x164)], repeat=2)]


def flood(first: list[Any], second: list[Any]) -> PolicySet:
    """A role with one Allow and one Deny statement, each on a list of resources."""
    return PolicySet(
        identity=(parse_policy(document(allow(GET, first), deny(GET, second))),), caller=ROLE
    )


def spent(budget: StepBudget) -> int:
    return QUERY_STEP_BUDGET - budget.remaining


SERVICE = ServiceCaller(AGENTCORE_SERVICE)


@needs_a_deadline
class TestTheWorkOfOneCallIsBounded:
    """Each call runs inside ``deadline``: none of these tests waits for a runaway."""

    def test_the_guard_ends_a_block_that_runs_on(self) -> None:
        with pytest.raises(pytest.fail.Exception, match="still running after 0.05 seconds"):
            with deadline(0.05):
                while True:
                    pass

    def test_two_statements_of_4990_two_character_resources_are_answered_at_once(self) -> None:
        # Took 63 seconds and cost no steps: every Deny resource against every Allow resource
        text = json.dumps(document(allow(GET, NAMES[:4990]), deny(GET, NAMES[4990:9980])))
        assert len(text) < MAX_DOCUMENT_CHARS and 2 * 4990 + 2 <= MAX_VALUES
        subject = PolicySet(identity=(parse_policy(text),), caller=ROLE)
        budget = StepBudget()
        with deadline():
            found = grants(subject, GET, budget=budget)
        assert certainties(found) == [DEFINITE]
        # Plain text is looked up: a step or two per resource, not one per pair
        assert 4990 <= spent(budget) < 25_000

        scarce = StepBudget(10)
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            grants(subject, GET, budget=scarce)
        assert scarce.remaining == 0

    def test_two_statements_that_share_what_they_list_cost_no_more(self) -> None:
        budget = StepBudget()
        with deadline():
            covered = grants(flood(NAMES[:4990], NAMES[:4990]), GET, budget=budget)
            partly = grants(flood(NAMES[:4990], NAMES[4000:8990]), GET, budget=budget)
        assert covered == () and certainties(partly) == [CONDITIONAL]
        assert spent(budget) < 50_000

    def test_300_by_300_patterns_of_2046_characters_are_answered_at_once(self) -> None:
        # Took 36 seconds: each pair was walked through character by character
        stem = "k" * 2040
        allowed = [f"{stem}a{n:05d}" for n in range(300)]
        denied = [f"{stem}d{n:05d}" for n in range(300)]
        assert {len(resource) for resource in allowed + denied} == {2046}
        budget = StepBudget()
        with deadline():
            found = grants(flood(allowed, denied), GET, budget=budget)
        assert certainties(found) == [DEFINITE]
        assert spent(budget) < 2_000

    @pytest.mark.parametrize(
        "shape",
        [
            pytest.param("{stem}{mark}{n:04d}*", id="a star at the end"),
            pytest.param("*{stem}{mark}{n:04d}", id="a star at the start"),
            pytest.param("{stem}{mark}{n:03d}*z", id="a star before the end"),
        ],
    )
    def test_300_by_300_long_patterns_with_a_wildcard_cost_a_step_per_pair(
        self, shape: str
    ) -> None:
        stem = "k" * 2040
        allowed = [shape.format(stem=stem, mark="a", n=n) for n in range(300)]
        denied = [shape.format(stem=stem, mark="d", n=n) for n in range(300)]
        assert {len(resource) for resource in allowed + denied} == {2046}
        budget = StepBudget()
        with deadline():
            found = grants(flood(allowed, denied), GET, budget=budget)
        assert certainties(found) == [DEFINITE]
        # The text two patterns start and end with is compared as strings
        assert 300 * 300 <= spent(budget) < 2 * 300 * 300

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param(
                [f"?{name}?" for name in NAMES[:4990]],
                [f"?{name}?" for name in NAMES[4990:9980]],
                id="patterns that have to be searched pair by pair",
            ),
            pytest.param(
                [f"?{name}" for name in NAMES[:4990]],
                [f"?{name}" for name in NAMES[4990:9980]],
                id="patterns whose endings differ",
            ),
            pytest.param(
                [f"?{name}" for name in NAMES[:4990]], NAMES[4990:9980], id="patterns and text"
            ),
            pytest.param(
                [PolicyValue.of(Unresolved(f"r{n}", literal=True), "/x") for n in range(4990)],
                [PolicyValue.of(Unresolved(f"s{n}", literal=True), "/y") for n in range(4990)],
                id="references",
            ),
        ],
    )
    def test_a_cross_product_that_nothing_settles_is_refused_not_worked_through(
        self, first: list[Any], second: list[Any]
    ) -> None:
        subject = flood(first, second)
        # A tenth of what a query gets by default; the full allowance ends the same way
        budget = StepBudget(QUERY_STEP_BUDGET // 10)
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            grants(subject, GET, budget=budget)
        assert budget.remaining == 0

    def test_a_thousand_statements_against_a_thousand_are_refused_too(self) -> None:
        allows = parse_policy(document(*(allow(GET, f"a{n}?") for n in range(1000))))
        denies = parse_policy(document(*(deny(GET, f"d{n}?") for n in range(1000))))
        subject = PolicySet(identity=(allows, denies), caller=ROLE)
        budget = StepBudget(QUERY_STEP_BUDGET // 10)
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            grants(subject, GET, budget=budget)
        # Asking about one request looks at each statement once
        budget = StepBudget()
        with deadline():
            assert decide(subject, GET, "a7x", budget=budget).must
        assert 2_000 <= spent(budget) < 6_000

    def test_decide_pays_for_every_value_it_looks_at(self) -> None:
        subject = role(allow(GET, NAMES[:9990]))
        budget = StepBudget()
        with deadline():
            assert decide(subject, GET, "zz", budget=budget).certainty is None
        assert 9_990 <= spent(budget) < 12_000
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            decide(subject, GET, "zz", budget=StepBudget(1_000))

    def test_long_values_that_differ_at_the_end_cost_a_step_each_in_decide(self) -> None:
        stem = "k" * 2040
        subject = role(allow(GET, [f"{stem}{n:04d}*" for n in range(9990)]))
        budget = StepBudget()
        with deadline():
            assert decide(subject, GET, f"{stem}9989/x", budget=budget).must
        assert 9_990 <= spent(budget) < 12_000

    def test_premises_do_not_lift_the_bound(self) -> None:
        references = [PolicyValue.of(Unresolved(f"r{n}"), "/x") for n in range(4990)]
        subject = flood(references, [f"?{name}" for name in NAMES[:4990]])
        premises = Premises(bindings=(Binding("r0", "a"),), assumptions=(Assumption("r1", "b"),))
        budget = StepBudget(QUERY_STEP_BUDGET // 10)
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            grants(subject, GET, premises=premises, budget=budget)
        assert budget.remaining == 0

    def test_principals_that_are_mostly_colons_cost_no_more_than_any_other(self) -> None:
        # Took 3.6 seconds for 6,000 steps: each value was split at every colon
        principals = [":" * 2000 + f"{n:04d}" for n in range(3000)]
        attached = policy(resource_statement({"AWS": principals}))
        budget = StepBudget()
        with deadline():
            decision = decide(role(), GET, OBJECT_A, resource_policy=attached, budget=budget)
        assert decision.certainty is UNKNOWN
        assert 3_000 <= spent(budget) < 20_000

    def test_every_principal_looked_at_costs_a_step(self) -> None:
        services = [f"service-{n}.amazonaws.com" for n in range(9990)]
        budget = StepBudget()
        with deadline():
            decision = trust(policy(trusting({"Service": services})), SERVICE, budget=budget)
        assert decision.certainty is None
        assert 9_990 <= spent(budget) < 12_000
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            trust(policy(trusting({"Service": services})), SERVICE, budget=StepBudget(1_000))

    def test_principals_made_of_references_are_paid_for_by_the_reference(self) -> None:
        many = PolicyValue(tuple(Unresolved(f"r{n}") for n in range(2000)))
        attached = policy(resource_statement({"AWS": [many] * 4000}))
        budget = StepBudget(QUERY_STEP_BUDGET // 10)
        with deadline(), pytest.raises(MatchLimitError, match="steps"):
            decide(role(), GET, OBJECT_A, resource_policy=attached, budget=budget)

    def test_a_grant_pays_for_every_statement_that_limits_it(self) -> None:
        allows = policy(*(allow(GET) for _ in range(100)), source="allows")
        denies = policy(*(deny(GET, Condition=MFA) for _ in range(100)), source="denies")
        subject = PolicySet(identity=(allows, denies), caller=ROLE)
        for ask in (
            lambda budget: decide(subject, GET, OBJECT_A, budget=budget).grants,
            lambda budget: grants(subject, GET, budget=budget),
        ):
            budget = StepBudget()
            with deadline():
                found = ask(budget)
            assert certainties(found) == [CONDITIONAL] * 100
            assert all(len(grant.limited_by) == 100 for grant in found)
            assert spent(budget) >= 100 * 100
            with deadline(), pytest.raises(MatchLimitError, match="steps"):
                ask(StepBudget(100 * 100 - 1))

    def test_a_flood_of_limits_is_refused(self) -> None:
        unreadable = tuple(OpaquePolicy(reason="x", source=f"p{n}") for n in range(3000))
        allows = policy(*(allow(GET) for _ in range(1000)))
        subject = PolicySet(identity=(allows, *unreadable), caller=ROLE)
        service = {"Service": AGENTCORE_SERVICE}
        guarded = policy(
            *(trusting(service) for _ in range(300)),
            *(trusting(service, "Deny", Condition=MFA) for _ in range(400)),
        )
        for ask in (
            lambda budget: decide(subject, GET, OBJECT_A, budget=budget),
            lambda budget: grants(subject, GET, budget=budget),
            lambda budget: trust(guarded, SERVICE, budget=budget),
        ):
            budget = StepBudget(QUERY_STEP_BUDGET // 10)
            with deadline(), pytest.raises(MatchLimitError, match="steps"):
                ask(budget)
            assert budget.remaining == 0

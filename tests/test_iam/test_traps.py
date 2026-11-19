"""One table row per IAM evaluation trap; the row id is the rule it pins down."""

from __future__ import annotations

import datetime
from collections.abc import Callable
from typing import Any, NamedTuple

import pytest

from tests.test_iam.builders import (
    ACCOUNT,
    CONDITIONAL,
    DEFINITE,
    ROLE,
    ROLE_ARN,
    UNKNOWN,
    allow,
    deny,
    document,
    policy,
    role,
)
from threatcode.iam import (
    MAX_PATTERN_LENGTH,
    MAX_STATEMENTS,
    Certainty,
    Decision,
    OpaquePolicy,
    PolicyLimitError,
    PolicyParseError,
    PolicySet,
    PolicyValue,
    StepBudget,
    Unresolved,
    decide,
    grants,
    load_policy,
    parse_policy,
)

PUBLIC = "arn:aws:s3:::public/report.csv"
SECRET = "arn:aws:s3:::secret/keys.txt"
HOME = "arn:aws:s3:::bucket/${aws:username}/*"
TAG_GUARD = {"ForAllValues:StringEquals": {"aws:TagKeys": ["team"]}}
REGION_GUARD = {"StringEqualsIfExists": {"aws:RequestedRegion": "eu-west-1"}}
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


class Trap(NamedTuple):
    policies: PolicySet
    action: str
    resource: PolicyValue | str
    expected: Certainty | None
    resource_policy: Any = None
    check: Callable[[Decision], bool] = lambda decision: True


def not_action(effect: str, action: Any, resource: Any = "*") -> dict[str, Any]:
    return {"Effect": effect, "NotAction": action, "Resource": resource}


def not_resource(effect: str, action: Any, resource: Any) -> dict[str, Any]:
    return {"Effect": effect, "Action": action, "NotResource": resource}


def attached(*statements: dict[str, Any]) -> Any:
    return policy(*statements, source="resource-policy")


def for_principal(principal: Any, effect: str = "Allow", **extra: Any) -> dict[str, Any]:
    body = {"Effect": effect, "Principal": principal, "Action": "s3:GetObject", "Resource": "*"}
    body.update(extra)
    return body


TRAPS = [
    pytest.param(
        Trap(role(not_action("Allow", "iam:*")), "s3:GetObject", PUBLIC, DEFINITE),
        id="NotAction with Allow grants every action that is not listed",
    ),
    pytest.param(
        Trap(role(not_action("Allow", "iam:*")), "iam:CreateUser", "*", None),
        id="NotAction with Allow does not grant the listed actions",
    ),
    pytest.param(
        Trap(
            role(not_resource("Allow", "s3:GetObject", "arn:aws:s3:::secret/*")),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
        ),
        id="NotResource with Allow grants every resource that is not listed",
    ),
    pytest.param(
        Trap(
            role(not_resource("Allow", "s3:GetObject", "arn:aws:s3:::secret/*")),
            "s3:GetObject",
            SECRET,
            None,
        ),
        id="NotResource with Allow does not grant the listed resources",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), deny("s3:GetObject", "arn:aws:s3:::secret/*")),
            "s3:GetObject",
            SECRET,
            None,
            check=lambda d: [ref.index for ref in d.denied_by] == [1] and d.grants == (),
        ),
        id="an explicit Deny beats any Allow",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), deny("s3:GetObject", "arn:aws:s3:::secret/*")),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
        ),
        id="an explicit Deny leaves what it does not cover alone",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), deny("s3:GetObject", Condition=MFA)),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
            check=lambda d: [ref.index for ref in d.grants[0].limited_by] == [1],
        ),
        id="a Deny with a Condition may or may not apply, so definite drops to conditional",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), deny("s3:GetObject", PolicyValue.unresolved("BucketParam"))),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
        ),
        id="a Deny on an unresolved resource may apply, so definite drops to conditional",
    ),
    pytest.param(
        Trap(
            role(
                allow("s3:*"),
                deny(
                    "s3:GetObject",
                    PolicyValue.of("arn:aws:sqs:", Unresolved()),
                ),
            ),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
        ),
        id="a Deny whose known text cannot fit the request is a definite no and changes nothing",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject", HOME)),
            "s3:GetObject",
            "arn:aws:s3:::bucket/alice/x",
            UNKNOWN,
        ),
        id="under 2012-10-17 ${aws:username} is a variable: the grant depends on its value",
    ),
    pytest.param(
        Trap(role(allow("s3:GetObject", HOME)), "s3:GetObject", "arn:aws:s3:::other/alice/x", None),
        id="the text around a policy variable still has to fit",
    ),
    pytest.param(
        Trap(
            PolicySet(identity=(policy(allow("s3:GetObject", HOME), version="2008-10-17"),)),
            "s3:GetObject",
            "arn:aws:s3:::bucket/alice/x",
            None,
        ),
        id="under 2008-10-17 ${aws:username} is not expanded: a user's folder does not match",
    ),
    pytest.param(
        Trap(
            PolicySet(identity=(policy(allow("s3:GetObject", HOME), version="2008-10-17"),)),
            "s3:GetObject",
            "arn:aws:s3:::bucket/${aws:username}/x",
            DEFINITE,
        ),
        id="under Version 2008-10-17 ${aws:username} is literal text and matches only itself",
    ),
    pytest.param(
        Trap(
            PolicySet(identity=(policy(allow("s3:GetObject", HOME), version=None),)),
            "s3:GetObject",
            "arn:aws:s3:::bucket/alice/x",
            None,
        ),
        id="with no Version the 2008-10-17 rules apply",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:CreateTags", Condition=TAG_GUARD)),
            "ec2:CreateTags",
            "*",
            CONDITIONAL,
            check=lambda d: d.grants[0].conditions[0].holds_when_key_absent,
        ),
        id="ForAllValues is true when the key is absent: conditional, and it guards nothing",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:*"), deny("ec2:CreateTags", Condition=TAG_GUARD)),
            "ec2:CreateTags",
            "*",
            CONDITIONAL,
        ),
        id="a Deny under ForAllValues caps the answer but never removes it",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:RunInstances", Condition=REGION_GUARD)),
            "ec2:RunInstances",
            "*",
            CONDITIONAL,
            check=lambda d: d.grants[0].conditions[0].holds_when_key_absent,
        ),
        id="an IfExists operator is true when the key is absent: conditional, and no guard",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:RunInstances", Condition=MFA)),
            "ec2:RunInstances",
            "*",
            CONDITIONAL,
            check=lambda d: not d.grants[0].conditions[0].holds_when_key_absent,
        ),
        id="a plain operator is false when the key is absent: conditional, and a real guard",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), boundary=policy(allow("s3:Get*"))),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
        ),
        id="a permissions boundary that allows the action still caps the answer at conditional",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), boundary=policy(allow("ec2:*"), source="boundary")),
            "s3:GetObject",
            PUBLIC,
            None,
            check=lambda d: (
                [(ref.policy, ref.index) for ref in d.denied_by] == [("boundary", None)]
            ),
        ),
        id="a permissions boundary that cannot allow the action voids the identity Allow",
    ),
    pytest.param(
        Trap(
            role(allow("s3:*"), boundary=policy(allow("*"), deny("s3:GetObject"))),
            "s3:GetObject",
            PUBLIC,
            None,
        ),
        id="an explicit Deny in the permissions boundary denies",
    ),
    pytest.param(
        Trap(role(boundary=policy(allow("*"))), "s3:GetObject", PUBLIC, None),
        id="a permissions boundary grants nothing by itself",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject")),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
            resource_policy=attached(for_principal({"AWS": "arn:aws:iam::999999999999:root"})),
        ),
        id="in one account an identity Allow is enough when the resource policy is silent",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:*")),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
            resource_policy=attached(for_principal({"AWS": ROLE_ARN})),
        ),
        id="in one account a resource-policy Allow naming the role needs no identity Allow",
    ),
    pytest.param(
        Trap(
            role(allow("ec2:*")),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
            resource_policy=attached(for_principal({"AWS": ACCOUNT})),
            check=lambda d: d.grants[0].delegated,
        ),
        id="a resource-policy Allow that names only the account may merely delegate: conditional",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject")),
            "s3:GetObject",
            PUBLIC,
            None,
            resource_policy=attached(for_principal("*", "Deny")),
        ),
        id="a Deny in the resource policy beats the identity Allow",
    ),
    pytest.param(
        Trap(
            role(deny("s3:GetObject")),
            "s3:GetObject",
            PUBLIC,
            None,
            resource_policy=attached(for_principal({"AWS": ROLE_ARN})),
        ),
        id="a Deny in the identity policy beats the resource-policy Allow",
    ),
    pytest.param(
        Trap(
            role(), "s3:GetObject", PUBLIC, DEFINITE, resource_policy=attached(for_principal("*"))
        ),
        id='Principal "*" without a Condition allows every caller',
    ),
    pytest.param(
        Trap(
            role(),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
            resource_policy=attached(
                for_principal("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}})
            ),
        ),
        id='Principal "*" with a Condition is conditional, not open',
    ),
    pytest.param(
        Trap(role(allow("S3:GETOBJECT")), "s3:GetObject", PUBLIC, DEFINITE),
        id="action names match whatever their case",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject", "arn:aws:s3:::public/*")),
            "s3:GetObject",
            "arn:aws:s3:::public/a/b/c",
            DEFINITE,
        ),
        id="a * in a resource also matches the slash",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject", "arn:aws:s3:::public/v?")),
            "s3:GetObject",
            "arn:aws:s3:::public/v1",
            DEFINITE,
        ),
        id="a ? matches one character",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject", "arn:aws:s3:::public/v?")),
            "s3:GetObject",
            "arn:aws:s3:::public/v10",
            None,
        ),
        id="a ? matches no more than one character",
    ),
    pytest.param(
        Trap(role(allow("s3:GetObject", "arn:aws:s3:*")), "s3:GetObject", PUBLIC, DEFINITE),
        id="a * that ends an ARN segment matches past the colons that follow",
    ),
    pytest.param(
        Trap(
            role(allow("iam:GetRole", "arn:aws:iam::1*2:role/agent")),
            "iam:GetRole",
            "arn:aws:iam::1:2:role/agent",
            None,
        ),
        id="a * inside an ARN segment stops at the colon",
    ),
    pytest.param(
        Trap(
            PolicySet(
                identity=(
                    parse_policy({"Version": "2012-10-17", "Statement": allow("s3:GetObject")}),
                )
            ),
            "s3:GetObject",
            PUBLIC,
            DEFINITE,
        ),
        id="a single statement means the same as a one-item list",
    ),
    pytest.param(
        Trap(role(allow(["s3:GetObject"])), "s3:GetObject", PUBLIC, DEFINITE),
        id="an Action list of one means the same as an Action string",
    ),
    pytest.param(
        Trap(
            PolicySet(identity=(load_policy("{not json", source="broken"),)),
            "s3:GetObject",
            PUBLIC,
            UNKNOWN,
            check=lambda d: d.grants[0].opaque and d.grants[0].statement.policy == "broken",
        ),
        id="a policy that is not valid JSON may allow anything: unknown, never nothing",
    ),
    pytest.param(
        Trap(PolicySet(identity=(load_policy({"Statement": []}),)), "s3:GetObject", PUBLIC, None),
        id="a policy with no statements allows nothing",
    ),
    pytest.param(
        Trap(
            role(allow("s3:GetObject", PUBLIC), extra=(load_policy("{not json"),)),
            "s3:GetObject",
            PUBLIC,
            CONDITIONAL,
        ),
        id="an unreadable policy may hold a Deny: a definite Allow beside it is conditional",
    ),
    pytest.param(
        Trap(
            PolicySet(
                identity=(
                    parse_policy(
                        {
                            "Version": datetime.date(2012, 10, 17),
                            "Statement": [allow("s3:GetObject", HOME)],
                        }
                    ),
                )
            ),
            "s3:GetObject",
            "arn:aws:s3:::bucket/alice/x",
            UNKNOWN,
        ),
        id="a Version that a YAML loader read as a date still turns policy variables on",
    ),
]


@pytest.mark.parametrize("trap", TRAPS)
def test_trap(trap: Trap) -> None:
    decision = decide(
        trap.policies, trap.action, trap.resource, resource_policy=trap.resource_policy
    )
    assert decision.certainty is trap.expected
    assert decision.must is (trap.expected is DEFINITE)
    assert decision.may is (trap.expected is not None)
    assert trap.check(decision)


class TestShapeTraps:
    def test_a_single_statement_and_a_list_parse_alike(self) -> None:
        # Rule: Statement may be one mapping or a list of them
        single = parse_policy(document(allow("s3:GetObject"))["Statement"][0])
        listed = parse_policy([allow("s3:GetObject")])
        wrapped = parse_policy({"Statement": allow("s3:GetObject")})
        assert single == listed == wrapped

    def test_action_string_and_action_list_parse_alike(self) -> None:
        # Rule: Action may be one string or a list of them
        assert parse_policy(allow("s3:GetObject")) == parse_policy(allow(["s3:GetObject"]))

    def test_invalid_json_is_an_error_not_an_empty_policy(self) -> None:
        # Rule: text that is not JSON raises the parser's own error type
        with pytest.raises(PolicyParseError, match="not valid JSON"):
            parse_policy('{"Statement": [')
        assert isinstance(load_policy('{"Statement": ['), OpaquePolicy)

    def test_a_date_typed_version_is_accepted(self) -> None:
        # Rule: YAML turns an unquoted 2012-10-17 into a date; it is still that version
        parsed = parse_policy({"Version": datetime.date(2012, 10, 17), "Statement": []})
        assert parsed.version == "2012-10-17"


class TestSizeTraps:
    def test_too_many_statements_hit_the_cap_before_any_matching(self) -> None:
        # Rule: a policy over the statement cap is refused when it is parsed
        flood = [allow("s3:GetObject")] * (MAX_STATEMENTS + 1)
        with pytest.raises(PolicyLimitError, match="statements"):
            parse_policy(flood)
        oversized = load_policy(flood, source="flood")
        assert isinstance(oversized, OpaquePolicy)
        decision = decide(PolicySet(identity=(oversized,)), "s3:GetObject", PUBLIC)
        assert decision.certainty is UNKNOWN

    def test_a_pattern_over_the_length_cap_hits_the_cap_before_any_matching(self) -> None:
        # Rule: a value over the length cap is refused when it is parsed
        hostile = allow("s3:GetObject", "*a" * MAX_PATTERN_LENGTH)
        with pytest.raises(PolicyLimitError, match="cap"):
            parse_policy(hostile)
        oversized = load_policy(hostile)
        assert isinstance(oversized, OpaquePolicy)
        budget = StepBudget()
        found = grants(PolicySet(identity=(oversized,)), "s3:GetObject", budget=budget)
        assert [grant.certainty for grant in found] == [UNKNOWN]
        assert budget.remaining > StepBudget().remaining - 100

    def test_a_full_size_policy_of_wildcards_is_answered_within_the_query_budget(self) -> None:
        # Rule: at the caps, ordinary wildcard statements cost a few steps each
        statements = [
            allow(f"s3:Get*{n}", f"arn:aws:s3:::bucket-{n}/*") for n in range(MAX_STATEMENTS)
        ]
        full = PolicySet(identity=(parse_policy(statements),), caller=ROLE)
        budget = StepBudget()
        assert decide(full, "s3:GetObject7", "arn:aws:s3:::bucket-7/key", budget=budget).must
        assert (
            decide(full, "s3:GetObject7", "arn:aws:s3:::bucket-8/key", budget=budget).may is False
        )
        assert StepBudget().remaining - budget.remaining < 50_000

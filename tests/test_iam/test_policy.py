"""Tests for IAM policy parsing and the policy value types."""

from __future__ import annotations

import dataclasses
import datetime
import json
from typing import Any

import pytest

from tests.test_iam.builders import allow, deny, document
from threatcode.exceptions import ThreatCodeError
from threatcode.iam import (
    MAX_DOCUMENT_CHARS,
    MAX_PATTERN_LENGTH,
    MAX_STATEMENTS,
    MAX_VALUES,
    ConditionClause,
    Effect,
    Known,
    OpaquePolicy,
    Policy,
    PolicyLimitError,
    PolicyParseError,
    PolicyValue,
    Principal,
    PrincipalKind,
    Statement,
    Unresolved,
    load_policy,
    parse_policy,
)


def known(text: str) -> PolicyValue:
    return PolicyValue.known(text)


def texts(values: tuple[PolicyValue, ...] | None) -> list[str]:
    return [str(value) for value in values or ()]


def only_statement(body: Any, version: str | None = "2012-10-17") -> Statement:
    """The statement of a document that holds ``body`` alone."""
    (parsed,) = parse_policy(document(body, version=version)).statements
    return parsed


# A statement for a document whose other elements are what a test looks at
ANY = allow("s3:GetObject")
# Condition values: an ARN pattern that fixes the account, and references as a
# resolver marks them (text AWS generates is literal, a parameter is not)
PINNED_ARN = "arn:aws:sns:us-east-1:123456789012:*"
ACCOUNT_REF = Unresolved("AWS::AccountId", colons=0, literal=True)
REGION_REF = Unresolved("AWS::Region", colons=0, literal=True)
ARN_REF = Unresolved("Topic.Arn", colons=5, literal=True)
TYPED_REF = Unresolved("AccountParam")


def _wholly_unresolved(value: PolicyValue) -> bool:
    """No part of the value's text is known."""
    return bool(value.segments) and not any(isinstance(s, Known) for s in value.segments)


class TestPolicyValue:
    def test_known_text(self) -> None:
        value = known("s3:GetObject")
        assert value.text == "s3:GetObject"
        assert value.is_known and not _wholly_unresolved(value)
        assert value.size == 12

    def test_unresolved_has_no_text(self) -> None:
        value = PolicyValue.unresolved("Bucket.Arn")
        assert value.text is None
        assert _wholly_unresolved(value) and not value.is_known
        assert value.size == 1

    def test_mixed_value_is_neither_known_nor_wholly_unresolved(self) -> None:
        value = PolicyValue.of("arn:aws:s3:::", Unresolved("Bucket"), "/*")
        assert value.text is None
        assert not value.is_known and not _wholly_unresolved(value)
        assert value.size == len("arn:aws:s3:::") + 1 + len("/*")
        assert str(value) == "arn:aws:s3:::<Bucket>/*"

    def test_adjacent_known_segments_merge_and_empty_ones_vanish(self) -> None:
        value = PolicyValue(
            (Known("a"), Known(""), Known("b"), Unresolved(), Known(""), Known("c"))
        )
        assert value.segments == (Known("ab"), Unresolved(), Known("c"))
        assert PolicyValue.of("a", "b") == known("ab")

    def test_empty_value_is_the_known_empty_string(self) -> None:
        assert PolicyValue().text == ""
        assert PolicyValue.of("").is_known
        assert not _wholly_unresolved(PolicyValue())

    def test_anonymous_unresolved_prints_a_placeholder(self) -> None:
        assert str(PolicyValue.unresolved()) == "<unresolved>"

    def test_wrap_accepts_both_forms(self) -> None:
        value = known("x")
        assert PolicyValue.wrap(value) is value
        assert PolicyValue.wrap("x") == value

    def test_values_are_hashable(self) -> None:
        assert len({known("a"), PolicyValue.of("a"), PolicyValue.unresolved("r")}) == 2

    def test_size_is_worked_out_once_and_is_no_part_of_the_value(self) -> None:
        value = PolicyValue((Known("ab"), Known(""), Known("c"), Unresolved("r"), Known("de")))
        assert value.size == 3 + 1 + 2
        assert PolicyValue().size == 0
        assert "size" not in repr(value)
        # Two values with the same segments are one value, however they were built
        assert value == PolicyValue.of("abc", Unresolved("r"), "de")
        assert hash(value) == hash(PolicyValue.of("abc", Unresolved("r"), "de"))

    def test_an_unresolved_segment_promises_nothing_by_default(self) -> None:
        segment = Unresolved("Bucket.Arn")
        assert (segment.colons, segment.literal, segment.node) == (None, False, False)
        marked = Unresolved("Bucket.Arn", colons=5, literal=True, node=True)
        assert marked != segment and marked.ref == segment.ref
        assert str(PolicyValue.of(marked, "/*")) == "<Bucket.Arn>/*"


class TestDocumentShapes:
    STATEMENT = allow("s3:GetObject", "arn:aws:s3:::bucket/*")

    @pytest.mark.parametrize(
        "shape",
        [
            pytest.param(lambda s: json.dumps({"Statement": [s]}), id="JSON string"),
            pytest.param(lambda s: {"Statement": [s]}, id="mapping with a statement list"),
            pytest.param(lambda s: {"Statement": (s,)}, id="mapping with a statement tuple"),
            pytest.param(lambda s: {"Statement": s}, id="mapping with one statement"),
            pytest.param(lambda s: json.dumps({"Statement": s}), id="JSON with one statement"),
        ],
    )
    def test_every_shape_gives_the_same_statement(self, shape: Any) -> None:
        parsed = parse_policy(shape(self.STATEMENT))
        assert len(parsed.statements) == 1
        only = parsed.statements[0]
        assert only.effect is Effect.ALLOW
        assert texts(only.actions) == ["s3:GetObject"]
        assert texts(only.resources) == ["arn:aws:s3:::bucket/*"]
        assert only.principals is None
        assert only.unconditional

    @pytest.mark.parametrize(
        "shape",
        [
            pytest.param(lambda s: s, id="one statement"),
            pytest.param(lambda s: json.dumps(s), id="one statement as JSON text"),
            pytest.param(lambda s: [s], id="a list of statements"),
            pytest.param(lambda s: (s,), id="a tuple of statements"),
            pytest.param(lambda s: json.dumps([s]), id="a list as JSON text"),
            pytest.param(lambda s: [], id="an empty list"),
        ],
    )
    def test_statements_without_a_document_are_refused_as_aws_refuses_them(
        self, shape: Any
    ) -> None:
        # Recorded: malformed-bare-statement, malformed-bare-statement-list
        with pytest.raises(PolicyParseError, match="without a document"):
            parse_policy(shape(self.STATEMENT))
        assert isinstance(load_policy(shape(self.STATEMENT)), OpaquePolicy)

    @pytest.mark.parametrize("empty", [[], ()])
    def test_a_document_without_statements_is_refused_as_aws_refuses_it(self, empty: Any) -> None:
        # Recorded: malformed-empty-statement-list
        with pytest.raises(PolicyParseError, match="needs a statement"):
            parse_policy({"Version": "2012-10-17", "Statement": empty})

    def test_action_as_string_equals_action_as_list(self) -> None:
        assert only_statement(allow("s3:GetObject")) == only_statement(allow(["s3:GetObject"]))

    def test_source_and_id_are_kept_or_ignored(self) -> None:
        parsed = parse_policy({"Id": "anything", "Statement": [ANY]}, source="role/inline")
        assert parsed == Policy(
            statements=(only_statement(ANY),), version=None, source="role/inline"
        )

    @pytest.mark.parametrize(
        ("written", "expected"),
        [
            ("Allow", Effect.ALLOW),
            ("allow", Effect.ALLOW),
            ("ALLOW", Effect.ALLOW),
            ("Deny", Effect.DENY),
            ("deny", Effect.DENY),
            ("dEnY", Effect.DENY),
            (PolicyValue.known("allow"), Effect.ALLOW),
        ],
    )
    def test_the_effect_is_read_in_any_letter_case(self, written: Any, expected: Effect) -> None:
        # Recorded: spelling-allow-lower, spelling-allow-upper, spelling-deny-lower
        assert only_statement({**ANY, "Effect": written}).effect is expected

    def test_not_forms_set_their_flags(self) -> None:
        only = only_statement(
            {
                "Effect": "Deny",
                "NotAction": ["iam:*", "sts:*"],
                "NotResource": "arn:aws:s3:::bucket/*",
                "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"},
            }
        )
        assert only.effect is Effect.DENY
        assert (only.not_action, only.not_resource, only.not_principal) == (True, True, True)
        assert texts(only.actions) == ["iam:*", "sts:*"]

    def test_absent_resource_and_principal_are_none(self) -> None:
        only = only_statement({"Effect": "Allow", "Action": "sts:AssumeRole"})
        assert only.resources is None and only.principals is None
        assert (only.not_resource, only.not_principal) == (False, False)

    def test_unresolved_values_are_accepted_where_strings_are(self) -> None:
        action = PolicyValue.unresolved("ActionsParam")
        resource = PolicyValue.of(Unresolved("Bucket.Arn"), "/*")
        only = only_statement(allow(action, [resource, "arn:aws:s3:::other"]))
        assert only.actions == (action,)
        assert only.resources == (resource, known("arn:aws:s3:::other"))

    def test_known_policy_value_can_stand_for_effect_and_principal(self) -> None:
        only = only_statement(
            {"Effect": known("Allow"), "Action": "sts:AssumeRole", "Principal": known("*")}
        )
        assert only.effect is Effect.ALLOW
        assert only.principals == (Principal(PrincipalKind.AWS, known("*")),)


class TestVersion:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("2012-10-17", "2012-10-17", id="string"),
            pytest.param("2008-10-17", "2008-10-17", id="older version"),
            pytest.param(datetime.date(2012, 10, 17), "2012-10-17", id="date from a YAML loader"),
            pytest.param(datetime.datetime(2012, 10, 17, 0, 0), "2012-10-17", id="datetime"),
            pytest.param(known("2012-10-17"), "2012-10-17", id="known policy value"),
            pytest.param(None, None, id="null counts as absent"),
        ],
    )
    def test_accepted_versions(self, raw: Any, expected: str | None) -> None:
        assert parse_policy({"Version": raw, "Statement": [ANY]}).version == expected

    def test_absent_version_is_none(self) -> None:
        assert parse_policy({"Statement": [ANY]}).version is None

    @pytest.mark.parametrize(
        "raw",
        [
            pytest.param("2015-01-01", id="not a language version"),
            pytest.param(20121017, id="number"),
            pytest.param(PolicyValue.unresolved("VersionParam"), id="unresolved"),
            pytest.param(datetime.date(2013, 1, 1), id="other date"),
        ],
    )
    def test_rejected_versions(self, raw: Any) -> None:
        with pytest.raises(PolicyParseError, match="Version"):
            parse_policy({"Version": raw, "Statement": [ANY]})


CANONICAL_ID = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"


class TestPrincipals:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("*", [(PrincipalKind.AWS, "*")], id="bare wildcard"),
            pytest.param({"AWS": "*"}, [(PrincipalKind.AWS, "*")], id="AWS wildcard"),
            pytest.param(
                {"AWS": "123456789012"}, [(PrincipalKind.AWS, "123456789012")], id="account id"
            ),
            pytest.param(
                {"AWS": 123456789012},
                [(PrincipalKind.AWS, "123456789012")],
                id="account id a YAML loader made an integer",
            ),
            pytest.param(
                {"AWS": ["arn:aws:iam::123456789012:root", "arn:aws:iam::123456789012:role/a"]},
                [
                    (PrincipalKind.AWS, "arn:aws:iam::123456789012:root"),
                    (PrincipalKind.AWS, "arn:aws:iam::123456789012:role/a"),
                ],
                id="list of ARNs",
            ),
            pytest.param(
                {"Service": "bedrock-agentcore.amazonaws.com"},
                [(PrincipalKind.SERVICE, "bedrock-agentcore.amazonaws.com")],
                id="service",
            ),
            pytest.param(
                {"Federated": "cognito-identity.amazonaws.com"},
                [(PrincipalKind.FEDERATED, "cognito-identity.amazonaws.com")],
                id="federated",
            ),
            pytest.param(
                {"CanonicalUser": CANONICAL_ID},
                [(PrincipalKind.CANONICAL_USER, CANONICAL_ID)],
                id="canonical user",
            ),
            pytest.param(
                {"AWS": "123456789012", "Service": ["a.amazonaws.com", "b.amazonaws.com"]},
                [
                    (PrincipalKind.AWS, "123456789012"),
                    (PrincipalKind.SERVICE, "a.amazonaws.com"),
                    (PrincipalKind.SERVICE, "b.amazonaws.com"),
                ],
                id="several types",
            ),
        ],
    )
    def test_documented_forms(self, raw: Any, expected: list[tuple[PrincipalKind, str]]) -> None:
        only = only_statement({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": raw})
        assert [(p.kind, p.value.text) for p in only.principals or ()] == expected

    def test_wildcard_principal_is_anyone(self) -> None:
        assert Principal(PrincipalKind.AWS, known("*")).is_anyone
        assert not Principal(PrincipalKind.SERVICE, known("*")).is_anyone
        assert not Principal(PrincipalKind.AWS, known("123456789012")).is_anyone

    def test_unresolved_principal_element(self) -> None:
        value = PolicyValue.unresolved("PrincipalParam")
        only = only_statement({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": value})
        assert only.principals == (Principal(PrincipalKind.UNRESOLVED, value),)

    def test_unresolved_principal_entry_keeps_its_type(self) -> None:
        value = PolicyValue.unresolved("Role.Arn")
        only = only_statement(
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": [value]}}
        )
        assert only.principals == (Principal(PrincipalKind.AWS, value),)


class TestConditions:
    def test_clauses_keep_operator_key_and_values(self) -> None:
        only = only_statement(
            allow(
                "s3:GetObject",
                Condition={
                    "StringEquals": {"aws:SourceAccount": "123456789012"},
                    "ArnLike": {"aws:SourceArn": ["arn:aws:a:*", "arn:aws:b:*"]},
                },
            )
        )
        assert only.conditions == (
            ConditionClause("StringEquals", "aws:SourceAccount", (known("123456789012"),)),
            ConditionClause(
                "ArnLike", "aws:SourceArn", (known("arn:aws:a:*"), known("arn:aws:b:*"))
            ),
        )
        assert not only.unconditional and not only.condition_unresolved

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param(True, "true", id="Boolean true"),
            pytest.param(False, "false", id="Boolean false"),
            pytest.param(123456789012, "123456789012", id="integer"),
            pytest.param(1.5, "1.5", id="float"),
            pytest.param(datetime.date(2026, 1, 2), "2026-01-02", id="date"),
            pytest.param("text", "text", id="string"),
        ],
    )
    def test_scalars_become_text(self, raw: Any, expected: str) -> None:
        only = only_statement(allow("s3:*", Condition={"StringEquals": {"k": raw}}))
        assert only.conditions[0].values == (known(expected),)

    def test_empty_condition_block_is_no_condition(self) -> None:
        assert only_statement(allow("s3:*", Condition={})).unconditional
        assert only_statement(allow("s3:*", Condition=None)).unconditional
        assert only_statement(allow("s3:*", Condition={"Bool": {}})).unconditional

    def test_empty_value_list_is_still_a_condition(self) -> None:
        only = only_statement(allow("s3:*", Condition={"StringEquals": {"k": []}}))
        assert only.conditions == (ConditionClause("StringEquals", "k", ()),)
        assert not only.unconditional

    def test_unresolved_block_is_flagged(self) -> None:
        only = only_statement(allow("s3:*", Condition=PolicyValue.unresolved("C")))
        assert only.conditions == () and only.condition_unresolved
        assert not only.unconditional

    def test_unresolved_operator_body_is_flagged_and_the_rest_kept(self) -> None:
        only = only_statement(
            allow(
                "s3:*",
                Condition={"StringEquals": PolicyValue.unresolved("C"), "Bool": {"k": "true"}},
            )
        )
        assert only.condition_unresolved
        assert only.conditions == (ConditionClause("Bool", "k", (known("true"),)),)

    def test_unresolved_value_is_kept(self) -> None:
        value = PolicyValue.unresolved("AWS::AccountId")
        only = only_statement(
            allow("s3:*", Condition={"StringEquals": {"aws:SourceAccount": value}})
        )
        assert only.conditions[0].values == (value,)
        assert not only.condition_unresolved


class TestConditionClassification:
    @pytest.mark.parametrize(
        ("operator", "qualifier", "base", "if_exists", "absent_ok"),
        [
            pytest.param("StringEquals", "", "stringequals", False, False, id="plain"),
            pytest.param("stringequals", "", "stringequals", False, False, id="case is ignored"),
            pytest.param("StringEqualsIfExists", "", "stringequals", True, True, id="IfExists"),
            pytest.param(
                "ForAllValues:StringEquals", "forallvalues", "stringequals", False, True, id="all"
            ),
            pytest.param(
                "ForAnyValue:StringLike", "foranyvalue", "stringlike", False, False, id="any"
            ),
            pytest.param(
                "ForAnyValue:StringNotLike",
                "foranyvalue",
                "stringnotlike",
                False,
                False,
                id="ForAnyValue is false without the key even when negated",
            ),
            pytest.param(
                "ForAnyValue:StringEqualsIfExists",
                "foranyvalue",
                "stringequals",
                True,
                True,
                id="IfExists wins over ForAnyValue",
            ),
            pytest.param("StringNotEquals", "", "stringnotequals", False, True, id="negated"),
            pytest.param("ArnNotLike", "", "arnnotlike", False, True, id="negated ARN"),
            pytest.param("NotIpAddress", "", "notipaddress", False, True, id="negated IP"),
            pytest.param("IpAddress", "", "ipaddress", False, False, id="IP"),
            pytest.param("Bool", "", "bool", False, False, id="Bool"),
        ],
    )
    def test_operator_parts(
        self, operator: str, qualifier: str, base: str, if_exists: bool, absent_ok: bool
    ) -> None:
        clause = ConditionClause(operator, "aws:Key", (known("v"),))
        assert clause.qualifier == qualifier
        assert clause.base_operator == base
        assert clause.if_exists is if_exists
        assert clause.holds_when_key_absent is absent_ok

    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            pytest.param(["true"], True, id="Null true holds without the key"),
            pytest.param(["True"], True, id="case is ignored"),
            pytest.param(["false"], False, id="Null false needs the key"),
            pytest.param(["true", "false"], False, id="mixed values"),
            pytest.param([], False, id="no values"),
            pytest.param([PolicyValue.unresolved()], False, id="unresolved value"),
        ],
    )
    def test_null_operator(self, values: list[Any], expected: bool) -> None:
        clause = ConditionClause("Null", "aws:Key", tuple(PolicyValue.wrap(v) for v in values))
        assert clause.holds_when_key_absent is expected

    @pytest.mark.parametrize(
        ("operator", "key", "values", "expected"),
        [
            pytest.param("StringEquals", "aws:SourceAccount", ["1"], True, id="equality pins"),
            pytest.param("StringEquals", "AWS:sourceaccount", ["1"], True, id="key case ignored"),
            pytest.param(
                "ArnLike", "aws:SourceAccount", [PINNED_ARN], True, id="a pattern that pins"
            ),
            pytest.param("ArnLike", "aws:SourceAccount", ["*"], False, id="star accepts all"),
            pytest.param("ArnEquals", "aws:SourceAccount", ["*"], False, id="ArnEquals is ArnLike"),
            pytest.param("StringEquals", "aws:SourceAccount", ["*"], True, id="literal star"),
            pytest.param("StringEquals", "aws:SourceArn", ["1"], False, id="another key"),
            pytest.param(
                "StringEqualsIfExists", "aws:SourceAccount", ["1"], False, id="IfExists is no guard"
            ),
            pytest.param(
                "ForAllValues:StringEquals", "aws:SourceAccount", ["1"], False, id="ForAllValues"
            ),
            pytest.param("StringNotEquals", "aws:SourceAccount", ["1"], False, id="negated"),
            pytest.param("Null", "aws:SourceAccount", ["false"], False, id="presence only"),
            pytest.param("StringEquals", "aws:SourceAccount", [], False, id="no values"),
            pytest.param(
                "StringLike",
                "aws:SourceAccount",
                ["123456789012", "*"],
                False,
                id="one value that accepts all opens the clause",
            ),
            pytest.param(
                "ArnLike",
                "aws:SourceAccount",
                [PINNED_ARN, "arn:aws:sns:*:123456789012:*"],
                None,
                id="one value that cannot be judged leaves the clause unjudged",
            ),
            pytest.param(
                "ArnLike",
                "aws:SourceAccount",
                ["arn:aws:sns:*:123456789012:*", "*"],
                False,
                id="what is open for certain decides before what cannot be judged",
            ),
        ],
    )
    def test_restricts(
        self, operator: str, key: str, values: list[str], expected: bool | None
    ) -> None:
        clause = ConditionClause(operator, key, tuple(known(v) for v in values))
        assert clause.restricts("aws:SourceAccount") is expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            pytest.param("123456789012", True, id="an account id"),
            pytest.param("", True, id="empty text is one text"),
            pytest.param(PINNED_ARN, True, id="a wildcard after the account"),
            pytest.param("arn:aws:sns:us-east-1:123456789012:a*:b", True, id="and a colon later"),
            pytest.param("arn:aws:sns:us-east-1:123456789012:topic", True, id="one ARN"),
            pytest.param("arn:aws:s3:::bucket", True, id="one ARN without an account in it"),
            pytest.param("*", False, id="a star"),
            pytest.param("**", False, id="two stars"),
            pytest.param("?*", False, id="a question mark and a star"),
            pytest.param("*?", False, id="a star and a question mark"),
            pytest.param("1234*", False, id="an account id cut short"),
            pytest.param("arn:aws:*:*:*:*", False, id="an ARN of wildcards"),
            pytest.param("arn:aws:sns:*", False, id="no account field after the wildcard"),
            pytest.param("arn:aws:sns:us-east-1:*:topic", False, id="any account"),
            pytest.param("arn:aws:sns:us-east-1:1234*:topic", False, id="an account cut short"),
            pytest.param("arn:aws:sns:us-east-1:?23456789012:topic", False, id="or with a hole"),
            pytest.param("arn:aws:s3:*:*:bucket", False, id="a bucket of any account"),
            pytest.param("arn:aws:s3:::*", False, id="no account and any resource"),
            pytest.param("arn:aws:s3:::my-*", False, id="no account and a family of resources"),
            pytest.param(
                "arn:aws:sns:*:123456789012:*", None, id="a wildcard before a fixed account"
            ),
            pytest.param("arn:aws:sns:?:123456789012:t", None, id="also a question mark"),
            pytest.param("arn:aws:sns:*:123456789012", None, id="also when the account ends it"),
            pytest.param(PolicyValue.of(ACCOUNT_REF), True, id="a reference to an account id"),
            pytest.param(
                PolicyValue.of("arn:aws:sns:", REGION_REF, ":", ACCOUNT_REF, ":*"),
                True,
                id="an ARN put together from pseudo parameters",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:sns:us-east-1:", ACCOUNT_REF, "9:*"),
                True,
                id="a reference beside text in the account field",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:sns:*:", ACCOUNT_REF, ":*"),
                None,
                id="a wildcard before a referenced account",
            ),
            pytest.param(PolicyValue.of(ARN_REF), True, id="a reference to one ARN"),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                None,
                id="an ARN by reference may be one that holds no account",
            ),
            pytest.param(
                PolicyValue.of(Unresolved("Topic.Arn", literal=True), "*"),
                None,
                id="a reference whose colons nobody counted hides where the wildcard stands",
            ),
            pytest.param(
                PolicyValue.of("arn:", Unresolved("X", literal=True), ":x:y:z:w:*"),
                None,
                id="also when enough colons follow it",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:", Unresolved("X", colons=2, literal=True), ":*"),
                None,
                id="a reference that ends where the account begins",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:sns:us-east-1:", Unresolved("X", colons=1, literal=True)),
                True,
                id="a reference across the account field and no wildcard",
            ),
            pytest.param(
                PolicyValue.of(
                    "arn:aws:sns:us-east-1:", Unresolved("X", colons=1, literal=True), "/*"
                ),
                None,
                id="a reference across the account field may start with the colon",
            ),
            pytest.param(
                PolicyValue.of(
                    "arn:aws:sns:us-east-1:1", Unresolved("X", colons=1, literal=True), "/*"
                ),
                True,
                id="unless text stands in the field before it",
            ),
            pytest.param(PolicyValue.unresolved(), None, id="nothing known"),
            pytest.param(PolicyValue.of(TYPED_REF), None, id="a parameter may be a wildcard"),
            pytest.param(
                PolicyValue.of("arn:aws:sns:us-east-1:", TYPED_REF, ":*"),
                None,
                id="a parameter as the account",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:sns:us-east-1:123456789012:", TYPED_REF),
                True,
                id="a parameter after a fixed account",
            ),
        ],
    )
    def test_a_pattern_pins_when_it_fixes_at_least_the_account(
        self, value: PolicyValue | str, expected: bool | None
    ) -> None:
        for operator in ("StringLike", "ArnLike", "ArnEquals", "ForAnyValue:ArnLike"):
            clause = ConditionClause(operator, "aws:SourceArn", (PolicyValue.wrap(value),))
            assert clause.restricts("aws:SourceArn") is expected, operator

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            pytest.param("123456789012", True, id="text"),
            pytest.param("*", True, id="a star is a character here"),
            pytest.param("arn:aws:*:*:*:*", True, id="and so is every one of these"),
            pytest.param(PolicyValue.of(ACCOUNT_REF), True, id="a reference to text"),
            pytest.param(
                PolicyValue.of(TYPED_REF), None, id="a parameter may be a policy variable"
            ),
            pytest.param(PolicyValue.unresolved(), None, id="nothing known"),
            pytest.param(
                PolicyValue.of("1234", Unresolved("${aws:PrincipalAccount}")),
                None,
                id="a policy variable compares with the request, not with a chosen value",
            ),
        ],
    )
    def test_text_pins_under_an_equality_operator(
        self, value: PolicyValue | str, expected: bool | None
    ) -> None:
        for operator in ("StringEquals", "StringEqualsIgnoreCase"):
            clause = ConditionClause(operator, "aws:SourceAccount", (PolicyValue.wrap(value),))
            assert clause.restricts("aws:SourceAccount") is expected, operator

    def test_a_variable_in_a_parsed_condition_is_no_pin(self) -> None:
        condition = {"StringEquals": {"aws:SourceAccount": "${aws:PrincipalAccount}"}}
        (clause,) = only_statement(allow("s3:GetObject", Condition=condition)).conditions
        assert clause.restricts("aws:SourceAccount") is None
        # Under the older rules the same text is text
        (older,) = only_statement(
            allow("s3:GetObject", Condition=condition), version="2008-10-17"
        ).conditions
        assert older.restricts("aws:SourceAccount") is True


class TestPolicyVariables:
    RESOURCE = "arn:aws:s3:::bucket/${aws:username}/*"

    def test_version_2012_turns_a_variable_into_an_unresolved_segment(self) -> None:
        only = parse_policy(document(allow("s3:GetObject", self.RESOURCE))).statements[0]
        assert only.resources == (
            PolicyValue.of("arn:aws:s3:::bucket/", Unresolved("${aws:username}"), "/*"),
        )

    @pytest.mark.parametrize("version", ["2008-10-17", None])
    def test_older_or_absent_version_keeps_the_text(self, version: str | None) -> None:
        only = parse_policy(
            document(allow("s3:GetObject", self.RESOURCE), version=version)
        ).statements[0]
        assert only.resources == (known(self.RESOURCE),)

    @pytest.mark.parametrize(
        ("version", "expanded"),
        [
            pytest.param("2012-10-17", True, id="2012-10-17"),
            pytest.param("2008-10-17", False, id="2008-10-17"),
            pytest.param(None, False, id="a document without Version is a 2008 policy"),
        ],
    )
    def test_a_document_states_its_version_even_by_leaving_it_out(
        self, version: str | None, expanded: bool
    ) -> None:
        # Recorded: variable-username-none-none-as-text is allowed as a 2008 policy is
        parsed = parse_policy(document(allow("s3:GetObject", self.RESOURCE), version=version))
        assert parsed.version == version
        (resource,) = parsed.statements[0].resources or ()
        assert resource.is_known is not expanded

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            pytest.param("a${$}b", PolicyValue.of("a$b"), id="dollar escape is a literal dollar"),
            pytest.param(
                "a${$}{aws:username}",
                PolicyValue.of("a${aws:username}"),
                id="escaped dollar is not rescanned",
            ),
            pytest.param(
                "a${*}b",
                PolicyValue.of("a", Unresolved("${*}"), "b"),
                id="literal star cannot be a pattern character",
            ),
            pytest.param(
                "a${?}b", PolicyValue.of("a", Unresolved("${?}"), "b"), id="literal question mark"
            ),
            pytest.param(
                "x-${aws:PrincipalTag/team, 'none'}",
                PolicyValue.of("x-", Unresolved("${aws:PrincipalTag/team, 'none'}")),
                id="variable with a default",
            ),
            pytest.param(
                "${a}${b}", PolicyValue.of(Unresolved("${a}"), Unresolved("${b}")), id="adjacent"
            ),
            pytest.param("plain$text{}", PolicyValue.of("plain$text{}"), id="no variable"),
        ],
    )
    def test_expansion(self, text: str, expected: PolicyValue) -> None:
        only = parse_policy(document(allow("s3:GetObject", text))).statements[0]
        assert only.resources == (expected,)

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(allow("s3:GetObject", "a${aws:username"), id="in a resource"),
            pytest.param(allow("s3:GetObject", "a${"), id="at the very end"),
            pytest.param(allow("s3:GetObject", "a${x}b${y"), id="after one that is closed"),
            pytest.param(
                allow("s3:GetObject", Condition={"StringLike": {"s3:prefix": "home/${aws:user"}}),
                id="in a condition value",
            ),
            pytest.param(
                allow("s3:GetObject", PolicyValue.of(Unresolved("Bucket.Arn"), "/${aws:username")),
                id="after unresolved text",
            ),
        ],
    )
    def test_a_variable_that_is_never_closed_is_refused_as_aws_refuses_it(self, body: Any) -> None:
        # Recorded: variable-unterminated
        with pytest.raises(PolicyParseError, match="never closed"):
            parse_policy(document(body))
        # Under the older rules the text stands for itself, brace or no brace
        older = only_statement(body, version="2008-10-17")
        assert older.effect is Effect.ALLOW
        # An action holds no variable under either version
        assert only_statement(allow("s3:Get${x")).actions == (known("s3:Get${x"),)

    def test_variables_expand_in_condition_values_but_not_in_actions(self) -> None:
        only = parse_policy(
            document(
                allow(
                    "s3:${x}",
                    Condition={"StringLike": {"s3:prefix": "home/${aws:username}/*"}},
                )
            )
        ).statements[0]
        assert only.actions == (known("s3:${x}"),)
        assert only.conditions[0].values == (
            PolicyValue.of("home/", Unresolved("${aws:username}"), "/*"),
        )

    def test_variables_inside_a_partly_resolved_value_expand_too(self) -> None:
        resource = PolicyValue.of(Unresolved("Bucket.Arn"), "/${aws:username}")
        only = parse_policy(document(allow("s3:GetObject", resource))).statements[0]
        assert only.resources == (
            PolicyValue.of(Unresolved("Bucket.Arn"), "/", Unresolved("${aws:username}")),
        )

    def test_a_variable_left_open_takes_the_known_text_of_every_later_segment(self) -> None:
        # The brace that closes it may be in any of them: "}b/*" is no suffix
        resource = PolicyValue.of("a${aws:", Unresolved("Part"), "}b/*", Unresolved("Q"), "c")
        only = parse_policy(document(allow("s3:GetObject", resource))).statements[0]
        assert only.resources == (
            PolicyValue.of(
                "a",
                Unresolved("${aws:"),
                Unresolved("Part"),
                Unresolved(),
                Unresolved("Q"),
                Unresolved(),
            ),
        )
        older = parse_policy(document(allow("s3:GetObject", resource), version="2008-10-17"))
        assert older.statements[0].resources == (resource,)


class TestSid:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("ReadOnly", "ReadOnly", id="string"),
            pytest.param(None, None, id="null"),
            pytest.param(known("S"), "S", id="known value"),
            pytest.param(PolicyValue.unresolved(), None, id="unresolved value"),
        ],
    )
    def test_accepted(self, raw: Any, expected: str | None) -> None:
        assert only_statement(allow("s3:*", Sid=raw)).sid == expected

    # An integer, as YAML reads an unquoted number, is refused as IAM refuses it
    # (recorded: nowhere-malformed-sid-number)
    @pytest.mark.parametrize("raw", [True, 1, 1.5, ["a"], {"a": 1}])
    def test_rejected(self, raw: Any) -> None:
        with pytest.raises(PolicyParseError, match="Sid"):
            parse_policy(document(allow("s3:*", Sid=raw)))


MALFORMED = [
    pytest.param("{not json", "not valid JSON", id="text that is not JSON"),
    pytest.param("", "not valid JSON", id="empty text"),
    pytest.param('"just a string"', "expected a document", id="JSON string scalar"),
    pytest.param("42", "expected a document", id="JSON number"),
    pytest.param("null", "expected a document", id="JSON null"),
    pytest.param(None, "expected a document", id="None"),
    pytest.param(42, "expected a document", id="number"),
    pytest.param(b"{}", "expected a document", id="bytes"),
    pytest.param(PolicyValue.unresolved("Doc"), "unresolved", id="unresolved document"),
    pytest.param(
        '{"Statement": [], "Statement": []}', "more than once", id="duplicate key in JSON text"
    ),
    pytest.param("[" * 100_000, "not valid JSON", id="JSON nested past the recursion limit"),
    pytest.param("1" * 5_000, "not valid JSON", id="JSON integer past the digit limit"),
    pytest.param({}, "no Statement element", id="empty mapping"),
    pytest.param({"Version": "2012-10-17"}, "no Statement element", id="no Statement"),
    pytest.param({"Statement": [ANY], "Extra": 1}, "IAM grammar", id="unknown document element"),
    pytest.param({"statement": [ANY]}, "no Statement element", id="lower-case Statement"),
    pytest.param({"Statement": []}, "needs a statement", id="no statements"),
    pytest.param(ANY, "without a document", id="a statement without a document"),
    pytest.param([ANY], "without a document", id="statements without a document"),
    pytest.param(json.dumps([ANY]), "without a document", id="statements as JSON text"),
    pytest.param({"Statement": "x"}, "expected a statement or a list", id="Statement is text"),
    pytest.param({"Statement": None}, "expected a statement or a list", id="Statement is null"),
    pytest.param(
        {"Statement": PolicyValue.unresolved()}, "expected a statement", id="unresolved Statement"
    ),
    pytest.param({"Statement": ["x"]}, "expected a mapping", id="statement is text"),
    pytest.param(
        {"Statement": [PolicyValue.unresolved()]}, "expected a mapping", id="unresolved statement"
    ),
    pytest.param({"Statement": [None]}, "expected a mapping", id="statement is null"),
    pytest.param(
        {"Statement": [{"Action": "s3:*", "Resource": "*"}]}, "Allow or Deny", id="no Effect"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Extra=1)]}, "IAM grammar", id="unknown statement element"
    ),
    pytest.param(
        {"Statement": [{"effect": "Allow", "action": "s3:*"}]},
        "IAM grammar",
        id="lower-case element names",
    ),
    pytest.param(
        {"Statement": [{1: 2, "Effect": "Allow"}]}, "IAM grammar", id="element name is a number"
    ),
    pytest.param(
        {"Statement": [{"Effect": "Permit", "Action": "s3:*"}]}, "Allow or Deny", id="Effect"
    ),
    pytest.param(
        {"Statement": [{"Effect": None, "Action": "s3:*"}]}, "Allow or Deny", id="Effect null"
    ),
    pytest.param(
        {"Statement": [{"Effect": ["Allow"], "Action": "s3:*"}]}, "Allow or Deny", id="Effect list"
    ),
    pytest.param(
        {"Statement": [{"Effect": PolicyValue.unresolved(), "Action": "s3:*"}]},
        "unresolved",
        id="Effect unknown",
    ),
    pytest.param(
        {"Statement": [{"Effect": "Allow"}]}, "neither Action nor NotAction", id="no Action"
    ),
    pytest.param(
        {"Statement": [{"Effect": "Allow", "Action": "a:b", "NotAction": "c:d"}]},
        "both",
        id="both Action forms",
    ),
    pytest.param({"Statement": [allow("s3:*", NotResource="*")]}, "both", id="both Resource forms"),
    pytest.param(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "a:b", "Principal": "*", "NotPrincipal": "*"}
            ]
        },
        "both",
        id="both Principal forms",
    ),
    pytest.param({"Statement": [allow([])]}, "empty list", id="empty Action list"),
    pytest.param({"Statement": [allow("s3:*", [])]}, "empty list", id="empty Resource list"),
    pytest.param({"Statement": [allow(None)]}, "expected a string", id="Action is null"),
    pytest.param(
        {"Statement": [allow(["s3:*", 1])]}, "expected a string", id="Action holds a number"
    ),
    pytest.param(
        {"Statement": [allow([["s3:*"]])]}, "expected a string", id="Action holds a nested list"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", {"Ref": "X"})]},
        "expected a string",
        id="Resource is a mapping",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal="arn:aws:iam::123456789012:root")]},
        'other than "\\*"',
        id="Principal is a bare ARN",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={})]}, "empty mapping", id="Principal is empty"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal=[])]}, "expected", id="Principal is a list"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={"Aws": "*"})]},
        "unknown principal type",
        id="type case",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={1: "*"})]},
        "unknown principal type",
        id="type is a number",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={"AWS": True})]},
        "account id",
        id="Principal is a Boolean",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={"AWS": []})]},
        "empty list",
        id="Principal list is empty",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", None, Principal={"AWS": 2**200})]},
        "too large",
        id="Principal is a huge int",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"stringequals": {"k": "v"}})]},
        "condition operator",
        id="operator in lower case",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"STRINGEQUALS": {"k": "v"}})]},
        "condition operator",
        id="operator in upper case",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"foranyvalue:StringEquals": {"k": "v"}})]},
        "condition operator",
        id="set qualifier in lower case",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"StringEqualsIfexists": {"k": "v"}})]},
        "condition operator",
        id="IfExists in another case",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"StringMatches": {"k": "v"}})]},
        "condition operator",
        id="operator that does not exist",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"IfExists": {"k": "v"}})]},
        "condition operator",
        id="a suffix without an operator",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"ForAllValues:": {"k": "v"}})]},
        "condition operator",
        id="a qualifier without an operator",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"StringEquals ": {"k": "v"}})]},
        "condition operator",
        id="operator with a space after it",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition="x")]}, "expected a mapping", id="Condition is text"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition=[])]}, "expected a mapping", id="Condition is a list"
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={1: {}})]},
        "operator that is not a string",
        id="operator type",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"Bool": "x"})]},
        "expected a mapping",
        id="operator body is text",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"Bool": {1: "x"}})]},
        "key that is not a string",
        id="key type",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"Bool": {"k": {"a": 1}}})]},
        "expected a scalar",
        id="value type",
    ),
    pytest.param(
        {"Statement": [allow("s3:*", Condition={"Bool": {"k": None}})]},
        "expected a scalar",
        id="value is null",
    ),
]


class TestMalformedInput:
    @pytest.mark.parametrize(("raw", "message"), MALFORMED)
    def test_parse_raises_its_own_error(self, raw: Any, message: str) -> None:
        with pytest.raises(PolicyParseError, match=message):
            parse_policy(raw)

    @pytest.mark.parametrize(("raw", "message"), MALFORMED)
    def test_load_returns_an_opaque_policy(self, raw: Any, message: str) -> None:
        loaded = load_policy(raw, source="role/inline")
        assert isinstance(loaded, OpaquePolicy)
        assert loaded.source == "role/inline"
        assert loaded.reason

    def test_error_is_a_threatcode_error(self) -> None:
        assert issubclass(PolicyParseError, ThreatCodeError)
        assert issubclass(PolicyLimitError, PolicyParseError)

    def test_what_aws_refuses_is_unreadable_and_never_empty(self) -> None:
        for refused in ("{not json", {"Statement": []}, ANY, [ANY]):
            loaded = load_policy(refused)
            assert isinstance(loaded, OpaquePolicy), refused
            # What it holds is not known: it may allow, and it may deny
            assert not loaded.allow_only

    def test_load_returns_the_policy_when_it_parses(self) -> None:
        body = document(allow("s3:*"))
        assert load_policy(body, source="x") == parse_policy(body, source="x")


class TestLimits:
    def test_statement_count_is_capped(self) -> None:
        at_cap = [allow("s3:GetObject")] * MAX_STATEMENTS
        assert len(parse_policy({"Statement": at_cap}).statements) == MAX_STATEMENTS
        with pytest.raises(PolicyLimitError, match="statements"):
            parse_policy({"Statement": [*at_cap, deny("s3:GetObject")]})

    def test_a_million_statements_fail_fast(self) -> None:
        with pytest.raises(PolicyLimitError, match="statements"):
            parse_policy({"Statement": [allow("s3:GetObject")] * 1_000_000})

    @pytest.mark.parametrize(
        "build",
        [
            pytest.param(lambda v: allow(v), id="action"),
            pytest.param(lambda v: allow("s3:*", v), id="resource"),
            pytest.param(lambda v: allow("s3:*", None, Principal={"AWS": v}), id="principal"),
            pytest.param(
                lambda v: allow("s3:*", Condition={"StringLike": {"k": v}}), id="condition"
            ),
            pytest.param(
                lambda v: allow("s3:*", None, Principal=PolicyValue.of(v, Unresolved())),
                id="unresolved principal element",
            ),
        ],
    )
    def test_value_length_is_capped(self, build: Any) -> None:
        parse_policy(document(build("a" * (MAX_PATTERN_LENGTH - 1))))
        with pytest.raises(PolicyLimitError, match="cap"):
            parse_policy(document(build("a" * (MAX_PATTERN_LENGTH + 1))))

    def test_unresolved_segments_count_toward_the_length_cap(self) -> None:
        flood = PolicyValue(tuple(Unresolved(str(n)) for n in range(MAX_PATTERN_LENGTH + 1)))
        with pytest.raises(PolicyLimitError, match="cap"):
            parse_policy(document(allow("s3:*", flood)))

    def test_total_values_are_capped(self) -> None:
        half = ["s3:GetObject"] * (MAX_VALUES // 2)
        parse_policy(document(allow(half, half[:-1])))
        with pytest.raises(PolicyLimitError, match="values"):
            parse_policy(document(allow(half, [*half, "x"])))

    def test_text_size_is_capped(self) -> None:
        with pytest.raises(PolicyLimitError, match="characters"):
            parse_policy(" " * (MAX_DOCUMENT_CHARS + 1))

    def test_limit_errors_are_parse_errors_so_load_goes_opaque(self) -> None:
        loaded = load_policy(document(allow("a" * (MAX_PATTERN_LENGTH + 1))))
        assert isinstance(loaded, OpaquePolicy)
        assert "cap" in loaded.reason
        # What could not be read may hold a Deny; only a caller can know otherwise
        assert not loaded.allow_only
        assert OpaquePolicy(reason="not vendored", allow_only=True) != OpaquePolicy("not vendored")

    @pytest.mark.parametrize(
        "over",
        [
            pytest.param({"Statement": [allow("s3:*")] * (MAX_STATEMENTS + 1)}, id="statements"),
            pytest.param(document(allow(["s3:*"] * (MAX_VALUES + 1))), id="values"),
            pytest.param(document(allow("a" * (MAX_PATTERN_LENGTH + 1))), id="one value"),
            pytest.param(" " * (MAX_DOCUMENT_CHARS + 1), id="text"),
        ],
    )
    def test_a_policy_over_a_cap_says_that_a_limit_is_why_it_is_unreadable(self, over: Any) -> None:
        loaded = load_policy(over)

        assert isinstance(loaded, OpaquePolicy)
        assert loaded.over_limit

    def test_a_policy_aws_refuses_is_not_over_a_limit(self) -> None:
        for refused in ("{not json", {"Statement": []}, document(allow("s3:*", Foo=1))):
            loaded = load_policy(refused)

            assert isinstance(loaded, OpaquePolicy), refused
            assert not loaded.over_limit, refused
        assert not OpaquePolicy("not vendored").over_limit


STAR = known("*")
GET_OBJECT = known("s3:GetObject")
ANYONE = Principal(PrincipalKind.AWS, STAR)


class TestStatementsBuiltByHand:
    """A statement AWS refuses cannot be built: the parser's check is the dataclass's own."""

    def test_not_action_without_an_action_is_no_statement(self) -> None:
        # Read as "every action but none", it made every request definite
        with pytest.raises(PolicyParseError, match="neither Action nor NotAction"):
            Statement(effect=Effect.ALLOW, actions=(), not_action=True, resources=(STAR,))

    @pytest.mark.parametrize(
        ("fields", "says", "body"),
        [
            pytest.param(
                {"actions": ()},
                "neither Action nor NotAction",
                {"Effect": "Allow", "Action": [], "Resource": "*"},
                id="no action",
            ),
            pytest.param(
                {"actions": (), "not_action": True},
                "neither Action nor NotAction",
                {"Effect": "Allow", "NotAction": [], "Resource": "*"},
                id="NotAction of nothing",
            ),
            pytest.param(
                {"resources": ()},
                "empty Resource or NotResource",
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": []},
                id="no resource in the element",
            ),
            pytest.param(
                {"resources": (), "not_resource": True},
                "empty Resource or NotResource",
                {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": []},
                id="NotResource of nothing, which would read as every resource",
            ),
            pytest.param(
                {"resources": None, "principals": ()},
                "empty Principal or NotPrincipal",
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {}},
                id="no principal in the element",
            ),
            pytest.param(
                {"resources": None, "principals": (), "not_principal": True},
                "empty Principal or NotPrincipal",
                {"Effect": "Deny", "Action": "sts:AssumeRole", "NotPrincipal": {"AWS": []}},
                id="NotPrincipal of nobody, which would read as everybody",
            ),
        ],
    )
    def test_what_the_parser_refuses_cannot_be_built_either(
        self, fields: dict[str, Any], says: str, body: dict[str, Any]
    ) -> None:
        with pytest.raises(PolicyParseError):
            parse_policy(document(body))
        made: dict[str, Any] = {"effect": Effect.ALLOW, "actions": (GET_OBJECT,)}
        made["resources"] = (STAR,)
        made.update(fields)
        with pytest.raises(PolicyParseError, match=says):
            Statement(**made)

    @pytest.mark.parametrize(
        ("fields", "says"),
        [
            pytest.param({"not_resource": True}, "marked NotResource", id="NotResource"),
            pytest.param({"not_principal": True}, "marked NotPrincipal", id="NotPrincipal"),
        ],
    )
    def test_the_not_form_of_an_element_that_is_absent_is_refused(
        self, fields: dict[str, Any], says: str
    ) -> None:
        # The parser sets these flags from the element it read; nothing else may
        with pytest.raises(PolicyParseError, match=says):
            Statement(effect=Effect.DENY, actions=(GET_OBJECT,), **fields)

    @pytest.mark.parametrize(
        "place",
        ["actions", "resources", "principals", "conditions"],
    )
    def test_a_value_over_the_size_cap_is_refused_wherever_it_stands(self, place: str) -> None:
        long = known("a" * (MAX_PATTERN_LENGTH + 1))
        fine = known("a" * MAX_PATTERN_LENGTH)

        def build(value: PolicyValue) -> Statement:
            fields: dict[str, Any] = {
                "actions": (value,) if place == "actions" else (GET_OBJECT,),
                "resources": (value,) if place == "resources" else (STAR,),
            }
            if place == "principals":
                fields["principals"] = (Principal(PrincipalKind.AWS, value),)
            if place == "conditions":
                fields["conditions"] = (ConditionClause("StringEquals", "aws:k", (value,)),)
            return Statement(effect=Effect.ALLOW, **fields)

        assert build(fine).effect is Effect.ALLOW
        with pytest.raises(PolicyLimitError, match="cap"):
            build(long)

    def test_a_copy_with_other_values_is_checked_too(self) -> None:
        made = Statement(effect=Effect.ALLOW, actions=(GET_OBJECT,), resources=(STAR,))
        with pytest.raises(PolicyParseError, match="neither Action nor NotAction"):
            dataclasses.replace(made, actions=())

    def test_the_shapes_the_parser_builds_can_be_built(self) -> None:
        identity = Statement(effect=Effect.ALLOW, actions=(GET_OBJECT,), resources=(STAR,))
        assert identity == only_statement(allow("s3:GetObject", "*"))
        trusting = Statement(effect=Effect.ALLOW, actions=(GET_OBJECT,), principals=(ANYONE,))
        assert trusting == only_statement(allow("s3:GetObject", None, Principal="*"))
        excluding = Statement(
            effect=Effect.DENY,
            actions=(GET_OBJECT,),
            not_action=True,
            resources=(STAR,),
            not_resource=True,
            principals=(ANYONE,),
            not_principal=True,
        )
        body = {"Effect": "Deny", "NotAction": "s3:GetObject", "NotResource": "*"}
        assert excluding == only_statement({**body, "NotPrincipal": "*"})
        # A condition without a value is one the parser accepts
        clause = ConditionClause("StringEquals", "k", ())
        assert Statement(
            effect=Effect.ALLOW, actions=(GET_OBJECT,), resources=(STAR,), conditions=(clause,)
        ).conditions == (clause,)

    def test_known_text_of_a_statement_made_by_hand_stands_for_itself(self) -> None:
        # Only parse_policy knows the Version, so only it reads a policy variable
        text = "arn:aws:s3:::b/${aws:username}"
        parsed = only_statement(allow("s3:GetObject", text))
        assert parsed.resources == (
            PolicyValue.of("arn:aws:s3:::b/", Unresolved("${aws:username}")),
        )
        made = Statement(effect=Effect.ALLOW, actions=(GET_OBJECT,), resources=(known(text),))
        assert made.resources == (known(text),)


# -- Values of the wrong type ------------------------------------------------------------------
#
# Every element of a document and of a statement, with each wrong type a JSON or YAML
# document can hold there: whether the parser refuses the document (as unreadable),
# and what says so. "recorded: ID" is a case of tests/fixtures/iam_oracle that AWS
# refused or took. "not recorded" is the parser's choice with nothing recorded behind
# it; those rows are where a recording could still say otherwise.

_GRANT: dict[str, Any] = {
    "Effect": "Allow",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::b/*",
}
_WRONG: dict[str, Any] = {
    "number": 7,
    "float": 1.5,
    "boolean": True,
    "null": None,
    "list": ["x"],
    "empty list": [],
    "mapping": {"a": "b"},
    "empty mapping": {},
}


def _in_document(element: str, value: Any) -> dict[str, Any]:
    document: dict[str, Any] = {"Version": "2012-10-17", "Statement": [_GRANT]}
    document[element] = value
    return document


def _in_statement(element: str, value: Any) -> dict[str, Any]:
    statement = dict(_GRANT)
    if element in ("NotAction", "NotResource"):
        statement.pop(element[3:])
    if element == "Principal AWS":
        statement["Principal"] = {"AWS": value}
    elif element.startswith("Condition "):
        where = element.removeprefix("Condition ")
        statement["Condition"] = {
            "operator": {"StringEquals": value},
            "key": {"StringEquals": {"aws:SourceAccount": value}},
            "member": {"StringEquals": {"aws:SourceAccount": [value]}},
        }[where]
    else:
        statement[element] = value
    return {"Version": "2012-10-17", "Statement": [statement]}


_R, _OK = True, False
# element -> (wrong type -> (refused, evidence))
WRONG_TYPES: dict[str, dict[str, tuple[bool, str]]] = {
    "Version": {
        "number": (_R, "recorded: malformed-version-number"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "not recorded"),
        "null": (_OK, "not recorded; read as no Version"),
        "list": (_R, "not recorded"),
        "empty list": (_R, "not recorded"),
        "mapping": (_R, "not recorded"),
        "empty mapping": (_R, "not recorded"),
    },
    "Id": {kind: (_OK, "not recorded; Id is not read") for kind in _WRONG},
    "Statement": {
        "number": (_R, "not recorded"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "not recorded"),
        "null": (_R, "recorded: malformed-null-statement"),
        "list": (_R, "recorded: malformed-statement-string, a string as a statement"),
        "empty list": (_R, "recorded: malformed-empty-statement-list"),
        "mapping": (_R, "not recorded; a statement without Effect"),
        "empty mapping": (_R, "not recorded"),
    },
    "Sid": {
        "number": (_R, "recorded: nowhere-malformed-sid-number"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "recorded: nowhere-malformed-sid-boolean"),
        "null": (_OK, "not recorded; read as no Sid"),
        "list": (_R, "not recorded"),
        "empty list": (_R, "not recorded"),
        "mapping": (_R, "not recorded"),
        "empty mapping": (_R, "not recorded"),
    },
    "Effect": {
        **{kind: (_R, "not recorded") for kind in _WRONG},
        "null": (_R, "recorded: malformed-effect-null"),
    },
    **{
        element: {kind: (_R, "not recorded") for kind in _WRONG}
        for element in ("Principal", "NotPrincipal")
    },
    **{
        element: {
            "number": (
                _R,
                "recorded: malformed-action-number"
                if "Action" in element
                else "recorded: nowhere-malformed-resource-number",
            ),
            "float": (_R, "not recorded"),
            "boolean": (
                _R,
                "recorded: nowhere-malformed-not-resource-boolean"
                if element == "NotResource"
                else "not recorded",
            ),
            "null": (_R, "not recorded"),
            "list": (_OK, "a list of strings is what the element takes"),
            "empty list": (
                _R,
                "recorded: malformed-action-empty-list"
                if "Action" in element
                else "recorded: malformed-resource-empty-list",
            ),
            "mapping": (_R, "recorded: malformed-resource-object"),
            "empty mapping": (_R, "not recorded"),
        }
        for element in ("Action", "NotAction", "Resource", "NotResource")
    },
    "Condition": {
        "number": (_R, "not recorded"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "not recorded"),
        "null": (_OK, "not recorded; read as no Condition"),
        "list": (_R, "recorded: malformed-condition-list"),
        "empty list": (_R, "not recorded"),
        "mapping": (_R, "recorded: malformed-condition-unknown-operator, a name AWS has not"),
        "empty mapping": (_OK, "recorded: nowhere-empty-condition-identity, taken by AWS"),
    },
    "Condition operator": {
        "number": (_R, "recorded: nowhere-malformed-condition-operator-number"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "not recorded"),
        "null": (_R, "not recorded"),
        "list": (_R, "not recorded"),
        "empty list": (_R, "not recorded"),
        "mapping": (_OK, "a key and its values"),
        "empty mapping": (_OK, "not recorded; an operator with no key"),
    },
    "Condition key": {
        "number": (_OK, "a condition value may be a number"),
        "float": (_OK, "a condition value may be a number"),
        "boolean": (_OK, "a condition value may be a boolean"),
        "null": (_R, "not recorded"),
        "list": (_OK, "a list of values"),
        "empty list": (_OK, "not recorded; a key with no value"),
        "mapping": (_R, "not recorded"),
        "empty mapping": (_R, "not recorded"),
    },
    "Condition member": {
        "number": (_OK, "a condition value may be a number"),
        "float": (_OK, "a condition value may be a number"),
        "boolean": (_OK, "a condition value may be a boolean"),
        "null": (_R, "not recorded"),
        "list": (_R, "not recorded"),
        "empty list": (_R, "not recorded"),
        "mapping": (_R, "not recorded"),
        "empty mapping": (_R, "not recorded"),
    },
    "Principal AWS": {
        "number": (_OK, "not recorded; an account id written as a number"),
        "float": (_R, "not recorded"),
        "boolean": (_R, "not recorded"),
        "null": (_R, "not recorded"),
        "list": (_OK, "a list of principals"),
        "empty list": (_R, "not recorded"),
        "mapping": (_R, "not recorded"),
        "empty mapping": (_R, "not recorded"),
    },
}
_DOCUMENT_ELEMENTS = ("Version", "Id", "Statement")


@pytest.mark.parametrize(
    ("element", "kind"),
    [(element, kind) for element, kinds in WRONG_TYPES.items() for kind in kinds],
)
def test_a_value_of_a_wrong_type_is_refused_as_the_table_says(element: str, kind: str) -> None:
    refused, evidence = WRONG_TYPES[element][kind]
    assert evidence
    build = _in_document if element in _DOCUMENT_ELEMENTS else _in_statement
    loaded = load_policy(json.dumps(build(element, _WRONG[kind])))
    assert isinstance(loaded, OpaquePolicy) is refused, (element, kind, evidence)


def test_the_table_has_every_element_and_every_wrong_type() -> None:
    elements = {
        *_DOCUMENT_ELEMENTS,
        "Sid",
        "Effect",
        "Principal",
        "NotPrincipal",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Condition",
        "Condition operator",
        "Condition key",
        "Condition member",
        "Principal AWS",
    }
    assert set(WRONG_TYPES) == elements
    for kinds in WRONG_TYPES.values():
        assert set(kinds) == set(_WRONG)

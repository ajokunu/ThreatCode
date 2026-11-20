"""Tests for IAM policy parsing and the policy value types."""

from __future__ import annotations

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
    Unresolved,
    load_policy,
    parse_policy,
)


def known(text: str) -> PolicyValue:
    return PolicyValue.known(text)


def texts(values: tuple[PolicyValue, ...] | None) -> list[str]:
    return [str(value) for value in values or ()]


class TestPolicyValue:
    def test_known_text(self) -> None:
        value = known("s3:GetObject")
        assert value.text == "s3:GetObject"
        assert value.is_known and not value.is_unresolved
        assert value.size == 12

    def test_unresolved_has_no_text(self) -> None:
        value = PolicyValue.unresolved("Bucket.Arn")
        assert value.text is None
        assert value.is_unresolved and not value.is_known
        assert value.size == 1

    def test_mixed_value_is_neither_known_nor_wholly_unresolved(self) -> None:
        value = PolicyValue.of("arn:aws:s3:::", Unresolved("Bucket"), "/*")
        assert value.text is None
        assert not value.is_known and not value.is_unresolved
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
        assert not PolicyValue().is_unresolved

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
            pytest.param(lambda s: {"Statement": s}, id="mapping with one statement"),
            pytest.param(lambda s: s, id="bare statement"),
            pytest.param(lambda s: [s], id="list of statements"),
            pytest.param(lambda s: (s,), id="tuple of statements"),
            pytest.param(lambda s: json.dumps([s]), id="JSON list of statements"),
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

    def test_action_as_string_equals_action_as_list(self) -> None:
        one = parse_policy(allow("s3:GetObject"))
        many = parse_policy(allow(["s3:GetObject"]))
        assert one == many

    def test_source_and_id_are_kept_or_ignored(self) -> None:
        parsed = parse_policy({"Id": "anything", "Statement": []}, source="role/inline")
        assert parsed == Policy(statements=(), version=None, source="role/inline")

    def test_not_forms_set_their_flags(self) -> None:
        parsed = parse_policy(
            {
                "Effect": "Deny",
                "NotAction": ["iam:*", "sts:*"],
                "NotResource": "arn:aws:s3:::bucket/*",
                "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"},
            }
        )
        only = parsed.statements[0]
        assert only.effect is Effect.DENY
        assert (only.not_action, only.not_resource, only.not_principal) == (True, True, True)
        assert texts(only.actions) == ["iam:*", "sts:*"]

    def test_absent_resource_and_principal_are_none(self) -> None:
        only = parse_policy({"Effect": "Allow", "Action": "sts:AssumeRole"}).statements[0]
        assert only.resources is None and only.principals is None
        assert (only.not_resource, only.not_principal) == (False, False)

    def test_unresolved_values_are_accepted_where_strings_are(self) -> None:
        action = PolicyValue.unresolved("ActionsParam")
        resource = PolicyValue.of(Unresolved("Bucket.Arn"), "/*")
        only = parse_policy(allow(action, [resource, "arn:aws:s3:::other"])).statements[0]
        assert only.actions == (action,)
        assert only.resources == (resource, known("arn:aws:s3:::other"))

    def test_known_policy_value_can_stand_for_effect_and_principal(self) -> None:
        only = parse_policy(
            {"Effect": known("Allow"), "Action": "sts:AssumeRole", "Principal": known("*")}
        ).statements[0]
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
        assert parse_policy({"Version": raw, "Statement": []}).version == expected

    def test_absent_version_is_none(self) -> None:
        assert parse_policy({"Statement": []}).version is None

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
            parse_policy({"Version": raw, "Statement": []})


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
        only = parse_policy(
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": raw}
        ).statements[0]
        assert [(p.kind, p.value.text) for p in only.principals or ()] == expected

    def test_wildcard_principal_is_anyone(self) -> None:
        assert Principal(PrincipalKind.AWS, known("*")).is_anyone
        assert not Principal(PrincipalKind.SERVICE, known("*")).is_anyone
        assert not Principal(PrincipalKind.AWS, known("123456789012")).is_anyone

    def test_unresolved_principal_element(self) -> None:
        value = PolicyValue.unresolved("PrincipalParam")
        only = parse_policy(
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": value}
        ).statements[0]
        assert only.principals == (Principal(PrincipalKind.UNRESOLVED, value),)

    def test_unresolved_principal_entry_keeps_its_type(self) -> None:
        value = PolicyValue.unresolved("Role.Arn")
        only = parse_policy(
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": [value]}}
        ).statements[0]
        assert only.principals == (Principal(PrincipalKind.AWS, value),)


class TestConditions:
    def test_clauses_keep_operator_key_and_values(self) -> None:
        only = parse_policy(
            allow(
                "s3:GetObject",
                Condition={
                    "StringEquals": {"aws:SourceAccount": "123456789012"},
                    "ArnLike": {"aws:SourceArn": ["arn:aws:a:*", "arn:aws:b:*"]},
                },
            )
        ).statements[0]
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
        only = parse_policy(allow("s3:*", Condition={"StringEquals": {"k": raw}})).statements[0]
        assert only.conditions[0].values == (known(expected),)

    def test_empty_condition_block_is_no_condition(self) -> None:
        assert parse_policy(allow("s3:*", Condition={})).statements[0].unconditional
        assert parse_policy(allow("s3:*", Condition=None)).statements[0].unconditional
        assert parse_policy(allow("s3:*", Condition={"Bool": {}})).statements[0].unconditional

    def test_empty_value_list_is_still_a_condition(self) -> None:
        only = parse_policy(allow("s3:*", Condition={"StringEquals": {"k": []}})).statements[0]
        assert only.conditions == (ConditionClause("StringEquals", "k", ()),)
        assert not only.unconditional

    def test_unresolved_block_is_flagged(self) -> None:
        only = parse_policy(allow("s3:*", Condition=PolicyValue.unresolved("C"))).statements[0]
        assert only.conditions == () and only.condition_unresolved
        assert not only.unconditional

    def test_unresolved_operator_body_is_flagged_and_the_rest_kept(self) -> None:
        only = parse_policy(
            allow(
                "s3:*",
                Condition={"StringEquals": PolicyValue.unresolved("C"), "Bool": {"k": "true"}},
            )
        ).statements[0]
        assert only.condition_unresolved
        assert only.conditions == (ConditionClause("Bool", "k", (known("true"),)),)

    def test_unresolved_value_is_kept(self) -> None:
        value = PolicyValue.unresolved("AWS::AccountId")
        only = parse_policy(
            allow("s3:*", Condition={"StringEquals": {"aws:SourceAccount": value}})
        ).statements[0]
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
            pytest.param("ArnLike", "aws:SourceAccount", ["arn:aws:x:*"], True, id="pattern pins"),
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
        ],
    )
    def test_restricts(self, operator: str, key: str, values: list[str], expected: bool) -> None:
        clause = ConditionClause(operator, key, tuple(known(v) for v in values))
        assert clause.restricts("aws:SourceAccount") is expected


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
        "bare",
        [
            pytest.param(lambda statement: statement, id="one statement"),
            pytest.param(lambda statement: [statement], id="a list of statements"),
            pytest.param(lambda statement: json.dumps([statement]), id="a list as JSON text"),
        ],
    )
    def test_statements_without_a_document_have_no_version_so_a_variable_is_read_both_ways(
        self, bare: Any
    ) -> None:
        parsed = parse_policy(bare(allow("s3:GetObject", self.RESOURCE)))
        assert parsed.version is None and not parsed.version_known
        # Unresolved text stands for the literal text as well as for any value
        assert parsed.statements[0].resources == (
            PolicyValue.of("arn:aws:s3:::bucket/", Unresolved("${aws:username}"), "/*"),
        )

    def test_without_a_version_the_dollar_escape_is_not_known_to_be_a_dollar(self) -> None:
        only = parse_policy(allow("s3:GetObject", "a${$}b")).statements[0]
        assert only.resources == (PolicyValue.of("a", Unresolved("${$}"), "b"),)
        condition = {"StringLike": {"s3:prefix": "home/${aws:username}/${$}"}}
        guarded = parse_policy([allow("s3:ListBucket", Condition=condition)]).statements[0]
        assert guarded.conditions[0].values == (
            PolicyValue.of("home/", Unresolved("${aws:username}"), "/", Unresolved("${$}")),
        )
        assert guarded.actions == (known("s3:ListBucket"),)

    @pytest.mark.parametrize(
        ("version", "known_version", "expanded"),
        [
            pytest.param("2012-10-17", True, True, id="2012-10-17"),
            pytest.param("2008-10-17", True, False, id="2008-10-17"),
            pytest.param(None, True, False, id="a document without Version is a 2008 policy"),
        ],
    )
    def test_a_document_states_its_version_even_by_leaving_it_out(
        self, version: str | None, known_version: bool, expanded: bool
    ) -> None:
        parsed = parse_policy(document(allow("s3:GetObject", self.RESOURCE), version=version))
        assert (parsed.version, parsed.version_known) == (version, known_version)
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
                "a${aws:username",
                PolicyValue.of("a", Unresolved("${aws:username")),
                id="unterminated variable",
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
            pytest.param(1, "1", id="integer from YAML"),
            pytest.param(None, None, id="null"),
            pytest.param(known("S"), "S", id="known value"),
            pytest.param(PolicyValue.unresolved(), None, id="unresolved value"),
        ],
    )
    def test_accepted(self, raw: Any, expected: str | None) -> None:
        assert parse_policy(allow("s3:*", Sid=raw)).statements[0].sid == expected

    @pytest.mark.parametrize("raw", [True, 1.5, ["a"], {"a": 1}])
    def test_rejected(self, raw: Any) -> None:
        with pytest.raises(PolicyParseError, match="Sid"):
            parse_policy(allow("s3:*", Sid=raw))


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
    pytest.param({}, "neither a policy document", id="empty mapping"),
    pytest.param({"Version": "2012-10-17"}, "neither a policy document", id="no Statement"),
    pytest.param({"Statement": [], "Extra": 1}, "IAM grammar", id="unknown document element"),
    pytest.param({"statement": []}, "neither a policy document", id="lower-case Statement"),
    pytest.param({"Statement": "x"}, "expected a statement or a list", id="Statement is text"),
    pytest.param({"Statement": None}, "expected a statement or a list", id="Statement is null"),
    pytest.param(
        {"Statement": PolicyValue.unresolved()}, "expected a statement", id="unresolved Statement"
    ),
    pytest.param(["x"], "expected a mapping", id="statement is text"),
    pytest.param([PolicyValue.unresolved()], "expected a mapping", id="unresolved statement"),
    pytest.param([None], "expected a mapping", id="statement is null"),
    pytest.param([{"Action": "s3:*", "Resource": "*"}], "Allow or Deny", id="no Effect"),
    pytest.param([allow("s3:*", Extra=1)], "IAM grammar", id="unknown statement element"),
    pytest.param(
        [{"effect": "Allow", "action": "s3:*"}], "IAM grammar", id="lower-case element names"
    ),
    pytest.param([{1: 2, "Effect": "Allow"}], "IAM grammar", id="element name is a number"),
    pytest.param([{"Effect": "allow", "Action": "s3:*"}], "Allow or Deny", id="Effect case"),
    pytest.param([{"Effect": ["Allow"], "Action": "s3:*"}], "Allow or Deny", id="Effect list"),
    pytest.param(
        [{"Effect": PolicyValue.unresolved(), "Action": "s3:*"}], "unresolved", id="Effect unknown"
    ),
    pytest.param([{"Effect": "Allow"}], "neither Action nor NotAction", id="no Action"),
    pytest.param(
        [{"Effect": "Allow", "Action": "a:b", "NotAction": "c:d"}], "both", id="both Action forms"
    ),
    pytest.param([allow("s3:*", NotResource="*")], "both", id="both Resource forms"),
    pytest.param(
        [{"Effect": "Allow", "Action": "a:b", "Principal": "*", "NotPrincipal": "*"}],
        "both",
        id="both Principal forms",
    ),
    pytest.param([allow([])], "empty list", id="empty Action list"),
    pytest.param([allow("s3:*", [])], "empty list", id="empty Resource list"),
    pytest.param([allow(None)], "expected a string", id="Action is null"),
    pytest.param([allow(["s3:*", 1])], "expected a string", id="Action holds a number"),
    pytest.param([allow([["s3:*"]])], "expected a string", id="Action holds a nested list"),
    pytest.param([allow("s3:*", {"Ref": "X"})], "expected a string", id="Resource is a mapping"),
    pytest.param(
        [allow("s3:*", None, Principal="arn:aws:iam::123456789012:root")],
        'other than "\\*"',
        id="Principal is a bare ARN",
    ),
    pytest.param([allow("s3:*", None, Principal={})], "empty mapping", id="Principal is empty"),
    pytest.param([allow("s3:*", None, Principal=[])], "expected", id="Principal is a list"),
    pytest.param(
        [allow("s3:*", None, Principal={"Aws": "*"})], "unknown principal type", id="type case"
    ),
    pytest.param(
        [allow("s3:*", None, Principal={1: "*"})], "unknown principal type", id="type is a number"
    ),
    pytest.param(
        [allow("s3:*", None, Principal={"AWS": True})], "account id", id="Principal is a Boolean"
    ),
    pytest.param(
        [allow("s3:*", None, Principal={"AWS": []})], "empty list", id="Principal list is empty"
    ),
    pytest.param(
        [allow("s3:*", None, Principal={"AWS": 2**200})], "too large", id="Principal is a huge int"
    ),
    pytest.param([allow("s3:*", Condition="x")], "expected a mapping", id="Condition is text"),
    pytest.param([allow("s3:*", Condition=[])], "expected a mapping", id="Condition is a list"),
    pytest.param(
        [allow("s3:*", Condition={1: {}})], "operator that is not a string", id="operator type"
    ),
    pytest.param(
        [allow("s3:*", Condition={"Bool": "x"})], "expected a mapping", id="operator body is text"
    ),
    pytest.param(
        [allow("s3:*", Condition={"Bool": {1: "x"}})], "key that is not a string", id="key type"
    ),
    pytest.param(
        [allow("s3:*", Condition={"Bool": {"k": {"a": 1}}})], "expected a scalar", id="value type"
    ),
    pytest.param(
        [allow("s3:*", Condition={"Bool": {"k": None}})], "expected a scalar", id="value is null"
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

    def test_unreadable_and_empty_are_told_apart(self) -> None:
        unreadable = load_policy("{not json")
        empty = load_policy({"Statement": []})
        assert isinstance(unreadable, OpaquePolicy)
        assert isinstance(empty, Policy) and empty.statements == ()

    def test_load_returns_the_policy_when_it_parses(self) -> None:
        assert load_policy(allow("s3:*"), source="x") == parse_policy(allow("s3:*"), source="x")


class TestLimits:
    def test_statement_count_is_capped(self) -> None:
        at_cap = [allow("s3:GetObject")] * MAX_STATEMENTS
        assert len(parse_policy(at_cap).statements) == MAX_STATEMENTS
        with pytest.raises(PolicyLimitError, match="statements"):
            parse_policy([*at_cap, deny("s3:GetObject")])

    def test_a_million_statements_fail_fast(self) -> None:
        with pytest.raises(PolicyLimitError, match="statements"):
            parse_policy([allow("s3:GetObject")] * 1_000_000)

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
        parse_policy(build("a" * (MAX_PATTERN_LENGTH - 1)))
        with pytest.raises(PolicyLimitError, match="cap"):
            parse_policy(build("a" * (MAX_PATTERN_LENGTH + 1)))

    def test_unresolved_segments_count_toward_the_length_cap(self) -> None:
        flood = PolicyValue(tuple(Unresolved(str(n)) for n in range(MAX_PATTERN_LENGTH + 1)))
        with pytest.raises(PolicyLimitError, match="cap"):
            parse_policy(allow("s3:*", flood))

    def test_total_values_are_capped(self) -> None:
        half = ["s3:GetObject"] * (MAX_VALUES // 2)
        parse_policy(allow(half, half[:-1]))
        with pytest.raises(PolicyLimitError, match="values"):
            parse_policy(allow(half, [*half, "x"]))

    def test_text_size_is_capped(self) -> None:
        with pytest.raises(PolicyLimitError, match="characters"):
            parse_policy(" " * (MAX_DOCUMENT_CHARS + 1))

    def test_limit_errors_are_parse_errors_so_load_goes_opaque(self) -> None:
        loaded = load_policy(allow("a" * (MAX_PATTERN_LENGTH + 1)))
        assert isinstance(loaded, OpaquePolicy)
        # What could not be read may hold a Deny; only a caller can know otherwise
        assert not loaded.allow_only
        assert OpaquePolicy(reason="not vendored", allow_only=True) != OpaquePolicy("not vendored")

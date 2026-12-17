"""Tests for the IAM wildcard matcher.

The table tests state the rules. The property tests compare the matcher with
``reference_match``, a second, deliberately naive implementation of the same
rule, and with brute-force enumeration of short strings.

An ARN pattern is read by the place it stands in. Unless a test says otherwise
it is the ``Resource`` pattern of an Allow statement; ``excluded`` and the
``not_resource`` arguments ask about one of a ``NotResource`` element, and
``denied`` and the ``deny`` arguments about the ``Resource`` pattern of a Deny
statement.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import cache
from itertools import product

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from tests.test_iam.builders import (
    PROPERTY,
    reference_action_match,
    reference_deny_match,
    reference_exclusion_match,
    reference_match,
)
from threatcode.exceptions import ThreatCodeError
from threatcode.iam import (
    MATCH_STEP_BUDGET,
    MAX_PATTERN_LENGTH,
    QUERY_STEP_BUDGET,
    MatchLimitError,
    PolicyValue,
    ResourceScope,
    ScopeKind,
    StepBudget,
    Tri,
    Unresolved,
    action_covers,
    actions_overlap,
    arn_covers,
    arn_wildcard_crosses_colon,
    arns_overlap,
    classify_resource,
    has_wildcard,
    match_action,
    match_arn,
    parse_policy,
    texts_equal,
)
from threatcode.iam.match import ArnSet, any_of, arn_set_covers, arn_sets_overlap, negate

YES, MAYBE, NO = Tri.YES, Tri.MAYBE, Tri.NO

# Where an ARN pattern stands, as (not_resource, deny): the Resource element of an
# Allow statement, a NotResource element, the Resource element of a Deny statement
ALLOWED, EXCLUDED, DENIED = (False, False), (True, False), (False, True)


class TestTri:
    def test_any_of(self) -> None:
        assert any_of([]) is NO
        assert any_of([NO, MAYBE]) is MAYBE
        assert any_of([MAYBE, YES, NO]) is YES
        assert any_of([NO, NO]) is NO

    def test_order_gives_and_and_or(self) -> None:
        assert min(YES, MAYBE) is MAYBE and min(MAYBE, NO) is NO
        assert max(NO, MAYBE) is MAYBE and max(MAYBE, YES) is YES

    def test_negate(self) -> None:
        assert [negate(t) for t in (YES, MAYBE, NO)] == [NO, MAYBE, YES]


class TestActions:
    @pytest.mark.parametrize(
        ("pattern", "action", "expected"),
        [
            pytest.param("s3:GetObject", "s3:GetObject", YES, id="exact"),
            pytest.param("s3:GetObject", "s3:PutObject", NO, id="different action"),
            pytest.param("S3:getobject", "s3:GetObject", YES, id="pattern case is ignored"),
            pytest.param("s3:GetObject", "S3:GETOBJECT", YES, id="request case is ignored"),
            pytest.param("s3:Get*", "s3:getObjectAcl", YES, id="prefix wildcard ignores case"),
            pytest.param("*", "anything:AtAll", YES, id="lone star"),
            pytest.param("s3:*", "s3:GetObject", YES, id="service wildcard"),
            pytest.param("s3:*", "s3express:CreateSession", NO, id="star does not move the colon"),
            pytest.param("s3*", "s3express:CreateSession", YES, id="star may match the colon"),
            pytest.param("s3:Get?bject", "s3:GetObject", YES, id="question mark is one character"),
            pytest.param("s3:Get?", "s3:GetObject", NO, id="question mark is only one character"),
            pytest.param("s3:Get?Object", "s3:GetObject", NO, id="question mark is not zero"),
            pytest.param("s3:*Object*", "s3:GetObjectAcl", YES, id="two stars"),
            pytest.param("s3:*Bucket", "s3:GetObject", NO, id="suffix mismatch"),
            pytest.param("", "", YES, id="empty matches empty"),
            pytest.param("", "s3:GetObject", NO, id="empty matches nothing else"),
        ],
    )
    def test_known_patterns(self, pattern: str, action: str, expected: Tri) -> None:
        assert match_action(pattern, action) is expected

    @pytest.mark.parametrize(
        ("pattern", "action", "expected"),
        [
            pytest.param(PolicyValue.unresolved(), "s3:GetObject", MAYBE, id="wholly unresolved"),
            pytest.param(
                PolicyValue.of("s3:", Unresolved()), "s3:GetObject", MAYBE, id="prefix fits"
            ),
            pytest.param(
                PolicyValue.of("ec2:", Unresolved()), "s3:GetObject", NO, id="prefix cannot fit"
            ),
            pytest.param(
                PolicyValue.of(Unresolved(), "Object"), "s3:GetObject", MAYBE, id="suffix fits"
            ),
            pytest.param(
                PolicyValue.of(Unresolved(), "Bucket"), "s3:GetObject", NO, id="suffix cannot fit"
            ),
            pytest.param(
                PolicyValue.of("*", Unresolved()),
                "s3:GetObject",
                MAYBE,
                id="a star beside unresolved text proves nothing",
            ),
            pytest.param(
                PolicyValue.of("S3:GET", Unresolved(), "OBJECT"),
                "s3:getObject",
                MAYBE,
                id="case is ignored on both sides of unresolved text",
            ),
            pytest.param(
                PolicyValue.of("S3:G", Unresolved(), "T", Unresolved(), "*CT"),
                "s3:getObject",
                MAYBE,
                id="case is ignored between unresolved texts",
            ),
            pytest.param(
                PolicyValue.of("S3:G", Unresolved(), "X", Unresolved(), "*CT"),
                "s3:getObject",
                NO,
                id="text between unresolved texts still has to be there",
            ),
            pytest.param(
                PolicyValue.of(Unresolved("V"), "OBJECT"),
                "S3:GETOBJECT",
                MAYBE,
                id="the request is compared in lower case too",
            ),
        ],
    )
    def test_unresolved_patterns(self, pattern: PolicyValue, action: str, expected: Tri) -> None:
        assert match_action(pattern, action) is expected

    def test_case_is_ignored_between_two_patterns_with_unresolved_text(self) -> None:
        verb = Unresolved("Verb", literal=True)
        outer = PolicyValue.of("S3:", verb, "OBJECT*")
        inner = PolicyValue.of("s3:", verb, "ObjectAcl")
        assert action_covers(outer, inner) is True
        assert actions_overlap(inner, outer) is True
        assert action_covers(inner, outer) is False
        assert actions_overlap(PolicyValue.of("S3:", verb, "BUCKET"), inner) is False

    @pytest.mark.parametrize(
        ("outer", "inner", "covers", "overlap"),
        [
            pytest.param("*", "s3:Get*", True, True, id="star covers everything"),
            pytest.param("s3:*", "s3:Get*", True, True, id="wider prefix covers narrower"),
            pytest.param("s3:Get*", "s3:*", False, True, id="narrower does not cover wider"),
            pytest.param("S3:GET*", "s3:GetObject", True, True, id="case is ignored"),
            pytest.param("s3:Get*", "s3:Put*", False, False, id="different prefixes are disjoint"),
            pytest.param("s3:*Object", "s3:Get*", False, True, id="prefix meets suffix"),
            pytest.param("s3:Get?bject", "s3:GetObject", True, True, id="question mark covers"),
            pytest.param("s3:GetObject", "s3:Get?bject", False, True, id="literal is narrower"),
            pytest.param(
                PolicyValue.unresolved(), "s3:GetObject", False, True, id="unresolved may be any"
            ),
            pytest.param("*", PolicyValue.unresolved(), True, True, id="star covers unresolved"),
        ],
    )
    def test_pattern_against_pattern(
        self, outer: PolicyValue | str, inner: PolicyValue | str, covers: bool, overlap: bool
    ) -> None:
        assert action_covers(outer, inner) is covers
        assert actions_overlap(outer, inner) is overlap
        assert actions_overlap(inner, outer) is overlap


BUCKET = "arn:aws:s3:::bucket"
LOG_STREAM = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/fn:log-stream:abc"
ROLE = "arn:aws:iam::123456789012:role/agent"


DYNAMO = "arn:aws:dynamodb:us-east-1:123456789012:table/orders"
OBJECT = "arn:aws:s3:::oracle-data/reports/q1.csv"


class TestArnColonRule:
    """The ARN rule: one row per clause of ``arn_wildcard_crosses_colon``.

    ``expected`` is the answer for the ``Resource`` pattern of an Allow
    statement, ``excluded`` the one for the same pattern in a ``NotResource``
    element and ``denied`` the one for it as the ``Resource`` pattern of a Deny
    statement. The rows that name a case are requests the IAM policy simulator
    answered, see ``tests/fixtures/iam_oracle``.
    """

    @pytest.mark.parametrize(
        ("pattern", "arn", "expected", "excluded", "denied"),
        [
            pytest.param(
                BUCKET + "/*", BUCKET + "/a/b/c", YES, YES, YES, id="star matches the slash"
            ),
            pytest.param(
                BUCKET + "/*/test/*",
                BUCKET + "/1///test///object.jpg",
                YES,
                YES,
                YES,
                id="AWS example",
            ),
            pytest.param(BUCKET + "/?", BUCKET + "/a", YES, YES, YES, id="question mark is one"),
            pytest.param(BUCKET + "/?", BUCKET + "/ab", NO, NO, NO, id="question mark is only one"),
            pytest.param(
                BUCKET + "/?", BUCKET + "//", YES, YES, YES, id="question mark takes a slash"
            ),
            pytest.param(
                "arn:aws:iam::*:role/agent",
                ROLE,
                YES,
                YES,
                YES,
                id="star as a whole segment matches it",
            ),
            pytest.param(
                "arn:aws:iam::1234*:role/agent",
                ROLE,
                YES,
                YES,
                YES,
                id="star at the end of a segment",
            ),
            pytest.param(
                "arn:aws:iam::*9012:role/agent",
                ROLE,
                YES,
                YES,
                YES,
                id="star at the start of a segment",
            ),
            pytest.param(
                "arn:aws:s3:*",
                BUCKET + "/key",
                YES,
                YES,
                YES,
                id="a star that ends the pattern matches past the colons, "
                "not-resource-s3-allow-07 and basic-s3-object-deny-wider",
            ),
            pytest.param("arn:*", ROLE, YES, YES, YES, id="a trailing star swallows every segment"),
            pytest.param(
                "arn:aws:*:role/agent",
                ROLE,
                YES,
                MAYBE,
                MAYBE,
                id="a star that ends a segment crosses the colons, arn-iam-role-13",
            ),
            pytest.param(
                "arn:aws:dynamodb:us-*:table/orders",
                DYNAMO,
                YES,
                MAYBE,
                MAYBE,
                id="which NotResource leaves open, arn-dynamodb-31 and not-resource-dynamodb-03",
            ),
            pytest.param(
                "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
                DYNAMO,
                YES,
                MAYBE,
                MAYBE,
                id="a star inside a segment matches a colon, arn-dynamodb-37",
            ),
            pytest.param(
                "arn:aws:ia*m::123456789012:role/agent",
                "arn:aws:ia:m::123456789012:role/agent",
                YES,
                MAYBE,
                MAYBE,
                id="a star inside a segment matches a colon of the ARN",
            ),
            pytest.param(
                "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
                DYNAMO,
                YES,
                MAYBE,
                MAYBE,
                id="a question mark stands for the colon between segments, arn-dynamodb-36",
            ),
            pytest.param(
                "arn:aws:s3?::oracle-data/*",
                OBJECT,
                YES,
                MAYBE,
                MAYBE,
                id="also after the service, arn-s3-object-39",
            ),
            pytest.param(
                "arn:aws:i?m::123456789012:role/agent",
                "arn:aws:i:m::123456789012:role/agent",
                YES,
                MAYBE,
                MAYBE,
                id="a question mark matches a colon of the ARN",
            ),
            pytest.param(
                "arn:aws:iam:?123456789012:role/agent",
                ROLE,
                YES,
                MAYBE,
                MAYBE,
                id="a question mark matches a segment colon",
            ),
            pytest.param(
                "arn:aws:dynamodb:*table/orders",
                DYNAMO,
                YES,
                YES,
                MAYBE,
                id="a pattern need not have the segments of an ARN, arn-dynamodb-43; "
                "under Deny only a star that ends the pattern is known to cross",
            ),
            pytest.param("*q1.csv", OBJECT, YES, YES, MAYBE, id="or any of them, arn-s3-object-48"),
            pytest.param(
                "*:oracle-data/reports/q1.csv", OBJECT, YES, MAYBE, MAYBE, id="arn-s3-object-45"
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:log-group:*fn:log-stream:abc",
                LOG_STREAM,
                YES,
                YES,
                YES,
                id="a wildcard that meets no colon matches under every reading",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/fn?log-stream:abc",
                LOG_STREAM,
                YES,
                MAYBE,
                MAYBE,
                id="in the resource part a question mark before a colon is open point 1",
            ),
            pytest.param(
                "arn:aws:lambda:us-east-1:123456789012:function:*:prod",
                "arn:aws:lambda:us-east-1:123456789012:function:a:b:prod",
                YES,
                MAYBE,
                MAYBE,
                id="and so is a star there: the two readings of NotResource differ",
            ),
            pytest.param(
                "arn:aws:lambda:us-east-1:123456789012:function:*:prod",
                "arn:aws:lambda:us-east-1:123456789012:function:a:prod",
                YES,
                YES,
                YES,
                id="which both match when the star meets no colon",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:*a*c",
                LOG_STREAM,
                YES,
                YES,
                MAYBE,
                id="resource stars that no colon follows: open under Deny only (point 2)",
            ),
            pytest.param("*", LOG_STREAM, YES, YES, YES, id="lone star matches every ARN"),
            pytest.param("*", "", YES, YES, YES, id="lone star matches the empty string"),
            pytest.param(
                "arn:aws:logs:**", LOG_STREAM, YES, YES, YES, id="stars that end the pattern"
            ),
            pytest.param(
                "arn:aws:logs:*?",
                LOG_STREAM,
                YES,
                YES,
                MAYBE,
                id="under Deny a question mark at the end is not the star that was recorded",
            ),
            pytest.param(ROLE, ROLE, YES, YES, YES, id="no wildcard is plain equality"),
            pytest.param(ROLE, ROLE.upper(), NO, NO, NO, id="ARNs are case sensitive"),
            pytest.param(BUCKET + "/*", BUCKET, NO, NO, NO, id="the literal part must be there"),
            pytest.param(
                BUCKET + "/*.txt", BUCKET + "/a.txt.bak", NO, NO, NO, id="suffix must match"
            ),
            pytest.param(
                "arn:aws:dynamodb:us-*:table/orders",
                "arn:aws:dynamodb:eu-west-1:123456789012:table/orders",
                NO,
                NO,
                NO,
                id="what no reading matches is no match in any place",
            ),
            pytest.param(
                BUCKET + "/a*", BUCKET + "/a*", YES, YES, YES, id="a star in the ARN is a character"
            ),
            pytest.param(
                BUCKET + "/a", BUCKET + "/*", NO, NO, NO, id="a star in the ARN is no wildcard"
            ),
        ],
    )
    def test_match(self, pattern: str, arn: str, expected: Tri, excluded: Tri, denied: Tri) -> None:
        assert match_arn(pattern, arn) is expected
        assert reference_match(pattern, arn) is (expected is YES)
        assert match_arn(pattern, arn, not_resource=True) is excluded
        assert reference_exclusion_match(pattern, arn) is excluded
        assert match_arn(pattern, arn, deny=True) is denied
        assert reference_deny_match(pattern, arn) is denied
        # A NotResource element is read by its own rule under either effect
        assert match_arn(pattern, arn, not_resource=True, deny=True) is excluded

    @pytest.mark.parametrize(
        ("not_resource", "deny", "segment", "colon_follows", "final_star", "expected"),
        [
            pytest.param(False, False, 0, True, False, True, id="Allow: before a later colon"),
            pytest.param(False, False, 4, False, False, True, id="Allow: in the account segment"),
            pytest.param(False, False, 5, None, False, True, id="Allow: in the resource part"),
            pytest.param(False, False, None, None, False, True, id="Allow: whatever is hidden"),
            pytest.param(True, False, 0, False, False, True, id="NotResource: no colon follows"),
            pytest.param(
                True, False, None, False, False, True, id="NotResource: none follows a hidden place"
            ),
            pytest.param(
                True, False, 5, False, True, True, id="NotResource: the star that ends the pattern"
            ),
            pytest.param(
                True,
                False,
                0,
                True,
                False,
                None,
                id="NotResource: a colon follows, sources disagree",
            ),
            pytest.param(
                True, False, 4, True, False, None, id="NotResource: also in the account segment"
            ),
            pytest.param(
                True,
                False,
                5,
                True,
                False,
                None,
                id="NotResource: in the resource part, open point 1",
            ),
            pytest.param(
                True, False, 9, True, False, None, id="NotResource: past it nothing changes"
            ),
            pytest.param(
                True, False, 9, None, False, None, id="NotResource: there too text may hide a colon"
            ),
            pytest.param(
                True,
                False,
                2,
                None,
                False,
                None,
                id="NotResource: unresolved text may hold a colon",
            ),
            pytest.param(
                True, False, None, True, False, None, id="NotResource: hidden place, colon follows"
            ),
            pytest.param(True, False, None, None, False, None, id="NotResource: nothing known"),
            pytest.param(
                True, True, 5, True, False, None, id="NotResource under Deny: the same rule"
            ),
            pytest.param(
                True, True, 0, False, False, True, id="NotResource under Deny: no colon follows"
            ),
            pytest.param(
                True,
                True,
                0,
                True,
                True,
                None,
                id="NotResource under Deny: the effect adds nothing",
            ),
            pytest.param(
                False, True, 5, False, True, True, id="Deny: the star that ends the pattern"
            ),
            pytest.param(False, True, 0, False, True, True, id="Deny: wherever that is"),
            pytest.param(False, True, None, False, True, True, id="Deny: also at a hidden place"),
            pytest.param(
                False, True, 5, False, False, None, id="Deny: no colon follows, open point 2"
            ),
            pytest.param(False, True, 5, True, False, None, id="Deny: in the resource part"),
            pytest.param(False, True, 0, True, False, None, id="Deny: before a later colon"),
            pytest.param(False, True, 2, None, False, None, id="Deny: before unresolved text"),
            pytest.param(False, True, None, None, False, None, id="Deny: nothing known"),
        ],
    )
    def test_rule_function(
        self,
        not_resource: bool,
        deny: bool,
        segment: int | None,
        colon_follows: bool | None,
        final_star: bool,
        expected: bool | None,
    ) -> None:
        crosses = arn_wildcard_crosses_colon(
            not_resource, segment, colon_follows, deny=deny, final_star=final_star
        )
        assert crosses is expected

    def test_the_rule_reads_an_allow_resource_pattern_unless_told_otherwise(self) -> None:
        # The two keyword arguments default to the place with one reading
        assert arn_wildcard_crosses_colon(False, 0, True) is True
        assert arn_wildcard_crosses_colon(True, 0, True) is None

    def test_a_not_resource_pattern_is_undecided_only_where_a_wildcard_has_to_cross(self) -> None:
        # The common shapes answer for certain: the wildcards meet no colon
        guard = "arn:aws:iam::*:role/admin-*"
        admin = "arn:aws:iam::123456789012:role/admin-1"
        assert match_arn(guard, admin, not_resource=True) is YES
        assert match_arn(guard, ROLE, not_resource=True) is NO
        # An ARN with a colon where the account id is expected is what stays open
        odd = "arn:aws:iam::1:2:role/admin-1"
        assert match_arn(guard, odd, not_resource=True) is MAYBE
        assert match_arn(guard, odd) is YES

    def test_a_deny_pattern_is_undecided_only_where_a_wildcard_has_to_cross(self) -> None:
        # The same for the Resource pattern of a Deny statement
        guard = "arn:aws:iam::*:role/admin-*"
        assert match_arn(guard, "arn:aws:iam::123456789012:role/admin-1", deny=True) is YES
        assert match_arn(guard, ROLE, deny=True) is NO
        assert match_arn(guard, "arn:aws:iam::1:2:role/admin-1", deny=True) is MAYBE
        # The star that ends the pattern is the one crossing the recording shows
        assert match_arn(guard, "arn:aws:iam::123456789012:role/admin-1:x", deny=True) is YES
        assert match_arn(
            "arn:aws:iam::*:role/admin-?", "arn:aws:iam::1:role/admin-:", deny=True
        ) is (MAYBE)

    @pytest.mark.parametrize(
        ("pattern", "arn"),
        [
            pytest.param(
                "arn:aws:lambda:us-east-1:123456789012:function:*:prod",
                "arn:aws:lambda:us-east-1:123456789012:function:a:b:prod",
                id="open point 1: a star in the resource part that a colon follows",
            ),
            pytest.param(
                "arn:aws:lambda:us-east-1:123456789012:function:a?b:prod",
                "arn:aws:lambda:us-east-1:123456789012:function:a:b:prod",
                id="open point 1: a question mark there",
            ),
        ],
    )
    def test_where_the_two_readings_of_not_resource_differ_the_answer_is_maybe(
        self, pattern: str, arn: str
    ) -> None:
        # "Only when no colon follows" says no match, "or in the resource part" says
        # match, and no recorded case tells which: neither is taken, in either
        # direction and under either effect
        assert not reference_match(pattern, arn, narrow=True)
        assert reference_match(pattern, arn)
        for deny in (False, True):
            assert match_arn(pattern, arn, not_resource=True, deny=deny) is MAYBE
        # No proof of a cover either way: not that the pattern takes the ARN in, and
        # not that an exclusion of the ARN takes in all the pattern matches
        assert not arn_covers(pattern, arn, outer_not_resource=True)
        assert arns_overlap(pattern, arn, first_not_resource=True)

    @pytest.mark.parametrize(
        ("pattern", "arn"),
        [
            pytest.param(
                "arn:aws:dynamodb:us-*:table/orders", DYNAMO, id="a star that ends a segment"
            ),
            pytest.param(
                "arn:aws:dynamodb:us-east-1?123456789012:table/orders",
                DYNAMO,
                id="a question mark for a colon",
            ),
            pytest.param(
                "arn:aws:dynamodb:us-east-1*123456789012:table/orders",
                DYNAMO,
                id="a star inside a segment",
            ),
            pytest.param(
                "arn:aws:s3:::bucket/*.txt",
                "arn:aws:s3:::bucket/a:b.txt",
                id="in the resource part",
            ),
        ],
    )
    def test_where_a_deny_wildcard_has_to_cross_a_colon_the_answer_is_maybe(
        self, pattern: str, arn: str
    ) -> None:
        # Open point 2: read like an Allow the Deny covers the ARN, read as narrowly
        # as the recording allows it does not
        assert reference_match(pattern, arn)
        assert not reference_match(pattern, arn, narrow=True, deny=True)
        assert match_arn(pattern, arn) is YES
        assert match_arn(pattern, arn, deny=True) is MAYBE
        # Neither proven to cover the ARN nor proven to miss it
        assert not arn_covers(pattern, arn, outer_deny=True)
        assert arn_covers(pattern, arn)
        assert arns_overlap(pattern, arn)


# A reference to text that AWS generates: it holds no wildcard and no policy variable
BUCKET_REF = Unresolved("Bucket.Arn", literal=True)
# The same reference, known to be a whole ARN, and three that hold no colon
ARN_REF = Unresolved("Bucket.Arn", colons=5, literal=True)
PARTITION = Unresolved("AWS::Partition", colons=0, literal=True)
REGION = Unresolved("AWS::Region", colons=0, literal=True)
ACCOUNT_ID = Unresolved("AWS::AccountId", colons=0, literal=True)
# References to text that a person typed: it may hold a wildcard or a policy variable
TYPED = Unresolved("BucketParam")
TYPED_ARN = Unresolved("BucketParam", colons=5)
# Text that holds neither, with a number of colons that is not known
NAME = Unresolved("Name", literal=True)


class TestUnresolvedArns:
    @pytest.mark.parametrize(
        ("pattern", "arn", "expected", "excluded"),
        [
            pytest.param(
                PolicyValue.unresolved(), ROLE, MAYBE, MAYBE, id="unresolved pattern may match"
            ),
            pytest.param(
                "*", PolicyValue.unresolved(), YES, YES, id="lone star matches unresolved"
            ),
            pytest.param(
                ROLE, PolicyValue.unresolved(), MAYBE, MAYBE, id="literal may equal unresolved"
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF),
                PolicyValue.of(BUCKET_REF),
                YES,
                YES,
                id="the same reference is the same text",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF),
                PolicyValue.of(Unresolved("Other.Arn")),
                MAYBE,
                MAYBE,
                id="different references may still be equal",
            ),
            pytest.param(
                PolicyValue.unresolved(),
                PolicyValue.unresolved(),
                MAYBE,
                MAYBE,
                id="anonymous unresolved text equals nothing for certain",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF, "/key"),
                YES,
                YES,
                id="reference plus a sub-resource wildcard",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF, "/a:b"),
                YES,
                YES,
                id="a star that no colon follows matches one, wherever it stands",
            ),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                PolicyValue.of(ARN_REF, "/a:b"),
                YES,
                YES,
                id="after a whole ARN a wildcard is in the resource part",
            ),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                PolicyValue.of(ARN_REF, "/", Unresolved("Key")),
                YES,
                YES,
                id="after a whole ARN a star covers unresolved text",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", NAME, "/*"),
                PolicyValue.of("arn:aws:s3:::", NAME, "/a:b"),
                YES,
                YES,
                id="five known colons put a wildcard in the resource part whatever is hidden",
            ),
            pytest.param(
                PolicyValue.of(TYPED),
                PolicyValue.of(TYPED),
                MAYBE,
                MAYBE,
                id="typed text may be a policy variable, which does not match its own characters",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", TYPED, "/*"),
                PolicyValue.of("arn:aws:s3:::", TYPED, "/key"),
                MAYBE,
                MAYBE,
                id="so the same typed reference on both sides proves nothing",
            ),
            pytest.param(
                PolicyValue.of(TYPED, "/*"),
                PolicyValue.of(BUCKET_REF, "/key"),
                MAYBE,
                MAYBE,
                id="nor does it against another reference",
            ),
            pytest.param(
                PolicyValue.of(TYPED),
                PolicyValue.of(Unresolved("BucketParam", literal=True)),
                YES,
                YES,
                id="one reference is one text, so a promise on the ARN side holds for the pattern",
            ),
            pytest.param(
                PolicyValue.of(Unresolved("BucketParam", literal=True), "/*"),
                PolicyValue.of(TYPED, "/key"),
                YES,
                YES,
                id="and a promise on the pattern side holds for the ARN",
            ),
            pytest.param(
                PolicyValue.of(TYPED_ARN, "/*"),
                PolicyValue.of(Unresolved("BucketParam", colons=5, literal=True), "/a:b"),
                YES,
                YES,
                id="with the promise the colon count of the pattern segment counts too",
            ),
            pytest.param(
                PolicyValue.of(TYPED_ARN, "/*z"),
                PolicyValue.of(TYPED_ARN, "/a:bz"),
                MAYBE,
                MAYBE,
                id="without it the count of typed text places nothing",
            ),
            pytest.param(
                PolicyValue.of("arn:", PARTITION, ":bedrock-agentcore:*:*:memory/*"),
                PolicyValue.of(
                    "arn:", PARTITION, ":bedrock-agentcore:", REGION, ":", ACCOUNT_ID, ":memory/m"
                ),
                YES,
                YES,
                id="a colon-free reference keeps the segment count, so whole-segment stars match",
            ),
            pytest.param(
                PolicyValue.of("arn:", Unresolved("P"), ":bedrock-agentcore:*:*:memory/*"),
                PolicyValue.of(
                    "arn:", Unresolved("P"), ":bedrock-agentcore:", REGION, ":", ACCOUNT_ID, ":m"
                ),
                MAYBE,
                MAYBE,
                id="the same hidden reference on both sides is not cancelled, so no definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:", NAME, ":bedrock-agentcore:*:1:memory/m"),
                PolicyValue.of("arn:", NAME, ":bedrock-agentcore:", REGION, ":1:memory/m"),
                YES,
                YES,
                id="a star that stops at colons still covers a colon-free reference",
            ),
            pytest.param(
                PolicyValue.of("arn:", NAME, ":bedrock-agentcore:*:1:memory/m"),
                PolicyValue.of("arn:", NAME, ":bedrock-agentcore:", Unresolved("R"), ":1:memory/m"),
                YES,
                MAYBE,
                id="a star of undecided reach does not cover text that may hold a colon",
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                PolicyValue.of("arn:aws:iam::12", Unresolved("d", colons=0), "4:role/a"),
                MAYBE,
                MAYBE,
                id="a question mark is one character, a reference is any number",
            ),
            pytest.param(
                PolicyValue.of(TYPED, "/*"),
                PolicyValue.of(TYPED),
                MAYBE,
                MAYBE,
                id="a reference may hold a wildcard, so a suffix does not rule out a match",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                BUCKET + "/key",
                MAYBE,
                MAYBE,
                id="reference may be it",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/logs/*"),
                BUCKET + "/data/x",
                NO,
                NO,
                id="known parts that cannot fit are a definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/*"),
                "arn:aws:sqs:us-east-1:123456789012:queue",
                NO,
                NO,
                id="a known prefix that differs is a definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/*"),
                BUCKET + "/key",
                MAYBE,
                MAYBE,
                id="known parts that fit are a maybe",
            ),
            pytest.param(
                "arn:aws:bedrock-agentcore:*:*:memory/*",
                PolicyValue.of(
                    "arn:aws:bedrock-agentcore:",
                    Unresolved("AWS::Region"),
                    ":",
                    Unresolved("AWS::AccountId"),
                    ":memory/",
                    Unresolved("Memory.Id"),
                ),
                YES,
                MAYBE,
                id="stars cover a template's own ARN, whose parts may hold a colon",
            ),
            pytest.param(
                "arn:aws:bedrock-agentcore:us-*:*:memory/*",
                PolicyValue.of(
                    "arn:aws:bedrock-agentcore:", Unresolved("AWS::Region"), ":1:memory/m"
                ),
                MAYBE,
                MAYBE,
                id="a partial segment pattern does not prove an unresolved region",
            ),
            pytest.param(
                "arn:aws:s3:::bucket/?",
                PolicyValue.of("arn:aws:s3:::bucket/", Unresolved("Key")),
                MAYBE,
                MAYBE,
                id="a question mark does not prove unresolved text",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::b", Unresolved(), "*"),
                BUCKET + "/key",
                MAYBE,
                MAYBE,
                id="a star before or after unresolved text is read both ways",
            ),
        ],
    )
    def test_match(
        self, pattern: PolicyValue | str, arn: PolicyValue | str, expected: Tri, excluded: Tri
    ) -> None:
        assert match_arn(pattern, arn) is expected
        assert match_arn(pattern, arn, not_resource=True) is excluded


class TestArnPatternAgainstPattern:
    @pytest.mark.parametrize(
        ("outer", "inner", "covers", "overlap"),
        [
            pytest.param("*", BUCKET + "/*", True, True, id="star covers everything"),
            pytest.param("arn:aws:s3:::*", BUCKET + "/*", True, True, id="wider covers narrower"),
            pytest.param(BUCKET + "/*", "arn:aws:s3:::*", False, True, id="narrower is not wider"),
            pytest.param(BUCKET + "/*", BUCKET + "/*", True, True, id="a pattern covers itself"),
            pytest.param(BUCKET + "/a*", BUCKET + "/b*", False, False, id="disjoint prefixes"),
            pytest.param(BUCKET + "/a*", BUCKET + "/*z", False, True, id="prefix meets suffix"),
            pytest.param(BUCKET + "/?", BUCKET + "/a", True, True, id="question mark covers"),
            pytest.param(BUCKET + "/*", BUCKET + "/?", True, True, id="star covers question mark"),
            pytest.param(BUCKET + "/?", BUCKET + "/*", False, True, id="one is not many"),
            pytest.param(
                BUCKET + "/?", BUCKET + "/?", True, True, id="a question mark covers itself"
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                "arn:aws:iam::12?4:role/a",
                True,
                True,
                id="also before a later colon",
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                "arn:aws:iam::12*4:role/a",
                False,
                True,
                id="and it does not cover a star there",
            ),
            pytest.param(
                "arn:aws:iam::*:role/*",
                "arn:aws:iam::123456789012:role/agent",
                True,
                True,
                id="pattern covers a literal ARN",
            ),
            pytest.param(
                "arn:aws:iam::12*:role/*",
                "arn:aws:iam::*:role/agent",
                False,
                True,
                id="a star after a prefix does not cover one without it",
            ),
            pytest.param(
                "arn:aws:s3:::*",
                "arn:aws:sqs:*",
                False,
                False,
                id="different services are disjoint",
            ),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                PolicyValue.of(ARN_REF, "/logs/*"),
                True,
                True,
                id="same ARN reference, wider suffix",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF, "/logs/*"),
                True,
                True,
                id="after a reference of unknown shape a trailing star still covers",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(Unresolved("Other.Arn"), "/logs/*"),
                False,
                True,
                id="different references are not proven",
            ),
            pytest.param("*", PolicyValue.unresolved(), True, True, id="star covers unresolved"),
            pytest.param(
                PolicyValue.unresolved(), "*", False, True, id="unresolved covers nothing for sure"
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/a"),
                PolicyValue.of(BUCKET_REF, "/b"),
                False,
                False,
                id="known suffixes that differ are disjoint",
            ),
        ],
    )
    def test_covers_and_overlap(
        self, outer: PolicyValue | str, inner: PolicyValue | str, covers: bool, overlap: bool
    ) -> None:
        assert arn_covers(outer, inner) is covers
        assert arns_overlap(outer, inner) is overlap
        assert arns_overlap(inner, outer) is overlap
        # What two NotResource patterns can match is judged by their widest reading
        for one, other in ((outer, inner), (inner, outer)):
            assert (
                arns_overlap(one, other, first_not_resource=True, second_not_resource=True)
                is overlap
            )

    @pytest.mark.parametrize(
        ("outer", "inner", "outer_place", "inner_place", "covers"),
        [
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                "arn:aws:iam::12?4:role/a",
                EXCLUDED,
                EXCLUDED,
                False,
                id="a wildcard of undecided reach does not prove that a pattern covers itself",
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                "arn:aws:iam::1234:role/a",
                EXCLUDED,
                EXCLUDED,
                True,
                id="but it covers text without a colon",
            ),
            pytest.param(
                "arn:aws:iam::*:role/a",
                "arn:aws:iam::12*:role/a",
                EXCLUDED,
                ALLOWED,
                False,
                id="a NotResource star before a colon does not cover a Resource star",
            ),
            pytest.param(
                "arn:aws:iam::*:role/a",
                "arn:aws:iam::12*:role/a",
                ALLOWED,
                EXCLUDED,
                True,
                id="a Resource star covers a NotResource star however that is read",
            ),
            pytest.param(
                "arn:aws:s3:*",
                "arn:aws:s3:::bucket/*",
                EXCLUDED,
                ALLOWED,
                True,
                id="a NotResource star that no colon follows covers like any other",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:1:log-group:*",
                "arn:aws:logs:us-east-1:1:log-group:a:b:x",
                EXCLUDED,
                EXCLUDED,
                True,
                id="and so does one in the resource part",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:1:log-group:*:x",
                "arn:aws:logs:us-east-1:1:log-group:a:b:x",
                EXCLUDED,
                EXCLUDED,
                False,
                id="but not one there that a colon follows: open point 1",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:1:log-group:*:x",
                "arn:aws:logs:us-east-1:1:log-group:ab:x",
                EXCLUDED,
                EXCLUDED,
                True,
                id="which still covers text that asks it for no colon",
            ),
            pytest.param(
                "arn:aws:s3:*",
                "arn:aws:s3:::bucket/*",
                DENIED,
                ALLOWED,
                True,
                id="a Deny star that ends the pattern covers like any other",
            ),
            pytest.param(
                "arn:aws:s3:*",
                "arn:aws:s3:::bucket/*",
                DENIED,
                EXCLUDED,
                True,
                id="also what a NotResource pattern matches at its widest",
            ),
            pytest.param(
                "arn:aws:iam::*:role/a",
                "arn:aws:iam::12*:role/a",
                DENIED,
                ALLOWED,
                False,
                id="a Deny star before a colon does not cover an Allow star: open point 2",
            ),
            pytest.param(
                "arn:aws:iam::*:role/a",
                "arn:aws:iam::12*:role/a",
                ALLOWED,
                DENIED,
                True,
                id="an Allow star covers a Deny star however that is read",
            ),
            pytest.param(
                "arn:aws:iam::*:role/a",
                "arn:aws:iam::1234:role/a",
                DENIED,
                ALLOWED,
                True,
                id="a Deny star covers text that asks it for no colon",
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                "arn:aws:iam::12?4:role/a",
                DENIED,
                DENIED,
                False,
                id="between two Deny patterns the narrow one must hold the wide one",
            ),
            pytest.param(
                "arn:aws:s3:::b/*x",
                "arn:aws:s3:::b/a:x",
                DENIED,
                ALLOWED,
                False,
                id="a Deny star that no colon follows is not the one that ends the pattern",
            ),
            pytest.param(
                "arn:aws:s3:::b/*x",
                "arn:aws:s3:::b/a:x",
                EXCLUDED,
                ALLOWED,
                True,
                id="where a NotResource star is known to cross",
            ),
        ],
    )
    def test_covers_between_the_places_a_pattern_can_stand_in(
        self,
        outer: str,
        inner: str,
        outer_place: tuple[bool, bool],
        inner_place: tuple[bool, bool],
        covers: bool,
    ) -> None:
        proven = arn_covers(
            outer,
            inner,
            outer_not_resource=outer_place[0],
            inner_not_resource=inner_place[0],
            outer_deny=outer_place[1],
            inner_deny=inner_place[1],
        )
        assert proven is covers
        # A proof never contradicts the reference: narrowest outside, widest inside
        if proven and "*" not in inner and "?" not in inner:
            assert reference_match(outer, inner, narrow=outer_place != ALLOWED, deny=outer_place[1])

    def test_a_not_resource_element_is_read_alike_under_either_effect(self) -> None:
        outer, inner = "arn:aws:s3:::b/*x", "arn:aws:s3:::b/a:x"
        assert arn_covers(outer, inner, outer_not_resource=True, outer_deny=True)
        assert not arn_covers(outer, inner, outer_deny=True)


class TestTextsEqual:
    @pytest.mark.parametrize(
        ("first", "second", "expected"),
        [
            pytest.param("abc", "abc", YES, id="same text"),
            pytest.param("abc", "abd", NO, id="different text"),
            pytest.param("a*c", "abc", NO, id="a star is a character, not a wildcard"),
            pytest.param(
                PolicyValue.of(Unresolved("r")), PolicyValue.of(Unresolved("r")), YES, id="same ref"
            ),
            pytest.param(
                PolicyValue.of("a", Unresolved("r")),
                PolicyValue.of("a", Unresolved("r")),
                YES,
                id="same structure",
            ),
            pytest.param(
                PolicyValue.unresolved(), PolicyValue.unresolved(), MAYBE, id="anonymous twice"
            ),
            pytest.param(PolicyValue.unresolved("r"), "abc", MAYBE, id="unresolved against text"),
            pytest.param(PolicyValue.of("a", Unresolved("r")), "abc", MAYBE, id="prefix fits"),
            pytest.param(PolicyValue.of("x", Unresolved("r")), "abc", NO, id="prefix cannot fit"),
            pytest.param(
                PolicyValue.of(Unresolved("r"), "c"),
                PolicyValue.of(Unresolved("s"), "d"),
                NO,
                id="suffixes cannot fit",
            ),
        ],
    )
    def test_equality(
        self, first: PolicyValue | str, second: PolicyValue | str, expected: Tri
    ) -> None:
        assert texts_equal(first, second) is expected
        assert texts_equal(second, first) is expected


class TestHasWildcard:
    @pytest.mark.parametrize(
        ("pattern", "expected"),
        [
            ("*", True),
            ("arn:aws:s3:::bucket/?", True),
            ("arn:aws:s3:::bucket/key", False),
            (PolicyValue.of(BUCKET_REF), False),
            (PolicyValue.of(BUCKET_REF, "/*"), True),
            (PolicyValue.unresolved(), False),
        ],
    )
    def test_has_wildcard(self, pattern: PolicyValue | str, expected: bool) -> None:
        assert has_wildcard(pattern) is expected


class TestLimits:
    def test_limit_error_is_a_threatcode_error(self) -> None:
        assert issubclass(MatchLimitError, ThreatCodeError)

    @pytest.mark.parametrize(
        "call",
        [
            pytest.param(lambda big: match_action(big, "s3:GetObject"), id="action pattern"),
            pytest.param(lambda big: match_action("s3:*", big), id="action"),
            pytest.param(lambda big: match_arn(big, "arn:aws:s3:::b"), id="ARN pattern"),
            pytest.param(lambda big: match_arn("*", big), id="ARN"),
            pytest.param(lambda big: arn_covers(big, "*"), id="covers, outer"),
            pytest.param(lambda big: arn_covers("*", big), id="covers, inner"),
            pytest.param(lambda big: arns_overlap(big, "*"), id="overlap"),
            pytest.param(lambda big: action_covers(big, "*"), id="action covers"),
            pytest.param(lambda big: actions_overlap("*", big), id="action overlap"),
            pytest.param(lambda big: texts_equal(big, PolicyValue.unresolved()), id="equality"),
        ],
    )
    def test_oversized_values_are_refused(self, call: object) -> None:
        assert callable(call)
        call("a" * MAX_PATTERN_LENGTH)
        with pytest.raises(MatchLimitError, match="cap"):
            call("a" * (MAX_PATTERN_LENGTH + 1))

    def test_many_unresolved_segments_are_refused(self) -> None:
        flood = PolicyValue(tuple(Unresolved(str(n)) for n in range(MAX_PATTERN_LENGTH + 1)))
        with pytest.raises(MatchLimitError, match="cap"):
            match_arn(flood, "arn:aws:s3:::b")

    def test_a_pattern_that_needs_too_many_steps_raises_instead_of_guessing(self) -> None:
        pattern = "*a" * 1000 + "b*"
        with pytest.raises(MatchLimitError, match="steps"):
            match_arn(pattern, "a" * 2047)

    def test_the_error_names_the_allowance_that_ran_out(self) -> None:
        pattern = "*a" * 1000 + "b*"
        budget = StepBudget()
        with pytest.raises(MatchLimitError, match="match needs more than 50000 steps"):
            match_arn(pattern, "a" * 2047, budget=budget)
        # The steps of the search are taken once, beside those for the tokens
        spent = QUERY_STEP_BUDGET - budget.remaining
        assert MATCH_STEP_BUDGET < spent < MATCH_STEP_BUDGET + 2 * MAX_PATTERN_LENGTH + 2
        short = StepBudget(10_000)
        with pytest.raises(MatchLimitError, match="this query need more steps than its budget"):
            match_arn(pattern, "a" * 2047, budget=short)
        assert short.remaining == 0

    def test_long_ordinary_patterns_stay_cheap(self) -> None:
        budget = StepBudget()
        key = "k" * 1900
        assert match_arn(f"{BUCKET}/*{key}", f"{BUCKET}/{key}{key[:100]}", budget=budget) is YES
        assert match_arn(f"{BUCKET}/*{key}x", f"{BUCKET}/{key}{key[:100]}", budget=budget) is NO
        assert match_arn(f"{BUCKET}/{key}*", f"{BUCKET}/{key}/x", budget=budget) is YES
        assert match_arn(f"{BUCKET}/{key}?z", f"{BUCKET}/{key}/z", budget=budget) is YES
        assert QUERY_STEP_BUDGET - budget.remaining < 200

    def test_a_shared_budget_bounds_a_group_of_matches(self) -> None:
        budget = StepBudget(70)
        assert match_arn(BUCKET + "/*5*", BUCKET + "/0123456789", budget=budget) is YES
        # One for the comparison, 3 and 10 for the tokens compiled, 17 for the search
        assert budget.remaining == 70 - 31
        assert match_arn(BUCKET + "/*5*", BUCKET + "/0123456789", budget=budget) is YES
        with pytest.raises(MatchLimitError, match="steps"):
            match_arn(BUCKET + "/*5*", BUCKET + "/0123456789", budget=budget)
        assert budget.remaining == 0

    def test_one_star_between_text_that_fits_costs_two_steps_whatever_it_spans(self) -> None:
        budget = StepBudget(10)
        assert match_arn(BUCKET + "/*", BUCKET + "/" + "k" * 2000, budget=budget) is YES
        assert match_arn("arn:aws:iam::1*2:role/a", "arn:aws:iam::1:2:role/a", budget=budget) is YES
        assert budget.remaining == 10 - 4
        # A star of a NotResource pattern that meets no colon is settled as quickly
        account = "arn:aws:iam::1" + "0" * 2000 + "2:role/a"
        assert (
            match_arn("arn:aws:iam::1*2:role/a", account, not_resource=True, budget=budget) is YES
        )
        assert budget.remaining == 10 - 6
        # One that has to cross a colon is looked at under both readings
        spent = StepBudget(20)
        crossing = "arn:aws:iam::1:2:role/a"
        assert (
            match_arn("arn:aws:iam::1*2:role/a", crossing, not_resource=True, budget=spent) is MAYBE
        )
        assert 20 - 10 <= spent.remaining < 20 - 2

    def test_charge(self) -> None:
        budget = StepBudget(3)
        budget.charge()
        budget.charge(2)
        assert budget.remaining == 0
        budget.charge(0)
        with pytest.raises(MatchLimitError, match="steps"):
            budget.charge()
        short = StepBudget(3)
        with pytest.raises(MatchLimitError, match="steps"):
            short.charge(4)
        # What was left is gone, so the next comparison is refused as well
        assert short.remaining == 0

    @pytest.mark.parametrize(
        "call",
        [
            pytest.param(lambda b: match_arn(BUCKET + "/x", BUCKET + "/y", budget=b), id="ARNs"),
            pytest.param(lambda b: match_arn(ROLE, ROLE, budget=b), id="equal ARNs"),
            pytest.param(lambda b: match_arn("arn:aws:sqs:*", BUCKET, budget=b), id="ARN prefix"),
            pytest.param(lambda b: match_arn(BUCKET + "/*.txt", BUCKET + "/a", budget=b), id="end"),
            pytest.param(lambda b: match_arn("*", BUCKET, budget=b), id="lone star"),
            pytest.param(lambda b: match_action("ec2:*", "s3:GetObject", budget=b), id="action"),
            pytest.param(lambda b: match_action("s3:Get", "s3:get", budget=b), id="equal actions"),
            pytest.param(lambda b: arn_covers("ab", "cd", budget=b), id="covers"),
            pytest.param(lambda b: arn_covers("*", "cd", budget=b), id="star covers"),
            pytest.param(lambda b: arns_overlap("ab", "cd", budget=b), id="overlap"),
            pytest.param(lambda b: action_covers("s3:*", "ec2:*", budget=b), id="action covers"),
            pytest.param(lambda b: actions_overlap("s3:*", "ec2:*", budget=b), id="actions meet"),
            pytest.param(lambda b: texts_equal("a", "b", budget=b), id="known texts"),
            pytest.param(
                lambda b: texts_equal(
                    PolicyValue.of(BUCKET_REF), PolicyValue.of(BUCKET_REF), budget=b
                ),
                id="the same reference",
            ),
            pytest.param(
                lambda b: texts_equal(PolicyValue.of("x", BUCKET_REF), "abc", budget=b),
                id="texts that cannot be equal",
            ),
            pytest.param(lambda b: ArnSet(["ab"], budget=b), id="preparing a set"),
            pytest.param(
                lambda b: arn_set_covers(ArnSet(["ab"]), ArnSet(["cd"]), budget=b), id="set covers"
            ),
            pytest.param(
                lambda b: arn_set_covers(ArnSet(["*"]), ArnSet(["cd"]), budget=b),
                id="a set of everything covers",
            ),
            pytest.param(
                lambda b: arn_sets_overlap(ArnSet(["ab"]), ArnSet(["cd"]), budget=b),
                id="sets overlap",
            ),
            pytest.param(
                lambda b: arn_sets_overlap(ArnSet([]), ArnSet(["cd"]), budget=b), id="empty set"
            ),
        ],
    )
    def test_a_comparison_that_is_settled_at_a_glance_still_costs_a_step(
        self, call: Callable[[StepBudget], object]
    ) -> None:
        budget = StepBudget(5)
        call(budget)
        assert budget.remaining < 5
        empty = StepBudget(0)
        with pytest.raises(MatchLimitError, match="steps"):
            call(empty)
        assert empty.remaining == 0

    def test_a_set_charges_for_every_pair_it_passes_over(self) -> None:
        literals = [f"arn:aws:s3:::bucket-{n}" for n in range(100)]
        suffixes = ArnSet([f"?a{n:03d}" for n in range(100)])
        prefixes = ArnSet([f"b{n:03d}?" for n in range(100)])
        for one, other in ((suffixes, ArnSet(literals)), (ArnSet(literals), prefixes)):
            budget = StepBudget()
            assert arn_sets_overlap(one, other, budget=budget) is False
            assert arn_set_covers(one, other, budget=budget) is False
            assert QUERY_STEP_BUDGET - budget.remaining >= 100 * 100
        budget = StepBudget()
        assert arn_sets_overlap(suffixes, prefixes, budget=budget) is False
        assert QUERY_STEP_BUDGET - budget.remaining >= 100 * 100
        with pytest.raises(MatchLimitError, match="steps"):
            arn_sets_overlap(suffixes, prefixes, budget=StepBudget(5_000))

    def test_default_budget_is_the_query_budget(self) -> None:
        assert StepBudget().remaining == QUERY_STEP_BUDGET
        assert MATCH_STEP_BUDGET < QUERY_STEP_BUDGET


# Strategies. Patterns are built from colon-separated pieces so that every
# clause of the colon rule gets exercised, including the resource part.
PIECE = st.text(alphabet="ab/*?", max_size=3)
PATTERN = st.lists(PIECE, min_size=1, max_size=7).map(":".join)
TEXT = st.lists(st.text(alphabet="ab/", max_size=3), min_size=1, max_size=8).map(":".join)

SHORT = ["".join(chars) for size in range(7) for chars in product("ab:", repeat=size)]
SHORT_PATTERN = st.text(alphabet="ab:*?", max_size=3)
# With five colons in front, the rest of a pattern is in the resource part
PREFIX = st.sampled_from(["", ":::::"])
FILLERS = ["", "a", "b", ":", "/", "ab", "a:b", "::", "*", "?", "a*", ":*:"]


PLACES = st.sampled_from([ALLOWED, EXCLUDED, DENIED])
Place = tuple[bool, bool]


def stands(place: Place) -> dict[str, bool]:
    """The keyword arguments that tell the matcher where a pattern stands."""
    return {"not_resource": place[0], "deny": place[1]}


def candidate_readings(place: Place) -> list[dict[str, bool]]:
    """Every way the colon rule may turn out to read a pattern at ``place``.

    Each is a set of arguments of ``reference_match``. The Resource pattern of
    an Allow statement has one reading. A NotResource pattern has the narrowest
    one, the one that also crosses in the resource part (open point 1) and the
    widest. The Resource pattern of a Deny statement may be read in any of
    those ways, or as narrowly as the recording proves (open point 2).
    """
    wide: dict[str, bool] = {}
    if place == ALLOWED:
        return [wide]
    excluded = [{"narrow": True}, {"narrow": True, "resource_part": True}, wide]
    return excluded if place[0] else [{"narrow": True, "deny": True}, *excluded]


@cache
def _language(prefix: str, pattern: str, reading: tuple[tuple[str, bool], ...]) -> frozenset[str]:
    return frozenset(
        text for text in SHORT if reference_match(prefix + pattern, prefix + text, **dict(reading))
    )


def language(prefix: str, pattern: str, **reading: bool) -> frozenset[str]:
    """The short texts a pattern matches when both follow ``prefix``.

    Without arguments every wildcard matches any character: the one reading of
    the Resource pattern of an Allow statement and the widest reading of every
    other pattern. ``reading`` picks another one, see ``reference_match``.
    """
    return _language(prefix, pattern, tuple(sorted(reading.items())))


def narrowest(prefix: str, pattern: str, place: Place) -> frozenset[str]:
    """The short texts a pattern at ``place`` matches under its narrowest reading."""
    return language(prefix, pattern, **candidate_readings(place)[0])


def readings(pattern: str, text: str, place: Place) -> set[bool]:
    """What the narrowest and the widest reading of a pattern at ``place`` say about a text."""
    return {
        reference_match(pattern, text),
        reference_match(pattern, text, **candidate_readings(place)[0]),
    }


class TestAgainstReference:
    @PROPERTY
    @given(PATTERN, TEXT)
    def test_arn_match_equals_the_reference(self, pattern: str, text: str) -> None:
        expected = YES if reference_match(pattern, text) else NO
        assert match_arn(pattern, text) is expected
        excluded = reference_exclusion_match(pattern, text)
        assert match_arn(pattern, text, not_resource=True) is excluded
        assert match_arn(pattern, text, not_resource=True, deny=True) is excluded
        assert match_arn(pattern, text, deny=True) is reference_deny_match(pattern, text)

    @PROPERTY
    @given(PATTERN, TEXT, PLACES)
    def test_the_answer_is_maybe_exactly_where_the_candidate_readings_differ(
        self, pattern: str, text: str, place: Place
    ) -> None:
        # YES only when every reading matches, NO only when none does. The readings
        # in between the narrowest and the widest never decide: they lie between
        answers = {
            reference_match(pattern, text, **reading) for reading in candidate_readings(place)
        }
        verdict = match_arn(pattern, text, **stands(place))
        assert verdict is (MAYBE if len(answers) == 2 else YES if answers == {True} else NO)

    @PROPERTY
    @given(PATTERN, st.data())
    def test_a_pattern_matches_text_drawn_from_it(self, pattern: str, data: st.DataObject) -> None:
        text = "".join(
            data.draw(st.sampled_from(["", "a", "ab", "b/a"]))
            if char == "*"
            else data.draw(st.sampled_from(["a", "b", "/"]))
            if char == "?"
            else char
            for char in pattern
        )
        # No wildcard was given a colon, so every reading matches
        assert match_arn(pattern, text) is YES
        assert match_arn(pattern, text, not_resource=True) is YES
        assert match_arn(pattern, text, deny=True) is YES

    @PROPERTY
    @given(PATTERN, st.data())
    def test_a_resource_pattern_matches_text_drawn_from_it_with_colons(
        self, pattern: str, data: st.DataObject
    ) -> None:
        text = "".join(
            data.draw(st.sampled_from(["", ":", "a:b", "::"]))
            if char == "*"
            else data.draw(st.sampled_from(["a", ":"]))
            if char == "?"
            else char
            for char in pattern
        )
        assert match_arn(pattern, text) is YES
        assert match_arn(pattern, text, not_resource=True) is not NO
        assert match_arn(pattern, text, deny=True) is not NO

    @PROPERTY
    @given(st.text(alphabet="aB:*?", max_size=8), st.text(alphabet="Ab:", max_size=8))
    def test_action_match_is_a_case_blind_glob(self, pattern: str, action: str) -> None:
        expected = YES if reference_action_match(pattern, action) else NO
        assert match_action(pattern, action) is expected

    @settings(parent=PROPERTY, max_examples=60)
    @given(PREFIX, SHORT_PATTERN, SHORT_PATTERN)
    def test_overlap_and_cover_agree_with_enumeration(
        self, prefix: str, first: str, second: str
    ) -> None:
        one = language(prefix, first)
        two = language(prefix, second)
        # Two patterns of three characters that share a text share one of six or fewer
        assert arns_overlap(prefix + first, prefix + second) is bool(one & two)
        if arn_covers(prefix + first, prefix + second):
            assert two <= one

    @settings(parent=PROPERTY, max_examples=120)
    @given(PREFIX, SHORT_PATTERN, SHORT_PATTERN, PLACES, PLACES)
    def test_overlap_and_cover_hold_under_every_reading_of_a_pattern(
        self, prefix: str, first: str, second: str, first_place: Place, second_place: Place
    ) -> None:
        outer, inner = prefix + first, prefix + second
        # Overlap is judged by the widest reading of each, which is that of an Allow
        # statement's Resource pattern, whatever the effect
        met = arns_overlap(
            outer, inner, first_not_resource=first_place[0], second_not_resource=second_place[0]
        )
        assert met is bool(language(prefix, first) & language(prefix, second))
        # A cover is proven for the narrowest outside and the widest inside
        if arn_covers(
            outer,
            inner,
            outer_not_resource=first_place[0],
            inner_not_resource=second_place[0],
            outer_deny=first_place[1],
            inner_deny=second_place[1],
        ):
            assert language(prefix, second) <= narrowest(prefix, first, first_place)

    @PROPERTY
    @given(PREFIX, SHORT_PATTERN, SHORT_PATTERN, st.text(alphabet="ab:", max_size=5), PLACES)
    def test_unresolved_pattern_text_never_contradicts_a_verdict(
        self, prefix: str, before: str, after: str, text: str, place: Place
    ) -> None:
        pattern = PolicyValue.of(prefix + before, Unresolved(), after)
        outcomes: set[bool] = set()
        for filler in FILLERS:
            outcomes |= readings(prefix + before + filler + after, prefix + text, place)
        verdict = match_arn(pattern, prefix + text, **stands(place))
        assert verdict is not YES
        if verdict is NO:
            assert outcomes == {False}

    @PROPERTY
    @given(
        PREFIX,
        SHORT_PATTERN,
        st.text(alphabet="ab:", max_size=3),
        st.text("ab:", max_size=3),
        PLACES,
    )
    def test_unresolved_arn_text_never_contradicts_a_verdict(
        self, prefix: str, pattern: str, before: str, after: str, place: Place
    ) -> None:
        arn = PolicyValue.of(prefix + before, Unresolved(), after)
        literal = [filler for filler in FILLERS if "*" not in filler and "?" not in filler]
        outcomes: set[bool] = set()
        for filler in literal:
            outcomes |= readings(prefix + pattern, prefix + before + filler + after, place)
        verdict = match_arn(prefix + pattern, arn, **stands(place))
        if verdict is YES:
            assert outcomes == {True}
        if verdict is NO:
            assert outcomes == {False}

    @PROPERTY
    @given(
        PREFIX,
        SHORT_PATTERN,
        SHORT_PATTERN,
        st.text(alphabet="ab:", max_size=5),
        st.sampled_from([0, 1, 2]),
        st.booleans(),
        PLACES,
    )
    def test_a_pattern_unknown_with_a_colon_count_never_contradicts_a_verdict(
        self,
        prefix: str,
        before: str,
        after: str,
        text: str,
        colons: int,
        literal: bool,
        place: Place,
    ) -> None:
        # The count is of the characters of the unknown text. Text that is not
        # literal may be a wildcard: "*" holds no colon and matches "a:b". Its
        # count is ignored, so there the verdict has to hold for every text
        pattern = PolicyValue.of(
            prefix + before, Unresolved("X", colons=colons, literal=literal), after
        )
        fillers = [
            filler
            for filler in FILLERS
            if not (literal and (filler.count(":") != colons or has_wildcard(filler)))
        ]
        outcomes: set[bool] = set()
        for filler in fillers:
            outcomes |= readings(prefix + before + filler + after, prefix + text, place)
        verdict = match_arn(pattern, prefix + text, **stands(place))
        assert verdict is not YES
        if verdict is NO:
            assert outcomes <= {False}

    @PROPERTY
    @given(
        PREFIX,
        SHORT_PATTERN,
        st.text(alphabet="ab:", max_size=3),
        st.text("ab:", max_size=3),
        st.sampled_from([0, 1, 2]),
        PLACES,
    )
    def test_an_arn_unknown_with_a_colon_count_never_contradicts_a_verdict(
        self, prefix: str, pattern: str, before: str, after: str, colons: int, place: Place
    ) -> None:
        arn = PolicyValue.of(prefix + before, Unresolved("X", colons=colons), after)
        fillers = [f for f in FILLERS if f.count(":") == colons and not has_wildcard(f)]
        outcomes: set[bool] = set()
        for filler in fillers:
            outcomes |= readings(prefix + pattern, prefix + before + filler + after, place)
        verdict = match_arn(prefix + pattern, arn, **stands(place))
        if verdict is YES:
            assert outcomes <= {True}
        if verdict is NO:
            assert outcomes <= {False}

    @PROPERTY
    @given(
        PREFIX,
        SHORT_PATTERN,
        SHORT_PATTERN,
        st.text(alphabet="ab:", max_size=2),
        st.text(alphabet="ab:", max_size=2),
        st.sampled_from([None, 0, 1]),
        st.booleans(),
        st.booleans(),
        PLACES,
    )
    def test_a_reference_shared_by_a_pattern_and_an_arn_never_contradicts_a_verdict(
        self,
        prefix: str,
        before: str,
        after: str,
        arn_before: str,
        arn_after: str,
        colons: int | None,
        pattern_literal: bool,
        arn_literal: bool,
        place: Place,
    ) -> None:
        # One reference is one text: a promise made on either side holds for both
        literal = pattern_literal or arn_literal
        pattern = PolicyValue.of(
            prefix + before, Unresolved("X", colons=colons, literal=pattern_literal), after
        )
        arn = PolicyValue.of(
            prefix + arn_before, Unresolved("X", colons=colons, literal=arn_literal), arn_after
        )
        fillers = [
            filler
            for filler in FILLERS
            if (colons is None or filler.count(":") == colons)
            and not (literal and has_wildcard(filler))
        ]
        outcomes: set[bool] = set()
        for filler in fillers:
            outcomes |= readings(
                prefix + before + filler + after,
                prefix + arn_before + filler + arn_after,
                place,
            )
        verdict = match_arn(pattern, arn, **stands(place))
        if verdict is YES:
            # Text that may be a policy variable does not match its own characters
            assert literal and outcomes <= {True}
        if verdict is NO:
            assert outcomes <= {False}

    @settings(parent=PROPERTY, max_examples=400)
    @given(
        PREFIX,
        st.one_of(SHORT_PATTERN, st.sampled_from(["*:", ":::::", "a:*:"])),
        SHORT_PATTERN,
        st.one_of(SHORT_PATTERN, st.sampled_from(["*:", ":::::", "a:*:"])),
        SHORT_PATTERN,
        st.sampled_from([None, 0, 1]),
        st.booleans(),
        PLACES,
        PLACES,
    )
    # In a NotResource element, with "?" for the unknown, ":::::?" matches six
    # colons and "*:?" read narrowly does not
    @example("", "*:", "", ":::::", "", None, False, EXCLUDED, EXCLUDED)
    @example("", "*:", "", ":::::", "", 0, False, EXCLUDED, EXCLUDED)
    @example("", "*:", "", ":::::", "", None, False, EXCLUDED, ALLOWED)
    # With "*" for the unknown, "a:*" ends in the star that a Deny lets cross and
    # "a:**" read narrowly lets only its last star cross: still the same texts.
    # With "?" for it, "?" before the end of "a:?*" stops at a colon in one reading
    @example("", "a:", "*", "a:", "", None, False, DENIED, DENIED)
    @example("", "", "", "", "", None, False, DENIED, ALLOWED)
    @example("", "", "", "", "", None, False, ALLOWED, DENIED)
    @example("", "", "", "", "", None, False, DENIED, EXCLUDED)
    @example(":::::", "", ":*", "", ":a", None, False, EXCLUDED, EXCLUDED)
    def test_a_shared_unknown_never_proves_a_cover_that_some_text_breaks(
        self,
        prefix: str,
        before: str,
        after: str,
        other_before: str,
        other_after: str,
        colons: int | None,
        literal: bool,
        outer_place: Place,
        inner_place: Place,
    ) -> None:
        shared = Unresolved("X", colons=colons, literal=literal)
        outer = PolicyValue.of(prefix + before, shared, after)
        inner = PolicyValue.of(prefix + other_before, shared, other_after)
        if not arn_covers(
            outer,
            inner,
            outer_not_resource=outer_place[0],
            inner_not_resource=inner_place[0],
            outer_deny=outer_place[1],
            inner_deny=inner_place[1],
        ):
            return
        for filler in FILLERS:
            # Only of text that stands for itself is the colon count taken as given
            if literal and (
                (colons is not None and filler.count(":") != colons) or has_wildcard(filler)
            ):
                continue
            outside, inside = before + filler + after, other_before + filler + other_after
            if outer_place == inner_place:
                # Two patterns at one place are read by one rule, whichever it is
                for reading in candidate_readings(outer_place):
                    held = language(prefix, outside, **reading)
                    assert language(prefix, inside, **reading) <= held, (filler, reading)
            else:
                # The narrowest reading outside has to hold what the widest inside matches
                assert language(prefix, inside) <= narrowest(prefix, outside, outer_place), filler


# Patterns for the set comparisons: plain text, wildcards at either end and in
# the middle, references, and the patterns that match everything or nothing known
REFERENCE = Unresolved("Bucket.Arn", colons=5, literal=True, node=True)
TYPED_NAME = PolicyValue.of("arn:aws:s3:::", Unresolved("Name"))
SET_PATTERNS: list[PolicyValue | str] = [
    "*",
    "**",
    "",
    "arn:aws:s3:::a/x",
    "arn:aws:s3:::a/y",
    "arn:aws:s3:::b/x",
    "arn:aws:s3:::a/*",
    "arn:aws:s3:::a*",
    "arn:aws:s3:::*/x",
    "arn:aws:s3:::?/x",
    "arn:aws:s3:::a/?",
    "arn:aws:s3:*",
    "arn:aws:s3:::*",
    "arn:aws:iam::1:role/r",
    "arn:aws:iam::*:role/r",
    "arn:aws:iam:*:role/?",
    PolicyValue.of(REFERENCE),
    PolicyValue.of(REFERENCE, "/*"),
    PolicyValue.of(REFERENCE, "/x"),
    TYPED_NAME,
    PolicyValue.unresolved(),
]
PATTERN_LISTS = st.lists(st.sampled_from(SET_PATTERNS), max_size=4)


class TestArnSets:
    @PROPERTY
    @given(PATTERN_LISTS, PATTERN_LISTS, PLACES, PLACES)
    # Typed text is not known to reach alike in an Allow and in a Deny pattern, so
    # the place of each set has to reach the comparison of every pair
    @example([TYPED_NAME], [TYPED_NAME], ALLOWED, DENIED)
    @example([TYPED_NAME], [TYPED_NAME], DENIED, ALLOWED)
    @example([TYPED_NAME], [TYPED_NAME], DENIED, DENIED)
    @example([TYPED_NAME], [TYPED_NAME], EXCLUDED, DENIED)
    def test_two_sets_answer_what_their_pairs_answer(
        self,
        outer: list[PolicyValue | str],
        inner: list[PolicyValue | str],
        outer_place: Place,
        inner_place: Place,
    ) -> None:
        wide = ArnSet(outer, **stands(outer_place))
        narrow = ArnSet(inner, **stands(inner_place))

        def covers(one: PolicyValue | str, other: PolicyValue | str) -> bool:
            return arn_covers(
                one,
                other,
                outer_not_resource=outer_place[0],
                inner_not_resource=inner_place[0],
                outer_deny=outer_place[1],
                inner_deny=inner_place[1],
            )

        def overlaps(one: PolicyValue | str, other: PolicyValue | str) -> bool:
            return arns_overlap(
                one, other, first_not_resource=outer_place[0], second_not_resource=inner_place[0]
            )

        covered = all(any(covers(o, p) for o in outer) for p in inner)
        overlap = any(overlaps(o, p) for o in outer for p in inner)
        assert arn_set_covers(wide, narrow) is covered
        assert arn_sets_overlap(wide, narrow) is overlap
        assert arn_sets_overlap(narrow, wide) is overlap
        everything = any(
            arn_covers(o, "*", outer_not_resource=outer_place[0], outer_deny=outer_place[1])
            for o in outer
        )
        assert wide.everything is everything

    def test_plain_text_is_found_by_lookup_and_counted_once(self) -> None:
        prepared = ArnSet([BUCKET, BUCKET, BUCKET + "/*", PolicyValue.of(BUCKET_REF)])
        assert prepared.literals == frozenset({BUCKET})
        assert len(prepared) == 3 and not prepared.everything
        assert len(ArnSet([])) == 0 and not ArnSet([])

    @pytest.mark.parametrize(
        ("pattern", "everything"),
        [
            pytest.param("*", True, id="a star"),
            pytest.param("***", True, id="stars only"),
            pytest.param("?", False, id="a question mark is one character, not any text"),
            pytest.param("??", False, id="two are two characters"),
            pytest.param("?*", False, id="a question mark and a star need one character"),
            pytest.param("*?*", False, id="also between stars"),
        ],
    )
    def test_only_stars_match_everything(self, pattern: str, everything: bool) -> None:
        prepared = ArnSet([pattern])
        assert prepared.everything is everything
        # What the flag stands for: every text, the empty one and unresolved ones included
        assert (match_arn(pattern, "") is YES) is everything
        assert (
            arn_set_covers(prepared, ArnSet([BUCKET, "", PolicyValue.unresolved()])) is everything
        )

    def test_an_empty_set_is_covered_by_anything_and_overlaps_nothing(self) -> None:
        empty, star = ArnSet([]), ArnSet(["*"])
        assert arn_set_covers(empty, empty) and arn_set_covers(star, empty)
        assert not arn_set_covers(empty, star)
        assert not arn_sets_overlap(empty, star) and not arn_sets_overlap(star, empty)

    def test_patterns_that_fit_at_both_ends_are_still_compared_in_the_middle(self) -> None:
        # The text they start and end with only says which pairs need no look
        one, two = ArnSet(["arn:aws:s3:::?/x"]), ArnSet(["arn:aws:s3:::??/x"])
        text = ArnSet(["arn:aws:s3:::ab/x"])
        for first, second in ((one, text), (text, one), (one, two), (two, one)):
            assert not arn_sets_overlap(first, second)
            assert not arn_set_covers(first, second)
        assert arn_sets_overlap(two, text) and arn_set_covers(two, text)

    def test_a_value_over_the_cap_is_refused(self) -> None:
        with pytest.raises(MatchLimitError, match="cap"):
            ArnSet(["a" * (MAX_PATTERN_LENGTH + 1)])


COLON_FREE = Unresolved("Name", colons=0)
PLAIN_NAME = Unresolved("Name", colons=0, literal=True)


class TestWhatTheColonCountMeans:
    """``Unresolved.colons`` counts characters, and counts only where text stands for itself."""

    def test_in_a_pattern_an_unknown_without_a_colon_may_still_match_one(self) -> None:
        # It may be "*", which holds no colon and matches text that does
        pattern = PolicyValue.of("arn:aws:s3:::", COLON_FREE)
        assert match_arn(pattern, "arn:aws:s3:::b/k:v") is MAYBE
        assert reference_match("arn:aws:s3:::*", "arn:aws:s3:::b/k:v")
        assert arns_overlap(pattern, "arn:aws:s3:::b/k:v") is True
        assert arn_covers("arn:aws:iam::1*2:role/a", PolicyValue.of(COLON_FREE)) is False

    def test_in_a_pattern_a_literal_unknown_without_a_colon_matches_none(self) -> None:
        pattern = PolicyValue.of("arn:aws:s3:::", PLAIN_NAME)
        assert match_arn(pattern, "arn:aws:s3:::b/k:v") is NO
        assert match_arn(pattern, "arn:aws:s3:::b/k") is MAYBE
        assert arns_overlap(pattern, "arn:aws:s3:::b/k:v") is False
        inner = PolicyValue.of("arn:aws:iam::1", PLAIN_NAME, "2:role/a")
        assert arn_covers("arn:aws:iam::1*2:role/a", inner) is True

    def test_in_literal_text_an_unknown_without_a_colon_holds_none(self) -> None:
        # The ARN is text, so a NotResource star that stops at a colon can take all
        # of it, whether or not the text is also promised to hold no wildcard
        guard = "arn:aws:iam::1*2:role/a"
        for name in (COLON_FREE, PLAIN_NAME):
            arn = PolicyValue.of("arn:aws:iam::1", name, "2:role/a")
            assert match_arn(guard, arn, not_resource=True) is YES
            assert match_arn(guard, arn) is YES
            assert texts_equal(PolicyValue.of(name), "a:b") is NO
            assert texts_equal(PolicyValue.of(name), "ab") is MAYBE
        unknown = PolicyValue.of("arn:aws:iam::1", Unresolved("Name"), "2:role/a")
        assert match_arn(guard, unknown, not_resource=True) is MAYBE
        # A Resource star takes a colon as well, so there the count does not matter
        assert match_arn(guard, unknown) is YES

    def test_the_count_of_literal_text_places_what_follows_in_a_pattern(self) -> None:
        # Two NotResource patterns read typed text alike when it stands at the same
        # place, and the segment is part of the place: open point 1 turns on it.
        # The colons of literal text before it are counted to find the segment
        typed = Unresolved("Typed")

        def reads_alike_after(before: Unresolved) -> bool:
            outer = PolicyValue.of(before, "/", typed, ":*")
            inner = PolicyValue.of(before, "/", typed, ":y")
            return arn_covers(outer, inner, outer_not_resource=True, inner_not_resource=True)

        whole_arn = Unresolved("Bucket.Arn", colons=5, literal=True)
        assert reads_alike_after(whole_arn)
        assert reads_alike_after(PLAIN_NAME)
        # With the count unknown the typed text may stand in any segment
        assert not reads_alike_after(Unresolved("Name", literal=True))
        # A star that a colon follows is undecided in every segment the count puts it
        # in, the resource part included, and a Resource star crosses in all of them
        for before in (whole_arn, PLAIN_NAME, Unresolved("Name", literal=True)):
            pattern, text = PolicyValue.of(before, "/*:z"), PolicyValue.of(before, "/a:b:z")
            assert match_arn(pattern, text, not_resource=True) is MAYBE
            assert match_arn(pattern, text) is YES
        # A star that no colon follows matches one wherever it stands
        text = PolicyValue.of(PLAIN_NAME, "/a:bz")
        assert match_arn(PolicyValue.of(PLAIN_NAME, "/*z"), text, not_resource=True) is YES

    def test_the_count_of_text_that_may_be_a_wildcard_or_a_variable_places_nothing(self) -> None:
        # "${aws:PrincipalTag/x}" holds one colon and its value may hold any number,
        # so the characters of typed text do not say where what follows it stands
        typed, later = Unresolved("Typed", colons=5), Unresolved("Later")

        def excluded_covers(one: PolicyValue, other: PolicyValue) -> bool:
            return arn_covers(one, other, outer_not_resource=True, inner_not_resource=True)

        outer = PolicyValue.of(typed, "/*:x")
        assert excluded_covers(outer, PolicyValue.of(typed, "/ab:x")) is True
        assert excluded_covers(outer, PolicyValue.of(typed, "/a:b:x")) is False
        after_typed = (
            PolicyValue.of(typed, "/", later, ":*"),
            PolicyValue.of(typed, "/", later, ":y"),
        )
        assert not excluded_covers(*after_typed)
        # Text that stands for itself, with the same count, does place what follows
        whole = Unresolved("Typed", colons=5, literal=True)
        after_whole = (
            PolicyValue.of(whole, "/", later, ":*"),
            PolicyValue.of(whole, "/", later, ":y"),
        )
        assert excluded_covers(*after_whole)
        # In the Resource element of an Allow statement place says nothing about reach
        assert arn_covers(outer, PolicyValue.of(typed, "/a:b:x")) is True
        assert arn_covers(*after_typed)

    def test_text_that_follows_a_not_resource_wildcard_may_hide_a_colon(self) -> None:
        # Whether a colon follows decides the reach of a NotResource wildcard
        arn = PolicyValue.of("a:b", PLAIN_NAME)
        assert match_arn(PolicyValue.of("a*b", PLAIN_NAME), arn, not_resource=True) is YES
        counted = Unresolved("Tail", colons=1, literal=True)
        with_colon = PolicyValue.of("a:b", counted)
        assert match_arn(PolicyValue.of("a*b", counted), with_colon, not_resource=True) is MAYBE
        for hides in (Unresolved("Tail", literal=True), Unresolved("Tail")):
            unknown = PolicyValue.of("a:b", hides)
            assert match_arn(PolicyValue.of("a*b", hides), unknown, not_resource=True) is MAYBE
        # Known text after unresolved text settles it again
        late = PolicyValue.of("a*b", Unresolved("Tail"), ":c")
        assert match_arn(late, PolicyValue.of("a:b", PLAIN_NAME, ":c"), not_resource=True) is MAYBE
        assert match_arn(late, "a:bx:c") is MAYBE

    def test_an_action_unknown_may_be_a_wildcard_too(self) -> None:
        assert match_action(PolicyValue.of("s3", COLON_FREE), "s3:GetObject") is MAYBE
        assert match_action(PolicyValue.of("s3", PLAIN_NAME), "s3:GetObject") is NO
        assert actions_overlap(PolicyValue.of("s3", COLON_FREE), "s3:GetObject") is True

    def test_the_same_reference_is_the_same_text_whatever_else_is_known_of_it(self) -> None:
        assert texts_equal(PolicyValue.of(COLON_FREE), PolicyValue.of(PLAIN_NAME)) is YES
        assert texts_equal(PolicyValue.of(COLON_FREE, "a"), PolicyValue.of(PLAIN_NAME)) is MAYBE
        assert texts_equal(PolicyValue.of(Unresolved("N")), PolicyValue.of(Unresolved("N"))) is YES


class TestWhatASharedReferenceProves:
    """One reference is one text; what follows depends on what the text may be."""

    def test_a_pattern_matches_its_own_text_only_when_the_text_stands_for_itself(self) -> None:
        # In a 2012-10-17 policy "${aws:username}" stands for the name of the
        # caller, so the pattern does not match the characters it is written with
        typed, plain = Unresolved("X"), Unresolved("X", literal=True)
        assert match_arn(PolicyValue.of(typed), PolicyValue.of(typed)) is MAYBE
        assert (
            match_arn(PolicyValue.of("a/", typed, "/*"), PolicyValue.of("a/", typed, "/b")) is MAYBE
        )
        for pattern, arn in ((plain, plain), (typed, plain), (plain, typed)):
            assert match_arn(PolicyValue.of(pattern), PolicyValue.of(arn)) is YES, (pattern, arn)
        # Another reference promises nothing about this one
        other = Unresolved("Y", literal=True)
        assert match_arn(PolicyValue.of(typed, other), PolicyValue.of(typed, other)) is MAYBE

    def test_a_reference_is_not_taken_for_another_whatever_it_is_called(self) -> None:
        # The names a matcher gives its tokens must not be forgeable by a reference
        forged = Unresolved("resource\0X", literal=True)
        typed = Unresolved("X")
        outer = PolicyValue.of("a:b:c:d:e:", forged)
        inner = PolicyValue.of("a:b:c:d:e:", typed)
        assert arn_covers(outer, inner) is False
        assert arn_covers(inner, outer) is False
        equals = Unresolved("=X")
        assert (
            arn_covers(PolicyValue.of(equals), PolicyValue.of(Unresolved("X", literal=True)))
            is False
        )
        assert (
            match_arn(PolicyValue.of(equals), PolicyValue.of(Unresolved("X", literal=True)))
            is MAYBE
        )

    def test_between_resource_patterns_a_shared_unknown_covers_wherever_it_stands(self) -> None:
        # A wildcard of a Resource pattern reaches the same at every place, so
        # whatever the text holds means the same in both patterns
        name = Unresolved("X")
        outer, inner = PolicyValue.of("*:", name), PolicyValue.of("a:b:c:d:e:", name)
        assert arn_covers(outer, inner) is True
        assert arn_covers(PolicyValue.of("a:", name, "*"), PolicyValue.of("a:", name, ":y"))
        assert arn_covers(PolicyValue.of("a:", name, name), PolicyValue.of("a:", name, name))
        hidden = Unresolved("H")
        assert arn_covers(PolicyValue.of(hidden, ":", name), PolicyValue.of(hidden, ":", name))
        # It is still that text and no other
        assert not arn_covers(PolicyValue.of("a:", name), PolicyValue.of("a:", Unresolved("Y")))
        assert not arn_covers(PolicyValue.of("a:", name), PolicyValue.of("a:", Unresolved()))
        # A policy variable has one value in one request, so it covers itself too
        variable = Unresolved("${aws:username}")
        home = PolicyValue.of("arn:aws:s3:::b/", variable, "/*")
        assert arn_covers(home, PolicyValue.of("arn:aws:s3:::b/", variable, "/x")) is True
        assert match_arn(home, PolicyValue.of("arn:aws:s3:::b/", variable, "/x")) is MAYBE

    def test_between_not_resource_patterns_it_covers_only_from_the_same_place(self) -> None:
        def covers(one: PolicyValue, other: PolicyValue) -> bool:
            return arn_covers(one, other, outer_not_resource=True, inner_not_resource=True)

        name, plain = Unresolved("X"), Unresolved("X", literal=True)
        # With X = "?" the inner pattern matches "a:b:c:d:e::": after five colons a
        # question mark takes a colon. Read narrowly the outer one does not match it,
        # because its star stops at the first colon
        assert reference_match("a:b:c:d:e:?", "a:b:c:d:e::", narrow=True)
        assert not reference_match("*:?", "a:b:c:d:e::", narrow=True)
        outer, inner = PolicyValue.of("*:", name), PolicyValue.of("a:b:c:d:e:", name)
        assert covers(outer, inner) is False
        # Text without a wildcard reaches the same wherever it stands, and one
        # promise is enough for both patterns
        prefix = PolicyValue.of("a:b:c:d:e:*", plain)
        assert covers(prefix, PolicyValue.of("a:b:c:d:e:f", plain)) is True
        assert covers(prefix, PolicyValue.of("a:b:c:d:e:f", name)) is True
        assert covers(PolicyValue.of("a:b:c:d:e:*", name), PolicyValue.of("a:b:c:d:e:f", plain))
        # The same place: the resource part, or the same segment followed alike
        assert covers(PolicyValue.of("a:b:c:d:e:", name, "/*"), inner) is False
        assert covers(
            PolicyValue.of("a:b:c:d:e:", name, "/*"), PolicyValue.of("a:b:c:d:e:", name, "/y")
        )
        assert covers(PolicyValue.of("a:", name, ":*"), PolicyValue.of("a:", name, ":y"))
        assert covers(PolicyValue.of("a:", name, "/*"), PolicyValue.of("a:", name, "/y"))
        # Followed by a colon in one and by the end in the other: not alike
        assert not covers(PolicyValue.of("a:", name, "*"), PolicyValue.of("a:", name, ":y"))
        assert not covers(PolicyValue.of("a:", name, ":*"), PolicyValue.of("a:", name))
        # Followed by text in which a colon comes later, or does not: not alike either
        assert not covers(PolicyValue.of("a:", name, "/*"), PolicyValue.of("a:", name, "/:y"))
        assert not covers(PolicyValue.of("a:", name, name), PolicyValue.of("a:", name, name))
        hidden = Unresolved("H")
        assert not covers(PolicyValue.of(hidden, ":", name), PolicyValue.of(hidden, ":", name))
        # Followed by a reference, also one that holds no colon and no wildcard: what
        # comes right after the text is not known, so neither is the place
        counted = Unresolved("L", colons=0, literal=True)
        before_reference = PolicyValue.of("a:", name, counted)
        assert not covers(before_reference, before_reference)
        assert arn_covers(before_reference, before_reference)
        # A star before the text is not known to have no colon after it, in the
        # resource part either, so it does not take the colon of "f:"
        assert not covers(PolicyValue.of("a:b:c:d:e:*", name), PolicyValue.of("a:b:c:d:e:f:", name))
        assert covers(PolicyValue.of("a:b:c:d:e:*", name), PolicyValue.of("a:b:c:d:e:f", name))
        # A Resource pattern of an Allow statement has one reading and a NotResource
        # pattern two, in every segment (open point 1): the text is not known to
        # reach alike in both, neither early nor late in the pattern
        late, early = PolicyValue.of("a:b:c:d:e:", name), PolicyValue.of("a:", name)
        for value in (late, early):
            assert not arn_covers(value, value, outer_not_resource=True)
            assert not arn_covers(value, value, inner_not_resource=True)
        assert not arn_covers(PolicyValue.of("*", name), late, inner_not_resource=True)
        # Text that stands for itself reaches alike wherever it is read
        for value in (PolicyValue.of("a:b:c:d:e:", plain), PolicyValue.of("a:", plain)):
            assert arn_covers(value, value, outer_not_resource=True)
            assert arn_covers(value, value, inner_not_resource=True)

    def test_between_deny_and_allow_patterns_it_covers_only_when_it_stands_for_itself(self) -> None:
        # The Resource pattern of a Deny statement has two readings (open point 2), so
        # typed text is not known to reach in it as it does in an Allow statement
        name, plain = Unresolved("X"), Unresolved("X", literal=True)
        for written in (PolicyValue.of(name), PolicyValue.of("a:b:c:d:e:", name, "/*")):
            assert arn_covers(written, written)
            assert not arn_covers(written, written, outer_deny=True)
            assert not arn_covers(written, written, inner_deny=True)
            # Two Deny patterns are read by one rule, whichever it is
            assert arn_covers(written, written, outer_deny=True, inner_deny=True)
        # ... but not when the text ends one pattern and not the other: a star that
        # ends the text ends the pattern only in the first
        ends, goes_on = PolicyValue.of("a:", name), PolicyValue.of("a:", name, "*")
        assert arn_covers(goes_on, ends)
        assert not arn_covers(goes_on, ends, outer_deny=True, inner_deny=True)
        # A Deny pattern and a NotResource pattern are read by different rules
        both = PolicyValue.of("a:", name, "/*")
        assert not arn_covers(both, both, outer_deny=True, inner_not_resource=True)
        assert not arn_covers(both, both, outer_not_resource=True, inner_deny=True)
        # Text that stands for itself means the same under every reading
        for written in (PolicyValue.of(plain), PolicyValue.of("a:b:c:d:e:", plain, "/*")):
            assert arn_covers(written, written, outer_deny=True)
            assert arn_covers(written, written, inner_deny=True)
        assert arn_covers(
            PolicyValue.of(plain, "/*"), PolicyValue.of(name, "/x:y"), outer_deny=True
        )

    def test_in_an_action_a_shared_unknown_covers_wherever_it_stands(self) -> None:
        verb = Unresolved("Verb")
        assert action_covers(PolicyValue.of("s3:", verb, "*"), PolicyValue.of("s3:", verb, "Acl"))
        assert not action_covers(
            PolicyValue.of("s3:", verb), PolicyValue.of("s3:", Unresolved("V"))
        )


class TestDecisionsThatMutantsChanged:
    def test_a_star_before_unresolved_text_is_not_known_to_have_no_colon_after_it(self) -> None:
        # `_colon_after`: read as "no colon follows", the star of a NotResource
        # pattern would cross the colons and prove a match
        name = Unresolved("X", literal=True)
        pattern = PolicyValue.of("arn:aws:*", name)
        arn = PolicyValue.of("arn:aws:s3:::b", name)
        assert match_arn(pattern, arn, not_resource=True) is MAYBE
        # With X = "a:c" a colon follows the star, which then stops at one
        assert not reference_match("arn:aws:*a:c", "arn:aws:s3:::ba:c", narrow=True)
        assert reference_match("arn:aws:*abc", "arn:aws:s3:::babc", narrow=True)
        # In a Resource element the star crosses whatever follows
        assert match_arn(pattern, arn) is YES

    def test_a_colon_in_the_text_left_out_at_the_end_still_follows_a_wildcard(self) -> None:
        # The line `later = True if index < last_colon else ...` in _compile looks at
        # the whole pattern, the part that both values end with included
        assert match_arn("a*b:c", "a:b:c", not_resource=True) is MAYBE
        assert match_arn("a*b", "a:b", not_resource=True) is YES
        assert match_arn("a?b:c", "a:b:c", not_resource=True) is MAYBE

    def test_a_question_mark_meets_a_colon_from_either_side(self) -> None:
        # The line `return second[2] or first[1] != ":"` in _singles_meet
        colon = "arn:aws:logs:us-east-1:1:log-group:a:b*"
        mark = "arn:aws:logs:us-east-1:1:log-group:a?*"
        assert reference_match(mark, "arn:aws:logs:us-east-1:1:log-group:a:b")
        assert arns_overlap(colon, mark) is True
        assert arns_overlap(mark, colon) is True
        # Before the resource part it does as well, in either element
        for excluded in (False, True):
            for one, other in (("arn:aws:logs:a:b*", "arn:aws:logs:a?*"),) * 2:
                met = arns_overlap(
                    one, other, first_not_resource=excluded, second_not_resource=excluded
                )
                assert met is True
        # One that stops at a colon meets no colon: the narrow reading of a pattern
        # is what a proof uses, and a proof must not take the colon for it
        assert not arn_covers("a?b:c", "a:b:c", outer_not_resource=True)
        assert arn_covers("a?b:c", "axb:c", outer_not_resource=True)


NODE_ARN = Unresolved("Memory.Arn", colons=5, literal=True, node=True)
NODE_ID = Unresolved("Runtime.AgentRuntimeId", colons=0, literal=True, node=True)
BUCKET_NAME = Unresolved("Bucket.Name", colons=0, literal=True, node=True)
PARAMETER = Unresolved("BucketParam")
# Pseudo parameters as a resolver marks them: literal text, and no node
IN_PARTITION = Unresolved("AWS::Partition", colons=0, literal=True)
IN_REGION = Unresolved("AWS::Region", colons=0, literal=True)
IN_ACCOUNT = Unresolved("AWS::AccountId", colons=0, literal=True)
RUNTIME_PREFIX = (
    "arn:",
    IN_PARTITION,
    ":bedrock-agentcore:",
    IN_REGION,
    ":",
    IN_ACCOUNT,
    ":runtime/",
)
COMPOSED = (*RUNTIME_PREFIX, NODE_ID)

Parts = tuple[str | Unresolved, ...]


def value(*parts: str | Unresolved) -> PolicyValue:
    return PolicyValue.of(*parts)


def no_resource(kind: ScopeKind) -> ResourceScope:
    """A scope of a kind that is about no single resource."""
    return ResourceScope(kind)


def literal(*parts: str | Unresolved) -> ResourceScope:
    return ResourceScope(ScopeKind.LITERAL, resource=value(*parts))


def exactly(node: Unresolved) -> ResourceScope:
    """The scope of a pattern that is ``node`` and nothing else."""
    return ResourceScope(ScopeKind.REFERENCE, node.ref, resource=value(node))


def in_text(before: Parts, node: Unresolved, after: Parts) -> ResourceScope:
    whole = value(*before, node, *after)
    return ResourceScope(
        ScopeKind.REFERENCE_IN_TEXT, node.ref, value(*before), value(*after), whole
    )


def below(before: Parts, node: Unresolved, after: Parts) -> ResourceScope:
    named = value(*before, node)
    return ResourceScope(
        ScopeKind.REFERENCE_SUBRESOURCES, node.ref, value(*before), value(*after), named
    )


EVERYTHING, GLOB, UNKNOWN = (
    no_resource(ScopeKind.EVERYTHING),
    no_resource(ScopeKind.GLOB),
    no_resource(ScopeKind.UNKNOWN),
)
SQS = "arn:aws:sqs:us-east-1:111122223333:"


class TestClassifyResource:
    @pytest.mark.parametrize(
        ("pattern", "expected"),
        [
            pytest.param("*", EVERYTHING, id="a lone star is everything"),
            pytest.param("**", EVERYTHING, id="two stars are one"),
            pytest.param(BUCKET + "/*", GLOB, id="a star is a glob"),
            pytest.param(BUCKET + "/?", GLOB, id="a question mark is a glob"),
            pytest.param("?", GLOB, id="a question mark alone is one character, not everything"),
            pytest.param("arn:*", GLOB, id="nearly everything is still a glob"),
            pytest.param(ROLE, literal(ROLE), id="an ARN without a wildcard"),
            pytest.param("", literal(), id="empty text names nothing else"),
            pytest.param(PolicyValue(), literal(), id="a value without segments is empty text"),
            pytest.param(value(NODE_ARN), exactly(NODE_ARN), id="one node attribute"),
            pytest.param(
                value(BUCKET_NAME),
                exactly(BUCKET_NAME),
                id="one node attribute, whatever it holds: a name is no ARN, which the kind "
                "does not judge",
            ),
            pytest.param(
                value("", NODE_ARN, ""),
                exactly(NODE_ARN),
                id="empty text around the reference is no text",
            ),
            pytest.param(
                value(NODE_ARN, "/*"),
                below((), NODE_ARN, ("/*",)),
                id="a node attribute and a sub-resource glob",
            ),
            pytest.param(
                value(NODE_ARN, ":*"),
                below((), NODE_ARN, (":*",)),
                id="a colon separates a sub-resource too",
            ),
            pytest.param(
                value(NODE_ARN, "/records/?"),
                below((), NODE_ARN, ("/records/?",)),
                id="the wildcard may come late in the suffix and be a question mark",
            ),
            pytest.param(
                value("arn:aws:s3:::", BUCKET_NAME, "/*"),
                below(("arn:aws:s3:::",), BUCKET_NAME, ("/*",)),
                id="text before the reference, and a sub-resource glob after it",
            ),
            pytest.param(
                value(*COMPOSED, "/runtime-endpoint/*"),
                below(RUNTIME_PREFIX, NODE_ID, ("/runtime-endpoint/*",)),
                id="an ARN put together from pseudo parameters, and a sub-resource glob",
            ),
            pytest.param(
                value(NODE_ARN, "/", IN_REGION, "/*"),
                below((), NODE_ARN, ("/", IN_REGION, "/*")),
                id="a literal reference in the sub-resource glob",
            ),
            pytest.param(
                value(NODE_ARN, "/records/1"),
                in_text((), NODE_ARN, ("/records/1",)),
                id="a suffix: a node attribute and a literal sub-resource",
            ),
            pytest.param(
                value(NODE_ARN, "-backup"),
                in_text((), NODE_ARN, ("-backup",)),
                id="a suffix: text right after the node names some other resource",
            ),
            pytest.param(
                value(NODE_ARN, "/"),
                in_text((), NODE_ARN, ("/",)),
                id="a suffix: a separator and nothing after it is text, not a glob",
            ),
            pytest.param(
                value(SQS, BUCKET_NAME),
                in_text((SQS,), BUCKET_NAME, ()),
                id="a prefix: a queue that is called like the bucket is not the bucket",
            ),
            pytest.param(
                value("arn:aws:s3:::logs-", BUCKET_NAME),
                in_text(("arn:aws:s3:::logs-",), BUCKET_NAME, ()),
                id="a prefix: another bucket whose name ends like this one",
            ),
            pytest.param(
                value("arn:aws:s3:::", BUCKET_NAME),
                in_text(("arn:aws:s3:::",), BUCKET_NAME, ()),
                id="a prefix: the ARN of the bucket itself is written the same way",
            ),
            pytest.param(
                value("x", NODE_ARN, "y"),
                in_text(("x",), NODE_ARN, ("y",)),
                id="a prefix and a suffix",
            ),
            pytest.param(
                value(*COMPOSED),
                in_text(RUNTIME_PREFIX, NODE_ID, ()),
                id="an ARN put together from pseudo parameters and a node id",
            ),
            pytest.param(
                value(NODE_ARN, "/", IN_REGION),
                in_text((), NODE_ARN, ("/", IN_REGION)),
                id="a literal reference after the node is text",
            ),
            pytest.param(
                value(IN_REGION, NODE_ARN),
                in_text((IN_REGION,), NODE_ARN, ()),
                id="and so is one before it, with no known text at all",
            ),
            pytest.param(
                value("arn:aws:logs:", IN_REGION, ":", IN_ACCOUNT, ":log-group:/aws/x"),
                literal("arn:aws:logs:", IN_REGION, ":", IN_ACCOUNT, ":log-group:/aws/x"),
                id="pseudo parameters alone leave a literal ARN",
            ),
            pytest.param(
                value("arn:aws:logs:", IN_REGION, ":", IN_ACCOUNT, ":*"),
                GLOB,
                id="pseudo parameters and a star are a glob",
            ),
            pytest.param(
                value(NODE_ARN, "*"), GLOB, id="a star right after the node matches its namesakes"
            ),
            pytest.param(value(NODE_ARN, "?"), GLOB, id="and so does a question mark"),
            pytest.param(
                value(NODE_ARN, "-x/*"),
                GLOB,
                id="text and then a sub-resource glob is below some other resource",
            ),
            pytest.param(
                value(NODE_ARN, IN_REGION, "/*"),
                GLOB,
                id="a reference right after the node is not known to be a separator",
            ),
            pytest.param(value("arn:aws:s3:::*", NODE_ID), GLOB, id="a wildcard before the node"),
            pytest.param(value("*", NODE_ARN, "*"), GLOB, id="a node inside a wildcard"),
            pytest.param(value("*", NODE_ARN), GLOB, id="a node after a wildcard"),
            pytest.param(value("?", NODE_ARN, "/*"), GLOB, id="a wildcard before and a glob after"),
            pytest.param(value(NODE_ARN, "/", NODE_ID), UNKNOWN, id="two node attributes"),
            pytest.param(value(NODE_ARN, NODE_ARN), UNKNOWN, id="the same node attribute twice"),
            pytest.param(
                value(NODE_ARN, "/", NODE_ID, "/*"),
                UNKNOWN,
                id="two node attributes and a glob: not about one node",
            ),
            pytest.param(
                value("*", NODE_ARN, "/", NODE_ID), UNKNOWN, id="two node attributes after a star"
            ),
            pytest.param(PolicyValue.unresolved(), UNKNOWN, id="nothing known"),
            pytest.param(value(PARAMETER), UNKNOWN, id="a parameter"),
            pytest.param(
                value(PARAMETER, "/*"),
                UNKNOWN,
                id="a parameter may hold a wildcard, so no glob is claimed either",
            ),
            pytest.param(value(NODE_ARN, "/", PARAMETER), UNKNOWN, id="a parameter after the node"),
            pytest.param(value(PARAMETER, NODE_ARN), UNKNOWN, id="a parameter before the node"),
            pytest.param(
                value(Unresolved("Memory.Arn", node=True)),
                UNKNOWN,
                id="a node attribute that is not known to be literal",
            ),
            pytest.param(
                value(Unresolved(literal=True, node=True)),
                UNKNOWN,
                id="a node attribute without a name",
            ),
            pytest.param(
                value("arn:aws:s3:::", Unresolved(literal=True)),
                UNKNOWN,
                id="a literal reference without a name",
            ),
        ],
    )
    def test_kinds(self, pattern: PolicyValue | str, expected: ResourceScope) -> None:
        assert classify_resource(pattern) == expected

    @pytest.mark.parametrize(
        "pattern",
        [
            pytest.param(value(SQS, BUCKET_NAME), id="a prefix"),
            pytest.param(value(BUCKET_NAME, "-archive"), id="a suffix"),
            pytest.param(value("arn:aws:s3:::logs-", BUCKET_NAME, "-archive"), id="both"),
            pytest.param(value(BUCKET_NAME, NODE_ID), id="two references"),
            pytest.param(value(BUCKET_NAME, "/", BUCKET_NAME), id="the same reference twice"),
            pytest.param(value("*", BUCKET_NAME, "*"), id="a reference inside a wildcard"),
            pytest.param(value(BUCKET_NAME, "*"), id="a reference before a wildcard"),
            pytest.param(value(BUCKET_NAME, "/*"), id="a reference and a sub-resource glob"),
            pytest.param(value(IN_REGION, BUCKET_NAME), id="a reference after a literal one"),
            pytest.param(value(BUCKET_NAME, PARAMETER), id="a reference before a parameter"),
            pytest.param(value(" ", BUCKET_NAME), id="a reference after one space"),
        ],
    )
    def test_a_pattern_that_holds_a_reference_is_not_taken_for_the_reference(
        self, pattern: PolicyValue
    ) -> None:
        # What the reviewer found: REFERENCE for "contains a reference to the node"
        found = classify_resource(pattern)
        assert found.kind is not ScopeKind.REFERENCE
        assert found != classify_resource(value(BUCKET_NAME))
        # The text beside the reference is kept, or no reference is named at all
        if found.reference:
            assert found.prefix.segments or found.suffix.segments
            assert value(*found.prefix.segments, BUCKET_NAME, *found.suffix.segments) == pattern

    def test_only_a_pattern_that_is_one_reference_and_nothing_else_is_a_reference(self) -> None:
        for node in (NODE_ARN, NODE_ID, BUCKET_NAME):
            for pattern in (value(node), value("", node), value(node, ""), value("", node, "")):
                found = classify_resource(pattern)
                assert found == exactly(node)
                assert not found.prefix.segments and not found.suffix.segments
                assert found.resource == value(node)

    def test_the_resource_of_a_scope_is_what_the_pattern_is_confined_to(self) -> None:
        # One text: the pattern matches it and nothing longer
        for pattern in (value(ROLE), value(NODE_ARN), value(SQS, BUCKET_NAME), value(*COMPOSED)):
            named = classify_resource(pattern).resource
            assert named == pattern
            assert match_arn(pattern, named) is YES
            assert match_arn(pattern, value(*named.segments, "/x")) is not YES
        # What lies below one text: the pattern takes nothing that does not start with
        # that text and the separator, and it does not take the text itself
        for pattern in (value(NODE_ARN, "/*"), value("arn:aws:s3:::", BUCKET_NAME, ":a*")):
            found = classify_resource(pattern)
            assert found.kind is ScopeKind.REFERENCE_SUBRESOURCES and found.resource is not None
            separator = str(found.suffix)[0]
            assert arn_covers(value(*found.resource.segments, separator, "*"), pattern)
            assert not arn_covers(pattern, found.resource)
            assert value(*found.resource.segments, *found.suffix.segments) == pattern
        for pattern in ("*", BUCKET + "/*", value(NODE_ARN, "*"), value(PARAMETER)):
            assert classify_resource(pattern).resource is None

    def test_a_policy_variable_is_unknown(self) -> None:
        statement = {"Effect": "Allow", "Action": "s3:*", "Resource": BUCKET + "/${aws:username}/*"}
        parsed = parse_policy({"Version": "2012-10-17", "Statement": [statement]})
        (resource,) = parsed.statements[0].resources or ()
        assert classify_resource(resource) == UNKNOWN

    def test_a_scope_is_a_value(self) -> None:
        assert len({classify_resource("*"), classify_resource("**"), classify_resource(ROLE)}) == 2
        assert classify_resource(value(*COMPOSED)) == classify_resource(value(*COMPOSED))
        assert len({classify_resource(value(SQS, BUCKET_NAME)), exactly(BUCKET_NAME)}) == 2
        with pytest.raises(AttributeError):
            classify_resource("*").kind = ScopeKind.GLOB  # type: ignore[misc]

    def test_the_kind_is_a_plain_string(self) -> None:
        assert ScopeKind.REFERENCE_SUBRESOURCES.value == "reference_subresources"
        assert {kind.value for kind in ScopeKind} == {
            "everything",
            "glob",
            "literal",
            "reference",
            "reference_in_text",
            "reference_subresources",
            "unknown",
        }

    @pytest.mark.parametrize(
        ("build", "says"),
        [
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE, "N.Arn", prefix=value("arn:"), resource=value("x")
                ),
                "is the reference and nothing else",
                id="a reference with a prefix",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE, "N.Arn", suffix=value("/x"), resource=value("x")
                ),
                "is the reference and nothing else",
                id="a reference with a suffix",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.REFERENCE, resource=value(NODE_ARN)),
                "has to name its reference",
                id="a reference without a name",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.REFERENCE, "N.Arn"),
                "names a resource exactly when it is confined to one",
                id="a reference without the resource it names",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.GLOB, resource=value("arn:*")),
                "names a resource exactly when it is confined to one",
                id="a glob that names one resource",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.GLOB, "N.Arn"),
                "has no reference and no text around one",
                id="a glob with a reference",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.UNKNOWN, suffix=value("/*")),
                "has no reference and no text around one",
                id="an unknown with a suffix",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.LITERAL, prefix=value("a"), resource=value("a")),
                "has no reference and no text around one",
                id="a literal with a prefix",
            ),
            pytest.param(
                lambda: ResourceScope(ScopeKind.REFERENCE_IN_TEXT, "N.Arn", resource=value("a")),
                "has text before or after its reference",
                id="a reference in no text",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_IN_TEXT, "N.Arn", suffix=value("/*"), resource=value("a")
                ),
                "has no wildcard",
                id="a reference in text with a wildcard after it",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_IN_TEXT, "N.Arn", prefix=value("*"), resource=value("a")
                ),
                "has no wildcard before its reference",
                id="a reference in text with a wildcard before it",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_SUBRESOURCES,
                    "N.Arn",
                    prefix=value("?"),
                    suffix=value("/*"),
                    resource=value("a"),
                ),
                "has no wildcard before its reference",
                id="sub-resources with a wildcard before the reference",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_SUBRESOURCES,
                    "N.Arn",
                    suffix=value("*"),
                    resource=value("a"),
                ),
                "has a suffix that starts with / or : and holds a wildcard",
                id="sub-resources without a separator",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_SUBRESOURCES,
                    "N.Arn",
                    suffix=value("/x"),
                    resource=value("a"),
                ),
                "has a suffix that starts with / or : and holds a wildcard",
                id="sub-resources without a wildcard",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_SUBRESOURCES, "N.Arn", resource=value("a")
                ),
                "has a suffix that starts with / or : and holds a wildcard",
                id="sub-resources without a suffix",
            ),
            pytest.param(
                lambda: ResourceScope(
                    ScopeKind.REFERENCE_SUBRESOURCES,
                    "N.Arn",
                    suffix=value(IN_REGION, "/*"),
                    resource=value("a"),
                ),
                "has a suffix that starts with / or : and holds a wildcard",
                id="sub-resources whose suffix starts with a reference",
            ),
        ],
    )
    def test_a_scope_that_contradicts_its_kind_cannot_be_built(
        self, build: Callable[[], ResourceScope], says: str
    ) -> None:
        with pytest.raises(ValueError, match=says):
            build()

    @PROPERTY
    @given(
        st.lists(
            st.sampled_from(
                ["arn:aws:s3:::", "a", "/", ":", "/*", "*", "?", "", NODE_ARN, NODE_ID, IN_REGION]
                + [PARAMETER]
            ),
            max_size=5,
        )
    )
    def test_the_kind_agrees_with_the_matcher(self, parts: list[str | Unresolved]) -> None:
        pattern = PolicyValue.of(*parts)
        found = classify_resource(pattern)
        nodes = [part for part in parts if isinstance(part, Unresolved) and part.node]
        if found.kind is ScopeKind.EVERYTHING:
            assert all(
                match_arn(pattern, arn) is YES for arn in (ROLE, "", PolicyValue.of(PARAMETER))
            )
        elif found.kind is ScopeKind.GLOB:
            assert has_wildcard(pattern)
        elif found.kind is ScopeKind.UNKNOWN:
            assert not pattern.is_known
        elif found.kind is ScopeKind.LITERAL:
            assert not nodes and not has_wildcard(pattern)
        else:
            # The three kinds with a reference: it is the one node of the pattern, and
            # the text around it is all the rest of the pattern, in order
            (node,) = nodes
            assert found.reference == node.ref
            around = (*found.prefix.segments, node, *found.suffix.segments)
            assert PolicyValue(around) == pattern
        # A pattern is taken for a reference only when it is that reference and no
        # other text: never when anything, known or not, stands beside it
        exact = len(pattern.segments) == 1 and len(nodes) == 1
        assert (found.kind is ScopeKind.REFERENCE) is exact
        if found.kind is ScopeKind.REFERENCE_IN_TEXT:
            assert len(pattern.segments) > 1 and not has_wildcard(pattern)
        if found.kind is ScopeKind.REFERENCE_SUBRESOURCES:
            assert has_wildcard(found.suffix) and not has_wildcard(found.prefix)
            assert str(found.suffix)[0] in "/:"
        if found.resource is None:
            assert found.kind in (ScopeKind.EVERYTHING, ScopeKind.GLOB, ScopeKind.UNKNOWN)
        elif found.kind is ScopeKind.REFERENCE_SUBRESOURCES:
            # Everything the pattern matches starts with the resource and the separator
            separator = str(found.suffix)[0]
            assert arn_covers(PolicyValue.of(*found.resource.segments, separator, "*"), pattern)
        else:
            # Without a wildcard a pattern matches the text it spells, and only that
            assert found.resource == pattern and not has_wildcard(pattern)
            assert match_arn(pattern, pattern) is YES
            assert match_arn(pattern, PolicyValue.of(*pattern.segments, "x")) is not YES


ADVERSARIAL = st.text(alphabet="*?a:", max_size=MAX_PATTERN_LENGTH)


class TestTermination:
    @PROPERTY
    @given(ADVERSARIAL, st.text(alphabet="a:", max_size=MAX_PATTERN_LENGTH))
    def test_matching_stays_within_the_step_budget(self, pattern: str, text: str) -> None:
        budget = StepBudget(10**9)
        try:
            assert match_arn(pattern, text, budget=budget) in (YES, NO)
        except MatchLimitError:
            pass
        assert 10**9 - budget.remaining <= MATCH_STEP_BUDGET

    @PROPERTY
    @given(ADVERSARIAL, ADVERSARIAL)
    def test_pattern_questions_stay_within_the_step_budget(self, first: str, second: str) -> None:
        budget = StepBudget(10**9)
        for question in (arn_covers, arns_overlap, action_covers, actions_overlap):
            try:
                assert question(first, second, budget=budget) in (True, False)
            except MatchLimitError:
                pass
        assert 10**9 - budget.remaining <= 4 * MATCH_STEP_BUDGET

    @pytest.mark.parametrize(
        ("pattern", "text"),
        [
            pytest.param("*a" * 1000, "a" * 2000, id="star-letter pairs"),
            pytest.param("*a" * 1000 + "b", "a" * 2048, id="star-letter pairs that fail"),
            pytest.param("*" * 2048, "a" * 2048, id="stars only"),
            pytest.param("?*" * 1024, "a" * 2048, id="question marks and stars"),
            pytest.param("*:" * 1024, ":" * 2048, id="stars and colons"),
            pytest.param("a" * 1024 + "*" + "a" * 1023, "a" * 2048, id="one star, long tails"),
        ],
    )
    def test_known_bad_shapes_answer_or_refuse_quickly(self, pattern: str, text: str) -> None:
        budget = StepBudget(10**9)
        try:
            verdict: Tri | None = match_arn(pattern, text, budget=budget)
        except MatchLimitError:
            verdict = None
        assert verdict in (YES, NO, None)
        assert 10**9 - budget.remaining <= MATCH_STEP_BUDGET

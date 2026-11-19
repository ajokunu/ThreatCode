"""Tests for the IAM wildcard matcher.

The table tests state the rules. The property tests compare the matcher with
``reference_match``, a second, deliberately naive implementation of the same
documented rule, and with brute-force enumeration of short strings.
"""

from __future__ import annotations

from functools import cache
from itertools import product

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_iam.builders import PROPERTY, reference_action_match, reference_match
from threatcode.exceptions import ThreatCodeError
from threatcode.iam import (
    MATCH_STEP_BUDGET,
    MAX_PATTERN_LENGTH,
    QUERY_STEP_BUDGET,
    MatchLimitError,
    PolicyValue,
    StepBudget,
    Tri,
    Unresolved,
    action_covers,
    actions_overlap,
    arn_covers,
    arn_wildcard_crosses_colon,
    arns_overlap,
    has_wildcard,
    match_action,
    match_arn,
    texts_equal,
)
from threatcode.iam.match import any_of, negate

YES, MAYBE, NO = Tri.YES, Tri.MAYBE, Tri.NO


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
        ],
    )
    def test_unresolved_patterns(self, pattern: PolicyValue, action: str, expected: Tri) -> None:
        assert match_action(pattern, action) is expected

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


class TestArnSegmentRule:
    """The ARN rule: one row per clause of ``arn_wildcard_crosses_colon``."""

    @pytest.mark.parametrize(
        ("pattern", "arn", "expected"),
        [
            pytest.param(BUCKET + "/*", BUCKET + "/a/b/c", YES, id="star matches the slash"),
            pytest.param(
                BUCKET + "/*/test/*", BUCKET + "/1///test///object.jpg", YES, id="AWS example"
            ),
            pytest.param(BUCKET + "/?", BUCKET + "/a", YES, id="question mark is one character"),
            pytest.param(BUCKET + "/?", BUCKET + "/ab", NO, id="question mark is only one"),
            pytest.param(BUCKET + "/?", BUCKET + "//", YES, id="question mark matches the slash"),
            pytest.param(
                "arn:aws:iam::*:role/agent", ROLE, YES, id="star as a whole segment matches it"
            ),
            pytest.param(
                "arn:aws:iam::1234*:role/agent", ROLE, YES, id="star at the end of a segment"
            ),
            pytest.param(
                "arn:aws:iam::*9012:role/agent", ROLE, YES, id="star at the start of a segment"
            ),
            pytest.param(
                "arn:aws:s3:*",
                BUCKET + "/key",
                YES,
                id="a star that ends a segment matches past the colons",
            ),
            pytest.param("arn:*", ROLE, YES, id="a trailing star swallows every later segment"),
            pytest.param(
                "arn:aws:*:role/agent",
                ROLE,
                YES,
                id="a star that ends a middle segment matches past colons too",
            ),
            pytest.param(
                "arn:aws:ia*m::123456789012:role/agent",
                "arn:aws:ia:m::123456789012:role/agent",
                NO,
                id="a star inside a segment does not match the colon",
            ),
            pytest.param(
                "arn:aws:i?m::123456789012:role/agent",
                "arn:aws:i:m::123456789012:role/agent",
                NO,
                id="a question mark does not match the colon",
            ),
            pytest.param(
                "arn:aws:iam:?123456789012:role/agent",
                ROLE,
                NO,
                id="a question mark never matches a segment colon",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:log-group:*fn:log-stream:abc",
                LOG_STREAM,
                YES,
                id="in the resource part a colon is an ordinary character",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/fn?log-stream:abc",
                LOG_STREAM,
                YES,
                id="in the resource part a question mark matches the colon",
            ),
            pytest.param(
                "arn:aws:logs:us-east-1:123456789012:*a*c", LOG_STREAM, YES, id="resource stars"
            ),
            pytest.param("*", LOG_STREAM, YES, id="lone star matches every ARN"),
            pytest.param("*", "", YES, id="lone star matches the empty string"),
            pytest.param(ROLE, ROLE, YES, id="no wildcard is plain equality"),
            pytest.param(ROLE, ROLE.upper(), NO, id="ARNs are case sensitive"),
            pytest.param(BUCKET + "/*", BUCKET, NO, id="the literal part must be there"),
            pytest.param(BUCKET + "/*.txt", BUCKET + "/a.txt.bak", NO, id="suffix must match"),
            pytest.param(
                BUCKET + "/a*", BUCKET + "/a*", YES, id="a star in the ARN is a character"
            ),
            pytest.param(BUCKET + "/a", BUCKET + "/*", NO, id="a star in the ARN is no wildcard"),
        ],
    )
    def test_match(self, pattern: str, arn: str, expected: Tri) -> None:
        assert match_arn(pattern, arn) is expected
        assert reference_match(pattern, arn) is (expected is YES)

    @pytest.mark.parametrize(
        ("wildcard", "segment", "ends", "expected"),
        [
            pytest.param("*", 0, True, True, id="star ending a prefix segment crosses"),
            pytest.param("*", 4, False, False, id="star inside a prefix segment stays"),
            pytest.param("?", 4, True, False, id="question mark in a prefix segment stays"),
            pytest.param("*", 5, False, True, id="star in the resource part crosses"),
            pytest.param("?", 5, False, True, id="question mark in the resource part crosses"),
            pytest.param("?", 9, None, True, id="past the resource part nothing changes"),
            pytest.param("*", None, True, None, id="segment hidden by unresolved text"),
            pytest.param("?", None, False, None, id="hidden segment, question mark"),
            pytest.param("*", 2, None, None, id="star followed by unresolved text"),
            pytest.param("?", 2, None, False, id="question mark followed by unresolved text"),
        ],
    )
    def test_rule_function(
        self, wildcard: str, segment: int | None, ends: bool | None, expected: bool | None
    ) -> None:
        assert arn_wildcard_crosses_colon(wildcard, segment, ends) is expected


BUCKET_REF = Unresolved("Bucket.Arn")
# The same reference, known to be a whole ARN, and three that hold no colon
ARN_REF = Unresolved("Bucket.Arn", colons=5)
PARTITION = Unresolved("AWS::Partition", colons=0)
REGION = Unresolved("AWS::Region", colons=0)
ACCOUNT_ID = Unresolved("AWS::AccountId", colons=0)


class TestUnresolvedArns:
    @pytest.mark.parametrize(
        ("pattern", "arn", "expected"),
        [
            pytest.param(PolicyValue.unresolved(), ROLE, MAYBE, id="unresolved pattern may match"),
            pytest.param("*", PolicyValue.unresolved(), YES, id="lone star matches unresolved"),
            pytest.param(ROLE, PolicyValue.unresolved(), MAYBE, id="literal may equal unresolved"),
            pytest.param(
                PolicyValue.of(BUCKET_REF),
                PolicyValue.of(BUCKET_REF),
                YES,
                id="the same reference is the same text",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF),
                PolicyValue.of(Unresolved("Other.Arn")),
                MAYBE,
                id="different references may still be equal",
            ),
            pytest.param(
                PolicyValue.unresolved(),
                PolicyValue.unresolved(),
                MAYBE,
                id="anonymous unresolved text equals nothing for certain",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF, "/key"),
                YES,
                id="reference plus a sub-resource wildcard",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF, "/a:b"),
                MAYBE,
                id="after a reference the segment is hidden, so a colon is not proven",
            ),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                PolicyValue.of(ARN_REF, "/a:b"),
                YES,
                id="after a whole ARN a wildcard is in the resource part",
            ),
            pytest.param(
                PolicyValue.of(ARN_REF, "/*"),
                PolicyValue.of(ARN_REF, "/", Unresolved("Key")),
                YES,
                id="after a whole ARN a star covers unresolved text",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/*"),
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/a:b"),
                YES,
                id="five known colons put a wildcard in the resource part whatever is hidden",
            ),
            pytest.param(
                PolicyValue.of("arn:", PARTITION, ":bedrock-agentcore:*:*:memory/*"),
                PolicyValue.of(
                    "arn:", PARTITION, ":bedrock-agentcore:", REGION, ":", ACCOUNT_ID, ":memory/m"
                ),
                YES,
                id="a colon-free reference keeps the segment count, so whole-segment stars match",
            ),
            pytest.param(
                PolicyValue.of("arn:", Unresolved("P"), ":bedrock-agentcore:*:*:memory/*"),
                PolicyValue.of(
                    "arn:", Unresolved("P"), ":bedrock-agentcore:", REGION, ":", ACCOUNT_ID, ":m"
                ),
                MAYBE,
                id="the same hidden reference on both sides is not cancelled, so no definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:", Unresolved("P"), ":bedrock-agentcore:*:1:memory/m"),
                PolicyValue.of(
                    "arn:", Unresolved("P"), ":bedrock-agentcore:", REGION, ":1:memory/m"
                ),
                YES,
                id="a star that stops at colons still covers a colon-free reference",
            ),
            pytest.param(
                PolicyValue.of("arn:", Unresolved("P"), ":bedrock-agentcore:*:1:memory/m"),
                PolicyValue.of(
                    "arn:", Unresolved("P"), ":bedrock-agentcore:", Unresolved("R"), ":1:memory/m"
                ),
                MAYBE,
                id="a star of undecided reach does not cover text that may hold a colon",
            ),
            pytest.param(
                "arn:aws:iam::12?4:role/a",
                PolicyValue.of("arn:aws:iam::12", Unresolved("d", colons=0), "4:role/a"),
                MAYBE,
                id="a question mark is one character, a reference is any number",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"),
                PolicyValue.of(BUCKET_REF),
                MAYBE,
                id="a reference may hold a wildcard, so a suffix does not rule out a match",
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/*"), BUCKET + "/key", MAYBE, id="reference may be it"
            ),
            pytest.param(
                PolicyValue.of(BUCKET_REF, "/logs/*"),
                BUCKET + "/data/x",
                NO,
                id="known parts that cannot fit are a definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/*"),
                "arn:aws:sqs:us-east-1:123456789012:queue",
                NO,
                id="a known prefix that differs is a definite no",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::", Unresolved("Name"), "/*"),
                BUCKET + "/key",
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
                id="whole-segment stars cover a template's own ARN",
            ),
            pytest.param(
                "arn:aws:bedrock-agentcore:us-*:*:memory/*",
                PolicyValue.of(
                    "arn:aws:bedrock-agentcore:", Unresolved("AWS::Region"), ":1:memory/m"
                ),
                MAYBE,
                id="a partial segment pattern does not prove an unresolved region",
            ),
            pytest.param(
                "arn:aws:s3:::bucket/?",
                PolicyValue.of("arn:aws:s3:::bucket/", Unresolved("Key")),
                MAYBE,
                id="a question mark does not prove unresolved text",
            ),
            pytest.param(
                PolicyValue.of("arn:aws:s3:::b", Unresolved(), "*"),
                BUCKET + "/key",
                MAYBE,
                id="a star before or after unresolved text is read both ways",
            ),
        ],
    )
    def test_match(self, pattern: PolicyValue | str, arn: PolicyValue | str, expected: Tri) -> None:
        assert match_arn(pattern, arn) is expected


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
                id="a star inside a segment does not cover one that crosses colons",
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
                False,
                True,
                id="after a reference of unknown shape a wider suffix is not proven",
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

    def test_long_ordinary_patterns_stay_cheap(self) -> None:
        budget = StepBudget()
        key = "k" * 1900
        assert match_arn(f"{BUCKET}/*{key}", f"{BUCKET}/{key}{key[:100]}", budget=budget) is YES
        assert match_arn(f"{BUCKET}/*{key}x", f"{BUCKET}/{key}{key[:100]}", budget=budget) is NO
        assert match_arn(f"{BUCKET}/{key}*", f"{BUCKET}/{key}/x", budget=budget) is YES
        assert match_arn(f"{BUCKET}/{key}?z", f"{BUCKET}/{key}/z", budget=budget) is YES
        assert QUERY_STEP_BUDGET - budget.remaining < 200

    def test_a_shared_budget_bounds_a_group_of_matches(self) -> None:
        budget = StepBudget(30)
        assert match_arn(BUCKET + "/*", BUCKET + "/0123456789", budget=budget) is YES
        assert budget.remaining == 30 - 11
        assert match_arn(BUCKET + "/*", BUCKET + "/0123456789", budget=budget) is YES
        with pytest.raises(MatchLimitError, match="steps"):
            match_arn(BUCKET + "/*", BUCKET + "/0123456789", budget=budget)
        assert budget.remaining == 0

    def test_default_budget_is_the_query_budget(self) -> None:
        assert StepBudget().remaining == QUERY_STEP_BUDGET
        assert MATCH_STEP_BUDGET < QUERY_STEP_BUDGET


# Strategies. Patterns are built from colon-separated pieces so that every
# clause of the segment rule gets exercised, including the resource part.
PIECE = st.text(alphabet="ab/*?", max_size=3)
PATTERN = st.lists(PIECE, min_size=1, max_size=7).map(":".join)
TEXT = st.lists(st.text(alphabet="ab/", max_size=3), min_size=1, max_size=8).map(":".join)

SHORT = ["".join(chars) for size in range(7) for chars in product("ab:", repeat=size)]
SHORT_PATTERN = st.text(alphabet="ab:*?", max_size=3)
# With five colons in front, the rest of a pattern is in the resource part
PREFIX = st.sampled_from(["", ":::::"])
FILLERS = ["", "a", "b", ":", "/", "ab", "a:b", "::", "*", "?", "a*", ":*:"]


@cache
def language(prefix: str, pattern: str) -> frozenset[str]:
    """The short texts a pattern matches when both follow ``prefix``."""
    return frozenset(text for text in SHORT if reference_match(prefix + pattern, prefix + text))


class TestAgainstReference:
    @PROPERTY
    @given(PATTERN, TEXT)
    def test_arn_match_equals_the_reference(self, pattern: str, text: str) -> None:
        expected = YES if reference_match(pattern, text) else NO
        assert match_arn(pattern, text) is expected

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
        assert match_arn(pattern, text) is YES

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

    @PROPERTY
    @given(PREFIX, SHORT_PATTERN, SHORT_PATTERN, st.text(alphabet="ab:", max_size=5))
    def test_unresolved_pattern_text_never_contradicts_a_verdict(
        self, prefix: str, before: str, after: str, text: str
    ) -> None:
        pattern = PolicyValue.of(prefix + before, Unresolved(), after)
        outcomes = {
            reference_match(prefix + before + filler + after, prefix + text) for filler in FILLERS
        }
        verdict = match_arn(pattern, prefix + text)
        assert verdict is not YES
        if verdict is NO:
            assert outcomes == {False}

    @PROPERTY
    @given(PREFIX, SHORT_PATTERN, st.text(alphabet="ab:", max_size=3), st.text("ab:", max_size=3))
    def test_unresolved_arn_text_never_contradicts_a_verdict(
        self, prefix: str, pattern: str, before: str, after: str
    ) -> None:
        arn = PolicyValue.of(prefix + before, Unresolved(), after)
        literal = [filler for filler in FILLERS if "*" not in filler and "?" not in filler]
        outcomes = {
            reference_match(prefix + pattern, prefix + before + filler + after)
            for filler in literal
        }
        verdict = match_arn(prefix + pattern, arn)
        if verdict is YES:
            assert outcomes == {True}
        if verdict is NO:
            assert outcomes == {False}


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

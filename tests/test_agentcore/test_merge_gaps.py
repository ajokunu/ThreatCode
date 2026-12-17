"""``access_paths.merge_gaps``: one entry per address, kind and reason, each part once."""

from __future__ import annotations

from threatcode.agentcore.access_paths import merge_gaps
from threatcode.models.report import NotEvaluable, NotEvaluableKind, NotEvaluableReason

ROLE = "aws_iam_role.agent"
REASON = NotEvaluableReason.NOT_COLLECTED


def gap(detail: str, reason: NotEvaluableReason = REASON) -> NotEvaluable:
    return NotEvaluable(ROLE, NotEvaluableKind.ROLE, reason, detail)


def test_details_of_one_reason_are_joined_in_sorted_order() -> None:
    (merged,) = merge_gaps([gap("b"), gap("a"), gap("b")])
    assert merged.detail == "a; b"


def test_a_merged_gap_merged_again_with_a_detail_it_holds_lists_that_detail_once() -> None:
    (merged,) = merge_gaps([gap("what IAM holds about the role"), gap("the roles")])
    again = merge_gaps([merged, gap("what IAM holds about the role"), gap("the roles")])
    assert again == (merged,)
    assert again[0].detail == "the roles; what IAM holds about the role"


def test_two_merged_gaps_that_share_a_detail_list_it_once() -> None:
    (first,) = merge_gaps([gap("a"), gap("b")])
    (second,) = merge_gaps([gap("a"), gap("c")])
    (merged,) = merge_gaps([second, first])
    assert merged.detail == "a; b; c"


def test_the_words_of_one_detail_keep_their_order() -> None:
    detail = "the role is named by role as x; it may be one of a, b"
    (merged,) = merge_gaps([gap(detail), gap("another")])
    assert merged.detail == f"another; {detail}"


def test_other_reasons_stay_apart() -> None:
    merged = merge_gaps([gap("a"), gap("a", NotEvaluableReason.POLICY_OPAQUE)])
    assert [entry.reason for entry in merged] == [REASON, NotEvaluableReason.POLICY_OPAQUE]

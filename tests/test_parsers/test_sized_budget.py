"""The resolution budget sized by an input counts the input only when it needs its limit.

``budget_for(data)`` gives ``BASE_BUDGET`` and ``BUDGET_PER_INPUT_VALUE`` units for each
distinct value of ``data``. The limit is never below ``BASE_BUDGET``, so up to that much is
spent without counting; the input is counted when more is asked for or the limit is read
(amendment A29 C1 of plans/port-1.0.0.md). Every answer is the one of a budget given the
counted limit at the start.
"""

from __future__ import annotations

import pytest

from threatcode.ir import _build
from threatcode.ir._build import (
    BASE_BUDGET,
    BUDGET_PER_INPUT_VALUE,
    ResolutionBudget,
    budget_for,
    count_distinct_values,
)

DATA = {"Resources": {f"R{i}": {"Type": "AWS::S3::Bucket", "Properties": {}} for i in range(50)}}
LIMIT = BASE_BUDGET + BUDGET_PER_INPUT_VALUE * count_distinct_values(DATA)


def _answers(budget: ResolutionBudget, amounts: list[int]) -> list[tuple[bool, int, bool]]:
    found = []
    for amount in amounts:
        granted = budget.spend(amount)
        found.append((granted, budget.spent, budget.exhausted))
    return found


@pytest.mark.parametrize(
    "amounts",
    [
        [1, 1, 1],
        [BASE_BUDGET],
        [BASE_BUDGET, 1],
        [BASE_BUDGET - 1, 2, 3],
        [LIMIT],
        [LIMIT, 1, 1],
        [LIMIT + 1, 1],
        [BASE_BUDGET + 1, LIMIT - BASE_BUDGET - 1, 1],
    ],
)
def test_a_sized_budget_answers_as_one_given_its_limit(amounts: list[int]) -> None:
    assert _answers(budget_for(DATA), amounts) == _answers(ResolutionBudget(LIMIT), amounts)


def test_the_limit_is_the_counted_one() -> None:
    assert budget_for(DATA).limit == LIMIT


def test_the_input_is_counted_only_past_the_base(monkeypatch: pytest.MonkeyPatch) -> None:
    counted: list[object] = []
    real = _build.count_distinct_values

    def counting(data: object) -> int:
        counted.append(data)
        return real(data)

    monkeypatch.setattr(_build, "count_distinct_values", counting)
    budget = budget_for(DATA)
    assert budget.spend(BASE_BUDGET)
    assert not counted
    assert budget.spend(1)
    assert counted == [DATA]

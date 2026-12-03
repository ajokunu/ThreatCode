"""The first half of the role-only gate never says no where the role pass finds an execution role.

Amendment A29 C1 of plans/port-1.0.0.md split the gate of an input that holds an IAM role
and no AgentCore resource in two: the first half reads the trust policies of the roles
alone (``access_scope.may_hold_execution_role``), and only where it says yes does the
second half resolve the input and run the role pass on it (``resolved_for_its_roles``),
which is the gate as it was before. The invariant: wherever the second half says yes, the
first half says yes, so the gate answers as before on every input.

This test enumerates it rather than samples it. Every input of ``role_gate_cases`` (the
sweeps of the review of FINAL-FIX-C1, the first builder's own, and the forms found after
them) is parsed at every resolution budget of the review's sweep: each budget from 0 to
five past the steps the input takes, the budgets at each fortieth of those steps up to
45 fortieths, and the default. At each point the first half's answer is recorded as the
parser gives it, the second half's is the role pass on the input resolved as a whole,
and the gate's is the parser's.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.test_agentcore import role_gate_cases
from threatcode.agentcore import access_scope
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

# The inputs, the points of the sweep, those where the parser asks the first half, and
# those where the second half says yes: a change of the cases or of the sweep shows here
INPUTS = 280
POINTS = 12045
ASKED = 11972
SECOND_HALF_YES = 4428


def _parse(path: Path, budget: int | None, resolve: bool | None) -> ParsedOutput:
    if path.is_dir():
        return TerraformHCLParser(budget_limit=budget, resolve=resolve).parse_directory(path)
    if path.name.startswith("plan_") or path.name.endswith("plan.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        return TerraformPlanParser(budget_limit=budget, resolve=resolve).parse(data, str(path))
    return CloudFormationParser(budget_limit=budget, resolve=resolve).parse_file(path)


def _budgets(steps: int) -> list[int | None]:
    """The review's sweep: every budget up to five past ``steps`` (at most 159), and each
    fortieth of ``steps`` up to 45 fortieths; then the default budget."""
    found = set(range(min(steps + 6, 160))) | {steps * part // 40 for part in range(46)}
    return [*sorted(found), None]


@dataclass(frozen=True)
class Point:
    """What each half and the gate answer on one input at one budget."""

    budget: int | None
    # None where the parser did not ask the first half (no IAM role, or an AgentCore input)
    first: bool | None
    second: bool
    gate: bool


def _points(path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Point]:
    asked: list[bool] = []
    real = access_scope.may_hold_execution_role

    def first_half(*args: object) -> bool:
        answer = real(*args)  # type: ignore[arg-type]
        asked.append(answer)
        return answer

    monkeypatch.setattr(access_scope, "may_hold_execution_role", first_half)
    full = _parse(path, None, True).resolution
    steps = full.steps if full is not None else 0
    for budget in _budgets(steps):
        asked.clear()
        gate = _parse(path, budget, None).resolution is not None
        first = asked[0] if asked else None
        # Where the first half says yes the gate is the second half's answer; where it
        # says no, the second half is asked on the input resolved as a whole
        second = (
            access_scope.holds_execution_role(_parse(path, budget, True))
            if first is False
            else gate
        )
        yield Point(budget, first, second, gate)


@pytest.fixture(scope="module")
def sweep(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Point]]:
    root = tmp_path_factory.mktemp("role_gate")
    with pytest.MonkeyPatch.context() as monkeypatch:
        return {
            name: list(_points(write(root), monkeypatch))
            for name, write in role_gate_cases.CASES.items()
        }


@pytest.mark.parametrize("name", sorted(role_gate_cases.CASES))
def test_the_first_half_says_yes_wherever_the_role_pass_finds_an_execution_role(
    name: str, sweep: dict[str, list[Point]]
) -> None:
    for point in sweep[name]:
        if point.first is False:
            assert not point.second, point
            assert not point.gate, point


def test_the_sweep_holds_every_point_it_held(sweep: dict[str, list[Point]]) -> None:
    points = [point for found in sweep.values() for point in found]
    asked = [point for point in points if point.first is not None]
    assert (len(sweep), len(points)) == (INPUTS, POINTS)
    assert len(asked) == ASKED
    assert sum(point.second for point in asked) == SECOND_HALF_YES

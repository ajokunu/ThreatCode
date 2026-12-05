"""The two measures of tests/helpers/work.py see what each is for, and miss what it is not."""

from __future__ import annotations

import gc
import math
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.helpers import work
from tests.helpers.deadline import deadline
from tests.helpers.work import cpu_growth, cpu_seconds, lines_executed

THIS_FILE = Path(__file__)


def _python_linear(size: int) -> Callable[[], int]:
    items = list(range(size))

    def call() -> int:
        total = 0
        for item in items:
            total += item
        return total

    return call


def _python_quadratic(size: int) -> Callable[[], int]:
    items = list(range(size))

    def call() -> int:
        total = 0
        for item in items:
            for other in items:
                total += item ^ other
        return total

    return call


def _c_quadratic(size: int) -> Callable[[], int]:
    """A loop of ``size`` lines in Python, each with a scan of the whole list in C."""
    items = list(range(size))

    def call() -> int:
        found = 0
        for _ in items:
            found += items.count(-1)
        return found

    return call


def _lines(prepare: Callable[[int], Callable[[], object]], size: int) -> int:
    return lines_executed(prepare(size), [sys.modules[__name__]])


class TestLinesExecuted:
    def test_a_python_loop_counts_its_lines(self) -> None:
        assert 4 * _lines(_python_linear, 1_000) <= _lines(_python_linear, 4_000) * 1.01
        assert _lines(_python_linear, 4_000) < 5 * _lines(_python_linear, 1_000)

    def test_a_quadratic_loop_in_python_grows_with_the_square(self) -> None:
        assert _lines(_python_quadratic, 200) > 15 * _lines(_python_quadratic, 50)

    def test_a_scan_inside_a_builtin_adds_no_line(self) -> None:
        """What the count cannot see, and why a test of growth takes the CPU time too."""
        assert _lines(_c_quadratic, 4_000) < 5 * _lines(_c_quadratic, 1_000)

    def test_a_directory_counts_the_modules_under_it(self) -> None:
        assert lines_executed(_python_linear(100), [THIS_FILE.parent]) > 100
        assert lines_executed(_python_linear(100), [THIS_FILE.parent / "nothing"]) == 0

    def test_the_tracer_before_the_count_is_put_back(self) -> None:
        previous = sys.gettrace()
        lines_executed(_python_linear(10), [THIS_FILE])
        assert sys.gettrace() is previous


WINDOWS_STEP = 0.005
"""A coarse CPU clock, as Windows has (15.6 ms there): far longer than one call of the
small sizes below, so a single call measures zero."""


@pytest.fixture
def coarse_clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """``process_time`` in steps of ``WINDOWS_STEP``, which the clock reports as 100 ns, as
    Windows does."""

    def process_time() -> float:
        return math.floor(time.process_time() / WINDOWS_STEP) * WINDOWS_STEP

    def get_clock_info(name: str) -> SimpleNamespace:
        assert name == "process_time"
        return SimpleNamespace(resolution=1e-7)

    monkeypatch.setattr(
        work, "time", SimpleNamespace(process_time=process_time, get_clock_info=get_clock_info)
    )
    work.clock_step.cache_clear()
    yield
    work.clock_step.cache_clear()


class TestCpuGrowth:
    BOUND = 50.0

    def test_linear_work_meets_the_bound(self) -> None:
        assert cpu_growth(_python_linear, 20_000, 320_000, bound=self.BOUND) < self.BOUND

    def test_a_scan_inside_a_builtin_misses_it(self) -> None:
        """Sixteen times the input is 256 times the work, all but a trace of it in C."""
        assert cpu_growth(_c_quadratic, 500, 8_000, bound=self.BOUND) > self.BOUND

    @pytest.mark.usefixtures("coarse_clock")
    def test_the_step_of_a_coarse_clock_is_seen_whatever_it_reports(self) -> None:
        assert work.clock_step() == pytest.approx(WINDOWS_STEP)

    @pytest.mark.usefixtures("coarse_clock")
    def test_a_sample_holds_enough_steps_of_a_coarse_clock(self) -> None:
        """A call far shorter than one step is measured by repeating it, not as zero."""
        seconds = cpu_seconds(_python_linear(1_000))
        assert 0 < seconds < WINDOWS_STEP

    @pytest.mark.usefixtures("coarse_clock")
    def test_growth_is_measured_on_a_coarse_clock(self) -> None:
        assert cpu_growth(_python_linear, 2_000, 32_000, bound=self.BOUND) < self.BOUND
        assert cpu_growth(_c_quadratic, 200, 3_200, bound=self.BOUND) > self.BOUND

    def test_a_call_that_uses_no_cpu_time_is_refused_not_repeated_for_ever(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clock that never advances: the sample ends at the cap on runs, and, with the
        cap on runs out of reach, at the cap on wall time."""
        monkeypatch.setattr(
            work, "time", SimpleNamespace(process_time=lambda: 1.0, get_clock_info=None)
        )
        monkeypatch.setattr(work, "clock_step", lambda: 0.001)
        calls: list[int] = []
        monkeypatch.setattr(work, "MOST_RUNS", 50)
        # With the caps taken out the sample never ends, so each part runs under a ceiling: the
        # test then fails in seconds instead of hanging. The clocks are fake and the parts take
        # milliseconds.
        with deadline(10.0):
            with pytest.raises(AssertionError, match="too little CPU time to be measured"):
                cpu_seconds(lambda: calls.append(1))
        assert len(calls) == 50

        ticks = iter(range(10_000))
        monkeypatch.setattr(work, "MOST_RUNS", 10**9)
        monkeypatch.setattr(work, "monotonic", lambda: float(next(ticks)))
        monkeypatch.setattr(work, "MOST_WALL_SECONDS", 7.0)
        calls.clear()
        with deadline(10.0):
            with pytest.raises(AssertionError, match="too little CPU time to be measured"):
                cpu_seconds(lambda: calls.append(1))
        assert len(calls) == 7

    def test_the_collector_is_left_as_it_was(self) -> None:
        assert gc.isenabled()
        cpu_seconds(_python_linear(10))
        assert gc.isenabled()
        gc.disable()
        try:
            cpu_seconds(_python_linear(10))
            assert not gc.isenabled()
        finally:
            gc.enable()

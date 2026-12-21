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


def _install_coarse_clock(monkeypatch: pytest.MonkeyPatch, base: Callable[[], float]) -> None:
    """``process_time`` in steps of ``WINDOWS_STEP`` of ``base``, which the clock reports as
    100 ns, as Windows does.

    ``base`` must be finer than the step and not the real ``process_time``: on Windows that
    one is coarse itself (15.6 ms), and a step of it would leak into the fake and make the
    steps it takes a multiple of ``WINDOWS_STEP``.
    """

    def process_time() -> float:
        return math.floor(base() / WINDOWS_STEP) * WINDOWS_STEP

    def get_clock_info(name: str) -> SimpleNamespace:
        assert name == "process_time"
        return SimpleNamespace(resolution=1e-7)

    monkeypatch.setattr(
        work, "time", SimpleNamespace(process_time=process_time, get_clock_info=get_clock_info)
    )
    work.clock_step.cache_clear()


@pytest.fixture
def coarse_clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A coarse CPU clock that runs while the test does (the wall clock stands in for the
    CPU clock: the calls timed here do not wait)."""
    _install_coarse_clock(monkeypatch, time.perf_counter)
    yield
    work.clock_step.cache_clear()


class TestCpuGrowth:
    BOUND = 50.0

    def test_linear_work_meets_the_bound(self) -> None:
        assert cpu_growth(_python_linear, 20_000, 320_000, bound=self.BOUND) < self.BOUND

    def test_a_scan_inside_a_builtin_misses_it(self) -> None:
        """Sixteen times the input is 256 times the work, all but a trace of it in C."""
        assert cpu_growth(_c_quadratic, 500, 8_000, bound=self.BOUND) > self.BOUND

    def test_the_step_of_a_coarse_clock_is_seen_whatever_it_reports(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clock that advances by one microsecond each time it is read, so that the step
        seen is exactly the step it takes and no machine, loaded or with a coarse clock of
        its own, can change it."""
        reads = iter(range(10**9))
        _install_coarse_clock(monkeypatch, lambda: next(reads) * 1e-6)
        try:
            assert work.clock_step() == pytest.approx(WINDOWS_STEP)
        finally:
            work.clock_step.cache_clear()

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
        """A clock that never advances: the sample ends at the cap on wall time. The wall
        clock is faked to tick once a second and the cap is 7 seconds, so the test takes
        milliseconds (without the cap the sample never ends, so it runs under a ceiling and
        fails in seconds instead of hanging)."""
        monkeypatch.setattr(
            work, "time", SimpleNamespace(process_time=lambda: 1.0, get_clock_info=None)
        )
        monkeypatch.setattr(work, "clock_step", lambda: 0.001)
        calls: list[int] = []
        ticks = iter(range(10_000))
        monkeypatch.setattr(work, "monotonic", lambda: float(next(ticks)))
        monkeypatch.setattr(work, "MOST_WALL_SECONDS", 7.0)
        with deadline(10.0):
            with pytest.raises(AssertionError, match="too little CPU time to be measured"):
                cpu_seconds(lambda: calls.append(1))
        assert len(calls) == 7

    def test_a_call_cheaper_than_a_run_cap_could_allow_is_measured_on_a_coarse_clock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A no-op costs under a microsecond, so 20 steps of a 15.625 ms clock hold millions
        of runs of it: a cap on the number of runs refused it on Windows. Here the clock
        advances by one step every 100,000 reads (20 steps are 2 million runs)."""
        reads = 0

        def process_time() -> float:
            nonlocal reads
            reads += 1
            return (reads // 100_000) * 0.015625

        monkeypatch.setattr(
            work, "time", SimpleNamespace(process_time=process_time, get_clock_info=None)
        )
        monkeypatch.setattr(work, "clock_step", lambda: 0.015625)
        assert cpu_seconds(lambda: None, collect=False) > 0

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

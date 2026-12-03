"""The two measures of tests/helpers/work.py see what each is for, and miss what it is not."""

from __future__ import annotations

import gc
import sys
from collections.abc import Callable
from pathlib import Path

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


class TestCpuGrowth:
    BOUND = 50.0

    def test_linear_work_meets_the_bound(self) -> None:
        assert cpu_growth(_python_linear, 20_000, 320_000, bound=self.BOUND) < self.BOUND

    def test_a_scan_inside_a_builtin_misses_it(self) -> None:
        """Sixteen times the input is 256 times the work, all but a trace of it in C."""
        assert cpu_growth(_c_quadratic, 500, 8_000, bound=self.BOUND) > self.BOUND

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

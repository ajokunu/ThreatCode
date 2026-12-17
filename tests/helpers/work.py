"""The work a call does, for tests of how work grows with the size of the input.

A bound on wall-clock time fails on a loaded machine and passes on a fast one whatever the
code does, so these tests compare the work at two input sizes instead: linear growth is the
ratio of the sizes, quadratic growth its square.
Two measures do this, and a test of growth takes both, because each is blind where the
other sees.

- ``lines_executed`` counts the lines of Python a call executes in the modules under test.
  The count is the same on every run and every machine, but work inside a builtin written in
  C, such as ``list.index`` scanning a list, adds no line to it.
- ``cpu_growth`` divides the CPU time of the process at the large size by the CPU time at
  the small one. It sees work in C as in Python. CPU time, unlike wall-clock time, does not
  count the time the process waits for a processor, and the least of a few repetitions
  leaves out what other processes cost it on a busy machine (caches they evicted).
  Each sample runs the call until it holds ``STEPS_PER_SAMPLE`` steps of the CPU clock
  (``clock_step``): on Windows the clock advances in steps of about 15.6 ms, so a call of a
  few milliseconds measured once reads as zero there.
"""

from __future__ import annotations

import functools
import gc
import sys
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from time import monotonic
from types import FrameType, ModuleType
from typing import Any


def lines_executed(call: Callable[[], Any], modules: Iterable[ModuleType | Path]) -> int:
    """How many lines ``call`` executes in ``modules`` (a module, or a directory of them).

    Lines in other code, the standard library and C functions are not counted.
    """
    files: set[str] = set()
    folders: list[str] = []
    for module in modules:
        if isinstance(module, Path):
            folders.append(str(module.resolve()))
        else:
            assert module.__file__ is not None
            files.add(str(Path(module.__file__).resolve()))
    chosen: dict[str, bool] = {}
    count = 0

    def counted(filename: str) -> bool:
        if filename not in chosen:
            resolved = str(Path(filename).resolve())
            chosen[filename] = resolved in files or any(
                resolved.startswith(folder) for folder in folders
            )
        return chosen[filename]

    def local(frame: FrameType, event: str, arg: Any) -> Any:
        nonlocal count
        if event == "line":
            count += 1
        return local

    def tracer(frame: FrameType, event: str, arg: Any) -> Any:
        return local if counted(frame.f_code.co_filename) else None

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        call()
    finally:
        sys.settrace(previous)
    return count


STEPS_PER_SAMPLE = 20
"""How many steps of the CPU clock one sample holds at least: the clock's rounding then
moves a sample by at most 5 percent, and a ratio of two by about 10."""


MOST_WALL_SECONDS = 30.0
"""The longest one sample may take, by the wall clock. The callers' samples take under a
second, 20 steps of the CPU clock each. This is the only cap: a count of runs would stop a
call that is cheap but real (a no-op is about 0.2 microseconds, so 20 steps of 15.6 ms on
Windows hold 1.6 million runs of it), and a call that does not move the clock at all (it
sleeps) is stopped by the wall clock."""


@functools.cache
def clock_step() -> float:
    """The least CPU time ``time.process_time`` tells apart, in seconds.

    The larger of the resolution the clock reports and of the steps it is seen to take:
    on Windows it reports 100 ns but advances in steps of the scheduler's tick, about
    15.6 ms, so the step is observed as well as asked for.
    """
    observed = 0.0
    for _ in range(3):
        started = now = time.process_time()
        while now == started:
            now = time.process_time()
        observed = max(observed, now - started)
    return max(time.get_clock_info("process_time").resolution, observed)


def cpu_seconds(call: Callable[[], Any], *, collect: bool = True) -> float:
    """The CPU time of the process that one ``call`` takes, with the garbage collector off.

    The collector runs when allocations cross a threshold and then walks every object alive,
    so on a larger input it runs more often over more objects; left on, it would make linear
    code look worse than linear. The call runs as many times as it takes for the sample to
    hold ``STEPS_PER_SAMPLE`` steps of the clock, and the time of one call is the mean.
    ``collect=False`` leaves out the full collection before the sample, which in a session
    of the whole suite walks every object it holds.
    A call that uses too little CPU time to move the clock (it sleeps, or the clock does not
    advance) would repeat for ever: after ``MOST_WALL_SECONDS`` of wall time the sample
    raises ``AssertionError`` instead.
    """
    least = STEPS_PER_SAMPLE * clock_step()
    if collect:
        gc.collect()
    enabled = gc.isenabled()
    gc.disable()
    try:
        runs = 0
        started = time.process_time()
        wall_started = monotonic()
        while True:
            call()
            runs += 1
            spent = time.process_time() - started
            if spent >= least:
                return spent / runs
            if monotonic() - wall_started >= MOST_WALL_SECONDS:
                raise AssertionError(
                    f"the call used too little CPU time to be measured on this clock: "
                    f"{spent:.6f} s of CPU time in {runs} runs, where a sample needs {least:.6f} s"
                )
    finally:
        if enabled:
            gc.enable()


def cpu_growth(
    prepare: Callable[[int], Callable[[], Any]],
    small: int,
    large: int,
    *,
    bound: float,
    repeats: int = 5,
) -> float:
    """How many times the CPU time of the work at ``large`` is that at ``small``.

    ``prepare(size)`` builds the input of one size outside the measurement and returns the
    call to measure, which may run more than once. The two sizes are measured in turn, up to
    ``repeats`` times each, and each counts its least CPU time. Taking turns puts both sizes
    under the same conditions: on a busy machine the CPU time of the same work varies by a
    factor of two from one run to the next (the processor's clock and the core it runs on
    change), and measuring one size after the other could put that factor into the ratio.
    The turns stop once the ratio is under ``bound``, so code that meets the bound pays for
    one large run and only code that misses it pays for all of them.
    """
    measure_small, measure_large = prepare(small), prepare(large)
    least_small = least_large = float("inf")
    for _ in range(repeats):
        least_small = min(least_small, cpu_seconds(measure_small))
        least_large = min(least_large, cpu_seconds(measure_large))
        if least_large < bound * least_small:
            break
    return least_large / least_small

"""Count the work a piece of code does, without a clock.

The resolution budget counts steps: one unit per value created, reference followed,
member merged or pair compared. A step bound is only worth something if no work hides
from it, so the tests that assert one also count the work itself and hold the two
against each other.

Work is counted in calls: every call of a Python function and of a function written
in C, as the interpreter reports them to a profile function (``sys.setprofile``). A
loop that does something calls something for each member (an ``__eq__`` of a value, a
lookup, an ``append``), so the number of calls grows with the work, and it is the same
on every machine and under any load. What it does not see is work inside one C call on
plain data, such as joining text or comparing two strings; that work is linear in the
data the call is given.

``counted`` stops the code once it has made more calls than it is allowed, by raising
``TooMuchWorkError`` inside it. A test that asserts a bound on work therefore cannot run
away: input that would take minutes fails after the allowed number of calls, which is
a fraction of a second.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType

# How many calls resolution may make: per step it charges, and per value of its input
# for the passes that read the input once (indexing it, counting it, building the
# result). Measured on Python 3.10 to 3.13 over the shapes of the scaling and fuzz
# tests, resolution makes 8 to 35 calls per step and under 40 per input value; work
# that hides from the budget shows as hundreds per step and grows with the input.
CALLS_PER_STEP = 100
CALLS_PER_INPUT_VALUE = 100
CALLS_FIXED = 20_000


def most_calls(steps: int, input_values: int) -> int:
    """The most calls resolution may make for ``steps`` charged on ``input_values`` values."""
    return CALLS_PER_STEP * steps + CALLS_PER_INPUT_VALUE * input_values + CALLS_FIXED


class TooMuchWorkError(AssertionError):
    """The code under ``counted`` made more calls than it was allowed."""


class Work:
    """The calls made so far, and how many are allowed."""

    def __init__(self, allowed: int) -> None:
        self.allowed = allowed
        self.calls = 0

    def _profile(self, frame: FrameType, event: str, argument: object) -> None:
        if event == "call" or event == "c_call":
            self.calls += 1
            if self.calls > self.allowed:
                sys.setprofile(None)
                raise TooMuchWorkError(f"more than {self.allowed} calls")


@contextmanager
def counted(allowed: int) -> Iterator[Work]:
    """Count the calls made inside the block; stop the block past ``allowed`` calls.

    A profile function that was set before (by a debugger, say) is put back afterwards.
    """
    work = Work(allowed)
    before = sys.getprofile()
    sys.setprofile(work._profile)
    try:
        yield work
    finally:
        sys.setprofile(before)

"""A guard that ends a test block that runs on, instead of letting it hang the suite.

A test whose subject is a work limit must not rely on that limit to end. Such a test runs
its subject inside ``deadline``: when the time is up, an exception is raised in the block,
at the next instruction of Python it runs, and the one test fails, naming the limit.

Where the operating system has ``SIGALRM`` (Linux, macOS), an interval timer raises it.
Windows has no ``SIGALRM``, so there a timer thread interrupts the main thread
(``_thread.interrupt_main``) and a handler of ``SIGINT``, installed for the block only, raises
the same exception; a ``SIGINT`` that is not the timer's goes to the handler before it. Either
way the test runs and asserts on every platform. Neither can stop a single call into C, such
as one regular expression match, before it returns.
"""

from __future__ import annotations

import _thread
import signal
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import FrameType
from typing import Any

import pytest

_DRAIN_SECONDS = 5.0
"""How long the end of a block waits for an interruption the timer has already sent."""


class _Overdue(BaseException):
    """Raised inside a guarded block when its time is up; no ``except Exception`` swallows it."""


def has_the_alarm() -> bool:
    """Whether ``SIGALRM`` and its interval timer exist here (not on Windows)."""
    return hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")


@contextmanager
def deadline(seconds: float = 5.0) -> Iterator[None]:
    """Fail the enclosed block once it has run for ``seconds``, instead of waiting for it.

    The limit is a ceiling for a block that should take far less, wide enough for a busy
    machine. It is not a timing assertion: what a test asserts about cost is a count of
    steps or a ratio of times, which do not depend on the machine.
    """
    guard = _alarm if has_the_alarm() else _interrupt
    try:
        with guard(seconds):
            yield
    except _Overdue:
        pytest.fail(
            f"still running after {seconds} seconds: the work of this block is not bounded",
            pytrace=False,
        )


@contextmanager
def _alarm(seconds: float) -> Iterator[None]:
    def overdue(signum: int, frame: FrameType | None) -> None:
        raise _Overdue

    previous = signal.signal(signal.SIGALRM, overdue)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def _interrupt(seconds: float) -> Iterator[None]:
    lock = threading.Lock()
    state = {"armed": True, "sent": False, "raised": False}
    previous: Any = signal.getsignal(signal.SIGINT)

    def on_sigint(signum: int, frame: FrameType | None) -> None:
        if not state["sent"]:
            _pass_on(previous, signum, frame)
            return
        state["raised"] = True
        raise _Overdue

    def due() -> None:
        with lock:
            if state["armed"]:
                state["sent"] = True
                _thread.interrupt_main(signal.SIGINT)

    timer = threading.Timer(seconds, due)
    timer.daemon = True
    signal.signal(signal.SIGINT, on_sigint)
    try:
        timer.start()
        yield
    finally:
        try:
            with lock:
                state["armed"] = False
            timer.cancel()
            # Sent just as the block ended: it arrives at the next instruction, here
            until = time.monotonic() + _DRAIN_SECONDS
            while state["sent"] and not state["raised"] and time.monotonic() < until:
                pass
        except _Overdue:
            pass  # the block had ended: the one interruption sent is taken here
        finally:
            signal.signal(signal.SIGINT, signal.SIG_DFL if previous is None else previous)


def _pass_on(
    previous: Callable[[int, FrameType | None], Any] | int | None,
    signum: int,
    frame: FrameType | None,
) -> None:
    """What the handler of ``SIGINT`` before the block does with a ``SIGINT``."""
    if callable(previous):
        previous(signum, frame)
    elif previous != signal.SIG_IGN:
        raise KeyboardInterrupt

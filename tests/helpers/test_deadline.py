"""The guard of tests/helpers/deadline.py, with ``SIGALRM`` and without it (Windows)."""

from __future__ import annotations

import _thread
import signal
import threading
import time

import pytest

from tests.helpers.deadline import deadline, has_the_alarm


@pytest.fixture(params=["alarm", "interrupt"])
def guard(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Each way the guard works: with SIGALRM where it exists, and as on Windows."""
    if request.param == "alarm":
        if not has_the_alarm():
            pytest.skip("no SIGALRM on this platform; the other parameter is its guard")
    else:
        monkeypatch.delattr(signal, "SIGALRM", raising=False)
        assert not has_the_alarm()
    return str(request.param)


class TestDeadline:
    @pytest.mark.usefixtures("guard")
    def test_a_block_that_runs_on_fails_the_test(self) -> None:
        with pytest.raises(pytest.fail.Exception, match="still running after 0.05 seconds"):
            with deadline(0.05):
                while True:
                    pass

    @pytest.mark.usefixtures("guard")
    def test_a_block_that_ends_in_time_passes_and_its_failure_is_its_own(self) -> None:
        with deadline(5.0):
            done = sum(range(1000))
        assert done == 499500
        with pytest.raises(AssertionError, match="the assertion still runs"), deadline(5.0):
            raise AssertionError("the assertion still runs")

    @pytest.mark.usefixtures("guard")
    def test_the_handlers_and_the_timer_are_put_back(self) -> None:
        sigint = signal.getsignal(signal.SIGINT)
        sigalrm = signal.getsignal(signal.SIGALRM) if has_the_alarm() else None
        with deadline(5.0):
            pass
        # A timer left running would fire in 5 seconds: look for it now, not by waiting
        if has_the_alarm():
            assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
        else:
            for timer in threading.enumerate():
                if isinstance(timer, threading.Timer) and timer.interval == 5.0:
                    timer.join(1.0)  # cancelled: its thread ends at once
                    assert not timer.is_alive()
        with pytest.raises(pytest.fail.Exception), deadline(0.05):
            while True:
                pass
        time.sleep(0.3)  # a timer left running would interrupt this
        assert signal.getsignal(signal.SIGINT) is sigint
        if has_the_alarm():
            assert signal.getsignal(signal.SIGALRM) is sigalrm
            assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)

    def test_without_the_alarm_an_interrupt_of_the_user_is_not_the_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A SIGINT that the timer did not send goes to the handler before the block:
        Python's own, which raises KeyboardInterrupt."""
        monkeypatch.delattr(signal, "SIGALRM", raising=False)
        # The guard leaves a SIGINT that the process started with as ignored (nohup, a
        # background job) ignored, by design; the test runs with Python's own handler.
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            with pytest.raises(KeyboardInterrupt), deadline(5.0):
                _thread.interrupt_main(signal.SIGINT)
                while True:
                    pass
        finally:
            signal.signal(signal.SIGINT, previous)

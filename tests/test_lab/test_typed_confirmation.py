"""The typed confirmation counts only what is typed after its prompt.

A key pressed while a script was still printing its plan stays in the terminal's input.
Without a flush, ``guard.confirm`` would read it together with the line typed at the prompt
(a refusal), or would take a whole line typed ahead for the confirmation of a plan that
nobody had read yet (the dangerous direction). These tests use a real pseudo-terminal.
"""

from __future__ import annotations

import io
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

import pytest

from tests.test_lab.conftest import RUN_ID

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="needs pty and termios, which Windows does not have; on Windows the confirmation "
    "does not flush and behaves as before",
)

PROMPT_END = "Anything else stops here.\n> "
WAIT = 10.0


@dataclass
class Session:
    """``confirm`` running in a thread against the slave side of a pseudo-terminal."""

    controller: int
    out: io.StringIO
    outcome: list[BaseException | None] = field(default_factory=list)
    thread: threading.Thread | None = None

    def type(self, text: str) -> None:
        os.write(self.controller, text.encode("utf-8"))

    def start(self, source: io.TextIOBase) -> None:
        from labkit import guard

        def work() -> None:
            try:
                guard.confirm(RUN_ID, "deploy", stdin=source, out=self.out)
            except BaseException as exc:  # noqa: BLE001 - handed to the test thread
                self.outcome.append(exc)
            else:
                self.outcome.append(None)

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def wait_for_the_prompt(self) -> None:
        deadline = time.monotonic() + WAIT
        while PROMPT_END not in self.out.getvalue():
            assert time.monotonic() < deadline, "the prompt never appeared"
            time.sleep(0.01)

    def finished(self, timeout: float = WAIT) -> bool:
        assert self.thread is not None
        self.thread.join(timeout)
        return not self.thread.is_alive()


class TypesWhenPromptedOut(io.StringIO):
    """The stand-in for the output that types a line into the terminal as the prompt is written.

    The line lands in the terminal's input at the moment ``confirm`` writes its prompt, so a
    flush that runs after the write discards it, every time and not by chance.
    """

    def __init__(self, controller: int, line: str) -> None:
        super().__init__()
        self._controller = controller
        self._line = line
        self.typed = False

    def write(self, text: str, /) -> int:
        written = super().write(text)
        if not self.typed and PROMPT_END in self.getvalue():
            self.typed = True
            os.write(self._controller, self._line.encode("utf-8"))
        return written


@contextmanager
def _terminal(
    line_typed_with_the_prompt: str | None = None,
) -> Iterator[tuple[Session, io.TextIOBase]]:
    import pty

    controller, slave = pty.openpty()
    source = os.fdopen(slave, "r", encoding="utf-8")
    out = (
        io.StringIO()
        if line_typed_with_the_prompt is None
        else TypesWhenPromptedOut(controller, line_typed_with_the_prompt)
    )
    session = Session(controller, out)
    try:
        yield session, source
    finally:
        # Never leave a thread waiting for a line, whatever the test did
        if session.thread is not None and session.thread.is_alive():
            os.write(controller, b"\n" * 4)
            session.thread.join(WAIT)
        source.close()
        os.close(controller)


def test_a_key_pressed_before_the_prompt_does_not_spoil_the_confirmation() -> None:
    # The refusal of run r2e: one key typed while the plan was printing, then the run id
    with _terminal() as (session, source):
        session.type("x")
        session.start(source)
        session.wait_for_the_prompt()
        session.type(f"{RUN_ID}\n")
        assert session.finished()
    assert session.outcome == [None]


def test_a_line_typed_ahead_does_not_confirm_and_a_wrong_line_afterwards_is_refused() -> None:
    from labkit import guard

    with _terminal() as (session, source):
        session.type(f"{RUN_ID}\n")
        session.start(source)
        session.wait_for_the_prompt()
        # The run id typed before the prompt is gone: confirm still waits for a line
        assert not session.finished(0.5)
        session.type("something else\n")
        assert session.finished()
    assert len(session.outcome) == 1
    assert isinstance(session.outcome[0], guard.Refusal)
    assert "not the run id of this run" in str(session.outcome[0])


def test_a_line_typed_ahead_followed_by_the_run_id_at_the_prompt_confirms() -> None:
    with _terminal() as (session, source):
        session.type("yes\n")
        session.start(source)
        session.wait_for_the_prompt()
        session.type(f"{RUN_ID}\n")
        assert session.finished()
    assert session.outcome == [None]


def test_the_run_id_typed_after_the_prompt_confirms_with_nothing_typed_before() -> None:
    with _terminal() as (session, source):
        session.start(source)
        session.wait_for_the_prompt()
        session.type(f"{RUN_ID}\n")
        assert session.finished()
    assert session.outcome == [None]
    assert session.out.getvalue().endswith(PROMPT_END)


def test_a_line_typed_as_the_prompt_is_written_still_counts() -> None:
    """The flush comes before the prompt: what is typed from the prompt on is kept.

    The output types the run id into the terminal in the very call that writes the prompt.
    A flush that ran after that call would discard it and ``confirm`` would wait for a line.
    """
    with _terminal(f"{RUN_ID}\n") as (session, source):
        session.start(source)
        assert session.finished()
    assert session.outcome == [None]
    assert isinstance(session.out, TypesWhenPromptedOut) and session.out.typed


def test_a_stream_without_a_file_descriptor_is_read_as_before() -> None:
    from labkit import guard

    class Typed(io.StringIO):
        def isatty(self) -> bool:
            return True

    guard.confirm(RUN_ID, "deploy", stdin=Typed(f"{RUN_ID}\n"), out=io.StringIO())
    with pytest.raises(guard.Refusal, match="not the run id of this run"):
        guard.confirm(RUN_ID, "deploy", stdin=Typed("no\n"), out=io.StringIO())

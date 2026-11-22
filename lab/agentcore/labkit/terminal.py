"""The one way text reaches the terminal.

Every line a lab script shows goes through ``Terminal``: its own lines, the
lines of ``terraform`` and ``docker``, error messages, the confirmation prompt
and the help text. A line is scrubbed in two passes (see ``scrub``) and
checked afterwards; a line that still holds something identifying is not
shown at all, only the kind of thing that was found in it.

A terminal is not a private place: its scrollback is copied into tickets, chat
windows and blog posts. So the account id, the caller and anything of a shape
that is not known to be harmless never reach it. What an operator needs to
recognise the account, the last four digits of its id, is shown once, by the
line that says who the profile is.

Before the caller is known the scrubber works from patterns alone. Once
``sts get-caller-identity`` has answered, ``know`` adds the account id and the
names of the caller, which are then removed wherever they appear.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import Final, TextIO

from labkit import scrub

_MAX_LINE_CHARS: Final = 2000


class Terminal:
    def __init__(self) -> None:
        self._known: tuple[str, ...] = ()
        self._account: str | None = None
        self._caller_texts: tuple[str, ...] = ()
        self.scrubber = scrub.Scrubber()

    def _rebuild(self) -> None:
        self.scrubber = scrub.Scrubber(
            account=self._account, caller_texts=self._caller_texts, known=self._known
        )

    def configure(self, known: Sequence[str]) -> None:
        """The texts the command line of this command holds; they are shown as they are."""
        self._known = tuple(known)
        self._rebuild()

    def know(self, account: str, caller_texts: Sequence[str]) -> None:
        """The account and the caller, once known: removed from every later line."""
        self._account = account
        self._caller_texts = tuple(caller_texts)
        self._rebuild()

    def line(self, text: str) -> str:
        """``text`` as it may be shown. Never raises: a line that fails the check is replaced."""
        try:
            scrubbed = self.scrubber.text(text)
            problems = self.scrubber.leaks(scrubbed)
        except Exception as exc:  # noqa: BLE001 - nothing unscrubbed may be shown instead
            return f"[a line was withheld: the scrubber failed on it ({type(exc).__name__})]"
        if problems:
            return "[a line was withheld: it still held " + "; ".join(problems) + "]"
        if len(scrubbed) > _MAX_LINE_CHARS:
            scrubbed = scrubbed[:_MAX_LINE_CHARS] + " [cut]"
        return scrubbed

    def write(self, text: str, stream: TextIO, *, end: str = "\n") -> None:
        stream.write(self.line(text) + end)
        stream.flush()

    def out(self, text: str = "") -> None:
        self.write(text, sys.stdout)

    def err(self, text: str = "") -> None:
        self.write(text, sys.stderr)


TERMINAL: Final = Terminal()

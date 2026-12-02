"""The work a call does, counted in lines of Python executed, for tests of how work grows.

A bound on wall-clock time fails on a loaded machine and passes on a fast one whatever the
code does. The number of lines a call executes in the modules under test is the same on
every run and every machine, so comparing it at two input sizes tells linear growth (the
ratio of the sizes) from quadratic growth (its square) without a clock.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from pathlib import Path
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

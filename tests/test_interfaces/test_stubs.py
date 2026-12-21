"""Every function another stream implements said so, by name, until that stream landed.

While the streams were built in parallel, a function another stream owed raised
``NotImplementedError("stream NAME: ...")`` and was listed here. Every stream has landed,
so the list is empty, and what is left to hold is that no such stub comes back.
"""

from __future__ import annotations

from pathlib import Path

import threatcode

SOURCE = Path(threatcode.__file__).resolve().parent


def test_no_function_is_left_to_another_stream() -> None:
    left = [
        f"{path.relative_to(SOURCE)}:{number}"
        for path in sorted(SOURCE.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if 'NotImplementedError("stream' in line
    ]

    assert left == []

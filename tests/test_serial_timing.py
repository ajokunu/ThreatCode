"""The rule of tests/serial_timing.py: a test that measures time or memory runs in the serial pass.

CI runs every test that is not marked ``wall_clock`` in parallel and then the marked ones alone.
A new test that asserts a duration in the parallel pass would fail on a busy machine and
not otherwise, which is the failure this file keeps out.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from tests import serial_timing

TESTS = Path(__file__).parent
REPO = TESTS.parent
THIS_FILES = {Path(__file__).resolve(), Path(serial_timing.__file__).resolve()}
USES = re.compile(r"\b(?:" + "|".join(serial_timing.MEASUREMENTS) + r")\b")


def _modules_that_measure() -> list[Path]:
    return sorted(
        path
        for path in TESTS.rglob("test_*.py")
        if path.resolve() not in THIS_FILES and USES.search(path.read_text(encoding="utf-8"))
    )


def _entry_path(entry: str) -> str:
    return entry.split("::", 1)[0]


def test_every_test_module_that_measures_time_or_memory_is_in_the_serial_set() -> None:
    named = {_entry_path(entry) for entry, _reason in serial_timing.SERIAL}
    missing = [
        path.relative_to(REPO).as_posix()
        for path in _modules_that_measure()
        if path.relative_to(REPO).as_posix() not in named
    ]
    assert not missing, (
        f"{missing} measure wall-clock time, CPU time or peak memory and no entry of SERIAL in "
        "tests/serial_timing.py names them. A busy machine fails such a test in the parallel "
        "pass. Add the test, its class or the module to SERIAL with the reason, so that it runs "
        "alone in the serial pass; a test that asserts a count of steps stays out."
    )


def test_every_entry_of_the_serial_set_has_a_reason_and_names_a_test_that_exists() -> None:
    stale = []
    for entry, reason in serial_timing.SERIAL:
        assert reason.strip(), entry
        path, *names = entry.split("::")
        source = (REPO / path).read_text(encoding="utf-8") if (REPO / path).is_file() else None
        if source is None:
            stale.append(entry)
            continue
        scope: list[ast.stmt] = ast.parse(source).body
        for position, name in enumerate(names):
            prefix = name.endswith("*") and position == len(names) - 1
            found = [
                node
                for node in scope
                if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
                and (node.name.startswith(name[:-1]) if prefix else node.name == name)
            ]
            if not found:
                stale.append(entry)
                break
            scope = found[0].body if isinstance(found[0], ast.ClassDef) else []
    assert not stale, f"entries of SERIAL that name nothing: {stale}"


def test_no_entry_of_the_serial_set_is_listed_twice() -> None:
    entries = [entry for entry, _reason in serial_timing.SERIAL]
    assert len(entries) == len(set(entries))


@pytest.mark.parametrize(
    ("node_id", "serial"),
    [
        ("tests/hostile/test_hostile_inputs.py::TestX::test_y", True),
        ("tests/hostile/test_hostile_inputs.py", True),
        ("tests/helpers/test_work.py::TestCpuGrowth::test_a", True),
        ("tests/helpers/test_work.py::TestCpuGrowthMore::test_a", False),
        ("tests/helpers/test_work.py::TestLinesExecuted::test_a", False),
        ("tests/test_parsers/test_loading.py::TestLoadTimeIsLinear::test_keys[param]", True),
        (
            "tests/test_parsers/test_resolution_scaling.py::TestWideSplats::test_time_grows_with_x",
            True,
        ),
        (
            "tests/test_parsers/test_resolution_scaling.py::TestWideSplats::test_units_grow_with_x",
            False,
        ),
    ],
)
def test_an_entry_names_itself_and_what_is_under_it_and_nothing_else(
    node_id: str, serial: bool
) -> None:
    assert serial_timing.is_serial(node_id) is serial


def test_the_marker_is_put_on_exactly_the_tests_of_the_serial_set(
    request: pytest.FixtureRequest,
) -> None:
    items = request.session.items
    marked = {item.nodeid for item in items if item.get_closest_marker("wall_clock")}
    expected = {item.nodeid for item in items if serial_timing.is_serial(item.nodeid)}
    assert marked == expected

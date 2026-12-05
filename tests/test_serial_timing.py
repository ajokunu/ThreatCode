"""The rule of tests/serial_timing.py: a test that measures time or memory runs in the serial pass.

CI runs every test that is not marked ``wall_clock`` in parallel and then the marked ones alone.
A new test that asserts a duration in the parallel pass would fail on a busy machine and
not otherwise, which is the failure this file keeps out.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests import serial_timing

TESTS = Path(__file__).parent
REPO = TESTS.parent
THIS_FILES = {Path(__file__).resolve(), Path(serial_timing.__file__).resolve()}
MEASUREMENTS = frozenset(serial_timing.MEASUREMENTS)
# An attribute that holds a measurement is written ".seconds", so that a variable of the same
# name (a lambda parameter, a dict of "seconds") is not taken for one.
MEASURED = MEASUREMENTS | {f".{name}" for name in serial_timing.MEASURED_ATTRIBUTES}
Definition = ast.FunctionDef | ast.AsyncFunctionDef


def _names(node: ast.AST) -> set[str]:
    """Every name, attribute and parameter in ``node``; a string or a comment is none of them.

    An attribute named in MEASURED_ATTRIBUTES is also found as ``.name``.
    """
    found: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
        elif isinstance(child, ast.Attribute):
            found.add(child.attr)
            found.add(f".{child.attr}")
        elif isinstance(child, ast.arg):
            found.add(child.arg)
        elif isinstance(child, ast.alias):
            found.add((child.asname or child.name).split(".")[-1])
    return found


def _own_names(node: ast.ClassDef) -> set[str]:
    """The names of a class outside its methods (its attributes, decorators and bases)."""
    found: set[str] = set()
    for child in [*node.decorator_list, *node.bases, *node.keywords]:
        found |= _names(child)
    for child in node.body:
        if not isinstance(child, Definition | ast.ClassDef):
            found |= _names(child)
    return found


def _measuring(definitions: dict[str, set[str]], measurements: frozenset[str]) -> set[str]:
    """The definitions that use a measurement, or call a definition of the module that does."""
    measuring: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, used in definitions.items():
            if name not in measuring and used & (measurements | measuring):
                measuring.add(name)
                changed = True
    return measuring


def _helpers_that_measure(tree: ast.Module) -> set[str]:
    """Names of the functions of a module that are not tests and take a measurement.

    Fixtures are functions too, and a test names one as a parameter.
    """
    return _measuring(
        {
            node.name: _names(node)
            for node in ast.walk(tree)
            if isinstance(node, Definition) and not node.name.startswith("test")
        },
        MEASURED,
    )


def unlisted_tests(source: str, module: str) -> list[str]:
    """The tests of ``module`` that take a measurement and no entry of SERIAL names.

    A test is a function ``test*`` of the module or of a class in it. Its own source decides: a
    module that is not listed whole may hold tests that measure and tests that do not.
    """
    tree = ast.parse(source)
    measured = MEASURED | _helpers_that_measure(tree)
    unlisted: list[str] = []

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            node_id = f"{prefix}::{node.name}" if hasattr(node, "name") else prefix
            if isinstance(node, Definition) and node.name.startswith("test"):
                if _names(node) & measured and not serial_timing.is_serial(node_id):
                    unlisted.append(node_id)
            elif isinstance(node, ast.ClassDef):
                if _own_names(node) & measured and not serial_timing.is_serial(node_id):
                    unlisted.append(node_id)
                visit(node.body, node_id)

    visit(tree.body, module)
    return unlisted


def unlisted_helpers(source: str) -> list[str]:
    """The public functions and classes of a helper module that take a measurement and are on
    neither the list of measurements nor the list of exceptions in tests/serial_timing.py.

    A helper takes one when its own source uses a measurement or calls a private function of the
    module that does.
    """
    tree = ast.parse(source)
    measuring = _measuring(
        {
            node.name: _names(node)
            for node in ast.walk(tree)
            if isinstance(node, Definition | ast.ClassDef) and node.name.startswith("_")
        },
        MEASUREMENTS,
    )
    return [
        node.name
        for node in tree.body
        if isinstance(node, Definition | ast.ClassDef)
        and not node.name.startswith("_")
        and _names(node) & (MEASUREMENTS | measuring)
        and node.name not in MEASUREMENTS
    ]


def _test_modules() -> list[Path]:
    return sorted(path for path in TESTS.rglob("test_*.py") if path.resolve() not in THIS_FILES)


def _helper_modules() -> list[Path]:
    return sorted(
        path
        for path in TESTS.rglob("*.py")
        if not path.name.startswith("test_") and path.resolve() not in THIS_FILES
    )


def _entry_path(entry: str) -> str:
    return entry.split("::", 1)[0]


def test_every_test_that_measures_time_or_memory_is_in_the_serial_set() -> None:
    missing = [
        node_id
        for path in _test_modules()
        for node_id in unlisted_tests(
            path.read_text(encoding="utf-8"), path.relative_to(REPO).as_posix()
        )
    ]
    assert not missing, (
        f"{missing} measure wall-clock time, CPU time or peak memory and no entry of SERIAL in "
        "tests/serial_timing.py names them. A busy machine fails such a test in the parallel "
        "pass. Add the test, its class or the module to SERIAL with the reason, so that it runs "
        "alone in the serial pass; a test that asserts a count of steps stays out."
    )


def test_every_helper_that_measures_is_on_the_list_of_measurements_or_excused() -> None:
    excused = {(path, name) for path, name, _reason in serial_timing.HELPERS_NOT_MEASURING}
    missing = [
        f"{path.relative_to(REPO).as_posix()}::{name}"
        for path in _helper_modules()
        for name in unlisted_helpers(path.read_text(encoding="utf-8"))
        if (path.relative_to(REPO).as_posix(), name) not in excused
    ]
    assert not missing, (
        f"{missing} take a wall-clock, CPU-time or peak-memory measurement, and neither "
        "MEASUREMENTS nor HELPERS_NOT_MEASURING in tests/serial_timing.py names them. A test that "
        "calls such a helper and asserts on what it returns must run in the serial pass: add the "
        "name to MEASUREMENTS, or to HELPERS_NOT_MEASURING with the reason it is not one."
    )


def test_every_helper_the_guard_excuses_exists_and_has_a_reason() -> None:
    for path, name, reason in serial_timing.HELPERS_NOT_MEASURING:
        assert reason.strip(), (path, name)
        assert name in unlisted_helpers((REPO / path).read_text(encoding="utf-8")), (
            f"{path}::{name} no longer takes a measurement: remove it from HELPERS_NOT_MEASURING"
        )


PARTLY_LISTED = "tests/test_parsers/test_input_hardening.py"


class TestTheGuardReadsTheSource:
    """The rule on synthetic modules, so that a change to the guard cannot loosen it unseen."""

    def test_a_new_timing_test_in_a_partly_listed_module_is_found(self) -> None:
        source = (
            "import time\n"
            "class TestHostileInput:\n"
            "    def test_a_new_one_is_fast(self):\n"
            "        started = time.perf_counter()\n"
            "        assert time.perf_counter() - started < 1\n"
        )
        assert unlisted_tests(source, PARTLY_LISTED) == [
            f"{PARTLY_LISTED}::TestHostileInput::test_a_new_one_is_fast"
        ]

    def test_a_module_level_test_and_a_whole_class_are_found_and_listed_ones_are_not(
        self,
    ) -> None:
        source = (
            "from tests.helpers.work import cpu_growth\n"
            "def test_alone():\n"
            "    cpu_growth(a, b)\n"
            "class TestHostileInput:\n"
            "    def test_an_alias_bomb_is_not_expanded(self):\n"
            "        cpu_seconds(f)\n"
        )
        assert unlisted_tests(source, PARTLY_LISTED) == [f"{PARTLY_LISTED}::test_alone"]

    def test_a_listed_class_holds_every_test_under_it(self) -> None:
        source = (
            "class TestAliasBombsInScalarFields:\n    def test_new(self):\n        monotonic()\n"
        )
        assert unlisted_tests(source, "tests/test_parsers/test_kubernetes.py") == []

    def test_a_class_attribute_that_measures_needs_the_class_listed(self) -> None:
        source = "class TestX:\n    start = perf_counter()\n    def test_a(self):\n        pass\n"
        assert unlisted_tests(source, PARTLY_LISTED) == [f"{PARTLY_LISTED}::TestX"]

    def test_a_helper_of_the_module_that_measures_makes_its_callers_measure(self) -> None:
        source = (
            "import time\n"
            "def timed(call):\n"
            "    started = time.perf_counter()\n"
            "    call()\n"
            "    return time.perf_counter() - started\n"
            "def test_uses_it():\n"
            "    assert timed(f) < 1\n"
            "def test_does_not():\n"
            "    assert f() == 1\n"
        )
        assert unlisted_tests(source, PARTLY_LISTED) == [f"{PARTLY_LISTED}::test_uses_it"]

    def test_a_measured_attribute_and_a_fixture_parameter_count(self) -> None:
        source = (
            "def test_reads_seconds(tmp_path):\n"
            "    assert run_cli([]).seconds < 1\n"
            "def test_takes_a_fixture(timed):\n"
            "    pass\n"
            "import pytest\n"
            "def timed():\n"
            "    return time.monotonic()\n"
        )
        assert unlisted_tests(source, PARTLY_LISTED) == [
            f"{PARTLY_LISTED}::test_reads_seconds",
            f"{PARTLY_LISTED}::test_takes_a_fixture",
        ]

    def test_the_exemptions_stay_exempt(self) -> None:
        source = (
            "def test_a():\n"
            "    with deadline(5):\n"
            "        pass\n"
            "def test_b():\n"
            "    tracemalloc.start()\n"
            "    assert tracemalloc.get_traced_memory()[1] < 10\n"
            "def test_c():\n"
            "    assert steps(f) < 10  # a count, not perf_counter\n"
            "    note = 'monotonic perf_counter'\n"
        )
        assert unlisted_tests(source, PARTLY_LISTED) == []

    def test_a_whole_listed_module_needs_nothing_more(self) -> None:
        source = "def test_a():\n    perf_counter()\n"
        assert unlisted_tests(source, "tests/hostile/test_helm_hostile.py") == []

    def test_a_new_public_helper_that_measures_is_found(self) -> None:
        source = (
            "import resource\n"
            "def peak_of(call):\n"
            "    call()\n"
            "    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
            "def _wall(call):\n"
            "    return time.perf_counter()\n"
            "def through_private(call):\n"
            "    return _wall(call)\n"
            "def cpu_seconds(call):\n"
            "    return time.process_time()\n"
            "def plain(call):\n"
            "    return call()\n"
        )
        assert unlisted_helpers(source) == ["peak_of", "through_private"]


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


def test_ci_runs_the_serial_pass_after_a_failed_parallel_pass() -> None:
    """One CI run shows the failures of both passes: the serial step does not wait on success.

    A step with no ``if`` runs only when every step before it passed; ``!cancelled()`` runs it
    after a failure too, and the job still fails when either pass does.
    """
    import yaml

    workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    serial = [
        (name, step)
        for name, job in jobs.items()
        for step in job["steps"]
        if "pytest -m wall_clock" in step.get("run", "")
    ]
    assert serial, "no job runs the serial pass"
    for name, step in serial:
        assert step.get("if") == "${{ !cancelled() }}", name
    # And each of those jobs runs the parallel pass before it
    for name, _ in serial:
        runs = [step.get("run", "") for step in jobs[name]["steps"]]
        first = next(i for i, run in enumerate(runs) if "not wall_clock" in run)
        second = next(i for i, run in enumerate(runs) if "pytest -m wall_clock" in run)
        assert first < second, name

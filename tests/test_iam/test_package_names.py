"""Every name of ``threatcode.iam`` loads, from the module that defines it, on first use.

The package loads its modules only when a name of theirs is asked for (amendment A29 C1 of
the port to 1.0.0), so that importing ``threatcode.iam.supplied``, which every scan does,
loads nothing else of it. No name of the package disappears for that.
"""

from __future__ import annotations

import importlib
import subprocess
import sys

import pytest

import threatcode.iam as package


def test_the_table_of_homes_names_every_name_of_the_package() -> None:
    assert set(package._HOMES) == set(package.__all__)


@pytest.mark.parametrize("name", sorted(package.__all__))
def test_a_name_of_the_package_is_the_one_its_module_defines(name: str) -> None:
    home = importlib.import_module(f"threatcode.iam.{package._HOMES[name]}")
    assert getattr(package, name) is getattr(home, name)


def test_a_name_the_package_does_not_have_is_an_attribute_error() -> None:
    with pytest.raises(AttributeError, match="no attribute 'nothing_here'"):
        package.nothing_here  # noqa: B018


def test_importing_one_module_of_the_package_loads_no_other() -> None:
    probe = (
        "import sys, threatcode.iam.supplied; "
        "print(sorted(m for m in sys.modules if m.startswith('threatcode.iam')))"
    )
    done = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=120,
    )
    assert done.stdout.strip() == "['threatcode.iam', 'threatcode.iam.supplied']"

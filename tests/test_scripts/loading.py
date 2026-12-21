"""Import a file from ``scripts/`` as a module, so that tests can call into it."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"


def load_script(name: str) -> ModuleType:
    """Return ``scripts/<name>.py`` as the module ``<name>``, importing it on first use.

    The scripts are not a package. A script that is run finds its neighbours
    because its own directory leads the module search path, so the tests put
    that directory on the path too, and a script can import the module beside
    it the same way in both situations.
    """
    if not (SCRIPTS_DIR / f"{name}.py").is_file():
        raise ImportError(f"there is no scripts/{name}.py")
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    module = importlib.import_module(name)
    if Path(module.__file__ or "").resolve().parent != SCRIPTS_DIR:
        raise ImportError(f"{name} was imported from somewhere other than scripts/")
    return module

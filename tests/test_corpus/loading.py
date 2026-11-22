"""Import a file from ``corpus/agentcore`` as a module, so that tests can call into it."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType

CORPUS_DIR = Path(__file__).resolve().parents[2] / "corpus" / "agentcore"
CONTAINER_DIR = CORPUS_DIR / "container"


def load_corpus_script(name: str, directory: Path = CORPUS_DIR) -> ModuleType:
    """Return ``corpus/agentcore/<name>.py`` as the module ``<name>``.

    The corpus scripts are not a package. A script that is run finds the module
    beside it because its own directory leads the module search path, so the tests
    put that directory on the path too.
    """
    if not (directory / f"{name}.py").is_file():
        raise ImportError(f"there is no {directory.name}/{name}.py")
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    module = importlib.import_module(name)
    if Path(module.__file__ or "").resolve().parent != directory:
        raise ImportError(f"{name} was imported from somewhere other than {directory}")
    return module

"""Shared helpers for the AgentCore data tests."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[2]
REFRESH_SCRIPT = REPO / "scripts" / "refresh_agentcore_data.py"


@pytest.fixture(scope="session")
def refresh() -> ModuleType:
    """The refresh script, imported as a module."""
    name = "refresh_agentcore_data"
    spec = importlib.util.spec_from_file_location(name, REFRESH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module

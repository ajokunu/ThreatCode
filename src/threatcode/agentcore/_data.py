"""Access to the data files that ship inside ``threatcode.agentcore``.

Everything is read through ``importlib.resources``, so it works from a wheel,
a zip import and a source checkout alike. Nothing here opens a network
connection.
"""

from __future__ import annotations

import json
from importlib.resources import files
from typing import TYPE_CHECKING, Any

from threatcode.exceptions import ThreatCodeError

if TYPE_CHECKING:
    from importlib.abc import Traversable

PACKAGE = "threatcode.agentcore"
DATA_DIR = "data"


class AgentCoreDataError(ThreatCodeError):
    """A data file that ships with ThreatCode is missing, unreadable or malformed."""


def data_root() -> Traversable:
    """The ``data`` directory of the installed package."""
    return files(PACKAGE).joinpath(DATA_DIR)


def read_bytes(relative: str) -> bytes:
    """Read ``data/<relative>``; ``relative`` uses forward slashes."""
    parts = relative.split("/")
    if not relative or any(part in ("", ".", "..") for part in parts):
        raise AgentCoreDataError(f"not a path inside the AgentCore data directory: {relative!r}")
    resource = data_root()
    for part in parts:  # one segment at a time: Traversable.joinpath takes one on Python 3.10
        resource = resource.joinpath(part)
    try:
        return resource.read_bytes()
    except (OSError, KeyError, ValueError) as exc:
        raise AgentCoreDataError(
            f"the AgentCore data file {relative} is missing from this ThreatCode installation "
            f"({exc.__class__.__name__}: {exc}); reinstall the package"
        ) from exc


def parse_json_object(raw: bytes, relative: str) -> dict[str, Any]:
    """Decode ``raw`` as a JSON object, naming ``relative`` in any error."""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentCoreDataError(
            f"the AgentCore data file {relative} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise AgentCoreDataError(f"the AgentCore data file {relative} must hold a JSON object")
    return value

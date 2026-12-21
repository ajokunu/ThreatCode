"""botocore's service models as data, for the collector's drift tests.

The models are read from the files that ship inside botocore, with the default
search paths turned off, so no file under ``~/.aws`` is read. No session, no
client and no credential is ever created.

Without botocore the tests that need it are skipped, unless
``THREATCODE_REQUIRE_AWS_EXTRA=1`` turns the skip into a failure.
"""

from __future__ import annotations

import os
from functools import cache
from typing import Any

import pytest

REQUIRE_ENV = "THREATCODE_REQUIRE_AWS_EXTRA"


def require_botocore() -> Any:
    """The ``botocore`` package, or a skip (a failure when the extra is required)."""
    try:
        import botocore
        import botocore.handlers
        import botocore.loaders
        import botocore.model
    except ImportError:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"botocore is not installed and {REQUIRE_ENV}=1")
        pytest.skip("botocore is not installed (the aws extra)")
    return botocore


@cache
def _loader() -> Any:
    botocore = require_botocore()
    builtin = os.path.join(os.path.dirname(botocore.__file__), "data")
    return botocore.loaders.Loader(extra_search_paths=[builtin], include_default_search_paths=False)


@cache
def service_model(service: str) -> Any:
    botocore = require_botocore()
    data = _loader().load_service_model(service, "service-2")
    return botocore.model.ServiceModel(data, service_name=service)


@cache
def paginators(service: str) -> dict[str, Any]:
    try:
        data = _loader().load_service_model(service, "paginators-1")
    except Exception:  # botocore raises DataNotFoundError for a service without any
        return {}
    pages: dict[str, Any] = data.get("pagination", {})
    return pages


def is_sensitive(shape: Any) -> bool:
    return bool(shape.metadata.get("sensitive"))

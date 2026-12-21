"""Every dataclass of the package can be defined on every Python that pyproject.toml supports.

A dataclass refuses a field default it takes for mutable when the class is created, which
is when its module is imported. The rule differs by version: Python 3.10 refuses a list, a
dict or a set, and 3.11 refuses any value whose class has no ``__hash__``. Python 3.12
gave ``mappingproxy`` and ``slice`` a ``__hash__``, so a ``MappingProxyType({})`` default
imports on 3.12 and later and fails on 3.11 with "mutable default ... use default_factory",
which once kept every AgentCore access module from importing there. This test runs on any
version and refuses what any supported version would refuse.
"""

from __future__ import annotations

import dataclasses
import importlib
import inspect
import pkgutil
from types import MappingProxyType, ModuleType
from typing import Any

import threatcode

# The classes whose instances are unhashable on Python 3.11 and hashable from 3.12 on
_HASHABLE_ONLY_FROM_3_12 = (MappingProxyType, slice)
# The packages of the optional extras (aws, llm); a module that needs one is skipped
_OPTIONAL = frozenset({"anthropic", "boto3", "botocore"})


def refused_default(value: object) -> str | None:
    """Why a supported Python refuses ``value`` as a dataclass field default, or None."""
    if isinstance(value, (list, dict, set)):
        return "Python 3.10 refuses a list, a dict or a set"
    if isinstance(value, _HASHABLE_ONLY_FROM_3_12):
        return f"{type(value).__name__} has no __hash__ before Python 3.12"
    if type(value).__hash__ is None:
        return "its class has no __hash__"
    return None


def _modules() -> list[ModuleType]:
    found = [threatcode]
    for info in pkgutil.walk_packages(threatcode.__path__, prefix="threatcode."):
        try:
            found.append(importlib.import_module(info.name))
        except ModuleNotFoundError as exc:
            if exc.name is None or exc.name.split(".")[0] not in _OPTIONAL:
                raise
    return found


def offenders(modules: list[ModuleType]) -> list[str]:
    """``module.Class.field: reason`` for each refused default of the dataclasses defined in
    ``modules``, nested classes included."""
    found: list[str] = []
    seen: set[type[Any]] = set()

    def visit(owner: Any, prefix: str) -> None:
        for name, cls in vars(owner).items():
            if not inspect.isclass(cls) or cls in seen or cls.__module__ != module.__name__:
                continue
            seen.add(cls)
            if dataclasses.is_dataclass(cls):
                for field in dataclasses.fields(cls):
                    reason = refused_default(field.default)
                    if reason is not None:
                        found.append(f"{prefix}{name}.{field.name}: {reason}")
            visit(cls, f"{prefix}{name}.")

    for module in modules:
        visit(module, f"{module.__name__}.")
    return found


def test_no_dataclass_has_a_default_that_a_supported_python_refuses() -> None:
    modules = _modules()
    assert len(modules) > 100
    assert offenders(modules) == []


def test_the_gate_sees_each_kind_of_refused_default() -> None:
    """The gate itself, fed the defaults that 3.12 accepts and 3.11 refuses (a
    default_factory is fine). They are set after the class is made, which 3.11 allows."""
    module = ModuleType("tc_probe")

    @dataclasses.dataclass(frozen=True)
    class Probe:
        proxy: Any = None
        cut: Any = None
        made: Any = dataclasses.field(default_factory=lambda: MappingProxyType({}))
        plain: tuple[int, ...] = ()

    fields = {field.name: field for field in dataclasses.fields(Probe)}
    fields["proxy"].default = MappingProxyType({})
    fields["cut"].default = slice(1)
    Probe.__module__ = module.__name__
    module.Probe = Probe  # type: ignore[attr-defined]
    assert offenders([module]) == [
        "tc_probe.Probe.proxy: mappingproxy has no __hash__ before Python 3.12",
        "tc_probe.Probe.cut: slice has no __hash__ before Python 3.12",
    ]
    assert refused_default([]) == "Python 3.10 refuses a list, a dict or a set"
    assert refused_default(object.__new__(type("Unhashable", (), {"__hash__": None})))
    assert refused_default(frozenset()) is None

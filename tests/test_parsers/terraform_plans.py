"""Builders for small Terraform plan JSON documents, shared by the reference tests.

The shapes follow real ``terraform show -json`` output; see the fixtures under
``tests/fixtures/terraform_refs`` and ``tests/fixtures/agentcore`` for the real thing.
"""

from __future__ import annotations

from typing import Any

Json = dict[str, Any]


def address(
    kind: str, name: str, key: str | int | None = None, module: str = "", mode: str = "managed"
) -> str:
    """The address Terraform gives an instance; a text key is quoted and escaped."""
    if key is None:
        index = ""
    elif isinstance(key, int):
        index = f"[{key}]"
    else:
        escaped = key.replace("\\", "\\\\").replace('"', '\\"')
        index = f'["{escaped}"]'
    prefix = f"{module}." if module else ""
    data = "data." if mode == "data" else ""
    return f"{prefix}{data}{kind}.{name}{index}"


def planned(
    kind: str,
    name: str,
    /,
    key: str | int | None = None,
    module: str = "",
    mode: str = "managed",
    **values: Any,
) -> Json:
    """One instance of ``planned_values``; every other keyword is an attribute value."""
    resource: Json = {
        "address": address(kind, name, key, module, mode),
        "mode": mode,
        "type": kind,
        "name": name,
        "values": values,
    }
    if key is not None:
        resource["index"] = key
    return resource


def block(kind: str, name: str, /, mode: str = "managed", **parts: Any) -> Json:
    """One resource block of ``configuration``; parts are expressions, depends_on, ..."""
    prefix = "data." if mode == "data" else ""
    return {"address": f"{prefix}{kind}.{name}", "mode": mode, "type": kind, "name": name, **parts}


def refs(*names: str) -> Json:
    """An argument that refers to the given names."""
    return {"references": list(names)}


def const(value: Any) -> Json:
    """An argument with a constant value."""
    return {"constant_value": value}


def change(instance_address: str, after_unknown: Json, after: Json | None = None) -> Json:
    """One entry of ``resource_changes``."""
    return {
        "address": instance_address,
        "change": {"actions": ["create"], "after": after or {}, "after_unknown": after_unknown},
    }


def plan(
    resources: list[Json],
    blocks: list[Json],
    *,
    child_modules: list[Json] | None = None,
    module_calls: Json | None = None,
    changes: list[Json] | None = None,
) -> Json:
    """A plan with the given root resources, root blocks and modules."""
    root_values: Json = {"resources": resources}
    if child_modules:
        root_values["child_modules"] = child_modules
    root_config: Json = {"resources": blocks}
    if module_calls:
        root_config["module_calls"] = module_calls
    document: Json = {
        "format_version": "1.2",
        "terraform_version": "1.17.2",
        "planned_values": {"root_module": root_values},
        "configuration": {"root_module": root_config},
    }
    if changes is not None:
        document["resource_changes"] = changes
    return document

"""Terraform state: recognized so that it is refused by name, not read as a plan.

State describes what is deployed and a plan what is about to be, in different layouts.
The plan parser reads ``planned_values``, which state does not have, so state taken for
a plan parses to no resources at all. Until state is supported as an input in its own
right, ThreatCode says so instead of reporting a scan of nothing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from threatcode.exceptions import ParseError
from threatcode.parsers.base import BaseParser, ParsedOutput

# Keys that only a plan has at its top level. A plan can carry the state it was made
# from under "prior_state", so the shape test below looks at the top level only.
_PLAN_ONLY_KEYS = ("planned_values", "resource_changes")


def terraform_state_kind(data: Any) -> str | None:
    """Describe the kind of Terraform state ``data`` is; None when it is not state.

    Two shapes exist, and each is told by the types of its fields as well as their
    names, so that an unrelated document that happens to use the same key names is not
    refused as state:

    - What ``terraform show -json`` prints for a state: ``format_version``, a string,
      and ``values``, an object that holds the ``root_module`` object, without
      ``planned_values``. Terraform always writes ``root_module``, even when empty.
    - A raw state file such as ``terraform.tfstate``: ``version`` and ``serial``, both
      integers, and ``lineage``, a string, next to one of the keys that hold the state
      itself: ``resources`` (state version 4), ``modules`` (versions 1 to 3) or
      ``terraform_version``.
    """
    if not isinstance(data, dict) or any(key in data for key in _PLAN_ONLY_KEYS):
        return None
    if _is_show_json_state(data):
        return "Terraform state as printed by 'terraform show -json'"
    if _is_raw_state(data):
        return "a Terraform state file"
    return None


def _is_show_json_state(data: dict[str, Any]) -> bool:
    values = data.get("values")
    return (
        isinstance(data.get("format_version"), str)
        and isinstance(values, dict)
        and isinstance(values.get("root_module"), dict)
    )


def _is_raw_state(data: dict[str, Any]) -> bool:
    return (
        _is_integer(data.get("version"))
        and _is_integer(data.get("serial"))
        and isinstance(data.get("lineage"), str)
        and any(key in data for key in ("resources", "modules", "terraform_version"))
    )


def _is_integer(value: Any) -> bool:
    # bool is a subclass of int, and true is not a version number
    return isinstance(value, int) and not isinstance(value, bool)


class TerraformStateParser(BaseParser):
    """Refuses Terraform state with a message that says what to scan instead."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        name = Path(source_path).name if source_path else "This input"
        kind = terraform_state_kind(data) or "Terraform state"
        raise ParseError(
            f"{name} is {kind}. Terraform state files are not supported yet. "
            "Scan a plan JSON instead: run 'terraform plan -out=tfplan', then "
            "'terraform show -json tfplan > tfplan.json', and scan tfplan.json."
        )

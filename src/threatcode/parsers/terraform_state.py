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

# Keys every raw state file has at its top level, in every state format version.
_RAW_STATE_KEYS = ("version", "serial", "lineage")


def terraform_state_kind(data: Any) -> str | None:
    """Describe the kind of Terraform state ``data`` is; None when it is not state.

    Two shapes exist:

    - what ``terraform show -json`` prints for a state: ``format_version`` and ``values``
      without ``planned_values``;
    - a raw state file such as ``terraform.tfstate``: ``version``, ``serial`` and
      ``lineage``.
    """
    if not isinstance(data, dict) or any(key in data for key in _PLAN_ONLY_KEYS):
        return None
    if "format_version" in data and "values" in data:
        return "Terraform state as printed by 'terraform show -json'"
    if all(key in data for key in _RAW_STATE_KEYS):
        return "a Terraform state file"
    return None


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

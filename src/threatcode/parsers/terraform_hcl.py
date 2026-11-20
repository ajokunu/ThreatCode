"""Terraform HCL fallback parser for raw .tf files.

HCL expressions are not evaluated. A value that is written as an expression (a reference
such as ``aws_iam_role.app.arn``, a function call such as ``jsonencode(...)``, a string
with an interpolation in it) is unknown in the resolved properties of the resource, with
the reason "raw .tf files are not evaluated, scan the plan JSON instead". That covers
every IAM policy that is not a plain string. No reference between resources is followed,
so ``references`` and ``dependencies`` stay empty; a plan JSON carries both.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from threatcode.exceptions import ParseError
from threatcode.ir.values import (
    MAX_VALUE_DEPTH,
    OVER_BUDGET,
    TOO_DEEP,
    ListValue,
    MapValue,
    ResolutionBudget,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    budget_for,
    literal_text,
    text_scalar,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource

# python-hcl2 writes every expression as interpolation text. An interpolation starts with
# a dollar sign and an opening brace, a template directive with a percent sign and an
# opening brace; doubling the first character escapes either one.
_INTERPOLATION: Final = "$" + "{"
_DIRECTIVE: Final = "%" + "{"
_EXPRESSION: Final = re.compile(
    rf"(?<!\$){re.escape(_INTERPOLATION)}|(?<!%){re.escape(_DIRECTIVE)}"
)
_NOT_EVALUATED: Final = Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED),))


class TerraformHCLParser(BaseParser):
    """Parse raw .tf files via python-hcl2 (fallback when plan JSON unavailable)."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if not isinstance(data, dict):
            raise ParseError("HCL parse result must be a dict")
        return self._extract_resources(data, source_path)

    def parse_file(self, path: Path) -> ParsedOutput:
        try:
            import hcl2
        except ImportError as e:
            raise ParseError("python-hcl2 required: pip install python-hcl2") from e

        try:
            with open(path, encoding="utf-8") as f:
                data = hcl2.load(f)  # type: ignore[attr-defined]
        except Exception as e:
            raise ParseError(f"Failed to parse HCL file {path}: {e}") from e

        return self._extract_resources(data, str(path))

    def _extract_resources(self, data: dict[str, Any], source_path: str) -> ParsedOutput:
        resources: list[ParsedResource] = []
        budget = budget_for(data)

        for block in data.get("resource", []):
            if not isinstance(block, dict):
                continue
            for rtype, instances in block.items():
                if not isinstance(instances, dict):
                    continue
                for name, config in instances.items():
                    props = config if isinstance(config, dict) else {}
                    resources.append(
                        ParsedResource(
                            resource_type=rtype,
                            address=f"{rtype}.{name}",
                            name=name,
                            provider=_infer_provider(rtype),
                            properties=props,
                            source_location=source_path,
                            resolved=resolve_hcl_properties(props, budget),
                        )
                    )

        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_hcl",
        )


def resolve_hcl_properties(properties: Mapping[str, Any], budget: ResolutionBudget) -> MapValue:
    """The properties of an HCL resource, with every expression marked as not evaluated."""
    value = _resolve(properties, budget, 0)
    return value if isinstance(value, MapValue) else MapValue()


def _resolve(node: object, budget: ResolutionBudget, depth: int) -> Value | None:
    if node is None:
        return None
    if not budget.spend():
        return OVER_BUDGET
    if isinstance(node, str):
        if _EXPRESSION.search(node):
            return _NOT_EVALUATED
        # What is left are the two escapes, which stand for the text they escape
        return text_scalar(
            node.replace("$" + _INTERPOLATION, _INTERPOLATION).replace("%" + _DIRECTIVE, _DIRECTIVE)
        )
    if isinstance(node, (bool, int, float)):
        return text_scalar(literal_text(node))
    if depth >= MAX_VALUE_DEPTH:
        return TOO_DEEP
    if isinstance(node, Mapping):
        entries: list[tuple[str, Value]] = []
        for key, child in node.items():
            value = _resolve(child, budget, depth + 1)
            if value is not None:
                entries.append((str(key), value))
            if budget.exhausted:
                break
        return MapValue(tuple(entries))
    if isinstance(node, (list, tuple)):
        items: list[Value] = []
        for child in node:
            value = _resolve(child, budget, depth + 1)
            items.append(value if value is not None else Scalar())
            if budget.exhausted:
                break
        return ListValue(tuple(items))
    return text_scalar(str(node))


def _infer_provider(resource_type: str) -> str:
    prefix = resource_type.split("_")[0]
    return {
        "aws": "hashicorp/aws",
        "azurerm": "hashicorp/azurerm",
        "google": "hashicorp/google",
    }.get(prefix, prefix)

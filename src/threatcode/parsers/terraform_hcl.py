"""Terraform HCL fallback parser for raw .tf files.

HCL expressions are not evaluated. A value that is written as an expression (a reference
such as ``aws_iam_role.app.arn``, a function call such as ``jsonencode(...)``, a string
with an interpolation in it) is unknown in the resolved properties of the resource, with
the reason "raw .tf files are not evaluated, scan the plan JSON instead". That covers
every IAM policy that is not a plain string. No reference between resources is followed,
so ``references`` and ``dependencies`` stay empty; a plan JSON carries both.

A ``dynamic "name"`` block generates ``name`` blocks from an expression, so how many
there are and what they hold is not in the file. The attribute ``name`` is then an open
list: the blocks written out are its items, and what the dynamic block adds is unknown.
``dynamic`` itself is not an attribute of the resource.

When the resolution budget runs out, what was not resolved is unknown with the reason
"budget", never absent, and the resource has ``truncated`` set.

A resource whose body is not a mapping, which python-hcl2 does not produce, cannot be
read: it is unknown as a whole with the reason "malformed_input", never a resource that
sets nothing, and ``metadata["resolution_gaps"]`` says so.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from threatcode.agentcore.normalize import Dialect, link_facts, normalize  # stream NORMALIZE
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
    unknown_map,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource

logger = logging.getLogger(__name__)

# python-hcl2 writes every expression as interpolation text. An interpolation starts with
# a dollar sign and an opening brace, a template directive with a percent sign and an
# opening brace; doubling the first character escapes either one.
_INTERPOLATION: Final = "$" + "{"
_DIRECTIVE: Final = "%" + "{"
_EXPRESSION: Final = re.compile(
    rf"(?<!\$){re.escape(_INTERPOLATION)}|(?<!%){re.escape(_DIRECTIVE)}"
)
_NOT_EVALUATED: Final = Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED),))
_UNREADABLE_BODY: Final = unknown_map(
    UnknownReason.MALFORMED_INPUT, "the body of the resource is not a mapping"
)
# The key under which python-hcl2 lists the dynamic blocks of a body, each as a mapping
# from the name of the blocks it generates to its for_each and content
_DYNAMIC: Final = "dynamic"


class TerraformHCLParser(BaseParser):
    """Parse raw .tf files via python-hcl2 (fallback when plan JSON unavailable).

    ``budget_limit`` replaces the resolution budget that is sized by the file, in units;
    see ``threatcode.ir.values``.
    """

    def __init__(self, budget_limit: int | None = None) -> None:
        self._budget_limit = budget_limit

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
        malformed: list[str] = []
        budget = budget_for(data, self._budget_limit)

        for block in data.get("resource", []):
            if not isinstance(block, dict):
                continue
            for rtype, instances in block.items():
                if not isinstance(instances, dict):
                    continue
                for name, config in instances.items():
                    if isinstance(config, dict):
                        props = config
                        resolved = resolve_hcl_properties(props, budget)
                    else:
                        props = {}
                        resolved = _UNREADABLE_BODY
                        malformed.append(f"{rtype}.{name}")
                    # stream NORMALIZE: the derived facts of an AgentCore resource; every
                    # other resource passes through unchanged
                    normalized = normalize(Dialect.TERRAFORM, rtype, props, resolved)
                    resources.append(
                        ParsedResource(
                            resource_type=normalized.resource_type or rtype,
                            address=f"{rtype}.{name}",
                            name=name,
                            provider=_infer_provider(rtype),
                            properties=normalized.properties,
                            source_location=source_path,
                            resolved=resolved,
                            truncated=budget.exhausted,
                        )
                    )

        metadata: dict[str, Any] = {}
        # stream NORMALIZE: the facts that need other resources of the file
        gaps: list[str] = link_facts(resources)
        if malformed:
            logger.warning(
                "%s: the bodies of %d resource(s) are not a mapping (the first is %s); they "
                "are reported as unknown and no rule is evaluated on them",
                source_path or "The Terraform file",
                len(malformed),
                malformed[0],
            )
            gaps.append(
                f"the bodies of {len(malformed)} of {len(resources)} resources are not a "
                f"mapping (the first is {malformed[0]}): they cannot be read, so these "
                "resources are reported as unknown, not as resources that set nothing"
            )
        if gaps:
            metadata["resolution_gaps"] = gaps
        if budget.exhausted:
            metadata["resolution_truncated"] = True
        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_hcl",
            metadata=metadata,
        )


def resolve_hcl_properties(properties: Mapping[str, Any], budget: ResolutionBudget) -> MapValue:
    """The properties of an HCL resource, with every expression marked as not evaluated.

    Properties that were not reached because the budget ran out are unknown as a whole.
    """
    if budget.exhausted:
        return unknown_map(UnknownReason.BUDGET)
    value = _resolve(properties, budget, 0)
    if isinstance(value, MapValue):
        return value
    return MapValue((), value) if isinstance(value, Scalar) else unknown_map(UnknownReason.BUDGET)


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
        generated = _dynamic_blocks(node)
        entries: list[tuple[str, Value]] = []
        for key, child in node.items():
            if budget.exhausted:
                # The keys that were not reached are unknown, not missing
                return MapValue(tuple(entries), OVER_BUDGET)
            if generated and key == _DYNAMIC:
                continue
            value = _resolve(child, budget, depth + 1)
            if key in generated:
                value = _with_generated(value, generated.pop(key))
            if value is not None:
                entries.append((str(key), value))
        # Blocks that only a dynamic block makes
        entries.extend((name, ListValue((), unknown)) for name, unknown in generated.items())
        return MapValue(tuple(entries))
    if isinstance(node, (list, tuple)):
        items: list[Value] = []
        for child in node:
            if budget.exhausted:
                return ListValue(tuple(items), OVER_BUDGET)
            value = _resolve(child, budget, depth + 1)
            items.append(value if value is not None else Scalar())
        return ListValue(tuple(items))
    return text_scalar(str(node))


def _dynamic_blocks(body: Mapping[Any, Any]) -> dict[str, Scalar]:
    """The names of the blocks that the dynamic blocks of a body generate.

    Each comes with the unknown value that stands for the generated blocks. A
    ``dynamic`` key that does not have the shape python-hcl2 gives dynamic blocks is an
    ordinary attribute, and nothing is returned for it.
    """
    listed = body.get(_DYNAMIC)
    if not isinstance(listed, list) or not listed:
        return {}
    names: dict[str, Scalar] = {}
    for entry in listed:
        if not isinstance(entry, Mapping) or not all(isinstance(name, str) for name in entry):
            return {}
        for name in entry:
            detail = f'the blocks a dynamic "{name}" block generates'
            names[name] = Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED, detail),))
    return names


def _with_generated(written: Value | None, generated: Scalar) -> Value:
    """The blocks written out under a name, followed by what a dynamic block adds."""
    if isinstance(written, ListValue):
        return written if written.rest is not None else ListValue(written.items, generated)
    # Not a list of blocks: what the name holds as a whole depends on the dynamic block
    return generated


def _infer_provider(resource_type: str) -> str:
    prefix = resource_type.split("_")[0]
    return {
        "aws": "hashicorp/aws",
        "azurerm": "hashicorp/azurerm",
        "google": "hashicorp/google",
    }.get(prefix, prefix)

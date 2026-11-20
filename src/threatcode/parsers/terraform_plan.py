"""Terraform plan JSON parser (primary input format).

Every managed resource instance of ``planned_values`` becomes a resource. Its
dependencies, the resources each of its attributes refers to and its attribute values
with unknown ones marked come from ``configuration`` and ``resource_changes``; see
``threatcode.parsers.terraform_refs``.

Data sources are not resources. Terraform lists a data source in ``planned_values`` only
when it defers reading it to apply, which happens when one of its arguments is not known
yet, so whether an entry is there depends on the timing of the plan and not on what is
deployed. Their arguments are still read: a reference made through a data source reaches
the resources the data source reads, and an ``aws_iam_policy_document`` is resolved into
the policy attribute it is assigned to.

Security: recursion depth is capped to prevent stack overflow from
deeply nested Terraform modules in malicious plan files.
"""

from __future__ import annotations

import logging
from typing import Any

from threatcode.exceptions import ParseError
from threatcode.ir.values import budget_for
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.terraform_addresses import PlannedInstance, planned_instance
from threatcode.parsers.terraform_refs import MAX_MODULE_DEPTH, PlanResolver

logger = logging.getLogger(__name__)

__all__ = ["MAX_MODULE_DEPTH", "TerraformPlanParser"]


class TerraformPlanParser(BaseParser):
    """Parse output of `terraform show -json <planfile>`."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if not isinstance(data, dict):
            raise ParseError("Terraform plan JSON must be an object")

        # Walk planned_values for resolved attribute values
        planned: list[tuple[dict[str, Any], str]] = []
        root_module = data.get("planned_values", {}).get("root_module", {})
        self._walk_module(root_module, planned, module_prefix="", depth=0)

        instances: list[PlannedInstance] = [planned_instance(res) for res, _ in planned]
        budget = budget_for(data)
        resolver = PlanResolver(data, instances, budget)

        resources: list[ParsedResource] = []
        for (res, module_prefix), instance in zip(planned, instances):
            if instance.mode == "data":
                continue
            resolution = resolver.resolve(instance)
            resources.append(
                ParsedResource(
                    resource_type=res.get("type", ""),
                    address=res.get("address", ""),
                    name=res.get("name", ""),
                    provider=res.get("provider_name", ""),
                    properties=res.get("values", {}) or {},
                    dependencies=resolution.dependencies,
                    module=module_prefix,
                    references=resolution.references,
                    resolved=resolution.resolved,
                )
            )

        metadata: dict[str, Any] = {
            "format_version": data.get("format_version", ""),
            "terraform_version": data.get("terraform_version", ""),
        }
        if resolver.truncated:
            logger.warning(
                "%s holds more references than are followed; some dependencies and "
                "references are missing, and values past the limit are reported as unknown",
                source_path or "The Terraform plan",
            )
            metadata["resolution_truncated"] = True

        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_plan",
            metadata=metadata,
        )

    def _walk_module(
        self,
        module: dict[str, Any],
        planned: list[tuple[dict[str, Any], str]],
        module_prefix: str,
        depth: int = 0,
    ) -> None:
        """Collect every resource of a module of ``planned_values``, with its module."""
        if depth > MAX_MODULE_DEPTH:
            logger.warning(
                "Module nesting depth %d exceeds limit %d - skipping",
                depth,
                MAX_MODULE_DEPTH,
            )
            return
        for res in module.get("resources", []):
            planned.append((res, module_prefix))

        # Recurse into child modules
        for child in module.get("child_modules", []):
            child_addr = child.get("address", "")
            self._walk_module(child, planned, module_prefix=child_addr, depth=depth + 1)

"""Terraform plan JSON parser (primary input format).

Every managed resource instance of ``planned_values`` becomes a resource. Its
dependencies, the resources each of its attributes refers to and its attribute values
with unknown ones marked come from ``configuration`` and ``resource_changes``; see
``threatcode.parsers.terraform_refs``.

Data sources are not resources. Terraform lists a data source in ``planned_values`` only
when it defers reading it to apply, which happens when one of its arguments is not known
yet, so whether an entry is there depends on the timing of the plan and not on what is
deployed. Their arguments are still read: a reference made through a data source reaches
the resources the data source reads, and an ``aws_iam_policy_document`` is rebuilt for
the policy attribute it is assigned to, as an assumed document
(``ParsedResource.policy_document``).

What the plan cannot show is reported, not guessed:

- ``metadata["resolution_truncated"]`` is True when the resolution budget ran out, and
  every resource that was not resolved in full has ``truncated`` set;
- ``metadata["resolution_gaps"]`` lists, as sentences, what else could not be resolved:
  resources for which the plan holds no ``after_unknown``, whose missing values are
  unknown instead of absent, resources whose planned ``values`` are not an object,
  which are unknown as a whole (reason "malformed_input") and have no raw properties,
  and modules nested too deeply to be read, whose resources are not in the result.

Security: recursion depth is capped to prevent stack overflow from
deeply nested Terraform modules in malicious plan files.
"""

from __future__ import annotations

import logging
from typing import Any

from threatcode.agentcore.normalize import (  # stream NORMALIZE
    TC_KEY,
    Dialect,
    KnownText,
    link_facts,
    normalize,
    paths_without_facts,
    resolved_without_facts,
)
from threatcode.exceptions import ParseError
from threatcode.ir._build import budget_for
from threatcode.ir.values import Gap, GapReason
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.terraform_addresses import PlannedInstance, planned_instance
from threatcode.parsers.terraform_refs import MAX_MODULE_DEPTH, PlanResolver

logger = logging.getLogger(__name__)

__all__ = ["MAX_MODULE_DEPTH", "TerraformPlanParser"]


# stream NORMALIZE
def _planned_text(instances: list[PlannedInstance]) -> KnownText:
    """The text ``planned_values`` states for each attribute of each managed instance.

    What a plan states is known when it is made; what is known only after apply is left
    out of it. An address that two instances share names neither.
    """
    by_address: dict[str, PlannedInstance | None] = {}
    for instance in instances:
        if instance.mode == "managed" and instance.address:
            by_address[instance.address] = None if instance.address in by_address else instance

    def known_text(address: str, attribute: str) -> str | None:
        instance = by_address.get(address)
        value = instance.values.get(attribute) if instance is not None else None
        return value if isinstance(value, str) else None

    return known_text


# stream ACCESS-2
def _without_planted_arguments(data: dict[str, Any]) -> dict[str, Any]:
    """The plan without what its configuration assigns to the reserved key ``_tc``.

    ``_tc`` holds the facts this tool derives; no resource of a provider has such an
    argument, and one in the input is dropped wherever it is read
    (``threatcode.agentcore.normalize.without_facts``). The values and what was
    resolved from them are cleaned after the resolver. What the configuration assigns
    is cleaned here, before it: the resolver works the dependencies of a resource out
    from everything its configuration reads, so an expression under ``_tc`` that is
    left in adds a dependency, the graph an edge for it, and the engine a boundary
    finding for the edge, all from an argument that does not exist.

    The plan itself is not changed. It is returned as it is when no resource of its
    configuration has the key, which is every plan Terraform writes; otherwise the
    result shares everything with it but the mappings on the way to those resources.
    """
    configuration = data.get("configuration")
    if not isinstance(configuration, dict):
        return data
    root = configuration.get("root_module")
    cleaned = _module_without_planted_arguments(root, 0, {})
    if cleaned is root:
        return data
    return {**data, "configuration": {**configuration, "root_module": cleaned}}


def _module_without_planted_arguments(module: Any, depth: int, done: dict[int, Any]) -> Any:
    """One module of a configuration, and the modules it calls; see the caller.

    ``done`` holds each module that was looked at by its identity, so a module that a
    plan built in memory shares between many calls is read once. Modules nested deeper
    than the resolver follows them are left as they are.
    """
    if not isinstance(module, dict) or depth > MAX_MODULE_DEPTH:
        return module
    if id(module) in done:
        return done[id(module)]
    # A module that contains itself is not followed round the circle
    done[id(module)] = module
    changed: dict[str, Any] = {}
    resources = module.get("resources")
    if isinstance(resources, list):
        kept = [_resource_without_planted_arguments(resource) for resource in resources]
        if any(new is not old for new, old in zip(kept, resources)):
            changed["resources"] = kept
    calls = module.get("module_calls")
    if isinstance(calls, dict):
        cleaned_calls: dict[Any, Any] = {}
        for name, call in calls.items():
            inner = call.get("module") if isinstance(call, dict) else None
            cleaned = _module_without_planted_arguments(inner, depth + 1, done)
            cleaned_calls[name] = call if cleaned is inner else {**call, "module": cleaned}
        if any(cleaned_calls[name] is not calls[name] for name in calls):
            changed["module_calls"] = cleaned_calls
    result = {**module, **changed} if changed else module
    done[id(module)] = result
    return result


def _resource_without_planted_arguments(resource: Any) -> Any:
    expressions = resource.get("expressions") if isinstance(resource, dict) else None
    if not isinstance(expressions, dict) or TC_KEY not in expressions:
        return resource
    kept = {name: value for name, value in expressions.items() if name != TC_KEY}
    return {**resource, "expressions": kept}


class TerraformPlanParser(BaseParser):
    """Parse output of `terraform show -json <planfile>`.

    ``budget_limit`` replaces the resolution budget that is sized by the plan, in units;
    see ``threatcode.ir.values``.
    """

    def __init__(self, budget_limit: int | None = None) -> None:
        self._budget_limit = budget_limit

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if not isinstance(data, dict):
            raise ParseError("Terraform plan JSON must be an object")

        # Walk planned_values for resolved attribute values
        planned: list[tuple[dict[str, Any], str]] = []
        skipped: list[str] = []
        root_module = data.get("planned_values", {}).get("root_module", {})
        self._walk_module(root_module, planned, skipped, module_prefix="", depth=0)

        instances: list[PlannedInstance] = [planned_instance(res) for res, _ in planned]
        budget = budget_for(data, self._budget_limit)
        # stream ACCESS-2: a _tc that the configuration assigns is no argument, so the
        # resolver does not see it: what it reads is no reference and no dependency
        resolver = PlanResolver(_without_planted_arguments(data), instances, budget)
        # stream NORMALIZE: the text the plan states for the attributes of each instance
        known_text = _planned_text(instances)

        resources: list[ParsedResource] = []
        for (res, module_prefix), instance in zip(planned, instances):
            if instance.mode == "data":
                continue
            resolution = resolver.resolve(instance)
            values = res.get("values")
            # stream NORMALIZE: the derived facts of an AgentCore resource; every other
            # resource passes through unchanged. Values of another shape cannot be
            # matched on; what they mean for the resource is in ``resolved``. A _tc of
            # the input is no attribute: nothing resolved, read or recovered from it is
            # kept
            resolved = resolved_without_facts(resolution.resolved)
            references = paths_without_facts(resolution.references)
            normalized = normalize(
                Dialect.TERRAFORM,
                res.get("type", ""),
                values if isinstance(values, dict) else {},
                resolved,
                references=references,
                known_text=known_text,
            )
            resources.append(
                ParsedResource(
                    resource_type=normalized.resource_type or res.get("type", ""),
                    address=res.get("address", ""),
                    name=res.get("name", ""),
                    provider=res.get("provider_name", ""),
                    properties=normalized.properties,
                    dependencies=resolution.dependencies,
                    dependency_certainty=resolution.dependency_certainty,
                    module=module_prefix,
                    references=references,
                    resolved=resolved,
                    recovered_policies=paths_without_facts(resolution.recovered),
                    truncated=resolution.truncated,
                )
            )

        metadata: dict[str, Any] = {
            "format_version": data.get("format_version", ""),
            "terraform_version": data.get("terraform_version", ""),
            **budget.as_metadata(),
        }
        # stream NORMALIZE: the facts that need other resources of the plan
        gaps: list[Gap] = link_facts(resources)
        if resolver.unmarked:
            gaps.append(
                Gap(
                    GapReason.NO_UNKNOWN_MARKS,
                    f"the plan holds no after_unknown for {len(resolver.unmarked)} of "
                    f"{len(resources)} resources (the first is {resolver.unmarked[0]}): what "
                    "their planned values leave out is reported as unknown, not as absent",
                    detail=resolver.unmarked[0],
                    count=len(resolver.unmarked),
                )
            )
        if resolver.unreadable:
            logger.warning(
                "%s: the planned values of %d resource(s) are not an object (the first is "
                "%s); they are reported as unknown and as not evaluable",
                source_path or "The Terraform plan",
                len(resolver.unreadable),
                resolver.unreadable[0],
            )
            gaps.append(
                Gap(
                    GapReason.PROPERTIES_NOT_READABLE,
                    f"the planned values of {len(resolver.unreadable)} of {len(resources)} "
                    f"resources are not an object (the first is {resolver.unreadable[0]}): "
                    "they cannot be read, so these resources are reported as unknown, not as "
                    "resources that set nothing",
                    detail=resolver.unreadable[0],
                    count=len(resolver.unreadable),
                )
            )
        if skipped:
            gaps.append(
                Gap(
                    GapReason.MODULES_TOO_DEEP,
                    f"modules nested more than {MAX_MODULE_DEPTH} levels deep were not read "
                    f"(the first is {skipped[0]}): the resources in them were not analyzed",
                    detail=skipped[0],
                    count=len(skipped),
                )
            )
        if gaps:
            metadata["resolution_gaps"] = [gap.sentence for gap in gaps]
        if resolver.truncated:
            logger.warning(
                "%s holds more references than are followed; the resources past the limit "
                "are marked as truncated, and what was not resolved is reported as unknown",
                source_path or "The Terraform plan",
            )
            metadata["resolution_truncated"] = True

        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_plan",
            metadata=metadata,
            gaps=gaps,
        )

    def _walk_module(
        self,
        module: dict[str, Any],
        planned: list[tuple[dict[str, Any], str]],
        skipped: list[str],
        module_prefix: str,
        depth: int = 0,
    ) -> None:
        """Collect every resource of a module of ``planned_values``, with its module.

        A module nested too deeply is not read; its address is added to ``skipped``.
        """
        if depth > MAX_MODULE_DEPTH:
            logger.warning(
                "Module nesting depth %d exceeds limit %d - skipping",
                depth,
                MAX_MODULE_DEPTH,
            )
            skipped.append(module_prefix)
            return
        for res in module.get("resources", []):
            planned.append((res, module_prefix))

        # Recurse into child modules
        for child in module.get("child_modules", []):
            child_addr = child.get("address", "")
            self._walk_module(child, planned, skipped, module_prefix=child_addr, depth=depth + 1)

"""Checks that keep the AgentCore tables honest.

The normalizer table, the capability catalog and the rule file are written by
hand. Each function here takes such a table and returns the list of problems
found in it, as sentences; an empty list means the table is sound. Tests call
them, so a table that names a property the CloudFormation schema does not
have, an IAM action AWS does not know, or a fact nobody verified fails the
build instead of shipping.

- ``check_schema_rows``: every (resource type, property path, enum value)
  exists in the vendored CloudFormation schemas.
- ``check_iam_actions``: every IAM action exists in the vendored service
  reference.
- ``check_citations``: every rule and every capability cites at least one
  fact, and every cited fact is verified.
- ``check_fact_evidence``: the machine-readable checks of the fact registry
  still hold against the vendored snapshots.

A rule cites its facts under ``metadata.facts`` in the rule file::

    metadata:
      facts: [cfn.gateway.authorizer-type, aws.gateway.none-is-unauthenticated]
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from threatcode.agentcore import snapshots
from threatcode.agentcore.facts import Fact, FactCheck, FactRegistry, load_facts
from threatcode.engine.rules.loader import load_rules_from_file

AGENTCORE_RULE_FILE = (
    Path(__file__).resolve().parent.parent
    / "engine"
    / "rules"
    / "builtin"
    / "aws"
    / "bedrock_agentcore.yml"
)
"""Where the AgentCore rules live once they are written."""


@dataclass(frozen=True)
class SchemaRow:
    """One thing a table says about a CloudFormation resource type."""

    type_name: str
    path: str
    enum_value: str | None = None
    """A value the table expects the schema to allow at ``path``; None to check the path only."""
    where: str = ""
    """What names the row, for the message, for example a rule id or a table key."""


@dataclass(frozen=True)
class Citation:
    """A rule or a capability, with the fact ids it cites."""

    name: str
    fact_ids: tuple[str, ...]


def _prefix(where: str) -> str:
    return f"{where}: " if where else ""


def check_schema_rows(rows: Iterable[SchemaRow]) -> list[str]:
    """Problems with rows that name CloudFormation properties and enum values."""
    problems: list[str] = []
    for row in rows:
        label = f"{_prefix(row.where)}{row.type_name} {row.path}"
        try:
            info = snapshots.property_info(row.type_name, row.path)
        except (snapshots.UnknownResourceTypeError, ValueError) as exc:
            problems.append(f"{label}: {exc}")
            continue
        if info is None:
            problems.append(f"{label}: the vendored schema has no such property path")
        elif row.enum_value is None:
            continue
        elif info.enum is None:
            problems.append(
                f"{label}: the schema lists no enum, so {row.enum_value!r} cannot be checked"
            )
        elif row.enum_value not in info.enum:
            allowed = ", ".join(str(value) for value in info.enum)
            problems.append(f"{label}: {row.enum_value!r} is not one of {allowed}")
    return problems


def check_iam_actions(actions: Iterable[str]) -> list[str]:
    """Problems with IAM actions that the vendored service reference does not know."""
    problems: list[str] = []
    for action in actions:
        try:
            entry = snapshots.iam_action(action)
        except (snapshots.UnknownServiceError, ValueError) as exc:
            problems.append(f"{action}: {exc}")
            continue
        if entry is None:
            problems.append(
                f"{action}: not an action in the vendored IAM service reference "
                f"(snapshot of {snapshots.snapshot_date()})"
            )
        elif entry.qualified_name != action:
            problems.append(f"{action}: spell it as AWS does, {entry.qualified_name}")
    return problems


def check_citations(items: Iterable[Citation], registry: FactRegistry | None = None) -> list[str]:
    """Problems with rules or capabilities that cite no fact, or a fact that is not verified."""
    registry = registry if registry is not None else load_facts()
    problems: list[str] = []
    for item in items:
        if not item.fact_ids:
            problems.append(f"{item.name}: cites no fact")
        for fact_id in item.fact_ids:
            found = registry.get(fact_id)
            if found is None:
                problems.append(f"{item.name}: cites {fact_id}, which is not in the fact registry")
            elif not found.verified:
                problems.append(f"{item.name}: cites {fact_id}, which was dropped: {found.reason}")
    return problems


def rule_file_citations(path: Path) -> list[Citation]:
    """The facts each rule of a rule file cites under ``metadata.facts``."""
    citations: list[Citation] = []
    for rule in load_rules_from_file(path):
        cited: Any = rule.metadata.get("facts", []) if isinstance(rule.metadata, dict) else []
        if isinstance(cited, str):
            cited = [cited]
        if not isinstance(cited, list) or not all(isinstance(item, str) for item in cited):
            cited = []
        citations.append(Citation(name=rule.id, fact_ids=tuple(cited)))
    return citations


def check_rule_file(path: Path, registry: FactRegistry | None = None) -> list[str]:
    """Problems with the citations of every rule in ``path``."""
    return check_citations(rule_file_citations(path), registry)


def check_builtin_rule_file(registry: FactRegistry | None = None) -> list[str]:
    """Problems with the citations of the built-in AgentCore rule file.

    Empty while the file does not exist yet; once it does, every rule in it
    must cite a verified fact.
    """
    if not AGENTCORE_RULE_FILE.is_file():
        return []
    return check_rule_file(AGENTCORE_RULE_FILE, registry)


# ---------------------------------------------------------------------------
# The checks a fact carries
# ---------------------------------------------------------------------------


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in value) if isinstance(value, (list, tuple)) else ()


def _cfn_enum(check: FactCheck) -> str | None:
    type_name, path = str(check.get("type")), str(check.get("path"))
    expected = _strings(check.get("values"))
    actual = snapshots.enum_values(type_name, path)
    if actual is None:
        return f"{type_name} {path} has no enum in the vendored schema"
    if sorted(str(value) for value in actual) != sorted(expected):
        return f"{type_name} {path} allows {', '.join(map(str, actual))}, not {', '.join(expected)}"
    return None


def _cfn_property(check: FactCheck) -> str | None:
    type_name, path = str(check.get("type")), str(check.get("path"))
    present = snapshots.has_property(type_name, path)
    if check.kind == "cfn-property" and not present:
        return f"{type_name} has no property {path} in the vendored schema"
    if check.kind == "cfn-no-property" and present:
        return f"{type_name} has a property {path} in the vendored schema"
    return None


def _cfn_ref(check: FactCheck) -> str | None:
    type_name = str(check.get("type"))
    values = snapshots.return_values(type_name)
    expected = _strings(check.get("properties"))
    if values.ref_properties != expected:
        actual = ", ".join(values.ref_properties)
        return f"Ref on {type_name} returns {actual}, not {', '.join(expected)}"
    if values.ref_sources_agree != check.get("sources_agree"):
        return (
            f"schema and documentation agreement on Ref for {type_name} is "
            f"{values.ref_sources_agree}, not {check.get('sources_agree')}"
        )
    return None


def _cfn_getatt(check: FactCheck) -> str | None:
    type_name = str(check.get("type"))
    missing = sorted(
        set(_strings(check.get("attributes"))) - set(snapshots.getatt_attributes(type_name))
    )
    if missing:
        return f"{type_name} has no read-only attribute {', '.join(missing)} in the vendored schema"
    return None


def _cfn_type_count(check: FactCheck) -> str | None:
    prefix = str(check.get("prefix"))
    count = sum(1 for name in snapshots.cloudformation_types() if name.startswith(prefix))
    if count != check.get("count"):
        return f"{count} vendored resource types start with {prefix}, not {check.get('count')}"
    return None


def _cfn_types(check: FactCheck) -> str | None:
    missing = [
        name for name in _strings(check.get("types")) if not snapshots.has_resource_type(name)
    ]
    return f"not vendored: {', '.join(missing)}" if missing else None


def _iam_action(check: FactCheck) -> str | None:
    action = str(check.get("action"))
    entry = snapshots.iam_action(action)
    if check.kind == "iam-no-action":
        return f"{action} is an action in the vendored service reference" if entry else None
    if entry is None or entry.qualified_name != action:
        return f"{action} is not an action in the vendored service reference"
    expected = check.get("resources")
    if expected is not None and sorted(entry.resource_types) != sorted(_strings(expected)):
        actual = ", ".join(entry.resource_types)
        return f"{action} applies to {actual}, not {', '.join(_strings(expected))}"
    return None


def _iam_resource(check: FactCheck) -> str | None:
    service, name, arn = str(check.get("service")), str(check.get("name")), str(check.get("arn"))
    resource = snapshots.iam_resource_type(service, name)
    if resource is None:
        return f"{service} has no resource type {name} in the vendored service reference"
    if arn not in resource.arn_formats:
        return f"{service} {name} has the ARN formats {', '.join(resource.arn_formats)}, not {arn}"
    return None


def _managed_policy(check: FactCheck) -> str | None:
    name = str(check.get("name"))
    lookup = snapshots.managed_policy(name)
    if lookup.status is not snapshots.ManagedPolicyStatus.VENDORED:
        return f"the managed policy {name} is not vendored"
    if "has_deny" in dict(check.arguments) and lookup.has_deny != check.get("has_deny"):
        return f"the managed policy {name} has_deny is {lookup.has_deny}"
    return None


_CHECKS: dict[str, Callable[[FactCheck], str | None]] = {
    "cfn-enum": _cfn_enum,
    "cfn-property": _cfn_property,
    "cfn-no-property": _cfn_property,
    "cfn-ref": _cfn_ref,
    "cfn-getatt": _cfn_getatt,
    "cfn-type-count": _cfn_type_count,
    "cfn-types": _cfn_types,
    "iam-action": _iam_action,
    "iam-no-action": _iam_action,
    "iam-resource": _iam_resource,
    "managed-policy": _managed_policy,
}

FACT_CHECK_KINDS: frozenset[str] = frozenset(_CHECKS)


def run_fact_check(check: FactCheck) -> str | None:
    """Test one check against the vendored snapshots; None when it holds."""
    runner = _CHECKS.get(check.kind)
    if runner is None:
        return f"unknown check kind {check.kind!r}"
    try:
        return runner(check)
    except (snapshots.SnapshotError, ValueError) as exc:
        return str(exc)


def check_fact_evidence(facts: Iterable[Fact] | None = None) -> list[str]:
    """Problems with facts whose checks no longer hold against the vendored snapshots.

    A failure after a snapshot refresh means AWS changed something a fact
    states: read the source again, then correct or drop the fact.
    """
    problems: list[str] = []
    for item in facts if facts is not None else load_facts():
        for check in item.checks:
            problem = run_fact_check(check)
            if problem is not None:
                problems.append(f"fact {item.id}: {problem}")
    return problems

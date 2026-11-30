"""Checks that keep the AgentCore tables honest.

The normalizer table, the capability catalog and the rules are written by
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
  verified fact, and cites no fact that was dropped or superseded.
- ``check_builtin_rules``: the same, for every AgentCore rule among the
  built-in rules, in whichever file it lives.
- ``check_fact_evidence``: the machine-readable checks of the fact registry
  still hold against the vendored snapshots.
- ``check_fact_dates``: no fact was checked, published or superseded on a day
  that has not come yet.

A validator that is given nothing to check raises ``NothingToCheckError``. An
empty list of problems therefore always means that something was checked and
found sound, never that the table was empty, that a generator had already been
used up, or that a file held no rules. Every validator reads what it is given
exactly once, so a generator is as good as a list.

A rule cites its facts under ``metadata.facts`` in the rule file, and an
unresolved fact, one whose sources give different answers, under
``metadata.facts_either``, which says that the rule holds whichever answer is
right::

    metadata:
      facts: [cfn.gateway.authorizer-type, aws.gateway.none-unauthenticated]
      facts_either: [cfn.ref.runtime-value]
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, TypeVar

from threatcode.agentcore import snapshots
from threatcode.agentcore.facts import (
    CHECK_KINDS,
    Fact,
    FactCheck,
    FactRegistry,
    FactStatus,
    load_facts,
)
from threatcode.engine.rules.loader import Rule, builtin_rule_files, load_rules_from_file

_T = TypeVar("_T")

FACTS_KEY = "facts"
"""Where a rule cites verified facts, under ``metadata``."""
EITHER_KEY = "facts_either"
"""Where a rule cites unresolved facts, under ``metadata``."""

_NOT_ALPHANUMERIC = re.compile(r"[^a-z0-9]")
_AGENTCORE = "agentcore"


class NothingToCheckError(ValueError):
    """A validator was given nothing to check, so it has nothing to vouch for."""


def _all(items: Iterable[_T], what: str) -> tuple[_T, ...]:
    """Read ``items`` once; refuse a bare string and anything that yields nothing."""
    if isinstance(items, (str, bytes)):
        raise TypeError(f"expected a collection of {what}, got the single string {items!r}")
    found = tuple(items)
    if not found:
        raise NothingToCheckError(
            f"no {what} to check: the table is empty, or it is an iterator that was already used up"
        )
    return found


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
    """Verified facts the rule or capability rests on."""
    either: tuple[str, ...] = ()
    """Unresolved facts it depends on; listing one says it holds for every answer."""


def _prefix(where: str) -> str:
    return f"{where}: " if where else ""


def check_schema_rows(rows: Iterable[SchemaRow]) -> list[str]:
    """Problems with rows that name CloudFormation properties and enum values.

    Raises ``NothingToCheckError`` when there are no rows.
    """
    problems: list[str] = []
    for row in _all(rows, "schema rows"):
        label = f"{_prefix(row.where)}{row.type_name} {row.path}"
        try:
            info = snapshots.property_info(row.type_name, row.path)
        except snapshots.SnapshotError as exc:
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
    """Problems with IAM actions that the vendored service reference does not know.

    Raises ``NothingToCheckError`` when there are no actions, and ``TypeError`` for a
    single string, which would otherwise be read letter by letter.
    """
    problems: list[str] = []
    for action in _all(actions, "IAM actions"):
        try:
            entry = snapshots.iam_action(action)
        except snapshots.SnapshotError as exc:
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


def _citation_problems(item: Citation, registry: FactRegistry) -> list[str]:
    problems: list[str] = []
    if not item.fact_ids:
        problems.append(
            f"{item.name}: cites only unresolved facts; it needs a verified one"
            if item.either
            else f"{item.name}: cites no fact"
        )
    for fact_id in item.fact_ids:
        found = registry.get(fact_id)
        if found is None:
            problems.append(f"{item.name}: cites {fact_id}, which is not in the fact registry")
        elif found.status is FactStatus.DROPPED:
            problems.append(f"{item.name}: cites {fact_id}, which was dropped: {found.reason}")
        elif found.status is FactStatus.SUPERSEDED:
            problems.append(
                f"{item.name}: cites {fact_id}, which was superseded on "
                f"{found.superseded_on}: {found.reason}"
            )
        elif found.status is FactStatus.UNRESOLVED:
            answers = "; ".join(alternative.answer for alternative in found.alternatives)
            problems.append(
                f"{item.name}: cites {fact_id}, which is unresolved ({answers}); cite it "
                f"under {EITHER_KEY} if this holds for every answer"
            )
    for fact_id in item.either:
        found = registry.get(fact_id)
        if found is None:
            problems.append(f"{item.name}: cites {fact_id}, which is not in the fact registry")
        elif found.status is not FactStatus.UNRESOLVED:
            problems.append(
                f"{item.name}: cites {fact_id} under {EITHER_KEY}, but the fact is "
                f"{found.status.value}, not unresolved"
            )
    return problems


def check_citations(items: Iterable[Citation], registry: FactRegistry | None = None) -> list[str]:
    """Problems with rules or capabilities whose citations do not hold up.

    Each must cite at least one verified fact. A cited fact that is unknown, dropped
    or superseded is a problem, and so is an unresolved fact cited as if it were
    settled; ``Citation.either`` is where those go. Raises ``NothingToCheckError``
    when there are no items.
    """
    registry = registry if registry is not None else load_facts()
    problems: list[str] = []
    for item in _all(items, "rules or capabilities"):
        problems.extend(_citation_problems(item, registry))
    return problems


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def _fact_ids(metadata: Any, key: str) -> tuple[str, ...]:
    cited: Any = metadata.get(key, []) if isinstance(metadata, dict) else []
    if isinstance(cited, str):
        cited = [cited]
    if not isinstance(cited, list) or not all(isinstance(item, str) for item in cited):
        return ()
    return tuple(cited)


def rule_citation(rule: Rule, name: str | None = None) -> Citation:
    """The facts a rule cites under ``metadata.facts`` and ``metadata.facts_either``."""
    return Citation(
        name=name if name is not None else rule.id,
        fact_ids=_fact_ids(rule.metadata, FACTS_KEY),
        either=_fact_ids(rule.metadata, EITHER_KEY),
    )


def rule_file_citations(path: Path) -> list[Citation]:
    """The facts each rule of a rule file cites."""
    return [rule_citation(rule) for rule in load_rules_from_file(path)]


def check_rule_file(path: Path, registry: FactRegistry | None = None) -> list[str]:
    """Problems with the citations of every rule in ``path``, AgentCore rule or not.

    Raises ``NothingToCheckError`` when the file holds no rules.
    """
    return check_citations(rule_file_citations(path), registry)


def _mentions_agentcore(value: object) -> bool:
    """Whether text, or any key or text value of a nested mapping or list, says AgentCore.

    Case and everything that is not a letter or a digit are ignored, so
    ``bedrock-agentcore:InvokeGateway``, ``aws_bedrockagentcore_gateway``,
    ``AWS::BedrockAgentCore::Gateway`` and ``AGENTCORE_GATEWAY_NO_AUTH`` all count.
    """
    stack: list[object] = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _AGENTCORE in _NOT_ALPHANUMERIC.sub("", item.lower()):
                return True
        elif isinstance(item, (dict, list, tuple)):
            if id(item) in seen:
                continue  # a rule file may alias a value into itself
            seen.add(id(item))
            if isinstance(item, dict):
                stack.extend(item.keys())
                stack.extend(item.values())
            else:
                stack.extend(item)
    return False


def is_agentcore_rule(rule: Rule, path: Path | None = None) -> bool:
    """Whether a rule is an AgentCore rule, which must cite verified facts.

    A rule is one when any of these holds:

    - its resource type is an AgentCore type, in Terraform or CloudFormation
      spelling (``aws_bedrockagentcore_gateway``, ``AWS::BedrockAgentCore::Gateway``);
    - its id says so (``AGENTCORE_GATEWAY_NO_AUTH``);
    - its condition names AgentCore in a key or a text value, as a rule on an IAM
      role does that is gated on ``_tc.is_agentcore_execution_role`` or matches
      ``bedrock-agentcore:*``;
    - its metadata names AgentCore in a key or a text value, or cites facts at all
      (``facts`` or ``facts_either``): whoever cites the registry is held to it;
    - the name of its file says so (``bedrock_agentcore.yml``), when ``path`` is given.

    "Names AgentCore" ignores case and separators. The title, the description and
    the mitigation are prose and do not count: a rule about something else may
    mention AgentCore in passing.
    """
    metadata = rule.metadata if isinstance(rule.metadata, dict) else {}
    return (
        _mentions_agentcore(rule.id)
        or _mentions_agentcore(rule.resource_types)
        or _mentions_agentcore(rule.condition)
        or _mentions_agentcore(metadata)
        or FACTS_KEY in metadata
        or EITHER_KEY in metadata
        or (path is not None and _mentions_agentcore(path.stem))
    )


def builtin_agentcore_rules(directory: Path | None = None) -> list[tuple[Path, Rule]]:
    """Every AgentCore rule among the built-in rules, with the file it is in.

    All built-in rule files are read, the ones the engine loads, and each rule is
    tested with ``is_agentcore_rule``. ``directory`` replaces the built-in rule
    directory, for tests.
    """
    found: list[tuple[Path, Rule]] = []
    for path in builtin_rule_files(directory):
        found.extend(
            (path, rule) for rule in load_rules_from_file(path) if is_agentcore_rule(rule, path)
        )
    return found


def check_builtin_rules(
    registry: FactRegistry | None = None, directory: Path | None = None
) -> list[str]:
    """Problems with the citations of every built-in AgentCore rule, in any file.

    Which rules those are is decided rule by rule by ``is_agentcore_rule``, not by
    the name of one file, so an AgentCore rule added to ``iam.yml`` or to a new file
    is held to its citations like the rest. Each problem names the rule and its file.

    Raises ``NothingToCheckError`` while no built-in rule is an AgentCore rule: until
    then there is nothing this function can vouch for.
    """
    rules = builtin_agentcore_rules(directory)
    if not rules:
        raise NothingToCheckError(
            "no built-in rule is an AgentCore rule (see is_agentcore_rule), so there are "
            "no citations to check"
        )
    return check_citations(
        (rule_citation(rule, f"{rule.id} ({path.name})") for path, rule in rules), registry
    )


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


def _cfn_required(check: FactCheck) -> str | None:
    type_name, name = str(check.get("type")), str(check.get("property"))
    if not snapshots.has_property(type_name, name):
        return f"{type_name} has no property {name} in the vendored schema"
    required = name in snapshots.required_properties(type_name)
    if required != check.get("required"):
        return f"{type_name} {name} is {'required' if required else 'optional'} in the schema"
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
    if check.has("resources"):
        expected = _strings(check.get("resources"))
        if sorted(entry.resource_types) != sorted(expected):
            actual = ", ".join(entry.resource_types) or "no resource type"
            return f"{action} applies to {actual}, not {', '.join(expected) or 'no resource type'}"
    missing = sorted(set(_strings(check.get("annotations"))) - set(entry.annotations))
    if missing:
        marked = ", ".join(entry.annotations) or "nothing"
        return f"{action} is not marked {', '.join(missing)}; AWS marks it {marked}"
    return None


def _iam_resource(check: FactCheck) -> str | None:
    service, name, arn = str(check.get("service")), str(check.get("name")), str(check.get("arn"))
    resource = snapshots.iam_resource_type(service, name)
    if resource is None:
        return f"{service} has no resource type {name} in the vendored service reference"
    if arn not in resource.arn_formats:
        return f"{service} {name} has the ARN formats {', '.join(resource.arn_formats)}, not {arn}"
    return None


def _iam_operation(check: FactCheck) -> str | None:
    service, name = str(check.get("service")), str(check.get("operation"))
    operation = snapshots.iam_operation(service, name)
    if operation is None:
        return f"{service} has no operation {name} in the vendored service reference"
    expected = tuple(sorted(_strings(check.get("actions"))))
    if operation.action_names != expected:
        return (
            f"{service} {name} is authorized by {', '.join(operation.action_names)}, "
            f"not {', '.join(expected)}"
        )
    if check.has("further"):
        outside = sorted(set(_strings(check.get("further"))) - set(expected))
        if outside:
            return f"{service} {name} is not authorized by {', '.join(outside)}"
    if check.has("passed_to_service"):
        principal = str(check.get("passed_to_service"))
        if principal not in operation.passed_to_services():
            named = ", ".join(operation.passed_to_services()) or "no service"
            return f"{service} {name} passes a role to {named}, not {principal}"
    return None


def _managed_policy(check: FactCheck) -> str | None:
    name = str(check.get("name"))
    lookup = snapshots.managed_policy(name)
    if lookup.status is not snapshots.ManagedPolicyStatus.VENDORED:
        return f"the managed policy {name} is not vendored"
    if check.has("has_deny") and lookup.has_deny != check.get("has_deny"):
        return f"the managed policy {name} has_deny is {lookup.has_deny}"
    return None


_CHECKS: dict[str, Callable[[FactCheck], str | None]] = {
    "cfn-enum": _cfn_enum,
    "cfn-property": _cfn_property,
    "cfn-no-property": _cfn_property,
    "cfn-required": _cfn_required,
    "cfn-ref": _cfn_ref,
    "cfn-getatt": _cfn_getatt,
    "cfn-type-count": _cfn_type_count,
    "cfn-types": _cfn_types,
    "iam-action": _iam_action,
    "iam-no-action": _iam_action,
    "iam-resource": _iam_resource,
    "iam-operation": _iam_operation,
    "managed-policy": _managed_policy,
}
if set(_CHECKS) != set(CHECK_KINDS):  # pragma: no cover - a programming error, caught on import
    raise RuntimeError(
        "validators and facts disagree on the kinds of check: "
        f"{sorted(set(_CHECKS) ^ set(CHECK_KINDS))}"
    )

FACT_CHECK_KINDS: frozenset[str] = frozenset(_CHECKS)


def run_fact_check(check: FactCheck) -> str | None:
    """Test one check against the vendored snapshots; None when it holds.

    A check of an unknown kind, or with a missing, unknown or mistyped argument, is a
    problem: it is never run with the arguments it happens to have.
    """
    malformed = check.shape_problem()
    if malformed is not None:
        return malformed
    try:
        return _CHECKS[check.kind](check)
    except snapshots.SnapshotError as exc:
        return str(exc)


def check_fact_evidence(facts: Iterable[Fact] | None = None) -> list[str]:
    """Problems with facts whose checks no longer hold against the vendored snapshots.

    A failure after a snapshot refresh means AWS changed something a fact
    states: read the source again, then correct or drop the fact.

    Raises ``NothingToCheckError`` when there are no facts or none of them carries a
    check.
    """
    problems: list[str] = []
    checked = 0
    for item in _all(facts if facts is not None else load_facts(), "facts"):
        for check in item.checks:
            checked += 1
            problem = run_fact_check(check)
            if problem is not None:
                problems.append(f"fact {item.id}: {problem}")
    if not checked:
        raise NothingToCheckError("none of the facts carries a machine check")
    return problems


def latest_date_on_earth() -> date:
    """Today's date in the time zone that is furthest ahead (UTC+14)."""
    return (datetime.now(timezone.utc) + timedelta(hours=14)).date()


def check_fact_dates(facts: Iterable[Fact] | None = None, today: date | None = None) -> list[str]:
    """Problems with facts that carry a date after ``today``.

    Nobody has read a source tomorrow: a day in the future for when a source was
    checked or published, or for when a fact was superseded, is a typing error or an
    invention. ``today`` defaults to the current date in the time zone that is
    furthest ahead, so a fact checked today is accepted wherever the test runs.

    The fact registry itself is loaded without looking at the clock; this check is
    for the build. Raises ``NothingToCheckError`` when there are no facts or none of
    them carries a date.
    """
    today = today if today is not None else latest_date_on_earth()
    problems: list[str] = []
    dated = 0
    for item in _all(facts if facts is not None else load_facts(), "facts"):
        for label, value in item.dates:
            dated += 1
            try:
                late = date.fromisoformat(value) > today
            except ValueError:
                problems.append(f"fact {item.id}: {label} is {value!r}, which is not a date")
                continue
            if late:
                problems.append(f"fact {item.id}: {label} is {value}, which is in the future")
    if not dated:
        raise NothingToCheckError("none of the facts carries a date")
    return problems

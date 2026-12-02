"""Unknown and hostile input: the normalizer never raises and never guesses.

Three kinds of evidence, each on input that goes through a real parser:

- every property the fact table reads, on every AgentCore resource of every fixture, is
  replaced in turn by a parameter, an import, a value under a condition, values of the
  wrong type and huge values, or is removed; the same is done to the planned values of
  the Terraform plans, where a value is also moved to "known after apply";
- generated properties, generated planned values and generated resolved values go
  through the hook;
- a generated resolved value is weakened, by replacing a part of it by a part that
  could not be read or by opening a container, and normalized again.

What must hold:

- nothing raises, and no resource carries the problem fact: the normalizer did not even
  fail inside;
- every fact holds a value of its type, and what the parser was given is unchanged;
- losing information never makes a fact definite and never turns it into the opposite:
  a fact of the less informed input is the fact of the original, or unknown.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from typing import Any, Final

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from tests.test_agentcore import test_normalize_support as support
from threatcode.agentcore import model, normalize, tc_facts
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import (
    KIND_FACT,
    PROBLEM_FACT,
    TC_KEY,
    UNKNOWN,
    Dialect,
    derivation_plan,
)
from threatcode.agentcore.tc_facts import Deriver, FactType
from threatcode.ir._build import Unknowns, budget_for, literal_value
from threatcode.ir.resolved import (
    AnyInstance,
    Choice,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    Scalar,
    Unfollowed,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

KINDS = tuple(kind for kind in Kind if kind is not Kind.OTHER)
# The fixtures that differ in the AgentCore resources they hold; the others are variants
# of the shared role stack. Enough for the tests that only ask that nothing raises.
DISTINCT_STACKS = (
    "anonymous_gateway",
    "browser_role",
    "hardened_gateway",
    "harness",
    "interpreter_role",
    "jwt_runtime",
    "lambda_target_modify",
    "shared_wildcard_role",
)

Site = tuple[Any, ...]

# -- What a fact may hold ------------------------------------------------------------------


def check_facts(parsed: ParsedOutput, where: object = "") -> dict[str, dict[str, Any]]:
    """The facts of every AgentCore resource of a parsed input, each checked for its type."""
    addresses = {resource.address for resource in parsed.resources}
    # A reference fact may name an entry 1.0.0 skipped: it is in the input, as a stand-in
    if parsed.resolution is not None:
        addresses |= {stand_in.address for stand_in in parsed.resolution.stand_ins}
    found: dict[str, dict[str, Any]] = {}
    for resource in parsed.resources:
        # 1.0.0 keeps the CloudFormation name of a type its table does not list
        kind = model.kind_of_terraform_type(
            resource.resource_type
        ) or model.kind_of_cloudformation_type(resource.resource_type)
        if kind is None:
            assert TC_KEY not in resource.properties, (where, resource.address)
            continue
        stored = support.facts_in(resource.properties)
        found[resource.address] = stored
        check_stored(kind, stored, (where, resource.address), addresses)
    return found


def check_stored(
    kind: Kind, stored: dict[str, Any], where: object, addresses: set[str] | None = None
) -> None:
    assert PROBLEM_FACT not in stored, (where, stored.get(PROBLEM_FACT))
    assert stored[KIND_FACT] == kind.value, where
    names = {fact.name for fact in tc_facts.facts_of_kind(kind)}
    graph = {fact.name for fact in tc_facts.facts_of_kind(kind) if fact.deriver is Deriver.GRAPH}
    assert names - graph <= set(stored) <= names, (where, sorted(stored))
    for name, value in stored.items():
        fact = tc_facts.fact(name)
        if value == UNKNOWN and name != KIND_FACT:
            continue
        if fact.type is FactType.TRI_STATE:
            assert value is True or value is False, (where, name, value)
        elif fact.type is FactType.ENUM:
            assert value in fact.values, (where, name, value)
        else:
            assert isinstance(value, str) and value, (where, name, value)
            assert addresses is None or value in addresses, (where, name, value)


def assert_no_fact_gained(
    original: dict[str, dict[str, Any]], weakened: dict[str, dict[str, Any]], where: object
) -> None:
    """A fact of the less informed input is the fact of the original, or unknown."""
    assert set(weakened) == set(original), where
    for address, facts in original.items():
        for name, value in facts.items():
            now = weakened[address].get(name, UNKNOWN)
            same = now == value and type(now) is type(value)
            assert same or now == UNKNOWN, (where, address, name, value, now)


# -- The places the table reads, in the input as it is written -------------------------------


def sites(properties: Any, path: str, blocks_are_lists: bool) -> Iterator[Site]:
    """Every place a path of the table passes through in raw properties, from the top.

    A place is the keys and indexes that lead to it. In a plan a nested block is a
    list, so a name that meets a list is looked up in each of its items.
    """

    def walk(value: Any, steps: list[str], prefix: Site) -> Iterator[Site]:
        if not steps:
            return
        step, rest = steps[0], steps[1:]
        if isinstance(value, list):
            consumed = rest if step == "*" else steps
            if step == "*" or blocks_are_lists:
                for index, item in enumerate(value):
                    if step == "*":
                        yield (*prefix, index)
                    yield from walk(item, consumed, (*prefix, index))
        elif isinstance(value, dict) and step in value:
            yield (*prefix, step)
            yield from walk(value[step], rest, (*prefix, step))

    yield from walk(properties, path.split("."), ())


def all_sites(properties: Any, dialect: Dialect, kind: Kind) -> list[Site]:
    found: dict[Site, None] = {}
    for _, reading in derivation_plan(dialect, kind):
        for site in sites(properties, reading.path, dialect is Dialect.TERRAFORM):
            found.setdefault(site)
    return list(found)


def get_at(container: Any, site: Site) -> Any:
    for step in site:
        container = container[step]
    return container


def set_at(container: Any, site: Site, value: Any) -> None:
    get_at(container, site[:-1])[site[-1]] = value


def delete_at(container: Any, site: Site) -> None:
    del get_at(container, site[:-1])[site[-1]]


# -- CloudFormation: every property of every fixture, mutated ------------------------------

PARAMETER = {"Ref": "MutantParameter"}

# Replacements that say less than the value they replace and may still stand for it
LESS_INFORMED = {
    "a parameter": lambda value: PARAMETER,
    "an import": lambda value: {"Fn::ImportValue": "an-export"},
    "under a condition": lambda value: {
        "Fn::If": ["MutantCondition", value, {"Ref": "AWS::NoValue"}]
    },
    "either branch of a condition": lambda value: {"Fn::If": ["MutantCondition", value, PARAMETER]},
    "a lookup": lambda value: {"Fn::FindInMap": ["MutantMap", PARAMETER, "Key"]},
    "a macro": lambda value: {"Fn::Transform": {"Name": "MutantMacro"}},
}

WRONG_TYPES: tuple[Any, ...] = (
    7,
    -1.5,
    True,
    False,
    None,
    "",
    "text",
    "*",
    [],
    {},
    [[]],
    [None, {}],
    {"Unexpected": {"Deep": [1, {"Deeper": None}]}},
    {"Ref": 7},
    {"Ref": "NothingOfThatName"},
    {"Fn::GetAtt": []},
    {"Fn::If": ["MutantCondition"]},
    {"Fn::Sub": ["${A}", {"A": {"Ref": "MutantParameter"}}]},
    {"Fn::Join": ["", "not a list"]},
)


def huge_values() -> list[Any]:
    deep: Any = "bottom"
    for _ in range(150):
        deep = [deep]
    nested: Any = "bottom"
    for _ in range(150):
        nested = {"Mcp": nested}
    return [
        "A" * 200_000,
        "permit(principal, action, resource);" * 5_000,
        ["entry"] * 20_000,
        {f"KEY_{number}": "value" for number in range(5_000)},
        [{"CredentialProviderType": "API_KEY"}] * 5_000,
        deep,
        nested,
        {"Fn::Join": ["", ["a"] * 20_000]},
    ]


def mutable(template: dict[str, Any]) -> dict[str, Any]:
    template = copy.deepcopy(template)
    template.setdefault("Parameters", {})["MutantParameter"] = {"Type": "String"}
    template.setdefault("Conditions", {})["MutantCondition"] = {
        "Fn::Equals": [{"Ref": "MutantParameter"}, "yes"]
    }
    return template


def template_sites(template: dict[str, Any]) -> list[tuple[str, Site]]:
    """Every place to mutate: the table's paths, and each property a resource states."""
    found: list[tuple[str, Site]] = []
    for logical_id, kind, definition in support.agentcore_resources(template):
        properties = definition.get("Properties", {})
        places = dict.fromkeys(all_sites(properties, Dialect.CLOUDFORMATION, kind))
        places.update(dict.fromkeys((name,) for name in properties))
        found.extend((logical_id, site) for site in places)
    return found


def parse_template(template: dict[str, Any]) -> dict[str, dict[str, Any]]:
    before = copy.deepcopy(template)
    parsed = CloudFormationParser(resolve=True).parse(template)
    assert template == before
    return check_facts(parsed)


@pytest.mark.parametrize("name", support.NAMES)
def test_a_property_that_says_less_never_gains_a_fact(name: str) -> None:
    base = mutable(support.loaded(name, "template.json"))
    original = parse_template(copy.deepcopy(base))
    places = template_sites(base)

    assert places
    for logical_id, site in places:
        for label, replace in LESS_INFORMED.items():
            mutated = copy.deepcopy(base)
            properties = mutated["Resources"][logical_id]["Properties"]
            set_at(properties, site, replace(get_at(properties, site)))
            found = parse_template(mutated)
            assert_no_fact_gained(original, found, (logical_id, site, label))


@pytest.mark.parametrize("name", DISTINCT_STACKS)
def test_a_property_of_the_wrong_type_or_none_at_all_raises_nothing(name: str) -> None:
    base = mutable(support.loaded(name, "template.json"))
    places = template_sites(base)

    for logical_id, site in places:
        for value in WRONG_TYPES:
            mutated = copy.deepcopy(base)
            set_at(mutated["Resources"][logical_id]["Properties"], site, copy.deepcopy(value))
            assert logical_id in parse_template(mutated), (logical_id, site, value)
        mutated = copy.deepcopy(base)
        delete_at(mutated["Resources"][logical_id]["Properties"], site)
        assert logical_id in parse_template(mutated), (logical_id, site)


@pytest.mark.parametrize("name", ["hardened_gateway", "jwt_runtime"])
def test_a_huge_value_raises_nothing(name: str) -> None:
    base = mutable(support.loaded(name, "template.json"))
    values = huge_values()

    for logical_id, site in template_sites(base):
        if len(site) > 1:
            continue
        for value in values:
            mutated = copy.deepcopy(base)
            set_at(mutated["Resources"][logical_id]["Properties"], site, value)
            parsed = CloudFormationParser(resolve=True).parse(mutated)
            assert logical_id in check_facts(parsed, (logical_id, site))


@pytest.mark.parametrize("name", support.NAMES)
def test_a_resource_without_properties_or_with_odd_ones_raises_nothing(name: str) -> None:
    base = mutable(support.loaded(name, "template.json"))

    for logical_id, _, _ in support.agentcore_resources(base):
        for properties in (None, [], "text", 7, PARAMETER, {"Fn::Transform": {"Name": "M"}}):
            mutated = copy.deepcopy(base)
            mutated["Resources"][logical_id]["Properties"] = properties
            found = parse_template(mutated)
            # Null properties are a resource that sets nothing. Properties that are not a
            # mapping make 1.0.0 skip the entry, and the unit holds a stand-in for it that
            # is unknown as a whole; any other shape is a resource unknown as a whole
            if properties is not None and not isinstance(properties, dict):
                assert logical_id not in found, (logical_id, properties)
                resolution = (
                    CloudFormationParser(resolve=True).parse(copy.deepcopy(mutated)).resolution
                )
                assert resolution is not None
                assert logical_id in {stand_in.address for stand_in in resolution.stand_ins}
            elif properties is not None and "Ref" in properties:
                assert all(
                    value == UNKNOWN for key, value in found[logical_id].items() if key != KIND_FACT
                ), (logical_id, properties)
        mutated = copy.deepcopy(base)
        del mutated["Resources"][logical_id]["Properties"]
        parse_template(mutated)


def test_a_template_whose_every_agentcore_property_is_a_parameter_has_no_finding() -> None:
    """Nothing is known of such a stack but that its properties are set, so no rule fires.

    The rules on "is it set" are the exception the table makes: a parameter is a value.
    """
    from threatcode.engine.hybrid import HybridEngine
    from threatcode.ir.graph import InfraGraph

    set_only = {"AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE", "AGENTCORE_BROWSER_EXECUTION_ROLE"}
    engine = HybridEngine()
    for name in support.NAMES:
        template = mutable(support.loaded(name, "template.json"))
        for _, _, definition in support.agentcore_resources(template):
            definition["Properties"] = dict.fromkeys(definition.get("Properties", {}), PARAMETER)
        parsed = CloudFormationParser(resolve=True).parse(template)
        found = check_facts(parsed)
        for address, facts in found.items():
            for fact_name, value in facts.items():
                fact = tc_facts.fact(fact_name)
                is_set = fact_name in ("has_execution_role", "uses_customer_managed_key")
                if fact_name == KIND_FACT or (is_set and value is True):
                    continue
                # What a property that is not stated says stays: "not set" is a fact
                stated = any(
                    reading.path.split(".")[0] in template["Resources"][address]["Properties"]
                    for kind in KINDS
                    for f, reading in derivation_plan(Dialect.CLOUDFORMATION, kind)
                    if f is fact and kind.value == facts[KIND_FACT]
                )
                assert value == UNKNOWN or not stated, (name, address, fact_name, value)
        fired = {
            threat.rule_id
            for threat in engine.analyze(InfraGraph.from_parsed(parsed)).threats
            if threat.rule_id in support.resource_rule_ids()
        }
        absent_only = {
            "AGENTCORE_GATEWAY_NO_POLICY_ENGINE",
            "AGENTCORE_GATEWAY_NO_CMK",
            "AGENTCORE_MEMORY_NO_CMK",
        }
        assert fired <= set_only | absent_only, (name, fired)


# -- Terraform: every planned value of every fixture, mutated -----------------------------


def plan_entries(
    plan: dict[str, Any],
) -> Iterator[tuple[str, Kind, dict[str, Any], dict[str, Any]]]:
    """The AgentCore resources of a plan: address, kind, planned resource, its change."""
    changes = {change["address"]: change for change in plan["resource_changes"]}
    for resource in plan["planned_values"]["root_module"]["resources"]:
        kind = model.kind_of_terraform_type(resource["type"])
        if kind is not None:
            yield resource["address"], kind, resource, changes[resource["address"]]["change"]


def parse_plan(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    before = copy.deepcopy(plan)
    parsed = TerraformPlanParser(resolve=True).parse(plan)
    assert plan == before
    return check_facts(parsed)


def mark_unknown(marks: Any, site: Site) -> None:
    """Mark the value at a place as known after apply, as ``after_unknown`` does."""
    for position, step in enumerate(site[:-1]):
        following = site[position + 1]
        if isinstance(step, int):
            while len(marks) <= step:
                marks.append({})
            if not isinstance(marks[step], (dict, list)):
                marks[step] = [] if isinstance(following, int) else {}
            marks = marks[step]
        else:
            if not isinstance(marks.get(step), (dict, list)):
                marks[step] = [] if isinstance(following, int) else {}
            marks = marks[step]
    last = site[-1]
    if isinstance(last, int):
        while len(marks) <= last:
            marks.append(False)
    marks[last] = True


def plan_sites(plan: dict[str, Any]) -> list[tuple[str, Site]]:
    found: list[tuple[str, Site]] = []
    for address, kind, resource, _ in plan_entries(plan):
        values = resource["values"]
        places = dict.fromkeys(all_sites(values, Dialect.TERRAFORM, kind))
        places.update(dict.fromkeys((name,) for name in values))
        found.extend((address, site) for site in places)
    return found


@pytest.mark.parametrize("name", support.NAMES)
def test_a_planned_value_that_becomes_known_after_apply_never_gains_a_fact(name: str) -> None:
    base = support.loaded(name, "plan.json")
    original = parse_plan(copy.deepcopy(base))
    places = [(address, site) for address, site in plan_sites(base) if isinstance(site[-1], str)]

    assert places
    for address, site in places:
        mutated = copy.deepcopy(base)
        for _, _, resource, change in plan_entries(mutated):
            if resource["address"] != address:
                continue
            if get_at(resource["values"], site) is None:
                # Not set in the plan: marking it would say that something sets it
                continue
            delete_at(resource["values"], site)
            delete_at(change["after"], site)
            mark_unknown(change["after_unknown"], site)
        found = parse_plan(mutated)
        assert_no_fact_gained(original, found, (address, site))


@pytest.mark.parametrize("name", support.NAMES)
def test_a_plan_without_unknown_marks_never_gains_a_fact(name: str) -> None:
    base = support.loaded(name, "plan.json")
    original = parse_plan(copy.deepcopy(base))

    unmarked = copy.deepcopy(base)
    del unmarked["resource_changes"]
    assert_no_fact_gained(original, parse_plan(unmarked), "no resource_changes")

    for address, _, _, _ in plan_entries(base):
        one = copy.deepcopy(base)
        one["resource_changes"] = [
            change for change in one["resource_changes"] if change["address"] != address
        ]
        assert_no_fact_gained(original, parse_plan(one), address)


@pytest.mark.parametrize("name", DISTINCT_STACKS)
def test_a_planned_value_of_the_wrong_type_or_none_at_all_raises_nothing(name: str) -> None:
    base = support.loaded(name, "plan.json")
    # Fewer values than for the templates: a plan is large, and each is parsed whole
    wrong: tuple[Any, ...] = (7, None, "text", [], {}, [None, {}], {"a": {"b": [1]}})

    for address, site in plan_sites(base):
        for value in wrong:
            mutated = copy.deepcopy(base)
            for _, _, resource, change in plan_entries(mutated):
                if resource["address"] == address:
                    set_at(resource["values"], site, copy.deepcopy(value))
                    set_at(change["after"], site, copy.deepcopy(value))
            assert address in parse_plan(mutated), (address, site, value)
        mutated = copy.deepcopy(base)
        for _, _, resource, change in plan_entries(mutated):
            if resource["address"] == address:
                delete_at(resource["values"], site)
                delete_at(change["after"], site)
        assert address in parse_plan(mutated), (address, site)


def test_a_huge_planned_value_raises_nothing() -> None:
    base = support.loaded("hardened_gateway", "plan.json")
    values = huge_values()[:4]

    for address, site in plan_sites(base):
        if len(site) > 1:
            continue
        for value in values:
            mutated = copy.deepcopy(base)
            for _, _, resource, change in plan_entries(mutated):
                if resource["address"] == address:
                    set_at(resource["values"], site, value)
                    set_at(change["after"], site, value)
            parsed = TerraformPlanParser(resolve=True).parse(mutated)
            assert address in check_facts(parsed, (address, site))


# -- Every part of every resolved resource, made unreadable --------------------------------

REMAINING = support.FIXTURES.parent / "agentcore_normalize" / "remaining_conditions"

# Resolved properties that hold what the fixtures do not: a policy document written as an
# object, with every form of principal, an environment with a credential, restrictions
# of a JWT authorizer, a statement under each definition
POLICY_STATEMENTS: tuple[Any, ...] = (
    {"Effect": "Allow", "Principal": "*", "Action": "a:b", "Resource": "*"},
    {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::123456789012:root", "*"]}},
    {"Effect": "Allow", "Principal": {"AWS": "*"}, "Condition": {"Bool": {"a": "true"}}},
    {"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"}},
    {"Effect": "Deny", "Principal": "*", "NotAction": "a:b"},
    {"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}},
)
SECRET = "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d"
JWT = {"DiscoveryUrl": "https://login.example.com", "AllowedAudience": ["a"], "AllowedClients": []}
CRAFTED: tuple[tuple[Kind, dict[str, Any]], ...] = (
    *(
        (Kind.RESOURCE_POLICY, {"Policy": {"Statement": [first, second]}})
        for first in POLICY_STATEMENTS
        for second in POLICY_STATEMENTS
    ),
    (Kind.RESOURCE_POLICY, {"Policy": {"Statement": POLICY_STATEMENTS[0]}}),
    (Kind.RUNTIME, {"EnvironmentVariables": {"API_TOKEN": SECRET, "LOG_LEVEL": "info"}}),
    (Kind.RUNTIME, {"EnvironmentVariables": {"LOG_LEVEL": "info", "REGION": "us-east-1"}}),
    (Kind.HARNESS, {"EnvironmentVariables": {"DB_PASSWORD": SECRET}}),
    (Kind.RUNTIME, {"AuthorizerConfiguration": {"CustomJWTAuthorizer": JWT}}),
    (Kind.GATEWAY, {"AuthorizerType": "CUSTOM_JWT", "AuthorizerConfiguration": {}}),
    (
        Kind.GATEWAY,
        {"AuthorizerType": "CUSTOM_JWT", "AuthorizerConfiguration": {"CustomJWTAuthorizer": JWT}},
    ),
    (Kind.POLICY, {"Definition": {"Cedar": {"Statement": "permit(principal, action, resource);"}}}),
    (
        Kind.POLICY,
        {
            "Definition": {
                "Cedar": {"Statement": "permit(principal, action, resource);"},
                "Policy": {"Statement": "forbid(principal, action, resource);"},
            }
        },
    ),
    (
        Kind.GATEWAY_TARGET,
        {
            "TargetConfiguration": {"Mcp": {"McpServer": {"Endpoint": "https://x"}}},
            "CredentialProviderConfigurations": [
                {"CredentialProviderType": "API_KEY"},
                {"CredentialProviderType": "API_KEY"},
            ],
        },
    ),
)


def resolved_resources() -> Iterator[tuple[str, Kind, Dialect, MapValue]]:
    """The resolved properties of every AgentCore resource there is to read."""
    files = [
        (support.FIXTURES / name / file, f"{name}/{file}")
        for name in support.NAMES
        for file in (*support.FORMS.values(), support.RAW_TERRAFORM)
    ]
    files += [(REMAINING / file, f"remaining/{file}") for file in ("template.json", "plan.json")]
    for path, label in files:
        dialect = Dialect.CLOUDFORMATION if path.name.startswith("template") else Dialect.TERRAFORM
        for resource in detect_and_parse(path).resources:
            kind = model.kind_of_terraform_type(resource.resource_type)
            resolution = resource.resolution
            if kind not in (None, Kind.OTHER) and resolution is not None:
                yield f"{label}:{resource.address}", kind, dialect, resolution.resolved
    for number, (kind, properties) in enumerate(CRAFTED):
        value = literal_value(properties, budget_for(properties), Unknowns(""))
        assert isinstance(value, MapValue)
        yield f"crafted {number}", kind, Dialect.CLOUDFORMATION, value


def parts(value: Value | None, prefix: tuple[int, ...] = ()) -> Iterator[tuple[int, ...]]:
    """The way to every part of a value: the index of each child on the way down."""
    if value is None:
        return
    yield prefix
    children: tuple[Value | None, ...] = ()
    if isinstance(value, Choice):
        children = value.options
    elif isinstance(value, ListValue):
        children = value.items
    elif isinstance(value, MapValue):
        children = tuple(child for _, child in value.entries)
    for index, child in enumerate(children):
        yield from parts(child, (*prefix, index))


def changed(value: Value | None, way: tuple[int, ...], hole: Scalar, open_it: bool) -> Value | None:
    """A value whose part at ``way`` could not be read, or is a container that is open."""
    if not way:
        if not open_it:
            return hole
        if isinstance(value, ListValue):
            return ListValue(value.items, value.rest or hole)
        if isinstance(value, MapValue):
            return MapValue(value.entries, value.rest or hole)
        return value
    index, rest = way[0], way[1:]
    if isinstance(value, Choice):
        options = list(value.options)
        options[index] = changed(options[index], rest, hole, open_it)
        return Choice(tuple(options))
    if isinstance(value, ListValue):
        items = list(value.items)
        item = changed(items[index], rest, hole, open_it)
        assert item is not None
        items[index] = item
        return ListValue(tuple(items), value.rest)
    assert isinstance(value, MapValue)
    entries = list(value.entries)
    child = changed(entries[index][1], rest, hole, open_it)
    assert child is not None
    entries[index] = (entries[index][0], child)
    return MapValue(tuple(entries), value.rest)


HOLES = tuple(
    Scalar((Unknown(reason),))
    for reason in (UnknownReason.BUDGET, UnknownReason.TRANSFORM, UnknownReason.COMPUTED)
)


def test_no_part_of_a_resolved_resource_that_becomes_unreadable_gains_a_fact() -> None:
    """Every part of every AgentCore resource of the fixtures, and of the values above.

    Each part in turn is replaced by a part that could not be read, and each list and
    mapping is opened. The facts that were definite and are no longer are counted, so
    that the walk cannot pass by reaching nothing.
    """
    checked = 0
    lost: set[str] = set()
    for label, kind, dialect, resolved in resolved_resources():
        original = normalized(kind, dialect, resolved)
        for way in parts(resolved):
            for hole in HOLES:
                for open_it in (False, True):
                    if not way and not open_it:
                        continue
                    less = changed(resolved, way, hole, open_it)
                    assert isinstance(less, MapValue)
                    if less == resolved:
                        continue
                    weakened = normalized(kind, dialect, less)
                    where = (label, way, hole, open_it)
                    assert_no_fact_gained({label: original}, {label: weakened}, where)
                    lost |= {name for name in original if weakened[name] != original[name]}
                    checked += 1

    assert checked > 5_000
    parser_facts = {
        fact.name
        for fact in tc_facts.FACTS
        if fact.carrier is tc_facts.Carrier.AGENTCORE and fact.deriver is Deriver.PARSER
    }
    # Every fact but the kind was definite somewhere and was lost somewhere
    assert lost == parser_facts - {KIND_FACT}


# -- Generated input ---------------------------------------------------------------------

TABLE_LITERALS = sorted(
    {
        literal
        for dialect in Dialect
        for kind in KINDS
        for _, reading in derivation_plan(dialect, kind)
        for literal, _ in reading.values
    }
)
TEXTS = [
    *TABLE_LITERALS,
    "",
    "*",
    "arn:aws:iam::123456789012:role/agent",
    "permit(principal, action, resource);",
    "forbid(principal, action, resource);",
    'permit(principal, action, resource) when { "',
    json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*"}]}),
    json.dumps({"Statement": {"Effect": "Deny", "Principal": {"AWS": ["*"]}, "Condition": {}}}),
    "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d",
    "{{resolve:ssm:/a/b}}",
]
IAM_NAMES = ["Statement", "Effect", "Principal", "NotPrincipal", "AWS", "Condition", "API_TOKEN"]


def step_names(dialect: Dialect, kind: Kind) -> list[str]:
    names = {
        step
        for _, reading in derivation_plan(dialect, kind)
        for step in reading.path.split(".")
        if step != "*"
    }
    return sorted(names | set(IAM_NAMES))


def top_names(dialect: Dialect, kind: Kind) -> list[str]:
    names = {reading.path.split(".")[0] for _, reading in derivation_plan(dialect, kind)}
    return sorted(names) or ["Name"]


kinds_and_dialects = st.tuples(st.sampled_from(KINDS), st.sampled_from(list(Dialect)))

intrinsic_leaves = st.sampled_from(
    [
        {"Ref": "MutantParameter"},
        {"Ref": "Role"},
        {"Ref": "AWS::NoValue"},
        {"Ref": "AWS::AccountId"},
        {"Ref": "NothingOfThatName"},
        {"Fn::GetAtt": ["Role", "Arn"]},
        {"Fn::GetAtt": "Subject.Arn"},
        {"Fn::ImportValue": "an-export"},
        {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${Role}"},
        {"Fn::Transform": {"Name": "MutantMacro"}},
    ]
)
plain_leaves = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-3, 3),
    st.sampled_from(TEXTS),
    st.text(max_size=6),
)


def json_values(names: list[str], leaves: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    keys = st.one_of(st.sampled_from(names), st.text(max_size=4))

    def extend(children: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
        return st.one_of(
            st.lists(children, max_size=3),
            st.dictionaries(keys, children, max_size=4),
            st.tuples(children, children).map(
                lambda pair: {"Fn::If": ["MutantCondition", pair[0], pair[1]]}
            ),
            st.lists(children, max_size=3).map(lambda parts: {"Fn::Join": ["", parts]}),
        )

    return st.recursive(leaves, extend, max_leaves=10)


@st.composite
def templates(draw: st.DrawFn) -> tuple[Kind, dict[str, Any]]:
    kind = draw(st.sampled_from(KINDS))
    names = step_names(Dialect.CLOUDFORMATION, kind)
    values = json_values(names, st.one_of(plain_leaves, intrinsic_leaves))
    properties = draw(
        st.one_of(
            st.dictionaries(st.sampled_from(top_names(Dialect.CLOUDFORMATION, kind)), values),
            values,
        )
    )
    template = {
        "Parameters": {"MutantParameter": {"Type": "String"}},
        "Conditions": {"MutantCondition": {"Fn::Equals": [{"Ref": "MutantParameter"}, "yes"]}},
        "Resources": {
            "Subject": {
                "Type": model.resource_type(kind).cloudformation,
                "Properties": properties,
            },
            "Role": {"Type": "AWS::IAM::Role", "Properties": {}},
        },
    }
    return kind, template


FUZZ = settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow], database=None
)


@FUZZ
@given(templates())
def test_generated_properties_of_a_template_raise_nothing(
    case: tuple[Kind, dict[str, Any]],
) -> None:
    kind, template = case
    before = copy.deepcopy(template)

    parsed = CloudFormationParser(resolve=True).parse(template)

    assert template == before
    found = check_facts(parsed)
    if "Subject" in found:
        assert found["Subject"][KIND_FACT] == kind.value
    else:
        # Properties that are not a mapping make 1.0.0 skip the entry: a stand-in holds it
        assert parsed.resolution is not None
        assert "Subject" in {stand_in.address for stand_in in parsed.resolution.stand_ins}


@st.composite
def plans(draw: st.DrawFn) -> tuple[Kind, dict[str, Any]]:
    kind = draw(st.sampled_from(KINDS))
    names = step_names(Dialect.TERRAFORM, kind)
    values = json_values(names, plain_leaves)
    marks = json_values(names, st.booleans())
    top = st.sampled_from(top_names(Dialect.TERRAFORM, kind))
    type_name = model.resource_type(kind).terraform
    address = f"{type_name}.subject"
    planned = draw(st.one_of(st.dictionaries(top, values), values))
    after_unknown = draw(st.one_of(st.dictionaries(top, marks), marks, st.none()))
    expressions = draw(
        st.dictionaries(
            top,
            st.sampled_from(
                [
                    {"references": ["aws_iam_role.agent.arn", "aws_iam_role.agent"]},
                    {"references": ["var.name"]},
                    {"constant_value": "x"},
                    {},
                ]
            ),
        )
    )
    head = {"address": address, "mode": "managed", "type": type_name, "name": "subject"}
    role = {"address": "aws_iam_role.agent", "mode": "managed", "type": "aws_iam_role"}
    plan: dict[str, Any] = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {**head, "values": planned},
                    {**role, "name": "agent", "values": {"name": "agent"}},
                ]
            }
        },
        "configuration": {
            "root_module": {
                "resources": [
                    {**head, "expressions": expressions},
                    {**role, "name": "agent", "expressions": {}},
                ]
            }
        },
    }
    if after_unknown is not None:
        change = {"actions": ["create"], "after": planned, "after_unknown": after_unknown}
        plan["resource_changes"] = [{**head, "change": change}]
    return kind, plan


@FUZZ
@given(plans())
def test_generated_planned_values_raise_nothing(case: tuple[Kind, dict[str, Any]]) -> None:
    kind, plan = case
    before = copy.deepcopy(plan)

    parsed = TerraformPlanParser(resolve=True).parse(plan)

    assert plan == before
    found = check_facts(parsed)
    assert found[f"{model.resource_type(kind).terraform}.subject"][KIND_FACT] == kind.value


# -- Generated resolved values, and the same values with less in them -----------------------

ADDRESSES = ["Role", "OtherRole", "aws_iam_role.agent", 'aws_iam_role.agent["billing"]']
reads = st.one_of(
    st.builds(NodeAttribute, st.sampled_from(ADDRESSES), st.sampled_from(["", "Arn", "arn"])),
    st.builds(AnyInstance, st.just("aws_iam_role.agent"), st.just(tuple(ADDRESSES[2:]))),
    st.builds(Unfollowed, st.sampled_from(list(UnknownReason)), st.just("local.name")),
)
segments = st.one_of(
    st.builds(Literal, st.sampled_from(TEXTS)),
    st.builds(Literal, st.text(max_size=5)),
    st.builds(NodeAttribute, st.sampled_from(ADDRESSES), st.sampled_from(["", "Arn"])),
    st.builds(PseudoParameter, st.sampled_from(["AWS::AccountId", "AWS::Region"])),
    st.builds(
        Unknown,
        st.sampled_from(list(UnknownReason)),
        st.just(""),
        st.lists(reads, max_size=2).map(tuple),
    ),
)
scalars = st.builds(Scalar, st.lists(segments, max_size=3).map(tuple))
unreadable = st.builds(
    lambda reason: Scalar((Unknown(reason),)),
    st.sampled_from(
        [
            UnknownReason.BUDGET,
            UnknownReason.TOO_DEEP,
            UnknownReason.TRANSFORM,
            UnknownReason.MALFORMED_INPUT,
            UnknownReason.CONDITION,
            UnknownReason.COMPUTED,
            UnknownReason.NO_UNKNOWN_MARKS,
            UnknownReason.HCL_NOT_EVALUATED,
            UnknownReason.TOO_MANY_ALTERNATIVES,
        ]
    ),
)
rests = st.one_of(st.none(), st.none(), unreadable)


def resolved_values(names: list[str]) -> st.SearchStrategy[Value]:
    keys = st.one_of(st.sampled_from(names), st.sampled_from(names), st.text(max_size=3))

    def extend(children: st.SearchStrategy[Value]) -> st.SearchStrategy[Value]:
        maps = st.builds(
            lambda entries, rest: MapValue(tuple(entries.items()), rest),
            st.dictionaries(keys, children, max_size=4),
            rests,
        )
        lists = st.builds(
            lambda items, rest: ListValue(tuple(items), rest),
            st.lists(children, max_size=3),
            rests,
        )
        choices = st.builds(
            lambda options: Choice(tuple(options)),
            st.lists(st.one_of(st.none(), children), min_size=1, max_size=3),
        )
        return st.one_of(maps, maps, lists, choices)

    return st.recursive(scalars, extend, max_leaves=12)


@st.composite
def resolved_properties(draw: st.DrawFn) -> tuple[Kind, Dialect, MapValue]:
    kind, dialect = draw(kinds_and_dialects)
    values = resolved_values(step_names(dialect, kind))
    entries = draw(st.dictionaries(st.sampled_from(top_names(dialect, kind)), values, max_size=6))
    return kind, dialect, MapValue(tuple(entries.items()), draw(rests))


def normalized(kind: Kind, dialect: Dialect, resolved: Any) -> dict[str, Any]:
    names = model.resource_type(kind)
    source = names.cloudformation if dialect is Dialect.CLOUDFORMATION else names.terraform
    properties: dict[str, Any] = {"Name": "subject"}
    found = normalize.normalize(dialect, source, properties, resolved)
    assert properties == {"Name": "subject"}
    assert found.resource_type == names.terraform
    stored = support.facts_in(found.properties)
    check_stored(kind, stored, (kind, dialect))
    return dict(stored)


def weaken(value: Value | None, choices: list[int], hole: Scalar) -> Value | None:
    """A value that says less: a part of it could not be read, or a container is open.

    ``choices`` lead down the tree. Where they end, the part is replaced by ``hole``; a
    container that the last choice does not replace is opened instead.
    """
    if value is None or not choices:
        return hole if value is not None else None
    choice, rest = choices[0], choices[1:]
    if isinstance(value, Scalar):
        return hole
    if isinstance(value, Choice):
        index = choice % len(value.options)
        options = list(value.options)
        options[index] = weaken(options[index], rest, hole)
        return Choice(tuple(options))
    if isinstance(value, ListValue):
        if not value.items or choice % (len(value.items) + 1) == len(value.items):
            return ListValue(value.items, value.rest or hole) if rest else hole
        index = choice % (len(value.items) + 1)
        items = list(value.items)
        weakened = weaken(items[index], rest, hole)
        items[index] = weakened if weakened is not None else hole
        return ListValue(tuple(items), value.rest)
    if not value.entries or choice % (len(value.entries) + 1) == len(value.entries):
        return MapValue(value.entries, value.rest or hole) if rest else hole
    index = choice % (len(value.entries) + 1)
    entries = list(value.entries)
    key, child = entries[index]
    weakened = weaken(child, rest, hole)
    entries[index] = (key, weakened if weakened is not None else hole)
    return MapValue(tuple(entries), value.rest)


# The first counterexample this property found: an endpoint's runtime under a choice of a
# reference and a mapping that may hold anything was unknown, and the reference once the
# mapping was an unknown scalar (test_normalize_choices.py)
FIRST_COUNTEREXAMPLE: Final = (
    Kind.RUNTIME_ENDPOINT,
    Dialect.CLOUDFORMATION,
    MapValue(
        (
            (
                "AgentRuntimeId",
                Choice(
                    (
                        Scalar((NodeAttribute("Role", ""),)),
                        MapValue((), Scalar((Unknown(UnknownReason.BUDGET),))),
                    )
                ),
            ),
        )
    ),
)


@settings(
    max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow], database=None
)
@given(resolved_properties(), st.lists(st.integers(0, 50), min_size=1, max_size=6), unreadable)
@example(
    case=FIRST_COUNTEREXAMPLE,
    choices=[0, 1],
    hole=Scalar((Unknown(UnknownReason.NO_UNKNOWN_MARKS),)),
)
def test_a_resolved_value_that_says_less_never_gains_a_fact(
    case: tuple[Kind, Dialect, MapValue], choices: list[int], hole: Scalar
) -> None:
    kind, dialect, resolved = case
    original = normalized(kind, dialect, resolved)
    # At the top the choices lead into the properties or open them; they are not replaced
    less = weaken(resolved, choices, hole)
    if not isinstance(less, MapValue):
        less = MapValue((), hole)

    weakened = normalized(kind, dialect, less)

    assert_no_fact_gained({"subject": original}, {"subject": weakened}, (kind, dialect, choices))
    # And the hook answers the same question the same way
    assert normalized(kind, dialect, resolved) == original


@FUZZ
@given(st.sampled_from(KINDS), st.sampled_from(list(Dialect)), resolved_values(IAM_NAMES))
def test_anything_for_resolved_values_raises_nothing(
    kind: Kind, dialect: Dialect, resolved: Value
) -> None:
    """Also a value that is no mapping, which no parser hands over."""
    assert normalized(kind, dialect, resolved)[KIND_FACT] == kind.value


def test_the_weakening_used_here_does_weaken() -> None:
    """So that the property above cannot pass by weakening nothing."""
    gateway = MapValue(
        (
            ("AuthorizerType", Scalar((Literal("NONE"),))),
            ("KmsKeyArn", Scalar((NodeAttribute("Key", "Arn"),))),
        )
    )
    hole = Scalar((Unknown(UnknownReason.BUDGET),))
    original = normalized(Kind.GATEWAY, Dialect.CLOUDFORMATION, gateway)

    first = normalized(Kind.GATEWAY, Dialect.CLOUDFORMATION, weaken(gateway, [0, 0], hole))
    second = normalized(Kind.GATEWAY, Dialect.CLOUDFORMATION, weaken(gateway, [1, 0], hole))
    opened = normalized(Kind.GATEWAY, Dialect.CLOUDFORMATION, weaken(gateway, [2, 0], hole))

    assert original["inbound_auth"] == "none" and original["uses_customer_managed_key"] is True
    assert original["policy_engine_mode"] == "none"
    assert first["inbound_auth"] == UNKNOWN and first["uses_customer_managed_key"] is True
    assert second["inbound_auth"] == "none" and second["uses_customer_managed_key"] == UNKNOWN
    assert opened["inbound_auth"] == "none" and opened["policy_engine_mode"] == UNKNOWN


# -- The pass that links resources of one input ----------------------------------------------


class _Resource:
    """Anything a parser could hand to ``link_facts``: an address and properties of any type."""

    def __init__(self, address: Any, properties: Any) -> None:
        self.address = address
        self.properties = properties


_ODD = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.text(max_size=4),
    st.lists(st.text(max_size=2), max_size=2),
    st.dictionaries(st.text(max_size=2), st.text(max_size=2), max_size=2),
)
_KIND_VALUES = st.sampled_from([kind.value for kind in Kind])
# Facts that link_facts reads: a kind, a reference to another resource, an inbound auth
_LINKED_FACTS = st.fixed_dictionaries(
    {},
    optional={
        KIND_FACT: st.one_of(_KIND_VALUES, _ODD),
        "attached_to": st.one_of(st.sampled_from(["A", "B", "E"]), _ODD),
        "runtime": st.one_of(st.sampled_from(["A", "B"]), _ODD),
        "inbound_auth": st.one_of(st.sampled_from(["aws_iam", "none", "custom_jwt"]), _ODD),
        PROBLEM_FACT: st.one_of(st.text(max_size=8), _ODD),
    },
)
_PROPERTIES = st.one_of(
    _ODD,
    st.fixed_dictionaries({TC_KEY: st.one_of(_LINKED_FACTS, _ODD)}),
)
_ADDRESSES = st.one_of(st.sampled_from(["A", "B", "E", "P"]), _ODD)


@FUZZ
@given(st.lists(st.tuples(_ADDRESSES, _PROPERTIES), max_size=6))
def test_link_facts_raises_on_nothing_it_is_given(given_resources: list[tuple[Any, Any]]) -> None:
    resources = [_Resource(address, properties) for address, properties in given_resources]
    before = [copy.deepcopy(resource.properties) for resource in resources]

    gaps = normalize.link_facts(resources)

    assert all(gap.reason.value == "facts_not_derived" for gap in gaps)
    for resource, original in zip(resources, before):
        if not isinstance(resource.address, str):
            # Not linked: an address that is not text names nothing
            assert resource.properties == original
        elif resource.properties != original:
            # Only facts are added, and only to a mapping of facts that was there
            assert isinstance(original, dict) and isinstance(original.get(TC_KEY), dict)
            added = set(support.facts_in(resource.properties)) - set(original[TC_KEY])
            assert added <= {"attached_to_inbound_auth"}
            assert {k: v for k, v in resource.properties.items() if k != TC_KEY} == {
                k: v for k, v in original.items() if k != TC_KEY
            }


def test_a_resource_whose_address_is_not_text_is_not_linked_and_raises_nothing() -> None:
    """Review A, F3: an unhashable address made ``link_facts`` raise TypeError."""
    runtime = {TC_KEY: {KIND_FACT: "runtime", "inbound_auth": "aws_iam"}}
    policy = {TC_KEY: {KIND_FACT: "resource_policy", "attached_to": "A"}}
    listed = _Resource(["A"], copy.deepcopy(runtime))
    mapped = _Resource({"A": 1}, copy.deepcopy(policy))
    good = _Resource("A", copy.deepcopy(runtime))
    attached = _Resource("P", copy.deepcopy(policy))

    assert normalize.link_facts([listed, mapped, good, attached]) == []

    assert listed.properties == runtime and mapped.properties == policy
    assert support.facts_in(attached.properties)["attached_to_inbound_auth"] == "aws_iam"


def test_a_plan_with_an_address_that_is_not_text_does_not_fail_in_the_normalizer() -> None:
    """The plan parser hands the address over as the plan writes it.

    1.0.0 makes the address of the resource from its type and name. The entry does not
    state its address as text, so the resource is unknown as a whole and states no fact
    (amendment A14 b of plans/port-1.0.0.md), as an entry of a template 1.0.0 skips; a
    scan lists it as input that was not analyzed, where the branch before the port
    (2a34042) refused the plan outright.
    """
    plan = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": ["aws_bedrockagentcore_gateway.g"],
                        "mode": "managed",
                        "type": "aws_bedrockagentcore_gateway",
                        "name": "g",
                        "values": {"authorizer_type": "NONE"},
                    }
                ]
            }
        },
    }

    parsed = TerraformPlanParser(resolve=True).parse(plan)

    (gateway,) = parsed.resources
    assert gateway.address == "aws_bedrockagentcore_gateway.g"
    assert gateway.resolution is not None
    unresolved = gateway.resolution.unresolved
    assert unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT
    assert support.facts_in(gateway.properties).get("inbound_auth") != "none"

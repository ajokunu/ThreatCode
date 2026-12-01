"""A snapshot holds what the collector read and nothing else, at every depth (review V4a,
L-1; review V5a, F1; review V5b, 1).

The converter writes the attributes of its table (``convert.ATTRIBUTES``) and, of each
block in them, the members the collector read: each with the value AWS answered, as null
where AWS answered none, or marked unknown. A provider's resource and its blocks have
more, and of those the snapshot holds nothing. So in a snapshot every map, the
resource's properties and each block in them, lists what the converter wrote, names what
it wrote as null as not set (``MapValue.unset``) and was not collected beyond both
(``agentcore_snapshot.open_every_map``). The exceptions are the maps of environment
variables, which hold every name AWS answered, and the lists of a JWT authorizer that the
collector keeps only as set, which are open past their members (``convert.WHOLE_MAPS``,
``convert.AT_LEAST_LISTS``). The three-valued matcher then leaves a condition on what
the converter does not write undecided, for a builtin rule and a custom one alike, while
the same converted plan, read as a plan, reads it as literally not set.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.botocore_support import require_botocore
from threatcode.agentcore.collector import convert as convert_module
from threatcode.agentcore.collector.allowlist import ALLOWLIST, LeafKind, leaf_paths
from threatcode.agentcore.collector.convert import (
    AT_LEAST_LISTS,
    ATTRIBUTES,
    JWT_LISTS,
    convert,
    extent_at,
)
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.cli import cli
from threatcode.engine.rules.loader import Rule
from threatcode.engine.rules.matcher import matches_rule
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import ListValue, MapValue, Occurrence, Unknown, UnknownReason
from threatcode.parsers.agentcore_snapshot import (
    NOT_COUNTED,
    NOT_WRITTEN,
    AgentCoreSnapshotParser,
    not_collected_in,
)
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.terraform_plan import TerraformPlanParser

SNAPSHOTS = sorted(cases.FIXTURES.glob("*/snapshot.json"))
CASE = "lambda_target_modify"
FUNCTION = "aws_lambda_function"
SECRET = "aws_secretsmanager_secret"

# The two custom rules of review V4a: each reads an attribute the converter never writes
# and fires where it is not set
NO_TRACING = Rule(
    "CUSTOM_LAMBDA_NO_TRACING", "t", "d", "repudiation", "low", FUNCTION,
    {"tracing_config": {"not_exists": True}},
)  # fmt: skip
NO_RECOVERY = Rule(
    "CUSTOM_SECRET_NO_RECOVERY", "t", "d", "repudiation", "low", SECRET,
    {"recovery_window_in_days": {"not_exists": True}},
)  # fmt: skip
RULES_FILE = {
    "rules": [
        {
            "id": rule.id,
            "title": rule.title,
            "description": rule.description,
            "stride_category": rule.stride_category,
            "severity": rule.severity,
            "resource_type": rule.resource_type,
            "condition": rule.condition,
            "mitigation": "x",
        }
        for rule in (NO_TRACING, NO_RECOVERY)
    ]
}


def _snapshot(case: str) -> ParsedOutput:
    return AgentCoreSnapshotParser().parse(cases.path_of(case).read_text(encoding="utf-8"))


def _as_plan(case: str) -> ParsedOutput:
    """The plan the converter writes of a snapshot, read as a plan and nothing more."""
    raw = cases.path_of(case).read_bytes()
    return TerraformPlanParser().parse(convert(load_snapshot(raw)).plan)


def _fired(rule: Rule, parsed: ParsedOutput) -> set[str]:
    graph = InfraGraph.from_parsed(parsed)
    return {address for address, node in graph.nodes.items() if matches_rule(rule, node)}


def _addresses(parsed: ParsedOutput, kind: str) -> set[str]:
    return {resource.address for resource in parsed.resources if resource.resource_type == kind}


# -- What every resource of a snapshot holds, at every depth -----------------------------------

# Variants of the fixtures whose answers hold what no fixture holds: a custom JWT authorizer
# with every list it has, an OAuth provider, a Smithy model and a runtime of code (the
# answers of review V5a, F1 and review V5b, 1)
GATEWAY = "aws_bedrockagentcore_gateway"
TARGET = "aws_bedrockagentcore_gateway_target"
RUNTIME = "aws_bedrockagentcore_agent_runtime"


def _edited(case: str, edit: Any) -> bytes:
    data = json.loads(cases.path_of(case).read_bytes())
    for call in data["calls"]:
        pages = call["result"].get("pages", [])
        edit(call["operation"], pages[0]["data"] if pages else None)
    return json.dumps(data).encode()


def _jwt_and_oauth(operation: str, data: Any) -> None:
    if operation == "ListGateways":
        data["items"][0]["authorizerType"] = "CUSTOM_JWT"
    elif operation == "GetGateway":
        data["authorizerType"] = "CUSTOM_JWT"
        data["authorizerConfiguration"] = {
            "customJWTAuthorizer": {
                "allowedAudience": True,
                "allowedClients": True,
                # No scopes: the list AWS answered none of is known empty
                "customClaims": True,
                "allowedWorkloadConfiguration": True,
            }
        }
    elif operation == "GetGatewayTarget":
        data["targetConfiguration"] = {"mcp": {"smithyModel": True}}
        data["credentialProviderConfigurations"] = [{"credentialProviderType": "OAUTH"}]


def _code_runtime(operation: str, data: Any) -> None:
    if operation == "GetAgentRuntime":
        data["agentRuntimeArtifact"] = {"codeConfiguration": True}


VARIANTS: dict[str, bytes] = {
    "jwt_gateway": _edited("anonymous_gateway", _jwt_and_oauth),
    "code_runtime": _edited("deployed_stack", _code_runtime),
}
INPUTS: dict[str, bytes] = {
    **{path.parent.name: path.read_bytes() for path in SNAPSHOTS},
    **VARIANTS,
}


def _parse(raw: bytes) -> ParsedOutput:
    return AgentCoreSnapshotParser().parse(raw.decode("utf-8"))


def _written(raw: bytes) -> dict[str, tuple[Any, Any]]:
    """What the converter wrote of each resource: its values and their unknown marks."""
    plan = convert(load_snapshot(raw)).plan
    changes: list[dict[str, Any]] = plan["resource_changes"]  # type: ignore[assignment]
    return {
        change["address"]: (change["change"]["after"], change["change"]["after_unknown"])
        for change in changes
    }


def _is_rest(value: Any, address: str, path: tuple[Any, ...], detail: str) -> bool:
    (part,) = value.segments
    return (
        isinstance(part, Unknown)
        and (part.reason, part.detail) == (UnknownReason.NOT_COLLECTED, detail)
        and part.occurrence == Occurrence(address, -1, tuple(str(step) for step in path))
    )


def _containers(raw: bytes) -> Iterator[tuple[ParsedResource, tuple[Any, ...], Any, Any, Any]]:
    """Every map and list of every resource of a snapshot, at every depth: its path, the
    resolved value, and what the converter wrote there with the marks of it."""
    written = _written(raw)
    for resource in _parse(raw).resources:
        after, marks = written[resource.address]
        stack: list[tuple[tuple[Any, ...], Any, Any, Any]] = [
            ((), resource.resolution.resolved, after, marks)
        ]
        while stack:
            path, value, plain, marked = stack.pop()
            if isinstance(value, MapValue):
                yield resource, path, value, plain, marked
                for key, item in value.entries:
                    below = marked.get(key, False) if isinstance(marked, dict) else False
                    stack.append(((*path, key), item, plain.get(key), below))
            elif isinstance(value, ListValue):
                yield resource, path, value, plain, marked
                for index, item in enumerate(value.items):
                    below = marked[index] if isinstance(marked, list) else False
                    stack.append(((*path, index), item, plain[index], below))


@pytest.mark.parametrize("case", sorted(INPUTS))
def test_every_container_holds_what_was_written_and_its_rest_was_not_collected(
    case: str,
) -> None:
    """Every map, at every depth, lists what the converter wrote, names what it wrote as
    null as not set, and is open beyond both, except a map of every key AWS answered;
    every list holds what was written and is closed, except one of which only its having
    members was kept, which is open past them (review V5a, F1; review V5b, 1)."""
    seen = 0
    for resource, path, value, plain, marked in _containers(INPUTS[case]):
        seen += 1
        where = (resource.address, path)
        extent = extent_at(resource.resource_type, path)
        never = resource.resolution.attribute((*path, "attribute_no_snapshot_holds"))
        if isinstance(value, MapValue):
            flags = marked if isinstance(marked, dict) else {}
            stated = {key for key, item in plain.items() if item is not None}
            unknown = {key for key, flag in flags.items() if flag is True}
            assert set(value.keys()) == stated | unknown, where
            assert value.unset == {key for key, item in plain.items() if item is None}, where
            for key in value.unset:
                assert resource.resolution.attribute((*path, key)) is None, (where, key)
            if extent == "whole":
                assert value.rest is None and not value.unset and never is None, where
            else:
                assert value.rest is not None, where
                assert _is_rest(value.rest, resource.address, path, NOT_WRITTEN), where
                assert never is not None
                beyond = (*path, "attribute_no_snapshot_holds")
                assert _is_rest(never, resource.address, beyond, NOT_WRITTEN), where
            if not path:
                # The resource's own attributes: each of its table is written or null
                assert set(value.keys()) | value.unset == ATTRIBUTES[resource.resource_type]
        else:
            assert isinstance(value, ListValue) and len(value.items) == len(plain), where
            past = resource.resolution.attribute((*path, len(value.items)))
            if extent == "at_least" and value.items:
                assert value.rest is not None, where
                assert _is_rest(value.rest, resource.address, path, NOT_COUNTED), where
                assert past is not None
                assert _is_rest(past, resource.address, (*path, len(value.items)), NOT_COUNTED)
            else:
                assert value.rest is None and past is None, where
    assert seen


def test_the_cases_hold_every_kind_of_container() -> None:
    """Without them the test above would hold of a converter that writes none of them."""
    kinds: set[tuple[str, ...]] = set()
    for raw in INPUTS.values():
        for resource, path, value, _, _ in _containers(raw):
            extent = extent_at(resource.resource_type, path)
            if isinstance(value, MapValue):
                kinds.add(("map", "top" if not path else "block", extent))
                if path and value.unset:
                    kinds.add(("map", "block", "a key known not set"))
            else:
                kinds.add(("list", extent, "members" if value.items else "none"))
    assert kinds >= {
        ("map", "top", "read"),
        ("map", "block", "read"),
        ("map", "block", "whole"),
        ("map", "block", "a key known not set"),
        ("list", "read", "members"),
        ("list", "read", "none"),
        ("list", "at_least", "members"),
        ("list", "at_least", "none"),
    }


def test_the_lists_kept_only_as_set_are_those_of_botocore_s_model() -> None:
    """``convert.JWT_LISTS`` is every kept field that only says whether it is set and that
    botocore's model types as a list: the lists whose length the snapshot does not hold."""
    require_botocore()
    from tests.test_collector.botocore_support import service_model
    from tests.test_collector.test_allowlist import walk

    found: set[tuple[str, str]] = set()
    for spec in ALLOWLIST.values():
        output = service_model(spec.service).operation_model(spec.operation).output_shape
        for path, leaf in leaf_paths(spec.tree):
            if leaf.kind is LeafKind.PRESENCE and walk(output, path)[-1][1].type_name == "list":
                found.add((spec.operation, path))
    jwt = "authorizerConfiguration.customJWTAuthorizer."
    expected = {
        (operation, f"{prefix}{jwt}{member}")
        for operation, prefix in (
            ("GetAgentRuntime", ""),
            ("GetGateway", ""),
            ("GetHarness", "harness."),
        )
        for member in JWT_LISTS
    }
    assert found == expected


def _plain(found: object) -> object:
    return dict(found) if isinstance(found, dict) else found


@pytest.mark.parametrize(
    ("name", "replacement"),
    [
        ("environment_map", lambda real: lambda *a: _plain(real(*a))),
        ("_present", lambda real: lambda: [convert_module.UNKNOWN]),
        ("_present", lambda real: lambda: convert_module.Whole()),
    ],
    ids=["plain-environment-map", "plain-at-least-list", "whole-map-as-list"],
)
def test_a_plan_whose_containers_say_other_than_they_hold_is_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, replacement: Any
) -> None:
    """``_Converter.plan`` refuses to write what the snapshot parser would read otherwise
    than it holds: a map of every key AWS answered written as a plain map, a list kept as
    "set" written as a plain list, a whole map off its place."""
    raw = {"environment_map": cases.path_of("deployed_stack"), "_present": None}[name]
    data = raw.read_bytes() if raw is not None else VARIANTS["jwt_gateway"]
    convert(load_snapshot(data))
    monkeypatch.setattr(convert_module, name, replacement(getattr(convert_module, name)))
    with pytest.raises(AssertionError, match="is written as it is not"):
        convert(load_snapshot(data))


def test_a_whole_or_at_least_container_stands_only_where_its_table_says() -> None:
    assert extent_at(RUNTIME, ("environment_variables",)) == "whole"
    assert extent_at("aws_lambda_function", ("environment", 0, "variables")) == "whole"
    assert extent_at("aws_lambda_function", ("environment", 0)) == "read"
    assert extent_at(GATEWAY, (*_JWT_PATH, "allowed_audience")) == "at_least"
    assert extent_at(GATEWAY, (*_JWT_PATH, "allowed_workload_configuration")) == "read"
    assert extent_at(TARGET, (*_JWT_PATH, "allowed_audience")) == "read"
    assert set(AT_LEAST_LISTS) == {RUNTIME, GATEWAY, "aws_bedrockagentcore_harness"}


_JWT_PATH = ("authorizer_configuration", 0, "custom_jwt_authorizer", 0)
_JWT_BLOCK = "authorizer_configuration.0.custom_jwt_authorizer.0"
_OAUTH = "credential_provider_configuration.0.oauth.0"

# The rules of reviews V5a (F1) and V5b (1), each on a key inside a block that the
# converter writes in part, and that no snapshot holds: silent on the snapshot, and each
# fires on the converted plan read as a plan, where the key is literally not set
NESTED_RULES = [
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.private_endpoint": {"not_exists": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.private_endpoint": {"is_empty": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.private_endpoint_overrides": {"not_exists": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.allowed_audience.1": {"not_exists": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.custom_claim.1": {"not_exists": True}}),
    (
        "jwt_gateway",
        GATEWAY,
        {f"{_JWT_BLOCK}.custom_claim.0.inbound_token_claim_name": {"not_exists": True}},
    ),
    ("jwt_gateway", TARGET, {f"{_OAUTH}.scopes": {"not_exists": True}}),
    ("jwt_gateway", TARGET, {"not": {f"{_OAUTH}.provider_arn": {"exists": True}}}),
    (
        "jwt_gateway",
        TARGET,
        {"target_configuration.0.mcp.0.smithy_model.0.s3": {"not_exists": True}},
    ),
    (
        "code_runtime",
        RUNTIME,
        {"agent_runtime_artifact.0.code_configuration.0.runtime": {"not_exists": True}},
    ),
    (
        "harness_engine_browser",
        "aws_bedrockagentcore_harness",
        {
            "environment.0.agentcore_runtime_environment.0.network_configuration.0."
            "network_mode_config": {"not_exists": True}
        },
    ),
]

# What the snapshot holds inside a block decides a rule as on a plan: a list AWS
# answered holds, a list it answered none of, a block the type of a provider rules out,
# and a key AWS answered as none
HELD_RULES = [
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.allowed_audience": {"exists": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.allowed_scopes": {"is_empty": True}}),
    ("jwt_gateway", GATEWAY, {f"{_JWT_BLOCK}.allowed_scopes.0": {"not_exists": True}}),
    ("jwt_gateway", TARGET, {"credential_provider_configuration.0.api_key": {"is_empty": True}}),
    ("jwt_gateway", TARGET, {"credential_provider_configuration.1": {"not_exists": True}}),
    (
        "lambda_target_modify",
        TARGET,
        {"credential_provider_configuration.0.gateway_iam_role.0.service": {"not_exists": True}},
    ),
    ("deployed_stack", RUNTIME, {"environment_variables.NO_SUCH_VARIABLE": {"not_exists": True}}),
]


def _rule(kind: str, condition: dict[str, Any]) -> Rule:
    return Rule("CUSTOM_NESTED", "t", "d", "spoofing", "low", kind, condition)


def _plan_of(raw: bytes) -> ParsedOutput:
    return TerraformPlanParser().parse(convert(load_snapshot(raw)).plan)


def _fired_on(rule: Rule, parsed: ParsedOutput) -> set[str]:
    """The resources of the rule's type itself on which it fires: a rule's type matches
    as a prefix, and a gateway's names a gateway target's as well."""
    return _fired(rule, parsed) & _addresses(parsed, rule.resource_type)


@pytest.mark.parametrize(("case", "kind", "condition"), NESTED_RULES)
def test_a_rule_on_a_key_a_block_does_not_hold_is_silent_on_a_snapshot(
    case: str, kind: str, condition: dict[str, Any]
) -> None:
    rule = _rule(kind, condition)
    snapshot = _parse(INPUTS[case])
    assert _addresses(snapshot, kind)
    assert _fired_on(rule, snapshot) == set()
    # Read as a plan, the key is not set, and the rule fires on every resource of the kind
    plan = _plan_of(INPUTS[case])
    assert _fired_on(rule, plan) == _addresses(plan, kind) != set()


@pytest.mark.parametrize(("case", "kind", "condition"), HELD_RULES)
def test_what_a_block_holds_decides_a_rule_on_a_snapshot_as_on_a_plan(
    case: str, kind: str, condition: dict[str, Any]
) -> None:
    rule = _rule(kind, condition)
    snapshot = _parse(INPUTS[case])
    plan = _plan_of(INPUTS[case])
    assert _fired_on(rule, snapshot) == _fired_on(rule, plan) != set()


def test_the_cases_hold_keys_written_as_null() -> None:
    # Without them the test above would hold of a converter that writes no null
    nulls = {
        (resource.resource_type, key)
        for snapshot in SNAPSHOTS
        for resource in AgentCoreSnapshotParser()
        .parse(snapshot.read_text(encoding="utf-8"))
        .resources
        for key in (
            resource.resolution.resolved.unset if resource.resolution.resolved is not None else ()
        )
    }
    assert {(SECRET, "kms_key_id"), (SECRET, "policy")} <= nulls
    assert ("aws_iam_role", "permissions_boundary") in nulls


# -- A custom rule on an attribute the converter never writes ---------------------------------


@pytest.mark.parametrize("rule", [NO_TRACING, NO_RECOVERY], ids=lambda rule: rule.id)
def test_a_custom_rule_on_an_attribute_never_written_is_silent_on_a_snapshot(rule: Rule) -> None:
    snapshot = _snapshot(CASE)
    assert _addresses(snapshot, rule.resource_type)
    assert _fired(rule, snapshot) == set()


@pytest.mark.parametrize("rule", [NO_TRACING, NO_RECOVERY], ids=lambda rule: rule.id)
def test_the_same_rule_fires_on_a_plan_where_the_attribute_is_not_set(rule: Rule) -> None:
    plan = _as_plan(CASE)
    assert _fired(rule, plan) == _addresses(plan, rule.resource_type) != set()


@pytest.mark.parametrize(
    "check", [{"exists": True}, {"not_exists": True}, {"exists": False}, {"not_exists": False}]
)
def test_exists_and_not_exists_on_an_attribute_never_written_are_silent(
    check: dict[str, Any],
) -> None:
    rule = Rule("CUSTOM", "t", "d", "repudiation", "low", FUNCTION, {"tracing_config": check})
    negated = Rule("CUSTOM", "t", "d", "repudiation", "low", FUNCTION, {"not": rule.condition})
    snapshot = _snapshot(CASE)
    assert _fired(rule, snapshot) == _fired(negated, snapshot) == set()
    # As a plan, one of the two holds on every function
    plan = _as_plan(CASE)
    assert _fired(rule, plan) | _fired(negated, plan) == _addresses(plan, FUNCTION)


# -- A key written as null is known not set ----------------------------------------------------


@pytest.mark.parametrize("attribute", ["kms_key_id", "policy"])
def test_an_attribute_written_as_null_is_known_not_set(attribute: str) -> None:
    snapshot = _snapshot(CASE)
    graph = InfraGraph.from_parsed(snapshot)
    (address,) = _addresses(snapshot, SECRET)
    node = graph.nodes[address]
    # Known not set, in a resource that holds values not collected elsewhere (the
    # branch's ``InfraNode.holds_not_collected``, which 1.0.0's matcher replaces)
    assert node.resolution.attribute(attribute) is None
    assert not_collected_in(node.resolution.resolved)
    fires = Rule(
        "CUSTOM", "t", "d", "repudiation", "low", SECRET, {attribute: {"not_exists": True}}
    )
    assert _fired(fires, snapshot) == {address}


def _scan(*arguments: str) -> Any:
    return CliRunner().invoke(cli, ["scan", *arguments, "--no-llm", "--format", "json"])


def test_a_scan_of_the_snapshot_reports_the_null_keys_and_no_custom_finding(
    tmp_path: Path,
) -> None:
    rules = tmp_path / "custom.yml"
    rules.write_text(json.dumps(RULES_FILE), encoding="utf-8")
    result = _scan(str(cases.path_of(CASE)), "--rules", str(rules))
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    found = {(threat["rule_id"], threat["resource_address"]) for threat in report["threats"]}
    (secret,) = _addresses(_snapshot(CASE), SECRET)
    # The key kms_key_id written as null decides SM_NO_KMS_KEY. At 2a34042 the null policy
    # also gave SM_NO_RESOURCE_POLICY, a rule ThreatCode 1.0.0 deprecated (its CHANGELOG);
    # test_an_attribute_written_as_null_is_known_not_set[policy] keeps that key known not set
    assert ("SM_NO_KMS_KEY", secret) in found
    assert not any(rule_id.startswith("CUSTOM_") for rule_id, _ in found)
    # No role became one that could not be evaluated: what IAM holds of each was read
    assert not [entry for entry in report["not_evaluable"] if entry["kind"] == "role"]


def test_a_scan_of_the_converted_plan_reports_the_custom_findings(tmp_path: Path) -> None:
    rules = tmp_path / "custom.yml"
    rules.write_text(json.dumps(RULES_FILE), encoding="utf-8")
    plan = tmp_path / "plan.json"
    raw = cases.path_of(CASE).read_bytes()
    plan.write_text(json.dumps(convert(load_snapshot(raw)).plan), encoding="utf-8")
    result = _scan(str(plan), "--rules", str(rules))
    report = json.loads(result.stdout)
    fired = {threat["rule_id"] for threat in report["threats"]}
    assert {NO_TRACING.id, NO_RECOVERY.id} <= fired, result.output


def test_relabelling_an_opened_resource_keeps_the_keys_known_not_set() -> None:
    """The snapshot parser relabels before it opens; relabelling a resource that is open
    already keeps what it knows all the same, so that the order of the steps is no
    condition of it."""
    from threatcode.agentcore.collector.convert import NotCollectedValue
    from threatcode.parsers.agentcore_snapshot import mark_not_collected, no_plan_reasons

    parsed = _snapshot(CASE)
    (resource,) = [r for r in parsed.resources if r.resource_type == SECRET]
    before = resource.resolution.resolved
    assert before is not None and before.unset
    no_plan_reasons(parsed)
    (listed, *_) = before.keys()
    value = NotCollectedValue(resource.address, (listed,), "the value", "a test")
    mark_not_collected(parsed, [value])
    mark_not_collected(parsed, [NotCollectedValue(resource.address, (), "all", "a test")])
    after = resource.resolution.resolved
    assert after is not None and after is not before
    assert after.unset == before.unset and after.rest is not None


def test_why_a_withheld_name_is_not_known_is_the_reason_of_that_name(tmp_path: Path) -> None:
    """The name is read as the dialect of the graph spells it
    (``access_adapters.name_values_of``): on a snapshot, open beyond what the converter
    wrote, the template's spelling (``Name``) reads as not written, and the sentence
    that says why the withheld name is not known says it of the name that was withheld."""
    from tests.test_agentcore import test_access_own_references as own
    from tests.test_agentcore.test_access_own_undetermined import BILLING, SUPPORT_MEMORY

    data = own._shared_wildcard_role("billing_memory")
    (call,) = (
        call
        for call in data["calls"]
        if call["operation"] == "GetMemory"
        and call["parameters"]["memoryId"] == "support_memory-GhIjKl5678"
    )
    (page,) = call["result"]["pages"]
    del page["data"]["memory"]["name"]
    page["withheld"] = ["memory.name"]
    report = own._snapshot_scan(tmp_path, data)
    (sentence,) = {
        row["own_undetermined"] for row in own._snapshot_rows(report, BILLING, SUPPORT_MEMORY)
    }
    assert "could have that text as its name, which is not known" in sentence
    assert NOT_WRITTEN not in sentence

"""The AgentCore rules in ``builtin/aws/bedrock_agentcore.yml``.

Every node here is built by hand: a resource whose properties carry ``_tc`` facts,
turned into a graph node the way a parser's output is. For every rule the tests
show that it fires on the definite value, and does not fire on the opposite
value, on unknown, without the fact, or on a sibling kind. A rule names the exact
Terraform types of its kinds; an unknown fact is stored as ``values.Unknown``.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.agentcore import facts, model, normalize, snapshots, tc_facts, validators
from threatcode.agentcore.model import Kind
from threatcode.agentcore.tc_facts import FactType
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.mitre import TACTIC_DB, TECHNIQUE_DB
from threatcode.engine.rules.loader import (
    BUILTIN_RULES_DIR,
    MAX_RULE_FILE_SIZE,
    MAX_RULES_PER_FILE,
    Rule,
    load_all_rules,
    load_rules_from_file,
)
from threatcode.engine.rules.matcher import matches_rule
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import InfraNode
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.values import Unknown, is_unknown

RULE_FILE = BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml"
AGENTCORE_TYPE = model.TERRAFORM_PREFIX
ROLE_TYPE = "aws_iam_role"
UNKNOWN = model.UNKNOWN
"""How the table and the typed model spell unknown; under ``_tc`` it is ``_unknown``."""

# Every rule and its severity. Design section 6 of the plan lists them by subject.
EXPECTED: dict[str, str] = {
    # gateway
    "AGENTCORE_GATEWAY_NO_AUTH": "high",
    "AGENTCORE_GATEWAY_AUTHENTICATE_ONLY": "medium",
    "AGENTCORE_GATEWAY_NO_POLICY_ENGINE": "low",
    "AGENTCORE_GATEWAY_POLICY_ENGINE_LOG_ONLY": "medium",
    "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS": "low",
    "AGENTCORE_JWT_ISSUER_ONLY": "medium",
    "AGENTCORE_GATEWAY_NO_CMK": "low",
    # gateway targets
    "AGENTCORE_TARGET_REMOTE_MCP_SERVER": "low",
    "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS": "low",
    "AGENTCORE_TARGET_STATIC_API_KEY": "low",
    # runtime and harness
    "AGENTCORE_RUNTIME_PUBLIC_NETWORK": "info",  # a hardening recommendation
    "AGENTCORE_RUNTIME_SECRET_IN_ENV": "high",
    "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL": "high",
    # code interpreter and browser
    "AGENTCORE_CODE_INTERPRETER_PUBLIC_NETWORK": "medium",
    "AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE": "medium",
    "AGENTCORE_BROWSER_PUBLIC_NETWORK": "low",
    "AGENTCORE_BROWSER_EXECUTION_ROLE": "medium",
    # memory
    "AGENTCORE_MEMORY_NO_CMK": "low",
    # policy
    "AGENTCORE_POLICY_LOG_ONLY": "low",
    "AGENTCORE_POLICY_VALIDATION_IGNORED": "low",
    "AGENTCORE_POLICY_PERMITS_EVERYTHING": "medium",
    # execution roles
    "AGENTCORE_ROLE_SERVICE_WILDCARD": "high",
    "AGENTCORE_ROLE_USER_ID_TOKEN": "medium",
    "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION": "medium",
    "AGENTCORE_ROLE_FULL_ACCESS_POLICY": "high",
    "AGENTCORE_ROLE_SHARED": "medium",
}

# What each rule is meant to fire on, written here and not read from the rule file: the
# kinds, and the one value of each fact, or the values when a rule takes several (a
# tuple). A rule file whose polarity or kind drifts fails.
INTENT: dict[str, tuple[tuple[str, ...], dict[str, Any]]] = {
    "AGENTCORE_GATEWAY_NO_AUTH": (("gateway",), {"inbound_auth": "none"}),
    "AGENTCORE_GATEWAY_AUTHENTICATE_ONLY": (("gateway",), {"inbound_auth": "authenticate_only"}),
    "AGENTCORE_GATEWAY_NO_POLICY_ENGINE": (("gateway",), {"policy_engine_mode": "none"}),
    "AGENTCORE_GATEWAY_POLICY_ENGINE_LOG_ONLY": (
        ("gateway",),
        {"policy_engine_mode": "log_only"},
    ),
    "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS": (("gateway",), {"debug_exceptions": True}),
    "AGENTCORE_JWT_ISSUER_ONLY": (("gateway", "runtime", "harness"), {"jwt_issuer_only": True}),
    "AGENTCORE_GATEWAY_NO_CMK": (("gateway",), {"uses_customer_managed_key": False}),
    "AGENTCORE_TARGET_REMOTE_MCP_SERVER": (("gateway_target",), {"target_kind": "mcp_server"}),
    "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS": (
        ("gateway_target",),
        {
            "credential_provider_type": "gateway_iam_role",
            # the target types that can be called with the caller's own identity; a
            # Lambda function, which takes no other credential, is not among them
            "target_kind": ("http_agentcore_runtime", "mcp_open_api_schema", "mcp_server"),
        },
    ),
    "AGENTCORE_TARGET_STATIC_API_KEY": (
        ("gateway_target",),
        {"credential_provider_type": "api_key"},
    ),
    "AGENTCORE_RUNTIME_PUBLIC_NETWORK": (("runtime", "harness"), {"network_mode": "public"}),
    "AGENTCORE_RUNTIME_SECRET_IN_ENV": (("runtime", "harness"), {"has_literal_secret_env": True}),
    "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL": (
        ("resource_policy",),
        {"allows_any_principal": True, "attached_to_inbound_auth": "aws_iam"},
    ),
    "AGENTCORE_CODE_INTERPRETER_PUBLIC_NETWORK": (
        ("code_interpreter",),
        {"network_mode": "public"},
    ),
    "AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE": (
        ("code_interpreter",),
        {"has_execution_role": True},
    ),
    "AGENTCORE_BROWSER_PUBLIC_NETWORK": (("browser",), {"network_mode": "public"}),
    "AGENTCORE_BROWSER_EXECUTION_ROLE": (("browser",), {"has_execution_role": True}),
    "AGENTCORE_MEMORY_NO_CMK": (("memory",), {"uses_customer_managed_key": False}),
    "AGENTCORE_POLICY_LOG_ONLY": (("policy",), {"enforcement_mode": "log_only"}),
    "AGENTCORE_POLICY_VALIDATION_IGNORED": (("policy",), {"ignores_validation_findings": True}),
    "AGENTCORE_POLICY_PERMITS_EVERYTHING": (("policy",), {"permits_everything": True}),
    # execution roles: no kind, and every one gated on is_agentcore_execution_role
    "AGENTCORE_ROLE_SERVICE_WILDCARD": ((), {"grants_all_agentcore_actions": True}),
    "AGENTCORE_ROLE_USER_ID_TOKEN": ((), {"allows_user_id_token": True}),
    "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION": ((), {"trust_has_source_condition": False}),
    "AGENTCORE_ROLE_FULL_ACCESS_POLICY": ((), {"attaches_full_access_policy": True}),
    "AGENTCORE_ROLE_SHARED": ((), {"shared_by_agentcore_resources": True}),
}

RULES: list[Rule] = load_rules_from_file(RULE_FILE)
BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}
ROLE_FACT_NAMES = [item.name for item in tc_facts.role_facts()]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _unknown(name: str) -> Unknown:
    """An unknown fact as the normalizer stores it under ``_tc``."""
    return Unknown(f"_tc.{name}")


def _wanted(rule: Rule) -> dict[str, tuple[Any, ...]]:
    """The fact values a rule's condition asks for, by fact name."""
    wanted: dict[str, tuple[Any, ...]] = {}
    for key, check in rule.condition.items():
        assert key.startswith("_tc."), (rule.id, key)
        assert isinstance(check, dict) and len(check) == 1, (rule.id, key)
        ((operator, value),) = check.items()
        assert operator in ("equals", "matches_any"), (rule.id, key, operator)
        wanted[key.removeprefix("_tc.")] = tuple(value) if operator == "matches_any" else (value,)
    return wanted


def _is_role_rule(rule: Rule) -> bool:
    return rule.resource_type == ROLE_TYPE


def _kinds(rule: Rule) -> tuple[Kind, ...]:
    """The kinds whose exact Terraform types a rule names; none for a rule on a role."""
    if _is_role_rule(rule):
        return ()
    kinds = tuple(model.kind_of_terraform_type(type_name) for type_name in rule.resource_types)
    assert all(kind is not None for kind in kinds), (rule.id, rule.resource_types)
    return tuple(kind for kind in kinds if kind is not None)


def _stored(value: str) -> bool | str:
    """A value as the table writes it, as it is stored under ``_tc``."""
    return {"true": True, "false": False}.get(value, value)


def _definite_values(fact_name: str) -> list[bool | str]:
    return [_stored(value) for value in tc_facts.fact(fact_name).definite_values]


def _generic_cloudformation_spelling(kind: Kind) -> str:
    """What the generic CloudFormation-to-Terraform name conversion makes of the type."""
    name = model.resource_type(kind).cloudformation.rsplit("::", 1)[-1]
    step = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return AGENTCORE_TYPE + re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step).lower()


def _node_types(kind: Kind) -> list[str]:
    """The type a node of the kind has: the Terraform type, in every dialect.

    A CloudFormation ``AWS::BedrockAgentCore::*`` resource gets the Terraform type of its
    kind from the parser's type table, never the generic conversion of its name.
    """
    if kind is Kind.OTHER:
        return ["aws_bedrockagentcore_payment_manager"]
    return [model.resource_type(kind).terraform]


def _base_facts(kind: Kind | None) -> dict[str, Any]:
    """Every fact of a kind (None: an IAM role), all unknown, as they are stored."""
    if kind is None:
        table: dict[str, Any] = dict.fromkeys(ROLE_FACT_NAMES, UNKNOWN)
    else:
        resource = model.resource_from_facts({"kind": kind.value})
        assert resource is not None
        table = dict(resource.to_facts())
    stored: dict[str, Any] = normalize.with_facts({}, table)[model.RESERVED_KEY]
    return stored


def _node(resource_type: str, properties: dict[str, Any]) -> InfraNode:
    """A graph node that carries ``properties``, a ``_tc`` among them as its derived facts.

    The node is made the way a parser's resource becomes one. Facts are never read from
    what a parser hands over: the graph's role pass owns those of an IAM node, drops a
    reserved key it finds there and writes what it derives. A test here is about what a
    rule does with given facts, whoever derived them, so properties that state facts are
    put on the finished node as they are. Properties without facts keep what the passes
    wrote.
    """
    resource = ParsedResource(
        resource_type=resource_type,
        address=f"{resource_type}.subject",
        name="subject",
        provider="aws",
        properties=properties,
    )
    graph = InfraGraph.from_parsed(ParsedOutput(resources=[resource], format_type="test"))
    node = graph.nodes[resource.address]
    if "_tc" in properties:
        node.properties = properties
    return node


def _fired(resource_type: str, properties: dict[str, Any]) -> set[str]:
    """The ids of the AgentCore rules that fire on a node."""
    node = _node(resource_type, properties)
    return {rule.id for rule in RULES if matches_rule(rule, node)}


def _firing_cases(rule: Rule) -> Iterator[tuple[str, dict[str, Any]]]:
    """Node type and ``_tc`` facts of every minimal node the rule must fire on."""
    wanted = _wanted(rule)
    if _is_role_rule(rule):
        facts_ = _base_facts(None)
        facts_.update({name: values[0] for name, values in wanted.items()})
        yield ROLE_TYPE, facts_
        return
    for kind in _kinds(rule):
        facts_ = _base_facts(kind)
        facts_.update({name: values[0] for name, values in wanted.items()})
        for resource_type in _node_types(kind):
            yield resource_type, facts_


RULE_IDS = sorted(EXPECTED)


# ---------------------------------------------------------------------------
# The rule file
# ---------------------------------------------------------------------------


class TestRuleFile:
    def test_the_rules_and_their_severities(self) -> None:
        assert {rule.id: rule.severity for rule in RULES} == EXPECTED
        assert len(RULES) == 26

    def test_the_engine_loads_them_with_the_other_builtin_rules(self) -> None:
        loaded = {rule.id: rule for rule in load_all_rules()}
        assert set(EXPECTED) <= set(loaded)
        assert len(loaded) > len(EXPECTED)
        for rule_id in EXPECTED:
            assert loaded[rule_id].source_group == "aws__bedrock_agentcore", rule_id

    def test_the_file_is_within_the_loader_limits(self) -> None:
        assert len(RULES) <= MAX_RULES_PER_FILE
        assert RULE_FILE.stat().st_size < MAX_RULE_FILE_SIZE

    def test_loading_the_file_warns_about_nothing(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="threatcode"):
            load_rules_from_file(RULE_FILE)
        assert caplog.records == []

    def test_every_rule_cites_verified_facts(self) -> None:
        assert validators.check_rule_file(RULE_FILE) == []
        assert validators.check_builtin_rules() == []
        for rule in RULES:
            assert validators.is_agentcore_rule(rule), rule.id
            cited = rule.metadata["facts"]
            assert isinstance(cited, list) and cited, rule.id
            assert len(set(cited)) == len(cited), rule.id
            for fact_id in cited:
                assert facts.is_verified(fact_id), (rule.id, fact_id)
            assert "facts_either" not in rule.metadata, rule.id

    def test_no_rule_rests_on_the_sandbox_dns_channel(self) -> None:
        """AWS remediated it on 2026-04-15; the two facts are superseded."""
        for rule in RULES:
            text = f"{rule.title} {rule.description} {rule.mitigation}"
            assert "DNS" not in text, rule.id
            assert not {"research.unit42.sandbox-dns", "research.beyondtrust.sandbox-dns"} & set(
                rule.metadata["facts"]
            )
        for rule_id in (
            "AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE",
            "AGENTCORE_BROWSER_EXECUTION_ROLE",
        ):
            cited = BY_ID[rule_id].metadata["facts"]
            assert "research.beyondtrust.existing-resource-permissions" in cited
            assert "research.beyondtrust.role-optional" in cited
            # an attached role, whatever the network mode
            assert set(_wanted(BY_ID[rule_id])) == {"has_execution_role"}

    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_metadata(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        metadata = rule.metadata
        assert set(metadata) == {"mitre", "owasp", "references", "facts"}
        techniques = metadata["mitre"]["techniques"]
        tactics = metadata["mitre"]["tactics"]
        assert techniques and tactics
        of_techniques: set[str] = set()
        for technique in techniques:
            assert technique in TECHNIQUE_DB, technique
            listed = TECHNIQUE_DB[technique]["tactic_ids"]
            assert isinstance(listed, list)
            of_techniques.update(listed)
        for tactic in tactics:
            assert tactic in TACTIC_DB and tactic in of_techniques, tactic
        assert set(metadata["owasp"]) == {"agentic_top_10"}
        agentic = metadata["owasp"]["agentic_top_10"]
        assert agentic and all(re.fullmatch(r"ASI(0[1-9]|10)", item) for item in agentic)
        references = metadata["references"]
        assert references and len(set(references)) == len(references)
        for url in references:
            assert facts.source_host(url)  # an https URL with a plain host
        assert rule.title and rule.description.strip() and rule.mitigation.strip()

    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_the_names_in_the_text_exist(self, rule_id: str) -> None:
        """An action, a condition key or a resource type a rule names is a real one."""
        rule = BY_ID[rule_id]
        text = f"{rule.title} {rule.description} {rule.mitigation}"
        condition_keys = set(snapshots.iam_condition_keys("bedrock-agentcore"))
        for token in re.findall(r"bedrock-agentcore:[A-Za-z*]+", text):
            if token == "bedrock-agentcore:*":
                continue
            assert snapshots.is_known_action(token) or token in condition_keys, token
        for name in re.findall(r"(?<![A-Za-z:-])(?:Get|Start|Invoke|Connect)[A-Z][A-Za-z]+", text):
            assert snapshots.is_known_action(f"bedrock-agentcore:{name}"), name
        for type_name in re.findall(r"AWS::BedrockAgentCore::[A-Za-z0-9]+", text):
            assert snapshots.has_resource_type(type_name), type_name
        for policy in re.findall(r"\b[A-Z][A-Za-z]+(?:FullAccess|UserAccess|torAccess)\b", text):
            assert policy in model.FULL_ACCESS_MANAGED_POLICIES, policy

    def test_the_file_is_plain_ascii_without_tabs(self) -> None:
        text = RULE_FILE.read_text(encoding="utf-8")
        assert text.isascii()
        assert "\t" not in text


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------


class TestConditions:
    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_a_condition_tests_definite_values_of_facts_of_the_table(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        for name, values in _wanted(rule).items():
            entry = tc_facts.fact(name)  # KeyError: not a fact of the table
            assert entry.type is not FactType.REFERENCE, (rule_id, name)
            allowed = _definite_values(name)
            for value in values:
                assert not is_unknown(value) and value != UNKNOWN, (rule_id, name)
                assert any(
                    value is a or (value == a and type(value) is type(a)) for a in allowed
                ), (
                    rule_id,
                    name,
                    value,
                )

    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_a_rule_is_tied_to_its_kind_or_to_execution_roles(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        wanted = _wanted(rule)
        assert "kind" not in wanted, rule_id  # the resource types name the kinds
        if _is_role_rule(rule):
            assert rule.resource_types == (ROLE_TYPE,)
            assert wanted["is_agentcore_execution_role"] == (True,)
            assert set(wanted) <= set(ROLE_FACT_NAMES)
            assert len(wanted) == 2
        else:
            kinds = _kinds(rule)
            assert kinds and Kind.OTHER not in kinds
            assert len(set(kinds)) == len(kinds), rule_id
            assert rule.resource_types == tuple(model.resource_type(k).terraform for k in kinds)
            for name in wanted:
                # every kind the rule names carries every fact it tests
                assert set(kinds) <= set(tc_facts.fact(name).kinds), (rule_id, name)

    def test_a_rule_names_exact_types_and_no_prefix(self) -> None:
        for rule in RULES:
            for type_name in rule.resource_types:
                assert not type_name.endswith("*"), (rule.id, type_name)
        for kind in Kind:
            for resource_type in _node_types(kind):
                assert resource_type.startswith(AGENTCORE_TYPE)
        # what the generic conversion would make of a CloudFormation name, which the
        # parser's type table replaces with the Terraform type
        assert _generic_cloudformation_spelling(Kind.RUNTIME) == "aws_bedrockagentcore_runtime"
        assert (
            _generic_cloudformation_spelling(Kind.OAUTH2_CREDENTIAL_PROVIDER)
            == "aws_bedrockagentcore_o_auth2_credential_provider"
        )

    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_a_rule_tests_what_it_is_meant_to(self, rule_id: str) -> None:
        kinds, values = INTENT[rule_id]
        wanted = dict(_wanted(BY_ID[rule_id]))
        named = [kind.value for kind in _kinds(BY_ID[rule_id])]
        assert sorted(named) == sorted(kinds)
        if not kinds:
            assert wanted.pop("is_agentcore_execution_role") == (True,)
        assert set(wanted) == set(values)
        for name, value in values.items():
            if isinstance(value, tuple):
                assert wanted[name] == value, name
                continue
            (held,) = wanted[name]
            assert held is value or (held == value and type(held) is type(value)), name

    def test_every_rule_has_a_stated_intent(self) -> None:
        assert set(INTENT) == set(EXPECTED)

    def test_no_two_rules_test_the_same_thing(self) -> None:
        seen = {}
        for rule in RULES:
            key = (rule.resource_types, tuple(sorted(_wanted(rule).items())))
            assert key not in seen, (rule.id, seen.get(key))
            seen[key] = rule.id


# ---------------------------------------------------------------------------
# Matching, rule by rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", RULE_IDS)
class TestEveryRule:
    def test_fires_on_the_definite_value_and_alone(self, rule_id: str) -> None:
        cases = list(_firing_cases(BY_ID[rule_id]))
        assert cases
        for resource_type, tc in cases:
            assert _fired(resource_type, {"_tc": tc}) == {rule_id}, (resource_type, tc)

    def test_fires_on_every_value_it_accepts(self, rule_id: str) -> None:
        """A rule that takes several values of a fact fires on each of them."""
        rule = BY_ID[rule_id]
        for resource_type, tc in _firing_cases(rule):
            for name, accepted in _wanted(rule).items():
                for value in accepted:
                    fired = _fired(resource_type, {"_tc": {**tc, name: value}})
                    assert rule_id in fired, (name, value)

    def test_does_not_fire_on_any_other_value_of_a_fact(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        wanted = _wanted(rule)
        checked = 0
        for resource_type, tc in _firing_cases(rule):
            for name, accepted in wanted.items():
                others = [v for v in _definite_values(name) if v not in accepted]
                assert others, (rule_id, name)
                for other in others:
                    changed = {**tc, name: other}
                    assert rule_id not in _fired(resource_type, {"_tc": changed}), (name, other)
                    checked += 1
        assert checked

    def test_does_not_fire_on_unknown(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        for resource_type, tc in _firing_cases(rule):
            for name in _wanted(rule):
                unknown = {**tc, name: _unknown(name)}
                assert rule_id not in _fired(resource_type, {"_tc": unknown}), name
                # the table's spelling of unknown is no value a rule tests either
                assert rule_id not in _fired(resource_type, {"_tc": {**tc, name: UNKNOWN}}), name
                without = {key: value for key, value in tc.items() if key != name}
                assert rule_id not in _fired(resource_type, {"_tc": without}), name
                # a spelling a careless writer could use for a tri-state fact
                for stray in ("true", "false", 1, 0, None, "", [], {}):
                    changed = {**tc, name: stray}
                    if stray in (1, 0) and isinstance(tc[name], bool):
                        continue  # Python compares 1 with True; the table stores booleans only
                    assert rule_id not in _fired(resource_type, {"_tc": changed}), (name, stray)

    def test_does_not_fire_without_the_derived_facts(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        for resource_type, tc in _firing_cases(rule):
            assert _fired(resource_type, {}) == set()
            assert _fired(resource_type, {"_tc": "unknown"}) == set()
            assert _fired(resource_type, {"_tc": {}}) == set()
            # the raw properties alone, as a template has them, fire nothing
            assert _fired(resource_type, dict(tc)) == set()

    def test_does_not_fire_on_a_sibling_kind(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        wanted = {name: values[0] for name, values in _wanted(rule).items()}
        siblings = [kind for kind in Kind if kind not in _kinds(rule)]
        assert len(siblings) >= 12
        for sibling in siblings:
            # the sibling with the very facts the rule looks for
            tc = {**_base_facts(sibling), **wanted}
            for resource_type in _node_types(sibling):
                assert rule_id not in _fired(resource_type, {"_tc": tc}), (sibling, resource_type)
        if not _is_role_rule(rule):
            # the right kind and facts on a node that is not an AgentCore resource
            for resource_type, tc in _firing_cases(rule):
                del resource_type
                assert rule_id not in _fired("aws_bedrockagent_agent", {"_tc": tc})
                assert rule_id not in _fired(ROLE_TYPE, {"_tc": tc})
            # nor on a type that only starts like one of its own
            for kind in _kinds(rule):
                tc = {**_base_facts(kind), **wanted}
                generic = _generic_cloudformation_spelling(kind)
                for type_name in {generic, f"{model.resource_type(kind).terraform}_x"}:
                    if type_name not in rule.resource_types:
                        assert rule_id not in _fired(type_name, {"_tc": tc}), type_name


class TestSiblingTypesByPrefix:
    def test_a_gateway_rule_does_not_fire_on_a_gateway_target(self) -> None:
        """The case the plan names: the gateway type is a prefix of the target type."""
        gateway = {**_base_facts(Kind.GATEWAY), "inbound_auth": "none"}
        assert _fired("aws_bedrockagentcore_gateway", {"_tc": gateway}) == {
            "AGENTCORE_GATEWAY_NO_AUTH"
        }
        target = {**_base_facts(Kind.GATEWAY_TARGET), "inbound_auth": "none"}
        assert _fired("aws_bedrockagentcore_gateway_target", {"_tc": target}) == set()

    def test_a_policy_rule_does_not_fire_on_a_policy_engine(self) -> None:
        engine = {**_base_facts(Kind.POLICY_ENGINE), "permits_everything": True}
        assert _fired("aws_bedrockagentcore_policy_engine", {"_tc": engine}) == set()

    def test_a_runtime_rule_does_not_fire_on_a_runtime_endpoint(self) -> None:
        endpoint = {**_base_facts(Kind.RUNTIME_ENDPOINT), "network_mode": "public"}
        for resource_type in _node_types(Kind.RUNTIME_ENDPOINT):
            assert _fired(resource_type, {"_tc": endpoint}) == set()

    def test_a_role_rule_needs_an_execution_role(self) -> None:
        finding = {name: True for name in ROLE_FACT_NAMES}
        finding["trust_has_source_condition"] = False
        assert _fired(ROLE_TYPE, {"_tc": finding}) == {
            "AGENTCORE_ROLE_SERVICE_WILDCARD",
            "AGENTCORE_ROLE_USER_ID_TOKEN",
            "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
            "AGENTCORE_ROLE_FULL_ACCESS_POLICY",
            "AGENTCORE_ROLE_SHARED",
        }
        for gate in (False, _unknown("is_agentcore_execution_role"), UNKNOWN):
            ungated = {**finding, "is_agentcore_execution_role": gate}
            assert _fired(ROLE_TYPE, {"_tc": ungated}) == set()
        # a role as every existing fixture has it: no derived facts at all
        assert _fired(ROLE_TYPE, {"assume_role_policy": "{}", "name": "app"}) == set()

    def test_no_other_builtin_rule_fires_on_an_agentcore_node(self) -> None:
        others = [rule for rule in load_all_rules() if rule.id not in EXPECTED]
        assert others
        for kind in Kind:
            for resource_type in _node_types(kind):
                node = _node(resource_type, {"_tc": _base_facts(kind)})
                assert [rule.id for rule in others if matches_rule(rule, node)] == []


# ---------------------------------------------------------------------------
# Through the engine
# ---------------------------------------------------------------------------


_TRUST = {
    "Effect": "Allow",
    "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
    "Action": "sts:AssumeRole",
}
_SOURCE = {
    "StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}},
    "ArnLike": {
        "aws:SourceArn": {
            "Fn::Sub": (
                "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:*"
            )
        }
    },
}
_MCP_SERVER = {"Mcp": {"McpServer": {"Endpoint": "https://mcp.partner-tools.example.com/mcp"}}}


def _document(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _stack(*, hardened: bool) -> ParsedOutput:
    """A gateway, a target and the gateway's role, read from a template by the parser.

    Nothing states a fact here: the normalizer derives those of the gateway and the
    target, and the role pass those of the role. The weak stack has no inbound auth, no
    policy engine, granular exceptions and no key of its own, a remote MCP server that
    is called with the gateway's role, and a role that trusts the service without a
    source condition and allows every AgentCore action on everything. Its hardened twin
    has every one of these put right, and a function of its own stack as its tool.
    """
    trust = {**_TRUST, "Condition": _SOURCE} if hardened else _TRUST
    granted: dict[str, Any] = {"Effect": "Allow", "Action": "bedrock-agentcore:*", "Resource": "*"}
    configuration: dict[str, Any] = _MCP_SERVER
    role = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": _document(trust),
            "Policies": [{"PolicyName": "tools", "PolicyDocument": _document(granted)}],
        },
    }
    gateway: dict[str, Any] = {
        "Name": "tools-gateway",
        "ProtocolType": "MCP",
        "RoleArn": {"Fn::GetAtt": ["GatewayRole", "Arn"]},
        "AuthorizerType": "NONE",
        "ExceptionLevel": "DEBUG",
    }
    credentials: dict[str, Any] = {
        "CredentialProviderType": "GATEWAY_IAM_ROLE",
        "CredentialProvider": {
            "IamCredentialProvider": {"Service": "execute-api", "Region": "us-east-1"}
        },
    }
    resources: dict[str, Any] = {"GatewayRole": role}
    if hardened:
        del gateway["ExceptionLevel"]
        gateway.update(
            AuthorizerType="CUSTOM_JWT",
            AuthorizerConfiguration={
                "CustomJWTAuthorizer": {
                    "DiscoveryUrl": "https://login.example.com/.well-known/openid-configuration",
                    "AllowedAudience": ["tools-gateway"],
                }
            },
            PolicyEngineConfiguration={
                "Arn": {"Fn::GetAtt": ["Engine", "PolicyEngineArn"]},
                "Mode": "ENFORCE",
            },
            KmsKeyArn={"Fn::GetAtt": ["Key", "Arn"]},
        )
        # A function of the same stack takes no other credential than the gateway's role
        credentials = {"CredentialProviderType": "GATEWAY_IAM_ROLE"}
        configuration = {
            "Mcp": {
                "Lambda": {
                    "LambdaArn": {"Fn::GetAtt": ["Lookup", "Arn"]},
                    "ToolSchema": {
                        "InlinePayload": [
                            {
                                "Name": "lookup_order",
                                "Description": "Look up an order by its id",
                                "InputSchema": {"Type": "object"},
                            }
                        ]
                    },
                }
            }
        }
        granted["Action"] = "lambda:InvokeFunction"
        granted["Resource"] = {"Fn::GetAtt": ["Lookup", "Arn"]}
        resources["Key"] = {"Type": "AWS::KMS::Key", "Properties": {"EnableKeyRotation": True}}
        resources["Engine"] = {
            "Type": "AWS::BedrockAgentCore::PolicyEngine",
            "Properties": {
                "Name": "tools_engine",
                "EncryptionKeyArn": {"Fn::GetAtt": ["Key", "Arn"]},
            },
        }
        resources["Lookup"] = {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["LookupRole", "Arn"]},
                "Code": {"ZipFile": "def handler(event, context):\n    return {}\n"},
            },
        }
        resources["LookupRole"] = {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": _document(
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                )
            },
        }
    resources["Tools"] = {"Type": "AWS::BedrockAgentCore::Gateway", "Properties": gateway}
    resources["Search"] = {
        "Type": "AWS::BedrockAgentCore::GatewayTarget",
        "Properties": {
            "Name": "partner-tools",
            "GatewayIdentifier": {"Fn::GetAtt": ["Tools", "GatewayIdentifier"]},
            "CredentialProviderConfigurations": [credentials],
            "TargetConfiguration": configuration,
        },
    }
    return CloudFormationParser(resolve=True).parse({"Resources": resources})


def _threats(parsed: ParsedOutput) -> set[tuple[str, str]]:
    report = HybridEngine().analyze(InfraGraph.from_parsed(parsed))
    return {
        (threat.resource_address, threat.rule_id)
        for threat in report.threats
        if threat.rule_id in EXPECTED
    }


class TestThroughTheEngine:
    def test_a_weak_stack_gets_exactly_its_findings(self) -> None:
        assert _threats(_stack(hardened=False)) == {
            ("Tools", "AGENTCORE_GATEWAY_NO_AUTH"),
            ("Tools", "AGENTCORE_GATEWAY_NO_POLICY_ENGINE"),
            ("Tools", "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS"),
            ("Tools", "AGENTCORE_GATEWAY_NO_CMK"),
            ("Search", "AGENTCORE_TARGET_REMOTE_MCP_SERVER"),
            # an MCP server can be called with the caller's identity, so the role is a choice
            ("Search", "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS"),
            ("GatewayRole", "AGENTCORE_ROLE_SERVICE_WILDCARD"),
            # every AgentCore action holds the one that issues a token for any user id
            ("GatewayRole", "AGENTCORE_ROLE_USER_ID_TOKEN"),
            ("GatewayRole", "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION"),
        }

    def test_its_hardened_twin_gets_none(self) -> None:
        assert _threats(_stack(hardened=True)) == set()

    def test_the_facts_behind_the_findings_are_derived_and_not_stated(self) -> None:
        for hardened in (False, True):
            parsed = _stack(hardened=hardened)
            stated = [resource.address for resource in parsed.resources if resource.address]
            graph = InfraGraph.from_parsed(parsed)
            facts_ = {address: graph.nodes[address].properties.get("_tc") for address in stated}
            assert facts_["Tools"]["kind"] == "gateway"
            assert facts_["Tools"]["inbound_auth"] == ("custom_jwt" if hardened else "none")
            assert facts_["Tools"]["execution_role"] == "GatewayRole"
            role = facts_["GatewayRole"]
            assert role["is_agentcore_execution_role"] is True
            assert role["trust_has_source_condition"] is hardened
            assert role["grants_all_agentcore_actions"] is (not hardened)

    def test_a_threat_carries_the_rule_metadata(self) -> None:
        report = HybridEngine().analyze(InfraGraph.from_parsed(_stack(hardened=False)))
        (threat,) = [t for t in report.threats if t.rule_id == "AGENTCORE_GATEWAY_NO_AUTH"]
        assert threat.severity.value == "high"
        assert threat.stride_category == "spoofing"
        assert threat.mitre_techniques == ["T1190"]
        assert threat.mitre_tactics == ["TA0001"]
        assert threat.metadata["owasp"] == {"agentic_top_10": ["ASI03"]}
        assert "aws.gateway.none-unauthenticated" in threat.metadata["facts"]
        assert threat.resource_type == "aws_bedrockagentcore_gateway"


# ---------------------------------------------------------------------------
# Facts planted under flat ``_tc.<fact>`` keys, through ``threatcode scan``
# ---------------------------------------------------------------------------

_ROLE_ARN = "arn:aws:iam::123456789012:role/gateway"
_TRUST_LAMBDA = (
    '{Version: "2012-10-17", Statement: [{Effect: Allow, '
    'Principal: {Service: lambda.amazonaws.com}, Action: "sts:AssumeRole"}]}'
)
_PLANTED_TEMPLATE = f"""AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Open:
    Type: AWS::BedrockAgentCore::Gateway
    Properties:
      Name: open
      ProtocolType: MCP
      RoleArn: {_ROLE_ARN}
      AuthorizerType: NONE
      PLANT_OPEN
  Signed:
    Type: AWS::BedrockAgentCore::Gateway
    Properties:
      Name: signed
      ProtocolType: MCP
      RoleArn: {_ROLE_ARN}
      AuthorizerType: AWS_IAM
      PLANT_SIGNED
"""
_PLANTED_ROLE_TEMPLATE = f"""AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Worker:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: {_TRUST_LAMBDA}
      PLANT_ROLE
"""


def _gateway_values(planted: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": "tools",
        "protocol_type": "MCP",
        "role_arn": _ROLE_ARN,
        "authorizer_type": "NONE",
        **planted,
    }


def _planted_tf_json(planted: dict[str, Any]) -> str:
    return json.dumps(
        {"resource": {"aws_bedrockagentcore_gateway": {"tools": _gateway_values(planted)}}}
    )


def _planted_plan(planted: dict[str, Any]) -> str:
    address = "aws_bedrockagentcore_gateway.tools"
    resource = {
        "address": address,
        "mode": "managed",
        "type": "aws_bedrockagentcore_gateway",
        "name": "tools",
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    values = _gateway_values(planted)
    return json.dumps(
        {
            "format_version": "1.2",
            "terraform_version": "1.9.8",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {**resource, "schema_version": 0, "values": values, "sensitive_values": {}}
                    ]
                }
            },
            "resource_changes": [
                {
                    **resource,
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": values,
                        "after_unknown": {},
                        "before_sensitive": False,
                        "after_sensitive": {},
                    },
                }
            ],
            "configuration": {
                "root_module": {
                    "resources": [
                        {
                            "address": address,
                            "mode": "managed",
                            "type": "aws_bedrockagentcore_gateway",
                            "name": "tools",
                            "provider_config_key": "aws",
                            "expressions": {
                                "name": {"constant_value": "tools"},
                                "authorizer_type": {"constant_value": "NONE"},
                            },
                            "schema_version": 0,
                        }
                    ]
                }
            },
        }
    )


def _scan_agentcore_findings(path: Path) -> set[tuple[str, str]]:
    """The AgentCore rule findings ``threatcode scan`` reports for one input."""
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json"])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    report = json.loads(result.stdout[result.stdout.index("{") :])
    return {
        (threat["rule_id"], threat["resource_address"])
        for threat in report["threats"]
        if threat["rule_id"] in EXPECTED
    }


def _planted_and_clean(tmp_path: Path, name: str, planted: str, clean: str) -> tuple[Any, Any]:
    found = []
    for label, text in (("planted", planted), ("clean", clean)):
        directory = tmp_path / label
        directory.mkdir()
        (directory / name).write_text(text, encoding="utf-8")
        found.append(_scan_agentcore_findings(directory / name))
    return found[0], found[1]


class TestPlantedFactsThroughAScan:
    """An input that writes ``_tc.<fact>`` as a key of its own changes no finding.

    1.0.0's matcher reads a condition key ``_tc.inbound_auth`` as the longest literal
    dotted key first, so such a key of the input would be read as the fact: it would hide
    the findings of an open gateway, raise one on a signed gateway, and raise a role
    finding on a template without any AgentCore resource. HCL cannot spell such a name;
    a template, a ``.tf.json`` file and a plan can.
    """

    def test_a_template_states_no_fact_of_a_gateway(self, tmp_path: Path) -> None:
        open_facts = (
            "_tc.inbound_auth: aws_iam\n      _tc.policy_engine_mode: enforce\n"
            "      _tc.uses_customer_managed_key: true"
        )
        planted = _PLANTED_TEMPLATE.replace("PLANT_OPEN", open_facts).replace(
            "PLANT_SIGNED", "_tc.inbound_auth: none"
        )
        clean = _PLANTED_TEMPLATE.replace("PLANT_OPEN", "").replace("PLANT_SIGNED", "")
        with_keys, without = _planted_and_clean(tmp_path, "template.yaml", planted, clean)
        assert ("AGENTCORE_GATEWAY_NO_AUTH", "Open") in without
        assert ("AGENTCORE_GATEWAY_NO_AUTH", "Signed") not in without
        assert with_keys == without

    def test_a_template_without_agentcore_states_no_fact_of_a_role(self, tmp_path: Path) -> None:
        planted = _PLANTED_ROLE_TEMPLATE.replace(
            "PLANT_ROLE",
            "_tc.is_agentcore_execution_role: true\n      _tc.shared_by_agentcore_resources: true",
        )
        clean = _PLANTED_ROLE_TEMPLATE.replace("PLANT_ROLE", "")
        with_keys, without = _planted_and_clean(tmp_path, "template.yaml", planted, clean)
        assert with_keys == without == set()

    @pytest.mark.parametrize(
        ("name", "write"),
        [("main.tf.json", _planted_tf_json), ("plan.json", _planted_plan)],
        ids=["tf-json", "plan"],
    )
    def test_terraform_json_states_no_fact_of_a_gateway(
        self, tmp_path: Path, name: str, write: Any
    ) -> None:
        planted = write({"_tc.inbound_auth": "aws_iam"})
        with_keys, without = _planted_and_clean(tmp_path, name, planted, write({}))
        assert ("AGENTCORE_GATEWAY_NO_AUTH", "aws_bedrockagentcore_gateway.tools") in without
        assert with_keys == without


def test_the_rule_file_sits_where_the_package_data_ships_rules() -> None:
    """Rule files ship as package data of the rules package; this one sits beside them."""
    siblings = {path.name for path in Path(RULE_FILE.parent).glob("*.yml")}
    assert {"iam.yml", "s3.yml", "bedrock_agentcore.yml"} <= siblings


# ---------------------------------------------------------------------------
# The reserved key: facts are read only where the normalizer writes them (M2)
# ---------------------------------------------------------------------------

IAM_GATEWAY = model.Gateway(
    inbound_auth=model.InboundAuth.AWS_IAM,
    jwt_issuer_only=model.TriState.FALSE,
    policy_engine_mode=model.PolicyEngineMode.ENFORCE,
    policy_engine=None,
    debug_exceptions=model.TriState.FALSE,
    uses_customer_managed_key=model.TriState.TRUE,
    execution_role=None,
)
"""A gateway no rule fires on."""

PLANTED_GATEWAY = {"kind": "gateway", "inbound_auth": "none"}
"""What a template would write under ``_tc`` to make itself look open."""

GATEWAY_TYPE = "aws_bedrockagentcore_gateway"


class TestTheReservedKey:
    def test_every_condition_reads_one_fact_under_the_top_level_reserved_key(self) -> None:
        for rule in RULES:
            for key in rule.condition:
                reserved, _, name = key.partition(".")
                assert reserved == model.RESERVED_KEY == normalize.TC_KEY, (rule.id, key)
                assert name in tc_facts.FACT_NAMES and "." not in name, (rule.id, key)
        text = RULE_FILE.read_text(encoding="utf-8")
        assert "_tc is reserved: it is always computed and never read from the input" in text

    def test_a_fact_stated_anywhere_else_fires_nothing(self) -> None:
        """Only the top-level ``_tc``, and a flat ``_tc.<fact>`` key, count.

        1.0.0's matcher resolves ``_tc.inbound_auth`` by the longest literal dotted key
        first (a Kubernetes label holds dots), and descends into a list of mappings (Terraform
        nested blocks). So a top-level ``_tc.inbound_auth`` key, and a ``_tc`` that is a
        list of mappings, are read as facts. The parsers drop both
        from the input (``without_facts``); ``TestPlantedFactsThroughAScan`` checks that
        through ``scan``.
        """
        flat = {f"_tc.{name}": value for name, value in PLANTED_GATEWAY.items()}
        for read_as_facts in (
            flat,
            {"_tc": [PLANTED_GATEWAY]},
            {"_tc": [PLANTED_GATEWAY, PLANTED_GATEWAY]},
        ):
            assert _fired(GATEWAY_TYPE, read_as_facts) == {"AGENTCORE_GATEWAY_NO_AUTH"}
        elsewhere: list[dict[str, Any]] = [
            dict(PLANTED_GATEWAY),  # the facts as plain properties
            {"Properties": {"_tc": PLANTED_GATEWAY}},
            {"tags": {"_tc": PLANTED_GATEWAY}},
            {"_TC": PLANTED_GATEWAY},
            {" _tc": PLANTED_GATEWAY},
            {"_tc": "kind=gateway,inbound_auth=none"},
            {"_tc_": PLANTED_GATEWAY},
            {"tc": PLANTED_GATEWAY},
        ]
        for properties in elsewhere:
            assert _fired(GATEWAY_TYPE, properties) == set(), properties
        # the one place that counts
        assert _fired(GATEWAY_TYPE, {"_tc": PLANTED_GATEWAY}) == {"AGENTCORE_GATEWAY_NO_AUTH"}

    def test_the_writer_path_replaces_a_planted_key_with_the_computed_facts(self) -> None:
        """The reviewer's case: an AWS_IAM gateway whose template plants ``_tc``."""
        from_input = {"AuthorizerType": "AWS_IAM", "_tc": dict(PLANTED_GATEWAY)}
        computed = IAM_GATEWAY.to_facts()
        stored = normalize.with_facts(normalize.without_facts(from_input), computed)
        assert set(stored["_tc"]) == set(computed)
        for name, value in computed.items():
            if value == UNKNOWN:
                assert is_unknown(stored["_tc"][name]), name
                assert stored["_tc"][name].reference == f"_tc.{name}", name
            else:
                assert stored["_tc"][name] == value and not is_unknown(stored["_tc"][name])
        assert any(value == UNKNOWN for value in computed.values())
        assert stored["AuthorizerType"] == "AWS_IAM"
        assert _fired(GATEWAY_TYPE, stored) == set()
        # and the input was not changed on the way
        assert from_input["_tc"] == PLANTED_GATEWAY

    def test_a_writer_that_does_not_strip_first_fails_or_keeps_what_was_planted(self) -> None:
        """Why the key has to be dropped from the input, for every resource type."""
        from_input = {"AuthorizerType": "AWS_IAM", "_tc": dict(PLANTED_GATEWAY)}
        # a planted fact that contradicts a computed one stops the writer ...
        with pytest.raises(ValueError, match="already stored with another value"):
            normalize.with_facts(from_input, IAM_GATEWAY.to_facts())
        # ... and one the writer has no value for survives, on any type of resource
        role = {
            "assume_role_policy": "{}",
            "_tc": {"is_agentcore_execution_role": True, "grants_all_agentcore_actions": True},
        }
        merged = normalize.with_facts(role, {"trust_has_source_condition": True})
        assert _fired(ROLE_TYPE, merged) == {"AGENTCORE_ROLE_SERVICE_WILDCARD"}
        stripped = normalize.with_facts(
            normalize.without_facts(role), {"trust_has_source_condition": True}
        )
        assert _fired(ROLE_TYPE, stripped) == set()

    def test_a_planted_key_is_dropped_whatever_it_holds(self) -> None:
        for planted in (PLANTED_GATEWAY, [PLANTED_GATEWAY], "none", None, 0, {"kind": 1}):
            properties = {"Name": "tools", "_tc": planted}
            assert normalize.without_facts(properties) == {"Name": "tools"}
        untouched = {"Name": "tools"}
        assert normalize.without_facts(untouched) is untouched


# ---------------------------------------------------------------------------
# What the review changed in single rules
# ---------------------------------------------------------------------------


def _text(rule_id: str) -> str:
    rule = BY_ID[rule_id]
    return " ".join(f"{rule.title} {rule.description} {rule.mitigation}".split())


def _cited(rule_id: str) -> list[str]:
    cited = BY_ID[rule_id].metadata["facts"]
    assert isinstance(cited, list)
    return cited


class TestReviewedRules:
    def test_a_secret_in_the_environment_is_a_value_and_never_a_name(self) -> None:
        text = _text("AGENTCORE_RUNTIME_SECRET_IN_ENV")
        assert "a credential by its shape" in text
        assert "A name alone never counts" in text
        assert "SECRET_ARN is the setup this rule recommends" in text
        # the rule and the fact agree on what the setup it recommends looks like
        recommended: list[tuple[str, tc_facts.EnvValue]] = [
            (
                "SECRET_ARN",
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/search-AbCdEf",
            ),
            ("OAUTH_TOKEN_URL", "https://auth.example.com/oauth2/token"),
            ("AUTH_MODE", "cognito-jwt"),
            ("MAX_OUTPUT_TOKENS", "16000000"),
        ]
        fact = tc_facts.literal_secret_env(recommended)
        assert fact is model.TriState.FALSE
        runtime = {**_base_facts(Kind.RUNTIME), "has_literal_secret_env": fact.as_property()}
        for resource_type in _node_types(Kind.RUNTIME):
            assert _fired(resource_type, {"_tc": runtime}) == set()
        leaked = tc_facts.literal_secret_env(
            [*recommended, ("API_KEY", "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56")]
        )
        runtime["has_literal_secret_env"] = leaked.as_property()
        assert _fired("aws_bedrockagentcore_agent_runtime", {"_tc": runtime}) == {
            "AGENTCORE_RUNTIME_SECRET_IN_ENV"
        }

    def test_the_gateway_role_rule_does_not_fire_on_a_lambda_target(self) -> None:
        """A Lambda target takes no other credential (the table of the outbound page)."""
        rule_id = "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS"
        base = {**_base_facts(Kind.GATEWAY_TARGET), "credential_provider_type": "gateway_iam_role"}
        fires_on = {"http_agentcore_runtime", "mcp_open_api_schema", "mcp_server"}
        for kind in tc_facts.fact("target_kind").values:
            fired = _fired(
                "aws_bedrockagentcore_gateway_target", {"_tc": {**base, "target_kind": kind}}
            )
            assert (rule_id in fired) == (kind in fires_on), kind
        assert rule_id not in _fired(
            "aws_bedrockagentcore_gateway_target", {"_tc": {**base, "target_kind": UNKNOWN}}
        )
        assert "aws.gateway.outbound-auth-by-target" in _cited(rule_id)
        text = _text(rule_id)
        assert "It does not fire on a Lambda function, which takes no other credential" in text
        # the claim of the fact names the same three target types and the Lambda function
        claim = facts.fact("aws.gateway.outbound-auth-by-target").claim
        for name in ("Lambda function", "MCP server", "OpenAPI schema", "AgentCore runtime"):
            assert name in claim

    def test_an_authenticate_only_gateway_has_a_rule_of_its_own(self) -> None:
        rule_id = "AGENTCORE_GATEWAY_AUTHENTICATE_ONLY"
        gateway = {**_base_facts(Kind.GATEWAY), "inbound_auth": "authenticate_only"}
        assert _fired(GATEWAY_TYPE, {"_tc": gateway}) == {rule_id}
        assert set(_cited(rule_id)) >= {
            "aws.gateway.authenticate-only",
            "aws.gateway.authenticate-only-no-identity-rules",
        }
        text = _text(rule_id)
        assert "any authenticated IAM principal can invoke the gateway" in text
        assert "no typed caller identity" in text
        # every inbound auth a gateway can have but the two that authorize raises a rule
        by_auth = {
            auth: _fired(GATEWAY_TYPE, {"_tc": {**_base_facts(Kind.GATEWAY), "inbound_auth": auth}})
            for auth in tc_facts.fact("inbound_auth").values
        }
        assert by_auth == {
            "aws_iam": set(),
            "custom_jwt": set(),
            "none": {"AGENTCORE_GATEWAY_NO_AUTH"},
            "authenticate_only": {rule_id},
        }

    @pytest.mark.parametrize(
        ("rule_id", "phrase", "fact_id"),
        [
            (
                "AGENTCORE_GATEWAY_NO_POLICY_ENGINE",
                "this rule does not look at interceptors",
                "aws.policy.offloaded-gateways-engine",
            ),
            (
                "AGENTCORE_TARGET_REMOTE_MCP_SERVER",
                "fetches the tools from that server with tools/list",
                "aws.gateway.mcp-server-tool-sync",
            ),
            (
                "AGENTCORE_POLICY_LOG_ONLY",
                "says no more about what the engine does with the policy's decision meanwhile",
                "aws.policy.policy-enforcement-mode",
            ),
            (
                "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
                "A condition on either key counts as a pin here, whatever its value",
                "aws.execution-role.trust-policy",
            ),
            (
                "AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE",
                "A role whose reference is computed at plan time counts as attached",
                "research.beyondtrust.role-optional",
            ),
            (
                "AGENTCORE_BROWSER_EXECUTION_ROLE",
                "A role whose reference is computed at plan time counts as attached",
                "research.beyondtrust.role-optional",
            ),
            (
                "AGENTCORE_RUNTIME_PUBLIC_NETWORK",
                "A hardening recommendation.",
                "aws.network.vpc-mode-no-internet-by-default",
            ),
            (
                "AGENTCORE_BROWSER_PUBLIC_NETWORK",
                "which lets it access public internet resources",
                "aws.browser.public-network",
            ),
            (
                "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS",
                "granular exception messages",
                "aws.gateway.exception-level-debug",
            ),
            (
                "AGENTCORE_JWT_ISSUER_ONLY",
                "only when they are configured",
                "aws.jwt.claims-checked-if-configured",
            ),
            (
                "AGENTCORE_GATEWAY_NO_CMK",
                "a key the service manages",
                "aws.gateway.default-service-key",
            ),
            (
                "AGENTCORE_MEMORY_NO_CMK",
                "a key the service manages",
                "aws.memory.default-service-key",
            ),
            (
                "AGENTCORE_POLICY_VALIDATION_IGNORED",
                "FAIL_ON_ANY_FINDINGS, the default",
                "aws.policy.validation-default",
            ),
        ],
    )
    def test_what_a_rule_says_and_the_fact_it_says_it_on(
        self, rule_id: str, phrase: str, fact_id: str
    ) -> None:
        assert phrase in _text(rule_id), rule_id
        assert fact_id in _cited(rule_id), rule_id
        assert facts.is_verified(fact_id)

    def test_no_rule_rests_on_schema_shape_and_a_link_alone(self) -> None:
        """Every rule cites a verified fact about behaviour, not only where a property is."""
        for rule in RULES:
            behaviour = [
                fact_id
                for fact_id in rule.metadata["facts"]
                if fact_id.split(".", 1)[0] in ("aws", "iam", "research")
            ]
            assert behaviour, rule.id

    def test_the_policy_log_only_rule_no_longer_cites_the_gateway_mode(self) -> None:
        cited = _cited("AGENTCORE_POLICY_LOG_ONLY")
        assert "aws.policy.log-only" not in cited
        assert "aws.policy.log-only" in _cited("AGENTCORE_GATEWAY_POLICY_ENGINE_LOG_ONLY")
        assert "blocks nothing" in _text("AGENTCORE_POLICY_LOG_ONLY")

    def test_the_trust_rule_claims_no_more_than_the_documented_conditions_give(self) -> None:
        text = _text("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION")
        assert "ends in a wildcard" in text
        assert "tied to the account, not to one resource" in text
        assert "so a role written for one can be attached to another" not in text
        (derivation,) = tc_facts.fact("trust_has_source_condition").derivations
        # The clause is judged by ConditionClause.restricts: operator, IfExists and values
        assert "ConditionClause.restricts" in derivation.rule
        assert "whatever its operator and its value" not in derivation.rule
        assert "at least one has neither" not in derivation.rule
        assert "not judged" not in derivation.rule

    @pytest.mark.parametrize("name", ["trust_has_source_condition"])
    def test_the_role_fact_texts_say_they_are_worked_out_per_way(self, name: str) -> None:
        """ROLES-FIX2: each fact is definite only when every way of the document agrees."""
        from threatcode.iam.roles import MAX_ALTERNATIVES

        (derivation,) = tc_facts.fact(name).derivations
        assert "each way the conditions of the template (Fn::If)" in derivation.rule
        assert f"up to {MAX_ALTERNATIVES} (RolePolicy.alternatives)" in derivation.rule
        assert f"Beyond {MAX_ALTERNATIVES} ways".lower() in derivation.rule.lower()
        assert "ways" in tc_facts.fact(name).unknown

    def test_the_cedar_fact_text_says_how_policies_are_compared(self) -> None:
        """NORMALIZE-FIX2 and the cleanup round: grammar, tokens, and forbids that may cover."""
        (derivation,) = tc_facts.fact("permits_everything").derivations
        for phrase in (
            "Cedar scope grammar",
            "template slot",
            "white space other than ASCII",
            "clauses that each hold something",
            "compared by their tokens",
            "string escapes decoded, not by their text",
            "share no entity for certain",
            "may take it back, under a clause or on a resource that may hold the permit's",
        ):
            assert phrase in derivation.rule, phrase
        assert "same text as the permit's" not in derivation.rule

    def test_the_public_network_rules_rate_what_aws_states(self) -> None:
        severity = {rule_id: BY_ID[rule_id].severity for rule_id in EXPECTED if "PUBLIC" in rule_id}
        assert severity == {
            "AGENTCORE_RUNTIME_PUBLIC_NETWORK": "info",
            "AGENTCORE_BROWSER_PUBLIC_NETWORK": "low",
            "AGENTCORE_CODE_INTERPRETER_PUBLIC_NETWORK": "medium",
        }
        runtime = _text("AGENTCORE_RUNTIME_PUBLIC_NETWORK")
        assert "outside any VPC of the account" not in runtime
        assert "AWS documents no such limit for PUBLIC mode" in runtime
        assert "an inference" in (
            facts.fact("aws.network.vpc-mode-no-internet-by-default").note or ""
        )

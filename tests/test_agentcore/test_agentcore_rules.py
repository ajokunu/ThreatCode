"""The AgentCore rules in ``builtin/aws/bedrock_agentcore.yml``.

The normalizer that writes the derived facts is another piece of work, so every
node here is built by hand: a resource whose properties carry ``_tc`` facts,
turned into a graph node the way a parser's output is. For every rule the tests
show that it fires on the definite value, and does not fire on the opposite
value, on unknown, without the fact, or on a sibling kind.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore import facts, model, snapshots, tc_facts, validators
from threatcode.agentcore.model import Kind
from threatcode.agentcore.tc_facts import FactType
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

RULE_FILE = BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml"
AGENTCORE_TYPE = "aws_bedrockagentcore_"
ROLE_TYPE = "aws_iam_role"
UNKNOWN = "unknown"

# Every rule and its severity. Design section 6 of the plan lists them by subject.
EXPECTED: dict[str, str] = {
    # gateway
    "AGENTCORE_GATEWAY_NO_AUTH": "high",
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
    "AGENTCORE_RUNTIME_PUBLIC_NETWORK": "low",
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
# kinds, and the one value of each fact. A rule file whose polarity or kind drifts fails.
INTENT: dict[str, tuple[tuple[str, ...], dict[str, Any]]] = {
    "AGENTCORE_GATEWAY_NO_AUTH": (("gateway",), {"inbound_auth": "none"}),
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
        {"credential_provider_type": "gateway_iam_role"},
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
    return tuple(Kind(value) for value in _wanted(rule).get("kind", ()))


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
    if kind is Kind.OTHER:
        return ["aws_bedrockagentcore_payment_manager"]
    return sorted({model.resource_type(kind).terraform, _generic_cloudformation_spelling(kind)})


def _base_facts(kind: Kind | None) -> dict[str, Any]:
    """Every fact of a kind (None: an IAM role), all unknown."""
    if kind is None:
        return dict.fromkeys(ROLE_FACT_NAMES, UNKNOWN)
    resource = model.resource_from_facts({"kind": kind.value})
    assert resource is not None
    return dict(resource.to_facts())


def _node(resource_type: str, properties: dict[str, Any]) -> InfraNode:
    """A graph node made the way a parser's resource becomes one."""
    resource = ParsedResource(
        resource_type=resource_type,
        address=f"{resource_type}.subject",
        name="subject",
        provider="aws",
        properties=properties,
    )
    graph = InfraGraph.from_parsed(ParsedOutput(resources=[resource], format_type="test"))
    return graph.nodes[resource.address]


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
        facts_.update({name: values[0] for name, values in wanted.items() if name != "kind"})
        for resource_type in _node_types(kind):
            yield resource_type, facts_


RULE_IDS = sorted(EXPECTED)


# ---------------------------------------------------------------------------
# The rule file
# ---------------------------------------------------------------------------


class TestRuleFile:
    def test_the_rules_and_their_severities(self) -> None:
        assert {rule.id: rule.severity for rule in RULES} == EXPECTED
        assert len(RULES) == 25

    def test_the_engine_loads_them_with_the_other_builtin_rules(self) -> None:
        loaded = {rule.id for rule in load_all_rules()}
        assert set(EXPECTED) <= loaded
        assert len(loaded) >= 220  # the floor of the rule-count test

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
            assert set(_wanted(BY_ID[rule_id])) == {"kind", "has_execution_role"}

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
                assert value != UNKNOWN, (rule_id, name)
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
        if _is_role_rule(rule):
            assert wanted["is_agentcore_execution_role"] == (True,)
            assert "kind" not in wanted
            assert set(wanted) <= set(ROLE_FACT_NAMES)
            assert len(wanted) == 2
        else:
            assert rule.resource_type == AGENTCORE_TYPE
            kinds = _kinds(rule)
            assert kinds and Kind.OTHER not in kinds
            for name in wanted:
                # every kind the rule names carries every fact it tests
                assert set(kinds) <= set(tc_facts.fact(name).kinds), (rule_id, name)

    def test_the_prefix_matches_every_node_type_of_every_kind(self) -> None:
        for kind in Kind:
            for resource_type in _node_types(kind):
                assert resource_type.startswith(AGENTCORE_TYPE)
        assert _generic_cloudformation_spelling(Kind.RUNTIME) == "aws_bedrockagentcore_runtime"
        assert (
            _generic_cloudformation_spelling(Kind.OAUTH2_CREDENTIAL_PROVIDER)
            == "aws_bedrockagentcore_o_auth2_credential_provider"
        )

    @pytest.mark.parametrize("rule_id", RULE_IDS)
    def test_a_rule_tests_what_it_is_meant_to(self, rule_id: str) -> None:
        kinds, values = INTENT[rule_id]
        wanted = dict(_wanted(BY_ID[rule_id]))
        named = wanted.pop("kind", ())
        assert sorted(named) == sorted(kinds)
        if not kinds:
            assert wanted.pop("is_agentcore_execution_role") == (True,)
        assert set(wanted) == set(values)
        for name, value in values.items():
            (held,) = wanted[name]
            assert held is value or (held == value and type(held) is type(value)), name

    def test_every_rule_has_a_stated_intent(self) -> None:
        assert set(INTENT) == set(EXPECTED)

    def test_no_two_rules_test_the_same_thing(self) -> None:
        seen = {}
        for rule in RULES:
            key = (rule.resource_type, tuple(sorted(_wanted(rule).items())))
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

    def test_does_not_fire_on_any_other_value_of_a_fact(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        wanted = _wanted(rule)
        checked = 0
        for resource_type, tc in _firing_cases(rule):
            for name, accepted in wanted.items():
                if name == "kind":
                    continue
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
                if name == "kind":
                    continue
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
            raw = {name: value for name, value in tc.items() if name != "kind"}
            assert _fired(resource_type, raw) == set()

    def test_does_not_fire_on_a_sibling_kind(self, rule_id: str) -> None:
        rule = BY_ID[rule_id]
        wanted = {name: values[0] for name, values in _wanted(rule).items() if name != "kind"}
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
        for gate in (False, UNKNOWN):
            ungated = {**finding, "is_agentcore_execution_role": gate}
            assert _fired(ROLE_TYPE, {"_tc": ungated}) == set()
        # a role as every existing fixture has it: no derived facts at all
        assert _fired(ROLE_TYPE, {"assume_role_policy": "{}", "name": "app"}) == set()

    def test_no_other_builtin_rule_fires_on_an_agentcore_node(self) -> None:
        others = [rule for rule in load_all_rules() if rule.id not in EXPECTED]
        assert len(others) >= 220
        for kind in Kind:
            for resource_type in _node_types(kind):
                node = _node(resource_type, {"_tc": _base_facts(kind)})
                assert [rule.id for rule in others if matches_rule(rule, node)] == []


# ---------------------------------------------------------------------------
# Through the engine
# ---------------------------------------------------------------------------


def _resource(resource_type: str, name: str, tc: dict[str, Any]) -> ParsedResource:
    return ParsedResource(
        resource_type=resource_type,
        address=f"{resource_type}.{name}",
        name=name,
        provider="aws",
        properties={"_tc": tc},
    )


def _stack(*, hardened: bool) -> ParsedOutput:
    gateway = model.Gateway(
        inbound_auth=model.InboundAuth.CUSTOM_JWT if hardened else model.InboundAuth.NONE,
        jwt_issuer_only=model.TriState.FALSE,
        policy_engine_mode=(
            model.PolicyEngineMode.ENFORCE if hardened else model.PolicyEngineMode.NONE
        ),
        policy_engine=None,
        debug_exceptions=model.TriState.of(not hardened),
        uses_customer_managed_key=model.TriState.of(hardened),
        execution_role="aws_iam_role.gateway",
    )
    target = model.GatewayTarget(
        target_kind=(model.TargetKind.MCP_LAMBDA if hardened else model.TargetKind.MCP_SERVER),
        credential_provider_type=(
            model.CredentialProviderType.OAUTH
            if hardened
            else model.CredentialProviderType.GATEWAY_IAM_ROLE
        ),
        gateway="aws_bedrockagentcore_gateway.tools",
        lambda_function=None,
        runtime=None,
    )
    role = model.IamRoleFacts(
        is_agentcore_execution_role=model.TriState.TRUE,
        trust_has_source_condition=model.TriState.of(hardened),
        grants_all_agentcore_actions=model.TriState.of(not hardened),
        allows_user_id_token=model.TriState.FALSE,
        attaches_full_access_policy=model.TriState.FALSE,
        shared_by_agentcore_resources=model.TriState.FALSE,
    )
    return ParsedOutput(
        resources=[
            _resource("aws_bedrockagentcore_gateway", "tools", gateway.to_facts()),
            _resource("aws_bedrockagentcore_gateway_target", "search", target.to_facts()),
            _resource("aws_iam_role", "gateway", role.to_facts()),
        ],
        format_type="test",
    )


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
            ("aws_bedrockagentcore_gateway.tools", "AGENTCORE_GATEWAY_NO_AUTH"),
            ("aws_bedrockagentcore_gateway.tools", "AGENTCORE_GATEWAY_NO_POLICY_ENGINE"),
            ("aws_bedrockagentcore_gateway.tools", "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS"),
            ("aws_bedrockagentcore_gateway.tools", "AGENTCORE_GATEWAY_NO_CMK"),
            ("aws_bedrockagentcore_gateway_target.search", "AGENTCORE_TARGET_REMOTE_MCP_SERVER"),
            (
                "aws_bedrockagentcore_gateway_target.search",
                "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS",
            ),
            ("aws_iam_role.gateway", "AGENTCORE_ROLE_SERVICE_WILDCARD"),
            ("aws_iam_role.gateway", "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION"),
        }

    def test_its_hardened_twin_gets_none(self) -> None:
        assert _threats(_stack(hardened=True)) == set()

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


def test_the_rule_file_sits_where_the_package_data_ships_rules() -> None:
    """Rule files ship as package data of the rules package; this one sits beside them."""
    siblings = {path.name for path in Path(RULE_FILE.parent).glob("*.yml")}
    assert {"iam.yml", "s3.yml", "bedrock_agentcore.yml"} <= siblings

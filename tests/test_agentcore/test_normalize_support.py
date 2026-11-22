"""What the normalizer tests share: the fixtures in every form, and the condition names.

This module holds no test. It reads the AgentCore fixtures the way a scan does, through
``detect_and_parse``, the graph and the engine, and keeps each result for the session,
and it holds the one mapping from the condition names of the intent files to rule ids.
"""

from __future__ import annotations

import copy
import functools
import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from threatcode.agentcore import model
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import TC_KEY
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import BUILTIN_RULES_DIR, Rule, load_rules_from_file
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedOutput

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"
# The fixtures with an intent: one stack each, written as two templates and a plan
NAMES: tuple[str, ...] = tuple(sorted(path.parent.name for path in FIXTURES.glob("*/intent.json")))

# The three forms of a fixture a scan reads, by the key the intent's address map uses
FORMS: Mapping[str, str] = {
    "json": "template.json",
    "yaml": "template.yml",
    "terraform": "plan.json",
}
CLOUDFORMATION_FORMS = ("json", "yaml")
# The Terraform source, read without a plan: every expression in it is unknown
RAW_TERRAFORM = "main.tf"

RULE_FILE = BUILTIN_RULES_DIR / "aws" / "bedrock_agentcore.yml"
RULES: tuple[Rule, ...] = tuple(load_rules_from_file(RULE_FILE))
RULE_IDS = frozenset(rule.id for rule in RULES)
# The rules on an IAM role. Their facts are written by the role pass, not by the normalizer
ROLE_RULE_IDS = frozenset(rule.id for rule in RULES if rule.resource_type == "aws_iam_role")
RESOURCE_RULE_IDS = RULE_IDS - ROLE_RULE_IDS

# The condition names of the intent files (tests/fixtures/agentcore/README.md), each with
# the rule that reports it. One condition, one rule.
CONDITION_RULES: Mapping[str, str] = {
    "gateway.no_inbound_auth": "AGENTCORE_GATEWAY_NO_AUTH",
    "gateway.authenticate_only": "AGENTCORE_GATEWAY_AUTHENTICATE_ONLY",
    "gateway.no_policy_engine": "AGENTCORE_GATEWAY_NO_POLICY_ENGINE",
    "gateway.policy_engine_log_only": "AGENTCORE_GATEWAY_POLICY_ENGINE_LOG_ONLY",
    "gateway.debug_exception_level": "AGENTCORE_GATEWAY_DEBUG_EXCEPTIONS",
    "gateway.jwt_without_audience_or_client": "AGENTCORE_JWT_ISSUER_ONLY",
    "gateway.no_customer_managed_key": "AGENTCORE_GATEWAY_NO_CMK",
    "target.remote_mcp_server": "AGENTCORE_TARGET_REMOTE_MCP_SERVER",
    "target.gateway_role_credentials": "AGENTCORE_TARGET_GATEWAY_ROLE_CREDENTIALS",
    "target.static_api_key": "AGENTCORE_TARGET_STATIC_API_KEY",
    "runtime.public_network": "AGENTCORE_RUNTIME_PUBLIC_NETWORK",
    "runtime.secret_in_environment": "AGENTCORE_RUNTIME_SECRET_IN_ENV",
    "runtime.resource_policy_open": "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL",
    "code_interpreter.public_network": "AGENTCORE_CODE_INTERPRETER_PUBLIC_NETWORK",
    "code_interpreter.execution_role_attached": "AGENTCORE_CODE_INTERPRETER_EXECUTION_ROLE",
    "browser.public_network": "AGENTCORE_BROWSER_PUBLIC_NETWORK",
    "browser.execution_role_attached": "AGENTCORE_BROWSER_EXECUTION_ROLE",
    "memory.no_customer_managed_key": "AGENTCORE_MEMORY_NO_CMK",
    "policy.log_only_enforcement": "AGENTCORE_POLICY_LOG_ONLY",
    "policy.validation_findings_ignored": "AGENTCORE_POLICY_VALIDATION_IGNORED",
    "policy.permit_all": "AGENTCORE_POLICY_PERMITS_EVERYTHING",
    "role.agentcore_wildcard": "AGENTCORE_ROLE_SERVICE_WILDCARD",
    "role.user_id_token_allowed": "AGENTCORE_ROLE_USER_ID_TOKEN",
    "role.trust_without_source_conditions": "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
    "role.full_access_managed_policy": "AGENTCORE_ROLE_FULL_ACCESS_POLICY",
    "role.shared_by_agents": "AGENTCORE_ROLE_SHARED",
}


@functools.cache
def intent(name: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / name / "intent.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@functools.cache
def parsed(name: str, file: str) -> ParsedOutput:
    """A file of a fixture, parsed once. Do not change what it returns."""
    return detect_and_parse(FIXTURES / name / file)


@functools.cache
def graph(name: str, file: str) -> InfraGraph:
    return InfraGraph.from_parsed(parsed(name, file))


@functools.cache
def report(name: str, file: str) -> ThreatReport:
    return HybridEngine().analyze(graph(name, file), input_file=f"{name}/{file}")


def loaded(name: str, file: str) -> dict[str, Any]:
    """A file of a fixture as the loader hands it to its parser: a copy to change freely."""
    from threatcode.parsers.loading import load_yaml, node_budget, to_plain_tree

    content = (FIXTURES / name / file).read_text(encoding="utf-8")
    if file.endswith(".json"):
        tree = to_plain_tree(json.loads(content), max_nodes=node_budget(len(content)))
    else:
        (tree,) = load_yaml(content, source_name=file)
    assert isinstance(tree, dict)
    return copy.deepcopy(tree)


def names_by_address(name: str, form: str) -> dict[str, str]:
    """The address of each resource in one form of a fixture, mapped to its name in the intent."""
    return {entry[form]: logical for logical, entry in intent(name)["addresses"].items()}


def kind_of(name: str, logical: str) -> Kind | None:
    """The kind of a resource of a fixture by its CloudFormation type; None if not AgentCore."""
    return model.kind_of_cloudformation_type(intent(name)["addresses"][logical]["type"])


def facts(name: str, form: str) -> dict[str, dict[str, Any]]:
    """The derived facts of every resource of a fixture that has any, by its intent name.

    A fact that holds the address of another resource holds that resource's intent name
    here, so that the three forms can be compared.
    """
    by_address = names_by_address(name, form)
    found: dict[str, dict[str, Any]] = {}
    for resource in parsed(name, FORMS[form]).resources:
        stored = resource.properties.get(TC_KEY)
        if stored is None:
            continue
        logical = by_address[resource.address]
        found[logical] = {
            key: by_address.get(value, value) if isinstance(value, str) else value
            for key, value in stored.items()
        }
    return found


def fired(name: str, form: str, rule_ids: frozenset[str] = RULE_IDS) -> set[tuple[str, str]]:
    """The AgentCore rules that fire on a fixture, as (rule id, intent name of the resource)."""
    by_address = names_by_address(name, form)
    return {
        (threat.rule_id, by_address.get(threat.resource_address, threat.resource_address))
        for threat in report(name, FORMS[form]).threats
        if threat.rule_id in rule_ids
    }


def dialect_of(form: str) -> str:
    """The dialect an intent names for a form: ``cloudformation`` or ``terraform``."""
    return "cloudformation" if form in CLOUDFORMATION_FORMS else "terraform"


def expected(
    name: str, rule_ids: frozenset[str] = RULE_IDS, form: str | None = None
) -> set[tuple[str, str]]:
    """What the intent of a fixture says must fire, as (rule id, intent name of the resource).

    With ``form``, without the conditions the intent says that dialect cannot determine
    (``unknown_in``): the fact is unknown there, and a rule fires on a definite value only.
    """
    return {
        (CONDITION_RULES[item["condition"]], item["resource"])
        for item in intent(name)["conditions"]
        if CONDITION_RULES[item["condition"]] in rule_ids
        and (form is None or dialect_of(form) not in item.get("unknown_in", {}))
    }


def role_facts_have_landed() -> bool:
    """Whether the role pass writes the facts of IAM roles yet.

    That is another piece of work. Until it is merged no role carries a fact, the rules
    on roles cannot fire, and what the intents say about roles cannot be compared.
    """
    nodes = graph("shared_wildcard_role", FORMS["json"]).nodes.values()
    return any(TC_KEY in node.properties for node in nodes if node.resource_type == "aws_iam_role")


def agentcore_resources(template: Mapping[str, Any]) -> Iterator[tuple[str, Kind, dict[str, Any]]]:
    """The AgentCore resources of a CloudFormation template: logical id, kind, definition."""
    for logical_id, definition in template["Resources"].items():
        kind = model.kind_of_cloudformation_type(definition.get("Type"))
        if kind is not None:
            yield logical_id, kind, definition

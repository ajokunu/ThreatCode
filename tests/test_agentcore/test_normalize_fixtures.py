"""The normalizer on the AgentCore fixtures: every stack, in every form it is written in.

Each fixture is one stack as CloudFormation JSON, CloudFormation YAML and a Terraform
plan, with an intent that says what a correct analysis reports. These tests read the
three forms the way a scan does and show that:

- the derived facts of a resource are the same in all three under the address map of
  the intent, and where Terraform does not know what CloudFormation knows the places
  are exactly the ones listed here;
- the rules that fire are the conditions the intent lists, and nothing it rules out;
- a rule fires on the kind of resource it names and on no other;
- the trust zones put an anonymous gateway and a remote MCP server on the internet,
  and the boundary findings they add are the ones listed here.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.test_fixture_templates import (
    CONDITIONS,
    DOCUMENTATION_ACCOUNTS,
    _references,
    _schema_problems,
)
from tests.test_agentcore.test_normalize_support import (
    CONDITION_RULES,
    FIXTURES,
    FORMS,
    NAMES,
    resource_rule_ids,
    role_rule_ids,
    rule_ids,
    rules,
)
from threatcode.agentcore import model, snapshots, tc_facts
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import TC_KEY, UNKNOWN, Dialect, derivation_plan
from threatcode.agentcore.tc_facts import FactType
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.ir.nodes import TrustZone
from threatcode.models.threat import ThreatSource
from threatcode.parsers import detect_and_parse

REPO = Path(__file__).resolve().parents[2]

# Where the Terraform plan of a fixture leaves a fact unknown that the templates
# determine, as (fixture, resource, fact), each with the reason. Any other difference
# between the three forms of a fixture is a defect.
TERRAFORM_UNKNOWN: dict[tuple[str, str, str], str] = {
    ("hardened_gateway", "lookup_policy", "enforcement_mode"): (
        "aws_bedrockagentcore_policy has no enforcement_mode argument (fact "
        "tf.policy.no-enforcement-mode), so the mode of a Terraform policy is unknown"
    ),
    ("harness", "research_harness", "has_literal_secret_env"): (
        "the provider computes environment_variables of a harness that sets none: the plan "
        "marks the map as known after apply with no expression in the configuration"
    ),
}

# Where the Terraform plan of a fixture determines a fact the templates leave unknown, as
# (fixture, resource, fact), each with the reason: only a plan over deployed
# infrastructure states as text what a template writes as a reference
TERRAFORM_KNOWS: dict[tuple[str, str, str], str] = {
    ("deployed_stack", "ledger_runtime", "has_literal_secret_env"): (
        "the environment variable holds the secret's ARN, by reference in the templates "
        "and as the text the deployed stack has in the plan: a literal that is no "
        "credential, so the plan proves the fact false where the templates cannot"
    ),
}

# The conditions no fixture makes hold; tests/fixtures/agentcore/README.md lists them. The
# rules for them fire in tests/test_agentcore/test_normalize.py on templates written there.
CONDITIONS_WITHOUT_FIXTURE = frozenset(
    {
        "gateway.authenticate_only",
        "gateway.policy_engine_log_only",
        "gateway.debug_exception_level",
        "gateway.jwt_without_audience_or_client",
        "target.static_api_key",
        "runtime.secret_in_environment",
        "code_interpreter.public_network",
        "policy.log_only_enforcement",
        "policy.validation_findings_ignored",
        "policy.permit_all",
        "role.agentcore_wildcard",
        "role.full_access_managed_policy",
    }
)


def _rule_kinds(rule_id: str) -> frozenset[Kind]:
    """The kinds of resource a rule names by its exact Terraform types."""
    (rule,) = (rule for rule in rules() if rule.id == rule_id)
    kinds = [model.kind_of_terraform_type(type_name) for type_name in rule.resource_types]
    assert all(kind not in (None, Kind.OTHER) for kind in kinds), (rule_id, rule.resource_types)
    return frozenset(kind for kind in kinds if kind is not None)


# -- The plans ---------------------------------------------------------------------------


# The fixtures whose plan.json is a plan over deployed infrastructure, which the plan
# script cannot make: it is derived from the plan the script made, plan.create.json
DERIVED_PLANS = {"deployed_stack": "tests/test_agentcore/test_normalize_deployed.py"}


def _made_by_terraform(name: str) -> str:
    return "plan.create.json" if name in DERIVED_PLANS else "plan.json"


@pytest.mark.parametrize("name", NAMES)
def test_a_fixture_has_a_plan_that_terraform_made(name: str) -> None:
    made = _made_by_terraform(name)
    plan = json.loads((FIXTURES / name / made).read_text(encoding="utf-8"))
    provenance_file = made.removesuffix(".json") + ".provenance.json"
    provenance = json.loads((FIXTURES / name / provenance_file).read_text(encoding="utf-8"))

    assert provenance["generated_by"] == "scripts/regen_terraform_fixtures.sh"
    assert provenance["source"] == f"tests/fixtures/agentcore/{name}"
    assert provenance["terraform_version"] == plan["terraform_version"]
    assert provenance["provider"]["version"] == model.TERRAFORM_PROVIDER_VERSION
    assert support.parsed(name, FORMS["terraform"]).format_type == "terraform_plan"


@pytest.mark.parametrize("name", NAMES)
def test_the_plan_holds_every_resource_the_intent_maps(name: str) -> None:
    # 1.0.0 lists a data source among the resources, as context
    parsed = support.parsed(name, "plan.json").resources
    addresses = {resource.address for resource in parsed if resource.mode == "managed"}
    intent = support.intent(name)
    mapped = {entry["terraform"] for entry in intent["addresses"].values()}
    only_terraform = {entry["address"] for entry in intent.get("terraform_only", [])}

    assert mapped <= addresses
    assert addresses - mapped == only_terraform


def test_the_regeneration_script_lists_every_fixture() -> None:
    script = (REPO / "scripts" / "regen_terraform_fixtures.sh").read_text(encoding="utf-8")
    for name in NAMES:
        made = _made_by_terraform(name)
        entry = f'"{name}|tests/fixtures/agentcore/{name}|tests/fixtures/agentcore/{name}/{made}"'
        assert entry in script, name


@pytest.mark.parametrize("name", sorted(DERIVED_PLANS))
def test_a_derived_plan_says_so_and_is_not_one_the_script_compares(name: str) -> None:
    """The script's --check would compare the derived plan with Terraform's own and fail."""
    script = (REPO / "scripts" / "regen_terraform_fixtures.sh").read_text(encoding="utf-8")
    provenance = json.loads((FIXTURES / name / "plan.provenance.json").read_text(encoding="utf-8"))
    plan = json.loads((FIXTURES / name / "plan.json").read_text(encoding="utf-8"))

    assert f"tests/fixtures/agentcore/{name}/plan.json" not in script
    assert provenance["generated_by"] == DERIVED_PLANS[name]
    assert f"tests/fixtures/agentcore/{name}/plan.create.json" in provenance["derived_from"]
    # Review G: what Terraform made is the create plan, and the timestamp is its time
    create = json.loads((FIXTURES / name / "plan.create.json").read_text(encoding="utf-8"))
    made = provenance["made_by_terraform"]
    assert made["file"] == f"tests/fixtures/agentcore/{name}/plan.create.json"
    assert made["terraform_version"] == plan["terraform_version"] == create["terraform_version"]
    assert made["provider"]["version"] == model.TERRAFORM_PROVIDER_VERSION
    assert "commands" not in provenance
    assert plan["timestamp"] == create["timestamp"]
    copied = provenance["copied_unchanged_from_plan_create"]
    assert copied["timestamp"].startswith(f"{plan['timestamp']}: the time Terraform made ")
    assert support.parsed(name, FORMS["terraform"]).format_type == "terraform_plan"


# -- The same facts in every form --------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_both_templates_give_the_same_facts(name: str) -> None:
    assert support.facts(name, "json") == support.facts(name, "yaml")


@pytest.mark.parametrize("name", NAMES)
def test_every_agentcore_resource_carries_the_facts_of_its_kind(name: str) -> None:
    for form in FORMS:
        found = support.facts(name, form)
        for logical in support.intent(name)["addresses"]:
            kind = support.kind_of(name, logical)
            if kind is None:
                assert logical not in found or model.KIND_FACT not in found[logical], logical
                continue
            carried = {item.name for item in tc_facts.facts_of_kind(kind)}
            assert set(found[logical]) == carried, (form, logical)
            assert found[logical][model.KIND_FACT] == kind.value, (form, logical)


def test_the_plan_gives_the_facts_of_the_templates_or_unknown() -> None:
    """Terraform may not know what CloudFormation knows; it never says the opposite.

    Where a plan over deployed infrastructure knows more, the difference is listed.
    """
    differing: set[tuple[str, str, str]] = set()
    knowing: set[tuple[str, str, str]] = set()
    for name in NAMES:
        templates = support.facts(name, "json")
        plan = support.facts(name, "terraform")
        assert set(plan) == set(templates), name
        for logical, stated in templates.items():
            for fact, value in stated.items():
                planned = plan[logical][fact]
                if planned == value and type(planned) is type(value):
                    continue
                if value == UNKNOWN:
                    knowing.add((name, logical, fact))
                    continue
                assert planned == UNKNOWN, (name, logical, fact, value, planned)
                differing.add((name, logical, fact))

    assert differing == set(TERRAFORM_UNKNOWN)
    assert knowing == set(TERRAFORM_KNOWS)


@pytest.mark.parametrize("name", NAMES)
def test_a_reference_fact_names_the_resource_the_template_refers_to(name: str) -> None:
    """Read from the template as it is written, not from what the parser resolved."""
    template = support.loaded(name, "template.json")
    by_address = support.names_by_address(name, "json")
    found = support.facts(name, "json")
    checked = 0
    for logical_id, kind, definition in support.agentcore_resources(template):
        for fact, reading in derivation_plan(Dialect.CLOUDFORMATION, kind):
            if fact.type is not FactType.REFERENCE:
                continue
            value: Any = definition.get("Properties", {})
            for step in reading.path.split("."):
                value = value.get(step) if isinstance(value, dict) else None
            targets = {target for target, _ in _references(value)} & set(template["Resources"])
            wanted = by_address[targets.pop()] if len(targets) == 1 else UNKNOWN
            assert found[by_address[logical_id]][fact.name] == wanted, (logical_id, fact.name)
            checked += wanted != UNKNOWN
    assert checked, "the fixture has no reference to check"


def test_a_role_per_instance_is_the_execution_role_of_its_own_agent() -> None:
    """The for_each fixture of the reference work: each agent runs as its own role."""
    resources = support.parsed("for_each_roles", "plan.json").resources
    runtimes = {
        resource.address: support.facts_in(resource.properties)
        for resource in resources
        if resource.resource_type == "aws_bedrockagentcore_agent_runtime"
    }

    assert len(runtimes) >= 2
    for address, stored in runtimes.items():
        key = address[address.index("[") :]
        assert stored["execution_role"] == f"aws_iam_role.agent{key}", address


def test_a_runtime_inside_a_module_names_the_role_of_its_module() -> None:
    resources = support.parsed("nested_module", "plan.json").resources
    runtimes = [
        resource
        for resource in resources
        if resource.resource_type == "aws_bedrockagentcore_agent_runtime"
    ]

    assert runtimes
    for runtime in runtimes:
        role = support.facts_in(runtime.properties)["execution_role"]
        module = runtime.address.rsplit(".aws_bedrockagentcore_agent_runtime.", 1)[0]
        assert module.startswith("module.agent[")
        assert role.startswith(f"{module}.") and ".aws_iam_role." in role, runtime.address


def test_a_raw_terraform_file_knows_what_its_literals_say_and_nothing_else() -> None:
    """Without a plan every expression is unknown, so a reference fact and "is it set" are too."""
    for name in NAMES:
        plan = support.facts(name, "terraform")
        by_address = support.names_by_address(name, "terraform")
        for resource in support.parsed(name, support.RAW_TERRAFORM).resources:
            stored = support.stored_facts(resource.properties)
            if stored is None:
                continue
            planned = plan[by_address[resource.address]]
            assert set(stored) == set(planned), resource.address
            for fact, value in stored.items():
                if tc_facts.fact(fact).type is FactType.REFERENCE:
                    assert value == UNKNOWN, (name, resource.address, fact)
                elif value != UNKNOWN and planned[fact] != UNKNOWN:
                    assert value == planned[fact], (name, resource.address, fact)


# -- The rules that fire -----------------------------------------------------------------


def test_every_condition_of_the_intents_has_one_rule_and_every_rule_one_condition() -> None:
    assert set(CONDITION_RULES) == set(CONDITIONS)
    assert sorted(CONDITION_RULES.values()) == sorted(rule_ids())
    used = {item["condition"] for name in NAMES for item in support.intent(name)["conditions"]}
    assert used <= set(CONDITION_RULES)


def test_the_rules_no_fixture_makes_fire_are_the_ones_listed() -> None:
    used = {item["condition"] for name in NAMES for item in support.intent(name)["conditions"]}

    assert set(CONDITION_RULES) - used == CONDITIONS_WITHOUT_FIXTURE
    for name in NAMES:
        for form in FORMS:
            fired = {rule_id for rule_id, _ in support.fired(name, form)}
            assert not fired & {CONDITION_RULES[c] for c in CONDITIONS_WITHOUT_FIXTURE}, name


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("name", NAMES)
def test_the_rules_on_agentcore_resources_fire_as_the_intent_says(name: str, form: str) -> None:
    wanted = support.expected(name, resource_rule_ids(), form)

    assert support.fired(name, form, resource_rule_ids()) == wanted


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("name", NAMES)
def test_the_rules_on_roles_fire_as_the_intent_says(name: str, form: str) -> None:
    assert support.fired(name, form, role_rule_ids()) == support.expected(
        name, role_rule_ids(), form
    )


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("name", ["scoped_roles", "hardened_gateway"])
def test_a_fixed_fixture_fires_only_what_its_intent_allows(name: str, form: str) -> None:
    assert support.fired(name, form) <= support.expected(name, form=form)


@pytest.mark.parametrize("name", NAMES)
def test_nothing_the_intent_rules_out_is_reported(name: str) -> None:
    ruled_out = {
        (CONDITION_RULES[item["condition"]], item["resource"])
        for item in support.intent(name)["must_not_report"]
        if "condition" in item and "resource" in item
    }
    for form in FORMS:
        assert not support.fired(name, form) & ruled_out, form


@pytest.mark.parametrize("name", NAMES)
def test_a_rule_fires_on_the_kind_it_names_and_on_no_sibling(name: str) -> None:
    for form in FORMS:
        for rule_id, logical in support.fired(name, form, resource_rule_ids()):
            assert support.kind_of(name, logical) in _rule_kinds(rule_id), (form, rule_id, logical)


def test_the_fixtures_hold_sibling_kinds_for_the_rules_to_tell_apart() -> None:
    """A gateway type is a prefix of the gateway target type, and both are in one stack."""
    kinds = {
        logical: support.kind_of("anonymous_gateway", logical)
        for logical in support.intent("anonymous_gateway")["addresses"]
    }
    assert {Kind.GATEWAY, Kind.GATEWAY_TARGET} <= set(kinds.values())

    for form in FORMS:
        nodes = support.graph("anonymous_gateway", FORMS[form]).nodes.values()
        types = {node.resource_type for node in nodes}
        assert {"aws_bedrockagentcore_gateway", "aws_bedrockagentcore_gateway_target"} <= types
        for rule_id, logical in support.fired("anonymous_gateway", form):
            gateway_rule = _rule_kinds(rule_id) == {Kind.GATEWAY}
            assert gateway_rule == (kinds[logical] is Kind.GATEWAY), (form, rule_id, logical)


def test_a_template_and_a_plan_give_a_resource_the_same_type() -> None:
    """The explicit type table: CloudFormation's Runtime is Terraform's agent_runtime."""
    for name in NAMES:
        by_form = {
            form: {
                support.names_by_address(name, form)[node.id]: node.resource_type
                for node in support.graph(name, FORMS[form]).nodes.values()
                if node.id in support.names_by_address(name, form)
            }
            for form in FORMS
        }
        for logical in support.intent(name)["addresses"]:
            if support.kind_of(name, logical) is not None:
                types = {by_form[form][logical] for form in FORMS}
                assert len(types) == 1 and types.pop().startswith(model.TERRAFORM_PREFIX), logical


# -- The conditions no fixture with an intent makes hold -----------------------------------

# One more stack, in tests/fixtures/agentcore_normalize: a template and the plan Terraform
# made of its twin. It makes the conditions of CONDITIONS_WITHOUT_FIXTURE hold that are
# about an AgentCore resource, and it holds the kinds no fixture with an intent holds.
REMAINING = FIXTURES.parent / "agentcore_normalize" / "remaining_conditions"
REMAINING_FORMS = {"json": "template.json", "terraform": "plan.json"}

# The facts of every AgentCore resource of the stack, as the template gives them
REMAINING_FACTS: dict[str, dict[str, Any]] = {
    "policy_engine": {"kind": "policy_engine", "uses_customer_managed_key": False},
    "orders_gateway": {
        "kind": "gateway",
        "inbound_auth": "custom_jwt",
        "jwt_issuer_only": True,
        "execution_role": "gateway_role",
        "policy_engine_mode": "log_only",
        "policy_engine": "policy_engine",
        "debug_exceptions": True,
        "uses_customer_managed_key": False,
    },
    "forwarding_gateway": {
        "kind": "gateway",
        "inbound_auth": "authenticate_only",
        "jwt_issuer_only": False,
        "execution_role": "forwarding_gateway_role",
        "policy_engine_mode": "none",
        "policy_engine": "unknown",
        "debug_exceptions": False,
        "uses_customer_managed_key": False,
    },
    "partner_api_target": {
        "kind": "gateway_target",
        "target_kind": "mcp_open_api_schema",
        "credential_provider_type": "api_key",
        "gateway": "orders_gateway",
        "lambda_function": "unknown",
        "runtime": "unknown",
    },
    "permit_all_policy": {
        "kind": "policy",
        "policy_engine": "policy_engine",
        "enforcement_mode": "log_only",
        "ignores_validation_findings": True,
        "permits_everything": True,
    },
    "orders_runtime": {
        "kind": "runtime",
        "inbound_auth": "aws_iam",
        "jwt_issuer_only": False,
        "network_mode": "public",
        "has_literal_secret_env": True,
        "execution_role": "agent_role",
    },
    "orders_endpoint": {"kind": "runtime_endpoint", "runtime": "orders_runtime"},
    "open_policy": {
        "kind": "resource_policy",
        "attached_to": "orders_runtime",
        "allows_any_principal": True,
        "attached_to_inbound_auth": "aws_iam",
    },
    "scratch_interpreter": {
        "kind": "code_interpreter",
        "network_mode": "public",
        "execution_role": "unknown",
        "has_execution_role": False,
    },
    "orders_identity": {"kind": "workload_identity"},
}
# The one fact of the stack a plan cannot know: Terraform has no argument for it
REMAINING_TERRAFORM_UNKNOWN = {("permit_all_policy", "enforcement_mode")}


def _remaining_expected() -> dict[str, Any]:
    data = json.loads((REMAINING / "expected.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _remaining(form: str) -> tuple[dict[str, dict[str, Any]], set[tuple[str, str]]]:
    """The facts of the stack and the AgentCore rules that fire on it, by expected name."""
    by_address = {
        entry[form]: logical for logical, entry in _remaining_expected()["addresses"].items()
    }
    parsed = detect_and_parse(REMAINING / REMAINING_FORMS[form])
    facts = {
        by_address[resource.address]: {
            key: by_address.get(value, value) if isinstance(value, str) else value
            for key, value in support.facts_in(resource.properties).items()
        }
        for resource in parsed.resources
        if TC_KEY in resource.properties
    }
    found = HybridEngine().analyze(InfraGraph.from_parsed(parsed), input_file=form)
    fired = {
        (threat.rule_id, by_address[threat.resource_address])
        for threat in found.threats
        if threat.rule_id in rule_ids()
    }
    return facts, fired


def test_the_remaining_stack_is_written_in_the_properties_of_the_vendored_schemas() -> None:
    template = json.loads((REMAINING / "template.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    for logical_id, definition in template["Resources"].items():
        type_name = definition["Type"]
        assert snapshots.has_resource_type(type_name), logical_id
        properties = definition["Properties"]
        problems.extend(f"{logical_id}: {p}" for p in _schema_problems(type_name, "", properties))
        problems.extend(
            f"{logical_id}: required property {required} is not set"
            for required in snapshots.required_properties(type_name)
            if required not in properties
        )
    assert not problems, "\n".join(problems)


def test_the_remaining_stack_names_no_account_but_the_documentation_ones() -> None:
    for path in sorted(REMAINING.iterdir()):
        text = path.read_text(encoding="utf-8")
        numbers = {number for number in re.findall(r"\d+", text) if len(number) == 12}
        assert numbers <= DOCUMENTATION_ACCOUNTS, path
        assert not re.search(r"/(Users|home|root|private/tmp|var/folders)/", text), path


def test_the_remaining_stack_has_the_facts_written_here_in_both_dialects() -> None:
    template, _ = _remaining("json")
    plan, _ = _remaining("terraform")

    assert template == REMAINING_FACTS
    assert set(plan) == set(template)
    differing = {
        (logical, fact)
        for logical, stated in template.items()
        for fact, value in stated.items()
        if plan[logical][fact] != value
    }
    assert differing == REMAINING_TERRAFORM_UNKNOWN
    assert all(plan[logical][fact] == UNKNOWN for logical, fact in differing)


@pytest.mark.parametrize("form", REMAINING_FORMS)
def test_the_rules_on_the_remaining_stack_are_the_conditions_it_lists(form: str) -> None:
    wanted = {
        (CONDITION_RULES[item["condition"]], item["resource"])
        for item in _remaining_expected()["conditions"]
        if item.get("only", form) == form
    }
    _, fired = _remaining(form)

    assert fired == wanted
    for rule_id, logical in fired:
        kind = model.kind_of_cloudformation_type(
            _remaining_expected()["addresses"][logical]["type"]
        )
        assert kind in _rule_kinds(rule_id), (rule_id, logical)


def test_every_rule_on_an_agentcore_resource_fires_on_some_stack_in_both_dialects() -> None:
    """With the remaining stack no rule on an AgentCore resource is left without a fixture."""
    for form in REMAINING_FORMS:
        _, fired = _remaining(form)
        seen = {rule_id for rule_id, _ in fired}
        for name in NAMES:
            seen |= {rule_id for rule_id, _ in support.fired(name, form, resource_rule_ids())}
        missing = resource_rule_ids() - seen
        # A Terraform policy has no enforcement mode, so its rule cannot fire on a plan
        assert missing == ({"AGENTCORE_POLICY_LOG_ONLY"} if form == "terraform" else set()), form


def test_the_kinds_no_stack_holds_are_the_two_credential_providers() -> None:
    held = {
        model.kind_of_cloudformation_type(entry["type"])
        for entry in _remaining_expected()["addresses"].values()
    }
    for name in NAMES:
        held |= {support.kind_of(name, logical) for logical in support.intent(name)["addresses"]}

    assert set(Kind) - held == {
        Kind.OAUTH2_CREDENTIAL_PROVIDER,
        Kind.API_KEY_CREDENTIAL_PROVIDER,
        Kind.OTHER,
    }


# -- Trust zones -------------------------------------------------------------------------


def _zones(name: str, form: str) -> dict[str, TrustZone]:
    by_address = support.names_by_address(name, form)
    return {
        by_address[node.id]: node.trust_zone
        for node in support.graph(name, FORMS[form]).nodes.values()
        if node.id in by_address
    }


@pytest.mark.parametrize("form", FORMS)
def test_an_anonymous_gateway_and_a_remote_mcp_server_are_on_the_internet(form: str) -> None:
    anonymous = _zones("anonymous_gateway", form)
    hardened = _zones("hardened_gateway", form)
    behind_lambda = _zones("lambda_target_modify", form)

    assert anonymous["tools_gateway"] is TrustZone.INTERNET
    assert anonymous["partner_tools_target"] is TrustZone.INTERNET
    # With a JWT authorizer the gateway is an authenticated edge; its target is still remote
    assert hardened["tools_gateway"] is TrustZone.DMZ
    assert hardened["partner_tools_target"] is TrustZone.INTERNET
    # IAM inbound auth and a Lambda function behind it: nothing here is on the internet
    assert behind_lambda["tools_gateway"] is TrustZone.DMZ
    assert behind_lambda["lookup_target"] is TrustZone.PRIVATE


def test_the_zones_of_the_other_kinds_follow_the_zone_table() -> None:
    for name in NAMES:
        for form in FORMS:
            for logical, zone in _zones(name, form).items():
                kind = support.kind_of(name, logical)
                if kind in (None, Kind.GATEWAY, Kind.GATEWAY_TARGET):
                    continue
                expected = {
                    Kind.MEMORY: TrustZone.DATA,
                    Kind.POLICY: TrustZone.MANAGEMENT,
                    Kind.POLICY_ENGINE: TrustZone.MANAGEMENT,
                    Kind.RESOURCE_POLICY: TrustZone.MANAGEMENT,
                }.get(kind, TrustZone.PRIVATE)
                assert zone is expected, (name, form, logical)


def _boundary_changes(file: str) -> Counter[tuple[str, str, str, str]]:
    """What the zone table changes in the boundary findings of the fixtures.

    Each edge is judged twice: with every AgentCore node in the private zone, which is
    where a type without a zone is, and with the zones the nodes have now. A change is
    counted as (source type, target type, crossing before, crossing now).
    """

    # The branch's boundary severities; 1.0.0's engine judges a crossing its own way
    from threatcode.engine.hybrid import _boundary_severity  # type: ignore[attr-defined]

    def crossing(source: str, target: str) -> str:
        if source == target:
            return "none"
        return f"{source}->{target} {_boundary_severity(source, target).value}"

    changes: Counter[tuple[str, str, str, str]] = Counter()
    for directory in sorted(path for path in FIXTURES.iterdir() if (path / file).is_file()):
        found = support.graph(directory.name, file)
        for edge in found.edges:
            ends = (found.nodes[edge.source], found.nodes[edge.target])
            now = [node.trust_zone.value for node in ends]
            before = [
                TrustZone.PRIVATE.value
                if model.kind_of_terraform_type(node.resource_type) is not None
                else node.trust_zone.value
                for node in ends
            ]
            if crossing(*before) != crossing(*now):
                types = [node.resource_type.removeprefix("aws_bedrockagentcore_") for node in ends]
                changes[(types[0], types[1], crossing(*before), crossing(*now))] += 1
    return changes


def test_the_boundary_findings_the_zones_change_on_the_plans_are_these() -> None:
    """Every plan under tests/fixtures/agentcore, the two reference fixtures included.

    22 findings are new, one is now high, and nine keep their severity under another
    pair of zones.
    """
    medium_to_high = ("private->management medium", "internet->management high")
    assert _boundary_changes("plan.json") == {
        # An agent that refers to its memory now crosses into the data zone
        ("agent_runtime", "memory", "none", "private->data medium"): 13,
        ("memory", "aws_kms_key", "none", "data->private medium"): 2,
        # The role of a gateway that authenticates nobody
        ("gateway", "aws_iam_role", *medium_to_high): 1,
        # A gateway with inbound auth is an edge in the DMZ
        ("gateway", "aws_kms_key", "none", "dmz->private medium"): 1,
        ("gateway", "policy_engine", "none", "dmz->management medium"): 1,
        ("gateway_target", "gateway", "none", "internet->dmz medium"): 1,
        ("gateway_target", "gateway", "none", "private->dmz medium"): 1,
        ("policy", "gateway", "none", "management->dmz medium"): 1,
        # A resource policy names the runtime it governs, from the management zone
        ("resource_policy", "agent_runtime", "none", "management->private medium"): 1,
        ("policy_engine", "aws_kms_key", "none", "management->private medium"): 1,
        # Findings that were there before, under the zones the two ends have now
        (
            "aws_iam_role_policy",
            "memory",
            "management->private medium",
            "management->data medium",
        ): 7,
        ("gateway", "aws_iam_role", "private->management medium", "dmz->management medium"): 2,
    }


@pytest.mark.parametrize("file", ["template.json", "template.yml", "main.tf"])
def test_the_zones_add_no_boundary_finding_where_references_are_no_edges(file: str) -> None:
    """A template's references and a raw file's expressions are not dependency edges."""
    assert not _boundary_changes(file)


def test_the_boundary_findings_of_a_scan_are_the_crossings_of_the_graph() -> None:
    found = support.report("hardened_gateway", "plan.json")
    boundary = [threat for threat in found.threats if threat.source is ThreatSource.BOUNDARY]
    edges = support.graph("hardened_gateway", "plan.json").get_boundary_crossing_edges()

    assert len(boundary) == len(edges) == 6


# -- The recordings ----------------------------------------------------------------------


def test_no_recording_of_an_input_without_agents_holds_an_agentcore_resource() -> None:
    """Why those recordings cannot change: normalization touches AgentCore resources only.

    The fixtures of this directory are recorded too. Their recordings are named
    ``agentcore__...``, and they are the only ones that hold an AgentCore resource.
    """
    from tests.test_ir.test_golden import (  # type: ignore[attr-defined]
        AGENTCORE_GOLDEN_INPUTS,
        GOLDEN_INPUTS,
    )

    recordings = [path for path in (FIXTURES.parent / "golden").rglob("*") if path.is_file()]
    of_fixtures = [path for path in recordings if path.name.startswith("agentcore__")]
    of_other_inputs = [path for path in recordings if not path.name.startswith("agentcore__")]

    # A report in JSON, Markdown, SARIF and SVG for each input
    assert len(of_other_inputs) == 4 * len(GOLDEN_INPUTS)
    assert len(of_fixtures) == 4 * len(AGENTCORE_GOLDEN_INPUTS)
    for path in of_other_inputs:
        assert "bedrockagentcore" not in path.read_text(encoding="utf-8").lower(), path
    for path in of_fixtures:
        if path.name.endswith(".json.json"):
            assert "bedrockagentcore" in path.read_text(encoding="utf-8").lower(), path

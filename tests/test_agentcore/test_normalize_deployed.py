"""Reference facts on a plan of infrastructure that is already deployed.

A plan made in CI usually updates resources that exist. Their attributes are then known
when the plan is made: ``role_arn`` of a runtime is the text of the role's ARN, and the
configuration records beside it that the expression reads ``aws_iam_role.agent.arn``.
Review A found (finding F2) that the normalizer read only the resolved value, so every
reference fact of such a plan was unknown: the role of an agent, the gateway of a
target, the runtime of an endpoint, the engine of a gateway and the resource a resource
policy is attached to, and with the last one ``AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL``
could never fire.

What a value known at plan time proves about the resource it is: it reads one attribute
of one resource, and the plan states the same text for that attribute. A read alone is
no proof, because a root variable is known at plan time and refers to nothing:
``coalesce(var.role_arn, aws_iam_role.agent.arn)`` reads the role and may hold another
ARN. Every plan here goes through ``TerraformPlanParser``.
"""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_normalize import facts_of, nest, plan_of, reads
from threatcode.agentcore import model, tc_facts
from threatcode.agentcore.model import Kind
from threatcode.agentcore.normalize import (
    TC_KEY,
    UNKNOWN,
    Dialect,
    derivation_plan,
    normalize,
)
from threatcode.agentcore.tc_facts import DerivedFact, FactType, Reading
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir._build import text_scalar
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import (
    Access,
    AnyInstance,
    Certainty,
    MapValue,
    NodeAttribute,
    Unfollowed,
    UnknownReason,
)
from threatcode.parsers.terraform_plan import TerraformPlanParser

ACCOUNT = "123456789012"
ELSEWHERE = f"arn:aws:iam::{ACCOUNT}:role/brought-by-the-caller"

# The resource type each reference fact names, and its attribute the value is
TARGETS: dict[str, tuple[str, str]] = {
    "execution_role": ("aws_iam_role", "arn"),
    "gateway": ("aws_bedrockagentcore_gateway", "gateway_id"),
    "runtime": ("aws_bedrockagentcore_agent_runtime", "agent_runtime_arn"),
    "policy_engine": ("aws_bedrockagentcore_policy_engine", "policy_engine_arn"),
    "attached_to": ("aws_bedrockagentcore_agent_runtime", "agent_runtime_arn"),
    "lambda_function": ("aws_lambda_function", "arn"),
}


@dataclass(frozen=True)
class Reference:
    """One Terraform reading of a reference fact."""

    kind: Kind
    fact: DerivedFact
    reading: Reading

    @property
    def target(self) -> str:
        return f"{TARGETS[self.fact.name][0]}.deployed"

    @property
    def attribute(self) -> str:
        return TARGETS[self.fact.name][1]

    @property
    def text(self) -> str:
        return f"arn:aws:example::{ACCOUNT}:{self.fact.name}/deployed-0123456789"

    @property
    def id(self) -> str:
        return f"{self.kind.value}-{self.reading.path}"


def _references() -> Iterator[Reference]:
    for kind in Kind:
        if kind is Kind.OTHER:
            continue
        for fact, reading in derivation_plan(Dialect.TERRAFORM, kind):
            if fact.type is FactType.REFERENCE:
                yield Reference(kind, fact, reading)


REFERENCES = tuple(_references())


def test_every_reference_fact_has_a_target_here() -> None:
    named = {fact.name for fact in tc_facts.FACTS if fact.type is FactType.REFERENCE}
    assert {reference.fact.name for reference in REFERENCES} == named == set(TARGETS)


def planned(
    reference: Reference,
    value: str,
    expression: Any,
    *,
    target_values: dict[str, Any] | None = None,
    target_unknown: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The facts of the subject of a plan whose property holds ``value``, known."""
    values = nest(reference.reading.path, value, Dialect.TERRAFORM)
    expressions = nest(reference.reading.path, expression, Dialect.TERRAFORM)
    target = {
        "values": {"name": "deployed", **(target_values or {})},
        "unknown": target_unknown or {},
    }
    type_name = model.resource_type(reference.kind).terraform
    plan = plan_of(type_name, values, {}, expressions, others={reference.target: target})
    return facts_of(TerraformPlanParser(resolve=True).parse(plan), f"{type_name}.subject")


@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_a_known_value_is_the_resource_whose_known_attribute_it_equals(
    reference: Reference,
) -> None:
    found = planned(
        reference,
        reference.text,
        reads(f"{reference.target}.{reference.attribute}"),
        target_values={reference.attribute: reference.text},
    )

    assert found[reference.fact.name] == reference.target


@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_a_known_value_that_is_other_text_than_what_it_reads_is_unknown(
    reference: Reference,
) -> None:
    """``coalesce(var.x, target.attribute)`` with the variable set: the plan records the
    read of the target and not of the root variable, which refers to nothing."""
    found = planned(
        reference,
        ELSEWHERE,
        reads(f"{reference.target}.{reference.attribute}"),
        target_values={reference.attribute: reference.text},
    )

    assert found[reference.fact.name] == UNKNOWN


@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_a_known_value_beside_an_attribute_known_only_after_apply_is_unknown(
    reference: Reference,
) -> None:
    """The same expression in a plan that creates the target: the value is the variable,
    known, and the attribute it would be compared with is not."""
    found = planned(
        reference,
        ELSEWHERE,
        reads(f"{reference.target}.{reference.attribute}"),
        target_unknown={reference.attribute: True},
    )

    assert found[reference.fact.name] == UNKNOWN


@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_a_known_value_that_reads_two_resources_is_unknown(reference: Reference) -> None:
    found = planned(
        reference,
        reference.text,
        reads(f"{reference.target}.{reference.attribute}", "aws_iam_role.other.arn"),
        target_values={reference.attribute: reference.text},
    )

    assert found[reference.fact.name] == UNKNOWN


@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_a_known_value_that_reads_nothing_names_no_resource(reference: Reference) -> None:
    found = planned(
        reference,
        reference.text,
        {"constant_value": reference.text},
        target_values={reference.attribute: reference.text},
    )

    assert found[reference.fact.name] == UNKNOWN


@pytest.mark.parametrize("blank", ["", " ", "\t\n"], ids=["empty", "space", "tab-newline"])
@pytest.mark.parametrize("reference", REFERENCES, ids=[r.id for r in REFERENCES])
def test_blank_text_equal_to_the_blank_attribute_it_reads_is_unknown(
    reference: Reference, blank: str
) -> None:
    """Review G: blank text names nothing, so equal blank text proves no resource."""
    found = planned(
        reference,
        blank,
        reads(f"{reference.target}.{reference.attribute}"),
        target_values={reference.attribute: blank},
    )

    assert found[reference.fact.name] == UNKNOWN


NESTED = tuple(r for r in REFERENCES if "." in r.reading.path)


@pytest.mark.parametrize("reference", NESTED, ids=[r.id for r in NESTED])
def test_a_block_that_one_expression_assigns_as_a_whole_is_unknown(reference: Reference) -> None:
    """The plan records the read for the block, not for the property inside it."""
    first = reference.reading.path.split(".")[0]
    values = nest(reference.reading.path, reference.text, Dialect.TERRAFORM)
    expressions = {first: reads(f"{reference.target}.{reference.attribute}")}
    target = {"values": {"name": "deployed", reference.attribute: reference.text}}
    type_name = model.resource_type(reference.kind).terraform
    plan = plan_of(type_name, values, {}, expressions, others={reference.target: target})

    found = facts_of(TerraformPlanParser(resolve=True).parse(plan), f"{type_name}.subject")

    assert found[reference.fact.name] == UNKNOWN


# -- The reads the parser records, given to the hook directly -------------------------------

ROLE = "aws_iam_role.agent"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/agent"
RUNTIME = model.resource_type(Kind.RUNTIME).terraform


def role_of(reads_at: dict[tuple[Any, ...], tuple[Any, ...]], known: str | None = ROLE_ARN) -> Any:
    resolved = MapValue((("role_arn", text_scalar(ROLE_ARN)),))

    def known_text(address: str, attribute: str) -> str | None:
        return known if (address, attribute) == (ROLE, "arn") else None

    found = normalize(
        Dialect.TERRAFORM,
        RUNTIME,
        {"role_arn": ROLE_ARN},
        resolved,
        references=reads_at,
        known_text=known_text,
    )
    return support.facts_in(found.properties)["execution_role"]


def test_a_read_that_is_not_certain_with_unknown_reach_beside_it_is_the_resource() -> None:
    """The text decides, whatever the certainty of the read."""
    paired = NodeAttribute(ROLE, "arn", certainty=Certainty.CONDITIONAL)
    reach = AnyInstance("aws_iam_role.agent", (ROLE, "aws_iam_role.agent2"))

    assert role_of({("role_arn",): (paired, reach)}) == ROLE


def test_a_read_that_could_not_be_followed_is_unknown() -> None:
    local = Unfollowed(UnknownReason.LOCAL_VALUE, "local.role")

    assert role_of({("role_arn",): (NodeAttribute(ROLE, "arn"), local)}) == UNKNOWN


def test_a_read_of_a_whole_resource_is_unknown() -> None:
    """Also ``aws_iam_role.agent[each.key].arn``, where the plan does not name the
    attribute: a coverage limit, since there is no text to compare."""
    whole = NodeAttribute(ROLE, "", Access.OBJECT)

    assert role_of({("role_arn",): (whole,)}) == UNKNOWN


def test_a_read_recorded_only_above_the_property_is_unknown() -> None:
    """One expression that assigns a block as a whole: what each part of it reads is
    not recorded, so the part is not proven to be what the whole reads."""
    read = (NodeAttribute(ROLE, "arn"),)
    assert role_of({(): read}) == UNKNOWN
    assert role_of({(): read, ("role_arn",): read}) == UNKNOWN
    assert role_of({("role_arn",): read}) == ROLE


def test_without_the_text_of_the_attribute_a_read_proves_nothing() -> None:
    assert role_of({("role_arn",): (NodeAttribute(ROLE, "arn"),)}, known=None) == UNKNOWN
    assert role_of({("role_arn",): (NodeAttribute(ROLE, "arn"),)}, known="other") == UNKNOWN


def test_a_blank_role_arn_read_from_a_blank_attribute_names_no_role() -> None:
    def known_text(address: str, attribute: str) -> str | None:
        return "" if (address, attribute) == (ROLE, "arn") else None

    found = normalize(
        Dialect.TERRAFORM,
        RUNTIME,
        {"role_arn": ""},
        MapValue((("role_arn", text_scalar("")),)),
        references={("role_arn",): (NodeAttribute(ROLE, "arn"),)},
        known_text=known_text,
    )

    assert support.facts_in(found.properties)["execution_role"] == UNKNOWN


def test_a_template_and_a_raw_file_pass_no_text_and_keep_their_answer() -> None:
    """Without ``known_text`` text names no resource, as before."""
    resolved = MapValue((("role_arn", text_scalar(ROLE_ARN)),))
    found = normalize(
        Dialect.TERRAFORM,
        RUNTIME,
        {"role_arn": ROLE_ARN},
        resolved,
        references={("role_arn",): (NodeAttribute(ROLE, "arn"),)},
    )

    assert support.facts_in(found.properties)["execution_role"] == UNKNOWN


# -- The rule the reference facts make reachable ---------------------------------------------

OPEN_POLICY = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
    '"Action":"bedrock-agentcore:InvokeAgentRuntime","Resource":"*"}]}'
)
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:runtime/agent-0123456789"


def _open_policy_plan(runtime_arn_known: bool, resource_arn: str = RUNTIME_ARN) -> dict[str, Any]:
    runtime = {
        "values": {
            "agent_runtime_name": "agent",
            "authorizer_configuration": [],
            **({"agent_runtime_arn": RUNTIME_ARN} if runtime_arn_known else {}),
        },
        "unknown": {} if runtime_arn_known else {"agent_runtime_arn": True},
    }
    return plan_of(
        "aws_bedrockagentcore_resource_policy",
        {"resource_arn": resource_arn, "policy": OPEN_POLICY},
        {},
        {"resource_arn": reads(f"{RUNTIME}.agent.agent_runtime_arn")},
        others={f"{RUNTIME}.agent": runtime},
    )


def _fired(plan: dict[str, Any]) -> set[str]:
    graph = InfraGraph.from_parsed(TerraformPlanParser(resolve=True).parse(plan))
    return {
        threat.rule_id
        for threat in HybridEngine().analyze(graph).threats
        if threat.resource_address == "aws_bedrockagentcore_resource_policy.subject"
    }


def test_an_open_resource_policy_on_a_deployed_runtime_is_reported() -> None:
    plan = _open_policy_plan(runtime_arn_known=True)
    found = facts_of(
        TerraformPlanParser(resolve=True).parse(plan),
        "aws_bedrockagentcore_resource_policy.subject",
    )

    assert found["attached_to"] == f"{RUNTIME}.agent"
    assert found["attached_to_inbound_auth"] == "aws_iam"
    assert found["allows_any_principal"] is True
    assert "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL" in _fired(plan)


def test_an_open_resource_policy_on_another_runtime_than_it_reads_is_not() -> None:
    """The control: the same plan with the policy on a runtime of another stack."""
    elsewhere = f"arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:runtime/other-0123456789"
    for plan in (
        _open_policy_plan(runtime_arn_known=True, resource_arn=elsewhere),
        _open_policy_plan(runtime_arn_known=False, resource_arn=elsewhere),
    ):
        found = facts_of(
            TerraformPlanParser(resolve=True).parse(plan),
            "aws_bedrockagentcore_resource_policy.subject",
        )
        assert found["attached_to"] == UNKNOWN
        assert "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL" not in _fired(plan)


# -- The fixture over a deployed stack ---------------------------------------------------------
#
# tests/fixtures/agentcore/deployed_stack holds the stack of runtime_exec, deployed, in the
# change that adds the operations agent and opens the ledger agent's resource policy.
# scripts/regen_terraform_fixtures.sh makes plans offline from the .tf sources alone, on
# purpose without a state, so every plan it makes creates everything. Its plan of this
# stack is plan.create.json. The plan over the deployed stack, plan.json, is derived
# from it here and the values AWS would hold, deployed.json, the one way Terraform
# itself derives it: with those values in the state, the deployed resources are no-op
# or updated, what they compute is known, the data sources whose inputs are all known
# are read while planning, and a resource this change creates knows every attribute
# that reads deployed resources only. The test below holds plan.json to the derivation;
# THREATCODE_UPDATE_GOLDEN=1 writes it.

DEPLOYED = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore" / "deployed_stack"
DERIVED_BY = "tests/test_agentcore/test_normalize_deployed.py"
UPDATE = os.environ.get("THREATCODE_UPDATE_GOLDEN") == "1"


def _marks(value: Any) -> Any:
    """``after_unknown`` and ``sensitive_values`` of a known value, as Terraform writes
    them: an object lists what is unknown in it, a list keeps a mark per item."""
    if isinstance(value, dict):
        kept = {key: _marks(item) for key, item in value.items()}
        return {key: mark for key, mark in kept.items() if mark is not False}
    if isinstance(value, list):
        return [_marks(item) for item in value]
    return False


def _holds_unknown(marks: Any) -> bool:
    if marks is True:
        return True
    if isinstance(marks, dict):
        return any(_holds_unknown(item) for item in marks.values())
    if isinstance(marks, list):
        return any(_holds_unknown(item) for item in marks)
    return False


def _filled(values: dict[str, Any], marks: dict[str, Any], known: dict[str, Any]) -> None:
    """Set the attributes of ``known`` in ``values`` and their marks in ``marks``."""
    for key, value in known.items():
        values[key] = copy.deepcopy(value)
        mark = _marks(value)
        if mark is False:
            marks.pop(key, None)
        else:
            marks[key] = mark


def derive_deployed_plan(create: dict[str, Any], deployed: dict[str, Any]) -> dict[str, Any]:
    """The plan Terraform makes of ``create``'s configuration over the deployed stack."""
    plan = copy.deepcopy(create)
    existing: dict[str, Any] = deployed["existing"]
    created: dict[str, Any] = deployed["created"]
    read: dict[str, Any] = deployed["read"]
    before_values: dict[str, Any] = deployed["before"]
    changes: list[dict[str, Any]] = []
    planned: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    state: list[dict[str, Any]] = list(plan["prior_state"]["values"]["root_module"]["resources"])
    listed = [change["address"] for change in plan["resource_changes"]]
    named = [*existing, *created, *read]
    assert sorted(listed) == sorted(named), "deployed.json must name every resource once"
    assert set(before_values) <= set(existing)

    for change in plan["resource_changes"]:
        address = change["address"]
        body = change["change"]
        after: dict[str, Any] = body["after"]
        unknown: dict[str, Any] = body["after_unknown"]
        sensitive: dict[str, Any] = body["after_sensitive"]
        known = {**existing, **created, **read}[address]
        _filled(after, unknown, known)
        # Nothing the state holds here is sensitive: its marks are those of a known value
        _filled({}, sensitive, known)
        if address in created:
            changes.append(change)
            planned[address] = (after, sensitive)
            continue
        assert not _holds_unknown(unknown), f"{address}: deployed.json leaves {unknown} unknown"
        entry = {key: change[key] for key in ("address", "mode", "type", "name", "provider_name")}
        resource = next(
            item
            for item in plan["planned_values"]["root_module"]["resources"]
            if item["address"] == address
        )
        if address in read:
            # Read while planning: in the state, and neither planned nor changed
            state.append(
                {
                    **entry,
                    "schema_version": resource["schema_version"],
                    "values": after,
                    "sensitive_values": sensitive,
                }
            )
            continue
        before = {**copy.deepcopy(after), **copy.deepcopy(before_values.get(address, {}))}
        body["actions"] = ["update"] if address in before_values else ["no-op"]
        body["before"] = before
        body["before_sensitive"] = copy.deepcopy(sensitive)
        if "after_identity" in body:
            identity = {
                key: ACCOUNT if key == "account_id" else after.get(key)
                for key in body["after_identity"]
            }
            body["before_identity"] = identity
            body["after_identity"] = copy.deepcopy(identity)
        changes.append(change)
        planned[address] = (after, sensitive)
        state.append(
            {
                **entry,
                "schema_version": resource["schema_version"],
                "values": copy.deepcopy(before),
                "sensitive_values": copy.deepcopy(sensitive),
            }
        )

    plan["resource_changes"] = changes
    resources = []
    for resource in plan["planned_values"]["root_module"]["resources"]:
        if resource["address"] not in planned:
            continue
        values, sensitive = planned[resource["address"]]
        resources.append({**resource, "values": values, "sensitive_values": sensitive})
    plan["planned_values"]["root_module"]["resources"] = resources
    plan["prior_state"]["values"]["root_module"]["resources"] = sorted(
        state, key=lambda item: str(item["address"])
    )
    return plan


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _derived() -> dict[str, Any]:
    return derive_deployed_plan(
        _json(DEPLOYED / "plan.create.json"), _json(DEPLOYED / "deployed.json")
    )


def _provenance(plan: dict[str, Any]) -> dict[str, Any]:
    """What made plan.json, every sentence of it true (review G)."""
    made = _json(DEPLOYED / "plan.create.provenance.json")
    create = "tests/fixtures/agentcore/deployed_stack/plan.create.json"
    return {
        "generated_by": DERIVED_BY,
        "source": made["source"],
        "made_by_terraform": {
            "file": create,
            "provenance": "tests/fixtures/agentcore/deployed_stack/plan.create.provenance.json",
            "by": made["generated_by"],
            "date": made["date"],
            "terraform_version": made["terraform_version"],
            "provider": made["provider"],
            "commands": made["commands"],
        },
        "derived_from": [create, "tests/fixtures/agentcore/deployed_stack/deployed.json"],
        "derived_by": f"derive_deployed_plan in {DERIVED_BY}",
        "rewritten": [
            "resource_changes",
            "planned_values.root_module.resources",
            "prior_state.values.root_module.resources",
        ],
        "copied_unchanged_from_plan_create": {
            "timestamp": (
                f"{plan['timestamp']}: the time Terraform made plan.create.json; no plan "
                "over the deployed stack was made at that time or at any other"
            ),
            "terraform_version": "the version that made plan.create.json",
            "relevant_attributes": "the entries and the order of plan.create.json",
            "everything_else": (
                "every other key at every level, unchanged; at the top level format_version, "
                "configuration, applyable, complete and errored"
            ),
        },
        "varies_between_runs": {},
        "note": (
            "Not printed by Terraform: no Terraform command made this plan. "
            "scripts/regen_terraform_fixtures.sh plans offline from the .tf sources alone, "
            "without a state, so every plan it makes creates every resource; it made "
            "plan.create.json with the commands under made_by_terraform. This plan over "
            "the deployed stack is derived from that plan and from deployed.json, the "
            "values the deployed resources hold, written by hand and made up: deployed "
            "resources are no-op or updated in place with those values in prior_state, the "
            "data sources whose inputs are all known are read while planning, and a "
            "resource the change creates knows what reads deployed resources only. The "
            "derivation is deterministic: plan.json changes only when plan.create.json, "
            "deployed.json or derive_deployed_plan does. "
            f"{DERIVED_BY} holds this file and plan.json to that "
            "derivation and writes both with THREATCODE_UPDATE_GOLDEN=1. Nothing was "
            "deployed and no AWS API was called."
        ),
    }


def _dumped(document: Any) -> str:
    """As the plan script writes JSON: indented by two, not escaped to ASCII."""
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def test_the_plan_over_the_deployed_stack_is_derived_from_terraform_s_plan() -> None:
    plan = _derived()
    files = {"plan.json": _dumped(plan), "plan.provenance.json": _dumped(_provenance(plan))}
    for name, text in files.items():
        if UPDATE:
            (DEPLOYED / name).write_text(text, encoding="utf-8")
        assert (DEPLOYED / name).read_text(encoding="utf-8") == text, name


def test_the_derived_plan_is_a_plan_over_deployed_resources() -> None:
    plan = _json(DEPLOYED / "plan.json")
    actions = {
        change["address"]: change["change"]["actions"] for change in plan["resource_changes"]
    }

    assert actions == {
        "aws_bedrockagentcore_agent_runtime.ledger": ["no-op"],
        "aws_bedrockagentcore_agent_runtime.ops": ["create"],
        "aws_bedrockagentcore_resource_policy.ledger_open": ["update"],
        "aws_iam_role.ledger": ["no-op"],
        "aws_iam_role.ops": ["no-op"],
        "aws_iam_role_policy.ledger": ["no-op"],
        "aws_iam_role_policy.ops": ["create"],
        "aws_secretsmanager_secret.ledger": ["no-op"],
    }
    in_state = {
        item["address"] for item in plan["prior_state"]["values"]["root_module"]["resources"]
    }
    assert in_state == {
        *(address for address, done in actions.items() if done != ["create"]),
        "data.aws_iam_policy_document.agentcore_trust",
        "data.aws_iam_policy_document.ledger",
        "data.aws_iam_policy_document.ops",
    }
    # What the change creates still computes its own identity after apply
    ops = next(c for c in plan["resource_changes"] if c["address"].endswith("runtime.ops"))
    assert ops["change"]["after_unknown"]["agent_runtime_arn"] is True
    assert "role_arn" not in ops["change"]["after_unknown"]


def test_the_derivation_refuses_a_state_that_leaves_a_deployed_attribute_unknown() -> None:
    deployed = _json(DEPLOYED / "deployed.json")
    del deployed["existing"]["aws_iam_role.ledger"]["unique_id"]
    with pytest.raises(AssertionError, match="unknown"):
        derive_deployed_plan(_json(DEPLOYED / "plan.create.json"), deployed)
    deployed = _json(DEPLOYED / "deployed.json")
    del deployed["existing"]["aws_iam_role.ledger"]
    with pytest.raises(AssertionError, match="every resource once"):
        derive_deployed_plan(_json(DEPLOYED / "plan.create.json"), deployed)


def test_the_role_fact_and_the_role_assembly_agree_on_every_form_of_the_fixture() -> None:
    """Two readers of one property: where both are definite they name the same role."""
    from threatcode.parsers import detect_and_parse

    compared = 0
    for form in ("template.json", "template.yml", "plan.json"):
        graph = InfraGraph.from_parsed(detect_and_parse(DEPLOYED / form))
        bound = {
            resource.address: role.address
            for role in only_scope(graph).roles.roles
            for resource in role.bound
            if resource.certainty.value == Certainty.DEFINITE.value
        }
        for address, node in graph.nodes.items():
            role = node.properties.get(TC_KEY, {}).get("execution_role")
            if role is None:
                continue
            assert role != UNKNOWN, (form, address)
            assert bound.get(address) == role, (form, address)
            compared += 1
    assert compared == 6

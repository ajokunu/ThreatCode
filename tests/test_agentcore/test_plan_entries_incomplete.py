"""A plan entry that leaves its type out, or states it as something else than text, through scan.

Terraform writes the address and the type of every entry. An entry that leaves one of
them out is read from the other, as 1.0.0 reads an address from the type and the name:
the type is the one its address names. One that states either as something else than
text (a number, a list, null, empty text) cannot be read. Amendment A16, items 1, 2 and
4, of plans/port-1.0.0.md decides that there is one reading of an entry's type and
address, for the parser, the gate that decides whether an input is resolved, the
normalizer and the role pass, so an entry is read as what it is everywhere or is an
unreadable resource everywhere; never present for one and absent for another. Before
it, an agent whose entry left its type out was silently absent (no blast-radius row,
its findings gone, no notice, exit 0), a role whose entry left it out lost
``AGENTCORE_ROLE_SHARED``, and a plan whose only AgentCore entry stated its type as a
number passed with no word at all.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.parsers.terraform_plan import TerraformPlanParser

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore"
BILLING = "aws_bedrockagentcore_agent_runtime.billing"
SUPPORT = "aws_bedrockagentcore_agent_runtime.support"
ROLE = "aws_iam_role.agent"
RUNTIME = "aws_bedrockagentcore_agent_runtime"
PREFIX = "aws_bedrockagentcore_"

# Where a plan states the type of a resource. Its configuration is left as it is or taken
# out as a whole: the resolver of the plan (``terraform_refs.PlanResolver``) and 1.0.0's
# reading of the configuration both index a configured resource by its type and name
PLANNED, CHANGES, CONFIGURATION = "planned_values", "resource_changes", "configuration"
# What a test passes to leave the type out
LEFT_OUT = object()


def _load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name / "plan.json").read_text("utf-8"))
    return data


def _entries(data: dict[str, Any], where: str) -> list[dict[str, Any]]:
    """The entries of one part of a root-module plan (the fixtures used here have no module)."""
    if where == CHANGES:
        return [entry for entry in data[CHANGES] if isinstance(entry, dict)]
    resources = data[where]["root_module"]["resources"]
    return [entry for entry in resources if isinstance(entry, dict)]


def _retyped(
    data: dict[str, Any],
    addresses: set[str],
    parts: tuple[str, ...] = (PLANNED, CHANGES),
    kind: object = LEFT_OUT,
) -> dict[str, Any]:
    """A copy whose entries at ``addresses`` leave the type out in ``parts``, or state
    ``kind`` as the type."""
    changed = copy.deepcopy(data)
    for where in parts:
        for entry in _entries(changed, where):
            if entry.get("address") in addresses:
                if kind is LEFT_OUT:
                    entry.pop("type")
                else:
                    entry["type"] = kind
    return changed


def _without_configuration(data: dict[str, Any]) -> dict[str, Any]:
    """A copy without the configuration, so that no part of the plan states the types the
    test leaves out of planned_values and resource_changes."""
    changed = copy.deepcopy(data)
    changed.pop(CONFIGURATION)
    changed.pop("relevant_attributes", None)
    return changed


def _scan(root: Path, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    root.mkdir(parents=True, exist_ok=True)
    path = root / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json"]
    )
    report: dict[str, Any] = json.loads(result.stdout)
    return result.exit_code, report


def _said(code: int, report: dict[str, Any]) -> dict[str, Any]:
    """What a scan says: the exit code, the blast radius, the findings and the notices."""
    return {
        "exit": code,
        "blast_radius": report.get("agent_blast_radius", []),
        "findings": sorted(
            (
                threat["rule_id"] or threat["source"],
                threat["resource_address"],
                threat.get("target_address") or "",
                threat["severity"],
            )
            for threat in report["threats"]
        ),
        "not_evaluable": report.get("not_evaluable", []),
        "errors": report["coverage"]["errors"],
    }


def _findings(report: dict[str, Any], address: str) -> set[str]:
    return {
        threat["rule_id"]
        for threat in report["threats"]
        if threat["resource_address"] == address and threat["rule_id"]
    }


# -- Item 1: an entry that leaves its type out is read as what its address names ---------------


@pytest.mark.parametrize(
    "parts",
    [(PLANNED,), (CHANGES,), (PLANNED, CHANGES)],
    ids=["planned_values", "resource_changes", "planned_and_changes"],
)
def test_an_agent_entry_without_a_type_is_the_agent(tmp_path: Path, parts: tuple[str, ...]) -> None:
    clean = _load("shared_wildcard_role")
    code, report = _scan(tmp_path / "clean", clean)
    changed_code, changed = _scan(tmp_path / "changed", _retyped(clean, {BILLING}, parts))

    assert _said(changed_code, changed) == _said(code, report)
    # What the clean plan says, so that the comparison is not one of two empty reports
    assert code == 0
    assert [row["agent"] for row in changed["agent_blast_radius"]] == [BILLING, SUPPORT]
    assert "AGENTCORE_RUNTIME_PUBLIC_NETWORK" in _findings(changed, BILLING)
    assert "AGENTCORE_ROLE_SHARED" in _findings(changed, ROLE)
    paths = {
        (threat["rule_id"], threat["target_address"])
        for threat in changed["threats"]
        if threat.get("agent_path") and threat["resource_address"] == BILLING
    }
    assert ("AGENTCORE_PATH_SECRETS_READ", "aws_secretsmanager_secret.warehouse") in paths
    assert "not_evaluable" not in changed


def test_a_plan_whose_only_agentcore_entries_leave_their_type_out_is_analysed(
    tmp_path: Path,
) -> None:
    """No entry of the plan names an AgentCore type: the gate reads the addresses."""
    clean = _without_configuration(_load("shared_wildcard_role"))
    agentcore = {
        entry["address"]
        for where in (PLANNED, CHANGES)
        for entry in _entries(clean, where)
        if str(entry.get("type", "")).startswith(PREFIX)
    }
    changed_plan = _retyped(clean, agentcore)
    assert PREFIX not in json.dumps(
        [
            entry.get("type")
            for where in (PLANNED, CHANGES)
            for entry in _entries(changed_plan, where)
        ]
    )
    code, report = _scan(tmp_path / "clean", clean)
    changed_code, changed = _scan(tmp_path / "changed", changed_plan)

    assert _said(changed_code, changed) == _said(code, report)
    assert [row["agent"] for row in changed["agent_blast_radius"]] == [BILLING, SUPPORT]


def test_a_role_entry_without_a_type_keeps_the_role_rules(tmp_path: Path) -> None:
    clean = _load("shared_wildcard_role")
    code, report = _scan(tmp_path / "clean", clean)
    changed_code, changed = _scan(tmp_path / "changed", _retyped(clean, {ROLE}))

    assert _said(changed_code, changed) == _said(code, report)
    assert "AGENTCORE_ROLE_SHARED" in _findings(changed, ROLE)


def _role_only(data: dict[str, Any]) -> dict[str, Any]:
    """The plan with every AgentCore resource taken out (the fixture has no module)."""
    twin = copy.deepcopy(data)
    for where in (PLANNED, CONFIGURATION):
        module = twin[where]["root_module"]
        module["resources"] = [
            entry for entry in module["resources"] if not entry["type"].startswith(PREFIX)
        ]
    twin[CHANGES] = [entry for entry in twin[CHANGES] if not entry["type"].startswith(PREFIX)]
    twin.pop("relevant_attributes", None)
    return twin


def test_a_role_only_plan_whose_role_entry_leaves_its_type_out_is_analysed(
    tmp_path: Path,
) -> None:
    """The role-only gate (amendment A14 a) reads the role's address as well."""
    role = "aws_iam_role.pipeline"
    clean = _without_configuration(_role_only(_load("passrole_privesc")))
    code, report = _scan(tmp_path / "clean", clean)
    changed_code, changed = _scan(tmp_path / "changed", _retyped(clean, {role}))

    assert _said(changed_code, changed) == _said(code, report)
    assert "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION" in _findings(changed, role)


def test_the_parser_reads_the_type_of_an_entry_that_leaves_it_out_from_its_address() -> None:
    """The same for every plan, as 1.0.0 reads an address from the type and the name; an
    entry that states its type keeps 1.0.0's reading of it."""
    clean = _role_only(_load("passrole_privesc"))
    changed = _retyped(clean, {"aws_iam_role.pipeline"}, (PLANNED,))
    changed = _retyped(changed, {"aws_secretsmanager_secret.ledger"}, (PLANNED,), "")
    for resolve in (True, False):
        types = {
            resource.address: resource.resource_type
            for resource in TerraformPlanParser(resolve=resolve).parse(changed).resources
        }
        assert types["aws_iam_role.pipeline"] == "aws_iam_role"
        assert types["aws_secretsmanager_secret.ledger"] == ""


# -- Items 2 and 4: an entry that states its type as something else than text -------------------

# A type that is not text, and empty text, which is no type either
NOT_TEXT = [
    pytest.param(5, id="number"),
    pytest.param(["aws_bedrockagentcore_agent_runtime"], id="list"),
    pytest.param(None, id="null"),
    pytest.param(True, id="boolean"),
    pytest.param("", id="empty_text"),
]


def _only_agent(kind: object) -> dict[str, Any]:
    """A plan whose only AgentCore evidence is the address of an entry with type ``kind``."""
    values = {"agent_runtime_name": "billing"}
    entry = {
        "address": BILLING,
        "mode": "managed",
        "type": kind,
        "name": "billing",
        "provider_name": "registry.terraform.io/hashicorp/aws",
    }
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        PLANNED: {"root_module": {"resources": [{**entry, "values": values}]}},
        CHANGES: [
            {
                **entry,
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": dict(values),
                    "after_unknown": {},
                },
            }
        ],
    }


def _unreadable(report: dict[str, Any], address: str) -> None:
    """The report lists the agent as there and unreadable, and the scan as incomplete."""
    named = {(row["address"], row["reason"]) for row in report["not_evaluable"]}
    assert (address, "properties_unreadable") in named, named
    assert {
        error["code"] for error in report["coverage"]["errors"] if address in error["message"]
    } == {"agentcore.properties_unreadable"}


@pytest.mark.parametrize("kind", NOT_TEXT)
def test_a_plan_whose_only_agent_states_its_type_as_no_text_is_not_silent(
    tmp_path: Path, kind: object
) -> None:
    code, report = _scan(tmp_path, _only_agent(kind))

    assert code == 2
    _unreadable(report, BILLING)
    assert [row["agent"] for row in report["agent_blast_radius"]] == [BILLING]
    # The analysis says the agent's role cannot be worked out; no rule reads the entry,
    # and no path is drawn from it
    assert _findings(report, BILLING) == {"AGENTCORE_ROLE_NOT_EVALUABLE"}
    assert not [t for t in report["threats"] if t.get("agent_path")]


@pytest.mark.parametrize("kind", NOT_TEXT)
def test_an_agent_that_states_its_type_as_no_text_is_unreadable_beside_the_others(
    tmp_path: Path, kind: object
) -> None:
    clean = _load("shared_wildcard_role")
    code, report = _scan(tmp_path, _retyped(clean, {BILLING}, kind=kind))

    assert code == 2
    _unreadable(report, BILLING)
    rows = {row["agent"]: row for row in report["agent_blast_radius"]}
    assert sorted(rows) == [BILLING, SUPPORT]
    # Nothing is worked out for the unreadable agent; the other keeps its paths
    assert not [
        t for t in report["threats"] if t.get("agent_path") and t["resource_address"] == BILLING
    ]
    assert "AGENTCORE_PATH_SECRETS_READ" in _findings(report, SUPPORT)


@pytest.mark.parametrize("kind", NOT_TEXT)
def test_the_graph_keeps_1_0_0s_type_of_an_entry_it_cannot_read(kind: object) -> None:
    """The analysis reads the unreadable entry by the type its address names; the graph and
    1.0.0's rules read it as 1.0.0 does, with the resolution on and off."""
    plan = _only_agent(kind)
    types = {
        resolve: [
            resource.resource_type
            for resource in TerraformPlanParser(resolve=resolve).parse(plan).resources
        ]
        for resolve in (True, False)
    }
    assert types[True] == types[False] == [str(kind or "")]


@pytest.mark.parametrize("fixture", ["shared_wildcard_role", ""], ids=["beside", "alone"])
@pytest.mark.parametrize("kind", [LEFT_OUT, *NOT_TEXT])
def test_an_agent_whose_entry_1_0_0_drops_is_unreadable_whatever_its_change_states(
    tmp_path: Path, kind: object, fixture: str
) -> None:
    """planned_values holds no object for the agent, so 1.0.0 drops it and the analysis
    reads it as a stand-in made of its resource change (amendment A14 b); the change's type
    is read as every other entry's, so the scan says what it says when the change states
    the agent's type. Alone, the change is the plan's only AgentCore evidence."""

    def dropped(kind: object) -> dict[str, Any]:
        source = _load(fixture) if fixture else _only_agent(RUNTIME)
        plan = _retyped(source, {BILLING}, (CHANGES,), kind)
        resources = plan[PLANNED]["root_module"]["resources"]
        (position,) = [i for i, entry in enumerate(resources) if entry["address"] == BILLING]
        resources[position] = 7
        return plan

    code, report = _scan(tmp_path / "changed", dropped(kind))
    typed_code, typed = _scan(tmp_path / "typed", dropped(RUNTIME))

    assert _said(code, report) == _said(typed_code, typed)
    assert code == 2
    _unreadable(report, BILLING)
    # The stand-in has the type the change's address names; the graph's type only where
    # the change can be read
    unit = TerraformPlanParser().parse(dropped(kind)).resolution
    assert unit is not None
    stand_in = next(item for item in unit.stand_ins if item.address == BILLING)
    graph_type = RUNTIME if kind is LEFT_OUT else ""
    assert (stand_in.input_type, stand_in.resource_type) == (RUNTIME, graph_type)


def _gate_plan(where: str, kind: object) -> dict[str, Any]:
    """A plan of one bucket whose only AgentCore evidence is one entry in ``where``."""
    bucket = {
        "address": "aws_s3_bucket.logs",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "logs",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "values": {"bucket": "logs"},
    }
    agent: dict[str, Any] = {"address": BILLING, "mode": "managed", "name": "billing", "values": {}}
    if kind is not LEFT_OUT:
        agent["type"] = kind
    plan: dict[str, Any] = {
        "format_version": "1.2",
        PLANNED: {"root_module": {"resources": [bucket]}},
        CHANGES: [],
        CONFIGURATION: {"root_module": {"resources": []}},
    }
    if where == PLANNED:
        plan[PLANNED]["root_module"]["resources"].append(agent)
    elif where == CHANGES:
        plan[CHANGES].append({**agent, "change": {"actions": ["delete"], "before": {}}})
    else:
        plan[CONFIGURATION]["root_module"]["resources"].append(agent)
    return plan


@pytest.mark.parametrize("where", [PLANNED, CHANGES, CONFIGURATION])
@pytest.mark.parametrize(
    "kind", [LEFT_OUT, 5, None, ""], ids=["left_out", "number", "null", "empty"]
)
def test_the_gate_reads_each_entry_as_the_others_do(where: str, kind: object) -> None:
    assert TerraformPlanParser().parse(_gate_plan(where, kind)).resolution is not None


def test_the_gate_stays_shut_without_agentcore_evidence() -> None:
    plan = _gate_plan(PLANNED, "aws_s3_bucket")
    plan[PLANNED]["root_module"]["resources"][1]["address"] = "aws_s3_bucket.billing"
    assert TerraformPlanParser().parse(plan).resolution is None


@pytest.mark.parametrize("where", [PLANNED, CHANGES, CONFIGURATION])
def test_the_gate_reads_the_type_of_an_entry_whose_address_is_not_text(where: str) -> None:
    """The entry cannot be read, and the type it states says it is an agent."""
    plan = _gate_plan(where, RUNTIME)
    entries = _entries(plan, where)
    entries[-1]["address"] = 5
    assert TerraformPlanParser().parse(plan).resolution is not None


# -- A configuration entry that leaves its type out ---------------------------------------------

# A resource entry of a configuration module: the fixture, the module calls to it from the
# root, and its address inside the module
CONFIGURED = {
    "agent": ("shared_wildcard_role", (), BILLING),
    "role": ("shared_wildcard_role", (), ROLE),
    "policy_document": (
        "shared_wildcard_role",
        (),
        "data.aws_iam_policy_document.reports_interpreter",
    ),
    "nested_agent": ("nested_module", ("agent",), "aws_bedrockagentcore_agent_runtime.this"),
    "nested_role": ("nested_module", ("agent", "role"), "aws_iam_role.this"),
    "nested_policy_document": (
        "nested_module",
        ("agent", "role"),
        "data.aws_iam_policy_document.memory",
    ),
}


def _configured_entry(data: dict[str, Any], calls: tuple[str, ...], address: str) -> dict[str, Any]:
    module = data[CONFIGURATION]["root_module"]
    for name in calls:
        module = module["module_calls"][name]["module"]
    (entry,) = [entry for entry in module["resources"] if entry["address"] == address]
    found: dict[str, Any] = entry
    return found


def _unconfigured(case: str, **stated: object) -> tuple[dict[str, Any], dict[str, Any]]:
    """The fixture plan, and a copy whose configuration entry ``case`` leaves its type out
    (and states each field of ``stated`` instead)."""
    fixture, calls, address = CONFIGURED[case]
    clean = _load(fixture)
    changed = copy.deepcopy(clean)
    entry = _configured_entry(changed, calls, address)
    entry.pop("type")
    entry.update(stated)
    return clean, changed


@pytest.mark.parametrize("case", ["agent", "policy_document", "nested_agent"])
def test_a_configuration_entry_without_a_type_scans_as_the_clean_plan(
    tmp_path: Path, case: str
) -> None:
    clean, changed = _unconfigured(case)
    code, report = _scan(tmp_path / "clean", clean)
    changed_code, changed_report = _scan(tmp_path / "changed", changed)

    assert _said(changed_code, changed_report) == _said(code, report)
    assert changed_report["agent_blast_radius"]
    assert "not_evaluable" not in changed_report


def _read(plan: dict[str, Any]) -> dict[str, Any]:
    """What the parser reads of each resource: 1.0.0's references and dependencies, and
    the resolution's reads, dependencies and recovered policies."""
    return {
        resource.address: (
            resource.references,
            resource.dependencies,
            None
            if resource.resolution is None
            else (
                resource.resolution.reads,
                resource.resolution.dependencies,
                sorted(resource.resolution.recovered_policies),
            ),
        )
        for resource in TerraformPlanParser().parse(plan).resources
    }


@pytest.mark.parametrize("case", sorted(CONFIGURED))
def test_both_indexers_read_a_configuration_entry_without_a_type(case: str) -> None:
    """1.0.0's references (``terraform_plan._Config``) and the resolution
    (``terraform_refs.PlanResolver``) read the entry by its address."""
    clean, changed = _unconfigured(case)
    assert _read(changed) == _read(clean)


def test_a_configuration_entry_that_names_no_resource_leaves_its_resource_unreadable(
    tmp_path: Path,
) -> None:
    """Neither the type nor the address can be read: the entry may be the block of the
    resource no other entry configures, which is then unreadable, never read as one
    without a configuration."""
    _, changed = _unconfigured("agent", address=5)
    code, report = _scan(tmp_path, changed)

    assert code == 2
    _unreadable(report, BILLING)
    unit = TerraformPlanParser().parse(changed).resolution
    assert unit is not None
    assert [
        (gap.reason.value, gap.detail) for gap in unit.gaps if "configuration" in gap.sentence
    ] == [("entries_not_resources", BILLING)]
    # The support agent has its own entry and is read as in the clean plan
    clean = _load("shared_wildcard_role")
    _, clean_report = _scan(tmp_path / "clean", clean)
    rows = {row["agent"]: row for row in report["agent_blast_radius"]}
    clean_rows = {row["agent"]: row for row in clean_report["agent_blast_radius"]}
    assert rows[SUPPORT]["roles"] == clean_rows[SUPPORT]["roles"]


def test_a_configuration_entry_that_configures_nothing_planned_is_a_gap() -> None:
    clean = _load("shared_wildcard_role")
    changed = copy.deepcopy(clean)
    changed[CONFIGURATION]["root_module"]["resources"].append(7)
    unit = TerraformPlanParser().parse(changed).resolution
    assert unit is not None
    assert [gap.reason.value for gap in unit.gaps if "configuration" in gap.sentence] == [
        "entries_not_resources"
    ]
    assert _read(changed) == _read(clean)


@pytest.mark.parametrize("case", ["agent", "nested_role"])
def test_a_configuration_entry_without_a_type_and_a_name_is_read_by_its_address(
    case: str,
) -> None:
    clean, changed = _unconfigured(case)
    fixture, calls, address = CONFIGURED[case]
    _configured_entry(changed, calls, address).pop("name")
    assert _read(changed) == _read(clean)

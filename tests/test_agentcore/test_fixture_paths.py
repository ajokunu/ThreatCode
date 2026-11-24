"""Every AgentCore fixture, scanned end to end, against what it says a scan must report.

Each fixture under ``tests/fixtures/agentcore`` is one stack in three forms: a
CloudFormation template in JSON, the same in YAML, and the plan Terraform made of its
twin. Each form goes through the real pipeline here: the parser with the normalizer,
the graph with the role pass, and the engine with the access analysis and the real
capability catalog. Nothing is stood in for.

Two files beside a fixture say what must come out:

- ``intent.json`` is written by hand and says what a correct analysis reports, with
  the reason: the paths with their hops and their certainty per dialect, the findings
  about a role as a whole, the roles that are not evaluated in full, and what must not
  be reported. It names resources by a name of its own, which its address map turns
  into the addresses of each form.
- ``expected.json`` is recorded from a scan and holds, per form, the path findings as
  the report states them: rule id, entry, target, hops and certainty, with the
  addresses of that form. It is compared exactly, so a path too many fails as a path
  too few does.

To re-record ``expected.json`` after an intended change, run::

    THREATCODE_UPDATE_GOLDEN=1 pytest tests/test_agentcore/test_fixture_paths.py

and review the diff. A recording that the intent does not allow fails the tests that
compare with the intent, so a wrong analysis cannot be recorded into a passing suite.
"""

from __future__ import annotations

import copy
import functools
import json
import os
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.test_normalize_support import FIXTURES, FORMS, NAMES
from threatcode.agentcore import capabilities
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableKind, ThreatReport
from threatcode.models.threat import (
    PATH_RULE_PREFIX,
    ROLE_NOT_EVALUABLE_RULE_ID,
    UNSCOPED_GRANT_RULE_PREFIX,
    PathClass,
    ReachCertainty,
    Threat,
    ThreatSource,
    lower_severity,
    path_rule_id,
)
from threatcode.parsers.terraform_plan import TerraformPlanParser

UPDATE = os.environ.get("THREATCODE_UPDATE_GOLDEN") == "1"
ABSENT = "absent"

CASES = [(name, form) for name in NAMES for form in FORMS]
CASE_IDS = [f"{name}-{form}" for name, form in CASES]

# A form whose scan is known to break its intent, with the defect. Each is a strict
# xfail on the tests the defect breaks, so the day the defect is fixed the test passes,
# the xfail fails, and the entry has to go. The intent stays what is right.
KNOWN_DEFECTS: dict[tuple[str, str], str] = {
    ("service_only_grant", "terraform"): (
        "access_iam.allowed_only_through_a_service refuses a statement marked "
        "Statement.assumed, and a plan that creates the role marks every statement of a "
        "policy attached by a computed reference so; the set-aside never applies there"
    ),
}


def _marked(name: str, form: str) -> Any:
    reason = KNOWN_DEFECTS.get((name, form))
    marks = [pytest.mark.xfail(strict=True, reason=reason)] if reason else []
    return pytest.param(name, form, marks=marks, id=f"{name}-{form}")


def _marked_name(name: str) -> Any:
    reasons = [reason for (named, _), reason in KNOWN_DEFECTS.items() if named == name]
    marks = [pytest.mark.xfail(strict=True, reason=reasons[0])] if reasons else []
    return pytest.param(name, marks=marks, id=name)


# The cases with the known defects marked, for the tests a defect breaks
MARKED_CASES = [_marked(name, form) for name, form in CASES]
MARKED_NAMES = [_marked_name(name) for name in NAMES]

# How many path findings each fixture gives in CloudFormation (both templates) and from
# its plan. The numbers are those of the intents; they are written out so that a
# fixture whose count moves is seen in one place.
PATH_COUNTS: dict[str, tuple[int, int]] = {
    "anonymous_gateway": (1, 1),
    "aws_documented_role": (1, 1),
    "browser_role": (1, 0),
    "computed_policy": (0, 0),
    "conditional_allow": (10, 10),
    "deployed_stack": (1, 1),
    "explicit_deny": (9, 10),
    "hardened_gateway": (0, 0),
    "harness": (1, 1),
    "interpreter_role": (1, 0),
    "jwt_runtime": (0, 0),
    "lambda_target_modify": (1, 1),
    "own_by_name": (0, 0),
    "passrole_privesc": (1, 1),
    "permissions_boundary": (6, 10),
    "resource_policy_deny": (7, 10),
    "runtime_exec": (1, 0),
    "scoped_roles": (0, 0),
    "service_only_grant": (0, 0),
    "shared_wildcard_role": (10, 10),
}

# A path as it is compared: entry, target, capability, hops and certainty
Path_ = tuple[str, str, str, tuple[tuple[str, str, str, str], ...], str]


def _report(name: str, form: str) -> ThreatReport:
    return support.report(name, FORMS[form])


def _path_threats(name: str, form: str) -> list[Threat]:
    return [threat for threat in _report(name, form).threats if threat.path is not None]


def _recorded(threat: Threat) -> dict[str, Any]:
    """A path finding as ``expected.json`` holds it."""
    path = threat.path
    assert path is not None
    return {
        "rule_id": threat.rule_id,
        "entry": path.entry,
        "target": path.target,
        "hops": [
            [hop.source, hop.destination, hop.kind.value, hop.capability] for hop in path.hops
        ],
        "certainty": path.certainty.value,
    }


def _expected_file(name: str) -> Path:
    return FIXTURES / name / "expected.json"


def _scanned(name: str) -> dict[str, Any]:
    """What ``expected.json`` of a fixture holds for the tree as it is."""
    paths = {}
    for form in FORMS:
        found = [_recorded(threat) for threat in _path_threats(name, form)]
        paths[form] = sorted(
            found, key=lambda entry: (entry["entry"], entry["target"], entry["rule_id"])
        )
    return {
        "fixture": name,
        "recorded_by": "tests/test_agentcore/test_fixture_paths.py",
        "paths": paths,
    }


def _under_the_address_map(name: str, form: str) -> set[Path_]:
    """The path findings of a form, with every address as the intent names it."""
    names = support.names_by_address(name, form)
    found: set[Path_] = set()
    for threat in _path_threats(name, form):
        path = threat.path
        assert path is not None
        hops = tuple(
            (
                names.get(hop.source, hop.source),
                names.get(hop.destination, hop.destination),
                hop.kind.value,
                hop.capability,
            )
            for hop in path.hops
        )
        found.add(
            (
                names.get(path.entry, path.entry),
                names.get(path.target, path.target),
                path.capability,
                hops,
                path.certainty.value,
            )
        )
    return found


def _holds_in(item: dict[str, Any], form: str) -> bool:
    """Whether an entry of an intent holds in the dialect of a form (``only_in``)."""
    only_in = item.get("only_in")
    return only_in is None or support.dialect_of(form) in only_in


# -- The paths ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_the_paths_of_a_fixture_are_the_recorded_ones(name: str) -> None:
    actual = _scanned(name)
    path = _expected_file(name)
    if UPDATE:
        path.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
        return
    assert path.exists(), f"No expected.json for {name}; see the module docstring."
    assert actual == json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(("name", "form"), MARKED_CASES)
def test_the_paths_are_the_ones_the_intent_says(name: str, form: str) -> None:
    dialect = support.dialect_of(form)
    wanted: set[Path_] = set()
    for path in support.intent(name)["paths"]:
        certainty = path["certainty"][dialect]["value"]
        if certainty == ABSENT:
            continue
        hops = tuple(
            (hop["from"], hop["to"], hop["kind"], hop["capability"]) for hop in path["hops"]
        )
        wanted.add((path["entry"], path["target"], path["capability"], hops, certainty))

    assert _under_the_address_map(name, form) == wanted


@pytest.mark.parametrize("name", MARKED_NAMES)
def test_the_number_of_paths_is_the_one_written_here(name: str) -> None:
    in_templates, from_plan = PATH_COUNTS[name]

    assert len(_path_threats(name, "json")) == in_templates
    assert len(_path_threats(name, "yaml")) == in_templates
    assert len(_path_threats(name, "terraform")) == from_plan


def test_every_fixture_has_a_count() -> None:
    assert sorted(PATH_COUNTS) == sorted(NAMES)
    assert sum(cloudformation for cloudformation, _ in PATH_COUNTS.values()) == 51
    assert sum(terraform for _, terraform in PATH_COUNTS.values()) == 56


@pytest.mark.parametrize("name", NAMES)
def test_the_two_templates_say_the_same(name: str) -> None:
    """A template in JSON and its twin in YAML differ in their logical ids and nothing else."""
    assert _under_the_address_map(name, "json") == _under_the_address_map(name, "yaml")


# -- What a plan proves --------------------------------------------------------------------
#
# A plan that creates its resources knows none of their ARNs: each is known only after
# apply, so what names a resource is a read and never text, and no path from such a plan
# is definite. A plan over deployed infrastructure, the usual plan in CI, states the ARNs
# and the policy text of everything that is deployed already. A path from it is definite
# when every value it rests on is such text, and only then.

# The one fixture whose plan is made over deployed infrastructure
DEPLOYED = "deployed_stack"
RUNTIME_TYPE = "aws_bedrockagentcore_agent_runtime"

# Every value the path of the deployed fixture rests on: the attributes that hold it, by
# resource. A provider computes some values twice (the ARN of a secret is its id as
# well, and a role that exists states its inline policy beside the policy resource),
# and such a value is known only after apply in both places or in neither.
RESTS_ON: dict[str, tuple[tuple[str, str], ...]] = {
    "the role the operations agent runs as": ((f"{RUNTIME_TYPE}.ops", "role_arn"),),
    "the role the ledger agent runs as": ((f"{RUNTIME_TYPE}.ledger", "role_arn"),),
    "the policy of the operations agent": (("aws_iam_role_policy.ops", "policy"),),
    "the role that policy is attached to": (("aws_iam_role_policy.ops", "role"),),
    "the policy of the ledger agent": (
        ("aws_iam_role_policy.ledger", "policy"),
        ("aws_iam_role.ledger", "inline_policy"),
    ),
    "the ARN of the ledger agent": ((f"{RUNTIME_TYPE}.ledger", "agent_runtime_arn"),),
    "the ARN of the secret": (
        ("aws_secretsmanager_secret.ledger", "arn"),
        ("aws_secretsmanager_secret.ledger", "id"),
    ),
}


def _changes(name: str) -> list[dict[str, Any]]:
    plan = json.loads((FIXTURES / name / FORMS["terraform"]).read_text(encoding="utf-8"))
    changes: list[dict[str, Any]] = plan["resource_changes"]
    return changes


def _creates_everything(name: str) -> bool:
    """Whether the plan of a fixture creates every resource it manages: nothing is deployed.

    A data source is no resource of the stack: where its inputs are known only after
    apply, the plan lists it as read then.
    """
    return all(
        change["change"]["actions"] == ["create"]
        for change in _changes(name)
        if change["mode"] == "managed"
    )


def _known_only_after_apply(plan: dict[str, Any], address: str, attribute: str) -> dict[str, Any]:
    """The plan with one attribute of one resource known only after apply.

    As Terraform writes such an attribute: marked in ``after_unknown`` and left out of
    ``after`` and of the planned values.
    """
    changed = copy.deepcopy(plan)
    marked = 0
    for change in changed["resource_changes"]:
        if change["address"] == address:
            del change["change"]["after"][attribute]
            change["change"]["after_unknown"][attribute] = True
            marked += 1
    for resource in changed["planned_values"]["root_module"]["resources"]:
        if resource["address"] == address:
            del resource["values"][attribute]
            marked += 1
    assert marked == 2, (address, attribute)
    return changed


def _scanned_plan(plan: dict[str, Any]) -> list[Threat]:
    graph = InfraGraph.from_parsed(TerraformPlanParser().parse(plan))
    report = _engine().analyze(graph, input_file="plan.json")
    return [threat for threat in report.threats if threat.path is not None]


@functools.cache
def _engine() -> HybridEngine:
    """One engine for the plans that are changed here: loading the rules is most of a scan."""
    return HybridEngine()


def test_a_plan_that_creates_its_resources_proves_no_path() -> None:
    """Where every ARN is known only after apply, no path is definite."""
    creating = [name for name in NAMES if _creates_everything(name)]

    assert sorted(set(NAMES) - set(creating)) == [DEPLOYED]
    for name in creating:
        for threat in _path_threats(name, "terraform"):
            assert threat.path is not None
            assert threat.path.certainty is ReachCertainty.CONDITIONAL, (name, threat.id)


def test_a_plan_over_deployed_infrastructure_proves_a_path_whose_values_are_known_text() -> None:
    """The path is definite, assumes nothing, and cites every resource by its text."""
    (threat,) = _path_threats(DEPLOYED, "terraform")
    path = threat.path

    assert path is not None and path.certainty is ReachCertainty.DEFINITE
    cited = [grant for hop in path.hops for grant in hop.evidence]
    assert len(cited) == 3
    for hop in path.hops:
        assert hop.certainty is ReachCertainty.DEFINITE and not hop.assumptions
    for grant in cited:
        assert not grant.assumptions
        # Text the plan states: no reference stands in it, and nothing computed
        assert grant.resource.startswith("arn:aws:") and "<" not in grant.resource


@pytest.mark.parametrize("value", sorted(RESTS_ON))
def test_a_path_is_not_definite_once_a_value_it_rests_on_is_known_only_after_apply(
    value: str,
) -> None:
    """Each value the path rests on, in turn: without its text nothing is proven."""
    plan = support.loaded(DEPLOYED, FORMS["terraform"])
    # The path is there and definite before the value is taken away
    assert [t.path.certainty for t in _scanned_plan(plan) if t.path is not None] == [
        ReachCertainty.DEFINITE
    ]

    for address, attribute in RESTS_ON[value]:
        plan = _known_only_after_apply(plan, address, attribute)

    for threat in _scanned_plan(plan):
        assert threat.path is not None
        assert threat.path.certainty is ReachCertainty.CONDITIONAL, threat.description


@pytest.mark.parametrize(("name", "form"), CASES, ids=CASE_IDS)
def test_a_path_finding_is_shaped_as_its_path_says(name: str, form: str) -> None:
    catalog = {item.family_id: item for item in capabilities.CAPABILITIES}
    for threat in _path_threats(name, form):
        path = threat.path
        assert path is not None
        assert threat.source is ThreatSource.PATH
        assert threat.rule_id == path_rule_id(PathClass.PATH, path.capability)
        assert threat.rule_id.startswith(PATH_RULE_PREFIX)
        assert threat.resource_address == path.entry
        base = catalog[path.capability].severity
        if path.certainty is ReachCertainty.DEFINITE:
            assert (threat.severity, threat.confidence) == (base, 1.0)
            assert not any(hop.assumptions for hop in path.hops)
        else:
            assert (threat.severity, threat.confidence) == (lower_severity(base), 0.6)
            # A conditional path says what it rests on
            assert any(
                hop.assumptions or any(grant.assumptions for grant in hop.evidence)
                for hop in path.hops
            )


# -- Findings about a role as a whole, and roles that were not evaluated -------------------


@pytest.mark.parametrize(("name", "form"), MARKED_CASES)
def test_the_role_level_findings_are_the_ones_the_intent_says(name: str, form: str) -> None:
    names = support.names_by_address(name, form)
    found = {
        (names.get(threat.resource_address, threat.resource_address), threat.metadata["capability"])
        for threat in _report(name, form).threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
    }
    wanted = {
        (item["role"], item["capability"])
        for item in support.intent(name).get("role_findings", [])
        if _holds_in(item, form)
    }

    assert found == wanted


@pytest.mark.parametrize(("name", "form"), CASES, ids=CASE_IDS)
def test_the_roles_not_evaluated_are_the_ones_the_intent_says(name: str, form: str) -> None:
    names = support.names_by_address(name, form)
    report = _report(name, form)
    wanted = {
        item["resource"]
        for item in support.intent(name).get("not_evaluable", [])
        if _holds_in(item, form)
    }

    listed = {names.get(gap.address, gap.address) for gap in report.not_evaluable}
    assert listed == wanted
    assert {gap.kind for gap in report.not_evaluable} <= {NotEvaluableKind.ROLE}
    # One finding of severity info per such role, so that every format shows the gap
    raised = [threat for threat in report.threats if threat.rule_id == ROLE_NOT_EVALUABLE_RULE_ID]
    assert {names.get(t.resource_address, t.resource_address) for t in raised} == wanted
    assert len(raised) == len(wanted)
    assert all(threat.severity.value == "info" for threat in raised)
    # Each of these fixtures leaves out something no scan of it can read: complete
    assert not report.incomplete


# -- The entries -------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "form"), CASES, ids=CASE_IDS)
def test_the_entries_are_the_ones_the_intent_lists(name: str, form: str) -> None:
    names = support.names_by_address(name, form)
    radius = _report(name, form).agent_blast_radius

    assert sorted(names[entry.agent] for entry in radius) == sorted(support.intent(name)["entries"])
    for entry in radius:
        kind = support.kind_of(name, names[entry.agent])
        assert kind is not None and entry.kind.value == kind.value


# -- What must not be reported ------------------------------------------------------------
#
# ``must_not_report`` is prose with keys. That nothing beyond the intent is reported is
# what the exact comparisons above hold; the checks here read the keys of each entry for
# what they say on their own, so that an intent cannot rule something out and list it too.


def _uses(path: Path_, capability: str) -> bool:
    """Whether a path ends in a capability or takes a hop with it."""
    return path[2] == capability or any(hop[3] == capability for hop in path[3])


@pytest.mark.parametrize(("name", "form"), MARKED_CASES)
def test_no_path_the_intent_rules_out_is_reported(name: str, form: str) -> None:
    paths = _under_the_address_map(name, form)
    for item in support.intent(name)["must_not_report"]:
        if "condition" in item:
            continue
        entry, target, capability = item.get("entry"), item.get("target"), item.get("capability")
        what = item["what"]
        if entry is None and (capability is None or "unscoped grant" in what or "dropped" in what):
            continue
        hit = [
            path
            for path in paths
            if (entry is None or path[0] == entry)
            and (target is None or path[1] == target)
            and (capability is None or _uses(path, capability))
        ]
        if "definite" in what:
            hit = [path for path in hit if path[4] == "definite"]
        elif entry is not None and target is None:
            # Said of an entry alone: what it reaches is in the exact comparison
            continue
        assert not hit, (what, hit)


@pytest.mark.parametrize(("name", "form"), MARKED_CASES)
def test_no_unscoped_grant_the_intent_rules_out_is_reported(name: str, form: str) -> None:
    found = {
        threat.metadata["capability"]
        for threat in _report(name, form).threats
        if threat.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)
    }
    for item in support.intent(name)["must_not_report"]:
        if "unscoped grant" in item["what"] and "capability" in item:
            assert item["capability"] not in found, item["what"]


@pytest.mark.parametrize(("name", "form"), CASES, ids=CASE_IDS)
def test_what_is_ruled_out_of_the_blast_radius_is_not_in_it(name: str, form: str) -> None:
    names = support.names_by_address(name, form)
    radius = {names[entry.agent]: entry for entry in _report(name, form).agent_blast_radius}
    for item in support.intent(name)["must_not_report"]:
        what, entry = item["what"], item.get("entry")
        if entry is None or "condition" in item:
            continue
        if what.startswith("a path that starts at"):
            assert entry not in radius, what
        elif "blast-radius block" in what:
            target = item.get("target")
            reached = [
                row
                for row in radius[entry].reach
                if target is None or names.get(row.target, row.target) == target
            ]
            assert not reached, (what, reached)


# -- The intents speak the language of the catalog ------------------------------------------


def test_every_capability_of_an_intent_is_one_the_catalog_knows() -> None:
    known = capabilities.known_ids()
    for name in NAMES:
        intent = support.intent(name)
        named = {path["capability"] for path in intent["paths"]}
        named |= {hop["capability"] for path in intent["paths"] for hop in path["hops"]}
        named |= {item["capability"] for item in intent.get("role_findings", [])}
        named |= {item["capability"] for item in intent["must_not_report"] if "capability" in item}
        assert named <= known, (name, sorted(named - known))


def test_every_hop_of_an_intent_has_the_kind_the_catalog_gives_its_capability() -> None:
    kinds = {
        capability_id: {item.hop.value for item in capabilities.resolve(capability_id)}
        for capability_id in capabilities.known_ids()
    }
    for name in NAMES:
        for path in support.intent(name)["paths"]:
            for hop in path["hops"]:
                assert kinds[hop["capability"]] == {hop["kind"]}, (name, path["id"], hop)
            # Only a hop that gains a role is followed by another
            assert [hop["kind"] for hop in path["hops"][:-1]] == ["assume"] * (
                len(path["hops"]) - 1
            )

"""The whole engine on real AgentCore templates: what must not change, and what must hold.

``test_fixture_paths.py`` says what each fixture reports. The tests here say how that
report behaves when the input is changed in ways that mean nothing, when it grows, and
when it leaves the engine through the command line:

- renaming every resource, reordering the resources and adding a resource nobody refers
  to change nothing but the names, in a template and in a plan alike;
- a stack with many agents on one role is cut at the caps, says so, and loses nothing
  the caps do not cut;
- the work grows with the agents plus the targets, in questions to the evaluator and in
  the steps the evaluator takes for one role;
- ``threatcode scan`` writes the paths in every output format, and ``threatcode fs``
  finds them in a directory of templates.

Every template here is a fixture of ``tests/fixtures/agentcore`` or made from one. It
goes through the parser, the graph with its role pass, and the engine with the real
capability catalog.
"""

from __future__ import annotations

import copy
import json
import random
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore import test_normalize_support as support
from tests.test_agentcore.test_fixture_paths import KNOWN_DEFECTS, PATH_COUNTS
from tests.test_agentcore.test_normalize_support import FIXTURES, FORMS, NAMES
from threatcode.agentcore import access, access_adapters, access_paths, access_reach
from threatcode.agentcore.access import MAX_LISTED_REACH_PER_ENTRY, MAX_PATH_THREATS_PER_ENTRY
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import StepBudget
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableReason, ThreatReport
from threatcode.models.threat import PATH_RULE_PREFIX, Threat
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = "template.json"
PLAN = "plan.json"
CASES = [(name, file) for name in NAMES for file in (TEMPLATE, PLAN)]
CASE_IDS = [f"{name}-{file}" for name, file in CASES]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    """One engine for the module: loading the built-in rules is most of a scan's cost."""
    return HybridEngine()


def graph_of(data: dict[str, Any], file: str) -> InfraGraph:
    parser = TerraformPlanParser() if file == PLAN else CloudFormationParser()
    return InfraGraph.from_parsed(parser.parse(data))


def scan(engine: HybridEngine, data: dict[str, Any], file: str) -> ThreatReport:
    return engine.analyze(graph_of(data, file), input_file=file)


def path_threats(report: ThreatReport) -> list[Threat]:
    return [threat for threat in report.threats if threat.path is not None]


def said(report: ThreatReport) -> dict[str, Any]:
    """What a report says, without what is made from a name: the ids of the threats.

    The paths with their hops and the statements they cite, the blast radius of every
    agent, what was not evaluated, in the order the report gives them; and every threat
    by rule and resource, in an order of their own.
    """
    radius = []
    for entry in report.agent_blast_radius:
        listed = entry.to_dict()
        listed["reach"] = [
            {**row, "threat_id": bool(row.get("threat_id"))} for row in listed["reach"]
        ]
        radius.append(listed)
    found = {
        "paths": [
            {
                "rule": threat.rule_id,
                "severity": threat.severity.value,
                "resource": threat.resource_address,
                "path": threat.path.to_dict() if threat.path is not None else None,
            }
            for threat in path_threats(report)
        ],
        "radius": radius,
        "gaps": [gap.to_dict() for gap in report.not_evaluable],
        "threats": sorted([threat.rule_id, threat.resource_address] for threat in report.threats),
    }
    plain: dict[str, Any] = json.loads(json.dumps(found))
    return plain


def in_any_order(found: dict[str, Any]) -> dict[str, Any]:
    """``said`` with every list the report sorts by address sorted by content instead."""

    def key(value: object) -> str:
        return json.dumps(value, sort_keys=True)

    radius = []
    for entry in found["radius"]:
        radius.append(
            {
                **entry,
                "reach": sorted(entry["reach"], key=key),
                "roles": sorted(entry["roles"]),
                "aggregated": sorted(entry["aggregated"], key=key),
                "not_evaluable": sorted(entry["not_evaluable"], key=key),
            }
        )
    return {
        "paths": sorted(found["paths"], key=key),
        "radius": sorted(radius, key=key),
        "gaps": sorted(found["gaps"], key=key),
        "threats": sorted(found["threats"]),
    }


# -- Renaming --------------------------------------------------------------------------------


def addresses(data: dict[str, Any], file: str) -> list[str]:
    """The address of every resource of the input, longest first."""
    if file == PLAN:
        found = [entry["address"] for entry in data["configuration"]["root_module"]["resources"]]
    else:
        found = list(data["Resources"])
    return sorted(found, key=len, reverse=True)


def new_address(address: str, file: str, rename: Callable[[str], str]) -> str:
    if file != PLAN:
        return rename(address)
    # In a plan the name is the last part: aws_iam_role.agent, data.aws_iam_policy_document.x
    head, name = address.rsplit(".", 1)
    return f"{head}.{rename(name)}"


def renamed(data: dict[str, Any], file: str, rename: Callable[[str], str]) -> dict[str, Any]:
    """The input with every resource under another name, wherever it is named.

    An address is replaced as a whole word in the text of the input: a logical id in a
    ``Ref``, an ``Fn::GetAtt`` and an ``Fn::Sub``; an address of a plan in its values,
    its changes and the references of its configuration. A plan also states the name
    of a resource by itself, beside its address.
    """
    text = json.dumps(data)
    word = r"A-Za-z0-9_\-" if file == PLAN else "A-Za-z0-9"
    before = rf"(?<![{word}.])" if file == PLAN else rf"(?<![{word}])"
    for address in addresses(data, file):
        changed = new_address(address, file, rename)
        text = re.sub(
            before + re.escape(address) + rf"(?![{word}])", lambda _, to=changed: to, text
        )
    changed_data: dict[str, Any] = json.loads(text)
    if file == PLAN:
        names = {address.rsplit(".", 1)[1] for address in addresses(data, file)}
        pending: list[Any] = [changed_data]
        while pending:
            node = pending.pop()
            if isinstance(node, dict):
                if "address" in node and "type" in node and node.get("name") in names:
                    node["name"] = rename(node["name"])
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)
    return changed_data


def under_the_old_names(
    found: dict[str, Any], data: dict[str, Any], file: str, rename: Callable[[str], str]
) -> dict[str, Any]:
    text = json.dumps(found)
    for address in addresses(data, file):
        text = text.replace(new_address(address, file, rename), address)
    back: dict[str, Any] = json.loads(text)
    back["threats"] = sorted(back["threats"])
    return back


class TestRenaming:
    """The name of a resource is its address and nothing else."""

    @pytest.mark.parametrize(("name", "file"), CASES, ids=CASE_IDS)
    def test_names_that_sort_as_before_change_nothing_but_the_names(
        self, engine: HybridEngine, name: str, file: str
    ) -> None:
        data = support.loaded(name, file)

        def rename(old: str) -> str:
            return f"zz_{old}" if file == PLAN else f"Zz{old}"

        changed = renamed(data, file, rename)
        assert set(addresses(changed, file)).isdisjoint(addresses(data, file))

        before = said(scan(engine, data, file))
        after = said(scan(engine, changed, file))

        assert under_the_old_names(after, data, file, rename) == before

    @pytest.mark.parametrize(("name", "file"), CASES, ids=CASE_IDS)
    def test_names_that_sort_another_way_change_only_the_order(
        self, engine: HybridEngine, name: str, file: str
    ) -> None:
        """What is reported is sorted by address; what is found does not depend on it."""
        data = support.loaded(name, file)

        def rename(old: str) -> str:
            return f"r_{old[::-1]}" if file == PLAN else f"R{old[::-1]}"

        changed = renamed(data, file, rename)

        before = said(scan(engine, data, file))
        after = under_the_old_names(said(scan(engine, changed, file)), data, file, rename)

        assert in_any_order(after) == in_any_order(before)


# -- Reordering ------------------------------------------------------------------------------


def reordered(data: dict[str, Any], file: str, mix: Callable[[list[Any]], None]) -> dict[str, Any]:
    changed = copy.deepcopy(data)
    if file != PLAN:
        items = list(changed["Resources"].items())
        mix(items)
        changed["Resources"] = dict(items)
        return changed
    mix(changed["planned_values"]["root_module"]["resources"])
    mix(changed["resource_changes"])
    mix(changed["configuration"]["root_module"]["resources"])
    return changed


def _reverse(items: list[Any]) -> None:
    items.reverse()


def _shuffle(seed: int) -> Callable[[list[Any]], None]:
    def mix(items: list[Any]) -> None:
        random.Random(seed).shuffle(items)

    return mix


class TestReordering:
    @pytest.mark.parametrize(("name", "file"), CASES, ids=CASE_IDS)
    @pytest.mark.parametrize(
        "mix", [_reverse, _shuffle(1), _shuffle(2)], ids=["reversed", "shuffled-1", "shuffled-2"]
    )
    def test_the_order_of_the_resources_changes_nothing(
        self, engine: HybridEngine, name: str, file: str, mix: Callable[[list[Any]], None]
    ) -> None:
        """Paths, blast radius and gaps come out the same, in the same order.

        The findings of the rules follow the order of the input, as they always have,
        so the threats as a whole are compared as a set.
        """
        data = support.loaded(name, file)
        changed = reordered(data, file, mix)
        assert sorted(addresses(changed, file)) == sorted(addresses(data, file))

        before = scan(engine, data, file)
        after = scan(engine, changed, file)

        assert said(after) == said(before)
        ids = Counter(threat.id for threat in before.threats)
        assert Counter(threat.id for threat in after.threats) == ids
        assert [t.id for t in path_threats(after)] == [t.id for t in path_threats(before)]


# -- A resource nobody refers to --------------------------------------------------------------

UNRELATED_TEMPLATE = {
    "Type": "AWS::SQS::Queue",
    "Properties": {"QueueName": "unrelated-jobs", "KmsMasterKeyId": "alias/aws/sqs"},
}
UNRELATED = "aws_sqs_queue.unrelated"


def with_an_unrelated_resource(data: dict[str, Any], file: str) -> tuple[dict[str, Any], str]:
    """The input with one more resource, which refers to nothing and is referred to by nothing."""
    changed = copy.deepcopy(data)
    if file != PLAN:
        changed["Resources"]["UnrelatedQueue"] = copy.deepcopy(UNRELATED_TEMPLATE)
        return changed, "UnrelatedQueue"
    values = {"name": "unrelated-jobs", "kms_master_key_id": "alias/aws/sqs"}
    stated = {"address": UNRELATED, "mode": "managed", "type": "aws_sqs_queue", "name": "unrelated"}
    provider = "registry.terraform.io/hashicorp/aws"
    changed["planned_values"]["root_module"]["resources"].append(
        {**stated, "provider_name": provider, "schema_version": 0, "values": values}
    )
    changed["resource_changes"].append(
        {
            **stated,
            "provider_name": provider,
            "change": {
                "actions": ["create"],
                "before": None,
                "after": values,
                "after_unknown": {"arn": True, "id": True, "url": True},
                "before_sensitive": False,
                "after_sensitive": {},
            },
        }
    )
    changed["configuration"]["root_module"]["resources"].append(
        {
            **stated,
            "provider_config_key": "aws",
            "expressions": {
                "name": {"constant_value": "unrelated-jobs"},
                "kms_master_key_id": {"constant_value": "alias/aws/sqs"},
            },
            "schema_version": 0,
        }
    )
    return changed, UNRELATED


class TestAnUnrelatedResource:
    @pytest.mark.parametrize(("name", "file"), CASES, ids=CASE_IDS)
    def test_it_changes_nothing_about_the_agents(
        self, engine: HybridEngine, name: str, file: str
    ) -> None:
        data = support.loaded(name, file)
        changed, address = with_an_unrelated_resource(data, file)

        before = scan(engine, data, file)
        after = scan(engine, changed, file)

        assert address in graph_of(changed, file).nodes
        assert after.scanned_resources == before.scanned_resources + 1
        about_the_rest = said(after)
        about_the_rest["threats"] = [
            entry for entry in about_the_rest["threats"] if entry[1] != address
        ]
        assert about_the_rest == said(before)
        # The same findings, down to their ids: nothing about the rest was reworded
        kept = [threat.id for threat in after.threats if threat.resource_address != address]
        assert Counter(kept) == Counter(threat.id for threat in before.threats)


# -- Agents a loop or a module makes ----------------------------------------------------------

GENERATED = [
    ("for_each_roles", "template.json"),
    ("for_each_roles", "template.yml"),
    ("for_each_roles", "plan.json"),
    ("nested_module", "plan.json"),
]


class TestAgentsMadeByALoopOrAModule:
    """Two agents from one block, each with a role of its own, scoped to its own memory."""

    @pytest.mark.parametrize(("name", "file"), GENERATED, ids=[f"{n}-{f}" for n, f in GENERATED])
    def test_each_reaches_its_own_memory_and_not_its_sibling_s(self, name: str, file: str) -> None:
        report = support.report(name, file)
        from_a_plan = file == PLAN

        assert path_threats(report) == []
        assert report.not_evaluable == []
        assert len(report.agent_blast_radius) == 2
        billing, support_ = sorted(report.agent_blast_radius, key=lambda entry: entry.agent)
        assert "illing" in billing.agent and "upport" in support_.agent
        for radius, tenant in ((billing, "illing"), (support_, "upport")):
            assert radius.reach, radius.agent
            assert not radius.truncated
            for row in radius.reach:
                assert row.capability.startswith("memory.")
                assert tenant in row.target, (radius.agent, row.target)
                assert not row.threat_id
                assert row.certainty.value == ("conditional" if from_a_plan else "definite")


# -- Many agents ------------------------------------------------------------------------------

SHARED = "shared_wildcard_role"
RUNTIME = "SupportAgentRuntime36676EF7"
MEMORY = "SupportAgentMemory5357D50E"
SHARED_ROLE = "AgentRoleF4A42D6B"


def many_agents(agents: int, memories: int) -> dict[str, Any]:
    """The shared wildcard role fixture with more runtimes on its role and more memories.

    The fixture has two of each. Every added runtime is a copy of one of its runtimes
    under another name, with the same role, image and memory; every added memory is a
    copy of one of its memories.
    """
    template = support.loaded(SHARED, TEMPLATE)
    resources = template["Resources"]
    for index in range(agents - 2):
        clone = copy.deepcopy(resources[RUNTIME])
        clone["Properties"]["AgentRuntimeName"] = f"tenant_{index:04d}_agent"
        resources[f"Tenant{index:04d}Runtime"] = clone
    for index in range(memories - 2):
        clone = copy.deepcopy(resources[MEMORY])
        clone["Properties"]["Name"] = f"tenant_{index:04d}_memory"
        resources[f"Tenant{index:04d}Memory"] = clone
    return template


def analysis_of(template: dict[str, Any]) -> access.AccessAnalysis:
    graph = graph_of(template, TEMPLATE)
    return access.analyze(graph, graph.roles, access_adapters.default_catalog())


MANY_AGENTS = 30
MANY_MEMORIES = 90


@pytest.fixture(scope="module")
def many() -> dict[str, Any]:
    return many_agents(MANY_AGENTS, MANY_MEMORIES)


@pytest.fixture(scope="module")
def report(many: dict[str, Any]) -> ThreatReport:
    return HybridEngine().analyze(graph_of(many, TEMPLATE), input_file=TEMPLATE)


@pytest.fixture(scope="module")
def uncut(many: dict[str, Any]) -> access.AccessAnalysis:
    """The same analysis with caps no entry of this template meets."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(access_paths, "MAX_PATH_THREATS_PER_ENTRY", 10**6)
        patch.setattr(access_paths, "MAX_LISTED_REACH_PER_ENTRY", 10**6)
        return analysis_of(many)


class TestManyAgents:
    AGENTS = MANY_AGENTS

    def test_the_template_is_past_both_caps(self, uncut: access.AccessAnalysis) -> None:
        assert len(uncut.blast_radius) == self.AGENTS
        for radius in uncut.blast_radius:
            assert not radius.truncated and not radius.aggregated
            assert len(radius.reach) > MAX_LISTED_REACH_PER_ENTRY
        per_entry = Counter(path.entry for path in uncut.paths)
        assert set(per_entry) == {radius.agent for radius in uncut.blast_radius}
        assert min(per_entry.values()) > MAX_PATH_THREATS_PER_ENTRY

    def test_each_agent_raises_its_most_severe_paths_in_order_and_no_more(
        self, report: ThreatReport, uncut: access.AccessAnalysis
    ) -> None:
        catalog = access_adapters.default_catalog()

        def most_severe_first(every: list[Any]) -> list[Any]:
            """By severity, certainty and length; among equals the capabilities take turns."""
            turns: Counter[tuple[str, int, int]] = Counter()
            weighed = []
            for position, path in enumerate(every):
                capability = catalog.get(path.capability)
                assert capability is not None
                order = path.order_key()
                turns[(path.capability, order[0], order[1])] += 1
                turn = turns[(path.capability, order[0], order[1])]
                weighed.append(((-capability.severity.rank, order[0], order[1], turn), position))
            return [every[position] for _, position in sorted(weighed)]

        found = path_threats(report)
        assert len(found) == self.AGENTS * MAX_PATH_THREATS_PER_ENTRY
        by_entry: dict[str, list[Any]] = {}
        for threat in found:
            assert threat.path is not None
            by_entry.setdefault(threat.path.entry, []).append(threat.path)
        for radius in uncut.blast_radius:
            every = [path for path in uncut.paths if path.entry == radius.agent]
            assert every == sorted(every, key=lambda path: path.order_key())
            kept = most_severe_first(every)[:MAX_PATH_THREATS_PER_ENTRY]
            assert by_entry[radius.agent] == sorted(kept, key=lambda path: path.order_key())

    def test_what_is_cut_is_counted_and_the_entry_says_so(
        self, report: ThreatReport, uncut: access.AccessAnalysis
    ) -> None:
        whole = {radius.agent: radius for radius in uncut.blast_radius}
        assert len(report.agent_blast_radius) == self.AGENTS
        for radius in report.agent_blast_radius:
            assert radius.truncated
            assert len(radius.reach) == MAX_LISTED_REACH_PER_ENTRY
            every = whole[radius.agent].reach
            listed = {(row.capability, row.target, row.role) for row in radius.reach}
            assert len(listed) == MAX_LISTED_REACH_PER_ENTRY
            # What is listed is part of the whole, and what is not is counted, per
            # role and capability, with the surest certainty among it
            rest = [row for row in every if (row.capability, row.target, row.role) not in listed]
            assert len(rest) == len(every) - MAX_LISTED_REACH_PER_ENTRY
            counted = Counter((row.role, row.capability) for row in rest)
            assert {(a.role, a.capability): a.targets for a in radius.aggregated} == counted
            for aggregated in radius.aggregated:
                surest = max(
                    (row.certainty for row in rest if row.capability == aggregated.capability),
                    key=lambda certainty: certainty.rank,
                )
                assert aggregated.certainty is surest
            # Every path that is a threat keeps its row
            with_a_threat = [row for row in radius.reach if row.threat_id]
            assert len(with_a_threat) == MAX_PATH_THREATS_PER_ENTRY

    def test_a_cap_on_what_is_listed_leaves_the_scan_complete(self, report: ThreatReport) -> None:
        """The role is evaluated in full: the caps cut the report, not the analysis."""
        assert report.not_evaluable == []
        assert not report.incomplete

    def test_the_finding_about_the_role_is_raised_once_per_capability(
        self, report: ThreatReport
    ) -> None:
        unscoped = [
            threat
            for threat in report.threats
            if threat.rule_id.startswith("AGENTCORE_UNSCOPED_")
            and threat.resource_address == SHARED_ROLE
        ]
        assert unscoped
        assert len({threat.rule_id for threat in unscoped}) == len(unscoped)
        for threat in unscoped:
            assert len(threat.metadata[access.METADATA_AGENTS]) == self.AGENTS

    def test_past_the_cap_on_visits_an_entry_is_listed_and_not_evaluated(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        template = many_agents(6, 6)
        uncut = analysis_of(template)
        visits = len(uncut.blast_radius[0].reach)
        monkeypatch.setattr(access_paths, "MAX_REACH_VISITS", 3 * visits)

        report = HybridEngine().analyze(graph_of(template, TEMPLATE), input_file=TEMPLATE)

        assert len(report.agent_blast_radius) == 6
        cut = [radius for radius in report.agent_blast_radius if not radius.reach]
        assert 0 < len(cut) < 6
        for radius in cut:
            assert radius.truncated
        reasons = {(gap.address, gap.reason) for gap in report.not_evaluable}
        assert reasons == {(radius.agent, NotEvaluableReason.EVALUATION_LIMIT) for radius in cut}
        assert report.incomplete


# -- Scaling ----------------------------------------------------------------------------------


class _CountedBudget(StepBudget):
    """A step budget that remembers its allowance, so that what was used can be read."""

    __slots__ = ("allowance",)
    made: list[_CountedBudget] = []  # noqa: RUF012 - the list is the point: one per test

    def __init__(self, steps: int) -> None:
        super().__init__(steps)
        self.allowance = steps
        _CountedBudget.made.append(self)

    @property
    def used(self) -> int:
        return self.allowance - self.remaining


class TestScaling:
    SIZES = ((4, 4), (8, 8), (16, 3), (3, 40), (40, 40), (80, 80))

    def test_the_questions_grow_with_agents_plus_targets(self) -> None:
        def questions(agents: int, memories: int) -> int:
            return analysis_of(many_agents(agents, memories)).operations

        base = questions(2, 2)
        per_agent = (questions(4, 2) - base) // 2
        per_memory = (questions(2, 4) - base) // 2

        assert per_agent > 0 and per_memory > 0
        for agents, memories in self.SIZES:
            want = base + per_agent * (agents - 2) + per_memory * (memories - 2)
            assert questions(agents, memories) == want, (agents, memories)

    def test_the_steps_for_one_role_grow_with_agents_plus_targets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """What one question costs does not depend on how large the input is.

        The premises of an analysis bind the ARN of every node. A question is asked
        with the bindings it can touch; with all of them, the steps of the shared role
        grew with the square of the stack and met the budget of a role near 150 nodes.
        """
        monkeypatch.setattr(access_reach, "StepBudget", _CountedBudget)

        def steps(agents: int, memories: int) -> int:
            _CountedBudget.made = []
            analysis = analysis_of(many_agents(agents, memories))
            assert analysis.not_evaluable == ()
            # The shared role is the one that reaches everything: it takes the most
            return max(budget.used for budget in _CountedBudget.made)

        base = steps(2, 2)
        per_agent = (steps(4, 2) - base) // 2
        per_memory = (steps(2, 4) - base) // 2

        assert per_agent > 0 and per_memory > 0
        for agents, memories in self.SIZES:
            want = base + per_agent * (agents - 2) + per_memory * (memories - 2)
            assert steps(agents, memories) == want, (agents, memories)
        assert steps(80, 80) < access_reach.ROLE_STEP_BUDGET // 10

    def test_a_large_stack_on_one_role_is_evaluated_in_full(self) -> None:
        analysis = analysis_of(many_agents(120, 240))

        assert analysis.not_evaluable == ()
        assert len(analysis.paths) == 120 * MAX_PATH_THREATS_PER_ENTRY


# -- The command line --------------------------------------------------------------------------

SHARED_TEMPLATE = FIXTURES / SHARED / TEMPLATE
BILLING = "BillingAgentRuntimeB8EACD0B"
SUPPORT = "SupportAgentRuntime36676EF7"
WAREHOUSE = "WarehouseCredentials2C08DF26"
INTERPRETER = "ReportsInterpreterBB854230"


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    """Run ``threatcode`` in-process and return (exit code, stdout, stderr)."""
    code = 0
    try:
        cli.main(args=list(args), prog_name="threatcode", standalone_mode=False)
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


class TestScanInEveryFormat:
    """``threatcode scan`` on the shared role fixture: ten paths, written every way."""

    def scan(self, capsys: pytest.CaptureFixture[str], output_format: str) -> str:
        code, stdout, stderr = run(
            capsys, "scan", str(SHARED_TEMPLATE), "--no-llm", "--format", output_format
        )
        # 1: threats were found. The scan is complete, so it is not 3.
        assert code == 1
        assert stderr.splitlines()[-2:] == [
            "Scanned 11 resources, found 26 threats.",
            "2 agents, 10 attack paths (10 definite), 0 roles not evaluable",
        ]
        return stdout

    def test_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = json.loads(self.scan(capsys, "json"))

        paths = [threat for threat in report["threats"] if threat.get("path")]
        assert len(paths) == 10
        assert {threat["rule_id"] for threat in paths} == {
            "AGENTCORE_PATH_IMAGE_PULL",
            "AGENTCORE_PATH_MEMORY_READ",
            "AGENTCORE_PATH_MEMORY_WRITE",
            "AGENTCORE_PATH_RUNTIME_INVOKE",
            "AGENTCORE_PATH_SECRETS_READ",
        }
        (secret,) = [
            threat["path"]
            for threat in paths
            if threat["path"]["entry"] == BILLING and threat["path"]["target"] == WAREHOUSE
        ]
        assert secret["certainty"] == "definite"
        assert [(hop["source"], hop["destination"], hop["kind"]) for hop in secret["hops"]] == [
            (BILLING, INTERPRETER, "assume"),
            (INTERPRETER, WAREHOUSE, "access"),
        ]
        first = secret["hops"][0]["evidence"]
        assert {grant["action"] for grant in first} == {
            "bedrock-agentcore:StartCodeInterpreterSession",
            "bedrock-agentcore:InvokeCodeInterpreter",
        }
        assert all(grant["role"] == SHARED_ROLE for grant in first)
        assert secret["hops"][1]["evidence"][0]["action"] == "secretsmanager:GetSecretValue"
        radius = {entry["agent"]: entry for entry in report["agent_blast_radius"]}
        assert set(radius) == {BILLING, SUPPORT}
        assert len(radius[BILLING]["reach"]) == 10
        # Everything was evaluated, and a report with nothing to list has no such list
        assert "not_evaluable" not in report

    def test_sarif(self, capsys: pytest.CaptureFixture[str]) -> None:
        document = json.loads(self.scan(capsys, "sarif"))

        (sarif_run,) = document["runs"]
        results = [r for r in sarif_run["results"] if r["ruleId"].startswith(PATH_RULE_PREFIX)]
        assert len(results) == 10
        rules = {rule["id"] for rule in sarif_run["tool"]["driver"]["rules"]}
        assert {result["ruleId"] for result in results} <= rules
        for result in results:
            (flow,) = result["codeFlows"]
            (thread,) = flow["threadFlows"]
            stops = [
                location["location"]["logicalLocations"][0]["fullyQualifiedName"]
                for location in thread["locations"]
            ]
            properties = result["properties"]
            assert stops[0] == properties["entry"] and stops[-1] == properties["target"]
            assert properties["certainty"] == "definite"
        two_hops = [r for r in results if r["properties"]["capability"] == "secrets.read"]
        assert len(two_hops) == 2
        for result in two_hops:
            assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) == 3

    def test_markdown(self, capsys: pytest.CaptureFixture[str]) -> None:
        text = self.scan(capsys, "markdown")

        assert text.count("**Attack path** `") == 10
        assert f"(definite, 2 hops): `{BILLING}` -> `{INTERPRETER}` -> `{WAREHOUSE}`" in text
        assert f"(definite, 1 hop): `{SUPPORT}` -> `{BILLING}`" in text
        assert "## Agent blast radius" in text
        assert f"### `{BILLING}` (runtime)" in text and f"### `{SUPPORT}` (runtime)" in text
        assert f"| `secrets.read` | `{WAREHOUSE}` | definite | `ReportsInterpreterRole" in text

    def test_bitbucket(self, capsys: pytest.CaptureFixture[str]) -> None:
        document = json.loads(self.scan(capsys, "bitbucket"))

        assert document["report"]["result"] == "FAILED"
        about_paths = [
            annotation
            for annotation in document["annotations"]
            if "is taken to be prompt-injected" in annotation["details"]
        ]
        assert len(about_paths) == 10
        assert {annotation["path"] for annotation in about_paths} == {BILLING, SUPPORT}
        assert any(WAREHOUSE in annotation["details"] for annotation in about_paths)

    def test_matrix(self, capsys: pytest.CaptureFixture[str]) -> None:
        layer = json.loads(self.scan(capsys, "matrix"))

        by_technique = {entry["techniqueID"]: entry["comment"] for entry in layer["techniques"]}
        path = "Agent reaches a resource that is not its own"
        # Each capability maps its paths to the technique the catalog gives it
        assert by_technique["T1213"].count(f"{path} (memory.read)") == 2
        assert by_technique["T1555.006"] == (
            f"2 finding(s): {path} (secrets.read); {path} (secrets.read)"
        )
        assert by_technique["T1565.001"].count(f"{path} (memory.write)") == 2
        assert by_technique["T1078.004"].count(f"{path} (runtime.invoke)") == 2
        assert by_technique["T1530"].count(f"{path} (image.pull)") == 2

    def test_diagram(self, capsys: pytest.CaptureFixture[str]) -> None:
        svg = self.scan(capsys, "diagram")

        assert svg.startswith("<svg") or svg.lstrip().startswith("<?xml")
        assert 'class="attack-paths"' in svg
        assert svg.count('class="edge agent-reach-edge"') == 8
        for address in (BILLING, SUPPORT, WAREHOUSE, INTERPRETER):
            assert address in svg

    @pytest.mark.parametrize(
        ("file", "summary"),
        [
            ("template.json", "2 agents, 10 attack paths (10 definite), 0 roles not evaluable"),
            ("template.yml", "2 agents, 10 attack paths (10 definite), 0 roles not evaluable"),
            ("plan.json", "2 agents, 10 attack paths (0 definite), 0 roles not evaluable"),
        ],
    )
    def test_the_summary_line_of_each_form(
        self, capsys: pytest.CaptureFixture[str], file: str, summary: str
    ) -> None:
        code, stdout, stderr = run(capsys, "scan", str(FIXTURES / SHARED / file), "--no-llm")

        assert code == 1
        assert stderr.splitlines()[-1] == summary
        paths = [threat for threat in json.loads(stdout)["threats"] if threat.get("path")]
        assert len(paths) == 10
        certain = "conditional" if file == PLAN else "definite"
        assert {threat["path"]["certainty"] for threat in paths} == {certain}


@pytest.fixture(scope="module")
def result(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """What ``threatcode fs`` writes for the fixture directory, with its exit code."""
    output = tmp_path_factory.mktemp("fs") / "result.json"
    code = 0
    try:
        cli.main(
            args=["fs", str(FIXTURES), "--scanners", "misconfig", "--no-llm", "-o", str(output)],
            prog_name="threatcode",
            standalone_mode=False,
        )
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    found: dict[str, Any] = json.loads(output.read_text(encoding="utf-8"))
    found["exit_code"] = code
    return found


class TestADirectoryOfFixtures:
    """``threatcode fs`` over the fixture directory: every form of every fixture."""

    def test_every_file_is_analyzed(self, result: dict[str, Any]) -> None:
        misconfig = result["misconfig"]

        assert misconfig["failed_files"] == []
        assert misconfig["iac_files_failed"] == 0
        # Threats were found, and nothing that is in the input was left unanalyzed
        assert result["exit_code"] == 1
        assert misconfig["resources_not_evaluable"] == 0

    def test_the_paths_of_every_form_of_every_fixture_are_found(
        self, result: dict[str, Any]
    ) -> None:
        found: Counter[str] = Counter()
        for finding in result["misconfig"]["findings"]:
            if finding["rule_id"].startswith(PATH_RULE_PREFIX) and finding.get("path"):
                found[str(Path(finding["source_file"]).relative_to(FIXTURES))] += 1

        want: Counter[str] = Counter()
        for name, (template, plan) in PATH_COUNTS.items():
            want[f"{name}/template.json"] = template
            want[f"{name}/template.yml"] = template
            want[f"{name}/plan.json"] = plan
        # The anonymous gateway once more, as a plan over the gateway that is deployed
        want["deployed_gateway/plan.deployed.json"] = 1
        # A form with a known defect (test_fixture_paths.KNOWN_DEFECTS) is held to it
        # failing, so that its fix takes the entry out, and left out of the comparison
        for name, form in KNOWN_DEFECTS:
            known = f"{name}/{FORMS[form]}"
            assert found[known] != want[known], f"{known} is fixed: drop it from KNOWN_DEFECTS"
            del found[known]
        assert found == +want
        assert sum(found.values()) == 159

    def test_what_was_not_evaluated_names_its_file(self, result: dict[str, Any]) -> None:
        entries = result["misconfig"]["not_evaluable"]

        assert entries
        for entry in entries:
            assert Path(entry["source_file"]).is_file()
            assert entry["scan_incomplete"] is False
        by_file = {
            str(Path(entry["source_file"]).relative_to(FIXTURES)): entry["reason"]
            for entry in entries
            if not entry["source_file"].endswith(".tf")
        }
        assert by_file == {
            "computed_policy/plan.json": "policy_opaque",
            "computed_policy/template.json": "policy_opaque",
            "computed_policy/template.yml": "policy_opaque",
            "permissions_boundary/plan.json": "boundary_opaque",
        }

    def test_a_raw_terraform_file_reports_no_path_and_says_why(
        self, result: dict[str, Any]
    ) -> None:
        """A ``.tf`` file is not evaluated: no reference is followed, so no role is known."""
        raw = f"{SHARED}/main.tf"
        findings = [
            finding
            for finding in result["misconfig"]["findings"]
            if finding["source_file"].endswith(raw)
        ]
        gaps = [
            entry
            for entry in result["misconfig"]["not_evaluable"]
            if entry["source_file"].endswith(raw)
        ]

        assert not [finding for finding in findings if finding.get("path")]
        assert {entry["reason"] for entry in gaps} == {"role_reference_unknown"}
        assert len(gaps) == 2
        assert sum(f["rule_id"] == "AGENTCORE_ROLE_NOT_EVALUABLE" for f in findings) == 2


# -- A resource whose address or type is not text ----------------------------------------------
#
# Terraform writes the address and the type of a resource as text. An input can state
# anything there. A parser keeps such a resource, and it cannot become a node of the
# graph: the scan must end with an error that says so, in every output format, and never
# with a traceback or with a report that reads as clean.

SCAN_FORMATS: tuple[str, ...] = next(
    tuple(parameter.type.choices)  # type: ignore[attr-defined]
    for parameter in cli.commands["scan"].params  # type: ignore[attr-defined]
    if parameter.name == "output_format"
)
NOT_TEXT: dict[str, Any] = {
    "a number": 7,
    "a list": ["aws_iam_role", "agent"],
    "an object": {"type": "aws_iam_role", "name": "agent"},
    "null": None,
    "a boolean": True,
}
STATED = [(field_, found) for field_ in ("address", "type") for found in NOT_TEXT]


def plan_with(field_: str, value: Any, address: str = "aws_iam_role.agent") -> dict[str, Any]:
    """The plan of the shared role fixture with one field of one planned resource changed."""
    plan = support.loaded(SHARED, PLAN)
    (resource,) = [
        item
        for item in plan["planned_values"]["root_module"]["resources"]
        if item["address"] == address
    ]
    resource[field_] = value
    return plan


class TestAnAddressOrATypeThatIsNotText:
    def test_every_format_of_scan_is_covered_here(self) -> None:
        assert set(SCAN_FORMATS) >= {"json", "sarif", "markdown", "bitbucket", "matrix", "diagram"}

    @pytest.mark.parametrize("output_format", SCAN_FORMATS)
    @pytest.mark.parametrize(("field_", "found"), STATED, ids=[f"{f}-{v}" for f, v in STATED])
    def test_scan_ends_with_an_error_and_writes_no_report(
        self,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
        field_: str,
        found: str,
        output_format: str,
    ) -> None:
        plan = tmp_path / "plan.json"
        plan.write_text(json.dumps(plan_with(field_, NOT_TEXT[found])), encoding="utf-8")
        written = tmp_path / "report.out"

        code, stdout, stderr = run(
            capsys, "scan", str(plan), "--no-llm", "-f", output_format, "-o", str(written)
        )

        # An error before the scan could run: not 0, which is a clean scan, and not 3,
        # which is a report that lists what it left out
        assert code == 1
        assert f"The {field_} of a resource" in stderr and f"is not text but {found}" in stderr
        assert "ParseError" in stderr
        assert "Traceback" not in stderr and "TypeError" not in stderr
        assert stdout == ""
        assert not written.exists()

    @pytest.mark.parametrize(
        "address", ["aws_iam_role.agent", "aws_bedrockagentcore_memory.billing"]
    )
    @pytest.mark.parametrize("found", sorted(NOT_TEXT))
    def test_the_graph_refuses_the_resource_whatever_it_is(self, address: str, found: str) -> None:
        """A role, which the role pass sorts, and a memory, which it does not."""
        from threatcode.exceptions import ParseError

        unchanged = TerraformPlanParser().parse(support.loaded(SHARED, PLAN))
        parsed = TerraformPlanParser().parse(plan_with("address", NOT_TEXT[found], address))
        # The parser keeps the resource: what it holds can still be read
        assert len(parsed.resources) == len(unchanged.resources)
        assert [r.address for r in parsed.resources if not isinstance(r.address, str)] == [
            NOT_TEXT[found]
        ]

        with pytest.raises(ParseError, match=f"is not text but {found}"):
            InfraGraph.from_parsed(parsed)

    def test_the_error_names_the_type_of_a_resource_without_an_address(self) -> None:
        from threatcode.exceptions import ParseError

        parsed = TerraformPlanParser().parse(plan_with("address", 7))

        with pytest.raises(ParseError, match=r"The address of a resource \(aws_iam_role\)"):
            InfraGraph.from_parsed(parsed)

    def test_a_directory_scan_lists_the_file_as_failed(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        """``threatcode fs``: the file was not analyzed, and the result says so."""
        (tmp_path / "plan.json").write_text(
            json.dumps(plan_with("address", ["a", "b"])), encoding="utf-8"
        )
        output = tmp_path / "result.json"

        code, _, _ = run(
            capsys, "fs", str(tmp_path), "--scanners", "misconfig", "--no-llm", "-o", str(output)
        )

        result = json.loads(output.read_text(encoding="utf-8"))["misconfig"]
        assert code != 0
        failed = [Path(entry["source_file"]).name for entry in result["failed_files"]]
        assert failed == ["plan.json"]
        assert "is not text but a list" in result["failed_files"][0]["error"]
        assert result["findings"] == []

    def test_text_is_taken_as_it_is(self) -> None:
        """The control: the same plan with nothing changed builds its graph."""
        graph = InfraGraph.from_parsed(TerraformPlanParser().parse(support.loaded(SHARED, PLAN)))

        assert "aws_iam_role.agent" in graph.nodes

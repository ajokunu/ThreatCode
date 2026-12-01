"""Nothing the access analysis cannot read may vanish: it is listed, and never definite.

A path through a role rests on the policies of that role and of the roles and
resources on the way. When one of them cannot be read, the hop it decides cannot be
decided: that is "not evaluated", never "absent". The tests here take a fixture, make
exactly one policy unreadable, and scan it with the whole engine:

- the role the policy leaves open is listed once, under a reason that makes the scan
  incomplete when the input holds the document, with the policy, the entry and the hop
  it leaves open in its detail;
- ``threatcode scan`` ends with the scan-incomplete exit code;
- every other finding of the fixture is what it was, and nothing became definite.

And the reverse: no fixture as it stands gains an entry, and a document the input does
not hold (a parameter, a value known after apply) keeps the reason the role assembly
gave it, which never ends a scan with code 3.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_normalize_support import FIXTURES, NAMES
from threatcode.agentcore import access_adapters, access_paths, capabilities
from threatcode.agentcore.access import METADATA_ASSUMPTIONS
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import assembly as iam_assembly
from threatcode.iam.policy import OpaquePolicy
from threatcode.iam.roles import RoleModel, RolePolicy
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import (
    NotEvaluable,
    NotEvaluableClass,
    NotEvaluableKind,
    NotEvaluableReason,
    ThreatReport,
)
from threatcode.models.threat import (
    ROLE_NOT_EVALUABLE_RULE_ID,
    AssumptionKind,
    ReachCertainty,
    Threat,
)
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser
from threatcode.pipeline import EXIT_USAGE

# 1.0.0 exits 2 for an input error; step 10 makes a scan the analysis left incomplete
# exit with it
EXIT_INCOMPLETE_SCAN = EXIT_USAGE

TEMPLATE = "template.json"
PLAN = "plan.json"
NOT_JSON = "this is not json"
# JSON that holds half of a surrogate pair: it reaches the analysis as text that is no JSON
LONE_SURROGATE = (
    '{"Version": "2012-10-17", "Statement": [{"Sid": "S\\ud800x", "Effect": "Allow", '
    '"Principal": {"Service": "bedrock-agentcore.amazonaws.com"}, "Action": "sts:AssumeRole"}]}'
)
UNREADABLE = NotEvaluableReason.POLICY_UNREADABLE

Key = tuple[str, str, str, str]
Edit = Callable[[dict[str, Any]], None]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def load(fixture: str, file: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / fixture / file).read_text(encoding="utf-8"))
    return loaded


def graph_of(data: dict[str, Any], file: str) -> InfraGraph:
    parser = (
        TerraformPlanParser(resolve=True) if file == PLAN else CloudFormationParser(resolve=True)
    )
    return InfraGraph.from_parsed(parser.parse(data))


def scan(engine: HybridEngine, data: dict[str, Any], file: str) -> ThreatReport:
    return engine.analyze(graph_of(data, file), input_file=file)


def key(threat: Threat) -> Key:
    """What a finding is, without its words: rule, resource, target and certainty."""
    if threat.agent_path is not None:
        return (
            threat.rule_id,
            threat.resource_address,
            threat.agent_path.target,
            threat.agent_path.certainty.value,
        )
    return (
        threat.rule_id,
        threat.resource_address,
        "",
        str(threat.metadata.get("certainty", "")),
    )


def keys(report: ThreatReport) -> set[Key]:
    return {key(threat) for threat in report.threats}


def prop(resource: str, *path: str | int, value: object = NOT_JSON) -> Edit:
    """Set one property of one resource of a template."""

    def edit(data: dict[str, Any]) -> None:
        at = data["Resources"][resource]["Properties"]
        for part in path[:-1]:
            at = at[part]
        at[path[-1]] = value

    return edit


def planned(address: str, attribute: str, value: object = NOT_JSON) -> Edit:
    """Set one attribute of one resource of a plan, wherever the plan states its values."""

    def edit(data: dict[str, Any]) -> None:
        changed = 0
        for resource in data["planned_values"]["root_module"]["resources"]:
            if resource["address"] == address:
                resource["values"][attribute] = value
                changed += 1
        for change in data["resource_changes"]:
            if change["address"] == address:
                change["change"]["after"][attribute] = value
                changed += 1
        assert changed == 2, f"{address} is not in both parts of the plan"

    return edit


def changed(fixture: str, file: str, *edits: Edit) -> dict[str, Any]:
    data = copy.deepcopy(load(fixture, file))
    for edit in edits:
        edit(data)
    return data


def access_findings(found: set[Key]) -> set[Key]:
    return {
        entry for entry in found if entry[0].startswith(("AGENTCORE_PATH_", "AGENTCORE_UNSCOPED_"))
    }


@dataclass(frozen=True)
class Case:
    """One fixture with one policy made unreadable, and what the scan must say.

    ``role`` is the address the gap is filed under. ``names`` is what its detail must
    hold: the policy, the entry and the hop. ``silent`` is what it must not say.
    ``lost`` are the findings of the fixture that rest on the policy and are gone,
    ``gained`` the ones that the policy, were it readable, closed or made certain.
    ``all_conditional`` says that every access finding rests on the policy and stays,
    no longer definite: the trust policy of the role the agents run as. ``base`` are
    edits made to the fixture before and after alike.
    """

    name: str
    fixture: str
    file: str
    edits: tuple[Edit, ...]
    role: str
    names: tuple[str, ...]
    lost: frozenset[Key] = frozenset()
    gained: frozenset[Key] = frozenset()
    silent: tuple[str, ...] = ()
    loses_every_access_finding: bool = False
    all_conditional: bool = False
    base: tuple[Edit, ...] = ()


PIPELINE = "LedgerPipelineRole356E1380"
INTAKE = "IntakeAgentRuntime1DE91EDD"
INTAKE_ROLE = "IntakeAgentRoleBEC156DD"
LEDGER = "LedgerCredentials25B26841"
PROVEN = "everything else that hop needs holds for certain"
SECRET_PATH: Key = ("AGENTCORE_PATH_SECRETS_READ", INTAKE, LEDGER, "definite")
PIPELINE_TRUST_RULE: Key = ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", PIPELINE, "", "")
PLAN_INTAKE = "aws_bedrockagentcore_agent_runtime.intake"
PLAN_SECRET_PATH: Key = (
    "AGENTCORE_PATH_SECRETS_READ",
    PLAN_INTAKE,
    "aws_secretsmanager_secret.ledger",
    "conditional",
)

SHARED_ROLE = "AgentRoleF4A42D6B"
BILLING = "BillingAgentRuntimeB8EACD0B"
SUPPORT = "SupportAgentRuntime36676EF7"
WAREHOUSE = "WarehouseCredentials2C08DF26"
INTERPRETER_ROLE = "ReportsInterpreterRole1BD71753"

OPS = "OpsAgentRuntime344B97ED"
OPS_ROLE = "OpsAgentRole123AD4A9"
LEDGER_RUNTIME = "LedgerAgentRuntime7D389B8C"
RESOURCE_POLICY = "LedgerAgentRuntimePolicy1C6F3A92"
LEDGER_ROLE = "LedgerAgentRole2038EEEA"


# The findings of the fixture permissions_boundary that its boundary lets through for
# certain: the memory and image paths between the two agents, and the three unscoped
# grants of the shared role
BOUNDED_FOR_CERTAIN = frozenset(
    {
        *(
            (rule, BILLING, target, "definite")
            for rule, target in (
                ("AGENTCORE_PATH_MEMORY_READ", "SupportAgentMemory5357D50E"),
                ("AGENTCORE_PATH_MEMORY_WRITE", "SupportAgentMemory5357D50E"),
                ("AGENTCORE_PATH_IMAGE_PULL", "SupportAgentRepository8AE66C91"),
            )
        ),
        *(
            (rule, SUPPORT, target, "definite")
            for rule, target in (
                ("AGENTCORE_PATH_MEMORY_READ", "BillingAgentMemory6452B1E3"),
                ("AGENTCORE_PATH_MEMORY_WRITE", "BillingAgentMemory6452B1E3"),
                ("AGENTCORE_PATH_IMAGE_PULL", "BillingAgentRepositoryFD0FC6CB"),
            )
        ),
        ("AGENTCORE_UNSCOPED_IMAGE_PULL", SHARED_ROLE, "", "definite"),
        ("AGENTCORE_UNSCOPED_MEMORY_READ", SHARED_ROLE, "", "definite"),
        ("AGENTCORE_UNSCOPED_MEMORY_WRITE", SHARED_ROLE, "", "definite"),
    }
)


def tags_interpreters(data: dict[str, Any]) -> None:
    """The intake role of the pass-role fixture with bedrock-agentcore:TagResource too.

    The service reference lists it for CreateCodeInterpreter, so without it the hop
    rests on it (stream ACCESS-9); with it the trust policy of the passed role is the
    one thing left that the hop rests on.
    """
    properties = data["Resources"][INTAKE_ROLE]["Properties"]
    properties["Policies"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Allow", "Action": "bedrock-agentcore:TagResource", "Resource": "*"}
    )


def _passed_role(name: str, text: str) -> Case:
    return Case(
        name,
        "passrole_privesc",
        TEMPLATE,
        (prop(PIPELINE, "AssumeRolePolicyDocument", value=text),),
        role=PIPELINE,
        names=(f"{PIPELINE}#AssumeRolePolicyDocument", INTAKE, "iam.pass_role_create", PROVEN),
        lost=frozenset({SECRET_PATH, PIPELINE_TRUST_RULE}),
        base=(tags_interpreters,),
    )


CASES = [
    _passed_role("the trust policy of a role that is passed, as text that is no JSON", NOT_JSON),
    _passed_role(
        "the trust policy of a role that is passed, with a lone surrogate", LONE_SURROGATE
    ),
    Case(
        "the trust policy of a role that is passed, which AWS would refuse",
        "passrole_privesc",
        TEMPLATE,
        (prop(PIPELINE, "AssumeRolePolicyDocument", "Statement", 0, "Effect", value="Maybe"),),
        role=PIPELINE,
        names=(f"{PIPELINE}#AssumeRolePolicyDocument", INTAKE, "iam.pass_role_create", PROVEN),
        lost=frozenset({SECRET_PATH, PIPELINE_TRUST_RULE}),
        base=(tags_interpreters,),
    ),
    Case(
        "the trust policy of a role that is passed, in a plan",
        "passrole_privesc",
        PLAN,
        (planned("aws_iam_role.pipeline", "assume_role_policy"),),
        role="aws_iam_role.pipeline",
        names=("aws_iam_role.pipeline#assume_role_policy", PLAN_INTAKE, "iam.pass_role_create"),
        lost=frozenset(
            {
                PLAN_SECRET_PATH,
                ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "aws_iam_role.pipeline", "", ""),
            }
        ),
        # A plan that creates the stack proves no hop: nothing there holds for certain
        silent=(PROVEN,),
    ),
    Case(
        "an identity policy of the role an agent runs as, in a plan",
        "passrole_privesc",
        PLAN,
        (planned("aws_iam_role_policy.intake", "policy"),),
        role="aws_iam_role.intake",
        names=("aws_iam_role_policy.intake#policy", PLAN_INTAKE, "reaches with this role"),
        loses_every_access_finding=True,
    ),
    Case(
        "an identity policy of the role two agents run as",
        "shared_wildcard_role",
        TEMPLATE,
        (prop("AgentRoleDefaultPolicy1027F5D2", "PolicyDocument"),),
        role=SHARED_ROLE,
        names=("AgentRoleDefaultPolicy1027F5D2#PolicyDocument", BILLING, SUPPORT),
        loses_every_access_finding=True,
    ),
    Case(
        "an identity policy of a role an agent gains",
        "shared_wildcard_role",
        TEMPLATE,
        (prop(INTERPRETER_ROLE, "Policies", 0, "PolicyDocument"),),
        role=INTERPRETER_ROLE,
        names=(f"{INTERPRETER_ROLE}#Policies.0.PolicyDocument", BILLING, SUPPORT),
        lost=frozenset(
            ("AGENTCORE_PATH_SECRETS_READ", agent, WAREHOUSE, "definite")
            for agent in (BILLING, SUPPORT)
        ),
    ),
    Case(
        "the trust policy of the role an agent runs as",
        "shared_wildcard_role",
        TEMPLATE,
        (prop(SHARED_ROLE, "AssumeRolePolicyDocument"),),
        role=SHARED_ROLE,
        # Whether the service can run the agents as the role at all rests on it: every
        # path of both agents and every role-level finding of the role is conditional
        names=(
            f"{SHARED_ROLE}#AssumeRolePolicyDocument",
            f"whether {BILLING} runs this role at all",
            f"whether {SUPPORT} runs this role at all",
        ),
        # The agents act with the role already: no hop to it is left open
        silent=("gains this role",),
        all_conditional=True,
    ),
    Case(
        "the trust policy of the role an agent runs as and passes roles with",
        "passrole_privesc",
        TEMPLATE,
        (prop(INTAKE_ROLE, "AssumeRolePolicyDocument"),),
        role=INTAKE_ROLE,
        names=(f"{INTAKE_ROLE}#AssumeRolePolicyDocument", f"whether {INTAKE} runs this role"),
        silent=("gains this role",),
        all_conditional=True,
    ),
    Case(
        "the trust policy of the role an agent runs as, in a plan",
        "passrole_privesc",
        PLAN,
        (planned("aws_iam_role.intake", "assume_role_policy"),),
        role="aws_iam_role.intake",
        names=("aws_iam_role.intake#assume_role_policy", f"whether {PLAN_INTAKE} runs this role"),
        # A plan that creates the stack proves nothing for certain: nothing changes
        all_conditional=True,
    ),
    Case(
        "the trust policy of the role of a runtime another agent runs commands in",
        "runtime_exec",
        TEMPLATE,
        (prop(LEDGER_ROLE, "AssumeRolePolicyDocument"),),
        role=LEDGER_ROLE,
        names=(
            f"{LEDGER_ROLE}#AssumeRolePolicyDocument",
            f"whether {LEDGER_RUNTIME} runs this role at all",
            f"whether {OPS} gains this role at all",
        ),
        # What the operations agent reaches with the ledger agent's role rests on it
        lost=frozenset({("AGENTCORE_PATH_SECRETS_READ", OPS, LEDGER, "definite")}),
        gained=frozenset({("AGENTCORE_PATH_SECRETS_READ", OPS, LEDGER, "conditional")}),
    ),
    Case(
        "the permissions boundary of the role two agents run as",
        "permissions_boundary",
        TEMPLATE,
        (prop("AgentBoundary560CA9BF", "PolicyDocument"),),
        role=SHARED_ROLE,
        names=("permissions boundary", "AgentBoundary560CA9BF#PolicyDocument", BILLING, SUPPORT),
        # What the boundary allowed for certain when it could be read is no longer certain
        lost=BOUNDED_FOR_CERTAIN,
        # and what it closed holds only if it allows it
        gained=frozenset(
            {
                ("AGENTCORE_PATH_RUNTIME_INVOKE", BILLING, SUPPORT, "conditional"),
                ("AGENTCORE_PATH_RUNTIME_INVOKE", SUPPORT, BILLING, "conditional"),
                ("AGENTCORE_PATH_SECRETS_READ", BILLING, WAREHOUSE, "conditional"),
                ("AGENTCORE_PATH_SECRETS_READ", SUPPORT, WAREHOUSE, "conditional"),
                ("AGENTCORE_UNSCOPED_INTERPRETER_INVOKE", SHARED_ROLE, "", "conditional"),
                ("AGENTCORE_UNSCOPED_RUNTIME_INVOKE", SHARED_ROLE, "", "conditional"),
                *(
                    (rule, entry, target, "conditional")
                    for rule, entry, target, _ in BOUNDED_FOR_CERTAIN
                ),
            }
        ),
    ),
    Case(
        "the resource policy of a runtime another agent runs commands in",
        "deployed_stack",
        TEMPLATE,
        (prop(RESOURCE_POLICY, "Policy"),),
        role=OPS_ROLE,
        names=(f"{RESOURCE_POLICY}#Policy", OPS, "runtime.exec", LEDGER_RUNTIME, "conditional"),
        lost=frozenset(
            {
                ("AGENTCORE_PATH_SECRETS_READ", OPS, LEDGER, "definite"),
                ("AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL", RESOURCE_POLICY, "", ""),
            }
        ),
        gained=frozenset({("AGENTCORE_PATH_SECRETS_READ", OPS, LEDGER, "conditional")}),
    ),
]
CASE_IDS = [case.name for case in CASES]


@pytest.fixture(scope="module")
def reports(engine: HybridEngine) -> dict[str, tuple[ThreatReport, ThreatReport]]:
    """Every case scanned once: the fixture as it stands, and with the one policy unreadable."""
    return {
        case.name: (
            scan(engine, changed(case.fixture, case.file, *case.base), case.file),
            scan(engine, changed(case.fixture, case.file, *case.base, *case.edits), case.file),
        )
        for case in CASES
    }


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    """Run ``threatcode`` in-process and return (exit code, stdout, stderr)."""
    code = 0
    try:
        # Without standalone mode click returns the code ctx.exit was given
        returned = cli.main(args=list(args), prog_name="threatcode", standalone_mode=False)
        code = returned if isinstance(returned, int) else 0
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
class TestOnePolicyThatCannotBeRead:
    def test_the_role_it_leaves_open_is_listed_once_as_input_that_was_not_analyzed(
        self, case: Case, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        _, after = reports[case.name]

        (entry,) = after.not_evaluable
        assert (entry.address, entry.kind, entry.reason) == (
            case.role,
            NotEvaluableKind.ROLE,
            UNREADABLE,
        )
        assert entry.reason.reason_class is NotEvaluableClass.INPUT_NOT_ANALYZED
        assert after.incomplete
        assert "is in the input and cannot be read" in entry.detail
        for named in case.names:
            assert named in entry.detail
        for unsaid in case.silent:
            assert unsaid not in entry.detail

    def test_it_has_one_finding_and_the_agents_it_concerns_name_it(
        self, case: Case, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        _, after = reports[case.name]

        (finding,) = [t for t in after.threats if t.rule_id == ROLE_NOT_EVALUABLE_RULE_ID]
        assert finding.resource_address == case.role
        concerned = [radius for radius in after.agent_blast_radius if radius.not_evaluable]
        assert concerned
        for radius in concerned:
            (entry,) = radius.not_evaluable
            assert (entry.address, entry.reason) == (case.role, UNREADABLE)

    def test_the_other_findings_are_what_they_were(
        self, case: Case, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        before, after = reports[case.name]
        was, now = keys(before), keys(after)
        lost = access_findings(was) if case.loses_every_access_finding else set(case.lost)
        gained = set(case.gained)
        if case.all_conditional:
            definite = ReachCertainty.DEFINITE.value
            lost = {entry for entry in access_findings(was) if entry[3] == definite}
            gained = {(*entry[:3], ReachCertainty.CONDITIONAL.value) for entry in lost}
        gap: Key = (ROLE_NOT_EVALUABLE_RULE_ID, case.role, "", "")

        assert lost <= was
        assert now == (was - lost) | gained | {gap}

    def test_nothing_became_definite(
        self, case: Case, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        before, after = reports[case.name]
        definite = ReachCertainty.DEFINITE.value

        assert {entry for entry in keys(after) if entry[3] == definite} <= keys(before)
        for entry in case.gained:
            assert entry[3] != definite


class TestTheTrustPolicyOfTheRoleAnAgentRunsAs:
    """Whether the service can run a resource as its role rests on the role's trust policy.

    Where that policy cannot be read, what rests on the role is conditional and names
    it: the hops taken with the role, and the role-level findings of the role.
    """

    LABEL = f"{INTAKE_ROLE}#AssumeRolePolicyDocument"

    @pytest.fixture(scope="class")
    @classmethod
    def after(cls, engine: HybridEngine) -> ThreatReport:
        edit = prop(INTAKE_ROLE, "AssumeRolePolicyDocument")
        return scan(engine, changed("passrole_privesc", TEMPLATE, edit), TEMPLATE)

    def test_the_first_hop_of_the_path_names_the_trust_policy(self, after: ThreatReport) -> None:
        (path,) = [threat.agent_path for threat in after.threats if threat.agent_path is not None]
        first, *_ = path.hops
        assert first.source == INTAKE
        assert first.certainty is ReachCertainty.CONDITIONAL
        (named,) = [entry for entry in first.assumptions if entry.subject == self.LABEL]
        assert named.kind is AssumptionKind.LIMITED_BY
        assert "trust policy" in named.text

    def test_every_role_level_finding_names_the_trust_policy(self, after: ThreatReport) -> None:
        found = [t for t in after.threats if t.rule_id.startswith("AGENTCORE_UNSCOPED_")]
        assert len(found) == 2
        for threat in found:
            assert threat.metadata["certainty"] == ReachCertainty.CONDITIONAL.value
            subjects = [entry["subject"] for entry in threat.metadata[METADATA_ASSUMPTIONS]]
            assert self.LABEL in subjects

    def test_the_blast_radius_has_nothing_definite(self, after: ThreatReport) -> None:
        (radius,) = after.agent_blast_radius
        assert radius.reach
        assert all(row.certainty is not ReachCertainty.DEFINITE for row in radius.reach)


EXIT_CASES = [case for case in CASES if case.name in (CASE_IDS[0], CASE_IDS[3], CASE_IDS[-1])]


@pytest.mark.parametrize("case", EXIT_CASES, ids=[case.name for case in EXIT_CASES])
class TestTheExitCode:
    def scanned(
        self, case: Case, tmp_path: Path, capsys: pytest.CaptureFixture[str], *options: str
    ) -> tuple[int, dict[str, Any], str]:
        path = tmp_path / case.file
        path.write_text(json.dumps(changed(case.fixture, case.file, *case.edits)), encoding="utf-8")
        code, out, err = run(capsys, "scan", str(path), "--no-llm", "-f", "json", *options)
        report: dict[str, Any] = json.loads(out)
        return code, report, err

    def test_the_scan_is_incomplete(
        self, case: Case, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, report, err = self.scanned(case, tmp_path, capsys)

        assert code == EXIT_INCOMPLETE_SCAN
        (entry,) = report["not_evaluable"]
        assert entry["address"] == case.role
        assert entry["reason_class"] == NotEvaluableClass.INPUT_NOT_ANALYZED.value
        assert case.role in err

    def test_the_fixture_as_it_stands_is_complete(
        self, case: Case, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = FIXTURES / case.fixture / case.file
        # Every finding fails the gate, as every threat made the branch exit 1 (1.0.0's
        # default, --fail-on high, passes the conditional paths of a plan)
        options = ("--no-llm", "-f", "json", "--fail-on", "info")
        code, out, _ = run(capsys, "scan", str(path), *options)

        assert code == 1
        assert "not_evaluable" not in json.loads(out)

    def test_no_filter_turns_the_exit_code_off_and_the_entry_stays(
        self, case: Case, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The branch's --allow-unanalyzed never shipped and 1.0.0 has no waiver for an
        # input error (step 10): under the filters that would hide every finding, the scan
        # still exits as incomplete, and the entry is still listed
        options = ("--fail-on", "critical", "--min-severity", "critical")
        code, report, _ = self.scanned(case, tmp_path, capsys, *options)

        assert code == EXIT_INCOMPLETE_SCAN
        assert [entry["address"] for entry in report["not_evaluable"]] == [case.role]


class TestOneEntryPerPolicy:
    """A policy is named once, however many agents and paths it concerns."""

    def test_two_agents_on_one_role_give_one_entry_that_names_both(
        self, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        _, after = reports["an identity policy of the role two agents run as"]

        (entry,) = after.not_evaluable
        assert entry.detail.count("AgentRoleDefaultPolicy1027F5D2#PolicyDocument") == 1
        assert entry.detail.endswith(
            f"which leaves open what {BILLING} reaches with this role, "
            f"what {SUPPORT} reaches with this role"
        )

    def test_each_agent_is_told_what_is_open_for_it(
        self, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        _, after = reports["an identity policy of the role two agents run as"]

        for radius in after.agent_blast_radius:
            (entry,) = radius.not_evaluable
            other = SUPPORT if radius.agent == BILLING else BILLING
            assert radius.agent in entry.detail
            assert other not in entry.detail

    def test_past_three_things_left_open_the_rest_is_counted(self) -> None:
        part = access_paths._Part("Role", UNREADABLE, "the trust policy P cannot be read")
        left = [f"hop {number}" for number in range(5)]

        assert part.gap(left).detail == (
            "the trust policy P cannot be read, which leaves open hop 0, hop 1, hop 2, and 2 more"
        )
        assert part.gap([left[0], left[0]]).detail.endswith("which leaves open hop 0")
        assert part.gap().detail == "the trust policy P cannot be read"

    def test_a_role_with_two_unreadable_policies_is_one_entry(self, engine: HybridEngine) -> None:
        data = changed(
            "passrole_privesc",
            TEMPLATE,
            prop(PIPELINE, "AssumeRolePolicyDocument"),
            prop(PIPELINE, "Policies", 0, "PolicyDocument"),
        )

        (entry,) = scan(engine, data, TEMPLATE).not_evaluable

        assert entry.reason is UNREADABLE
        assert f"{PIPELINE}#AssumeRolePolicyDocument" in entry.detail
        assert f"{PIPELINE}#Policies.0.PolicyDocument" in entry.detail


def with_parameter(data: dict[str, Any]) -> None:
    data.setdefault("Parameters", {})["Supplied"] = {"Type": "String"}


class TestWhatTheInputDoesNotHold:
    """A document that is not in the input keeps its reason: reported, and no code 3."""

    def test_a_trust_policy_from_a_parameter_is_listed_with_the_hop_it_leaves_open(
        self, engine: HybridEngine
    ) -> None:
        data = changed(
            "passrole_privesc",
            TEMPLATE,
            tags_interpreters,
            with_parameter,
            prop(PIPELINE, "AssumeRolePolicyDocument", value={"Ref": "Supplied"}),
        )

        report = scan(engine, data, TEMPLATE)

        (entry,) = report.not_evaluable
        assert (entry.address, entry.reason) == (PIPELINE, NotEvaluableReason.TRUST_POLICY_OPAQUE)
        assert entry.reason.reason_class is NotEvaluableClass.OUTSIDE_THE_INPUT
        assert not report.incomplete
        # The words of the role assembly, once, and then what the policy leaves open
        assert entry.detail.startswith(f"{PIPELINE}#AssumeRolePolicyDocument: a template parameter")
        assert entry.detail.count(f"{PIPELINE}#AssumeRolePolicyDocument") == 1
        assert (
            f"whether {INTAKE} gains this role by iam.pass_role_create ({PROVEN})" in entry.detail
        )
        assert SECRET_PATH not in keys(report)

    def test_no_fixture_gains_an_entry(self, engine: HybridEngine) -> None:
        """Every entry a fixture has is one it had: the list is written out here."""
        listed: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for name in (*NAMES, "for_each_roles", "nested_module"):
            for path in sorted((FIXTURES / name).glob("*")):
                if path.name not in (
                    "template.json",
                    "template.yml",
                    "plan.json",
                    "plan.deployed.json",
                ):
                    continue
                graph = InfraGraph.from_parsed(detect_and_parse(path))
                report = engine.analyze(graph, input_file=path.name)
                if report.not_evaluable:
                    listed[(name, path.name)] = [
                        (entry.address, entry.reason.value) for entry in report.not_evaluable
                    ]

        assert listed == {
            ("computed_policy", "plan.json"): [("aws_iam_role.notes", "policy_opaque")],
            ("computed_policy", "template.json"): [("NotesAgentRole04338D8D", "policy_opaque")],
            ("computed_policy", "template.yml"): [("NotesRole", "policy_opaque")],
            ("permissions_boundary", "plan.json"): [("aws_iam_role.agent", "boundary_opaque")],
        }

    def test_no_policy_of_a_fixture_counts_as_stated_and_unreadable(self) -> None:
        for name in NAMES:
            for file in (TEMPLATE, PLAN):
                graph = graph_of(load(name, file), file)
                for role in only_scope(graph).roles.roles:
                    for policy in role.policies:
                        assert not policy.stated, policy.label


def assume_variant(statements: list[dict[str, Any]] | None, trust: object) -> dict[str, Any]:
    """The pass-role fixture with ``sts:AssumeRole`` in place of the pass-role grants."""
    nothing = [{"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}]

    def grants(data: dict[str, Any]) -> None:
        properties = data["Resources"][INTAKE_ROLE]["Properties"]
        properties["Policies"][0]["PolicyDocument"]["Statement"] = statements or nothing

    return changed(
        "passrole_privesc",
        TEMPLATE,
        grants,
        prop(PIPELINE, "AssumeRolePolicyDocument", value=trust),
    )


NAMED_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": {"Fn::GetAtt": [INTAKE_ROLE, "Arn"]}},
            "Action": "sts:AssumeRole",
        }
    ],
}
OTHER_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
ASSUME_GRANT = [
    {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": {"Fn::GetAtt": [PIPELINE, "Arn"]}}
]


def rows(report: ThreatReport) -> set[tuple[str, str, str]]:
    return {
        (reach.capability, reach.target, reach.certainty.value)
        for radius in report.agent_blast_radius
        for reach in radius.reach
    }


class TestAssumingARoleWhoseTrustPolicyCannotBeRead:
    """A trust policy may name any role, and a role that is named needs no grant."""

    def test_a_trust_policy_that_names_the_agents_role_is_a_path(
        self, engine: HybridEngine
    ) -> None:
        # The trust policy allows what the reference lists beside AssumeRole as well
        further = [item.further for item in capabilities.second_permissions("sts:AssumeRole")]
        statement = {**NAMED_TRUST["Statement"][0], "Action": ["sts:AssumeRole", *further]}
        trust = {**NAMED_TRUST, "Statement": [statement]}
        report = scan(engine, assume_variant(None, trust), TEMPLATE)

        assert SECRET_PATH in keys(report)
        assert not report.not_evaluable

    def test_unreadable_it_is_not_decided_and_is_listed(self, engine: HybridEngine) -> None:
        report = scan(engine, assume_variant(None, NOT_JSON), TEMPLATE)

        assert ("sts.assume", PIPELINE, "unknown") in rows(report)
        (entry,) = report.not_evaluable
        assert (entry.address, entry.reason) == (PIPELINE, UNREADABLE)
        assert f"whether {INTAKE} gains this role by sts.assume" in entry.detail
        # Nothing shows that the role may be assumed: no word that the rest holds
        assert PROVEN not in entry.detail
        assert not access_findings(keys(report))

    def test_with_a_grant_on_the_role_only_the_trust_policy_is_open(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, assume_variant(ASSUME_GRANT, NOT_JSON), TEMPLATE)

        (entry,) = report.not_evaluable
        assert f"whether {INTAKE} gains this role by sts.assume ({PROVEN})" in entry.detail
        assert SECRET_PATH not in keys(report)

    def test_a_grant_under_a_condition_proves_nothing(self, engine: HybridEngine) -> None:
        grant = [{**ASSUME_GRANT[0], "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]

        report = scan(engine, assume_variant(grant, NOT_JSON), TEMPLATE)

        (entry,) = report.not_evaluable
        assert f"whether {INTAKE} gains this role by sts.assume" in entry.detail
        assert PROVEN not in entry.detail

    def test_a_readable_trust_policy_that_names_someone_else_is_no_hop(
        self, engine: HybridEngine
    ) -> None:
        report = scan(engine, assume_variant(None, OTHER_TRUST), TEMPLATE)

        assert not {row for row in rows(report) if row[0] == "sts.assume"}
        assert not report.not_evaluable

    def test_a_deny_closes_the_hop_whatever_the_trust_policy_says(
        self, engine: HybridEngine
    ) -> None:
        deny = [{"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}]

        report = scan(engine, assume_variant(deny, NOT_JSON), TEMPLATE)

        assert not {row for row in rows(report) if row[0] == "sts.assume"}
        assert not report.not_evaluable


GATEWAY = "ToolsGateway8B0F5FDE"
TARGET = "ToolsGatewayPartnerToolsA2B7624E"
GATEWAY_PATH: Key = ("AGENTCORE_PATH_GATEWAY_INVOKE", GATEWAY, TARGET, "definite")
UNSETTLED = {
    "a parameter": {"Ref": "Supplied"},
    "text that is no identifier of a gateway of the input": "gw-abc123",
    "a list where one identifier belongs": ["a", "b"],
    "one branch of a condition": {
        "Fn::If": ["Open", {"Fn::GetAtt": [GATEWAY, "GatewayIdentifier"]}, "another-gateway"]
    },
}


class TestATargetWhoseGatewayIsNotSettled:
    """An open gateway may forward to it: reach of unknown certainty, never dropped."""

    @pytest.mark.parametrize("value", UNSETTLED.values(), ids=UNSETTLED.keys())
    def test_it_is_listed_as_unknown_reach_and_is_no_path(
        self, engine: HybridEngine, value: object
    ) -> None:
        before = scan(engine, load("anonymous_gateway", TEMPLATE), TEMPLATE)
        data = changed(
            "anonymous_gateway",
            TEMPLATE,
            with_parameter,
            prop(TARGET, "GatewayIdentifier", value=value),
        )

        after = scan(engine, data, TEMPLATE)

        assert ("gateway.invoke", TARGET, "unknown") in rows(after)
        assert GATEWAY_PATH in keys(before)
        assert access_findings(keys(after)) == access_findings(keys(before)) - {GATEWAY_PATH}

    def test_the_fixture_itself_names_its_gateway_for_certain(self, engine: HybridEngine) -> None:
        report = scan(engine, load("anonymous_gateway", TEMPLATE), TEMPLATE)

        assert ("gateway.invoke", TARGET, "definite") in rows(report)

    def test_the_identifier_of_another_gateway_rules_a_deployed_gateway_out(self) -> None:
        plan = json.loads(
            (FIXTURES / "deployed_gateway" / "plan.deployed.json").read_text(encoding="utf-8")
        )
        gateway = "aws_bedrockagentcore_gateway.tools"
        target = "aws_bedrockagentcore_gateway_target.partner_tools"
        assert [found.address for found in _forwarded(plan, gateway)] == [target]

        planned(target, "gateway_identifier", "other-gateway-9z8y7x6w5v")(plan)

        assert _forwarded(plan, gateway) == ()


def _forwarded(plan: dict[str, Any], gateway: str) -> tuple[access_adapters.ForwardedTo, ...]:
    return access_adapters.open_gateway_targets(only_scope(graph_of(plan, PLAN)), gateway)


def trust_of(data: dict[str, Any]) -> tuple[RolePolicy, InfraGraph]:
    graph = graph_of(data, TEMPLATE)
    role = only_scope(graph).roles.get(PIPELINE)
    assert isinstance(role, RoleModel)
    return role.trust, graph


READABLE = load("passrole_privesc", TEMPLATE)["Resources"][PIPELINE]["Properties"][
    "AssumeRolePolicyDocument"
]
STATED = {
    "text that is no JSON": NOT_JSON,
    "JSON that is no object": "[1, 2]",
    "a list where a document belongs": ["a"],
    "a document AWS would refuse": {**READABLE, "Statement": [{"Effect": "Maybe"}]},
    "a choice between a document and text that is none": {"Fn::If": ["Open", READABLE, NOT_JSON]},
    # AWS refuses what the input states, whatever the parameter turns out to be
    "a refused document that holds a parameter": {
        **READABLE,
        "Statement": [{"Effect": "Maybe", "Sid": {"Ref": "Supplied"}}],
    },
    "an element AWS does not have beside a parameter": {
        **READABLE,
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": {"Ref": "Supplied"}},
                "Action": "sts:AssumeRole",
                "Bogus": "x",
            }
        ],
    },
}
NOT_STATED = {
    "a parameter": {"Ref": "Supplied"},
    "text built around a reference": {"Fn::Sub": '{"Statement": "${Supplied}"}'},
    # The parser takes no open value as an Effect, a Version or a whole statement: the
    # refusal may be the parameter's
    "an Effect that is a parameter": {
        **READABLE,
        "Statement": [{**READABLE["Statement"][0], "Effect": {"Ref": "Supplied"}}],
    },
    "an Effect built around a parameter": {
        **READABLE,
        "Statement": [
            {**READABLE["Statement"][0], "Effect": {"Fn::Join": ["", ["Al", {"Ref": "Supplied"}]]}}
        ],
    },
    "a Version that is a parameter": {**READABLE, "Version": {"Ref": "Supplied"}},
    "a statement that is a parameter": {**READABLE, "Statement": [{"Ref": "Supplied"}]},
    "a refused document with a condition of the template inside": {
        **READABLE,
        "Statement": [
            {"Effect": "Maybe", "Sid": {"Fn::If": ["Open", "A", "B"]}},
        ],
    },
    "a choice between text that is none and a parameter": {
        "Fn::If": ["Open", NOT_JSON, {"Ref": "Supplied"}]
    },
}


class TestWhetherTheInputStatesTheDocument:
    """``RolePolicy.stated``: read from the kind and shape of a document, never from words.

    The role assembly decides it (``threatcode.iam.assembly.read_policy``) and files the
    reason by it (``why_opaque``); the analysis reads the same field.
    """

    @pytest.mark.parametrize("value", STATED.values(), ids=STATED.keys())
    def test_what_the_input_holds_in_full(self, value: object) -> None:
        policy, graph = trust_of(
            changed(
                "passrole_privesc",
                TEMPLATE,
                with_parameter,
                prop(PIPELINE, "AssumeRolePolicyDocument", value=value),
            )
        )

        assert isinstance(policy.document, OpaquePolicy)
        assert policy.stated
        role = only_scope(graph).roles.get(PIPELINE)
        assert role is not None
        assert [gap.reason for gap in role.not_evaluable] == [UNREADABLE]

    @pytest.mark.parametrize("value", NOT_STATED.values(), ids=NOT_STATED.keys())
    def test_what_is_decided_when_the_input_is_deployed(self, value: object) -> None:
        policy, graph = trust_of(
            changed(
                "passrole_privesc",
                TEMPLATE,
                with_parameter,
                prop(PIPELINE, "AssumeRolePolicyDocument", value=value),
            )
        )

        assert isinstance(policy.document, OpaquePolicy)
        assert not policy.stated
        role = only_scope(graph).roles.get(PIPELINE)
        assert role is not None
        assert [gap.reason for gap in role.not_evaluable] == [
            NotEvaluableReason.TRUST_POLICY_OPAQUE
        ]

    def test_a_policy_that_was_read_is_not_unreadable(self) -> None:
        policy, graph = trust_of(load("passrole_privesc", TEMPLATE))

        assert not policy.stated
        with pytest.raises(ValueError, match="was read"):
            RolePolicy(
                policy.label,
                policy.provenance,
                policy.document,
                policy.holder,
                policy.attribute,
                stated=True,
            )

    def test_a_policy_made_opaque_for_another_cause_is_not_taken_as_stated(self) -> None:
        """Only reading the document marks a policy: one made opaque otherwise is not."""
        policy, _ = trust_of(load("passrole_privesc", TEMPLATE))
        unread = RolePolicy(
            policy.label,
            policy.provenance.OPAQUE,
            OpaquePolicy("the resolution budget ran out", policy.label),
            policy.holder,
            policy.attribute,
        )

        assert not unread.stated
        assert (
            iam_assembly.why_opaque(unread, NotEvaluableReason.TRUST_POLICY_OPAQUE)
            is NotEvaluableReason.TRUST_POLICY_OPAQUE
        )

    def test_a_policy_over_a_limit_keeps_the_reason_of_the_limit(self) -> None:
        policy, _ = trust_of(load("passrole_privesc", TEMPLATE))
        over = RolePolicy(
            policy.label,
            policy.provenance.OPAQUE,
            OpaquePolicy("too large", policy.label, over_limit=True),
            policy.holder,
            policy.attribute,
            stated=True,
        )

        assert (
            iam_assembly.why_opaque(over, NotEvaluableReason.TRUST_POLICY_OPAQUE)
            is NotEvaluableReason.EVALUATION_LIMIT
        )

    def test_the_entry_of_the_role_assembly_is_the_one_that_is_replaced(self) -> None:
        """The analysis writes the assembly's entry again to take it out: the two must agree."""
        graph = graph_of(
            changed(
                "passrole_privesc",
                TEMPLATE,
                prop(PIPELINE, "AssumeRolePolicyDocument"),
                prop(PIPELINE, "Policies", 0, "PolicyDocument"),
            ),
            TEMPLATE,
        )
        role = only_scope(graph).roles.get(PIPELINE)
        assert role is not None
        boundary_graph = graph_of(
            changed(
                "permissions_boundary", TEMPLATE, prop("AgentBoundary560CA9BF", "PolicyDocument")
            ),
            TEMPLATE,
        )
        bounded = only_scope(boundary_graph).roles.get(SHARED_ROLE)
        assert bounded is not None and bounded.boundary is not None

        replaced: list[NotEvaluable | None] = [
            access_paths._own_part(role, access_paths._TRUST, role.trust).replaces,
            access_paths._own_part(role, access_paths._IDENTITY, role.identity[0]).replaces,
        ]
        boundary = access_paths._own_part(
            bounded, access_paths._BOUNDARY, bounded.boundary
        ).replaces

        assert sorted(replaced, key=repr) == sorted(role.not_evaluable, key=repr)
        assert (boundary,) == bounded.not_evaluable


# -- A property that names one resource and holds another type -------------------------------

LEDGER_RUNTIME = "LedgerAgentRuntime7D389B8C"
PLAN_RUNTIME = "aws_bedrockagentcore_agent_runtime.ledger"
TOOLS_TARGET = "ToolsGatewayPartnerToolsA2B7624E"
GETATT_ROLE = {"Fn::GetAtt": ["LedgerAgentRole2038EEEA", "Arn"]}
GETATT_GATEWAY = {"Fn::GetAtt": ["ToolsGateway8B0F5FDE", "GatewayIdentifier"]}
LEDGER_ARN = "arn:aws:iam::123456789012:role/ledger"


def _known_in_the_plan(address: str, attribute: str, value: object) -> Edit:
    """Set an attribute of a plan to a value that is known when the plan is made."""
    set_it = planned(address, attribute, value)

    def edit(data: dict[str, Any]) -> None:
        set_it(data)
        for change in data["resource_changes"]:
            if change["address"] == address:
                change["change"].get("after_unknown", {}).pop(attribute, None)

    return edit


# Where the value goes, what the input holds there instead of one reference, and the
# word the entry uses for it
MISREAD = [
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value=[GETATT_ROLE]),
        LEDGER_RUNTIME,
        "RoleArn",
        "a list",
        id="role-list-of-one",
    ),
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value=[GETATT_ROLE, GETATT_ROLE]),
        LEDGER_RUNTIME,
        "RoleArn",
        "a list",
        id="role-list-of-two",
    ),
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value={"A": "b"}),
        LEDGER_RUNTIME,
        "RoleArn",
        "a mapping",
        id="role-mapping",
    ),
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value=42),
        LEDGER_RUNTIME,
        "RoleArn",
        "a number",
        id="role-number",
    ),
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value=True),
        LEDGER_RUNTIME,
        "RoleArn",
        "a boolean",
        id="role-boolean",
    ),
    pytest.param(
        "runtime_exec",
        TEMPLATE,
        prop(LEDGER_RUNTIME, "RoleArn", value={"Fn::If": ["Open", [GETATT_ROLE], GETATT_ROLE]}),
        LEDGER_RUNTIME,
        "RoleArn",
        "a list",
        id="role-list-in-one-branch",
    ),
    pytest.param(
        "runtime_exec",
        PLAN,
        _known_in_the_plan(PLAN_RUNTIME, "role_arn", [LEDGER_ARN]),
        PLAN_RUNTIME,
        "role_arn",
        "a list",
        id="plan-role-list",
    ),
    pytest.param(
        "anonymous_gateway",
        TEMPLATE,
        prop(TOOLS_TARGET, "GatewayIdentifier", value=[GETATT_GATEWAY]),
        TOOLS_TARGET,
        "GatewayIdentifier",
        "a list",
        id="gateway-list",
    ),
    pytest.param(
        "anonymous_gateway",
        TEMPLATE,
        prop(TOOLS_TARGET, "GatewayIdentifier", value=7),
        TOOLS_TARGET,
        "GatewayIdentifier",
        "a number",
        id="gateway-number",
    ),
]


def _with_open_condition(data: dict[str, Any]) -> None:
    data.setdefault("Conditions", {})["Open"] = {"Fn::Equals": [{"Ref": "AWS::Region"}, "x"]}


@pytest.mark.parametrize(("fixture", "file", "edit", "resource", "attribute", "held"), MISREAD)
class TestAReferenceOfTheWrongType:
    """A ``RoleArn`` or a ``GatewayIdentifier`` given as a list or another type.

    The input holds the property and it cannot be read as one reference: the resource is
    listed once, as input that was not analyzed, and the scan is incomplete.
    """

    def data(self, fixture: str, file: str, edit: Edit) -> dict[str, Any]:
        edits = (_with_open_condition, edit) if file == TEMPLATE else (edit,)
        return changed(fixture, file, *edits)

    def test_the_resource_is_listed_as_input_not_analyzed(
        self,
        engine: HybridEngine,
        fixture: str,
        file: str,
        edit: Edit,
        resource: str,
        attribute: str,
        held: str,
    ) -> None:
        report = scan(engine, self.data(fixture, file, edit), file)

        listed = [entry for entry in report.not_evaluable if entry.address == resource]
        assert [(entry.kind, entry.reason) for entry in listed] == [
            (NotEvaluableKind.RESOURCE, NotEvaluableReason.PROPERTIES_UNREADABLE)
        ]
        assert listed[0].detail.startswith(f"{attribute} holds {held} where it names one")
        assert report.incomplete

    def test_the_exit_code(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        fixture: str,
        file: str,
        edit: Edit,
        resource: str,
        attribute: str,
        held: str,
    ) -> None:
        path = tmp_path / file
        path.write_text(json.dumps(self.data(fixture, file, edit)), encoding="utf-8")

        code, out, err = run(capsys, "scan", str(path), "--no-llm", "-f", "json")
        assert code == EXIT_INCOMPLETE_SCAN
        assert resource in err
        entries = [
            entry for entry in json.loads(out)["not_evaluable"] if entry["address"] == resource
        ]
        assert [entry["reason_class"] for entry in entries] == ["input_not_analyzed"]

        # No filter turns it off (the branch's --allow-unanalyzed is gone, step 10)
        code, _, _ = run(
            capsys, "scan", str(path), "--no-llm", "-f", "json", "--fail-on", "critical"
        )
        assert code == EXIT_INCOMPLETE_SCAN


def test_no_fixture_holds_a_reference_of_the_wrong_type() -> None:
    for name in NAMES:
        for file in (TEMPLATE, PLAN):
            scope = only_scope(graph_of(load(name, file), file))
            for node in scope.nodes.values():
                assert access_adapters.misread_references(node, scope) == (), (name, node.id)


# -- The same in a raw Terraform file ---------------------------------------------------------

# What the file writes where one reference belongs, and what the entry says it holds (None:
# no reference of the wrong type). A number or a boolean is one; text is a name, and a
# variable is no literal whatever its default
_HCL_MISREAD = [
    pytest.param("service_only_grant", "role_arn", "aws_iam_role.courier.arn", "5", "a number"),
    pytest.param("service_only_grant", "role_arn", "aws_iam_role.courier.arn", "true", "a boolean"),
    pytest.param("service_only_grant", "role_arn", "aws_iam_role.courier.arn", '"5"', None),
    pytest.param("service_only_grant", "role_arn", "aws_iam_role.courier.arn", "var.five", None),
    pytest.param(
        "anonymous_gateway",
        "gateway_identifier",
        "aws_bedrockagentcore_gateway.tools.gateway_id",
        "7",
        "a number",
    ),
]
_HCL_RESOURCE = {
    "service_only_grant": "aws_bedrockagentcore_agent_runtime.courier",
    "anonymous_gateway": "aws_bedrockagentcore_gateway_target.partner_tools",
}


@pytest.mark.parametrize(("fixture", "attribute", "written", "literal", "held"), _HCL_MISREAD)
def test_a_raw_terraform_file_keeps_the_kind_of_a_literal_where_one_reference_belongs(
    tmp_path: Path, fixture: str, attribute: str, written: str, literal: str, held: str | None
) -> None:
    """Amendment A14 d of plans/port-1.0.0.md: the analysis reads a raw Terraform file as
    its resolution states it, which holds the text of a literal; a number or a boolean
    keeps its kind, as on the branch before the port, so the resource is listed as input
    that was not analyzed instead of naming a role or a gateway called "5"."""
    text = (FIXTURES / fixture / "main.tf").read_text(encoding="utf-8")
    line = re.compile(rf"^(\s*{attribute}\s*=\s*){re.escape(written)}\s*$", re.MULTILINE)
    changed_text, count = line.subn(lambda match: match.group(1) + literal, text)
    assert count == 1
    changed_text += '\nvariable "five" {\n  default = 5\n}\n'
    (tmp_path / "main.tf").write_text(changed_text, encoding="utf-8")

    scope = only_scope(InfraGraph.from_parsed(detect_and_parse(tmp_path)))

    node = scope.nodes[_HCL_RESOURCE[fixture]]
    expected = () if held is None else ((attribute, held),)
    assert access_adapters.misread_references(node, scope) == expected


def test_no_raw_terraform_fixture_holds_a_reference_of_the_wrong_type() -> None:
    for name in NAMES:
        path = FIXTURES / name / "main.tf"
        if not path.is_file():
            continue
        scope = only_scope(InfraGraph.from_parsed(detect_and_parse(path)))
        for node in scope.nodes.values():
            assert access_adapters.misread_references(node, scope) == (), (name, node.id)

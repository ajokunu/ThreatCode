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
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.test_normalize_support import FIXTURES, NAMES
from threatcode.agentcore import access_adapters, access_paths
from threatcode.cli import EXIT_INCOMPLETE_SCAN, cli
from threatcode.engine.hybrid import HybridEngine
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
from threatcode.models.threat import ROLE_NOT_EVALUABLE_RULE_ID, ReachCertainty, Threat
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

TEMPLATE = "template.json"
PLAN = "plan.json"
NOT_JSON = "this is not json"
# JSON that holds half of a surrogate pair: it reaches the analysis as text that is no JSON
LONE_SURROGATE = (
    '{"Version": "2012-10-17", "Statement": [{"Sid": "S\\ud800x", "Effect": "Allow", '
    '"Principal": {"Service": "bedrock-agentcore.amazonaws.com"}, "Action": "sts:AssumeRole"}]}'
)
UNREADABLE = access_adapters.UNREADABLE_REASON

Key = tuple[str, str, str, str]
Edit = Callable[[dict[str, Any]], None]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def load(fixture: str, file: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / fixture / file).read_text(encoding="utf-8"))
    return loaded


def graph_of(data: dict[str, Any], file: str) -> InfraGraph:
    parser = TerraformPlanParser() if file == PLAN else CloudFormationParser()
    return InfraGraph.from_parsed(parser.parse(data))


def scan(engine: HybridEngine, data: dict[str, Any], file: str) -> ThreatReport:
    return engine.analyze(graph_of(data, file), input_file=file)


def key(threat: Threat) -> Key:
    """What a finding is, without its words: rule, resource, target and certainty."""
    if threat.path is not None:
        return (
            threat.rule_id,
            threat.resource_address,
            threat.path.target,
            threat.path.certainty.value,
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


def _passed_role(name: str, text: str) -> Case:
    return Case(
        name,
        "passrole_privesc",
        TEMPLATE,
        (prop(PIPELINE, "AssumeRolePolicyDocument", value=text),),
        role=PIPELINE,
        names=(f"{PIPELINE}#AssumeRolePolicyDocument", INTAKE, "iam.pass_role_create", PROVEN),
        lost=frozenset({SECRET_PATH, PIPELINE_TRUST_RULE}),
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
        names=(f"{SHARED_ROLE}#AssumeRolePolicyDocument",),
        # The agents act with the role already: no hop to it is left open
        silent=("gains this role", "leaves open"),
    ),
    Case(
        "the permissions boundary of the role two agents run as",
        "permissions_boundary",
        TEMPLATE,
        (prop("AgentBoundary560CA9BF", "PolicyDocument"),),
        role=SHARED_ROLE,
        names=("permissions boundary", "AgentBoundary560CA9BF#PolicyDocument", BILLING, SUPPORT),
        # What the boundary closed when it could be read holds only if it allows it
        gained=frozenset(
            {
                ("AGENTCORE_PATH_RUNTIME_INVOKE", BILLING, SUPPORT, "conditional"),
                ("AGENTCORE_PATH_RUNTIME_INVOKE", SUPPORT, BILLING, "conditional"),
                ("AGENTCORE_PATH_SECRETS_READ", BILLING, WAREHOUSE, "conditional"),
                ("AGENTCORE_PATH_SECRETS_READ", SUPPORT, WAREHOUSE, "conditional"),
                ("AGENTCORE_UNSCOPED_INTERPRETER_INVOKE", SHARED_ROLE, "", "conditional"),
                ("AGENTCORE_UNSCOPED_RUNTIME_INVOKE", SHARED_ROLE, "", "conditional"),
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
            scan(engine, load(case.fixture, case.file), case.file),
            scan(engine, changed(case.fixture, case.file, *case.edits), case.file),
        )
        for case in CASES
    }


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    """Run ``threatcode`` in-process and return (exit code, stdout, stderr)."""
    code = 0
    try:
        cli.main(args=list(args), prog_name="threatcode", standalone_mode=False)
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
        gap: Key = (ROLE_NOT_EVALUABLE_RULE_ID, case.role, "", "")

        assert lost <= was
        assert now == (was - lost) | case.gained | {gap}

    def test_nothing_became_definite(
        self, case: Case, reports: dict[str, tuple[ThreatReport, ThreatReport]]
    ) -> None:
        before, after = reports[case.name]
        definite = ReachCertainty.DEFINITE.value

        assert {entry for entry in keys(after) if entry[3] == definite} <= keys(before)
        for entry in case.gained:
            assert entry[3] != definite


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
        code, out, _ = run(capsys, "scan", str(path), "--no-llm", "-f", "json")

        assert code == 1
        assert "not_evaluable" not in json.loads(out)

    def test_the_opt_out_leaves_the_entry_and_exits_on_findings(
        self, case: Case, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, report, _ = self.scanned(case, tmp_path, capsys, "--allow-unanalyzed")

        assert code == 1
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
                for role in graph.roles.roles:
                    for policy in role.policies:
                        assert not access_adapters.stated_but_unreadable(policy, graph), (
                            policy.label
                        )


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
        report = scan(engine, assume_variant(None, NAMED_TRUST), TEMPLATE)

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
    return access_adapters.open_gateway_targets(graph_of(plan, PLAN), gateway)


def trust_of(data: dict[str, Any]) -> tuple[RolePolicy, InfraGraph]:
    graph = graph_of(data, TEMPLATE)
    role = graph.roles.get(PIPELINE)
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
}
NOT_STATED = {
    "a parameter": {"Ref": "Supplied"},
    "text built around a reference": {"Fn::Sub": '{"Statement": "${Supplied}"}'},
    "a refused document that holds a parameter": {
        **READABLE,
        "Statement": [{"Effect": "Maybe", "Sid": {"Ref": "Supplied"}}],
    },
    "a choice between text that is none and a parameter": {
        "Fn::If": ["Open", NOT_JSON, {"Ref": "Supplied"}]
    },
}


class TestWhetherTheInputStatesTheDocument:
    """``stated_but_unreadable``: read from the kind of document, never from a reason's words."""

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
        assert access_adapters.stated_but_unreadable(policy, graph)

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
        assert not access_adapters.stated_but_unreadable(policy, graph)

    def test_a_policy_that_was_read_is_not_unreadable(self) -> None:
        policy, graph = trust_of(load("passrole_privesc", TEMPLATE))

        assert not access_adapters.stated_but_unreadable(policy, graph)

    def test_a_policy_made_opaque_for_another_cause_is_not_taken_as_stated(self) -> None:
        """The attribute is read again: only what reading it gives counts."""
        policy, graph = trust_of(load("passrole_privesc", TEMPLATE))
        unread = RolePolicy(
            policy.label,
            policy.provenance.OPAQUE,
            OpaquePolicy("the resolution budget ran out", policy.label),
            policy.holder,
            policy.attribute,
        )

        assert not access_adapters.stated_but_unreadable(unread, graph)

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
        role = graph.roles.get(PIPELINE)
        assert role is not None
        boundary_graph = graph_of(
            changed(
                "permissions_boundary", TEMPLATE, prop("AgentBoundary560CA9BF", "PolicyDocument")
            ),
            TEMPLATE,
        )
        bounded = boundary_graph.roles.get(SHARED_ROLE)
        assert bounded is not None and bounded.boundary is not None

        replaced: list[NotEvaluable | None] = [
            access_paths._own_part(role, access_paths._TRUST, role.trust, stated=True).replaces,
            access_paths._own_part(
                role, access_paths._IDENTITY, role.identity[0], stated=True
            ).replaces,
        ]
        boundary = access_paths._own_part(
            bounded, access_paths._BOUNDARY, bounded.boundary, stated=True
        ).replaces

        assert sorted(replaced, key=repr) == sorted(role.not_evaluable, key=repr)
        assert (boundary,) == bounded.not_evaluable

"""The converter and the parser of the collector's snapshots (step 4 of the collector plan).

``threatcode.agentcore.collector.convert`` turns a snapshot into a no-op Terraform plan
over the deployed account, and ``threatcode.parsers.agentcore_snapshot`` scans it. The
fixtures under ``tests/fixtures/agentcore_snapshot`` are built by
``tests/test_collector/snapshot_cases.py`` from raw answers through the collector's own
redaction and model; each mirrors a fixture of ``tests/fixtures/agentcore`` and is held
to the findings of that fixture's Terraform form under an address map, at the certainty
of its CloudFormation form (every value of a deployed account is known). The failure
cases hold that a read that did not return its answer is a visible gap that ends the
scan with code 3, never a smaller plan.

Set ``THREATCODE_UPDATE_SNAPSHOTS=1`` to write the fixture files again.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_plan_binding import (
    cloudformation_certainties,
    outcome,
    terraform_form,
)
from threatcode.agentcore import access_adapters, capabilities, model, tc_facts
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector import snapshot as snapshot_model
from threatcode.agentcore.collector.allowlist import ALLOWLIST, LeafKind, spec_for
from threatcode.agentcore.collector.convert import (
    ATTRIBUTES,
    OUTSIDE_THE_SCHEMA,
    ROOT_CALLS,
    UNKNOWN,
    ConvertError,
    convert,
    environment_map,
)
from threatcode.agentcore.collector.snapshot import (
    Call,
    Denied,
    Ok,
    Page,
    Snapshot,
    Truncated,
    dump_snapshot,
    load_snapshot,
    replace_account_ids,
)
from threatcode.agentcore.normalize import TC_KEY
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.exceptions import ParseError
from threatcode.iam import identity
from threatcode.ir.graph import MAX_NODES, InfraGraph
from threatcode.models.report import NotEvaluableReason, ThreatReport
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import FORMAT_TYPE, AgentCoreSnapshotParser
from threatcode.pipeline import EXIT_FINDINGS
from threatcode.pipeline import EXIT_USAGE as EXIT_INCOMPLETE_SCAN
from threatcode.values import is_unknown

AC = cases.AC
UPDATE_ENV = "THREATCODE_UPDATE_SNAPSHOTS"
FIXTURE_PLANS = Path(__file__).resolve().parents[1] / "fixtures"
NOT_COLLECTED = NotEvaluableReason.NOT_COLLECTED.value

# The address the converter gives each node, mapped to the fixture's Terraform address
NAMES: Mapping[str, Mapping[str, str]] = {
    "shared_wildcard_role": {
        "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234": (
            "aws_bedrockagentcore_memory.billing"
        ),
        "aws_bedrockagentcore_memory.support_memory_GhIjKl5678": (
            "aws_bedrockagentcore_memory.support"
        ),
        "aws_bedrockagentcore_agent_runtime.billing_agent": (
            "aws_bedrockagentcore_agent_runtime.billing"
        ),
        "aws_bedrockagentcore_agent_runtime.support_agent": (
            "aws_bedrockagentcore_agent_runtime.support"
        ),
        "aws_secretsmanager_secret.analytics_warehouse_credentials": (
            "aws_secretsmanager_secret.warehouse"
        ),
        "aws_ecr_repository.agents_billing": "aws_ecr_repository.billing",
        "aws_ecr_repository.agents_support": "aws_ecr_repository.support",
        "aws_iam_role.agents_shared_runtime": "aws_iam_role.agent",
        "aws_iam_role.reports_interpreter": "aws_iam_role.reports_interpreter",
        "aws_bedrockagentcore_code_interpreter.reports_interpreter": (
            "aws_bedrockagentcore_code_interpreter.reports"
        ),
    },
    "deployed_stack": {
        "aws_bedrockagentcore_agent_runtime.ledger_agent": (
            "aws_bedrockagentcore_agent_runtime.ledger"
        ),
        "aws_bedrockagentcore_agent_runtime.ops_agent": "aws_bedrockagentcore_agent_runtime.ops",
        "aws_secretsmanager_secret.finance_ledger_credentials": "aws_secretsmanager_secret.ledger",
        "aws_iam_role.ledger_agent_runtime": "aws_iam_role.ledger",
        "aws_iam_role.ops_agent_runtime": "aws_iam_role.ops",
        "aws_bedrockagentcore_resource_policy.ledger_agent": (
            "aws_bedrockagentcore_resource_policy.ledger_open"
        ),
    },
    "anonymous_gateway": {
        "aws_iam_role.tools_gateway": "aws_iam_role.gateway",
        "aws_bedrockagentcore_gateway.tools_gateway": "aws_bedrockagentcore_gateway.tools",
        "aws_bedrockagentcore_gateway_target.tools_gateway__PRTNR12345": (
            "aws_bedrockagentcore_gateway_target.partner_tools"
        ),
    },
    "lambda_target_modify": {
        "aws_secretsmanager_secret.shop_orders_database": "aws_secretsmanager_secret.orders",
        "aws_iam_role.order_lookup": "aws_iam_role.order_lookup",
        "aws_lambda_function.order_lookup": "aws_lambda_function.order_lookup",
        "aws_iam_role.tools_gateway": "aws_iam_role.gateway",
        "aws_bedrockagentcore_gateway.tools_gateway": "aws_bedrockagentcore_gateway.tools",
        "aws_bedrockagentcore_gateway_target.tools_gateway__ORDLK12345": (
            "aws_bedrockagentcore_gateway_target.order_lookup"
        ),
        "aws_iam_role.deploy_agent_runtime": "aws_iam_role.deploy",
        "aws_bedrockagentcore_agent_runtime.deploy_agent": (
            "aws_bedrockagentcore_agent_runtime.deploy"
        ),
    },
}
NAMES = {
    **NAMES,
    "resource_policy_deny": {
        "aws_iam_role.analyst_agent": "aws_iam_role.analyst",
        "aws_iam_role.reporter_agent": "aws_iam_role.reporter",
        "aws_bedrockagentcore_agent_runtime.analyst_agent": (
            "aws_bedrockagentcore_agent_runtime.analyst"
        ),
        "aws_bedrockagentcore_agent_runtime.reporter_agent": (
            "aws_bedrockagentcore_agent_runtime.reporter"
        ),
        "aws_secretsmanager_secret.finance_sealed_credentials": "aws_secretsmanager_secret.sealed",
        "aws_secretsmanager_secret.finance_payroll_credentials": (
            "aws_secretsmanager_secret.payroll"
        ),
        "aws_s3_bucket.agentcore_fixture_archive": "aws_s3_bucket.archive",
        "aws_s3_bucket.agentcore_fixture_reports": "aws_s3_bucket.reports",
        "aws_ecr_repository.shared_base_images": "aws_ecr_repository.images",
        "aws_dynamodb_table.orders": "aws_dynamodb_table.orders",
    },
}
MIRRORS = tuple(NAMES)
# The fixtures whose Terraform form, a plan that creates the stack, cannot prove what a
# Deny closes (every ARN is unknown at plan time; the fixtures' README): the deployed
# form is held to the CloudFormation form, in which the ARNs are anchored
HELD_TO_CLOUDFORMATION = frozenset({"resource_policy_deny"})
# The fixture each failure case is a form of
FAILURES: Mapping[str, str] = {
    "iam_denied": "shared_wildcard_role",
    "runtime_denied": "deployed_stack",
    "targets_throttled": "lambda_target_modify",
    "runtimes_truncated": "shared_wildcard_role",
}


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def scan_bytes(engine: HybridEngine, raw: bytes, tmp_path: Path, name: str = "s") -> ThreatReport:
    """A scan of snapshot bytes through the file path a user's scan takes."""
    path = tmp_path / f"{name}.json"
    path.write_bytes(raw)
    parsed = detect_and_parse(path)
    assert parsed.format_type == FORMAT_TYPE
    return engine.analyze(InfraGraph.from_parsed(parsed), input_file=str(path))


def scan_case(engine: HybridEngine, case: str) -> ThreatReport:
    parsed = detect_and_parse(cases.path_of(case))
    assert parsed.format_type == FORMAT_TYPE
    return engine.analyze(InfraGraph.from_parsed(parsed), input_file=case)


def plan_of(case: str) -> dict[str, Any]:
    return convert(cases.build(case)).plan


def changes(plan: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    yield from plan["resource_changes"]


def facts_of(plan: dict[str, Any], address: str) -> Mapping[str, Any]:
    from threatcode.parsers.terraform_plan import TerraformPlanParser

    node = InfraGraph.from_parsed(TerraformPlanParser().parse(plan)).get_node(address)
    assert node is not None, address
    facts = node.properties.get(TC_KEY)
    assert isinstance(facts, dict)
    # The normalizer writes an unknown fact as values.Unknown("_tc.<fact>"), which 1.0.0's
    # matcher decides as unknown (port step 7); read back as the model's "unknown"
    return {key: "unknown" if is_unknown(value) else value for key, value in facts.items()}


# -- The fixture files ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_each_fixture_file_is_what_its_case_builds(case: str) -> None:
    built = dump_snapshot(cases.build(case))
    path = cases.path_of(case)
    if os.environ.get(UPDATE_ENV) == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(built)
    assert path.read_bytes() == built, f"run with {UPDATE_ENV}=1 to write {path}"
    assert load_snapshot(path.read_bytes()) == cases.build(case)


def test_no_fixture_file_holds_a_value_the_keep_lists_drop() -> None:
    for case in cases.CASES:
        raw = cases.path_of(case).read_bytes()
        assert cases.CANARY.encode() not in raw, case


def test_the_canary_is_in_the_raw_answers() -> None:
    """The check above means something: the raw answers of a case do hold the canary."""
    held: list[str] = []
    original = cases.redact_answer

    def spy(spec: Any, answer: Mapping[str, object], **options: Any) -> Any:
        held.append(json.dumps(answer))
        return original(spec, answer, **options)

    cases.redact_answer = spy  # type: ignore[assignment]
    try:
        cases.build("lambda_target_modify")
    finally:
        cases.redact_answer = original
    assert any(cases.CANARY in text for text in held)


# -- The deployed forms of the fixtures ------------------------------------------------------------


@pytest.mark.parametrize("case", MIRRORS)
def test_a_snapshot_reports_what_the_fixture_s_terraform_form_reports(
    engine: HybridEngine, case: str
) -> None:
    got = outcome(scan_case(engine, case), NAMES[case])
    expected = (
        cloudformation_certainties(engine, case)
        if case in HELD_TO_CLOUDFORMATION
        else terraform_form(engine, case)
    )
    extra = {
        (rule, entry, target) for rule, entry, target, _ in set(got.paths) - set(expected.paths)
    }
    assert not set(expected.paths) - set(got.paths)
    # Step 4 pinned four paths here, from each agent of shared_wildcard_role to its own
    # memory: the snapshot kept no memory name and the analysis took a memory as an
    # agent's own only by its name. The collector now keeps the memory's name and the
    # value of the agent's environment that equals the memory's id (amendment A4), and
    # a value equal to an id or an ARN stated as text names the memory as the agent's
    # own (test_own_by_identifier.py), so the paths are gone and the snapshot reports
    # what the Terraform form reports
    assert not extra
    assert got.identity()[1:3] == expected.identity()[1:3]
    assert not expected.not_evaluable
    # Nothing but the kinds whose settings no snapshot holds (test_rule_attributes.py)
    assert {reason for _, reason in got.not_evaluable} <= {"settings_not_collected"}


@pytest.mark.parametrize("case", MIRRORS)
def test_every_finding_is_as_certain_as_the_deployed_form_allows(
    engine: HybridEngine, case: str
) -> None:
    """Every value is known, so every path is definite, as in CloudFormation."""
    report = scan_case(engine, case)
    got = outcome(report, NAMES[case])
    assert not report.incomplete
    if case not in HELD_TO_CLOUDFORMATION:
        assert set(got.paths.values()) == {"definite"}
    if case == "deployed_stack":
        # Its Terraform form is itself a plan over the deployed stack
        assert got.paths == terraform_form(engine, case).paths
        return
    certain = cloudformation_certainties(engine, case)
    assert {key: got.paths[key] for key in certain.paths} == certain.paths
    assert got.unscoped == certain.unscoped
    if case in HELD_TO_CLOUDFORMATION:
        return
    # The plan that creates the stack proves none of it
    assert set(terraform_form(engine, case).paths.values()) == {"conditional"}


def test_a_snapshot_with_replaced_account_ids_reports_the_same(
    engine: HybridEngine, tmp_path: Path
) -> None:
    for case in MIRRORS:
        replaced = replace_account_ids(cases.build(case))
        raw = dump_snapshot(replaced)
        assert cases.ACCOUNT.encode() not in raw
        got = outcome(scan_bytes(engine, raw, tmp_path, case), NAMES[case])
        assert got == outcome(scan_case(engine, case), NAMES[case]), case


# -- What was not collected --------------------------------------------------------------------


def not_collected(report: ThreatReport) -> set[str]:
    return {item.address for item in report.not_evaluable if item.reason.value == NOT_COLLECTED}


def test_iam_denied_lists_each_agent_s_role_and_every_role(engine: HybridEngine) -> None:
    report = scan_case(engine, "iam_denied")
    assert report.incomplete
    assert not_collected(report) == {
        "aws_iam_role.agents_shared_runtime",
        "aws_iam_role.reports_interpreter",
        "(every role of the input)",
    }
    # The roles are stubs: what an agent's role allows is never definite
    got = outcome(report, NAMES["shared_wildcard_role"])
    assert "definite" not in set(got.paths.values())
    assert "definite" not in set(got.unscoped.values())


def test_a_snapshot_without_the_iam_read_is_read_as_iam_denied(engine: HybridEngine) -> None:
    snapshot = cases.build("shared_wildcard_role")
    calls = tuple(
        call for call in snapshot.calls if call.operation != "GetAccountAuthorizationDetails"
    )
    converted = convert(snapshot.model_copy(update={"calls": calls}))
    roles = {gap.not_collected.subject for gap in converted.gaps if gap.not_collected}
    assert roles == {"", "aws_iam_role.agents_shared_runtime", "aws_iam_role.reports_interpreter"}
    assert all(
        "the snapshot holds no answer of iam:GetAccountAuthorizationDetails" in gap.sentence
        for gap in converted.gaps
    )
    stubs = [change for change in changes(converted.plan) if change["type"] == "aws_iam_role"]
    for stub in stubs:
        marks = stub["change"]["after_unknown"]
        for attribute in (
            "assume_role_policy",
            "inline_policy",
            "managed_policy_arns",
            "permissions_boundary",
        ):
            assert marks[attribute] is True, attribute
        assert stub["change"]["after"]["arn"].startswith(cases.ROLES)


def test_a_runtime_whose_read_was_denied_is_listed_with_its_role_unknown(
    engine: HybridEngine,
) -> None:
    report = scan_case(engine, "runtime_denied")
    assert report.incomplete
    ledger = "aws_bedrockagentcore_agent_runtime.ledger_agent"
    assert not_collected(report) == {ledger}
    (entry,) = (
        item
        for item in report.not_evaluable
        if item.address == ledger and item.reason.value == NOT_COLLECTED
    )
    assert "bedrock-agentcore:GetAgentRuntime was denied (AccessDeniedException)" in entry.detail
    # Its role, which was not collected either, is in the same one entry, and not a role
    # reference that is unknown
    assert [
        (item.kind.value, item.reason.value)
        for item in report.not_evaluable
        if item.address == ledger
    ] == [("resource", NOT_COLLECTED)]
    assert "the role is named by role_arn" in entry.detail
    facts = facts_of(plan_of("runtime_denied"), ledger)
    assert facts["execution_role"] == "unknown"


def test_a_throttled_list_of_targets_is_a_gap_of_the_gateway(engine: HybridEngine) -> None:
    report = scan_case(engine, "targets_throttled")
    assert report.incomplete
    assert not_collected(report) == {"aws_bedrockagentcore_gateway.tools_gateway"}
    got = outcome(report, NAMES["lambda_target_modify"])
    complete = outcome(scan_case(engine, "lambda_target_modify"), NAMES["lambda_target_modify"])
    assert set(got.paths) < set(complete.paths)


def test_a_truncated_list_keeps_what_was_read_and_says_the_rest_is_missing(
    engine: HybridEngine,
) -> None:
    report = scan_case(engine, "runtimes_truncated")
    assert report.incomplete
    assert not_collected(report) == {"the runtimes of the Region (us-east-1)"}
    got = outcome(report, NAMES["shared_wildcard_role"])
    entries = {entry for _, entry, _, _ in got.paths}
    assert entries == {"aws_bedrockagentcore_agent_runtime.billing"}


@pytest.mark.parametrize(("service", "operation"), ROOT_CALLS)
def test_a_list_the_snapshot_does_not_hold_is_a_gap(service: str, operation: str) -> None:
    snapshot = cases.build("shared_wildcard_role")
    calls = tuple(
        call for call in snapshot.calls if (call.service, call.operation) != (service, operation)
    )
    assert len(calls) == len(snapshot.calls) - 1
    gaps = convert(snapshot.model_copy(update={"calls": calls})).gaps
    action = spec_for(service, operation).iam_actions[0]
    assert any(f"the snapshot holds no answer of {action}" in gap.sentence for gap in gaps)
    assert convert(snapshot).gaps == ()


@pytest.mark.parametrize(
    ("operation", "subject"),
    [
        ("GetCodeInterpreter", "aws_bedrockagentcore_code_interpreter.reports_interpreter"),
        ("GetMemory", "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"),
        ("GetAgentRuntime", "aws_bedrockagentcore_agent_runtime.billing_agent"),
        ("ListAgentRuntimeEndpoints", "aws_bedrockagentcore_agent_runtime.billing_agent"),
    ],
)
def test_a_read_of_a_listed_resource_the_snapshot_does_not_hold_is_its_gap(
    operation: str, subject: str
) -> None:
    snapshot = cases.build("shared_wildcard_role")
    dropped = next(call for call in snapshot.calls if call.operation == operation)
    calls = tuple(call for call in snapshot.calls if call is not dropped)
    converted = convert(snapshot.model_copy(update={"calls": calls}))
    subjects = {gap.not_collected.subject for gap in converted.gaps if gap.not_collected}
    assert subject in subjects
    addresses = {change["address"] for change in changes(converted.plan)}
    assert subject in addresses


def test_a_denied_resource_policy_is_unknown_never_none() -> None:
    snapshot = cases.build("deployed_stack")
    calls = tuple(
        call.model_copy(update={"result": Denied(outcome="denied", code="AccessDeniedException")})
        if call.operation == "GetResourcePolicy" and call.service == AC
        else call
        for call in snapshot.calls
    )
    converted = convert(snapshot.model_copy(update={"calls": calls}))
    policies = [
        change
        for change in changes(converted.plan)
        if change["type"] == "aws_bedrockagentcore_resource_policy"
    ]
    # One per runtime and per endpoint, each with its document unknown
    assert len(policies) == 4
    assert all(change["change"]["after_unknown"]["policy"] is True for change in policies)
    assert len([gap for gap in converted.gaps if "the resource policy" in gap.sentence]) == 4


def test_iam_cut_short_leaves_every_role_with_a_gap_and_stubs_the_ones_not_read() -> None:
    snapshot = cases.build("deployed_stack")
    calls = []
    for call in snapshot.calls:
        if call.operation == "GetAccountAuthorizationDetails":
            assert isinstance(call.result, Ok)
            page = call.result.pages[0]
            first = {"RoleDetailList": page.data["RoleDetailList"][:1], "Policies": []}  # type: ignore[index]
            call = call.model_copy(
                update={
                    "result": Truncated(outcome="truncated", pages=(Page(data=first),), cap="pages")
                }
            )
        calls.append(call)
    converted = convert(snapshot.model_copy(update={"calls": tuple(calls)}))
    subjects = {gap.not_collected.subject for gap in converted.gaps if gap.not_collected}
    assert subjects == {"", "aws_iam_role.ledger_agent_runtime", "aws_iam_role.ops_agent_runtime"}
    roles = {
        change["address"]: change["change"]
        for change in changes(converted.plan)
        if change["type"] == "aws_iam_role"
    }
    assert roles["aws_iam_role.ledger_agent_runtime"]["after"]["inline_policy"]
    assert roles["aws_iam_role.ops_agent_runtime"]["after_unknown"]["inline_policy"] is True


# -- AWS managed policies -----------------------------------------------------------------------

UNVENDORED = "arn:aws:iam::aws:policy/ExampleAgentCoreSharedAccess"
VENDORED = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly"


def _with_managed(arn: str, *, version: str | None) -> Snapshot:
    recorder = cases.Recorder()
    cases.record_iam(recorder, [cases.Role("ops-agent-runtime", managed=[arn])])
    cases.record_runtimes(recorder, [cases.OPS])
    if version == "ok":
        recorder.ok(
            "iam", "GetPolicy", {"Policy": {"Arn": arn, "DefaultVersionId": "v3"}}, PolicyArn=arn
        )
        recorder.ok(
            "iam",
            "GetPolicyVersion",
            {
                "PolicyVersion": {
                    "VersionId": "v3",
                    "IsDefaultVersion": True,
                    "Document": cases.document(
                        {"Effect": "Allow", "Action": "secretsmanager:ListSecrets", "Resource": "*"}
                    ),
                }
            },
            PolicyArn=arn,
            VersionId="v3",
        )
    elif version == "denied":
        recorder.failed("denied", "AccessDenied", "iam", "GetPolicy", PolicyArn=arn)
    return cases.complete(recorder).snapshot()


def test_an_aws_managed_policy_that_is_not_vendored_is_written_with_its_document() -> None:
    converted = convert(_with_managed(UNVENDORED, version="ok"))
    (policy,) = (c for c in changes(converted.plan) if c["type"] == "aws_iam_policy")
    assert policy["change"]["after"]["arn"] == UNVENDORED
    assert "secretsmanager:ListSecrets" in policy["change"]["after"]["policy"]
    assert converted.gaps == ()


def test_an_aws_managed_policy_whose_document_was_not_read_is_a_gap_of_each_role() -> None:
    for version in ("denied", None):
        converted = convert(_with_managed(UNVENDORED, version=version))
        assert not [c for c in changes(converted.plan) if c["type"] == "aws_iam_policy"]
        (gap,) = converted.gaps
        assert gap.not_collected is not None
        assert gap.not_collected.subject == "aws_iam_role.ops_agent_runtime"


def test_a_vendored_aws_managed_policy_needs_no_read() -> None:
    converted = convert(_with_managed(VENDORED, version=None))
    assert converted.gaps == ()
    assert not [c for c in changes(converted.plan) if c["type"] == "aws_iam_policy"]


# -- Runtime versions and addresses ----------------------------------------------------------------


def test_each_served_version_of_a_runtime_is_a_node_and_its_endpoint_reads_it() -> None:
    recorder = cases.Recorder()
    cases.record_iam(recorder, [cases.Role("ops-agent-runtime")])
    runtime = cases.OPS
    recorder.ok(AC, "ListAgentRuntimes", {"agentRuntimes": [runtime.summary()]})
    endpoints = runtime.endpoints()
    prod = dict(endpoints["runtimeEndpoints"][0])
    prod.update(
        name="prod",
        id="prod",
        liveVersion="2",
        agentRuntimeEndpointArn=f"{runtime.arn}/runtime-endpoint/prod",
    )
    endpoints["runtimeEndpoints"].append(prod)
    recorder.ok(AC, "ListAgentRuntimeEndpoints", endpoints, agentRuntimeId=runtime.id)
    for version in ("1", "2"):
        answer = dataclasses.replace(runtime, version=version).answer()
        recorder.ok(
            AC, "GetAgentRuntime", answer, agentRuntimeId=runtime.id, agentRuntimeVersion=version
        )
    for arn in (
        runtime.arn,
        *(item["agentRuntimeEndpointArn"] for item in endpoints["runtimeEndpoints"]),
    ):
        recorder.absent("ResourceNotFoundException", AC, "GetResourcePolicy", resourceArn=arn)
    converted = convert(cases.complete(recorder).snapshot())
    assert converted.gaps == ()
    runtimes = {
        c["address"]: c["change"]["after"]["agent_runtime_version"]
        for c in changes(converted.plan)
        if c["type"] == "aws_bedrockagentcore_agent_runtime"
    }
    assert runtimes == {
        "aws_bedrockagentcore_agent_runtime.ops_agent__v1": "1",
        "aws_bedrockagentcore_agent_runtime.ops_agent__v2": "2",
    }
    configuration = converted.plan["configuration"]["root_module"]["resources"]
    reads = {
        item["address"]: item["expressions"]["agent_runtime_id"]["references"][1]
        for item in configuration
    }
    assert reads == {
        "aws_bedrockagentcore_agent_runtime_endpoint.ops_agent__DEFAULT": (
            "aws_bedrockagentcore_agent_runtime.ops_agent__v1"
        ),
        "aws_bedrockagentcore_agent_runtime_endpoint.ops_agent__prod": (
            "aws_bedrockagentcore_agent_runtime.ops_agent__v2"
        ),
    }


_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


def test_addresses_are_distinct_and_valid_whatever_the_names() -> None:
    recorder = cases.Recorder()
    roles = [cases.Role("a-b"), cases.Role("a_b"), cases.Role("a_b__2"), cases.Role("9lives")]
    cases.record_iam(recorder, roles)
    converted = convert(cases.complete(recorder).snapshot())
    addresses = [c["address"] for c in changes(converted.plan)]
    assert len(set(addresses)) == len(addresses) == 4
    for address in addresses:
        kind, name = address.split(".", 1)
        assert kind == "aws_iam_role"
        assert _IDENTIFIER.fullmatch(name), name
    names = {c["change"]["after"]["name"] for c in changes(converted.plan)}
    assert names == {role.name for role in roles}


# -- The unknown marks: what the analysis reads is stated or marked --------------------------------


def _fixture_attributes() -> dict[str, set[str]]:
    """The attributes of each type that Terraform printed in a plan of tests/fixtures."""
    found: dict[str, set[str]] = {}
    for path in FIXTURE_PLANS.rglob("*.json"):
        # 1.0.0's golden fixtures hold a directory whose name ends in .json
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if not isinstance(data, dict) or "resource_changes" not in data:
            continue
        if "agentcore_snapshot" in path.parts:
            continue
        # 1.0.0's real-shape plans were written by hand, not by Terraform
        # (tests/fixtures/real_shapes/terraform/plan/README.md: "source: handbuilt"); one
        # gives a secret the rotation_rules of an older provider schema
        if "real_shapes" in path.parts:
            continue
        for change in data["resource_changes"]:
            body = change.get("change", {})
            for key in ("after", "after_unknown", "before"):
                if isinstance(body.get(key), dict):
                    found.setdefault(change.get("type", ""), set()).update(body[key])
    return found


def test_every_attribute_the_converter_writes_is_one_terraform_prints() -> None:
    """The attribute names are held to plans Terraform wrote, not to the docs alone; the
    only others are those a rule reads that the schema does not have (``OUTSIDE_THE_SCHEMA``),
    and those are not in the schema indeed."""
    printed = _fixture_attributes()
    assert set(OUTSIDE_THE_SCHEMA) <= set(ATTRIBUTES)
    for kind, all_attributes in ATTRIBUTES.items():
        outside = OUTSIDE_THE_SCHEMA.get(kind, frozenset())
        assert outside <= all_attributes, kind
        attributes = all_attributes - outside
        if kind in printed:
            assert attributes <= printed[kind], (kind, sorted(attributes - printed[kind]))
            assert not outside & printed[kind], (kind, sorted(outside & printed[kind]))
        else:
            row = identity.plan_identity(kind)
            assert row is not None, kind
            named = {name for name, _ in row.attributes}
            assert attributes <= named | {"name", "region"}, kind


def test_every_attribute_a_derivation_or_an_adapter_reads_is_one_the_converter_writes() -> None:
    read: dict[str, set[str]] = {}
    for _, _, reading in tc_facts.terraform_readings():
        read.setdefault(reading.type_name, set()).add(reading.path.split(".")[0])
    for by_dialect in access_adapters.ENTRY_CONFIGURATION.values():
        where = by_dialect[tc_facts.Dialect.TERRAFORM]
        for kind in ("aws_bedrockagentcore_agent_runtime", "aws_bedrockagentcore_harness"):
            if kind in ATTRIBUTES and where.environment[0] in ATTRIBUTES[kind]:
                break
        else:  # pragma: no cover - a failure
            pytest.fail(f"{where} is read by no type the converter writes")
        for attribute in (where.environment[0], where.container_uri[0]):
            read.setdefault(
                "aws_bedrockagentcore_harness"
                if attribute.startswith("environment_artifact")
                else "aws_bedrockagentcore_agent_runtime"
                if attribute == "agent_runtime_artifact"
                else "",
                set(),
            ).add(attribute)
    for table in (access_adapters.NAMED_ID_PROPERTIES, access_adapters.NAMED_ARN_PROPERTIES):
        for kind_value, (_, terraform) in table.items():
            type_name = f"aws_bedrockagentcore_{kind_value}"
            read.setdefault(type_name, set()).add(terraform)
    for row in identity.IDENTITIES:
        if row.terraform in ATTRIBUTES:
            read.setdefault(row.terraform, set()).update(name for name, _ in row.attributes)
    for service in capabilities.SERVICE_POLICIES:
        for holder in service.holders:
            if holder.dialect == "terraform":
                read.setdefault(holder.type_name, set()).add(holder.document)
                if holder.names_target:
                    read.setdefault(holder.type_name, set()).add(holder.names_target)
    for (type_name, attribute), _ in access_adapters.NAMED_BY.items():
        read.setdefault(type_name, set()).add(attribute)
    read.pop("", None)
    # What the converter never writes: the IAM shapes step 1 did not choose, and the
    # standalone policies of S3 and Secrets Manager, whose documents it writes on the
    # bucket and the secret
    never = {
        "aws_iam_role_policy",
        "aws_iam_role_policy_attachment",
        "aws_iam_policy_attachment",
        "aws_s3_bucket_policy",
        "aws_secretsmanager_secret_policy",
        "aws_secretsmanager_resource_policy",
    }
    for kind, attributes in sorted(read.items()):
        if kind in never:
            assert kind not in ATTRIBUTES
            continue
        if kind not in ATTRIBUTES:
            continue
        # A CloudFormation spelling of NAMED_BY does not concern a plan
        wanted = {name for name in attributes if name == name.lower()}
        assert wanted <= ATTRIBUTES[kind], (kind, sorted(wanted - ATTRIBUTES[kind]))
    assert set(read) - set(ATTRIBUTES) - never == set() or all(
        not kind.startswith("aws_bedrockagentcore") for kind in set(read) - set(ATTRIBUTES)
    )


def _stated_or_marked(after: Any, marks: Any, path: list[str]) -> bool:
    """Whether a plan states or marks the attribute at ``path`` (blocks are lists)."""
    if marks is True:
        return True
    if not path:
        return True
    if isinstance(after, list):
        items = marks if isinstance(marks, list) else [None] * len(after)
        return all(_stated_or_marked(a, m, path) for a, m in zip(after, items))
    if not isinstance(after, dict):
        return after is None
    name, rest = path[0], path[1:]
    mark = marks.get(name) if isinstance(marks, dict) else None
    if mark is True:
        return True
    if name not in after:
        return False
    return _stated_or_marked(after[name], mark, rest)


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_no_attribute_the_analysis_reads_is_left_out(case: str) -> None:
    """Both directions: every reading is stated or marked, every mark is an attribute."""
    read: dict[str, set[str]] = {}
    for _, _, reading in tc_facts.terraform_readings():
        read.setdefault(reading.type_name, set()).add(reading.path.replace(".*", ""))
    for change in changes(plan_of(case)):
        kind = change["type"]
        after, marks = change["change"]["after"], change["change"]["after_unknown"]
        assert set(after) | set(marks) == ATTRIBUTES[kind], change["address"]
        assert set(marks) <= ATTRIBUTES[kind]
        for path in sorted(read.get(kind, ())):
            assert _stated_or_marked(after, marks, path.split(".")), (change["address"], path)


def test_a_value_redaction_withheld_is_unknown_at_its_place() -> None:
    snapshot = cases.build("shared_wildcard_role")
    calls = []
    for call in snapshot.calls:
        if call.operation == "GetCodeInterpreter":
            assert isinstance(call.result, Ok)
            page = call.result.pages[0]
            data = {key: value for key, value in page.data.items() if key != "executionRoleArn"}
            call = call.model_copy(
                update={
                    "result": Ok(
                        outcome="ok", pages=(Page(data=data, withheld=("executionRoleArn",)),)
                    )
                }
            )
            Call.model_validate(call.model_dump())  # still a valid kept answer
        calls.append(call)
    plan = convert(snapshot.model_copy(update={"calls": tuple(calls)})).plan
    (interpreter,) = (
        c for c in changes(plan) if c["type"] == "aws_bedrockagentcore_code_interpreter"
    )
    assert interpreter["change"]["after_unknown"]["execution_role_arn"] is True
    assert "execution_role_arn" not in interpreter["change"]["after"]


def test_a_presence_only_field_is_a_block_that_is_set_with_unknown_contents() -> None:
    plan = plan_of("anonymous_gateway")
    (target,) = (c for c in changes(plan) if c["type"] == "aws_bedrockagentcore_gateway_target")
    server = target["change"]["after"]["target_configuration"][0]["mcp"][0]["mcp_server"]
    assert server == [{}]
    marks = target["change"]["after_unknown"]["target_configuration"][0]["mcp"][0]["mcp_server"]
    assert marks == [{name: True for name in converter.BLOCK_ATTRIBUTES["mcp_server"]}]
    facts = facts_of(plan, target["address"])
    assert facts["target_kind"] == "mcp_server"


# -- The environment map (amendment A4: the interface step 5 built) -------------------------

_RUNTIME = ("bedrock-agentcore-control", "GetAgentRuntime")


def _without_the_map() -> Any:
    """GetAgentRuntime's spec with the environment map left off the keep-list."""
    spec = ALLOWLIST[_RUNTIME]
    keep = tuple(entry for entry in spec.keep if entry.kind is not LeafKind.ENVIRONMENT)
    assert len(keep) == len(spec.keep) - 1
    return dataclasses.replace(spec, keep=keep)


def _view(data: dict[str, Any], withheld: tuple[str, ...] = ()) -> Any:
    view = converter._View.of(Page(data=data, withheld=withheld), ALLOWLIST[_RUNTIME].tree)
    assert view is not None
    return view


def test_the_runtime_keep_list_holds_the_map_as_an_environment_leaf() -> None:
    kinds = {entry.path: entry.kind for entry in ALLOWLIST[_RUNTIME].keep}
    assert kinds["environmentVariables"] is LeafKind.ENVIRONMENT


def test_a_kept_variable_is_known_text_and_a_withheld_one_is_unknown_at_its_name() -> None:
    found = environment_map(
        ALLOWLIST[_RUNTIME],
        _view(
            {"environmentVariables": {"MEMORY_ID": "billing_memory"}},
            ("environmentVariables.API_TOKEN",),
        ),
        "environmentVariables",
    )
    assert found == {"MEMORY_ID": "billing_memory", "API_TOKEN": UNKNOWN}


def test_a_map_of_withheld_values_only_keeps_every_name() -> None:
    found = environment_map(
        ALLOWLIST[_RUNTIME],
        _view({"environmentVariables": {}}, ("environmentVariables.A", "environmentVariables.B")),
        "environmentVariables",
    )
    assert found == {"A": UNKNOWN, "B": UNKNOWN}


def test_an_empty_map_is_known_and_empty() -> None:
    found = environment_map(
        ALLOWLIST[_RUNTIME], _view({"environmentVariables": {}}), "environmentVariables"
    )
    assert found == {}


def test_no_map_is_no_variable_a_withheld_map_and_no_keep_list_are_unknown() -> None:
    assert environment_map(ALLOWLIST[_RUNTIME], _view({}), "environmentVariables") is None
    assert environment_map(_without_the_map(), _view({}), "environmentVariables") is UNKNOWN
    assert (
        environment_map(
            ALLOWLIST[_RUNTIME], _view({}, ("environmentVariables",)), "environmentVariables"
        )
        is UNKNOWN
    )


@pytest.mark.parametrize(
    ("data", "withheld"),
    [
        ({"environmentVariables": {cases.CANARY: 1}}, ()),
        ({"environmentVariables": [cases.CANARY]}, ()),
        ({"environmentVariables": {"A": cases.CANARY}}, ("environmentVariables.A",)),
    ],
)
def test_a_map_that_is_not_a_kept_one_is_refused(
    data: dict[str, Any], withheld: tuple[str, ...]
) -> None:
    view = converter._View.of(
        Page.model_construct(data=data, withheld=withheld), ALLOWLIST[_RUNTIME].tree
    )
    assert view is not None
    with pytest.raises(ConvertError) as raised:
        environment_map(ALLOWLIST[_RUNTIME], view, "environmentVariables")
    assert cases.CANARY not in str(raised.value)


def test_a_function_s_variables_keep_their_names_and_withheld_values_are_unknown() -> None:
    plan = plan_of("lambda_target_modify")
    (function,) = (c for c in changes(plan) if c["type"] == "aws_lambda_function")
    assert function["change"]["after"]["environment"] == [{"variables": {}}]
    assert function["change"]["after_unknown"]["environment"] == [
        {"variables": {"DATABASE_PASSWORD": True}}
    ]


def test_the_converter_writes_the_map_as_the_collector_keeps_it() -> None:
    """End to end through the snapshot model and the converter, with the real keep-list."""
    snapshot = cases.build("shared_wildcard_role")
    calls = []
    for call in snapshot.calls:
        if call.operation == "GetAgentRuntime":
            assert isinstance(call.result, Ok)
            page = call.result.pages[0]
            name = str(page.data["agentRuntimeName"]).replace("_agent", "_memory")
            page = Page(
                data={**page.data, "environmentVariables": {"MEMORY_NAME": name}},
                # Each withheld path once: the loader refuses one listed twice
                withheld=tuple(dict.fromkeys((*page.withheld, "environmentVariables.API_TOKEN"))),
            )
            call = Call(
                service=call.service,
                operation=call.operation,
                parameters=call.parameters,
                result=Ok(outcome="ok", pages=(page,)),
            )
        calls.append(call)
    rebuilt = load_snapshot(dump_snapshot(snapshot.model_copy(update={"calls": tuple(calls)})))
    plan = convert(rebuilt).plan
    (billing,) = (
        c
        for c in changes(plan)
        if c["address"] == "aws_bedrockagentcore_agent_runtime.billing_agent"
    )
    assert billing["change"]["after"]["environment_variables"] == {"MEMORY_NAME": "billing_memory"}
    assert billing["change"]["after_unknown"]["environment_variables"] == {"API_TOKEN": True}
    assert facts_of(plan, billing["address"])["has_literal_secret_env"] == "unknown"


# -- The parser and hostile snapshots ------------------------------------------------------------


def test_a_snapshot_file_is_detected_and_says_what_was_collected() -> None:
    parsed = detect_and_parse(cases.path_of("deployed_stack"))
    assert parsed.format_type == FORMAT_TYPE
    assert parsed.metadata["agentcore_snapshot"] == {
        "region": cases.REGION,
        "partition": "aws",
        "collected_utc": "2026-11-24T12:00:00Z",
        "account_ids": "kept",
        "complete": True,
    }
    incomplete = detect_and_parse(cases.path_of("iam_denied"))
    assert incomplete.metadata["agentcore_snapshot"]["complete"] is False
    # On 1.0.0 the unit's resolution holds the gaps (the branch mirrored their sentences
    # in the metadata): each read that did not return is one of them
    assert incomplete.resolution is not None
    assert [gap for gap in incomplete.resolution.gaps if gap.not_collected is not None]


def _hostile(tmp_path: Path, text: str) -> ParseError:
    path = tmp_path / "hostile.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ParseError) as raised:
        detect_and_parse(path)
    return raised.value


def _fixture_json(case: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    return data


def test_a_snapshot_of_the_wrong_types_fails_cleanly(tmp_path: Path) -> None:
    data = _fixture_json("deployed_stack")
    data["calls"] = cases.CANARY
    error = _hostile(tmp_path, json.dumps(data))
    assert "does not validate" in str(error)
    assert cases.CANARY not in str(error)


def test_a_withheld_path_that_is_not_on_the_keep_list_fails_cleanly(tmp_path: Path) -> None:
    data = _fixture_json("deployed_stack")
    page = next(
        call["result"]["pages"][0]
        for call in data["calls"]
        if call["operation"] == "GetAgentRuntime"
    )
    page["withheld"] = [f"environmentVariables.{cases.CANARY}"]
    error = _hostile(tmp_path, json.dumps(data))
    assert "withheld path" in str(error)
    assert cases.CANARY not in str(error)


def test_a_call_outside_the_allowlist_fails_cleanly(tmp_path: Path) -> None:
    data = _fixture_json("deployed_stack")
    data["calls"].append(
        {
            "service": "secretsmanager",
            "operation": "GetSecretValue",
            "parameters": {"SecretId": cases.CANARY},
            "result": {"outcome": "ok", "pages": [{"data": {"SecretString": cases.CANARY}}]},
        }
    )
    error = _hostile(tmp_path, json.dumps(data))
    assert "not on the collector's allowlist" in str(error)
    assert cases.CANARY not in str(error)


def test_a_duplicate_key_is_refused_though_the_scan_loads_json_first(tmp_path: Path) -> None:
    text = cases.path_of("deployed_stack").read_text(encoding="utf-8")
    doubled = text.replace('"version": 1,', '"version": 1,\n "version": 1,', 1)
    assert doubled != text
    assert "duplicate key" in str(_hostile(tmp_path, doubled))


def test_a_deeply_nested_snapshot_fails_cleanly(tmp_path: Path) -> None:
    data = _fixture_json("deployed_stack")
    data["source"]["region"] = json.loads("[" * 70 + "]" * 70)
    assert "nested deeper" in str(_hostile(tmp_path, json.dumps(data)))


def test_a_huge_snapshot_fails_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = cases.path_of("deployed_stack").read_bytes()
    monkeypatch.setattr(snapshot_model, "MAX_SNAPSHOT_BYTES", len(raw) - 1)
    with pytest.raises(ParseError) as raised:
        AgentCoreSnapshotParser().parse(raw)
    assert "more than the limit of a snapshot" in str(raised.value)


def test_two_answers_of_one_call_are_refused(tmp_path: Path) -> None:
    data = _fixture_json("deployed_stack")
    again = next(call for call in data["calls"] if call["operation"] == "GetAgentRuntime")
    data["calls"].append(again)
    error = _hostile(tmp_path, json.dumps(data))
    assert "two records of bedrock-agentcore-control GetAgentRuntime" in str(error)


def test_the_parser_reads_only_text() -> None:
    with pytest.raises(ParseError):
        AgentCoreSnapshotParser().parse(_fixture_json("deployed_stack"))


# -- The command line ----------------------------------------------------------------------------


def _scan(path: Path) -> Any:
    return CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", "json"])


def test_scanning_the_iam_denied_case_ends_with_code_3_and_lists_each_role() -> None:
    result = _scan(cases.path_of("iam_denied"))
    assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output
    report = json.loads(result.stdout)
    listed = {
        (item["address"], item["reason"])
        for item in report["not_evaluable"]
        if item["reason"] == NOT_COLLECTED
    }
    assert listed == {
        ("aws_iam_role.agents_shared_runtime", NOT_COLLECTED),
        ("aws_iam_role.reports_interpreter", NOT_COLLECTED),
        ("(every role of the input)", NOT_COLLECTED),
    }


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_every_failure_case_ends_with_code_3(case: str) -> None:
    assert _scan(cases.path_of(case)).exit_code == EXIT_INCOMPLETE_SCAN


@pytest.mark.parametrize("case", MIRRORS)
def test_a_complete_snapshot_ends_with_code_1_on_its_findings(case: str) -> None:
    # Never 2: nothing was left uncollected; each mirror holds a finding the default gate counts
    assert _scan(cases.path_of(case)).exit_code == EXIT_FINDINGS


EVERY_ROLE = "(every role of the input)"


def _every_listing_denied() -> Snapshot:
    snapshot = cases.build("deployed_stack")
    calls = tuple(
        call.model_copy(update={"result": Denied(outcome="denied", code="AccessDenied")})
        for call in snapshot.calls
        if (call.service, call.operation) in ROOT_CALLS
    )
    return snapshot.model_copy(update={"calls": calls})


@pytest.mark.parametrize("output_format", ["json", "markdown", "sarif"])
def test_a_snapshot_in_which_every_read_was_denied_is_an_incomplete_scan(
    tmp_path: Path, output_format: str
) -> None:
    """It holds no resource because nothing was read, not because the account is empty:
    it is scanned, lists every read that did not return its answer, reports nothing, and
    ends as incomplete."""
    snapshot = _every_listing_denied()
    path = tmp_path / "denied.json"
    path.write_bytes(dump_snapshot(snapshot))
    gaps = convert(snapshot).gaps
    assert len(gaps) == len(ROOT_CALLS)
    result = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "--format", output_format])
    assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output
    assert "holds no resource" not in result.output
    # Not 1.0.0's "nothing to scan" either: what it holds was not read
    assert "nothing to scan" not in result.output
    assert "did not return their answers" not in result.output
    if output_format != "json":
        return
    report = json.loads(result.stdout)
    assert report["threats"] == [] and report["scanned_resources"] == 0
    assert "agent_blast_radius" not in report or report["agent_blast_radius"] == []
    listed = {(item["address"], item["reason"], item["detail"]) for item in report["not_evaluable"]}
    # A gap about every role has no subject, and the report names it so
    assert listed == {
        (gap.not_collected.subject or EVERY_ROLE, NOT_COLLECTED, gap.not_collected.detail)
        for gap in gaps
        if gap.not_collected is not None
    }
    assert EVERY_ROLE in {address for address, _reason, _detail in listed}


def test_a_complete_snapshot_of_an_empty_account_is_refused(tmp_path: Path) -> None:
    """Every read answered and none named a resource: nothing to scan, as for any other
    input that holds no resources (1.0.0's ``parse.zero_resources``, an input error)."""
    recorder = cases.Recorder()
    cases.record_iam(recorder, [])
    snapshot = cases.complete(recorder).snapshot()
    assert snapshot.complete and convert(snapshot).gaps == ()
    path = tmp_path / "empty.json"
    path.write_bytes(dump_snapshot(snapshot))
    result = _scan(path)
    assert result.exit_code == EXIT_INCOMPLETE_SCAN, result.output
    assert "nothing to scan" in result.output
    assert "[parse.zero_resources] empty.json: The AgentCore snapshot holds no resources" in (
        result.output
    )


# -- The links a plan binds only through configuration ------------------------------------------

ENGINE_ID = "tools_policy_engine-a1b2c3d4e5"
ENGINE_ARN = f"{cases.AGENTCORE}policy-engine/{ENGINE_ID}"


def _gateway_with_engine() -> Snapshot:
    recorder = cases.Recorder()
    cases.record_iam(recorder, [cases.Role("tools-gateway")])
    recorder.ok(
        AC,
        "ListPolicyEngines",
        {"policyEngines": [{"policyEngineId": ENGINE_ID, "policyEngineArn": ENGINE_ARN}]},
    )
    recorder.ok(
        AC,
        "GetPolicyEngine",
        {"policyEngineId": ENGINE_ID, "policyEngineArn": ENGINE_ARN, "name": cases.CANARY},
        policyEngineId=ENGINE_ID,
    )
    recorder.ok(
        AC,
        "ListPolicies",
        {
            "policies": [
                {
                    "policyId": "allow_everything-0a1b2c3d4e",
                    "policyEngineId": ENGINE_ID,
                    "policyArn": f"{ENGINE_ARN}/policy/allow_everything-0a1b2c3d4e",
                    "name": cases.CANARY,
                    "definition": {"cedar": {"statement": "permit(principal, action, resource);"}},
                }
            ]
        },
        policyEngineId=ENGINE_ID,
    )
    cases.record_gateway(recorder, "AWS_IAM", [])
    for index, call in enumerate(recorder.calls):
        if call.operation == "GetGateway":
            assert isinstance(call.result, Ok)
            page = call.result.pages[0]
            data = {
                **page.data,
                "policyEngineConfiguration": {"arn": ENGINE_ARN, "mode": "ENFORCE"},
            }
            recorder.calls[index] = call.model_copy(
                update={"result": Ok(outcome="ok", pages=(Page(data=data),))}
            )
    return cases.complete(recorder).snapshot()


def test_a_gateway_and_a_policy_name_their_policy_engine_through_the_references() -> None:
    plan = convert(_gateway_with_engine()).plan
    engine = "aws_bedrockagentcore_policy_engine.tools_policy_engine_a1b2c3d4e5"
    gateway = facts_of(plan, "aws_bedrockagentcore_gateway.tools_gateway")
    policy = facts_of(plan, "aws_bedrockagentcore_policy.allow_everything_0a1b2c3d4e")
    assert gateway["policy_engine"] == engine
    assert gateway["policy_engine_mode"] == "enforce"
    assert policy["policy_engine"] == engine
    assert policy["permits_everything"] is True
    # Without the references neither binds: the configuration is what links them
    plan.pop("configuration")
    assert (
        facts_of(plan, "aws_bedrockagentcore_gateway.tools_gateway")["policy_engine"] == "unknown"
    )


@pytest.mark.parametrize(
    ("checks", "issuer_only"),
    # The normalizer counts only text as an entry of a list, and the snapshot keeps only
    # that a list is set: a set list leaves the fact unknown, never true
    [
        ({"allowedAudience": ["ledger-agent"], "allowedClients": ["finance-portal"]}, "unknown"),
        ({"customClaims": [{"inboundTokenClaimName": "groups"}]}, False),
        ({}, True),
    ],
)
def test_a_jwt_authorizer_says_which_checks_are_set_and_never_their_values(
    checks: dict[str, Any], issuer_only: object
) -> None:
    authorizer = {
        "customJWTAuthorizer": {
            "discoveryUrl": f"https://login.example.com/{cases.CANARY}/.well-known/openid-configuration",
            **checks,
        }
    }
    recorder = cases.Recorder()
    cases.record_iam(recorder, [cases.Role("ops-agent-runtime")])
    cases.record_runtimes(recorder, [dataclasses.replace(cases.OPS, authorizer=authorizer)])
    plan = convert(cases.complete(recorder).snapshot()).plan
    assert cases.CANARY not in json.dumps(plan)
    assert "ledger-agent" not in json.dumps(plan)
    facts = facts_of(plan, "aws_bedrockagentcore_agent_runtime.ops_agent")
    assert facts["inbound_auth"] == "custom_jwt"
    assert facts["jwt_issuer_only"] == issuer_only


def test_a_listed_item_that_was_withheld_is_a_gap_of_the_list() -> None:
    snapshot = cases.build("shared_wildcard_role")
    calls = []
    for call in snapshot.calls:
        if call.operation == "ListMemories":
            assert isinstance(call.result, Ok)
            items = list(call.result.pages[0].data["memories"])  # type: ignore[arg-type]
            items[1] = None
            page = Page(data={"memories": items}, withheld=("memories[1]",))
            call = call.model_copy(update={"result": Ok(outcome="ok", pages=(page,))})
            Call.model_validate(call.model_dump())  # still a valid kept answer
        calls.append(call)
    converted = convert(snapshot.model_copy(update={"calls": tuple(calls)}))
    (gap,) = converted.gaps
    assert gap.not_collected is not None
    assert gap.not_collected.subject == "the memories of the Region (us-east-1)"
    assert "1 of the memories" in gap.sentence


def test_a_harness_is_written_with_its_role_network_and_image() -> None:
    harness_id = "research_harness-Hr4Ns5Ss6T"
    arn = f"{cases.AGENTCORE}harness/{harness_id}"
    recorder = cases.Recorder()
    cases.record_iam(recorder, [cases.Role("research-harness")])
    recorder.ok(
        AC,
        "ListHarnesses",
        {"harnesses": [{"harnessId": harness_id, "harnessName": "research_harness", "arn": arn}]},
    )
    recorder.ok(
        AC,
        "GetHarness",
        {
            "harness": {
                "harnessId": harness_id,
                "harnessName": "research_harness",
                "arn": arn,
                "executionRoleArn": cases.ROLES + "research-harness",
                "systemPrompt": [{"text": cases.CANARY}],
                # The model requires the tools and the runtime of the environment
                "tools": [],
                "environment": {
                    "agentCoreRuntimeEnvironment": {
                        "agentRuntimeArn": f"{cases.AGENTCORE}runtime/research_env-Ab12Cd34Ef",
                        "networkConfiguration": {"networkMode": "PUBLIC"},
                    }
                },
                "environmentArtifact": {
                    "containerConfiguration": {
                        "containerUri": f"{cases.ECR_HOST}/agents/research:1"
                    }
                },
                "environmentVariables": {"TOKEN": cases.CANARY},
            }
        },
        harnessId=harness_id,
    )
    snapshot = cases.complete(recorder).snapshot()
    assert cases.CANARY.encode() not in dump_snapshot(snapshot)
    converted = convert(snapshot)
    assert converted.gaps == ()
    address = "aws_bedrockagentcore_harness.research_harness"
    (harness,) = (c for c in changes(converted.plan) if c["address"] == address)
    # The name of the variable is kept and its value, which names no resource, is withheld
    assert harness["change"]["after"]["environment_variables"] == {}
    assert harness["change"]["after_unknown"]["environment_variables"] == {"TOKEN": True}
    image = harness["change"]["after"]["environment_artifact"][0]["container_configuration"][0]
    assert image == {"container_uri": f"{cases.ECR_HOST}/agents/research:1"}
    facts = facts_of(converted.plan, address)
    assert facts["network_mode"] == "public"
    assert facts["inbound_auth"] == "aws_iam"
    assert facts["execution_role"] == "unknown"  # bound by ARN text, as step 1 found
    assert facts["has_literal_secret_env"] == "unknown"


def test_a_target_naming_an_arn_the_collector_does_not_read_is_a_gap_not_a_crash() -> None:
    snapshot = cases.build("lambda_target_modify")
    six_parts = f"arn:aws:lambda:{cases.REGION}:{cases.ACCOUNT}:layer"
    calls = []
    for call in snapshot.calls:
        if call.operation == "GetGatewayTarget":
            assert isinstance(call.result, Ok)
            page = call.result.pages[0]
            data = json.loads(json.dumps(page.data))
            data["targetConfiguration"]["mcp"]["lambda"]["lambdaArn"] = six_parts
            call = call.model_copy(update={"result": Ok(outcome="ok", pages=(Page(data=data),))})
            Call.model_validate(call.model_dump())  # a valid kept answer
        calls.append(call)
    raw = dump_snapshot(snapshot.model_copy(update={"calls": tuple(calls)}))
    parsed = AgentCoreSnapshotParser().parse(raw)
    subjects = {gap.not_collected.subject for gap in parsed.resolution.gaps if gap.not_collected}
    assert "aws_bedrockagentcore_gateway_target.tools_gateway__ORDLK12345" in subjects
    assert not [r for r in parsed.resources if r.resource_type == "aws_lambda_function"]


def test_a_mistake_of_the_converter_says_only_its_type(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(snapshot: Snapshot) -> Any:
        raise IndexError(cases.CANARY)

    monkeypatch.setattr("threatcode.parsers.agentcore_snapshot.convert", broken)
    with pytest.raises(ParseError) as raised:
        AgentCoreSnapshotParser().parse(cases.path_of("deployed_stack").read_bytes())
    assert "IndexError" in str(raised.value)
    assert cases.CANARY not in str(raised.value)


def _nested_names(value: Any, prefix: str, into: set[str]) -> None:
    """Every dotted path of nested attributes of a plan value, lists passed through."""
    if isinstance(value, list):
        for item in value:
            _nested_names(item, prefix, into)
    elif isinstance(value, dict):
        for name, item in value.items():
            path = f"{prefix}.{name}" if prefix else name
            into.add(path)
            _nested_names(item, path, into)


# Nested attributes the converter writes that no fixture plan prints and no derivation
# reads: from the provider's documentation only, unverified until a plan shows them
UNVERIFIED_NESTED: Mapping[str, frozenset[str]] = {
    "aws_bedrockagentcore_agent_runtime": frozenset({"protocol_configuration.server_protocol"}),
    "aws_bedrockagentcore_code_interpreter": frozenset({"network_configuration.vpc_config"}),
    "aws_bedrockagentcore_browser": frozenset({"network_configuration.vpc_config"}),
    "aws_bedrockagentcore_gateway_target": frozenset(
        {"target_configuration.http.agentcore_runtime.qualifier"}
    ),
    # The provider's ``environment { variables = {...} }`` block of a function
    "aws_lambda_function": frozenset({"environment.variables"}),
}


def test_every_nested_attribute_the_converter_writes_is_printed_read_or_listed() -> None:
    printed: dict[str, set[str]] = {}
    for path in FIXTURE_PLANS.rglob("plan*.json"):
        if "agentcore_snapshot" in path.parts:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        for change in data.get("resource_changes", []) if isinstance(data, dict) else []:
            for key in ("after", "after_unknown"):
                _nested_names(
                    change.get("change", {}).get(key),
                    "",
                    printed.setdefault(change.get("type", ""), set()),
                )
    read: dict[str, set[str]] = {}
    for _, _, reading in tc_facts.terraform_readings():
        parts = reading.path.replace(".*", "").split(".")
        read.setdefault(reading.type_name, set()).update(
            ".".join(parts[: index + 1]) for index in range(len(parts))
        )
    # What the access analysis reads of an entry's configuration, at its exact paths
    for kind, by_dialect in access_adapters.ENTRY_CONFIGURATION.items():
        where = by_dialect.get(tc_facts.Dialect.TERRAFORM)
        if where is None:
            continue
        type_name = model.resource_type(model.Kind(kind)).terraform
        for path in (where.environment, where.container_uri):
            parts = [part for part in path if not part.isdigit()]
            read.setdefault(type_name, set()).update(
                ".".join(parts[: index + 1]) for index in range(len(parts))
            )
    written: dict[str, set[str]] = {}
    for case in cases.CASES:
        for change in changes(plan_of(case)):
            for key in ("after", "after_unknown"):
                _nested_names(change["change"][key], "", written.setdefault(change["type"], set()))
    for kind, paths in sorted(written.items()):
        # The keys of an environment map are the names of variables, not attributes
        nested = {
            path
            for path in paths
            if "." in path
            and path.split(".")[0] != "environment_variables"
            and not path.startswith("environment.variables.")
        }
        unchecked = nested - printed.get(kind, set()) - read.get(kind, set())
        assert unchecked <= UNVERIFIED_NESTED.get(kind, frozenset()), (kind, sorted(unchecked))


# -- A snapshot larger than one scan takes (review U-6) ---------------------------------------

SECRETS = 12_000


def many_secrets(tmp_path: Path) -> tuple[Path, str]:
    """``deployed_stack`` with 12,000 secrets, the last of which a role's policy names."""
    snapshot = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    calls = [call for call in snapshot["calls"] if call["service"] != "secretsmanager"]
    arn = f"arn:aws:secretsmanager:{cases.REGION}:{cases.ACCOUNT}:secret:s{{:05d}}-AbCdEf"
    pages = [
        {
            "data": {
                "SecretList": [
                    {"ARN": arn.format(index), "Name": f"s{index:05d}"}
                    for index in range(start, min(SECRETS, start + 100))
                ]
            },
            "withheld": [],
        }
        for start in range(0, SECRETS, 100)
    ]
    policies = [
        {
            "service": "secretsmanager",
            "operation": "GetResourcePolicy",
            "parameters": {"SecretId": arn.format(index)},
            "result": {"outcome": "ok", "pages": [{"data": {"ARN": arn.format(index)}}]},
        }
        for index in range(SECRETS)
    ]
    named = arn.format(SECRETS - 1)
    for call in calls:
        if call["operation"] == "GetAccountAuthorizationDetails":
            role = call["result"]["pages"][0]["data"]["RoleDetailList"][0]
            role["RolePolicyList"][0]["PolicyDocument"]["Statement"].append(
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": named}
            )
    listing = {
        "service": "secretsmanager",
        "operation": "ListSecrets",
        "parameters": {},
        "result": {"outcome": "ok", "pages": pages},
    }
    snapshot["calls"] = [*calls, listing, *policies]
    path = tmp_path / "many.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    return path, named


def test_a_snapshot_larger_than_a_scan_keeps_agents_roles_and_named_resources_first(
    tmp_path: Path,
) -> None:
    path, named = many_secrets(tmp_path)
    parsed = detect_and_parse(path)
    graph = InfraGraph.from_parsed(parsed)
    assert len(graph.nodes) == converter.NODE_BUDGET < MAX_NODES
    full = convert(load_snapshot(cases.path_of("deployed_stack").read_bytes()))
    for change in full.plan["resource_changes"]:  # type: ignore[union-attr]
        if not change["type"].startswith("aws_secretsmanager"):
            assert change["address"] in graph.nodes, change["address"]
    arns = {node.properties.get("arn") for node in graph.nodes.values()}
    assert named in arns
    (gap,) = [
        g for g in parsed.resolution.gaps if "more resources than one scan takes" in g.sentence
    ]
    assert gap.not_collected is not None
    assert gap.not_collected.subject == (
        f"the aws_secretsmanager_secret resources of the snapshot ({cases.REGION})"
    )
    kept = sum(1 for node in graph.nodes.values() if node.resource_type.endswith("_secret"))
    assert f"its {SECRETS} aws_secretsmanager_secret resources ({SECRETS - kept} left out)" in (
        gap.sentence
    )


def test_a_scan_of_a_snapshot_larger_than_a_scan_is_incomplete_not_an_error(
    tmp_path: Path,
) -> None:
    path, _ = many_secrets(tmp_path)
    done = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-o", str(tmp_path / "r")])
    assert done.exit_code == EXIT_INCOMPLETE_SCAN, done.output
    assert "node limit" not in done.output


@pytest.mark.parametrize("budget", [4, 9, 13])
def test_under_a_budget_the_agents_and_their_roles_come_first_in_a_stable_order(
    monkeypatch: pytest.MonkeyPatch, budget: int
) -> None:
    snapshot = cases.build("resource_policy_deny")
    full = convert(snapshot)
    total = len(full.plan["resource_changes"])  # type: ignore[arg-type]
    assert budget < total
    monkeypatch.setattr(converter, "NODE_BUDGET", budget)
    first, second = convert(snapshot), convert(snapshot)
    assert first == second
    changes = first.plan["resource_changes"]
    assert isinstance(changes, list) and len(changes) <= budget
    kept = {change["address"] for change in changes}
    agents = {
        change["address"]
        for change in full.plan["resource_changes"]  # type: ignore[union-attr]
        if change["type"].startswith("aws_bedrockagentcore_")
    }
    assert agents <= kept or len(kept) == budget
    left = [g for g in first.gaps if "more resources than one scan takes" in g.sentence]
    counted = sum(
        int(re.search(r"\(([0-9]+) left out\)", gap.sentence).group(1))  # type: ignore[union-attr]
        for gap in left
    )
    assert counted == total - len(changes)
    assert all(_about(gap) in kept or not _about(gap).startswith("aws_") for gap in first.gaps)
    assert {value.address for value in first.not_collected} <= kept


def _about(gap: Any) -> str:
    return gap.not_collected.subject if gap.not_collected is not None else ""


# -- A withheld ARN is not rebuilt ---------------------------------------------------------------

_GATEWAY_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/tools-gateway-0a1b2c3d4e"
_RUNTIME_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/billing_agent-Qw12Er34Ty"


def _arn_withheld(case: str, operation: str, path: str, arn: str) -> dict[str, Any]:
    """The fixture of ``case`` as the collector writes it when the ARN at ``path`` of the
    operation's answer is withheld: the value gone and its path listed, and the resource
    policy read keyed by it a read not made."""
    data: dict[str, Any] = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    for call in data["calls"]:
        if call["operation"] == operation and call["result"]["outcome"] == "ok":
            page = call["result"]["pages"][0]
            *heads, last = re.findall(r"[^.\[\]]+|\[[0-9]+\]", path)
            current: Any = page["data"]
            for part in heads:
                current = current[int(part[1:-1])] if part.startswith("[") else current[part]
            assert current.pop(last) == arn
            page["withheld"] = sorted({*page["withheld"], path})
        elif call["operation"] == "GetResourcePolicy" and call["parameters"] == {
            "resourceArn": arn
        }:
            call["parameters"] = {}
            call["result"] = {"outcome": "not_made", "reason": "value_withheld"}
    return data


@pytest.mark.parametrize(
    ("case", "operation", "path", "arn", "kind", "attribute"),
    [
        (
            "anonymous_gateway",
            "GetGateway",
            "gatewayArn",
            _GATEWAY_ARN,
            "aws_bedrockagentcore_gateway",
            "gateway_arn",
        ),
        (
            "shared_wildcard_role",
            "ListAgentRuntimes",
            "agentRuntimes[0].agentRuntimeArn",
            _RUNTIME_ARN,
            "aws_bedrockagentcore_agent_runtime",
            "agent_runtime_arn",
        ),
    ],
    ids=["gateway", "runtime"],
)
def test_a_withheld_arn_is_unknown_and_no_policy_of_unknown_existence_is_written(
    case: str, operation: str, path: str, arn: str, kind: str, attribute: str, tmp_path: Path
) -> None:
    """The converter could build an ARN like it from the id; it does not, and of the
    resource policy that would have been read by it writes no node, not even an unknown
    one: whether there is one is not known, and the read not made is a gap."""
    data = _arn_withheld(case, operation, path, arn)
    converted = convert(snapshot_model.load_snapshot(json.dumps(data).encode()))
    found = [change for change in changes(converted.plan) if change["type"] == kind]
    assert found
    withheld = [
        change for change in found if change["change"]["after_unknown"].get(attribute) is True
    ]
    assert len(withheld) == 1, [change["address"] for change in found]
    assert attribute not in withheld[0]["change"]["after"]
    # The ARN may stand elsewhere (an endpoint's answer, a policy), never as a stand-in here
    assert arn not in json.dumps(withheld[0]["change"]["after"])
    assert not [
        change
        for change in changes(converted.plan)
        if change["type"] == "aws_bedrockagentcore_resource_policy"
    ]
    assert any("GetResourcePolicy was not called" in gap.sentence for gap in converted.gaps)
    # The scan is incomplete, and no trust boundary is claimed from a policy nobody read
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(json.dumps(data), encoding="utf-8")
    report = HybridEngine().analyze(InfraGraph.from_parsed(detect_and_parse(snapshot)), "s")
    assert report.incomplete
    assert not [threat for threat in report.threats if "resource_policy" in threat.resource_address]

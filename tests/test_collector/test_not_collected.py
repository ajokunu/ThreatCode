"""What the collector did not collect stays unknown, says so, and is never read as absent.

Review COLLECTOR-FIX-2:

- X-1: a resource policy that a read did not return (denied, withheld) is a policy that
  may deny: the path through it is conditional and names it; a policy AWS answers is
  not there (``absent``) is a position shown empty, and no policy;
- X-2: every value the converter writes as unknown because a read did not return it,
  or because redaction withheld it, has the reason ``UnknownReason.NOT_COLLECTED``,
  never the wording of a plan; the test that makes every call of every case fail in
  turn holds that for each unknown the failure adds;
- X-3: a role whose policies were not collected is named by its address, with what was
  not collected, and its parts are filed as not collected;
- X-4: a runtime that no endpoint names leaves the collection and the scan alike.

Each scan goes through the parser a user's scan takes and the whole engine.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_withheld import withheld_case
from threatcode.agentcore.collector.convert import Converted, convert
from threatcode.agentcore.collector.snapshot import dump_snapshot, load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.json_out import format_json
from threatcode.formatters.markdown import format_markdown
from threatcode.formatters.sarif import format_sarif
from threatcode.ir.graph import InfraGraph
from threatcode.ir.values import (
    ListValue,
    MapValue,
    PathPart,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.models.report import ThreatReport
from threatcode.models.threat import AssumptionKind, AttackPath, ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser, mark_not_collected
from threatcode.parsers.terraform_plan import TerraformPlanParser

Json = dict[str, Any]
PLAN_WORDING = "known only after apply"
REPORTER = "aws_bedrockagentcore_agent_runtime.reporter_agent"
PAYROLL = "aws_secretsmanager_secret.finance_payroll_credentials"
REPORTS = "aws_s3_bucket.agentcore_fixture_reports"
PAYROLL_ARN = cases.secret_arn("finance/payroll-credentials", "Pa9Rl1")


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def fixture(case: str) -> Json:
    loaded: Json = json.loads(cases.path_of(case).read_bytes())
    return loaded


def scan(engine: HybridEngine, snapshot: Json, tmp_path: Path) -> ThreatReport:
    path = tmp_path / "snapshot.json"
    path.write_bytes(dump_snapshot(load_snapshot(json.dumps(snapshot).encode())))
    return engine.analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file=str(path))


def path_to(report: ThreatReport, entry: str, target: str) -> AttackPath:
    (found,) = [
        threat.path
        for threat in report.threats
        if threat.path is not None and (threat.path.entry, threat.path.target) == (entry, target)
    ]
    return found


def rests_on(path: AttackPath) -> set[tuple[AssumptionKind, str]]:
    return {(entry.kind, entry.subject) for hop in path.hops for entry in hop.assumptions}


def the_call(snapshot: Json, operation: str, **parameters: Any) -> Json:
    (call,) = [
        call
        for call in snapshot["calls"]
        if call["operation"] == operation and call["parameters"] == parameters
    ]
    found: Json = call
    return found


def denied(call: Json) -> None:
    call["result"] = {"outcome": "denied", "code": "AccessDeniedException"}


def withheld(call: Json, name: str) -> None:
    (page,) = call["result"]["pages"]
    del page["data"][name]
    page["withheld"] = [*page["withheld"], name]


# -- X-1: a policy that was not collected may deny ---------------------------------------------


class TestAPolicyThatWasNotCollected:
    def test_a_policy_aws_says_is_not_there_is_no_policy(
        self, engine: HybridEngine, tmp_path: Path
    ) -> None:
        """GetBucketPolicy answered NoSuchBucketPolicy: a position the input shows empty."""
        path = path_to(scan(engine, fixture("resource_policy_deny"), tmp_path), REPORTER, REPORTS)

        assert path.certainty is ReachCertainty.DEFINITE
        assert not rests_on(path)

    def test_a_bucket_policy_whose_read_was_denied_may_deny(
        self, engine: HybridEngine, tmp_path: Path
    ) -> None:
        snapshot = fixture("resource_policy_deny")
        denied(the_call(snapshot, "GetBucketPolicy", Bucket="agentcore-fixture-reports"))

        path = path_to(scan(engine, snapshot, tmp_path), REPORTER, REPORTS)

        assert path.certainty is ReachCertainty.CONDITIONAL
        assert (AssumptionKind.LIMITED_BY, f"{REPORTS}#policy") in rests_on(path)

    @pytest.mark.parametrize("how", ["denied", "withheld"])
    def test_a_secret_policy_that_was_not_collected_may_deny(
        self, engine: HybridEngine, tmp_path: Path, how: str
    ) -> None:
        snapshot = fixture("resource_policy_deny")
        before = path_to(scan(engine, snapshot, tmp_path), REPORTER, PAYROLL)
        call = the_call(snapshot, "GetResourcePolicy", SecretId=PAYROLL_ARN)
        if how == "denied":
            denied(call)
        else:
            withheld(call, "ResourcePolicy")

        path = path_to(scan(engine, snapshot, tmp_path), REPORTER, PAYROLL)

        assert before.certainty is ReachCertainty.DEFINITE  # the Deny is for another role
        assert path.certainty is ReachCertainty.CONDITIONAL
        assert (AssumptionKind.LIMITED_BY, f"{PAYROLL}#policy") in rests_on(path)


# -- X-2: every unknown a failed read adds says it was not collected ---------------------------

Position = tuple[str, tuple[PathPart, ...], int]


def unknown_parts(value: Value | None, at: tuple[PathPart, ...] = ()) -> Iterator[Any]:
    if isinstance(value, Scalar):
        for index, part in enumerate(value.segments):
            if isinstance(part, Unknown):
                yield (at, index), part
    elif isinstance(value, ListValue):
        for index, item in enumerate(value.items):
            yield from unknown_parts(item, (*at, index))
        yield from unknown_parts(value.rest, (*at, "*"))
    elif isinstance(value, MapValue):
        for key, item in value.entries:
            yield from unknown_parts(item, (*at, key))
        yield from unknown_parts(value.rest, (*at, "*"))


def unknowns_of(raw: bytes) -> dict[Position, Unknown]:
    parsed = AgentCoreSnapshotParser().parse(raw)
    return {
        (resource.address, *where): part
        for resource in parsed.resources
        for where, part in unknown_parts(resource.resolved)
    }


def failures(snapshot: Json) -> Iterator[tuple[str, Json]]:
    """The snapshot with one call made to fail, for each call and each way, in turn."""
    for index, call in enumerate(snapshot["calls"]):
        if call["operation"] == "GetCallerIdentity" or call["result"]["outcome"] not in (
            "ok",
            "truncated",
        ):
            continue
        for result in (
            {"outcome": "denied", "code": "AccessDenied"},
            {"outcome": "not_made", "reason": "follow_up_refused"},
        ):
            failed = json.loads(json.dumps(snapshot))
            failed["calls"][index]["result"] = result
            yield f"{call['operation']} {call['parameters']} {result['outcome']}", failed


def holds_its_gap(converted: Converted) -> bool:
    return all(
        any(value.because in gap.sentence for gap in converted.gaps)
        for value in converted.not_collected
    )


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_every_unknown_a_failed_read_adds_says_it_was_not_collected(case: str) -> None:
    snapshot = fixture(case)
    base = unknowns_of(json.dumps(snapshot).encode())
    tried = 0
    for what, failed in failures(snapshot):
        raw = json.dumps(failed).encode()
        converted = convert(load_snapshot(raw))
        plan = TerraformPlanParser().parse(converted.plan)
        assert mark_not_collected(plan, converted.not_collected) == (), what
        assert holds_its_gap(converted), what
        for position, part in unknowns_of(raw).items():
            before = base.get(position)
            if before is not None and before.reason is part.reason:
                continue
            assert part.reason is UnknownReason.NOT_COLLECTED, (what, position, part)
            assert PLAN_WORDING not in part.explanation
        tried += 1
    assert tried


@pytest.mark.parametrize("case", ["iam_denied", "runtime_denied", "targets_throttled"])
def test_a_scan_of_what_was_not_collected_never_says_it_is_known_after_apply(
    engine: HybridEngine, tmp_path: Path, case: str
) -> None:
    report = scan(engine, fixture(case), tmp_path)
    for text in (format_json(report), format_markdown(report), format_sarif(report)):
        assert PLAN_WORDING not in text
        assert "<unknown:" not in text


def test_the_reason_explains_itself() -> None:
    assert "not collected" in UnknownReason.NOT_COLLECTED.explanation
    part = Unknown(UnknownReason.NOT_COLLECTED, "the policy of the bucket, which was not ...")
    assert part.explanation.endswith("(the policy of the bucket, which was not ...)")


# -- X-3: a role whose policies were not collected ---------------------------------------------

STUBS = ("aws_iam_role.agents_shared_runtime", "aws_iam_role.reports_interpreter")


def entries_of(report: ThreatReport, role: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for entry in report.not_evaluable:
        if entry.address == role:
            found.setdefault(entry.reason.value, set()).update(entry.detail.split("; "))
    return found


@pytest.mark.parametrize("role", STUBS)
def test_a_role_whose_policies_were_not_collected_is_named_with_what_was_not(
    engine: HybridEngine, tmp_path: Path, role: str
) -> None:
    report = scan(engine, fixture("iam_denied"), tmp_path)
    entries = entries_of(report, role)
    because = "iam:GetAccountAuthorizationDetails was denied (AccessDenied)"

    details = entries["not_collected"]
    for part in ("assume_role_policy", "inline_policy", "managed_policy_arns"):
        assert any(detail.startswith(f"{role}#{part}: ") for detail in details), part
    boundary = (
        f"{role}#permissions_boundary: what IAM holds about the role, which was not "
        f"collected: {because}"
    )
    assert boundary in details
    for reason in ("boundary_opaque", "managed_policy_unknown", "policy_opaque"):
        assert reason not in entries


@pytest.mark.parametrize(
    ("path", "attribute"),
    [
        ("RoleDetailList[].AttachedManagedPolicies[].PolicyArn", "managed_policy_arns"),
        ("RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn", "permissions_boundary"),
        ("RoleDetailList[].RolePolicyList[].PolicyDocument", "inline_policy"),
        ("RoleDetailList[].AssumeRolePolicyDocument", "assume_role_policy"),
    ],
)
def test_a_part_of_a_role_that_was_withheld_is_filed_as_not_collected(
    engine: HybridEngine, tmp_path: Path, path: str, attribute: str
) -> None:
    snapshot, _ = withheld_case("iam", "GetAccountAuthorizationDetails", path)
    report = scan(engine, snapshot, tmp_path)
    for text in (format_json(report), format_markdown(report)):
        assert "<unknown:" not in text and PLAN_WORDING not in text
    named = [
        (entry.address, entry.reason.value)
        for entry in report.not_evaluable
        if any(f"#{attribute}" in part for part in entry.detail.split("; "))
    ]
    assert named and all(reason == "not_collected" for _, reason in named), named


@pytest.mark.xfail(
    strict=True,
    reason="the access analysis files the trust policy of a role it may gain under the reason "
    "``iam.assembly.why_opaque`` gives, which sees only the RolePolicy: it needs a "
    "``not_collected`` field on ``iam.roles.RolePolicy`` that ``read_policy`` sets",
)
def test_a_role_whose_policies_were_not_collected_has_no_second_reason(
    engine: HybridEngine, tmp_path: Path
) -> None:
    report = scan(engine, fixture("iam_denied"), tmp_path)
    for role in STUBS:
        assert set(entries_of(report, role)) == {"not_collected"}, role


# -- X-4: a runtime that no endpoint names -----------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason="the collector (aws.py) must record GetAgentRuntime as not made for a runtime no "
    "endpoint names, with a not-made reason of its own (snapshot.py), so that the collection "
    "ends as incomplete in the words of the scan",
)
def test_a_runtime_no_endpoint_names_leaves_the_collection_and_the_scan_alike() -> None:
    snapshot = fixture("deployed_stack")
    for call in snapshot["calls"]:
        if call["operation"] == "ListAgentRuntimeEndpoints":
            call["result"]["pages"][0]["data"]["runtimeEndpoints"] = []
    snapshot["calls"] = [
        call
        for call in snapshot["calls"]
        if call["operation"] != "GetAgentRuntime"
        and not (
            call["operation"] == "GetResourcePolicy"
            and "runtime-endpoint" in str(call["parameters"])
        )
    ]
    loaded = load_snapshot(json.dumps(snapshot).encode())
    converted = convert(loaded)

    assert [gap for gap in converted.gaps if "no endpoint" in gap.sentence]
    assert loaded.complete is not bool(converted.gaps)

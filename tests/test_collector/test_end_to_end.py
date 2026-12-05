"""From the answers of AWS to findings, the whole way, without AWS.

Each case of ``snapshot_cases`` holds, beside the snapshot it builds, the raw answer
AWS would give to each of its calls (``Recorder.raw_answers``). Here those answers are
handed to botocore's Stubber, which validates each against the service model, and the
real collector (``aws.take_snapshot``) collects them: its guard, its clients, its
paging, its redaction, its writing. The file it writes is then loaded, converted and
scanned like any snapshot, and held to the hand-built fixture of the same case: the
same calls with the same parameters and kept pages, and the same findings.

The Stubber is given each answer when the collector makes the call, matched by the
operation and the exact parameters the case recorded, which are the parameters the
converter looks the answer up by. So a parameter the collector sends that differs from
what the converter expects is a call with no answer: Stubber raises, the collector
records a failed call, and the test fails. Every answer of the case must be asked for,
and the collected calls must equal the case's: a call the collector makes and the case
does not hold fails the same way.

The order of the calls is the collector's own and is not compared: the converter finds
each answer by its operation and parameters. No test here makes a network connection
or reads a real profile (the fixtures of ``test_aws``).
"""

from __future__ import annotations

import datetime
import importlib
import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.botocore_support import require_botocore
from tests.test_collector.test_aws import (  # noqa: F401 - fixtures, used by name
    PROFILE,
    STUB_ERRORS,
    Transport,
    home,
    no_network,
    quiet_loggers_reset,
)
from tests.test_collector.test_convert import NAMES, scan_bytes, scan_case
from tests.test_collector.test_plan_binding import outcome
from threatcode.agentcore.collector import aws
from threatcode.agentcore.collector.allowlist import ALLOWLIST, PageSize
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import Snapshot, load_snapshot
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine

NOW = datetime.datetime(2026, 11, 24, 12, 0, 0, tzinfo=datetime.timezone.utc)
MIRRORS = tuple(NAMES)
FAILURES = ("iam_denied", "runtime_denied")
"""The failure cases whose errors Stubber can give: a denied read is not retried."""
EXTRAS = (
    "harness_engine_browser",
    "buckets_not_read",
    "runtime_without_endpoint",
    "customer_managed_policy",
)
CASES = (*MIRRORS, *EXTRAS, *FAILURES)


pytestmark = pytest.mark.usefixtures("home")


@pytest.fixture
def out(tmp_path: Path) -> Path:
    path = tmp_path / "out"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def _api(parameters: Any, service: str = "", operation: str = "") -> dict[str, Any]:
    """The parameters of a recorded call as botocore sends them: with the page size the
    collector sends on every request of an operation (``PageSize.always``), which the
    record holds no more than its paging token."""
    sent: dict[str, Any] = {
        name: list(value) if isinstance(value, tuple) else value
        for name, value in dict(parameters).items()
    }
    spec = ALLOWLIST.get((service, operation))
    for name, rule in (spec.parameters if spec is not None else {}).items():
        if isinstance(rule, PageSize) and rule.always:
            sent[name] = rule.maximum
    return sent


def wire(shape: Any, value: Any) -> Any:
    """An answer as botocore parses it off the wire, before its own handlers run.

    The cases write each policy document of an IAM answer as a decoded JSON object, as
    boto3 hands it to the caller: botocore's ``json_decode_policies`` decodes the text
    the model types as a string. Stubber validates the parsed answer against the model,
    so a structure where the model has a string is given as its JSON text, which the
    handler then decodes again on its way to the collector.
    """
    kind = getattr(shape, "type_name", None)
    if kind == "string" and isinstance(value, dict):
        return json.dumps(value)
    if kind == "structure" and isinstance(value, dict):
        return {
            name: wire(shape.members[name], item) if name in shape.members else item
            for name, item in value.items()
        }
    if kind == "list" and isinstance(value, list):
        return [wire(shape.member, item) for item in value]
    if kind == "map" and isinstance(value, dict):
        return {name: wire(shape.value, item) for name, item in value.items()}
    return value


@dataclass
class Answers:
    """The raw answers of a case, handed to each client's Stubber as the calls come."""

    waiting: list[cases.RawAnswer]
    asked: list[tuple[str, str, dict[str, Any]]] = field(default_factory=list)
    transports: list[Transport] = field(default_factory=list)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        original = aws._new_client
        botocore = require_botocore()
        stub = importlib.import_module("botocore.stub")

        def stubbed(session: Any, service: str, region: str, extra: Any, scope_of: Any) -> Any:
            client = original(session, service, region, extra, scope_of)
            transport = Transport()
            client._endpoint.http_session = transport
            self.transports.append(transport)
            stubber = stub.Stubber(client)

            def answer(model: Any, params: dict[str, Any], **_: Any) -> None:
                self.asked.append((service, model.name, dict(params)))
                same = [
                    raw
                    for raw in self.waiting
                    if (raw.service, raw.operation, raw.region) == (service, model.name, region)
                ]
                exact = [raw for raw in same if _api(raw.parameters, service, model.name) == params]
                # An answer of the operation with other parameters makes Stubber raise
                # its own error; none at all makes it raise that it has no answer
                chosen = (exact or same)[:1]
                for raw in chosen:
                    self.waiting.remove(raw)
                    method = botocore.xform_name(model.name)
                    expected = _api(raw.parameters, service, model.name)
                    if raw.error:
                        stubber.add_client_error(
                            method, service_error_code=raw.error, expected_params=expected
                        )
                    else:
                        (page,) = raw.pages
                        shape = model.output_shape
                        stubber.add_response(method, wire(shape, page), expected)

            # Before the Stubber's own check of the parameters, which then sees the answer
            client.meta.events.register_first("before-parameter-build.*.*", answer)
            stubber.activate()
            return client

        monkeypatch.setattr(aws, "_new_client", stubbed)


def collect(
    monkeypatch: pytest.MonkeyPatch, out: Path, case: str, *, keep_account_ids: bool = True
) -> tuple[bytes, list[str], Answers]:
    recorder = cases.CASES[case]()
    raw = recorder.raw_answers()
    assert not any(answer.truncated for answer in raw), case
    answers = Answers([answer for answer in raw if not answer.not_made])
    answers.install(monkeypatch)
    said: list[str] = []
    result = aws.take_snapshot(
        profile=PROFILE,
        region=cases.REGION,
        output=out / f"{case}.json",
        allow_inside_git=False,
        keep_account_ids=keep_account_ids,
        say=said.append,
        now=NOW,
    )
    written = result.path.read_bytes()
    failed = [
        (call["operation"], call["parameters"], call["result"]["code"])
        for call in json.loads(written)["calls"]
        if call["result"].get("code") in (*STUB_ERRORS, "ParamValidationError")
    ]
    assert not failed, failed
    assert result.complete is load_snapshot(cases.path_of(case).read_bytes()).complete
    assert answers.waiting == [], f"never asked for: {answers.waiting}"
    assert all(not transport.sent for transport in answers.transports)
    return written, said, answers


def calls_of(snapshot: Snapshot) -> list[str]:
    return sorted(
        json.dumps(call.model_dump(mode="json"), sort_keys=True) for call in snapshot.calls
    )


@pytest.mark.parametrize("case", CASES)
def test_the_collector_writes_what_the_case_s_fixture_holds(
    monkeypatch: pytest.MonkeyPatch, out: Path, case: str
) -> None:
    written, said, _ = collect(monkeypatch, out, case)
    collected = load_snapshot(written)
    built = load_snapshot(cases.path_of(case).read_bytes())
    assert collected.source.region == built.source.region
    assert collected.source.account == built.source.account
    assert calls_of(collected) == calls_of(built)
    assert collected.complete is built.complete
    assert cases.CANARY.encode() not in written
    assert not [line for line in said if cases.CANARY in line]


@pytest.mark.parametrize("case", CASES)
def test_the_collected_snapshot_reports_what_the_fixture_reports(
    monkeypatch: pytest.MonkeyPatch,
    out: Path,
    engine: HybridEngine,
    tmp_path: Path,
    case: str,
) -> None:
    written, _, _ = collect(monkeypatch, out, case)
    names = NAMES.get(case)
    got = scan_bytes(engine, written, tmp_path, case)
    expected = scan_case(engine, case)
    assert outcome(got, names) == outcome(expected, names)
    assert got.incomplete is expected.incomplete


@pytest.mark.parametrize("case", ("shared_wildcard_role", "anonymous_gateway"))
def test_with_account_ids_replaced_the_findings_are_the_same(
    monkeypatch: pytest.MonkeyPatch,
    out: Path,
    engine: HybridEngine,
    tmp_path: Path,
    case: str,
) -> None:
    written, _, _ = collect(monkeypatch, out, case, keep_account_ids=False)
    assert cases.ACCOUNT.encode() not in written
    got = scan_bytes(engine, written, tmp_path, case)
    assert outcome(got, NAMES[case]) == outcome(scan_case(engine, case), NAMES[case])


REFUSED = "a value it would carry is not one the allowlist lets it send"
UNKNOWN_REGION = "the Region it must be sent to is not one botocore knows"


def test_a_bucket_that_cannot_be_read_safely_is_a_gap_and_the_run_goes_on(
    monkeypatch: pytest.MonkeyPatch, out: Path, engine: HybridEngine, tmp_path: Path
) -> None:
    """Plan amendment J-5: a bucket whose Region is not known, is of another partition,
    or whose name the call may not carry leaves that bucket's policy unknown; the other
    buckets are read, each from its own Region's endpoint."""
    written, said, answers = collect(monkeypatch, out, "buckets_not_read")
    asked = [
        (params.get("Bucket"), op) for _, op, params in answers.asked if op == "GetBucketPolicy"
    ]
    assert sorted(asked) == [
        ("agentcore-fixture-elsewhere", "GetBucketPolicy"),
        ("agentcore-fixture-here", "GetBucketPolicy"),
    ]
    not_made = [
        (call["parameters"], call["result"]["reason"])
        for call in json.loads(written)["calls"]
        if call["result"]["outcome"] == "not_made"
    ]
    assert sorted(not_made, key=str) == sorted(
        [
            ({"Bucket": "agentcore-fixture-unknown-region"}, "region_unknown"),
            ({"Bucket": "agentcore-fixture-no-region"}, "region_unknown"),
            ({"Bucket": "agentcore-fixture-china"}, "region_of_another_partition"),
            # Two names the call may not carry: one record, which holds no parameters
            ({}, "parameter_refused"),
        ],
        key=str,
    )
    assert b"Legacy_Agent_Reports" in written  # the listing keeps it; the call does not
    assert [line for line in said if "not made" in line]
    report = scan_bytes(engine, written, tmp_path, "buckets")
    assert report.incomplete
    gaps = {item.address for item in report.not_evaluable if item.reason.value == "not_collected"}
    sentences = {gap.sentence for gap in convert(load_snapshot(written)).gaps}
    assert sentences == {
        f"Part of aws_s3_bucket.{name} is not in the input: the policy of the bucket was not "
        f"collected: s3:GetBucketPolicy was not called: {why}."
        for name, why in (
            ("Legacy_Agent_Reports", REFUSED),
            ("Legacy_Agent_Archive", REFUSED),
            ("agentcore_fixture_china", "the Region it must be sent to is of another partition"),
            ("agentcore_fixture_no_region", UNKNOWN_REGION),
            ("agentcore_fixture_unknown_region", UNKNOWN_REGION),
        )
    }
    assert gaps == {
        "aws_s3_bucket.Legacy_Agent_Archive",
        "aws_s3_bucket.Legacy_Agent_Reports",
        "aws_s3_bucket.agentcore_fixture_china",
        "aws_s3_bucket.agentcore_fixture_no_region",
        "aws_s3_bucket.agentcore_fixture_unknown_region",
    }


def test_a_bucket_listed_twice_is_read_once_and_the_snapshot_loads(
    monkeypatch: pytest.MonkeyPatch, out: Path
) -> None:
    """Review V4b (J-1): a call is made once, or recorded as not made once. A listing that
    names a bucket twice, one whose policy is read and one whose name the call may not
    carry, gives one ask and one record each, and the snapshot loads: the loader refuses
    two records of one call."""
    raw = cases.CASES["buckets_not_read"]().raw_answers()
    listing = next(answer for answer in raw if answer.operation == "ListBuckets")
    (page,) = listing.pages
    buckets = page["Buckets"]
    assert buckets[0]["Name"] == "agentcore-fixture-here"
    assert buckets[-1]["Name"] == "Legacy_Agent_Archive"
    doubled = {**page, "Buckets": [*buckets, buckets[0], buckets[-1]]}
    answers = Answers(
        [
            replace(answer, pages=(doubled,)) if answer is listing else answer
            for answer in raw
            if not answer.not_made
        ]
    )
    answers.install(monkeypatch)
    result = aws.take_snapshot(
        profile=PROFILE,
        region=cases.REGION,
        output=out / "doubled.json",
        allow_inside_git=False,
        keep_account_ids=True,
        say=[].append,
        now=NOW,
    )
    asked = sorted(params["Bucket"] for _, op, params in answers.asked if op == "GetBucketPolicy")
    assert asked == ["agentcore-fixture-elsewhere", "agentcore-fixture-here"]
    snapshot = load_snapshot(result.path.read_bytes())
    policies = [call for call in snapshot.calls if call.operation == "GetBucketPolicy"]
    expected = load_snapshot(cases.path_of("buckets_not_read").read_bytes())
    assert policies == [call for call in expected.calls if call.operation == "GetBucketPolicy"]


def test_the_snapshot_command_ends_as_incomplete_when_a_bucket_is_not_read(
    monkeypatch: pytest.MonkeyPatch, out: Path
) -> None:
    answers = Answers(
        [a for a in cases.CASES["buckets_not_read"]().raw_answers() if not a.not_made]
    )
    answers.install(monkeypatch)
    result = CliRunner().invoke(
        cli,
        [
            "agentcore",
            "snapshot",
            "--profile",
            PROFILE,
            "--region",
            cases.REGION,
            "--output",
            str(out / "buckets.json"),
            "--keep-account-ids",
        ],
    )
    assert result.exit_code == aws.EXIT_INCOMPLETE, result.output
    assert "s3 GetBucketPolicy: not_made (parameter_refused)" in result.output
    assert "s3 GetBucketPolicy: not_made (region_unknown)" in result.output


def test_a_runtime_no_endpoint_names_is_not_read_and_the_snapshot_command_ends_incomplete(
    monkeypatch: pytest.MonkeyPatch, out: Path
) -> None:
    """Y-2: the collector asks for no version of a runtime that no endpoint names, records
    the read as not made, and the snapshot command ends as incomplete, as the scan does."""
    raw = cases.CASES["runtime_without_endpoint"]().raw_answers()
    answers = Answers([answer for answer in raw if not answer.not_made])
    answers.install(monkeypatch)
    result = CliRunner().invoke(
        cli,
        [
            "agentcore",
            "snapshot",
            "--profile",
            PROFILE,
            "--region",
            cases.REGION,
            "--output",
            str(out / "runtimes.json"),
            "--keep-account-ids",
        ],
    )
    assert result.exit_code == aws.EXIT_INCOMPLETE, result.output
    assert "GetAgentRuntime: not_made (version_unknown)" in result.output
    asked = [params for _, op, params in answers.asked if op == "GetAgentRuntime"]
    assert asked == [{"agentRuntimeId": cases.LEDGER.id, "agentRuntimeVersion": "1"}]
    assert answers.waiting == []


def test_every_operation_of_the_allowlist_is_run_end_to_end() -> None:
    """The cases above together make every call the collector can make."""
    made = {
        (answer.service, answer.operation)
        for case in CASES
        for answer in cases.CASES[case]().raw_answers()
    }
    assert set(ALLOWLIST) - made == set()


MUTATIONS = {
    "another-runtime-version": (
        "GetAgentRuntime",
        "agentRuntimeVersion",
        "2",
        "StubAssertionError",
    ),
    # The second ask for the one memory is given the first record (``aws._Run.recorded``)
    # and sends nothing, so the other memory is never read and the run is not complete
    "the-same-memory-twice": ("GetMemory", "memoryId", "support_memory-GhIjKl5678", ".complete"),
}


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_a_parameter_that_differs_from_the_case_s_makes_the_run_fail(
    monkeypatch: pytest.MonkeyPatch, out: Path, mutation: str
) -> None:
    """The checks above mean something: the collector sending another parameter value
    than the converter looks the answer up by, one the guard allows, is caught."""
    operation, name, value, caught = MUTATIONS[mutation]
    original = aws._Run.call

    def call(self: Any, service: str, called: str, **parameters: Any) -> Any:
        if called == operation:
            parameters = {**parameters, name: value}
        return original(self, service, called, **parameters)

    monkeypatch.setattr(aws._Run, "call", call)
    with pytest.raises(AssertionError) as raised:
        collect(monkeypatch, out, "shared_wildcard_role")
    assert caught in str(raised.value)


@pytest.mark.parametrize("case", CASES)
def test_the_snapshot_command_exits_2_exactly_when_a_scan_of_its_file_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, out: Path, case: str
) -> None:
    """1.0.0's exit contract (step 10 of the port to 1.0.0): the command exits 0 for a
    complete snapshot and 2 for an incomplete one, with the path on standard output either
    way, and a scan of the file is incomplete (input errors, exit 2) exactly then. A scan of
    a complete snapshot exits on its findings, 0 or 1, never 2."""
    raw = cases.CASES[case]().raw_answers()
    answers = Answers([answer for answer in raw if not answer.not_made])
    answers.install(monkeypatch)
    path = out / f"{case}.json"
    done = CliRunner().invoke(
        cli,
        [
            "agentcore",
            "snapshot",
            "--profile",
            PROFILE,
            "--region",
            cases.REGION,
            "--output",
            str(path),
            "--keep-account-ids",
        ],
    )
    assert done.stdout == f"{path}\n"
    scanned = CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json"])
    errors = json.loads(scanned.stdout)["coverage"]["errors"]
    # The collector exits 2 exactly when the scan of what it wrote meets an input error
    assert done.exit_code == (2 if errors else 0), (errors, done.output)
    assert (scanned.exit_code == 2) is (done.exit_code == 2), scanned.output


def test_a_refused_run_writes_nothing_to_standard_output(out: Path) -> None:
    done = CliRunner().invoke(
        cli,
        ["agentcore", "snapshot", "--profile", "default", "--region", cases.REGION],
    )
    assert done.exit_code == 2, done.output
    assert done.stdout == ""
    assert done.stderr.startswith("Error: ")

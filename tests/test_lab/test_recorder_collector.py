"""The recorder asks what the shipped collector asks, and its recording replays through it.

The kit runs with a Python of the machine and without ThreatCode installed, so the
recorder (``labkit/collector.py``) holds its own table of the collector's calls. These
tests hold that table to the collector's allowlist and follow-ups, operation by operation
and parameter by parameter, and then record a made-up deployment of the lab with a fake
AWS CLI and replay the recording, with no edit, through ``threatcode agentcore snapshot``
and botocore's Stubber: every recorded call must be asked, with the same parameters and in
the same order per client, and no other.

No test here starts a process or opens a connection: the recorder gets
``recorder_world.FakeAws``, and the collector's clients are stubbed by the harness of
``tests/test_collector/test_aws.py``, which also refuses every socket.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from labkit import collector, guard, naming, runner, scrub

from tests.test_collector.botocore_support import REQUIRE_ENV, require_botocore
from tests.test_collector.test_aws import (  # noqa: F401 - fixtures, used by name
    CLI_SERVICES,
    NOW,
    PROFILE,
    Stubs,
    assert_no_stub_error,
    by_operation,
    calls_of,
    home,
    no_network,
    queues,
    quiet_loggers_reset,
)
from tests.test_lab import fake_tools, recorder_world
from tests.test_lab.conftest import LAB_DIR, iam_resource_matches
from tests.test_lab.recorder_world import FakeAws
from threatcode.agentcore import snapshots
from threatcode.agentcore.collector import allowlist, aws
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    Arn,
    Fixed,
    Matching,
    PageSize,
    PageToken,
)

Json = dict[str, Any]

# ---------------------------------------------------------------------------
# The table is the collector's allowlist
# ---------------------------------------------------------------------------


def test_the_recorder_holds_every_operation_of_the_collector_and_no_other() -> None:
    assert set(collector.CALLS) == set(ALLOWLIST)


@pytest.mark.parametrize("key", sorted(ALLOWLIST), ids=lambda key: f"{key[0]}.{key[1]}")
def test_each_call_carries_the_parameters_of_the_collector(key: tuple[str, str]) -> None:
    spec, call = ALLOWLIST[key], collector.CALLS[key]
    expected_parameters: dict[str, tuple[str, bool, str]] = {}
    expected_fixed: dict[str, tuple[str, ...]] = {}
    token: str | None = None
    size: tuple[str, int] | None = None
    for name, rule in spec.parameters.items():
        if isinstance(rule, PageToken):
            token = name
        elif isinstance(rule, PageSize):
            if rule.always:
                size = (name, rule.maximum)
        elif isinstance(rule, Fixed):
            value = rule.value
            expected_fixed[name] = value if isinstance(value, tuple) else (str(value),)
        elif isinstance(rule, Arn):
            expected_parameters[name] = (rule.pattern, rule.required, rule.owner)
        elif isinstance(rule, Matching):
            expected_parameters[name] = (rule.pattern, rule.required, "")
        else:  # pragma: no cover - a rule the allowlist does not have today
            raise AssertionError(f"{key}: a parameter rule the recorder does not know: {rule}")
    assert {
        name: (parameter.pattern, parameter.required, parameter.arn)
        for name, parameter in call.parameters.items()
    } == expected_parameters
    assert {name: words for name, (_flag, words) in call.fixed.items()} == expected_fixed
    assert (call.paging is not None) == spec.paginated
    if call.paging is not None:
        assert call.paging.token == token
        assert (call.paging.size[0], call.paging.size[2]) == size if call.paging.size else not size
    assert call.absent == spec.absent_codes
    # The pattern a page token or a value must fit is the collector's limit too
    assert collector.MAX_PARAMETER_LENGTH == allowlist.MAX_PARAMETER_LENGTH
    assert collector.MAX_PAGES == allowlist.MAX_PAGES


@pytest.mark.parametrize("key", sorted(ALLOWLIST), ids=lambda key: f"{key[0]}.{key[1]}")
def test_each_call_is_spelled_as_the_aws_cli_spells_it(key: tuple[str, str]) -> None:
    """What test_collector's harness reads back: the CLI service, operation and flags."""
    botocore = require_botocore()
    from tests.test_collector.botocore_support import service_model

    call = collector.CALLS[key]
    assert call.cli_service == {v: k for k, v in CLI_SERVICES.items()}.get(key[0], key[0])
    assert call.cli_operation == botocore.xform_name(key[1], "-")
    members = service_model(key[0]).operation_model(key[1]).input_shape
    names = set(members.members) if members is not None else set()
    flags = {
        **{name: parameter.flag for name, parameter in call.parameters.items()},
        **{name: flag for name, (flag, _words) in call.fixed.items()},
    }
    if call.paging is not None:
        flags[call.paging.token] = call.paging.flag
        if call.paging.size is not None:
            flags[call.paging.size[0]] = call.paging.size[1]
    for name, flag in flags.items():
        assert name in names, (key, name)
        assert flag == f"--{botocore.xform_name(name, '-')}", (key, name)


@pytest.mark.parametrize(
    "key", sorted(k for k, s in ALLOWLIST.items() if s.paginated), ids=lambda key: key[1]
)
def test_each_paged_call_follows_the_paginator_of_botocore(key: tuple[str, str]) -> None:
    require_botocore()
    import botocore.session

    paginator = botocore.session.get_session().get_paginator_model(key[0]).get_paginator(key[1])
    paging = collector.CALLS[key].paging
    assert paging is not None
    assert paging.token == paginator["input_token"]
    assert paging.output == paginator["output_token"]
    result = paginator["result_key"]
    assert paging.lists == (tuple(result) if isinstance(result, list) else (result,))


def test_the_follow_ups_are_the_collectors() -> None:
    expected = {
        key: {
            path: tuple((read.service, read.operation, read.parameter) for read in reads)
            for path, reads in paths.items()
        }
        for key, paths in allowlist.FOLLOW_UPS.items()
    }
    assert {key: dict(paths) for key, paths in collector.FOLLOW_UPS.items()} == expected
    for paths in collector.FOLLOW_UPS.values():
        for reads in paths.values():
            for service, operation, parameter in reads:
                assert parameter in collector.CALLS[(service, operation)].parameters


def test_every_listing_of_the_account_is_cut_down_to_the_run() -> None:
    """A paged call is an account-wide listing, cut to the run's entries, unless it lists the
    parts of one resource; then the resource is the run's already."""
    parts = {
        ("bedrock-agentcore-control", "ListAgentRuntimeEndpoints"),
        ("bedrock-agentcore-control", "ListGatewayTargets"),
        ("bedrock-agentcore-control", "ListPolicies"),
        ("iam", "GetAccountAuthorizationDetails"),  # cut by role, see Recorder._cut_iam
    }
    paged = {key for key, spec in ALLOWLIST.items() if spec.paginated}
    assert set(collector.OWNED_BY) == paged - parts
    for key, owned in collector.OWNED_BY.items():
        paging = collector.CALLS[key].paging
        assert paging is not None and set(owned) == set(paging.lists), key
        # The members that name an entry are those by which the collector names it
        names = {path.split("[].", 1)[-1] for path in allowlist.NAMING.get(key, ())}
        names |= {path.split("[].", 1)[-1] for path in allowlist.RESOURCE_NAMES.get(key, ())}
        for list_name, members in owned.items():
            for member in members:
                assert member in names, (key, list_name, member)


def test_every_call_of_the_recorder_is_a_read_only_operation_of_the_runner() -> None:
    for call in collector.CALLS.values():
        assert (call.cli_service, call.cli_operation) in runner.READ_ONLY, call.key
        assert (call.cli_service, call.cli_operation) not in runner.CHANGING


def test_the_recorder_tells_vendored_managed_policies_as_the_collector_does() -> None:
    names = snapshots.vendored_managed_policies()
    assert len(names) > 10
    for name in names:
        policy = snapshots.managed_policy(name).policy
        assert policy is not None
        assert collector.vendored(policy.arn), name
        # The right name under another path is not the vendored policy
        wrong_path = policy.arn.replace(":policy/", ":policy/elsewhere/")
        assert collector.vendored(wrong_path) is (
            snapshots.managed_policy(wrong_path).policy is not None
        )
    indexed_only = sorted(set(snapshots.managed_policy_names()) - set(names))[0]
    for arn in (
        f"arn:aws:iam::aws:policy/{indexed_only}",
        recorder_world.NOT_VENDORED_ARN,
        "arn:aws:iam::aws:policy/../../etc/passwd",
    ):
        assert collector.vendored(arn) is False
        assert snapshots.managed_policy(arn).policy is None


# ---------------------------------------------------------------------------
# A recording of a made-up lab, and its replay through the collector
# ---------------------------------------------------------------------------


def _record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answers: dict[tuple[str, ...], Any] | None = None,
    *,
    state: Json | None = None,
) -> tuple[int, Path, list[str], dict[str, FakeAws]]:
    from labkit import record as run_record

    world = recorder_world.deployment() if answers is None else answers
    fakes: dict[str, FakeAws] = {}

    def fake_aws(profile: str, region: str, allow_changes: bool = False) -> FakeAws:
        assert not allow_changes
        return fakes.setdefault(region, FakeAws(region, world))

    monkeypatch.setattr(collector, "Aws", fake_aws)
    monkeypatch.setattr(run_record, "require", lambda settings, caller: None)
    settings = guard.Settings(
        profile="tc-lab-test",
        region=recorder_world.REGION,
        run_id=recorder_world.RUN,
        out_dir=tmp_path / "runs",
        acknowledged=False,
    )
    if state is not None:
        # What a run with Terraform leaves in its working copy
        (settings.run_dir / "terraform").mkdir(parents=True, exist_ok=True)
        (settings.run_dir / "terraform" / "terraform.tfstate").write_text(
            json.dumps(state), encoding="utf-8"
        )
    said: list[str] = []
    code = collector.record(settings, say=said.append)
    return code, settings.run_dir / "collector", said, fakes


def _replay(
    monkeypatch: pytest.MonkeyPatch,
    out: Path,
    entries: list[Json],
    *,
    cli_version: str = recorder_world.CLI_VERSION,
) -> tuple[aws.Result, Stubs]:
    """The recording through the collector, with Stubber; a test may replay more than once.

    A member of an answer that botocore's model does not hold, as an AWS CLI newer than
    the botocore of the replay prints it, fails the replay with its name and both versions
    (``unknown_members``), before Stubber would refuse it without naming it."""
    botocore = require_botocore()
    unknown = unknown_members(entries)
    if unknown:
        pytest.fail(
            f"the recording holds members that botocore {botocore.__version__} does not "
            f"model, as an AWS CLI newer than it prints them (the recording names AWS CLI "
            f"{cli_version}): {'; '.join(unknown)}. Install a botocore at least as new as "
            "that CLI into .venv and replay again; the recording itself is as AWS answered.",
            pytrace=False,
        )
    original = aws._new_client
    stubs = Stubs(queues(entries))
    stubs.install(monkeypatch)
    out.mkdir(mode=0o700)
    try:
        result = aws.take_snapshot(
            profile=PROFILE,
            region=recorder_world.REGION,
            output=out / "snap.json",
            allow_inside_git=False,
            keep_account_ids=False,
            say=lambda _: None,
            now=NOW,
        )
    finally:
        monkeypatch.setattr(aws, "_new_client", original)
    return result, stubs


def _unknown(shape: Any, value: Any, path: str) -> list[str]:
    if shape is None:
        return []
    if shape.type_name == "structure" and isinstance(value, dict):
        found: list[str] = []
        for name, item in value.items():
            where = f"{path}.{name}" if path else name
            found += [where] if name not in shape.members else []
            found += _unknown(shape.members.get(name), item, where)
        return found
    if shape.type_name == "list" and isinstance(value, list):
        return [where for item in value for where in _unknown(shape.member, item, f"{path}[]")]
    if shape.type_name == "map" and isinstance(value, dict):
        return [
            where for item in value.values() for where in _unknown(shape.value, item, f"{path}{{}}")
        ]
    return []


def unknown_members(entries: list[Json]) -> list[str]:
    """Each member of a recorded answer that botocore's model of its call does not hold:
    the service, the operation and the path, once each. A key of a map is no member."""
    from tests.test_collector.botocore_support import service_model
    from tests.test_collector.test_aws import operation_of

    found: dict[str, None] = {}
    for entry in entries:
        if "response" not in entry:
            continue
        model = service_model(CLI_SERVICES.get(entry["service"], entry["service"]))
        output = model.operation_model(operation_of(model, entry["operation"])).output_shape
        for path in _unknown(output, entry["response"], ""):
            found[f"{entry['service']} {entry['operation']}: {path}"] = None
    return list(found)


def _written(target: Path) -> dict[str, str]:
    return {path.name: path.read_text(encoding="utf-8") for path in sorted(target.iterdir())}


def _raw(world: dict[tuple[str, ...], Any]) -> tuple[collector.Recorder, list[Json]]:
    """What the recorder asks of a deployment and keeps, before anything is scrubbed."""
    fakes: dict[str, FakeAws] = {}
    recorder = collector.Recorder(
        aws_in=lambda region: fakes.setdefault(region, FakeAws(region, world)),
        names=naming.Names(recorder_world.RUN),
        region=recorder_world.REGION,
        partition="aws",
        account=recorder_world.ACCOUNT,
        say=lambda _: None,
        stamp="2026-11-29T00:00:00Z",
    )
    recorder.collect(guard.caller_from_answer(world[("sts", "get-caller-identity")]))
    entries: list[Json] = json.loads(json.dumps(recorder.entries))
    return recorder, entries


def _made(result: aws.Result) -> set[tuple[str, str]]:
    return {
        (service, operation)
        for service, operation, _parameters, outcome in calls_of(result.path)
        if outcome["outcome"] != "not_made"
    }


@pytest.mark.usefixtures("home")
def test_the_recorder_asks_exactly_what_the_collector_asks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every operation of the allowlist, before the scrubber: the collector replays the
    recorder's calls one by one, in order per client, and asks for nothing else."""
    recorder, entries = _raw(recorder_world.deployment())
    assert recorder.problems == [] and recorder.foreign == []
    # botocore decodes the policy documents of IAM in the answer Stubber hands back: a copy
    result, stubs = _replay(monkeypatch, tmp_path / "out", copy.deepcopy(entries))
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.exit_code == aws.EXIT_COMPLETE, result
    assert _made(result) == set(ALLOWLIST)
    # The policy of a bucket is read in the bucket's own Region
    elsewhere = [entry for entry in entries if "region" in entry]
    assert [(entry["operation"], entry["region"]) for entry in elsewhere] == [
        ("get-bucket-policy", recorder_world.ELSEWHERE)
    ]
    by_operation = {entry["operation"]: entry for entry in entries}
    assert by_operation["list-buckets"]["arguments"] == ["--max-buckets", "1000"]
    assert set(by_operation["list-buckets"]["response"]) == {"Buckets"}
    # Two pages, as the AWS CLI printed them when it did not follow the token itself
    secrets = by_operation["list-secrets"]["response"]["SecretList"]
    assert [secret["Name"] for secret in secrets] == [
        f"{recorder_world.P}interpreter_secret",
        f"{recorder_world.P}passrole_secret",
    ]
    details = by_operation["get-account-authorization-details"]["response"]
    assert [role["RoleName"] for role in details["RoleDetailList"]] == [
        f"{recorder_world.P}shared_role"
    ]
    # The customer managed policy a role of the run names is kept: its boundary
    assert [policy["PolicyName"] for policy in details["Policies"]] == [
        "tc_aclab_permissions_boundary"
    ]
    # As IAM sends a policy document: text, which botocore decodes after the call
    assert isinstance(details["RoleDetailList"][0]["AssumeRolePolicyDocument"], str)
    # The vendored managed policy is not read, the other one is
    asked = [entry["arguments"] for entry in entries if entry["operation"] == "get-policy"]
    assert asked == [["--policy-arn", recorder_world.NOT_VENDORED_ARN]]


@pytest.mark.usefixtures("home")
def test_a_recording_of_the_lab_replays_through_the_collector_with_no_edit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file the recorder writes, scrubbed, for what the lab makes."""
    code, target, said, _fakes = _record(tmp_path, monkeypatch, recorder_world.lab_deployment())
    assert code == guard.EXIT_OK, said
    entries: list[Json] = json.loads(
        (target / collector.RECORDING_FILE).read_text(encoding="utf-8")
    )
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [] and index["calls"] == len(entries)
    assert index["files"] == [collector.RECORDING_FILE, collector.STACK_FILE]
    assert {entry["recorded_utc"] for entry in entries} == {index["recorded_utc"]}
    # The lab's record of its stack is beside the recording, never in it
    assert "describe-stacks" not in {entry["operation"] for entry in entries}
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.exit_code == aws.EXIT_COMPLETE, result
    snapshot = json.loads(result.path.read_text(encoding="utf-8"))
    assert snapshot["source"]["region"] == recorder_world.REGION
    lab_reads = {
        ("bedrock-agentcore-control", operation)
        for operation in (
            "GetAgentRuntime",
            "ListAgentRuntimeEndpoints",
            "GetResourcePolicy",
            "GetCodeInterpreter",
            "GetMemory",
        )
    } | {
        ("iam", "GetAccountAuthorizationDetails"),
        ("secretsmanager", "GetResourcePolicy"),
        ("ecr", "GetRepositoryPolicy"),
    }
    assert lab_reads <= _made(result)


AWKWARD_TEXTS = ("100%41off", "50%", "a+b", "a b", "caf\u00e9 \u65e5\u672c", "%25%2B%20")
"""Texts that URL encoding changes: an escape, a percent sign, a plus, a space, text that
is not ASCII, and escapes of the three."""


def _awkward_document() -> Json:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Awkward",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": [f"arn:aws:s3:::tc-aclab-r1a-data/{text}" for text in AWKWARD_TEXTS],
                "Condition": {"StringLike": {"s3:prefix": list(AWKWARD_TEXTS)}},
            }
        ],
    }


@pytest.mark.parametrize("text", AWKWARD_TEXTS)
def test_a_policy_document_is_encoded_as_iam_sends_it(text: str) -> None:
    """botocore's own decoding of IAM's policy documents gives back the document."""
    require_botocore()
    from botocore.handlers import decode_quoted_jsondoc

    document = {"Statement": [{"Resource": text, text: [text]}]}
    encoded = collector._encoded_policy(document)
    assert isinstance(encoded, str) and encoded.startswith("{")
    assert decode_quoted_jsondoc(encoded) == document


@pytest.mark.usefixtures("home")
def test_a_policy_document_replays_as_it_was_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end, before the scrubber: the inline policy of a role, as the AWS CLI printed
    it, is the document the collector keeps when the recording is replayed."""
    answers = recorder_world.lab_deployment()
    (gaad,) = [
        answer
        for key, answer in answers.items()
        if key[1] == "get-account-authorization-details" and len(key) == 5
    ]
    role = gaad["RoleDetailList"][0]
    role["RolePolicyList"][0]["PolicyDocument"] = _awkward_document()
    _recorder, entries = _raw(answers)
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert result.exit_code == aws.EXIT_COMPLETE, result.gaps
    (details,) = by_operation(result.path, "GetAccountAuthorizationDetails")
    kept = details["pages"][0]["data"]["RoleDetailList"][0]["RolePolicyList"][0]
    assert kept["PolicyDocument"] == _awkward_document()


def test_nothing_secret_identifying_or_of_others_reaches_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every kind, with names the scrubber does not know: it withholds them, and says so
    _code, target, said, _fakes = _record(tmp_path, monkeypatch, state=_STATE)
    written = _written(target)
    assert set(written) == set(collector.FILES)
    for name, text in written.items():
        for planted in (
            *recorder_world.CANARIES,
            *fake_tools.IDENTIFYING,
            *recorder_world.FOREIGN,
            "zz9",
            "LabOperatorRole",
        ):
            assert planted not in text, (name, planted)
        if sys.platform != "win32":  # Windows keeps no mode bits, only a read-only flag
            assert (target / name).stat().st_mode & 0o777 == 0o600
    for line in said:
        for planted in (*recorder_world.CANARIES, *fake_tools.IDENTIFYING, "zz9"):
            assert planted not in line


def test_an_error_of_aws_is_recorded_by_its_code_without_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, target, said, _fakes = _record(tmp_path, monkeypatch, recorder_world.lab_deployment())
    assert code == guard.EXIT_OK, said
    entries = json.loads((target / collector.RECORDING_FILE).read_text(encoding="utf-8"))
    errors = [entry for entry in entries if "error_code" in entry]
    assert {entry["error_code"] for entry in errors} == {
        "ResourceNotFoundException",
        "RepositoryPolicyNotFoundException",
    }
    for entry in errors:
        assert set(entry) == {
            "format",
            "recorded_utc",
            "service",
            "operation",
            "arguments",
            "error_code",
        }


def test_a_denied_call_is_recorded_and_makes_the_recording_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = recorder_world.lab_deployment()
    answers[("bedrock-agentcore-control", "list-harnesses")] = {"error": "AccessDeniedException"}
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == ["bedrock-agentcore-control list-harnesses: AccessDeniedException"]
    entries = json.loads((target / collector.RECORDING_FILE).read_text(encoding="utf-8"))
    assert [e for e in entries if e["operation"] == "list-harnesses"][0]["error_code"] == (
        "AccessDeniedException"
    )


@pytest.mark.parametrize("code", ["ValidationException", "PolicyNotFoundException"])
@pytest.mark.usefixtures("home")
def test_another_code_for_a_runtime_without_a_resource_policy_is_a_gap_and_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    """No lab run has seen which code AgentCore answers for a runtime or an endpoint that
    has no resource policy; the collector reads ResourceNotFoundException so. Any other
    code is a problem of the recording that names it, the recording holds it, and its
    replay is incomplete with a gap per read: never a crash and never a pass."""
    answers = recorder_world.lab_deployment()
    asked = 0
    for key in list(answers):
        policy_of = ("bedrock-agentcore-control", "get-resource-policy")
        if key[:2] == policy_of and ":runtime/" in key[3] and "error" in answers[key]:
            answers[key] = {"error": code}
            asked += 1
    assert asked == 3
    code_of_record, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code_of_record == guard.EXIT_FAILED
    line = (
        f"bedrock-agentcore-control get-resource-policy: {code}, which is not a code the "
        "collector reads as the thing not existing (ResourceNotFoundException), so the "
        "collector lists this read as a gap"
    )
    assert f"  PROBLEM: {line}" in said
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [line]
    entries: list[Json] = json.loads(
        (target / collector.RECORDING_FILE).read_text(encoding="utf-8")
    )
    recorded = [
        entry.get("error_code")
        for entry in entries
        if (entry["service"], entry["operation"])
        == ("bedrock-agentcore-control", "get-resource-policy")
        and "error_code" in entry
    ]
    assert recorded == [code, code, code]  # the policy of agent A's endpoint is read
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.exit_code == aws.EXIT_INCOMPLETE
    assert result.gaps == (f"bedrock-agentcore-control GetResourcePolicy: failed ({code})",) * 3


def test_a_name_with_a_path_in_it_never_reaches_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, target, said, fakes = _record(
        tmp_path, monkeypatch, recorder_world.deployment(path_name=True)
    )
    assert code == guard.EXIT_FAILED
    assert any("a name the lab never makes was left out" in line for line in said)
    written = _written(target)
    assert set(written) == {collector.RECORDING_FILE, collector.INDEX_FILE, collector.STACK_FILE}
    for text in written.values():
        assert "escape" not in text and "../" not in text
    # Nothing was asked about it, and nothing was written outside the run's directory
    assert not any("escape" in part for fake in fakes.values() for c in fake.calls for part in c)
    assert sorted(p.name for p in (tmp_path / "runs").rglob("*")) == sorted(
        [recorder_world.RUN, "collector", *written]
    )


def _naming_another_run(answers: dict[tuple[str, ...], Any]) -> None:
    key = (
        "bedrock-agentcore-control",
        "get-agent-runtime",
        "--agent-runtime-id",
        recorder_world.RUNTIME_B,
        "--agent-runtime-version",
        "1",
    )
    answers[key]["environmentVariables"]["LAB_MEMORY_ID"] = (
        f"{recorder_world.OTHER}memory_a-MemZ000000"
    )


@pytest.mark.parametrize(
    "change",
    [_naming_another_run],
    ids=["an environment value names a memory of another run"],
)
def test_an_answer_that_names_another_run_stops_the_recording(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[dict[tuple[str, ...], Any]], None],
) -> None:
    answers = recorder_world.deployment()
    change(answers)
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    assert any(line.startswith("STOPPED:") and "get-agent-runtime" in line for line in said)
    assert not any("zz9" in line for line in said)
    assert not target.exists() or not list(target.iterdir())


def test_a_value_the_scrubber_changes_in_an_argument_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A memory id whose suffix is longer than the scrubber knows one: it withholds the id,
    so the collector could not replay the read of that memory, and the recording says so
    instead of passing."""
    answers = recorder_world.lab_deployment()
    odd = f"{recorder_world.P}memory_a-Q7X2Z9K4W1Q"
    ac = "bedrock-agentcore-control"
    answers[(ac, "list-memories")]["memories"][0]["id"] = odd
    memory = answers.pop((ac, "get-memory", "--memory-id", recorder_world.MEMORY))
    memory["memory"]["id"] = odd
    answers[(ac, "get-memory", "--memory-id", odd)] = memory
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [
        f"{ac} get-memory: the scrubber changed a value the call carries, so the recording "
        "cannot replay it"
    ]


def test_a_key_the_collector_keeps_that_the_scrubber_withholds_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An environment variable whose name is no word of the kit: its key is withheld, the
    collector would read the whole map as withheld, and the recording says so."""
    answers = recorder_world.lab_deployment()
    for key, answer in answers.items():
        if key[1] == "get-agent-runtime" and recorder_world.RUNTIME_B in key:
            answer["environmentVariables"]["QX_ZZV_PASSWORD"] = "x"
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [
        "bedrock-agentcore-control get-agent-runtime: the scrubber withheld a key of "
        "environmentVariables, which the collector keeps, so the recording cannot stand for "
        "the answer"
    ]


def test_a_member_name_the_scrubber_withholds_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A member that is no word of the kit, as a newer model may add: its name is withheld,
    and an answer without it is not one the model allows."""
    answers = recorder_world.lab_deployment()
    answers[("bedrock-agentcore-control", "get-memory", "--memory-id", recorder_world.MEMORY)][
        "memory"
    ]["qxZzvSetting"] = "on"
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [
        "bedrock-agentcore-control get-memory: the scrubber withheld the name of a member of "
        "memory, so the recording cannot replay it"
    ]


def test_the_version_ids_of_a_secret_are_data_the_scrubber_may_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The deploy stores the marker text in both secrets, so ListSecrets lists a version of
    each, keyed by its id (review V7b, 1): the scrubber writes a stand-in for the id, and
    that is no problem, since the collector drops the map and botocore takes the stand-in."""
    code, target, said, _fakes = _record(tmp_path, monkeypatch, recorder_world.lab_deployment())
    assert code == guard.EXIT_OK, said
    entries: list[Json] = json.loads(
        (target / collector.RECORDING_FILE).read_text(encoding="utf-8")
    )
    (listed,) = [entry for entry in entries if entry["operation"] == "list-secrets"]
    versions = [secret["SecretVersionsToStages"] for secret in listed["response"]["SecretList"]]
    assert versions == [
        {"00000000-0000-4000-8000-aaaa00000001": ["AWSCURRENT"]},
        {"00000000-0000-4000-8000-aaaa00000002": ["AWSCURRENT", "AWSPENDING"]},
    ]
    for planted in (recorder_world.VERSION_A, recorder_world.VERSION_B):
        assert planted not in (target / collector.RECORDING_FILE).read_text(encoding="utf-8")


def _gateway_target(answers: dict[tuple[str, ...], Any]) -> Json:
    key = (
        "bedrock-agentcore-control",
        "get-gateway-target",
        "--gateway-identifier",
        recorder_world.GATEWAY,
        "--target-id",
        recorder_world.TARGET,
    )
    target: Json = answers[key]
    return target


def _schema(target: Json) -> Json:
    schema: Json = target["targetConfiguration"]["mcp"]["lambda"]["toolSchema"]["inlinePayload"][0][
        "inputSchema"
    ]
    return schema


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        # Keys of a map the collector drops, at any depth of a schema: no problem
        (lambda schema: schema.update(properties={"qxOddName": {"type": "string"}}), None),
        (
            lambda schema: schema.update(
                properties={
                    "qxOuter": {
                        "type": "object",
                        "properties": {"qxInner": {"type": "string"}},
                        "items": {"type": "object", "properties": {"qxDeep": {"type": "string"}}},
                    }
                }
            ),
            None,
        ),
        # A member name in a value of such a map is still a member name
        (
            lambda schema: schema.update(properties={"qxOddName": {"qxZzvMember": "string"}}),
            "the scrubber withheld or replaced a member in a value of "
            "targetConfiguration.mcp.lambda.toolSchema.inlinePayload[].inputSchema.properties",
        ),
    ],
    ids=["a key", "a key in a schema of a schema", "a member in a value"],
)
def test_a_map_of_a_schema_is_read_at_every_depth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[Json], None],
    problem: str | None,
) -> None:
    answers = recorder_world.deployment()
    change(_schema(_gateway_target(answers)))
    _recorder, entries = _raw(answers)
    (raw,) = [entry for entry in entries if entry["operation"] == "get-gateway-target"]
    scrubber = scrub.Scrubber(account=recorder_world.ACCOUNT, mode=scrub.FIXTURE)
    kept = json.loads(scrubber.render(raw))
    found = collector.answer_changes(
        ("bedrock-agentcore-control", "GetGatewayTarget"), raw["response"], kept["response"]
    )
    assert found == ([f"{problem}, so the recording cannot replay it"] if problem else [])
    assert "qxOddName" not in json.dumps(kept) and "qxDeep" not in json.dumps(kept)


def test_a_structure_the_scrubber_redacts_whole_is_a_problem() -> None:
    """The authorization data of a gateway target is a structure under a name the scrubber
    reads as a credential's: it writes a text in its place, which no model allows there."""
    answers = recorder_world.deployment()
    _gateway_target(answers)["authorizationData"] = {
        "oauth2": {"authorizationUrl": "https://example.invalid/authorize", "userId": "u"}
    }
    _recorder, entries = _raw(answers)
    (raw,) = [entry for entry in entries if entry["operation"] == "get-gateway-target"]
    scrubber = scrub.Scrubber(account=recorder_world.ACCOUNT, mode=scrub.FIXTURE)
    kept = json.loads(scrubber.render(raw))
    assert kept["response"]["authorizationData"] == scrub.REDACTED
    assert collector.answer_changes(
        ("bedrock-agentcore-control", "GetGatewayTarget"), raw["response"], kept["response"]
    ) == ["the scrubber replaced authorizationData with a text, so the recording cannot replay it"]


def test_the_api_key_of_a_policy_information_provider_never_reaches_a_recording() -> None:
    """The credential provider of a policy information provider (botocore 1.44.17 and later)
    holds its API key as a structure under a credential's name: the scrubber writes a text
    for all of it, so none of its values is recorded, and the recording is named as one
    that cannot replay. Built by hand, so it runs whatever botocore is installed."""
    answers = recorder_world.deployment()
    engine = answers[
        (
            "bedrock-agentcore-control",
            "get-policy-engine",
            "--policy-engine-id",
            recorder_world.ENGINE,
        )
    ]
    vault = f"token-vault/default/apikeycredentialprovider/QxApiKey{uuid.uuid4().hex}"
    canary = vault.rsplit("/", 1)[1]
    engine["policyInformationProviderConfiguration"] = {
        "orders": {
            "url": "https://example.invalid/orders",
            "credentialProvider": {
                "apiKey": {
                    "arn": f"arn:aws:bedrock-agentcore:{recorder_world.REGION}:"
                    f"{recorder_world.ACCOUNT}:{vault}"
                }
            },
        }
    }
    _recorder, entries = _raw(answers)
    assert canary in json.dumps(entries)
    scrubber = scrub.Scrubber(account=recorder_world.ACCOUNT, mode=scrub.FIXTURE)
    recording = scrubber.render(entries)
    assert canary not in recording
    kept = json.loads(recording)
    (raw,) = [entry for entry in entries if entry["operation"] == "get-policy-engine"]
    (scrubbed,) = [entry for entry in kept if entry["operation"] == "get-policy-engine"]
    (provider,) = scrubbed["response"]["policyInformationProviderConfiguration"].values()
    assert provider["credentialProvider"]["apiKey"] == scrub.REDACTED
    assert collector.answer_changes(
        ("bedrock-agentcore-control", "GetPolicyEngine"), raw["response"], scrubbed["response"]
    ) == [
        "the scrubber withheld or replaced a member in a value of "
        "policyInformationProviderConfiguration, so the recording cannot replay it"
    ]


def test_a_key_the_scrubber_makes_shorter_than_the_model_allows_is_a_problem() -> None:
    """A version id that is no UUID, as a ClientRequestToken of 32 to 64 characters may
    make it: the scrubber withholds it, and the stand-in is shorter than botocore allows."""
    answers = recorder_world.lab_deployment()
    listed = answers[("secretsmanager", "list-secrets")]
    listed["SecretList"][0]["SecretVersionsToStages"] = {"qx" * 20: ["AWSCURRENT"]}
    recorder, entries = _raw(answers)
    scrubber = scrub.Scrubber(account=recorder_world.ACCOUNT, mode=scrub.FIXTURE)
    assert collector.unreplayable(
        entries, json.loads(scrubber.render(entries)), recorder.account
    ) == [
        "secretsmanager list-secrets: the scrubber made a key of "
        "SecretList[].SecretVersionsToStages shorter than botocore's model allows, so the "
        "recording cannot replay it"
    ]


def _maps_of(
    shape: Any, path: str, first: dict[str, str], found: Json, key: tuple[str, str]
) -> None:
    """Every map of an output shape by its path, and where a shape holds itself again."""
    if shape is None:
        return
    if shape.name in first:
        found["recursions"].setdefault(key, {})[path] = first[shape.name]
        return
    first = {**first, shape.name: path}
    if shape.type_name == "structure":
        for name, member in shape.members.items():
            _maps_of(member, f"{path}.{name}" if path else name, first, found, key)
    elif shape.type_name == "list":
        _maps_of(shape.member, f"{path}[]", first, found, key)
    elif shape.type_name == "map":
        found["maps"].setdefault(key, {})[path] = shape.key.metadata.get("min", 0)
        _maps_of(shape.value, f"{path}{{}}", first, found, key)


_STEP = re.compile(r"(\[\]|\{\})")


def _lacks(shape: Any, path: str) -> bool:
    """Whether the model stops short of ``path`` at a structure without the next member:
    a member that a newer model added. A shape that is not what the path says it is on
    the way is a failure, and so is a path the model holds in full."""
    for segment in path.split("."):
        name, *steps = [part for part in _STEP.split(segment) if part]
        assert shape.type_name == "structure", (path, segment)
        if name not in shape.members:
            return True
        shape = shape.members[name]
        for step in steps:
            assert shape.type_name == ("list" if step == "[]" else "map"), (path, segment)
            shape = shape.member if step == "[]" else shape.value
    return False


def test_the_maps_of_the_answers_are_those_of_botocore_s_models() -> None:
    """Every map member of every answer of ``CALLS``, the follow-ups among them, with the
    shortest key the model allows; the maps whose keys the collector keeps are its
    environment maps.

    The maps are written against the release the pull-request job pins (ci.yml). On an
    older botocore, a path of a newer model (1.44.17 added the policy information
    providers of a policy engine) is let through only where the installed model lacks a
    member on its way: every map the installed model has is held to its rule either way.
    On the pinned release and later nothing is let through, so a map renamed or dropped
    fails in the pull request."""
    require_botocore()
    import botocore

    from tests.test_collector.botocore_support import service_model
    from tests.test_collector.test_botocore_pin import pinned_botocore

    found: Json = {"maps": {}, "recursions": {}}
    follow_ups = {
        (r[0], r[1])
        for paths in collector.FOLLOW_UPS.values()
        for reads in paths.values()
        for r in reads
    }
    assert follow_ups <= set(collector.CALLS)
    for key in collector.CALLS:
        output = service_model(key[0]).operation_model(key[1]).output_shape
        _maps_of(output, "", {}, found, key)

    def output_of(key: tuple[str, str]) -> Any:
        return service_model(key[0]).operation_model(key[1]).output_shape

    for table, of_model in (
        (
            {key: {p: r.key_min for p, r in maps.items()} for key, maps in collector.MAPS.items()},
            found["maps"],
        ),
        ({key: dict(points) for key, points in collector.RECURSIONS.items()}, found["recursions"]),
    ):
        newer = {
            (key, path)
            for key, entries in table.items()
            for path in entries
            if path not in of_model.get(key, {}) and _lacks(output_of(key), path)
        }
        if tuple(int(part) for part in botocore.__version__.split(".")[:3]) >= (pinned_botocore()):
            assert newer == set()
        held = {
            key: {path: value for path, value in entries.items() if (key, path) not in newer}
            for key, entries in table.items()
        }
        assert {key: entries for key, entries in held.items() if entries} == of_model
    environments = {
        (key, path)
        for key, spec in ALLOWLIST.items()
        for path, leaf in allowlist.leaf_paths(spec.tree)
        if leaf.kind is allowlist.LeafKind.ENVIRONMENT
    }
    kept = {
        (key, path)
        for key, maps in collector.MAPS.items()
        for path, rule in maps.items()
        if rule.kept
    }
    assert kept == environments
    assert sum(len(maps) for maps in found["maps"].values()) >= 22
    assert len(collector.MAPS) == 8 and sum(len(maps) for maps in collector.MAPS.values()) == 40


def _output_members(shape: Any, seen: frozenset[str] = frozenset()) -> set[str]:
    if shape is None or shape.name in seen:
        return set()
    seen = seen | {shape.name}
    found: set[str] = set()
    if shape.type_name == "structure":
        for name, member in shape.members.items():
            found |= {name, *_output_members(member, seen)}
    elif shape.type_name == "list":
        found |= _output_members(shape.member, seen)
    elif shape.type_name == "map":
        found |= _output_members(shape.value, seen)
    return found


def test_the_scrubber_keeps_every_member_name_of_the_answers_and_the_names_of_the_calls() -> None:
    """A member name it withheld would be a key botocore's model does not know (words.txt)."""
    require_botocore()
    from labkit import scrub

    from tests.test_collector.botocore_support import service_model

    scrubber = scrub.Scrubber(mode=scrub.FIXTURE)
    members: set[str] = set()
    for (service, operation), call in collector.CALLS.items():
        members |= _output_members(service_model(service).operation_model(operation).output_shape)
        flags = [parameter.flag for parameter in call.parameters.values()]
        flags += [flag for flag, _words in call.fixed.values()]
        flags += [call.paging.flag] if call.paging else []
        for text in (call.cli_service, call.cli_operation, *flags):
            assert scrubber.text(text) == text, text
    assert len(members) > 500
    assert sorted(name for name in members if scrubber.field_name(name) != name) == []
    # The ids left out of IAM's answers are none that the collector keeps
    kept = {
        part.rstrip("[]")
        for key in (("iam", "GetAccountAuthorizationDetails"), ("iam", "GetPolicy"))
        for path, _leaf in allowlist.leaf_paths(ALLOWLIST[key].tree)
        for part in path.split(".")
    }
    assert not collector.IAM_IDS_LEFT_OUT & kept


class _ModelAnswer:
    """An answer with every member of an output shape but a structure under a credential's
    name, a canary in every text, and keys of a map that are data where the recorder has a
    rule that says so. A shape that holds itself is followed into itself once, so that the
    answer has a path below a recursion (``RECURSIONS``), which the recorder must fold."""

    def __init__(self, key: tuple[str, str]) -> None:
        self.key = key
        self.canaries: list[str] = []

    def canary(self) -> str:
        self.canaries.append(f"Qx{len(self.canaries):05d}Zv7Kq")
        return self.canaries[-1]

    def value(self, shape: Any, path: str, seen: tuple[str, ...]) -> Any:
        kind = shape.type_name
        if kind == "structure":
            if seen.count(shape.name) == 2:
                # A shape inside itself inside itself: one pass below the first place shows
                # every path the recorder folds
                return {}
            seen = (*seen, shape.name)
            # The scrubber writes a text for whatever stands under a credential's name, so a
            # structure there is a problem the recorder names (authorizationData of a target,
            # the apiKey of a policy information provider): see
            # test_a_structure_the_scrubber_redacts_whole_is_a_problem
            return {
                name: self.value(member, f"{path}.{name}" if path else name, seen)
                for name, member in shape.members.items()
                if member.type_name == "string" or not scrub.is_secret_key(name)
            }
        if kind == "list":
            return [self.value(shape.member, f"{path}[]", seen)]
        if kind == "map":
            rule = collector.MAPS.get(self.key, {}).get(collector.model_path(self.key, path))
            # A key the collector keeps is a plain word; any other is an id the scrubber
            # replaces with a stand-in of its length, as it does a secret's version id
            name = "region" if rule is not None and rule.kept else str(uuid.uuid4())
            return {name: self.value(shape.value, f"{path}{{}}", seen)}
        if kind in ("integer", "long", "float", "double"):
            return 7
        if kind == "boolean":
            return True
        if kind == "timestamp":
            return "2026-01-01T00:00:00Z"
        return self.canary()


@pytest.mark.parametrize("key", sorted(collector.CALLS), ids=lambda key: f"{key[0]}.{key[1]}")
def test_every_member_the_installed_model_answers_is_judged_by_the_recorder(
    key: tuple[str, str],
) -> None:
    """Run against the newest botocore by the scheduled drift workflow: an answer with every
    member its model has is recorded with no value left as it was, and with every member
    name and every map judged by a rule, so the recording replays. A member with no rule
    is withheld and named as a problem (test_a_member_name_the_scrubber_withholds...)."""
    require_botocore()
    from tests.test_collector.botocore_support import service_model

    output = service_model(key[0]).operation_model(key[1]).output_shape
    made = _ModelAnswer(key)
    answer = made.value(output, "", ()) if output is not None else {}
    scrubber = scrub.Scrubber(account=recorder_world.ACCOUNT, mode=scrub.FIXTURE)
    kept = json.loads(scrubber.render(answer))
    assert collector.answer_changes(key, answer, kept) == []
    text = json.dumps(kept)
    assert [canary for canary in made.canaries if canary in text] == []


# ---------------------------------------------------------------------------
# The lab identity may make the collector's calls about the lab
# ---------------------------------------------------------------------------

BOUNDARY_POLICY = "arn:aws:iam::*:policy/tc_aclab_permissions_boundary"
"""The one policy the lab identity may read: the boundary, which a deploy compares."""
OPERATOR_POLICIES = (
    LAB_DIR / "iam" / "lab-operator-policy.json",
    LAB_DIR / "iam" / "lab-operator-agentcore-policy.json",
)
COLLECTOR_GRANTS: dict[str, set[str]] = {
    "CollectorAccountListings": {
        "iam:GetAccountAuthorizationDetails",
        "s3:ListAllMyBuckets",
        "dynamodb:ListTables",
    },
    "AgentCoreLists": {
        "bedrock-agentcore:ListHarnesses",
        "bedrock-agentcore:ListGateways",
        "bedrock-agentcore:ListBrowsers",
        "bedrock-agentcore:ListPolicyEngines",
        "bedrock-agentcore:ListOauth2CredentialProviders",
        "bedrock-agentcore:ListApiKeyCredentialProviders",
    },
    "LabRuntimesAndTheirEndpoints": {"bedrock-agentcore:GetResourcePolicy"},
}
"""What the collector's calls added to the operator policy, by statement: one new statement
and actions in two that were there."""
NEVER_FOR_THE_LAB: dict[tuple[str, str], str] = {
    ("bedrock-agentcore-control", "GetHarness"): "no harness; an environment map",
    ("lambda", "GetFunctionConfiguration"): "no gateway target; an environment map",
    ("bedrock-agentcore-control", "GetGateway"): "no gateway",
    ("bedrock-agentcore-control", "ListGatewayTargets"): "no gateway",
    ("bedrock-agentcore-control", "GetGatewayTarget"): "no gateway",
    ("bedrock-agentcore-control", "GetBrowser"): "no browser",
    ("bedrock-agentcore-control", "GetPolicyEngine"): "no policy engine",
    ("bedrock-agentcore-control", "ListPolicies"): "no policy engine",
    ("s3", "GetBucketPolicy"): "no bucket",
    ("dynamodb", "GetResourcePolicy"): "no table",
    ("iam", "GetPolicy"): "no managed policy attached to a role",
    ("iam", "GetPolicyVersion"): "no managed policy attached to a role",
}
"""Calls of the collector the lab identity is not given: it can create none of these, so
no resource of a run leads to them, and a grant would never be used."""


def _operator_statements() -> list[Json]:
    return [
        statement
        for path in OPERATOR_POLICIES
        for statement in json.loads(path.read_text(encoding="utf-8"))["Statement"]
    ]


def _listed(value: str | list[str]) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def _evaluated_on(service: str, operation: str, parameters: Json) -> str:
    """The resource IAM evaluates a call on, from the service reference's ARN formats."""
    spec = ALLOWLIST[(service, operation)]
    named = {
        name: value
        for name, value in parameters.items()
        if not isinstance(spec.parameters[name], (PageToken, PageSize, Fixed))
    }
    if not named:
        return "*"
    for name, value in named.items():
        if isinstance(spec.parameters[name], Arn):
            return str(value)
    scope = snapshots.action_scope(spec.iam_actions[0])
    formats = [f for kind in scope.resource_types for f in kind.arn_formats]
    if service == "s3":
        return f"arn:aws:s3:::{named['Bucket']}"
    if not formats:
        return "*"  # a listing that takes the id of what it lists the parts of
    (format_,) = [f for f in formats if f.count("${") == 4] or formats[:1]
    value = next(iter(named.values()))
    filled = format_.replace("${Partition}", "aws").replace("${Region}", recorder_world.REGION)
    filled = filled.replace("${Account}", recorder_world.ACCOUNT)
    return re.sub(r"\$\{[A-Za-z]+\}", lambda _: str(value), filled)


def _allowed(action: str, resource: str) -> bool:
    for statement in _operator_statements():
        if statement["Effect"] != "Allow" or action not in _listed(statement["Action"]):
            continue
        if "Condition" in statement:
            continue  # a call of the collector carries no request tag and no passed role
        resources = _listed(statement["Resource"])
        if resource == "*" and resources == ["*"]:
            return True
        if resource != "*" and any(iam_resource_matches(r, resource) for r in resources):
            return True
    return False


def _calls_of(entries: list[Json]) -> list[tuple[str, str, Json]]:
    from tests.test_collector.botocore_support import service_model
    from tests.test_collector.test_aws import api_parameters, operation_of

    found = []
    for entry in entries:
        service = CLI_SERVICES.get(entry["service"], entry["service"])
        model = service_model(service)
        operation = operation_of(model, entry["operation"])
        found.append(
            (
                service,
                operation,
                api_parameters(model.operation_model(operation), entry["arguments"]),
            )
        )
    return found


def test_the_lab_identity_may_make_every_call_of_the_collector_about_the_lab() -> None:
    """Each call a recording of the lab holds, action by action, on the resource AWS
    evaluates it on. The permissions boundary binds the lab's roles, not the lab identity
    (iam/README.md), so it does not stand in the way."""
    require_botocore()
    _recorder, entries = _raw(recorder_world.lab_deployment())
    checked = 0
    for service, operation, parameters in _calls_of(entries):
        resource = _evaluated_on(service, operation, parameters)
        for action in ALLOWLIST[(service, operation)].iam_actions:
            assert _allowed(action, resource), (action, resource)
            checked += 1
    assert checked == len(entries) >= 20


def test_of_every_kind_only_what_no_run_leads_to_is_not_granted() -> None:
    require_botocore()
    _recorder, entries = _raw(recorder_world.deployment())
    refused = set()
    for service, operation, parameters in _calls_of(entries):
        resource = _evaluated_on(service, operation, parameters)
        if not all(_allowed(a, resource) for a in ALLOWLIST[(service, operation)].iam_actions):
            if operation == "GetResourcePolicy" and ":gateway/" in resource:
                operation = "GetGateway"  # the policy of a gateway: no gateway either
            refused.add((service, operation))
    assert refused == set(NEVER_FOR_THE_LAB)


def test_what_was_added_for_the_collector_is_used_its_own_and_nothing_secret() -> None:
    policy = json.loads(allowlist.shipped_policy_text())
    allowed = set(_listed(policy["Statement"][0]["Action"]))
    denied = set(_listed(policy["Statement"][1]["Action"]))
    by_sid = {statement["Sid"]: statement for statement in _operator_statements()}
    added: set[str] = set()
    for sid, actions in COLLECTOR_GRANTS.items():
        assert actions <= set(_listed(by_sid[sid]["Action"])), sid
        assert "Condition" not in by_sid[sid]
        added |= actions
    assert (
        set(_listed(by_sid["CollectorAccountListings"]["Action"]))
        == (COLLECTOR_GRANTS["CollectorAccountListings"])
    )
    assert added <= allowed
    assert not added & denied
    # Every grant is used: a recording of what the lab makes reaches each of them
    require_botocore()
    _recorder, entries = _raw(recorder_world.lab_deployment())
    reached = {
        action
        for service, operation, _parameters in _calls_of(entries)
        for action in ALLOWLIST[(service, operation)].iam_actions
    }
    assert added <= reached, sorted(added - reached)
    # And nothing the lab never reaches is granted
    for service, operation in NEVER_FOR_THE_LAB:
        for action in ALLOWLIST[(service, operation)].iam_actions:
            assert not any(
                action in _listed(statement["Action"])
                and statement["Resource"] != [BOUNDARY_POLICY]
                and _listed(statement["Resource"]) != [BOUNDARY_POLICY]
                for statement in _operator_statements()
            ), action


# ---------------------------------------------------------------------------
# A recorded run of the lab, against the snapshot the collector took live (RUNBOOK step 4)
# ---------------------------------------------------------------------------

RECORDED_RUN = "THREATCODE_LAB_RECORDING"
"""The ``collector`` directory of a run, holding ``account.json`` and ``index.json`` from
``bin/record-collector.sh`` and ``snapshot.json`` from ``threatcode agentcore snapshot``."""

NOT_COMPARED: dict[str, str] = {
    "source": (
        "when, with which versions and of which account each snapshot was taken: the live "
        "one is the collector's own run, the other a replay of the recording; that the "
        "collector which ran live is the code of the replay is checked on its own"
    ),
    "the calls that name no resource of the run": (
        "the recorder asks only about the run's resources, and the collector reads the whole "
        "account; every live call that names one is compared"
    ),
    "the entries of an account-wide listing that are not the run's": (
        "the recorder keeps only the run's entries (OWNED_BY, and Recorder._cut_iam for "
        "IAM), and the same cut is made of the live listing before the two are compared"
    ),
    "the pages of a paged call, and the order of the entries of a listing": (
        "the AWS CLI joins the pages of a listing into one answer, while the collector reads "
        "pages of its own size, so the entries of the pages are compared as one set"
    ),
    "which account an account id names": (
        "the collector numbers the account ids it replaces in the order it meets them, over "
        "the whole account live and over the run's calls on replay, so both sides write "
        "every account id as <account>"
    ),
    "a text the scrubber withholds": (
        "the recording holds <withheld> where the scrubber withheld a text, and the live "
        "snapshot gets the same scrubbing before it is compared, so a difference in such a "
        "text cannot be seen"
    ),
}
"""What the comparison of a recorded run with the live snapshot leaves out, and why. It
compares the rest: for each call of the replay, the outcome and every kept value and
every withheld path, after the scrubber of the recorder (in its transcript form, which
writes no numbered stand-in) has scrubbed both sides."""

_WITHHELD_BY_THE_COLLECTOR = "withheld_by_the_collector"


def _with_withheld(page: Json) -> Any:
    """The kept data of a page, with a marker at every path the collector withheld."""
    data = copy.deepcopy(page["data"])
    for path in page.get("withheld", []):
        steps = re.findall(r"[^.\[\]]+|\[[0-9]+\]", path)
        level: Any = data
        for step in steps[:-1]:
            level = level[int(step[1:-1])] if step.startswith("[") else level.setdefault(step, {})
        last = steps[-1]
        if last.startswith("["):
            level[int(last[1:-1])] = _WITHHELD_BY_THE_COLLECTOR
        else:
            level[last] = _WITHHELD_BY_THE_COLLECTOR
    return data


def _call_key(call: Json, account: str) -> str:
    return json.dumps(
        [call["service"], call["operation"], call["parameters"]], sort_keys=True
    ).replace(account, "ACCOUNT")


def _what_it_says(call: Json, recorder: collector.Recorder) -> Json:
    """The outcome of a call and everything its pages keep, as one answer cut to the run."""
    result = call["result"]
    said: Json = {key: value for key, value in result.items() if key != "pages"}
    pages = [_with_withheld(page) for page in result.get("pages", [])]
    key = (call["service"], call["operation"])
    lab_call = collector.CALLS[key]
    if lab_call.paging is not None:
        joined: Json = {}
        for page in pages:
            for name, value in page.items():
                joined.setdefault(name, []).extend(value if isinstance(value, list) else [value])
        cut = recorder._cut(lab_call, joined)
        said["entries"] = {
            name: sorted(json.dumps(entry, sort_keys=True) for entry in entries)
            for name, entries in cut.items()
        }
    else:
        said["pages"] = pages
    return said


def recorded_run_differences(live: Json, replayed: Json, index: Json) -> list[str]:
    """What the replay of a recording and the live snapshot say differently about the
    run's resources (``NOT_COMPARED`` says what is left out)."""
    run = index["run_id"]
    recorder = collector.Recorder(
        aws_in=lambda region: None,  # type: ignore[arg-type,return-value]
        names=naming.Names(run),
        region=index["region"],
        partition=replayed["source"]["partition"],
        account="",
        say=lambda _: None,
    )
    scrubber = scrub.Scrubber(mode=scrub.TRANSCRIPT, known=(run, index["region"]))
    seen = {_call_key(call, live["source"]["account"]): call for call in live["calls"]}
    versions = (
        f"recorded with AWS CLI {index.get('aws_cli_version', 'unknown')}, replayed with "
        f"botocore {replayed['source']['botocore_version']}, live with botocore "
        f"{live['source']['botocore_version']}"
    )
    found: list[str] = []
    asked: set[str] = set()
    for call in replayed["calls"]:
        key = _call_key(call, replayed["source"]["account"])
        asked.add(key)
        where = f"{call['service']} {call['operation']} {json.dumps(call['parameters'])}"
        if key not in seen:
            found.append(f"{where}: on replay, and not made live")
            continue
        replay_says = scrubber.data(_what_it_says(call, recorder))
        live_says = scrubber.data(_what_it_says(seen[key], recorder))
        if replay_says != live_says:
            found.append(
                f"{where}: the replay says {json.dumps(replay_says, sort_keys=True)}, the "
                f"live snapshot {json.dumps(live_says, sort_keys=True)} ({versions})"
            )
    for key, call in seen.items():
        if key not in asked and (f"tc_aclab_{run}_" in key or f"tc-aclab-{run}-" in key):
            found.append(f"{call['service']} {call['operation']}: made live, not recorded")
    return found


def unexpected_gaps(live_path: Path, run: str) -> list[str]:
    """The gaps of the live snapshot that a run of the lab is not expected to have, each as
    ``threatcode agentcore snapshot`` printed it.

    Expected are denials, and only of reads about what is not the run's: the lab identity
    reads the lab's names only, so an AWS managed policy that a role outside the lab
    attaches and ThreatCode does not ship (``iam GetPolicy: denied (AccessDenied)``), or
    the policy of a bucket, a table, a secret or a repository that is not the lab's, is
    denied. A gap of any other kind, or a denial of a read about the run, is unexpected."""
    from threatcode.agentcore.collector.snapshot import Absent, Denied, Ok, load_snapshot

    snapshot = load_snapshot(live_path.read_bytes())
    found: list[str] = []
    for call in snapshot.calls:
        names_the_run = any(
            f"tc_aclab_{run}_" in text or f"tc-aclab-{run}-" in text
            for text in map(str, call.parameters.values())
        )
        if not isinstance(call.result, (Ok, Absent)) and (
            not isinstance(call.result, Denied) or names_the_run
        ):
            found.append(aws._gap_line(call))
        if call.needed_withheld:
            found.append(aws._withheld_line(call))
        if call.missing_required:
            found.append(aws._left_out_line(call))
    return found


def check_recorded_run(
    directory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """RUNBOOK step 4 on the files of one run: what fails, as lines; none is the pass."""
    index = json.loads((directory / collector.INDEX_FILE).read_text(encoding="utf-8"))
    failures = [f"the recorder: {problem}" for problem in index["problems"]]
    entries: list[Json] = json.loads(
        (directory / collector.RECORDING_FILE).read_text(encoding="utf-8")
    )
    live_path = directory / "snapshot.json"
    live = json.loads(live_path.read_text(encoding="utf-8"))
    from tests.test_collector import test_aws
    from threatcode import __version__

    # The collector that ran live is the code this replay tests
    if live["source"]["threatcode_version"] != __version__:
        failures.append(
            f"the live snapshot was taken by ThreatCode {live['source']['threatcode_version']}"
            f", and this is {__version__}"
        )
    # The Region of the run is the one the stubbed clients are made in
    monkeypatch.setattr(recorder_world, "REGION", index["region"])
    monkeypatch.setattr(test_aws, "REGION", index["region"])
    result, stubs = _replay(
        monkeypatch,
        tmp_path / "replay",
        entries,
        cli_version=index.get("aws_cli_version", "unknown"),
    )
    stubs.assert_done()
    assert_no_stub_error(result.path)
    failures += [f"the replay: {gap}" for gap in result.gaps]
    replayed = json.loads(result.path.read_text(encoding="utf-8"))
    failures += recorded_run_differences(live, replayed, index)
    failures += [f"the live snapshot: {gap}" for gap in unexpected_gaps(live_path, index["run_id"])]
    return failures


@pytest.mark.skipif(
    not os.environ.get(RECORDED_RUN), reason=f"no recorded run of the lab ({RECORDED_RUN})"
)
@pytest.mark.usefixtures("home")
def test_a_recorded_run_replays_to_what_the_collector_saw_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of RUNBOOK step 4: the recording replays complete with no edit, to what the
    collector got from AWS about the run's resources, and the live snapshot has no gap a
    run of the lab is not expected to have. It fails, and never skips, without botocore."""
    monkeypatch.setenv(REQUIRE_ENV, "1")
    failures = check_recorded_run(
        Path(os.environ[RECORDED_RUN]).expanduser(), tmp_path, monkeypatch
    )
    assert failures == [], "\n".join(failures)


def test_the_check_of_step_4_fails_without_botocore(tmp_path: Path) -> None:
    """RUNBOOK step 4 runs the check with ``THREATCODE_LAB_RECORDING`` set; where botocore
    is missing, a skip would end pytest with exit code 0, which reads as a pass."""
    import subprocess
    import sys

    from threatcode import __version__

    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "lab_without_botocore.py").write_text(
        'import sys\nsys.modules["botocore"] = None\nsys.modules["boto3"] = None\n',
        encoding="utf-8",
    )
    run = tmp_path / "collector"
    run.mkdir()
    (run / collector.INDEX_FILE).write_text(
        json.dumps({"problems": [], "region": recorder_world.REGION, "run_id": "r1a"}),
        encoding="utf-8",
    )
    (run / collector.RECORDING_FILE).write_text("[]", encoding="utf-8")
    (run / "snapshot.json").write_text(
        json.dumps({"source": {"threatcode_version": __version__}}), encoding="utf-8"
    )
    environment = {
        key: value for key, value in os.environ.items() if key not in (REQUIRE_ENV, "PYTHONPATH")
    }
    environment.update(PYTHONPATH=str(plugins), **{RECORDED_RUN: str(run)})
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            "lab_without_botocore",
            f"{Path(__file__)}::test_a_recorded_run_replays_to_what_the_collector_saw_live",
        ],
        cwd=LAB_DIR.parents[1],
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )
    assert done.returncode == 1, done.stdout + done.stderr
    assert "1 failed" in done.stdout and "skipped" not in done.stdout
    assert "botocore is not installed" in done.stdout


class _WholeAccount(collector.Recorder):
    """The collector's calls in its order (the recorder's, which the tests above hold to
    it), about the whole account: no listing is cut to the run."""

    def _cut(self, call: collector.Call, answer: Json) -> Json:
        assert call.paging is not None
        return {name: answer[name] for name in call.paging.lists if name in answer}


def _live_snapshot(
    world: dict[tuple[str, ...], Any], out: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """What ``threatcode agentcore snapshot`` writes for a deployment, as the lab identity:
    every read the deployment does not answer is denied, as the lab identity's reads of
    what is not the lab's are."""
    fakes: dict[str, FakeAws] = {}
    recorder = _WholeAccount(
        aws_in=lambda region: fakes.setdefault(
            region, FakeAws(region, world, otherwise="AccessDeniedException")
        ),
        names=naming.Names(recorder_world.RUN),
        region=recorder_world.REGION,
        partition="aws",
        account=recorder_world.ACCOUNT,
        say=lambda _: None,
    )
    recorder.collect(guard.caller_from_answer(world[("sts", "get-caller-identity")]))
    result, stubs = _replay(monkeypatch, out, json.loads(json.dumps(recorder.entries)))
    stubs.assert_done()
    return result.path


def _lab_with_neighbours() -> dict[tuple[str, ...], Any]:
    """What the lab makes, beside another run and a role outside the lab that attaches an
    AWS managed policy ThreatCode does not ship, which the lab identity may not read."""
    world = recorder_world.lab_deployment()
    page_2 = (
        "iam",
        "get-account-authorization-details",
        "--filter",
        "Role",
        "LocalManagedPolicy",
        "--marker",
        "page-2-marker",
    )
    world[page_2]["RoleDetailList"][0]["AttachedManagedPolicies"] = [
        {"PolicyName": "ThreatCodeFixtureNotVendored", "PolicyArn": recorder_world.NOT_VENDORED_ARN}
    ]
    for key in list(world):
        if key[:2] in {("iam", "get-policy"), ("iam", "get-policy-version")}:
            del world[key]
    return world


def _recorded_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    live_world: dict[tuple[str, ...], Any] | None = None,
) -> Path:
    """A run's collector directory: the recording of the lab, and the live snapshot."""
    world = _lab_with_neighbours()
    code, target, said, _fakes = _record(tmp_path, monkeypatch, world)
    assert code == guard.EXIT_OK, said
    live = _live_snapshot(live_world or world, tmp_path / "live", monkeypatch)
    (target / "snapshot.json").write_bytes(live.read_bytes())
    return target


@pytest.mark.usefixtures("home")
def test_a_recording_of_the_lab_beside_its_live_snapshot_passes_step_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _recorded_run(tmp_path, monkeypatch)
    live = json.loads((target / "snapshot.json").read_text(encoding="utf-8"))
    # The live snapshot read the whole account, with the denials the lab identity gets
    outcomes = {(c["operation"], c["result"]["outcome"]) for c in live["calls"]}
    assert ("GetPolicy", "denied") in outcomes and ("GetMemory", "denied") in outcomes
    assert check_recorded_run(target, tmp_path, monkeypatch) == []


@pytest.mark.usefixtures("home")
def test_a_recording_that_says_another_thing_than_aws_said_live_fails_step_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The divergence review V7b made: the recording's inline policy says DeleteMemory where
    the live snapshot says GetMemory. Outcomes and names agree; the content does not."""
    target = _recorded_run(tmp_path, monkeypatch)
    entries: list[Json] = json.loads(
        (target / collector.RECORDING_FILE).read_text(encoding="utf-8")
    )
    for entry in entries:
        if entry["operation"] == "get-account-authorization-details":
            role = entry["response"]["RoleDetailList"][0]
            document = json.loads(role["RolePolicyList"][0]["PolicyDocument"])
            document["Statement"][0]["Action"] = "bedrock-agentcore:DeleteMemory"
            role["RolePolicyList"][0]["PolicyDocument"] = json.dumps(document)
    (target / collector.RECORDING_FILE).write_text(json.dumps(entries), encoding="utf-8")
    failures = check_recorded_run(target, tmp_path, monkeypatch)
    assert len(failures) == 1, failures
    assert failures[0].startswith("iam GetAccountAuthorizationDetails ")
    assert "DeleteMemory" in failures[0] and "GetMemory" in failures[0]


@pytest.mark.parametrize(
    ("change", "gap"),
    [
        (
            # A read about the run that the lab identity may make, denied live
            lambda world: world.pop(
                ("bedrock-agentcore-control", "get-memory", "--memory-id", recorder_world.MEMORY)
            ),
            "bedrock-agentcore-control GetMemory: denied (AccessDeniedException)",
        ),
        (
            # A gap that is no denial, about what is not the run's
            lambda world: world.update(
                {
                    (
                        "bedrock-agentcore-control",
                        "list-agent-runtime-endpoints",
                        "--agent-runtime-id",
                        f"{recorder_world.OTHER}agent_a-RtZ0000000",
                    ): {"error": "ThrottlingException"}
                }
            ),
            "bedrock-agentcore-control ListAgentRuntimeEndpoints: throttled (ThrottlingException)",
        ),
    ],
    ids=["a denial of a read about the run", "a throttled read of another run"],
)
@pytest.mark.usefixtures("home")
def test_a_gap_a_run_of_the_lab_is_not_expected_to_have_fails_step_4(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[dict[tuple[str, ...], Any]], None],
    gap: str,
) -> None:
    """RUNBOOK step 4 expects of the live snapshot denials of reads about what is not the
    run's, and no other gap; a gap line names no resource, so the snapshot is read."""
    live_world = _lab_with_neighbours()
    change(live_world)
    target = _recorded_run(tmp_path, monkeypatch, live_world)
    failures = check_recorded_run(target, tmp_path, monkeypatch)
    assert f"the live snapshot: {gap}" in failures


@pytest.mark.usefixtures("home")
def test_a_member_botocore_does_not_model_is_named_with_both_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An AWS CLI newer than the botocore of the replay prints members botocore does not
    know; Stubber would refuse the answer without naming the member (review V7b)."""
    botocore = require_botocore()
    _recorder, entries = _raw(recorder_world.lab_deployment())
    for entry in entries:
        if entry["operation"] == "get-memory":
            entry["response"]["memory"]["newerCliMember"] = {"enabled": True}
        if entry["operation"] == "list-secrets":
            # A key of a map is data, never a member
            entry["response"]["SecretList"][0]["SecretVersionsToStages"]["qx-any-key"] = []
    with pytest.raises(pytest.fail.Exception) as failed:
        _replay(monkeypatch, tmp_path / "out", entries, cli_version="2.99.0")
    message = str(failed.value)
    assert "bedrock-agentcore-control get-memory: memory.newerCliMember" in message
    assert "qx-any-key" not in message
    assert f"botocore {botocore.__version__}" in message and "AWS CLI 2.99.0" in message
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("name", collector.FILES)
def test_a_recording_is_never_written_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """The recording of a stack that is torn down since is the only one there is."""
    target = tmp_path / "runs" / recorder_world.RUN / "collector"
    target.mkdir(parents=True)
    (target / name).write_text("earlier", encoding="utf-8")
    with pytest.raises(guard.Refusal) as refused:
        _record(tmp_path, monkeypatch, recorder_world.lab_deployment(), state=_STATE)
    assert "is not written over" in str(refused.value)
    assert _written(target) == {name: "earlier"}


_STATE: Json = {
    "version": 4,
    "resources": [
        {
            "type": "aws_iam_role",
            "instances": [
                {
                    "attributes": {
                        "arn": f"arn:aws:iam::{recorder_world.ACCOUNT}:role/"
                        f"{recorder_world.P}shared_role",
                        "description": recorder_world.CANARIES[2],
                    }
                }
            ],
        },
        {
            "type": "aws_secretsmanager_secret_version",
            "instances": [{"attributes": {"secret_string": recorder_world.CANARIES[0]}}],
        },
        {
            "type": "aws_bedrockagentcore_agent_runtime",
            "instances": [
                {
                    "attributes": {
                        "environment_variables": {"LAB_PASSWORD": recorder_world.CANARIES[1]}
                    }
                }
            ],
        },
    ],
}
"""The state of a run with Terraform, with secret values planted where a state can hold
them, and the account id."""


def test_a_state_that_is_a_symbolic_link_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The state of the run is read only where Terraform writes it, never through a link to
    another file, which could be any file of the machine (review V7b, R14)."""
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(
        json.dumps({"resources": [{"note": recorder_world.CANARIES[0]}]}), encoding="utf-8"
    )
    run_dir = tmp_path / "runs" / recorder_world.RUN
    (run_dir / "terraform").mkdir(parents=True)
    (run_dir / "terraform" / "terraform.tfstate").symlink_to(elsewhere)
    answers = recorder_world.lab_deployment()
    answers[recorder_world.STACK_CALL] = recorder_world.NO_STACK
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers)
    assert code == guard.EXIT_FAILED
    index = json.loads((target / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [
        "the Terraform state of the run is a symbolic link; it was not read"
    ]
    assert index["files"] == [collector.RECORDING_FILE]
    assert not (target / collector.STATE_FILE).exists()
    for text in _written(target).values():
        assert recorder_world.CANARIES[0] not in text


def test_a_read_asked_for_twice_is_made_and_recorded_once() -> None:
    """The collector makes each read once (``snapshot.record_key``), so the recorder does
    too, and hands back the answer it recorded (review V7b, R19)."""
    fake = FakeAws(recorder_world.REGION, recorder_world.lab_deployment())
    recorder = collector.Recorder(
        aws_in=lambda region: fake,
        names=naming.Names(recorder_world.RUN),
        region=recorder_world.REGION,
        partition="aws",
        account=recorder_world.ACCOUNT,
        say=lambda _: None,
    )
    memory = ("bedrock-agentcore-control", "GetMemory")
    first = recorder.ask(memory, memoryId=recorder_world.MEMORY)
    again = recorder.ask(memory, memoryId=recorder_world.MEMORY)
    assert first is again and first is not None
    assert len(recorder.entries) == 1
    assert [call[1] for call in fake.calls] == ["get-memory"]


@pytest.mark.parametrize(
    "where",
    [
        ("444455556666", recorder_world.REGION, "another_account"),
        (recorder_world.ACCOUNT, recorder_world.ELSEWHERE, "another_region"),
    ],
    ids=["another account", "another Region"],
)
@pytest.mark.usefixtures("home")
def test_a_function_of_another_account_or_region_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: tuple[str, str, str]
) -> None:
    """A gateway target may name a Lambda function by any ARN; the collector reads one
    account and one Region and records the call as not made, and so does the recorder,
    whatever the name of the function (review V7b, R11). The lab makes no gateway."""
    account, region, reason = where
    function = f"arn:aws:lambda:{region}:{account}:function:{recorder_world.P}tool"
    answers = recorder_world.deployment()
    target = _gateway_target(answers)
    target["targetConfiguration"]["mcp"]["lambda"]["lambdaArn"] = function
    answers.pop(
        ("lambda", "get-function-configuration", "--function-name", recorder_world.FUNCTION)
    )
    recorder, entries = _raw(answers)
    assert "get-function-configuration" not in {entry["operation"] for entry in entries}
    assert recorder.problems == []
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.gaps == (f"lambda GetFunctionConfiguration: not_made ({reason})",)


def test_a_terraform_run_keeps_its_state_scrubbed_beside_the_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = recorder_world.lab_deployment()
    answers[recorder_world.STACK_CALL] = recorder_world.NO_STACK
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers, state=_STATE)
    assert code == guard.EXIT_OK, said
    written = _written(target)
    assert set(written) == {collector.RECORDING_FILE, collector.INDEX_FILE, collector.STATE_FILE}
    index = json.loads(written[collector.INDEX_FILE])
    assert index["files"] == [collector.RECORDING_FILE, collector.STATE_FILE]
    state = json.loads(written[collector.STATE_FILE])
    role = state["resources"][0]["instances"][0]["attributes"]["arn"]
    assert role == f"arn:aws:iam::123456789012:role/{recorder_world.P}shared_role"
    for name, text in written.items():
        for planted in (*recorder_world.CANARIES, *fake_tools.IDENTIFYING):
            assert planted not in text, (name, planted)
    assert "aws_iam_role" not in written[collector.RECORDING_FILE]
    assert "describe-stacks" not in written[collector.RECORDING_FILE]


def test_a_cloudformation_run_keeps_the_record_of_its_stack_beside_the_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, target, said, _fakes = _record(tmp_path, monkeypatch, recorder_world.lab_deployment())
    assert code == guard.EXIT_OK, said
    written = _written(target)
    assert collector.STATE_FILE not in written
    stack = json.loads(written[collector.STACK_FILE])
    assert (stack["service"], stack["operation"]) == ("cloudformation", "describe-stacks")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["response"]["Stacks"][0]["Outputs"]}
    assert outputs == {
        "AgentARuntimeRef": recorder_world.RUNTIME_A,
        "InterpreterRef": recorder_world.INTERPRETER,
    }
    assert "AgentARuntimeRef" not in written[collector.RECORDING_FILE]
    assert "describe-stacks" not in written[collector.RECORDING_FILE]


@pytest.mark.parametrize("where", ["state", "stack"])
def test_a_record_of_the_lab_that_names_another_run_stops_the_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    answers = recorder_world.lab_deployment()
    state = copy.deepcopy(_STATE)
    other = f"{recorder_world.OTHER}shared_role"
    if where == "state":
        state["resources"][0]["instances"][0]["attributes"]["name"] = other
    else:
        stack = answers[recorder_world.STACK_CALL]["Stacks"][0]
        stack["Outputs"].append({"OutputKey": "Other", "OutputValue": other})
    code, target, said, _fakes = _record(tmp_path, monkeypatch, answers, state=state)
    assert code == guard.EXIT_FAILED
    assert any(line.startswith("STOPPED:") for line in said)
    assert not any("zz9" in line for line in said)
    assert not target.exists() or not list(target.iterdir())


def test_the_runbook_s_snapshot_command_is_one_the_cli_takes() -> None:
    """Parsed by the command itself, which runs nothing."""
    import shlex

    from threatcode.cli import cli

    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    lines = [line for line in runbook.splitlines() if " agentcore snapshot " in line]
    lines = [line for line in lines if not line.startswith(("-", " "))]
    assert len(lines) == 1
    words = shlex.split(lines[0].split(";", 1)[0])
    # The one environment of the prerequisites, with the aws extra
    assert words[:3] == [".venv/bin/threatcode", "agentcore", "snapshot"]
    assert ".venv/bin/pip install -e '.[aws,dev]'" in runbook
    snapshot = cli.commands["agentcore"].commands["snapshot"]  # type: ignore[attr-defined]
    context = snapshot.make_context("snapshot", words[3:])
    # The profile, the Region and the run's directory of the runbook's block of variables
    assert context.params["profile"] == "${PROFILE:?}"
    assert context.params["region"] == "${REGION:?}"
    # As a path, so that a Windows path with backslashes is the same one
    assert Path(context.params["output_path"]) == Path("${RUN_DIR:?}/collector/snapshot.json")
    assert "-k recorded_run" in runbook
    assert ".venv/bin/pytest -q -p no:cacheprovider tests/test_lab/test_recorder_collector.py" in (
        runbook
    )
    # The check selects the one test that reads the run, and no other
    selected = re.findall(
        r"^def (test_\w*recorded_run\w*)\(", Path(__file__).read_text(encoding="utf-8"), re.M
    )
    assert selected == ["test_a_recorded_run_replays_to_what_the_collector_saw_live"]
    # No ThreatCode command of the runbook runs from another environment
    for line in runbook.splitlines():
        if re.match(r"(?:[A-Z_]+=\S+ )?(?:threatcode|pytest)\b", line):
            raise AssertionError(f"a command outside .venv: {line}")


def test_the_runbook_s_step_4_states_gaps_that_can_be_told_and_its_policies_come_first() -> None:
    """A gap line names service, operation and code, never a resource (review V7b, 3), so
    the runbook states the lines it expects, in the collector's own words, and says what to
    do when they differ. The policies the recording needs are set before the deploy, while
    nothing bills (review V7b, 4)."""
    from threatcode.agentcore.collector.snapshot import Call, Denied

    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    step = runbook.split("### 4. ", 1)[1].split("\n### ", 1)[0]
    denied = Call(
        service="iam",
        operation="GetPolicy",
        parameters={"PolicyArn": "arn:aws:iam::aws:policy/AWSSupportServiceRolePolicy"},
        result=Denied(outcome="denied", code="AccessDenied"),
    )
    assert f"`{aws._gap_line(denied)}`" in step
    assert "tc_aclab_r1a_`" not in step
    assert "When the gaps differ" in step and "do not go on to step 5" in step
    for outcome in ("failed", "throttled", "truncated", "not_made", "withheld", "left out"):
        assert f"`{outcome}`" in step, outcome
    assert "administrator" not in step
    prerequisites = runbook.split("## Prerequisites", 1)[1].split("\n## ", 1)[0]
    assert "before the first deploy" in prerequisites
    for added in COLLECTOR_GRANTS:
        assert f"`{added}`" in prerequisites, added

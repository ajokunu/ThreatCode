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
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from labkit import collector, guard, naming, runner

from tests.test_collector.botocore_support import require_botocore
from tests.test_collector.test_aws import (  # noqa: F401 - fixtures, used by name
    CLI_SERVICES,
    NOW,
    PROFILE,
    Stubs,
    assert_no_stub_error,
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
        (settings.run_dir / "terraform" / "terraform.tfstate").write_text(json.dumps(state))
    said: list[str] = []
    code = collector.record(settings, say=said.append)
    return code, settings.run_dir / "collector", said, fakes


def _replay(
    monkeypatch: pytest.MonkeyPatch, out: Path, entries: list[Json]
) -> tuple[aws.Result, Stubs]:
    require_botocore()
    stubs = Stubs(queues(entries))
    stubs.install(monkeypatch)
    out.mkdir(mode=0o700)
    result = aws.take_snapshot(
        profile=PROFILE,
        region=recorder_world.REGION,
        output=out / "snap.json",
        allow_inside_git=False,
        keep_account_ids=False,
        say=lambda _: None,
        now=NOW,
    )
    return result, stubs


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
    entries: list[Json] = json.loads((target / collector.RECORDING_FILE).read_text())
    index = json.loads((target / collector.INDEX_FILE).read_text())
    assert index["problems"] == [] and index["calls"] == len(entries)
    assert index["files"] == [collector.RECORDING_FILE, collector.STACK_FILE]
    assert {entry["recorded_utc"] for entry in entries} == {index["recorded_utc"]}
    # The lab's record of its stack is beside the recording, never in it
    assert "describe-stacks" not in {entry["operation"] for entry in entries}
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.exit_code == aws.EXIT_COMPLETE, result
    snapshot = json.loads(result.path.read_text())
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
        assert (target / name).stat().st_mode & 0o777 == 0o600
    for line in said:
        for planted in (*recorder_world.CANARIES, *fake_tools.IDENTIFYING, "zz9"):
            assert planted not in line


def test_an_error_of_aws_is_recorded_by_its_code_without_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, target, said, _fakes = _record(tmp_path, monkeypatch, recorder_world.lab_deployment())
    assert code == guard.EXIT_OK, said
    entries = json.loads((target / collector.RECORDING_FILE).read_text())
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
    index = json.loads((target / collector.INDEX_FILE).read_text())
    assert index["problems"] == ["bedrock-agentcore-control list-harnesses: AccessDeniedException"]
    entries = json.loads((target / collector.RECORDING_FILE).read_text())
    assert [e for e in entries if e["operation"] == "list-harnesses"][0]["error_code"] == (
        "AccessDeniedException"
    )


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
    index = json.loads((target / collector.INDEX_FILE).read_text())
    assert index["problems"] == [
        f"{ac} get-memory: the scrubber changed a value the call carries, so the recording "
        "cannot replay it"
    ]


def test_a_member_name_the_scrubber_withholds_is_a_problem(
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
    index = json.loads((target / collector.INDEX_FILE).read_text())
    assert index["problems"] == [
        "bedrock-agentcore-control get-agent-runtime: the scrubber withheld the name of a "
        "member or a map key of the answer, so the recording cannot replay it as AWS gave it"
    ]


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


def _outcomes(path: Path, account: str) -> dict[str, tuple[str, str]]:
    """Each call of a snapshot, its account id written as ``ACCOUNT``, with its outcome."""
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    replaced = snapshot["source"]["account"]
    found: dict[str, tuple[str, str]] = {}
    for call in snapshot["calls"]:
        result = call["result"]
        key = json.dumps(
            [call["service"], call["operation"], call["parameters"]], sort_keys=True
        ).replace(replaced, account)
        found[key] = (result["outcome"], result.get("code") or result.get("reason") or "")
    return found


def _listed_names(path: Path, run: str) -> set[str]:
    """Every name, id and ARN of the run that a page of a snapshot holds."""
    text = path.read_text(encoding="utf-8")
    return set(re.findall(rf"(?:tc_aclab_{run}_|tc-aclab-{run}-)[A-Za-z0-9_-]+", text))


@pytest.mark.skipif(
    not os.environ.get(RECORDED_RUN), reason=f"no recorded run of the lab ({RECORDED_RUN})"
)
@pytest.mark.usefixtures("home")
def test_a_recorded_run_replays_to_what_the_collector_saw_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass of RUNBOOK step 4: the recording replays with no edit, and to the calls and
    outcomes the collector got from AWS for the run's resources."""
    directory = Path(os.environ[RECORDED_RUN]).expanduser()
    index = json.loads((directory / collector.INDEX_FILE).read_text(encoding="utf-8"))
    assert index["problems"] == [], index["problems"]
    entries: list[Json] = json.loads((directory / collector.RECORDING_FILE).read_text())
    live = directory / "snapshot.json"
    from tests.test_collector import test_aws

    # The Region of the run is the one the stubbed clients are made in
    monkeypatch.setattr(recorder_world, "REGION", index["region"])
    monkeypatch.setattr(test_aws, "REGION", index["region"])
    result, stubs = _replay(monkeypatch, tmp_path / "out", entries)
    stubs.assert_done()
    assert_no_stub_error(result.path)
    assert result.exit_code == aws.EXIT_COMPLETE, result.gaps
    # The collector that ran live is the code this replay tested
    from threatcode import __version__

    assert json.loads(live.read_text())["source"]["threatcode_version"] == __version__
    replayed = _outcomes(result.path, "ACCOUNT")
    seen = _outcomes(live, "ACCOUNT")
    run = index["run_id"]
    # Every call of the replay was made live, with the same outcome
    for key, outcome in replayed.items():
        assert seen.get(key) == outcome, key
    # Every live call that names a resource of the run is in the recording
    for key, outcome in seen.items():
        if f"tc_aclab_{run}_" in key or f"tc-aclab-{run}-" in key:
            assert replayed.get(key) == outcome, key
    # And the run's resources the collector saw live are the ones recorded
    assert _listed_names(result.path, run) == _listed_names(live, run)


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
    lines = [line for line in runbook.splitlines() if line.startswith("threatcode agentcore ")]
    assert len(lines) == 1
    words = shlex.split(lines[0].split(";", 1)[0])
    assert words[:3] == ["threatcode", "agentcore", "snapshot"]
    snapshot = cli.commands["agentcore"].commands["snapshot"]  # type: ignore[attr-defined]
    context = snapshot.make_context("snapshot", words[3:])
    assert context.params["profile"] == "tc-lab" and context.params["region"] == "us-west-2"
    assert str(context.params["output_path"]).endswith("/r1a/collector/snapshot.json")
    assert "-k recorded_run" in runbook
    assert (
        "test_a_recorded_run_replays_to_what_the_collector_saw_live" in Path(__file__).read_text()
    )

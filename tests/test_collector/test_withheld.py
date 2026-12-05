"""A value the analysis needs that redaction withheld (review U-3).

Redaction withholds a value that does not fit its kind: a policy document that is no
JSON object, an ARN that is no ARN. When the value is one the analysis cannot do
without (``allowlist.NEEDED``: every policy document and Cedar statement, what names a
role and its policies in the read of IAM, and the execution role of each entry and
target), the collection is incomplete, the converter states a not-collected gap of the
first class, and the scan lists it as such and ends with code 3. The unknown value is
never explained with the wording of a plan ("known only after apply").

Each case takes a fixture snapshot (``tests/fixtures/agentcore_snapshot``), with the
values no fixture holds added in the shapes the collector keeps, and withholds one
needed value at a time, as ``redact_answer`` would have written it.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector.allowlist import NAMING, leaf_paths, spec_for
from threatcode.agentcore.collector.convert import WITHHELD, convert
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.cli import cli
from threatcode.ir.resolved import ListValue, MapValue, Scalar, Unknown, UnknownReason, Value
from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser, mark_not_collected
from threatcode.parsers.terraform_plan import TerraformPlanParser
from threatcode.pipeline import EXIT_USAGE as EXIT_INCOMPLETE_SCAN

ACCOUNT = cases.ACCOUNT
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/research-extra"
BOUNDARY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/research-boundary"
DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "secretsmanager:ListSecrets", "Resource": "*"}],
}
PLAN_WORDING = "known only after apply"

Json = dict[str, Any]


def fixture(case: str) -> Json:
    loaded: Json = json.loads(cases.path_of(case).read_text(encoding="utf-8"))
    return loaded


def calls(snapshot: Json, operation: str) -> Iterator[Json]:
    for call in snapshot["calls"]:
        if call["operation"] == operation:
            yield call


def augmented() -> Json:
    """``harness_engine_browser`` with a customer managed policy, a permissions boundary
    and a policy of the other definition kind, which no fixture holds."""
    snapshot = fixture("harness_engine_browser")
    (details,) = calls(snapshot, "GetAccountAuthorizationDetails")
    data = details["result"]["pages"][0]["data"]
    data["Policies"] = [
        {
            "PolicyName": "research-extra",
            "Arn": POLICY_ARN,
            "DefaultVersionId": "v2",
            "PolicyVersionList": [
                {"VersionId": "v2", "IsDefaultVersion": True, "Document": copy.deepcopy(DOCUMENT)}
            ],
        }
    ]
    role = data["RoleDetailList"][0]
    role.setdefault("AttachedManagedPolicies", []).append({"PolicyArn": POLICY_ARN})
    role["PermissionsBoundary"] = {
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": BOUNDARY_ARN,
    }
    (policies,) = calls(snapshot, "ListPolicies")
    listed = policies["result"]["pages"][0]["data"]["policies"]
    other = copy.deepcopy(listed[0])
    other["policyId"] = "other_kind-0a1b2c3d4e"
    other["policyArn"] = listed[0]["policyArn"].rsplit("/", 1)[0] + "/other_kind-0a1b2c3d4e"
    other["definition"] = {"policy": {"statement": "permit(principal, action, resource);"}}
    listed.append(other)
    agentcore = f"arn:aws:bedrock-agentcore:{cases.REGION}:{ACCOUNT}:"
    for operation, member, arn_name, arn in (
        (
            "ListWorkloadIdentities",
            "workloadIdentities",
            "workloadIdentityArn",
            "workload-identity-directory/default/workload-identity/research",
        ),
        (
            "ListOauth2CredentialProviders",
            "credentialProviders",
            "credentialProviderArn",
            "token-vault/default/oauth2credentialprovider/research",
        ),
        (
            "ListApiKeyCredentialProviders",
            "credentialProviders",
            "credentialProviderArn",
            "token-vault/default/apikeycredentialprovider/research",
        ),
    ):
        (call,) = calls(snapshot, operation)
        call["result"]["pages"][0]["data"][member] = [
            {"name": "research", arn_name: f"{agentcore}{arn}"}
        ]
    return snapshot


def with_memory_role() -> Json:
    snapshot = fixture("shared_wildcard_role")
    for call in calls(snapshot, "GetMemory"):
        memory = call["result"]["pages"][0]["data"]["memory"]
        memory["memoryExecutionRoleArn"] = f"arn:aws:iam::{ACCOUNT}:role/memory-role"
    for call in calls(snapshot, "ListAgentRuntimeEndpoints"):
        for endpoint in call["result"]["pages"][0]["data"]["runtimeEndpoints"]:
            # An endpoint that is being updated serves the version it is updated to
            endpoint["targetVersion"] = endpoint["liveVersion"]
    return snapshot


def subjects() -> Iterator[Json]:
    yield augmented()
    yield with_memory_role()
    for directory in sorted(cases.FIXTURES.iterdir()):
        yield fixture(directory.name)


def _first_at(value: object, parts: list[str], at: str) -> str | None:
    """The first concrete path (with indexes) that holds a value at the keep path."""
    if not parts:
        return at if value is not None else None
    head, rest = parts[0], parts[1:]
    is_list = head.endswith("[]")
    name = head[:-2] if is_list else head
    if not isinstance(value, dict) or value.get(name) is None:
        return None
    member = value[name]
    where = f"{at}.{name}" if at else name
    if not is_list:
        return _first_at(member, rest, where)
    for index, item in enumerate(member if isinstance(member, list) else []):
        found = _first_at(item, rest, f"{where}[{index}]")
        if found is not None:
            return found
    return None


def _remove(data: Json, concrete: str) -> None:
    *heads, last = re.findall(r"[^.\[\]]+|\[[0-9]+\]", concrete)
    current: Any = data
    for part in heads:
        current = current[int(part[1:-1])] if part.startswith("[") else current[part]
    if last.startswith("["):
        current[int(last[1:-1])] = None
    else:
        del current[last]


def withhold(page: Json, concrete: str) -> None:
    """Withhold the value at ``concrete`` of a kept page as redaction writes it: the value
    goes, and so does every withheld path under it, which redaction never records."""
    _remove(page["data"], concrete)
    under = (f"{concrete}.", f"{concrete}[")
    page["withheld"] = [
        *(path for path in page["withheld"] if not path.startswith(under)),
        concrete,
    ]


def withheld_case(service: str, operation: str, path: str) -> tuple[Json, str]:
    """A snapshot in which the value at ``path`` of one answer was withheld."""
    for snapshot in subjects():
        for call in snapshot["calls"]:
            if (call["service"], call["operation"]) != (service, operation):
                continue
            for page in call["result"].get("pages", []):
                concrete = _first_at(page["data"], path.split("."), "")
                if concrete is None:
                    continue
                withhold(page, concrete)
                return snapshot, concrete
    raise AssertionError(f"no fixture holds {operation} {path}")


NEEDED_PATHS = sorted((key, path) for key, paths in NAMING.items() for path in paths)
"""The needed values whose gap the converter states where it writes them; every other
needed value is held by ``test_follow_ups``, through the collector itself."""


def unknowns(value: Value | None) -> Iterator[Unknown]:
    if isinstance(value, Scalar):
        yield from (part for part in value.segments if isinstance(part, Unknown))
    elif isinstance(value, ListValue):
        for item in value.items:
            yield from unknowns(item)
        yield from unknowns(value.rest)
    elif isinstance(value, MapValue):
        for _, item in value.entries:
            yield from unknowns(item)
        yield from unknowns(value.rest)


@pytest.mark.parametrize(
    ("key", "path"), NEEDED_PATHS, ids=[f"{key[1]}:{path}" for key, path in NEEDED_PATHS]
)
def test_a_needed_value_withheld_is_a_first_class_gap_and_never_plan_wording(
    key: tuple[str, str], path: str
) -> None:
    snapshot, concrete = withheld_case(*key, path)
    raw = json.dumps(snapshot).encode()
    loaded = load_snapshot(raw)
    assert not loaded.complete
    (call,) = [
        call
        for call in loaded.calls
        if (call.service, call.operation) == key and call.needed_withheld
    ]
    assert call.needed_withheld == (path,)
    converted = convert(loaded)
    assert [gap for gap in converted.gaps if WITHHELD in gap.sentence], concrete
    assert (
        # Read as the snapshot parser reads it, with the resolution on (1.0.0 resolves a plan
        # only when it holds an AgentCore resource)
        mark_not_collected(
            TerraformPlanParser(resolve=True).parse(converted.plan), converted.not_collected
        )
        == ()
    )
    parsed = AgentCoreSnapshotParser().parse(raw)
    by_address = {resource.address: resource for resource in parsed.resources}
    for value in converted.not_collected:
        found = list(unknowns(by_address[value.address].resolution.attribute(value.path)))
        assert found, value
        assert all(part.reason is UnknownReason.NOT_COLLECTED for part in found), value
        assert all(PLAN_WORDING not in part.explanation for part in found)


def test_a_value_of_an_environment_map_withheld_leaves_the_collection_complete() -> None:
    """A value of an environment map is withheld by design (amendment A4), so it is not
    needed, while the map as a whole and every other kept value of the answer are."""
    spec = spec_for("bedrock-agentcore-control", "GetAgentRuntime")
    from threatcode.agentcore.collector.allowlist import needed_withheld

    assert needed_withheld(spec, ["environmentVariables.MEMORY_ID"]) == ()
    for path in (
        "environmentVariables",
        "agentRuntimeArtifact.containerConfiguration.containerUri",
        "networkConfiguration.networkMode",
    ):
        assert needed_withheld(spec, [path]) == (path,)


@pytest.mark.parametrize(
    "path",
    [
        "RoleDetailList[].AssumeRolePolicyDocument",
        "RoleDetailList[].RolePolicyList[].PolicyDocument",
        "RoleDetailList[].Arn",
        "Policies[].PolicyVersionList[].Document",
        "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn",
    ],
)
def test_a_scan_of_a_withheld_iam_value_is_incomplete_and_names_it(
    path: str, tmp_path: Path
) -> None:
    snapshot, _ = withheld_case("iam", "GetAccountAuthorizationDetails", path)
    source = tmp_path / "snapshot.json"
    source.write_text(json.dumps(snapshot), encoding="utf-8")
    report = tmp_path / "report.json"
    done = CliRunner().invoke(
        cli, ["scan", str(source), "--no-llm", "-f", "json", "-o", str(report)]
    )
    assert done.exit_code == EXIT_INCOMPLETE_SCAN, done.output
    text = report.read_text(encoding="utf-8")
    assert PLAN_WORDING not in text and PLAN_WORDING not in done.output
    entries = json.loads(text)["not_evaluable"]
    collected = [entry for entry in entries if entry["reason"] == "not_collected"]
    assert collected and all(WITHHELD in entry["detail"] for entry in collected)
    assert all(entry["reason_class"] == "input_not_analyzed" for entry in collected)


@pytest.mark.parametrize(
    ("operation", "concrete", "attribute"),
    [
        ("GetAccountAuthorizationDetails", "RoleDetailList[0].RolePolicyList", "inline_policy"),
        (
            "GetAccountAuthorizationDetails",
            "RoleDetailList[0].AttachedManagedPolicies",
            "managed_policy_arns",
        ),
        (
            "GetAccountAuthorizationDetails",
            "RoleDetailList[0].PermissionsBoundary",
            "permissions_boundary",
        ),
        ("GetAccountAuthorizationDetails", "RoleDetailList", None),
        ("GetAccountAuthorizationDetails", "Policies", None),
        ("ListSecrets", "SecretList", None),
    ],
)
def test_a_list_or_block_withheld_whole_is_unknown_never_empty(
    operation: str, concrete: str, attribute: str | None
) -> None:
    snapshot = augmented()
    (call,) = calls(snapshot, operation)
    page = call["result"]["pages"][0]
    _remove(page["data"], concrete)
    page["withheld"] = [*page["withheld"], concrete]
    loaded = load_snapshot(json.dumps(snapshot).encode())
    assert not loaded.complete
    converted = convert(loaded)
    assert [gap for gap in converted.gaps if WITHHELD in gap.sentence]
    if attribute is not None:
        name = page["data"]["RoleDetailList"][0]["RoleName"]
        (role,) = [
            change
            for change in converted.plan["resource_changes"]  # type: ignore[union-attr]
            if change["type"] == "aws_iam_role" and change["change"]["after"]["name"] == name
        ]
        assert role["change"]["after_unknown"][attribute] is True
        assert attribute not in role["change"]["after"]


def _positions(value: object, leaves: frozenset[str], at: str = "") -> Iterator[str]:
    """Every concrete path of a kept page that redaction can withhold: each member and
    each item of each list, down to a leaf of the keep-list and not into it."""
    if re.sub(r"\[[0-9]+\]", "[]", at) in leaves:
        return
    if isinstance(value, dict):
        for name, member in value.items():
            where = f"{at}.{name}" if at else name
            yield where
            yield from _positions(member, leaves, where)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if item is not None:
                yield f"{at}[{index}]"
                yield from _positions(item, leaves, f"{at}[{index}]")


def _environment_value(spec_key: tuple[str, str], concrete: str) -> bool:
    general = re.sub(r"\[[0-9]+\]", "[]", concrete)
    maps = {
        ("bedrock-agentcore-control", "GetAgentRuntime"): "environmentVariables.",
        ("bedrock-agentcore-control", "GetHarness"): "harness.environmentVariables.",
        ("lambda", "GetFunctionConfiguration"): "Environment.Variables.",
    }
    prefix = maps.get(spec_key)
    return prefix is not None and general.startswith(prefix)


def every_withholding() -> Iterator[tuple[str, int, int, str]]:
    """Each complete subject snapshot, call, page and position, once per keep path."""
    seen: set[tuple[tuple[str, str], str]] = set()
    for number, snapshot in enumerate(subjects()):
        if not load_snapshot(json.dumps(snapshot).encode()).complete:
            continue
        for index, call in enumerate(snapshot["calls"]):
            key = (call["service"], call["operation"])
            leaves = frozenset(path for path, _ in leaf_paths(spec_for(*key).tree))
            for page_number, page in enumerate(call["result"].get("pages", [])):
                for concrete in _positions(page["data"], leaves):
                    general = re.sub(r"\[[0-9]+\]", "[]", concrete)
                    if (key, general) in seen:
                        continue
                    seen.add((key, general))
                    yield f"{number}", index, page_number, concrete


WITHHOLDINGS = list(every_withholding())


@pytest.mark.parametrize(("subject", "call", "page", "concrete"), WITHHOLDINGS)
def test_the_collector_and_the_scan_agree_on_what_a_withheld_value_leaves_out(
    subject: str, call: int, page: int, concrete: str
) -> None:
    """A withheld value leaves the snapshot incomplete exactly when the converter states a
    gap for it, and every snapshot so written is scanned without an error."""
    snapshot = list(subjects())[int(subject)]
    base = convert(load_snapshot(json.dumps(snapshot).encode()))
    entry = snapshot["calls"][call]
    kept = entry["result"]["pages"][page]
    withhold(kept, concrete)
    raw = json.dumps(snapshot).encode()
    try:
        loaded = load_snapshot(raw)
    except Exception:  # noqa: BLE001 - a position redaction never writes as withheld
        pytest.skip("not a position redaction withholds")
    converted = convert(loaded)
    plan = TerraformPlanParser().parse(converted.plan)
    assert mark_not_collected(plan, converted.not_collected) == ()
    added = [gap for gap in converted.gaps if gap not in base.gaps]
    key = (entry["service"], entry["operation"])
    if _environment_value(key, concrete):
        assert loaded.complete and not added
    else:
        assert loaded.complete == (not added), (key, concrete, [g.sentence for g in added])
    AgentCoreSnapshotParser().parse(raw)

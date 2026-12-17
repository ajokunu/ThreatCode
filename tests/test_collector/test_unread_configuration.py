"""An agent whose configuration, or what could name its own, was not collected.

An agent's environment values and its container URI tell its own resources from others
(``access.ownership``). In a snapshot the collector keeps an environment value only when
it equals the name, id or ARN of a resource collected in the same run (amendment A4 of
the collector's plan), so a value it withheld equals none of those: it is proof against
a resource only where all of that resource's identifiers were collected. Where the map
as a whole, a value of it, or the container URI was not collected, whose resource a
target is cannot be told for every target it could have named: the path is reported,
never dropped, at conditional certainty at most, under a ``not_own`` assumption that says
what was not collected, and the reach row says the same (``access.UnreadConfiguration``).

A value that is unknown for any other reason (a parameter of a template, a value a plan
computes) changes nothing.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_agentcore.scope_support import only_scope
from tests.test_collector import snapshot_cases as cases
from tests.test_collector.test_aws import (  # noqa: F401 - fixtures, used by name
    home,
    no_network,
    quiet_loggers_reset,
)
from tests.test_collector.test_follow_ups import collect
from threatcode.agentcore import access
from threatcode.agentcore.access import (
    NAMED_BY_A_COLLECTED_VALUE,
    Ownership,
    StatedNames,
    Target,
    TargetKind,
    unread_configuration,
)
from threatcode.agentcore.access_scope import AccessScope
from threatcode.agentcore.collector.allowlist import RESOURCE_NAMES
from threatcode.cli import cli
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import ListValue, MapValue, Scalar, Unknown, UnknownReason, Value
from threatcode.parsers import detect_and_parse

Json = dict[str, Any]

BILLING = "aws_bedrockagentcore_agent_runtime.billing_agent"
SUPPORT = "aws_bedrockagentcore_agent_runtime.support_agent"
BILLING_MEMORY = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
SUPPORT_MEMORY = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"
BILLING_MEMORY_ID = "billing_memory-AbCdEf1234"
REPOSITORIES = ("aws_ecr_repository.agents_billing", "aws_ecr_repository.agents_support")
TAKEN = "is the agent's own cannot be told, and it is taken not to be."


def _fixture() -> Json:
    data: Json = json.loads(cases.path_of("shared_wildcard_role").read_text(encoding="utf-8"))
    return data


def _withhold_in_runtimes(data: Json, path: str) -> Json:
    """``data`` with ``path`` of every GetAgentRuntime answer withheld."""
    data = copy.deepcopy(data)
    *heads, last = path.split(".")
    for call in data["calls"]:
        if call["operation"] != "GetAgentRuntime":
            continue
        for page in call["result"]["pages"]:
            current = page["data"]
            for head in heads:
                current = current[head]
            current.pop(last)
            page["withheld"] = sorted(
                {*(w for w in page["withheld"] if not w.startswith(f"{path}.")), path}
            )
    return data


def _scan(data: Json, tmp_path: Path) -> tuple[int, Json]:
    path = tmp_path / f"snapshot-{len(list(tmp_path.iterdir()))}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", "--no-llm", "-f", "json", str(path)])
    text = result.output[result.output.index("{") :]
    report: Json = json.JSONDecoder().raw_decode(text)[0]
    return result.exit_code, report


def _paths(report: Json) -> dict[tuple[str, str, str], Json]:
    return {
        (threat["rule_id"], threat["agent_path"]["entry"], threat["agent_path"]["target"]): threat
        for threat in report["threats"]
        if threat.get("agent_path")
    }


def _row(report: Json, agent: str, target: str, capability: str) -> Json:
    (radius,) = (r for r in report["agent_blast_radius"] if r["agent"] == agent)
    (row,) = (r for r in radius["reach"] if r["target"] == target and r["capability"] == capability)
    return row


def _not_own(threat: Json) -> str:
    (text,) = (
        a["text"] for a in threat["agent_path"]["hops"][-1]["assumptions"] if a["kind"] == "not_own"
    )
    return str(text)


# -- The memory whose name an agent's environment held, and whose read was denied ---------------


pytestmark = pytest.mark.usefixtures("home")


def _named_by_name_and_denied() -> cases.Recorder:
    """shared_wildcard_role, where the billing agent's MEMORY_ID holds its memory's NAME and
    GetMemory of that memory is denied: the collector has no name to match the value with."""
    recorder = cases.shared_wildcard_role(billing_memory="billing_memory")
    recorder.calls = [
        call
        for call in recorder.calls
        if not (
            call.operation == "GetMemory" and call.parameters.get("memoryId") == BILLING_MEMORY_ID
        )
    ]
    recorder.failed(
        "denied", "AccessDeniedException", cases.AC, "GetMemory", memoryId=BILLING_MEMORY_ID
    )
    return recorder


def test_a_memory_named_by_its_name_whose_read_was_denied_is_not_reported_as_not_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Through the real collector (Stubber) and the command line. Before, the billing
    agent's paths to its own memory were reported definite and HIGH, "not its own"."""
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    monkeypatch.setitem(cases.CASES, "named_by_name", _named_by_name_and_denied)
    with monkeypatch.context() as patch:
        whole = collect(patch, out, "shared_wildcard_role", None)
    with monkeypatch.context() as patch:
        named = collect(patch, out, "named_by_name", None)
    written = json.loads(named.raw)
    (runtime,) = (
        page
        for call in written["calls"]
        if call["operation"] == "GetAgentRuntime"
        for page in call["result"]["pages"]
        if "environmentVariables.MEMORY_ID" in page["withheld"]
    )
    assert "MEMORY_ID" not in runtime["data"].get("environmentVariables", {})
    code, report = _scan(written, tmp_path)
    assert code == 2  # 1.0.0's exit for an incomplete scan (the branch's 3)
    _, complete = _scan(json.loads(whole.raw), tmp_path)
    paths = _paths(report)
    assert set(paths) >= set(_paths(complete))
    for rule in ("AGENTCORE_PATH_MEMORY_READ", "AGENTCORE_PATH_MEMORY_WRITE"):
        threat = paths[(rule, BILLING, BILLING_MEMORY)]
        assert threat["agent_path"]["certainty"] == "conditional"
        assert threat["severity"] == "medium"
        text = _not_own(threat)
        assert text == (
            f"The values of the environment variables API_TOKEN and MEMORY_ID of {BILLING} "
            f"were not collected, and neither was the name of {BILLING_MEMORY}, so whether "
            f"{BILLING_MEMORY} {TAKEN}"
        )
        assert "may not be its own" in threat["description"]
        capability = "memory.read" if rule.endswith("READ") else "memory.write"
        row = _row(report, BILLING, BILLING_MEMORY, capability)
        assert row["certainty"] == "conditional" and row["own"] is False
        assert row["own_undetermined"] == text
        # The support agent's own memory, named by its id, is its own still
        assert (rule, SUPPORT, SUPPORT_MEMORY) not in paths
        # And the other agent's memory, whose name was collected, is as it was
        assert paths[(rule, BILLING, SUPPORT_MEMORY)]["agent_path"]["certainty"] == "definite"


# -- The environment and the container URI withheld as a whole -------------------------------


def test_an_environment_not_collected_leaves_every_memory_s_owner_undetermined(
    tmp_path: Path,
) -> None:
    code, report = _scan(_withhold_in_runtimes(_fixture(), "environmentVariables"), tmp_path)
    assert code == 2  # 1.0.0's exit for an incomplete scan (the branch's 3)
    paths = _paths(report)
    for agent in (BILLING, SUPPORT):
        for memory in (BILLING_MEMORY, SUPPORT_MEMORY):
            threat = paths[("AGENTCORE_PATH_MEMORY_READ", agent, memory)]
            assert threat["agent_path"]["certainty"] == "conditional"
            assert _not_own(threat) == (
                f"The environment variables of {agent} were not collected, so whether "
                f"{memory} {TAKEN}"
            )
    # Nothing a value could name stays definite; an agent is never another's own
    assert {key[0] for key, t in paths.items() if t["agent_path"]["certainty"] == "definite"} == {
        "AGENTCORE_PATH_RUNTIME_INVOKE"
    }


def test_a_container_uri_not_collected_leaves_every_repository_s_owner_undetermined(
    tmp_path: Path,
) -> None:
    data = _withhold_in_runtimes(
        _fixture(), "agentRuntimeArtifact.containerConfiguration.containerUri"
    )
    code, report = _scan(data, tmp_path)
    assert code == 2  # 1.0.0's exit for an incomplete scan (the branch's 3)
    paths = _paths(report)
    for agent in (BILLING, SUPPORT):
        for repository in REPOSITORIES:
            threat = paths[("AGENTCORE_PATH_IMAGE_PULL", agent, repository)]
            assert threat["agent_path"]["certainty"] == "conditional"
            assert _not_own(threat) == (
                f"The container URI of {agent} was not collected, so whether {repository} {TAKEN}"
            )
    # The memories are told apart as before: the environment was collected
    _, complete = _scan(_fixture(), tmp_path)
    memory = {key: t for key, t in _paths(complete).items() if "MEMORY" in key[0]}
    assert {key: paths[key]["agent_path"]["certainty"] for key in memory} == {
        key: t["agent_path"]["certainty"] for key, t in memory.items()
    }


def test_a_complete_snapshot_is_unchanged(tmp_path: Path) -> None:
    """Every value the collector withheld by design (the API_TOKEN of each agent) is proof
    against every memory, whose identifiers were all collected."""
    _, report = _scan(_fixture(), tmp_path)
    for (rule, _, _), threat in _paths(report).items():
        if "MEMORY" in rule or "IMAGE" in rule:
            assert threat["agent_path"]["certainty"] == "definite"
        assert not [
            a for a in threat["agent_path"]["hops"][-1]["assumptions"] if a["kind"] == "not_own"
        ]


# -- What is not collected, and what is unknown for another reason -----------------------------


def _runtime_graph(data: Json, tmp_path: Path) -> AccessScope:
    """The snapshot's input as the analysis reads it (``InfraGraph.access_scopes``)."""
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return only_scope(InfraGraph.from_parsed(detect_and_parse(path)))


def _with_reason(value: Value | None, reason: UnknownReason) -> Value | None:
    if isinstance(value, Scalar):
        return Scalar(
            tuple(
                replace(segment, reason=reason) if isinstance(segment, Unknown) else segment
                for segment in value.segments
            )
        )
    if isinstance(value, ListValue):
        return ListValue(
            tuple(_with_reason(item, reason) for item in value.items),  # type: ignore[misc]
            _with_reason(value.rest, reason),  # type: ignore[arg-type]
        )
    if isinstance(value, MapValue):
        return MapValue(
            tuple((key, _with_reason(item, reason)) for key, item in value.entries),  # type: ignore[misc]
            _with_reason(value.rest, reason),  # type: ignore[arg-type]
        )
    return value


@pytest.mark.parametrize(
    "reason", [reason for reason in UnknownReason if reason is not UnknownReason.NOT_COLLECTED]
)
def test_a_value_unknown_for_another_reason_changes_nothing(
    reason: UnknownReason, tmp_path: Path
) -> None:
    data = _withhold_in_runtimes(_fixture(), "environmentVariables")
    data = _withhold_in_runtimes(data, "agentRuntimeArtifact.containerConfiguration.containerUri")
    graph = _runtime_graph(data, tmp_path)
    node = graph.nodes[BILLING]
    assert unread_configuration(BILLING, node, graph) is not None
    assert node.resolution.resolved is not None
    node.resolution.resolved = _with_reason(node.resolution.resolved, reason)  # type: ignore[assignment]
    assert unread_configuration(BILLING, node, graph) is None


def test_what_was_not_collected_is_read_from_the_node(tmp_path: Path) -> None:
    graph = _runtime_graph(_fixture(), tmp_path)
    found = unread_configuration(BILLING, graph.nodes[BILLING], graph)
    assert found is not None
    assert (found.environment, found.withheld, found.container_uri) == (
        False,
        ("API_TOKEN",),
        False,
    )
    graph = _runtime_graph(_withhold_in_runtimes(_fixture(), "environmentVariables"), tmp_path)
    found = unread_configuration(BILLING, graph.nodes[BILLING], graph)
    assert found is not None and found.environment and not found.container_uri
    graph = _runtime_graph(_withhold_in_runtimes(_fixture(), "agentRuntimeArtifact"), tmp_path)
    found = unread_configuration(BILLING, graph.nodes[BILLING], graph)
    assert found is not None and found.container_uri


def _target(address: str, kind: str, external: bool = False) -> Target:
    return Target(address, TargetKind.EXTERNAL if external else TargetKind.NODE, kind)


def test_doubt_is_asked_of_targets_not_own_only(tmp_path: Path) -> None:
    graph = _runtime_graph(_withhold_in_runtimes(_fixture(), "environmentVariables"), tmp_path)
    own = access.ownership(
        access.EntryPoint(BILLING, access.EntryKind.RUNTIME), graph, StatedNames(graph)
    )
    assert isinstance(own, Ownership) and own.unread is not None
    assert own.doubt(_target(BILLING, "runtime")) is None
    assert own.doubt(_target(BILLING_MEMORY, "memory")) is not None
    assert own.doubt(_target("aws_iam_role.agents_shared_runtime", "aws_iam_role")) is None
    # An external target of a kind an environment value can name, which a grant names
    external = _target("external:aws_s3_bucket:arn:aws:s3:::other", "aws_s3_bucket", True)
    assert own.doubt(external) is not None


def test_a_withheld_value_is_proof_against_a_resource_whose_identifiers_were_collected(
    tmp_path: Path,
) -> None:
    graph = _runtime_graph(_fixture(), tmp_path)
    names = StatedNames(graph)
    assert BILLING_MEMORY not in names.uncollected
    own = access.ownership(access.EntryPoint(BILLING, access.EntryKind.RUNTIME), graph, names)
    assert own.unread is not None and own.unread.withheld == ("API_TOKEN",)
    assert own.doubt(_target(SUPPORT_MEMORY, "memory")) is None
    external = _target("external:memory:arn:aws:bedrock-agentcore:x", "memory", True)
    assert own.doubt(external) is not None


def test_the_kinds_are_those_whose_identifiers_the_collector_compares() -> None:
    """``NAMED_BY_A_COLLECTED_VALUE`` against ``RESOURCE_NAMES``: the kind of target each
    read that collects names for the comparison describes."""
    kind_of_read = {
        "ListCodeInterpreters": "code_interpreter",
        "GetCodeInterpreter": "code_interpreter",
        "ListBrowsers": "browser",
        "GetBrowser": "browser",
        "ListMemories": "memory",
        "GetMemory": "memory",
        "ListPolicyEngines": "policy_engine",
        "GetPolicyEngine": "policy_engine",
        "ListPolicies": "policy",
        "ListWorkloadIdentities": "workload_identity",
        "ListOauth2CredentialProviders": "oauth2_credential_provider",
        "ListApiKeyCredentialProviders": "api_key_credential_provider",
        "ListSecrets": "aws_secretsmanager_secret",
        "DescribeRepositories": "aws_ecr_repository",
        "ListBuckets": "aws_s3_bucket",
        "ListTables": "aws_dynamodb_table",
        "GetFunctionConfiguration": "aws_lambda_function",
    }
    assert {operation for _, operation in RESOURCE_NAMES} == set(kind_of_read)
    assert set(kind_of_read.values()) == NAMED_BY_A_COLLECTED_VALUE

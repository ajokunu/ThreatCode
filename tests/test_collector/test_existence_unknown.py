"""A resource whose existence is not known raises nothing of its own.

When the read of a document attached to a resource (the resource policy of a gateway, a
runtime or an endpoint, the policy of a repository or a table) does not return, the
converter writes the document's node with the document unknown: the access analysis then
takes the resource as possibly protected, and its paths stay conditional. Whether the
document exists at all is not known, so the node raises nothing of its own: no rule
finding and no trust-boundary threat. On 1.0.0 the parser records such a document among
the blocks of the input left out (``parsers.agentcore_snapshot.documents_of_unknown_existence``):
it is no node of the graph, so no rule and no zone sees it, and it is a node of the
analysis whose existence is conditional, never certain and never absent.

The test is total over the converter: of every call of every case that can answer
"absent", the nodes the converter writes when it is denied and not when it is absent are
of unknown existence when they are attached documents, and otherwise resources another
answer of the snapshot names (a listing, or the gateway target that names a function),
whose existence that answer tells.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.snapshot import Absent, Call, Denied, Snapshot, dump_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import Certainty
from threatcode.models.report import ThreatReport
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import ATTACHED_DOCUMENTS

GATEWAY_POLICY = "aws_bedrockagentcore_resource_policy.tools_gateway"


def existence_known(graph: InfraGraph, address: str) -> bool:
    """Whether the resource is known to exist: a node of the graph, and of the analysis
    with the existence the snapshot gives every resource it holds. One whose existence is
    not known is no node of the graph and a node of the analysis that exists only under a
    condition (the branch's ``InfraNode.existence_known`` false)."""
    (scope,) = graph.access_scopes
    node = scope.get_node(address)
    assert node is not None, address
    if address in graph.nodes:
        assert node.existence is Certainty.DEFINITE, address
        return True
    assert node.existence is Certainty.CONDITIONAL, address
    return False


def _type_of(graph: InfraGraph, address: str) -> str:
    (scope,) = graph.access_scopes
    node = scope.get_node(address)
    assert node is not None, address
    return node.resource_type


def _with(snapshot: Snapshot, index: int, call: Call) -> Snapshot:
    calls = list(snapshot.calls)
    calls[index] = call
    return snapshot.model_copy(update={"calls": tuple(calls)})


def _addresses(snapshot: Snapshot) -> set[str]:
    return {
        str(change["address"])
        for change in convert(snapshot).plan["resource_changes"]  # type: ignore[attr-defined]
    }


def _graph(snapshot: Snapshot, tmp_path: Path) -> InfraGraph:
    path = tmp_path / f"snapshot-{len(list(tmp_path.iterdir()))}.json"
    path.write_bytes(dump_snapshot(snapshot))
    return InfraGraph.from_parsed(detect_and_parse(path))


def denied_but_not_absent() -> Iterator[tuple[str, int, Snapshot, Snapshot]]:
    """Each call of each case that can answer "absent": the case with that call denied,
    and with it absent."""
    for case in sorted(cases.CASES):
        snapshot = cases.build(case)
        for index, call in enumerate(snapshot.calls):
            codes = sorted(call.spec.absent_codes)
            if not codes:
                continue
            absent = _with(
                snapshot,
                index,
                call.model_copy(update={"result": Absent(outcome="absent", code=codes[0])}),
            )
            denied = _with(
                snapshot,
                index,
                call.model_copy(
                    update={"result": Denied(outcome="denied", code="AccessDeniedException")}
                ),
            )
            yield case, index, denied, absent


CALLS = list(denied_but_not_absent())


def _named_elsewhere(snapshot: Snapshot, index: int, values: dict[str, object]) -> bool:
    """Whether an identifier of a node (a text of its plan values) is in a kept answer of a
    call of the snapshot other than the one at ``index``."""
    others = json.dumps(
        [call.model_dump(mode="json") for i, call in enumerate(snapshot.calls) if i != index]
    )
    return any(
        isinstance(value, str) and len(value) > 3 and json.dumps(value) in others
        for name, value in values.items()
        if name in ("arn", "id", "name", "function_name", "gateway_arn", "target_id")
        or name.endswith(("_arn", "_id", "_name"))
    )


def test_every_node_a_denied_read_alone_writes_is_of_unknown_existence(tmp_path: Path) -> None:
    documents: set[str] = set()
    for case, index, denied, absent in CALLS:
        extra = _addresses(denied) - _addresses(absent)
        if not extra:
            continue
        graph = _graph(denied, tmp_path)
        plan = {
            change["address"]: change["change"]["after"]
            for change in convert(denied).plan["resource_changes"]  # type: ignore[attr-defined]
        }
        for address in extra:
            resource_type = _type_of(graph, address)
            if resource_type in ATTACHED_DOCUMENTS:
                assert not existence_known(graph, address), (case, index, address)
                # No zone at all, so no crossing from or into it (the branch's every zone)
                assert address not in graph.nodes
                documents.add(resource_type)
            else:
                assert existence_known(graph, address), (case, index, address)
                assert _named_elsewhere(denied, index, plan[address]), (case, index, address)
    # Each kind of attached document the converter writes is met, and the list names them
    # all: the set is written out, so a kind added to or dropped from it fails here
    assert documents == {
        "aws_bedrockagentcore_resource_policy",
        "aws_dynamodb_resource_policy",
        "aws_ecr_repository_policy",
    }
    assert set(ATTACHED_DOCUMENTS) == documents


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_every_node_of_a_case_as_collected_has_a_known_existence(case: str, tmp_path: Path) -> None:
    """A document AWS answered, known or withheld, is there."""
    graph = _graph(cases.build(case), tmp_path)
    (scope,) = graph.access_scopes
    unknown = [address for address in scope.nodes if not existence_known(graph, address)]
    if case == "anonymous_gateway":
        assert not unknown
    for address in unknown:
        assert _type_of(graph, address) in ATTACHED_DOCUMENTS


def _gateway_policy_denied() -> Snapshot:
    snapshot = cases.build("anonymous_gateway")
    (index,) = (
        i
        for i, call in enumerate(snapshot.calls)
        if call.operation == "GetResourcePolicy" and "gateway" in str(call.parameters)
    )
    call = snapshot.calls[index]
    return _with(
        snapshot,
        index,
        call.model_copy(update={"result": Denied(outcome="denied", code="AccessDeniedException")}),
    )


def _report(snapshot: Snapshot, tmp_path: Path) -> ThreatReport:
    graph = _graph(snapshot, tmp_path)
    return HybridEngine().analyze(graph, input_file="s")


def test_a_gateway_policy_whose_read_was_denied_raises_no_threat_of_its_own(
    tmp_path: Path,
) -> None:
    """The case the stream before found: a HIGH trust-boundary threat from the policy."""
    snapshot = _gateway_policy_denied()
    graph = _graph(snapshot, tmp_path)
    assert not existence_known(graph, GATEWAY_POLICY)
    assert not [
        edge
        for edge in graph.get_boundary_crossing_edges()
        if GATEWAY_POLICY in (edge.source, edge.target)
    ]
    report = _report(snapshot, tmp_path)
    assert not [threat for threat in report.threats if threat.resource_address == GATEWAY_POLICY]
    # It takes part in the access analysis: the gateway's paths are conditional on it,
    # and the read that was not made is a gap
    assert [item for item in report.not_evaluable if item.address == GATEWAY_POLICY]
    assert report.incomplete


def test_no_builtin_rule_matches_a_node_of_unknown_existence(tmp_path: Path) -> None:
    from threatcode.engine.rules.loader import load_builtin_rules
    from threatcode.engine.rules.matcher import matches_rule

    graph = _graph(_gateway_policy_denied(), tmp_path)
    rules = [
        rule
        for rule in load_builtin_rules()
        if rule.resource_type == _type_of(graph, GATEWAY_POLICY)
    ]
    assert rules
    # No rule is matched against it: it is no node of the graph the rules read, and no
    # node of the graph is matched for it
    assert not existence_known(graph, GATEWAY_POLICY)
    report = HybridEngine().analyze(graph, input_file="s")
    ids = {rule.id for rule in rules}
    assert not [
        t for t in report.threats if t.rule_id in ids and t.resource_address == GATEWAY_POLICY
    ]
    assert not [node.id for node in graph.nodes.values() if node.id == GATEWAY_POLICY]
    assert not [
        rule.id for rule in rules for node in graph.nodes.values() if matches_rule(rule, node)
    ]


def test_the_document_s_node_exists_when_it_was_answered(tmp_path: Path) -> None:
    graph = _graph(cases.build("resource_policy_deny"), tmp_path)
    documents = [node for node in graph.nodes.values() if node.resource_type in ATTACHED_DOCUMENTS]
    assert documents and all(existence_known(graph, node.id) for node in documents)
    assert json.dumps(sorted(ATTACHED_DOCUMENTS))


def test_a_rule_that_would_match_the_node_does_not(tmp_path: Path) -> None:
    """Any rule, not only the builtin ones: one on what the node does hold (its ARN)."""
    from threatcode.engine.rules.loader import Rule
    from threatcode.engine.rules.matcher import matches_rule

    rule = Rule(
        "TEST_ANY_POLICY",
        "a policy",
        "",
        "tampering",
        "high",
        "aws_bedrockagentcore_resource_policy",
        {"resource_arn": {"exists": True}},
    )
    graph = _graph(_gateway_policy_denied(), tmp_path)
    assert not existence_known(graph, GATEWAY_POLICY)
    assert not [node for node in graph.nodes.values() if matches_rule(rule, node)]
    answered = _graph(cases.build("deployed_stack"), tmp_path)
    held = [
        node
        for node in answered.nodes.values()
        if node.resource_type == "aws_bedrockagentcore_resource_policy"
    ]
    assert held and all(matches_rule(rule, node) for node in held)


def _ledger_policy(data: dict[str, object]) -> dict[str, object]:
    """The one answer of the snapshot that holds the ledger runtime's resource policy."""
    calls = data["calls"]
    assert isinstance(calls, list)
    (found,) = (
        call
        for call in calls
        if call["operation"] == "GetResourcePolicy"
        and call["result"]["outcome"] == "ok"
        and "policy" in call["result"]["pages"][0]["data"]
        and call["parameters"]["resourceArn"].endswith("runtime/ledger_agent-Xq7Rz2Lm9P")
    )
    assert isinstance(found, dict)
    return found


def test_a_document_aws_answered_and_the_collector_withheld_is_there(tmp_path: Path) -> None:
    """The policy of the ledger agent's runtime, withheld as AWS answered it: the node
    exists, and raises what it raises in the complete snapshot, beside the gap that says
    the document was withheld. Denied instead, the same node is of unknown existence and
    raises nothing."""
    address = "aws_bedrockagentcore_resource_policy.ledger_agent"
    complete = _report(cases.build("deployed_stack"), tmp_path)
    # At the branch its trust-boundary crossing, which 1.0.0 does not raise: its boundary
    # findings come from flow edges only (amendment A15), and no flow ends at a policy.
    # The rule on what the policy allows is not decided on a document that was withheld
    own = {
        (t.rule_id, t.resource_address)
        for t in complete.threats
        if t.resource_address == address and not t.rule_id
    }
    data = json.loads(cases.path_of("deployed_stack").read_text(encoding="utf-8"))
    call = _ledger_policy(data)
    page = call["result"]["pages"][0]
    page["data"].pop("policy")
    page["withheld"] = sorted({*page["withheld"], "policy"})
    path = tmp_path / "withheld.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    graph = InfraGraph.from_parsed(detect_and_parse(path))
    assert existence_known(graph, address)
    report = HybridEngine().analyze(graph, input_file="s")
    assert own <= {(t.rule_id, t.resource_address) for t in report.threats}
    call["result"] = {"outcome": "denied", "code": "AccessDeniedException"}
    path.write_text(json.dumps(data), encoding="utf-8")
    graph = InfraGraph.from_parsed(detect_and_parse(path))
    assert not existence_known(graph, address)
    report = HybridEngine().analyze(graph, input_file="s")
    assert not [t for t in report.threats if t.resource_address == address]


def test_a_document_of_unknown_existence_still_names_what_it_is_attached_to(
    tmp_path: Path,
) -> None:
    """The policy of the ops agent's runtime, its read denied: it exists only under a
    condition, and it is still known to be attached to that runtime, as the snapshot's
    resource_arn says, so it doubts no request to another runtime: the ops agent's path
    through the ledger agent to the secret stays as definite as in the complete snapshot
    (as at the branch)."""
    from threatcode.agentcore.access_adapters import facts_of

    snapshot = cases.build("deployed_stack")
    (index,) = (
        i
        for i, call in enumerate(snapshot.calls)
        if call.operation == "GetResourcePolicy"
        and str(call.parameters.get("resourceArn", "")).endswith("runtime/ops_agent-Lp3Kj8Hg2F")
    )
    denied = _with(
        snapshot,
        index,
        snapshot.calls[index].model_copy(
            update={"result": Denied(outcome="denied", code="AccessDeniedException")}
        ),
    )
    address = "aws_bedrockagentcore_resource_policy.ops_agent"
    graph = _graph(denied, tmp_path)
    assert not existence_known(graph, address)
    (scope,) = graph.access_scopes
    node = scope.get_node(address)
    assert node is not None
    assert facts_of(node)["attached_to"] == "aws_bedrockagentcore_agent_runtime.ops_agent"

    def secret_paths(report: ThreatReport) -> set[str]:
        return {
            threat.agent_path.certainty.value
            for threat in report.threats
            if threat.agent_path is not None and threat.rule_id == "AGENTCORE_PATH_SECRETS_READ"
        }

    assert (
        secret_paths(_report(denied, tmp_path))
        == secret_paths(_report(cases.build("deployed_stack"), tmp_path))
        == {"definite"}
    )

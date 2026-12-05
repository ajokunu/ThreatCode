"""The name of a resource is read as the dialect of the graph spells it (ACCESS-15).

A template states a name under the property ``Ref`` returns (``BucketName``), a plan and
a snapshot, which is read as one, under the attributes of the identity table
(``bucket``). A snapshot's map is open beyond what the converter wrote, so a property of
the other dialect reads there as not collected: read as a name, it would stand for the
name in what is said about it (``access._why_not_stated``), and the readers that hand on
what they read, text or not, ask in the graph's dialect only
(``access_adapters.name_values_of``). The readers that take only text may read both, as
the other dialect's property is never text.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_agentcore.scope_support import only_scope
from threatcode.agentcore import access_adapters, tc_facts
from threatcode.ir import resolved as ir
from threatcode.ir.graph import InfraGraph
from threatcode.parsers.agentcore_snapshot import NOT_WRITTEN, AgentCoreSnapshotParser
from threatcode.parsers.cloudformation import CloudFormationParser

SNAPSHOTS = sorted(
    (Path(__file__).resolve().parents[1] / "fixtures" / "agentcore_snapshot").glob(
        "*/snapshot.json"
    )
)


def _not_written(value: ir.Value | None) -> bool:
    return isinstance(value, ir.Scalar) and any(
        isinstance(segment, ir.Unknown) and segment.detail == NOT_WRITTEN
        for segment in value.segments
    )


@pytest.mark.parametrize("snapshot", SNAPSHOTS, ids=[path.parent.name for path in SNAPSHOTS])
def test_no_name_of_a_snapshot_is_read_from_a_property_it_never_writes(snapshot: Path) -> None:
    graph = only_scope(
        InfraGraph.from_parsed(
            AgentCoreSnapshotParser().parse(snapshot.read_text(encoding="utf-8"))
        )
    )
    read = 0
    for node in graph.nodes.values():
        values = access_adapters.name_values_of(node, graph)
        if values is None:
            continue
        read += 1
        assert not [value for value in values if _not_written(value)], node.id
    assert read


def test_each_dialect_has_its_own_name_properties() -> None:
    template, plan = tc_facts.Dialect.CLOUDFORMATION, tc_facts.Dialect.TERRAFORM
    assert access_adapters._name_properties("aws_s3_bucket", template) == ("BucketName",)
    assert access_adapters._name_properties("aws_s3_bucket", plan) == ("bucket", "id")
    assert access_adapters._name_properties("aws_iam_policy", template) == ()
    assert access_adapters._name_properties("aws_iam_policy", plan) == ("name",)


def test_a_template_reads_the_template_spelling_only() -> None:
    data = {
        "Resources": {
            "Vault": {"Type": "AWS::SecretsManager::Secret", "Properties": {"Name": "vault"}},
            "Notes": {
                "Type": "AWS::BedrockAgentCore::Memory",
                "Properties": {"Name": "notes", "EventExpiryDuration": 30},
            },
            "Data": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "data"}},
        }
    }
    graph = only_scope(InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data)))
    found = {
        address: access_adapters.name_values_of(node, graph)
        for address, node in graph.nodes.items()
    }
    assert {address: len(values or ()) for address, values in found.items()} == {
        "Vault": 1,
        "Notes": 1,
        "Data": 1,
    }
    assert {
        address: access_adapters.stated_name_of(node, graph)
        for address, node in graph.nodes.items()
    } == {"Vault": "vault", "Notes": "notes", "Data": "data"}

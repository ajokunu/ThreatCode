"""The access analysis per input, as ``threatcode scan`` runs it on several inputs at once.

1.0.0 builds one graph from every input it is given and qualifies an address that several
inputs use as ``<input>::<address>``. The AgentCore analysis runs on each input by itself
(``agentcore.access_scope``): a grant on ``*`` reaches every resource of its own input
and of no other, and what it finds names the graph's ids. The output does not depend on
the hash seed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore" / "shared_wildcard_role"
SEPARATOR = "::"


def _scan(path: Path, *, seed: str = "0") -> tuple[int, str]:
    env = {**os.environ, "PYTHONHASHSEED": seed}
    done = subprocess.run(
        [sys.executable, "-m", "threatcode", "scan", str(path), "--no-llm", "-f", "json"]
        + ["--no-timestamp"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=path.parent,
        check=False,
    )
    return done.returncode, done.stdout


def _paths(report: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (t["agent_path"]["entry"], t["agent_path"]["target"], t["agent_path"]["capability"])
        for t in report["threats"]
        if t.get("agent_path")
    }


@pytest.fixture(scope="module")
def two_copies(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("copies") / "stacks"
    directory.mkdir()
    for name in ("first", "second"):
        shutil.copyfile(FIXTURE / "template.json", directory / f"{name}.template.json")
    return directory


class TestTwoCopiesOfOneTemplate:
    def test_the_paths_are_those_of_each_copy_qualified_by_its_file(self, two_copies: Path) -> None:
        _, single = _scan(FIXTURE / "template.json")
        expected = _paths(json.loads(single))
        assert expected

        _, both = _scan(two_copies)
        found = _paths(json.loads(both))

        labels = {entry.split(SEPARATOR, 1)[0] for entry, _, _ in found}
        assert labels == {"first.template.json", "second.template.json"}
        union = {
            (f"{label}{SEPARATOR}{entry}", f"{label}{SEPARATOR}{target}", capability)
            for label in labels
            for entry, target, capability in expected
        }
        assert found == union

    def test_no_path_crosses_from_one_copy_to_the_other(self, two_copies: Path) -> None:
        _, both = _scan(two_copies)
        report = json.loads(both)
        for threat in report["threats"]:
            path = threat.get("agent_path")
            if not path:
                continue
            unit = path["entry"].split(SEPARATOR, 1)[0]
            for hop in path["hops"]:
                for end in (hop["source"], hop["destination"]):
                    assert end.split(SEPARATOR, 1)[0] == unit, (unit, hop)

    def test_every_threat_has_an_id_of_its_own(self, two_copies: Path) -> None:
        _, both = _scan(two_copies)
        ids = [threat["id"] for threat in json.loads(both)["threats"]]
        assert len(ids) == len(set(ids))

    def test_each_finding_names_its_target_and_the_graph_node(self, two_copies: Path) -> None:
        _, both = _scan(two_copies)
        report = json.loads(both)
        found = [t for t in report["threats"] if t.get("agent_path")]
        assert found
        for threat in found:
            assert threat["target_address"] == threat["agent_path"]["target"]
            assert threat["resource_address"] == threat["agent_path"]["entry"]
            assert threat["location_file"] == threat["resource_address"].split(SEPARATOR)[0]
        fingerprints = [threat["fingerprint"] for threat in report["threats"]]
        assert len(fingerprints) == len(set(fingerprints))

    def test_the_blast_radius_lists_the_agents_of_both(self, two_copies: Path) -> None:
        _, single = _scan(FIXTURE / "template.json")
        agents = [radius["agent"] for radius in json.loads(single)["agent_blast_radius"]]

        _, both = _scan(two_copies)
        found = [radius["agent"] for radius in json.loads(both)["agent_blast_radius"]]

        assert found == [
            f"{label}{SEPARATOR}{agent}"
            for label in ("first.template.json", "second.template.json")
            for agent in agents
        ]


@pytest.mark.parametrize("input_name", ["template.json", "plan.json", "copies"])
def test_the_output_does_not_depend_on_the_hash_seed(input_name: str, two_copies: Path) -> None:
    path = two_copies if input_name == "copies" else FIXTURE / input_name
    first = _scan(path, seed="1")
    second = _scan(path, seed="4242")
    assert first == second
    assert '"agent_path"' in first[1]


FIXTURES = FIXTURE.parent
FORMS = ("template.json", "template.yml", "plan.json", "main.tf")


@pytest.mark.parametrize(
    "relpath",
    sorted(
        f"{path.parent.name}/{path.name}" for form in FORMS for path in FIXTURES.glob(f"*/{form}")
    ),
)
def test_every_resource_of_a_parsed_agentcore_input_carries_its_resolution(relpath: str) -> None:
    """The analysis reads a resource that has no resolution from its raw properties, as
    stated; only a resource built by hand, and a data source of a plan (context, whose
    rendered policy is recovered for the attribute it is assigned to), has none. Every
    managed resource of a parsed input carries one."""
    from threatcode.ir.graph import InfraGraph
    from threatcode.parsers import detect_and_parse

    graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / relpath))

    assert graph.unit_resolutions
    resolved = set(graph.unit_resolutions)
    missing = [
        node_id
        for node_id, node in graph.nodes.items()
        if graph.node_units.get(node_id) in resolved
        and node.resolution is None
        and node.mode != "data"
    ]
    assert missing == []

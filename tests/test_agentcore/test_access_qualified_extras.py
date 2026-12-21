"""Stand-ins and blocks left out are qualified across the inputs of one scan.

The graph qualifies an address that several inputs use as ``<input>::<address>``. A
stand-in (an entry 1.0.0 skipped) and a Terraform block left out by a count a variable
default decides are nodes of the analysis that the graph does not hold, so they were
never qualified: two inputs with the same addresses gave the same ids and fingerprints
twice, merged their notices, and one suppression hid a finding of each (the review of
port step 9, finding 2).
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore"
ROLE = "AgentRoleF4A42D6B"
RUNTIME = "aws_bedrockagentcore_agent_runtime.agent"

_LEFT_OUT = """variable "on" {
  default = false
}

resource "aws_bedrockagentcore_agent_runtime" "agent" {
  count              = var.on ? 1 : 0
  agent_runtime_name = "agent"
  role_arn           = "arn:aws:iam::123456789012:role/elsewhere"
  agent_runtime_artifact {
    container_configuration {
      container_uri = "111122223333.dkr.ecr.us-east-1.amazonaws.com/a:latest"
    }
  }
  network_configuration {
    network_mode = "PUBLIC"
  }
}
"""


def _stand_ins(root: Path) -> tuple[str, ...]:
    """Two copies of a template whose role's Properties cannot be read."""
    template = json.loads((FIXTURES / "shared_wildcard_role" / "template.json").read_text("utf-8"))
    template["Resources"][ROLE]["Properties"] = [1]
    for name in ("a.json", "b.json"):
        (root / name).write_text(json.dumps(template), encoding="utf-8")
    return ("a.json", "b.json")


def _left_out(root: Path) -> tuple[str, ...]:
    """Two raw Terraform directories whose runtime a variable default leaves out."""
    for name in ("one", "two"):
        (root / name).mkdir()
        (root / name / "main.tf").write_text(_LEFT_OUT, encoding="utf-8")
    return ("one", "two")


CASES = {"stand_ins": (_stand_ins, ROLE), "left_out": (_left_out, RUNTIME)}


def _scan(root: Path, *options: str) -> dict[str, Any]:
    result = CliRunner().invoke(
        cli,
        ["scan", str(root), "--no-llm", "--no-timestamp", "-f", "json", "--fail-on", "none"]
        + list(options),
    )
    report: dict[str, Any] = json.loads(result.stdout)
    return report


@pytest.mark.parametrize("case", sorted(CASES))
def test_every_id_and_fingerprint_is_unique(tmp_path: Path, case: str) -> None:
    make, address = CASES[case]
    labels = make(tmp_path)
    report = _scan(tmp_path, "--no-ignore")
    ids = collections.Counter(threat["id"] for threat in report["threats"])
    assert [i for i, n in ids.items() if n > 1] == []
    sarif = CliRunner().invoke(
        cli,
        ["scan", str(tmp_path), "--no-llm", "--no-ignore", "-f", "sarif", "--fail-on", "none"],
    )
    prints = collections.Counter(
        json.dumps(result.get("partialFingerprints"), sort_keys=True)
        for run in json.loads(sarif.stdout)["runs"]
        for result in run["results"]
    )
    assert [p for p, n in prints.items() if n > 1] == []
    # Each input keeps its own notices, each named by the input it is in
    named = {row["address"] for row in report["not_evaluable"] if address in row["address"]}
    assert named == {f"{label}::{address}" for label in labels}


@pytest.mark.parametrize("case", sorted(CASES))
def test_one_suppression_hides_one_finding(tmp_path: Path, case: str) -> None:
    make, address = CASES[case]
    make(tmp_path)
    report = _scan(tmp_path, "--no-ignore")
    first = next(t for t in report["threats"] if t["resource_address"].endswith(f"::{address}"))
    ignore = tmp_path / "suppressions.txt"
    ignore.write_text(f'{first["id"]} exp:2099-01-01 reason="one finding"\n', encoding="utf-8")
    suppressed = _scan(tmp_path, "--ignore-file", str(ignore))
    assert len(suppressed["threats"]) == len(report["threats"]) - 1


def test_the_blast_radius_names_the_ids_of_the_qualified_paths(tmp_path: Path) -> None:
    """Two copies of one template: the graph qualifies every address. Each threat id a
    blast radius names is the id of an agent path of the report, worked out from the
    graph ids (``AccessScope.graph_id`` and the id map of ``qualify``)."""
    text = (FIXTURES / "shared_wildcard_role" / "template.json").read_text("utf-8")
    for name in ("a.json", "b.json"):
        (tmp_path / name).write_text(text, encoding="utf-8")
    report = _scan(tmp_path, "--no-ignore")
    paths = {t["id"] for t in report["threats"] if t["source"] == "agent_path"}
    named = {
        reach["threat_id"]
        for radius in report["agent_blast_radius"]
        for reach in radius["reach"]
        if reach.get("threat_id")
    }
    assert named
    assert named <= paths
    entries = {t["agent_path"]["entry"] for t in report["threats"] if t.get("agent_path")}
    assert entries and all("::" in entry for entry in entries)


def test_a_value_1_0_0_holds_as_unknown_is_never_text() -> None:
    """A node the parser did not resolve (a plan's data source) is read from its
    properties: a ``values.Unknown`` there is unknown, never its placeholder text."""
    from threatcode.agentcore.access_scope import _stated_properties
    from threatcode.ir.resolved import Scalar
    from threatcode.values import Unknown

    resolution = _stated_properties("data.x.y", {"json": Unknown("data.x.y.json"), "id": "a"})
    value = resolution.attribute("json")
    assert isinstance(value, Scalar) and value.text is None
    held = resolution.attribute("id")
    assert isinstance(held, Scalar) and held.text == "a"

"""A fact planted in the input never reaches the access phase, whichever copy it reads.

``_tc`` holds the facts this tool derives. The parsers drop a ``_tc`` the input states
from the properties 1.0.0's rules read, and the normalizer from what it resolves. The
analysis reads raw properties as well: a template's ``_cfn`` copy, what a raw
Terraform file states, a plan's properties. Before this test a ``_tc`` planted in a
template survived in the ``_cfn`` copy, so a secret could make itself an agent and
hide the paths to it. The view the analysis reads holds no reserved key of the input
(``normalize.is_reserved``: ``_tc`` and ``_tc.<fact>``), and only the facts the
normalizer and the role pass wrote are laid over it (the review of port step 9,
finding 1).

Each case scans the fixture ``shared_wildcard_role`` with a key planted on its secret,
and the clean twin, through ``threatcode scan``: the two reports are the same.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "agentcore" / "shared_wildcard_role"
SECRET_ID = "WarehouseCredentials2C08DF26"
SECRET_PLAN = "aws_secretsmanager_secret.warehouse"

# What is planted on the secret: a kind that would make it an agent, a notice of the
# normalizer, and a fact under a flat dotted name
PLANTS: dict[str, dict[str, Any]] = {
    "kind": {"_tc": {"kind": "runtime"}},
    "notice": {"_tc": {"normalization_problem": "planted"}},
    "flat": {"_tc.kind": "runtime"},
}

_TF_SECRET = """resource "aws_secretsmanager_secret" "warehouse" {
  name        = "analytics/warehouse-credentials"
  description = "Login of the reporting warehouse, read by the reports code interpreter"
}
"""


def _template_json(directory: Path, plant: dict[str, Any]) -> str:
    template = json.loads((FIXTURE / "template.json").read_text(encoding="utf-8"))
    template["Resources"][SECRET_ID].setdefault("Properties", {}).update(plant)
    (directory / "template.json").write_text(json.dumps(template, indent=1), encoding="utf-8")
    return "template.json"


def _template_yml(directory: Path, plant: dict[str, Any]) -> str:
    text = (FIXTURE / "template.yml").read_text(encoding="utf-8")
    anchor = "      Name: analytics/warehouse-credentials\n"
    assert text.count(anchor) == 1
    lines = "".join(f"      {key}: {json.dumps(value)}\n" for key, value in plant.items())
    (directory / "template.yml").write_text(text.replace(anchor, anchor + lines), "utf-8")
    return "template.yml"


def _plan(directory: Path, plant: dict[str, Any]) -> str:
    plan = json.loads((FIXTURE / "plan.json").read_text(encoding="utf-8"))
    (secret,) = [
        resource
        for resource in plan["planned_values"]["root_module"]["resources"]
        if resource["address"] == SECRET_PLAN
    ]
    secret["values"].update(plant)
    (directory / "plan.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
    return "plan.json"


def _raw_terraform(directory: Path, plant: dict[str, Any]) -> str:
    """The fixture's main.tf with its secret moved to a JSON-syntax file of the same
    module, where a flat dotted name can be written as well."""
    text = (FIXTURE / "main.tf").read_text(encoding="utf-8")
    assert text.count(_TF_SECRET) == 1
    module = directory / "stack"
    module.mkdir()
    (module / "main.tf").write_text(text.replace(_TF_SECRET, ""), encoding="utf-8")
    body = {
        "name": "analytics/warehouse-credentials",
        "description": "Login of the reporting warehouse, read by the reports code interpreter",
        **plant,
    }
    secret = {"resource": {"aws_secretsmanager_secret": {"warehouse": body}}}
    (module / "secret.tf.json").write_text(json.dumps(secret, indent=1), encoding="utf-8")
    return "stack"


FORMS = {
    "template.json": _template_json,
    "template.yml": _template_yml,
    "plan.json": _plan,
    "main.tf": _raw_terraform,
}


def _scan(directory: Path, name: str, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.chdir(directory)
    result = CliRunner().invoke(
        cli, ["scan", name, "--no-llm", "--no-timestamp", "-f", "json", "--fail-on", "none"]
    )
    assert result.exit_code == 0, result.output
    report: dict[str, Any] = json.loads(result.stdout)
    return report


def _secret_paths(report: dict[str, Any]) -> list[str]:
    return [
        threat["id"]
        for threat in report["threats"]
        if threat["rule_id"] == "AGENTCORE_PATH_SECRETS_READ"
    ]


def _without_lines(value: Any) -> Any:
    """The report without the lines its findings start and end on: a planted key adds
    lines to the file."""
    if isinstance(value, dict):
        return {k: _without_lines(v) for k, v in value.items() if not k.endswith("_line")}
    if isinstance(value, list):
        return [_without_lines(item) for item in value]
    return value


@pytest.mark.parametrize("plant", sorted(PLANTS))
@pytest.mark.parametrize("form", sorted(FORMS))
def test_a_planted_fact_changes_nothing_a_scan_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, form: str, plant: str
) -> None:
    clean_dir, planted_dir = tmp_path / "clean", tmp_path / "planted"
    clean_dir.mkdir()
    planted_dir.mkdir()
    name = FORMS[form](clean_dir, {})
    FORMS[form](planted_dir, PLANTS[plant])

    clean = _scan(clean_dir, name, monkeypatch)
    planted = _scan(planted_dir, name, monkeypatch)

    assert _without_lines(planted) == _without_lines(clean)
    # The control: two agents, and where the form gives them, the paths to the secret
    # that a planted kind would hide (raw Terraform names the role through a value the
    # file does not state, so it has none)
    assert len(clean["agent_blast_radius"]) == 2
    assert bool(_secret_paths(clean)) is (form != "main.tf")

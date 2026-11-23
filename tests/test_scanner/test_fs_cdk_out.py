"""``threatcode fs`` over a ``cdk.out`` directory reports the agents as ``scan`` does.

``cdk synth`` writes a directory with one template per stack, a manifest, a tree, an
asset manifest per stack and a directory per asset. ``fs`` over it must give, for each
template, the agent blast radius ``scan`` gives for that template, and the summary line
about agents; ``repo`` writes the same result for a cloned repository.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.formatters.coverage import AgentCounts
from threatcode.scanner.fs import scan_filesystem

AGENTCORE = Path(__file__).parent.parent / "fixtures" / "agentcore"

# The stacks of the directory and the fixture each one is
STACKS = {
    "AgentStack": "shared_wildcard_role",
    "GatewayStack": "anonymous_gateway",
}


def _cdk_out(root: Path) -> Path:
    """A directory shaped like the output of ``cdk synth`` for ``STACKS``."""
    out = root / "cdk.out"
    asset = out / "asset.0a1b2c3d"
    asset.mkdir(parents=True)
    artifacts: dict[str, Any] = {}
    for stack, fixture in STACKS.items():
        shutil.copy(AGENTCORE / fixture / "template.json", out / f"{stack}.template.json")
        (out / f"{stack}.assets.json").write_text(
            json.dumps(
                {
                    "version": "36.0.0",
                    "files": {},
                    "dockerImages": {
                        "0a1b2c3d": {"source": {"directory": asset.name}, "destinations": {}}
                    },
                }
            ),
            encoding="utf-8",
        )
        artifacts[f"{stack}.assets"] = {
            "type": "cdk:asset-manifest",
            "properties": {"file": f"{stack}.assets.json"},
        }
        artifacts[stack] = {
            "type": "aws:cloudformation:stack",
            "environment": "aws://unknown-account/unknown-region",
            "properties": {"templateFile": f"{stack}.template.json"},
            "dependencies": [f"{stack}.assets"],
        }
    (out / "manifest.json").write_text(
        json.dumps({"version": "36.0.0", "artifacts": artifacts}), encoding="utf-8"
    )
    (out / "tree.json").write_text(
        json.dumps({"version": "tree-0.1", "tree": {"id": "App", "path": "", "children": {}}}),
        encoding="utf-8",
    )
    (out / "cdk.out").write_text('{"version":"36.0.0"}', encoding="utf-8")
    (asset / "app.py").write_text("def handler(event, context):\n    return event\n")
    (asset / "requirements.txt").write_text("boto3\n")
    return out


def _scan_json(template: Path, *args: str) -> dict[str, Any]:
    result = CliRunner().invoke(cli, ["scan", str(template), "--no-llm", *args])
    data: dict[str, Any] = json.loads(result.stdout)
    return data


@pytest.fixture(scope="module")
def cdk_out(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _cdk_out(tmp_path_factory.mktemp("synth"))


@pytest.fixture(scope="module")
def misconfig(cdk_out: Path) -> dict[str, Any]:
    section: dict[str, Any] = scan_filesystem(cdk_out, scanners=("misconfig",))["misconfig"]
    return section


class TestBlastRadius:
    def test_every_stack_is_analyzed_and_nothing_else_fails(
        self, misconfig: dict[str, Any]
    ) -> None:
        assert misconfig["failed_files"] == []
        sources = {Path(entry["source_file"]).name for entry in misconfig["agent_blast_radius"]}
        assert sources == {f"{stack}.template.json" for stack in STACKS}

    @pytest.mark.parametrize("stack", sorted(STACKS))
    def test_each_template_has_the_blast_radius_of_scan(
        self, cdk_out: Path, misconfig: dict[str, Any], stack: str
    ) -> None:
        template = cdk_out / f"{stack}.template.json"
        expected = _scan_json(template)["agent_blast_radius"]
        listed = [
            {key: value for key, value in entry.items() if key != "source_file"}
            for entry in misconfig["agent_blast_radius"]
            if Path(entry["source_file"]).name == template.name
        ]
        assert expected and listed == expected

    def test_the_counts_are_those_of_scan(self, cdk_out: Path, misconfig: dict[str, Any]) -> None:
        total: AgentCounts | None = None
        for stack in sorted(STACKS):
            data = _scan_json(cdk_out / f"{stack}.template.json")
            paths = [t for t in data["threats"] if t.get("path")]
            counts = AgentCounts(
                agents=len(data["agent_blast_radius"]),
                attack_paths=len(paths),
                definite=sum(1 for t in paths if t["path"]["certainty"] == "definite"),
                roles_not_evaluable=len(
                    {e["address"] for e in data.get("not_evaluable", []) if e["kind"] == "role"}
                ),
            )
            total = counts if total is None else total.plus(counts)
        assert total is not None
        assert misconfig["agent_summary"] == total.to_dict()

    def test_a_severity_filter_leaves_the_blast_radius_and_the_counts(
        self, cdk_out: Path, misconfig: dict[str, Any]
    ) -> None:
        filtered = scan_filesystem(cdk_out, scanners=("misconfig",), min_severity="critical")[
            "misconfig"
        ]
        # The rows are the same, and the ones whose finding the filter removed say so
        rows = [row for agent in filtered["agent_blast_radius"] for row in agent["reach"]]
        assert any(row.get("left_out_by_filter") for row in rows)
        for row in rows:
            row.pop("left_out_by_filter", None)
        assert filtered["agent_blast_radius"] == misconfig["agent_blast_radius"]
        assert filtered["agent_summary"] == misconfig["agent_summary"]


class TestCommandLine:
    def test_fs_prints_the_agent_line_and_writes_the_blast_radius(self, cdk_out: Path) -> None:
        result = CliRunner().invoke(cli, ["fs", str(cdk_out), "-s", "misconfig", "--no-llm"])
        section = json.loads(result.stdout)["misconfig"]
        line = AgentCounts.from_dict(section["agent_summary"]).line(
            shown=sum(1 for finding in section["findings"] if finding.get("path"))
        )
        assert f"[misconfig] {line}\n" in result.stderr
        assert line.startswith("3 agents, ")
        assert "left out" not in line

    def test_fs_names_what_a_filter_left_out(self, cdk_out: Path) -> None:
        result = CliRunner().invoke(
            cli, ["fs", str(cdk_out), "-s", "misconfig", "--no-llm", "--severity", "critical"]
        )
        agent_lines = [line for line in result.stderr.splitlines() if " agents, " in line]
        assert len(agent_lines) == 1
        assert "left out of the output by a filter" in agent_lines[0]

    def test_repo_reports_the_same(self, cdk_out: Path) -> None:
        def clone(url: str, dest: str, *, branch: str | None = None) -> None:
            shutil.copytree(cdk_out, Path(dest), dirs_exist_ok=True)

        with (
            patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"),
            patch("threatcode.scanner.repo._clone_repo", side_effect=clone),
        ):
            result = CliRunner().invoke(
                cli, ["repo", "https://example.com/org/infra.git", "-s", "misconfig", "--no-llm"]
            )
        section = json.loads(result.stdout)["misconfig"]
        assert len(section["agent_blast_radius"]) == 3
        assert "[misconfig] 3 agents, " in result.stderr


def test_a_tree_without_agents_has_no_agent_keys(tmp_path: Path) -> None:
    (tmp_path / "main.json").write_text(
        json.dumps(
            {
                "AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {"Logs": {"Type": "AWS::S3::Bucket", "Properties": {}}},
            }
        ),
        encoding="utf-8",
    )
    section = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
    assert "agent_summary" not in section and "agent_blast_radius" not in section
    result = CliRunner().invoke(cli, ["fs", str(tmp_path), "-s", "misconfig", "--no-llm"])
    assert "agent" not in result.stderr

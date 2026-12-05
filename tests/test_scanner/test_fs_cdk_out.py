"""``threatcode scan`` over a ``cdk.out`` directory reports the agents of each template.

``cdk synth`` writes a directory with one template per stack, a manifest, a tree, an
asset manifest per stack and a directory per asset. A scan of the directory must give, for
each template, the agent blast radius a scan of that template alone gives, and the summary
line counts the agents of both. On the branch before the port this was ``threatcode fs``;
1.0.0 scans a directory with ``scan`` (step 10 of the port).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli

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
    (asset / "app.py").write_text(
        "def handler(event, context):\n    return event\n", encoding="utf-8"
    )
    (asset / "requirements.txt").write_text("boto3\n", encoding="utf-8")
    return out


def _scan(path: Path, *args: str) -> Any:
    return CliRunner().invoke(cli, ["scan", str(path), "--no-llm", "-f", "json", *args])


def _report(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(_scan(path).stdout)
    return data


@pytest.fixture(scope="module")
def cdk_out(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _cdk_out(tmp_path_factory.mktemp("synth"))


@pytest.fixture(scope="module")
def whole(cdk_out: Path) -> dict[str, Any]:
    return _report(cdk_out)


class TestBlastRadius:
    def test_every_stack_is_analyzed_and_nothing_else_fails(self, whole: dict[str, Any]) -> None:
        assert whole["coverage"]["errors"] == []
        agents = {entry["agent"] for entry in whole["agent_blast_radius"]}
        expected = {
            entry["agent"]
            for stack in STACKS
            for entry in _report(AGENTCORE / STACKS[stack] / "template.json")["agent_blast_radius"]
        }
        assert agents == expected

    @pytest.mark.parametrize("stack", sorted(STACKS))
    def test_each_template_has_the_blast_radius_of_a_scan_of_it_alone(
        self, cdk_out: Path, whole: dict[str, Any], stack: str
    ) -> None:
        alone = _report(cdk_out / f"{stack}.template.json")["agent_blast_radius"]
        agents = {entry["agent"] for entry in alone}
        listed = [entry for entry in whole["agent_blast_radius"] if entry["agent"] in agents]
        assert alone and listed == alone


def test_the_summary_line_counts_the_agents_of_every_stack(cdk_out: Path) -> None:
    done = CliRunner().invoke(cli, ["scan", str(cdk_out), "--no-llm", "-o", "/dev/null"])
    counts = [0, 0, 0]
    for stack in sorted(STACKS):
        data = _report(cdk_out / f"{stack}.template.json")
        paths = [t for t in data["threats"] if t.get("agent_path")]
        counts[0] += len(data["agent_blast_radius"])
        counts[1] += len(paths)
        counts[2] += sum(1 for t in paths if t["agent_path"]["certainty"] == "definite")
    agents, found, definite = counts
    line = f"{agents} agents, {found} agent paths ({definite} definite), 0 roles not evaluable"
    assert line in done.stderr.splitlines(), done.stderr

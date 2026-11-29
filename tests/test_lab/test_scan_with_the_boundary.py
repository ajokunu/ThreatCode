"""What the scanner reports for the lab templates when it is given the boundary document.

The lab roles name the permissions boundary by ARN, in the account they are deployed
to; an administrator creates the policy from ``iam/lab-permissions-boundary.json``.
The scan step of the runbook gives the scanner that file with ``--managed-policy``.
This holds what it then reports, as "The permissions boundary and the scanner" in
``RUNBOOK.md`` says, and that the runbook passes the option at each scan. Nothing here
deploys anything or calls AWS: it scans the files of the kit.
"""

from __future__ import annotations

import collections
import json
import re
import shlex
from pathlib import Path
from typing import Any

import pytest

import threatcode
from tests.test_lab.conftest import LAB_DIR
from threatcode.iam.supplied import SuppliedPolicyError

BOUNDARY_FILE = LAB_DIR / "iam" / "lab-permissions-boundary.json"
SUPPLIED = {"tc_aclab_permissions_boundary": BOUNDARY_FILE}
OPTION = (
    "--managed-policy tc_aclab_permissions_boundary=lab/agentcore/iam/lab-permissions-boundary.json"
)
# The capabilities of the seven proofs as the scanner names its paths: the two proofs
# that read a secret through an interpreter are both secrets reads
PATHS = {
    "AGENTCORE_PATH_RUNTIME_INVOKE": 2,
    "AGENTCORE_PATH_MEMORY_READ": 2,
    "AGENTCORE_PATH_MEMORY_WRITE": 2,
    "AGENTCORE_PATH_IMAGE_PULL": 2,
    "AGENTCORE_PATH_RUNTIME_EXEC": 2,
    "AGENTCORE_PATH_SECRETS_READ": 4,
}


def scan(stack: str, supplied: bool = True) -> dict[str, Any]:
    template = LAB_DIR / "cloudformation" / f"{stack}.yml"
    return threatcode.scan(template, managed_policies=SUPPLIED if supplied else None)


def paths(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [threat["path"] for threat in report["threats"] if threat.get("path")]


def not_evaluable(report: dict[str, Any]) -> list[str]:
    return [
        t["rule_id"] for t in report["threats"] if t["rule_id"] == "AGENTCORE_ROLE_NOT_EVALUABLE"
    ]


@pytest.fixture(scope="module")
def vulnerable() -> dict[str, Any]:
    return scan("vulnerable")


def test_the_vulnerable_template_reports_the_paths_of_the_seven_proofs(
    vulnerable: dict[str, Any],
) -> None:
    found = collections.Counter(t["rule_id"] for t in vulnerable["threats"] if t.get("path"))
    assert dict(found) == PATHS
    assert len(vulnerable["threats"]) == 32
    assert not_evaluable(vulnerable) == []


def test_without_the_document_every_lab_role_is_not_evaluated_in_full() -> None:
    bare = scan("vulnerable", supplied=False)
    assert len(not_evaluable(bare)) == 3
    assert len(bare["threats"]) == 35
    assert len(paths(bare)) == 14


def test_the_paths_are_conditional_for_what_the_template_leaves_open(
    vulnerable: dict[str, Any],
) -> None:
    # The runtimes exist only under WithRuntimes, and the partition the boundary writes
    # out is not settled by the template: never because the boundary could not be read
    for path in paths(vulnerable):
        assert path["certainty"] == "conditional", path
        kinds = {assumption["kind"] for hop in path["hops"] for assumption in hop["assumptions"]}
        assert "conditional_reference" in kinds, path
    texts = {
        assumption["text"]
        for path in paths(vulnerable)
        for hop in path["hops"]
        for entry in hop["evidence"]
        for assumption in entry["assumptions"]
    }
    assert not any("could not be read" in text for text in texts), texts
    assert any("may allow it, but does not allow it for certain" in text for text in texts)


def test_a_terraform_file_is_no_input_for_the_key() -> None:
    # Every expression of a .tf file is unknown: the boundary's ARN too, so the key of
    # the scan step matches nothing there, and the scan says so instead of ignoring it
    for stack in ("vulnerable", "fixed"):
        with pytest.raises(SuppliedPolicyError, match="no role of the input names"):
            threatcode.scan(LAB_DIR / "terraform" / stack / "main.tf", managed_policies=SUPPLIED)


def test_the_evidence_names_the_boundary_file(vulnerable: dict[str, Any]) -> None:
    cited = [
        entry["boundary"]
        for path in paths(vulnerable)
        for hop in path["hops"]
        for entry in hop["evidence"]
        if "boundary" in entry
    ]
    assert cited
    for boundary in cited:
        assert boundary["provenance"] == "supplied"
        assert boundary["supplied_from"] == str(BOUNDARY_FILE)
    assert {boundary["sid"] for boundary in cited} >= {"RegistryToken"}


def test_the_fixed_template_reports_no_path() -> None:
    fixed = scan("fixed")
    assert paths(fixed) == []
    assert not_evaluable(fixed) == []
    assert len(fixed["threats"]) == 12
    bare = scan("fixed", supplied=False)
    assert len(bare["threats"]) == 14
    assert len(not_evaluable(bare)) == 2


def test_the_runbook_gives_the_scan_the_boundary_document() -> None:
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    for line in runbook.splitlines():
        # The snapshot of step 4 holds the boundary itself, as the collector read it
        if line.startswith(".venv/bin/threatcode scan ") and SNAPSHOT_SCAN not in line:
            assert OPTION in line, line
    assert OPTION in runbook
    for scanned in ("cloudformation/fixed.yml", "terraform-plan.<stack>.json"):
        assert scanned in runbook
    assert runbook.count("with the same `--managed-policy`") == 2
    assert "32 threats" in runbook and "12 threats" in runbook
    assert "Scan the plan and not `main.tf`" in runbook
    assert Path(BOUNDARY_FILE).is_file()


SNAPSHOT_SCAN = "threatcode scan ~/threatcode-lab-runs/agentcore/r1a/collector/snapshot.json "
"""The scan of the snapshot of step 4, which holds the boundary as the collector read it."""

# Every place where the kit writes a scan command, and what a command of it looks like
_SCAN_COMMAND = re.compile(r"threatcode\s+scan\b[^\n`]*")
_SCAN_ARGUMENTS = re.compile(r"""["']threatcode["']\s*,\s*["']scan["']""")


def _kit_texts() -> list[Path]:
    return sorted(
        path
        for path in LAB_DIR.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in {".md", ".py", ".sh", ".txt", ".json", ".yml", ".tf", ""}
    )


def test_every_scan_command_of_the_kit_sends_nothing_to_a_language_model() -> None:
    # With an API key in the environment a scan without --no-llm hands its input to a
    # language model; the lab's inputs are its own templates and a scrubbed plan, but
    # nothing of a run is to leave the machine that way
    commands = []
    for path in _kit_texts():
        text = path.read_text(encoding="utf-8", errors="replace")
        for found in _SCAN_COMMAND.finditer(text):
            commands.append((path.name, found.group(0)))
            assert "--no-llm" in found.group(0).split(), (path, found.group(0))
        assert not _SCAN_ARGUMENTS.search(text), f"{path} builds a scan command"
    runbook = [command for name, command in commands if name == "RUNBOOK.md"]
    assert len(runbook) == 4, runbook
    for command in runbook:
        assert OPTION in command or SNAPSHOT_SCAN in command, command


def test_the_runbook_scan_command_builds_no_language_model_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The command of step 2 as the runbook writes it, with a key in the environment: the
    # scanner must not so much as build a client
    from click.testing import CliRunner

    from threatcode import cli

    def no_client(*arguments: Any, **options: Any) -> Any:
        raise AssertionError("the scan built a language model client")

    monkeypatch.setattr(cli, "_build_llm_client", no_client)
    runbook = (LAB_DIR / "RUNBOOK.md").read_text(encoding="utf-8")
    line = next(
        line
        for line in runbook.splitlines()
        if line.startswith(".venv/bin/threatcode scan lab/agentcore/")
    )
    arguments = shlex.split(line)[2:]
    output = tmp_path / "scan.json"
    arguments[arguments.index("--output") + 1] = str(output)
    repository = LAB_DIR.parents[1]
    monkeypatch.chdir(repository)
    result = CliRunner().invoke(
        cli.cli,
        ["scan", *arguments],
        env={"ANTHROPIC_API_KEY": "not-a-key-of-anybody"},
        catch_exceptions=False,
    )
    assert result.exit_code in (0, 1), result.output
    assert json.loads(output.read_text(encoding="utf-8"))["threats"]

"""A failure inside the AgentCore code never reads as an analysed scan, through ``scan``.

Amendment A29 of plans/port-1.0.0.md: an exception inside the normalizer (C5) ends as a
coverage error that names the resource, and exit 2; the access phase is imported only for
a graph that holds an AgentCore input (C1), and where it cannot be imported the scan of
such an input is incomplete the same way, while a scan of any other input never imports
it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import threatcode.agentcore
from threatcode.agentcore import normalize
from threatcode.cli import cli

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
RUNTIME_EXEC = FIXTURES / "agentcore" / "runtime_exec" / "template.json"


def _scan(path: Path) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "--no-timestamp", "-f", "json", "--fail-on", "none"]
    )
    report: dict[str, Any] = json.loads(result.stdout)
    return result.exit_code, report


def _break_the_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``from threatcode.agentcore import access_phase`` raise ImportError."""
    monkeypatch.setitem(sys.modules, "threatcode.agentcore.access_phase", None)
    monkeypatch.delattr(threatcode.agentcore, "access_phase", raising=False)


def _runtimes() -> list[str]:
    template = json.loads(RUNTIME_EXEC.read_text("utf-8"))
    return sorted(
        logical_id
        for logical_id, entry in template["Resources"].items()
        if entry.get("Type") == "AWS::BedrockAgentCore::Runtime"
    )


def test_an_exception_in_the_normalizer_is_a_coverage_error_naming_the_resource(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("normalizer broke")

    # The function ``normalize`` calls for each AgentCore resource, so its own catch runs
    monkeypatch.setattr(normalize, "_derive", fail)
    code, report = _scan(RUNTIME_EXEC)
    assert code == 2
    errors = [
        error
        for error in report["coverage"]["errors"]
        if error["code"] == "agentcore.normalization_failed"
    ]
    runtimes = _runtimes()
    assert runtimes
    for runtime in runtimes:
        assert any(
            runtime in error["message"] and "RuntimeError" in error["message"] for error in errors
        ), errors


def test_the_scan_is_complete_without_the_failure() -> None:
    code, report = _scan(RUNTIME_EXEC)
    assert code == 0
    assert not [e for e in report["coverage"]["errors"] if e["code"].startswith("agentcore.")]


def test_an_access_phase_that_cannot_be_imported_leaves_the_scan_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _break_the_phase(monkeypatch)
    code, report = _scan(RUNTIME_EXEC)
    assert code == 2
    assert report["threats"]
    assert not report.get("agent_blast_radius")
    errors = [
        error
        for error in report["coverage"]["errors"]
        if error["code"] == "agentcore.analysis_error"
    ]
    assert len(errors) == 1, report["coverage"]["errors"]
    assert errors[0]["file"].endswith("template.json")
    assert "the access phase could not be loaded: ModuleNotFoundError" in errors[0]["message"]


def test_an_input_without_agentcore_is_not_touched_by_a_broken_access_phase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = FIXTURES / "realistic" / "01_aws_ecommerce_platform.json"
    expected = _scan(path)
    _break_the_phase(monkeypatch)
    assert _scan(path) == expected


# What a scan of an input without AgentCore must not import: the access phase and the
# collector. Run in a new process, because this one has imported everything already.
_PROBE = """
import sys
from threatcode.cli import cli
try:
    cli(["scan", sys.argv[1], "--no-llm", "--no-timestamp", "-f", "json", "-o", sys.argv[2]])
except SystemExit:
    pass
print(sorted(m for m in sys.modules if m.startswith(
    ("threatcode.agentcore.access_phase", "threatcode.agentcore.collector"))))
"""

_ROLES_ONLY = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "Fn": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                }
            },
        },
        "Bucket": {"Type": "AWS::S3::Bucket"},
    },
}


def _imported(path: Path, tmp_path: Path) -> str:
    done = subprocess.run(
        [sys.executable, "-c", _PROBE, str(path), str(tmp_path / "out.json")],
        capture_output=True,
        text=True,
        env=dict(os.environ),
        check=True,
        timeout=300,
    )
    return done.stdout.strip().splitlines()[-1]


@pytest.mark.parametrize(
    "name",
    ["kubernetes/insecure_deployment.yml", "realistic/01_aws_ecommerce_platform.json", "roles"],
)
def test_a_scan_without_agentcore_imports_neither_the_phase_nor_the_collector(
    tmp_path: Path, name: str
) -> None:
    path = FIXTURES / name
    if name == "roles":
        path = tmp_path / "roles.template.json"
        path.write_text(json.dumps(_ROLES_ONLY), "utf-8")
    assert _imported(path, tmp_path) == "[]"


def test_a_scan_with_agentcore_imports_the_phase(tmp_path: Path) -> None:
    assert "threatcode.agentcore.access_phase" in _imported(RUNTIME_EXEC, tmp_path)


def test_a_supplied_policy_on_an_input_without_agentcore_is_still_refused(
    tmp_path: Path,
) -> None:
    """The role pass is left out where nothing is resolved, never where a policy was supplied."""
    document = tmp_path / "policy.json"
    document.write_text(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
            }
        ),
        "utf-8",
    )
    path = FIXTURES / "realistic" / "01_aws_ecommerce_platform.json"
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(path),
            "--no-llm",
            "--no-timestamp",
            "-f",
            "json",
            "--fail-on",
            "none",
            "--managed-policy",
            f"GHOST={document}",
        ],
    )
    assert result.exit_code == 2
    report = json.loads(result.stdout)
    codes = [error["code"] for error in report["coverage"]["errors"]]
    assert codes == ["agentcore.managed_policy_unmatched"]

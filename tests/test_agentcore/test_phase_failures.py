"""A failure inside the AgentCore code never reads as an analysed scan, through ``scan``.

Amendment A29 of the port to 1.0.0: an exception inside the normalizer (C5) ends as a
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


def test_a_broken_access_phase_is_filed_under_every_input_that_holds_an_agent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The gap names no node, so each input whose scope lists it files it, and no other.

    The input without AgentCore comes first, where an entry that no input listed would be
    filed (``pipeline._filed_under``).
    """
    (tmp_path / "a_plain.json").write_text(
        (FIXTURES / "realistic" / "01_aws_ecommerce_platform.json").read_text("utf-8"), "utf-8"
    )
    for name in ("b_agent.json", "c_agent.json"):
        (tmp_path / name).write_text(RUNTIME_EXEC.read_text("utf-8"), "utf-8")
    _break_the_phase(monkeypatch)
    code, report = _scan(tmp_path)
    assert code == 2
    files = sorted(
        Path(error["file"]).name
        for error in report["coverage"]["errors"]
        if error["code"] == "agentcore.analysis_error"
    )
    assert files == ["b_agent.json", "c_agent.json"], report["coverage"]["errors"]


def test_an_input_without_agentcore_is_not_touched_by_a_broken_access_phase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = FIXTURES / "realistic" / "01_aws_ecommerce_platform.json"
    expected = _scan(path)
    _break_the_phase(monkeypatch)
    assert _scan(path) == expected


# What a scan loads of the AgentCore and IAM packages, and of the resolution layer, by its
# input (amendment A29 C1 of the port to 1.0.0). Run in a new process, because this one
# has imported everything already.
_PROBE = """
import sys
from threatcode.cli import cli
try:
    cli(["scan", sys.argv[1], "--no-llm", "--no-timestamp", "-f", "json", "-o", sys.argv[2]])
except SystemExit:
    pass
print(sorted(m for m in sys.modules if m.startswith(tuple(sys.argv[3:]))))
"""
_WATCHED = (
    "threatcode.agentcore",
    "threatcode.iam",
    "threatcode.ir._build",
    "threatcode.ir.attributes",
    "threatcode.ir.policy_documents",
    "threatcode.ir.resolved",
    "threatcode.parsers.cloudformation_refs",
)
# Every scan: the package, the kinds of the catalog (``agentcore.kinds``), and the
# supplied managed policies the pipeline takes (``iam.supplied``)
_START_UP = frozenset(
    {
        "threatcode.agentcore",
        "threatcode.agentcore.kinds",
        "threatcode.iam",
        "threatcode.iam.supplied",
    }
)
# A template or Terraform without an IAM role: the reserved key is dropped from its
# resources (``agentcore.reserved``), and its parser's modules load with it
_TEMPLATE_OR_TERRAFORM = _START_UP | {
    "threatcode.agentcore.reserved",
    "threatcode.ir._build",
    "threatcode.ir.attributes",
    "threatcode.ir.policy_documents",
    "threatcode.ir.resolved",
}
# An input that holds an IAM role the gate does not admit: the first half of the gate
# reads the trust policies of its roles with the IAM evaluator, and nothing more
_FIRST_HALF = _TEMPLATE_OR_TERRAFORM | {
    "threatcode.agentcore.access_scope",
    "threatcode.iam.documents",
    "threatcode.iam.evaluate",
    "threatcode.iam.identity",
    "threatcode.iam.match",
    "threatcode.iam.policy",
    "threatcode.iam.roles",
}
_CFN_REFS = {"threatcode.parsers.cloudformation_refs"}


def _template(resources: dict[str, Any]) -> str:
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


_BUCKET = {"Bucket": {"Type": "AWS::S3::Bucket"}}
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ROLE = {
    "Fn": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": _LAMBDA_TRUST}}
}
_HCL_BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
_HCL_ROLE = (
    'resource "aws_iam_role" "r" {\n'
    f"  assume_role_policy = {json.dumps(json.dumps(_LAMBDA_TRUST))}\n}}\n"
)
_PLAN_ENTRY = {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket"}

# Each input: a fixture or the files to write, and what the scan may load of the above
_INPUTS: dict[str, tuple[str | dict[str, str], frozenset[str]]] = {
    "kubernetes": ("kubernetes/insecure_deployment.yml", _START_UP),
    "dockerfile": ("docker/insecure.Dockerfile", _START_UP),
    "template": ({"t.json": _template(_BUCKET)}, _TEMPLATE_OR_TERRAFORM | _CFN_REFS),
    "terraform": ({"main.tf": _HCL_BUCKET}, _TEMPLATE_OR_TERRAFORM),
    "plan": (
        {
            "p.plan.json": json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {"resources": [{**_PLAN_ENTRY, "name": "b", "values": {}}]}
                    },
                }
            )
        },
        _TEMPLATE_OR_TERRAFORM,
    ),
    "template_with_a_role": ({"t.json": _template({**_BUCKET, **_ROLE})}, _FIRST_HALF | _CFN_REFS),
    "terraform_with_a_role": ({"main.tf": _HCL_BUCKET + _HCL_ROLE}, _FIRST_HALF),
}


def _imported(path: Path, tmp_path: Path, *prefixes: str) -> list[str]:
    done = subprocess.run(
        [sys.executable, "-c", _PROBE, str(path), str(tmp_path / "out.json"), *prefixes],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=dict(os.environ),
        check=True,
        timeout=300,
    )
    found: list[str] = json.loads(done.stdout.strip().splitlines()[-1].replace("'", '"'))
    return found


def _input(name: str, tmp_path: Path) -> Path:
    source = _INPUTS[name][0]
    if isinstance(source, str):
        return FIXTURES / source
    folder = tmp_path / "input"
    folder.mkdir()
    for file, text in source.items():
        (folder / file).write_text(text, "utf-8")
    return (
        folder if len(source) > 1 or name.startswith("terraform") else folder / next(iter(source))
    )


@pytest.mark.parametrize("name", sorted(_INPUTS))
def test_a_scan_without_agentcore_loads_only_what_its_input_needs(
    tmp_path: Path, name: str
) -> None:
    assert set(_imported(_input(name, tmp_path), tmp_path, *_WATCHED)) == _INPUTS[name][1]


def test_a_scan_with_agentcore_imports_the_phase(tmp_path: Path) -> None:
    found = _imported(RUNTIME_EXEC, tmp_path, "threatcode.agentcore")
    assert "threatcode.agentcore.access_phase" in found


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

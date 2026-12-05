"""The jobs that gate a pull request install a botocore the repository names.

The drift tests compare botocore's models with the collector's allowlist and the lab
recorder's maps, so they fail on the first release that adds a member to an answer. With
an unpinned install that release turned every pull request red (botocore 1.44.17 added
the policy information providers of a policy engine). The pull request jobs therefore
pin botocore and boto3, at the release the maps are written against, and the monthly drift
workflow runs the same tests against the newest release, with the steps to take when they
fail.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
_PIN = re.compile(r'"(boto3|botocore)==([0-9]+\.[0-9]+\.[0-9]+)"')


def _workflow(name: str) -> Any:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _installs(job: Any) -> list[str]:
    return [step["run"] for step in job["steps"] if "pip install" in step.get("run", "")]


def _aws_extra_pins() -> tuple[str, dict[str, str]]:
    (install,) = _installs(_workflow("ci.yml")["jobs"]["aws-extra"])
    return install, dict(_PIN.findall(install))


def pinned_botocore() -> tuple[int, ...]:
    """The botocore release the pull-request job installs, which the lab recorder's maps
    and the collector's allowlist are written against (tests/test_lab holds them to it)."""
    return _version(_aws_extra_pins()[1]["botocore"])


def test_the_aws_extra_job_pins_botocore_and_boto3_at_one_release() -> None:
    install, pins = _aws_extra_pins()
    assert '".[dev,aws]"' in install
    assert set(pins) == {"boto3", "botocore"} and pins["boto3"] == pins["botocore"], install
    # The pinned release is one the package allows, so the job tests what users install
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib
    with (REPO / "pyproject.toml").open("rb") as handle:
        aws = tomllib.load(handle)["project"]["optional-dependencies"]["aws"]
    (lowest,) = re.findall(r"botocore>=([0-9.]+)", " ".join(aws))
    assert _version(pins["botocore"]) >= _version(lowest)


def test_no_pull_request_job_installs_botocore_unpinned() -> None:
    for name, job in _workflow("ci.yml")["jobs"].items():
        for install in _installs(job):
            if re.search(r"\[[^]]*\b(aws|all)\b", install) or "botocore" in install:
                assert "botocore==" in install and "boto3==" in install, (name, install)


def test_the_drift_workflow_runs_the_model_tests_on_the_newest_botocore() -> None:
    workflow = _workflow("agentcore-data-drift.yml")
    job = workflow["jobs"]["botocore-models"]
    (install,) = _installs(job)
    assert "--upgrade" in install and "boto3 botocore" in install and "==" not in install
    assert job["env"]["THREATCODE_REQUIRE_AWS_EXTRA"] == "1"
    runs = [step.get("run", "") for step in job["steps"]]
    assert any(run.startswith("pytest") and "tests/test_lab" in run for run in runs)
    (advice,) = [step for step in job["steps"] if step.get("if") == "failure()"]
    for what in ("::error", "MAPS", "words.txt", "allowlist.py", "ci.yml"):
        assert what in advice["run"], what

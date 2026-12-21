"""Every lab script refuses to run without the acknowledgment flag and a named profile.

The scripts are run as a user would run them, with stand-ins for ``aws``,
``terraform`` and ``docker`` first on PATH. A refusal must come with exit code
2 and before any of the three was started.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_lab import fake_tools
from tests.test_lab.conftest import (
    ACK_FLAG,
    BASE_ARGUMENTS,
    LAB_DIR,
    PROFILE,
    RUN_ID,
    Tools,
    needs_a_launcher,
    run_script,
)

pytestmark = needs_a_launcher

BIN = LAB_DIR / "bin"
PROOFS = LAB_DIR / "proofs"

READ_ONLY_SCRIPTS = (BIN / "inventory.sh", BIN / "record-collector.sh")
DEPLOY_SCRIPTS = (BIN / "deploy-cloudformation.sh", BIN / "deploy-terraform.sh")
TEARDOWN_SCRIPTS = (
    BIN / "teardown-cloudformation.sh",
    BIN / "teardown-terraform.sh",
    BIN / "panic-teardown.sh",
)
PROOF_SCRIPTS = tuple(sorted(PROOFS.glob("prove-*.sh")))
CHANGING_SCRIPTS = (*DEPLOY_SCRIPTS, *TEARDOWN_SCRIPTS, *PROOF_SCRIPTS)
ALL_SCRIPTS = (*CHANGING_SCRIPTS, *READ_ONLY_SCRIPTS)
# Reads the run records on this machine and starts no other program: no profile to refuse
LOCAL_SCRIPTS = (BIN / "overdue.sh",)


def _extra(script: Path) -> tuple[str, ...]:
    """The options a script needs beyond the common ones to get past its own checks."""
    if script in DEPLOY_SCRIPTS or script in PROOF_SCRIPTS:
        return ("--stack", "vulnerable")
    return ()


def _ids(scripts: tuple[Path, ...]) -> list[str]:
    return [script.name for script in scripts]


def test_every_script_of_the_kit_is_covered() -> None:
    on_disk = {path for path in (*BIN.glob("*.sh"), *PROOFS.glob("*.sh")) if path.name != "_run.sh"}
    assert on_disk == {*ALL_SCRIPTS, *LOCAL_SCRIPTS}
    assert len(PROOF_SCRIPTS) == 7
    for script in (*ALL_SCRIPTS, *LOCAL_SCRIPTS, BIN / "_run.sh"):
        text = script.read_text(encoding="utf-8")
        assert text.startswith("#!/usr/bin/env bash\n"), script
        assert "\nset -euo pipefail\n" in text, script
        assert script.stat().st_mode & 0o111, f"{script} is not executable"


@pytest.mark.parametrize("script", CHANGING_SCRIPTS, ids=_ids(CHANGING_SCRIPTS))
def test_a_changing_script_refuses_without_the_flag(script: Path, tools: Tools) -> None:
    done = run_script(script, *BASE_ARGUMENTS, *_extra(script))
    assert done.returncode == 2, done.stderr
    assert ACK_FLAG in done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
def test_every_script_refuses_without_a_profile(script: Path, tools: Tools) -> None:
    arguments = ("--region", fake_tools.REGION, "--run-id", RUN_ID, ACK_FLAG, *_extra(script))
    if script in READ_ONLY_SCRIPTS:
        arguments = tuple(argument for argument in arguments if argument != ACK_FLAG)
    done = run_script(script, *arguments)
    assert done.returncode == 2, done.stderr
    assert "--profile" in done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
def test_a_profile_in_the_environment_is_not_a_profile(script: Path, tools: Tools) -> None:
    """AWS_PROFILE, and credentials in the environment, do not stand in for --profile."""
    arguments = ["--region", fake_tools.REGION, "--run-id", RUN_ID, *_extra(script)]
    if script not in READ_ONLY_SCRIPTS:
        arguments.append(ACK_FLAG)
    done = run_script(
        script,
        *arguments,
        environment={
            "AWS_PROFILE": PROFILE,
            "AWS_DEFAULT_PROFILE": PROFILE,
            "AWS_ACCESS_KEY_ID": "AKIA" + "EXAMPLE" * 2 + "12",
            "AWS_SECRET_ACCESS_KEY": "not-a-real-secret",
        },
    )
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
@pytest.mark.parametrize("profile", ["default", "DEFAULT", "", "bad name", "x;rm -rf", "-p"])
def test_the_default_profile_and_odd_names_are_refused(
    script: Path, profile: str, tools: Tools
) -> None:
    arguments = ["--profile", profile, "--region", fake_tools.REGION, "--run-id", RUN_ID]
    arguments += [*_extra(script)]
    if script not in READ_ONLY_SCRIPTS:
        arguments.append(ACK_FLAG)
    done = run_script(script, *arguments)
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
@pytest.mark.parametrize("missing", ["--region", "--run-id"], ids=["no region", "no run id"])
def test_region_and_run_id_have_no_default(script: Path, missing: str, tools: Tools) -> None:
    pairs = {"--profile": PROFILE, "--region": fake_tools.REGION, "--run-id": RUN_ID}
    del pairs[missing]
    arguments = [part for pair in pairs.items() for part in pair] + [*_extra(script)]
    if script not in READ_ONLY_SCRIPTS:
        arguments.append(ACK_FLAG)
    done = run_script(
        script,
        *arguments,
        environment={"AWS_REGION": "eu-west-1", "AWS_DEFAULT_REGION": "eu-west-1"},
    )
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", CHANGING_SCRIPTS, ids=_ids(CHANGING_SCRIPTS))
@pytest.mark.parametrize(
    "flag",
    ["--i-understand", "--i-understand-this-creates-billable", "-y", "--yes", "--force"],
)
def test_the_flag_has_no_short_form(script: Path, flag: str, tools: Tools) -> None:
    done = run_script(script, *BASE_ARGUMENTS, *_extra(script), flag)
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", CHANGING_SCRIPTS, ids=_ids(CHANGING_SCRIPTS))
def test_the_flag_cannot_come_from_the_environment(script: Path, tools: Tools) -> None:
    done = run_script(
        script,
        *BASE_ARGUMENTS,
        *_extra(script),
        environment={
            "I_UNDERSTAND_THIS_CREATES_BILLABLE_RESOURCES": "1",
            "TC_LAB_ACKNOWLEDGED": "true",
            "CI": "true",
        },
    )
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
@pytest.mark.parametrize("run_id", ["R1A", "1ab", "ab", "r1a_b", "toolongrunid1", "r1a;ls", "../x"])
def test_a_run_id_that_is_not_one_is_refused(script: Path, run_id: str, tools: Tools) -> None:
    arguments = ["--profile", PROFILE, "--region", fake_tools.REGION, "--run-id", run_id]
    arguments += [*_extra(script)]
    if script not in READ_ONLY_SCRIPTS:
        arguments.append(ACK_FLAG)
    done = run_script(script, *arguments)
    assert done.returncode == 2, done.stderr
    assert tools.calls() == []


@pytest.mark.parametrize("script", DEPLOY_SCRIPTS, ids=_ids(DEPLOY_SCRIPTS))
def test_a_deploy_stops_for_a_typed_confirmation_and_takes_none_from_a_pipe(
    script: Path, tools: Tools
) -> None:
    """With the flag and a profile a deploy still changes nothing without a terminal."""
    done = run_script(script, *BASE_ARGUMENTS, "--stack", "vulnerable", ACK_FLAG)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "terminal" in done.stderr
    # The plan and the cost were printed before the stop
    assert "PLAN: deploy the vulnerable stack" in done.stdout
    assert "Estimated cost" in done.stdout
    assert "per hour" in done.stdout
    started = tools.operations()
    assert "aws sts get-caller-identity" in started
    changing = {
        "aws cloudformation deploy",
        "aws secretsmanager put-secret-value",
        "terraform apply",
        "terraform destroy",
        "docker build",
        "docker push",
        "docker login",
    }
    assert changing.isdisjoint(started), started
    assert tools.world["repositories"] == []
    assert tools.world["roles"] == []


@pytest.mark.parametrize("script", ALL_SCRIPTS, ids=_ids(ALL_SCRIPTS))
def test_the_root_user_is_refused(script: Path, tools: Tools) -> None:
    tools.change(identity={**tools.world["identity"], "Arn": fake_tools.ROOT_ARN})
    tools.deploy("vulnerable")
    before = tools.world
    arguments = [*BASE_ARGUMENTS, *_extra(script)]
    if script not in READ_ONLY_SCRIPTS:
        arguments.append(ACK_FLAG)
    done = run_script(script, *arguments)
    if script.name == "inventory.sh":
        # The inventory only lists. It asks who the caller is to hold itself to the run
        # record, and does not refuse the root user
        assert done.returncode == 3
    else:
        assert done.returncode == 2, done.stdout + done.stderr
        assert "root" in done.stderr
        assert set(tools.operations()) <= {"aws sts get-caller-identity"}
    after = tools.world
    assert after == before


def test_the_entry_point_refuses_an_unknown_command(tools: Tools) -> None:
    done = run_script(BIN / "_run.sh", "delete-everything", *BASE_ARGUMENTS, ACK_FLAG)
    assert done.returncode == 2
    done = run_script(BIN / "_run.sh")
    assert done.returncode == 2
    assert tools.calls() == []


def test_an_out_dir_inside_a_git_work_tree_is_refused(tools: Tools, tmp_path: Path) -> None:
    work_tree = tmp_path / "repo"
    (work_tree / ".git").mkdir(parents=True)
    done = run_script(
        BIN / "inventory.sh", *BASE_ARGUMENTS, "--out-dir", str(work_tree / "lab-output")
    )
    assert done.returncode == 2
    assert "git" in done.stderr
    assert tools.calls() == []
    done = run_script(BIN / "inventory.sh", *BASE_ARGUMENTS, "--out-dir", "relative/dir")
    assert done.returncode == 2

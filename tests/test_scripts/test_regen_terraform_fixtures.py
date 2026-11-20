"""The safety rules of ``scripts/regen_terraform_fixtures.sh``, tested without Terraform.

The script must never let Terraform reach a real AWS account. These tests run a copy of
it in a repository layout of their own, with a stub named ``terraform`` first on PATH.
The stub records the arguments and the environment of every call and prints a canned
plan for ``show -json``, so the tests see exactly what Terraform would have been given,
while the caller's environment is made as hostile as a developer shell with a live AWS
session can be.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).parent.parent.parent
SCRIPT = REPO_ROOT / "scripts" / "regen_terraform_fixtures.sh"
LOCK_FILE = REPO_ROOT / "scripts" / "regen_terraform_fixtures.lock.hcl"
FIXTURE = "tf_refs_nested_blocks"
SOURCE_DIR = Path("tests/fixtures/defects") / FIXTURE
PLAN_PATH = Path("tests/fixtures/defects") / f"{FIXTURE}.plan.json"
PROVIDER_VERSION = "6.73.0"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="the script needs bash")

SKIPS = (
    "skip_credentials_validation",
    "skip_requesting_account_id",
    "skip_metadata_api_check",
    "skip_region_validation",
)

SAFE_SOURCE = """\
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

data "aws_iam_policy_document" "doc" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example/*"]  # an ARN pattern, not a comment
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "example"
}
"""

# What the caller's shell holds when a real AWS session is active
HOSTILE_ENVIRONMENT = {
    "AWS_PROFILE": "production-admin",
    "AWS_DEFAULT_PROFILE": "production-admin",
    "AWS_ACCESS_KEY_ID": "AKIAREALREALREALREAL",
    "AWS_SECRET_ACCESS_KEY": "real-secret",
    "AWS_SESSION_TOKEN": "real-session-token",
    "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/token",
    "AWS_ROLE_ARN": "arn:aws:iam::999988887777:role/admin",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.2/creds",
    "AWS_CONFIG_FILE": "/real/home/.aws/config",
    "AWS_SHARED_CREDENTIALS_FILE": "/real/home/.aws/credentials",
    "AWS_EC2_METADATA_DISABLED": "false",
    "TF_CLI_ARGS": "-refresh=true",
    "TF_CLI_ARGS_plan": "-refresh=true",
    "TF_VAR_secret": "leak",
    "TF_CLI_CONFIG_FILE": "/real/home/.terraformrc",
    "HTTPS_PROXY": "http://corporate-proxy:3128",
}

# The stub: record the call, print the canned plan for "show"
STUB = """\
#!/usr/bin/env bash
here="$(cd "$(dirname "$0")" && pwd)"
printf '%s\\n' "$*" >>"$here/calls.log"
env | sort >"$here/env.$1"
if [ "$1" = "show" ]; then
  cat "$here/plan.json"
fi
"""


def canned_plan(**overrides: Any) -> dict[str, Any]:
    """A plan that passes every check of the script."""
    plan: dict[str, Any] = {
        "format_version": "1.2",
        "terraform_version": "1.17.2",
        "planned_values": {
            "root_module": {
                "resources": [{"address": "aws_s3_bucket.data", "values": {"bucket": "example"}}]
            }
        },
        "configuration": {
            "provider_config": {
                "aws": {
                    "name": "aws",
                    "full_name": "registry.terraform.io/hashicorp/aws",
                    "version_constraint": PROVIDER_VERSION,
                    "expressions": {skip: {"constant_value": True} for skip in SKIPS},
                }
            },
            "root_module": {
                "resources": [
                    {
                        "address": "data.aws_iam_policy_document.doc",
                        "mode": "data",
                        "type": "aws_iam_policy_document",
                        "name": "doc",
                    }
                ]
            },
        },
    }
    plan.update(overrides)
    return plan


@dataclass
class Run:
    code: int
    stderr: str
    stdout: str
    calls: list[str]
    environments: dict[str, dict[str, str]]
    repo: Path

    @property
    def fixture_written(self) -> bool:
        return (self.repo / PLAN_PATH).exists()


@dataclass
class Sandbox:
    """A repository of its own that holds the script, one fixture and a stub Terraform."""

    root: Path

    @property
    def repo(self) -> Path:
        return self.root / "repo"

    @property
    def bin(self) -> Path:
        return self.root / "bin"

    def write_source(self, text: str, relative: str = "main.tf") -> None:
        path = self.repo / SOURCE_DIR / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_plan(self, plan: dict[str, Any]) -> None:
        (self.bin / "plan.json").write_text(json.dumps(plan), encoding="utf-8")

    def run(self, *arguments: str) -> Run:
        environment = {
            **HOSTILE_ENVIRONMENT,
            "PATH": os.pathsep.join(
                [str(self.bin), str(Path(sys.executable).parent), "/usr/bin", "/bin"]
            ),
            "HOME": str(self.root / "real-home"),
            "TMPDIR": str(self.root / "tmp"),
            "THREATCODE_TF_PLUGIN_CACHE_DIR": str(self.root / "plugin-cache"),
        }
        completed = subprocess.run(
            ["bash", str(self.repo / "scripts" / SCRIPT.name), *(arguments or (FIXTURE,))],
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        log = self.bin / "calls.log"
        calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        environments = {
            path.name.removeprefix("env."): dict(
                line.split("=", 1)
                for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            for path in sorted(self.bin.glob("env.*"))
        }
        return Run(
            completed.returncode, completed.stderr, completed.stdout, calls, environments, self.repo
        )


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    box = Sandbox(tmp_path)
    (box.repo / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, box.repo / "scripts" / SCRIPT.name)
    shutil.copy(LOCK_FILE, box.repo / "scripts" / LOCK_FILE.name)
    (box.root / "tmp").mkdir()
    # A home directory with credentials in it, which Terraform must never be pointed at
    aws = box.root / "real-home" / ".aws"
    aws.mkdir(parents=True)
    (aws / "credentials").write_text("[default]\naws_access_key_id = AKIAREAL\n", encoding="utf-8")
    box.bin.mkdir()
    stub = box.bin / "terraform"
    stub.write_text(STUB, encoding="utf-8")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    box.write_source(SAFE_SOURCE)
    box.write_plan(canned_plan())
    return box


class TestEnvironment:
    def test_only_the_four_commands_run_with_the_flags_that_keep_them_offline(
        self, sandbox: Sandbox
    ) -> None:
        run = sandbox.run()
        assert run.code == 0, run.stderr
        assert [call.split()[0] for call in run.calls] == ["init", "validate", "plan", "show"]
        plan_call = run.calls[2].split()
        assert "-refresh=false" in plan_call
        assert any(argument.startswith("-out=") for argument in plan_call)
        assert "-json" in run.calls[3].split()
        assert run.fixture_written

    def test_nothing_of_the_callers_aws_session_reaches_terraform(self, sandbox: Sandbox) -> None:
        run = sandbox.run()
        assert run.code == 0, run.stderr
        assert set(run.environments) == {"init", "validate", "plan", "show"}
        for command, environment in run.environments.items():
            assert environment["AWS_ACCESS_KEY_ID"] == "mock", command
            assert environment["AWS_SECRET_ACCESS_KEY"] == "mock", command
            assert environment["AWS_SESSION_TOKEN"] == "", command
            assert environment["AWS_PROFILE"] == "", command
            assert environment["AWS_DEFAULT_PROFILE"] == "", command
            assert environment["AWS_CONFIG_FILE"] == "/dev/null", command
            assert environment["AWS_SHARED_CREDENTIALS_FILE"] == "/dev/null", command
            assert environment["AWS_EC2_METADATA_DISABLED"] == "true", command
            assert environment["TF_IN_AUTOMATION"] == "1", command
            assert environment["TF_PLUGIN_CACHE_DIR"] == str(sandbox.root / "plugin-cache")
            passed_on = {name for name in environment if name.startswith(("AWS_", "TF_"))}
            assert passed_on == {
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "AWS_PROFILE",
                "AWS_DEFAULT_PROFILE",
                "AWS_CONFIG_FILE",
                "AWS_SHARED_CREDENTIALS_FILE",
                "AWS_EC2_METADATA_DISABLED",
                "TF_IN_AUTOMATION",
                "TF_PLUGIN_CACHE_DIR",
            }, command
            # Not the caller's home, where ~/.aws and ~/.terraformrc live
            assert environment["HOME"] != str(sandbox.root / "real-home"), command
            assert not (Path(environment["HOME"]) / ".aws").exists(), command
            for value in HOSTILE_ENVIRONMENT.values():
                assert value not in environment.values(), (command, value)

    def test_every_command_after_init_has_its_network_pointed_at_a_closed_port(
        self, sandbox: Sandbox
    ) -> None:
        run = sandbox.run()
        assert run.code == 0, run.stderr
        for command in ("validate", "plan", "show"):
            assert run.environments[command]["HTTPS_PROXY"] == "http://127.0.0.1:9", command
            assert run.environments[command]["HTTP_PROXY"] == "http://127.0.0.1:9", command
        # init has to reach the registry; it gets no proxy at all, not the caller's
        assert "HTTPS_PROXY" not in run.environments["init"]

    def test_the_plan_and_its_provenance_are_written(self, sandbox: Sandbox) -> None:
        run = sandbox.run()
        assert run.code == 0, run.stderr
        written = json.loads((run.repo / PLAN_PATH).read_text(encoding="utf-8"))
        assert written == canned_plan()
        provenance_path = run.repo / PLAN_PATH.with_name(f"{FIXTURE}.plan.provenance.json")
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        assert provenance["terraform_version"] == "1.17.2"
        assert provenance["provider"] == {
            "source": "registry.terraform.io/hashicorp/aws",
            "version": PROVIDER_VERSION,
        }
        assert provenance["source"] == str(SOURCE_DIR)
        assert [command.split()[1] for command in provenance["commands"][:4]] == [
            "init",
            "validate",
            "plan",
            "show",
        ]
        assert provenance["date"]

    def test_an_unknown_fixture_name_runs_nothing(self, sandbox: Sandbox) -> None:
        run = sandbox.run("no_such_fixture")
        assert run.code != 0
        assert "no fixture matches" in run.stderr
        assert run.calls == []


class TestSourcesAreCheckedBeforeTerraformRuns:
    def refused(self, sandbox: Sandbox, expected: str) -> None:
        run = sandbox.run()
        assert run.code != 0
        assert expected in run.stderr
        assert run.calls == [], "Terraform must not run on sources that were refused"
        assert not run.fixture_written

    @pytest.mark.parametrize(
        "data_source", ["aws_caller_identity", "aws_region", "aws_ami", "external", "http"]
    )
    def test_a_data_source_that_calls_an_api_is_refused(
        self, sandbox: Sandbox, data_source: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f'\ndata "{data_source}" "current" {{}}\n')
        self.refused(sandbox, f"data source {data_source} is not allowed")

    def test_a_data_source_in_a_module_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source('data "aws_caller_identity" "me" {}\n', "modules/inner/main.tf")
        self.refused(sandbox, "data source aws_caller_identity is not allowed")

    @pytest.mark.parametrize("skip", SKIPS)
    def test_a_provider_without_every_skip_switch_is_refused(
        self, sandbox: Sandbox, skip: str
    ) -> None:
        lines = [line for line in SAFE_SOURCE.splitlines() if not line.strip().startswith(skip)]
        sandbox.write_source("\n".join(lines) + "\n")
        self.refused(sandbox, f"the provider block must set {skip} = true")

    def test_a_skip_switch_set_to_false_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "skip_credentials_validation = true", "skip_credentials_validation = false"
            )
        )
        self.refused(sandbox, "the provider block must set skip_credentials_validation = true")

    def test_a_skip_switch_that_is_only_in_a_comment_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "  skip_metadata_api_check     = true", "  # skip_metadata_api_check     = true"
            )
        )
        self.refused(sandbox, "the provider block must set skip_metadata_api_check = true")

    @pytest.mark.parametrize(
        "argument", ['profile = "production-admin"', 'access_key = "AKIA"', "assume_role {\n  }"]
    )
    def test_a_provider_that_configures_credentials_is_refused(
        self, sandbox: Sandbox, argument: str
    ) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace('  region                      = "us-east-1"', f"  {argument}")
        )
        self.refused(sandbox, "the provider block must not configure credentials")

    def test_a_second_provider_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + '\nprovider "google" {\n}\n')
        self.refused(sandbox, "provider google is not allowed")

    def test_sources_without_a_provider_block_are_refused(self, sandbox: Sandbox) -> None:
        start = SAFE_SOURCE.index('provider "aws"')
        end = SAFE_SOURCE.index("}\n", start) + 2
        sandbox.write_source(SAFE_SOURCE[:start] + SAFE_SOURCE[end:])
        self.refused(sandbox, "expected exactly one provider block, found 0")

    def test_a_backend_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "terraform {\n", 'terraform {\n  backend "s3" {\n    bucket = "state"\n  }\n', 1
            )
        )
        self.refused(sandbox, "a backend or cloud block is not allowed")

    @pytest.mark.parametrize(
        "source",
        ["terraform-aws-modules/vpc/aws", "git::https://example.com/module.git", "../outside"],
    )
    def test_a_module_that_is_not_a_local_directory_is_refused(
        self, sandbox: Sandbox, source: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f'\nmodule "remote" {{\n  source = "{source}"\n}}\n')
        self.refused(sandbox, f"module or provider source {source} is not local")

    def test_block_comments_are_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n/* hidden */\n")
        self.refused(sandbox, "only '#' comments are allowed")

    def test_a_source_with_a_local_path_in_it_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n# copied from /Users/someone/project\n")
        run = sandbox.run()
        assert run.code != 0
        assert "is not scrubbed" in run.stderr
        assert run.calls == []


class TestOutputIsCheckedBeforeItIsWritten:
    def refused(self, sandbox: Sandbox, plan: dict[str, Any], expected: str) -> None:
        sandbox.write_plan(plan)
        run = sandbox.run()
        assert run.code != 0
        assert expected in run.stderr
        assert not run.fixture_written

    def test_an_account_id_that_is_not_a_documentation_id_is_refused(
        self, sandbox: Sandbox
    ) -> None:
        self.refused(
            sandbox,
            canned_plan(note="arn:aws:iam::999988887777:role/admin"),
            "account-id-like number 999988887777",
        )

    @pytest.mark.parametrize("account", ["123456789012", "111122223333", "444455556666"])
    def test_the_documentation_account_ids_are_accepted(
        self, sandbox: Sandbox, account: str
    ) -> None:
        sandbox.write_plan(canned_plan(note=f"arn:aws:iam::{account}:role/example"))
        run = sandbox.run()
        assert run.code == 0, run.stderr
        assert run.fixture_written

    @pytest.mark.parametrize(
        "path", ["/Users/someone/project", "/home/someone/project", "/var/folders/ab/T/x"]
    )
    def test_a_local_path_is_refused(self, sandbox: Sandbox, path: str) -> None:
        self.refused(sandbox, canned_plan(note=path), "a local path")

    def test_a_plan_made_with_another_provider_version_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        plan["configuration"]["provider_config"]["aws"]["version_constraint"] = "6.0.0"
        self.refused(sandbox, plan, f"does not pin the AWS provider to {PROVIDER_VERSION}")

    def test_a_plan_whose_provider_lacks_a_skip_switch_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        del plan["configuration"]["provider_config"]["aws"]["expressions"]["skip_region_validation"]
        self.refused(sandbox, plan, "was not planned with the offline provider settings")

    def test_a_plan_with_another_data_source_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        plan["configuration"]["root_module"]["resources"].append(
            {
                "address": "data.aws_caller_identity.me",
                "mode": "data",
                "type": "aws_caller_identity",
            }
        )
        self.refused(sandbox, plan, "was not planned with the offline provider settings")


def test_the_committed_fixtures_name_the_pinned_provider() -> None:
    """Every plan the script lists is committed with its sources and its provenance."""
    # The entries of FIXTURES: "name|source directory|plan JSON"
    listed = re.findall(
        r'^\s*"([\w-]+)\|([\w./-]+)\|([\w./-]+)"\s*$',
        SCRIPT.read_text(encoding="utf-8"),
        flags=re.M,
    )
    assert len(listed) >= 6
    for name, source, plan_path in listed:
        plan = json.loads((REPO_ROOT / plan_path).read_text(encoding="utf-8"))
        provider = plan["configuration"]["provider_config"]["aws"]
        assert provider["version_constraint"] == PROVIDER_VERSION, name
        assert (REPO_ROOT / source / "main.tf").is_file(), name
        provenance_path = REPO_ROOT / (plan_path.removesuffix(".json") + ".provenance.json")
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        assert provenance["provider"]["version"] == PROVIDER_VERSION, name
        assert provenance["terraform_version"] == plan["terraform_version"], name
        assert provenance["source"] == source, name


def test_the_committed_fixtures_are_scrubbed() -> None:
    """No fixture says whose machine or account it comes from.

    The script checks this when it writes a plan, with the user name and the host name
    of that machine as well; this covers what can be checked anywhere, and the
    hand-written files beside the plans.
    """
    allowed_accounts = {"123456789012", "111122223333", "444455556666"}
    local_path = re.compile(r"/(Users|home|root|private/tmp|var/folders)/")
    folders = [
        REPO_ROOT / "tests" / "fixtures" / "agentcore",
        REPO_ROOT / "tests" / "fixtures" / "terraform_refs",
        REPO_ROOT / "tests" / "fixtures" / "cloudformation_refs",
        *sorted((REPO_ROOT / "tests" / "fixtures" / "defects").glob("tf_refs_*")),
    ]
    files = [
        path
        for folder in folders
        for path in ([folder] if folder.is_file() else sorted(folder.rglob("*")))
        if path.is_file()
    ]
    assert len(files) >= 25
    for path in files:
        text = path.read_text(encoding="utf-8")
        accounts = {number for number in re.findall(r"\d+", text) if len(number) == 12}
        assert accounts <= allowed_accounts, path
        assert not local_path.search(text), path
        assert ".terraform" not in path.parts, path
        assert path.suffix in {".tf", ".json", ".yml"}, path

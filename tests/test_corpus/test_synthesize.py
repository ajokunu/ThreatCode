"""Tests for ``corpus_synthesize.py`` and for the driver that runs in the container.

No container is started: the tests look at the argument lists that would start one,
at the files the image is built from, and at how output is read back.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.conftest import manifest_data, unit_entry
from tests.test_corpus.loading import CONTAINER_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
synthesize = load_corpus_script("corpus_synthesize")
driver = load_corpus_script("unit_driver", CONTAINER_DIR)

IMAGE = "threatcode-corpus-synth:test"


@pytest.fixture(autouse=True)
def no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(command: Any, *args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"a test started a program: {command}")

    monkeypatch.setattr(synthesize.subprocess, "run", refuse)
    monkeypatch.setattr(synthesize.subprocess, "Popen", refuse)
    monkeypatch.setattr(driver.subprocess, "run", refuse)
    monkeypatch.setattr(driver.subprocess, "Popen", refuse)


def commands_for(kind: str, path: str, cache: Any) -> tuple[list[str], list[str]]:
    manifest = common.parse_manifest(manifest_data([unit_entry(kind, path)]))
    (unit,) = manifest.units()
    repo = manifest.repositories[0]
    return synthesize.unit_commands(unit, repo, cache, IMAGE, synthesize.Limits())


def options(command: list[str], name: str) -> list[str]:
    """Every value given to the option ``name`` before the image name."""
    before_image = command[: command.index(IMAGE)]
    return [before_image[i + 1] for i, word in enumerate(before_image) if word == name]


@pytest.fixture(params=[("cdk-app", "infra/cdk"), ("terraform-root-module", "terraform")])
def both(request: pytest.FixtureRequest, cache: Any) -> tuple[list[str], list[str]]:
    return commands_for(*request.param, cache)


class TestCommandLines:
    def test_the_only_host_directory_is_the_sample_read_only(
        self, both: tuple[list[str], list[str]], cache: Any
    ) -> None:
        for command in both:
            mounts = options(command, "--mount")
            binds = [mount for mount in mounts if mount.startswith("type=bind")]
            assert len(binds) == 1 and len(mounts) == 2
            (sample,) = binds
            assert sample.endswith(",target=/sample,readonly")
            sample_root = cache.root / "repos" / "awslabs" / "example-samples"
            assert f"source={sample_root}," in sample
            assert mounts[1].startswith("type=volume,source=tc-corpus-")
            assert mounts[1].endswith(",target=/work")
            assert "--volume" not in command and "-v" not in command
            assert "--volumes-from" not in command
            # the daemon keeps no log of what a container prints
            assert options(command, "--log-driver") == ["none"]

    def test_the_work_volume_is_a_tmpfs_of_a_fixed_size(self) -> None:
        command = synthesize.volume_create_command("tc-corpus-x", synthesize.Limits())
        assert command[:3] == ["docker", "volume", "create"] and command[-1] == "tc-corpus-x"
        opts = [command[i + 1] for i, word in enumerate(command) if word == "--opt"]
        assert opts[:2] == ["type=tmpfs", "device=tmpfs"]
        settings = opts[2].removeprefix("o=").split(",")
        assert "size=3g" in settings and "nr_inodes=1000000" in settings
        assert {"uid=10001", "gid=10001", "nosuid", "nodev"} <= set(settings)

    def test_the_holder_runs_nothing_of_the_sample(self) -> None:
        command = synthesize.holder_command(image=IMAGE, name="h", volume="tc-corpus-x")
        assert command[command.index(IMAGE) + 1 :] == ["sleep", "infinity"]
        assert options(command, "--network") == ["none"]
        assert options(command, "--cap-drop") == ["ALL"] and "--cap-add" not in command
        assert options(command, "--mount") == [
            "type=volume,source=tc-corpus-x,target=/hold,readonly"
        ]
        assert options(command, "--user") == ["10001:10001"] and "--read-only" in command
        assert "/sample" not in " ".join(command)
        assert synthesize.copy_out_command("h") == ["docker", "cp", "h:/hold/out", "-"]

    def test_no_credential_is_mounted_or_passed(self, both: tuple[list[str], list[str]]) -> None:
        home = str(Path.home())
        for command in both:
            text = " ".join(command)
            for word in (".aws", ".ssh", ".docker", "docker.sock", ".netrc", ".config", "gnupg"):
                assert word not in text
            for mount in options(command, "--mount"):
                source = dict(part.split("=", 1) for part in mount.split(",") if "=" in part)
                assert source["source"] != home and not home.startswith(source["source"] + "/")
            # nothing of the host's environment goes in: no --env, -e or --env-file at all
            assert not any(
                word in ("-e", "--env", "--env-file") or word.startswith(("--env=", "-e="))
                for word in command
            )
            assert not any("AWS_" in word or "TOKEN" in word for word in command)

    def test_no_host_network_and_no_privilege(self, both: tuple[list[str], list[str]]) -> None:
        deps, synth = both
        for command in both:
            assert "host" not in options(command, "--network")
            assert not any(word in ("--net", "--net=host", "--network=host") for word in command)
            for flag in ("--privileged", "--pid", "--ipc", "--uts", "--userns", "--device"):
                assert not any(word == flag or word.startswith(flag + "=") for word in command)
            assert "--add-host" not in command and "--publish" not in command
            assert options(command, "--cap-drop") == ["ALL"]
            assert options(command, "--security-opt") == ["no-new-privileges"]
            assert "--read-only" in command and "--rm" in command
            assert options(command, "--pull") == ["never"]
        assert options(synth, "--network") == ["none"]
        assert options(synth, "--cap-add") == []
        assert options(synth, "--user") == ["10001:10001"]
        assert options(deps, "--network") == ["bridge"]
        assert options(deps, "--cap-add") == ["NET_ADMIN", "SETUID", "SETGID", "SETPCAP"]
        assert options(deps, "--sysctl") == [
            "net.ipv6.conf.all.disable_ipv6=1",
            "net.ipv6.conf.default.disable_ipv6=1",
        ]
        assert options(synth, "--sysctl") == []

    def test_both_runs_have_limits(self, both: tuple[list[str], list[str]]) -> None:
        for command in both:
            assert options(command, "--memory") == ["4g"] == options(command, "--memory-swap")
            assert options(command, "--cpus") == ["4"]
            assert options(command, "--pids-limit") == ["2048"]
        limits = synthesize.Limits()
        assert 0 < limits.synth_seconds <= 3600 and 0 < limits.deps_seconds <= 3600

    def test_the_network_phase_starts_through_the_entry_script(
        self, both: tuple[list[str], list[str]]
    ) -> None:
        deps, synth = both
        after = deps[deps.index(IMAGE) + 1 :]
        assert after[:4] == [synthesize.ENTRY, "python3", synthesize.DRIVER, "deps"]
        after = synth[synth.index(IMAGE) + 1 :]
        assert after[:3] == ["python3", synthesize.DRIVER, "synth"]

    def test_the_driver_is_told_the_kind_and_the_unit(self, cache: Any) -> None:
        deps, synth = commands_for("terraform-root-module", "envs/dev", cache)
        assert deps[-4:] == ["--kind", "terraform", "--unit", "envs/dev"]
        assert synth[-4:] == ["--kind", "terraform", "--unit", "envs/dev"]
        deps, _ = commands_for("cdk-app", "infra", cache)
        assert deps[-4:] == ["--kind", "cdk", "--unit", "infra"]

    def test_a_cache_path_that_would_break_the_mount_syntax_is_refused(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(common.CorpusError, match="comma"):
            commands_for("cdk-app", "infra", common.Cache(tmp_path / "a,b"))

    def test_the_image_name_follows_the_files_it_is_built_from(self) -> None:
        assert re.fullmatch(r"threatcode-corpus-synth:[0-9a-f]{12}", synthesize.image_tag())
        assert set(synthesize.IMAGE_FILES) == {
            path.name for path in CONTAINER_DIR.iterdir() if path.is_file()
        }


class TestImageFiles:
    def test_the_base_image_and_the_tools_are_pinned(self) -> None:
        text = (CONTAINER_DIR / "Dockerfile").read_text(encoding="utf-8")
        (base,) = re.findall(r"^FROM (\S+)", text, re.M)
        assert re.search(r"@sha256:[0-9a-f]{64}$", base)
        assert re.search(r"^ARG TERRAFORM_VERSION=\d+\.\d+\.\d+$", text, re.M)
        assert re.search(r"^ARG AWS_CDK_VERSION=\d+\.\d+\.\d+$", text, re.M)
        assert "sha256sum -c" in text
        assert re.search(r"^USER 10001:10001$", text, re.M)

    def test_the_image_holds_no_credential_and_no_aws_setting(self) -> None:
        lines = (CONTAINER_DIR / "Dockerfile").read_text(encoding="utf-8").splitlines()
        text = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
        assert not re.search(r"AWS_(ACCESS|SECRET|SESSION|PROFILE|SHARED|CONFIG)", text)
        assert not re.search(r"SECRET|TOKEN|PASSWORD|\.aws\b|credentials", text)
        assert not re.search(r"^ENV\s+AWS_", text, re.M)
        assert not re.search(r"^(ADD|VOLUME)\b", text, re.M)

    def test_the_entry_script_closes_the_network_before_it_drops_root(self) -> None:
        text = (CONTAINER_DIR / "entry.sh").read_text(encoding="utf-8")
        assert text.startswith("#!/bin/bash\n") and "\nset -euo pipefail\n" in text
        # no firewall command is allowed to fail quietly
        assert "2>/dev/null" not in text and "|| true" not in text and "\nif ip" not in text
        for needed in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"):
            assert needed in text
        assert "--dport 443 -j ACCEPT" in text
        assert text.index("iptables -P OUTPUT DROP") < text.index("exec setpriv")
        assert "--bounding-set=-all" in text and "--no-new-privs" in text
        assert "--reuid 10001" in text

    def test_the_docker_stand_in_runs_nothing(self, tmp_path: Path) -> None:
        text = (CONTAINER_DIR / "docker-stub.sh").read_text(encoding="utf-8")
        cases = re.findall(r"^    ([a-z |*]+)\)$", text, re.M)
        assert cases == ["build | rm", "create", "cp", "*"]
        assert "exit 125" in text.split("*)")[1]
        # nothing in it starts a container runtime or any program beyond mkdir and echo
        commands = re.findall(r"^\s+([a-z]+) ", text.split("case ")[1], re.M)
        assert set(commands) <= {"exit", "echo", "mkdir", "for", "build"}


class TestDriverCommands:
    def test_cdk_is_only_ever_synth_with_lookups_disabled(self) -> None:
        command = driver.cdk_command()
        assert command[:3] == ["cdk", "synth", "--no-lookups"]
        assert not {"deploy", "bootstrap", "destroy", "import", "watch"} & set(command)
        assert driver.cdk_command(["--exclusively", "X"])[:3] == ["cdk", "synth", "--no-lookups"]

    def test_synth_is_tried_without_an_account_first_and_with_bundling_first(self) -> None:
        assert driver.CDK_ATTEMPTS == ((False, True), (False, False), (True, True), (True, False))
        assert "CDK_DEFAULT_ACCOUNT" not in driver.base_environment()
        assert driver.base_environment()["CDK_DEFAULT_REGION"] == "us-east-1"
        assert driver.PLACEHOLDER_ACCOUNT == "123456789012"

    def test_terraform_is_a_plan_that_refreshes_nothing(self) -> None:
        command = driver.terraform_plan_command()
        assert command[:3] == ["terraform", "plan", "-refresh=false"]
        assert "-input=false" in command
        assert not {"apply", "destroy", "import", "-auto-approve"} & set(command)

    def test_the_driver_never_names_apply_or_deploy_as_a_command(self) -> None:
        text = (CONTAINER_DIR / "unit_driver.py").read_text(encoding="utf-8")
        assert not re.search(r'"(apply|deploy|destroy|bootstrap)"', text)

    def test_the_override_injects_the_four_skip_settings_and_a_local_backend(self) -> None:
        text = driver.override_text('provider "aws" {\n  region = "eu-west-1"\n}\n')
        for setting in (
            "skip_credentials_validation",
            "skip_requesting_account_id",
            "skip_metadata_api_check",
            "skip_region_validation",
        ):
            assert f"  {setting} = true" in text
        assert 'backend "local"' in text
        assert 'access_key = "mock_access_key"' in text
        assert 'secret_key = "mock_secret_key"' in text
        assert text.count('provider "aws"') == 1

    def test_every_aws_provider_configuration_is_overridden(self) -> None:
        root = (
            'provider "aws" {\n  region = var.region\n  profile = "work"\n}\n'
            'provider "aws" {\n  alias = "east"\n  region = "us-east-1"\n'
            '  assume_role {\n    role_arn = "x"\n  }\n}\n'
            'provider "awscc" {\n  region = var.region\n}\n'
            'provider "random" {}\n'
        )
        text = driver.override_text(root)
        assert text.count('provider "aws" {') == 2
        assert '  alias = "east"' in text
        assert "  profile = null" in text
        assert text.count("skip_credentials_validation = true") == 2
        assert 'provider "awscc" {' in text and 'provider "random"' not in text
        # awscc has no skip settings; it gets mock keys and no retries
        awscc = text[text.index('provider "awscc"') :]
        assert "skip_" not in awscc and "max_retries = 1" in awscc

    def test_a_root_without_a_provider_block_still_gets_one(self) -> None:
        text = driver.override_text('resource "aws_s3_bucket" "b" {}\n')
        assert text.count('provider "aws" {') == 1
        assert 'provider "awscc"' not in text
        assert 'provider "awscc" {' in driver.override_text("", awscc=True)

    def test_the_environment_of_a_sample_names_no_real_credential(self) -> None:
        environment = driver.base_environment()
        assert environment["AWS_EC2_METADATA_DISABLED"] == "true"
        assert "AWS_PROFILE" not in environment and "AWS_SESSION_TOKEN" not in environment
        assert "AWS_ACCESS_KEY_ID" not in environment
        assert driver.MOCK_ACCESS_KEY.startswith("mock") and driver.MOCK_SECRET_KEY.startswith(
            "mock"
        )


class TestDriverReading:
    def test_required_variables_get_typed_placeholders(self) -> None:
        root = (
            'variable "name" {\n  type = string\n}\n'
            'variable "count" {\n  type = number\n  description = "how many"\n}\n'
            'variable "tags" {\n  type = map(string)\n}\n'
            'variable "zones" {\n  type = list(string)\n}\n'
            'variable "on" {\n  type = bool\n}\n'
            'variable "untyped" {}\n'
            'variable "has_default" {\n  type = string\n  default = "x"\n}\n'
            'variable "nested" {\n  type = object({\n    default = string\n  })\n'
            "  default = null\n}\n"
        )
        required = driver.required_variables(root)
        assert sorted(required) == ["count", "name", "on", "tags", "untyped", "zones"]
        values = {name: driver.placeholder(kind) for name, kind in required.items()}
        assert values == {
            "name": "tc-placeholder",
            "count": 1,
            "tags": {},
            "zones": [],
            "on": False,
            "untyped": "tc-placeholder",
        }

    def test_a_plan_that_needs_a_data_source_needs_a_live_account(self) -> None:
        output = (
            "Error: reading STS Caller Identity\n\n"
            "  with module.core.data.aws_caller_identity.current,\n"
            '  on ../../data.tf line 8, in data "aws_caller_identity" "current":\n'
            '   8: data "aws_caller_identity" "current" {}\n\n'
            "operation error STS: GetCallerIdentity\n"
            "Error: reading EC2 Availability Zones\n\n"
            "  with data.aws_availability_zones.available,\n"
        )
        reason = driver.live_account_reason(output)
        assert reason.startswith("needs live account: data sources ")
        assert "data.aws_availability_zones.available" in reason
        assert "module.core.data.aws_caller_identity.current" in reason

    def test_a_provider_that_validates_credentials_needs_a_live_account(self) -> None:
        output = (
            "Error: validating provider credentials: retrieving caller identity from STS: "
            "operation error STS: GetCallerIdentity, exceeded maximum number of attempts, 1, "
            "https response error StatusCode: 0, RequestID: , request send failed\n\n"
            '  with provider["registry.terraform.io/hashicorp/awscc"],\n'
        )
        assert driver.live_account_reason(output) == (
            "needs live account: provider awscc validates credentials when it starts"
        )

    def test_any_other_plan_error_is_a_failure_not_a_skip(self) -> None:
        output = 'Error: Unsupported argument\n\n  on main.tf line 3, in resource "x" "y":\n'
        assert driver.live_account_reason(output) == ""
        rejected = (
            "Error: Invalid value for variable\n\n"
            '  on variables.tf line 4, in variable "role":\n'
            "The role must be one a principal can reach with sts:AssumeRole.\n"
        )
        assert driver.live_account_reason(rejected) == ""

    def test_a_provider_that_cannot_be_configured_needs_a_live_account(self) -> None:
        output = "Error: configuring Terraform AWS Provider: no valid credential sources found\n"
        assert driver.live_account_reason(output).startswith(
            "needs live account: a provider cannot start: "
        )
        guard = (
            "Error: AWS account ID not allowed: \n\n"
            '  with provider["registry.terraform.io/hashicorp/aws"],\n'
        )
        assert driver.live_account_reason(guard) == (
            "needs live account: provider aws checks allowed_account_ids "
            "against the account of a real caller"
        )

    def test_an_aws_call_while_planning_needs_a_live_account(self) -> None:
        output = (
            "Error: operation error DynamoDB: DescribeTable, exceeded maximum number of "
            "attempts, 1, https response error StatusCode: 0, RequestID: , request send failed, "
            'Post "https://dynamodb.us-east-1.amazonaws.com/": dial tcp: lookup x: network is '
            "unreachable\n\n  with module.backend.aws_dynamodb_table.feedback,\n"
            '  on modules/backend/feedback.tf line 13, in resource "aws_dynamodb_table" "f":\n'
        )
        assert driver.live_account_reason(output) == (
            "needs live account: module.backend.aws_dynamodb_table.feedback "
            "calls DynamoDB DescribeTable while planning"
        )

    def test_a_data_source_of_another_provider_is_a_failure(self) -> None:
        output = (
            "Error: Invalid function argument\n\n  with data.archive_file.webhook,\n"
            'Invalid value for "path" parameter: no file exists at "handlers/webhook.py"\n'
        )
        assert driver.live_account_reason(output) == ""

    def test_a_plan_with_one_error_that_is_not_about_an_account_is_a_failure(self) -> None:
        output = (
            "Error: reading STS Caller Identity\n\n  with data.aws_caller_identity.current,\n"
            'Error: Unsupported argument\n\n  on main.tf line 3, in resource "x" "y":\n'
        )
        assert driver.live_account_reason(output) == ""

    def test_the_lines_of_a_plan_are_not_quoted_in_an_error(self) -> None:
        output = (
            '  + alarm_description = "More than 10 invocations failed"\n'
            "  # aws_cloudwatch_metric_alarm.errors will be created\n"
            "Error: Invalid function argument\n"
        )
        assert driver.error_lines(output) == "Error: Invalid function argument"

    def test_error_text_states_the_error_and_quotes_no_source(self) -> None:
        output = (
            "│ Error: Invalid value for variable\n"
            "│ \n"
            '│   on variables.tf line 12, in variable "name":\n'
            '│   12:   default = "a secret looking value"\n'
            "│ \n"
            "│ The name must be lowercase.\n"
        )
        text = driver.error_lines(output)
        assert text == "Error: Invalid value for variable"
        assert "a secret looking value" not in text
        assert len(driver.error_lines("error: " + "x" * 5000)) <= driver.ERROR_LIMIT

    def test_the_language_of_a_cdk_app_comes_from_its_command(self, tmp_path: Path) -> None:
        cases = {
            "npx ts-node --prefer-ts-exts bin/app.ts": "node",
            "node dist/bin/cdk.js": "node",
            "python3 app.py": "python",
            "uv run app.py": "python",
            "mvn -e -q compile exec:java": "java",
            "dotnet run --project src/App.csproj": "csharp",
            "go mod download && go run app.go": "go",
        }
        for command, language in cases.items():
            assert driver.cdk_language(command, tmp_path) == language


class TestPythonDependencies:
    @pytest.fixture
    def sample(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        monkeypatch.setattr(driver, "SOURCE", tmp_path)
        return tmp_path

    def write(self, root: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")

    def test_the_requirements_file_that_lists_the_cdk_wins(self, sample: Path) -> None:
        self.write(
            sample,
            {
                "requirements.txt": "strands-agents\n",
                "requirements-cdk.txt": "aws-cdk-lib>=2.200\nconstructs\n",
                "cdk/app.py": "",
            },
        )
        where, arguments, source = driver.python_requirements(sample / "cdk")
        assert (where, arguments, source) == (
            sample,
            ["-r", "requirements-cdk.txt"],
            "requirements-cdk.txt",
        )

    def test_a_file_beside_the_app_is_preferred_to_one_above(self, sample: Path) -> None:
        self.write(
            sample,
            {"requirements.txt": "aws-cdk-lib\n", "infra/requirements.txt": "aws-cdk-lib\n"},
        )
        where, arguments, _ = driver.python_requirements(sample / "infra")
        assert (where, arguments) == (sample / "infra", ["-r", "requirements.txt"])

    def test_a_file_elsewhere_in_the_sample_is_found(self, sample: Path) -> None:
        self.write(
            sample,
            {
                "deployment/app.py": "",
                "source/requirements.txt": "aws-cdk-lib\ncdk-nag\n",
                "source/agent/requirements.txt": "strands-agents\n",
                "node_modules/x/requirements.txt": "aws-cdk-lib\n",
            },
        )
        where, arguments, source = driver.python_requirements(sample / "deployment")
        assert (where, arguments, source) == (
            sample / "source",
            ["-r", "requirements.txt"],
            "source/requirements.txt",
        )

    def test_the_nearest_file_is_the_fallback_and_nothing_gives_none(self, sample: Path) -> None:
        self.write(sample, {"infra/app.py": ""})
        assert driver.python_requirements(sample / "infra") is None
        self.write(sample, {"requirements.txt": "boto3\n"})
        where, arguments, _ = driver.python_requirements(sample / "infra")
        assert (where, arguments) == (sample, ["-r", "requirements.txt"])

    def test_a_dependency_group_that_lists_the_cdk_is_installed(self, sample: Path) -> None:
        pytest.importorskip("tomllib")
        self.write(
            sample,
            {
                "pyproject.toml": (
                    '[project]\nname = "x"\ndependencies = ["strands-agents>=1"]\n'
                    "[dependency-groups]\n"
                    'cdk = ["aws-cdk-lib>=2.260", "aws-cdk-aws-bedrock-agentcore-alpha"]\n'
                    'docs = ["mkdocs"]\n'
                ),
                "cdk/app.py": "",
            },
        )
        where, arguments, source = driver.python_requirements(sample / "cdk")
        assert where == sample and "pyproject.toml" in source
        assert arguments == [
            "strands-agents>=1",
            "aws-cdk-lib>=2.260",
            "aws-cdk-aws-bedrock-agentcore-alpha",
        ]

    def test_cdk_modules_of_the_pyproject_beside_a_requirements_file_are_installed_too(
        self, sample: Path
    ) -> None:
        pytest.importorskip("tomllib")
        self.write(
            sample,
            {
                "infra/requirements.txt": "aws-cdk-lib==2.240.0\nconstructs\n",
                "infra/pyproject.toml": (
                    '[project]\nname = "x"\ndependencies = [\n  "aws-cdk-lib>=2.240",\n'
                    '  "aws-cdk.aws-bedrock-agentcore-alpha>=2.240.0a0",\n  "boto3",\n]\n'
                ),
            },
        )
        where, arguments, source = driver.python_requirements(sample / "infra")
        assert where == sample / "infra"
        assert arguments == [
            "-r",
            "requirements.txt",
            "aws-cdk-lib>=2.240",
            "aws-cdk.aws-bedrock-agentcore-alpha>=2.240.0a0",
        ]
        assert source == "infra/requirements.txt and pyproject.toml"

    def test_an_attempt_is_named_by_what_it_adds(self) -> None:
        assert driver.attempt_name(False, True) == ""
        assert driver.attempt_name(False, False) == "with asset bundling off"
        assert driver.attempt_name(True, True) == "with the documentation account"
        assert driver.attempt_name(True, False) == (
            "with the documentation account and with asset bundling off"
        )


class TestReadingBack:
    def test_a_link_is_never_followed(self, tmp_path: Path) -> None:
        secret = tmp_path / "host-secret.json"
        secret.write_text('{"state": "synthesized", "inputs": ["plan.json"]}', encoding="utf-8")
        output = tmp_path / "out"
        output.mkdir()
        os.symlink(secret, output / "outcome.json")
        assert synthesize.read_container_outcome(output) == (
            None,
            "the outcome is not a regular file",
        )
        os.symlink(tmp_path, output / "linked")
        assert synthesize.regular_file_inside(output, "linked/host-secret.json", 10**6) is None
        assert synthesize.regular_file_inside(output, "../host-secret.json", 10**6) is None

    def test_a_synthesized_unit_needs_a_real_input_file(self, tmp_path: Path) -> None:
        output = tmp_path / "out"
        output.mkdir()
        outside = tmp_path / "plan.json"
        outside.write_text("{}", encoding="utf-8")
        os.symlink(outside, output / "plan.json")
        written = {"state": "synthesized", "inputs": ["plan.json", "missing.json"]}
        outcome = synthesize.final_outcome(written, output, "fallback")
        assert outcome["state"] == "failed" and outcome["inputs"] == []
        (output / "plan.json").unlink()
        (output / "plan.json").write_text("{}", encoding="utf-8")
        outcome = synthesize.final_outcome(written, output, "fallback")
        assert outcome["state"] == "synthesized"
        assert outcome["inputs"] == ["synth/plan.json"]

    @pytest.mark.parametrize(
        ("written", "state", "field"),
        [
            (None, "failed", "error"),
            ({"state": "skipped", "reason": "needs live account: x"}, "skipped", "reason"),
            ({"state": "failed", "error": "boom"}, "failed", "error"),
            ({"state": "as_is", "inputs": ["x"]}, "failed", "error"),
            ({"state": "anything else"}, "failed", "error"),
            ({"state": "skipped"}, "failed", "error"),
            ({"state": "failed", "notes": 5}, "failed", "error"),
            ({"state": "synthesized", "inputs": "plan.json"}, "failed", "error"),
            ({"state": "skipped", "reason": "x", "error": "y"}, "failed", "error"),
            ({"state": "skipped", "reason": "x", "extra": 1}, "failed", "error"),
            ({"state": "failed", "error": "x", "tools": {"a": 5}}, "failed", "error"),
            ({"state": "failed", "error": "x", "tools": []}, "failed", "error"),
            ({"state": "skipped", "reason": ["x"]}, "failed", "error"),
            ([1, 2], "failed", "error"),
            ("synthesized", "failed", "error"),
        ],
    )
    def test_whatever_a_container_wrote_the_unit_ends_in_one_state(
        self, tmp_path: Path, written: Any, state: str, field: str
    ) -> None:
        outcome = synthesize.final_outcome(written, tmp_path, "the container left no outcome")
        assert outcome["state"] == state and outcome[field]
        assert outcome["inputs"] == []
        data = manifest_data([unit_entry("cdk-app", "infra", outcome)])
        assert common.manifest_errors(data) == []

    @pytest.mark.parametrize(
        ("text", "kept"),
        [
            (
                "cdk synth failed: throw new Error('needs an account: -c account=...'); "
                "| Error: needs an account: -c account=...",
                "cdk synth failed: Error: needs an account: -c account=...",
            ),
            (
                "cdk synth failed: raise ValueError( | ValueError: no stage given || "
                "with the documentation account: raise KeyError( | KeyError: 'x'",
                "cdk synth failed: ValueError: no stage given || "
                "with the documentation account: KeyError: 'x'",
            ),
            (
                "terraform plan failed: Error: Invalid value",
                "terraform plan failed: Error: Invalid value",
            ),
            ("two\n  lines", "two lines"),
            (
                chr(0x274C) + " ERROR: x is required " + chr(0x2014) + " set it",
                "ERROR: x is required - set it",
            ),
            (chr(0xAB) + "CannotFindAsset" + chr(0xBB) + " no asset", '"CannotFindAsset" no asset'),
        ],
    )
    def test_a_recorded_error_is_one_line_and_quotes_no_source(self, text: str, kept: str) -> None:
        assert synthesize.one_line(text) == kept
        outcome = synthesize.final_outcome({"state": "failed", "error": text}, Path("."), "x")
        assert outcome["error"] == kept

    def test_a_template_is_scanner_input_as_it_is(self, cache: Any) -> None:
        manifest = common.parse_manifest(
            manifest_data([unit_entry("cloudformation-template", "deploy/template.yaml")])
        )
        (unit,) = manifest.units()
        repo = manifest.repositories[0]
        assert synthesize.as_is_outcome(unit, repo, cache)["state"] == "failed"
        target = cache.worktree(repo) / "deploy" / "template.yaml"
        target.parent.mkdir(parents=True)
        target.write_text("Resources: {}\n", encoding="utf-8")
        outcome = synthesize.as_is_outcome(unit, repo, cache)
        assert (outcome["state"], outcome["inputs"]) == ("as_is", ["deploy/template.yaml"])

    def test_record_writes_outcomes_into_the_manifest_file(
        self, tmp_path: Path, cache: Any
    ) -> None:
        path = tmp_path / "manifest.json"
        units = [
            unit_entry("cloudformation-template", "template.yaml"),
            unit_entry("cdk-app", "infra"),
        ]
        path.write_text(common.render_manifest(manifest_data(units)), encoding="utf-8")
        manifest = common.load_manifest(path)
        first, _second = manifest.units()
        synthesize.write_outcome(
            cache, first, {"state": "as_is", "date": "2026-11-22", "inputs": ["template.yaml"]}
        )
        assert synthesize.record(manifest, cache) == (1, 1)
        stored = json.loads(path.read_text(encoding="utf-8"))["repositories"][0]["units"]
        assert stored[0]["outcome"]["state"] == "as_is" and "outcome" not in stored[1]

    def test_without_a_container_runtime_nothing_runs(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def missing(command: Any, *args: Any, **kwargs: Any) -> None:
            raise FileNotFoundError("docker")

        monkeypatch.setattr(synthesize.subprocess, "run", missing)
        monkeypatch.setattr(synthesize.subprocess, "Popen", missing)
        docker = synthesize.Docker(tmp_path / "config")
        with pytest.raises(common.CorpusError, match="never run on the host"):
            docker.require()
        docker._host = "unix:///x.sock"
        with pytest.raises(common.CorpusError, match="never run on the host"):
            docker.run(["docker", "run", "--name", "n", "i"], 10, 100)

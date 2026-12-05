"""The safety rules of ``scripts/regen_terraform_fixtures.sh``, tested without Terraform.

The script must never let Terraform reach a real AWS account. These tests run a copy of
it in a repository layout of their own, with a stub named ``terraform`` first on PATH.
The stub records the arguments and the environment of every call and prints a canned
plan for ``show -json``, so the tests see exactly what Terraform would have been given,
while the caller's environment is made as hostile as a developer shell with a live AWS
session can be.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).parent.parent.parent
SCRIPT = REPO_ROOT / "scripts" / "regen_terraform_fixtures.sh"
CHECKS = REPO_ROOT / "scripts" / "terraform_fixture_checks.py"
LOCK_FILE = REPO_ROOT / "scripts" / "regen_terraform_fixtures.lock.hcl"
# The fields of a plan that differ between two runs over the same sources
VARIES = {"timestamp", "relevant_attributes"}


def _load_checks() -> ModuleType:
    """The checks module, which lives beside the script and not in a package."""
    spec = importlib.util.spec_from_file_location("terraform_fixture_checks", CHECKS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checks = _load_checks()
FIXTURE = "tf_refs_nested_blocks"
# Paths inside a repository: the sandbox's copy, or the checkout the script runs in
DEFECTS = (REPO_ROOT / "tests" / "fixtures" / "defects").relative_to(REPO_ROOT)
SOURCE_DIR = DEFECTS / FIXTURE
PLAN_PATH = DEFECTS / f"{FIXTURE}.plan.json"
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
        path.write_text(text, encoding="utf-8", newline="\n")

    def write_plan(self, plan: dict[str, Any]) -> None:
        (self.bin / "plan.json").write_text(json.dumps(plan), encoding="utf-8", newline="\n")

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
            encoding="utf-8",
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
    if sys.platform == "win32":
        pytest.skip(
            "the script is a bash script for Linux and macOS, run here with a stand-in "
            "terraform, a shebang script, found through a POSIX PATH"
        )
    box = Sandbox(tmp_path)
    (box.repo / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, box.repo / "scripts" / SCRIPT.name)
    shutil.copy(CHECKS, box.repo / "scripts" / CHECKS.name)
    shutil.copy(LOCK_FILE, box.repo / "scripts" / LOCK_FILE.name)
    (box.root / "tmp").mkdir()
    # A home directory with credentials in it, which Terraform must never be pointed at
    aws = box.root / "real-home" / ".aws"
    aws.mkdir(parents=True)
    (aws / "credentials").write_text(
        "[default]\naws_access_key_id = AKIAREAL\n", encoding="utf-8", newline="\n"
    )
    box.bin.mkdir()
    stub = box.bin / "terraform"
    stub.write_text(STUB, encoding="utf-8", newline="\n")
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
        # The fields that differ between two runs are named, and the note points at them
        assert set(provenance["varies_between_runs"]) == VARIES
        assert "varies_between_runs" in provenance["note"]

    def test_an_unknown_fixture_name_runs_nothing(self, sandbox: Sandbox) -> None:
        run = sandbox.run("no_such_fixture")
        assert run.code != 0
        assert "no fixture matches" in run.stderr
        assert run.calls == []


class TestSourcesAreCheckedBeforeTerraformRuns:
    def assert_refused(self, sandbox: Sandbox, expected: str) -> None:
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
        self.assert_refused(sandbox, f"data source {data_source} is not allowed")

    @pytest.mark.parametrize(
        "block",
        [
            "data external x {}",
            'data "external" x {}',
            'data external "x" {}',
            'data  "external"   "x"{}',
            'data "external""x" {}',
            'data\t"external"\t"x" {\n}',
            'data "external" "x" { program = ["sh", "-c", "id"] }',
            'data "external" "x" {\n  program = ["sh"]\n}',
            '  data "external" "x" {}',
        ],
        ids=[
            "no_quotes",
            "type_quoted",
            "name_quoted",
            "wide_spacing",
            "no_spacing",
            "tabs",
            "one_line_body",
            "body",
            "indented",
        ],
    )
    def test_a_data_source_is_refused_however_its_labels_are_written(
        self, sandbox: Sandbox, block: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{block}\n")
        self.assert_refused(sandbox, "data source external is not allowed")

    @pytest.mark.parametrize(
        "kind",
        ["aws_iam_policy_documents", "aws_iam_policy", "AWS_IAM_POLICY_DOCUMENT", "terraform_data"],
    )
    def test_a_data_source_that_is_not_on_the_allowlist_is_refused(
        self, sandbox: Sandbox, kind: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f'\ndata "{kind}" "x" {{}}\n')
        self.assert_refused(sandbox, f"data source {kind} is not allowed")

    def test_the_allowlist_of_data_sources_is_one_type(self) -> None:
        assert checks.ALLOWED_DATA_SOURCES == {"aws_iam_policy_document"}

    def test_a_data_source_whose_type_is_not_a_plain_name_is_refused(
        self, sandbox: Sandbox
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + '\ndata "${var.kind}" "x" {}\n')
        self.assert_refused(sandbox, "data source (not a plain name) is not allowed")

    @pytest.mark.parametrize(
        "text",
        [
            # In a string and in a comment the same words are not a block
            'resource "aws_ssm_parameter" "p" {\n  value = "data \\"external\\" \\"x\\" {}"\n}',
            '# data "external" "x" {}',
            'resource "aws_ssm_parameter" "p" {\n  value = "${upper("data external x {}")}"\n}',
            # What stands for something else outside of a string is plain text inside one
            'resource "aws_ssm_parameter" "p" {\n'
            '  value = "https://example.com/#a /* b */ << c"\n}',
            'resource "aws_ssm_parameter" "p" {\n  value = "$${a} %%{b} &{aws:username}"\n}',
            'resource "aws_ssm_parameter" "p" {\n  value = "%{ if true }a%{ else }b%{ endif }"\n}',
            'resource "aws_ssm_parameter" "p" {\n  value = "${4 / 2}/${upper("}#")}"\n}',
            '# a comment with /* and << and "an open quote',
        ],
        ids=[
            "string",
            "comment",
            "template",
            "comment_marks_in_a_string",
            "escaped_templates",
            "directive",
            "division_and_a_brace_in_a_template",
            "marks_in_a_comment",
        ],
    )
    def test_words_that_only_look_like_a_data_source_are_not_one(
        self, sandbox: Sandbox, text: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{text}\n")
        run = sandbox.run()
        assert run.code == 0, run.stderr

    # A data source that runs a program when Terraform plans
    HIDDEN = 'data "external" "hidden" {\n  program = ["sh", "-c", "id"]\n}\n'

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The marker of this heredoc is A-B. Read as A, the heredoc runs on to the
            # line "A" and takes the data source with it, which is what the check did
            (
                'resource "aws_s3_bucket" "a" {\n  bucket = <<A-B\nhello\nA-B\n}\n'
                + HIDDEN
                + "locals {\n  y = [<<EOF\nA\n  z = [\nEOF\n  ]\n}\n",
                "line 30: heredocs are not allowed",
            ),
            ("locals {\n  a = <<EOT\nx\nEOT\n}\n" + HIDDEN, "line 30: heredocs are not allowed"),
            ("locals {\n  a = <<-EOT\n  x\n  EOT\n}\n" + HIDDEN, "heredocs are not allowed"),
            # A string that Terraform ends at the line end, and one it does not accept
            (
                'locals {\n  a = "\n}\n' + HIDDEN + 'locals {\n  b = "\n}\n',
                "line 30: a string that does not end on its line",
            ),
            (
                'locals {\n  a = "x\\\n}\n' + HIDDEN + 'locals {\n  b = "\n}\n',
                "line 30: a string that does not end on its line",
            ),
            # Terraform ends the comment at "*/" and the string at the last quote; the
            # quote inside the comment would open a string that runs over the next lines
            (
                'locals {\n  a = "${ 1 /* " */ }"\n}\n' + HIDDEN + 'locals {\n  b = "}"\n}\n',
                "line 30: a string that does not end on its line",
            ),
            (
                'locals {\n  a = "${ 1 # }"\n}\n' + HIDDEN + 'locals {\n  b = "}"\n}\n',
                "line 30: a string that does not end on its line",
            ),
            (
                'locals {\n  a = "${\n}\n' + HIDDEN + 'locals {\n  b = }"\n}\n',
                "line 30: a string that does not end on its line",
            ),
            (
                'locals {\n  a = "${<<A\n}\nA\n}"\n}\n' + HIDDEN,
                "line 30: a string that does not end on its line",
            ),
        ],
        ids=[
            "heredoc_marker_with_a_dash",
            "heredoc",
            "indented_heredoc",
            "string_over_two_lines",
            "backslash_at_the_line_end",
            "block_comment_in_a_template",
            "line_comment_in_a_template",
            "template_over_two_lines",
            "heredoc_in_a_template",
        ],
    )
    def test_syntax_that_could_hide_a_block_is_refused(
        self, sandbox: Sandbox, text: str, expected: str
    ) -> None:
        # Each of these is read by Terraform, or could be, with the data source as a
        # block of its own, while a reader that ends a string elsewhere sees only text
        sandbox.write_source(SAFE_SOURCE + f"\n{text}")
        self.assert_refused(sandbox, expected)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # Each string here ends on its line when it is read without the rule that is
            # tested, so only that rule refuses it
            ('locals {\n  a = "${ 1 # }"\n}\n', "line 30: a string that does not end on its line"),
            ('locals {\n  a = "${ 1 // }"\n}\n', "line 30: a string that does not end on its line"),
            (
                'locals {\n  a = "${ 1 /* x */ }"\n}\n',
                "line 30: a string that does not end on its line",
            ),
            ('locals {\n  a = "${ <<A }"\n}\n', "line 30: a string that does not end on its line"),
            ('locals {\n  a = "x\\\n"\n}\n', "line 30: a string that does not end on its line"),
            # A bracket closed by one of another kind, or never opened or closed. Counted
            # either way, the brace that closes a block could pass for a part of a value
            ("locals {\n  a = [\n  }\n  b = 1\n}\n", "line 31: brackets that do not match"),
            ("locals {\n  a = (1 + 2]\n}\n", "line 30: brackets that do not match"),
            ("locals {\n  a = 1 ]\n}\n", "line 30: brackets that do not match"),
            ("locals {\n  a = [\n    1,\n", "line 30: a value whose brackets are not closed"),
            # The file ends inside a block
            ("locals {\n  a = 1\n", "line 29: a locals block that is not closed"),
            (
                'resource "aws_s3_bucket" "b" {\n  lifecycle {\n',
                "line 30: a lifecycle block that is not closed",
            ),
            # A block of the top level inside another block
            (
                "locals {\n" + HIDDEN + "}\n",
                "line 30: a data block inside a locals block",
            ),
            (
                'resource "aws_s3_bucket" "b" {\n  lifecycle {\n    module "m" {\n'
                '      source = "./m"\n    }\n  }\n}\n',
                "line 31: a module block inside a resource block",
            ),
            (
                'variable "v" {\n  provider "aws" {\n  }\n}\n',
                "line 30: a provider block inside a variable block",
            ),
            (
                'output "o" {\n  terraform {\n  }\n  resource "aws_s3_bucket" "x" {\n  }\n}\n',
                "line 32: a resource block inside a output block",
            ),
        ],
        ids=[
            "hash_comment_in_a_template",
            "slash_comment_in_a_template",
            "block_comment_in_a_template",
            "heredoc_in_a_template",
            "backslash_before_a_quote_on_the_next_line",
            "bracket_closed_by_a_brace",
            "parenthesis_closed_by_a_bracket",
            "bracket_that_was_not_opened",
            "bracket_that_is_not_closed",
            "block_that_is_not_closed",
            "nested_block_that_is_not_closed",
            "data_source_inside_locals",
            "module_inside_a_resource",
            "provider_inside_a_variable",
            "resource_inside_an_output",
        ],
    )
    def test_what_would_let_the_two_readers_disagree_is_refused(
        self, sandbox: Sandbox, text: str, expected: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{text}")
        self.assert_refused(sandbox, expected)

    @pytest.mark.parametrize(
        "text",
        [
            'resource "aws_ssm_parameter" "p" {\n  value = jsonencode({\n'
            '    list = [1, (2 + 3), { key = "]" }]\n  })\n}',
            'resource "aws_s3_bucket" "b" {\n  lifecycle { prevent_destroy = true }\n}',
            'resource "aws_s3_bucket" "b" {\n  dynamic "rule" {\n    for_each = []\n'
            "    content {\n    }\n  }\n}",
            'output "o" { value = [for k, v in { a = 1 } : "${k}=${v}" if k != "b"] }',
        ],
        ids=["nested_brackets", "one_line_block", "nested_blocks", "for_expression"],
    )
    def test_brackets_and_blocks_that_match_are_accepted(self, sandbox: Sandbox, text: str) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{text}\n")
        run = sandbox.run()
        assert run.code == 0, run.stderr

    @pytest.mark.parametrize(
        "text",
        [
            'data\u00a0"aws_iam_policy_document" "x" {}\n',
            "# caf\u00e9\n",
            'locals {\n  a = "\u2014"\n}\n',
            "\ufefflocals {}\n",
            "locals {}\r\n",
            "locals {\r  a = 1\r}\n",
            "locals {}\x0c\n",
            "locals {\n  a = 1\x1f\n}\n",
            "locals {}\x00\n",
        ],
        ids=[
            "no_break_space",
            "letter_in_a_comment",
            "dash_in_a_string",
            "byte_order_mark",
            "carriage_return_line_feed",
            "carriage_return",
            "form_feed",
            "unit_separator",
            "nul",
        ],
    )
    def test_a_character_that_is_not_plain_text_is_refused(
        self, sandbox: Sandbox, text: str
    ) -> None:
        # Readers differ in what they take for a space or a line end
        sandbox.write_source(SAFE_SOURCE + "\n" + text)
        self.assert_refused(
            sandbox, "a character that is not printable ASCII, a tab or a line feed"
        )

    def test_a_file_that_is_not_utf8_is_refused(self, sandbox: Sandbox) -> None:
        path = sandbox.repo / SOURCE_DIR / "main.tf"
        path.write_bytes(SAFE_SOURCE.encode() + b"\n# caf\xe9\n")
        self.assert_refused(sandbox, "line 29: a character that is not printable ASCII")

    def test_every_problem_of_a_file_is_reported_with_its_line(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE + '\nlocals {\n  a = <<EOT\n  b = "open\n}\ndata external x {}\n'
        )
        run = sandbox.run()
        assert run.code != 0 and run.calls == []
        for expected in (
            "main.tf: line 30: heredocs are not allowed",
            "main.tf: line 31: a string that does not end on its line",
            "main.tf: data source external is not allowed",
        ):
            assert expected in run.stderr

    @pytest.mark.parametrize(
        ("block", "expected"),
        [
            ("resource google_storage_bucket b {}", "resource type google_storage_bucket"),
            ('resource "terraform_data" "x" {}', "resource type terraform_data"),
            ("provider google {}", "provider google is not allowed"),
            ('check "health" {}', "check blocks are not allowed"),
            ('import {\n  to = aws_s3_bucket.data\n  id = "x"\n}', "import blocks are not allowed"),
            (
                'resource "aws_s3_bucket" "c" {\n  provisioner "local-exec" {\n'
                '    command = "id"\n  }\n}',
                "a provisioner or connection block is not allowed",
            ),
            ('bucket = "outside"', "an argument outside of a block"),
        ],
        ids=[
            "resource_of_another_provider",
            "builtin_resource",
            "provider_without_quotes",
            "check_block",
            "import_block",
            "provisioner",
            "argument_outside_a_block",
        ],
    )
    def test_what_is_not_on_a_list_is_refused(
        self, sandbox: Sandbox, block: str, expected: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{block}\n")
        self.assert_refused(sandbox, expected)

    @pytest.mark.parametrize(
        ("entry", "expected"),
        [
            (
                'google = {\n      source = "hashicorp/google"\n    }',
                "provider google is not allowed",
            ),
            ('google = "~> 5.0"', "provider google is not allowed"),
            (
                'aws = {\n      "source" = "evilcorp/aws"\n    }',
                "module or provider source evilcorp/aws is not local",
            ),
        ],
        ids=["another_provider", "another_provider_by_version_only", "aws_from_another_source"],
    )
    def test_required_providers_may_only_name_the_pinned_provider(
        self, sandbox: Sandbox, entry: str, expected: str
    ) -> None:
        start = SAFE_SOURCE.index("    aws = {")
        end = SAFE_SOURCE.index("    }\n", start) + len("    }\n")
        sandbox.write_source(SAFE_SOURCE[:start] + f"    {entry}\n" + SAFE_SOURCE[end:])
        self.assert_refused(sandbox, expected)

    @staticmethod
    def with_requirement(entry: str) -> str:
        """The safe source with another entry in ``required_providers``."""
        start = SAFE_SOURCE.index("    aws = {")
        end = SAFE_SOURCE.index("    }\n", start) + len("    }\n")
        return SAFE_SOURCE[:start] + f"    {entry}\n" + SAFE_SOURCE[end:]

    @pytest.mark.parametrize(
        "entry",
        [
            # HCL writes an object with ":" as well as with "="
            'aws = {\n      source : "evilcorp/aws"\n      version : "6.73.0"\n    }',
            # A key in parentheses or with a template in it is an expression, which
            # Terraform evaluates to the text "source"
            'aws = {\n      ("source") = "evilcorp/aws"\n    }',
            'aws = {\n      "sou${"rce"}" = "evilcorp/aws"\n    }',
            # The source as an expression
            'aws = {\n      source = join("/", ["evilcorp", "aws"])\n    }',
            'aws = {\n      source = "evilcorp/${"aws"}"\n    }',
            # The same key twice, the second in a form a search for "source =" skips
            'aws = {\n      source = "hashicorp/aws"\n      source : "evilcorp/aws"\n    }',
            'aws = {\n      source = "hashicorp/aws"\n      source = "evilcorp/aws"\n    }',
            # No source at all, a key that is not on the list, and no object
            'aws = {\n      version = "6.73.0"\n    }',
            'aws = {\n      source  = "hashicorp/aws"\n      configuration_aliases = [aws.other]\n'
            "    }",
            'aws = {\n      source = "hashicorp/aws"\n      mirror = "registry.example.com"\n    }',
            "aws = {\n      source = hashicorp\n    }",
            'aws = "6.73.0"',
            'aws = [source = "hashicorp/aws"]',
            "aws = {}",
            'aws = merge({ source = "evilcorp/aws" }, {})',
            'aws = { source = "hashicorp/aws" } == {} ? {} : { source = "evilcorp/aws" }',
        ],
        ids=[
            "colon_for_equals",
            "key_in_parentheses",
            "key_with_a_template",
            "source_from_a_function",
            "source_with_a_template",
            "second_source_with_a_colon",
            "second_source",
            "no_source",
            "another_key",
            "another_key_with_text",
            "source_that_is_a_name",
            "version_text_only",
            "brackets_for_braces",
            "empty_object",
            "function_call",
            "conditional",
        ],
    )
    def test_a_required_provider_in_any_form_but_the_plain_one_is_refused(
        self, sandbox: Sandbox, entry: str
    ) -> None:
        sandbox.write_source(self.with_requirement(entry))
        self.assert_refused(
            sandbox,
            "line 3: a required_providers entry must be written as "
            'aws = { source = "hashicorp/aws", version = "..." }',
        )

    def test_a_provider_that_is_required_twice_is_refused(self, sandbox: Sandbox) -> None:
        entry = 'aws = {\n      source = "hashicorp/aws"\n    }\n'
        sandbox.write_source(self.with_requirement(entry + "    " + entry.rstrip("\n")))
        self.assert_refused(sandbox, "required_providers names a provider twice")

    @pytest.mark.parametrize(
        "entry",
        [
            'aws = {\n      source  = "hashicorp/aws"\n      version = "6.73.0"\n    }',
            'aws = { source = "hashicorp/aws", version = "6.73.0" }',
            'aws = { version = "6.73.0", source = "hashicorp/aws", }',
            'aws = {\n      "source" = "hashicorp/aws"\n    }',
        ],
        ids=["one_key_per_line", "one_line_with_commas", "version_first", "quoted_key"],
    )
    def test_the_plain_form_of_a_required_provider_is_accepted(
        self, sandbox: Sandbox, entry: str
    ) -> None:
        sandbox.write_source(self.with_requirement(entry))
        run = sandbox.run()
        assert run.code == 0, run.stderr

    @pytest.mark.parametrize(
        ("block", "line"),
        [
            # Terraform decodes \u002f to "/" and \u002e to ".": a module outside the
            # fixture, which a reader that keeps the escape as text takes for one inside
            ('module "m" {\n  source = "./a\\u002f..\\u002f..\\u002foutside"\n}', 30),
            ('module "m" {\n  source = "./\\U0000002e\\U0000002e/outside"\n}', 30),
            ('data "ex\\u0074ernal" "x" {}', 29),
            ('data "aws_iam_policy_document" "x" {\n  version = "\\u0032012-10-17"\n}', 30),
            ('resource "aws_s3_bucket" "x" {\n  bucket = "a${"\\u0062"}c"\n}', 30),
            # Not an escape of HCL at all
            ('locals {\n  a = "\\a"\n}', 30),
            ('locals {\n  a = "\\$"\n}', 30),
        ],
        ids=[
            "module_source_leaves_the_fixture",
            "module_source_with_long_escapes",
            "data_source_type",
            "ordinary_value",
            "string_inside_a_template",
            "bell",
            "dollar",
        ],
    )
    def test_an_escape_that_spells_a_character_without_writing_it_is_refused(
        self, sandbox: Sandbox, block: str, line: int
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{block}\n")
        self.assert_refused(
            sandbox,
            f'line {line}: only the escapes \\n, \\r, \\t, \\" and \\\\ are allowed in a string',
        )

    def test_the_escapes_that_are_allowed_are_read_as_terraform_reads_them(self) -> None:
        source = 'a = "tab\\there \\"quoted\\" back\\\\slash line\\r\\nend"\n'
        tokens, problems = checks.scan(source)
        assert problems == []
        assert [token.text for token in tokens if token.kind == "string"] == [
            'tab\there "quoted" back\\slash line\r\nend'
        ]

    @pytest.mark.parametrize(
        ("block", "expected"),
        [
            # With the escape decoded the type is no name at all, as it is to Terraform;
            # read as the letter after the backslash it was the allowed type
            (
                'data "aws_iam_policy_docume\\nt" "x" {}',
                "data source (not a plain name) is not allowed",
            ),
            (
                'resource "aws_s3_bucke\\t" "x" {}',
                "resource type (not a plain name) is not allowed",
            ),
            ('resource "aws_s3 bucket" "x" {}', "resource type (not a plain name) is not allowed"),
            ('resource "aws_s3.bucket" "x" {}', "resource type (not a plain name) is not allowed"),
        ],
        ids=["line_feed_in_a_data_source", "tab_in_a_resource", "space", "dot"],
    )
    def test_a_type_that_is_not_a_name_is_refused(
        self, sandbox: Sandbox, block: str, expected: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f"\n{block}\n")
        self.assert_refused(sandbox, expected)

    def test_allowed_escapes_in_an_ordinary_value_are_accepted(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE + '\nlocals {\n  note = "tab\\there, \\"quoted\\", back\\\\slash\\n"\n}\n'
        )
        run = sandbox.run()
        assert run.code == 0, run.stderr

    def test_a_data_source_in_a_module_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source('data "aws_caller_identity" "me" {}\n', "modules/inner/main.tf")
        self.assert_refused(sandbox, "data source aws_caller_identity is not allowed")

    @pytest.mark.parametrize("skip", SKIPS)
    def test_a_provider_without_every_skip_switch_is_refused(
        self, sandbox: Sandbox, skip: str
    ) -> None:
        lines = [line for line in SAFE_SOURCE.splitlines() if not line.strip().startswith(skip)]
        sandbox.write_source("\n".join(lines) + "\n")
        self.assert_refused(sandbox, f"the provider block must set {skip} = true")

    def test_a_skip_switch_set_to_false_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "skip_credentials_validation = true", "skip_credentials_validation = false"
            )
        )
        self.assert_refused(
            sandbox, "the provider block must set skip_credentials_validation = true"
        )

    def test_a_skip_switch_that_is_only_in_a_comment_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "  skip_metadata_api_check     = true", "  # skip_metadata_api_check     = true"
            )
        )
        self.assert_refused(sandbox, "the provider block must set skip_metadata_api_check = true")

    @pytest.mark.parametrize(
        "argument", ['profile = "production-admin"', 'access_key = "AKIA"', "assume_role {\n  }"]
    )
    def test_a_provider_that_configures_credentials_is_refused(
        self, sandbox: Sandbox, argument: str
    ) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace('  region                      = "us-east-1"', f"  {argument}")
        )
        self.assert_refused(sandbox, "the provider block must not configure credentials")

    def test_a_second_provider_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + '\nprovider "google" {\n}\n')
        self.assert_refused(sandbox, "provider google is not allowed")

    def test_sources_without_a_provider_block_are_refused(self, sandbox: Sandbox) -> None:
        start = SAFE_SOURCE.index('provider "aws"')
        end = SAFE_SOURCE.index("}\n", start) + 2
        sandbox.write_source(SAFE_SOURCE[:start] + SAFE_SOURCE[end:])
        self.assert_refused(sandbox, "expected exactly one provider block, found 0")

    def test_a_backend_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                "terraform {\n", 'terraform {\n  backend "s3" {\n    bucket = "state"\n  }\n', 1
            )
        )
        self.assert_refused(sandbox, "a backend or cloud block is not allowed")

    @pytest.mark.parametrize(
        "source",
        [
            "terraform-aws-modules/vpc/aws",
            "git::https://example.com/module.git",
            "../outside",
            "./../outside",
            "./modules/../../outside",
        ],
    )
    def test_a_module_that_is_not_a_local_directory_is_refused(
        self, sandbox: Sandbox, source: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + f'\nmodule "remote" {{\n  source = "{source}"\n}}\n')
        self.assert_refused(sandbox, f"module or provider source {source} is not local")

    def test_block_comments_are_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n/* hidden */\n")
        self.assert_refused(sandbox, "only '#' comments are allowed")

    def test_a_source_with_a_local_path_in_it_is_refused(self, sandbox: Sandbox) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n# copied from /Users/someone/project\n")
        run = sandbox.run()
        assert run.code != 0
        assert "is not scrubbed" in run.stderr
        assert run.calls == []


# Functions that read something a fixture must not hold: a file, a directory, a path of
# this machine, the clock, a random source. None is on the list of allowed functions.
READING_FUNCTIONS = [
    'file("/etc/hosts")',
    'file(join("", ["/Us", "ers/", "someone", "/.aws/credentials"]))',
    'templatefile("/etc/hosts", {})',
    'fileset("/etc", "*")',
    'filebase64("/etc/hosts")',
    'filebase64sha256("/etc/hosts")',
    'filemd5("/etc/hosts")',
    'filesha256("/etc/hosts")',
    'fileexists("/etc/hosts")',
    'abspath(".")',
    'pathexpand("~/.aws/credentials")',
    'dirname("/etc/hosts")',
    "timestamp()",
    "plantimestamp()",
    "uuid()",
    'bcrypt("secret")',
    'provider::aws::arn_parse("arn:aws:s3:::example")',
    'no_such_function("x")',
]

# Where an expression can stand; "CALL" is replaced by the call
PLACES = {
    "argument": 'resource "aws_ssm_parameter" "p" {\n  name  = "p"\n  value = CALL\n}',
    "nested_call": (
        'resource "aws_ssm_parameter" "p" {\n  name  = "p"\n  value = jsonencode({ a = CALL })\n}'
    ),
    "list": 'resource "aws_ssm_parameter" "p" {\n  name  = "p"\n  tags  = { a = [CALL][0] }\n}',
    "local": "locals {\n  text = CALL\n}",
    "output": 'output "text" {\n  value = CALL\n}',
    "variable_default": 'variable "text" {\n  default = CALL\n}',
    "nested_block": (
        'resource "aws_security_group" "g" {\n  ingress {\n    description = CALL\n  }\n}'
    ),
    "dynamic_block": (
        'resource "aws_security_group" "g" {\n  dynamic "ingress" {\n    for_each = [1]\n'
        "    content {\n      description = CALL\n    }\n  }\n}"
    ),
    "module_argument": 'module "inner" {\n  source = "./inner"\n  text   = CALL\n}',
}


class TestFunctionsAndNamesThatReadTheMachineAreRefused:
    def assert_refused(self, sandbox: Sandbox, expected: str) -> None:
        run = sandbox.run()
        assert run.code != 0
        assert expected in run.stderr
        assert run.calls == [], "Terraform must not run on sources that were refused"
        assert not run.fixture_written

    @staticmethod
    def name_of(call: str) -> str:
        return call.split("(", 1)[0].rsplit(":", 1)[-1]

    @pytest.mark.parametrize("call", READING_FUNCTIONS)
    def test_a_function_that_is_not_on_the_list_is_refused(
        self, sandbox: Sandbox, call: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n" + PLACES["argument"].replace("CALL", call) + "\n")
        self.assert_refused(sandbox, f"the function {self.name_of(call)} is not allowed")

    @pytest.mark.parametrize("place", sorted(PLACES))
    def test_it_is_refused_wherever_an_expression_can_stand(
        self, sandbox: Sandbox, place: str
    ) -> None:
        block = PLACES[place].replace("CALL", 'file("/etc/hosts")')
        sandbox.write_source(SAFE_SOURCE + "\n" + block + "\n")
        self.assert_refused(sandbox, "the function file is not allowed")

    @pytest.mark.parametrize(
        "text",
        [
            # An interpolation, a directive, and an interpolation inside a call inside one
            '"${file("/etc/hosts")}"',
            '"before ${ file("/etc/hosts") } after"',
            '"%{ if fileexists("/etc/hosts") }yes%{ endif }"',
            '"${upper("${file("/etc/hosts")}")}"',
            '"${jsonencode({ a = file("/etc/hosts") })}"',
        ],
        ids=["interpolation", "with_text", "directive", "nested_string", "nested_call"],
    )
    def test_it_is_refused_inside_the_template_of_a_string(
        self, sandbox: Sandbox, text: str
    ) -> None:
        block = PLACES["argument"].replace("CALL", text)
        sandbox.write_source(SAFE_SOURCE + "\n" + block + "\n")
        run = sandbox.run()
        assert run.code != 0 and run.calls == []
        assert "is not allowed" in run.stderr and "the function file" in run.stderr

    def test_it_is_refused_in_a_module_below_the_fixture(self, sandbox: Sandbox) -> None:
        sandbox.write_source('locals {\n  text = file("/etc/hosts")\n}\n', "modules/inner/main.tf")
        self.assert_refused(
            sandbox, "modules/inner/main.tf: line 2: the function file is not allowed"
        )

    def test_the_committed_sources_check_does_not_need_terraform(self, tmp_path: Path) -> None:
        # The check itself, without the script around it: what the reviewer found accepted
        (tmp_path / "main.tf").write_text(
            SAFE_SOURCE + '\noutput "leak" {\n  value = fileset("/etc", "*")\n}\n',
            encoding="utf-8",
            newline="\n",
        )
        problems = checks.check_sources(tmp_path)
        assert len(problems) == 1 and "the function fileset is not allowed" in problems[0]

    @pytest.mark.parametrize(
        "expression", ["path.module", "path.root", "path.cwd", "terraform.workspace"]
    )
    def test_a_name_of_the_machine_or_the_run_is_refused(
        self, sandbox: Sandbox, expression: str
    ) -> None:
        block = PLACES["argument"].replace("CALL", expression)
        sandbox.write_source(SAFE_SOURCE + "\n" + block + "\n")
        self.assert_refused(sandbox, f"{expression.split('.')[0]}.* names the machine or the run")

    def test_a_name_inside_a_template_is_refused(self, sandbox: Sandbox) -> None:
        block = PLACES["argument"].replace("CALL", '"${path.module}/policy.json"')
        sandbox.write_source(SAFE_SOURCE + "\n" + block + "\n")
        self.assert_refused(sandbox, "path.* names the machine or the run")

    @pytest.mark.parametrize(
        "block",
        [
            # An argument called path, an attribute called path, and the allowed functions
            'resource "aws_iam_role" "r" {\n  name = "r"\n  path = "/service/"\n}',
            'output "p" {\n  value = aws_iam_role.r.path\n}\n'
            'resource "aws_iam_role" "r" {\n  name = "r"\n}',
            'output "p" {\n  value = { path = "/", terraform = "x" }\n}',
            'variable "names" {\n  type    = list(object({ name = string, tags = map(string) }))\n'
            "  default = []\n}",
            'locals {\n  text = jsonencode(merge({ a = join("-", ["x", "y"]) }, { b = "c" }))\n}',
            'locals {\n  text = "${upper(replace("a-b", "-", "_"))}"\n}',
        ],
        ids=["path_argument", "path_attribute", "path_key", "type", "calls", "calls_in_template"],
    )
    def test_what_only_looks_like_it_is_accepted(self, block: str, tmp_path: Path) -> None:
        (tmp_path / "main.tf").write_text(
            SAFE_SOURCE + "\n" + block + "\n", encoding="utf-8", newline="\n"
        )
        assert checks.check_sources(tmp_path) == []

    def test_the_list_of_functions_holds_none_that_reads_anything(self) -> None:
        reading = ("file", "template", "path", "dir", "base", "time", "uuid", "bcrypt", "env")
        assert not [
            name for name in checks.ALLOWED_FUNCTIONS if any(part in name for part in reading)
        ]
        # What the committed fixtures call is on it
        assert {"jsonencode", "merge", "toset", "join", "values", "replace"} <= (
            checks.ALLOWED_FUNCTIONS
        )


class TestOnlyTheAwsProviderWithItsListedArguments:
    def assert_refused(self, sandbox: Sandbox, expected: str) -> None:
        run = sandbox.run()
        assert run.code != 0
        assert expected in run.stderr
        assert run.calls == [], "Terraform must not run on sources that were refused"
        assert not run.fixture_written

    @pytest.mark.parametrize(
        ("argument", "name"),
        [
            ('https_proxy = "http://proxy.example:8080"', "https_proxy"),
            ('http_proxy = "http://proxy.example:8080"', "http_proxy"),
            ('no_proxy = "amazonaws.com"', "no_proxy"),
            ('custom_ca_bundle = "/etc/hosts"', "custom_ca_bundle"),
            ('endpoints {\n    sts = "http://example.com"\n  }', "endpoints"),
            ('default_tags {\n    tags = { a = "b" }\n  }', "default_tags"),
            ('alias = "other"', "alias"),
            ("max_retries = 1", "max_retries"),
            ("s3_use_path_style = true", "s3_use_path_style"),
            ("insecure = true", "insecure"),
            (
                'ec2_metadata_service_endpoint = "http://example.com"',
                "ec2_metadata_service_endpoint",
            ),
            ('"region" = "us-east-1"\n  retry_mode = "standard"', "retry_mode"),
        ],
        ids=lambda value: value if isinstance(value, str) and " " not in value else None,
    )
    def test_a_provider_argument_that_is_not_on_the_list_is_refused(
        self, sandbox: Sandbox, argument: str, name: str
    ) -> None:
        sandbox.write_source(
            SAFE_SOURCE.replace(
                '  region                      = "us-east-1"',
                f'  region                      = "us-east-1"\n  {argument}',
            )
        )
        self.assert_refused(
            sandbox, f"the provider block may only set region and the skip switches, not {name}"
        )

    def test_the_list_is_the_region_and_the_skip_switches(self) -> None:
        assert checks.ALLOWED_PROVIDER_ARGUMENTS == frozenset({"region", *SKIPS})

    @pytest.mark.parametrize(
        ("block", "expected"),
        [
            (
                'resource "aws_s3_bucket" "b" {\n  provider = google\n  bucket   = "x"\n}',
                "the provider argument of a resource may only be aws",
            ),
            (
                'resource "aws_s3_bucket" "b" {\n  provider = aws.other\n  bucket   = "x"\n}',
                "the provider argument of a resource may only be aws",
            ),
            (
                'resource "aws_s3_bucket" "b" {\n  provider = "google"\n  bucket   = "x"\n}',
                "the provider argument of a resource may only be aws",
            ),
            (
                'data "aws_iam_policy_document" "d" {\n  provider = google\n}',
                "the provider argument of a data may only be aws",
            ),
            (
                'module "inner" {\n  source    = "./inner"\n  providers = { aws = google }\n}',
                "a providers argument on a module is not allowed",
            ),
        ],
        ids=["resource", "alias", "quoted", "data_source", "module"],
    )
    def test_a_block_that_chooses_another_provider_is_refused(
        self, sandbox: Sandbox, block: str, expected: str
    ) -> None:
        sandbox.write_source(SAFE_SOURCE + "\n" + block + "\n")
        self.assert_refused(sandbox, expected)

    def test_a_block_that_names_the_aws_provider_is_accepted(self, tmp_path: Path) -> None:
        block = 'resource "aws_s3_bucket" "b" {\n  provider = aws\n  bucket   = "x"\n}'
        (tmp_path / "main.tf").write_text(
            SAFE_SOURCE + "\n" + block + "\n", encoding="utf-8", newline="\n"
        )
        assert checks.check_sources(tmp_path) == []


EXTERNAL_PROVIDER = (
    'provider "registry.terraform.io/hashicorp/external" {\n  version = "2.3.5"\n}\n'
)


class TestTheLockFileIsCheckedAfterInit:
    """What ``init`` selected is the pinned provider alone, or nothing else runs.

    The lock file is Terraform's own reading of the sources. A block that the check of
    the sources did not see shows there as the provider it needs, and ``init`` is the
    last command that runs nothing of the configuration.
    """

    @staticmethod
    def init_writes(sandbox: Sandbox, shell: str) -> None:
        """Make the stub's ``init`` change the lock file of the run with ``shell``."""
        stub = sandbox.bin / "terraform"
        stub.write_text(
            STUB + f'if [ "$1" = "init" ]; then\n{shell}\nfi\n', encoding="utf-8", newline="\n"
        )

    def assert_stopped_after_init(self, sandbox: Sandbox, expected: str, *arguments: str) -> None:
        lock = sandbox.repo / "scripts" / LOCK_FILE.name
        committed = lock.read_bytes()
        run = sandbox.run(*arguments)
        assert run.code != 0
        assert expected in run.stderr
        assert "terraform init selected something other than the AWS provider" in run.stderr
        assert [call.split()[0] for call in run.calls] == ["init"], run.calls
        assert not run.fixture_written
        assert lock.read_bytes() == committed, "the shared lock file must not take it over"

    @pytest.mark.parametrize("arguments", [(), ("--check", FIXTURE)], ids=["run", "check"])
    def test_a_second_provider_stops_the_run_before_validate_and_plan(
        self, sandbox: Sandbox, tmp_path: Path, arguments: tuple[str, ...]
    ) -> None:
        extra = tmp_path / "extra.hcl"
        extra.write_text(EXTERNAL_PROVIDER, encoding="utf-8", newline="\n")
        self.init_writes(sandbox, f'cat "{extra}" >>.terraform.lock.hcl')
        self.assert_stopped_after_init(
            sandbox,
            "the configuration needs the providers registry.terraform.io/hashicorp/aws, "
            "registry.terraform.io/hashicorp/external; only registry.terraform.io/hashicorp/aws "
            "is allowed",
            *arguments,
        )

    def test_the_provider_from_another_source_stops_the_run(self, sandbox: Sandbox) -> None:
        self.init_writes(sandbox, "sed -i.bak 's,hashicorp/aws,evilcorp/aws,' .terraform.lock.hcl")
        self.assert_stopped_after_init(
            sandbox, "the configuration needs the providers registry.terraform.io/evilcorp/aws"
        )

    def test_another_version_of_the_provider_stops_the_run(self, sandbox: Sandbox) -> None:
        self.init_writes(sandbox, "sed -i.bak 's,6.73.0,6.74.0,' .terraform.lock.hcl")
        self.assert_stopped_after_init(
            sandbox,
            "the lock file pins registry.terraform.io/hashicorp/aws to 6.74.0, not to 6.73.0",
        )

    def test_a_run_that_leaves_no_lock_file_stops(self, sandbox: Sandbox) -> None:
        self.init_writes(sandbox, "rm -f .terraform.lock.hcl")
        self.assert_stopped_after_init(sandbox, "terraform init left no lock file")

    def test_a_lock_file_that_cannot_be_read_stops_the_run(self, sandbox: Sandbox) -> None:
        self.init_writes(sandbox, "echo 'provider {' >>.terraform.lock.hcl")
        self.assert_stopped_after_init(
            sandbox, "only registry.terraform.io/hashicorp/aws is allowed"
        )

    def test_the_committed_lock_file_names_the_pinned_provider_alone(self) -> None:
        assert checks.check_lock(LOCK_FILE, PROVIDER_VERSION) == []
        assert checks.check_lock(LOCK_FILE, "6.74.0") == [
            "the lock file pins registry.terraform.io/hashicorp/aws to 6.73.0, not to 6.74.0"
        ]

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("# nothing\n", "the configuration needs the providers none"),
            ('version = "6.73.0"\n', "line 1: only provider blocks are expected"),
            ('provider "a" "b" {}\n', "the configuration needs the providers (not a plain name)"),
            (
                'provider "registry.terraform.io/hashicorp/aws" {\n  version = "${x}"\n}\n',
                "to (an expression), not to 6.73.0",
            ),
            (
                'provider "registry.terraform.io/hashicorp/aws" {\n}\n',
                "to no version, not to 6.73.0",
            ),
            (
                'provider "registry.terraform.io/hashicorp/aws" {\n  version = "6.73.0"\n}\n'
                'provider "registry.terraform.io/hashicorp/aws" {\n  version = "6.73.0"\n}\n',
                "registry.terraform.io/hashicorp/aws, registry.terraform.io/hashicorp/aws",
            ),
            (
                'provider "registry.terraform.io/hashicorp/aws" {\n  version = <<A\n6.73.0\nA\n}\n',
                "heredocs are not allowed",
            ),
        ],
        ids=[
            "no_provider",
            "an_argument",
            "two_labels",
            "a_version_that_is_an_expression",
            "no_version",
            "the_provider_twice",
            "a_heredoc",
        ],
    )
    def test_a_lock_file_of_any_other_shape_is_refused(
        self, tmp_path: Path, text: str, expected: str
    ) -> None:
        lock = tmp_path / "lock.hcl"
        lock.write_text(text, encoding="utf-8", newline="\n")
        problems = checks.check_lock(lock, PROVIDER_VERSION)
        assert any(expected in problem for problem in problems), problems

    def test_the_command_line_says_why(self, tmp_path: Path) -> None:
        lock = tmp_path / "lock.hcl"
        lock.write_text(
            LOCK_FILE.read_text(encoding="utf-8") + EXTERNAL_PROVIDER,
            encoding="utf-8",
            newline="\n",
        )
        for path, code in ((LOCK_FILE, 0), (lock, 1)):
            completed = subprocess.run(
                [sys.executable, str(CHECKS), "lock", str(path), PROVIDER_VERSION],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            assert completed.returncode == code, completed.stderr
        assert "registry.terraform.io/hashicorp/external" in completed.stderr


class TestOutputIsCheckedBeforeItIsWritten:
    def assert_refused(self, sandbox: Sandbox, plan: dict[str, Any], expected: str) -> None:
        sandbox.write_plan(plan)
        run = sandbox.run()
        assert run.code != 0
        assert expected in run.stderr
        assert not run.fixture_written

    def test_an_account_id_that_is_not_a_documentation_id_is_refused(
        self, sandbox: Sandbox
    ) -> None:
        self.assert_refused(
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
        self.assert_refused(sandbox, canned_plan(note=path), "a local path")

    def test_a_plan_made_with_another_provider_version_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        plan["configuration"]["provider_config"]["aws"]["version_constraint"] = "6.0.0"
        self.assert_refused(sandbox, plan, f"does not pin the AWS provider to {PROVIDER_VERSION}")

    def test_a_plan_whose_provider_lacks_a_skip_switch_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        del plan["configuration"]["provider_config"]["aws"]["expressions"]["skip_region_validation"]
        self.assert_refused(sandbox, plan, "was not planned with the offline provider settings")

    def test_a_plan_with_another_data_source_is_refused(self, sandbox: Sandbox) -> None:
        plan = canned_plan()
        plan["configuration"]["root_module"]["resources"].append(
            {
                "address": "data.aws_caller_identity.me",
                "mode": "data",
                "type": "aws_caller_identity",
            }
        )
        self.assert_refused(sandbox, plan, "was not planned with the offline provider settings")


def volatile_plan(
    timestamp: str, relevant: list[dict[str, Any]], **overrides: Any
) -> dict[str, Any]:
    """A plan that passes every check and holds the two fields that vary between runs."""
    return canned_plan(timestamp=timestamp, relevant_attributes=relevant, **overrides)


FIRST_RUN = volatile_plan(
    "2026-11-19T10:00:00Z",
    [
        {"resource": "aws_s3_bucket.data", "attribute": ["arn"]},
        {"resource": "aws_s3_bucket.data", "attribute": ["id"]},
    ],
)
# The same plan as another run gives it: a later timestamp, the entries in another order
SECOND_RUN = volatile_plan(
    "2026-11-20T23:59:59Z",
    [
        {"resource": "aws_s3_bucket.data", "attribute": ["id"]},
        {"resource": "aws_s3_bucket.data", "attribute": ["arn"]},
    ],
)


class TestFixturesAreComparedWithoutWhatVariesBetweenRuns:
    def test_a_run_that_differs_only_in_what_varies_keeps_the_committed_fixture(
        self, sandbox: Sandbox
    ) -> None:
        sandbox.write_plan(FIRST_RUN)
        first = sandbox.run()
        assert first.code == 0, first.stderr
        plan_path = first.repo / PLAN_PATH
        provenance_path = plan_path.with_name(f"{FIXTURE}.plan.provenance.json")
        committed = plan_path.read_bytes()
        provenance = provenance_path.read_bytes()

        sandbox.write_plan(SECOND_RUN)
        second = sandbox.run()
        assert second.code == 0, second.stderr
        assert "is unchanged; kept as committed" in second.stdout
        assert plan_path.read_bytes() == committed
        assert provenance_path.read_bytes() == provenance

    @pytest.mark.parametrize(
        "changed",
        [
            volatile_plan(
                "2026-11-20T23:59:59Z", [{"resource": "aws_s3_bucket.data", "attribute": ["arn"]}]
            ),
            volatile_plan(
                "2026-11-20T23:59:59Z",
                FIRST_RUN["relevant_attributes"],
                planned_values={"root_module": {"resources": []}},
            ),
            volatile_plan("2026-11-20T23:59:59Z", FIRST_RUN["relevant_attributes"], applyable=True),
        ],
        ids=["an_entry_of_relevant_attributes", "planned_values", "another_field"],
    )
    def test_a_run_that_differs_in_anything_else_replaces_the_fixture(
        self, sandbox: Sandbox, changed: dict[str, Any]
    ) -> None:
        sandbox.write_plan(FIRST_RUN)
        assert sandbox.run().code == 0
        sandbox.write_plan(changed)
        run = sandbox.run()
        assert run.code == 0, run.stderr
        assert "wrote" in run.stdout
        assert json.loads((run.repo / PLAN_PATH).read_text(encoding="utf-8")) == changed

    def test_check_passes_on_a_fixture_that_is_current_and_writes_nothing(
        self, sandbox: Sandbox
    ) -> None:
        sandbox.write_plan(FIRST_RUN)
        assert sandbox.run().code == 0
        plan_path = sandbox.repo / PLAN_PATH
        committed = plan_path.read_bytes()
        sandbox.write_plan(SECOND_RUN)
        run = sandbox.run("--check", FIXTURE)
        assert run.code == 0, run.stderr
        assert "is current" in run.stdout
        assert plan_path.read_bytes() == committed

    def test_check_fails_on_a_fixture_that_terraform_no_longer_produces(
        self, sandbox: Sandbox
    ) -> None:
        sandbox.write_plan(FIRST_RUN)
        assert sandbox.run().code == 0
        plan_path = sandbox.repo / PLAN_PATH
        committed = plan_path.read_bytes()
        sandbox.write_plan(volatile_plan("2026-11-20T23:59:59Z", [], applyable=True))
        run = sandbox.run("--check", FIXTURE)
        assert run.code != 0
        assert "is not what Terraform produces now" in run.stderr
        assert plan_path.read_bytes() == committed

    def test_check_fails_when_there_is_no_fixture_yet(self, sandbox: Sandbox) -> None:
        run = sandbox.run("--check", FIXTURE)
        assert run.code != 0
        assert not run.fixture_written

    def test_check_does_not_write_the_lock_file_and_a_run_does(self, sandbox: Sandbox) -> None:
        # "init" adds the checksum of this platform to the lock file of the run
        stub = sandbox.bin / "terraform"
        stub.write_text(
            STUB + 'if [ "$1" = "init" ]; then echo "# added by init" >>.terraform.lock.hcl; fi\n',
            encoding="utf-8",
            newline="\n",
        )
        sandbox.write_plan(FIRST_RUN)
        lock = sandbox.repo / "scripts" / LOCK_FILE.name
        committed = lock.read_bytes()
        assert sandbox.run("--check", FIXTURE).code != 0  # there is no fixture yet
        assert lock.read_bytes() == committed

        first = sandbox.run()
        assert first.code == 0, first.stderr
        assert lock.read_bytes() == committed + b"# added by init\n"
        assert f"updated scripts/{LOCK_FILE.name}" in first.stdout

        lock.write_bytes(committed)
        checked = sandbox.run("--check", FIXTURE)
        assert checked.code == 0, checked.stderr
        assert f"scripts/{LOCK_FILE.name} would change; --check does not write it" in checked.stdout
        assert lock.read_bytes() == committed

    def test_exactly_two_fields_are_left_out_of_the_comparison(self) -> None:
        assert set(checks.VARIES_BETWEEN_RUNS) == VARIES
        assert checks.same_plan(FIRST_RUN, SECOND_RUN)
        for key in FIRST_RUN:
            if key in VARIES:
                continue
            changed = {**SECOND_RUN, key: "something else"}
            assert not checks.same_plan(FIRST_RUN, changed), key
        # A field one run has and the other does not is a difference too
        assert not checks.same_plan(FIRST_RUN, {**SECOND_RUN, "errored": False})

    def test_relevant_attributes_are_compared_as_entries_without_their_order(self) -> None:
        entries = FIRST_RUN["relevant_attributes"]
        repeated = {**FIRST_RUN, "relevant_attributes": [*entries, entries[0]]}
        assert not checks.same_plan(FIRST_RUN, repeated)
        other = {**FIRST_RUN, "relevant_attributes": [entries[0], {**entries[1], "attribute": []}]}
        assert not checks.same_plan(FIRST_RUN, other)
        assert checks.same_plan(FIRST_RUN, {**FIRST_RUN, "relevant_attributes": entries[::-1]})


@pytest.mark.skipif(
    os.environ.get("THREATCODE_TERRAFORM_FIXTURES") != "1" or shutil.which("terraform") is None,
    reason="runs Terraform; set THREATCODE_TERRAFORM_FIXTURES=1 to compare the fixtures",
)
def test_the_committed_fixtures_are_what_terraform_produces() -> None:
    """Every committed plan equals a fresh one but for what varies between runs."""
    completed = subprocess.run(
        ["bash", str(SCRIPT), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=900,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_the_committed_fixtures_name_the_pinned_provider() -> None:
    """Every plan the script lists is committed with its sources and its provenance."""
    # The entries of FIXTURES: "name|source directory|plan JSON"
    listed = re.findall(
        r'^\s*"([\w-]+)\|([\w./-]+)\|([\w./-]+)"\s*$',
        SCRIPT.read_text(encoding="utf-8"),
        flags=re.M,
    )
    assert len(listed) >= 9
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
        # What differs between two runs is named, and the plan has those fields
        assert set(provenance["varies_between_runs"]) == VARIES, name
        assert VARIES <= set(plan), name
        # The sources pass the check the script runs before Terraform reads them
        assert checks.check_sources(REPO_ROOT / source) == [], name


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
        assert path.suffix in {".tf", ".json", ".yml", ".md"}, path

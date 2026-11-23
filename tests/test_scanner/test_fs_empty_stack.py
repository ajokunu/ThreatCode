"""A CloudFormation template with no resources, through the command line.

``cdk synth`` writes one for a stack with no resources: its standard ``BootstrapVersion``
parameter and ``CheckBootstrapVersion`` rule are in every stack. ``scan`` of it is an
error that says there is nothing to scan, and ``fs`` and ``repo`` list it without
counting it as a file that failed.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner, Result

from threatcode.cli import cli

# What `cdk synth` writes for a stack with no resources, written by hand
BOOTSTRAP_PARAMETER: dict[str, Any] = {
    "Type": "AWS::SSM::Parameter::Value<String>",
    "Default": "/cdk-bootstrap/hnb659fds/version",
    "Description": "Version of the CDK Bootstrap resources in this environment",
}
BOOTSTRAP_RULE: dict[str, Any] = {
    "Assertions": [
        {
            "Assert": {"Fn::Not": [{"Fn::Contains": [["1", "2"], {"Ref": "BootstrapVersion"}]}]},
            "AssertDescription": "CDK bootstrap stack version 2 required.",
        }
    ]
}
EMPTY_STACK: dict[str, Any] = {
    "Parameters": {"BootstrapVersion": BOOTSTRAP_PARAMETER},
    "Rules": {"CheckBootstrapVersion": BOOTSTRAP_RULE},
    "Outputs": {"StackNameOutput": {"Value": "Stack"}},
}
EMPTY_STACK_WITH_DESCRIPTION: dict[str, Any] = {"Description": "An empty stack", **EMPTY_STACK}

EMPTY_STACK_YAML = """\
Parameters:
  BootstrapVersion:
    Type: AWS::SSM::Parameter::Value<String>
    Default: /cdk-bootstrap/hnb659fds/version
Rules:
  CheckBootstrapVersion:
    Assertions:
      - Assert:
          Fn::Not:
            - Fn::Contains:
                - ["1", "2"]
                - Ref: BootstrapVersion
        AssertDescription: CDK bootstrap stack version 2 required.
Outputs:
  StackNameOutput:
    Value: Stack
"""

NORMAL_STACK: dict[str, Any] = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "PublicBucket": {
            "Type": "AWS::S3::Bucket",
            "Properties": {"AccessControl": "PublicRead"},
        }
    },
}

NOTHING_TO_SCAN = "is a CloudFormation template with no resources, so there is nothing to scan"


def _run(*args: str) -> Result:
    return CliRunner().invoke(cli, [*args])


def _scan(path: Path) -> Result:
    return _run("scan", str(path), "--no-llm")


def _fs(path: Path) -> Result:
    return _run("fs", str(path), "-s", "misconfig", "--no-llm")


def _json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _cdk_out(root: Path, *, with_empty_stack: bool) -> Path:
    """A directory shaped like the output of ``cdk synth``."""
    out = root / "cdk.out"
    out.mkdir(parents=True)
    _json(out / "Normal.template.json", NORMAL_STACK)
    if with_empty_stack:
        _json(out / "Empty.template.json", EMPTY_STACK_WITH_DESCRIPTION)
    _json(out / "manifest.json", {"version": "36.0.0", "artifacts": {}})
    _json(out / "tree.json", {"version": "tree-0.1", "tree": {"id": "App", "children": {}}})
    _json(out / "cdk.out", {"version": "36.0.0"})
    return out


class TestScan:
    @pytest.mark.parametrize(
        "suffix, text",
        [
            (".json", json.dumps(EMPTY_STACK)),
            (".json", json.dumps(EMPTY_STACK_WITH_DESCRIPTION)),
            (".yaml", EMPTY_STACK_YAML),
            (".yml", "Description: An empty stack\n" + EMPTY_STACK_YAML),
        ],
        ids=["json", "json_description", "yaml", "yml_description"],
    )
    def test_the_error_says_that_there_is_nothing_to_scan(
        self, tmp_path: Path, suffix: str, text: str
    ) -> None:
        path = tmp_path / f"Stack.template{suffix}"
        path.write_text(text, encoding="utf-8")
        result = _scan(path)
        assert result.exit_code == 1
        assert result.stdout == ""
        # The type and the exit code of every recognized input without resources
        assert "Error parsing input file: NoResourcesError: " in result.stderr
        assert NOTHING_TO_SCAN in result.stderr
        assert "UnsupportedFormatError" not in result.stderr
        assert "Cannot detect format" not in result.stderr

    def test_the_same_type_and_code_as_a_recognized_input_without_resources(
        self, tmp_path: Path
    ) -> None:
        variables = tmp_path / "variables.tf"
        variables.write_text('variable "region" {}\n', encoding="utf-8")
        existing = _scan(variables)
        empty = _scan(_json(tmp_path / "Stack.template.json", EMPTY_STACK))
        assert existing.exit_code == empty.exit_code == 1
        assert "NoResourcesError" in existing.stderr and "NoResourcesError" in empty.stderr

    @pytest.mark.parametrize(
        "template",
        [
            {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {}},
            {"Parameters": EMPTY_STACK["Parameters"], "Resources": {}},
            {"AWSTemplateFormatVersion": "2010-09-09", "Outputs": {}},
        ],
        ids=["empty_resources", "empty_resources_parameters", "version_only"],
    )
    def test_an_empty_resources_mapping_is_the_same_case(
        self, tmp_path: Path, template: dict[str, Any]
    ) -> None:
        result = _scan(_json(tmp_path / "t.json", template))
        assert result.exit_code == 1
        assert "NoResourcesError" in result.stderr and NOTHING_TO_SCAN in result.stderr

    @pytest.mark.parametrize(
        "template",
        [
            {"Description": "A note, not a template"},
            {"Description": "A note", "Outputs": {"X": {"Value": "1"}}},
            {"Parameters": {"P": {"Default": "x"}}},
            {"Parameters": EMPTY_STACK["Parameters"], "Unrelated": {}},
        ],
        ids=["description_only", "description_outputs", "parameter_without_type", "extra_key"],
    )
    def test_a_document_that_does_not_show_it_is_a_template_stays_unsupported(
        self, tmp_path: Path, template: dict[str, Any]
    ) -> None:
        result = _scan(_json(tmp_path / "t.json", template))
        assert result.exit_code == 1
        assert "UnsupportedFormatError" in result.stderr
        assert "NoResourcesError" not in result.stderr

    def test_a_yaml_description_alone_stays_unsupported(self, tmp_path: Path) -> None:
        path = tmp_path / "t.yaml"
        path.write_text("Description: A note, not a template\n", encoding="utf-8")
        result = _scan(path)
        assert result.exit_code == 1 and "UnsupportedFormatError" in result.stderr

    @pytest.mark.parametrize(
        "resources",
        [[{"Type": "AWS::S3::Bucket"}], "AWS::S3::Bucket"],
        ids=["list", "text"],
    )
    def test_resources_that_cannot_be_read_stay_an_error(
        self, tmp_path: Path, resources: Any
    ) -> None:
        template = {**EMPTY_STACK, "Resources": resources}
        result = _scan(_json(tmp_path / "t.json", template))
        assert result.exit_code == 1
        assert "Error parsing input file: " in result.stderr
        assert NOTHING_TO_SCAN not in result.stderr

    def test_an_entry_that_is_not_a_mapping_is_not_hidden(self, tmp_path: Path) -> None:
        template = {**EMPTY_STACK, "Resources": {"Queue": "not a mapping"}}
        result = _scan(_json(tmp_path / "t.json", template))
        # A resource the template states and cannot be read: listed, and the scan is
        # incomplete (see test_unreadable_resource_entry.py)
        assert result.exit_code == 3
        assert "Queue (properties_unreadable)" in result.stderr
        assert NOTHING_TO_SCAN not in result.stderr

    def test_a_resource_with_unreadable_properties_is_incomplete_not_empty(
        self, tmp_path: Path
    ) -> None:
        template = {
            **EMPTY_STACK,
            "Resources": {"Queue": {"Type": "AWS::SQS::Queue", "Properties": ["not", "a", "map"]}},
        }
        result = _scan(_json(tmp_path / "t.json", template))
        assert result.exit_code == 3
        assert "1 resource could not be evaluated: Queue (properties_unreadable)" in result.stderr


class TestFs:
    def test_a_directory_of_one_empty_stack_is_complete(self, tmp_path: Path) -> None:
        _json(tmp_path / "Stack.template.json", EMPTY_STACK)
        result = _fs(tmp_path)
        assert result.exit_code == 0
        section = json.loads(result.stdout)["misconfig"]
        assert section["iac_files_failed"] == 0 and section["failed_files"] == []
        assert section["iac_templates_without_resources"] == 1
        assert [Path(e["source_file"]).name for e in section["templates_without_resources"]] == [
            "Stack.template.json"
        ]
        assert "could not be analyzed" not in result.stderr
        assert "is incomplete" not in result.stderr

    @pytest.mark.parametrize(
        "suffix, text",
        [
            (".json", json.dumps(EMPTY_STACK)),
            (".json", json.dumps(EMPTY_STACK_WITH_DESCRIPTION)),
            (".yaml", EMPTY_STACK_YAML),
            (".yml", "Description: An empty stack\n" + EMPTY_STACK_YAML),
        ],
        ids=["json", "json_description", "yaml", "yml_description"],
    )
    def test_each_shape_is_listed(self, tmp_path: Path, suffix: str, text: str) -> None:
        (tmp_path / f"Stack.template{suffix}").write_text(text, encoding="utf-8")
        result = _fs(tmp_path)
        assert result.exit_code == 0
        section = json.loads(result.stdout)["misconfig"]
        assert section["iac_files_failed"] == 0
        assert section["iac_templates_without_resources"] == 1

    def test_the_summary_says_how_many(self, tmp_path: Path) -> None:
        _json(tmp_path / "A.template.json", EMPTY_STACK)
        _json(tmp_path / "B.template.json", EMPTY_STACK_WITH_DESCRIPTION)
        result = _fs(tmp_path)
        assert (
            "[misconfig] 2 CloudFormation templates with no resources, nothing to analyze: "
            "A.template.json, B.template.json (see templates_without_resources in the output)"
        ) in result.stderr
        section = json.loads(result.stdout)["misconfig"]
        assert [Path(e["source_file"]).name for e in section["templates_without_resources"]] == [
            "A.template.json",
            "B.template.json",
        ]

    def test_a_template_with_unreadable_resources_is_still_a_failed_file(
        self, tmp_path: Path
    ) -> None:
        _json(tmp_path / "t.json", {**EMPTY_STACK, "Resources": [{"Type": "AWS::S3::Bucket"}]})
        result = _fs(tmp_path)
        assert result.exit_code == 3
        section = json.loads(result.stdout)["misconfig"]
        assert section["iac_files_failed"] == 1
        assert "iac_templates_without_resources" not in section
        assert "templates_without_resources" not in section

    def test_a_resource_with_unreadable_properties_still_ends_the_scan_incomplete(
        self, tmp_path: Path
    ) -> None:
        template = {
            **EMPTY_STACK,
            "Resources": {"Queue": {"Type": "AWS::SQS::Queue", "Properties": ["not", "a", "map"]}},
        }
        _json(tmp_path / "t.json", template)
        result = _fs(tmp_path)
        assert result.exit_code == 3
        section = json.loads(result.stdout)["misconfig"]
        assert section["resources_not_evaluable"] == 1
        assert "templates_without_resources" not in section

    def test_an_entry_that_is_not_a_mapping_is_not_listed_as_empty(self, tmp_path: Path) -> None:
        _json(tmp_path / "t.json", {**EMPTY_STACK, "Resources": {"Queue": "not a mapping"}})
        result = _fs(tmp_path)
        assert result.exit_code == 3
        section = json.loads(result.stdout)["misconfig"]
        assert section["resources_not_evaluable"] == 1
        assert "templates_without_resources" not in section
        assert "no resources" not in result.stderr

    def test_a_description_alone_is_passed_over_as_before(self, tmp_path: Path) -> None:
        _json(tmp_path / "t.json", {"Description": "A note, not a template"})
        result = _fs(tmp_path)
        assert result.exit_code == 0
        section = json.loads(result.stdout)["misconfig"]
        assert section["iac_files_failed"] == 0
        assert "templates_without_resources" not in section
        assert "no resources" not in result.stderr


class TestCdkOutDirectory:
    def test_the_normal_template_is_scanned_and_the_empty_one_listed(self, tmp_path: Path) -> None:
        without = _fs(_cdk_out(tmp_path / "without", with_empty_stack=False))
        with_empty = _fs(_cdk_out(tmp_path / "with", with_empty_stack=True))

        # The exit code is what the findings give: the scan is complete either way
        assert without.exit_code == with_empty.exit_code == 1
        section = json.loads(with_empty.stdout)["misconfig"]
        assert section["failed_files"] == [] and section["iac_files_failed"] == 0
        assert section["resources_scanned"] == 1 and section["total_threats"] > 0
        assert {Path(f["source_file"]).name for f in section["findings"]} == {
            "Normal.template.json"
        }
        assert section["iac_templates_without_resources"] == 1
        assert [Path(e["source_file"]).name for e in section["templates_without_resources"]] == [
            "Empty.template.json"
        ]
        assert "Empty.template.json" in with_empty.stderr
        assert "[misconfig] 1 CloudFormation template with no resources" in with_empty.stderr
        assert "is incomplete" not in with_empty.stderr

        baseline = json.loads(without.stdout)["misconfig"]
        assert section["findings"] == [
            {**f, "source_file": f["source_file"].replace("/without/", "/with/")}
            for f in baseline["findings"]
        ]

    def test_without_the_empty_template_the_output_has_none_of_the_new_keys(
        self, tmp_path: Path
    ) -> None:
        out = _cdk_out(tmp_path, with_empty_stack=False)
        result = _fs(out)
        assert "no resources" not in result.stderr
        assert "without_resources" not in result.stdout
        assert list(json.loads(result.stdout)["misconfig"]) == [
            "total_threats",
            "resources_scanned",
            "iac_files_scanned",
            "iac_files_failed",
            "failed_files",
            "findings",
        ]

    def test_the_allow_unanalyzed_flag_changes_nothing_for_it(self, tmp_path: Path) -> None:
        out = _cdk_out(tmp_path, with_empty_stack=True)
        plain = _fs(out)
        flagged = _run("fs", str(out), "-s", "misconfig", "--no-llm", "--allow-unanalyzed")
        assert plain.exit_code == flagged.exit_code == 1
        assert plain.stdout == flagged.stdout

    def test_repo_lists_it_the_same_way(self, tmp_path: Path) -> None:
        out = _cdk_out(tmp_path, with_empty_stack=True)

        def clone(url: str, dest: str, *, branch: str | None = None) -> None:
            shutil.copytree(out, Path(dest), dirs_exist_ok=True)

        with (
            patch("threatcode.scanner.repo.shutil.which", return_value="/usr/bin/git"),
            patch("threatcode.scanner.repo._clone_repo", side_effect=clone),
        ):
            result = _run(
                "repo", "https://example.com/org/infra.git", "-s", "misconfig", "--no-llm"
            )
        assert result.exit_code == 1
        section = json.loads(result.stdout)["misconfig"]
        assert section["iac_files_failed"] == 0
        assert [Path(e["source_file"]).name for e in section["templates_without_resources"]] == [
            "Empty.template.json"
        ]
        assert "[misconfig] 1 CloudFormation template with no resources" in result.stderr
        assert "is incomplete" not in result.stderr

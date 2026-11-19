"""Input hardening seen from the entry points: ``detect_and_parse`` and ``threatcode scan``.

Covers CloudFormation short-form tags end to end, hostile YAML and JSON, the CDK-shaped
CloudFormation detection, inputs without resources, Terraform state, and recognized
inputs whose parser fails. The unit tests of the loader are in ``test_loading.py``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import threatcode
from threatcode.cli import cli
from threatcode.exceptions import ParseError, ThreatCodeError, UnsupportedFormatError
from threatcode.parsers import (
    _REGISTRY,
    _detect_cloudformation,
    _load_structured,
    detect_and_parse,
    register_parser,
    require_resources,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.loading import CFN_TAGS, MAX_INPUT_DEPTH
from threatcode.parsers.terraform_state import terraform_state_kind
from threatcode.scanner.fs import scan_filesystem

FIXTURES = Path(__file__).parent.parent / "fixtures"
DEFECTS = FIXTURES / "defects"

Cli = tuple[int, str, str]


@pytest.fixture
def run_cli(capsys: pytest.CaptureFixture[str]) -> Any:
    """Run the CLI in-process and return (exit code, stdout, stderr)."""

    def run(*args: str) -> Cli:
        code = 0
        try:
            cli.main(args=list(args), prog_name="threatcode", standalone_mode=False)
        except SystemExit as exit_:
            code = exit_.code if isinstance(exit_.code, int) else 1
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run


@pytest.fixture
def custom_parsers() -> Iterator[list[str]]:
    """Names of parsers a test registers; they are removed from the registry afterwards."""
    names: list[str] = []
    try:
        yield names
    finally:
        _REGISTRY[:] = [entry for entry in _REGISTRY if entry.name not in names]


def _write(path: Path, content: str | dict[str, Any]) -> Path:
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")
    return path


def _resources(path: Path) -> list[tuple[str, str, dict[str, Any], list[str]]]:
    parsed = detect_and_parse(path)
    return [(r.resource_type, r.address, r.properties, r.dependencies) for r in parsed.resources]


def _threats(path: Path, tmp_path: Path, run_cli: Any) -> list[dict[str, Any]]:
    out = tmp_path / f"{path.name}.report.json"
    code, _stdout, stderr = run_cli(
        "scan", str(path), "--no-llm", "--format", "json", "--output", str(out)
    )
    assert code == 1, stderr  # findings
    report = json.loads(out.read_text(encoding="utf-8"))
    return list(report["threats"])


# -- CloudFormation short-form tags --------------------------------------------------------

# One use of every allowlisted tag, next to the long form it must load as
ALL_TAGS_YAML = """\
AWSTemplateFormatVersion: "2010-09-09"
Transform: AWS::LanguageExtensions
Conditions:
  IsProd: !Equals [!Ref Stage, prod]
  IsBig: !And [!Condition IsProd, !Not [!Equals [!Ref Size, small]]]
  IsEither: !Or [!Condition IsProd, !Condition IsBig]
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "${AWS::StackName}-data"
      AccessControl: !If [IsProd, Private, PublicRead]
      Tags:
        - Key: zone
          Value: !Select [0, !GetAZs ""]
        - Key: parts
          Value: !Join ["-", !Split [",", !ImportValue SharedList]]
        - Key: ami
          Value: !FindInMap [Regions, !Ref "AWS::Region", Ami]
        - Key: count
          Value: !Length [a, b]
        - Key: json
          Value: !ToJsonString {a: 1}
        - Key: cidr
          Value: !Select [0, !Cidr [!GetAtt Vpc.CidrBlock, 4, 8]]
        - Key: user-data
          Value: !Base64 "#!/bin/sh"
        - Key: arn
          Value: !GetAtt [Bucket, Arn]
        - Key: included
          Value: !Transform {Name: "AWS::Include", Parameters: {Location: "s3://b/k"}}
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: read
      PolicyDocument:
        Version: 2012-10-17
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: !Sub
              - "${Arn}/*"
              - Arn: !GetAtt Bucket.Arn
"""

ALL_TAGS_LONG_FORM: dict[str, Any] = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Transform": "AWS::LanguageExtensions",
    "Conditions": {
        "IsProd": {"Fn::Equals": [{"Ref": "Stage"}, "prod"]},
        "IsBig": {
            "Fn::And": [
                {"Condition": "IsProd"},
                {"Fn::Not": [{"Fn::Equals": [{"Ref": "Size"}, "small"]}]},
            ]
        },
        "IsEither": {"Fn::Or": [{"Condition": "IsProd"}, {"Condition": "IsBig"}]},
    },
    "Resources": {
        "Bucket": {
            "Type": "AWS::S3::Bucket",
            "Properties": {
                "BucketName": {"Fn::Sub": "${AWS::StackName}-data"},
                "AccessControl": {"Fn::If": ["IsProd", "Private", "PublicRead"]},
                "Tags": [
                    {"Key": "zone", "Value": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}},
                    {
                        "Key": "parts",
                        "Value": {
                            "Fn::Join": [
                                "-",
                                {"Fn::Split": [",", {"Fn::ImportValue": "SharedList"}]},
                            ]
                        },
                    },
                    {
                        "Key": "ami",
                        "Value": {"Fn::FindInMap": ["Regions", {"Ref": "AWS::Region"}, "Ami"]},
                    },
                    {"Key": "count", "Value": {"Fn::Length": ["a", "b"]}},
                    {"Key": "json", "Value": {"Fn::ToJsonString": {"a": 1}}},
                    {
                        "Key": "cidr",
                        "Value": {
                            "Fn::Select": [
                                0,
                                {"Fn::Cidr": [{"Fn::GetAtt": ["Vpc", "CidrBlock"]}, 4, 8]},
                            ]
                        },
                    },
                    {"Key": "user-data", "Value": {"Fn::Base64": "#!/bin/sh"}},
                    {"Key": "arn", "Value": {"Fn::GetAtt": ["Bucket", "Arn"]}},
                    {
                        "Key": "included",
                        "Value": {
                            "Fn::Transform": {
                                "Name": "AWS::Include",
                                "Parameters": {"Location": "s3://b/k"},
                            }
                        },
                    },
                ],
            },
        },
        "Policy": {
            "Type": "AWS::IAM::Policy",
            "Properties": {
                "PolicyName": "read",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": {
                                "Fn::Sub": [
                                    "${Arn}/*",
                                    {"Arn": {"Fn::GetAtt": ["Bucket", "Arn"]}},
                                ]
                            },
                        }
                    ],
                },
            },
        },
    },
}


class TestShortFormTemplates:
    def test_fixture_twins_parse_to_equal_resources(self) -> None:
        short = _resources(DEFECTS / "cfn_intrinsics_short.yml")
        assert short == _resources(DEFECTS / "cfn_intrinsics_long.yml")
        # The intrinsics are kept as their long form, not dropped
        properties = {address: props for _type, address, props, _deps in short}
        assert properties["AppSubnet"]["VpcId"] == {"Ref": "AppVpc"}
        assert properties["WorkerFunction"]["Role"] == {"Fn::GetAtt": ["WorkerRole", "Arn"]}
        assert properties["UploadsBucket"]["AccessControl"] == {
            "Fn::If": ["IsProd", "Private", "PublicRead"]
        }

    def test_fixture_twins_give_the_same_findings_through_the_cli(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        short = _threats(DEFECTS / "cfn_intrinsics_short.yml", tmp_path, run_cli)
        long = _threats(DEFECTS / "cfn_intrinsics_long.yml", tmp_path, run_cli)
        assert short == long
        assert {t["resource_address"] for t in short} >= {"UploadsBucket", "WorkerFunction"}

    def test_every_tag_loads_as_its_long_form(self, tmp_path: Path) -> None:
        assert all(f"{tag} " in ALL_TAGS_YAML for tag in CFN_TAGS)
        short = _write(tmp_path / "short.yml", ALL_TAGS_YAML)
        long = _write(tmp_path / "long.json", ALL_TAGS_LONG_FORM)

        assert _load_structured(short, ALL_TAGS_YAML) == ALL_TAGS_LONG_FORM
        assert _resources(short) == _resources(long)

    def test_every_tag_template_gives_the_same_findings_as_its_json_twin(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        short = _threats(_write(tmp_path / "short.yml", ALL_TAGS_YAML), tmp_path, run_cli)
        long = _threats(_write(tmp_path / "long.json", ALL_TAGS_LONG_FORM), tmp_path, run_cli)
        assert short == long

    def test_unknown_tag_fails_the_scan_with_a_clear_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        template = _write(
            tmp_path / "template.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Resources:\n"
            "  Bucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      BucketName: !Frobnicate x\n",
        )
        code, stdout, stderr = run_cli("scan", str(template), "--no-llm")
        assert code == 1
        assert "unsupported YAML tag '!Frobnicate'" in stderr
        assert "line 6" in stderr
        assert "Scanned" not in stderr and '"threats"' not in stdout


# -- Hostile YAML and JSON -----------------------------------------------------------------


def _bomb_template() -> str:
    lines = [
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Resources:",
        "  Bucket:",
        "    Type: AWS::S3::Bucket",
        "    Properties:",
        "      l0: &l0 [" + ", ".join(["lol"] * 10) + "]",
    ]
    for level in range(1, 10):
        lines.append(f"      l{level}: &l{level} [" + ", ".join([f"*l{level - 1}"] * 10) + "]")
    return "\n".join(lines) + "\n"


class TestHostileInput:
    def test_alias_bomb_is_rejected_by_detect_and_parse(self, tmp_path: Path) -> None:
        bomb = _write(tmp_path / "bomb.yml", _bomb_template())
        assert bomb.stat().st_size < 1000

        started = time.process_time()
        with pytest.raises(ParseError, match="alias bombs") as excinfo:
            detect_and_parse(bomb)
        cpu_seconds = time.process_time() - started

        assert isinstance(excinfo.value, ThreatCodeError)
        assert not isinstance(excinfo.value, UnsupportedFormatError)
        assert "bomb.yml" in str(excinfo.value)
        # CPU time, not wall time, so that a busy machine cannot fail the test
        assert cpu_seconds < 1.0

    def test_alias_bomb_fails_the_scan(self, tmp_path: Path, run_cli: Any) -> None:
        bomb = _write(tmp_path / "bomb.yml", _bomb_template())
        code, stdout, stderr = run_cli("scan", str(bomb), "--no-llm")
        assert code == 1
        assert "Cannot analyze bomb.yml" in stderr and "alias bombs" in stderr
        assert '"threats"' not in stdout

    def test_self_referential_alias_is_rejected(self, tmp_path: Path, run_cli: Any) -> None:
        template = _write(
            tmp_path / "loop.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Resources:\n"
            "  Bucket: &bucket\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      Self: *bucket\n",
        )
        with pytest.raises(ParseError, match="loop.yml: input contains itself"):
            detect_and_parse(template)
        code, _stdout, stderr = run_cli("scan", str(template), "--no-llm")
        assert code == 1 and "contains itself" in stderr

    @pytest.mark.parametrize("suffix", [".json", ".yml"])
    def test_nesting_one_level_past_the_cap_is_rejected(self, tmp_path: Path, suffix: str) -> None:
        # Flow syntax is valid JSON and valid YAML
        at_cap = _write(tmp_path / f"at_cap{suffix}", "[" * MAX_INPUT_DEPTH + "]" * MAX_INPUT_DEPTH)
        too_deep = _write(
            tmp_path / f"too_deep{suffix}",
            "[" * (MAX_INPUT_DEPTH + 1) + "]" * (MAX_INPUT_DEPTH + 1),
        )
        # At the cap the file loads; it is a list, so no parser claims it
        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(at_cap)
        with pytest.raises(ParseError, match=f"more than {MAX_INPUT_DEPTH} levels deep") as excinfo:
            detect_and_parse(too_deep)
        assert not isinstance(excinfo.value, UnsupportedFormatError)

    @pytest.mark.parametrize(("suffix", "depth"), [(".json", 100_000), (".yml", 1000)])
    def test_nesting_too_deep_to_load_is_a_parse_error(
        self, tmp_path: Path, suffix: str, depth: int
    ) -> None:
        deep = _write(tmp_path / f"deep{suffix}", "[" * depth + "]" * depth)
        with pytest.raises(ParseError, match="nested too deeply to load") as excinfo:
            detect_and_parse(deep)
        assert "deep" + suffix in str(excinfo.value)
        assert not isinstance(excinfo.value, UnsupportedFormatError)

    def test_deep_template_fails_the_scan_with_a_clear_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        deep: Any = "leaf"
        for _ in range(MAX_INPUT_DEPTH):
            deep = {"k": deep}
        template = _write(
            tmp_path / "deep.json",
            {
                "AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": deep}},
            },
        )
        code, _stdout, stderr = run_cli("scan", str(template), "--no-llm")
        assert code == 1
        assert f"Cannot analyze deep.json: input is nested more than {MAX_INPUT_DEPTH}" in stderr

    def test_yaml_date_equals_its_json_twin(self, tmp_path: Path) -> None:
        as_yaml = _write(
            tmp_path / "policy.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Resources:\n"
            "  Policy:\n"
            "    Type: AWS::IAM::Policy\n"
            "    Properties:\n"
            "      PolicyDocument:\n"
            "        Version: 2012-10-17\n"
            "        Statement: []\n",
        )
        as_json = _write(
            tmp_path / "policy.json",
            {
                "AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {
                    "Policy": {
                        "Type": "AWS::IAM::Policy",
                        "Properties": {
                            "PolicyDocument": {"Version": "2012-10-17", "Statement": []}
                        },
                    }
                },
            },
        )
        assert _resources(as_yaml) == _resources(as_json)
        version = detect_and_parse(as_yaml).resources[0].properties["PolicyDocument"]["Version"]
        assert version == "2012-10-17" and type(version) is str

    def test_parsers_receive_a_tree_without_shared_values(self, tmp_path: Path) -> None:
        manifest = _write(
            tmp_path / "pods.yml",
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: a\n"
            "  labels: &labels {app: web}\n"
            "  annotations: *labels\n",
        )
        properties = detect_and_parse(manifest).resources[0].properties
        assert properties["labels"] == properties["annotations"] == {"app": "web"}
        assert properties["labels"] is not properties["annotations"]


# -- CloudFormation detection for CDK synth output -----------------------------------------

CDK_TEMPLATE: dict[str, Any] = {
    "Resources": {
        "UploadsBucket": {
            "Type": "AWS::S3::Bucket",
            "Properties": {"AccessControl": "PublicRead"},
        },
        "AutoDelete": {
            "Type": "Custom::S3AutoDeleteObjects",
            "Properties": {"BucketName": {"Ref": "UploadsBucket"}},
        },
        "CDKMetadata": {"Type": "AWS::CDK::Metadata", "Properties": {"Analytics": "v2:deflate64"}},
    }
}


def _detector_names(path: Path) -> list[str]:
    """Names of every registered detector that claims the file."""
    content = path.read_text(encoding="utf-8")
    data = _load_structured(path, content)
    return [
        entry.name
        for entry in _REGISTRY
        if (not entry.extensions or path.suffix in entry.extensions)
        and entry.detector(path, content, data)
    ]


class TestCdkShapedDetection:
    def test_resources_only_json_is_cloudformation(self, tmp_path: Path) -> None:
        template = _write(tmp_path / "Stack.template.json", CDK_TEMPLATE)
        parsed = detect_and_parse(template)
        assert parsed.format_type == "cloudformation"
        assert [r.address for r in parsed.resources] == [
            "UploadsBucket",
            "AutoDelete",
            "CDKMetadata",
        ]

    def test_resources_only_yaml_is_cloudformation(self, tmp_path: Path) -> None:
        template = _write(
            tmp_path / "stack.yaml",
            "Resources:\n"
            "  UploadsBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      BucketName: !Sub '${AWS::StackName}-uploads'\n",
        )
        parsed = detect_and_parse(template)
        assert parsed.format_type == "cloudformation"
        assert parsed.resources[0].resource_type == "aws_s3_bucket"

    def test_resources_next_to_a_template_section_is_still_cloudformation(
        self, tmp_path: Path
    ) -> None:
        # The older rule: Resources plus another template section, whatever the entries are
        template = _write(
            tmp_path / "stack.json",
            {"Description": "legacy", "Resources": {"Thing": {"Type": "Custom::Thing"}}},
        )
        assert detect_and_parse(template).format_type == "cloudformation"

    def test_registry_module_type_is_accepted(self, tmp_path: Path) -> None:
        template = _write(
            tmp_path / "module.json",
            {"Resources": {"Net": {"Type": "Acme::Network::Vpc::MODULE"}}},
        )
        assert detect_and_parse(template).format_type == "cloudformation"

    def test_scan_reports_findings_for_a_resources_only_template(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        threats = _threats(
            _write(tmp_path / "Stack.template.json", CDK_TEMPLATE), tmp_path, run_cli
        )
        assert {t["resource_address"] for t in threats} == {"UploadsBucket"}

    def test_only_the_cloudformation_detector_claims_it(self, tmp_path: Path) -> None:
        for name in ("Stack.template.json", "stack.yml", "mcp.json", "Chart.yaml"):
            assert _detector_names(_write(tmp_path / name, CDK_TEMPLATE)) == ["cloudformation"]

    @pytest.mark.parametrize(
        "data",
        [
            {"Resources": {}},
            {"Resources": []},
            {"Resources": [{"Type": "AWS::S3::Bucket"}]},
            {"Resources": "AWS::S3::Bucket"},
            {"Resources": {"a": "AWS::S3::Bucket"}},
            {"Resources": {"a": {}}},
            {"Resources": {"a": {"Type": None}}},
            {"Resources": {"a": {"Type": ["AWS::S3::Bucket"]}}},
            {"Resources": {"a": {"Type": "Bucket"}}},
            {"Resources": {"a": {"Type": "S3::Bucket"}}},
            {"Resources": {"a": {"Type": "AWS::S3::"}}},
            {"Resources": {"a": {"Type": "AWS::S3::Bucket::Extra"}}},
            {"Resources": {"a": {"Type": "AWS::S3::Bucket and more"}}},
            {"Resources": {"a": {"type": "AWS::S3::Bucket"}}},
            {"resources": {"a": {"Type": "AWS::S3::Bucket"}}},
            # A custom resource alone does not have the Org::Service::Resource shape
            {"Resources": {"a": {"Type": "Custom::Thing"}}},
            # One entry of another kind is enough to leave the file alone
            {"Resources": {"a": {"Type": "AWS::S3::Bucket"}, "b": {"Type": "Bucket"}}},
            {"Resources": {"a": {"Type": "AWS::S3::Bucket"}, "b": "text"}},
            {"Wrapper": {"Resources": {"a": {"Type": "AWS::S3::Bucket"}}}},
        ],
    )
    def test_other_shapes_are_not_claimed(self, tmp_path: Path, data: dict[str, Any]) -> None:
        path = _write(tmp_path / "data.json", data)
        assert _detect_cloudformation(path, json.dumps(data), data) is False
        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(path)

    @pytest.mark.parametrize("folder", ["kubernetes", "helm", "docker", "mcp", "terraform"])
    def test_fixtures_of_other_formats_are_not_claimed(self, folder: str) -> None:
        files = [p for p in sorted((FIXTURES / folder).rglob("*")) if p.is_file()]
        assert files
        for path in files:
            content = path.read_text(encoding="utf-8")
            try:
                data = _load_structured(path, content)
            except ParseError:
                data = None  # a Helm template is not YAML until it is rendered
            assert _detect_cloudformation(path, content, data) is False, path

    @pytest.mark.parametrize(
        ("fixture", "format_type"),
        [
            ("kubernetes/insecure_deployment.yml", "kubernetes"),
            ("kubernetes/multi_resource.yml", "kubernetes"),
            ("helm/test-chart/Chart.yaml", "helm"),
            ("docker/insecure.Dockerfile", "dockerfile"),
            ("mcp/vulnerable/.mcp.json", "mcp_config"),
            ("mcp/vscode/.vscode/mcp.json", "mcp_config"),
            ("terraform/simple_s3.plan.json", "terraform_plan"),
            ("cloudformation/insecure_stack.yml", "cloudformation"),
        ],
    )
    def test_fixtures_keep_their_format(self, fixture: str, format_type: str) -> None:
        assert detect_and_parse(FIXTURES / fixture).format_type == format_type

    def test_earlier_detectors_keep_their_files(self, tmp_path: Path) -> None:
        """A file that another format already claimed stays with it."""
        resources = CDK_TEMPLATE["Resources"]
        mcp = _write(
            tmp_path / "mcp.json",
            {
                "mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}},
                "Resources": resources,
            },
        )
        plan = _write(
            tmp_path / "plan.json",
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_s3_bucket.b",
                                "type": "aws_s3_bucket",
                                "name": "b",
                                "values": {},
                            }
                        ]
                    }
                },
                "Resources": resources,
            },
        )
        chart_dir = tmp_path / "chart"
        (chart_dir / "templates").mkdir(parents=True)
        _write(
            chart_dir / "templates" / "pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n",
        )
        chart = _write(
            chart_dir / "Chart.yaml",
            json.dumps({"apiVersion": "v2", "name": "demo", "version": "1.0.0", **CDK_TEMPLATE}),
        )
        assert detect_and_parse(mcp).format_type == "mcp_config"
        assert detect_and_parse(plan).format_type == "terraform_plan"
        assert detect_and_parse(chart).format_type == "helm"

    def test_kubernetes_manifest_is_still_kubernetes(self, tmp_path: Path) -> None:
        manifest = _write(
            tmp_path / "crd.yaml",
            "apiVersion: example.com/v1\n"
            "kind: Stack\n"
            "metadata:\n"
            "  name: a\n"
            "spec:\n"
            "  Resources:\n"
            "    Bucket:\n"
            "      Type: AWS::S3::Bucket\n",
        )
        assert _detector_names(manifest) == ["kubernetes"]


# -- Recognized inputs without resources ---------------------------------------------------

EMPTY_INPUTS: list[tuple[str, str, str]] = [
    ("variables.tf", 'variable "region" {\n  type = string\n}\n', "Terraform configuration"),
    (
        "plan.json",
        '{"format_version": "1.2", "planned_values": {"root_module": {}}}',
        "a Terraform plan",
    ),
    (
        "template.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Note": "not a resource"}}',
        "a CloudFormation template",
    ),
    (".mcp.json", '{"mcpServers": {}}', "an MCP client config"),
    ("requirements.txt", "# nothing pinned yet\n", "a lockfile"),
]


class TestInputWithoutResources:
    @pytest.mark.parametrize(
        ("name", "content", "label"), EMPTY_INPUTS, ids=[name for name, _c, _l in EMPTY_INPUTS]
    )
    def test_scan_is_an_error_not_a_clean_result(
        self, tmp_path: Path, run_cli: Any, name: str, content: str, label: str
    ) -> None:
        path = _write(tmp_path / name, content)
        out = tmp_path / "report.json"
        code, stdout, stderr = run_cli("scan", str(path), "--no-llm", "--output", str(out))
        assert code == 1
        assert f"{name} was recognized as {label} but holds no resources" in stderr
        # Nothing that could pass for a result: no summary line and no report
        assert "Scanned" not in stderr and "found 0 threats" not in stderr
        assert stdout == "" and not out.exists()

    @pytest.mark.parametrize("output_format", ["json", "sarif", "markdown", "bitbucket", "diagram"])
    def test_error_in_every_output_format(
        self, tmp_path: Path, run_cli: Any, output_format: str
    ) -> None:
        path = _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        code, stdout, stderr = run_cli("scan", str(path), "--no-llm", "--format", output_format)
        assert code == 1 and stdout == ""
        assert "holds no resources" in stderr

    def test_public_api_raises(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        with pytest.raises(ParseError, match="holds no resources"):
            threatcode.scan(path)
        with pytest.raises(ParseError, match="holds no resources"):
            threatcode.analyze(path)

    def test_other_scanners_are_not_affected(self, tmp_path: Path, run_cli: Any) -> None:
        path = _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        code, stdout, _stderr = run_cli("scan", str(path), "--scanners", "secret")
        assert code == 0
        assert json.loads(stdout)["secret"]["total_secrets"] == 0

    def test_input_with_resources_is_accepted(self) -> None:
        parsed = detect_and_parse(FIXTURES / "terraform" / "simple.tf")
        require_resources(parsed, "simple.tf")

    def test_message_names_a_format_from_a_custom_parser(
        self, tmp_path: Path, run_cli: Any, custom_parsers: list[str]
    ) -> None:
        class EmptyParser(BaseParser):
            def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
                return ParsedOutput(source_path=source_path, format_type="widgets")

        custom_parsers.append("empty_widgets")
        register_parser(
            name="empty_widgets",
            detector=lambda path, content, data: path.suffix == ".widgets",
            factory=EmptyParser,
            priority=1,
        )
        path = _write(tmp_path / "all.widgets", "nothing")
        code, _stdout, stderr = run_cli("scan", str(path), "--no-llm")
        assert code == 1
        assert "all.widgets was recognized as 'widgets' input but holds no resources" in stderr

    def test_directory_scan_does_not_report_files_without_resources(self, tmp_path: Path) -> None:
        _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        _write(tmp_path / ".mcp.json", '{"mcpServers": {}}')
        _write(tmp_path / "main.tf", 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n')
        result = scan_filesystem(tmp_path, scanners=("misconfig",))
        assert result["misconfig"]["failed_files"] == []
        assert result["misconfig"]["iac_files_failed"] == 0
        assert result["misconfig"]["resources_scanned"] == 1


# -- Terraform state -----------------------------------------------------------------------

SHOW_JSON_STATE: dict[str, Any] = {
    "format_version": "1.0",
    "terraform_version": "1.9.8",
    "values": {
        "root_module": {
            "resources": [
                {
                    "address": "aws_s3_bucket.assets",
                    "mode": "managed",
                    "type": "aws_s3_bucket",
                    "name": "assets",
                    "values": {"acl": "public-read"},
                }
            ]
        }
    },
}

RAW_STATE: dict[str, Any] = {
    "version": 4,
    "terraform_version": "1.9.8",
    "serial": 7,
    "lineage": "3f1c2c1e-6c1a-4f43-9a55-0f4f6d1f2a10",
    "outputs": {},
    "resources": [
        {
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": "assets",
            "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
            "instances": [{"schema_version": 0, "attributes": {"acl": "public-read"}}],
        }
    ],
}

STATE_FILES: list[tuple[str, dict[str, Any], str]] = [
    ("state.json", SHOW_JSON_STATE, "Terraform state as printed by 'terraform show -json'"),
    ("raw_state.json", RAW_STATE, "a Terraform state file"),
    ("terraform.tfstate", RAW_STATE, "a Terraform state file"),
    ("terraform.tfstate.backup", RAW_STATE, "a Terraform state file"),
    ("prod.tfstate", RAW_STATE, "a Terraform state file"),
]


class TestTerraformState:
    @pytest.mark.parametrize(
        ("name", "data", "kind"), STATE_FILES, ids=[name for name, _d, _k in STATE_FILES]
    )
    def test_scan_says_state_is_not_supported(
        self, tmp_path: Path, run_cli: Any, name: str, data: dict[str, Any], kind: str
    ) -> None:
        path = _write(tmp_path / name, data)
        code, stdout, stderr = run_cli("scan", str(path), "--no-llm")
        assert code == 1
        assert f"{name} is {kind}." in stderr
        assert "Terraform state files are not supported yet" in stderr
        assert "Scan a plan JSON instead" in stderr and "terraform show -json tfplan" in stderr
        assert "Scanned" not in stderr and stdout == ""

    @pytest.mark.parametrize(
        ("name", "data", "kind"), STATE_FILES, ids=[name for name, _d, _k in STATE_FILES]
    )
    def test_error_is_a_parse_error_about_a_recognized_file(
        self, tmp_path: Path, name: str, data: dict[str, Any], kind: str
    ) -> None:
        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(_write(tmp_path / name, data))
        # Not "format not recognized": threatcode fs reports the file instead of passing it by
        assert type(excinfo.value) is ParseError

    def test_state_kind(self) -> None:
        assert terraform_state_kind(SHOW_JSON_STATE) is not None
        assert terraform_state_kind(RAW_STATE) is not None
        assert terraform_state_kind({"format_version": "1.0"}) is None
        assert terraform_state_kind({"version": 4, "serial": 1}) is None
        assert terraform_state_kind({"version": 3, "lockfileVersion": 3, "packages": {}}) is None
        assert terraform_state_kind([RAW_STATE]) is None
        assert terraform_state_kind(None) is None

    def test_plan_that_carries_its_prior_state_is_a_plan(self, tmp_path: Path) -> None:
        plan = {
            "format_version": "1.2",
            "terraform_version": "1.9.8",
            "planned_values": SHOW_JSON_STATE["values"],
            "resource_changes": [],
            "prior_state": SHOW_JSON_STATE,
            # Keys of a raw state file must not turn a plan into state either
            "version": 4,
            "serial": 7,
            "lineage": "x",
            "values": {},
        }
        assert terraform_state_kind(plan) is None
        parsed = detect_and_parse(_write(tmp_path / "tfplan.json", plan))
        assert parsed.format_type == "terraform_plan"
        assert [r.address for r in parsed.resources] == ["aws_s3_bucket.assets"]

    def test_plan_fixtures_are_not_taken_for_state(self) -> None:
        state_fixture = DEFECTS / "terraform_state.json"
        for path in sorted(FIXTURES.rglob("*.json")):
            if "golden" in path.parts or "output" in path.parts or path == state_fixture:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue  # JSONC fixtures
            assert terraform_state_kind(data) is None, path

    def test_lockfile_name_wins_over_state_shape(self, tmp_path: Path) -> None:
        lock = {**RAW_STATE, "lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1"}}}
        parsed = detect_and_parse(_write(tmp_path / "package-lock.json", lock))
        assert parsed.format_type == "lockfile"

    def test_tfstate_name_that_is_not_json_is_unrecognized(self, tmp_path: Path) -> None:
        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(_write(tmp_path / "terraform.tfstate", "not json"))

    def test_empty_state_printout_is_an_input_without_resources(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        # terraform show -json prints only format_version for an empty state
        path = _write(tmp_path / "empty.json", {"format_version": "1.0"})
        code, _stdout, stderr = run_cli("scan", str(path), "--no-llm")
        assert code == 1 and "holds no resources" in stderr


# -- Recognized inputs whose parser fails --------------------------------------------------


class _RaisingParser(BaseParser):
    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        raise RuntimeError("first parser broke")


class _WorkingParser(BaseParser):
    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        resource = ParsedResource(
            resource_type="custom_widget", address="custom_widget.a", name="a", provider="custom"
        )
        return ParsedOutput(resources=[resource], source_path=source_path, format_type="second")


class TestRecognizedButUnparseable:
    def test_parser_failure_is_reported_as_such(self, tmp_path: Path, run_cli: Any) -> None:
        template = _write(
            tmp_path / "template.json",
            {"AWSTemplateFormatVersion": "2010-09-09", "Resources": ["not", "a", "mapping"]},
        )
        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(template)
        assert type(excinfo.value) is ParseError
        message = str(excinfo.value)
        assert "template.json was recognized but could not be parsed" in message
        assert "cloudformation (AttributeError" in message

        code, _stdout, stderr = run_cli("scan", str(template), "--no-llm")
        assert code == 1 and "recognized but could not be parsed" in stderr

    def test_next_parser_still_gets_the_file(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        custom_parsers.extend(["first_custom", "second_custom"])
        for name, factory, priority in (
            ("first_custom", _RaisingParser, 1),
            ("second_custom", _WorkingParser, 2),
        ):
            register_parser(
                name=name,
                detector=lambda path, content, data: path.suffix == ".widgets",
                factory=factory,
                priority=priority,
            )
        parsed = detect_and_parse(_write(tmp_path / "all.widgets", "x"))
        assert parsed.format_type == "second"

    def test_failing_detector_does_not_make_the_file_recognized(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        def broken_detector(path: Path, content: str, data: Any) -> bool:
            raise RuntimeError("detector broke")

        custom_parsers.append("broken_detector")
        register_parser(
            name="broken_detector", detector=broken_detector, factory=_WorkingParser, priority=1
        )
        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(_write(tmp_path / "notes.json", {"note": "nothing known"}))

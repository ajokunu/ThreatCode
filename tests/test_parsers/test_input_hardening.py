"""Input hardening seen from the entry points: ``detect_and_parse`` and ``threatcode scan``.

Covers CloudFormation short-form tags end to end, hostile YAML and JSON, the CDK-shaped
CloudFormation detection, inputs without resources, Terraform state, and recognized
inputs whose parser or detector fails. The unit tests of the loader are in ``test_loading.py``.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import threatcode
from threatcode.cli import cli
from threatcode.exceptions import (
    MalformedInputError,
    NoResourcesError,
    ParseError,
    ThreatCodeError,
    UnsupportedFormatError,
)
from threatcode.ir.resolved import Gap, GapReason, ValueState
from threatcode.parsers import (
    _FORMAT_LABELS,
    _REGISTRY,
    _detect_cloudformation,
    _load_structured,
    detect_and_parse,
    register_parser,
    require_resources,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.loading import (
    CFN_TAGS,
    MAX_INPUT_DEPTH,
    MAX_INTEGER_LENGTH,
    MAX_TAG_PREFIX_LENGTH,
)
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
Rules:
  ProdSubnetsAreInTheVpc:
    RuleCondition: !Contains [[prod, staging], !Ref Stage]
    Assertions:
      - Assert: !EachMemberIn [
          !ValueOfAll ["AWS::EC2::Subnet::Id", VpcId], !RefAll "AWS::EC2::VPC::Id"]
        AssertDescription: every subnet is in a VPC of this account
      - Assert: !EachMemberEquals [!ValueOfAll ["AWS::EC2::VPC::Id", Tags.Stage], prod]
      - Assert: !Equals [!ValueOf [Vpc, Tags.Stage], prod]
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
    "Rules": {
        "ProdSubnetsAreInTheVpc": {
            "RuleCondition": {"Fn::Contains": [["prod", "staging"], {"Ref": "Stage"}]},
            "Assertions": [
                {
                    "Assert": {
                        "Fn::EachMemberIn": [
                            {"Fn::ValueOfAll": ["AWS::EC2::Subnet::Id", "VpcId"]},
                            {"Fn::RefAll": "AWS::EC2::VPC::Id"},
                        ]
                    },
                    "AssertDescription": "every subnet is in a VPC of this account",
                },
                {
                    "Assert": {
                        "Fn::EachMemberEquals": [
                            {"Fn::ValueOfAll": ["AWS::EC2::VPC::Id", "Tags.Stage"]},
                            "prod",
                        ]
                    }
                },
                {"Assert": {"Fn::Equals": [{"Fn::ValueOf": ["Vpc", "Tags.Stage"]}, "prod"]}},
            ],
        }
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
        # The error says where: the file by its name, not PyYAML's "<unicode string>"
        assert 'in "template.yml", line 6, column 19' in stderr
        assert "<unicode string>" not in stderr
        assert "Scanned" not in stderr and '"threats"' not in stdout

    @pytest.mark.parametrize(
        ("name", "content", "where"),
        [
            (
                "tabbed.yml",
                "Resources:\n\tBucket:\n\t\tType: AWS::S3::Bucket\n",
                "line 2, column 1",
            ),
            ("open.yaml", "Resources: [unclosed\n", "line 2, column 1"),
            ("bell.yml", "Resources: \x07\n", "position 11"),
        ],
        ids=["tab", "unclosed_bracket", "control_character"],
    )
    def test_syntax_error_names_the_file(
        self, tmp_path: Path, run_cli: Any, name: str, content: str, where: str
    ) -> None:
        path = _write(tmp_path / name, content)
        with pytest.raises(MalformedInputError, match="Invalid YAML") as excinfo:
            detect_and_parse(path)
        assert f'in "{name}", {where}' in str(excinfo.value)
        code, _stdout, stderr = run_cli("scan", str(path), "--no-llm")
        assert code == 1
        assert f'in "{name}", {where}' in stderr and "<unicode string>" not in stderr

    def test_rules_section_template_scans_like_its_long_form_twin(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """The template of the review: a public bucket next to a Rules section."""
        short = _write(tmp_path / "rules_short.yml", RULES_TEMPLATE)
        long = _write(tmp_path / "rules_long.yml", RULES_TEMPLATE_LONG_FORM)
        assert _resources(short) == _resources(long)
        threats = _threats(short, tmp_path, run_cli)
        assert threats == _threats(long, tmp_path, run_cli)
        assert {t["resource_address"] for t in threats} == {"PublicBucket"}


# A public bucket, and a Rules section that uses a rule-specific intrinsic function
RULES_TEMPLATE = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Stage:
    Type: String
Rules:
  StageIsKnown:
    Assertions:
      - Assert: !Contains [[dev, prod], !Ref Stage]
        AssertDescription: Stage must be dev or prod
Resources:
  PublicBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
"""

RULES_TEMPLATE_LONG_FORM = """\
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Stage:
    Type: String
Rules:
  StageIsKnown:
    Assertions:
      - Assert:
          Fn::Contains:
            - [dev, prod]
            - Ref: Stage
        AssertDescription: Stage must be dev or prod
Resources:
  PublicBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
"""


# -- Hostile YAML and JSON -----------------------------------------------------------------


# The bombs are sized so that a test costs a fraction of a second even when the limit it
# tests is gone: about 300,000 values and about 260,000 merged pairs, a few times
# the budget. Then nothing is raised and the test fails at once. Do not raise the sizes.
def _bomb_template() -> str:
    lines = [
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Resources:",
        "  Bucket:",
        "    Type: AWS::S3::Bucket",
        "    Properties:",
        "      l0: &l0 [" + ", ".join(["lol"] * 12) + "]",
    ]
    for level in range(1, 5):
        lines.append(f"      l{level}: &l{level} [" + ", ".join([f"*l{level - 1}"] * 12) + "]")
    return "\n".join(lines) + "\n"


def _merge_bomb_template() -> str:
    """A template whose bucket properties merge the level before twice, 17 levels deep."""
    lines = [
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Resources:",
        "  Bucket:",
        "    Type: AWS::S3::Bucket",
        "    Properties:",
        "      m0: &m0 {AccessControl: PublicRead}",
    ]
    for level in range(1, 18):
        lines.append(f"      m{level}: &m{level} {{<<: [*m{level - 1}, *m{level - 1}]}}")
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

    def test_merge_key_bomb_is_rejected_by_detect_and_parse(self, tmp_path: Path) -> None:
        bomb = _write(tmp_path / "merge_bomb.yml", _merge_bomb_template())
        assert bomb.stat().st_size < 1000

        started = time.process_time()
        with pytest.raises(ParseError, match="merge keys are resolved.*alias bombs") as excinfo:
            detect_and_parse(bomb)
        cpu_seconds = time.process_time() - started

        assert not isinstance(excinfo.value, UnsupportedFormatError)
        assert "Cannot analyze merge_bomb.yml" in str(excinfo.value)
        assert cpu_seconds < 1.0

    def test_merge_key_bomb_fails_the_scan(self, tmp_path: Path, run_cli: Any) -> None:
        bomb = _write(tmp_path / "merge_bomb.yml", _merge_bomb_template())
        code, stdout, stderr = run_cli("scan", str(bomb), "--no-llm")
        assert code == 1
        assert "Cannot analyze merge_bomb.yml" in stderr and "alias bombs" in stderr
        # Without the limit the bomb loads to one small bucket and the scan reports on it
        assert "Scanned" not in stderr and '"threats"' not in stdout

    def test_template_with_honest_merge_keys_scans_like_its_plain_twin(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        merged = _write(
            tmp_path / "merged.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Mappings:\n"
            "  Defaults:\n"
            "    Bucket: &defaults\n"
            "      AccessControl: PublicRead\n"
            "Resources:\n"
            "  Uploads:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      <<: *defaults\n"
            "      BucketName: uploads\n",
        )
        plain = _write(
            tmp_path / "plain.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Mappings:\n"
            "  Defaults:\n"
            "    Bucket:\n"
            "      AccessControl: PublicRead\n"
            "Resources:\n"
            "  Uploads:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
            "      BucketName: uploads\n",
        )
        assert _resources(merged) == _resources(plain)
        assert _threats(merged, tmp_path, run_cli) == _threats(plain, tmp_path, run_cli)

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

    def test_template_with_an_overlong_integer_is_refused(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """A number in base 60 with many parts: PyYAML needs quadratic time to add it up."""
        number = "1" + ":1" * MAX_INTEGER_LENGTH
        stack = _write(tmp_path / "stack.yml", BUCKET_YAML + f"      MaxAge: {number}\n")

        started = time.process_time()
        with pytest.raises(MalformedInputError, match="an integer written with") as excinfo:
            detect_and_parse(stack)
        cpu_seconds = time.process_time() - started

        assert f"{len(number):,} characters" in str(excinfo.value)
        assert 'in "stack.yml", line 7, column 15' in str(excinfo.value)
        assert excinfo.value.looks_like == "cloudformation"
        assert cpu_seconds < 1.0

        code, stdout, stderr = run_cli("scan", str(stack), "--no-llm")
        assert code == 1
        assert "an integer written with" in stderr and "stack.yml" in stderr
        assert '"threats"' not in stdout

        # A directory scan must not pass the template over: its bucket is public
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert [Path(f["source_file"]).name for f in misconfig["failed_files"]] == ["stack.yml"]

    def test_template_with_a_long_tag_prefix_is_refused(self, tmp_path: Path, run_cli: Any) -> None:
        """A %TAG prefix is written out again in the tag of every node that uses it.

        With a prefix of 20,000 characters and 1,000 tagged nodes, as here, that is
        20 MB for a file of 29 KB, and it grows with the square of the size of the file.
        """
        directive = "%TAG !e! " + "a" * 20_000 + "\n---\n"
        tagged = "Metadata:\n" + "  - !e!x a\n" * 1_000
        stack = _write(tmp_path / "stack.yml", directive + BUCKET_YAML + tagged)

        with pytest.raises(MalformedInputError, match="a %TAG prefix of 20,000") as excinfo:
            detect_and_parse(stack)
        assert f"prefixes of up to {MAX_TAG_PREFIX_LENGTH} characters" in str(excinfo.value)
        assert 'in "stack.yml", line 1, column 1' in str(excinfo.value)
        assert excinfo.value.looks_like == "cloudformation"
        # The error does not carry the prefix along
        assert len(str(excinfo.value)) < 1_000

        code, stdout, stderr = run_cli("scan", str(stack), "--no-llm")
        assert code == 1
        assert "a %TAG prefix of 20,000" in stderr and "stack.yml" in stderr
        assert '"threats"' not in stdout

        # A directory scan must not pass the template over: its bucket is public
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert [Path(f["source_file"]).name for f in misconfig["failed_files"]] == ["stack.yml"]

    def test_template_with_an_ordinary_tag_directive_scans(self, tmp_path: Path) -> None:
        text = "%TAG !cfn! !\n---\n" + BUCKET_YAML + "      BucketName: !cfn!Ref Name\n"
        ((_type, _address, properties, _deps),) = _resources(_write(tmp_path / "stack.yml", text))
        assert properties == {"AccessControl": "PublicRead", "BucketName": {"Ref": "Name"}}

    def test_template_with_an_ordinary_base_60_integer_scans(self, tmp_path: Path) -> None:
        """``12:30:00`` is 45000 to YAML; the limit does not touch it."""
        stack = _write(tmp_path / "stack.yml", BUCKET_YAML + "      MaxAge: 12:30:00\n")
        ((_type, _address, properties, _deps),) = _resources(stack)
        assert properties == {"AccessControl": "PublicRead", "MaxAge": 45000}

    def test_mapping_keys_with_one_hash_value_equal_their_json_twin(self, tmp_path: Path) -> None:
        """Integer keys chosen to collide in a dict: loaded as text, like the keys of JSON."""
        keys = [multiple * sys.hash_info.modulus for multiple in range(1, 301)]
        assert len({hash(key) for key in keys}) == 1
        limits = "".join(f"    {key}: {{Limit: {index}}}\n" for index, key in enumerate(keys))
        as_yaml = _write(tmp_path / "stack.yml", BUCKET_YAML + "Mappings:\n  Limits:\n" + limits)
        template = json.loads(BUCKET_JSON)
        template["Mappings"] = {
            "Limits": {str(key): {"Limit": index} for index, key in enumerate(keys)}
        }
        as_json = _write(tmp_path / "stack.json", template)

        loaded = _load_structured(as_yaml, as_yaml.read_text())
        assert loaded == _load_structured(as_json, as_json.read_text()) == template
        assert list(loaded["Mappings"]["Limits"]) == [str(key) for key in keys]
        assert _resources(as_yaml) == _resources(as_json)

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
    (".mcp.json", '{"mcpServers": {}}', "an MCP client config"),
    ("requirements.txt", "# nothing pinned yet\n", "a lockfile"),
    ("Chart.yaml", "apiVersion: v2\nname: empty\nversion: 0.1.0\n", "a Helm chart"),
]

# The built-in dialects whose input without resources is not in EMPTY_INPUTS, and where
# that is shown instead
EMPTY_ELSEWHERE: dict[str, str] = {
    # Refused before the parsers are tried, with a message of its own
    # (TestInputWithoutResources.test_cloudformation_without_resources_is_refused_first)
    "cloudformation": "a CloudFormation template",
    # A snapshot of an account that holds nothing, every read answered (tests/test_collector/
    # test_convert.py, test_a_complete_snapshot_of_an_empty_account_is_refused)
    "agentcore_snapshot": "an AgentCore snapshot",
    # Every manifest the detector claims is a resource, and so is every Dockerfile
    "kubernetes": "a Kubernetes manifest",
    "dockerfile": "a Dockerfile",
}

# The gap reasons that say a read of a deployed account did not return its answer: an input
# that states one is scanned, as incomplete, even when it holds no resources
NOT_COLLECTED_REASONS = (GapReason.POLICIES_NOT_COLLECTED, GapReason.NOT_COLLECTED)


def _gap_of(reason: GapReason) -> Gap:
    if reason is GapReason.POLICIES_NOT_COLLECTED:
        return Gap.role_policies_not_collected("", "the policies", "a read was denied")
    if reason is GapReason.NOT_COLLECTED:
        return Gap.resource_not_collected("the runtimes", "the list", "a read was denied")
    return Gap(reason, "Something is not in the result.", "detail", 1)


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

    def test_public_api_raises_an_error_of_its_own_type(self, tmp_path: Path) -> None:
        """A caller for whom "nothing to analyze" is fine can catch exactly that."""
        path = _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        for entry_point in (threatcode.scan, threatcode.analyze):
            with pytest.raises(threatcode.NoResourcesError) as excinfo:
                entry_point(path)
            assert type(excinfo.value) is NoResourcesError
            assert isinstance(excinfo.value, threatcode.ParseError)
            # Not "format not recognized", which is what an unknown file raises
            assert not isinstance(excinfo.value, UnsupportedFormatError)

    def test_other_parse_failures_are_not_of_that_type(self, tmp_path: Path) -> None:
        state = _write(tmp_path / "state.json", RAW_STATE)
        unknown = _write(tmp_path / "notes.json", {"note": "nothing known"})
        for path in (state, unknown):
            with pytest.raises(ParseError) as excinfo:
                threatcode.scan(path)
            assert not isinstance(excinfo.value, NoResourcesError)

    def test_every_built_in_dialect_is_shown_refused_without_resources(self) -> None:
        """A new dialect cannot be left out of the tests of this rule."""
        shown = {label for _name, _content, label in EMPTY_INPUTS}
        assert shown.isdisjoint(EMPTY_ELSEWHERE.values())
        assert shown | set(EMPTY_ELSEWHERE.values()) == set(_FORMAT_LABELS.values())
        assert {_FORMAT_LABELS[kind] for kind in EMPTY_ELSEWHERE} == set(EMPTY_ELSEWHERE.values())

    def test_cloudformation_without_resources_is_refused_first(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        path = _write(tmp_path / "template.yaml", 'AWSTemplateFormatVersion: "2010-09-09"\n')
        code, stdout, stderr = run_cli("scan", str(path), "--no-llm")
        assert code == 1 and stdout == ""
        assert "template.yaml is a CloudFormation template with no resources" in stderr

    @pytest.mark.parametrize("format_type", sorted(_FORMAT_LABELS))
    def test_no_resources_and_no_gap_is_refused_in_every_dialect(self, format_type: str) -> None:
        parsed = ParsedOutput(source_path="input", format_type=format_type)
        with pytest.raises(NoResourcesError, match=f"recognized as {_FORMAT_LABELS[format_type]}"):
            require_resources(parsed, "input")

    @pytest.mark.parametrize("format_type", sorted(_FORMAT_LABELS))
    @pytest.mark.parametrize(
        "reason", [reason for reason in GapReason if reason not in NOT_COLLECTED_REASONS]
    )
    def test_a_gap_that_is_not_a_read_not_collected_does_not_save_it(
        self, format_type: str, reason: GapReason
    ) -> None:
        """A gap of any other reason is about what the input holds, not about what was not
        read: an input that states one and holds no resources is still nothing to scan."""
        parsed = ParsedOutput(source_path="input", format_type=format_type, gaps=[_gap_of(reason)])
        with pytest.raises(NoResourcesError):
            require_resources(parsed, "input")

    @pytest.mark.parametrize("format_type", sorted(_FORMAT_LABELS))
    @pytest.mark.parametrize("reason", NOT_COLLECTED_REASONS)
    def test_a_read_not_collected_makes_it_an_input_to_scan(
        self, format_type: str, reason: GapReason
    ) -> None:
        """It holds no resources because what would have named them was not read; the
        scan of it lists the gap and ends as incomplete (tests/test_collector)."""
        gaps = [_gap_of(GapReason.NO_UNKNOWN_MARKS), _gap_of(reason)]
        require_resources(ParsedOutput(source_path="in", format_type=format_type, gaps=gaps), "in")

    def test_require_resources_raises_no_resources_error(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "variables.tf", 'variable "region" {}\n')
        with pytest.raises(NoResourcesError, match="variables.tf was recognized"):
            require_resources(detect_and_parse(path), path)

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

    @pytest.mark.parametrize(
        "data",
        [
            # What terraform show -json prints for a state that holds only outputs
            {
                "format_version": "1.0",
                "terraform_version": "1.9.8",
                "values": {"outputs": {"url": {"value": "x"}}, "root_module": {}},
            },
            # A state without resources: Terraform still writes the keys
            {"version": 4, "terraform_version": "1.9.8", "serial": 1, "lineage": "abc"},
            {"version": 4, "serial": 0, "lineage": "abc", "resources": []},
            # State versions 1 to 3 hold modules
            {"version": 3, "serial": 2, "lineage": "abc", "modules": []},
        ],
        ids=["show_json_outputs_only", "raw_without_resources", "raw_empty", "raw_version_3"],
    )
    def test_real_state_shapes_are_state(self, data: dict[str, Any]) -> None:
        assert terraform_state_kind(data) is not None

    @pytest.mark.parametrize(
        "data",
        [
            # The keys of the show -json shape, on documents that are something else
            {"format_version": 2, "values": [1, 2, 3]},
            {"format_version": "2.1", "values": {"a": 1, "b": 2}},
            {"format_version": "1.0", "values": "none"},
            {"format_version": "1.0", "values": {"root_module": "main"}},
            # The keys of a raw state file, on documents that are something else
            {"version": "1.4.2", "serial": "SN-0042", "lineage": "Mk II"},
            {"version": 2, "serial": 7, "lineage": ["a", "b"], "resources": []},
            {"version": 2, "serial": 7, "lineage": "inherited"},
            {"version": True, "serial": True, "lineage": "abc", "resources": []},
            {"version": 4, "serial": 1.5, "lineage": "abc", "resources": []},
        ],
        ids=[
            "values_is_a_list",
            "values_without_root_module",
            "values_is_text",
            "root_module_is_text",
            "device_record",
            "lineage_is_a_list",
            "no_state_content",
            "booleans",
            "serial_is_a_float",
        ],
    )
    def test_unrelated_documents_with_the_same_keys_are_not_state(
        self, tmp_path: Path, run_cli: Any, data: dict[str, Any]
    ) -> None:
        assert terraform_state_kind(data) is None
        for name in ("data.json", "data.yml"):
            path = _write(tmp_path / name, data)
            # Whatever else becomes of the file, it is not refused as Terraform state
            try:
                detect_and_parse(path)
            except ParseError as error:
                assert "state" not in str(error).lower()
            code, _stdout, stderr = run_cli("scan", str(path), "--no-llm")
            assert code == 1 and "state" not in stderr.lower()

    @pytest.mark.parametrize("data", [SHOW_JSON_STATE, RAW_STATE], ids=["show_json", "raw"])
    def test_yaml_file_is_never_state(self, tmp_path: Path, data: dict[str, Any]) -> None:
        # Terraform writes state as JSON only; JSON is valid YAML, so this file loads
        path = _write(tmp_path / "inventory.yaml", data)
        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(path)

    def test_every_plan_fixture_is_a_plan(self) -> None:
        """No plan is refused: every plan in the fixtures parses as one."""
        plans = [
            path
            for path in sorted(FIXTURES.rglob("*.json"))
            if "golden" not in path.parts and '"planned_values"' in path.read_text("utf-8")
        ]
        assert len(plans) >= 10
        for path in plans:
            assert detect_and_parse(path).format_type == "terraform_plan", path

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


# -- Input that cannot be loaded -------------------------------------------------------------

BUCKET_YAML = (
    'AWSTemplateFormatVersion: "2010-09-09"\n'
    "Resources:\n"
    "  PublicBucket:\n"
    "    Type: AWS::S3::Bucket\n"
    "    Properties:\n"
    "      AccessControl: PublicRead\n"
)
BUCKET_JSON = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "PublicBucket": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"AccessControl": "PublicRead"},
            }
        },
    }
)
POD_YAML = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  hostNetwork: true\n"
BUCKET_HCL = (
    'resource "aws_s3_bucket" "public" {\n  bucket = "assets"\n  acl    = "public-read"\n}\n'
)

# (file name, content that does not load, the parser whose input it looks like)
UNLOADABLE: list[tuple[str, str, str | None]] = [
    # CloudFormation
    ("unknown_tag.yml", BUCKET_YAML + "      BucketName: !Frobnicate x\n", "cloudformation"),
    ("tab.yaml", BUCKET_YAML.replace("      Access", "\tAccess"), "cloudformation"),
    (
        "cdk.yml",
        "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties: [unclosed\n",
        "cloudformation",
    ),
    (
        "custom.yml",
        "Resources:\n  C:\n    Type: Custom::Thing\n\tProperties: {}\n",
        "cloudformation",
    ),
    (
        "quoted.yml",
        '"Resources":\n  "B":\n    "Type": "AWS::S3::Bucket"\n\t"Properties": {}\n',
        "cloudformation",
    ),
    (
        "flow.yaml",
        '{"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": !X {}}}}\n',
        "cloudformation",
    ),
    ("trailing_comma.json", BUCKET_JSON[:-1] + ",}", "cloudformation"),
    ("truncated.json", BUCKET_JSON[:-5], "cloudformation"),
    (
        "version_only.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": ',
        "cloudformation",
    ),
    # Kubernetes
    ("pod_tab.yml", POD_YAML + "\tdnsPolicy: Default\n", "kubernetes"),
    ("pod_tag.yaml", POD_YAML + "  nodeName: !secret node\n", "kubernetes"),
    ("multi.yml", POD_YAML + "---\n" + POD_YAML + "  volumes: [unclosed\n", "kubernetes"),
    ("quoted_pod.yml", '"apiVersion": v1\n"kind": Pod\nspec: [unclosed\n', "kubernetes"),
    # Terraform
    (
        "tfplan.json",
        '{"format_version": "1.2", "planned_values": {"root_module": {',
        "terraform_plan",
    ),
    ("changes.json", '{"resource_changes": [', "terraform_plan"),
    (
        "state.json",
        '{"version": 4, "serial": 1, "lineage": "abc", "resources": [',
        "terraform_state",
    ),
    # MCP client configs: by content, or by a name only they have
    ("settings.json", '{"mcpServers": {"files": {"command": "npx",}}', "mcp_config"),
    ("claude_desktop_config.json", '{"servers": [unclosed', "mcp_config"),
    # Files known by their name
    ("Chart.yaml", "apiVersion: v2\nname: [unclosed\n", "helm"),
    ("package-lock.json", '{"lockfileVersion": 3, "packages": {', "lockfile"),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages: [unclosed\n", "lockfile"),
    # Files that are not input ThreatCode reads
    ("tsconfig.json", "{\n  // comments make this invalid JSON\n}\n", None),
    ("pipeline.yml", "job:\n  script: !reference [.setup, script]\n", None),
    ("broken.yaml", "key: [unclosed\n", None),
    ("vault.yml", "password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n", None),
    (
        "mkdocs.yml",
        "markdown_extensions:\n  - emoji:\n      index: !!python/name:material.x\n",
        None,
    ),
    # Resources is not a top-level key here, and nothing has a resource type
    ("openapi.yml", "paths:\n  /a:\n    Resources: !x 1\n    Type: object\n", None),
    ("resources.json", '{"Resources": ["a", "b",]}', None),
    # Kubernetes manifests are YAML; the parser does not read .json files
    ("pod.json", '{"apiVersion": "v1", "kind": "Pod",}', None),
    ("half_pod.yml", "apiVersion: v1\nspec: [unclosed\n", None),
]


class TestInputThatCannotBeLoaded:
    """No detector sees content that does not load; its text says what it looks like."""

    @pytest.mark.parametrize(
        ("name", "content", "looks_like"), UNLOADABLE, ids=[name for name, _c, _l in UNLOADABLE]
    )
    def test_error_says_what_the_text_looks_like(
        self, tmp_path: Path, name: str, content: str, looks_like: str | None
    ) -> None:
        with pytest.raises(MalformedInputError, match="Invalid (YAML|JSON)") as excinfo:
            detect_and_parse(_write(tmp_path / name, content))
        assert excinfo.value.looks_like == looks_like
        # Still what it was before the attribute existed
        assert isinstance(excinfo.value, UnsupportedFormatError)

    def test_loadable_twins_are_recognized(self, tmp_path: Path) -> None:
        """The control: the same files without their defect are what they look like."""
        assert detect_and_parse(_write(tmp_path / "a.yml", BUCKET_YAML)).format_type == (
            "cloudformation"
        )
        assert detect_and_parse(_write(tmp_path / "a.json", BUCKET_JSON)).format_type == (
            "cloudformation"
        )
        assert detect_and_parse(_write(tmp_path / "pod.yml", POD_YAML)).format_type == "kubernetes"

    def test_custom_parser_can_claim_unloadable_text(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        custom_parsers.append("widgets")
        register_parser(
            name="widgets",
            detector=lambda path, content, data: isinstance(data, dict) and "widgets" in data,
            factory=_WorkingParser,
            extensions={".json"},
            priority=1,
            text_detector=lambda path, content: '"widgets"' in content,
        )
        with pytest.raises(MalformedInputError) as excinfo:
            detect_and_parse(_write(tmp_path / "w.json", '{"widgets": [1,]}'))
        assert excinfo.value.looks_like == "widgets"
        # The extension filter of the parser applies to its text detector as well
        with pytest.raises(MalformedInputError) as excinfo:
            detect_and_parse(_write(tmp_path / "w.yml", '{"widgets": [1,}'))
        assert excinfo.value.looks_like is None

    def test_parser_without_a_text_detector_claims_nothing(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        custom_parsers.append("silent")
        register_parser(
            name="silent",
            detector=lambda path, content, data: True,
            factory=_WorkingParser,
            priority=1,
        )
        with pytest.raises(MalformedInputError) as excinfo:
            detect_and_parse(_write(tmp_path / "x.json", "{,}"))
        assert excinfo.value.looks_like is None

    def test_failing_text_detector_gives_way_to_one_that_claims(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        def broken(path: Path, content: str) -> bool:
            raise RuntimeError("text detector broke")

        custom_parsers.append("broken_text_detector")
        register_parser(
            name="broken_text_detector",
            detector=lambda path, content, data: False,
            factory=_WorkingParser,
            priority=1,
            text_detector=broken,
        )
        with pytest.raises(MalformedInputError) as excinfo:
            detect_and_parse(_write(tmp_path / "bad.yml", BUCKET_YAML + "\tx: 1\n"))
        assert excinfo.value.looks_like == "cloudformation"


class TestByteOrderMark:
    """Some editors put U+FEFF in front of UTF-8 text; it is not part of the content."""

    @pytest.mark.parametrize(
        ("name", "content"),
        [
            ("template.json", BUCKET_JSON),
            ("template.yml", BUCKET_YAML),
            ("pod.yaml", POD_YAML),
            (".mcp.json", '{"mcpServers": {"files": {"command": "npx", "args": ["-y", "pkg"]}}}'),
            ("Dockerfile", "FROM ubuntu:latest\nUSER root\n"),
            ("main.tf", BUCKET_HCL),
        ],
        ids=[
            "cloudformation_json",
            "cloudformation_yaml",
            "kubernetes",
            "mcp_config",
            "dockerfile",
            "terraform_hcl",
        ],
    )
    def test_file_with_a_byte_order_mark_parses_like_its_twin(
        self, tmp_path: Path, name: str, content: str
    ) -> None:
        (tmp_path / "plain").mkdir()
        (tmp_path / "marked").mkdir()
        plain = tmp_path / "plain" / name
        marked = tmp_path / "marked" / name
        plain.write_text(content, encoding="utf-8")
        marked.write_text(content, encoding="utf-8-sig")
        assert marked.read_bytes() == b"\xef\xbb\xbf" + plain.read_bytes()

        with_mark = detect_and_parse(marked)
        without = detect_and_parse(plain)

        assert with_mark.format_type == without.format_type
        assert [(r.resource_type, r.address, r.properties) for r in with_mark.resources] == [
            (r.resource_type, r.address, r.properties) for r in without.resources
        ]
        assert with_mark.resources

    def test_scan_reports_the_findings_of_a_json_template_with_a_byte_order_mark(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        marked = tmp_path / "template.json"
        marked.write_text(BUCKET_JSON, encoding="utf-8-sig")
        threats = _threats(marked, tmp_path, run_cli)
        assert {t["resource_address"] for t in threats} == {"PublicBucket"}

    def test_byte_order_mark_inside_the_text_is_not_dropped(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "data.json", '{"a": \ufeff1}')
        with pytest.raises(MalformedInputError, match="Invalid JSON"):
            detect_and_parse(path)

    def test_scan_reports_the_findings_of_a_terraform_file_with_a_byte_order_mark(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        marked = tmp_path / "main.tf"
        marked.write_text(BUCKET_HCL, encoding="utf-8-sig")
        assert marked.read_bytes().startswith(b"\xef\xbb\xbf")

        threats = _threats(marked, tmp_path, run_cli)

        assert "S3_PUBLIC_ACCESS" in {t["rule_id"] for t in threats}
        assert {t["resource_address"] for t in threats} == {"aws_s3_bucket.public"}

    def test_a_terraform_file_with_a_byte_order_mark_resolves_like_its_twin(
        self, tmp_path: Path
    ) -> None:
        """The mark is dropped before the text is read: every literal is still shown."""
        plain = _write(tmp_path / "plain.tf", BUCKET_HCL)
        marked = tmp_path / "marked.tf"
        marked.write_text(BUCKET_HCL, encoding="utf-8-sig")

        with_mark, without = detect_and_parse(marked), detect_and_parse(plain)

        assert [r.resolved for r in with_mark.resources] == [r.resolved for r in without.resources]
        (bucket,) = with_mark.resources
        assert bucket.attribute_state("acl") is ValueState.KNOWN

    def test_a_byte_order_mark_inside_a_terraform_file_is_not_dropped(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "main.tf", BUCKET_HCL.replace("bucket =", "\ufeffbucket ="))
        with pytest.raises(ParseError, match="Failed to parse HCL file"):
            detect_and_parse(path)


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

    def test_recognized_file_never_ends_as_an_unrecognized_format(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        """A parser that cannot load what it reads itself must not hide the file.

        ``threatcode fs`` passes over UnsupportedFormatError as "not IaC".
        """

        class UnreadableParser(BaseParser):
            def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
                raise MalformedInputError("Invalid YAML: a file this parser read itself")

        custom_parsers.append("unreadable")
        register_parser(
            name="unreadable",
            detector=lambda path, content, data: path.suffix == ".widgets",
            factory=UnreadableParser,
            priority=1,
        )
        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(_write(tmp_path / "all.widgets", "x"))
        assert type(excinfo.value) is ParseError
        assert "all.widgets was recognized but could not be parsed" in str(excinfo.value)
        assert "unreadable (MalformedInputError: Invalid YAML" in str(excinfo.value)


def _broken_detector(path: Path, content: str, data: Any) -> bool:
    raise RuntimeError("detector broke")


def _broken_text_detector(path: Path, content: str) -> bool:
    raise RuntimeError("text detector broke")


BROKEN = "broken_detector (its detector raised RuntimeError: detector broke)"


class TestADetectorThatRaises:
    """Review 14, item 14-3: an exception from a detector was logged and the parser
    skipped, so a file no other parser claimed ended as an unsupported format, which
    ``threatcode fs`` passes over as unrelated, and a file that should have been
    analyzed was reported as clean. Such a detector is now a failure of its parser for
    the file, recorded as a parser that raises is."""

    def register(self, custom_parsers: list[str], **more: Any) -> None:
        custom_parsers.append("broken_detector")
        register_parser(
            name="broken_detector",
            detector=_broken_detector,
            factory=_WorkingParser,
            extensions={".json"},
            priority=1,
            **more,
        )

    def test_the_scan_of_the_file_fails_with_its_reason(
        self, tmp_path: Path, custom_parsers: list[str], run_cli: Any
    ) -> None:
        self.register(custom_parsers)
        notes = _write(tmp_path / "notes.json", {"note": "nothing known"})

        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(notes)
        assert type(excinfo.value) is ParseError
        assert "notes.json could not be analyzed" in str(excinfo.value)
        assert BROKEN in str(excinfo.value)

        code, stdout, stderr = run_cli("scan", str(notes), "--no-llm")
        assert code == 1 and BROKEN in stderr
        assert '"threats"' not in stdout

    def test_threatcode_fs_lists_the_file_among_those_it_could_not_analyze(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        self.register(custom_parsers)
        _write(tmp_path / "notes.json", {"note": "nothing known"})

        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]

        assert [Path(f["source_file"]).name for f in misconfig["failed_files"]] == ["notes.json"]
        assert BROKEN in misconfig["failed_files"][0]["error"]

    def test_without_it_the_file_is_unrelated(self, tmp_path: Path) -> None:
        """The control: the same file is no input ThreatCode reads."""
        notes = _write(tmp_path / "notes.json", {"note": "nothing known"})

        with pytest.raises(UnsupportedFormatError, match="Cannot detect format"):
            detect_and_parse(notes)
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert misconfig["failed_files"] == []

    def test_another_parser_that_claims_the_file_still_parses_it(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        self.register(custom_parsers)

        parsed = detect_and_parse(_write(tmp_path / "template.json", BUCKET_JSON))

        assert parsed.format_type == "cloudformation"

    def test_the_parser_failures_are_listed_beside_it(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        self.register(custom_parsers)
        template = _write(
            tmp_path / "template.json",
            {"AWSTemplateFormatVersion": "2010-09-09", "Resources": ["not", "a", "mapping"]},
        )

        with pytest.raises(ParseError) as excinfo:
            detect_and_parse(template)
        message = str(excinfo.value)
        assert "template.json was recognized but could not be parsed" in message
        assert BROKEN in message and "cloudformation (AttributeError" in message

    def test_a_text_detector_that_raises_claims_what_no_other_claims(
        self, tmp_path: Path, custom_parsers: list[str]
    ) -> None:
        self.register(custom_parsers, text_detector=_broken_text_detector)
        unloadable = _write(tmp_path / "notes.json", '{"note": [1,]}')

        with pytest.raises(MalformedInputError) as excinfo:
            detect_and_parse(unloadable)
        assert excinfo.value.looks_like == "broken_detector"
        misconfig = scan_filesystem(tmp_path, scanners=("misconfig",))["misconfig"]
        assert [Path(f["source_file"]).name for f in misconfig["failed_files"]] == ["notes.json"]


# Top-level shapes a loaded JSON or YAML file can have, and shapes inside a mapping that
# a detector may read, none of them any parser's input
ODD_SHAPES: list[Any] = [
    None,
    "text",
    "",
    0,
    3.5,
    True,
    [],
    [None],
    [1, "a"],
    [[]],
    [{}],
    [{"apiVersion": 1, "kind": None}],
    {},
    {1: "a"},
    {None: 1},
    {True: {}},
    {1.5: None},
    {"Resources": None},
    {"Resources": [1]},
    {"Resources": "x"},
    {"Resources": {"A": None}},
    {"Resources": {1: {"Type": 3}}},
    {"Resources": {"A": {"Type": None}}},
    {"AWSTemplateFormatVersion": None},
    {"mcpServers": None},
    {"mcpServers": []},
    {"servers": [1]},
    {"servers": {"a": None}},
    {"servers": {1: []}},
    {"projects": {"x": None}},
    {"projects": [1]},
    {"values": None, "format_version": 3},
    {"values": {"root_module": None}, "format_version": "1"},
    {"version": True, "serial": 1.0, "lineage": None, "resources": None},
    {"planned_values": None},
    {"format_version": None},
    {"apiVersion": None, "kind": None},
    {"apiVersion": [], "name": None},
]
# Names that each detector looks for, and names no detector looks for
ODD_NAMES = [
    "template.json",
    "stack.yaml",
    "stack.yml",
    "mcp.json",
    ".mcp.json",
    ".claude.json",
    "claude_desktop_config.json",
    "Chart.yaml",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "package-lock.json",
    "requirements.txt",
    "Dockerfile",
    "main.tf",
    "notes.txt",
]
ODD_TEXTS = ["", "\x00\xff", "{}", '"planned_values":', "Resources:\n  Type: AWS::S3::Bucket"]


class TestEveryRealDetectorAnswers:
    """No detector of ThreatCode raises on a shape that is not its own, so the rule above
    lists no unrelated file."""

    def test_on_every_odd_shape(self) -> None:
        for entry in list(_REGISTRY):
            for name in ODD_NAMES:
                for data in ODD_SHAPES:
                    for text in ODD_TEXTS:
                        answer = entry.detector(Path(name), text, data)
                        assert isinstance(answer, bool), (entry.name, name, data)

    def test_every_text_detector_on_odd_text(self) -> None:
        for entry in list(_REGISTRY):
            if entry.text_detector is None:
                continue
            for name in ODD_NAMES:
                for text in [*ODD_TEXTS, "a" * 10_000, "\n".join(["x:"] * 1_000)]:
                    answer = entry.text_detector(Path(name), text)
                    assert isinstance(answer, bool), (entry.name, name, text[:20])

    def test_the_registry_is_the_one_shipped(self) -> None:
        """The control: the tests above see every built-in detector."""
        assert {entry.name for entry in _REGISTRY} >= {
            "lockfile",
            "helm",
            "terraform_state",
            "terraform_plan",
            "mcp_config",
            "cloudformation",
            "kubernetes",
            "dockerfile",
            "terraform_hcl",
        }

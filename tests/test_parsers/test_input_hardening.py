"""Input hardening seen from the entry points: ``detect_and_parse`` and ``threatcode scan``.

Hostile YAML and JSON against 1.0.0's loaders: alias bombs, self-referential aliases,
merge-key growth, mapping keys with one hash, long and base-60 integers, ``%TAG`` prefixes,
lone surrogates and deep nesting. Each case is either handled by 1.0.0 as it was (its
outcome is pinned here) or refused by a guard step 4 of the port added to
``threatcode.parsers._yaml`` or to the JSON load in ``threatcode.parsers``. Also covered:
CloudFormation short-form tags end to end, the CDK-shaped detection, and byte order marks.
The unit tests of the loader guards are in ``test_loading.py``.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.exceptions import ParseError, UnsupportedFormatError
from threatcode.ir.resolved import ValueState
from threatcode.parsers import _REGISTRY, _detect_cloudformation, _preparse, detect_and_parse
from threatcode.parsers._yaml import MAX_FLOW_DEPTH, MAX_INTEGER_LENGTH, MAX_TAG_PREFIX_LENGTH

FIXTURES = Path(__file__).parent.parent / "fixtures"

Cli = tuple[int, str, str]


@pytest.fixture
def run_cli() -> Any:
    """Run the CLI in-process and return (exit code, stdout, stderr)."""

    def run(*args: str) -> Cli:
        result = CliRunner().invoke(cli, list(args))
        assert result.exception is None or isinstance(result.exception, SystemExit), (
            result.exception
        )
        return result.exit_code, result.stdout, result.stderr

    return run


def _write(path: Path, content: str | dict[str, Any]) -> Path:
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")
    return path


def _resources(path: Path) -> list[tuple[str, str, dict[str, Any], list[str]]]:
    parsed = detect_and_parse(path)
    return [(r.resource_type, r.address, r.properties, r.dependencies) for r in parsed.resources]


def _threats(path: Path, tmp_path: Path, run_cli: Any) -> list[dict[str, Any]]:
    """The threats of a scan that had no input error, without where in the file they are.

    The location and the fingerprint, which hashes the file name, differ between twins
    that are written differently.
    """
    out = tmp_path / f"{path.name}.report.json"
    code, _stdout, stderr = run_cli(
        "scan", str(path), "--no-llm", "--fail-on", "none", "--format", "json", "--output", str(out)
    )
    assert code == 0, stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    return [
        {key: value for key, value in threat.items() if not key.startswith(_WHERE)}
        for threat in report["threats"]
    ]


_WHERE = ("location_", "fingerprint")


def _input_error(path: Path, tmp_path: Path, run_cli: Any, *options: str) -> dict[str, Any]:
    """Scan ``path``, expect 1.0.0's exit for an input error, and return the report.

    The report is written in every case; the error is in ``coverage.errors``.
    """
    out = tmp_path / f"{path.name}.report.json"
    code, _stdout, stderr = run_cli(
        "scan", str(path), "--no-llm", "--format", "json", "--output", str(out), *options
    )
    assert code == 2, stderr
    assert "scan incomplete" in stderr and "Traceback" not in stderr
    report: dict[str, Any] = json.loads(out.read_text(encoding="utf-8"))
    return report


def _errors(report: dict[str, Any]) -> list[tuple[str, str]]:
    """(file name, code) of every input error of a report."""
    return [(Path(error["file"]).name, error["code"]) for error in report["coverage"]["errors"]]


# -- CloudFormation short-form tags --------------------------------------------------------

# Every short-form tag of a CloudFormation function, and the rule-specific ones of the
# Rules section; ALL_TAGS_YAML uses each of them
SHORT_FORM_TAGS = (
    "!Ref",
    "!Condition",
    "!And",
    "!Base64",
    "!Cidr",
    "!Equals",
    "!FindInMap",
    "!GetAtt",
    "!GetAZs",
    "!If",
    "!ImportValue",
    "!Join",
    "!Length",
    "!Not",
    "!Or",
    "!Select",
    "!Split",
    "!Sub",
    "!ToJsonString",
    "!Transform",
    "!Contains",
    "!EachMemberEquals",
    "!EachMemberIn",
    "!RefAll",
    "!ValueOf",
    "!ValueOfAll",
)

# One use of every short-form tag, next to the long form it must load as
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
    def test_every_tag_loads_as_its_long_form(self, tmp_path: Path) -> None:
        assert all(f"{tag} " in ALL_TAGS_YAML for tag in SHORT_FORM_TAGS)
        short = _write(tmp_path / "short.yml", ALL_TAGS_YAML)
        long = _write(tmp_path / "long.json", ALL_TAGS_LONG_FORM)

        assert _preparse(short, ALL_TAGS_YAML) == ALL_TAGS_LONG_FORM
        assert _resources(short) == _resources(long)

    def test_every_tag_template_gives_the_same_findings_as_its_json_twin(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        short = _threats(_write(tmp_path / "short.yml", ALL_TAGS_YAML), tmp_path, run_cli)
        long = _threats(_write(tmp_path / "long.json", ALL_TAGS_LONG_FORM), tmp_path, run_cli)
        assert short == long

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

# -- Constants for the inputs below ------------------------------------------------------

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


# -- Hostile YAML and JSON -----------------------------------------------------------------


def _alias_bomb_template(width: int, levels: int) -> str:
    """A template whose bucket properties hold ``width`` aliases of the level before, per level."""
    lines = [
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Resources:",
        "  Bucket:",
        "    Type: AWS::S3::Bucket",
        "    Properties:",
        "      AccessControl: PublicRead",
        "      l0: &l0 [" + ", ".join(["lol"] * width) + "]",
    ]
    for level in range(1, levels + 1):
        aliases = ", ".join([f"*l{level - 1}"] * width)
        lines.append(f"      l{level}: &l{level} [{aliases}]")
    return "\n".join(lines) + "\n"


def _merge_bomb_template(levels: int = 17) -> str:
    """A template whose bucket properties merge the level before twice, ``levels`` deep.

    PyYAML up to 6.0.3 copies 2 + 4 + ... + 2**levels pairs while it loads: 262,142 at 17
    levels, about 8 million at 22, which took 9 seconds and 940 MB before the guard.
    """
    lines = [
        'AWSTemplateFormatVersion: "2010-09-09"',
        "Resources:",
        "  Bucket:",
        "    Type: AWS::S3::Bucket",
        "    Properties:",
        "      m0: &m0 {AccessControl: PublicRead}",
    ]
    for level in range(1, levels + 1):
        lines.append(f"      m{level}: &m{level} {{<<: [*m{level - 1}, *m{level - 1}]}}")
    return "\n".join(lines) + "\n"


class TestHostileInput:
    def test_an_alias_bomb_is_not_expanded(self, tmp_path: Path, run_cli: Any) -> None:
        """1.0.0 shares what an alias points at, so twelve to the fourth costs nothing."""
        bomb = _write(tmp_path / "bomb.yml", _alias_bomb_template(12, 4))
        assert bomb.stat().st_size < 1000

        started = time.process_time()
        threats = _threats(bomb, tmp_path, run_cli)
        cpu_seconds = time.process_time() - started

        assert {t["resource_address"] for t in threats} == {"Bucket"}
        # CPU time, not wall time, so that a busy machine cannot fail the test; the scan
        # itself takes a fraction of this
        assert cpu_seconds < 10.0

    def test_an_alias_bomb_that_a_template_walk_expands_is_an_input_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """Nine to the ninth: 1.0.0's CloudFormation reader stops at its own budget."""
        bomb = _write(tmp_path / "bomb.yml", _alias_bomb_template(9, 9))
        report = _input_error(bomb, tmp_path, run_cli)
        assert _errors(report) == [("bomb.yml", "parse.failed")]
        assert "once YAML aliases are expanded" in report["coverage"]["errors"][0]["message"]
        assert report["threats"] == []

    def test_merge_key_bomb_is_refused_by_detect_and_parse(self, tmp_path: Path) -> None:
        bomb = _write(tmp_path / "merge_bomb.yml", _merge_bomb_template())
        assert bomb.stat().st_size < 1000

        started = time.process_time()
        with pytest.raises(ParseError, match="merge keys copy more than") as excinfo:
            detect_and_parse(bomb)
        cpu_seconds = time.process_time() - started

        assert "merge_bomb.yml" in str(excinfo.value)
        assert cpu_seconds < 1.0

    def test_merge_key_bomb_is_an_input_error_of_the_scan(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        bomb = _write(tmp_path / "merge_bomb.yml", _merge_bomb_template())
        report = _input_error(bomb, tmp_path, run_cli)
        assert _errors(report) == [("merge_bomb.yml", "parse.failed")]
        assert "merge bombs" in report["coverage"]["errors"][0]["message"]
        # Without the limit the bomb loads to one small bucket and the scan reports on it
        assert report["threats"] == []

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

    @pytest.mark.parametrize("output_format", ["json", "markdown", "sarif", "text"])
    def test_a_self_referential_alias_is_scanned(
        self, tmp_path: Path, run_cli: Any, output_format: str
    ) -> None:
        """1.0.0 reads a template that contains itself without following the loop."""
        template = _write(
            tmp_path / "loop.yml",
            'AWSTemplateFormatVersion: "2010-09-09"\n'
            "Resources:\n"
            "  Bucket: &bucket\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
            "      Self: *bucket\n",
        )
        out = tmp_path / f"report.{output_format}"
        code, _stdout, stderr = run_cli(
            "scan",
            str(template),
            "--no-llm",
            "--fail-on",
            "none",
            "-f",
            output_format,
            "-o",
            str(out),
        )
        assert code == 0, stderr
        assert "Bucket" in out.read_text(encoding="utf-8")

    def test_json_nested_deeper_than_the_branch_cap_is_scanned(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """500 levels inside a property: past the 200 of the plain tree, below json.loads."""
        depth = 500
        text = (
            '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Bucket": {"Type": '
            '"AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead", "Tags": '
            + '{"k": ' * depth
            + '"x"'
            + "}" * depth
            + "}}}}"
        )
        threats = _threats(_write(tmp_path / "deep.json", text), tmp_path, run_cli)
        assert {t["resource_address"] for t in threats} == {"Bucket"}

    @pytest.mark.parametrize(
        ("name", "depth", "message"),
        [
            ("deep.json", 100_000, "Invalid JSON in deep.json: nesting is too deep"),
            (
                "deep.yml",
                MAX_FLOW_DEPTH + 1,
                f"Invalid YAML in deep.yml: flow collections nest deeper than {MAX_FLOW_DEPTH}",
            ),
        ],
    )
    def test_nesting_too_deep_to_load_is_an_input_error(
        self, tmp_path: Path, run_cli: Any, name: str, depth: int, message: str
    ) -> None:
        deep = _write(tmp_path / name, "[" * depth + "]" * depth)
        with pytest.raises(UnsupportedFormatError, match=message):
            detect_and_parse(deep)
        report = _input_error(deep, tmp_path, run_cli)
        assert _errors(report) == [(name, "parse.failed")]

    def test_template_with_an_overlong_integer_is_refused(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """A number in base 60 with many parts: PyYAML needs quadratic time to add it up.

        Before the guard, 200 KB of it took 5 seconds and 600 KB most of a minute.
        """
        number = "1" + ":1" * MAX_INTEGER_LENGTH
        stack = _write(tmp_path / "stack.yml", BUCKET_YAML + f"      MaxAge: {number}\n")

        started = time.process_time()
        with pytest.raises(ParseError, match="an integer written with") as excinfo:
            detect_and_parse(stack)
        cpu_seconds = time.process_time() - started

        assert f"{len(number):,} characters" in str(excinfo.value)
        assert "Invalid YAML in stack.yml, line 7" in str(excinfo.value)
        assert cpu_seconds < 1.0

        report = _input_error(stack, tmp_path, run_cli)
        assert _errors(report) == [("stack.yml", "parse.failed")]
        assert report["threats"] == []

        # A directory scan must not pass the template over: its bucket is public
        directory = _input_error(tmp_path, tmp_path / "out", run_cli)
        assert _errors(directory) == [("stack.yml", "parse.failed")]

    def test_template_with_a_long_tag_prefix_is_refused(self, tmp_path: Path, run_cli: Any) -> None:
        """A %TAG prefix is written out again in the tag of every node that uses it.

        With a prefix of 20,000 characters and 1,000 tagged nodes, as here, that is
        20 MB for a file of 29 KB, and it grows with the square of the size of the file:
        188 KB took 940 MB before the guard.
        """
        directive = "%TAG !e! " + "a" * 20_000 + "\n---\n"
        tagged = "Metadata:\n" + "  - !e!x a\n" * 1_000
        stack = _write(tmp_path / "stack.yml", directive + BUCKET_YAML + tagged)

        with pytest.raises(ParseError, match="a %TAG prefix of 20,000") as excinfo:
            detect_and_parse(stack)
        assert f"prefixes of up to {MAX_TAG_PREFIX_LENGTH} characters" in str(excinfo.value)
        assert "Invalid YAML in stack.yml, line 1" in str(excinfo.value)
        # The error does not carry the prefix along
        assert len(str(excinfo.value)) < 1_000

        report = _input_error(stack, tmp_path, run_cli)
        assert _errors(report) == [("stack.yml", "parse.failed")]

        directory = _input_error(tmp_path, tmp_path / "out", run_cli)
        assert _errors(directory) == [("stack.yml", "parse.failed")]

    def test_template_with_an_ordinary_tag_directive_scans(self, tmp_path: Path) -> None:
        text = "%TAG !cfn! !\n---\n" + BUCKET_YAML + "      BucketName: !cfn!Ref Name\n"
        loaded = _preparse(_write(tmp_path / "stack.yml", text), text)
        assert loaded["Resources"]["PublicBucket"]["Properties"] == {
            "AccessControl": "PublicRead",
            "BucketName": {"Ref": "Name"},
        }

    def test_template_with_an_ordinary_base_60_integer_scans(self, tmp_path: Path) -> None:
        """``12:30:00`` is 45000 to YAML; the limit does not touch it."""
        text = BUCKET_YAML + "      MaxAge: 12:30:00\n"
        loaded = _preparse(_write(tmp_path / "stack.yml", text), text)
        assert loaded["Resources"]["PublicBucket"]["Properties"]["MaxAge"] == 45000

    def test_a_base_60_number_too_large_for_a_float_is_an_input_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """PyYAML raises OverflowError for it; 1.0.0 reports that as an input error."""
        number = ":".join(["1", *["59"] * 200]) + ".5"
        stack = _write(tmp_path / "stack.yml", BUCKET_YAML + f"      MaxAge: {number}\n")
        report = _input_error(stack, tmp_path, run_cli)
        assert _errors(report) == [("stack.yml", "parse.failed")]

    def test_mapping_keys_with_one_hash_value_equal_their_json_twin(self, tmp_path: Path) -> None:
        """Integer keys chosen to collide in a dict: loaded as text, like the keys of JSON.

        Before the guard, 2.2 MB of such keys took 24 seconds.
        """
        keys = [multiple * sys.hash_info.modulus for multiple in range(1, 301)]
        assert len({hash(key) for key in keys}) == 1
        limits = "".join(f"    {key}: {{Limit: {index}}}\n" for index, key in enumerate(keys))
        as_yaml = _write(tmp_path / "stack.yml", BUCKET_YAML + "Mappings:\n  Limits:\n" + limits)
        template = json.loads(BUCKET_JSON)
        template["Mappings"] = {
            "Limits": {str(key): {"Limit": index} for index, key in enumerate(keys)}
        }
        as_json = _write(tmp_path / "stack.json", template)

        loaded = _preparse(as_yaml, as_yaml.read_text(encoding="utf-8"))
        assert loaded == _preparse(as_json, as_json.read_text(encoding="utf-8")) == template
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
        loaded = _preparse(as_yaml, as_yaml.read_text(encoding="utf-8"))
        version = loaded["Resources"]["Policy"]["Properties"]["PolicyDocument"]["Version"]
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


# -- Lone surrogates -----------------------------------------------------------------------

# A ``\\ud800`` escape: in JSON text it decodes to a lone surrogate, which Python carries in
# a str and cannot encode. Before the guard, a resource address that held one ended the scan
# in "unexpected UnicodeEncodeError" when the address was hashed, with no report written.
LONE = "\\ud800"

SURROGATE_INPUTS: list[tuple[str, str]] = [
    (
        "template.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"B' + LONE + '": '
        '{"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}}}}',
    ),
    (
        "pod.json",
        '{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p' + LONE + '"}, '
        '"spec": {"containers": [{"name": "c", "image": "nginx"}]}}',
    ),
    (
        "plan.json",
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_s3_bucket.bXX",
                                "mode": "managed",
                                "type": "aws_s3_bucket",
                                "name": "bXX",
                                "values": {"bucket": "x", "acl": "public-read"},
                            }
                        ]
                    }
                },
            }
        ).replace("bXX", "b" + LONE),
    ),
    (
        "main.tf.json",
        '{"resource": {"aws_s3_bucket": {"b' + LONE + '": {"bucket": "x", "acl": "public-read"}}}}',
    ),
    (
        "value.json",
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"B": {"Type": "AWS::S3::Bucket",'
        ' "Properties": {"AccessControl": "PublicRead", "BucketName": "a' + LONE + '"}}}}',
    ),
]


def _scan_formats() -> list[str]:
    import click

    for param in cli.commands["scan"].params:  # type: ignore[attr-defined]
        if param.name == "output_format":
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError("scan has no --format option")


class TestLoneSurrogates:
    @pytest.mark.parametrize(
        ("name", "text"), SURROGATE_INPUTS, ids=[name for name, _t in SURROGATE_INPUTS]
    )
    def test_detect_and_parse_refuses_it(self, tmp_path: Path, name: str, text: str) -> None:
        path = _write(tmp_path / name, text)
        with pytest.raises(ParseError, match="not valid Unicode: a lone surrogate") as excinfo:
            detect_and_parse(path)
        assert f"Invalid JSON in {name}" in str(excinfo.value)
        # The file is valid JSON: an error of its own, not "this is no format we read"
        assert not isinstance(excinfo.value, UnsupportedFormatError)

    @pytest.mark.parametrize(
        ("name", "text"), SURROGATE_INPUTS, ids=[name for name, _t in SURROGATE_INPUTS]
    )
    def test_the_scan_is_an_input_error_with_a_report(
        self, tmp_path: Path, run_cli: Any, name: str, text: str
    ) -> None:
        report = _input_error(_write(tmp_path / name, text), tmp_path, run_cli)
        assert _errors(report) == [(name, "parse.failed")]

    @pytest.mark.parametrize("output_format", _scan_formats())
    def test_a_report_is_written_in_every_format(
        self, tmp_path: Path, run_cli: Any, output_format: str
    ) -> None:
        path = _write(tmp_path / "template.json", SURROGATE_INPUTS[0][1])
        out = tmp_path / "report.out"
        code, _stdout, stderr = run_cli(
            "scan", str(path), "--no-llm", "-f", output_format, "-o", str(out)
        )
        assert code == 2, stderr
        assert "template.json" in stderr and "UnicodeEncodeError" not in stderr
        out.read_bytes().decode("utf-8")

    def test_a_valid_pair_and_an_escaped_backslash_are_not_refused(self, tmp_path: Path) -> None:
        pair = SURROGATE_INPUTS[0][1].replace(LONE, "\\ud835\\udc00")
        (bucket,) = detect_and_parse(_write(tmp_path / "pair.json", pair)).resources
        assert bucket.address == "B\U0001d400"
        # A backslash written as an escape, then the text "ud800": no surrogate
        text = SURROGATE_INPUTS[0][1].replace(LONE, "\\\\ud800")
        (bucket,) = detect_and_parse(_write(tmp_path / "text.json", text)).resources
        assert bucket.address == "B\\ud800"

    @pytest.mark.parametrize("escape", ["\\udc00", "\\udfff", "\\uDFFF"])
    @pytest.mark.parametrize("where", [0, 1], ids=["key", "value"])
    def test_a_lone_low_surrogate_is_refused_too(
        self, tmp_path: Path, where: int, escape: str
    ) -> None:
        """U+DC00 to U+DFFF crash a scan as U+D800 to U+DBFF do."""
        name, text = SURROGATE_INPUTS[where]
        path = _write(tmp_path / name, text.replace(LONE, escape))
        with pytest.raises(ParseError, match="not valid Unicode: a lone surrogate"):
            detect_and_parse(path)

    def test_a_walked_json_file_no_parser_claims_is_passed_over_as_in_1_0_0(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """Nothing of a file that no parser claims reaches the report, so a lone surrogate in
        it is no input error: the scan ends as 1.0.0 ends it (amendment A8a of the port to
        1.0.0)."""
        _write(tmp_path / "template.yml", BUCKET_YAML)
        _write(tmp_path / "data.json", '{"name": "x' + LONE + '"}')
        out = tmp_path / "out" / "report.json"
        out.parent.mkdir()
        code, _stdout, stderr = run_cli(
            "scan", str(tmp_path), "--no-llm", "--no-timestamp", "-o", str(out)
        )
        assert code == 1, stderr
        report = json.loads(out.read_text(encoding="utf-8"))
        assert report["coverage"]["errors"] == []
        assert {t["resource_address"] for t in report["threats"]} == {"PublicBucket"}

    def test_a_walked_json_file_a_parser_claims_is_an_input_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        _write(tmp_path / "template.yml", BUCKET_YAML)
        _write(tmp_path / "data.json", SURROGATE_INPUTS[0][1])
        report = _input_error(tmp_path, tmp_path / "out", run_cli)
        assert _errors(report) == [("data.json", "parse.failed")]
        assert {t["resource_address"] for t in report["threats"]} == {"PublicBucket"}

    def test_a_lone_surrogate_in_a_module_s_tf_json_is_an_input_error(
        self, tmp_path: Path, run_cli: Any
    ) -> None:
        """A ``.tf.json`` of a directory module is read by the HCL parser, not the registry:
        1.0.0 crashed on it with no report (amendment A8b of the port to 1.0.0)."""
        module = tmp_path / "module"
        module.mkdir()
        _write(module / "main.tf.json", SURROGATE_INPUTS[3][1])
        _write(module / "other.tf", 'resource "aws_s3_bucket" "ok" {\n  bucket = "y"\n}\n')
        report = _input_error(module, tmp_path / "out", run_cli)
        assert _errors(report) == [("main.tf.json", "parse.failed")]
        assert {t["resource_address"] for t in report["threats"]} >= {"aws_s3_bucket.ok"}

    @pytest.mark.parametrize("escape", ["\\ud800", "\\ud835\\udc00"], ids=["lone", "pair"])
    def test_yaml_refuses_it_with_and_without_libyaml(
        self, tmp_path: Path, run_cli: Any, escape: str
    ) -> None:
        """libyaml refuses the escape; the pure Python loader is made to refuse it as well."""
        stack = _write(
            tmp_path / "stack.yml",
            BUCKET_YAML.replace("PublicBucket:", f'"B{escape}":'),
        )
        report = _input_error(stack, tmp_path, run_cli)
        assert _errors(report) == [("stack.yml", "parse.failed")]

        out = tmp_path / "pure.json"
        child = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, yaml\n"
                "del yaml.CSafeLoader\n"
                "from threatcode.cli import cli\n"
                "cli.main(args=sys.argv[1:], prog_name='threatcode')\n",
                "scan",
                str(stack),
                "--no-llm",
                "-f",
                "json",
                "-o",
                str(out),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        assert child.returncode == 2, child.stderr
        assert "not valid Unicode" in child.stderr and "Traceback" not in child.stderr
        assert _errors(json.loads(out.read_text(encoding="utf-8"))) == [
            ("stack.yml", "parse.failed")
        ]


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
    data = _preparse(path, content)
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
            {"Resources": {"a": {"type": "AWS::S3::Bucket"}}},
            {"resources": {"a": {"Type": "AWS::S3::Bucket"}}},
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
                data = _preparse(path, content)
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
        with pytest.raises(UnsupportedFormatError, match="Invalid JSON"):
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
        """The mark is dropped before the text is read: every literal is still shown.

        Restored from the branch (amendment A8c of the port to 1.0.0) on the resolution of
        port step 6.
        """
        from threatcode.parsers.terraform_hcl import TerraformHCLParser

        plain = _write(tmp_path / "plain.tf", BUCKET_HCL)
        marked = tmp_path / "marked.tf"
        marked.write_text(BUCKET_HCL, encoding="utf-8-sig")

        parser = TerraformHCLParser(resolve=True)
        with_mark, without = parser.parse_file(marked), parser.parse_file(plain)

        assert [r.resolution for r in with_mark.resources] == [
            r.resolution for r in without.resources
        ]
        (bucket,) = with_mark.resources
        assert bucket.resolution is not None
        assert bucket.resolution.attribute_state("acl") is ValueState.KNOWN

    def test_a_byte_order_mark_inside_a_terraform_file_is_not_dropped(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "main.tf", BUCKET_HCL.replace("bucket =", "\ufeffbucket ="))
        with pytest.raises(ParseError, match="Invalid HCL in main.tf"):
            detect_and_parse(path)

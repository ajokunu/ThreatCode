"""The rule that recognizes a CloudFormation template with no resources.

``cdk synth`` writes such a file for a stack with no resources. The behaviour through
the command line is in ``tests/test_scanner/test_fs_empty_stack.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from threatcode.exceptions import NoResourcesError, ParseError, UnsupportedFormatError
from threatcode.parsers import detect_and_parse, is_cloudformation_without_resources

BOOTSTRAP: dict[str, Any] = {
    "BootstrapVersion": {
        "Type": "AWS::SSM::Parameter::Value<String>",
        "Default": "/cdk-bootstrap/hnb659fds/version",
    }
}
RULES: dict[str, Any] = {"CheckBootstrapVersion": {"Assertions": []}}
OUTPUTS: dict[str, Any] = {"Out": {"Value": "x"}}


@pytest.mark.parametrize(
    "data",
    [
        {"Parameters": BOOTSTRAP, "Rules": RULES, "Outputs": OUTPUTS},
        {"Description": "d", "Parameters": BOOTSTRAP, "Rules": RULES, "Outputs": OUTPUTS},
        {"Parameters": BOOTSTRAP},
        {"AWSTemplateFormatVersion": "2010-09-09"},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {}},
        {"Parameters": BOOTSTRAP, "Resources": {}},
        {"Parameters": {"A": "text", "B": {"Type": "String"}}},
        {"AWSTemplateFormatVersion": "2010-09-09", "Metadata": {}, "Mappings": {}, "Hooks": {}},
        {"AWSTemplateFormatVersion": "2010-09-09", "Transform": "AWS::Serverless-2016-10-31"},
    ],
)
def test_recognized(data: dict[str, Any]) -> None:
    assert is_cloudformation_without_resources(data)


@pytest.mark.parametrize(
    "data",
    [
        # Only Description: nothing shows that it is a template
        {"Description": "d"},
        {"Description": "d", "Metadata": {}, "Mappings": {}, "Conditions": {}, "Hooks": {}},
        {"Description": "d", "Outputs": OUTPUTS, "Rules": RULES},
        {},
        # Parameters without an entry that is a mapping with a Type given as text
        {"Parameters": {}},
        {"Parameters": {"A": "String"}},
        {"Parameters": {"A": {"Default": "x"}}},
        {"Parameters": {"A": {"Type": 5}}},
        {"Parameters": {"A": {"Type": ["String"]}}},
        {"Parameters": ["String"]},
        # A key that is not a template section
        {"Parameters": BOOTSTRAP, "Extra": {}},
        {"AWSTemplateFormatVersion": "2010-09-09", "apiVersion": "v1"},
        {"AWSTemplateFormatVersion": "2010-09-09", "resources": {}},
        {"AWSTemplateFormatVersion": "2010-09-09", 1: "x"},
        # Resources holds something, whether or not it can be read
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"A": "text"}},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"A": {}}},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"A": {"Type": "AWS::S3::Bucket"}}},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": []},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": [{"Type": "AWS::S3::Bucket"}]},
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": "text"},
        {"Parameters": BOOTSTRAP, "Resources": None},
        # Not a mapping
        [{"Parameters": BOOTSTRAP}],
        "AWSTemplateFormatVersion",
        None,
    ],
)
def test_not_recognized(data: Any) -> None:
    assert not is_cloudformation_without_resources(data)


def _write(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_detect_and_parse_raises_no_resources_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "Stack.template.json", {"Parameters": BOOTSTRAP, "Rules": RULES})
    with pytest.raises(NoResourcesError, match="CloudFormation template with no resources") as e:
        detect_and_parse(path)
    # The type that every recognized input without resources raises, not a subclass
    assert type(e.value) is NoResourcesError
    assert not isinstance(e.value, UnsupportedFormatError)


def test_a_description_alone_stays_unsupported(tmp_path: Path) -> None:
    path = _write(tmp_path / "notes.json", {"Description": "just a note"})
    with pytest.raises(UnsupportedFormatError):
        detect_and_parse(path)


def test_the_rule_applies_to_yaml_and_json_names_only(tmp_path: Path) -> None:
    text = json.dumps({"Parameters": BOOTSTRAP})
    for name in ("a.yml", "a.yaml", "a.json"):
        (tmp_path / name).write_text(text, encoding="utf-8")
        with pytest.raises(NoResourcesError):
            detect_and_parse(tmp_path / name)
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    # A .txt file is not loaded as structured data at all
    with pytest.raises(UnsupportedFormatError):
        detect_and_parse(tmp_path / "a.txt")


def test_resources_that_cannot_be_read_are_not_an_empty_template(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "Stack.template.json",
        {"Parameters": BOOTSTRAP, "Resources": [{"Type": "AWS::S3::Bucket"}]},
    )
    with pytest.raises(ParseError) as e:
        detect_and_parse(path)
    assert not isinstance(e.value, NoResourcesError)

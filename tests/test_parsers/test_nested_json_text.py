"""JSON that the input holds as a string goes through the same checks as a file.

A policy document can be given as a string (a CloudFormation ``PolicyDocument``, the
``jsonencode`` result a Terraform plan records), and it is decoded after the file was
loaded and checked. A ``\\ud800`` escape inside it came back as a lone surrogate after
the check, and ``scan --format markdown`` ended in a traceback with no report. Every
such decode now goes through ``threatcode.parsers.loading.load_json_text``, and a
document that fails it is unreadable, exactly like one that is not JSON at all: the
role is not fully evaluated, with the reason, and nothing crashes or is dropped.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from threatcode.cli import cli
from threatcode.exceptions import ParseError
from threatcode.iam.policy import PolicyParseError, parse_policy
from threatcode.ir._build import parse_policy_json
from threatcode.parsers import detect_and_parse
from threatcode.parsers._yaml import load_yaml_documents
from threatcode.parsers.loading import load_json_text
from threatcode.parsers.terraform_addresses import tokenize
from threatcode.pipeline import EXIT_USAGE

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore"

# A statement whose Sid holds a lone surrogate escape, as the review wrote it
SURROGATE_DOCUMENT = (
    '{"Statement":[{"Sid":"S\\ud800x","Effect":"Allow","Action":"*","Resource":"*"}]}'
)
# The same position with text that is not JSON: what the surrogate must equal
NOT_JSON_DOCUMENT = '{"Statement":[{not json'


def _strict_strings(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, dict):
            for key, child in item.items():
                key.encode("utf-8")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


class TestLoadJsonText:
    def test_it_returns_a_plain_tree(self) -> None:
        assert load_json_text('{"a": [1, "\\u00e9", null]}') == {"a": [1, "é", None]}

    @pytest.mark.parametrize("escape", ["\\ud800", "\\udfff", "\\udc00\\ud800", "x\\ud835"])
    def test_a_lone_surrogate_is_refused(self, escape: str) -> None:
        with pytest.raises(ParseError, match="not valid Unicode"):
            load_json_text(f'{{"k": "{escape}"}}')
        with pytest.raises(ParseError, match="not valid Unicode"):
            load_json_text(f'{{"{escape}": 1}}')

    def test_a_valid_pair_is_one_character(self) -> None:
        assert load_json_text('"\\ud835\\udc00"') == "\U0001d400"

    def test_text_that_is_not_json_is_a_parse_error(self) -> None:
        with pytest.raises(ParseError, match="Invalid JSON"):
            load_json_text("{not json")

    def test_nesting_is_capped_as_for_a_file(self) -> None:
        with pytest.raises(ParseError, match="nested more than"):
            load_json_text("[" * 300 + "]" * 300)

    def test_an_exception_of_the_hook_propagates_unchanged(self) -> None:
        class RefusedError(Exception):
            pass

        def hook(pairs: list[tuple[str, Any]]) -> Any:
            raise RefusedError("hook")

        with pytest.raises(RefusedError):
            load_json_text('{"a": 1}', object_pairs_hook=hook)


class TestEveryDecodeSite:
    """Each place that decodes JSON text from the input refuses a lone surrogate."""

    def test_the_policy_parser_reads_it_as_an_unreadable_policy(self) -> None:
        with pytest.raises(PolicyParseError, match="not valid Unicode"):
            parse_policy(SURROGATE_DOCUMENT)

    def test_the_policy_parser_still_refuses_a_repeated_element(self) -> None:
        with pytest.raises(PolicyParseError, match="appears more than once"):
            parse_policy('{"Statement": [], "Statement": []}')

    def test_the_policy_parser_reads_a_valid_document(self) -> None:
        policy = parse_policy(SURROGATE_DOCUMENT.replace("\\ud800", "\\ud835\\udc00"))
        assert len(policy.statements) == 1

    def test_the_graph_reads_it_as_no_document(self) -> None:
        assert parse_policy_json(SURROGATE_DOCUMENT) is None
        assert parse_policy_json(NOT_JSON_DOCUMENT) is None
        assert parse_policy_json(SURROGATE_DOCUMENT.replace("\\ud800", "")) is not None

    def test_a_plan_address_key_with_a_surrogate_escape_cannot_be_read(self) -> None:
        assert tokenize('aws_iam_role.r["k\\ud800"]') is None
        assert tokenize('aws_iam_role.r["k\\u00e9"]') is not None


# -- End to end ------------------------------------------------------------------------------


def _scan_formats() -> list[str]:
    import click

    for param in cli.commands["scan"].params:  # type: ignore[attr-defined]
        if param.name == "output_format":
            assert isinstance(param.type, click.Choice)
            return [str(choice) for choice in param.type.choices]
    raise AssertionError("scan has no --format option")


def _set_strings(data: Any, key: str, text: Callable[[str], str]) -> int:
    """Replace every JSON-text value of ``key`` in ``data``; return how many."""
    count = 0
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for name, child in item.items():
                if name == key and isinstance(child, str) and child.lstrip().startswith("{"):
                    item[name] = text(child)
                    count += 1
                else:
                    stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
    return count


def _with_surrogate(document: str) -> str:
    """The document with a lone surrogate escape after the first statement's action."""
    data = json.loads(document)
    statement = data["Statement"][0]
    action = statement["Action"]
    statement["Action"] = (action[0] if isinstance(action, list) else action) + "\ud800"
    return json.dumps(data)


# Where JSON text sits in each kind of input: fixture, file, key, and the roles that
# hold such a document and that the access analysis reads, each of which is listed as
# not evaluated in full. The input holds every one of these documents, so each entry
# is of the class that leaves the scan incomplete.
NESTED_POSITIONS = [
    ("permissions_boundary", "template.json", "PolicyDocument", ["AgentRoleF4A42D6B"]),
    (
        "passrole_privesc",
        "template.json",
        "AssumeRolePolicyDocument",
        ["LedgerPipelineRole356E1380"],
    ),
    (
        "lambda_target_modify",
        "template.json",
        "AssumeRolePolicyDocument",
        ["OrderLookupServiceRoleC8B7C448"],
    ),
    ("shared_wildcard_role", "plan.json", "policy", ["aws_iam_role.agent"]),
    (
        "shared_wildcard_role",
        "plan.json",
        "assume_role_policy",
        ["aws_iam_role.agent", "aws_iam_role.reports_interpreter"],
    ),
]


def _input(tmp_path: Path, fixture: str, name: str, key: str, how: str) -> Path:
    data = json.loads((FIXTURES / fixture / name).read_text(encoding="utf-8"))
    if key in ("PolicyDocument", "AssumeRolePolicyDocument"):
        # The template holds these as objects; give them as JSON text first
        for resource in data["Resources"].values():
            document = resource.get("Properties", {}).get(key)
            if (
                isinstance(document, dict)
                and '"Fn::' not in json.dumps(document)
                and ('"Ref"' not in json.dumps(document))
            ):
                resource["Properties"][key] = json.dumps(document)
    replace = _with_surrogate if how == "surrogate" else (lambda _text: NOT_JSON_DOCUMENT)
    assert _set_strings(data, key, replace) > 0, (fixture, key)
    path = tmp_path / f"{how}-{name}"
    path.write_text(json.dumps(data), encoding="ascii")
    return path


def _scan(path: Path, output_format: str, out: Path, *options: str) -> Any:
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-llm", "-f", output_format, "-o", str(out), *options]
    )
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    assert "Traceback" not in result.output
    return result


@pytest.mark.parametrize(("fixture", "name", "key", "listed"), NESTED_POSITIONS)
def test_a_surrogate_in_nested_json_is_an_unreadable_document(
    tmp_path: Path, fixture: str, name: str, key: str, listed: list[str]
) -> None:
    outcomes: dict[str, tuple[int, list[tuple[str, str]], int]] = {}
    for how in ("surrogate", "not_json"):
        path = _input(tmp_path, fixture, name, key, how)
        out = tmp_path / f"{how}.json"
        result = _scan(path, "json", out)
        report = json.loads(out.read_text(encoding="utf-8"))
        _strict_strings(report)
        outcomes[how] = (
            result.exit_code,
            sorted(
                (entry["address"], entry["reason"]) for entry in report.get("not_evaluable", [])
            ),
            len(report["threats"]),
        )
    assert outcomes["surrogate"] == outcomes["not_json"]
    # The document is not dropped in silence: the role it belongs to is listed, and the
    # scan is incomplete
    code, entries, _ = outcomes["surrogate"]
    assert entries == [(role, "policy_unreadable") for role in listed]
    assert code == EXIT_INCOMPLETE


# The role of runtime_exec that the unreadable policy belongs to, the policy, and how
# the scan names them. The input holds the document and it cannot be read: the role is
# not evaluated in full, under a reason of the class that leaves the scan incomplete.
ROLE = "OpsAgentRole123AD4A9"
POLICY = "OpsAgentRoleDefaultPolicy5478E692"
REASON = "policy_unreadable"
# What the scan exits with: incomplete, an input error (2), whatever --fail-on says, though
# runtime_exec has findings (pipeline.compute_exit_code)
EXIT_INCOMPLETE = EXIT_USAGE
# The input error that names the role, on stderr (pipeline._agent_coverage)
NOT_EVALUATED = f"role {ROLE} was not evaluated ({REASON})"
# The ATT&CK layer lists an entry of what was not evaluated as its address, kind and
# reason (``threatcode.formatters.coverage``), without the detail that names the policy
NAMES_NO_POLICY = frozenset({"matrix"})


def _reproduction(tmp_path: Path, file: str) -> Path:
    """The review's input: the runtime_exec policy given as text with a Sid escape."""
    data = json.loads((FIXTURES / "runtime_exec" / "template.json").read_text(encoding="utf-8"))
    policies = [
        address
        for address, resource in data["Resources"].items()
        if resource["Type"] == "AWS::IAM::Policy"
    ]
    assert policies == [POLICY]
    data["Resources"][POLICY]["Properties"]["PolicyDocument"] = SURROGATE_DOCUMENT
    assert data["Resources"][POLICY]["Properties"]["Roles"] == [{"Ref": ROLE}]
    path = tmp_path / file
    text = json.dumps(data) if file.endswith(".json") else yaml.safe_dump(data)
    path.write_text(text, encoding="ascii")
    return path


def _assert_the_role_and_the_policy_are_named(text: str, output_format: str) -> None:
    assert ROLE in text
    if output_format in NAMES_NO_POLICY:
        assert f"{ROLE} (role, {REASON.replace('_', ' ')})" in text
    else:
        assert f"{POLICY}#PolicyDocument is in the input and cannot be read" in text
    if output_format == "json":
        report = json.loads(text)
        assert [
            (entry["address"], entry["kind"], entry["reason"], entry["reason_class"])
            for entry in report["not_evaluable"]
        ] == [(ROLE, "role", REASON, "input_not_analyzed")]
        assert POLICY in report["not_evaluable"][0]["detail"]


@pytest.mark.parametrize("output_format", _scan_formats())
def test_the_reported_reproduction_writes_a_report_in_every_format(
    tmp_path: Path, output_format: str
) -> None:
    path = _reproduction(tmp_path, "template.json")
    out = tmp_path / "report.out"

    result = _scan(path, output_format, out)

    assert result.exit_code == EXIT_INCOMPLETE, result.output
    text = out.read_bytes().decode("utf-8")
    assert "ud800" not in text and "\ufffd" not in text
    assert "1 role not evaluable" in result.stderr
    assert NOT_EVALUATED in result.stderr
    if output_format in ("json", "sarif", "bitbucket", "matrix"):
        _strict_strings(json.loads(text))
    _assert_the_role_and_the_policy_are_named(text, output_format)

    ungated = tmp_path / "ungated.out"
    result = _scan(path, output_format, ungated, "--fail-on", "none")

    assert result.exit_code == EXIT_INCOMPLETE, result.output
    _assert_the_role_and_the_policy_are_named(ungated.read_bytes().decode("utf-8"), output_format)


def test_the_same_policy_text_in_yaml_is_unreadable_too(tmp_path: Path) -> None:
    path = _reproduction(tmp_path, "template.yml")
    out = tmp_path / "report.md"

    result = _scan(path, "markdown", out)

    assert result.exit_code == EXIT_INCOMPLETE, result.output
    assert "1 role not evaluable" in result.stderr
    assert NOT_EVALUATED in result.stderr
    _assert_the_role_and_the_policy_are_named(out.read_text(encoding="utf-8"), "markdown")
    assert _scan(path, "markdown", out, "--fail-on", "none").exit_code == EXIT_INCOMPLETE


# -- Surrogate pairs in YAML ---------------------------------------------------------------


class TestPairsInBothLoaders:
    """JSON joins a surrogate pair written as two escapes; YAML refuses every surrogate escape.

    libyaml refuses the escape of a surrogate, a pair too, and the pure Python loader is
    made to do the same (test_loading.py), so a lone surrogate reaches no parser either way.
    """

    TEXT = (
        '{"Resources": {"R\\ud835\\udc00": {"Type": "AWS::S3::Bucket", "Name": "\\ud83d\\ude00"}}}'
    )

    def test_a_valid_pair_is_joined_by_json_and_refused_by_yaml(self) -> None:
        assert load_json_text(self.TEXT) == {
            "Resources": {"R\U0001d400": {"Type": "AWS::S3::Bucket", "Name": "\U0001f600"}}
        }
        with pytest.raises(ParseError, match="Unicode"):
            load_yaml_documents(self.TEXT)

    @pytest.mark.parametrize("escape", ["\\ud800", "\\udc00", "\\udc00\\ud835", "\\ud835x"])
    def test_a_lone_surrogate_is_refused_by_both(self, escape: str) -> None:
        text = self.TEXT.replace("\\ud83d\\ude00", escape)
        with pytest.raises(ParseError, match="not valid Unicode"):
            load_json_text(text)
        with pytest.raises(ParseError, match="Unicode"):
            load_yaml_documents(text)

    def test_a_template_written_as_json_with_a_pair_is_read_as_json_only(
        self, tmp_path: Path
    ) -> None:
        text = (
            '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Logs": '
            '{"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "b\\ud835\\udc00"}}}}'
        )
        as_json = tmp_path / "stack.json"
        as_json.write_text(text, encoding="ascii")
        (bucket,) = detect_and_parse(as_json).resources
        assert bucket.address == "Logs"
        assert "b\U0001d400" in json.dumps(bucket.properties, ensure_ascii=False)
        as_yaml = tmp_path / "stack.yaml"
        as_yaml.write_text(text, encoding="ascii")
        with pytest.raises(ParseError, match="stack.yaml"):
            detect_and_parse(as_yaml)


# -- Escapes that other parsers decode ---------------------------------------------------

_TF_WITH_SURROGATES = """
resource "aws_s3_bucket" "b" {
  bucket = "name\\ud800x"
  tags = {
    "k\\ud800" = "v\\udc00"
  }
}

resource "aws_iam_role" "r" {
  name               = "role\\U0000d800"
  assume_role_policy = "{\\"Statement\\":[{\\"Action\\":\\"sts:AssumeRole\\\\ud800\\"}]}"
}
"""


@pytest.mark.parametrize("output_format", _scan_formats())
def test_a_terraform_file_with_surrogate_escapes(tmp_path: Path, output_format: str) -> None:
    path = tmp_path / "main.tf"
    path.write_text(_TF_WITH_SURROGATES, encoding="ascii")
    out = tmp_path / "report.out"

    result = _scan(path, output_format, out, "--fail-on", "none")

    # No input error: 1.0.0's HCL evaluator keeps the escapes as text. The role runs no
    # agent, so the access analysis reads none of its policies and nothing is listed as
    # not evaluated
    assert result.exit_code == 0, result.output
    assert "not evaluable" not in result.stderr
    text = out.read_bytes().decode("utf-8")
    assert "\ufffd" not in text
    if output_format in ("json", "sarif", "bitbucket", "matrix"):
        _strict_strings(json.loads(text))


@pytest.mark.parametrize("output_format", _scan_formats())
def test_a_plan_address_with_a_surrogate_escape(tmp_path: Path, output_format: str) -> None:
    text = (FIXTURES / "runtime_exec" / "plan.json").read_text(encoding="utf-8")
    keyed = text.replace('"aws_iam_role.ops"', '"aws_iam_role.ops[\\"k\\\\ud800\\"]"')
    assert keyed != text
    path = tmp_path / "plan.json"
    path.write_text(keyed, encoding="ascii")
    out = tmp_path / "report.out"

    result = _scan(path, output_format, out, "--fail-on", "none")

    # The escape is a backslash and text in the address, not a surrogate: no input error
    assert result.exit_code == 0, result.output
    written = out.read_bytes().decode("utf-8")
    if output_format in ("json", "sarif", "bitbucket", "matrix"):
        _strict_strings(json.loads(written))

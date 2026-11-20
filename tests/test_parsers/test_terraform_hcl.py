"""Tests for threatcode.parsers.terraform_hcl."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatcode.exceptions import ParseError
from threatcode.ir.values import Scalar, Unknown, UnknownReason, ValueState, text_scalar
from threatcode.parsers import detect_and_parse
from threatcode.parsers.base import ParsedResource
from threatcode.parsers.terraform_hcl import TerraformHCLParser

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures" / "terraform"


class TestTerraformHCLParser:
    def test_parse_simple_tf_file(self) -> None:
        parser = TerraformHCLParser()
        result = parser.parse_file(FIXTURES_DIR / "simple.tf")
        assert len(result.resources) == 2
        assert result.format_type == "terraform_hcl"

    def test_resource_types_extracted(self) -> None:
        parser = TerraformHCLParser()
        result = parser.parse_file(FIXTURES_DIR / "simple.tf")
        types = {r.resource_type for r in result.resources}
        assert "aws_s3_bucket" in types
        assert "aws_instance" in types

    def test_address_format(self) -> None:
        parser = TerraformHCLParser()
        result = parser.parse_file(FIXTURES_DIR / "simple.tf")
        addresses = {r.address for r in result.resources}
        assert "aws_s3_bucket.test" in addresses
        assert "aws_instance.web" in addresses

    def test_provider_inferred(self) -> None:
        parser = TerraformHCLParser()
        result = parser.parse_file(FIXTURES_DIR / "simple.tf")
        for r in result.resources:
            assert r.provider == "hashicorp/aws"

    def test_parse_invalid_dict(self) -> None:
        parser = TerraformHCLParser()
        with pytest.raises(ParseError):
            parser.parse("not a dict")

    def test_parse_nonexistent_file(self) -> None:
        parser = TerraformHCLParser()
        with pytest.raises((ParseError, FileNotFoundError)):
            parser.parse_file(Path("/nonexistent/file.tf"))


POLICIES_SOURCE = (
    Path(__file__).parent.parent / "fixtures" / "terraform_refs" / "policies" / "main.tf"
)


@pytest.fixture(scope="module")
def resources() -> dict[str, ParsedResource]:
    """The resources of the .tf source of the policies plan fixture, read as raw HCL."""
    return {r.address: r for r in detect_and_parse(POLICIES_SOURCE).resources}


class TestExpressionsAreNotEvaluated:
    """Raw HCL: an expression is unknown, with the reason to scan the plan JSON."""

    @pytest.mark.parametrize(
        ("address", "attribute"),
        [
            # jsonencode over a resource attribute, and jsonencode over constants: both are
            # function calls, which are not evaluated
            ("aws_iam_role_policy.encoded", "policy"),
            ("aws_iam_role_policy.constant", "policy"),
            # a reference to an aws_iam_policy_document
            ("aws_iam_role_policy.read", "policy"),
            ("aws_iam_role.app", "assume_role_policy"),
            # a plain reference to another resource
            ("aws_iam_role_policy.read", "role"),
        ],
    )
    def test_a_policy_or_reference_is_not_evaluable(
        self, resources: dict[str, ParsedResource], address: str, attribute: str
    ) -> None:
        resource = resources[address]
        assert resource.attribute_state(attribute) is ValueState.UNKNOWN
        value = resource.attribute(attribute)
        assert value == Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED),))
        assert "scan the plan JSON" in UnknownReason.HCL_NOT_EVALUATED.explanation

    def test_plain_values_are_known(self, resources: dict[str, ParsedResource]) -> None:
        role = resources["aws_iam_role.app"]
        assert role.attribute("name") == text_scalar("app")
        assert role.attribute_state("permissions_boundary") is ValueState.ABSENT
        key = resources["aws_kms_key.data"]
        assert key.attribute("enable_key_rotation") == text_scalar("true")

    def test_no_reference_is_followed(self, resources: dict[str, ParsedResource]) -> None:
        assert all(r.references == {} and r.dependencies == [] for r in resources.values())

    def test_a_policy_written_as_plain_text_is_known(self, tmp_path: Path) -> None:
        dollar, percent = "$", "%"
        source = "\n".join(
            [
                'resource "aws_iam_policy" "literal" {',
                '  name   = "literal"',
                "  policy = <<POLICY",
                '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject",',
                # Doubling the first character escapes an interpolation or a directive
                f'"Resource":"arn:aws:s3:::home/{dollar}{dollar}{{aws:username}}/{percent}{percent}{{x}}"}}]}}',
                "POLICY",
                "}",
                "",
            ]
        )
        path = tmp_path / "literal.tf"
        path.write_text(source, encoding="utf-8")
        (resource,) = detect_and_parse(path).resources
        assert resource.attribute_state("policy") is ValueState.KNOWN
        policy = resource.attribute("policy")
        assert isinstance(policy, Scalar) and policy.text is not None
        statement = json.loads(policy.text)["Statement"][0]
        assert statement["Resource"] == "arn:aws:s3:::home/" + dollar + "{aws:username}/%{x}"

    def test_values_inside_blocks_and_lists(self) -> None:
        dollar = "$"
        properties = {
            "tags": {"Name": "plain", "Owner": dollar + "{var.owner}"},
            "ingress": [{"cidr_blocks": ["10.0.0.0/8", dollar + "{aws_vpc.main.cidr_block}"]}],
            "directive": "%{ if var.enabled }on%{ endif }",
            "count": 2,
            "unset": None,
        }
        parsed = TerraformHCLParser().parse({"resource": [{"aws_x": {"y": properties}}]})
        (resource,) = parsed.resources
        not_evaluated = Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED),))
        assert resource.attribute("tags.Name") == text_scalar("plain")
        assert resource.attribute("tags.Owner") == not_evaluated
        assert resource.attribute("ingress.0.cidr_blocks.0") == text_scalar("10.0.0.0/8")
        assert resource.attribute("ingress.0.cidr_blocks.1") == not_evaluated
        assert resource.attribute("directive") == not_evaluated
        assert resource.attribute("count") == text_scalar("2")
        assert resource.attribute_state("unset") is ValueState.ABSENT
        # The raw properties are what python-hcl2 gave
        assert resource.properties is properties

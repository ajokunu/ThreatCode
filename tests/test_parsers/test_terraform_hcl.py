"""Tests for threatcode.parsers.terraform_hcl."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatcode.exceptions import ParseError
from threatcode.ir.graph import InfraGraph
from threatcode.ir.policy_documents import OpaqueDocument, RenderedDocument
from threatcode.ir.values import (
    ListValue,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    ValueState,
    text_scalar,
)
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


DYNAMIC_SOURCE = """
resource "aws_security_group" "web" {
  name = "web"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]

      dynamic "nested" {
        for_each = [1]
        content {
          x = 1
        }
      }
    }
  }

  dynamic "egress" {
    for_each = var.ports
    iterator = port
    content {
      from_port = port.value
    }
  }

  timeouts {
    create = "5m"
    dynamic "inner" {
      for_each = [1]
      content {
        y = 2
      }
    }
  }
}

resource "aws_security_group" "plain" {
  name = "plain"

  ingress {
    from_port = 443
  }
}
"""


def _generated(name: str) -> Scalar:
    """What stands for the blocks a dynamic block of that name generates."""
    detail = f'the blocks a dynamic "{name}" block generates'
    return Scalar((Unknown(UnknownReason.HCL_NOT_EVALUATED, detail),))


@pytest.fixture(scope="module")
def groups(tmp_path_factory: pytest.TempPathFactory) -> dict[str, ParsedResource]:
    """The security groups of DYNAMIC_SOURCE, read from a real .tf file."""
    source = tmp_path_factory.mktemp("dynamic") / "main.tf"
    source.write_text(DYNAMIC_SOURCE, encoding="utf-8")
    parsed = TerraformHCLParser().parse_file(source)
    return {resource.name: resource for resource in parsed.resources}


class TestDynamicBlocks:
    def test_blocks_that_only_a_dynamic_block_makes_are_unknown_not_absent(
        self, groups: dict[str, ParsedResource]
    ) -> None:
        web = groups["web"]
        # python-hcl2 lists the dynamic blocks under "dynamic", not under their name
        assert "egress" not in web.properties
        assert web.attribute_state("egress") is ValueState.UNKNOWN
        assert web.attribute("egress") == ListValue((), _generated("egress"))
        assert web.attribute("egress.0.from_port") == _generated("egress")

    def test_blocks_written_out_stay_known_and_the_generated_ones_follow_them(
        self, groups: dict[str, ParsedResource]
    ) -> None:
        web = groups["web"]
        assert web.attribute_state("ingress") is ValueState.UNKNOWN
        assert web.attribute("ingress.0.from_port") == text_scalar("22")
        assert web.attribute_state("ingress.0.cidr_blocks") is ValueState.KNOWN
        assert web.attribute("ingress.1.cidr_blocks") == _generated("ingress")
        assert web.attribute_state("ingress.7") is ValueState.UNKNOWN

    def test_a_dynamic_block_inside_a_block_opens_only_that_block(
        self, groups: dict[str, ParsedResource]
    ) -> None:
        web = groups["web"]
        assert web.attribute("timeouts.0.create") == text_scalar("5m")
        assert web.attribute("timeouts.0.inner") == ListValue((), _generated("inner"))
        assert web.attribute_state("timeouts.0.update") is ValueState.ABSENT

    def test_dynamic_is_not_an_attribute_of_the_resource(
        self, groups: dict[str, ParsedResource]
    ) -> None:
        web = groups["web"]
        assert "dynamic" in web.properties
        assert web.resolved is not None
        assert "dynamic" not in web.resolved.keys()
        assert web.attribute_state("dynamic") is ValueState.ABSENT

    def test_a_resource_without_dynamic_blocks_is_as_it_was(
        self, groups: dict[str, ParsedResource]
    ) -> None:
        plain = groups["plain"]
        assert plain.attribute("ingress") == ListValue(
            (MapValue((("from_port", text_scalar("443")),)),)
        )
        assert plain.attribute_state("ingress.1") is ValueState.ABSENT
        assert plain.attribute_state("egress") is ValueState.ABSENT

    @pytest.mark.parametrize(
        "dynamic",
        ["text", 7, [], [7], ["ingress"], [{7: {}}], {"ingress": {}}],
        ids=["text", "number", "empty", "numbers", "names", "odd_key", "mapping"],
    )
    def test_a_dynamic_key_of_another_shape_is_an_ordinary_attribute(self, dynamic: object) -> None:
        parsed = TerraformHCLParser().parse(
            {"resource": [{"aws_x": {"y": {"dynamic": dynamic, "name": "y"}}}]}
        )
        (resource,) = parsed.resources
        assert resource.attribute_state("name") is ValueState.KNOWN
        assert resource.attribute_state("ingress") is ValueState.ABSENT
        assert resource.attribute_state("dynamic") is ValueState.KNOWN

    def test_a_name_that_is_not_a_list_of_blocks_is_unknown_with_its_dynamic_block(self) -> None:
        parsed = TerraformHCLParser().parse(
            {
                "resource": [
                    {
                        "aws_x": {
                            "y": {
                                "ingress": "written as an attribute",
                                "dynamic": [{"ingress": {"for_each": [1], "content": [{}]}}],
                            }
                        }
                    }
                ]
            }
        )
        (resource,) = parsed.resources
        assert resource.attribute("ingress") == _generated("ingress")


class TestBodiesThatAreNotAMapping:
    @pytest.mark.parametrize("body", ["text", 7, ["name"], [{"name": "y"}], None, True])
    def test_the_resource_is_unknown_as_a_whole_and_the_graph_is_built(
        self, body: object, caplog: pytest.LogCaptureFixture
    ) -> None:
        # python-hcl2 does not produce such a body. It cannot be read, which does not
        # show that the resource sets nothing.
        with caplog.at_level("WARNING"):
            parsed = TerraformHCLParser().parse(
                {"resource": [{"aws_security_group": {"bad": body, "good": {"name": "web"}}}]},
                source_path="main.tf",
            )
        assert [record.getMessage() for record in caplog.records] == [
            "main.tf: the bodies of 1 resource(s) are not a mapping (the first is "
            "aws_security_group.bad); they are reported as unknown and no rule is evaluated "
            "on them"
        ]
        bad, good = parsed.resources
        assert bad.address == "aws_security_group.bad"
        assert bad.properties == {}
        assert bad.unresolved == Unknown(
            UnknownReason.MALFORMED_INPUT, "the body of the resource is not a mapping"
        )
        for path in ("name", "ingress", "ingress.0.cidr_blocks"):
            assert bad.attribute_state(path) is ValueState.UNKNOWN, path
        assert not bad.truncated
        assert parsed.metadata["resolution_gaps"] == [
            "the bodies of 1 of 2 resources are not a mapping (the first is "
            "aws_security_group.bad): they cannot be read, so these resources are reported "
            "as unknown, not as resources that set nothing"
        ]
        assert good.attribute_state("name") is ValueState.KNOWN
        assert good.attribute_state("ingress") is ValueState.ABSENT

        node = InfraGraph.from_parsed(parsed).get_node("aws_security_group.bad")
        assert node is not None
        assert node.unresolved is not None
        assert node.attribute_state("ingress") is ValueState.UNKNOWN

    def test_an_empty_body_sets_nothing(self) -> None:
        parsed = TerraformHCLParser().parse({"resource": [{"aws_security_group": {"a": {}}}]})
        (resource,) = parsed.resources
        assert resource.unresolved is None
        assert resource.attribute_state("ingress") is ValueState.ABSENT
        assert "resolution_gaps" not in parsed.metadata


class TestHclBudget:
    DATA = {
        "resource": [
            {
                "aws_iam_role_policy": {
                    f"p{index}": {
                        "name": f"p{index}",
                        "policy": '{"Statement": [{"Effect": "Allow", "Action": "*"}]}',
                        "tags": {"a": "b", "c": "d"},
                    }
                    for index in range(10)
                }
            }
        ]
    }

    def test_within_the_budget_nothing_is_marked(self) -> None:
        parsed = TerraformHCLParser().parse(self.DATA)
        assert not any(resource.truncated for resource in parsed.resources)
        assert "resolution_truncated" not in parsed.metadata
        last = parsed.resources[-1]
        assert isinstance(last.policy_document("policy"), RenderedDocument)

    @pytest.mark.parametrize("limit", [0, 1, 2, 5, 9, 20, 40])
    def test_past_the_budget_every_written_attribute_is_unknown_not_absent(
        self, limit: int
    ) -> None:
        parsed = TerraformHCLParser(budget_limit=limit).parse(self.DATA)
        assert parsed.metadata["resolution_truncated"] is True
        for resource in parsed.resources:
            for path in ("name", "policy", "tags", "tags.a", "tags.c"):
                assert resource.attribute_state(path) is not ValueState.ABSENT, (limit, path)
        last = parsed.resources[-1]
        assert last.truncated
        assert last.unresolved == Unknown(UnknownReason.BUDGET)
        opaque = last.policy_document("policy")
        assert isinstance(opaque, OpaqueDocument)
        assert opaque.reason is UnknownReason.BUDGET
        graph = InfraGraph.from_parsed(parsed)
        assert graph.metadata["resolution_truncated"] is True
        assert graph.truncated_nodes()[-1].id == last.address

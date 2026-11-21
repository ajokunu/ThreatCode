"""Tests for Terraform plan JSON parser."""

from __future__ import annotations

import pytest

from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.terraform_plan import MAX_MODULE_DEPTH, TerraformPlanParser


class TestTerraformPlanParser:
    def test_parse_simple_plan(self, simple_s3_plan_data: dict) -> None:
        parser = TerraformPlanParser()
        result = parser.parse(simple_s3_plan_data, source_path="test.json")

        assert isinstance(result, ParsedOutput)
        assert result.format_type == "terraform_plan"
        assert len(result.resources) == 7

    def test_resource_types_extracted(self, simple_s3_parsed: ParsedOutput) -> None:
        types = {r.resource_type for r in simple_s3_parsed.resources}
        assert "aws_s3_bucket" in types
        assert "aws_iam_role" in types
        assert "aws_iam_policy" in types
        assert "aws_instance" in types
        assert "aws_db_instance" in types

    def test_resource_addresses(self, simple_s3_parsed: ParsedOutput) -> None:
        addresses = {r.address for r in simple_s3_parsed.resources}
        assert "aws_s3_bucket.data" in addresses
        assert "aws_s3_bucket.public_assets" in addresses
        assert "aws_s3_bucket.logs" in addresses

    def test_properties_resolved(self, simple_s3_parsed: ParsedOutput) -> None:
        data_bucket = next(
            r for r in simple_s3_parsed.resources if r.address == "aws_s3_bucket.data"
        )
        assert data_bucket.properties["bucket"] == "my-company-data-bucket"
        assert data_bucket.properties["acl"] == "private"

    def test_dependencies_extracted(self, simple_s3_parsed: ParsedOutput) -> None:
        web = next(r for r in simple_s3_parsed.resources if r.address == "aws_instance.web")
        assert "aws_s3_bucket.data" in web.dependencies

    def test_metadata_includes_versions(self, simple_s3_parsed: ParsedOutput) -> None:
        assert simple_s3_parsed.metadata["format_version"] == "1.2"
        assert simple_s3_parsed.metadata["terraform_version"] == "1.7.0"

    def test_provider_name(self, simple_s3_parsed: ParsedOutput) -> None:
        bucket = next(r for r in simple_s3_parsed.resources if r.address == "aws_s3_bucket.data")
        assert "aws" in bucket.provider

    def test_parse_invalid_data_raises(self) -> None:
        parser = TerraformPlanParser()
        with pytest.raises(Exception):
            parser.parse("not a dict")

    def test_parse_empty_plan(self) -> None:
        parser = TerraformPlanParser()
        result = parser.parse({"planned_values": {"root_module": {}}})
        assert len(result.resources) == 0


class TestModulesNestedTooDeeply:
    @staticmethod
    def _nested(depth: int) -> dict:
        """A plan with one bucket in each of ``depth`` modules, each inside the one before."""
        root: dict = {"resources": []}
        module, address = root, ""
        for level in range(depth):
            address = f"{address}.module.m{level}".lstrip(".")
            child = {
                "address": address,
                "resources": [
                    {
                        "address": f"{address}.aws_s3_bucket.b",
                        "type": "aws_s3_bucket",
                        "name": "b",
                        "values": {"bucket": f"b{level}"},
                    }
                ],
            }
            module["child_modules"] = [child]
            module = child
        return {"planned_values": {"root_module": root}}

    def test_modules_within_the_limit_are_all_read(self) -> None:
        parsed = TerraformPlanParser().parse(self._nested(MAX_MODULE_DEPTH))
        assert len(parsed.resources) == MAX_MODULE_DEPTH
        assert not any("levels deep" in gap for gap in parsed.metadata["resolution_gaps"])

    def test_a_module_past_the_limit_is_named_as_a_gap(self) -> None:
        parsed = TerraformPlanParser().parse(self._nested(MAX_MODULE_DEPTH + 3))
        # The resources that were not read are not in the result, and the result says so
        assert len(parsed.resources) == MAX_MODULE_DEPTH
        skipped = ".".join(f"module.m{level}" for level in range(MAX_MODULE_DEPTH + 1))
        assert parsed.metadata["resolution_gaps"][-1] == (
            f"modules nested more than {MAX_MODULE_DEPTH} levels deep were not read (the "
            f"first is {skipped}): the resources in them were not analyzed"
        )


class TestDependencyOrder:
    def test_dependencies_keep_first_seen_order(self) -> None:
        """Deduplicated dependencies must not depend on hash order, or edges reorder per run."""
        data = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": a, "type": a.split(".")[0], "name": a.split(".")[1]}
                        for a in (
                            "aws_instance.web",
                            "aws_subnet.a",
                            "aws_security_group.sg",
                            "aws_vpc.main",
                        )
                    ]
                }
            },
            "configuration": {
                "root_module": {
                    "resources": [
                        {
                            "type": "aws_instance",
                            "name": "web",
                            "depends_on": ["aws_vpc.main"],
                            "expressions": {
                                "subnet_id": {"references": ["aws_subnet.a"]},
                                "vpc_security_group_ids": {"references": ["aws_security_group.sg"]},
                                "tags": {"references": ["aws_vpc.main", "var.env"]},
                            },
                        }
                    ]
                }
            },
        }
        parsed = TerraformPlanParser().parse(data)
        web = next(r for r in parsed.resources if r.address == "aws_instance.web")
        assert web.dependencies == ["aws_vpc.main", "aws_subnet.a", "aws_security_group.sg"]

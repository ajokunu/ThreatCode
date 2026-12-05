"""Tests for ``corpus/agentcore/corpus_units.py``: which units a repository holds."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_corpus.loading import CORPUS_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
discover = load_corpus_script("corpus_discover")
units = load_corpus_script("corpus_units")

SEARCH = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))["search"]
PATTERNS = discover.compile_patterns(SEARCH)

TEMPLATE = b"Resources:\n  Agent:\n    Type: AWS::BedrockAgentCore::Runtime\n"
SAM = b"Transform: AWS::Serverless-2016-10-31\n" + TEMPLATE
CDK_SOURCE = b"import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';\n"
TF_RUNTIME = b'resource "aws_bedrockagentcore_agent_runtime" "a" {}\n'


def paths_of(found: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(unit["kind"], unit["path"]) for unit in found]


class TestTemplates:
    def test_a_template_that_declares_an_agentcore_resource_is_a_unit(self) -> None:
        blobs = {"deploy/template.yaml": TEMPLATE, "deploy/sam.yaml": SAM}
        found = units.template_units(blobs, PATTERNS, [])
        assert paths_of(found) == [
            ("cloudformation-template", "deploy/template.yaml"),
            ("sam-template", "deploy/sam.yaml"),
        ]
        assert found[0]["checkout"] == ["deploy/template.yaml"]
        assert found[0]["agentcore"] == ["AWS::BedrockAgentCore::Runtime"]
        assert found[0]["input"] == {"method": "as-is"}

    @pytest.mark.parametrize(
        "path",
        [
            "test/infra/template.yaml",
            "src/__snapshots__/stack.template.json",
            "tests/fixtures/template.yaml",
            "infra/__fixtures__/a.template.json",
            "app/test/sample.baseline.json",
            "e2e/template.yaml",
        ],
    )
    def test_tests_snapshots_and_fixtures_are_not_samples(self, path: str) -> None:
        assert units.template_units({path: TEMPLATE}, PATTERNS, []) == []

    def test_a_template_inside_a_cdk_app_belongs_to_the_app(self) -> None:
        blobs = {"infra/templates/agent.yaml": TEMPLATE, "other/agent.yaml": TEMPLATE}
        found = units.template_units(blobs, PATTERNS, ["infra"])
        assert paths_of(found) == [("cloudformation-template", "other/agent.yaml")]

    def test_naming_a_type_is_not_declaring_a_resource(self) -> None:
        mention = (
            b"Resources:\n  P:\n    Type: AWS::IAM::Policy\n"
            b"    # for AWS::BedrockAgentCore::Runtime\n"
        )
        model = b'{"shapes": {"ResourceType": {"enum": ["AWS::BedrockAgentCore::Runtime"]}}}'
        blobs = {"a.yaml": mention, "api-2.json": model}
        assert units.template_units(blobs, PATTERNS, []) == []


class TestCdkApps:
    def test_an_app_whose_own_source_names_agentcore_is_a_unit(self) -> None:
        blobs = {
            "infra/cdk.json": b'{"app": "npx ts-node --prefer-ts-exts bin/app.ts"}',
            "infra/lib/stack.ts": CDK_SOURCE,
            "web/cdk.json": b'{"app": "python3 app.py"}',
            "web/app.py": b"import aws_cdk as cdk\n",
        }
        found = units.cdk_units(blobs, PATTERNS, ["infra", "web"], partial=False)
        assert paths_of(found) == [("cdk-app", "infra")]
        assert found[0]["input"] == {"method": "cdk-synth", "language": "typescript"}
        assert found[0]["checkout"] == ["."]
        assert found[0]["agentcore"] == ["aws-cdk-lib/aws-bedrockagentcore"]

    def test_a_match_in_a_test_file_alone_does_not_make_a_unit(self) -> None:
        blobs = {
            "infra/cdk.json": b'{"app": "npx ts-node bin/app.ts"}',
            "infra/test/stack.test.ts": b"expect(t).toHave('AWS::BedrockAgentCore::Runtime')",
        }
        assert units.cdk_units(blobs, PATTERNS, ["infra"], partial=False) == []

    def test_the_source_of_a_nested_app_belongs_to_the_nested_app(self) -> None:
        blobs = {
            "cdk.json": b'{"app": "python3 app.py"}',
            "app.py": b"import aws_cdk as cdk\n",
            "agents/a/cdk.json": b'{"app": "python3 app.py"}',
            "agents/a/app.py": b"from aws_cdk import (\n    aws_bedrockagentcore as ac,\n)\n",
        }
        found = units.cdk_units(blobs, PATTERNS, [".", "agents/a"], partial=False)
        assert paths_of(found) == [("cdk-app", "agents/a")]
        assert found[0]["input"]["language"] == "python"

    def test_a_large_repository_is_checked_out_in_part(self) -> None:
        blobs = {
            "samples/x/infra/cdk.json": b'{"app": "npx ts-node bin/app.ts"}',
            "samples/x/infra/lib/stack.ts": CDK_SOURCE + b"const code = '../../agent';\n",
            "samples/y/agentcore/cdk/cdk.json": b'{"app": "node dist/bin/cdk.js"}',
            "samples/y/agentcore/cdk/lib/stack.ts": b"import { X } from '@aws/agentcore-cdk';\n",
            "samples/z/cdk/cdk.json": b'{"app": "python3 app.py"}',
            "samples/z/cdk/app.py": b"from aws_cdk import aws_bedrockagentcore\n",
        }
        apps = ["samples/x/infra", "samples/y/agentcore/cdk", "samples/z/cdk"]
        found = {
            unit["path"]: unit for unit in units.cdk_units(blobs, PATTERNS, apps, partial=True)
        }
        # An app that uses a sibling directory gets the directory above it. A reference
        # is read from the file and from the app directory, so a path that does not
        # exist can be listed too; a sparse checkout ignores it.
        assert found["samples/x/infra"]["checkout"] == ["samples/agent", "samples/x"]
        # an AgentCore CLI project gets the project directory
        assert found["samples/y/agentcore/cdk"]["checkout"] == ["samples/y"]
        # an app that needs nothing else gets itself
        assert found["samples/z/cdk"]["checkout"] == ["samples/z/cdk"]


class TestTerraform:
    def test_a_root_is_a_directory_no_other_directory_uses_as_a_module(self) -> None:
        blobs = {
            "envs/dev/main.tf": b'module "agent" {\n  source = "../../modules/agent"\n}\n',
            "modules/agent/main.tf": TF_RUNTIME,
            "modules/unused/main.tf": b'resource "aws_s3_bucket" "b" {}\n',
            "standalone/main.tf": b'resource "aws_s3_bucket" "b" {}\n',
        }
        found = units.terraform_units(blobs, PATTERNS, partial=False)
        assert paths_of(found) == [("terraform-root-module", "envs/dev")]
        assert found[0]["agentcore"] == ["aws_bedrockagentcore_agent_runtime"]
        assert found[0]["input"] == {"method": "terraform-plan"}

    def test_the_module_at_the_repository_root_is_not_a_root_when_examples_use_it(self) -> None:
        blobs = {
            "main.tf": b'resource "awscc_bedrockagentcore_runtime" "a" {}\n',
            "examples/basic/main.tf": b'module "m" {\n  source = "../.."\n}\n',
        }
        found = units.terraform_units(blobs, PATTERNS, partial=False)
        assert paths_of(found) == [("terraform-root-module", "examples/basic")]
        assert found[0]["agentcore"] == ["awscc_bedrockagentcore_runtime"]

    def test_a_registry_module_with_agentcore_in_its_source_counts(self) -> None:
        blobs = {
            "a/main.tf": b'module "m" {\n  source = "aws-ia/agentcore/aws"\n}\n',
            "b/main.tf": b'data "x" "z" {\n  source = "${path.module}/agentcore.zip"\n}\n',
            "c/main.tf": b'terraform {\n  required_providers {\n    aws = {source = "a/b"}\n  }\n}',
        }
        found = units.terraform_units(blobs, PATTERNS, partial=False)
        assert paths_of(found) == [("terraform-root-module", "a")]
        assert found[0]["agentcore"] == ["module aws-ia/agentcore/aws"]

    def test_a_root_under_a_test_directory_is_not_a_sample(self) -> None:
        assert (
            units.terraform_units({"test/infra/main.tf": TF_RUNTIME}, PATTERNS, partial=False) == []
        )

    def test_a_partial_checkout_takes_the_modules_and_what_they_point_at(self) -> None:
        blobs = {
            "x/roots/agent/main.tf": (
                b'module "m" {\n  source = "../../modules/agent"\n}\n'
                b'data "archive_file" "z" {\n  source_dir = "${path.module}/../../src/agent"\n}\n'
            ),
            "x/modules/agent/main.tf": TF_RUNTIME,
        }
        (found,) = units.terraform_units(blobs, PATTERNS, partial=True)
        assert found["checkout"] == ["x/modules/agent", "x/roots/agent", "x/src/agent"]


class TestRepositoryEntry:
    def test_the_entry_is_one_the_manifest_accepts(self) -> None:
        blobs = {
            "LICENSE": b"MIT No Attribution\n\nCopyright Amazon.com, Inc.\n",
            "deploy/template.yaml": TEMPLATE,
            "infra/cdk.json": b'{"app": "python3 app.py"}',
            "infra/app.py": b"from aws_cdk import aws_bedrockagentcore\n",
            "terraform/main.tf": TF_RUNTIME,
        }
        entry = units.repository_entry(
            "awslabs/example-samples",
            "0" * 40,
            "2026-11-20T00:00:00Z",
            list(blobs),
            blobs,
            PATTERNS,
            partial=False,
            checked="2026-11-22",
        )
        assert entry["license"] == {"spdx": "MIT-0", "file": "LICENSE"}
        assert entry["selected_by"] == "organization"
        assert paths_of(entry["units"]) == [
            ("cdk-app", "infra"),
            ("cloudformation-template", "deploy/template.yaml"),
            ("terraform-root-module", "terraform"),
        ]
        manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
        manifest["repositories"] = [entry]
        manifest["excluded"] = []
        assert common.manifest_errors(manifest) == []

    def test_a_repository_without_a_licence_file_says_so(self) -> None:
        entry = units.repository_entry(
            "aws-samples/x", "0" * 40, "d", ["a.yaml"], {"a.yaml": TEMPLATE}, PATTERNS,
            partial=False, checked="2026-11-22",
        )  # fmt: skip
        assert entry["license"]["spdx"] == "NOASSERTION" and entry["license"]["file"] == ""
        assert entry["selected_by"] == "random-draw"

    @pytest.mark.parametrize(
        ("text", "spdx"),
        [
            ("MIT No Attribution\nPermission is hereby granted, free of charge", "MIT-0"),
            ("Apache License\nVersion 2.0, January 2004", "Apache-2.0"),
            (
                "Permission is hereby granted, free of charge ... The above copyright notice "
                "and this permission notice shall be included in all copies",
                "MIT",
            ),
            ("All rights reserved.", "NOASSERTION"),
        ],
    )
    def test_the_licences_aws_samples_use_are_recognized(self, text: str, spdx: str) -> None:
        assert units.licence_of(text) == spdx

    def test_which_files_are_read(self) -> None:
        assert units.is_read("infra/main.tf", False)
        assert units.is_read("infra/terraform.tfvars.example", False)
        assert units.is_read("LICENSE", False)
        assert not units.is_read("docs/LICENSE", False)
        assert units.is_read("a/cdk.json", False)
        assert not units.is_read("a/lib/stack.ts", False)
        assert units.is_read("a/lib/stack.ts", True)
        assert not units.is_read("node_modules/a/main.tf", True)

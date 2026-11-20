"""The validators later steps call with their own tables.

Each is shown here with a small table that passes and one that fails, so a
normalizer table, a capability catalog or a rule file that drifts from the
vendored AWS data or from the fact registry fails a test.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from threatcode.agentcore import facts, validators
from threatcode.agentcore.validators import Citation, SchemaRow

AC = "AWS::BedrockAgentCore::"

RULE_TEMPLATE = """\
rules:
  - id: {rule_id}
    title: Example
    description: Example rule.
    stride_category: spoofing
    severity: high
    resource_type: aws_bedrockagentcore_gateway
    condition:
      _tc.inbound_auth:
        equals: none
    metadata:
{metadata}
"""


def _rule_file(tmp_path: Path, name: str, *rules: tuple[str, str]) -> Path:
    bodies = [
        RULE_TEMPLATE.format(rule_id=rule_id, metadata=metadata).split("\n", 1)[1]
        for rule_id, metadata in rules
    ]
    path = tmp_path / name
    path.write_text("rules:\n" + "".join(bodies), encoding="utf-8")
    return path


class TestSchemaRows:
    def test_a_sound_table_passes(self) -> None:
        rows = [
            SchemaRow(AC + "Gateway", "AuthorizerType", "NONE", where="AGENTCORE_GATEWAY_NO_AUTH"),
            SchemaRow(AC + "Gateway", "PolicyEngineConfiguration.Mode", "LOG_ONLY"),
            SchemaRow(AC + "Runtime", "NetworkConfiguration.NetworkMode", "PUBLIC"),
            SchemaRow(
                AC + "GatewayTarget",
                "CredentialProviderConfigurations.*.CredentialProviderType",
                "API_KEY",
            ),
            SchemaRow(AC + "Memory", "EncryptionKeyArn"),
            SchemaRow("AWS::IAM::Role", "AssumeRolePolicyDocument"),
        ]
        assert validators.check_schema_rows(rows) == []

    def test_a_table_that_drifted_from_the_schemas_fails(self) -> None:
        rows = [
            SchemaRow(AC + "Gateway", "AuthorizerType", "MUTUAL_TLS", where="normalizer"),
            SchemaRow(AC + "Gateway", "AuthorizerKind", "NONE"),
            SchemaRow(AC + "BrowserCustom", "NetworkConfiguration.NetworkMode", "SANDBOX"),
            SchemaRow(AC + "Gateway", "Name", "prod"),
            SchemaRow(AC + "Portal", "Mode", "OPEN"),
            SchemaRow("aws_bedrockagentcore_gateway", "authorizer_type", "NONE"),
            SchemaRow(AC + "Gateway", "", None),
        ]
        problems = validators.check_schema_rows(rows)
        assert len(problems) == len(rows)
        assert problems[0].startswith(
            "normalizer: AWS::BedrockAgentCore::Gateway AuthorizerType: 'MUTUAL_TLS'"
        )
        assert "CUSTOM_JWT, AWS_IAM, NONE, AUTHENTICATE_ONLY" in problems[0]
        assert "no such property path" in problems[1]
        assert "'SANDBOX' is not one of PUBLIC, VPC" in problems[2]
        assert "lists no enum" in problems[3]
        assert "is not vendored" in problems[4]
        assert "not a CloudFormation resource type name" in problems[5]
        assert "not a property path" in problems[6]


class TestIamActions:
    def test_a_sound_catalog_passes(self) -> None:
        actions = [
            "bedrock-agentcore:InvokeAgentRuntime",
            "bedrock-agentcore:InvokeAgentRuntimeCommand",
            "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
            "ecr:BatchGetImage",
            "iam:PassRole",
            "sts:AssumeRole",
            "lambda:UpdateFunctionCode",
            "secretsmanager:GetSecretValue",
        ]
        assert validators.check_iam_actions(actions) == []

    def test_a_catalog_that_names_unknown_actions_fails(self) -> None:
        actions = [
            "bedrock-agentcore:InvokeRuntime",
            "lambda:PublishLayer",
            "bedrock-agentcore:invokeagentruntime",
            "logs:PutLogEvents",
            "bedrock-agentcore:*",
            "InvokeAgentRuntime",
        ]
        problems = validators.check_iam_actions(actions)
        assert len(problems) == len(actions)
        assert "not an action in the vendored IAM service reference" in problems[0]
        assert problems[1].startswith("lambda:PublishLayer: not an action")
        assert "spell it as AWS does, bedrock-agentcore:InvokeAgentRuntime" in problems[2]
        assert "'logs' is not vendored" in problems[3]
        assert "without wildcards" in problems[4] and "without wildcards" in problems[5]


class TestCitations:
    def test_rules_and_capabilities_that_cite_verified_facts_pass(self) -> None:
        items = [
            Citation(
                "AGENTCORE_GATEWAY_NO_AUTH",
                ("cfn.gateway.authorizer-type", "aws.gateway.none-unauthenticated"),
            ),
            Citation(
                "capability runtime.exec",
                ("iam.agentcore.runtime-exec", "aws.runtime.command-exec"),
            ),
        ]
        assert validators.check_citations(items) == []

    def test_a_missing_unknown_or_dropped_citation_fails(self) -> None:
        items = [
            Citation("AGENTCORE_NO_CITATION", ()),
            Citation("AGENTCORE_TYPO", ("cfn.gateway.authoriser-type",)),
            Citation("capability runtime.scoped_by_ref", ("cfn.ref.runtime-value",)),
            Citation(
                "AGENTCORE_MIXED", ("cfn.gateway.authorizer-type", "research.beyondtrust.findings")
            ),
        ]
        problems = validators.check_citations(items)
        assert len(problems) == 4
        assert problems[0] == "AGENTCORE_NO_CITATION: cites no fact"
        assert "which is not in the fact registry" in problems[1]
        assert problems[2].startswith(
            "capability runtime.scoped_by_ref: cites cfn.ref.runtime-value, which was dropped"
        )
        assert problems[3].startswith("AGENTCORE_MIXED: cites research.beyondtrust.findings")

    def test_a_registry_can_be_passed_in(self) -> None:
        registry = facts.FactRegistry(
            (
                facts.Fact(
                    id="a.fact",
                    claim="x",
                    status=facts.FactStatus.DROPPED,
                    used_by=("y",),
                    reason="unread",
                ),
            )
        )
        problems = validators.check_citations([Citation("R", ("a.fact",))], registry)
        assert problems == ["R: cites a.fact, which was dropped: unread"]


class TestRuleFile:
    def test_a_rule_file_whose_rules_cite_verified_facts_passes(self, tmp_path: Path) -> None:
        path = _rule_file(
            tmp_path,
            "ok.yml",
            (
                "AGENTCORE_A",
                "      facts: [cfn.gateway.authorizer-type, aws.gateway.none-unauthenticated]",
            ),
            ("AGENTCORE_B", "      facts: cfn.gateway.exception-level"),
        )
        assert validators.rule_file_citations(path) == [
            Citation(
                "AGENTCORE_A", ("cfn.gateway.authorizer-type", "aws.gateway.none-unauthenticated")
            ),
            Citation("AGENTCORE_B", ("cfn.gateway.exception-level",)),
        ]
        assert validators.check_rule_file(path) == []

    def test_a_rule_that_cites_nothing_or_an_unverified_fact_fails(self, tmp_path: Path) -> None:
        path = _rule_file(
            tmp_path,
            "bad.yml",
            ("AGENTCORE_SILENT", "      mitre: {techniques: [T1078]}"),
            ("AGENTCORE_DROPPED", "      facts: [cfn.ref.runtime-value]"),
            ("AGENTCORE_SHAPE", "      facts: {id: cfn.gateway.authorizer-type}"),
        )
        problems = validators.check_rule_file(path)
        assert problems[0] == "AGENTCORE_SILENT: cites no fact"
        assert problems[1].startswith(
            "AGENTCORE_DROPPED: cites cfn.ref.runtime-value, which was dropped"
        )
        assert problems[2] == "AGENTCORE_SHAPE: cites no fact"

    def test_the_builtin_agentcore_rule_file_cites_verified_facts(self) -> None:
        """Runs from the day the rule file exists; until then there is nothing to check."""
        assert validators.AGENTCORE_RULE_FILE.name == "bedrock_agentcore.yml"
        assert validators.AGENTCORE_RULE_FILE.parent.is_dir()
        assert validators.check_builtin_rule_file() == []

    def test_the_builtin_check_fails_once_the_file_exists_with_a_rule_that_cites_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = _rule_file(
            tmp_path, "bedrock_agentcore.yml", ("AGENTCORE_SILENT", "      owasp: {}")
        )
        monkeypatch.setattr(validators, "AGENTCORE_RULE_FILE", path)
        assert validators.check_builtin_rule_file() == ["AGENTCORE_SILENT: cites no fact"]
        monkeypatch.setattr(validators, "AGENTCORE_RULE_FILE", tmp_path / "missing.yml")
        assert validators.check_builtin_rule_file() == []

"""The fact registry: every rule and capability must rest on a checked fact."""

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest

from threatcode.agentcore import _data, facts, validators
from threatcode.agentcore.facts import FactRegistryError, FactStatus

# Every item of the plan's "Verified facts" list and of its "Not yet verified"
# paragraph, with the facts that settle it. An item may not lose its facts.
PLAN_VERIFIED = {
    "27 AgentCore resource types": ["cfn.agentcore.type-count", "cfn.agentcore.security-types"],
    "enums": [
        "cfn.runtime.network-mode",
        "cfn.gateway.authorizer-type",
        "cfn.gateway.policy-engine-mode",
        "cfn.gateway-target.credential-provider-type",
        "cfn.code-interpreter.network-mode",
        "cfn.policy.enforcement-mode",
        "cfn.policy.validation-mode",
    ],
    "MCP target kinds": [
        "cfn.gateway-target.mcp-kinds",
        "cfn.gateway-target.http-and-inference-kinds",
        "tf.gateway-target.target-kinds",
    ],
    "Terraform resource names": [
        "tf.agentcore.resources",
        "tf.runtime.arguments",
        "tf.gateway.arguments",
        "tf.interpreter-and-browser.arguments",
    ],
    "the four role statements": [
        "research.mitigant.four-statements",
        "research.unit42.wildcard-role",
        "research.toolkit.original-statements",
    ],
    "AWS's documented execution role": [
        "aws.execution-role.documented",
        "aws.execution-role.user-id-token",
    ],
    "trust policy conditions": ["aws.execution-role.trust-policy"],
    "InvokeAgentRuntimeCommand": [
        "iam.agentcore.runtime-exec",
        "aws.runtime.command-exec",
        "aws.runtime.command-launch-date",
    ],
    "ARN wildcard rules": ["iam.arn.wildcards-in-segments", "iam.arn.star-matches-slash"],
    "service prefix": ["iam.agentcore.service-prefix"],
}
PLAN_UNVERIFIED = {
    "AUTHENTICATE_ONLY and identity-based Cedar rules": [
        "aws.gateway.authenticate-only-no-identity-rules"
    ],
    "Policy on AWS_IAM and NONE gateways": [
        "aws.policy.aws-iam-principal",
        "aws.policy.offloaded-gateways-engine",
        "aws.policy.none-no-caller-identity",
        "aws.policy.none-principal-type",
    ],
    "BrowserCustom schema": ["cfn.browser.schema"],
    "XM Cyber mapping": ["research.xm.vector-permissions", "research.xm.agentcore-mapping"],
    "Zenity findings": [
        "research.zenity.default-role-hardened",
        "research.zenity.metadata-imdsv2",
        "research.toolkit.scoped-down",
    ],
}


def _raw_facts() -> list[dict[str, Any]]:
    data = json.loads(_data.read_bytes(facts.FACTS_PATH))
    entries: list[dict[str, Any]] = data["facts"]
    return entries


def _registry_bytes(*entries: dict[str, Any]) -> bytes:
    return json.dumps({"format": 1, "facts": list(entries)}).encode()


def _fact(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": "test.fact",
        "claim": "A claim.",
        "status": "verified",
        "source": "https://docs.aws.amazon.com/page.html",
        "evidence": "field Name",
        "checked": "2026-11-20",
        "used_by": ["a rule"],
    }
    entry.update(overrides)
    return {key: value for key, value in entry.items() if value is not None}


class TestShippedRegistry:
    def test_loads(self) -> None:
        registry = facts.load_facts()
        assert len(registry) >= 80
        assert len(registry.verified) + len(registry.dropped) == len(registry)
        assert registry.dropped, "the registry records what could not be confirmed"

    def test_ids_are_unique(self) -> None:
        ids = [entry["id"] for entry in _raw_facts()]
        assert len(ids) == len(set(ids))

    def test_no_fact_is_left_without_a_status(self) -> None:
        for entry in _raw_facts():
            assert entry.get("status") in {"verified", "dropped"}, entry["id"]

    def test_every_verified_fact_has_a_source_evidence_and_a_date(self) -> None:
        for item in facts.load_facts().verified:
            assert item.source and item.source.startswith("https://"), item.id
            assert item.evidence, item.id
            assert item.checked, item.id
            assert date.fromisoformat(item.checked) >= date(2026, 11, 20), item.id

    def test_evidence_stays_short(self) -> None:
        for item in facts.load_facts():
            if item.evidence is not None:
                assert len(item.evidence.split()) <= facts.MAX_EVIDENCE_WORDS, item.id

    def test_every_dropped_fact_says_why(self) -> None:
        for item in facts.load_facts().dropped:
            assert item.reason and len(item.reason) > 40, item.id
            assert not item.checks, item.id

    def test_every_fact_names_what_depends_on_it(self) -> None:
        for item in facts.load_facts():
            assert item.used_by, item.id

    @pytest.mark.parametrize("topic", sorted(PLAN_VERIFIED))
    def test_the_plans_verified_facts_are_rechecked(self, topic: str) -> None:
        registry = facts.load_facts()
        for fact_id in PLAN_VERIFIED[topic]:
            assert registry.is_verified(fact_id), f"{topic}: {fact_id}"

    @pytest.mark.parametrize("topic", sorted(PLAN_UNVERIFIED))
    def test_the_plans_open_items_are_closed_or_dropped(self, topic: str) -> None:
        registry = facts.load_facts()
        for fact_id in PLAN_UNVERIFIED[topic]:
            found = registry.get(fact_id)
            assert found is not None, f"{topic}: {fact_id}"
            if found.status is FactStatus.VERIFIED:
                assert found.source
            else:
                assert found.reason

    def test_the_machine_checks_hold_against_the_snapshots(self) -> None:
        assert validators.check_fact_evidence() == []

    def test_every_check_kind_is_known(self) -> None:
        kinds = {check.kind for item in facts.load_facts() for check in item.checks}
        assert kinds <= validators.FACT_CHECK_KINDS
        assert len(kinds) >= 8, "the registry exercises most kinds of check"

    def test_the_file_is_plain_ascii(self) -> None:
        _data.read_bytes(facts.FACTS_PATH).decode("ascii")

    def test_is_verified(self) -> None:
        assert facts.is_verified("cfn.gateway.authorizer-type")
        assert not facts.is_verified("cfn.ref.runtime-value")  # dropped
        assert not facts.is_verified("no.such.fact")
        assert facts.fact("cfn.ref.runtime-value").status is FactStatus.DROPPED
        with pytest.raises(facts.UnknownFactError, match="no.such.fact"):
            facts.fact("no.such.fact")


class TestRegistryValidation:
    def test_a_sound_registry_parses(self) -> None:
        dropped = _fact(
            id="test.dropped",
            status="dropped",
            reason="nobody could read the page",
            source=None,
            evidence=None,
            checked=None,
        )
        registry = facts.parse_facts(_registry_bytes(_fact(), dropped))
        assert [item.id for item in registry] == ["test.fact", "test.dropped"]
        assert registry.is_verified("test.fact") and not registry.is_verified("test.dropped")

    def test_a_repeated_id_is_refused(self) -> None:
        with pytest.raises(FactRegistryError, match="used twice"):
            facts.parse_facts(_registry_bytes(_fact(), _fact()))

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"status": None}, "status must be"),
            ({"status": "probably"}, "status must be"),
            ({"source": None}, "source must be"),
            ({"source": "http://docs.aws.amazon.com/x"}, "https URL"),
            ({"evidence": None}, "evidence must be"),
            ({"evidence": " "}, "evidence must be"),
            ({"evidence": "word " * 26}, "longer than 25 words"),
            ({"checked": None}, "checked must be"),
            ({"checked": "last week"}, "a date like"),
            ({"used_by": []}, "used_by"),
            ({"claim": ""}, "claim must be"),
            ({"id": "Not An Id"}, "not a fact id"),
            ({"severity": "high"}, "unexpected fields severity"),
            ({"checks": [{"type": "x"}]}, "a check must be"),
            ({"status": "dropped"}, "reason must be"),
            (
                {"status": "dropped", "reason": "unreadable", "checks": [{"kind": "cfn-types"}]},
                "cannot carry checks",
            ),
        ],
    )
    def test_a_malformed_fact_is_refused(self, overrides: dict[str, Any], message: str) -> None:
        with pytest.raises(FactRegistryError, match=message):
            facts.parse_facts(_registry_bytes(_fact(**overrides)))

    @pytest.mark.parametrize("raw", [b"[]", b"{}", b'{"format": 2, "facts": []}', b"not json"])
    def test_a_malformed_file_is_refused(self, raw: bytes) -> None:
        with pytest.raises(_data.AgentCoreDataError):
            facts.parse_facts(raw, "broken.json")

    def test_a_failing_check_names_its_fact(self) -> None:
        wrong = _fact(
            checks=[
                {
                    "kind": "cfn-enum",
                    "type": "AWS::BedrockAgentCore::Gateway",
                    "path": "AuthorizerType",
                    "values": ["CUSTOM_JWT", "AWS_IAM"],
                },
                {"kind": "iam-action", "action": "bedrock-agentcore:InvokeEverything"},
                {"kind": "made-up"},
            ]
        )
        problems = validators.check_fact_evidence(facts.parse_facts(_registry_bytes(wrong)))
        assert len(problems) == 3
        assert all(problem.startswith("fact test.fact: ") for problem in problems)
        assert "AUTHENTICATE_ONLY" in problems[0]
        assert "not an action" in problems[1]
        assert "unknown check kind" in problems[2]


AC = "AWS::BedrockAgentCore::"


class TestFactChecks:
    """Each kind of check reports a statement the snapshots do not bear out."""

    @pytest.mark.parametrize(
        ("check", "message"),
        [
            (
                {"kind": "cfn-enum", "type": AC + "Gateway", "path": "Name", "values": ["A"]},
                "no enum",
            ),
            (
                {"kind": "cfn-property", "type": AC + "Gateway", "path": "Nope"},
                "has no property Nope",
            ),
            ({"kind": "cfn-no-property", "type": AC + "Gateway", "path": "Name"}, "has a property"),
            (
                {"kind": "cfn-ref", "type": AC + "Gateway", "properties": ["GatewayArn"]},
                "returns GatewayIdentifier, not GatewayArn",
            ),
            (
                {
                    "kind": "cfn-ref",
                    "type": AC + "Runtime",
                    "properties": ["AgentRuntimeId"],
                    "sources_agree": True,
                },
                "agreement on Ref for AWS::BedrockAgentCore::Runtime is False",
            ),
            (
                {"kind": "cfn-getatt", "type": AC + "GatewayTarget", "attributes": ["TargetArn"]},
                "no read-only attribute TargetArn",
            ),
            ({"kind": "cfn-type-count", "prefix": AC, "count": 3}, "resource types start with"),
            ({"kind": "cfn-types", "types": ["AWS::EC2::Instance"]}, "not vendored: AWS::EC2"),
            (
                {"kind": "iam-action", "action": "ecr:BatchGetImage", "resources": ["image"]},
                "applies to repository, not image",
            ),
            ({"kind": "iam-action", "action": "ecr:batchgetimage"}, "is not an action"),
            ({"kind": "iam-no-action", "action": "ecr:BatchGetImage"}, "is an action"),
            (
                {"kind": "iam-resource", "service": "ecr", "name": "image", "arn": "arn:x"},
                "no resource type image",
            ),
            (
                {"kind": "iam-resource", "service": "ecr", "name": "repository", "arn": "arn:x"},
                "has the ARN formats",
            ),
            ({"kind": "managed-policy", "name": "AWSDenyAll"}, "is not vendored"),
            (
                {"kind": "managed-policy", "name": "AdministratorAccess", "has_deny": True},
                "has_deny is False",
            ),
            ({"kind": "iam-action", "action": "logs:PutLogEvents"}, "'logs' is not vendored"),
            (
                {"kind": "cfn-property", "type": "AWS::EC2::Instance", "path": "ImageId"},
                "AWS::EC2::Instance is not vendored",
            ),
        ],
    )
    def test_a_false_statement_is_reported(self, check: dict[str, Any], message: str) -> None:
        registry = facts.parse_facts(_registry_bytes(_fact(checks=[check])))
        (problem,) = validators.check_fact_evidence(registry)
        assert problem.startswith("fact test.fact: ") and message in problem

    def test_a_true_statement_is_silent(self) -> None:
        checks = [
            {
                "kind": "cfn-ref",
                "type": AC + "Harness",
                "properties": ["Arn"],
                "sources_agree": None,
            },
            {"kind": "iam-no-action", "action": "lambda:PublishLayer"},
            {"kind": "iam-action", "action": "ecr:GetAuthorizationToken", "resources": []},
            {"kind": "managed-policy", "name": "AdministratorAccess"},
        ]
        registry = facts.parse_facts(_registry_bytes(_fact(checks=checks)))
        assert validators.check_fact_evidence(registry) == []
        assert registry.get("test.fact").checks[0].get("properties") == ("Arn",)  # type: ignore[union-attr]

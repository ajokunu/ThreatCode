"""The validators later steps call with their own tables.

Each is shown here with a small table that passes and one that fails, so a
normalizer table, a capability catalog or a rule file that drifts from the
vendored AWS data or from the fact registry fails a test. None of them may
pass because it was given nothing to check.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable, Iterable, Iterator
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from threatcode.agentcore import facts, validators
from threatcode.agentcore.validators import Citation, NothingToCheckError, SchemaRow
from threatcode.engine.rules.loader import (
    BUILTIN_RULES_DIR,
    Rule,
    builtin_rule_files,
    load_builtin_rules,
)

AC = "AWS::BedrockAgentCore::"

RULE_TEMPLATE = """\
rules:
  - id: {rule_id}
    title: Example
    description: Example rule.
    stride_category: spoofing
    severity: high
    resource_type: {resource_type}
    condition:
      {condition}:
        equals: none
    metadata:
{metadata}
"""


def _rule_text(
    rule_id: str,
    metadata: str,
    resource_type: str = "aws_bedrockagentcore_gateway",
    condition: str = "_tc.inbound_auth",
) -> str:
    text = RULE_TEMPLATE.format(
        rule_id=rule_id, metadata=metadata, resource_type=resource_type, condition=condition
    )
    return text.split("\n", 1)[1]


def _rule_file(tmp_path: Path, name: str, *rules: tuple[str, str]) -> Path:
    bodies = [_rule_text(rule_id, metadata) for rule_id, metadata in rules]
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("rules:\n" + "".join(bodies), encoding="utf-8")
    return path


def _rule(**overrides: Any) -> Rule:
    fields: dict[str, Any] = {
        "id": "S3_PUBLIC_BUCKET",
        "title": "A bucket",
        "description": "Not about agents.",
        "stride_category": "spoofing",
        "severity": "high",
        "resource_types": "aws_s3_bucket",
        "condition": {"acl": {"equals": "public-read"}},
        "metadata": {"mitre": {"techniques": ["T1530"]}},
    }
    # 1.0.0's rules name their types in resource_types
    given = dict(overrides)
    if "resource_type" in given:
        fields["resource_types"] = given.pop("resource_type")
    fields.update(given)
    return Rule(**fields)


def _registry(*entries: dict[str, Any]) -> facts.FactRegistry:
    raw = json.dumps({"format": facts.FACTS_FORMAT, "facts": list(entries)}).encode()
    return facts.parse_facts(raw)


def _reference(**overrides: Any) -> dict[str, Any]:
    entry = {
        "source": "https://docs.aws.amazon.com/page.html",
        "evidence": "section Name",
        "checked": "2026-11-20",
    }
    entry.update(overrides)
    return entry


VERIFIED = {"id": "t.verified", "claim": "It is so.", "status": "verified", "used_by": ["a rule"]}
VERIFIED.update(_reference())
DROPPED = {
    "id": "t.dropped",
    "claim": "It may be so.",
    "status": "dropped",
    "used_by": ["a rule"],
    "reason": "nobody could read the page",
}
SUPERSEDED = {
    "id": "t.superseded",
    "claim": "It was so.",
    "status": "superseded",
    "used_by": ["history"],
    "superseded_on": "2026-04-15",
    "reason": "the vendor fixed it",
    "references": [_reference(evidence="timeline, last row")],
}
SUPERSEDED.update(_reference())
UNRESOLVED = {
    "id": "t.unresolved",
    "claim": "It is one or the other.",
    "status": "unresolved",
    "used_by": ["a resolver"],
    "reason": "needs a deployed stack",
    "alternatives": [
        {"answer": "the id", "references": [_reference(evidence="primaryIdentifier")]},
        {"answer": "the ARN", "references": [_reference(evidence="Return values, Ref")]},
    ],
}


@pytest.fixture
def registry() -> facts.FactRegistry:
    return _registry(VERIFIED, DROPPED, SUPERSEDED, UNRESOLVED)


def _nothing() -> Iterator[Any]:
    return iter(())


def _used_up(items: Iterable[Any]) -> Iterator[Any]:
    iterator = iter(items)
    list(iterator)
    return iterator


EMPTY_INPUTS: list[Callable[[], Iterable[Any]]] = [
    list,
    tuple,
    _nothing,
    lambda: _used_up([SchemaRow(AC + "Gateway", "Name")]),
    lambda: (item for item in ()),
]


class TestNothingToCheck:
    """An empty table or a used-up generator fails loudly; it never reads as sound."""

    @pytest.mark.parametrize("empty", EMPTY_INPUTS)
    @pytest.mark.parametrize(
        "validator",
        [
            validators.check_schema_rows,
            validators.check_iam_actions,
            validators.check_citations,
            validators.check_fact_evidence,
            validators.check_fact_dates,
        ],
    )
    def test_every_validator_refuses_an_empty_input(
        self, validator: Callable[[Iterable[Any]], list[str]], empty: Callable[[], Iterable[Any]]
    ) -> None:
        with pytest.raises(NothingToCheckError, match="to check"):
            validator(empty())

    def test_the_error_is_a_value_error_that_says_what_was_missing(self) -> None:
        assert issubclass(NothingToCheckError, ValueError)
        with pytest.raises(NothingToCheckError, match="no schema rows to check.*already used up"):
            validators.check_schema_rows([])
        with pytest.raises(NothingToCheckError, match="no IAM actions to check"):
            validators.check_iam_actions(())
        with pytest.raises(NothingToCheckError, match="no rules or capabilities to check"):
            validators.check_citations([])
        with pytest.raises(NothingToCheckError, match="no facts to check"):
            validators.check_fact_evidence([])

    def test_a_generator_is_read_once_and_in_full(self) -> None:
        seen: list[str] = []

        def rows() -> Iterator[SchemaRow]:
            for path, value in (("AuthorizerType", "NONE"), ("AuthorizerType", "MUTUAL_TLS")):
                seen.append(path)
                yield SchemaRow(AC + "Gateway", path, value)

        problems = validators.check_schema_rows(rows())
        assert len(problems) == 1 and "'MUTUAL_TLS' is not one of" in problems[0]
        assert seen == ["AuthorizerType", "AuthorizerType"]

        actions = (name for name in ("iam:PassRole", "lambda:PublishLayer"))
        assert len(validators.check_iam_actions(actions)) == 1
        # What is left of the generator is nothing, and nothing is not a sound table
        with pytest.raises(NothingToCheckError):
            validators.check_iam_actions(actions)

        citations = (Citation(name, ("cfn.gateway.authorizer-type",)) for name in ("A", "B"))
        assert validators.check_citations(citations) == []

    def test_a_single_string_is_not_a_table(self) -> None:
        # Read letter by letter it would give sixteen problems about one-letter actions
        with pytest.raises(TypeError, match="got the single string 'iam:PassRole'"):
            validators.check_iam_actions("iam:PassRole")

    def test_facts_without_a_single_check_are_nothing_to_check(self) -> None:
        with pytest.raises(NothingToCheckError, match="none of the facts carries a machine check"):
            validators.check_fact_evidence(_registry(VERIFIED, DROPPED))
        with pytest.raises(NothingToCheckError, match="none of the facts carries a date"):
            validators.check_fact_dates(_registry(DROPPED))

    def test_a_rule_file_without_rules_is_nothing_to_check(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.yml"
        path.write_text("rules: []\n", encoding="utf-8")
        with pytest.raises(NothingToCheckError):
            validators.check_rule_file(path)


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
            SchemaRow(AC + "Gateway", None, None),  # type: ignore[arg-type]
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
        assert "not a property path: None" in problems[7]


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
            None,
        ]
        problems = validators.check_iam_actions(actions)  # type: ignore[arg-type]
        assert len(problems) == len(actions)
        assert "not an action in the vendored IAM service reference" in problems[0]
        assert problems[1].startswith("lambda:PublishLayer: not an action")
        assert "spell it as AWS does, bedrock-agentcore:InvokeAgentRuntime" in problems[2]
        assert "'logs' is not vendored" in problems[3]
        assert "without wildcards" in problems[4] and "without wildcards" in problems[5]
        assert problems[6].startswith("None: not an IAM action")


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

    def test_a_missing_unknown_or_dropped_citation_fails(
        self, registry: facts.FactRegistry
    ) -> None:
        items = [
            Citation("AGENTCORE_NO_CITATION", ()),
            Citation("AGENTCORE_TYPO", ("t.verifeid",)),
            Citation("capability runtime.scoped_by_ref", ("t.dropped",)),
            Citation("AGENTCORE_MIXED", ("t.verified", "t.dropped")),
        ]
        problems = validators.check_citations(items, registry)
        assert problems == [
            "AGENTCORE_NO_CITATION: cites no fact",
            "AGENTCORE_TYPO: cites t.verifeid, which is not in the fact registry",
            "capability runtime.scoped_by_ref: cites t.dropped, which was dropped: "
            "nobody could read the page",
            "AGENTCORE_MIXED: cites t.dropped, which was dropped: nobody could read the page",
        ]

    def test_a_superseded_fact_cannot_be_cited(self, registry: facts.FactRegistry) -> None:
        problems = validators.check_citations(
            [Citation("AGENTCORE_SANDBOX_DNS", ("t.verified", "t.superseded"))], registry
        )
        assert problems == [
            "AGENTCORE_SANDBOX_DNS: cites t.superseded, which was superseded on 2026-04-15: "
            "the vendor fixed it"
        ]

    def test_an_unresolved_fact_is_cited_as_either_or_not_at_all(
        self, registry: facts.FactRegistry
    ) -> None:
        sound = Citation("resolver", ("t.verified",), either=("t.unresolved",))
        assert validators.check_citations([sound], registry) == []
        problems = validators.check_citations(
            [
                Citation("AS_IF_SETTLED", ("t.verified", "t.unresolved")),
                Citation("ONLY_UNRESOLVED", (), either=("t.unresolved",)),
                Citation("NOT_UNRESOLVED", ("t.verified",), either=("t.verified", "t.dropped")),
                Citation("UNKNOWN_EITHER", ("t.verified",), either=("t.nope",)),
            ],
            registry,
        )
        assert problems == [
            "AS_IF_SETTLED: cites t.unresolved, which is unresolved (the id; the ARN); cite it "
            "under facts_either if this holds for every answer",
            "ONLY_UNRESOLVED: cites only unresolved facts; it needs a verified one",
            "NOT_UNRESOLVED: cites t.verified under facts_either, but the fact is verified, "
            "not unresolved",
            "NOT_UNRESOLVED: cites t.dropped under facts_either, but the fact is dropped, "
            "not unresolved",
            "UNKNOWN_EITHER: cites t.nope, which is not in the fact registry",
        ]

    def test_the_shipped_registry_refuses_what_is_not_verified(self) -> None:
        shipped = facts.load_facts()
        for item in shipped:
            problems = validators.check_citations([Citation("R", (item.id,))])
            assert (problems == []) == item.verified, item.id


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
            (
                "AGENTCORE_C",
                "      facts: [cfn.gateway.exception-level]\n"
                "      facts_either: [cfn.ref.runtime-value]",
            ),
        )
        assert validators.rule_file_citations(path) == [
            Citation(
                "AGENTCORE_A", ("cfn.gateway.authorizer-type", "aws.gateway.none-unauthenticated")
            ),
            Citation("AGENTCORE_B", ("cfn.gateway.exception-level",)),
            Citation(
                "AGENTCORE_C", ("cfn.gateway.exception-level",), either=("cfn.ref.runtime-value",)
            ),
        ]
        assert validators.check_rule_file(path) == []

    def test_a_rule_that_cites_nothing_or_an_unverified_fact_fails(self, tmp_path: Path) -> None:
        path = _rule_file(
            tmp_path,
            "bad.yml",
            ("AGENTCORE_SILENT", "      mitre: {techniques: [T1078]}"),
            ("AGENTCORE_DROPPED", "      facts: [research.runtime-command.no-published-chain]"),
            ("AGENTCORE_SHAPE", "      facts: {id: cfn.gateway.authorizer-type}"),
            ("AGENTCORE_STALE", "      facts: [research.unit42.sandbox-dns]"),
            ("AGENTCORE_SETTLED", "      facts: [cfn.ref.runtime-value]"),
        )
        problems = validators.check_rule_file(path)
        assert problems[0] == "AGENTCORE_SILENT: cites no fact"
        assert problems[1].startswith(
            "AGENTCORE_DROPPED: cites research.runtime-command.no-published-chain, "
            "which was dropped"
        )
        assert problems[2] == "AGENTCORE_SHAPE: cites no fact"
        assert problems[3].startswith(
            "AGENTCORE_STALE: cites research.unit42.sandbox-dns, which was superseded on 2026-04-15"
        )
        assert problems[4].startswith(
            "AGENTCORE_SETTLED: cites cfn.ref.runtime-value, which is unresolved"
        )
        assert len(problems) == 5


def _builtin_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "builtin"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("rules:\n" + text, encoding="utf-8")
    return root


CITED = "      facts: [cfn.gateway.authorizer-type]"
UNCITED = "      owasp: {}"


class TestAgentCoreRuleRecognition:
    """How a rule is recognized as an AgentCore rule; see ``is_agentcore_rule``."""

    @pytest.mark.parametrize(
        "overrides",
        [
            {"resource_type": "aws_bedrockagentcore_gateway"},
            {"resource_type": "aws_bedrockagentcore_gateway_target"},
            {"resource_type": "AWS::BedrockAgentCore::Runtime"},
            {"resource_type": "awscc_bedrockagentcore_runtime"},
            {"id": "AGENTCORE_GATEWAY_NO_AUTH"},
            {"id": "IAM_AGENT_CORE_ROLE_SHARED"},
            {"id": "Bedrock-AgentCore.Role"},
            {"condition": {"_tc.is_agentcore_execution_role": {"equals": True}}},
            {"condition": {"policy": {"contains": "bedrock-agentcore:*"}}},
            {
                "condition": {
                    "all": [
                        {"a": {"equals": 1}},
                        {"b": {"matches_any": ["bedrock-agentcore:Get*"]}},
                    ]
                }
            },
            {"metadata": {"facts": ["cfn.gateway.authorizer-type"]}},
            {"metadata": {"facts": []}},
            {"metadata": {"facts_either": ["cfn.ref.runtime-value"]}},
            {"metadata": {"agentcore": True}},
            {"metadata": {"references": ["https://docs.aws.amazon.com/bedrock-agentcore/x.html"]}},
            {"metadata": {"owasp": {"tags": [{"service": "AgentCore"}]}}},
        ],
    )
    def test_a_rule_that_is_one(self, overrides: dict[str, Any]) -> None:
        assert validators.is_agentcore_rule(_rule(**overrides))

    @pytest.mark.parametrize(
        "overrides",
        [
            {},
            {"title": "Buckets that AgentCore agents read", "description": "About AgentCore."},
            {"mitigation": "Use an AgentCore gateway."},
            {"resource_type": "aws_bedrockagent_agent", "id": "BEDROCK_AGENT_NO_GUARDRAIL"},
            {"id": "AGENT_CORRELATION", "condition": {"agent": {"equals": "core"}}},
            {"metadata": {"owasp": {"agentic_top_10": ["ASI03"]}}},
            {"metadata": {}},
        ],
    )
    def test_a_rule_that_is_not(self, overrides: dict[str, Any]) -> None:
        assert not validators.is_agentcore_rule(_rule(**overrides))

    def test_the_file_name_marks_every_rule_in_it(self) -> None:
        plain = _rule()
        assert validators.is_agentcore_rule(plain, Path("builtin/aws/bedrock_agentcore.yml"))
        assert validators.is_agentcore_rule(plain, Path("builtin/aws/AgentCore-extra.yml"))
        assert not validators.is_agentcore_rule(plain, Path("builtin/aws/s3.yml"))
        # The directory does not: aws/ holds rules of every service
        assert not validators.is_agentcore_rule(plain, Path("agentcore/aws/s3.yml"))

    def test_a_value_that_contains_itself_is_walked_once(self) -> None:
        """1.0.0's Rule refuses a condition that contains itself, so the walk is tried on
        the value alone: it must end, and still find what the cycle holds."""
        condition: dict[str, Any] = {"a": {"equals": 1}}
        condition["self"] = condition
        assert not validators._mentions_agentcore(condition)
        condition["b"] = ["bedrock-agentcore:InvokeGateway"]
        assert validators._mentions_agentcore(condition)


class TestBuiltinRules:
    """The citation guard covers every built-in rule file, not one file name."""

    def test_every_builtin_agentcore_rule_cites_verified_facts(self) -> None:
        """The guard on the real rules: all of them cited, none on a dropped or stale fact."""
        rules = validators.builtin_agentcore_rules()
        assert len(rules) == 26
        assert {path.name for path, _ in rules} == {"bedrock_agentcore.yml"}
        assert validators.check_builtin_rules() == []

    def test_rules_without_an_agentcore_rule_are_nothing_to_check(self, tmp_path: Path) -> None:
        root = _builtin_tree(
            tmp_path, {"aws/s3.yml": _rule_text("S3_PLAIN", UNCITED, resource_type="aws_s3_bucket")}
        )
        assert validators.builtin_agentcore_rules(root) == []
        with pytest.raises(NothingToCheckError, match="no built-in rule is an AgentCore rule"):
            validators.check_builtin_rules(directory=root)

    def test_the_guard_reads_the_files_the_engine_loads(self) -> None:
        files = builtin_rule_files()
        assert len(files) >= 50 and all(path.is_relative_to(BUILTIN_RULES_DIR) for path in files)
        assert sum(len(validators.rule_file_citations(path)) for path in files) == len(
            load_builtin_rules()
        )

    def test_an_uncited_agentcore_rule_fails_in_whichever_file_it_is(self, tmp_path: Path) -> None:
        iam_role = {"resource_type": "aws_iam_role"}
        root = _builtin_tree(
            tmp_path,
            {
                # an AgentCore resource type in a file of another service
                "aws/s3.yml": _rule_text("S3_STYLE_ID", UNCITED),
                # an IAM rule gated on an AgentCore fact, where design 6 puts such rules
                "aws/iam.yml": _rule_text(
                    "IAM_ROLE_TOKEN_MINT",
                    UNCITED,
                    condition="_tc.is_agentcore_execution_role",
                    **iam_role,
                )
                + _rule_text("IAM_PLAIN", UNCITED, condition="acl", **iam_role),
                # an id that says AgentCore, in another directory
                "mcp/servers.yml": _rule_text(
                    "AGENTCORE_BY_ID", UNCITED, resource_type="mcp_server", condition="transport"
                ),
                # a rule that cites the registry is held to it, whatever it is about
                "gcp/storage.yml": _rule_text(
                    "GCS_CITES_A_DROPPED_FACT",
                    "      facts: [research.runtime-command.no-published-chain]",
                    resource_type="google_storage_bucket",
                    condition="acl",
                ),
                # the file the guard used to look at, and only at
                "aws/bedrock_agentcore.yml": _rule_text("AGENTCORE_CITED", CITED)
                + _rule_text("PLAIN_ID_IN_THE_FILE", UNCITED, resource_type="x", condition="y"),
                # the reviewer's mutation: a new file next to it
                "aws/agentcore_extra.yml": _rule_text("EXTRA_UNCITED", UNCITED, condition="acl"),
            },
        )
        recognized = {rule.id for _, rule in validators.builtin_agentcore_rules(root)}
        assert recognized == {
            "S3_STYLE_ID",
            "IAM_ROLE_TOKEN_MINT",
            "AGENTCORE_BY_ID",
            "GCS_CITES_A_DROPPED_FACT",
            "AGENTCORE_CITED",
            "PLAIN_ID_IN_THE_FILE",
            "EXTRA_UNCITED",
        }
        problems = validators.check_builtin_rules(directory=root)
        assert sorted(problems) == sorted(
            [
                "S3_STYLE_ID (s3.yml): cites no fact",
                "IAM_ROLE_TOKEN_MINT (iam.yml): cites no fact",
                "AGENTCORE_BY_ID (servers.yml): cites no fact",
                "GCS_CITES_A_DROPPED_FACT (storage.yml): cites "
                "research.runtime-command.no-published-chain, which was dropped: "
                + str(facts.fact("research.runtime-command.no-published-chain").reason),
                "PLAIN_ID_IN_THE_FILE (bedrock_agentcore.yml): cites no fact",
                "EXTRA_UNCITED (agentcore_extra.yml): cites no fact",
            ]
        )

    def test_one_uncited_rule_added_to_the_real_rules_is_caught(self, tmp_path: Path) -> None:
        root = tmp_path / "builtin"
        shutil.copytree(BUILTIN_RULES_DIR, root)
        assert validators.check_builtin_rules(directory=root) == []
        with (root / "aws" / "iam.yml").open("a", encoding="utf-8") as handle:
            handle.write(
                _rule_text("ROLE_FOR_AGENTS", UNCITED, resource_type="aws_bedrockagentcore_memory")
            )
        assert validators.check_builtin_rules(directory=root) == [
            "ROLE_FOR_AGENTS (iam.yml): cites no fact"
        ]

    def test_cited_rules_pass(self, tmp_path: Path) -> None:
        root = _builtin_tree(
            tmp_path,
            {
                "aws/bedrock_agentcore.yml": _rule_text("AGENTCORE_A", CITED),
                "aws/iam.yml": _rule_text(
                    "AGENTCORE_ROLE_B",
                    CITED + "\n      facts_either: [cfn.ref.runtime-value]",
                    resource_type="aws_iam_role",
                ),
                "aws/s3.yml": _rule_text("S3_PLAIN", UNCITED, resource_type="aws_s3_bucket"),
            },
        )
        assert validators.check_builtin_rules(directory=root) == []

    def test_a_directory_without_rule_files_is_nothing_to_check(self, tmp_path: Path) -> None:
        with pytest.raises(NothingToCheckError):
            validators.check_builtin_rules(directory=tmp_path / "missing")


class TestFactDates:
    def test_the_shipped_registry_holds_no_date_in_the_future(self) -> None:
        assert validators.check_fact_dates() == []

    def test_a_date_in_the_future_is_reported(self) -> None:
        tomorrow = (validators.latest_date_on_earth() + timedelta(days=1)).isoformat()
        future = dict(VERIFIED, id="t.future", checked="2099-01-01")
        soon = dict(VERIFIED, id="t.soon", checked=tomorrow, published=tomorrow)
        later = dict(SUPERSEDED, id="t.later", superseded_on="2099-01-01")
        problems = validators.check_fact_dates(_registry(VERIFIED, future, soon, later))
        assert problems == [
            "fact t.future: checked (docs.aws.amazon.com) is 2099-01-01, which is in the future",
            f"fact t.soon: checked (docs.aws.amazon.com) is {tomorrow}, which is in the future",
            f"fact t.soon: published (docs.aws.amazon.com) is {tomorrow}, which is in the future",
            "fact t.later: superseded_on is 2099-01-01, which is in the future",
        ]

    def test_the_dates_of_every_reference_are_looked_at(self) -> None:
        nested = dict(UNRESOLVED, id="t.nested")
        nested["alternatives"] = [
            {"answer": "the id", "references": [_reference(checked="2099-01-01")]},
            {"answer": "the ARN", "references": [_reference()]},
        ]
        second = dict(VERIFIED, id="t.second", references=[_reference(checked="2099-02-02")])
        problems = validators.check_fact_dates(_registry(nested, second))
        assert [problem.split(":")[0] for problem in problems] == [
            "fact t.nested",
            "fact t.second",
        ]

    def test_today_is_a_parameter_and_today_itself_is_fine(self) -> None:
        registry = _registry(VERIFIED)
        assert validators.check_fact_dates(registry, today=date(2026, 11, 20)) == []
        assert len(validators.check_fact_dates(registry, today=date(2026, 11, 19))) == 1
        today = dict(VERIFIED, checked=validators.latest_date_on_earth().isoformat())
        assert validators.check_fact_dates(_registry(today)) == []
